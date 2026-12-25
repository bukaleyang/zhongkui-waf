-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2023 bukale bukale2022@163.com

local cjson = require "cjson"
local config = require "config"
local user = require "user"
local rule_utils = require "lib.rule_utils"
local site_settings = require "lib.site_settings"
local http_method = require "http_method"

local tonumber = tonumber
local ipairs = ipairs
local pairs = pairs
local cjson_encode = cjson.encode
local gsub = string.gsub
local lower = string.lower
local match = string.match

local _M = {}

local LOCK_MSG = '全局 WAF 已关闭，请先在「网站防护 - 全局设置」中开启 WAF'

-- 所有在“网站防护”页面展示的顶层配置单元（含 waf 与各检测模块开关）
local CONFIG_SCOPE_KEYS = {
    'waf',
    'blackUrl',
    'args',
    'headers',
    'cookie',
    'post',
    'httpMethod',
    'fileExt',
    'sqli',
    'xss',
    'fileContentCheck',
    'whiteUrl',
}

local function is_post_request()
    if ngx.req.get_method and ngx.req.get_method() ~= 'POST' then
        return false
    end
    return true
end

local function append_config_scopes(site_id, meta, response)
    local source, inherited = {}, {}
    for _, key in ipairs(CONFIG_SCOPE_KEYS) do
        local src, inh = site_settings.unit_scope(site_id, meta, key)
        source[key] = src
        inherited[key] = inh
    end
    response.source = source
    response.inherited = inherited
end

-- httpMethod 白名单为空会拦截全部请求，修改开关或删除规则时保证至少保留一个
local function can_change_http_method(site_id, rule_id, state)
    local t, _, err = site_settings.read_rule_table(site_id, 'httpMethod')
    if not t then
        ngx.log(ngx.ERR, 'failed to read httpMethod rules: ', tostring(err))
        return false
    end

    local total, target_on = 0, false
    for _, r in pairs(t.rules or {}) do
        if http_method.is_enabled(r) and http_method.normalize(r.rule) then
            total = total + 1
            if rule_id and tonumber(r.id) == rule_id then
                target_on = true
            end
        end
    end

    -- 模块开关：开启时必须有允许的方法
    if not rule_id then
        return state ~= 'on' or total > 0
    end

    -- 关闭规则：不能关掉最后一个
    return state == 'on' or not target_on or total > 1
end

function _M.do_request()
    local response = {code = 200, data = {}, msg = ""}
    local uri = ngx.var.uri
    local reload = false

    if user.check_auth_token() == false then
        response.code = 401
        response.msg = 'User not logged in'
        ngx.status = 401
        ngx.say(cjson_encode(response))
        ngx.exit(401)
        return
    end

    if uri == "/defense/config/get" then
        local args, err = ngx.req.get_uri_args()
        if args then
            local site_id = args['siteId'] ~= nil and tostring(args['siteId']) or '0'
            if not site_settings.is_valid_site_id(site_id) then
                response.code = 500
                response.msg = 'param error'
            else
                local effective, meta, load_err = site_settings.get_effective(site_id)
                if not effective then
                    response.code = 500
                    response.msg = load_err or '配置加载失败'
                else
                    -- 返回合并全局后的生效配置，站点部分覆盖时前端仍能拿到完整模块状态
                    response.data = cjson_encode(effective)
                    response.globalWafOff = site_settings.is_global_waf_off()
                    append_config_scopes(site_id, meta, response)
                end
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/defense/config/update" then
        -- 修改 WAF 开关与工作模式：站点仅写入 waf 顶层字段
        ngx.req.read_body()
        local args, err = ngx.req.get_post_args()
        if args then
            local site_id = tostring(args['siteId'])
            local state = args['state']
            local mode = args['mode']

            if not site_settings.is_valid_site_id(site_id)
                or (state == nil and mode == nil)
                or (state ~= nil and state ~= 'on' and state ~= 'off')
                or (mode ~= nil and mode ~= 'protection' and mode ~= 'monitor') then
                response.code = 500
                response.msg = 'param error'
            elseif site_id ~= '0' and site_settings.is_global_waf_off() then
                response.code = 500
                response.msg = LOCK_MSG
            else
                local effective, meta, load_err = site_settings.get_effective(site_id)
                if not effective then
                    response.code = 500
                    response.msg = load_err or '配置加载失败'
                else
                    local waf_cfg = site_settings.shallow_copy(type(effective.waf) == 'table' and effective.waf or {})
                    if state ~= nil then
                        waf_cfg.state = state
                    end
                    if mode ~= nil then
                        waf_cfg.mode = mode
                    end
                    local ok, changed, write_err = site_settings.save_unit(site_id, 'waf', waf_cfg, meta)
                    if not ok then
                        response.code = 500
                        response.msg = write_err
                    else
                        response.changed = changed
                        reload = changed
                        local _, latest_meta = site_settings.get_effective(site_id)
                        append_config_scopes(site_id, latest_meta or meta, response)
                    end
                end
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/defense/rule/list" then
        local args, err = ngx.req.get_uri_args()
        if args then
            local site_id = args['siteId'] ~= nil and tostring(args['siteId']) or '0'
            local module_id = args['moduleId'] ~= nil and tostring(args['moduleId']) or ''
            if not site_settings.is_valid_site_id(site_id) or not site_settings.is_defense_rule_module(module_id) then
                response.code = 500
                response.msg = 'param error'
            else
                response = rule_utils.list_site_rules(site_id, module_id)
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/defense/rule/state/update" then
        ngx.req.read_body()
        local args, err = ngx.req.get_post_args()
        if args then
            local site_id = tostring(args['siteId'])
            local module_id = tostring(args['moduleId'])
            local rule_id = tonumber(args['ruleId'])
            local state = tostring(args['state'])

            if not site_settings.is_valid_site_id(site_id)
                or (state ~= 'on' and state ~= 'off') then
                response.code = 500
                response.msg = 'param error'
            elseif site_id ~= '0' and site_settings.is_global_waf_off() then
                response.code = 500
                response.msg = LOCK_MSG
            elseif not rule_id then
                -- 没有规则 id，则是模块开关
                if not site_settings.is_defense_config_module(module_id) then
                    response.code = 500
                    response.msg = 'param error'
                elseif module_id == 'httpMethod' and not can_change_http_method(site_id, nil, state) then
                    response.code = 500
                    response.msg = '请先添加允许的 HTTP 方法'
                else
                    local effective, meta, load_err = site_settings.get_effective(site_id)
                    if not effective then
                        response.code = 500
                        response.msg = load_err or '配置加载失败'
                    else
                        local cfg = site_settings.shallow_copy(type(effective[module_id]) == 'table' and effective[module_id] or {})
                        cfg.state = state
                        local ok, changed, write_err = site_settings.save_unit(site_id, module_id, cfg, meta)
                        if not ok then
                            response.code = 500
                            response.msg = write_err
                        else
                            response.changed = changed
                            reload = changed
                            local _, latest_meta = site_settings.get_effective(site_id)
                            append_config_scopes(site_id, latest_meta or meta, response)
                        end
                    end
                end
            else
                if not site_settings.is_defense_rule_module(module_id) then
                    response.code = 500
                    response.msg = 'param error'
                elseif module_id == 'httpMethod'
                    and not can_change_http_method(site_id, rule_id, state) then
                    response.code = 500
                    response.msg = '至少保留一个允许的 HTTP 方法'
                else
                    response = rule_utils.update_site_rule_state(site_id, module_id, rule_id, state)
                    if response and response.code == 200 then
                        reload = response.changed == true
                    end
                end
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/defense/rule/save" then
        -- 修改或新增防御规则
        ngx.req.read_body()
        local args, err = ngx.req.get_post_args()
        if args then
            local site_id = tostring(args['siteId'])
            local module_id = tostring(args['moduleId'])
            if not site_settings.is_valid_site_id(site_id)
                or not site_settings.is_defense_rule_module(module_id) then
                response.code = 500
                response.msg = 'param error'
            elseif site_id ~= '0' and site_settings.is_global_waf_off() then
                response.code = 500
                response.msg = LOCK_MSG
            else
                local rule_new = rule_utils.get_rule_from_request()
                if rule_new then
                    rule_new.id = tonumber(rule_new.id)
                    rule_new.state = rule_new.state or 'off'
                    rule_new.action = rule_new.action or 'deny'
                    rule_new.attackType = rule_new.attackType or 'unknown'
                    rule_new.severityLevel = 'medium'

                    -- fileExt 是白名单模块：state=on 的规则表示“允许该扩展名”，
                    -- 处置动作没有意义，统一固定为 allow，避免前端传入 deny 造成语义混乱
                    if module_id == 'fileExt' then
                        local ext = gsub(tostring(rule_new.rule or ''), '%s+', '')
                        ext = lower(gsub(ext, '^%.', ''))

                        if ext == '' or not match(ext, '^[%w_%-]+$') then
                            response.code = 500
                            response.msg = 'invalid file extension'
                            ngx.say(cjson_encode(response))
                            return
                        end

                        local t, _, read_err = site_settings.read_rule_table(site_id, module_id)
                        if not t then
                            response.code = 500
                            response.msg = read_err or '配置加载失败'
                            ngx.say(cjson_encode(response))
                            return
                        end
                        for _, r in pairs(t.rules or {}) do
                            if tonumber(r.id) ~= rule_new.id and
                                    lower(tostring(r.rule or '')) == ext then
                                response.code = 500
                                response.msg = 'duplicate file extension'
                                ngx.say(cjson_encode(response))
                                return
                            end
                        end

                        rule_new.rule = ext
                        rule_new.action = 'allow'
                        rule_new.attackType = 'file_ext'
                        rule_new.severityLevel = 'high'
                    elseif module_id == 'httpMethod' then
                        local method = http_method.normalize(rule_new.rule)

                        if not method then
                            response.code = 500
                            response.msg = 'invalid http method'
                            ngx.say(cjson_encode(response))
                            return
                        end

                        local t, _, read_err = site_settings.read_rule_table(site_id, module_id)
                        if not t then
                            response.code = 500
                            response.msg = read_err or '配置加载失败'
                            ngx.say(cjson_encode(response))
                            return
                        end

                        local total_enabled, target_enabled = 0, false
                        for _, r in pairs(t.rules or {}) do
                            local normalized = http_method.normalize(r.rule)
                            if tonumber(r.id) ~= rule_new.id and normalized == method then
                                response.code = 500
                                response.msg = 'duplicate http method'
                                ngx.say(cjson_encode(response))
                                return
                            end

                            if http_method.is_enabled(r) and normalized then
                                total_enabled = total_enabled + 1
                                if tonumber(r.id) == rule_new.id then
                                    target_enabled = true
                                end
                            end
                        end

                        if rule_new.state ~= 'on' and target_enabled and total_enabled <= 1 then
                            response.code = 500
                            response.msg = '至少保留一个允许的 HTTP 方法'
                            ngx.say(cjson_encode(response))
                            return
                        end

                        rule_new.rule = method
                        rule_new.action = 'allow'
                        rule_new.attackType = 'unsafe_method'
                        rule_new.severityLevel = 'high'
                    end

                    response = rule_utils.save_or_update_site_rule(site_id, module_id, rule_new)
                    if response and response.code == 200 then
                        reload = response.changed == true
                    end
                else
                    response.code = 500
                    response.msg = 'param error'
                end
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/defense/rule/remove" then
        -- 删除防御规则
        ngx.req.read_body()
        local args, err = ngx.req.get_post_args()
        if args then
            local site_id = tostring(args['siteId'])
            local rule_id = tonumber(args['ruleId'])
            local module_id = tostring(args['moduleId'])
            if not site_settings.is_valid_site_id(site_id)
                or not rule_id
                or not site_settings.is_defense_rule_module(module_id) then
                response.code = 500
                response.msg = 'param error'
            elseif site_id ~= '0' and site_settings.is_global_waf_off() then
                response.code = 500
                response.msg = LOCK_MSG
            elseif module_id == 'httpMethod'
                and not can_change_http_method(site_id, rule_id, 'off') then
                response.code = 500
                response.msg = '至少保留一个允许的 HTTP 方法'
            else
                response = rule_utils.delete_site_rule(site_id, module_id, rule_id)
                if response and response.code == 200 then
                    reload = response.changed == true
                end
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/defense/restore" then
        -- 恢复继承：scope=config 删除配置覆盖项（waf 或模块开关），scope=rules 删除模块规则文件
        if not is_post_request() then
            response.code = 405
            response.msg = 'Method Not Allowed'
            ngx.status = 405
        else
            ngx.req.read_body()
            local args, err = ngx.req.get_post_args()
            if not args then
                response.code = 500
                response.msg = err
            else
                local site_id = tostring(args['siteId'])
                local module_id = args['moduleId'] ~= nil and tostring(args['moduleId']) or ''
                local scope = args['scope'] or 'config'
                local valid = site_settings.is_valid_site_id(site_id) and site_id ~= '0'
                    and (scope == 'config' or scope == 'rules')
                if valid then
                    if scope == 'rules' then
                        valid = site_settings.is_defense_rule_module(module_id)
                    elseif module_id == 'waf' then
                        valid = true
                    else
                        valid = site_settings.is_defense_config_module(module_id)
                    end
                end

                if not valid then
                    response.code = 500
                    response.msg = 'param error'
                elseif site_settings.is_global_waf_off() then
                    response.code = 500
                    response.msg = LOCK_MSG
                else
                    local effective, _, load_err = site_settings.get_effective(site_id)
                    if not effective then
                        response.code = 500
                        response.msg = load_err or '配置加载失败'
                    elseif scope == 'rules' then
                        local ok, changed, rm_err = site_settings.remove_site_rule(site_id, module_id)
                        if not ok then
                            response.code = 500
                            response.msg = rm_err
                        else
                            response.changed = changed
                            reload = changed
                            local _, latest_meta = site_settings.get_effective(site_id)
                            append_config_scopes(site_id, latest_meta, response)
                        end
                    else
                        local ok, changed, rm_err = site_settings.delete_config_key(site_id, module_id)
                        if not ok then
                            response.code = 500
                            response.msg = rm_err
                        else
                            response.changed = changed
                            reload = changed
                            local _, latest_meta = site_settings.get_effective(site_id)
                            append_config_scopes(site_id, latest_meta, response)
                        end
                    end
                end
            end
        end
    end

    ngx.say(cjson_encode(response))

    -- 如果没有错误且配置实际发生变化则重载配置文件
    if (response.code == 200 or response.code == 0) and reload == true then
        config.reload_config_file()
    end
end

_M.do_request()

return _M
