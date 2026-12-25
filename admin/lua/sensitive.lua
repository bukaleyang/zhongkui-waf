-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2023 bukale bukale2022@163.com

local cjson = require "cjson"
local config = require "config"
local file = require "file_utils"
local user = require "user"
local rule_utils = require "lib.rule_utils"
local site_settings = require "lib.site_settings"

local read_file_to_string = file.read_file_to_string
local cjson_encode = cjson.encode

local _M = {}

local MODULE_ID = 'sensitive'
local LOCK_MSG = '全局 WAF 已关闭，请先在「全局设置」中开启 WAF'

local function is_post_request()
    if ngx.req.get_method and ngx.req.get_method() ~= 'POST' then
        return false
    end
    return true
end

local function append_scopes(site_id, meta, response)
    local config_src, config_inh = site_settings.unit_scope(site_id, meta, 'sensitiveDataFilter')
    local rules_src, rules_inh = site_settings.rule_scope(site_id, MODULE_ID)
    local words_src, words_inh = site_settings.words_scope(site_id)
    response.source = { config = config_src, rules = rules_src, words = words_src }
    response.inherited = { config = config_inh, rules = rules_inh, words = words_inh }
end

local function read_request_body_args()
    ngx.req.read_body()
    local body_raw = ngx.req.get_body_data()
    if not body_raw then
        local body_file = ngx.req.get_body_file()
        if body_file then
            body_raw = read_file_to_string(body_file)
        end
    end
    if body_raw and body_raw ~= "" then
        return ngx.decode_args(body_raw, 0)
    end
    return nil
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

    if uri == "/sensitive/config/get" then
        -- 查询配置信息
        local args, err = ngx.req.get_uri_args()
        if args then
            local site_id = args['siteId'] ~= nil and tostring(args['siteId']) or '0'
            if not site_settings.is_valid_site_id(site_id) then
                response.code = 500
                response.msg = 'param error'
            else
                local effective, meta, load_err = site_settings.get_effective(site_id)
                local words, _, words_err = site_settings.read_words(site_id)
                if not effective then
                    response.code = 500
                    response.msg = load_err or '配置加载失败'
                elseif words == nil then
                    response.code = 500
                    response.msg = words_err or '敏感词读取失败'
                else
                    local data = {}
                    data.sensitiveDataFilter = type(effective.sensitiveDataFilter) == 'table'
                        and effective.sensitiveDataFilter or { state = 'off' }
                    data.senstiveWords = words

                    response.data = cjson_encode(data)
                    response.globalWafOff = site_settings.is_global_waf_off()
                    append_scopes(site_id, meta, response)
                end
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/sensitive/config/state/update" then
        -- 修改配置：站点仅写入 sensitiveDataFilter 顶层字段
        ngx.req.read_body()
        local args, err = ngx.req.get_post_args()
        if args then
            local site_id = tostring(args['siteId'])
            local state = args.state

            if not site_settings.is_valid_site_id(site_id) or (state ~= 'on' and state ~= 'off') then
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
                    local cfg = site_settings.shallow_copy(type(effective.sensitiveDataFilter) == 'table' and effective.sensitiveDataFilter or {})
                    cfg.state = state
                    local ok, changed, write_err = site_settings.save_unit(site_id, 'sensitiveDataFilter', cfg, meta)
                    if not ok then
                        response.code = 500
                        response.msg = write_err
                    else
                        response.changed = changed
                        reload = changed
                        local _, latest_meta = site_settings.get_effective(site_id)
                        append_scopes(site_id, latest_meta or meta, response)
                    end
                end
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/sensitive/rule/list" then
        -- 查询敏感词过滤规则
        local args, err = ngx.req.get_uri_args()
        if args then
            local site_id = args['siteId'] ~= nil and tostring(args['siteId']) or '0'
            response = rule_utils.list_site_rules(site_id, MODULE_ID)
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/sensitive/rule/save" then
        -- 修改或新增敏感数据过滤规则
        ngx.req.read_body()
        local args, err = ngx.req.get_post_args()
        if args then
            local site_id = tostring(args['siteId'])
            if not site_settings.is_valid_site_id(site_id) then
                response.code = 500
                response.msg = 'param error'
            elseif site_id ~= '0' and site_settings.is_global_waf_off() then
                response.code = 500
                response.msg = LOCK_MSG
            else
                local rule_new = rule_utils.get_rule_from_request()
                if rule_new then
                    rule_new.id = tonumber(rule_new.id)
                    rule_new.action = 'coding'

                    response = rule_utils.save_or_update_site_rule(site_id, MODULE_ID, rule_new)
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
    elseif uri == "/sensitive/rule/state/update" then
        -- 修改敏感词过滤规则开关状态
        ngx.req.read_body()
        local args, err = ngx.req.get_post_args()
        if args then
            local site_id = tostring(args['siteId'])
            local rule_id = tonumber(args['ruleId'])
            local state = tostring(args['state'])

            if not site_settings.is_valid_site_id(site_id) then
                response.code = 500
                response.msg = 'param error'
            elseif site_id ~= '0' and site_settings.is_global_waf_off() then
                response.code = 500
                response.msg = LOCK_MSG
            else
                response = rule_utils.update_site_rule_state(site_id, MODULE_ID, rule_id, state)
                if response and response.code == 200 then
                    reload = response.changed == true
                end
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/sensitive/words/get" then
        -- 获取敏感词内容
        local args, err = ngx.req.get_uri_args()
        if args then
            local site_id = args['siteId'] ~= nil and tostring(args['siteId']) or '0'
            if not site_settings.is_valid_site_id(site_id) then
                response.code = 500
                response.msg = 'param error'
            else
                local content, _, words_err = site_settings.read_words(site_id)
                if content == nil then
                    response.code = 500
                    response.msg = words_err or '敏感词读取失败'
                else
                    response.data = {content = content}
                    response.source, response.inherited = site_settings.words_scope(site_id)
                end
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/sensitive/words/update" then
        -- 修改敏感词：站点首次保存创建站点独立文件，仅写敏感词文件本身
        local args = read_request_body_args()
        if args then
            local site_id = args['siteId'] ~= nil and tostring(args['siteId']) or ''
            local content = args['content']
            if not site_settings.is_valid_site_id(site_id) or content == nil then
                response.code = 500
                response.msg = 'param error'
            elseif site_id ~= '0' and site_settings.is_global_waf_off() then
                response.code = 500
                response.msg = LOCK_MSG
            else
                local effective, _, load_err = site_settings.get_effective(site_id)
                if not effective then
                    response.code = 500
                    response.msg = load_err or '配置加载失败'
                else
                    local changed = false
                    local save_err = nil
                    local site_path = site_settings.words_path(site_id)
                    local current = read_file_to_string(site_path)
                    if current ~= content then
                        local ok, err = site_settings.save_words(site_id, content)
                        if not ok then
                            save_err = err
                        else
                            changed = true
                        end
                    end

                    if save_err then
                        response.code = 500
                        response.msg = save_err
                    else
                        response.changed = changed
                        reload = changed
                        response.source, response.inherited = site_settings.words_scope(site_id)
                    end
                end
            end
        else
            response.code = 500
            response.msg = 'param error'
        end
    elseif uri == "/sensitive/restore" then
        -- scope=main 恢复敏感数据过滤配置与规则；scope=words 恢复敏感词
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
                local scope = args['scope'] or 'main'
                if not site_settings.is_valid_site_id(site_id) or site_id == '0'
                    or (scope ~= 'main' and scope ~= 'words') then
                    response.code = 500
                    response.msg = 'param error'
                elseif site_settings.is_global_waf_off() then
                    response.code = 500
                    response.msg = LOCK_MSG
                else
                    local effective, meta, load_err = site_settings.get_effective(site_id)
                    if not effective then
                        response.code = 500
                        response.msg = load_err or '配置加载失败'
                    elseif scope == 'words' then
                        local ok, changed, rm_err = site_settings.remove_site_words(site_id)
                        if not ok then
                            response.code = 500
                            response.msg = rm_err
                        else
                            response.changed = changed
                            reload = changed
                            append_scopes(site_id, meta, response)
                        end
                    else
                        local ok_rule, changed_rule, rule_err = site_settings.remove_site_rule(site_id, MODULE_ID)
                        if not ok_rule then
                            response.code = 500
                            response.msg = rule_err
                        else
                            local ok_cfg, changed_cfg, cfg_err = site_settings.delete_config_key(site_id, 'sensitiveDataFilter')
                            if not ok_cfg then
                                response.code = 500
                                response.msg = cfg_err
                            else
                                response.changed = changed_rule or changed_cfg
                                reload = response.changed == true
                                local _, latest_meta = site_settings.get_effective(site_id)
                                append_scopes(site_id, latest_meta, response)
                            end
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
