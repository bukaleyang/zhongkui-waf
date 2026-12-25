-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2023 bukale bukale2022@163.com

local cjson = require "cjson"
local config = require "config"
local user = require "user"
local rule_utils = require "lib.rule_utils"
local site_settings = require "lib.site_settings"
local stringutf8 = require "stringutf8"

local tonumber = tonumber
local cjson_encode = cjson.encode
local trim = stringutf8.trim

local _M = {}

local MODULE_ID = 'acl'

local function is_post_request()
    if ngx.req.get_method and ngx.req.get_method() ~= 'POST' then
        return false
    end
    return true
end

local function append_scopes(site_id, meta, response)
    site_settings.append_module_scopes(response, site_id, meta, 'acl', MODULE_ID)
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

    if uri == "/acl/config/get" then
        -- 查询配置信息（站点未覆盖的字段回退全局）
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
                    local acl = type(effective.acl) == 'table' and effective.acl or { state = 'off' }
                    response.data = cjson_encode(acl)
                    response.globalWafOff = site_settings.is_global_waf_off()
                    append_scopes(site_id, meta, response)
                end
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/acl/config/state/update" then
        -- 修改配置：站点仅写入 acl 顶层字段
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
               response.msg = '全局 WAF 已关闭，请先在「网站防护 - 全局设置」中开启 WAF'
               ngx.say(cjson_encode(response))
               return
           else
               local effective, meta, load_err = site_settings.get_effective(site_id)
               if not effective then
                   response.code = 500
                   response.msg = load_err or '配置加载失败'
               else
                   local acl_cfg = site_settings.shallow_copy(type(effective.acl) == 'table' and effective.acl or {})
                   acl_cfg.state = state
                   local ok, changed, write_err = site_settings.save_unit(site_id, 'acl', acl_cfg, meta)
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
    elseif uri == "/acl/rule/list" then
        local args, err = ngx.req.get_uri_args()

        if args then
            local site_id = args['siteId'] ~= nil and tostring(args['siteId']) or '0'
            response = rule_utils.list_site_rules(site_id, MODULE_ID)
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/acl/rule/save" then
        -- 修改或新增acl规则
        ngx.req.read_body()
        local args, err = ngx.req.get_post_args()

        if args then
            local site_id = tostring(args['siteId'])
            if not site_settings.is_valid_site_id(site_id) then
                response.code = 500
                response.msg = 'param error'
            elseif site_id ~= '0' and site_settings.is_global_waf_off() then
                response.code = 500
                response.msg = '全局 WAF 已关闭，请先在「网站防护 - 全局设置」中开启 WAF'
            else
                local rule_new = rule_utils.get_rule_from_request()
                if rule_new then
                    rule_new.id = tonumber(rule_new.id)
                    rule_new.ipBlockExpireInSeconds = tonumber(rule_new.ipBlockExpireInSeconds)
                    rule_new.autoIpBlock = rule_new.autoIpBlock or 'off'
                    rule_new.attackType = 'acl'
                    rule_new.severityLevel = 'medium'

                    -- 将匹配逻辑操作符转换为对应正则表达式
                    local conditions = rule_new.conditions
                    if conditions then
                        for _, c in pairs(conditions) do
                            local operator = c.operator
                            local content = trim(c.content)
                            local pattern = ''
                            if operator == 'prefix' then
                                pattern = '^' .. content
                            elseif operator == 'suffix' then
                                pattern = content .. '$'
                            elseif operator == 'contains' then
                                pattern = content
                            elseif operator == 'not' then
                                pattern = '^(?:(?!' .. content .. ').)*$'
                            elseif operator == 'notexist' then
                                pattern = ''
                            elseif operator == 'equal' then
                                pattern = '^' .. content .. '$'
                            elseif operator == 'regex' then
                                pattern = content
                            elseif operator == 'in' then
                                pattern = ''
                            elseif operator == 'notin' then
                                pattern = ''
                            end
                            if operator ~= 'in' and operator ~= 'notin' then
                                c.ipGroupId = nil
                            else
                                c.ipGroupId = tonumber(c.ipGroupId)
                            end
                            c.pattern = pattern
                        end
                    end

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
    elseif uri == "/acl/rule/state/update" then
        -- 修改acl规则状态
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
                response.msg = '全局 WAF 已关闭，请先在「网站防护 - 全局设置」中开启 WAF'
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
    elseif uri == "/acl/rule/remove" then
        -- 删除acl规则
        ngx.req.read_body()
        local args, err = ngx.req.get_post_args()

        if args then
            local site_id = tostring(args['siteId'])
            local rule_id = tonumber(args['ruleId'])

            if not site_settings.is_valid_site_id(site_id) then
                response.code = 500
                response.msg = 'param error'
            elseif site_id ~= '0' and site_settings.is_global_waf_off() then
                response.code = 500
                response.msg = '全局 WAF 已关闭，请先在「网站防护 - 全局设置」中开启 WAF'
            else
                response = rule_utils.delete_site_rule(site_id, MODULE_ID, rule_id)
                if response and response.code == 200 then
                    reload = response.changed == true
                end
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/acl/restore" then
        -- 删除站点 acl 配置字段与规则文件，恢复跟随全局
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
                if not site_settings.is_valid_site_id(site_id) or site_id == '0' then
                    response.code = 500
                    response.msg = 'param error'
                elseif site_settings.is_global_waf_off() then
                    response.code = 500
                    response.msg = '全局 WAF 已关闭，请先在「网站防护 - 全局设置」中开启 WAF'
                else
                    local effective, _, load_err = site_settings.get_effective(site_id)
                    if not effective then
                        response.code = 500
                        response.msg = load_err or '配置加载失败'
                    else
                        local ok_rule, changed_rule, rule_err = site_settings.remove_site_rule(site_id, MODULE_ID)
                        if not ok_rule then
                            response.code = 500
                            response.msg = rule_err
                        else
                            local ok_cfg, changed_cfg, cfg_err = site_settings.delete_config_key(site_id, 'acl')
                            if not ok_cfg then
                                response.code = 500
                                response.msg = cfg_err
                            else
                                response.code = 200
                                response.msg = ''
                                response.changed = changed_rule or changed_cfg
                                reload = response.changed == true
                                local meta = nil
                                local latest, latest_meta = site_settings.get_effective(site_id)
                                meta = latest_meta
                                if latest then
                                    append_scopes(site_id, meta, response)
                                end
                            end
                        end
                    end
                end
            end
        end
    end

    ngx.say(cjson_encode(response))

    -- 如果没有错误且需要重载配置文件则重载配置文件
    if (response.code == 200 or response.code == 0) and reload == true then
        config.reload_config_file()
    end
end

_M.do_request()

return _M
