-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2023 bukale bukale2022@163.com

local cjson = require "cjson"
local config = require "config"
local user = require "user"
local rule_utils = require "lib.rule_utils"
local site_settings = require "lib.site_settings"

local tonumber = tonumber
local pairs = pairs
local pcall = pcall
local type = type
local gsub = string.gsub
local cjson_decode = cjson.decode
local cjson_encode = cjson.encode

local _M = {}

local MODULE_ID = 'user-agent'
local LOCK_MSG = '全局 WAF 已关闭，请先在「网站防护 - 全局设置」中开启 WAF'

local function is_post_request()
    if ngx.req.get_method and ngx.req.get_method() ~= 'POST' then
        return false
    end
    return true
end

local function decode_json_table(raw)
    if type(raw) ~= 'string' or raw == '' then
        return nil
    end
    local ok, value = pcall(cjson_decode, raw)
    if not ok or type(value) ~= 'table' then
        return nil
    end
    return value
end

local function append_scopes(site_id, meta, response)
    site_settings.append_module_scopes(response, site_id, meta, 'bot', MODULE_ID)
end

local function default_bot(bot)
    if type(bot) ~= 'table' then
        return { state = 'off', captcha = {}, trap = {} }
    end
    return bot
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

    if uri == "/bot/config/get" then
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
                    local bot = default_bot(effective.bot)
                    response.data = cjson_encode(bot)
                    response.globalWafOff = site_settings.is_global_waf_off()
                    append_scopes(site_id, meta, response)
                end
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/bot/config/state/update" then
        -- 修改配置：站点仅写入 bot 顶层字段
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
                    local bot_cfg = site_settings.shallow_copy(default_bot(effective.bot))
                    bot_cfg.state = state
                    local ok, changed, write_err = site_settings.save_unit(site_id, 'bot', bot_cfg, meta)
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
    elseif uri == "/bot/config/trap/update" then
        -- 修改 bot.trap：站点仅写入 bot 顶层字段
        ngx.req.read_body()
        local args, err = ngx.req.get_post_args()
        if args then
            local site_id = tostring(args['siteId'])
            local trap = decode_json_table(args['trap'])
            if not site_settings.is_valid_site_id(site_id) or not trap then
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
                    local bot_cfg = site_settings.shallow_copy(default_bot(effective.bot))
                    local config_trap = site_settings.shallow_copy(type(bot_cfg.trap) == 'table' and bot_cfg.trap or {})
                    trap.ipBlockExpireInSeconds = tonumber(trap.ipBlockExpireInSeconds)
                    for key, _ in pairs(config_trap) do
                        local v = trap[key]
                        if v then
                            config_trap[key] = v
                        end
                    end
                    bot_cfg.trap = config_trap

                    local ok, changed, write_err = site_settings.save_unit(site_id, 'bot', bot_cfg, meta)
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
    elseif uri == "/bot/config/captcha/update" then
        -- 修改 bot.captcha：站点仅写入 bot 顶层字段
        ngx.req.read_body()
        local args, err = ngx.req.get_post_args()
        if args then
            local site_id = tostring(args['siteId'])
            local captcha = decode_json_table(args['captcha'])
            if not site_settings.is_valid_site_id(site_id) or not captcha then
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
                    local bot_cfg = site_settings.shallow_copy(default_bot(effective.bot))
                    local config_captcha = site_settings.shallow_copy(type(bot_cfg.captcha) == 'table' and bot_cfg.captcha or {})
                    captcha.verifyInSeconds = 300
                    captcha.maxFailTimes = tonumber(captcha.maxFailTimes) or 3
                    captcha.expireInSeconds = tonumber(captcha.expireInSeconds) or 1800
                    captcha.ipBlockExpireInSeconds = tonumber(captcha.ipBlockExpireInSeconds) or 1800
                    for key, _ in pairs(config_captcha) do
                        local v = captcha[key]
                        if v then
                            config_captcha[key] = v
                        end
                    end
                    bot_cfg.captcha = config_captcha

                    local ok, changed, write_err = site_settings.save_unit(site_id, 'bot', bot_cfg, meta)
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
    elseif uri == "/bot/ua/rule/list" then
        local args, err = ngx.req.get_uri_args()
        if args then
            local site_id = args['siteId'] ~= nil and tostring(args['siteId']) or '0'
            response = rule_utils.list_site_rules(site_id, MODULE_ID)
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/bot/ua/rule/save" then
        -- 修改或新增ua规则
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
                    rule_new.ipBlockExpireInSeconds = tonumber(rule_new.ipBlockExpireInSeconds)
                    rule_new.autoIpBlock = rule_new.autoIpBlock or 'off'
                    rule_new.attackType = 'bot'
                    rule_new.severityLevel = 'low'

                    local rule = rule_new.rule
                    if rule then
                        rule = gsub(rule, '\n', '|')
                    end
                    rule_new.rule = rule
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
    elseif uri == "/bot/ua/rule/state/update" then
        -- 修改ua规则状态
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
    elseif uri == "/bot/restore" then
        -- scope=config 删除 bot 配置覆盖项；scope=rules 删除站点 UA 规则文件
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
                local scope = args['scope'] or 'config'
                if not site_settings.is_valid_site_id(site_id) or site_id == '0'
                    or (scope ~= 'config' and scope ~= 'rules') then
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
                        local ok, changed, rm_err = site_settings.remove_site_rule(site_id, MODULE_ID)
                        if not ok then
                            response.code = 500
                            response.msg = rm_err
                        else
                            response.changed = changed
                            reload = changed
                            local _, latest_meta = site_settings.get_effective(site_id)
                            append_scopes(site_id, latest_meta, response)
                        end
                    else
                        local ok, changed, rm_err = site_settings.delete_config_key(site_id, 'bot')
                        if not ok then
                            response.code = 500
                            response.msg = rm_err
                        else
                            response.changed = changed
                            reload = changed
                            local _, latest_meta = site_settings.get_effective(site_id)
                            append_scopes(site_id, latest_meta, response)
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
