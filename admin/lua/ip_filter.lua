-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2023 bukale bukale2022@163.com

local cjson = require "cjson"
local config = require "config"
local file = require "file_utils"
local user = require "user"
local stringutf8 = require "stringutf8"
local ip_utils = require "ip_utils"
local request = require "lib.request"
local sql = require "sql"
local lfs = require "lfs"
local site_settings = require "lib.site_settings"

local tonumber = tonumber
local type = type
local pairs = pairs
local ipairs = ipairs
local pcall = pcall
local trim = stringutf8.trim
local parse_ip_lines = ip_utils.parse_ip_lines
local read_file_to_string = file.read_file_to_string
local read_file_to_table = file.read_file_to_table
local write_string_to_file = file.write_string_to_file

local is_system_option_on = config.is_system_option_on
local cjson_decode = cjson.decode
local cjson_encode = cjson.encode
local get_request_body = request.get_request_body

local _M = {}

local IP_WHITELIST_PATH = config.CONF_PATH .. '/global_rules/ipWhiteList'
local IP_BLACKLIST_PATH = config.CONF_PATH .. '/global_rules/ipBlackList'
local LOCK_MSG = '全局 WAF 已关闭，请先在「全局设置」中开启 WAF'

local COUNTRY_CODE_PATTERN = '^[A-Z][A-Z]$'
local PROVINCE_CODE_PATTERN = '^CN%-[A-Z][A-Z]$'
local MAX_COUNTRY_COUNT = 300
local MAX_PROVINCE_COUNT = 64
local GEO_IMPACT_DAYS = 6

local function is_post_request()
    if ngx.req.get_method and ngx.req.get_method() ~= 'POST' then
        return false
    end
    return true
end

local function json_array(list)
    if type(list) ~= 'table' or #list == 0 then
        return cjson.empty_array or {}
    end
    return list
end

local function parse_json_array(raw)
    if type(raw) ~= 'string' or raw == '' then
        return nil
    end
    local ok, value = pcall(cjson_decode, raw)
    if not ok or type(value) ~= 'table' then
        return nil
    end
    return value
end

local function validate_code_list(list, pattern, max_count)
    if type(list) ~= 'table' then
        return nil
    end
    local count = #list
    if count > max_count then
        return nil
    end
    -- 只接受连续数组：拒绝 JSON 对象、稀疏数组等异常结构
    for key in pairs(list) do
        if type(key) ~= 'number' or key < 1 or key > count or key % 1 ~= 0 then
            return nil
        end
    end

    local seen = {}
    local result = {}
    for i = 1, count do
        local code = list[i]
        if type(code) ~= 'string' or not code:match(pattern) then
            return nil
        end
        if not seen[code] then
            seen[code] = true
            result[#result + 1] = code
        end
    end
    table.sort(result)
    return result
end

local function normalize_code_list(list, pattern)
    local result = {}
    local seen = {}
    if type(list) == 'table' then
        for _, code in ipairs(list) do
            if type(code) == 'string' and code:match(pattern) and not seen[code] then
                seen[code] = true
                result[#result + 1] = code
            end
        end
    end
    table.sort(result)
    return result
end

-- 地域封禁状态下发：显式 geoip.state 独立于 IP 黑名单开关；
-- 旧配置缺少 state 时回退 blackIP 开关（与运行时 geoip.lua 保持一致）
local function resolve_geo_state(site_cfg)
    local geoip_cfg = site_cfg and site_cfg.geoip
    if type(geoip_cfg) == 'table' then
        if geoip_cfg.state == 'on' then
            return 'on', true
        elseif geoip_cfg.state == 'off' then
            return 'off', true
        end
    end
    local blackip_cfg = site_cfg and site_cfg.blackIP
    if type(blackip_cfg) == 'table' and blackip_cfg.state == 'on' then
        return 'on', false
    end
    return 'off', false
end

local function append_scopes(site_id, meta, response)
    local keys = { 'whiteIP', 'blackIP', 'geoip' }
    local source, inherited = {}, {}
    for _, key in ipairs(keys) do
        local src, inh = site_settings.unit_scope(site_id, meta, key)
        source[key] = src
        inherited[key] = inh
    end
    response.source = source
    response.inherited = inherited
end

local function get_geoip_db_status()
    local status = { configured = '', exists = false }
    local system_geoip = config.get_system_config("geoip")
    local file_path = type(system_geoip) == 'table' and system_geoip.file or nil
    if type(file_path) ~= 'string' or file_path == '' then
        return status
    end

    status.configured = file_path
    local ok, attr = pcall(lfs.attributes, file_path)
    if ok and type(attr) == 'table' and attr.mode == 'file' then
        status.exists = true
        local mtime = tonumber(attr.modification)
        if mtime then
            status.mtime = mtime
            status.mtime_text = os.date('%Y-%m-%d', mtime)
        end
    end
    return status
end

-- 生成名单预览：忽略空行与注释，取第一条有效IP
local function get_ip_list_preview(file_path)
    local ip_list = parse_ip_lines(read_file_to_table(file_path))
    local count = #ip_list

    if count == 0 then
        return ''
    end

    if count > 1 then
        return ip_list[1] .. '...'
    end

    return ip_list[1]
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

    if uri == "/ip/filter/config/get" then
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
                    local geoip_cfg = type(effective.geoip) == 'table' and effective.geoip or {}
                    local countries = normalize_code_list(geoip_cfg.disallowCountrys, COUNTRY_CODE_PATTERN)
                    local provinces = normalize_code_list(geoip_cfg.disallowProvinces, PROVINCE_CODE_PATTERN)
                    local data = {}
                    data.whiteIP = type(effective.whiteIP) == 'table' and effective.whiteIP or {state = 'off'}
                    data.blackIP = type(effective.blackIP) == 'table' and effective.blackIP or {state = 'off'}
                    local geo_state, geo_state_explicit = resolve_geo_state(effective)
                    data.geoip = {
                        state = geo_state,
                        stateExplicit = geo_state_explicit,
                        disallowCountrys = json_array(countries),
                        disallowProvinces = json_array(provinces),
                        inherited = site_id ~= '0' and meta.overrides.geoip ~= true,
                    }
                    -- 兼容旧字段
                    data.disallowCountrys = data.geoip.disallowCountrys

                    response.data = cjson_encode(data)
                    response.globalWafOff = site_settings.is_global_waf_off()
                    response.geoipDb = get_geoip_db_status()
                    append_scopes(site_id, meta, response)
                end
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/ip/filter/config/state/update" then
        -- 修改IP黑白名单启用状态：站点只写入变化的开关字段
        ngx.req.read_body()
        local args, err = ngx.req.get_post_args()

        if args then
            local site_id = args['siteId'] ~= nil and tostring(args['siteId']) or ''
            local state = args.state

            if not site_settings.is_valid_site_id(site_id) or (state ~= 'on' and state ~= 'off')
                or (not args.whiteIP and not args.blackIP) then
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
                    local changed = false
                    local save_err = nil
                    for _, key in ipairs({ 'whiteIP', 'blackIP' }) do
                        if args[key] then
                            local unit = site_settings.shallow_copy(type(effective[key]) == 'table' and effective[key] or {})
                            unit.state = state
                            local ok, unit_changed, write_err = site_settings.save_unit(site_id, key, unit, meta)
                            if not ok then
                                save_err = write_err
                                break
                            end
                            if unit_changed then
                                changed = true
                            end
                        end
                    end

                    if save_err then
                        response.code = 500
                        response.msg = save_err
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
    elseif uri == "/ip/filter/rule/list" then
        -- ip黑白名单列表：状态按站点生效配置返回，名单内容仅全局一份
        local args = ngx.req.get_uri_args()
        local site_id = (args and args['siteId'] ~= nil) and tostring(args['siteId']) or '0'
        if not site_settings.is_valid_site_id(site_id) then
            response.code = 500
            response.msg = 'param error'
        else
            local effective, meta, load_err = site_settings.get_effective(site_id)
            if not effective then
                response.code = 500
                response.msg = load_err or '配置加载失败'
            else
                local white_state = type(effective.whiteIP) == 'table' and effective.whiteIP.state or 'off'
                local black_state = type(effective.blackIP) == 'table' and effective.blackIP.state or 'off'
                local data = {}
                data[1] = {id = 1, state = white_state, content = get_ip_list_preview(IP_WHITELIST_PATH)}
                data[2] = {id = 2, state = black_state, content = get_ip_list_preview(IP_BLACKLIST_PATH)}

                response.data = data
                response.count = 2
                response.code = 0
                append_scopes(site_id, meta, response)
            end
        end
    elseif uri == "/ip/filter/rule/get" then
        -- ip黑白名单内容
        local args, err = ngx.req.get_uri_args()
        if args then
            local id = tonumber(args['id'])
            if id then
                local content = ''
                if id == 1 then
                    content = read_file_to_string(IP_WHITELIST_PATH) or ''
                elseif id == 2 then
                    content = read_file_to_string(IP_BLACKLIST_PATH) or ''
                end
                response.data = {id = id, content = content}
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/ip/filter/rule/update" then
        -- 修改ip黑白名单内容（仅全局名单）
        local id = nil
        local content = nil
        local args = nil

        local body_raw = get_request_body()

        if body_raw and body_raw ~= "" then
            args = ngx.decode_args(body_raw, 0)
        end

        if args then
            id = tonumber(args['id'])
            content = args['content']

            if (id == 1 or id == 2) and content ~= nil then
                local effective, _, load_err = site_settings.get_effective('0')
                if not effective then
                    response.code = 500
                    response.msg = load_err or '配置加载失败'
                else
                    local target_path = id == 1 and IP_WHITELIST_PATH or IP_BLACKLIST_PATH
                    local new_content = trim(content)
                    local current = read_file_to_string(target_path)
                    if current ~= new_content then
                        write_string_to_file(target_path, new_content)
                        response.changed = true
                        reload = true
                    else
                        response.changed = false
                    end
                end
            else
                response.code = 500
                response.msg = 'param error'
            end
        end
    elseif uri == "/ip/filter/rule/geo/update" then
        -- 修改地域级IP黑名单配置（独立开关 + 国家/地区 + 中国省级行政区）
        ngx.req.read_body()
        local args, err = ngx.req.get_post_args()
        if args then
            local site_id = args['siteId'] ~= nil and tostring(args['siteId']) or ''
            local countries = validate_code_list(parse_json_array(args['countries']), COUNTRY_CODE_PATTERN, MAX_COUNTRY_COUNT)
            local provinces = validate_code_list(parse_json_array(args['provinces']), PROVINCE_CODE_PATTERN, MAX_PROVINCE_COUNT)
            local state = nil
            local state_valid = true
            if args['state'] ~= nil then
                if args['state'] == 'on' or args['state'] == 'off' then
                    state = args['state']
                else
                    state_valid = false
                end
            end

            if not site_settings.is_valid_site_id(site_id) or not countries or not provinces or not state_valid then
                response.code = 500
                response.msg = 'param error'
            elseif site_id ~= '0' and site_settings.is_global_waf_off() then
                response.code = 500
                response.msg = LOCK_MSG
            else
                local effective, meta, effective_err = site_settings.get_effective(site_id)
                if not effective then
                    response.code = 500
                    response.msg = effective_err or '配置加载失败'
                else
                    -- 站点仅保存自己的 geoip 字段，不复制全局 geoip 的其他字段
                    local raw_geoip = (meta.raw and type(meta.raw.geoip) == 'table') and meta.raw.geoip or {}
                    local geoip = site_settings.shallow_copy(raw_geoip)
                    if state == nil then
                        state = resolve_geo_state(effective)
                    end
                    geoip.state = state
                    geoip.disallowCountrys = json_array(countries)
                    geoip.disallowProvinces = json_array(provinces)

                    local ok, changed, write_err = site_settings.save_unit(site_id, 'geoip', geoip, meta)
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
    elseif uri == "/ip/filter/rule/geo/inherit" then
        -- 删除站点 geoip 覆盖，恢复跟随全局设置
        if not is_post_request() then
            response.code = 405
            response.msg = 'Method Not Allowed'
            ngx.status = 405
        else
            ngx.req.read_body()
            local args, err = ngx.req.get_post_args()
            if args then
                local site_id = args['siteId'] ~= nil and tostring(args['siteId']) or ''
                if not site_settings.is_valid_site_id(site_id) or site_id == '0' then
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
                    else
                        local ok, changed, rm_err = site_settings.delete_config_key(site_id, 'geoip')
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
            else
                response.code = 500
                response.msg = err
            end
        end
    elseif uri == "/ip/filter/config/inherit" then
        -- 删除站点 IP 白名单/黑名单开关覆盖，恢复跟随全局
        if not is_post_request() then
            response.code = 405
            response.msg = 'Method Not Allowed'
            ngx.status = 405
        else
            ngx.req.read_body()
            local args, err = ngx.req.get_post_args()
            if args then
                local site_id = args['siteId'] ~= nil and tostring(args['siteId']) or ''
                local module_id = tostring(args['moduleId'] or '')
                if not site_settings.is_valid_site_id(site_id) or site_id == '0'
                    or (module_id ~= 'whiteIP' and module_id ~= 'blackIP') then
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
                    else
                        local ok, changed, rm_err = site_settings.delete_config_key(site_id, module_id)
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
            else
                response.code = 500
                response.msg = err
            end
        end
    elseif uri == "/ip/filter/rule/geo/impact" then
        -- 估算所选地区近 7 天（今天 + 前 6 天）来源请求量，供保存前确认提示
        local args, err = ngx.req.get_uri_args()
        if not args then
            response.code = 500
            response.msg = err
        else
            local site_id = tostring(args['siteId'] or '0')
            local countries = validate_code_list(parse_json_array(args['countries']), COUNTRY_CODE_PATTERN, MAX_COUNTRY_COUNT)
            local provinces = validate_code_list(parse_json_array(args['provinces']), PROVINCE_CODE_PATTERN, MAX_PROVINCE_COUNT)

            if not site_settings.is_valid_site_id(site_id) or not countries or not provinces then
                response.code = 500
                response.msg = 'param error'
            elseif not is_system_option_on('mysql') then
                response.data = { available = false, reason = '未启用 MySQL 流量统计' }
            else
                local rows, query_err = sql.get_geo_impact_stats(site_id, GEO_IMPACT_DAYS)
                if not rows then
                    ngx.log(ngx.ERR, 'failed to get geo impact stats: ', tostring(query_err))
                    response.data = { available = false, reason = '流量统计查询失败' }
                else
                    local country_traffic = {}
                    local province_traffic = {}
                    local total_requests = 0
                    for _, row in ipairs(rows) do
                        local code = row.code
                        local count = tonumber(row.request_times) or 0
                        if type(code) == 'string' and code ~= '' then
                            if row.level == 'country' then
                                country_traffic[code] = (country_traffic[code] or 0) + count
                                total_requests = total_requests + count
                            elseif row.level == 'province' then
                                province_traffic[code] = (province_traffic[code] or 0) + count
                            end
                        end
                    end

                    local selected_countries = {}
                    for _, code in ipairs(countries) do
                        selected_countries[code] = true
                    end
                    local selected_provinces = {}
                    for _, code in ipairs(provinces) do
                        selected_provinces[code] = true
                    end

                    local counted = {}
                    local blocked_requests = 0
                    local function add_once(key, value)
                        if counted[key] then
                            return
                        end
                        counted[key] = true
                        blocked_requests = blocked_requests + value
                    end

                    local hmt_province = { HK = 'CN-HK', MO = 'CN-MO', TW = 'CN-TW' }
                    for code, _ in pairs(selected_countries) do
                        local hmt_key = hmt_province[code]
                        if hmt_key then
                            add_once(hmt_key, province_traffic[hmt_key] or 0)
                        elseif code == 'CN' then
                            local hmt_total = (province_traffic['CN-HK'] or 0)
                                + (province_traffic['CN-MO'] or 0)
                                + (province_traffic['CN-TW'] or 0)
                            local mainland = (country_traffic['CN'] or 0) - hmt_total
                            if mainland < 0 then
                                mainland = 0
                            end
                            add_once('MAINLAND', mainland)
                        else
                            add_once('C:' .. code, country_traffic[code] or 0)
                        end
                    end

                    for code, _ in pairs(selected_provinces) do
                        if code == 'CN-HK' or code == 'CN-MO' or code == 'CN-TW' then
                            add_once(code, province_traffic[code] or 0)
                        elseif not counted['MAINLAND'] then
                            add_once(code, province_traffic[code] or 0)
                        end
                    end

                    response.data = {
                        available = true,
                        days = GEO_IMPACT_DAYS + 1,
                        total_requests = total_requests,
                        blocked_requests = blocked_requests,
                    }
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
