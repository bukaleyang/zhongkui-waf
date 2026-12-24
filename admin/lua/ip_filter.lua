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

local get_site_config = config.get_site_config
local get_site_config_file = config.get_site_config_file
local update_site_config_file = config.update_site_config_file
local is_global_waf_off = config.is_global_waf_off
local is_system_option_on = config.is_system_option_on

local cjson_decode = cjson.decode
local cjson_encode = cjson.encode

local get_request_body = request.get_request_body

local _M = {}

local IP_WHITELIST_PATH = config.CONF_PATH .. '/global_rules/ipWhiteList'
local IP_BLACKLIST_PATH = config.CONF_PATH .. '/global_rules/ipBlackList'

local COUNTRY_CODE_PATTERN = '^[A-Z][A-Z]$'
local PROVINCE_CODE_PATTERN = '^CN%-[A-Z][A-Z]$'
local MAX_COUNTRY_COUNT = 300
local MAX_PROVINCE_COUNT = 64
local GEO_IMPACT_DAYS = 6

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

local function load_json_table(path)
    local content = read_file_to_string(path)
    if not content or content == '' then
        return nil, '配置文件为空或无法读取：' .. path
    end
    local ok, value = pcall(cjson_decode, content)
    if not ok or type(value) ~= 'table' then
        return nil, '配置文件解析失败：' .. path
    end
    return value, nil
end

local function is_valid_site_id(site_id)
    return type(site_id) == 'string' and site_id:match('^%d+$') ~= nil
end

local function site_config_path(site_id)
    if site_id == '0' then
        return config.CONF_PATH .. '/global.json'
    end
    return config.CONF_PATH .. '/sites/' .. site_id .. '/config.json'
end

local function is_regular_file(path)
    local ok, attr = pcall(lfs.attributes, path)
    return ok and type(attr) == 'table' and attr.mode == 'file'
end

-- 读取要写入的配置文件：
-- 站点没有独立配置时返回空表（只写必要字段，其余继续继承全局），
-- 已有配置则在其基础上修改；文件损坏时拒绝写入，避免覆盖用户数据。
local function load_config_for_write(site_id)
    local target_path = site_config_path(site_id)
    if site_id == '0' or is_regular_file(target_path) then
        local cfg, err = load_json_table(target_path)
        if not cfg then
            return nil, err
        end
        return cfg
    end
    return {}
end

-- 读取站点生效配置（站点未配置的顶层字段回退全局），同时返回是否继承全局 geoip
-- 返回 effective, inherited, err：global/站点配置文件存在但损坏时明确报错，不静默按空配置处理
local function get_effective_site_config(site_id)
    local global_path = site_config_path('0')
    local global_cfg = {}
    if is_regular_file(global_path) then
        local global_err = nil
        global_cfg, global_err = load_json_table(global_path)
        if not global_cfg then
            return nil, false, global_err
        end
    end

    if site_id == '0' then
        return global_cfg, false, nil
    end

    local raw = nil
    local site_path = site_config_path(site_id)
    if is_regular_file(site_path) then
        local site_err = nil
        raw, site_err = load_json_table(site_path)
        if not raw then
            return nil, false, site_err
        end
    end
    local inherited = raw == nil or type(raw.geoip) ~= 'table'

    local effective = {}
    for k, v in pairs(global_cfg) do
        effective[k] = v
    end
    if raw then
        for k, v in pairs(raw) do
            effective[k] = v
        end
    end

    return effective, inherited, nil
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
            local site_id = tostring(args['siteId'] or '0')
            if not is_valid_site_id(site_id) then
                response.code = 500
                response.msg = 'param error'
            else
                local effective, inherited, load_err = get_effective_site_config(site_id)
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
                        inherited = inherited,
                    }
                    -- 兼容旧字段
                    data.disallowCountrys = data.geoip.disallowCountrys

                    response.data = cjson_encode(data)
                    response.globalWafOff = is_global_waf_off()
                    response.geoipDb = get_geoip_db_status()
                end
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/ip/filter/config/state/update" then
        -- 修改IP黑白名单启用状态
        ngx.req.read_body()
        local args, err = ngx.req.get_post_args()

        if args then
            local site_id = args['siteId'] ~= nil and tostring(args['siteId']) or ''
            local state = args.state

            if not is_valid_site_id(site_id) or (state ~= 'on' and state ~= 'off')
                or (not args.whiteIP and not args.blackIP) then
                response.code = 500
                response.msg = 'param error'
            elseif site_id ~= '0' and is_global_waf_off() then
                response.code = 500
                response.msg = '全局 WAF 已关闭，请先在「全局设置」中开启 WAF'
            else
                local config_table, load_err = load_config_for_write(site_id)
                if not config_table then
                    response.code = 500
                    response.msg = load_err
                else
                    if args.whiteIP then
                        config_table.whiteIP = type(config_table.whiteIP) == 'table' and config_table.whiteIP or {}
                        config_table.whiteIP.state = state
                    end

                    if args.blackIP then
                        config_table.blackIP = type(config_table.blackIP) == 'table' and config_table.blackIP or {}
                        config_table.blackIP.state = state
                    end

                    local ok, write_err = update_site_config_file(site_id, cjson_encode(config_table))
                    if not ok then
                        response.code = 500
                        response.msg = '保存失败：' .. tostring(write_err or 'unknown error')
                    else
                        response.code = 200
                        response.msg = ''
                        reload = true
                    end
                end
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/ip/filter/rule/list" then
        -- ip黑白名单列表
        local data = {}

        data[1] = {id = 1, state = get_site_config("whiteIP").state, content = get_ip_list_preview(IP_WHITELIST_PATH)}
        data[2] = {id = 2, state = get_site_config("blackIP").state, content = get_ip_list_preview(IP_BLACKLIST_PATH)}

        response.data = data
        response.count = 2
        response.code = 0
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
        -- 修改ip黑白名单内容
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
                if id == 1 then
                    write_string_to_file(IP_WHITELIST_PATH, trim(content))
                else
                    write_string_to_file(IP_BLACKLIST_PATH, trim(content))
                end
                reload = true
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

            if not is_valid_site_id(site_id) or not countries or not provinces or not state_valid then
                response.code = 500
                response.msg = 'param error'
            elseif site_id ~= '0' and is_global_waf_off() then
                response.code = 500
                response.msg = '全局 WAF 已关闭，请先在「全局设置」中开启 WAF'
            else
                local effective, _, effective_err = get_effective_site_config(site_id)
                local target_cfg, load_err = load_config_for_write(site_id)

                if not effective then
                    response.code = 500
                    response.msg = effective_err or '配置加载失败'
                elseif not target_cfg then
                    response.code = 500
                    response.msg = load_err
                else
                    local geoip = type(target_cfg.geoip) == 'table' and target_cfg.geoip or {}
                    if state == nil then
                        state = resolve_geo_state(effective)
                    end
                    geoip.state = state
                    geoip.disallowCountrys = json_array(countries)
                    geoip.disallowProvinces = json_array(provinces)
                    target_cfg.geoip = geoip

                    local ok, write_err = update_site_config_file(site_id, cjson_encode(target_cfg))
                    if not ok then
                        response.code = 500
                        response.msg = '保存失败：' .. tostring(write_err or 'unknown error')
                    else
                        response.code = 200
                        response.msg = ''
                        reload = true
                    end
                end
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/ip/filter/rule/geo/inherit" then
        -- 删除站点 geoip 覆盖，恢复跟随全局设置
        ngx.req.read_body()
        local args, err = ngx.req.get_post_args()
        if args then
            local site_id = args['siteId'] ~= nil and tostring(args['siteId']) or ''
            if not is_valid_site_id(site_id) or site_id == '0' then
                response.code = 500
                response.msg = 'param error'
            elseif is_global_waf_off() then
                response.code = 500
                response.msg = '全局 WAF 已关闭，请先在「全局设置」中开启 WAF'
            else
                local target_path = site_config_path(site_id)
                local has_file = is_regular_file(target_path)
                local target_cfg = nil
                local load_err = nil

                if has_file then
                    local err_msg = nil
                    target_cfg, err_msg = load_json_table(target_path)
                    if not target_cfg then
                        load_err = err_msg
                    end
                end

                if load_err then
                    response.code = 500
                    response.msg = load_err
                elseif has_file and target_cfg.geoip ~= nil then
                    target_cfg.geoip = nil
                    local ok, write_err
                    if next(target_cfg) == nil then
                        -- 没有其他站点覆盖项时删除空配置文件，保持干净的继承状态
                        ok, write_err = os.remove(target_path)
                    else
                        ok, write_err = update_site_config_file(site_id, cjson_encode(target_cfg))
                    end
                    if not ok then
                        response.code = 500
                        response.msg = '恢复失败：' .. tostring(write_err or 'unknown error')
                    else
                        response.code = 200
                        response.msg = ''
                        reload = true
                    end
                else
                    response.code = 200
                    response.msg = ''
                    reload = true
                end
            end
        else
            response.code = 500
            response.msg = err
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

            if not is_valid_site_id(site_id) or not countries or not provinces then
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
