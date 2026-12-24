-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2023 bukale bukale2022@163.com

local geo = require "resty.maxminddb"
local config = require "config"
local ip_utils = require "ip_utils"

local _M = {}

local pcall = pcall
local next = next
local ipairs = ipairs
local type = type
local pairs = pairs

local get_site_config = config.get_site_config
local get_system_config = config.get_system_config
local is_private_ip = ip_utils.is_private_ip

local db_file = get_system_config().geoip.file

-- 每次创建独立的未知实体，避免港澳台归属修正时改写共享表影响后续查询
local function new_unknown_names()
    return {en = 'unknown', ['zh-CN'] = '未知'}
end

local function new_unknown_entity()
    return {['iso_code'] = '', names = new_unknown_names()}
end

local function clone_names(names)
    local result = {}
    if type(names) == 'table' then
        for k, v in pairs(names) do
            result[k] = v
        end
    end
    if result['zh-CN'] == nil then
        result['zh-CN'] = '未知'
    end
    if result['en'] == nil then
        result['en'] = 'unknown'
    end
    return result
end

-- 每次返回独立表，避免调用方修改结果（如日志/展示）污染后续请求
local function new_default_result()
    return {
        is_allowed = true,
        country = new_unknown_entity(),
        province = new_unknown_entity(),
        city = new_unknown_entity(),
        longitude = 0,
        latitude = 0
    }
end

local function new_intranet_entity()
    return {names = {['iso_code'] = '', en = 'intranet', ['zh-CN'] = '内网'}}
end

local function new_intranet_result()
    return {
        is_allowed = true,
        longitude = 0,
        latitude = 0,
        country = new_intranet_entity(),
        province = new_intranet_entity(),
        city = new_intranet_entity()
    }
end

-- 数据库加载失败后的重试间隔（秒）：避免数据库缺失时每个请求都重复打开文件并刷错误日志
local INIT_RETRY_INTERVAL = 30
local init_retry_at = 0

local function current_time()
    if ngx.now then
        return ngx.now()
    end
    return os.time()
end

local function ensure_geo_inited()
    if geo.initted() then
        return true
    end

    local now = current_time()
    if now < init_retry_at then
        return false
    end

    local ok, init_err = geo.init(db_file)
    if not ok then
        init_retry_at = now + INIT_RETRY_INTERVAL
        ngx.log(ngx.ERR, 'failed to init geoip db: ', tostring(init_err))
        return false
    end

    init_retry_at = 0
    return true
end

-- 按配置表缓存已编译的编码集合：配置表在 worker reload 时整体替换，弱键让旧配置可被回收
local compiled_code_sets = setmetatable({}, { __mode = 'k' })

local function compile_code_set(list)
    if type(list) ~= 'table' then
        return nil
    end

    local cached = compiled_code_sets[list]
    if cached ~= nil then
        return cached or nil
    end

    local set = {}
    for _, code in ipairs(list) do
        if type(code) == 'string' and code ~= '' and not set[code] then
            set[code] = 1
        end
    end

    if not next(set) then
        compiled_code_sets[list] = false
        return nil
    end

    compiled_code_sets[list] = set
    return set
end

function _M.lookup(ip)
    if is_private_ip(ip) then
        return new_intranet_result()
    end

    if not ensure_geo_inited() then
        return new_default_result()
    end

    local geoip_cfg = get_site_config("geoip") or {}

    -- 显式 geoip.state 独立于 IP 黑名单开关；旧配置缺少 state 时沿用 blackIP 开关
    local geo_enabled
    if geoip_cfg.state == 'on' then
        geo_enabled = true
    elseif geoip_cfg.state == 'off' then
        geo_enabled = false
    else
        local blackip_cfg = get_site_config("blackIP")
        geo_enabled = type(blackip_cfg) == 'table' and blackip_cfg.state == 'on'
    end

    local disallow_country_table = nil
    local disallow_province_table = nil
    if geo_enabled then
        disallow_country_table = compile_code_set(geoip_cfg['disallowCountrys'])
        -- 省级配置使用 "CN-ZJ"、"CN-HK" 等键，港澳台在下方归属修正后再匹配
        disallow_province_table = compile_code_set(geoip_cfg['disallowProvinces'])
    end

    local is_allowed = true
    local country = nil
    local province = nil
    local city = nil
    local longitude = nil
    local latitude = nil

    --support ipv6 e.g. 2001:4860:0:1001::3004:ef68
    local pass, res, err = pcall(geo.lookup, ip)
    if not pass then
        ngx.log(ngx.ERR, 'failed to lookup by ip,reason:', tostring(res))
        return new_default_result()
    elseif not res then
        -- IP 不在数据库中属于正常情况，不按错误刷日志；仅真实查询失败记录 ERR
        if type(err) ~= 'string' or not err:find('not found', 1, true) then
            ngx.log(ngx.ERR, 'failed to lookup by ip,reason:', tostring(err))
        end
        return new_default_result()
    else
        country = res['country']
        if country then
            local names = country['names']
            if not names then
                country['names'] = new_unknown_names()
            end
        else
            country = new_unknown_entity()
        end

        local subdivisions = res['subdivisions']
        if subdivisions then
            province = subdivisions[1]
        end

        if province then
            local names = province['names']
            if not names then
                province['names'] = new_unknown_names()
            end
        else
            province = new_unknown_entity()
        end

        city = res['city']
        if city then
            local names = city['names']
            if not names then
                city['names'] = new_unknown_names()
            end
        else
            city = new_unknown_entity()
        end

        local location = res['location']
        if location then
            longitude = location['longitude']
            latitude = location['latitude']
        end

        local iso_code = country.iso_code

        if disallow_country_table then
            if disallow_country_table[iso_code] then
                is_allowed = false
            end
        end

        if iso_code == 'TW' or iso_code == 'HK' or iso_code == 'MO' then
            local name_cn = country.names['zh-CN']
            local name_en = country.names['en']

            -- 复制 names 后再改写，避免影响 MaxMind 返回的共享/复用表
            province.names = clone_names(province.names)
            province.iso_code = iso_code
            province.names['zh-CN'] = name_cn
            province.names['en'] = name_en

            if iso_code ~= 'TW' then
                city.names = clone_names(city.names)
                city.iso_code = ''
                city.names['zh-CN'] = name_cn
                city.names['en'] = name_en
            end
            country.names = clone_names(country.names)
            country.iso_code = 'CN'
            country.names['zh-CN'] = '中国'
            country.names['en'] = 'China'
        end

        -- 省级封禁在港澳台归属修正后匹配：中国内地为 CN-ZJ 等，港澳台为 CN-HK / CN-MO / CN-TW
        if disallow_province_table and is_allowed and country.iso_code == 'CN' then
            local region_code = 'CN-' .. (province.iso_code or '')
            if disallow_province_table[region_code] then
                is_allowed = false
            end
        end
    end

    return { is_allowed = is_allowed, country = country, province = province, city = city, longitude = longitude or 0, latitude = latitude or 0 }
end

return _M
