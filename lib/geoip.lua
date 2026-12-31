-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2023 bukale bukale2022@163.com

-- GeoIP 查询门面：内网判断、provider 选择、港澳台归属修正、地域封禁判定。
-- 对外保持 lookup(ip) 签名与返回结构不变，waf.lua / log_and_traffic.lua 无需感知 provider。

local maxmind = require "geoip.maxmind"
local ip2region = require "geoip.ip2region"
local config = require "config"
local ip_utils = require "ip_utils"

local _M = {}

local next = next
local ipairs = ipairs
local type = type
local pairs = pairs

local get_site_config = config.get_site_config
local get_system_config = config.get_system_config
local is_private_ip = ip_utils.is_private_ip

local DEFAULT_MAXMIND_NAME = 'GeoLite2-City.mmdb'
local DEFAULT_IP2REGION_NAME = 'ip2region_v4.xdb'
local DEFAULT_IP2REGION_V6_NAME = 'ip2region_v6.xdb'
local IS_WINDOWS = package.config:sub(1, 1) == '\\'

local function default_geoip_file(file_name)
    if IS_WINDOWS then
        local base = config.ZHONGKUI_PATH or '.'
        base = base:gsub('\\', '/')
        if base:sub(-1) == '/' then
            base = base:sub(1, -2)
        end
        return base .. '/data/GeoIP/' .. file_name
    end
    return '/usr/local/share/GeoIP/' .. file_name
end

local function non_empty(value)
    if type(value) == 'string' and value ~= '' then
        return value
    end
    return nil
end

-- 解析结果按 system 配置表缓存：load_config_file 会整体替换该表，弱键让旧表可被回收
local resolved_configs = setmetatable({}, { __mode = 'k' })

-- 兼容旧配置：无 provider、只有 file 时按 maxmind 处理
local function resolve_config()
    local system = get_system_config()
    if type(system) == 'table' and resolved_configs[system] then
        return resolved_configs[system]
    end

    local cfg = type(system) == 'table' and type(system.geoip) == 'table' and system.geoip or {}
    local provider = cfg.provider
    if provider ~= 'ip2region' and provider ~= 'maxmind' then
        provider = 'maxmind'
    end

    local mm = type(cfg.maxmind) == 'table' and cfg.maxmind or {}
    local ip2 = type(cfg.ip2region) == 'table' and cfg.ip2region or {}

    local resolved = {
        provider = provider,
        language = cfg.language,
        maxmind_file = non_empty(mm.file) or non_empty(cfg.file) or default_geoip_file(DEFAULT_MAXMIND_NAME),
        ip2region_file = non_empty(ip2.file) or default_geoip_file(DEFAULT_IP2REGION_NAME),
        ip2region_v6_file = non_empty(ip2.v6File) or default_geoip_file(DEFAULT_IP2REGION_V6_NAME),
        ip2region_search = ip2.search or 'vector',
    }
    if type(system) == 'table' then
        resolved_configs[system] = resolved
    end
    return resolved
end

_M.resolve_config = resolve_config

local function active_provider()
    local cfg = resolve_config()
    if cfg.provider == 'ip2region' then
        return ip2region, cfg
    end
    return maxmind, cfg
end

-- 启动时只检测当前 provider 的库文件是否可用，缺失不阻塞启动、不自动下载
function _M.startup_check()
    local provider, cfg = active_provider()
    if provider == ip2region then
        return ip2region.init(cfg.ip2region_file, cfg.ip2region_v6_file, cfg.ip2region_search)
    end
    return maxmind.init(cfg.maxmind_file)
end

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
    return { iso_code = '', names = { en = 'intranet', ['zh-CN'] = '内网' } }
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

local function is_not_found(err)
    return type(err) == 'string' and err:find('not found', 1, true)
end

function _M.lookup(ip)
    if is_private_ip(ip) then
        return new_intranet_result()
    end

    local provider, cfg = active_provider()
    local raw, err = provider.lookup(ip)
    if not raw then
        if err and not is_not_found(err) and err ~= 'db not inited' then
            -- IP 不在数据库中属于正常情况，不按错误刷日志；仅真实查询失败记录 ERR
            ngx.log(ngx.ERR, 'failed to lookup by ip,reason:', tostring(err))
        end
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
    local country = raw.country or new_unknown_entity()
    local province = raw.province or new_unknown_entity()
    local city = raw.city or new_unknown_entity()
    local longitude = raw.longitude
    local latitude = raw.latitude
    if type(longitude) ~= 'number' or type(latitude) ~= 'number' then
        -- ip2region 没有经纬度：尝试用已配置的 MaxMind 库静默补齐，失败或缺失回退 0,0
        local mm_longitude, mm_latitude = maxmind.coordinates(ip, cfg and cfg.maxmind_file)
        if type(longitude) ~= 'number' then
            longitude = mm_longitude or 0
        end
        if type(latitude) ~= 'number' then
            latitude = mm_latitude or 0
        end
    end

    if type(country.names) ~= 'table' then
        country.names = new_unknown_names()
    end
    if type(province.names) ~= 'table' then
        province.names = new_unknown_names()
    end
    if type(city.names) ~= 'table' then
        city.names = new_unknown_names()
    end

    local iso_code = country.iso_code or ''
    if disallow_country_table and disallow_country_table[iso_code] then
        is_allowed = false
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

    return { is_allowed = is_allowed, country = country, province = province, city = city, longitude = longitude, latitude = latitude }
end

return _M
