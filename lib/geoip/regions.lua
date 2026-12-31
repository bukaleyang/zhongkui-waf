-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- 地域名称归一化：复用后台已有的国家/省份字典，避免另维护一份静态映射表。
-- 国家字典按首字母分组，省份字典为数组；首次使用时加载并缓存到 worker 内存。

local cjson = require "cjson"
local config = require "config"
local file_utils = require "file_utils"

local _M = {}

local countries_by_iso = {}
local countries_by_en = {}
local provinces_by_cn = {}
local countries_loaded = false
local provinces_loaded = false

local CN_COUNTRY_NAMES = {
    ['中国'] = 'CN',
    ['中华人民共和国'] = 'CN',
    ['香港'] = 'HK',
    ['香港特别行政区'] = 'HK',
    ['澳门'] = 'MO',
    ['澳门特别行政区'] = 'MO',
    ['台湾'] = 'TW',
    ['台湾省'] = 'TW',
}

-- ip2region 国内省份采用全称（如"浙江省"、"广西壮族自治区"），
-- 后台字典与 echarts 地图采用短称（如"浙江"、"广西"），去掉行政后缀后匹配。
local PROVINCE_SUFFIXES = {
    '特别行政区', '壮族自治区', '回族自治区', '维吾尔自治区',
    '自治区', '省', '市',
}

local function normalize_province_name(name)
    if type(name) ~= 'string' then
        return ''
    end
    for _, suffix in ipairs(PROVINCE_SUFFIXES) do
        local len = #suffix
        if #name > len and name:sub(-len) == suffix then
            return name:sub(1, -len - 1)
        end
    end
    return name
end

-- 字典文件读取成功后才置位，避免首次读取失败（如安装未完成）后本 worker 永久无字典
local function load_dicts()
    local base = config.ZHONGKUI_PATH .. '/admin/admin/data/'

    if not countries_loaded then
        local countries_json = file_utils.read_file_to_string(base .. 'countries.json')
        if countries_json then
            local ok, groups = pcall(cjson.decode, countries_json)
            if ok and type(groups) == 'table' then
                countries_loaded = true
                for _, list in pairs(groups) do
                    if type(list) == 'table' then
                        for _, item in ipairs(list) do
                            local iso = item.iso_code
                            if type(iso) == 'string' and iso ~= '' then
                                local names = { ['zh-CN'] = item.name_cn, en = item.name_en }
                                countries_by_iso[iso] = names
                                if item.name_en and item.name_en ~= '' then
                                    countries_by_en[item.name_en:lower()] = names
                                end
                            end
                        end
                    end
                end
            end
        end
    end

    if not provinces_loaded then
        local provinces_json = file_utils.read_file_to_string(base .. 'china_provinces.json')
        if provinces_json then
            local ok, list = pcall(cjson.decode, provinces_json)
            if ok and type(list) == 'table' then
                provinces_loaded = true
                for _, item in ipairs(list) do
                    local cn = item.name_cn
                    if cn then
                        -- 省份代码取短码（ZJ/HK），与 MaxMind subdivisions.iso_code 及日志/统计口径一致
                        local code = item.province_code
                        if type(code) ~= 'string' or code == '' then
                            code = type(item.code) == 'string' and item.code:match('^CN%-(.+)$') or ''
                        end
                        local entry = {
                            iso_code = code,
                            names = { ['zh-CN'] = cn, en = item.name_en },
                        }
                        provinces_by_cn[cn] = entry
                        provinces_by_cn[normalize_province_name(cn)] = entry
                    end
                end
            end
        end
    end
end

function _M.country_names(iso_code, fallback_en)
    load_dicts()
    if type(iso_code) == 'string' then
        local names = countries_by_iso[iso_code:upper()]
        if names then
            return { ['zh-CN'] = names['zh-CN'], en = names.en }
        end
    end
    if fallback_en and fallback_en ~= '' and fallback_en ~= '0' then
        local names = countries_by_en[fallback_en:lower()]
        if names then
            return { ['zh-CN'] = names['zh-CN'], en = names.en }
        end
        return { ['zh-CN'] = fallback_en, en = fallback_en }
    end
    return nil
end

function _M.country_iso(country_text, iso_code)
    if type(iso_code) == 'string' and iso_code ~= '' and iso_code ~= '0' then
        return iso_code:upper()
    end
    if type(country_text) == 'string' then
        return CN_COUNTRY_NAMES[country_text]
    end
    return nil
end

function _M.province_entry(name)
    load_dicts()
    if type(name) ~= 'string' or name == '' or name == '0' then
        return nil
    end
    return provinces_by_cn[name] or provinces_by_cn[normalize_province_name(name)]
end

function _M.is_cn_iso(iso_code)
    return iso_code == 'CN' or iso_code == 'HK' or iso_code == 'MO' or iso_code == 'TW'
end

_M.normalize_province_name = normalize_province_name

return _M
