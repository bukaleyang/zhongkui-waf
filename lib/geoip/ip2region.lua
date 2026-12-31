-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- ip2region provider：xdb 查询结果归一化为与 MaxMind 一致的地理实体结构。
-- 经纬度不在此处补 0：国内取城市/省份中心点，查不到或非中国时返回 nil，
-- 由门面层尝试用 MaxMind 补齐，失败再回退 0,0。

local xdb = require "geoip.ip2region.xdb_searcher"
local regions = require "geoip.regions"
local centroids = require "geoip.centroids"

local _M = {}

local pcall = pcall
local type = type
local INIT_RETRY_INTERVAL = 30
local slots = {
    v4 = { file = nil, mode = 'vector', searcher = nil, retry_at = 0, last_error = nil },
    v6 = { file = nil, mode = 'vector', searcher = nil, retry_at = 0, last_error = nil },
}

local function current_time()
    if ngx.now then
        return ngx.now()
    end
    return os.time()
end

local function unknown_entity()
    return { iso_code = '', names = { ['zh-CN'] = '未知', en = 'unknown' } }
end

local function plain_entity(text)
    local value = (text and text ~= '0') and text or ''
    if value == '' then
        return unknown_entity()
    end
    return { iso_code = '', names = { ['zh-CN'] = value, en = value } }
end

local function close_slot(slot)
    if slot.searcher then
        pcall(slot.searcher.close, slot.searcher)
        slot.searcher = nil
    end
end

local function record_failure(slot, label, message)
    slot.retry_at = current_time() + INIT_RETRY_INTERVAL
    -- 同一个失败原因只记一次 WARN，避免缺库期间每 30 秒重复刷日志
    if slot.last_error ~= message then
        slot.last_error = message
        ngx.log(ngx.WARN, 'failed to init ', label, ' db, please download or upload it in the admin panel: ', message)
    end
end

local function ensure_slot(slot, is_ipv6)
    if slot.searcher then
        return true
    end

    local now = current_time()
    if now < slot.retry_at then
        return false
    end

    local label = is_ipv6 and 'ip2region IPv6' or 'ip2region IPv4'
    if not xdb.available then
        record_failure(slot, label, 'xdb_searcher 扩展不可用（请执行 scripts/build-ip2region-luac.sh）: '
            .. tostring(xdb.load_error))
        return false
    end

    local file = slot.file
    local expected = is_ipv6 and xdb.IPv6 or xdb.IPv4
    local ok, result = pcall(function()
        local verify_err = xdb.verify(file)
        if verify_err then
            error(verify_err, 0)
        end
        local header, header_err = xdb.load_header(file)
        if not header then
            error(header_err or '读取 xdb 文件头失败', 0)
        end
        local version, ver_err = xdb.version_from_header(header)
        if not version then
            error(ver_err or '无法识别 xdb 版本', 0)
        end
        if version ~= expected then
            error(is_ipv6 and '文件不是 IPv6 xdb' or '文件不是 IPv4 xdb', 0)
        end

        if slot.mode == 'content' then
            local content, content_err = xdb.load_content(file)
            if not content then
                error(content_err or '读取 xdb 内容失败', 0)
            end
            local searcher, new_err = xdb.new({ version = version, content = content })
            if not searcher then
                error(new_err or 'searcher not created', 0)
            end
            return searcher
        end

        local vector_index, index_err = xdb.load_vector_index(file)
        if not vector_index then
            error(index_err or '读取 xdb 向量索引失败', 0)
        end
        local searcher, new_err = xdb.new({ version = version, file = file, vector_index = vector_index })
        if not searcher then
            error(new_err or 'searcher not created', 0)
        end
        return searcher
    end)

    if not ok then
        record_failure(slot, label, tostring(result))
        return false
    end
    if not result then
        record_failure(slot, label, 'searcher not created')
        return false
    end

    slot.searcher = result
    slot.retry_at = 0
    slot.last_error = nil
    return true
end

function _M.init(file, v6_file, mode)
    close_slot(slots.v4)
    close_slot(slots.v6)
    slots.v4.file = file
    slots.v6.file = v6_file
    slots.v4.mode = mode or 'vector'
    slots.v6.mode = mode or 'vector'
    slots.v4.retry_at = 0
    slots.v6.retry_at = 0
    slots.v4.last_error = nil
    slots.v6.last_error = nil
    local v4_ok = ensure_slot(slots.v4, false)
    local v6_ok = ensure_slot(slots.v6, true)
    return v4_ok or v6_ok
end

-- 返回与 maxmind provider 一致结构的原始结果，或 nil, err
function _M.lookup(ip)
    local ipv6 = type(ip) == 'string' and ip:find(':', 1, true) ~= nil
    local slot = ipv6 and slots.v6 or slots.v4
    if not ensure_slot(slot, ipv6) then
        return nil, 'db not inited'
    end

    local region, err = slot.searcher:search_by_string(ip)
    if err then
        if err:find('ip version mismatch', 1, true) then
            return nil, 'not found'
        end
        return nil, err
    end
    if not region or region == '' then
        return nil, 'not found'
    end

    local country_text, province_text, city_text, _, iso_text =
        region:match('([^|]*)|([^|]*)|([^|]*)|([^|]*)|([^|]*)')
    local iso_code = regions.country_iso(country_text, iso_text)

    local country, province, city, longitude, latitude
    if iso_code and regions.is_cn_iso(iso_code) then
        local province_entry = regions.province_entry(province_text)
        local province_cn = province_entry and province_entry.names['zh-CN']
            or ((province_text and province_text ~= '0') and province_text or '')
        local province_iso = province_entry and province_entry.iso_code or ''
        local city_cn = (city_text and city_text ~= '0') and city_text or ''
        local lon, lat = centroids.lookup(province_cn, city_cn)
        if lon and lat and not (lon == 0 and lat == 0) then
            longitude, latitude = lon, lat
        end

        if province_iso == 'HK' or province_iso == 'MO' or province_iso == 'TW' then
            -- ip2region 把港澳台记为 中国|香港特别行政区|...|CN，这里调整为与 MaxMind 一致的
            -- country=HK/MO/TW 形态，由 lib/geoip.lua 统一归并为中国省份
            local names = province_entry.names
            country = {
                iso_code = province_iso,
                names = { ['zh-CN'] = names['zh-CN'], en = names.en },
            }
            province = unknown_entity()
            city = unknown_entity()
        else
            local names = regions.country_names(iso_code, country_text)
            country = {
                iso_code = iso_code,
                names = names or { ['zh-CN'] = country_text or '', en = country_text or '' },
            }
            province = province_entry or plain_entity(province_text)
            city = plain_entity(city_text)
        end
    else
        local names = regions.country_names(iso_code, country_text)
        if names then
            country = { iso_code = iso_code or '', names = names }
        elseif iso_code and iso_code ~= '' then
            -- 未知国家保留 ISO 代码，避免被归一化成空串
            country = { iso_code = iso_code, names = { ['zh-CN'] = iso_code, en = iso_code } }
        else
            country = unknown_entity()
        end
        province = plain_entity(province_text)
        city = plain_entity(city_text)
    end

    return {
        country = country,
        province = province,
        city = city,
        longitude = longitude,
        latitude = latitude,
    }
end

return _M
