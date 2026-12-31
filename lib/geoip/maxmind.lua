-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- MaxMindDB provider：保持原有 resty.maxminddb 查询与重试语义。

local geo = require "resty.maxminddb"

local _M = {}

local pcall = pcall
local type = type
local INIT_RETRY_INTERVAL = 30
local init_retry_at = 0
local last_error = nil
local db_file

local function current_time()
    if ngx.now then
        return ngx.now()
    end
    return os.time()
end

local function unknown_names()
    return { en = 'unknown', ['zh-CN'] = '未知' }
end

local function unknown_entity()
    return { iso_code = '', names = unknown_names() }
end

local function ensure_names(entity)
    if not entity then
        return unknown_entity()
    end
    local names = entity.names
    if type(names) ~= 'table' then
        names = unknown_names()
        entity.names = names
    end
    if names['zh-CN'] == nil then
        names['zh-CN'] = '未知'
    end
    if names.en == nil then
        names.en = 'unknown'
    end
    return entity
end

function _M.init(file)
    db_file = file
    init_retry_at = 0
    last_error = nil
    if geo.initted() then
        return true
    end
    return _M.ensure_inited()
end

function _M.ensure_inited()
    if geo.initted() then
        return true
    end

    local now = current_time()
    if now < init_retry_at then
        return false
    end

    local ok, err = geo.init(db_file)
    if not ok then
        init_retry_at = now + INIT_RETRY_INTERVAL
        local message = tostring(err)
        -- 同一失败原因只记一次 WARN，避免缺库期间反复刷日志
        if last_error ~= message then
            last_error = message
            ngx.log(ngx.WARN, 'failed to init geoip db, please download or upload it in the admin panel: ', message)
        end
        return false
    end

    init_retry_at = 0
    last_error = nil
    return true
end

-- 静默读取经纬度：供 ip2region 补齐非中国 IP 坐标使用。
-- 参数 file 为配置中的 MaxMind 库路径（启动时仅初始化当前 provider，因此 ip2region 模式下需由调用方传入）。
-- MaxMind 库未配置/缺失/解析失败一律返回 nil，不输出 WARN，由调用方回退 0,0。
function _M.coordinates(ip, file)
    if not geo.initted() then
        local target = db_file or file
        if not target or target == '' then
            return nil
        end
        db_file = db_file or target
        local now = current_time()
        if now < init_retry_at then
            return nil
        end
        local ok = geo.init(target)
        if not ok then
            init_retry_at = now + INIT_RETRY_INTERVAL
            return nil
        end
        init_retry_at = 0
        last_error = nil
    end

    local pass, res = pcall(geo.lookup, ip)
    if not pass or type(res) ~= 'table' then
        return nil
    end
    local location = res.location
    if type(location) ~= 'table' then
        return nil
    end
    local longitude, latitude = location.longitude, location.latitude
    if type(longitude) ~= 'number' or type(latitude) ~= 'number' then
        return nil
    end
    return longitude, latitude
end

-- 返回与 ip2region provider 一致结构的原始结果，或 nil, err
function _M.lookup(ip)
    if not _M.ensure_inited() then
        return nil, 'db not inited'
    end

    local pass, res, err = pcall(geo.lookup, ip)
    if not pass then
        return nil, 'failed to lookup by ip: ' .. tostring(res)
    end
    if not res then
        return nil, err or 'not found'
    end

    local subdivisions = res['subdivisions']
    local location = res['location'] or {}

    return {
        country = ensure_names(res['country']),
        province = ensure_names(subdivisions and subdivisions[1]),
        city = ensure_names(res['city']),
        longitude = location['longitude'] or 0,
        latitude = location['latitude'] or 0,
    }
end

return _M
