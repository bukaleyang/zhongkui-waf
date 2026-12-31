-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- GeoIP 库文件校验：下载、上传后统一校验文件可用性。

local xdb = require "geoip.ip2region.xdb_searcher"

local MMDB_MARKER = '\171\205\239MaxMind.com'

local _M = {}

local function mmdb_marker_missing(tail)
    return type(tail) ~= 'string' or not tail:find(MMDB_MARKER, 1, true)
end

function _M.validate_mmdb_file(path)
    local handle, open_err = io.open(path, 'rb')
    if not handle then
        return false, '无法打开文件: ' .. tostring(open_err)
    end
    local size = handle:seek('end') or 0
    handle:seek('set', size > 131072 and (size - 131072) or 0)
    local tail = handle:read('*a')
    handle:close()
    if mmdb_marker_missing(tail) then
        return false, 'mmdb 元数据标记缺失，不是有效的 MaxMind 数据库'
    end
    return true
end

-- 成功返回 true, version(xdb.IPv4 / xdb.IPv6)；失败返回 false, 原因
function _M.validate_ip2region_file(path)
    if not xdb.available then
        return false, 'xdb_searcher 扩展不可用: ' .. tostring(xdb.load_error)
    end
    local verify_err = xdb.verify(path)
    if verify_err then
        return false, 'xdb 校验失败: ' .. tostring(verify_err)
    end
    local header, header_err = xdb.load_header(path)
    if not header then
        return false, 'xdb 文件头读取失败: ' .. tostring(header_err)
    end
    local version, ver_err = xdb.version_from_header(header)
    if not version then
        return false, 'xdb 版本识别失败: ' .. tostring(ver_err)
    end
    local vector_index, index_err = xdb.load_vector_index(path)
    if not vector_index then
        return false, 'xdb 向量索引读取失败: ' .. tostring(index_err)
    end
    local searcher, new_err = xdb.new({ version = version, file = path, vector_index = vector_index })
    if not searcher then
        return false, 'xdb 查询器初始化失败: ' .. tostring(new_err)
    end
    local sample = version == xdb.IPv4 and '114.114.114.114' or '2400:3200::1'
    local result, lookup_err = searcher:search_by_string(sample)
    searcher:close()
    if not result or result == '' then
        return false, 'xdb 样本查询失败: ' .. tostring(lookup_err)
    end
    return true, version
end

function _M.validate_db_file(provider, path)
    if provider == 'ip2region' then
        return _M.validate_ip2region_file(path)
    end
    return _M.validate_mmdb_file(path)
end

return _M
