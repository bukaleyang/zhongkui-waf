-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- 后台 GeoIP 库文件状态与下载状态读取。

local cjson = require "cjson"
local config = require "config"
local file = require "file_utils"
local lfs = require "lfs"
local xdb = require "geoip.ip2region.xdb_searcher"
local validator = require "geoip.validator"
local db_file = require "geoip.db_file"
local lock_utils = require "lib.lock_utils"
local constants = require "geoip.constants"

local cjson_decode = cjson.decode
local cjson_encode = cjson.encode
local read_file_to_string = file.read_file_to_string
local write_string_to_file_atomic = file.write_string_to_file_atomic

local type = type
local tonumber = tonumber
local pcall = pcall
local ts_lower = string.lower

local _M = {}

local STATE_DIR = config.ZHONGKUI_PATH .. "/conf/geoip"
local DOWNLOAD_STATUS_PATH = STATE_DIR .. "/download.json"

-- 只读 xdb 文件头，状态查询不需要加载 512KB 向量索引
local function xdb_info(path)
    local header, err = xdb.load_header(path)
    if not header then
        return nil, err
    end
    local version, ver_err = xdb.version_from_header(header)
    local ip_version = "unknown"
    if version == xdb.IPv4 then
        ip_version = "IPv4"
    elseif version == xdb.IPv6 then
        ip_version = "IPv6"
    end
    return {
        structure = header.version,
        ip_version = ip_version,
        created_at = header.created_at,
        error = ver_err,
    }
end

function _M.file_status(path)
    local status = {
        path = path,
        exists = false,
        size = 0,
        mtime = 0,
        mtime_text = "",
    }
    local ok, attr = pcall(lfs.attributes, path)
    if not ok or type(attr) ~= "table" or attr.mode ~= "file" then
        return status
    end
    status.exists = true
    status.size = tonumber(attr.size) or 0
    local mtime = tonumber(attr.modification)
    if mtime then
        status.mtime = mtime
        status.mtime_text = os.date("%Y-%m-%d %H:%M:%S", mtime)
    end
    local lower_path = ts_lower(path)
    if lower_path:sub(-4) == ".xdb" then
        local info, err = xdb_info(path)
        if info then
            status.xdb = info
            if info.error then
                status.error = info.error
            end
        else
            status.error = err
        end
    elseif lower_path:sub(-5) == ".mmdb" then
        local valid, err = validator.validate_mmdb_file(path)
        if not valid then
            status.error = err
        end
    end
    return status
end

local function download_running()
    return lock_utils.is_locked(constants.LOCK_KEY)
end

function _M.ensure_state_dir()
    return db_file.ensure_dir(STATE_DIR)
end

function _M.write_download_status(status)
    return write_string_to_file_atomic(DOWNLOAD_STATUS_PATH, cjson_encode(status))
end

function _M.get_download_status()
    local running = download_running()
    local status = { running = running, result = nil }
    local content = read_file_to_string(DOWNLOAD_STATUS_PATH)
    if content then
        local ok, result = pcall(cjson_decode, content)
        if ok and type(result) == "table" then
            result.running = running
            status.result = result
        end
    end
    return status
end

return _M
