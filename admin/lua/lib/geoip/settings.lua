-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- 后台 GeoIP 系统配置存取、nginx 重载、自动更新状态与待重载标记（下载、上传、自动更新共用）。

local cjson = require "cjson"
local config = require "config"
local file = require "file_utils"
local db_file = require "geoip.db_file"

local cjson_encode = cjson.encode
local cjson_decode = cjson.decode
local read_file_to_string = file.read_file_to_string
local write_string_to_file_atomic = file.write_string_to_file_atomic

local type = type
local pcall = pcall
local tostring = tostring

local _M = {}

local SYSTEM_PATH = config.CONF_PATH .. "/system.json"
local GEOIP_STATE_DIR = config.ZHONGKUI_PATH .. "/conf/geoip"
local PENDING_RELOAD_PATH = GEOIP_STATE_DIR .. "/pending_reload"
local AUTO_UPDATE_STATUS_PATH = GEOIP_STATE_DIR .. "/auto_update.json"

function _M.read_system()
    local content = read_file_to_string(SYSTEM_PATH)
    if not content then
        return nil, "读取系统配置失败"
    end
    local ok, system = pcall(cjson_decode, content)
    if not ok or type(system) ~= "table" then
        return nil, "系统配置格式不正确"
    end
    return system
end

function _M.save_system(system)
    return write_string_to_file_atomic(SYSTEM_PATH, cjson_encode(system))
end

function _M.has_pending_reload()
    local handle = io.open(PENDING_RELOAD_PATH, "r")
    if handle then
        handle:close()
        return true
    end
    return false
end

function _M.set_pending_reload(flag)
    if not flag then
        os.remove(PENDING_RELOAD_PATH)
        return true
    end
    local dir_ok = db_file.ensure_dir(GEOIP_STATE_DIR)
    if not dir_ok then
        return false
    end
    local handle = io.open(PENDING_RELOAD_PATH, "w")
    if not handle then
        return false
    end
    handle:write(tostring(os.time()))
    handle:close()
    return true
end

function _M.read_auto_update_status()
    local content = read_file_to_string(AUTO_UPDATE_STATUS_PATH)
    if not content then
        return nil
    end
    local ok, status = pcall(cjson_decode, content)
    if not ok or type(status) ~= "table" then
        return nil
    end
    return status
end

function _M.save_auto_update_status(status)
    local dir_ok, dir_err = db_file.ensure_dir(GEOIP_STATE_DIR)
    if not dir_ok then
        return false, dir_err
    end
    return write_string_to_file_atomic(AUTO_UPDATE_STATUS_PATH, cjson_encode(status))
end

-- 先 reload nginx，成功后再刷新当前 worker 的内存配置；失败时内存配置保持旧值
function _M.reload_all()
    local reloaded, err = config.reload_config_file()
    if not reloaded then
        return false, err
    end
    config.load_config_file()
    return true
end

-- 保存 system.json 并立即生效；nginx 重载失败时回滚文件与内存配置
function _M.apply_system(system)
    local old_content = read_file_to_string(SYSTEM_PATH)
    local saved, save_err = _M.save_system(system)
    if not saved then
        return false, "保存系统配置失败: " .. tostring(save_err)
    end

    local reloaded, reload_err = _M.reload_all()
    if not reloaded then
        if old_content then
            write_string_to_file_atomic(SYSTEM_PATH, old_content)
            config.load_config_file()
        end
        return false, "nginx 重载失败: " .. tostring(reload_err)
    end
    return true
end

return _M
