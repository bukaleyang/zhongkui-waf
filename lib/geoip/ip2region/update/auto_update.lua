-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- ip2region 库定时更新：仅 worker 0 执行，且仅当 provider 为 ip2region 时生效。
-- 按 geoip.autoUpdate 配置检查文件时间，超过间隔天数则下载 v4/v6 库、校验后原子替换并 reload。
-- MaxMind 库由用户通过 geoipupdate 等方式自行更新，不在此处调度。

local config = require "config"
local geoip = require "geoip"
local db_file = require "geoip.db_file"
local downloader = require "geoip.ip2region.update.downloader"
local lock_utils = require "lib.lock_utils"
local constants = require "geoip.constants"
local settings = require "lib.geoip.settings"
local lfs = require "lfs"

local CHECK_INTERVAL = 6 * 3600
local FIRST_CHECK_DELAY = 300
local DEFAULT_INTERVAL_DAYS = 7
local MAX_INTERVAL_DAYS = 365

local _M = {}

local function normalize_days(value)
    local days = tonumber(value) or DEFAULT_INTERVAL_DAYS
    days = math.floor(days)
    if days < 1 then
        return 1
    end
    if days > MAX_INTERVAL_DAYS then
        return MAX_INTERVAL_DAYS
    end
    return days
end

-- 返回 enabled, interval_days, skip_reason
-- 仅 provider == ip2region 且 autoUpdate 开启时返回 enabled=true
local function get_settings()
    local cfg = geoip.resolve_config()
    if cfg.provider ~= "ip2region" then
        return false, DEFAULT_INTERVAL_DAYS, "provider"
    end

    local geoip_cfg = config.get_system_config("geoip") or {}
    local auto = geoip_cfg.autoUpdate
    if auto == "off" or auto == false then
        return false, DEFAULT_INTERVAL_DAYS, "disabled"
    end
    if type(auto) == "table" then
        if auto.state == "off" then
            return false, DEFAULT_INTERVAL_DAYS, "disabled"
        end
        return true, normalize_days(auto.intervalDays), nil
    end
    return true, DEFAULT_INTERVAL_DAYS, nil
end

local function file_mtime(path)
    local attr = lfs.attributes(path)
    if attr and attr.mode == "file" then
        return tonumber(attr.modification)
    end
    return nil
end

local function file_due(path, interval_days)
    local mtime = file_mtime(path)
    if not mtime then
        return true
    end
    return os.time() - mtime >= interval_days * 86400
end

-- 返回 ok, message, state；state 取值：disabled / busy / not due / success / partial / failed
function _M.run_once(force)
    local enabled, interval_days, skip_reason = get_settings()
    if not enabled then
        return true, skip_reason or "disabled", "disabled"
    end

    local cfg = geoip.resolve_config()
    local v4_path = cfg.ip2region_file
    local v6_path = cfg.ip2region_v6_file
    local pending_reload = settings.has_pending_reload()
    local due_v4 = force or file_due(v4_path, interval_days)
    local due_v6 = force or file_due(v6_path, interval_days)
    if not pending_reload and not due_v4 and not due_v6 then
        return true, "not due", "not due"
    end

    local lock, lock_err = lock_utils.acquire(constants.LOCK_KEY, { exptime = constants.LOCK_TTL })
    if not lock then
        if lock_err == "timeout" then
            return true, "busy", "busy"
        end
        return nil, "获取锁失败: " .. tostring(lock_err), "failed"
    end

    local ok = false
    local state = "failed"
    local message
    local called, err = pcall(function()
        local dir_v4 = v4_path:match('^(.*)[/\\][^/\\]+$') or '.'
        local dir_v6 = v6_path:match('^(.*)[/\\][^/\\]+$') or '.'
        local dir_ok, dir_err = db_file.ensure_dir(dir_v4)
        if dir_ok and dir_v6 ~= dir_v4 then
            dir_ok, dir_err = db_file.ensure_dir(dir_v6)
        end
        if not dir_ok then
            message = "创建库目录失败: " .. tostring(dir_err)
            return
        end

        local keepalive = function()
            lock_utils.keepalive(lock, constants.LOCK_TTL)
        end
        local changed = {}
        local failed = {}
        if due_v4 then
            local downloaded, info = downloader.download(v4_path, downloader.SPECS.v4, keepalive)
            if downloaded then
                changed[#changed + 1] = "IPv4"
            else
                failed[#failed + 1] = "IPv4 下载失败: " .. tostring(info)
            end
        end
        if due_v6 then
            local downloaded, info = downloader.download(v6_path, downloader.SPECS.v6, keepalive)
            if downloaded then
                changed[#changed + 1] = "IPv6"
            else
                failed[#failed + 1] = "IPv6 下载失败: " .. tostring(info)
            end
        end

        if #changed == 0 and not pending_reload then
            message = table.concat(failed, "；")
            return
        end

        local reloaded, reload_err = config.reload_config_file()
        if not reloaded then
            settings.set_pending_reload(true)
            message = (#changed > 0 and (table.concat(changed, "、") .. " 库文件已更新，") or "")
                .. "nginx 重载失败: " .. tostring(reload_err)
            return
        end
        settings.set_pending_reload(false)
        if #changed > 0 then
            message = table.concat(changed, "、") .. " 库文件已更新"
        else
            message = "待生效库文件已重新加载"
        end
        if #failed > 0 then
            message = message .. "；" .. table.concat(failed, "；")
            ok = false
            state = "partial"
        else
            ok = true
            state = "success"
        end
    end)
    if not called then
        ok = false
        state = "failed"
        message = "自动更新异常: " .. tostring(err)
    end

    lock_utils.release(lock)
    if ok then
        ngx.log(ngx.INFO, "geoip auto update: ", message)
    else
        ngx.log(ngx.WARN, "geoip auto update failed: ", tostring(message))
    end
    return ok, message, state
end

local function record_status(state, message)
    local saved, save_err = settings.save_auto_update_status({
        lastCheck = os.date("%Y-%m-%d %H:%M:%S"),
        state = state,
        message = message,
    })
    if not saved then
        ngx.log(ngx.WARN, "failed to save geoip auto update status: ", tostring(save_err))
    end
end

local function schedule(delay)
    local ok, err = ngx.timer.at(delay, function(premature)
        if premature then
            return
        end
        local enabled = get_settings()
        if not enabled then
            return
        end
        local called, result_ok, message, state = pcall(_M.run_once)
        if not called then
            ngx.log(ngx.WARN, "geoip auto update error: ", tostring(result_ok))
            result_ok, message, state = false, "自动更新异常: " .. tostring(result_ok), "failed"
        end
        schedule(CHECK_INTERVAL)
        record_status(state or (result_ok and "success" or "failed"), message)
    end)
    if not ok then
        ngx.log(ngx.ERR, "failed to schedule geoip auto update timer: ", err)
    end
end

function _M.start()
    if ngx.worker.id() ~= 0 then
        return
    end
    local enabled, _, skip_reason = get_settings()
    if not enabled then
        ngx.log(ngx.INFO, "geoip auto update disabled: ", tostring(skip_reason))
        return
    end
    schedule(FIRST_CHECK_DELAY)
end

return _M
