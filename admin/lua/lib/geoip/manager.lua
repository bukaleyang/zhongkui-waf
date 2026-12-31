-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- 后台 GeoIP 管理接口：状态查询、配置切换、触发下载、测试查询。

local request = require "request"
local geoip = require "geoip"
local ipmatcher = require "resty.ipmatcher"
local xdb = require "geoip.ip2region.xdb_searcher"
local downloader = require "geoip.ip2region.update.downloader"
local db_file = require "geoip.db_file"
local validator = require "geoip.validator"
local lock_utils = require "lib.lock_utils"
local constants = require "geoip.constants"
local status = require "lib.geoip.status"
local settings = require "lib.geoip.settings"

local type = type
local tostring = tostring
local tonumber = tonumber
local pcall = pcall
local math_floor = math.floor
local math_min = math.min
local math_max = math.max

local _M = {}

local DEFAULT_INTERVAL_DAYS = 7
local MIN_INTERVAL_DAYS = 1
local MAX_INTERVAL_DAYS = 365

local function normalize_interval_days(value)
    local days = tonumber(value) or DEFAULT_INTERVAL_DAYS
    days = math_floor(days)
    return math_max(MIN_INTERVAL_DAYS, math_min(MAX_INTERVAL_DAYS, days))
end

local function resolve_auto_update(geoip_cfg)
    local auto = type(geoip_cfg) == "table" and geoip_cfg.autoUpdate or nil
    if auto == "off" or auto == false then
        return { state = "off", intervalDays = DEFAULT_INTERVAL_DAYS }
    end
    if type(auto) == "table" then
        return {
            state = auto.state == "off" and "off" or "on",
            intervalDays = normalize_interval_days(auto.intervalDays),
        }
    end
    return { state = "on", intervalDays = DEFAULT_INTERVAL_DAYS }
end

local function run_download(premature, lock, target_v4, target_v6)
    local ok = false
    local result_state = "failed"
    local message = "下载被中断"
    local source_url = nil
    local sources = {}

    if not premature then
        local called, err = pcall(function()
            local dir_v4 = target_v4:match('^(.*)[/\\][^/\\]+$') or '.'
            local dir_v6 = target_v6:match('^(.*)[/\\][^/\\]+$') or '.'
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
            local ok_v4, info_v4 = downloader.download(target_v4, downloader.SPECS.v4, keepalive)
            local ok_v6, info_v6 = downloader.download(target_v6, downloader.SPECS.v6, keepalive)
            if ok_v4 and type(info_v4) == "table" then
                source_url = info_v4.url
                sources[#sources + 1] = info_v4.url
            end
            if ok_v6 and type(info_v6) == "table" then
                source_url = source_url or info_v6.url
                sources[#sources + 1] = info_v6.url
            end
            if not ok_v4 and not ok_v6 then
                message = "IPv4 库下载失败: " .. tostring(info_v4)
                    .. "；IPv6 库下载失败: " .. tostring(info_v6)
                return
            end

            local reloaded, reload_err = settings.reload_all()
            if not reloaded then
                settings.set_pending_reload(true)
                message = "库文件已更新，但 nginx 重载失败: " .. tostring(reload_err)
                return
            end
            settings.set_pending_reload(false)
            if ok_v4 and ok_v6 then
                ok = true
                result_state = "success"
                message = "IPv4 与 IPv6 库文件已更新"
            elseif ok_v4 then
                result_state = "partial"
                message = "IPv4 库文件已更新；IPv6 库下载失败: " .. tostring(info_v6)
            else
                result_state = "partial"
                message = "IPv6 库文件已更新；IPv4 库下载失败: " .. tostring(info_v4)
            end
        end)
        if not called then
            ngx.log(ngx.ERR, "geoip download task error: ", tostring(err))
            ok = false
            result_state = "failed"
            message = "下载失败: " .. tostring(err)
        end
    end

    status.write_download_status({
        ok = ok,
        result = result_state,
        running = false,
        message = message,
        source = source_url,
        sources = sources,
    })
    lock_utils.release(lock)
end

function _M.handle_status(response)
    local cfg = geoip.resolve_config()
    local system = settings.read_system()
    local system_geoip = system and type(system.geoip) == "table" and system.geoip or {}
    response.data = {
        provider = cfg.provider,
        language = cfg.language,
        search = cfg.ip2region_search,
        xdbAvailable = xdb.available,
        xdbError = xdb.load_error,
        autoUpdate = resolve_auto_update(system_geoip),
        autoUpdateStatus = settings.read_auto_update_status(),
        pendingReload = settings.has_pending_reload(),
        ip2region = status.file_status(cfg.ip2region_file),
        ip2regionV6 = status.file_status(cfg.ip2region_v6_file),
        maxmind = status.file_status(cfg.maxmind_file),
        download = status.get_download_status(),
    }
end

function _M.handle_config(response)
    local args, err = request.get_post_args()
    if not args then
        response.code = 400
        response.msg = err or "参数读取失败"
        return
    end

    local provider = args.provider
    if provider ~= "ip2region" and provider ~= "maxmind" then
        response.code = 400
        response.msg = "数据库类型无效"
        return
    end

    -- 查询模式仅 ip2region 生效；切到 MaxMind 时保留已配置的 xdb 模式
    local search
    if args.search ~= nil and args.search ~= "" then
        if args.search ~= "content" and args.search ~= "vector" then
            response.code = 400
            response.msg = "查询模式无效"
            return
        end
        search = args.search
    end

    local cfg = geoip.resolve_config()
    local language = args.language == "en" and "en"
        or (args.language == "zh-CN" and "zh-CN" or (cfg.language or "zh-CN"))

    local ip2_file = type(args.ip2regionFile) == "string" and args.ip2regionFile ~= ""
        and args.ip2regionFile or cfg.ip2region_file
    local ip2_v6_file = type(args.ip2regionV6File) == "string" and args.ip2regionV6File ~= ""
        and args.ip2regionV6File or cfg.ip2region_v6_file
    local mm_file = type(args.maxmindFile) == "string" and args.maxmindFile ~= ""
        and args.maxmindFile or cfg.maxmind_file

    if provider == "ip2region" then
        if not status.file_status(ip2_file).exists then
            response.code = 400
            response.msg = "IPv4 库文件不存在，请先下载或上传: " .. ip2_file
            return
        end
        local v4_valid, v4_result = validator.validate_ip2region_file(ip2_file)
        if not v4_valid then
            response.code = 400
            response.msg = "IPv4 xdb 校验失败: " .. tostring(v4_result)
            return
        end
        if v4_result ~= xdb.IPv4 then
            response.code = 400
            response.msg = "IPv4 库文件槽位中的文件不是 IPv4 xdb: " .. ip2_file
            return
        end

        if status.file_status(ip2_v6_file).exists then
            local v6_valid, v6_result = validator.validate_ip2region_file(ip2_v6_file)
            if not v6_valid then
                response.code = 400
                response.msg = "IPv6 xdb 校验失败: " .. tostring(v6_result)
                return
            end
            if v6_result ~= xdb.IPv6 then
                response.code = 400
                response.msg = "IPv6 库文件槽位中的文件不是 IPv6 xdb: " .. ip2_v6_file
                return
            end
        end
    else
        if not status.file_status(mm_file).exists then
            response.code = 400
            response.msg = "MaxMind 库文件不存在，请先安装或上传: " .. mm_file
            return
        end
        local valid, valid_err = validator.validate_mmdb_file(mm_file)
        if not valid then
            response.code = 400
            response.msg = valid_err
            return
        end
    end

    local system, read_err = settings.read_system()
    if not system then
        response.code = 500
        response.msg = read_err
        return
    end

    local geoip_cfg = type(system.geoip) == "table" and system.geoip or {}
    local auto_cfg = resolve_auto_update(geoip_cfg)
    if args.autoUpdateState ~= nil and args.autoUpdateState ~= "" then
        if args.autoUpdateState ~= "on" and args.autoUpdateState ~= "off" then
            response.code = 400
            response.msg = "自动更新开关值无效"
            return
        end
        auto_cfg.state = args.autoUpdateState
    end
    if args.autoUpdateIntervalDays ~= nil and args.autoUpdateIntervalDays ~= "" then
        local raw_days = tostring(args.autoUpdateIntervalDays)
        local days = raw_days:match("^%d+$") and tonumber(raw_days) or nil
        if not days or days < MIN_INTERVAL_DAYS or days > MAX_INTERVAL_DAYS then
            response.code = 400
            response.msg = "自动更新间隔天数需为 1-365 的整数"
            return
        end
        auto_cfg.intervalDays = days
    end

    geoip_cfg.provider = provider
    geoip_cfg.language = language
    geoip_cfg.file = mm_file
    local old_ip2 = type(geoip_cfg.ip2region) == "table" and geoip_cfg.ip2region or {}
    geoip_cfg.ip2region = {
        file = ip2_file,
        v6File = ip2_v6_file,
        search = search or old_ip2.search or "vector",
    }
    geoip_cfg.maxmind = { file = mm_file }
    geoip_cfg.autoUpdate = auto_cfg
    system.geoip = geoip_cfg

    local applied, apply_err = settings.apply_system(system)
    if not applied then
        response.code = 500
        response.msg = apply_err
        return
    end
    settings.set_pending_reload(false)
    response.data = geoip_cfg
end

function _M.handle_download(response)
    local cfg = geoip.resolve_config()
    local target_v4 = cfg.ip2region_file
    local target_v6 = cfg.ip2region_v6_file
    local dir_v4 = target_v4:match('^(.*)[/\\][^/\\]+$') or '.'
    local dir_v6 = target_v6:match('^(.*)[/\\][^/\\]+$') or '.'

    local lock, lock_err = lock_utils.acquire(constants.LOCK_KEY, { exptime = constants.LOCK_TTL })
    if not lock then
        if lock_err == "timeout" then
            response.code = 409
            response.msg = "已有下载或上传任务在进行，请稍候"
        else
            response.code = 500
            response.msg = "获取锁失败: " .. tostring(lock_err)
        end
        return
    end

    local dir_ok, dir_err = status.ensure_state_dir()
    if not dir_ok then
        lock_utils.release(lock)
        response.code = 500
        response.msg = "创建状态目录失败: " .. tostring(dir_err)
        return
    end
    local target_ok, target_err = db_file.ensure_dir(dir_v4)
    if target_ok and dir_v6 ~= dir_v4 then
        target_ok, target_err = db_file.ensure_dir(dir_v6)
    end
    if not target_ok then
        lock_utils.release(lock)
        response.code = 500
        response.msg = "创建库目录失败: " .. tostring(target_err)
        return
    end

    local started, start_err = status.write_download_status({ ok = true, running = true, message = "正在下载，请稍候" })
    if not started then
        lock_utils.release(lock)
        response.code = 500
        response.msg = "写入下载状态失败: " .. tostring(start_err)
        return
    end

    local timer_ok, timer_err = ngx.timer.at(0, run_download, lock, target_v4, target_v6)
    if not timer_ok then
        lock_utils.release(lock)
        status.write_download_status({ ok = false, result = "failed", running = false, message = "启动后台下载失败: " .. tostring(timer_err) })
        response.code = 500
        response.msg = "启动后台下载失败: " .. tostring(timer_err)
        return
    end
    response.msg = "已启动后台下载，请稍后刷新查看状态"
end

function _M.handle_test(response)
    local args, err = request.get_post_args()
    if not args then
        response.code = 400
        response.msg = err or "参数读取失败"
        return
    end
    local ip = args.ip
    if type(ip) ~= "string" or ip == "" then
        response.code = 400
        response.msg = "请输入要测试的 IP"
        return
    end
    if not (ipmatcher.parse_ipv4(ip) or ipmatcher.parse_ipv6(ip)) then
        response.code = 400
        response.msg = "IP 格式不正确"
        return
    end

    local result = geoip.lookup(ip)
    response.data = {
        provider = geoip.resolve_config().provider,
        ip = ip,
        country = result.country.names,
        countryCode = result.country.iso_code,
        province = result.province.names,
        provinceCode = result.province.iso_code,
        city = result.city.names,
        longitude = result.longitude,
        latitude = result.latitude,
        isAllowed = result.is_allowed,
    }
end

return _M
