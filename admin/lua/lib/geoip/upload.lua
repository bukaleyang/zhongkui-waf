-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- 后台 GeoIP 离线包上传：lua-resty-upload 流式解析 multipart，写临时文件校验后原子替换。

local geoip = require "geoip"
local resty_upload = require "resty.upload"
local xdb = require "geoip.ip2region.xdb_searcher"
local db_file = require "geoip.db_file"
local validator = require "geoip.validator"
local lock_utils = require "lib.lock_utils"
local constants = require "geoip.constants"
local settings = require "lib.geoip.settings"

local MAX_UPLOAD_SIZE = 80 * 1024 * 1024
local KEEPALIVE_INTERVAL = 10

local type = type
local tonumber = tonumber
local tostring = tostring
local pcall = pcall
local ts_lower = string.lower
local ngx_now = ngx.now

local _M = {}

local function disposition_param(disposition, key)
    local lower = ts_lower(disposition)
    -- key 可能包含 * 等模式字符（如 filename*），按字面量匹配
    local escaped = key:gsub("([%^%$%(%)%%%.%[%]%*%+%-%?])", "%%%1")
    local _, key_end = lower:find(';%s*' .. escaped .. '=', 1)
    if not key_end and lower:sub(1, #key + 1) == key .. '=' then
        key_end = #key + 1
    end
    if not key_end then
        return nil
    end
    local value = disposition:sub(key_end + 1)
    if value:sub(1, 1) == '"' then
        return value:match('^"([^"]*)"')
    end
    return value:match('^([^;%s]+)')
end

local function extract_filename(disposition)
    local filename = disposition_param(disposition, "filename")
    if filename and filename ~= "" then
        return filename
    end
    -- RFC 5987：filename*=UTF-8''...
    local encoded = disposition_param(disposition, "filename*")
    if encoded and encoded ~= "" then
        encoded = encoded:gsub("^[Uu][Tt][Ff]%-8''", "")
        return encoded
    end
    return nil
end

local function do_handle_upload(response, keepalive)
    local args = ngx.req.get_uri_args() or {}

    local cfg = geoip.resolve_config()
    local provider = args.provider or cfg.provider
    if provider ~= "ip2region" and provider ~= "maxmind" then
        response.code = 400
        response.msg = "数据库类型无效"
        return
    end

    local content_length = tonumber(ngx.var.content_length)
    if content_length and content_length > MAX_UPLOAD_SIZE + 4096 then
        response.code = 400
        response.msg = "文件大小超过 80MB，请压缩后重试"
        return
    end

    local target_v4 = cfg.ip2region_file
    local target_v6 = cfg.ip2region_v6_file
    local maxmind_target = cfg.maxmind_file
    local temp_base = provider == "ip2region" and target_v4 or maxmind_target
    local upload_dir = temp_base:match('^(.*)[/\\][^/\\]+$') or '.'
    local target_ok, target_err = db_file.ensure_dir(upload_dir)
    if target_ok and provider == "ip2region" then
        local dir_v6 = target_v6:match('^(.*)[/\\][^/\\]+$') or '.'
        if dir_v6 ~= upload_dir then
            target_ok, target_err = db_file.ensure_dir(dir_v6)
        end
    end
    if not target_ok then
        response.code = 500
        response.msg = "创建库目录失败: " .. tostring(target_err)
        return
    end

    local form, form_err = resty_upload:new(65536)
    if not form then
        response.code = 400
        response.msg = "上传请求无效: " .. tostring(form_err)
        return
    end
    form:set_timeout(60000)

    local temp_path = db_file.temp_path(temp_base, "upload")
    local temp_file, open_err = io.open(temp_path, "wb")
    if not temp_file then
        response.code = 500
        response.msg = "创建临时文件失败: " .. tostring(open_err)
        return
    end

    local expected_ext = provider == "ip2region" and "xdb" or "mmdb"
    local expected_msg = provider == "ip2region" and "ip2region 请上传 .xdb 文件" or "GeoLite2 请上传 .mmdb 文件"
    local part_is_file = false
    local got_file = false
    local file_size = 0
    local received = 0
    local upload_err = nil
    local upload_err_code = 400
    local last_keepalive = ngx_now()

    while true do
        local typ, res, read_err = form:read()
        if not typ then
            if not upload_err then
                upload_err = "读取上传内容失败: " .. tostring(read_err)
            end
            break
        end

        if typ == "header" then
            if type(res) == "table" and ts_lower(res[1]) == "content-disposition" then
                local disposition = res[2]
                local part_name = disposition_param(disposition, "name")
                local filename = extract_filename(disposition)
                if filename and not upload_err then
                    local base = filename:match("[^/\\]+$") or filename
                    local ext = base:match("%.([%w_%-]+)$")
                    ext = ext and ts_lower(ext) or ""
                    if part_name ~= "file" then
                        upload_err = "上传字段名应为 file"
                    elseif got_file then
                        upload_err = "一次只能上传一个文件"
                    elseif ext ~= expected_ext then
                        upload_err = expected_msg
                    else
                        part_is_file = true
                        got_file = true
                    end
                end
            end
        elseif typ == "body" then
            if type(res) == "string" then
                received = received + #res
                if received > MAX_UPLOAD_SIZE + 1024 * 1024 then
                    upload_err = upload_err or "上传内容过大"
                    break
                end
                if part_is_file and not upload_err then
                    file_size = file_size + #res
                    if file_size > MAX_UPLOAD_SIZE then
                        upload_err = "文件大小超过 80MB，请压缩后重试"
                    else
                        local written, write_err = temp_file:write(res)
                        if not written then
                            upload_err = "写入临时文件失败: " .. tostring(write_err)
                            upload_err_code = 500
                        end
                    end
                end
                local now = ngx_now()
                if now - last_keepalive >= KEEPALIVE_INTERVAL then
                    last_keepalive = now
                    if keepalive then
                        pcall(keepalive)
                    end
                end
            end
        elseif typ == "part_end" then
            part_is_file = false
        elseif typ == "eof" then
            break
        end
    end

    local flushed, flush_err = temp_file:flush()
    temp_file:close()
    if upload_err then
        os.remove(temp_path)
        response.code = upload_err_code
        response.msg = upload_err
        return
    end
    if not flushed then
        os.remove(temp_path)
        response.code = 500
        response.msg = "写入临时文件失败: " .. tostring(flush_err)
        return
    end
    if not got_file or file_size == 0 then
        os.remove(temp_path)
        response.code = 400
        response.msg = "没有读取到文件，请重新选择"
        return
    end

    if keepalive then
        pcall(keepalive)
    end
    local valid, valid_result = validator.validate_db_file(provider, temp_path)
    if not valid then
        os.remove(temp_path)
        response.code = 400
        response.msg = valid_result
        return
    end

    local target
    if provider == "ip2region" then
        target = valid_result == xdb.IPv6 and target_v6 or target_v4
    else
        target = maxmind_target
    end
    local replaced, replace_err = db_file.replace_file(temp_path, target)
    if not replaced then
        os.remove(temp_path)
        response.code = 500
        response.msg = "替换库文件失败: " .. tostring(replace_err)
        return
    end

    local switched = args.switch == "on" and cfg.provider ~= provider
    if switched then
        local system, read_err = settings.read_system()
        if not system then
            response.code = 500
            response.msg = read_err
            return
        end
        local geoip_cfg = type(system.geoip) == "table" and system.geoip or {}
        geoip_cfg.provider = provider
        system.geoip = geoip_cfg
        local applied, apply_err = settings.apply_system(system)
        if not applied then
            response.code = 500
            response.msg = "切换数据库失败: " .. tostring(apply_err)
            return
        end
        settings.set_pending_reload(false)
    end

    if provider == cfg.provider or switched then
        if not switched then
            local reloaded, reload_err = settings.reload_all()
            if not reloaded then
                settings.set_pending_reload(true)
                response.code = 500
                response.msg = "库文件已更新，但 nginx 重载失败: " .. tostring(reload_err) .. "（已记录待重载）"
                return
            end
            settings.set_pending_reload(false)
        end
    end
    if provider == "ip2region" then
        response.msg = valid_result == xdb.IPv6 and "IPv6 库文件已更新" or "IPv4 库文件已更新"
    else
        response.msg = "库文件已更新"
    end
end

function _M.handle_upload(response)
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
    local function keepalive()
        lock_utils.keepalive(lock, constants.LOCK_TTL)
    end
    local called, err = pcall(do_handle_upload, response, keepalive)
    if not called then
        ngx.log(ngx.ERR, "geoip upload failed: ", tostring(err))
        response.code = 500
        response.msg = "上传处理失败: " .. tostring(err)
    end
    lock_utils.release(lock)
end

return _M
