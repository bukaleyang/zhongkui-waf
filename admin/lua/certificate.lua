-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2024 bukale bukale2022@163.com

local cjson = require "cjson"
local config = require "config"
local file_utils = require "file_utils"
local user = require "user"
local request = require "request"
local rule_utils = require "lib.rule_utils"
local site_config = require "lib.site_config"
local acme = require "lib.acme"

local pairs = pairs
local tonumber = tonumber
local tostring = tostring
local pcall = pcall
local type = type
local gsub = string.gsub
local tabinsert = table.insert
local ngxfind = ngx.re.find
local date = os.date
local time = os.time
local floor = math.floor
local lower = string.lower
local sort = table.sort
local get_upload_files = request.get_upload_files
local read_file_to_string = file_utils.read_file_to_string
local write_string_to_file_atomic = file_utils.write_string_to_file_atomic
local remove_file = file_utils.remove_file
local is_file_exists = file_utils.is_file_exists

local cjson_decode = cjson.decode
local cjson_encode = cjson.encode

local _M = {}

local CERTIFICATE_PATH = config.CONF_PATH .. "/certificate.json"
local WEBSITES_PATH = config.CONF_PATH .. "/website.json"
local SITES_CONF_PATH = config.ZHONGKUI_PATH .. "/admin/conf/sites.conf"
local CERTS_PATH = (gsub(config.ZHONGKUI_PATH .. "/admin/ssl-certs/", "\\", "/"))

local CERT_EXTS = {pem = true, crt = true}
local KEY_EXTS = {key = true}

local CERT_EXPIRING_DAYS = 30
local MAX_UPLOAD_FILE_SIZE = 512 * 1024
local SORTABLE_DATE_FIELDS = {effectiveDate = true, expirationDate = true}

-- 与 website.lua 共用同一把站点配置锁，避免证书保存与站点保存并发覆盖 sites.conf
local CONFIG_LOCK_KEY = "site:config"
local CONFIG_LOCK_TTL = 60
local lock_counter = 0

local function acquire_config_lock()
    local dict = ngx.shared.dict_locks
    if not dict then
        return nil, true
    end

    lock_counter = lock_counter + 1
    local pid = (ngx.worker and ngx.worker.pid and ngx.worker.pid()) or 0
    local token = tostring(pid) .. ":" .. tostring(ngx.now()) .. ":" .. tostring(lock_counter)
    local ok = dict:add(CONFIG_LOCK_KEY, token, CONFIG_LOCK_TTL)
    if ok ~= true then
        return nil, false
    end

    return token, false
end

local function release_config_lock(token)
    local dict = ngx.shared.dict_locks
    if dict and token and dict:get(CONFIG_LOCK_KEY) == token then
        dict:delete(CONFIG_LOCK_KEY)
    end
end

local function restore_file_content(path, content)
    if content == nil then
        remove_file(path)
        return true
    end

    local ok, err = write_string_to_file_atomic(path, content)
    if not ok then
        ngx.log(ngx.ERR, "failed to restore ", path, ": ", tostring(err))
    end
    return ok
end

-- 重新解析磁盘上的证书和私钥，确认文件可读、证书有效且二者匹配
local function verify_certificate_files(cert_path, key_path)
    if not cert_path or not key_path
        or not is_file_exists(cert_path) or not is_file_exists(key_path) then
        return nil, "missing_files"
    end

    local cert_pem = read_file_to_string(cert_path, true)
    local key_pem = read_file_to_string(key_path, true)
    if not cert_pem or cert_pem == "" or not key_pem or key_pem == "" then
        return nil, "invalid_files"
    end

    local info = acme.parse_cert(cert_pem)
    if not info then
        return nil, "invalid_certificate"
    end

    local key_ok = acme.check_private_key(cert_pem, key_pem)
    if not key_ok then
        return nil, "key_mismatch"
    end

    return info
end

-- 判断有效期字段是否为 YYYY-MM-DD
local function is_date_string(value)
    return type(value) == "string" and value:match("^%d%d%d%d%-%d%d%-%d%d$") ~= nil
end

-- 剩余天数，计算方式与 acme.lua 保持一致（按到期日中午计算）
local function certificate_days_left(expiration_date)
    if not is_date_string(expiration_date) then
        return nil
    end

    local year, month, day = expiration_date:match("^(%d%d%d%d)%-(%d%d)%-(%d%d)$")
    local expiration = time({
        year = tonumber(year),
        month = tonumber(month),
        day = tonumber(day),
        hour = 12,
    })
    if not expiration then
        return nil
    end

    return (expiration - time()) / 86400
end

-- 剩余天数取整：未过期向下取整；已过期按已完整过去的天数展示
local function integer_days_left(days)
    if not days then
        return nil
    end
    if days < 0 then
        return -floor(-days)
    end
    return floor(days)
end

-- 即将到期阈值，默认与 ACME 自动续期天数保持一致
local function get_expiring_days()
    local ok, settings = pcall(acme.get_settings)
    local renew_days = ok and type(settings) == "table" and tonumber(settings.renewDays)
    if renew_days and renew_days > 0 then
        return renew_days
    end

    return CERT_EXPIRING_DAYS
end

-- 返回证书状态、剩余天数、不可用原因和实际解析出的证书信息
local function certificate_state(record, today, expiring_days)
    expiring_days = tonumber(expiring_days) or CERT_EXPIRING_DAYS
    local meta_expiration = record and record.expirationDate
    local meta_days = is_date_string(meta_expiration) and certificate_days_left(meta_expiration) or nil

    local info, verify_err = verify_certificate_files(record and record.certPath, record and record.keyPath)
    if not info then
        return "invalid", meta_days, verify_err, nil
    end

    -- 以磁盘上实际证书为准：旧记录可能因历史时区处理导致元数据日期偏移
    if record.serial ~= nil and tostring(record.serial) ~= tostring(info.serial) then
        return "invalid", meta_days, "metadata_mismatch", info
    end

    local expiration_date = info.expirationDate
    if not is_date_string(expiration_date) then
        return "invalid", nil, "invalid_date", info
    end

    local days = certificate_days_left(expiration_date)
    local effective_date = info.effectiveDate
    if is_date_string(effective_date) and effective_date > today then
        return "invalid", days, "not_effective", info
    end
    if expiration_date < today then
        return "expired", days, "expired", info
    end

    if days and floor(days) <= expiring_days then
        return "expiring", days, nil, info
    end

    return "valid", days, nil, info
end

-- 列表默认排序：按“是否需要立即处理”分组，而不是单纯按到期日期
-- 0 已过期；1 不可用（文件缺失/日期异常）；2 即将到期；3 尚未生效；4 有效
local function certificate_priority(state)
    if state.status == "expired" then
        return 0
    end

    if state.status == "invalid" then
        if state.reason == "not_effective" then
            return 3
        end
        return 1
    end

    if state.status == "expiring" then
        return 2
    end

    return 4
end

-- 风险优先排序；同组内按到期日升序，再按域名和 id 保证顺序稳定
local function make_certificate_sort(today, expiring_days)
    local state_cache = setmetatable({}, {__mode = "k"})

    local function state_of(record)
        local cached = record and state_cache[record]
        if cached then
            return cached
        end

        local status, _, reason = certificate_state(record, today, expiring_days)
        cached = {status = status, reason = reason}
        if record then
            state_cache[record] = cached
        end

        return cached
    end

    return function(a, b)
        local pa = certificate_priority(state_of(a))
        local pb = certificate_priority(state_of(b))
        if pa ~= pb then
            return pa < pb
        end

        local da = a and is_date_string(a.expirationDate) and a.expirationDate or nil
        local db = b and is_date_string(b.expirationDate) and b.expirationDate or nil
        if da and db then
            if da ~= db then
                return da < db
            end
        elseif da then
            return true
        elseif db then
            return false
        end

        local na = lower(a and a.domainName or "")
        local nb = lower(b and b.domainName or "")
        if na ~= nb then
            return na < nb
        end

        return (tonumber(a and a.id) or 0) < (tonumber(b and b.id) or 0)
    end
end

-- 按指定日期字段排序，缺失日期置后，同日期按域名和 id 保证顺序稳定
local function make_date_sort(field, descending)
    return function(a, b)
        local da = is_date_string(a and a[field]) and a[field] or nil
        local db = is_date_string(b and b[field]) and b[field] or nil
        if da ~= db then
            if not da then
                return false
            end
            if not db then
                return true
            end
            if descending then
                return da > db
            end
            return da < db
        end

        local na = lower(a and a.domainName or "")
        local nb = lower(b and b.domainName or "")
        if na ~= nb then
            return na < nb
        end

        return (tonumber(a and a.id) or 0) < (tonumber(b and b.id) or 0)
    end
end

-- 站点 SSL 证书下拉排序：当前绑定但不可用的证书置顶，其余可用证书按到期日升序
local function certificate_option_sort(a, b)
    local a_pinned = a.isCurrentBound == true and a.usable == false
    local b_pinned = b.isCurrentBound == true and b.usable == false
    if a_pinned ~= b_pinned then
        return a_pinned
    end

    local a_rank = a.usable and 1 or (a.status == "expired" and 2 or 3)
    local b_rank = b.usable and 1 or (b.status == "expired" and 2 or 3)
    if a_rank ~= b_rank then
        return a_rank < b_rank
    end

    local da = is_date_string(a.expirationDate) and a.expirationDate or nil
    local db = is_date_string(b.expirationDate) and b.expirationDate or nil
    if da and db then
        if da ~= db then
            return da < db
        end
    elseif da then
        return true
    elseif db then
        return false
    end

    local na = lower(a.domainName or "")
    local nb = lower(b.domainName or "")
    if na ~= nb then
        return na < nb
    end

    return (tonumber(a.id) or 0) < (tonumber(b.id) or 0)
end

-- 校验文件路径是否在证书目录且扩展名正确，避免误删其它文件
local function is_safe_path(path, extensions)
    if not path then
        return false
    end

    path = gsub(path, "\\", "/")
    if path:sub(1, #CERTS_PATH) ~= CERTS_PATH then
        return false
    end

    local name = path:sub(#CERTS_PATH + 1)
    if name == "" or name:find("/", 1, true) or name:find("..", 1, true) then
        return false
    end

    local ext = name:match("%.([^.]+)$")
    return ext ~= nil and extensions[ext:lower()] == true
end

-- 域名中的特殊字符不能出现在文件名中，Windows 也不允许文件名带 *
local function safe_file_name(name)
    name = gsub(name or "unknown", "%*", "wildcard")
    return (gsub(name, "[^%w%.%-_]", "_"))
end

-- 查询使用各证书的站点，返回 certId -> 站点列表 的映射
local function get_cert_sites_map()
    local map = {}
    local json = read_file_to_string(WEBSITES_PATH)
    if not json then
        return map
    end

    local ok, rule_table = pcall(cjson_decode, json)
    if not ok or type(rule_table) ~= "table" or type(rule_table.rules) ~= "table" then
        return map
    end

    for _, site in pairs(rule_table.rules) do
        local cert_id = tonumber(site.certId)
        if cert_id then
            local ssl_enabled = false
            for _, p in pairs(site.listenPorts or {}) do
                if p.ssl == "on" or p.ssl == true then
                    ssl_enabled = true
                    break
                end
            end

            if ssl_enabled then
                local names = type(site.serverNames) == "table" and site.serverNames or {}
                local primary = names[1]
                if type(primary) ~= "string" or primary == "" then
                    primary = "id=" .. tostring(site.id)
                end

                local list = map[cert_id]
                if not list then
                    list = {}
                    map[cert_id] = list
                end

                tabinsert(list, {
                    id = site.id,
                    name = primary,
                    description = site.description,
                    serverNames = names,
                })
            end
        end
    end

    return map
end

-- 查询证书是否被启用了 SSL 的站点引用，返回第一个站点域名
local function get_cert_site(cert_id)
    local sites = get_cert_sites_map()[tonumber(cert_id)]
    local site = sites and sites[1]
    return site and site.name
end

function _M.do_request()
    local response = {code = 200, data = {}, msg = ""}
    local uri = ngx.var.uri

    if user.check_auth_token() == false then
        response.code = 401
        response.msg = "User not logged in"
        ngx.status = 401
        ngx.say(cjson_encode(response))
        ngx.exit(401)
        return
    end

    if uri == "/common/certificate/acme/settings" then
        response = acme.settings_response()
    elseif uri == "/common/certificate/acme/apply" then
        local ok, field = pcall(rule_utils.get_rule_from_request)
        if not ok then
            response = {code = 400, msg = "请求参数格式错误"}
        else
            -- 兜底：ACME 内部任何未捕获的 Lua 错误都转成 JSON，避免前端收到 HTML 崩溃页
            local called, applied = pcall(acme.apply, field or {})
            if called then
                response = applied
            else
                ngx.log(ngx.ERR, "ACME apply crashed: ", tostring(applied))
                response = {code = 500, msg = "证书申请失败，请稍后重试"}
            end
        end
    elseif uri == "/common/certificate/acme/renew" then
        local called, renewed = pcall(function()
            ngx.req.read_body()
            local args = ngx.req.get_post_args()
            return acme.renew(args and args.id, args and args.force == "1")
        end)
        if called then
            response = renewed
        else
            ngx.log(ngx.ERR, "ACME renew crashed: ", tostring(renewed))
            response = {code = 500, msg = "证书续期失败，请稍后重试"}
        end
    elseif uri == "/common/certificate/list" then
        -- 查询证书列表：默认风险优先（过期/不可用/即将到期在前），指定排序列时按日期排序
        local today = date("%Y-%m-%d")
        local expiring_days = get_expiring_days()
        local args = ngx.req.get_uri_args() or {}
        local sort_fn = make_certificate_sort(today, expiring_days)
        if SORTABLE_DATE_FIELDS[args.sortField] then
            sort_fn = make_date_sort(args.sortField, args.sortOrder == "desc")
        end
        response = rule_utils.list_rules(CERTIFICATE_PATH, nil, sort_fn)

        -- 补充有效性、剩余天数和使用站点，供列表展示与到期提醒
        if response.code == 0 and type(response.data) == "table" then
            local sites_map = get_cert_sites_map()

            for _, r in pairs(response.data) do
                if type(r) == "table" then
                    local status, days, reason, info = certificate_state(r, today, expiring_days)
                    if info then
                        if is_date_string(info.effectiveDate) then
                            r.effectiveDate = info.effectiveDate
                        end
                        if is_date_string(info.expirationDate) then
                            r.expirationDate = info.expirationDate
                        end
                    end
                    r.status = status
                    r.daysLeft = integer_days_left(days)
                    r.usable = status == "valid" or status == "expiring"
                    r.stateReason = reason
                    r.expiringDays = expiring_days
                    r.sites = sites_map[tonumber(r.id)] or {}
                end
            end

            response.expiringDays = expiring_days
        end
    elseif uri == "/common/certificate/save" then
        -- 修改或新增证书
        local rule_new = rule_utils.get_rule_from_request()
        if not rule_new then
            response.code = 400
            response.msg = "请求参数错误，请刷新页面后重试"
            ngx.say(cjson_encode(response))
            return
        end

        local publicKey = rule_new.publicKey
        local privateKey = rule_new.privateKey

        if not publicKey or not privateKey then
            response.code = 400
            response.msg = "请填写证书和私钥后再保存"
            ngx.say(cjson_encode(response))
            return
        end

        -- 有 id 时先确认记录存在，避免写了文件却没有更新配置
        rule_new.id = tonumber(rule_new.id)
        local old_cert = nil

        if rule_new.id then
            old_cert = rule_utils.get_rule(CERTIFICATE_PATH, rule_new.id).data

            if not old_cert then
                response.code = 500
                response.msg = "证书不存在，请刷新页面后重试"
                ngx.say(cjson_encode(response))
                return
            end

            -- 免费证书由 ACME 管理，避免手动覆盖后失去自动续期能力
            if old_cert.source == "acme" or old_cert.acme ~= nil then
                response.code = 500
                response.msg = "免费证书不支持手动编辑，请使用续期或删除后重新申请"
                ngx.say(cjson_encode(response))
                return
            end
        end

        -- 解析证书
        local cert, cert_err = acme.parse_cert(publicKey)
        if not cert then
            ngx.log(ngx.ERR, "certificate parsing failed: ", tostring(cert_err))
            response.code = 500
            response.msg = "证书格式不正确，请检查后重新上传"
            ngx.say(cjson_encode(response))
            return
        end

        -- 私钥必须可解析且与证书匹配，避免写入错配密钥
        local key_ok, key_err = acme.check_private_key(publicKey, privateKey)
        if not key_ok then
            ngx.log(ngx.ERR, "certificate key check failed: ", tostring(key_err))
            response.code = 500
            response.msg = "私钥无效或与证书不匹配，请重新上传私钥"
            ngx.say(cjson_encode(response))
            return
        end

        local domainName = cert.domainName

        rule_new.serial = cert.serial
        rule_new.effectiveDate = cert.effectiveDate
        rule_new.expirationDate = cert.expirationDate
        rule_new.domainName = domainName
        rule_new.issuerName = cert.issuerName
        rule_new.issuerOrgName = cert.issuerOrgName

        local ext = ".crt"
        if ngxfind(publicKey, "-----BEGIN CERTIFICATE-----", "jo") ~= nil then
            ext = ".pem"
        end

        -- 证书写盘、站点配置生成、nginx 校验与重载必须串行完成，失败时整体回滚
        local lock_token, lock_unavailable = acquire_config_lock()
        if not lock_token and not lock_unavailable then
            response.code = 409
            response.msg = "正在应用其他配置变更，请稍后再试"
        else
            -- 同域名修改复用原文件路径，避免产生孤儿文件
            local reuse = old_cert ~= nil
                and old_cert.domainName == domainName
                and is_safe_path(old_cert.certPath, CERT_EXTS)
                and is_safe_path(old_cert.keyPath, KEY_EXTS)
                and is_file_exists(old_cert.certPath)
                and is_file_exists(old_cert.keyPath)

            local certPath, keyPath

            if reuse then
                certPath = old_cert.certPath
                keyPath = old_cert.keyPath
            else
                local fileName = CERTS_PATH .. date("%Y%m%d%H%M%S") .. "_" .. safe_file_name(domainName)
                certPath = fileName .. ext
                keyPath = fileName .. ".key"
            end

            -- 快照旧内容用于失败回滚
            local old_cert_content, old_key_content
            if reuse then
                old_cert_content = read_file_to_string(certPath, true)
                old_key_content = read_file_to_string(keyPath, true)
            end
            local old_certificate_json = read_file_to_string(CERTIFICATE_PATH, true)
            local old_sites_conf = read_file_to_string(SITES_CONF_PATH, true)

            local function rollback_files()
                if reuse then
                    restore_file_content(certPath, old_cert_content)
                    restore_file_content(keyPath, old_key_content)
                else
                    remove_file(certPath)
                    remove_file(keyPath)
                end
            end

            local function rollback_all(reload_failed)
                restore_file_content(CERTIFICATE_PATH, old_certificate_json)
                rollback_files()

                if old_sites_conf ~= nil then
                    local ok, err = write_string_to_file_atomic(SITES_CONF_PATH, old_sites_conf)
                    if not ok then
                        ngx.log(ngx.ERR, "failed to restore ", SITES_CONF_PATH, ": ", tostring(err))
                    end
                else
                    local generated, gen_err = site_config.generate()
                    if not generated then
                        ngx.log(ngx.ERR, "failed to regenerate sites.conf after rollback: ", tostring(gen_err))
                    end
                end

                if reload_failed then
                    local reloaded, reload_err = config.reload_config_file(true)
                    if not reloaded then
                        ngx.log(ngx.ERR, "failed to reload after rollback: ", tostring(reload_err))
                    end
                end
            end

            local function finish(resp)
                release_config_lock(lock_token)
                return resp
            end

            if reuse and (not old_cert_content or not old_key_content) then
                response = finish({code = 500, msg = "读取原证书文件失败，请稍后重试"})
            else
                -- 原子写入并检查返回值，避免旧文件存在掩盖写失败
                local written, write_err = write_string_to_file_atomic(certPath, publicKey)
                if not written then
                    ngx.log(ngx.ERR, "failed to write certificate file ", certPath, ": ", tostring(write_err))
                    if reuse then
                        restore_file_content(certPath, old_cert_content)
                    end
                    response = finish({code = 500, msg = "保存证书文件失败，请检查目录权限后重试"})
                else
                    local key_written, key_write_err = write_string_to_file_atomic(keyPath, privateKey)
                    if not key_written then
                        ngx.log(ngx.ERR, "failed to write private key file ", keyPath, ": ", tostring(key_write_err))
                        if reuse then
                            restore_file_content(certPath, old_cert_content)
                        else
                            remove_file(certPath)
                        end
                        response = finish({code = 500, msg = "保存私钥文件失败，请检查目录权限后重试"})
                    else
                        rule_new.certPath = certPath
                        rule_new.keyPath = keyPath
                        rule_new.source = "manual"
                        rule_new.acme = nil
                        rule_new.autoRenew = nil

                        rule_new.publicKey = nil
                        rule_new.privateKey = nil
                        rule_new.file = nil

                        local save_response = rule_utils.save_or_update_rule(CERTIFICATE_PATH, rule_new)

                        -- 确认配置已更新
                        local saved = rule_utils.get_rule(CERTIFICATE_PATH, rule_new.id).data

                        if save_response.code ~= 200 or not saved or saved.certPath ~= certPath then
                            restore_file_content(CERTIFICATE_PATH, old_certificate_json)
                            rollback_files()
                            response = finish({code = 500, msg = "保存证书信息失败，请稍后重试"})
                        else
                            -- 证书文件可能刚恢复，重新生成站点配置
                            local generated, generate_err = site_config.generate()
                            if not generated then
                                ngx.log(ngx.ERR, "failed to generate site config after certificate change: ", tostring(generate_err))
                                rollback_all(false)
                                response = finish({code = 500, msg = "站点配置生成失败，已恢复原配置，请稍后重试"})
                            else
                                local passed, detail = config.test_nginx_config_detail()
                                if not passed then
                                    rollback_all(false)
                                    response = finish({code = 500, msg = "配置校验未通过，已恢复原配置", detail = detail})
                                else
                                    -- 已经做过 -t，跳过 reload_config_file() 内部重复校验
                                    local reloaded, reload_err = config.reload_config_file(true)
                                    if not reloaded then
                                        ngx.log(ngx.ERR, "failed to reload nginx after certificate change: ", tostring(reload_err))
                                        rollback_all(true)
                                        response = finish({code = 500, msg = "配置生效失败，已恢复原配置"})
                                    else
                                        -- 全部成功后再删除旧文件，避免失败后旧配置引用已删除的证书
                                        if old_cert and not reuse then
                                            if is_safe_path(old_cert.certPath, CERT_EXTS) then
                                                remove_file(old_cert.certPath)
                                            end

                                            if is_safe_path(old_cert.keyPath, KEY_EXTS) then
                                                remove_file(old_cert.keyPath)
                                            end
                                        end

                                        response = finish(site_config.append_warnings(save_response))
                                        response.code = 200
                                        response.msg = response.msg or ""
                                    end
                                end
                            end
                        end
                    end
                end
            end
        end
    elseif uri == "/common/certificate/remove" then
        -- 删除证书
        ngx.req.read_body()
        local args = ngx.req.get_post_args()
        local id = args and args['id']

        response = rule_utils.get_rule(CERTIFICATE_PATH, id)
        local cert = response.data

        if not cert then
            response.code = 500
            response.msg = "证书不存在，请刷新页面后重试"
        else
            local site = get_cert_site(cert.id)

            if site then
                -- 证书仍被启用 SSL 的站点引用，拒绝删除
                response.code = 500
                response.msg = "该证书正被站点“" .. site .. "”使用，请先解除绑定"
            else
                response = rule_utils.delete_rule(CERTIFICATE_PATH)

                -- 如果配置删除成功则删除证书和密钥文件
                if response.code == 200 then
                    if is_safe_path(cert.certPath, CERT_EXTS) then
                        remove_file(cert.certPath)
                    end

                    if is_safe_path(cert.keyPath, KEY_EXTS) then
                        remove_file(cert.keyPath)
                    end

                    acme.remove_cert_data(cert)
                end
            end
        end
    elseif uri == "/common/certificate/get" then
        -- 查询证书
        response = rule_utils.get_rule(CERTIFICATE_PATH)
        if response.code == 200 then
            local cert = response.data
            if cert then
                local publicKey = read_file_to_string(cert.certPath)
                local privateKey = read_file_to_string(cert.keyPath)

                response.data = {id = cert.id, publicKey = publicKey, privateKey = privateKey}
            end
        end
    elseif uri == "/common/certificate/readfile" then
        -- 读取证书或私钥文件中的内容：后端校验用途、扩展名、大小和 PEM 内容
        local args = ngx.req.get_uri_args() or {}
        local upload_type = args.type
        local files, err = get_upload_files()
        if not files then
            response.code = 500
            response.msg = "上传请求无效，请刷新页面后重试"
            ngx.log(ngx.ERR, "failed to read upload files: ", tostring(err))
        else
            local file = files["file"]
            local content = file and file.content
            local ext = file and lower(file.ext or "") or ""

            if type(content) ~= "string" or content == "" then
                response.code = 400
                response.msg = "没有读取到文件，请重新选择"
            elseif #content > MAX_UPLOAD_FILE_SIZE then
                response.code = 400
                response.msg = "文件大小超过 512KB，请压缩后重试"
            elseif content:find("\0", 1, true) then
                response.code = 400
                response.msg = "文件内容异常，请重新选择"
            elseif upload_type == "cert" then
                if ext ~= ".crt" and ext ~= ".pem" then
                    response.code = 400
                    response.msg = "请选择 .crt 或 .pem 格式的证书文件"
                elseif not content:find("-----BEGIN CERTIFICATE-----", 1, true)
                    or not content:find("-----END CERTIFICATE-----", 1, true) then
                    response.code = 400
                    response.msg = "证书文件内容不完整，请重新选择"
                else
                    local info = acme.parse_cert(content)
                    if not info then
                        response.code = 400
                        response.msg = "无法识别该证书文件，请确认文件是否正确"
                    else
                        response.data = content
                    end
                end
            elseif upload_type == "key" then
                if ext ~= ".key" then
                    response.code = 400
                    response.msg = "请选择 .key 格式的私钥文件"
                elseif not content:find("-----BEGIN ", 1, true)
                    or not content:find("PRIVATE KEY-----", 1, true)
                    or not content:find("-----END ", 1, true) then
                    response.code = 400
                    response.msg = "私钥文件内容不完整，请重新选择"
                else
                    local key_ok = acme.validate_private_key(content)
                    if not key_ok then
                        response.code = 400
                        response.msg = "无法识别该私钥文件，请确认文件是否正确"
                    else
                        response.data = content
                    end
                end
            else
                response.code = 400
                response.msg = "上传失败，请刷新页面后重试"
            end
        end
    elseif uri == "/common/certificate/listcerts" then
        local json = read_file_to_string(CERTIFICATE_PATH)
        if json then
            local rule_table = cjson_decode(json)
            local rules = type(rule_table) == "table" and rule_table.rules or nil
            local certs = {}

            if rules then
                local args = ngx.req.get_uri_args() or {}
                local valid_only = args.validOnly == "1" or args.validOnly == "true"
                local keep_id = tonumber(args.keepId)
                local today = date("%Y-%m-%d")
                local expiring_days = get_expiring_days()

                for _, r in pairs(rules) do
                    local status, days, reason, info = certificate_state(r, today, expiring_days)
                    local usable = status == "valid" or status == "expiring"
                    local is_current = keep_id ~= nil and tonumber(r.id) == keep_id

                    if not valid_only or usable or is_current then
                        local cert = {
                            id = r.id,
                            certName = (r.domainName or "") .. "(" .. (r.issuerName or "") .. ")",
                            domainName = r.domainName,
                            issuerName = r.issuerName,
                            expirationDate = (info and info.expirationDate) or r.expirationDate,
                            effectiveDate = (info and info.effectiveDate) or r.effectiveDate,
                            source = r.source,
                            daysLeft = integer_days_left(days),
                            status = status,
                            reason = reason,
                            usable = usable,
                            isCurrentBound = is_current,
                        }
                        tabinsert(certs, cert)
                    end
                end

                sort(certs, certificate_option_sort)
            end

            response.data = certs
        end
    end

    ngx.say(cjson_encode(response))
end

_M.do_request()

return _M
