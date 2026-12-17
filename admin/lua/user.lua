-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2023 bukale bukale2022@163.com

local cjson = require "cjson"
local config = require "config"
local file = require "file_utils"
local ip_utils = require "ip_utils"
local password_util = require "lib.password"
local auth_token = require "lib.auth_token"
local rand = require "resty.openssl.rand"
local str = require "resty.string"

local md5 = ngx.md5
local tonumber = tonumber
local type = type
local tostring = tostring

local get_system_config = config.get_system_config
local read_file_to_string = file.read_file_to_string
local write_string_to_file_atomic = file.write_string_to_file_atomic
local get_client_ip = ip_utils.get_client_ip

local cjson_decode = cjson.decode
local cjson_encode = cjson.encode

local secret = get_system_config("secret")
local signing_key, signing_key_err = auth_token.derive_key(secret)
if not signing_key then
    ngx.log(ngx.ERR, "waf auth token init failed: ", tostring(signing_key_err))
end

local _M = {}

local PASSWORD_PATH = config.ZHONGKUI_PATH .. '/admin/admin/data/user.json'
local AUTH_TOKEN_EXPIRE_TIME = 1800
local USER_LOCK_KEY = 'user:data'
local USER_LOCK_TTL = 10
local lock_counter = 0

-- 去掉首尾空白
local function trim(str)
    return (str:gsub("^%s+", ""):gsub("%s+$", ""))
end

-- 取表单字符串参数，重复参数等异常情况按空值处理
local function arg_string(args, key)
    local value = args[key]
    if type(value) ~= "string" then
        return ""
    end
    return value
end

-- 用户名只允许字母、数字、下划线，长度 3-20
local function is_valid_username(username)
    return #username >= 3 and #username <= 20 and username:match("^[%w_]+$") ~= nil
end

-- 统计密码包含的字符类别：小写、大写、数字、符号
local function password_classes(password)
    local classes = 0
    if password:match("%l") then classes = classes + 1 end
    if password:match("%u") then classes = classes + 1 end
    if password:match("%d") then classes = classes + 1 end
    if password:match("[^%w%s]") then classes = classes + 1 end
    return classes
end

-- 校验新密码强度；new_password 为空表示不修改密码
local function check_new_password(new_password, confirm_password, username, current_password)
    if new_password == "" then
        if confirm_password ~= "" then
            return false, "两次密码输入不一致"
        end
        return true
    end

    if #new_password < 10 or #new_password > 64 then
        return false, "密码长度需为 10-64 位"
    end

    if password_classes(new_password) < 3 then
        return false, "密码需包含小写字母、大写字母、数字、符号中的至少 3 类"
    end

    if username ~= "" and string.lower(new_password) == string.lower(username) then
        return false, "密码不能与用户名相同"
    end

    if current_password ~= "" and new_password == current_password then
        return false, "新密码不能与当前密码相同"
    end

    if new_password ~= confirm_password then
        return false, "两次密码输入不一致"
    end

    return true
end

-- user.json 读改写串行化，避免登录升级、退出撤销、改密并发覆盖
local function acquire_user_lock()
    local dict = ngx.shared.dict_locks
    if not dict then
        return true
    end

    lock_counter = lock_counter + 1
    local pid = (ngx.worker and ngx.worker.pid and ngx.worker.pid()) or 0
    local token = tostring(pid) .. ':' .. tostring(ngx.now()) .. ':' .. tostring(lock_counter)
    for _ = 1, 50 do
        if dict:add(USER_LOCK_KEY, token, USER_LOCK_TTL) == true then
            return token
        end
        ngx.sleep(0.01)
    end
    return false
end

local function release_user_lock(token)
    if type(token) ~= 'string' then
        return
    end
    local dict = ngx.shared.dict_locks
    if dict and dict:get(USER_LOCK_KEY) == token then
        dict:delete(USER_LOCK_KEY)
    end
end

-- 读取并校验账号文件结构，失败时返回 nil, err
local function read_user_record()
    local json = read_file_to_string(PASSWORD_PATH)
    if not json then
        return nil, '读取账号信息失败'
    end

    local decoded, passwd_table = pcall(cjson_decode, json)
    if not decoded or type(passwd_table) ~= 'table'
        or type(passwd_table.username) ~= 'string'
        or type(passwd_table.password) ~= 'string' then
        return nil, '账号信息格式错误'
    end

    return passwd_table
end

local function new_token_id()
    local bytes, err = rand.bytes(16)
    if not bytes then
        return nil, err
    end
    return str.to_hex(bytes)
end

-- 仅校验 token 自身签名、格式和有效期，不检查账号状态/IP/UA
local function verify_token_signature()
    if not signing_key then
        return nil, 'signing key unavailable'
    end

    local authtoken = ngx.var.cookie_waf_authtoken
    if not authtoken or authtoken == '' then
        return nil, 'token not exists'
    end

    return auth_token.verify(signing_key, authtoken, ngx.time())
end

-- 校验请求 cookie 中的 token：签名/有效期 + token_version + IP/UA + 撤销名单
local function verify_auth_token()
    local payload, err = verify_token_signature()
    if not payload then
        return nil, nil, err
    end

    local passwd_table, user_err = read_user_record()
    if not passwd_table then
        return nil, nil, user_err
    end

    if payload.tv ~= (tonumber(passwd_table.token_version) or 0) then
        return nil, nil, 'token version mismatch'
    end
    if payload.ip ~= get_client_ip() then
        return nil, nil, 'token ip mismatch'
    end
    if payload.uah ~= md5(ngx.var.http_user_agent or '') then
        return nil, nil, 'token ua mismatch'
    end

    local revoked = passwd_table.revoked
    if type(revoked) == 'table' then
        for i = 1, #revoked do
            local entry = revoked[i]
            if type(entry) == 'table' and entry.jti == payload.jti then
                return nil, nil, 'token revoked'
            end
        end
    end

    return payload, passwd_table
end

-- 将当前 token 的 jti 追加到撤销名单，仅使当前 token 失效
local function revoke_auth_token(payload)
    local lock = acquire_user_lock()
    if lock == false then
        return false, 'user store busy'
    end

    local passwd_table, read_err = read_user_record()
    if not passwd_table then
        release_user_lock(lock)
        return false, read_err
    end

    -- token_version 已变化时 token 本身已失效，无需再写撤销名单
    if payload.tv ~= (tonumber(passwd_table.token_version) or 0) then
        release_user_lock(lock)
        return true
    end

    local now = ngx.time()
    local revoked = {}
    if type(passwd_table.revoked) == 'table' then
        for i = 1, #passwd_table.revoked do
            local entry = passwd_table.revoked[i]
            if type(entry) == 'table' and type(entry.jti) == 'string' and entry.jti ~= payload.jti
                and tonumber(entry.exp) and tonumber(entry.exp) > now then
                revoked[#revoked + 1] = { jti = entry.jti, exp = tonumber(entry.exp) }
            end
        end
    end
    revoked[#revoked + 1] = { jti = payload.jti, exp = payload.exp }
    passwd_table.revoked = revoked

    local wrote, write_err = write_string_to_file_atomic(PASSWORD_PATH, cjson_encode(passwd_table))
    release_user_lock(lock)
    if not wrote then
        return false, write_err
    end
    return true
end

-- 验证请求中的 AuthToken
function _M.check_auth_token()
    local payload, _, err = verify_auth_token()
    if not payload then
        ngx.log(ngx.INFO, 'waf user auth token invalid: ', tostring(err))
        return false
    end
    return true
end

-- 设置浏览器 cookie: authtoken（HS256 签名，不依赖共享字典，reload/重启后有效）
function _M.set_auth_token(token_version)
    if not signing_key then
        ngx.log(ngx.ERR, 'waf user set auth token failed: signing key unavailable')
        return false
    end

    local jti, rand_err = new_token_id()
    if not jti then
        ngx.log(ngx.ERR, 'waf user set auth token failed: ', tostring(rand_err))
        return false
    end

    local time = ngx.time()
    local exp_time = time + AUTH_TOKEN_EXPIRE_TIME
    local authtoken, err = auth_token.issue(signing_key, {
        tv = tonumber(token_version) or 0,
        jti = jti,
        iat = time,
        exp = exp_time,
        ip = get_client_ip(),
        uah = md5(ngx.var.http_user_agent or ''),
    })
    if not authtoken then
        ngx.log(ngx.ERR, 'waf user set auth token failed: ', tostring(err))
        return false
    end

    local access_token = ngx.cookie_time(exp_time)
    ngx.header['Set-Cookie'] = { 'waf_authtoken=' .. authtoken .. '; path=/; HttpOnly; SameSite=Lax; Expires=' .. access_token }
    return true
end

-- 清除浏览器 cookie: authtoken
function _M.clear_auth_token()
    ngx.header['Set-Cookie'] = { 'waf_authtoken=; path=/; HttpOnly; SameSite=Lax; Expires=Thu, 01-Jan-1970 00:00:00 GMT' }
end

function _M.do_request()
    local response = { code = 200, data = {}, msg = "" }
    local uri = ngx.var.uri
    local current_user

    if uri ~= '/user/login' and uri ~= '/user/logout' then
        local payload, passwd_table, err = verify_auth_token()
        if not payload then
            response.code = 401
            response.msg = 'User not logged in'
            ngx.status = 401
            ngx.log(ngx.INFO, 'waf user auth token invalid: ', tostring(err))
            ngx.say(cjson_encode(response))
            ngx.exit(401)
            return
        end
        current_user = passwd_table
    end

    if uri == "/user/login" then
        ngx.req.read_body()
        local args, err = ngx.req.get_post_args()

        if args then
            local username = args['username'] or ''
            local password = args['password'] or ''

            if username == '' then
                response.code = 201
                response.msg = '用户名或密码错误'
                ngx.log(ngx.ERR, 'waf user login failed,empty username')
            elseif password == '' then
                response.code = 201
                response.msg = '用户名或密码错误'
                ngx.log(ngx.ERR, 'waf user login failed,empty password')
            else
                local passwd_table, read_err = read_user_record()
                if not passwd_table then
                    response.code = 500
                    response.msg = read_err
                else
                    local uname = passwd_table.username
                    local upasswd = passwd_table.password
                    local salt = passwd_table.salt

                    local ok, needs_rehash, verify_err
                    if username == uname then
                        ok, needs_rehash, verify_err = password_util.verify(password, upasswd, salt)
                    end

                    if username ~= uname or not ok then
                        response.code = 201
                        response.msg = '用户名或密码错误'
                        ngx.log(ngx.ERR, 'waf user login failed,wrong username or password')
                        if verify_err then
                            ngx.log(ngx.ERR, 'waf user password verify failed: ', tostring(verify_err))
                        end
                    else
                        -- 旧 MD5 记录在登录成功后透明升级为 scrypt，并删除旧 salt 字段
                        if needs_rehash then
                            local new_hash, hash_err = password_util.hash(password)
                            if not new_hash then
                                ngx.log(ngx.ERR, 'waf user password rehash failed: ', tostring(hash_err))
                            else
                                local lock = acquire_user_lock()
                                if lock == false then
                                    ngx.log(ngx.WARN, 'waf user password rehash skipped: user store busy')
                                else
                                    local latest, latest_err = read_user_record()
                                    if latest and latest.username == uname and latest.password == upasswd
                                        and latest.salt == salt then
                                        latest.password = new_hash
                                        latest.salt = nil
                                        latest.token_version = tonumber(latest.token_version) or 0
                                        local wrote, write_err =
                                            write_string_to_file_atomic(PASSWORD_PATH, cjson_encode(latest))
                                        if wrote then
                                            passwd_table = latest
                                        else
                                            ngx.log(ngx.ERR, 'waf user password rehash save failed: ', tostring(write_err))
                                        end
                                    elseif latest and (latest.username ~= uname or latest.password ~= upasswd) then
                                        -- 校验期间账号已被改密/改名，本次登录作废
                                        ok = false
                                    else
                                        ngx.log(ngx.ERR, 'waf user password rehash skipped: ', tostring(latest_err))
                                    end
                                    release_user_lock(lock)
                                end
                            end
                        end

                        if not ok then
                            response.code = 201
                            response.msg = '用户名或密码错误'
                        elseif _M.set_auth_token(passwd_table.token_version or 0) then
                            ngx.log(ngx.INFO, 'waf user login')
                        else
                            response.code = 500
                            response.msg = '创建登录会话失败'
                        end
                    end
                end
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/user/info" then
        response.data = { username = current_user.username }
    elseif uri == "/user/account/update" then
        ngx.req.read_body()
        local args, err = ngx.req.get_post_args()

        if not args then
            response.code = 500
            response.msg = err
        else
            local username = trim(arg_string(args, 'username'))
            local currentPassword = arg_string(args, 'currentPassword')
            local newPassword = arg_string(args, 'newPassword')
            local confirmPassword = arg_string(args, 'confirmPassword')

            local passwd_table, read_err = read_user_record()
            if not passwd_table then
                response.code = 500
                response.msg = read_err
            else
                local password_ok, password_msg = check_new_password(newPassword, confirmPassword, username, currentPassword)
                local current_username = passwd_table.username
                local current_hash = passwd_table.password
                local current_salt = passwd_table.salt
                local current_version = tonumber(passwd_table.token_version) or 0

                if currentPassword == '' then
                    response.code = 201
                    response.msg = '当前密码不能为空'
                elseif not password_util.verify(currentPassword, current_hash, current_salt) then
                    response.code = 201
                    response.msg = '当前密码错误'
                elseif not is_valid_username(username) then
                    response.code = 201
                    response.msg = '用户名需为 3-20 位字母、数字或下划线'
                elseif not password_ok then
                    response.code = 201
                    response.msg = password_msg
                elseif username == current_username and newPassword == '' then
                    response.code = 201
                    response.msg = '账号信息未发生变化'
                else
                    local new_hash, hash_err
                    if newPassword ~= '' then
                        new_hash, hash_err = password_util.hash(newPassword)
                    end

                    if newPassword ~= '' and not new_hash then
                        response.code = 500
                        response.msg = '生成密码哈希失败：' .. tostring(hash_err)
                        ngx.log(ngx.ERR, 'waf user password hash failed: ', tostring(hash_err))
                    else
                        local lock = acquire_user_lock()
                        if lock == false then
                            response.code = 500
                            response.msg = '账号信息正在更新，请稍后重试'
                        else
                            local latest, latest_err = read_user_record()
                            if not latest then
                                response.code = 500
                                response.msg = latest_err
                            elseif latest.username ~= current_username or latest.password ~= current_hash
                                or latest.salt ~= current_salt
                                or (tonumber(latest.token_version) or 0) ~= current_version then
                                response.code = 201
                                response.msg = '账号信息已变化，请重新登录后再试'
                            else
                                latest.username = username
                                if new_hash then
                                    latest.password = new_hash
                                    latest.salt = nil
                                end
                                -- 账号或密码变更后旧 token 全部失效
                                latest.token_version = current_version + 1
                                latest.revoked = nil
                                local wrote, write_err = write_string_to_file_atomic(PASSWORD_PATH, cjson_encode(latest))
                                if wrote then
                                    _M.clear_auth_token()
                                    response.msg = '账号信息已更新，请重新登录'
                                    ngx.log(ngx.INFO, 'waf user account updated')
                                else
                                    response.code = 500
                                    response.msg = '保存失败：' .. tostring(write_err)
                                    ngx.log(ngx.ERR, 'waf user account update failed: ', tostring(write_err))
                                end
                            end
                            release_user_lock(lock)
                        end
                    end
                end
            end
        end
    elseif uri == "/user/password/update" then
        ngx.req.read_body()
        local args, err = ngx.req.get_post_args()

        if not args then
            response.code = 500
            response.msg = err
        else
            local oldPassword = arg_string(args, 'oldPassword')
            local newPassword = arg_string(args, 'newPassword')

            if oldPassword == '' then
                response.code = 201
                response.msg = '旧密码不能为空'
                ngx.log(ngx.ERR, 'waf user password update failed,empty old password')
            elseif newPassword == '' then
                response.code = 201
                response.msg = '新密码不能为空'
                ngx.log(ngx.ERR, 'waf user password update failed,empty new password')
            else
                local passwd_table, read_err = read_user_record()
                if not passwd_table then
                    response.code = 500
                    response.msg = read_err
                else
                    local current_username = passwd_table.username
                    local current_hash = passwd_table.password
                    local current_salt = passwd_table.salt
                    local current_version = tonumber(passwd_table.token_version) or 0

                    if not password_util.verify(oldPassword, current_hash, current_salt) then
                        response.code = 201
                        response.msg = '旧密码错误'
                    else
                        local password_ok, password_msg =
                            check_new_password(newPassword, newPassword, current_username, oldPassword)
                        if not password_ok then
                            response.code = 201
                            response.msg = password_msg
                        else
                            local new_hash, hash_err = password_util.hash(newPassword)
                            if not new_hash then
                                response.code = 500
                                response.msg = '生成密码哈希失败：' .. tostring(hash_err)
                                ngx.log(ngx.ERR, 'waf user password hash failed: ', tostring(hash_err))
                            else
                                local lock = acquire_user_lock()
                                if lock == false then
                                    response.code = 500
                                    response.msg = '账号信息正在更新，请稍后重试'
                                else
                                    local latest, latest_err = read_user_record()
                                    if not latest then
                                        response.code = 500
                                        response.msg = latest_err
                                    elseif latest.username ~= current_username or latest.password ~= current_hash
                                        or latest.salt ~= current_salt
                                        or (tonumber(latest.token_version) or 0) ~= current_version then
                                        response.code = 201
                                        response.msg = '账号信息已变化，请重新登录后再试'
                                    else
                                        latest.password = new_hash
                                        latest.salt = nil
                                        -- 改密后该账号全部旧 token 失效
                                        latest.token_version = current_version + 1
                                        latest.revoked = nil
                                        local wrote, write_err =
                                            write_string_to_file_atomic(PASSWORD_PATH, cjson_encode(latest))
                                        if wrote then
                                            _M.clear_auth_token()
                                            response.msg = '密码已更新，请重新登录'
                                            ngx.log(ngx.INFO, 'waf user password updated')
                                        else
                                            response.code = 500
                                            response.msg = '保存失败：' .. tostring(write_err)
                                            ngx.log(ngx.ERR, 'waf user password update failed: ', tostring(write_err))
                                        end
                                    end
                                    release_user_lock(lock)
                                end
                            end
                        end
                    end
                end
            end
        end
    elseif uri == "/user/logout" then
        -- 签名有效的 token 写入撤销名单，仅使当前 token 失效（即使 IP/UA 已变化也撤销）
        -- 无效/已过期 token 直接清 cookie
        local payload = verify_token_signature()
        if payload then
            local revoked_ok, revoke_err = revoke_auth_token(payload)
            if revoked_ok then
                _M.clear_auth_token()
                ngx.log(ngx.INFO, 'waf user logout')
            else
                response.code = 500
                response.msg = '退出登录失败：' .. tostring(revoke_err)
                ngx.log(ngx.ERR, 'waf user logout revoke failed: ', tostring(revoke_err))
            end
        else
            _M.clear_auth_token()
        end
    end

    ngx.say(cjson_encode(response))
end

return _M
