-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2023 bukale bukale2022@163.com

local cjson = require "cjson"
local config = require "config"
local file = require "file_utils"
local ip_utils = require "ip_utils"
local aes = require "lib.aes"

local md5 = ngx.md5
local upper = string.upper
local sub = string.sub

local random = math.random
local get_system_config = config.get_system_config
local read_file_to_string = file.read_file_to_string
local write_string_to_file_atomic = file.write_string_to_file_atomic
local get_client_ip = ip_utils.get_client_ip

local cjson_decode = cjson.decode
local cjson_encode = cjson.encode

local secret = get_system_config("secret")

local _M = {}

local PASSWORD_PATH = config.ZHONGKUI_PATH .. '/admin/admin/data/user.json'
local SALT_LENGTH = 20
local AUTH_TOKEN_EXPIRE_TIME = 1800

-- 生成指定长度的随机盐
local function generate_salt(length)
    local salt_chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    local char_length = #salt_chars
    local salt = ""

    for i = 1, length do
        local random_index = random(1, char_length)
        salt = salt .. sub(salt_chars, random_index, random_index)
    end

    return salt
end

-- 对密码进行加密
local function encrypt_password(password, salt)
    return upper(md5(md5(password .. salt)))
end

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

-- 验证请求中的AuthToken
function _M.check_auth_token()
    local authtoken = ngx.var.cookie_waf_authtoken

    if authtoken then
        local ip =  get_client_ip()
        local ua = ngx.var.http_user_agent or ''
        local salt = sub(md5(ip .. ua .. secret), 1, 8)

        local token_json = aes.decrypt(secret, authtoken, salt)
        if token_json then
            local token = cjson_decode(token_json)
            local exp_time = token.exp_time
            local time = ngx.time()

            if time < exp_time then
                return true
            else
                ngx.log(ngx.INFO, 'waf user login timeout')
                return false
            end
        else
            ngx.log(ngx.INFO, 'waf user auth token decrypt failed')
            return false
        end
    else
        ngx.log(ngx.INFO, 'waf user auth token not exists')
    end

    return false
end

-- 设置浏览器cookie:authtoken
function _M.set_auth_token()
    local ip =  get_client_ip()
    local ua = ngx.var.http_user_agent or ''
    local salt = sub(md5(ip .. ua .. secret), 1, 8)
    local time = ngx.time()

    local token = { ip = ip, ua = ua, token_time = time, exp_time = time + AUTH_TOKEN_EXPIRE_TIME }
    local authtoken = aes.encrypt(secret, cjson_encode(token), salt)

    local access_token = ngx.cookie_time(time + AUTH_TOKEN_EXPIRE_TIME)
    ngx.header['Set-Cookie'] = { 'waf_authtoken=' .. authtoken .. '; path=/; HttpOnly; SameSite=Lax; Expires=' .. access_token }
end

-- 清除浏览器cookie:authtoken
function _M.clear_auth_token()
    ngx.header['Set-Cookie'] = { 'waf_authtoken=; path=/; HttpOnly; SameSite=Lax; Expires=Thu, 01-Jan-1970 00:00:00 GMT' }
end

function _M.do_request()
    local response = { code = 200, data = {}, msg = "" }
    local uri = ngx.var.uri

    if uri ~= '/user/login' then
        if _M.check_auth_token() == false then
            response.code = 401
            response.msg = 'User not logged in'
            ngx.status = 401
            ngx.say(cjson_encode(response))
            ngx.exit(401)
            return
        end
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
                local json = read_file_to_string(PASSWORD_PATH)
                if json then
                    local passwd_table = cjson_decode(json)
                    local uname = passwd_table.username
                    local upasswd = passwd_table.password
                    local salt = passwd_table.salt
                    local passwd = encrypt_password(password, salt)

                    if username ~= uname or upasswd ~= passwd then
                        response.code = 201
                        response.msg = '用户名或密码错误'
                        ngx.log(ngx.ERR, 'waf user login failed,wrong username or password')
                    else
                        _M.set_auth_token()
                        ngx.log(ngx.INFO, 'waf user login')
                    end
                end
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/user/info" then
        local json = read_file_to_string(PASSWORD_PATH)
        if json then
            local passwd_table = cjson_decode(json)
            response.data = { username = passwd_table.username }
        else
            response.code = 500
            response.msg = '读取账号信息失败'
        end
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

            local json = read_file_to_string(PASSWORD_PATH)
            if not json then
                response.code = 500
                response.msg = '读取账号信息失败'
            else
                local passwd_table = cjson_decode(json)
                local salt = passwd_table.salt

                local password_ok, password_msg = check_new_password(newPassword, confirmPassword, username, currentPassword)

                if currentPassword == '' then
                    response.code = 201
                    response.msg = '当前密码不能为空'
                elseif encrypt_password(currentPassword, salt) ~= passwd_table.password then
                    response.code = 201
                    response.msg = '当前密码错误'
                elseif not is_valid_username(username) then
                    response.code = 201
                    response.msg = '用户名需为 3-20 位字母、数字或下划线'
                elseif not password_ok then
                    response.code = 201
                    response.msg = password_msg
                elseif username == passwd_table.username and newPassword == '' then
                    response.code = 201
                    response.msg = '账号信息未发生变化'
                else
                    passwd_table.username = username
                    if newPassword ~= '' then
                        local salt_new = generate_salt(SALT_LENGTH)
                        passwd_table.salt = salt_new
                        passwd_table.password = encrypt_password(newPassword, salt_new)
                    end

                    local ok, write_err = write_string_to_file_atomic(PASSWORD_PATH, cjson_encode(passwd_table))
                    if ok then
                        -- 账号或密码变更后强制重新登录
                        _M.clear_auth_token()
                        response.msg = '账号信息已更新，请重新登录'
                        ngx.log(ngx.INFO, 'waf user account updated')
                    else
                        response.code = 500
                        response.msg = '保存失败：' .. tostring(write_err)
                        ngx.log(ngx.ERR, 'waf user account update failed: ', tostring(write_err))
                    end
                end
            end
        end
    elseif uri == "/user/password/update" then
        ngx.req.read_body()
        local args, err = ngx.req.get_post_args()

        if args then
            local oldPassword = args['oldPassword'] or ''
            local newPassword = args['newPassword'] or ''

            if oldPassword == '' then
                response.code = 201
                response.msg = '旧密码不能为空'
                ngx.log(ngx.ERR, 'waf user password update failed,empty old password')
            elseif newPassword == '' then
                response.code = 201
                response.msg = '新密码不能为空'
                ngx.log(ngx.ERR, 'waf user password update failed,empty new password')
            else
                local json = read_file_to_string(PASSWORD_PATH)
                if json then
                    local passwd_table = cjson_decode(json)
                    local upasswd = passwd_table.password
                    local salt = passwd_table.salt
                    local passwd = encrypt_password(oldPassword, salt)

                    if upasswd == passwd then
                        local password_ok, password_msg = check_new_password(newPassword, newPassword, passwd_table.username, oldPassword)
                        if not password_ok then
                            response.code = 201
                            response.msg = password_msg
                        else
                            local salt_new = generate_salt(SALT_LENGTH)
                            local newPasswordStr = encrypt_password(newPassword, salt_new)
                            passwd_table.salt = salt_new
                            passwd_table.password = newPasswordStr
                            write_string_to_file_atomic(PASSWORD_PATH, cjson_encode(passwd_table))
                        end
                    else
                        response.code = 201
                        response.msg = '旧密码错误'
                    end
                end
            end
        else
            response.code = 500
            response.msg = err
        end
    elseif uri == "/user/logout" then
        _M.clear_auth_token()
    end

    ngx.say(cjson_encode(response))
end

return _M
