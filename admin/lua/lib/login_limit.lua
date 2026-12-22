-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- 管理后台登录限流
-- 状态放在共享字典 dict_admin_login，不写 user.json，不依赖 Redis。
-- 单管理员场景下以 IP 限流为主，账号级只做短时间冷却，避免被恶意永久锁死。

local md5 = ngx.md5
local type = type
local tostring = tostring
local tonumber = tonumber
local floor = math.floor

local _M = {}

-- 登录限流阈值：
-- 单 IP 登录请求：10 次 / 60 秒
local REQ_WINDOW = 60
local REQ_LIMIT = 10
-- 单 IP 登录失败：5 次 / 10 分钟，达到后封禁 IP 15 分钟
local FAIL_WINDOW = 600
local IP_FAIL_LIMIT = 5
local IP_BLOCK_TTL = 900
-- 同一账号跨 IP 失败：20 次 / 10 分钟，达到后账号冷却 60 秒
local ACCT_FAIL_LIMIT = 20
local ACCT_BLOCK_TTL = 60
-- 全局登录 scrypt 次数：60 次 / 60 秒，限制分布式请求占满单飞锁
local GLOBAL_REQ_LIMIT = 60
local GLOBAL_REQ_WINDOW = 60
-- scrypt 全局单飞锁（并发 1），避免并发登录同时占用大量 CPU/内存；
-- scrypt 约 0.4 秒/次，5 秒 TTL 用于 worker 异常退出时自动释放锁。
local VERIFY_LOCK_TTL = 5

local lock_counter = 0
local dict_missing_logged = false

local function get_dict()
    local dict = ngx.shared.dict_admin_login
    if not dict and not dict_missing_logged then
        dict_missing_logged = true
        ngx.log(ngx.ERR, "lua_shared_dict dict_admin_login not found, admin login rate limit disabled")
    end
    return dict
end

local function ip_text(ip)
    return tostring(ip or "unknown")
end

local function user_key(username)
    return md5(username or "")
end

local function safe_user(username)
    if type(username) ~= "string" then
        return ""
    end
    username = username:gsub("[%c]", "?")
    if #username > 64 then
        username = username:sub(1, 64)
    end
    return username
end

local function log_warn(reason, ip, username, extra)
    ngx.log(ngx.WARN, "admin login limit: reason=", reason,
        " ip=", ip_text(ip), " user=", safe_user(username),
        extra and (" " .. extra) or "")
end

local function remaining_ttl(dict, key, default_ttl)
    local ttl = floor(tonumber(dict:ttl(key)) or default_ttl)
    if ttl < 1 then
        ttl = 1
    end
    return ttl
end

-- 检查 IP 是否处于封禁期（失败 5 次后封禁 15 分钟）
function _M.check_ip(ip)
    local dict = get_dict()
    if not dict then
        return true
    end

    local key = "login:block:" .. ip_text(ip)
    if dict:get(key) then
        return false, remaining_ttl(dict, key, IP_BLOCK_TTL), "ip_block"
    end
    return true
end

-- 统计单 IP 所有登录请求（10 次 / 60 秒），限制脚本刷接口和 scrypt 消耗
function _M.hit_request(ip)
    local dict = get_dict()
    if not dict then
        return true
    end

    local key = "login:req:" .. ip_text(ip)
    local count, err = dict:incr(key, 1, 0, REQ_WINDOW)
    if not count then
        ngx.log(ngx.ERR, "admin login limit request incr failed: ", tostring(err))
        return true
    end

    if count > REQ_LIMIT then
        return false, remaining_ttl(dict, key, REQ_WINDOW), "ip_rate"
    end
    return true
end

-- 统计全局登录 scrypt 次数（60 次 / 60 秒），限制分布式请求占满单飞锁
function _M.hit_global_verify()
    local dict = get_dict()
    if not dict then
        return true
    end

    local key = "login:greq"
    local count, err = dict:incr(key, 1, 0, GLOBAL_REQ_WINDOW)
    if not count then
        ngx.log(ngx.ERR, "admin login limit global verify incr failed: ", tostring(err))
        return true
    end

    if count > GLOBAL_REQ_LIMIT then
        return false, remaining_ttl(dict, key, GLOBAL_REQ_WINDOW), "global_rate"
    end
    return true
end

-- 检查账号是否处于冷却期（按提交的用户名查找；跨 IP 失败 20 次后冷却 60 秒）
function _M.check_account(username)
    local dict = get_dict()
    if not dict then
        return true
    end

    local key = "login:ablock:" .. user_key(username)
    if dict:get(key) then
        return false, remaining_ttl(dict, key, ACCT_BLOCK_TTL), "account_cooldown"
    end
    return true
end

-- 记录一次登录失败：
-- 单 IP 10 分钟内失败 5 次 -> 封禁 IP 15 分钟；
-- 真实账号跨 IP 10 分钟内失败 20 次 -> 账号冷却 60 秒。
-- 只有提交的用户名和真实账号一致时才累计账号级失败，避免任意 key 写入。
function _M.record_failure(ip, username, actual_username)
    local dict = get_dict()
    if not dict then
        return
    end

    local ip_key = "login:fail:" .. ip_text(ip)
    local ip_count, ip_err = dict:incr(ip_key, 1, 0, FAIL_WINDOW)
    if not ip_count then
        ngx.log(ngx.ERR, "admin login limit ip failure incr failed: ", tostring(ip_err))
    elseif ip_count >= IP_FAIL_LIMIT then
        local blocked, block_err = dict:set("login:block:" .. ip_text(ip), true, IP_BLOCK_TTL)
        if blocked then
            dict:delete(ip_key)
            log_warn("ip_block", ip, username, "failures=" .. tostring(ip_count))
        else
            ngx.log(ngx.ERR, "admin login limit ip block set failed: ", tostring(block_err))
        end
    end

    if type(actual_username) == "string" and actual_username ~= ""
        and username == actual_username then
        local account_key = "login:afail:" .. user_key(actual_username)
        local account_count, account_err = dict:incr(account_key, 1, 0, FAIL_WINDOW)
        if not account_count then
            ngx.log(ngx.ERR, "admin login limit account failure incr failed: ", tostring(account_err))
        elseif account_count >= ACCT_FAIL_LIMIT then
            local blocked, block_err = dict:set("login:ablock:" .. user_key(actual_username), true, ACCT_BLOCK_TTL)
            if blocked then
                dict:delete(account_key)
                log_warn("account_cooldown", ip, username, "failures=" .. tostring(account_count))
            else
                ngx.log(ngx.ERR, "admin login limit account block set failed: ", tostring(block_err))
            end
        end
    end
end

-- 登录成功后清除该 IP 和该账号的失败计数
-- （请求频率计数不清零，避免靠周期性成功登录反复绕过 10 次/分钟限制）
function _M.record_success(ip, actual_username)
    local dict = get_dict()
    if not dict then
        return
    end

    dict:delete("login:fail:" .. ip_text(ip))
    if type(actual_username) == "string" and actual_username ~= "" then
        dict:delete("login:afail:" .. user_key(actual_username))
    end
end

-- 获取 scrypt 全局单飞锁（并发 1）；忙时返回 nil，由调用方返回 429
function _M.acquire_verify_slot()
    local dict = get_dict()
    if not dict then
        return true
    end

    lock_counter = lock_counter + 1
    local pid = (ngx.worker and ngx.worker.pid and ngx.worker.pid()) or 0
    local token = tostring(pid) .. ":" .. tostring(ngx.now()) .. ":" .. tostring(lock_counter)
    local ok, err = dict:add("login:verify:lock", token, VERIFY_LOCK_TTL)
    if ok then
        return token
    end

    if err == "exists" then
        return nil, remaining_ttl(dict, "login:verify:lock", VERIFY_LOCK_TTL), "verify_busy"
    end

    ngx.log(ngx.ERR, "admin login verify lock failed: ", tostring(err))
    return true
end

-- 释放 scrypt 单飞锁，只删除自己持有的锁
function _M.release_verify_slot(token)
    if type(token) ~= "string" then
        return
    end

    local dict = get_dict()
    if dict and dict:get("login:verify:lock") == token then
        dict:delete("login:verify:lock")
    end
end

return _M
