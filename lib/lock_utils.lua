-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- 通用互斥锁工具：基于 lua-resty-lock 官方库与共享字典 dict_locks。
-- 适用于请求与 timer 上下文；调用方负责成对调用 release。
--   local lock, err = lock_utils.acquire("my:lock", { exptime = 60, timeout = 0 })
--   if not lock then ... end -- err == "timeout" 表示锁被占用
--   lock_utils.keepalive(lock, 60)
--   lock_utils.release(lock)

local resty_lock = require "resty.lock"

local _M = {}

local DEFAULT_DICT = "dict_locks"
local DEFAULT_EXPTIME = 30

-- opts: { dict, exptime, timeout, step, ratio, max_step }
-- 成功返回锁对象；失败返回 nil, 错误（"timeout" 表示锁被占用）
function _M.acquire(key, opts)
    opts = opts or {}
    local lock, err = resty_lock:new(opts.dict or DEFAULT_DICT, {
        timeout = opts.timeout or 0,
        exptime = opts.exptime or DEFAULT_EXPTIME,
        step = opts.step,
        ratio = opts.ratio,
        max_step = opts.max_step,
    })
    if not lock then
        return nil, err
    end
    local elapsed, acquire_err = lock:lock(key)
    if not elapsed then
        return nil, acquire_err or "timeout"
    end
    return lock
end

-- 续期；不传 exptime 则使用当前锁的 exptime
function _M.keepalive(lock, exptime)
    if lock then
        pcall(lock.expire, lock, exptime)
    end
end

function _M.release(lock)
    if lock then
        pcall(lock.unlock, lock)
    end
end

function _M.is_locked(key, dict_name)
    local dict = ngx.shared and ngx.shared[dict_name or DEFAULT_DICT]
    return dict ~= nil and dict:get(key) ~= nil
end

return _M
