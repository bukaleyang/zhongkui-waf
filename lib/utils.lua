-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2024 bukale bukale2022@163.com

local timerat = ngx.timer.at
local every = ngx.timer.every

local _M = {}

-- 共享字典异常日志采样，避免内存不足等场景下每个请求都刷 error.log
local DICT_LOG_INTERVAL = 5
local DICT_INCR_MAX_RETRY = 3

local last_log_time = 0
local suppressed_logs = 0

local function log_dict_issue(level, message, key, detail)
    local now = ngx.now()
    if now - last_log_time < DICT_LOG_INTERVAL then
        suppressed_logs = suppressed_logs + 1
        return
    end

    ngx.log(level, message, ", key=", tostring(key), ", detail=", tostring(detail),
        ", suppressed=", suppressed_logs)
    last_log_time = now
    suppressed_logs = 0
end

local function resolve_ttl(ttl)
    if type(ttl) == 'function' then
        return ttl()
    end
    if type(ttl) == 'number' then
        return ttl
    end
end

function _M.start_timer(delay, callback, ...)
    local ok, err = timerat(delay, callback, ...)
    if not ok then
        ngx.log(ngx.ERR, "failed to create timer: ", err)
        return
    end

    return ok, err
end

function _M.start_timer_every(delay, callback, ...)
    local ok, err = every(delay, callback, ...)
    if not ok then
        ngx.log(ngx.ERR, "failed to create the timer: ", err)
        return
    end

    return ok, err
end

function _M.dict_incr(dict, key, ttl)
    local init_ttl = resolve_ttl(ttl)

    -- 不依赖 incr 的 init_ttl 参数：先 incr 热路径，键不存在时用带 TTL 的 add 抢占创建，
    -- 并发 add 失败（exists）后回到 incr 累加，既原子又不丢计数。
    -- 注意：两参数 incr 只返回新值（或 nil, err），不返回 forcible，淘汰告警只在 add 分支判断。
    local last_err
    for _ = 1, DICT_INCR_MAX_RETRY do
        local newval, err = dict:incr(key, 1)
        if newval then
            return newval
        end

        if err ~= 'not found' then
            log_dict_issue(ngx.ERR, "shared dict incr failed", key, err)
            return nil, err
        end

        local ok, add_err, add_forcible = dict:add(key, 1, init_ttl)
        if ok then
            if add_forcible then
                log_dict_issue(ngx.WARN, "shared dict forced eviction", key, "add")
            end
            return 1
        end

        if add_err ~= 'exists' then
            log_dict_issue(ngx.ERR, "shared dict add failed", key, add_err)
            return nil, add_err
        end

        last_err = add_err
    end

    log_dict_issue(ngx.ERR, "shared dict incr exceeded retry limit", key, last_err)
    return nil, last_err
end

function _M.dict_set(dict, key, value, ttl)
    return dict:set(key, value, ttl)
end

function _M.dict_get(dict, key)
    return dict:get(key)
end

return _M
