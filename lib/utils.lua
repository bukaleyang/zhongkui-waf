-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2024 bukale bukale2022@163.com

local timerat = ngx.timer.at
local every = ngx.timer.every

local _M = {}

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
    local init_ttl
    if type(ttl) == 'function' then
        init_ttl = ttl()
    elseif type(ttl) == 'number' then
        init_ttl = ttl
    end

    -- 通过 init/init_ttl 让首次创建计数键也成为原子操作，避免并发请求各自 set(1) 丢计数
    local newval, err = dict:incr(key, 1, 0, init_ttl)
    if newval then
        return newval
    end

    -- 兼容不支持 init 参数的旧字典实现
    if err == 'not found' then
        local ok, set_err = dict:set(key, 1, init_ttl)
        if ok then
            return 1
        end
        return nil, set_err
    end

    return nil, err
end

function _M.dict_set(dict, key, value, ttl)
    return dict:set(key, value, ttl)
end

function _M.dict_get(dict, key)
    return dict:get(key)
end

return _M
