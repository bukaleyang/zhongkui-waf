-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com
-- 人机验证会话快照索引（后台列表数据源）：只存展示字段，共享字典 / Redis 双后端，异常只影响列表。

local cjson = require "cjson.safe"
local config = require "config"
local constants = require "constants"
local redis_cli = require "redis_cli"

local tonumber = tonumber
local tostring = tostring
local type = type
local pcall = pcall
local sub = string.sub
local byte = string.byte
local sort = table.sort
local unpack = unpack
local floor = math.floor
local max = math.max
local min = math.min
local concat = table.concat

local _M = {}

local DICT_NAME = "dict_captcha_session"
local PASS_RETENTION_SECONDS = 300
local COOLDOWN_SECONDS = 60
local DEFAULT_PAGE_SIZE = 10
local MAX_PAGE_SIZE = 100
local MAX_FETCH_RECORDS = 5000

local REDIS_VALUE_PREFIX = constants.KEY_CAPTCHA_SESSION_PREFIX
local REDIS_INDEX_KEY = constants.KEY_CAPTCHA_SESSION_INDEX

local MAX_IP_LEN = 64
local MAX_HOST_LEN = 128
local MAX_UA_LEN = 256
local MAX_REASON_LEN = 120
local MAX_GEO_LEN = 64
local REDIS_MGET_BATCH = 500

local VALID_STATUS = { pending = true, passed = true, cooldown = true }

local function is_redis()
    return config.is_system_option_on("redis")
end

-- 按字节上限截断 UTF-8，避免截断在多字节字符中间（cjson 会校验 UTF-8）
local function truncate_utf8(s, max_bytes)
    s = tostring(s or "")
    if #s <= max_bytes then
        return s
    end
    local cut = max_bytes
    while cut > 0 do
        local b = byte(s, cut + 1)
        if b == nil or b < 0x80 or b >= 0xC0 then
            break
        end
        cut = cut - 1
    end
    if cut <= 0 then
        return ""
    end
    return sub(s, 1, cut)
end

local function decode_record(raw)
    if type(raw) ~= "string" or raw == "" then
        return nil
    end
    local rec = cjson.decode(raw)
    if type(rec) ~= "table" then
        return nil
    end
    return rec
end

local function entity_name(entity)
    if type(entity) ~= "table" then
        return ""
    end
    local names = entity.names
    if type(names) ~= "table" then
        return ""
    end
    local name = names["zh-CN"]
    if type(name) ~= "string" or name == "" then
        name = names["en"]
    end
    if type(name) ~= "string" then
        return ""
    end
    return truncate_utf8(name, MAX_GEO_LEN)
end

-- 地理位置取 ngx.ctx.geoip（waf.lua 已写入，中文名优先）
local function geo_from_ctx()
    local g = ngx.ctx and ngx.ctx.geoip
    if type(g) ~= "table" then
        return "", "", "", ""
    end
    local country = type(g.country) == "table" and g.country or {}
    local province = type(g.province) == "table" and g.province or {}
    local city = type(g.city) == "table" and g.city or {}
    local cc = country.iso_code
    if type(cc) ~= "string" or cc == "" then
        -- 内网/未知实体的 iso_code 挂在 names 里
        local cnames = type(country.names) == "table" and country.names or nil
        cc = cnames and type(cnames.iso_code) == "string" and cnames.iso_code or ""
    end
    return truncate_utf8(cc, 16), entity_name(country), entity_name(province), entity_name(city)
end

local function build_geo_text(rec)
    local parts = {}
    local seen = {}
    local values = { rec.country, rec.province, rec.city }
    for i = 1, #values do
        local v = tostring(values[i] or "")
        if v ~= "" and v ~= "未知" and v ~= "unknown" and v ~= "Unknown" and not seen[v] then
            seen[v] = true
            parts[#parts + 1] = v
        end
    end
    if #parts == 0 then
        return "-"
    end
    return concat(parts, " / ")
end

local function fmt_ts(ts)
    ts = tonumber(ts)
    if not ts or ts <= 0 then
        return ""
    end
    return os.date("%Y-%m-%d %H:%M:%S", ts)
end

-- ---------------------------------------------------------------------------
-- Redis 后端（复用 redis_cli 的连接池；写/查均用 pipeline 减少往返）
-- ---------------------------------------------------------------------------

-- pipeline 中单条命令失败时 res 仍为 table，失败项形如 {false, err}，需逐项检查
local function pipeline_error(results)
    if type(results) ~= "table" then
        return nil
    end
    for i = 1, #results do
        local r = results[i]
        if type(r) == "table" and r[1] == false then
            return tostring(r[2] or "redis_cmd_failed")
        end
    end
    return nil
end

local function redis_save(sid, json, ttl, expire_at, now)
    local red = redis_cli.get_connection()
    if not red then
        return nil, "redis_unavailable"
    end
    local value_key = REDIS_VALUE_PREFIX .. sid
    red:init_pipeline()
    red:set(value_key, json, "EX", ttl)
    red:zadd(REDIS_INDEX_KEY, expire_at, sid)
    red:zremrangebyscore(REDIS_INDEX_KEY, "-inf", now)
    local res, err = red:commit_pipeline()
    redis_cli.close_connection(red)
    if not res then
        return nil, err or "redis_pipeline_failed"
    end
    local perr = pipeline_error(res)
    if perr then
        return nil, perr
    end
    return true
end

local function redis_load_all(now)
    local red = redis_cli.get_connection()
    if not red then
        return nil, "redis_unavailable"
    end
    red:init_pipeline()
    red:zremrangebyscore(REDIS_INDEX_KEY, "-inf", now)
    red:zrevrange(REDIS_INDEX_KEY, 0, MAX_FETCH_RECORDS - 1)
    local res, err = red:commit_pipeline()
    redis_cli.close_connection(red)
    if not res then
        return nil, err or "redis_pipeline_failed"
    end
    local perr = pipeline_error(res)
    if perr then
        return nil, perr
    end
    local members = res[2]
    if type(members) ~= "table" then
        return {}
    end

    local keys = {}
    for i = 1, #members do
        if type(members[i]) == "string" then
            keys[#keys + 1] = REDIS_VALUE_PREFIX .. members[i]
        end
    end
    if #keys == 0 then
        return {}
    end

    local records = {}
    for first = 1, #keys, REDIS_MGET_BATCH do
        local last = min(first + REDIS_MGET_BATCH - 1, #keys)
        local batch = {}
        for i = first, last do
            batch[#batch + 1] = keys[i]
        end
        local r = redis_cli.get_connection()
        if not r then
            return nil, "redis_unavailable"
        end
        local vals, merr = r:mget(unpack(batch))
        redis_cli.close_connection(r)
        if not vals then
            return nil, merr or "redis_mget_failed"
        end
        for i = 1, #vals do
            local v = vals[i]
            if type(v) == "string" then
                local rec = decode_record(v)
                if rec then
                    records[#records + 1] = rec
                end
            end
        end
    end
    return records
end

-- ---------------------------------------------------------------------------
-- 记录读写
-- ---------------------------------------------------------------------------

local function read_record(sid)
    local now = ngx.time()
    local rec
    if is_redis() then
        local raw = redis_cli.get(REDIS_VALUE_PREFIX .. sid)
        if not raw then
            return nil
        end
        rec = decode_record(raw)
    else
        local dict = ngx.shared[DICT_NAME]
        if not dict then
            return nil
        end
        rec = decode_record(dict:get(sid))
    end
    if not rec then
        return nil
    end
    -- expire_at 兜底：共享字典 TTL 边界可能滞后，过期记录按不存在处理
    local expire_at = tonumber(rec.expire_at)
    if expire_at and expire_at <= now then
        return nil
    end
    return rec
end

local function save_record(sid, rec, ttl)
    ttl = floor(tonumber(ttl) or 0)
    if ttl <= 0 then
        return nil, "expired"
    end
    local json, err = cjson.encode(rec)
    if not json then
        return nil, err or "encode_failed"
    end
    local now = ngx.time()
    if is_redis() then
        return redis_save(sid, json, ttl, tonumber(rec.expire_at) or (now + ttl), now)
    end
    local dict = ngx.shared[DICT_NAME]
    if not dict then
        return nil, "no_dict"
    end
    return dict:set(sid, json, ttl)
end

local function apply_patch(rec, patch)
    if patch.fail_count ~= nil then
        rec.fail_count = tonumber(patch.fail_count) or rec.fail_count
    end
    if patch.max_fail ~= nil then
        rec.max_fail = tonumber(patch.max_fail) or rec.max_fail
    end
    if patch.score ~= nil then
        rec.score = tonumber(patch.score)
    end
end

-- 首次真正下发挑战页：新建（或覆盖旧结束记录为）验证中会话
function _M.start(sid, opts)
    if type(sid) ~= "string" or sid == "" then
        return nil, "invalid_sid"
    end
    opts = type(opts) == "table" and opts or {}
    local now = ngx.time()
    local verify_window = floor(tonumber(opts.verify_window) or 300)
    if verify_window < 1 then
        verify_window = 1
    end
    local cc, country, province, city = geo_from_ctx()
    local rec = {
        sid = sid,
        ip = truncate_utf8(opts.ip or "", MAX_IP_LEN),
        host = truncate_utf8(opts.host or "", MAX_HOST_LEN),
        site_id = tonumber(opts.site_id) or 0,
        ua = truncate_utf8(opts.ua or "", MAX_UA_LEN),
        cc = cc,
        country = country,
        province = province,
        city = city,
        status = "pending",
        fail_count = 0,
        max_fail = tonumber(opts.max_fail) or 0,
        created_at = now,
        updated_at = now,
        expire_at = now + verify_window,
    }
    return save_record(sid, rec, verify_window)
end

-- 验证未通过/要求重试：保留验证中状态，刷新失败次数与最近判定
function _M.update(sid, patch)
    patch = type(patch) == "table" and patch or {}
    local rec = read_record(sid)
    if not rec or rec.status ~= "pending" then
        return nil, "not_found"
    end
    local now = ngx.time()
    local ttl = (tonumber(rec.expire_at) or 0) - now
    if ttl <= 0 then
        return nil, "expired"
    end
    apply_patch(rec, patch)
    if patch.reason ~= nil then
        rec.reason = truncate_utf8(patch.reason, MAX_REASON_LEN)
    end
    rec.last_result = patch.last_result or "fail"
    rec.verify_at = now
    rec.updated_at = now
    return save_record(sid, rec, ttl)
end

-- 验证通过：置为已通过并保留 PASS_RETENTION_SECONDS
function _M.pass(sid, patch)
    patch = type(patch) == "table" and patch or {}
    local rec = read_record(sid)
    if not rec or rec.status ~= "pending" then
        return nil, "not_found"
    end
    local now = ngx.time()
    rec.status = "passed"
    rec.last_result = "success"
    rec.reason = "验证通过"
    apply_patch(rec, patch)
    rec.verify_at = now
    rec.updated_at = now
    rec.cooldown_until = nil
    rec.expire_at = now + PASS_RETENTION_SECONDS
    return save_record(sid, rec, PASS_RETENTION_SECONDS)
end

-- 可计次失败达到上限：置为冷却中并保留冷却时长
function _M.cooldown(sid, patch)
    patch = type(patch) == "table" and patch or {}
    local rec = read_record(sid)
    if not rec or rec.status ~= "pending" then
        return nil, "not_found"
    end
    local now = ngx.time()
    local duration = floor(tonumber(patch.cooldown_seconds) or COOLDOWN_SECONDS)
    if duration < 1 then
        duration = COOLDOWN_SECONDS
    end
    rec.status = "cooldown"
    rec.last_result = "fail"
    apply_patch(rec, patch)
    if patch.reason ~= nil then
        rec.reason = truncate_utf8(patch.reason, MAX_REASON_LEN)
    end
    rec.verify_at = now
    rec.updated_at = now
    rec.cooldown_until = now + duration
    rec.expire_at = now + duration
    return save_record(sid, rec, duration)
end

-- ---------------------------------------------------------------------------
-- 列表查询
-- ---------------------------------------------------------------------------

local function load_all_records(now)
    if is_redis() then
        return redis_load_all(now)
    end
    local dict = ngx.shared[DICT_NAME]
    if not dict then
        return nil, "no_dict"
    end
    local ok, keys = pcall(function()
        return dict:get_keys(0)
    end)
    if not ok or type(keys) ~= "table" then
        return nil, "dict_keys_failed"
    end
    local records = {}
    for i = 1, #keys do
        local rec = decode_record(dict:get(keys[i]))
        if rec then
            records[#records + 1] = rec
        end
    end
    return records
end

local function unavailable_message(err)
    if err == "no_dict" then
        return "会话索引未启用：缺少共享字典 dict_captcha_session（请在 nginx 配置中添加并 reload）"
    end
    if err == "redis_unavailable" or err == "redis_pipeline_failed" or err == "redis_mget_failed" then
        return "会话索引不可用：Redis 读取失败，请检查 Redis 连接"
    end
    return "会话索引读取失败" .. (type(err) == "string" and err ~= "" and ("：" .. err) or "")
end

local function public_row(rec, now)
    local expire_at = tonumber(rec.expire_at) or now
    return {
        ip = tostring(rec.ip or ""),
        host = tostring(rec.host or ""),
        site_id = tonumber(rec.site_id) or 0,
        ua = tostring(rec.ua or ""),
        cc = tostring(rec.cc or ""),
        country = tostring(rec.country or ""),
        province = tostring(rec.province or ""),
        city = tostring(rec.city or ""),
        geo_text = build_geo_text(rec),
        status = tostring(rec.status or ""),
        fail_count = tonumber(rec.fail_count) or 0,
        max_fail = tonumber(rec.max_fail) or 0,
        last_result = tostring(rec.last_result or ""),
        score = tonumber(rec.score),
        reason = tostring(rec.reason or ""),
        created_at = tonumber(rec.created_at) or 0,
        updated_at = tonumber(rec.updated_at) or 0,
        verify_at = tonumber(rec.verify_at),
        expire_at = expire_at,
        cooldown_until = tonumber(rec.cooldown_until),
        created_at_text = fmt_ts(rec.created_at),
        updated_at_text = fmt_ts(rec.updated_at),
        verify_at_text = fmt_ts(rec.verify_at),
        remaining = max(0, expire_at - now),
    }
end

function _M.list(params)
    params = type(params) == "table" and params or {}
    local now = ngx.time()

    local page = floor(tonumber(params.page) or 1)
    if not (page >= 1 and page < math.huge) then
        page = 1
    end
    local limit = floor(tonumber(params.limit) or DEFAULT_PAGE_SIZE)
    if not (limit >= 1) then
        limit = DEFAULT_PAGE_SIZE
    elseif limit > MAX_PAGE_SIZE then
        limit = MAX_PAGE_SIZE
    end
    local site_id = tonumber(params.site_id) or 0
    if not (site_id >= 0 and site_id < math.huge) then
        site_id = 0
    end
    local status = params.status
    if not VALID_STATUS[status] then
        status = nil
    end
    local ip_filter = tostring(params.ip or ""):lower()
    if #ip_filter > MAX_IP_LEN then
        ip_filter = sub(ip_filter, 1, MAX_IP_LEN)
    end

    local counts = { pending = 0, passed = 0, cooldown = 0 }
    local records, err = load_all_records(now)
    if not records then
        return {
            data = {},
            total = 0,
            page = page,
            limit = limit,
            counts = counts,
            now = now,
            available = false,
            msg = unavailable_message(err),
        }
    end

    -- 站点/IP 过滤后统计各状态数量，状态筛选只作用于列表
    local filtered = {}
    for i = 1, #records do
        local rec = records[i]
        local rec_status = rec.status
        local expire_at = tonumber(rec.expire_at) or 0
        if VALID_STATUS[rec_status] and expire_at > now then
            local keep = true
            if site_id > 0 and (tonumber(rec.site_id) or 0) ~= site_id then
                keep = false
            end
            if keep and ip_filter ~= "" then
                local rip = tostring(rec.ip or ""):lower()
                if sub(rip, 1, #ip_filter) ~= ip_filter then
                    keep = false
                end
            end
            if keep then
                counts[rec_status] = counts[rec_status] + 1
                if not status or rec_status == status then
                    filtered[#filtered + 1] = rec
                end
            end
        end
    end

    -- 最近活动优先，其余字段保证排序稳定、翻页结果确定
    sort(filtered, function(a, b)
        local au, bu = tonumber(a.updated_at) or 0, tonumber(b.updated_at) or 0
        if au ~= bu then
            return au > bu
        end
        local ac, bc = tonumber(a.created_at) or 0, tonumber(b.created_at) or 0
        if ac ~= bc then
            return ac > bc
        end
        local ai, bi = tostring(a.ip or ""), tostring(b.ip or "")
        if ai ~= bi then
            return ai < bi
        end
        local ah, bh = tostring(a.host or ""), tostring(b.host or "")
        if ah ~= bh then
            return ah < bh
        end
        local aua, bua = tostring(a.ua or ""), tostring(b.ua or "")
        if aua ~= bua then
            return aua < bua
        end
        return tostring(a.sid or "") < tostring(b.sid or "")
    end)

    local total = #filtered
    local first = (page - 1) * limit + 1
    local last = min(first + limit - 1, total)
    local rows = {}
    for i = first, last do
        rows[#rows + 1] = public_row(filtered[i], now)
    end

    return {
        data = rows,
        total = total,
        page = page,
        limit = limit,
        counts = counts,
        now = now,
        available = true,
        msg = "",
    }
end

return _M
