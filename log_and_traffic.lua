-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2023 bukale bukale2022@163.com

local config = require "config"
local time = require "time"
local cjson = require "cjson.safe"
local stringutf8 = require "stringutf8"
local logger_factory = require "logger_factory"
local sql = require "sql"
local utils = require "utils"
local constants = require "constants"
local geoip = require "geoip"
local ip_utils = require "ip_utils"

local pairs = pairs
local ipairs = ipairs
local type = type
local pcall = pcall
local tostring = tostring
local upper = string.upper
local format = string.format
local sub = string.sub
local concat = table.concat
local floor = math.floor
local default_if_blank = stringutf8.default_if_blank
local sanitize_utf8 = stringutf8.sanitize_utf8
local quote_sql_str = ngx.quote_sql_str

local cjson_encode = cjson.encode

local is_system_option_on = config.is_system_option_on
local get_system_config = config.get_system_config
local write_sql_to_queue = sql.write_sql_to_queue

local LOG_PATH = config.LOG_PATH
local geoip_cfg = get_system_config('geoip') or {}
local language = geoip_cfg.language ~= '' and geoip_cfg.language or 'en'

-- 站点维度前缀，形如 s2:；未匹配到站点配置的请求为 0，只记全局
local site_id = config.get_site_id()
local site_prefix = site_id > 0 and ('s' .. tostring(site_id) .. ':') or nil

-- 写入 attack_log 的内容上限，可在 system.json 的 logLimit 中调整
local log_limit = get_system_config('logLimit')
local MAX_REQUEST_BODY_LEN = log_limit.maxRequestBodyLen
local MAX_RESPONSE_BODY_LEN = log_limit.maxResponseBodyLen
local MAX_HEADER_LEN = log_limit.maxHeaderLen

-- HTTP/2 下 ngx.req.raw_header() 不可用，改用解析后的请求头重建
local function get_raw_header()
    if (ngx.req.http_version() or 0) >= 2 then
        local headers = ngx.req.get_headers()   -- 默认最多 100 个
        local parts = { concat({ ngx.req.get_method(), ' ', ngx.var.request_uri or '', ' ',
                                 ngx.var.server_protocol or '' }) }

        for k, v in pairs(headers or {}) do
            if type(v) == 'table' then
                for _, val in ipairs(v) do
                    parts[#parts + 1] = k .. ': ' .. tostring(val)
                end
            else
                parts[#parts + 1] = k .. ': ' .. tostring(v)
            end
        end

        return concat(parts, '\r\n') .. '\r\n\r\n'
    end

    local ok, raw = pcall(ngx.req.raw_header)
    return ok and raw or ''
end

local function write_attack_log()
    local ctx = ngx.ctx
    local rule_table = ctx.rule_table
    local data = ctx.hit_data
    local action = ctx.action
    local rule = rule_table.rule
    local attack_type = rule_table.attackType
    local severity_level = rule_table.severityLevel
    local securityModule = ctx.module_name

    local request_id = ctx.request_id
    local geoip = ctx.geoip
    local realIp = ctx.ip
    local request_body = ctx.request_body
    local response_body = ctx.response_body

    local country = geoip.country
    local province = geoip.province
    local city = geoip.city

    local country_name = country.names[language] or 'unknown'
    local province_name = province.names[language] or 'unknown'
    local city_name = city.names[language] or 'unknown'
    local longitude = geoip.longitude
    local latitude = geoip.latitude
    local method = ngx.req.get_method()
    local url = ngx.var.request_uri
    local ua = ctx.ua
    local host = default_if_blank(ngx.var.server_name, 'unknown')
    local protocol = ngx.var.server_protocol
    local referer = ngx.var.http_referer
    local attackTime = ngx.localtime()

    if is_system_option_on("attackLog") then
        if get_system_config().attackLog.jsonFormat == "on" then
            local log_table = {
                request_id = request_id,
                attack_type = attack_type,
                ip = realIp,
                ip_country = country_name,
                ip_province = province_name,
                ip_city = city_name,
                ip_longitude = longitude,
                ip_latitude = latitude,
                attack_time = attackTime,
                http_method = method,
                server = host,
                request_uri = url,
                request_protocol = protocol,
                request_data = data or '',
                user_agent = ua,
                hit_rule = rule,
                action = action
            }
            local log_str, err = cjson_encode(log_table)
            if log_str then
                local host_logger = logger_factory.get_logger(LOG_PATH, host, true)
                host_logger:log(log_str .. '\n')
            else
                ngx.log(ngx.ERR, "failed to encode json: ", err)
            end
        else
            local address = country_name .. province_name .. city_name
            address = default_if_blank(address, '-')
            ua = default_if_blank(ua, '-')
            data = default_if_blank(data, '-')

            local log_str = concat({attack_type, realIp, address, "[" .. attackTime .. "]", '"' .. method, host, url, protocol .. '"', data, '"' .. ua .. '"', '"' .. rule .. '"', action},' ')
            local host_logger = logger_factory.get_logger(LOG_PATH, host, true)
            host_logger:log(log_str .. '\n')
        end
    end

    if is_system_option_on("mysql") then
        local sql_str = '(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %.7f, %.7f, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)'

        local req_header = sub(get_raw_header(), 1, MAX_HEADER_LEN)
        if #req_header > 0 or request_body then
            -- 请求头/请求体可能含二进制（如图片上传），非法 UTF-8 会让整批 INSERT 失败
            request_body = quote_sql_str(sanitize_utf8(req_header .. sub(request_body or '', 1, MAX_REQUEST_BODY_LEN)))
        else
            request_body = 'NULL'
        end

        local headers = ngx.resp.get_headers()
        if headers or response_body then
            local header = ''
            for key, value in pairs(headers) do
                if type(value) == 'table' then
                    for i = 1, #value do
                        header = header .. key .. ': ' .. value[i] .. '\n'
                        if #header >= MAX_HEADER_LEN then
                            break
                        end
                    end
                else
                    header = header .. key .. ': ' .. value .. '\n'
                end
                if #header >= MAX_HEADER_LEN then
                    break
                end
            end
            if #header > 0 then
                header = header .. '\n'
            end
            response_body = quote_sql_str(sanitize_utf8(sub(header, 1, MAX_HEADER_LEN) .. sub(response_body or '', 1, MAX_RESPONSE_BODY_LEN)))
        else
            response_body = 'NULL'
        end

        if referer then
            referer = quote_sql_str(sanitize_utf8(referer))
        else
            referer = 'NULL'
        end

        sql_str = format(sql_str, quote_sql_str(request_id), quote_sql_str(realIp),
            quote_sql_str(country.iso_code or ''), quote_sql_str(country.names['zh-CN'] or ''), quote_sql_str(country.names['en'] or ''),
            quote_sql_str(province.iso_code or ''), quote_sql_str(province.names['zh-CN'] or ''), quote_sql_str(province.names['en'] or ''),
            quote_sql_str(city.iso_code or ''), quote_sql_str(city.names['zh-CN'] or ''), quote_sql_str(city.names['en'] or ''),
            longitude, latitude,
            quote_sql_str(method), quote_sql_str(host), quote_sql_str(sanitize_utf8(ua)), referer, quote_sql_str(protocol), quote_sql_str(sanitize_utf8(url)), request_body,
            quote_sql_str(ngx.status), response_body, quote_sql_str(attackTime), quote_sql_str(attack_type), quote_sql_str(severity_level), quote_sql_str(securityModule), quote_sql_str(sub(rule, 1, 500)), quote_sql_str(action))

        write_sql_to_queue(constants.KEY_ATTACK_LOG, sql_str)
    end
end

local function write_ip_block_log()
    local ctx = ngx.ctx
    local rule_table = ctx.rule_table
    local attack_type = rule_table.attackType
    local ip_block_expire_in_seconds = rule_table.ipBlockExpireInSeconds
    local ip = ctx.ip
    local action = ctx.action

    if ip_block_expire_in_seconds == 0 then
        local ipBlackLogger = logger_factory.get_logger(config.CONF_PATH .. "/global_rules/ipBlackList", 'ipBlack', false)
        ipBlackLogger:log(ip .. "\n")
    end

    if is_system_option_on("mysql") then
        local request_id = ctx.request_id
        local geoip = ctx.geoip
        local country = geoip.country
        local province = geoip.province
        local city = geoip.city
        local longitude = geoip.longitude
        local latitude = geoip.latitude
        local start_time = ngx.localtime()
        local endTime = 'NULL'
        if ip_block_expire_in_seconds > 0 then
            endTime = 'DATE_ADD(\'' .. start_time .. '\', INTERVAL ' .. ip_block_expire_in_seconds .. ' SECOND)'
        end

        local sql_str = '(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %.7f, %.7f, %s, %s, %u, %s, %s)'

        sql_str = format(sql_str, quote_sql_str(request_id), quote_sql_str(ip),
            quote_sql_str(country.iso_code or ''), quote_sql_str(country.names['zh-CN'] or ''), quote_sql_str(country.names['en'] or ''),
            quote_sql_str(province.iso_code or ''), quote_sql_str(province.names['zh-CN'] or ''), quote_sql_str(province.names['en'] or ''),
            quote_sql_str(city.iso_code or ''), quote_sql_str(city.names['zh-CN'] or ''), quote_sql_str(city.names['en'] or ''),
            longitude, latitude,
            quote_sql_str(attack_type), quote_sql_str(start_time), ip_block_expire_in_seconds, endTime, quote_sql_str(action))

        write_sql_to_queue(constants.KEY_IP_BLOCK_LOG, sql_str)
    else
        local host_logger = logger_factory.get_logger(LOG_PATH .. "ipBlock.log", 'ipBlock', true)
        host_logger:log(concat({ngx.localtime(), ip, attack_type, ip_block_expire_in_seconds .. 's'}, ' ') .. "\n")
    end
end

local function get_ttl()
    local ttl = ngx.ctx.ttl
    if not ttl then
        ttl = time.calculate_seconds_to_next_midnight() or 60
        ngx.ctx.ttl = ttl
    end

    return ttl
end

local function get_hour_ttl()
    local ttl = ngx.ctx.hour_ttl
    if not ttl then
        ttl = get_ttl() + constants.HOUR_STATS_TTL_GRACE
        ngx.ctx.hour_ttl = ttl
    end

    return ttl
end

-- 全局与站点维度同时计数；未匹配到站点时只记全局
local function incr_count(dict, key, ttl)
    utils.dict_incr(dict, key, ttl)
    if site_prefix then
        utils.dict_incr(dict, site_prefix .. key, ttl)
    end
end

local QPS_BUCKET_SECONDS = constants.QPS_BUCKET_SECONDS
-- 读取窗口为 QPS_BUCKETS 个桶，TTL 多留 30 秒避免刚写入的桶被提前淘汰
local QPS_KEY_TTL = constants.QPS_BUCKETS * QPS_BUCKET_SECONDS + 30

local function incr_qps(bucket, suffix)
    local key = constants.KEY_QPS_PREFIX .. bucket .. ':' .. suffix
    -- QPS 桶使用独立字典，避免高频短期键与当天小时/状态统计互相挤占
    local dict = ngx.shared.dict_qps or ngx.shared.dict_req_count
    incr_count(dict, key, QPS_KEY_TTL)
end

local function count_waf_status()
    local dict = ngx.shared.dict_req_count
    local status = ngx.status
    local ctx = ngx.ctx

    if status > 399 and status < 500 then
        -- 人机验证冷却 / 出题频率限制返回的 429 不计入 HTTP 4xx
        if not (status == 429 and ctx.captcha_throttled) then
            incr_count(dict, constants.KEY_HTTP_4XX, get_ttl)
        end
    elseif status > 499 and status < 600 then
        incr_count(dict, constants.KEY_HTTP_5XX, get_ttl)
    end

    incr_count(dict, constants.KEY_REQUEST_TIMES, get_ttl)

    if ctx.is_attack then
        incr_count(dict, constants.KEY_ATTACK_TIMES, get_ttl)
    end

    if ctx.is_blocked then
        if ctx.is_attack then
            if ctx.is_cc then
                incr_count(dict, constants.KEY_BLOCK_TIMES_CC, get_ttl)
            else
                incr_count(dict, constants.KEY_BLOCK_TIMES_ATTACK, get_ttl)
            end
        elseif ctx.is_captcha then
            -- 人机验证请求按结果只计一项：通过 / 失败 / 下发；429 冷却与出题频率超限不计
            if ctx.is_captcha_pass then
                incr_count(dict, constants.KEY_CAPTCHA_PASS_TIMES, get_ttl)
            elseif ctx.captcha_verify_fail then
                incr_count(dict, constants.KEY_CAPTCHA_FAIL_TIMES, get_ttl)
            elseif ctx.is_captcha_serve then
                incr_count(dict, constants.KEY_CAPTCHA_SERVE_TIMES, get_ttl)
            end
        end
    end

    local bucket = floor(ngx.time() / QPS_BUCKET_SECONDS)
    incr_qps(bucket, constants.QPS_SUFFIX_REQ)
    if ctx.is_attack then
        incr_qps(bucket, constants.QPS_SUFFIX_ATTACK)
    end
    if ctx.is_blocked and not ctx.is_captcha then
        incr_qps(bucket, constants.QPS_SUFFIX_BLOCK)
    end
end

local function count_traffic_stats()
    local ctx = ngx.ctx
    local geoip = ctx.geoip
    if geoip then
        local country = geoip.country
        local province = geoip.province
        local city = geoip.city

        local country_code = country.iso_code or ''
        local country_cn = country.names['zh-CN'] or ''
        local country_en = country.names['en'] or ''

        local province_code = province.iso_code or ''
        local province_cn = province.names['zh-CN'] or ''
        local province_en = province.names['en'] or ''

        local city_code = city.iso_code or ''
        local city_cn = city.names['zh-CN'] or ''
        local city_en = city.names['en'] or ''

        -- 城市级键带上站点维度，{site_id}:{地理字段}:{指标}，0 表示未匹配到站点
        local prefix = tostring(site_id) .. ':' ..
            concat({country_code, country_cn, country_en, province_code, province_cn, province_en, city_code, city_cn, city_en}, '_') .. ':'
        local dict = ngx.shared.dict_req_count_citys

        utils.dict_incr(dict, prefix .. constants.KEY_REQUEST_TIMES, get_ttl)

        if ctx.is_attack then
            utils.dict_incr(dict, prefix .. constants.KEY_ATTACK_TIMES, get_ttl)
        end

        if ctx.is_blocked then
            if ctx.is_attack then
                if ctx.is_cc then
                    utils.dict_incr(dict, prefix .. constants.KEY_BLOCK_TIMES_CC, get_ttl)
                else
                    utils.dict_incr(dict, prefix .. constants.KEY_BLOCK_TIMES_ATTACK, get_ttl)
                end
            elseif ctx.is_captcha then
                -- 地域维度与 waf_status 同口径：通过 / 失败 / 下发只计一项
                if ctx.is_captcha_pass then
                    utils.dict_incr(dict, prefix .. constants.KEY_CAPTCHA_PASS_TIMES, get_ttl)
                elseif ctx.captcha_verify_fail then
                    utils.dict_incr(dict, prefix .. constants.KEY_CAPTCHA_FAIL_TIMES, get_ttl)
                elseif ctx.is_captcha_serve then
                    utils.dict_incr(dict, prefix .. constants.KEY_CAPTCHA_SERVE_TIMES, get_ttl)
                end
            end
        end
    end
end

-- 按小时统计当天请求流量，存入缓存，key格式：2023-05-05 09
local function count_request_traffic()
    local hour = time.get_date_hour()
    local dict = ngx.shared.dict_req_count
    incr_count(dict, hour, get_hour_ttl)
end

--[[
    按小时统计当天攻击请求流量，存入缓存，key格式：attack_2023-05-05 09
    按天统计当天所有攻击类型流量，存入缓存，key格式：attack_type_2023-05-05_ARGS
]]
local function count_attack_request_traffic()
    local rule_table = ngx.ctx.rule_table
    local attack_type = upper(rule_table.attackType)
    local dict = ngx.shared.dict_req_count

    if attack_type ~= 'WHITEIP' then
        local hour = time.get_date_hour()
        incr_count(dict, constants.KEY_ATTACK_PREFIX .. hour, get_hour_ttl)
    end

    local today = ngx.today() .. '_'

    incr_count(dict, constants.KEY_ATTACK_TYPE_PREFIX .. today .. attack_type, get_ttl)
end

-- 按小时统计当天拦截请求流量，存入缓存，key格式：blocked_2023-05-05 09
local function count_block_request_traffic()
    local dict = ngx.shared.dict_req_count

    local hour = time.get_date_hour()
    incr_count(dict, constants.KEY_BLOCKED_PREFIX .. hour, get_hour_ttl)
end

count_request_traffic()
count_waf_status()

local ctx = ngx.ctx

if not ctx.geoip then
    ctx.ip = ctx.ip or ip_utils.get_client_ip()
    ctx.geoip = geoip.lookup(ctx.ip)
end

count_traffic_stats()

if ctx.is_attack then
    write_attack_log()
    count_attack_request_traffic()
end

-- 人机验证只是挂起请求，不计入拦截
if ctx.is_blocked and not ctx.is_captcha then
    count_block_request_traffic()
end

if ctx.ip_blocked then
    write_ip_block_log()
end
