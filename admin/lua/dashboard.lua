-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2023 bukale bukale2022@163.com

local config = require "config"
local cjson = require "cjson"
local user = require "user"
local time = require "time"
local sql = require "sql"
local utils = require "utils"
local constants = require "constants"

local ipairs = ipairs
local concat = table.concat
local sort = table.sort
local floor = math.floor
local tonumber = tonumber
local tostring = tostring

local cjson_encode = cjson.encode
local empty_array = cjson.empty_array or {}
local is_system_option_on = config.is_system_option_on

local _M = {}

-- 近 7 天含今天共 7 天，SQL 向前偏移 6 天；近 30 天同理偏移 29 天
local RANGE_DAYS = { ['7d'] = 6, ['30d'] = 29 }

-- 按 nginx 本地时间生成日期，和写入 waf_status/attack_log 的时区保持一致
local DAY_SECONDS = 86400
local function date_offset(days)
    return os.date('%Y-%m-%d', ngx.time() - days * DAY_SECONDS)
end

local function max_value(mem_value, db_value)
    local a = tonumber(mem_value) or 0
    local b = tonumber(db_value) or 0
    return a > b and a or b
end

-- 读取当天小时快照；查询失败时返回 nil，由调用方回退到共享字典实时值
local function load_today_hourly_rows(site_id)
    local res, err = sql.get_today_traffic_stats_hourly(site_id)
    if not res then
        ngx.log(ngx.ERR, 'failed to get today hourly traffic stats: ', err)
        return nil
    end

    local rows = {}
    for _, row in ipairs(res) do
        local date_label = tostring(row.date_label)
        local hour = tonumber(row.request_hour) or 0
        rows[date_label .. ' ' .. string.format('%02d', hour)] = row
    end
    return rows
end

local function getRequestTraffic(ctx)
    local hours = time.get_hours()
    local current_hour = time.get_date_hour()
    local dict = ngx.shared.dict_req_count
    local site_prefix = ctx.site_prefix

    -- MySQL 可用时读取当天小时快照，和共享字典实时累计值取较大值：
    -- 共享字典被淘汰/重载后历史小时仍可从 MySQL 恢复，当前小时又能保持实时
    local db_rows
    if ctx.mysql_on then
        db_rows = load_today_hourly_rows(ctx.site_id)
    end

    local dataStr = '[["hour", "traffic","attack_traffic","blocked_traffic"],'
    for _, hour in ipairs(hours) do
        -- 只返回到当前小时
        if hour > current_hour then
            break
        end
        local row = db_rows and db_rows[hour]
        local count = max_value(dict:get(site_prefix .. hour), row and row.request_times)
        local attack_count = max_value(dict:get(site_prefix .. constants.KEY_ATTACK_PREFIX .. hour),
            row and row.attack_times)
        local blocked_count = max_value(dict:get(site_prefix .. constants.KEY_BLOCKED_PREFIX .. hour),
            row and row.block_times)
        dataStr = concat({ dataStr, '["', hour, '", ', count, ',', attack_count, ',', blocked_count, '],' })
    end

    dataStr = string.sub(dataStr, 1, -2) .. ']'
    return dataStr
end

local function getAttackTypeTraffic(site_prefix)
    local dict = ngx.shared.dict_req_count
    -- 键里含站点前缀，用 get_keys(0) 避免默认 1024 上限导致部分攻击类型漏统计
    local keys = dict:get_keys(0)
    local items = {}

    if keys then
        local today = ngx.today()
        -- 键格式为 attack_type_{date}_{type}，前缀要带末尾下划线，取出的攻击类型才不带 _
        local prefix = site_prefix .. constants.KEY_ATTACK_TYPE_PREFIX .. today .. '_'

        for _, key in ipairs(keys) do
            if string.sub(key, 1, #prefix) == prefix then
                local count = dict:get(key) or 0
                local attack_type = string.sub(key, #prefix + 1)
                items[#items + 1] = { name = attack_type, value = tonumber(count) or 0 }
            end
        end
    end

    if #items == 0 then
        return '[]'
    end

    sort(items, function(a, b)
        if a.value == b.value then
            return a.name < b.name
        end
        return a.value > b.value
    end)
    return cjson_encode(items)
end

-- 7/30 天拦截量取 waf_status.block_times（攻击+CC）；今天取字典 blocked_<hour>，两者口径略有差异
local function getRangeTrafficData(site_id, days)
    local res, err = sql.get_range_traffic_stats(site_id, days)
    if not res then
        ngx.log(ngx.ERR, 'failed to get range traffic stats: ', err)
        return nil, err
    end

    local rows = {}
    for _, row in ipairs(res) do
        rows[row.label] = row
    end

    -- 按完整日期序列补零，某天没有数据时曲线也不会跳过该天
    local dataStr = '[["date", "traffic","attack_traffic","blocked_traffic"]'
    for offset = days, 0, -1 do
        local label = date_offset(offset)
        local row = rows[label]
        dataStr = concat({
            dataStr, ',["', label, '",',
            row and row.request_times or 0, ',',
            row and row.attack_times or 0, ',',
            row and row.block_times or 0, ']'
        })
    end

    return dataStr .. ']'
end

-- 今天走共享字典实时计数；7/30 天只有 attack_log 有历史，两者存在 2 秒 SQL 队列窗口差异
local function getRangeAttackTypeData(site_id, days)
    local res, err = sql.get_attack_type_stats(site_id, days)
    if not res then
        ngx.log(ngx.ERR, 'failed to get attack type stats: ', err)
        return nil, err
    end

    local items = {}
    for _, row in ipairs(res) do
        local name = row.attack_type
        -- attack_type 允许 NULL，lua-resty-mysql 会返回 ngx.null，不能直接交给 cjson
        if name == nil or name == ngx.null then
            name = ''
        end
        items[#items + 1] = { name = name, value = tonumber(row.value) or 0 }
    end

    if #items == 0 then
        return '[]'
    end

    return cjson_encode(items)
end

local function to_text(value)
    if value == nil or value == ngx.null then
        return ''
    end
    return tostring(value)
end

-- 与攻击事件页口径一致：国内显示 省-市（省市相同时显示 国家-市），国外显示国家
local function format_location(country_code, country, province, city)
    if country == '' then
        return ''
    end
    if country_code ~= 'CN' then
        return country
    end
    if province == '' and city == '' then
        return country
    end
    if province == city then
        return country .. '-' .. city
    end
    if province == '' then
        return city
    end
    if city == '' then
        return province
    end
    return province .. '-' .. city
end

-- 攻击来源 IP 排行：today 也查 attack_log（共享字典没有 IP 维度），最多 10 条
local function getTopAttackIpData(site_id, days)
    local res, err = sql.get_top_attack_ip_stats(site_id, days)
    if not res then
        ngx.log(ngx.ERR, 'failed to get top attack ip stats: ', err)
        return nil, err
    end

    local items = {}
    for _, row in ipairs(res) do
        items[#items + 1] = {
            ip = to_text(row.ip),
            location = format_location(to_text(row.ip_country_code), to_text(row.ip_country_cn),
                to_text(row.ip_province_cn), to_text(row.ip_city_cn)),
            attack_times = tonumber(row.attack_times) or 0,
            last_attack_time = to_text(row.last_attack_time),
        }
    end

    if #items == 0 then
        return empty_array
    end
    return items
end

-- 站点排行（按站点主域名展示）：访问/攻击分别按 waf_status 汇总，数据来自站点日表，查询开销很小
-- waf_status 只保存每个站点一行（server_name 为站点主域名），无法拆分到站点下多个域名
local function getDomainRankData(site_id, days)
    local visit, err = sql.get_visit_domain_rank_stats(site_id, days)
    if not visit then
        ngx.log(ngx.ERR, 'failed to get visit domain rank stats: ', err)
        return nil, err
    end

    local attack
    attack, err = sql.get_attack_domain_rank_stats(site_id, days)
    if not attack then
        ngx.log(ngx.ERR, 'failed to get attack domain rank stats: ', err)
        return nil, err
    end

    local function normalize(rows)
        local items = {}
        for _, row in ipairs(rows) do
            local name = to_text(row.server_name)
            if name == '' then
                name = '未知域名'
            end
            items[#items + 1] = {
                server_name = name,
                value = tonumber(row.value) or 0,
            }
        end
        if #items == 0 then
            return empty_array
        end
        return items
    end

    return {visit = normalize(visit), attack = normalize(attack)}
end

-- 攻击维度排行（URL / UA）：均来自 attack_log，统一转成 {name, value} 列表
local function getAttackRankData(query_func, site_id, days, label)
    local res, err = query_func(site_id, days)
    if not res then
        ngx.log(ngx.ERR, 'failed to get ', label, ': ', err)
        return nil, err
    end

    local items = {}
    for _, row in ipairs(res) do
        items[#items + 1] = {
            name = to_text(row.name),
            value = tonumber(row.value) or 0,
        }
    end
    if #items == 0 then
        return empty_array
    end
    return items
end

local QPS_BUCKET_SECONDS = constants.QPS_BUCKET_SECONDS
local QPS_BUCKETS = constants.QPS_BUCKETS

local function build_site_prefix(site_id)
    if site_id > 0 then
        return 's' .. tostring(site_id) .. ':'
    end
    return ''
end

-- 实时 QPS：只读共享字典的 5 秒桶，取最近 12 个完整桶，不查 MySQL
local function get_realtime_qps(site_id)
    local dict = ngx.shared.dict_qps or ngx.shared.dict_req_count
    if not dict then
        ngx.log(ngx.ERR, 'missing shared dict dict_qps and dict_req_count')
        return nil, '实时 QPS 查询失败'
    end

    local site_prefix = build_site_prefix(site_id)
    local latest = floor(ngx.time() / QPS_BUCKET_SECONDS) - 1
    local series = {}
    local current = 0
    local peak = 0
    local total = 0

    for offset = QPS_BUCKETS - 1, 0, -1 do
        local bucket = latest - offset
        local prefix = site_prefix .. constants.KEY_QPS_PREFIX .. bucket .. ':'
        local req = (tonumber(dict:get(prefix .. constants.QPS_SUFFIX_REQ)) or 0) / QPS_BUCKET_SECONDS
        local attack = (tonumber(dict:get(prefix .. constants.QPS_SUFFIX_ATTACK)) or 0) / QPS_BUCKET_SECONDS
        local blocked = (tonumber(dict:get(prefix .. constants.QPS_SUFFIX_BLOCK)) or 0) / QPS_BUCKET_SECONDS

        series[#series + 1] = {
            time = os.date('%H:%M:%S', bucket * QPS_BUCKET_SECONDS),
            qps = req,
            attack = attack,
            blocked = blocked,
        }
        total = total + req
        if req > peak then
            peak = req
        end
        if offset == 0 then
            current = req
        end
    end

    return {current = current, avg = total / QPS_BUCKETS, peak = peak, series = series}
end

-- 各区块共用的查询上下文，避免每个区块重复传 site/range/mysql 参数
local function new_context(site_id, range, days, mysql_on, site_prefix)
    return {
        site_id = site_id,
        range = range,
        days = days,
        mysql_on = mysql_on,
        site_prefix = site_prefix,
    }
end

local function merge_fields(target, fields)
    for key, value in pairs(fields) do
        target[key] = value
    end
end

-- 顶部统计卡片和站点列表：SQL 失败返回 nil + 错误提示，由调用方转成失败响应
local function buildStatsData(ctx)
    local wafStatus
    if ctx.mysql_on then
        local res, err
        if ctx.range == 'today' then
            res, err = sql.get_today_waf_status(ctx.site_id)
        else
            res, err = sql.get_range_waf_status(ctx.site_id, ctx.days)
        end
        if not res then
            ngx.log(ngx.ERR, 'failed to get waf status: ', err)
            return nil, '统计数据查询失败'
        end
        -- 所选范围没有数据时返回空表，前端按 0 显示，避免残留上一个站点的数字
        wafStatus = res[1] or {}
    else
        local dict = ngx.shared.dict_req_count
        local prefix = ctx.site_prefix
        local http4xx = utils.dict_get(dict, prefix .. constants.KEY_HTTP_4XX) or 0
        local http5xx = utils.dict_get(dict, prefix .. constants.KEY_HTTP_5XX) or 0
        local request_times = utils.dict_get(dict, prefix .. constants.KEY_REQUEST_TIMES) or 0
        local attack_times = utils.dict_get(dict, prefix .. constants.KEY_ATTACK_TIMES) or 0
        local block_times_attack = utils.dict_get(dict, prefix .. constants.KEY_BLOCK_TIMES_ATTACK) or 0
        local captcha_serve_times = utils.dict_get(dict, prefix .. constants.KEY_CAPTCHA_SERVE_TIMES) or 0
        local block_times_cc = utils.dict_get(dict, prefix .. constants.KEY_BLOCK_TIMES_CC) or 0
        local captcha_pass_times = utils.dict_get(dict, prefix .. constants.KEY_CAPTCHA_PASS_TIMES) or 0
        local captcha_fail_times = utils.dict_get(dict, prefix .. constants.KEY_CAPTCHA_FAIL_TIMES) or 0
        local block_times = block_times_attack + block_times_cc
        wafStatus = {
            http4xx = http4xx,
            http5xx = http5xx,
            request_times = request_times,
            attack_times = attack_times,
            block_times = block_times,
            block_times_attack = block_times_attack,
            captcha_serve_times = captcha_serve_times,
            block_times_cc = block_times_cc,
            captcha_pass_times = captcha_pass_times,
            captcha_fail_times = captcha_fail_times,
        }
    end

    -- 4xx 去掉 WAF 自身拦截：攻击拦截和 CC 拦截都由 WAF 返回 403，会混进 4xx。
    local http4xx = tonumber(wafStatus.http4xx) or 0
    local waf_blocked_4xx = (tonumber(wafStatus.block_times_attack) or 0) + (tonumber(wafStatus.block_times_cc) or 0)
    wafStatus.http4xx = http4xx > waf_blocked_4xx and http4xx - waf_blocked_4xx or 0

    return {wafStatus = wafStatus, sites = config.get_sites()}
end

local function buildChartsData(ctx)
    local trafficDataStr, attackTypeDataStr
    if ctx.range == 'today' then
        trafficDataStr = getRequestTraffic(ctx)
        attackTypeDataStr = getAttackTypeTraffic(ctx.site_prefix)
    else
        local err
        trafficDataStr, err = getRangeTrafficData(ctx.site_id, ctx.days)
        if not trafficDataStr then
            return nil, '流量统计查询失败'
        end
        attackTypeDataStr, err = getRangeAttackTypeData(ctx.site_id, ctx.days)
        if not attackTypeDataStr then
            return nil, '攻击类型查询失败'
        end
    end

    return {
        trafficData = trafficDataStr,
        attackTypeData = attackTypeDataStr,
        granularity = ctx.range == 'today' and 'hour' or 'day',
    }
end

local function buildMapData(ctx)
    local world, china = empty_array, empty_array
    if ctx.mysql_on then
        local res, err
        res, err = sql.get_range_world_traffic_stats(ctx.site_id, ctx.days)
        if not res then
            ngx.log(ngx.ERR, 'failed to get world traffic stats: ', err)
            return nil, '访问来源统计查询失败'
        end
        world = res

        res, err = sql.get_range_china_traffic_stats(ctx.site_id, ctx.days)
        if not res then
            ngx.log(ngx.ERR, 'failed to get china traffic stats: ', err)
            return nil, '访问来源统计查询失败'
        end
        china = res
    end

    return {sourceRegion = {world = world, china = china}}
end

-- 站点排行失败时只标记对应卡片，不拖垮整页统计
local function buildDomainRankData(ctx)
    local domainRank = {visit = empty_array, attack = empty_array}
    local rankErrors = {}
    if ctx.mysql_on then
        local err
        domainRank, err = getDomainRankData(ctx.site_id, ctx.days)
        if not domainRank then
            domainRank = {visit = empty_array, attack = empty_array}
            rankErrors.domain = true
        end
    end
    return {domainRank = domainRank, rankErrors = rankErrors}
end

-- 攻击排行失败只标记对应错误位，前端显示“统计查询失败”，不影响其他区块
local function buildRankPart(ctx, field, error_key, fetch)
    local items
    if ctx.mysql_on then
        items = fetch()
    end
    local rankErrors = {}
    if ctx.mysql_on and not items then
        rankErrors[error_key] = true
    end
    return {
        [field] = items or empty_array,
        rankErrors = rankErrors,
    }
end

local function buildTopAttackIpPart(ctx)
    return buildRankPart(ctx, 'topAttackIps', 'topAttackIp', function()
        return getTopAttackIpData(ctx.site_id, ctx.days)
    end)
end

local function buildAttackUrlPart(ctx)
    return buildRankPart(ctx, 'attackUrlRank', 'attackUrl', function()
        return getAttackRankData(sql.get_top_attack_url_stats, ctx.site_id, ctx.days, 'top attack url stats')
    end)
end

local function buildAttackUaPart(ctx)
    return buildRankPart(ctx, 'attackUaRank', 'attackUa', function()
        return getAttackRankData(sql.get_top_attack_ua_stats, ctx.site_id, ctx.days, 'top attack ua stats')
    end)
end

local PART_BUILDERS = {
    stats = buildStatsData,
    charts = buildChartsData,
    map = buildMapData,
    domainRank = buildDomainRankData,
    topAttackIp = buildTopAttackIpPart,
    attackUrl = buildAttackUrlPart,
    attackUa = buildAttackUaPart,
}

-- 旧页面未传 part 时一次性返回主统计区数据，保持兼容
local LEGACY_PART_NAMES = {'stats', 'charts', 'map', 'domainRank'}

local function get_uri_args()
    local args, err = ngx.req.get_uri_args()
    if not args then
        ngx.log(ngx.ERR, 'failed to get uri args: ', err)
        return {}
    end
    return args
end

function _M.do_request()
    local response = {code = 200, data = {}, msg = ""}
    local uri = ngx.var.uri

    ngx.header['Content-Type'] = 'application/json; charset=utf-8'
    ngx.header['Cache-Control'] = 'no-store'

    if user.check_auth_token() == false then
        response.code = 401
        response.msg = 'User not logged in'
        ngx.status = 401
        ngx.say(cjson_encode(response))
        ngx.exit(401)
        return
    end

    if uri == "/dashboard" then
        local args = get_uri_args()

        -- site_id 统一成 INT UNSIGNED 范围，避免字典前缀与 SQL 查询用了不同的站点id
        local site_id = sql.normalize_site_id(args['siteId'])

        local range = args['range']
        if range ~= '7d' and range ~= '30d' then
            range = 'today'
        end

        local mysql_on = is_system_option_on("mysql")
        -- 没有 MySQL 时只有当天的字典数据
        if not mysql_on then
            range = 'today'
        end
        local days = RANGE_DAYS[range] or 0

        -- 共享字典里的站点前缀；0 表示全部站点
        local site_prefix = build_site_prefix(site_id)

        -- SQL 失败时明确返回错误，避免页面把“查询失败”显示成“没有流量”
        local function fail(msg)
            response.code = 500
            response.msg = msg
            ngx.say(cjson_encode(response))
        end

        local part = args['part']
        if type(part) ~= 'string' then
            part = nil
        end

        local ctx = new_context(site_id, range, days, mysql_on, site_prefix)
        local builder = part and PART_BUILDERS[part]
        if builder then
            -- 各统计区块拆成独立请求，前端并行加载；单项慢查询或失败不影响其他区块
            local fields, errmsg = builder(ctx)
            if not fields then
                fail(errmsg or '统计数据查询失败')
                return
            end

            local data = {mysql = mysql_on}
            merge_fields(data, fields)
            response.data = data
            ngx.say(cjson_encode(response))
            return
        end

        -- 兼容未传 part 的旧页面：按原结构一次性返回主统计区数据
        local data = {mysql = mysql_on}
        for _, name in ipairs(LEGACY_PART_NAMES) do
            local fields, errmsg = PART_BUILDERS[name](ctx)
            if not fields then
                fail(errmsg or '统计数据查询失败')
                return
            end
            merge_fields(data, fields)
        end
        response.data = data
    elseif uri == "/dashboard/qps" then
        local args = get_uri_args()
        local site_id = sql.normalize_site_id(args['siteId'])
        local data, errmsg = get_realtime_qps(site_id)
        if data then
            response.data = data
        else
            response.code = 500
            response.msg = errmsg
        end
    end

    ngx.say(cjson_encode(response))
end

_M.do_request()

return _M
