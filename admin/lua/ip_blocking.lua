-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2024 bukale bukale2022@163.com

local cjson = require "cjson"
local config = require "config"
local user = require "user"
local pager = require "lib.pager"
local mysql = require "mysql_cli"
local action = require "action"
local file = require "file_utils"
local stringutf8 = require "stringutf8"

local tonumber = tonumber
local format = string.format
local quote_sql_str = ngx.quote_sql_str
local cjson_encode = cjson.encode
local read_file_to_string = file.read_file_to_string
local write_string_to_file_atomic = file.write_string_to_file_atomic
local trim = stringutf8.trim
local concat = table.concat
local find = string.find
local sub = string.sub

local _M = {}

local IP_BLACKLIST_PATH = config.CONF_PATH .. '/global_rules/ipBlackList'

local SQL_COUNT_IP_BLOCK_LOG = 'SELECT COUNT(*) AS total FROM ip_block_log '

local SQL_SELECT_IP_BLOCK_LOG = [[
    SELECT id, request_id, ip, ip_country_code, ip_country_cn, ip_country_en, ip_province_code, ip_province_cn, ip_province_en, ip_city_code, ip_city_cn, ip_city_en,
    ip_longitude, ip_latitude, block_reason, start_time, block_duration, end_time, unblock_time, action, block_times FROM ip_block_log
]]

local SQL_IP_BLOCK_LOG_UNBLOCK = [[
    UPDATE ip_block_log SET unblock_time=NOW() WHERE id=%u AND unblock_time IS NULL;
]]

-- resty.mysql 把 SQL NULL 转成 ngx.null（OpenResty 的 cjson.null 与其等价），
-- 两者都是 truthy，不能直接用 if value then 判断
local function is_sql_null(value)
    return value == nil or value == ngx.null or value == cjson.null
end

-- 时间格式固定 YYYY-MM-DD HH:mm:ss；无参数时兜底查当天，避免对 ip_block_log 做全表 COUNT
local TIME_PATTERN = '^%d%d%d%d%-%d%d%-%d%d %d%d:%d%d:%d%d$'
local MAX_PAGE_SIZE = 100
local MAX_SPAN_DAYS = 90 -- 与 admin/js/time-range.js 的 MAX_SPAN_DAYS 保持一致

local function date_only_timestamp(time_str)
    local y, mo, d = time_str:match('^(%d%d%d%d)%-(%d%d)%-(%d%d) ')
    return os.time({
        year = tonumber(y), month = tonumber(mo), day = tonumber(d),
        hour = 0, min = 0, sec = 0, isdst = false
    })
end

-- 都填 = [开始, 结束]；只填开始 = [开始, 现在]；只填结束报错；都不填 = 今天
-- 开始晚于结束、跨度超过 MAX_SPAN_DAYS 均报错
local function get_time_range(args)
    local start_time = args['startTime']
    local end_time = args['endTime']

    -- 非法格式按未填写处理，避免任意字符串进入 SQL
    if not start_time or not start_time:match(TIME_PATTERN) then
        start_time = nil
    end

    if not end_time or not end_time:match(TIME_PATTERN) then
        end_time = nil
    end

    local now = ngx.localtime()

    if not start_time and not end_time then
        return ngx.today() .. ' 00:00:00', now
    end

    if not start_time then
        return nil, nil, '请填写开始时间，结束时间不能单独使用'
    end

    if not end_time then
        end_time = now
    end

    if start_time > end_time then
        return nil, nil, '开始时间不能晚于结束时间'
    end

    -- 跨度按自然日计（含头含尾），与前端 dayCount 口径一致
    local span_days = math.floor((date_only_timestamp(end_time) - date_only_timestamp(start_time)) / 86400) + 1
    if span_days > MAX_SPAN_DAYS then
        return nil, nil, '查询范围最多 ' .. MAX_SPAN_DAYS .. ' 个自然日（当前 ' .. span_days .. ' 天），请缩小范围'
    end

    return start_time, end_time
end

-- 查询日志列表数据
local function listLogs()
    local response = {code = 200, data = {}, msg = ""}

    local args, err = ngx.req.get_uri_args()
    if args then
        local page = tonumber(args['page'])
        local limit = tonumber(args['limit'])
        if not limit or limit < 1 or limit > MAX_PAGE_SIZE then
            limit = 10
        end
        local offset = pager.get_begin(page, limit)

        local ip = args['ip']
        local block_reason = args['block_reason']

        local start_time, end_time, time_err = get_time_range(args)
        if time_err then
            response.code = 500
            response.msg = time_err
            return response
        end

        -- 回传实际生效范围，前端据此回填输入框
        response.startTime = start_time
        response.endTime = end_time
        -- 服务器当前时间，前端用它判断封禁是否已结束，避免浏览器时区偏差
        response.now = ngx.localtime()

        local where = ' WHERE start_time >= ' .. quote_sql_str(start_time)
            .. ' AND start_time <= ' .. quote_sql_str(end_time) .. ' '

        if ip and #ip > 0 then
            where = where .. ' AND ip=' .. quote_sql_str(ip) .. ' '
        end

        if block_reason and #block_reason > 0 then
            where = where .. ' AND block_reason=' .. quote_sql_str(block_reason) .. ' '
        end

        local res, err = mysql.query(SQL_COUNT_IP_BLOCK_LOG .. where)

        if res and res[1] then
            local total = tonumber(res[1].total)
            if total > 0 then
                -- 按时间倒序可以走 start_time 索引并直接取前 N 条；
                -- 用 ORDER BY id 在宽时间范围下会扫描大量行并 filesort。
                res, err = mysql.query(SQL_SELECT_IP_BLOCK_LOG .. where .. ' ORDER BY start_time DESC, id DESC LIMIT ' .. offset .. ',' .. limit)
                if res then
                    response.data = res
                else
                    response.code = 500
                    response.msg = 'query database error'
                    ngx.log(ngx.ERR, err)
                end
            end

            if response.code ~= 500 then
                response.code = 0
                response.count = total
            end
        else
            response.code = 500
            response.msg = 'query database error'
            ngx.log(ngx.ERR, err)
        end
    else
        response.code = 500
        response.msg = err
    end

    if response.code ~= 0 then
        ngx.log(ngx.ERR, response.msg)
    end

    return response
end

-- 从永久黑名单文件中删除指定 IP：按整行精确匹配，保留注释、空行与原有换行风格
local function remove_ip_from_blacklist(ip)
    local content = read_file_to_string(IP_BLACKLIST_PATH)

    -- 文件不存在说明没有永久记录，无需处理
    if content == nil then
        return true
    end

    local lines = {}
    local removed = false
    local pos = 1
    local length = #content

    while pos <= length do
        local newline = find(content, '\n', pos, true)
        local last = newline and newline - 1 or length
        local raw = sub(content, pos, last)
        local value = raw

        if sub(value, -1) == '\r' then
            value = sub(value, 1, -2)
        end

        local comment = find(value, '#', 1, true)
        if comment then
            value = sub(value, 1, comment - 1)
        end

        value = trim(value) or ''

        if value == ip then
            removed = true
        else
            lines[#lines + 1] = raw
        end

        pos = newline and newline + 1 or length + 1
    end

    if not removed then
        return true
    end

    local new_content = concat(lines, '\n')
    if length > 0 and sub(content, -1) == '\n' then
        new_content = new_content .. '\n'
    end

    local ok, err = write_string_to_file_atomic(IP_BLACKLIST_PATH, new_content)
    if not ok then
        ngx.log(ngx.ERR, 'failed to update ip blacklist file: ', tostring(err))
        return nil, err
    end

    return true
end

-- 根据id解封ip，成功返回 {code=200}，失败返回对应 4xx/5xx 并同步设置 HTTP 状态
local function unblock()
    local response = {code = 200, data = {}, msg = ""}

    local args, err = ngx.req.get_post_args()
    if not args then
        response.code = 400
        response.msg = '请求参数解析失败'
        ngx.status = 400
        ngx.log(ngx.ERR, 'ipblocking unblock parse post args failed: ', tostring(err))
        return response
    end

    local raw_id = args['id']
    -- 兼容 id 被重复提交成数组的情况
    if type(raw_id) == 'table' then
        raw_id = raw_id[1]
    end

    local id = tonumber(raw_id)
    if not id or id < 1 or id % 1 ~= 0 then
        response.code = 400
        response.msg = '参数错误：id 无效'
        ngx.status = 400
        ngx.log(ngx.ERR, 'ipblocking unblock invalid id: ', tostring(raw_id))
        return response
    end

    local res, err = mysql.query(format(SQL_SELECT_IP_BLOCK_LOG .. ' WHERE id=%u;', id))
    if not res then
        response.code = 500
        response.msg = '查询封禁记录失败'
        ngx.status = 500
        ngx.log(ngx.ERR, 'ipblocking unblock query id=', id, ' failed: ', tostring(err))
        return response
    end

    local data = res[1]
    if not data then
        response.code = 404
        response.msg = '封禁记录不存在或已被删除'
        ngx.status = 404
        ngx.log(ngx.WARN, 'ipblocking unblock id=', id, ' not found')
        return response
    end

    if not is_sql_null(data.unblock_time) then
        response.code = 409
        response.msg = '该记录已解封'
        ngx.status = 409
        return response
    end

    local ip = data.ip
    if not ip or ip == '' then
        response.code = 500
        response.msg = '封禁记录缺少 IP'
        ngx.status = 500
        ngx.log(ngx.ERR, 'ipblocking unblock id=', id, ' has empty ip')
        return response
    end

    -- 1. 先解除运行时黑名单，失败时数据库仍保持未解封，可直接重试
    local ok, unblock_err = action.unblock_ip(ip)
    if not ok then
        response.code = 500
        response.msg = '解除 IP 封禁失败'
        ngx.status = 500
        ngx.log(ngx.ERR, 'ipblocking unblock id=', id, ' ip=', ip, ' failed: ', tostring(unblock_err))
        return response
    end

    -- 2. 永久封禁（block_duration=0）同时写入了 ipBlackList 文件，必须一并清理；
    --    即使文件里已经没有该 IP，也重载一次，清掉运行中 worker 已加载的 ipgroups
    local need_reload = false
    if tonumber(data.block_duration) == 0 then
        -- 封禁 IP 写入 ipBlackList 走 4KB/1s 异步缓冲，先等在途写入落盘再重写文件，
        -- 避免 logger flush 在重写后又把该 IP 追加回来（下次 reload 复活封禁）
        ngx.sleep(2)

        local clean_ok, remove_err = remove_ip_from_blacklist(ip)
        if not clean_ok then
            response.code = 500
            response.msg = '解除永久封禁失败'
            ngx.status = 500
            ngx.log(ngx.ERR, 'ipblocking unblock id=', id, ' ip=', ip, ' remove blacklist failed: ', tostring(remove_err))
            return response
        end
        need_reload = true
    end

    -- 3. 只标记本次操作的记录；同一 IP 的其它记录保持不变
    res, err = mysql.query(format(SQL_IP_BLOCK_LOG_UNBLOCK, id))
    if not res then
        response.code = 500
        response.msg = '更新解封状态失败'
        ngx.status = 500
        ngx.log(ngx.ERR, 'ipblocking unblock id=', id, ' update failed: ', tostring(err))
        -- 运行时黑名单和文件已清理，仍需重载，避免 ipgroups 里残留导致“解封不生效”
        return response, need_reload
    end

    local affected = tonumber(res.affected_rows) or 0
    if affected == 0 then
        response.code = 409
        response.msg = '该记录已被解封，请刷新列表'
        ngx.status = 409
        return response, need_reload
    end

    response.data = {id = id, ip = ip}
    return response, need_reload
end

function _M.do_request()
    local response = {code = 200, data = {}, msg = ""}
    local uri = ngx.var.uri

    if user.check_auth_token() == false then
        response.code = 401
        response.msg = 'User not logged in'
        ngx.status = 401
        ngx.say(cjson_encode(response))
        ngx.exit(401)
        return
    end

    local need_reload = false
    local ok, handler_err = xpcall(function()
        if uri == "/ipblocking/list" then
            -- 查询事件数据列表
            response = listLogs()
        elseif uri == "/ipblocking/unblock" then
            -- ip解封
            response, need_reload = unblock()
        end
    end, debug.traceback)

    -- 兜底：未预期的 Lua 异常也返回 JSON 500，避免前端拿到 nginx 默认错误页
    if not ok then
        ngx.log(ngx.ERR, 'ipblocking handler error: ', tostring(handler_err))
        ngx.status = 500
        response = {code = 500, data = {}, msg = '服务器内部错误'}
    end

    ngx.say(cjson_encode(response))

    -- 永久封禁解除后重载配置，让 ipBlackList 的变更立即生效（与 ip_filter.lua 的处理一致）
    if need_reload then
        local reload_ok, reload_err = config.reload_config_file()
        if not reload_ok then
            ngx.log(ngx.ERR, 'failed to reload config after unblock: ', tostring(reload_err))
        end
    end
end

_M.do_request()

return _M
