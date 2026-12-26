-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com
-- 后台「人机验证」列表接口：只读查看进行中及最近结束的人机验证会话。

local cjson = require "cjson"
local user = require "user"
local stringutf8 = require "stringutf8"
local captcha_session = require "captcha_session"

local tonumber = tonumber
local type = type
local cjson_encode = cjson.encode
local trim = stringutf8.trim

local _M = {}

local function listSessions()
    local args = ngx.req.get_uri_args()
    if type(args) ~= "table" then
        args = {}
    end

    local res = captcha_session.list({
        page = tonumber(args.page),
        limit = tonumber(args.limit),
        site_id = tonumber(args.siteId) or tonumber(args.site_id),
        status = type(args.status) == "string" and args.status or nil,
        ip = type(args.ip) == "string" and trim(args.ip) or "",
    })

    -- 索引不可用时仍返回空列表，由 available / msg 提示前端
    return {
        code = 0,
        msg = res.msg or "",
        data = res.data,
        count = res.total,
        counts = res.counts,
        available = res.available,
        page = res.page,
        limit = res.limit,
        now = res.now,
    }
end

function _M.do_request()
    local response = { code = 200, data = {}, msg = "" }

    if user.check_auth_token() == false then
        response.code = 401
        response.msg = 'User not logged in'
        ngx.status = 401
        ngx.say(cjson_encode(response))
        ngx.exit(401)
        return
    end

    local uri = ngx.var.uri
    local ok, handler_err = xpcall(function()
        if uri == "/captcha/sessions/list" then
            response = listSessions()
        else
            ngx.status = 404
            response = { code = 404, data = {}, msg = "not found" }
        end
    end, debug.traceback)

    if not ok then
        ngx.log(ngx.ERR, "captcha list handler error: ", tostring(handler_err))
        ngx.status = 500
        response = { code = 500, data = {}, msg = "服务器内部错误" }
    end

    ngx.say(cjson_encode(response))
end

_M.do_request()

return _M
