-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- 管理端 GeoIP 数据库管理入口：登录校验与 URI 路由。

local cjson = require "cjson"
local user = require "user"
local manager = require "lib.geoip.manager"
local upload = require "lib.geoip.upload"

local _M = {}

local function send_json(response)
    ngx.say(cjson.encode(response))
end

function _M.do_request()
    local response = { code = 200, data = {}, msg = "" }

    if user.check_auth_token() == false then
        response.code = 401
        response.msg = "User not logged in"
        ngx.status = 401
        send_json(response)
        ngx.exit(401)
        return
    end

    local uri = ngx.var.uri
    if uri == "/system/geoip/status" then
        manager.handle_status(response)
    elseif uri == "/system/geoip/config" then
        manager.handle_config(response)
    elseif uri == "/system/geoip/download" then
        manager.handle_download(response)
    elseif uri == "/system/geoip/upload" then
        upload.handle_upload(response)
    elseif uri == "/system/geoip/test" then
        manager.handle_test(response)
    else
        response.code = 404
        response.msg = "Not Found"
    end

    send_json(response)
end

_M.do_request()

return _M
