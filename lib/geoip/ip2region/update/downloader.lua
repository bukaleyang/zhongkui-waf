-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- ip2region xdb 下载：lua-resty-http 流式写入临时文件，结构/样本查询校验通过后原子替换。
-- 文件来源为 ip2region 主仓库 master 分支 data 目录（上游不发布固定签名，主分支内容会持续更新）；
-- 下载源只使用官方 GitHub / Gitee 仓库，顺序与 scripts/geoip-ip2region.sh 保持一致。

local config = require "config"
local http = require "resty.http"
local dns = require "resty.dns.resolver"
local ip_utils = require "ip_utils"
local parser = require "lib.threat_intel_parser"
local dns_utils = require "lib.dns_utils"
local db_file = require "geoip.db_file"
local validator = require "geoip.validator"
local constants = require "geoip.ip2region.update.constants"
local xdb = require "geoip.ip2region.xdb_searcher"

local ipairs = ipairs
local tostring = tostring
local pcall = pcall
local concat = table.concat

local _M = {}

local MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024
local READ_CHUNK_SIZE = 65536
local CONNECT_TIMEOUT = 5000
local SEND_TIMEOUT = 10000
local READ_TIMEOUT = 20000
local SOURCE_DEADLINE = 300
local MAX_REDIRECTS = 5

local function build_urls(branch, file_name)
    local urls = {}
    for _, template in ipairs(constants.SOURCE_TEMPLATES) do
        urls[#urls + 1] = string.format(template, branch, file_name)
    end
    return urls
end

_M.SPECS = {
    v4 = {
        ip_version = xdb.IPv4,
        urls = build_urls(constants.BRANCH, constants.V4_FILE),
    },
    v6 = {
        ip_version = xdb.IPv6,
        urls = build_urls(constants.BRANCH, constants.V6_FILE),
    },
}

local function resolve(host)
    if ip_utils.parse_ipv4(host) then
        return host
    end

    local settings = config.get_system_config("threatIntel") or {}
    local nameservers = dns_utils.get_nameservers(settings.nameservers)

    local resolver, err = dns:new({
        nameservers = nameservers,
        timeout = 2000,
        retrans = #nameservers,
    })
    if not resolver then
        return nil, "DNS 初始化失败: " .. tostring(err)
    end

    local last_err
    for _, qtype in ipairs({ dns.TYPE_A, dns.TYPE_AAAA }) do
        local answers, query_err = resolver:query(host, { qtype = qtype })
        if not answers then
            last_err = "DNS 解析失败: " .. tostring(query_err)
        elseif answers.errcode then
            last_err = "DNS 解析失败: " .. tostring(answers.errstr or answers.errcode)
        else
            for _, ans in ipairs(answers) do
                if ans.type == qtype and ans.address then
                    return ans.address
                end
            end
            last_err = qtype == dns.TYPE_A and "未找到 A 记录" or "未找到 A/AAAA 记录"
        end
    end
    return nil, last_err
end

local function absolute_url(u, location)
    if location:match("^https?://") then
        return location
    end
    if location:sub(1, 2) == "//" then
        return u.scheme .. ":" .. location
    end
    local authority = u.host
    if u.port ~= 443 then
        authority = authority .. ":" .. tostring(u.port)
    end
    if location:sub(1, 1) == "/" then
        return u.scheme .. "://" .. authority .. location
    end
    local base = u.path:match("^(.*/)") or "/"
    return u.scheme .. "://" .. authority .. base .. location
end

local function stream_to_file(res, temp_path, deadline)
    local reader = res.body_reader
    if not reader then
        return nil, "响应没有正文"
    end

    local file, open_err = io.open(temp_path, "wb")
    if not file then
        return nil, "创建临时文件失败: " .. tostring(open_err)
    end

    local total = 0
    local read_err
    while true do
        local chunk, chunk_err = reader(READ_CHUNK_SIZE)
        local stop = false

        if chunk then
            total = total + #chunk
            if total > MAX_DOWNLOAD_BYTES then
                read_err = "响应超过大小限制"
                stop = true
            elseif ngx.now() > deadline then
                read_err = "下载超时"
                stop = true
            else
                local written, write_err = file:write(chunk)
                if not written then
                    read_err = "写入临时文件失败: " .. tostring(write_err)
                    stop = true
                end
            end
        end

        if not stop then
            if chunk_err then
                if chunk_err ~= "closed" then
                    read_err = "读取响应失败: " .. tostring(chunk_err)
                end
                stop = true
            elseif not chunk then
                stop = true
            end
        end

        if stop then
            break
        end
    end

    local flushed, flush_err = file:flush()
    file:close()
    if not read_err and not flushed then
        read_err = "写入临时文件失败: " .. tostring(flush_err)
    end
    if read_err then
        os.remove(temp_path)
        return nil, read_err
    end
    if total == 0 then
        os.remove(temp_path)
        return nil, "响应内容为空"
    end
    return { bytes = total }
end

local function download_url(url, temp_path, deadline, depth)
    depth = depth or 0
    if depth > MAX_REDIRECTS then
        return nil, "重定向次数过多"
    end
    if not parser.source_allowed(url) then
        return nil, "下载地址不合法: " .. tostring(url)
    end

    local u = parser.parse_url(url)
    if not u then
        return nil, "下载地址格式错误"
    end
    local ip, resolve_err = resolve(u.host)
    if not ip then
        return nil, resolve_err
    end
    if not ip_utils.is_public_ip(ip) then
        return nil, "下载地址解析到内网或保留 IP: " .. tostring(ip)
    end

    local httpc, new_err = http.new()
    if not httpc then
        return nil, tostring(new_err)
    end
    httpc:set_timeouts(CONNECT_TIMEOUT, SEND_TIMEOUT, READ_TIMEOUT)

    local connected, connect_err = httpc:connect({
        scheme = u.scheme,
        host = ip,
        port = u.port,
        ssl_server_name = u.host,
        ssl_verify = true,
    })
    if not connected then
        httpc:close()
        return nil, "连接 " .. u.host .. " 失败: " .. tostring(connect_err)
    end

    local host_header = u.host
    if u.port ~= 443 then
        host_header = host_header .. ":" .. tostring(u.port)
    end
    local res, request_err = httpc:request({
        method = "GET",
        path = u.path,
        headers = {
            Host = host_header,
            ["User-Agent"] = "ZhongKui-WAF/1.0",
            ["Accept"] = "*/*",
            ["Connection"] = "close",
        },
    })
    if not res then
        httpc:close()
        return nil, "请求失败: " .. tostring(request_err)
    end

    local status = res.status
    if status == 301 or status == 302 or status == 303 or status == 307 or status == 308 then
        local location = res.headers["Location"]
        httpc:close()
        if not location or location == "" then
            return nil, "重定向缺少 Location"
        end
        return download_url(absolute_url(u, location), temp_path, deadline, depth + 1)
    end

    if status ~= 200 then
        httpc:close()
        return nil, "上游返回 HTTP " .. tostring(status)
    end

    local info, stream_err = stream_to_file(res, temp_path, deadline)
    httpc:close()
    if not info then
        return nil, stream_err
    end
    return info
end


-- 下载并替换 target_path；spec 为 { urls, ip_version }，默认 IPv4 库；keepalive 在每次切换下载源前调用（用于续期锁）
-- 成功返回 true, {url=, bytes=}，失败返回 nil, 错误原因
function _M.download(target_path, spec, keepalive)
    spec = spec or _M.SPECS.v4
    local urls = spec.urls
    local temp_path = db_file.temp_path(target_path, "download")
    local errors = {}

    for _, url in ipairs(urls) do
        if keepalive then
            pcall(keepalive)
        end
        local deadline = ngx.now() + SOURCE_DEADLINE
        local called, info, err = pcall(download_url, url, temp_path, deadline)
        if not called then
            info, err = nil, tostring(info)
        end
        if info then
            local valid, valid_result = validator.validate_ip2region_file(temp_path)
            if not valid then
                err = "文件校验失败: " .. tostring(valid_result)
            elseif spec.ip_version and valid_result ~= spec.ip_version then
                err = "xdb 版本与目标不匹配"
            else
                local replaced, replace_err = db_file.replace_file(temp_path, target_path)
                if replaced then
                    ngx.log(ngx.INFO, "geoip database updated: ", target_path, " <- ", url)
                    return true, { url = url, bytes = info.bytes }
                end
                err = "替换库文件失败: " .. tostring(replace_err)
            end
        end
        os.remove(temp_path)
        local message = url .. " -> " .. tostring(err)
        errors[#errors + 1] = message
        ngx.log(ngx.WARN, "geoip database download failed: ", message)
    end

    return nil, "下载失败（已尝试 " .. tostring(#urls) .. " 个来源）: " .. concat(errors, "；")
end

return _M
