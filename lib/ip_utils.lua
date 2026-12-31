-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2023 bukale bukale2022@163.com

local _M = {}

local ipairs = ipairs
local tonumber = tonumber
local match = string.match
local find = string.find
local sub = string.sub
local floor = math.floor

local stringutf8
local function trim(str)
    if not stringutf8 then
        stringutf8 = require("stringutf8")
    end
    return stringutf8.trim(str)
end

-- 客户端 IP 统一使用 nginx 的 $remote_addr：
--   * WAF 直接对外时，它就是真实客户端地址；
--   * 前面有 CDN/反向代理时，由 nginx realip 模块按可信代理配置还原。
-- 不直接采信客户端可自行伪造的 X-Forwarded-For / Proxy-Client-IP 等请求头，
-- 否则黑名单、CC、geoip 和攻击日志都会使用伪造值。
function _M.get_client_ip()
    return ngx.var.remote_addr or "unknown"
end

-- 是否内网IP
function _M.is_private_ip(ip)
    if not ip then
        return false
    end

    if ip == '127.0.0.1' then
        return true
    end

    local m, err = ngx.re.match(ip, '(\\d{1,3})\\.(\\d{1,3})\\.(?:\\d{1,3})\\.(?:\\d{1,3})', 'isjo')
    if m then
        local a, b = tonumber(m[1]), tonumber(m[2])
        if a == 10 then
            return true
        elseif a == 172 and b >= 16 and b <= 31 then
            return true
        elseif a == 192 and b == 168 then
            return true
        end
    else
        if err then
            ngx.log(ngx.ERR, "error: ", err)
            return
        end
    end

    return false
end

-- 解析IP名单：忽略空行，去掉每行中 # 及其后的注释内容（整行注释或行尾注释均可），再 trim
-- 返回 {ip1, ip2, ...}
function _M.parse_ip_lines(lines)
    local ip_list = {}

    if not lines then
        return ip_list
    end

    for _, line in ipairs(lines) do
        local ip = tostring(line)
        local comment_idx = find(ip, '#', 1, true)

        if comment_idx then
            ip = sub(ip, 1, comment_idx - 1)
        end

        ip = trim(ip) or ''

        if ip ~= '' then
            ip_list[#ip_list + 1] = ip
        end
    end

    return ip_list
end

-- 不参与公网访问的 IPv4 地址段：私网、回环、链路本地、CGNAT、文档/保留/组播等。
local RESERVED_IPV4_CIDRS = {
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.31.196.0/24",
    "192.52.193.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "192.175.48.0/24",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
}

local function parse_ipv4(value)
    if type(value) ~= "string" then
        return nil
    end
    local a, b, c, d = match(value, "^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then
        return nil
    end

    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    if a > 255 or b > 255 or c > 255 or d > 255 then
        return nil
    end

    return a * 16777216 + b * 65536 + c * 256 + d
end

local function parse_ipv4_cidr(cidr)
    if type(cidr) ~= "string" then
        return nil
    end
    local ip, prefix = match(cidr, "^([^/]+)/(%d+)$")
    if not ip then
        ip, prefix = cidr, "32"
    end

    prefix = tonumber(prefix)
    local n = parse_ipv4(ip)
    if not n or not prefix or prefix < 0 or prefix > 32 then
        return nil
    end

    local size = 2 ^ (32 - prefix)
    local network = floor(n / size) * size
    return network, network + size - 1, prefix
end

local RESERVED_IPV4_RANGES = {}
for _, cidr in ipairs(RESERVED_IPV4_CIDRS) do
    local first, last = parse_ipv4_cidr(cidr)
    RESERVED_IPV4_RANGES[#RESERVED_IPV4_RANGES + 1] = {first, last}
end

local function is_reserved_ipv4_range(first, last)
    for _, range in ipairs(RESERVED_IPV4_RANGES) do
        if first <= range[2] and last >= range[1] then
            return true
        end
    end
    return false
end

local function parse_ipv6_groups(ip)
    if type(ip) ~= "string" or not find(ip, ":", 1, true) then
        return nil
    end
    local double = find(ip, "::", 1, true)
    if double and find(ip, "::", double + 1, true) then
        return nil
    end

    local function parse_side(side, allow_ipv4)
        if side == "" then
            return {}
        end
        local groups = {}
        local start = 1
        while true do
            local colon = find(side, ":", start, true)
            local part = colon and sub(side, start, colon - 1) or sub(side, start)
            if part == "" then
                return nil
            end
            if allow_ipv4 and not colon and find(part, ".", 1, true) then
                local n = parse_ipv4(part)
                if not n then
                    return nil
                end
                groups[#groups + 1] = floor(n / 65536)
                groups[#groups + 1] = n % 65536
            elseif #part <= 4 and match(part, "^[0-9a-fA-F]+$") then
                groups[#groups + 1] = tonumber(part, 16)
            else
                return nil
            end
            if not colon then
                break
            end
            start = colon + 1
        end
        return groups
    end

    if double then
        local left = parse_side(sub(ip, 1, double - 1), false)
        local right = parse_side(sub(ip, double + 2), true)
        if not left or not right or #left + #right >= 8 then
            return nil
        end
        for i = #left + 1, 8 - #right do
            left[i] = 0
        end
        for i = 1, #right do
            left[#left + 1] = right[i]
        end
        return left
    end

    local groups = parse_side(ip, true)
    if not groups or #groups ~= 8 then
        return nil
    end
    return groups
end

-- 非法或保留地址返回 true，用于校验 DNS 解析结果
function _M.is_reserved_ipv6(ip)
    local groups = parse_ipv6_groups(ip)
    if not groups then
        return true
    end

    local first = groups[1]
    local zero80 = groups[1] == 0 and groups[2] == 0 and groups[3] == 0
        and groups[4] == 0 and groups[5] == 0
    if zero80 then
        if groups[6] == 0xffff then
            local v4 = groups[7] * 65536 + groups[8]
            return is_reserved_ipv4_range(v4, v4)
        end
        return true
    end
    if groups[1] == 0 and groups[2] == 0 and groups[3] == 0 and groups[4] == 0 then
        return true
    end

    -- 6to4（2002::/16）与 NAT64（64:ff9b::/96）内嵌 IPv4，按内嵌地址判定
    if first == 0x2002 then
        local v4 = groups[2] * 65536 + groups[3]
        return is_reserved_ipv4_range(v4, v4)
    end
    if first == 0x0064 and groups[2] == 0xff9b
        and groups[3] == 0 and groups[4] == 0 and groups[5] == 0 and groups[6] == 0 then
        local v4 = groups[7] * 65536 + groups[8]
        return is_reserved_ipv4_range(v4, v4)
    end

    return (first >= 0xfc00 and first <= 0xfdff) or first >= 0xfe00
end

function _M.is_reserved_ip(ip)
    local n = parse_ipv4(ip)
    if n then
        return is_reserved_ipv4_range(n, n)
    end
    return _M.is_reserved_ipv6(ip)
end

function _M.is_public_ip(ip)
    return not _M.is_reserved_ip(ip)
end

_M.parse_ipv4 = parse_ipv4
_M.parse_ipv4_cidr = parse_ipv4_cidr
_M.is_reserved_ipv4_range = is_reserved_ipv4_range

return _M
