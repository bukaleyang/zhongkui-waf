-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- DNS 服务器解析：配置覆盖 > 系统 /etc/resolv.conf > 内置公共 DNS 兜底。
-- 内置兜底只在系统 DNS 不可用时生效（如 Windows 无 /etc/resolv.conf），
-- 避免 Linux/内网环境绕过本机 DNS。

local _M = {}

local IS_WINDOWS = package.config:sub(1, 1) == "\\"

-- 阿里公共 DNS：223.5.5.5 / 223.6.6.6；腾讯 DNSPod：119.29.29.29 / 119.28.28.28
local FALLBACK_NAMESERVERS = {
    "223.5.5.5",
    "119.29.29.29",
    "223.6.6.6",
    "119.28.28.28",
}

local function system_nameservers()
    local servers = {}
    if IS_WINDOWS then
        return servers
    end

    local handle = io.open("/etc/resolv.conf", "r")
    if not handle then
        return servers
    end
    for line in handle:lines() do
        local ns = line:match("^%s*nameserver%s+([^%s#]+)")
        if ns and ns ~= "" then
            servers[#servers + 1] = ns
        end
    end
    handle:close()
    return servers
end

-- configured 可传 system.json 中的 threatIntel.nameservers（数组）
function _M.get_nameservers(configured)
    local servers = {}
    if type(configured) == "table" then
        for _, server in ipairs(configured) do
            if type(server) == "string" and server ~= "" then
                servers[#servers + 1] = server
            end
        end
    end
    if #servers > 0 then
        return servers
    end

    servers = system_nameservers()
    if #servers > 0 then
        return servers
    end

    for i = 1, #FALLBACK_NAMESERVERS do
        servers[i] = FALLBACK_NAMESERVERS[i]
    end
    return servers
end

return _M
