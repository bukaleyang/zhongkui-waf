-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- ip2region lua_c 扩展的薄封装：C 扩展 xdb_searcher.so 由安装脚本编译并放入
-- OpenResty 的 lualib（与 libinjection.so / lfs.so 同目录，走默认 lua_package_cpath）。
-- 扩展缺失或版本过旧（缺少必需符号）时模块仍可 require，由各接口返回 nil + 错误原因，
-- 避免拖垮 WAF / 管理面板启动。

local pcall = pcall
local type = type
local tostring = tostring
local ipairs = ipairs
local table_concat = table.concat

local REQUIRED_SYMBOLS = {
    "verify",
    "load_header",
    "load_vector_index",
    "load_content",
    "new_with_buffer",
    "new_with_vector_index",
    "new_with_file_only",
}

local ok, c = pcall(require, "xdb_searcher")
local _M = {}

local load_error
if not ok then
    local reason = tostring(c)
    load_error = 'xdb_searcher 扩展不可用: ' .. (reason:match('^[^\n]*') or reason)
elseif type(c) ~= 'table' then
    load_error = 'xdb_searcher 扩展返回值异常: ' .. type(c)
else
    local missing = {}
    for _, name in ipairs(REQUIRED_SYMBOLS) do
        if type(c[name]) ~= 'function' then
            missing[#missing + 1] = name
        end
    end
    if #missing > 0 then
        load_error = 'xdb_searcher 扩展版本不兼容，缺少符号: ' .. table_concat(missing, ', ')
        c = nil
    end
end

if load_error then
    c = nil
end

_M.available = c ~= nil
_M.load_error = load_error

_M.IPv4 = c and c.IPv4 or 4
_M.IPv6 = c and c.IPv6 or 6

function _M.load_vector_index(path)
    if not c then
        return nil, _M.load_error
    end
    return c.load_vector_index(path)
end

function _M.load_content(path)
    if not c then
        return nil, _M.load_error
    end
    return c.load_content(path)
end

-- C 扩展的 verify 返回布尔值，统一转换为 nil / 错误字符串
function _M.verify(path)
    if not c then
        return _M.load_error
    end
    if not c.verify(path) then
        return 'xdb verify failed（文件损坏或不是有效的 xdb）: ' .. tostring(path)
    end
    return nil
end

function _M.load_header(path)
    if not c then
        return nil, _M.load_error
    end
    local buf, err = c.load_header(path)
    if not buf then
        return nil, err
    end
    local called, header = pcall(buf.to_table, buf)
    buf:close()
    if not called or type(header) ~= 'table' then
        return nil, '读取 xdb 文件头失败: ' .. tostring(header)
    end
    return header
end

-- 与上游 xdb_version_from_header 保持一致：结构 2 只支持 IPv4，结构 3 再看 ip_version
function _M.version_from_header(header)
    if not c then
        return nil, _M.load_error
    end
    if type(header) ~= 'table' then
        return nil, 'invalid xdb header'
    end
    if header.version == 2 then
        return c.IPv4
    end
    if header.version ~= 3 then
        return nil, 'unsupported xdb structure version ' .. tostring(header.version)
    end
    if header.ip_version == c.IPv4 then
        return c.IPv4
    elseif header.ip_version == c.IPv6 then
        return c.IPv6
    end
    return nil, 'unknown xdb ip version ' .. tostring(header.ip_version)
end

local searcher_mt = { __index = {} }

function searcher_mt.__index:close()
    if self._c then
        self._c:close()
        self._c = nil
    end
end

function searcher_mt.__index:search_by_string(ip)
    if not self._c then
        return '', 'xdb searcher closed'
    end
    if type(ip) ~= 'string' or ip == '' then
        return '', 'invalid ip'
    end
    local called, region, err = pcall(self._c.search, self._c, ip)
    if not called then
        return '', 'xdb search failed: ' .. tostring(region)
    end
    -- C 层查询失败时第一个返回值是整数错误码，第二个是错误描述
    if type(region) ~= 'string' then
        if region == -1 then
            return '', 'ip version mismatch'
        end
        return '', 'xdb search failed: ' .. tostring(err or region)
    end
    return region, nil
end

-- opts: { file, version, vector_index, content }
function _M.new(opts)
    if not c then
        return nil, _M.load_error
    end
    if type(opts) ~= 'table' then
        return nil, 'invalid xdb options'
    end
    local version = opts.version or c.IPv4
    local called, searcher, err
    if opts.content then
        called, searcher, err = pcall(c.new_with_buffer, version, opts.content)
    elseif opts.vector_index then
        called, searcher, err = pcall(c.new_with_vector_index, version, opts.file, opts.vector_index)
    else
        called, searcher, err = pcall(c.new_with_file_only, version, opts.file)
    end
    if not called then
        return nil, tostring(searcher)
    end
    if not searcher then
        return nil, err
    end
    -- 持有 v_index/content 的 Lua 引用，避免 GC 回收后 C searcher 引用悬空指针
    return setmetatable({
        _c = searcher,
        _vector_index = opts.vector_index,
        _content = opts.content,
    }, searcher_mt), nil
end

return _M
