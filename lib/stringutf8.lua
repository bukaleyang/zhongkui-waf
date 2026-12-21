-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2023 bukale bukale2022@163.com

local len = string.len
local sub = string.sub
local match = string.match
local byte = string.byte

local concat = table.concat
local insert = table.insert
local newtab = table.new
local abs = math.abs

local ngxfind = ngx.re.find

local error = error

local _M = {}

local INDEX_OUT_OF_RANGE = "String index out of range: "
local NOT_NUMBER = "number expected, got "
local NOT_STRING = "string expected, got "
local NOT_STRING_NIL = "string expected, got nil"

function _M.to_char_array(str)
    local array
    if str then
        local length = len(str)
        array = newtab(length, 0)

        local byteLength = 1
        local i, j = 1, 1
        while i <= length do
            local first_byte = byte(str, i)
            if first_byte >= 0 and first_byte < 128 then
                byteLength = 1
            elseif first_byte > 191 and first_byte < 224 then
                byteLength = 2
            elseif first_byte > 223 and first_byte < 240 then
                byteLength = 3
            elseif first_byte > 239 and first_byte < 248 then
                byteLength = 4
            end

            j = i + byteLength
            local char = sub(str, i, j - 1)
            i = j
            insert(array, char)
        end
    end

    return array
end

function _M.sub(str, i, j)
    local sub_str
    if str then
        if i == nil then
            i = 1
        end

        if type(i) ~= "number" then
            error(NOT_NUMBER .. type(i))
        end

        if i < 1 then
            error(INDEX_OUT_OF_RANGE .. i)
        end

        if j then
            if type(j) ~= "number" then
                error(NOT_NUMBER .. type(j))
            end
        end

        local array = _M.to_char_array(str)
        if array then
            local length = #array
            local subLen = length - i
            if subLen < 0 then
                error(INDEX_OUT_OF_RANGE .. subLen)
            end

            if not j then
                sub_str = concat(array, "", i)
            else
                if abs(j) > length then
                    error(INDEX_OUT_OF_RANGE .. j)
                end
                if j < 0 then
                    j = length + j + 1
                end
                sub_str = concat(array, "", i, j)
            end
        end
    end

    return sub_str
end

function _M.trim(str)
    if str then
        str = ngx.re.gsub(str, "^\\s*|\\s*$", "", "jo")
    end

    return str
end

function _M.len(str)
    local str_len = 0
    if str then
        if type(str) ~= "string" then
            error(NOT_STRING .. type(str))
        end

        local length = len(str)

        local i = 1
        while i <= length do
            local first_byte = byte(str, i)
            if first_byte >= 0 and first_byte < 128 then
                i = i + 1
            elseif first_byte > 191 and first_byte < 224 then
                i = i + 2
            elseif first_byte > 223 and first_byte < 240 then
                i = i + 3
            elseif first_byte > 239 and first_byte < 248 then
                i = i + 4
            end

            str_len = str_len + 1
        end
    else
        error(NOT_STRING_NIL)
    end

    return str_len
end

function _M.default_if_blank(str, default_str)
    if default_str == nil then
        default_str = ""
    end

    if str == nil or match(str, "^%s*$") then
        return default_str
    end

    return str
end

function _M.split(input_str, delimiter)
    if not input_str then
        return nil
    end

    local length = len(input_str)
    local result = {}

    if length == 0 then
        return result
    end

    local ctx = { pos = 1 }
    local start = 1

    while ctx.pos < length do
        local from = ngxfind(input_str, delimiter, "jo", ctx)

        if from then
            insert(result, sub(input_str, start, from - 1))
            start = ctx.pos
        else
            insert(result, sub(input_str, start, length))
            break
        end
    end

    return result
end

-- 把非法 UTF-8 字节序列替换为 '?'，使字符串可写入 utf8mb4 文本列（合法中文原样保留）
function _M.sanitize_utf8(str)
    if str == nil or str == "" then
        return str
    end

    -- 纯 ASCII 快速返回
    if not ngxfind(str, "[\\x80-\\xFF]", "jo") then
        return str
    end

    -- 输出元素数是字符数而非字节数（中文 3 字节/个），不能按字节数 len 预分配
    local out = newtab(0, 0)
    local i, n = 1, len(str)

    while i <= n do
        local c = byte(str, i)
        if c < 0x80 then
            insert(out, sub(str, i, i))
            i = i + 1
        else
            -- 合法首字节：0xC2-0xDF(2字节) 0xE0-0xEF(3字节) 0xF0-0xF4(4字节)，
            -- 0xC0/0xC1(超长编码)和 0xF5-0xFF 直接判非法
            local seq_len = nil
            if c >= 0xC2 and c <= 0xDF then
                seq_len = 2
            elseif c >= 0xE0 and c <= 0xEF then
                seq_len = 3
            elseif c >= 0xF0 and c <= 0xF4 then
                seq_len = 4
            end

            local valid = false
            if seq_len and i + seq_len - 1 <= n then
                valid = true
                -- 首续字节的额外约束（MySQL utf8mb4 同样校验）：
                -- E0 后须 A0-BF(防 3 字节超长)、ED 后须 80-9F(排除代理区)、
                -- F0 后须 90-BF(防 4 字节超长)、F4 后须 80-8F(不超过 U+10FFFF)
                local b1 = byte(str, i + 1)
                if b1 < 0x80 or b1 > 0xBF
                    or (c == 0xE0 and b1 < 0xA0)
                    or (c == 0xED and b1 >= 0xA0)
                    or (c == 0xF0 and b1 < 0x90)
                    or (c == 0xF4 and b1 >= 0x90) then
                    valid = false
                end

                if valid then
                    for j = 2, seq_len - 1 do
                        local cc = byte(str, i + j)
                        if cc < 0x80 or cc > 0xBF then
                            valid = false
                            break
                        end
                    end
                end
            end

            if valid then
                insert(out, sub(str, i, i + seq_len - 1))
                i = i + seq_len
            else
                insert(out, "?")
                i = i + 1
            end
        end
    end

    return concat(out)
end

return _M
