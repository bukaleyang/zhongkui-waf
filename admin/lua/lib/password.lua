-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- 密码哈希：scrypt（内存硬，显著提高 GPU/ASIC 离线爆破成本）
-- 存储格式：scrypt$N=131072,r=8,p=1$<salt_base64>$<hash_base64>
-- 兼容旧格式：大写 hex 的 md5(md5(password .. salt))，旧盐由调用方从 user.json 读取后传入

local kdf = require "resty.openssl.kdf"
local rand = require "resty.openssl.rand"
local bit = require "bit"

local tonumber = tonumber
local format = string.format
local match = string.match
local sub = string.sub
local upper = string.upper
local byte = string.byte
local bxor = bit.bxor
local bor = bit.bor
local band = bit.band
local md5 = ngx.md5
local encode_base64 = ngx.encode_base64
local decode_base64 = ngx.decode_base64

local _M = {}

local SCHEME = "scrypt"
local SCRYPT_N = 131072      -- 2^17：单次约 128MB 内存
local SCRYPT_R = 8
local SCRYPT_P = 1
local SALT_LEN = 16
local KEY_LEN = 32
local MAX_N = 2 ^ 20         -- 校验已有哈希时的 N 上限，避免异常参数耗尽内存
local SCRYPT_MAXMEM = 256 * 1024 * 1024

-- 常量时间比较，避免按字节提前返回泄露哈希内容
local function secure_equals(a, b)
    if type(a) ~= "string" or type(b) ~= "string" or #a ~= #b then
        return false
    end

    local diff = 0
    for i = 1, #a do
        diff = bor(diff, bxor(byte(a, i), byte(b, i)))
    end

    return diff == 0
end

-- 调用 scrypt；outlen 与已有哈希长度一致，便于以后调整输出长度
local function derive(password, salt, n, r, p, outlen)
    if 128 * n * r > SCRYPT_MAXMEM then
        return nil, "scrypt parameters exceed memory limit"
    end

    local key, err = kdf.derive({
        type = kdf.SCRYPT,
        pass = password,
        salt = salt,
        outlen = outlen,
        scrypt_N = n,
        scrypt_r = r,
        scrypt_p = p,
        scrypt_maxmem = SCRYPT_MAXMEM,
    })

    if not key then
        return nil, err
    end

    return key
end

-- 解析 scrypt$N=..,r=..,p=..$salt$hash，任何异常都返回 nil（失败关闭）
local function parse_scrypt(stored)
    local params, salt_b64, hash_b64 = match(stored, "^scrypt%$([^%$]+)%$([^%$]+)%$([^%$]+)$")
    if not params then
        return nil, "invalid scrypt format"
    end

    local n, r, p = match(params, "^N=(%d+),r=(%d+),p=(%d+)$")
    if not n then
        return nil, "invalid scrypt parameters"
    end

    n, r, p = tonumber(n), tonumber(r), tonumber(p)
    if not n or not r or not p or n < 2 or r < 1 or p < 1 then
        return nil, "invalid scrypt parameters"
    end

    -- scrypt 要求 N 为 2 的幂
    if n > MAX_N or band(n, n - 1) ~= 0 then
        return nil, "unsupported scrypt N"
    end

    local salt = decode_base64(salt_b64)
    local hash = decode_base64(hash_b64)
    if not salt or not hash or #salt < 8 or #hash < 16 or #hash > 128 then
        return nil, "invalid scrypt salt or hash"
    end

    return { n = n, r = r, p = p, salt = salt, hash = hash }
end

-- 生成新哈希，返回存储字符串；失败返回 nil, err
function _M.hash(password)
    if type(password) ~= "string" or password == "" then
        return nil, "password is empty"
    end

    local salt, salt_err = rand.bytes(SALT_LEN)
    if not salt then
        return nil, salt_err or "failed to generate salt"
    end

    local key, err = derive(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P, KEY_LEN)
    if not key then
        return nil, err
    end

    return format("%s$N=%d,r=%d,p=%d$%s$%s",
        SCHEME, SCRYPT_N, SCRYPT_R, SCRYPT_P,
        encode_base64(salt), encode_base64(key))
end

-- 校验密码：返回 ok, needs_rehash, err
-- scrypt 记录按自身参数校验；参数低于当前策略时 needs_rehash=true
-- 非 scrypt 记录按旧 MD5+盐校验，校验成功即 needs_rehash=true
function _M.verify(password, stored, legacy_salt)
    if type(password) ~= "string" or type(stored) ~= "string" or stored == "" then
        return false, false, "invalid password or stored hash"
    end

    if sub(stored, 1, #SCHEME + 1) == SCHEME .. "$" then
        local parsed, parse_err = parse_scrypt(stored)
        if not parsed then
            return false, false, parse_err
        end

        local key, derive_err = derive(password, parsed.salt, parsed.n, parsed.r, parsed.p, #parsed.hash)
        if not key then
            return false, false, derive_err
        end

        if not secure_equals(key, parsed.hash) then
            return false, false
        end

        local needs_rehash = parsed.n ~= SCRYPT_N or parsed.r ~= SCRYPT_R
            or parsed.p ~= SCRYPT_P or #parsed.salt ~= SALT_LEN or #parsed.hash ~= KEY_LEN

        return true, needs_rehash
    end

    -- 旧格式：md5(md5(password .. salt))，存储为大写 hex
    if type(legacy_salt) ~= "string" or legacy_salt == "" then
        return false, false, "legacy salt is missing"
    end

    local legacy = upper(md5(md5(password .. legacy_salt)))
    if not secure_equals(legacy, stored) then
        return false, false
    end

    return true, true
end

return _M
