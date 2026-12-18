-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- 管理员会话 token：JWT(HS256) 紧凑格式
-- 结构：base64url(header).base64url(payload).base64url(HMAC-SHA256)
-- 签名 key 由系统 secret 派生；payload 只含非敏感声明，校验签名和有效期
-- 账号 token_version / 撤销名单 / IP / UA 绑定由 user.lua 结合 user.json 校验

local cjson = require "cjson"
local hmac = require "resty.openssl.hmac"
local bit = require "bit"

local tonumber = tonumber
local type = type
local byte = string.byte
local gsub = string.gsub
local match = string.match
local rep = string.rep
local encode_json = cjson.encode
local decode_json = cjson.decode
local encode_base64 = ngx.encode_base64
local decode_base64 = ngx.decode_base64
local bxor = bit.bxor
local bor = bit.bor

local _M = {}

-- 只接受本项目签发的固定 header，拒绝 alg=none 等其他算法
local HEADER_B64 = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
local MAX_TOKEN_LEN = 4096

local function base64url_encode(s)
    local b = encode_base64(s)
    b = gsub(b, "%+", "-")
    b = gsub(b, "/", "_")
    b = gsub(b, "=+$", "")
    return b
end

local function base64url_decode(s)
    if type(s) ~= "string" or s == "" or match(s, "[^%w%-_]") then
        return nil
    end
    local b = gsub(s, "%-", "+")
    b = gsub(b, "_", "/")
    local rem = #b % 4
    if rem == 1 then
        return nil
    elseif rem > 0 then
        b = b .. rep("=", 4 - rem)
    end
    local decoded = decode_base64(b)
    if not decoded then
        return nil
    end
    -- 拒绝非规范 base64url 编码（末字符填充位非 0），避免同一签名被改写出多个等价 token
    if base64url_encode(decoded) ~= s then
        return nil
    end
    return decoded
end

-- 常量时间比较，避免按字节提前返回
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

local function hmac_sha256(key, data)
    local ctx, err = hmac.new(key, "sha256")
    if not ctx then
        return nil, err
    end
    return ctx:final(data)
end

-- 由系统 secret 派生专用签名 key，避免直接复用其他用途的 secret
function _M.derive_key(secret)
    if type(secret) ~= "string" or secret == "" then
        return nil, "secret is empty"
    end
    return hmac_sha256(secret, "zhongkui-waf/admin-auth/v1")
end

function _M.issue(signing_key, claims)
    if type(signing_key) ~= "string" or #signing_key ~= 32 then
        return nil, "invalid signing key"
    end
    if type(claims) ~= "table" then
        return nil, "invalid claims"
    end

    local payload_json, err = encode_json(claims)
    if not payload_json then
        return nil, err
    end

    local payload_b64 = base64url_encode(payload_json)
    local signing_input = HEADER_B64 .. "." .. payload_b64
    local sig, hmac_err = hmac_sha256(signing_key, signing_input)
    if not sig then
        return nil, hmac_err
    end

    return signing_input .. "." .. base64url_encode(sig)
end

-- 校验签名、格式和有效期，返回 payload；claims 的业务校验由调用方完成
function _M.verify(signing_key, token, now)
    if type(signing_key) ~= "string" or #signing_key ~= 32 then
        return nil, "invalid signing key"
    end
    if type(token) ~= "string" or token == "" or #token > MAX_TOKEN_LEN then
        return nil, "invalid token"
    end

    local header_b64, payload_b64, sig_b64 = match(token, "^([^%.]+)%.([^%.]+)%.([^%.]+)$")
    if not header_b64 then
        return nil, "invalid token format"
    end
    if header_b64 ~= HEADER_B64 then
        return nil, "unsupported token algorithm"
    end

    local sig = base64url_decode(sig_b64)
    if not sig then
        return nil, "invalid token signature"
    end

    local expected, hmac_err = hmac_sha256(signing_key, header_b64 .. "." .. payload_b64)
    if not expected then
        return nil, hmac_err
    end
    if not secure_equals(sig, expected) then
        return nil, "token signature mismatch"
    end

    local payload_json = base64url_decode(payload_b64)
    if not payload_json then
        return nil, "invalid token payload"
    end
    local decoded, payload = pcall(decode_json, payload_json)
    if not decoded or type(payload) ~= "table" then
        return nil, "invalid token payload"
    end

    now = now or ngx.time()
    local iat = tonumber(payload.iat)
    local exp = tonumber(payload.exp)
    if not iat or not exp or exp <= now or iat > now + 60 then
        return nil, "token expired or invalid time"
    end

    if type(payload.tv) ~= "number"
        or type(payload.jti) ~= "string" or #payload.jti < 16 or #payload.jti > 64
        or type(payload.ip) ~= "string" or payload.ip == "" or #payload.ip > 64
        or type(payload.uah) ~= "string" or #payload.uah ~= 32 then
        return nil, "invalid token claims"
    end

    return payload
end

return _M
