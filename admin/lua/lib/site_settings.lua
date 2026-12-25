-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- 站点设置继承公共逻辑：
-- 1. 配置文件按顶层字段继承（站点文件只保存覆盖项，不复制全局配置）；
-- 2. 规则文件按模块继承（站点规则文件存在即独立，不存在即跟随全局）；
-- 3. 写入时按最小覆盖原则落盘，恢复继承时删除对应覆盖项/规则文件。

local cjson = require "cjson"
local lfs = require "lfs"
local config = require "config"
local file = require "file_utils"

local cjson_decode = cjson.decode
local cjson_encode = cjson.encode
local pairs = pairs
local type = type

local _M = {}

local CONF_PATH = config.CONF_PATH

local RULE_MODULES = {
    acl = true,
    cc = true,
    sensitive = true,
    ["user-agent"] = true,
    blackUrl = true,
    args = true,
    headers = true,
    cookie = true,
    post = true,
    httpMethod = true,
    fileExt = true,
}

local DEFENSE_RULE_MODULES = {
    blackUrl = true,
    args = true,
    headers = true,
    cookie = true,
    post = true,
    httpMethod = true,
    fileExt = true,
}

local DEFENSE_CONFIG_MODULES = {
    blackUrl = true,
    args = true,
    headers = true,
    cookie = true,
    post = true,
    httpMethod = true,
    fileExt = true,
    sqli = true,
    xss = true,
    fileContentCheck = true,
    whiteUrl = true,
}

_M.DEFENSE_RULE_MODULES = DEFENSE_RULE_MODULES
_M.DEFENSE_CONFIG_MODULES = DEFENSE_CONFIG_MODULES

function _M.is_valid_site_id(site_id)
    return type(site_id) == "string" and site_id:match("^%d+$") ~= nil
end

function _M.is_valid_rule_module(module_id)
    return type(module_id) == "string" and RULE_MODULES[module_id] == true
end

function _M.is_defense_rule_module(module_id)
    return type(module_id) == "string" and DEFENSE_RULE_MODULES[module_id] == true
end

function _M.is_defense_config_module(module_id)
    return type(module_id) == "string" and DEFENSE_CONFIG_MODULES[module_id] == true
end

function _M.site_config_path(site_id)
    if site_id == "0" then
        return CONF_PATH .. "/global.json"
    end
    return CONF_PATH .. "/sites/" .. site_id .. "/config.json"
end

function _M.site_rule_path(site_id, module_id)
    if site_id == "0" then
        return CONF_PATH .. "/global_rules/" .. module_id .. ".json"
    end
    return CONF_PATH .. "/sites/" .. site_id .. "/rules/" .. module_id .. ".json"
end

function _M.global_rule_path(module_id)
    return CONF_PATH .. "/global_rules/" .. module_id .. ".json"
end

local GLOBAL_WORDS_PATH = CONF_PATH .. "/global_rules/sensitiveWords"

function _M.words_path(site_id)
    if site_id == "0" then
        return GLOBAL_WORDS_PATH
    end
    return CONF_PATH .. "/sites/" .. site_id .. "/rules/sensitiveWords"
end

function _M.is_regular_file(path)
    local ok, attr = pcall(lfs.attributes, path)
    return ok and type(attr) == "table" and attr.mode == "file"
end

local function ensure_dir(path)
    if not path or path == "" then
        return true
    end
    if _M.is_regular_file(path) then
        return true
    end
    local ok, attr = pcall(lfs.attributes, path)
    if ok and type(attr) == "table" and attr.mode == "directory" then
        return true
    end

    local parent = path:match("^(.*)[/\\][^/\\]+$")
    if parent and parent ~= "" then
        local parent_ok, parent_err = ensure_dir(parent)
        if not parent_ok then
            return nil, parent_err
        end
    end
    local created, err = lfs.mkdir(path)
    if not created then
        local check_ok, check_attr = pcall(lfs.attributes, path)
        if not (check_ok and type(check_attr) == "table" and check_attr.mode == "directory") then
            return nil, err or ("无法创建目录：" .. path)
        end
    end
    return true
end

-- 返回 value, err, exists；文件不存在时 exists=false 且不报错，文件损坏时明确返回错误
local function read_json_file(path)
    if not _M.is_regular_file(path) then
        return nil, nil, false
    end
    local content = file.read_file_to_string(path)
    if not content or content == "" then
        return nil, "配置文件为空或无法读取：" .. path, true
    end
    local ok, value = pcall(cjson_decode, content)
    if not ok or type(value) ~= "table" then
        return nil, "配置文件解析失败：" .. path, true
    end
    return value, nil, true
end

local function read_global_config()
    local cfg, err, exists = read_json_file(_M.site_config_path("0"))
    if exists and not cfg then
        return nil, err
    end
    return cfg or {}, nil
end

-- 读取站点覆盖配置：不存在返回空表，损坏返回错误
local function read_site_overrides(site_id)
    local cfg, err, exists = read_json_file(_M.site_config_path(site_id))
    if exists and not cfg then
        return nil, err
    end
    return cfg or {}, nil
end

function _M.is_global_waf_off()
    local global_cfg = read_global_config()
    if not global_cfg then
        return false
    end
    return type(global_cfg.waf) == "table" and global_cfg.waf.state == "off"
end

-- 返回 source, inherited：
--   source: "global"（全局设置）| "inherited"（站点跟随全局）| "site"（站点独立配置）
--   inherited: 仅站点且未覆盖时为 true，明确表达来源而不是比较值是否相等
function _M.scope(site_id, overridden)
    if site_id == "0" then
        return "global", false
    end
    if overridden then
        return "site", false
    end
    return "inherited", true
end

-- 读取站点生效配置（浅合并顶层字段），返回 effective, meta, err
-- meta.overrides[key] 表示站点文件显式存在该顶层字段（空表也算显式覆盖）
function _M.get_effective(site_id)
    local global_cfg, global_err = read_global_config()
    if not global_cfg then
        return nil, nil, global_err
    end

    if site_id == "0" then
        return global_cfg, {
            is_global = true,
            overrides = {},
            raw = global_cfg,
            global = global_cfg,
        }, nil
    end

    local raw, site_err = read_site_overrides(site_id)
    if not raw then
        return nil, nil, site_err
    end

    local overrides = {}
    for k, _ in pairs(raw) do
        overrides[k] = true
    end

    local effective = {}
    for k, v in pairs(global_cfg) do
        effective[k] = v
    end
    for k, v in pairs(raw) do
        effective[k] = v
    end

    return effective, {
        is_global = false,
        overrides = overrides,
        raw = raw,
        global = global_cfg,
    }, nil
end

function _M.load_config_for_write(site_id)
    if site_id == "0" then
        return read_global_config()
    end
    return read_site_overrides(site_id)
end

function _M.write_site_config(site_id, cfg)
    local ok, err = config.update_site_config_file(site_id, cjson_encode(cfg))
    if not ok then
        return nil, "保存失败：" .. tostring(err or "unknown error")
    end
    return true
end

-- 写入某个顶层单元（waf/bot/acl 等），站点文件只新增/替换该顶层字段
function _M.set_config_unit(site_id, key, value)
    local cfg, err = _M.load_config_for_write(site_id)
    if not cfg then
        return nil, err
    end
    cfg[key] = value
    return _M.write_site_config(site_id, cfg)
end

function _M.shallow_copy(t)
    local result = {}
    if type(t) == "table" then
        for k, v in pairs(t) do
            result[k] = v
        end
    end
    return result
end

function _M.values_equal(a, b)
    if a == b then
        return true
    end
    if type(a) ~= "table" or type(b) ~= "table" then
        return false
    end
    for k, v in pairs(a) do
        if not _M.values_equal(v, b[k]) then
            return false
        end
    end
    for k in pairs(b) do
        if a[k] == nil then
            return false
        end
    end
    return true
end

-- 单个顶层单元的继承来源：source, inherited
function _M.unit_scope(site_id, meta, key)
    local overridden = meta ~= nil and meta.overrides ~= nil and meta.overrides[key] == true
    return _M.scope(site_id, overridden)
end

-- 按最小覆盖保存单个顶层单元；与站点原始覆盖（全局视图下为全局配置）相同则跳过写入。
-- 站点未覆盖时 raw[key] 为 nil，必然触发写入，从而在首次修改时创建站点独立配置。
-- 返回 ok, changed, err
function _M.save_unit(site_id, key, value, meta)
    local baseline = meta and meta.raw or nil
    if baseline and _M.values_equal(baseline[key], value) then
        return true, false, nil
    end
    local ok, err = _M.set_config_unit(site_id, key, value)
    if not ok then
        return false, false, err
    end
    return true, true, nil
end

-- 删除站点配置中的若干顶层字段；没有剩余字段时删除站点配置文件
-- 返回 ok, changed, err
function _M.delete_config_keys(site_id, keys)
    if site_id == "0" then
        return false, false, "param error"
    end
    local path = _M.site_config_path(site_id)
    if not _M.is_regular_file(path) then
        return true, false, nil
    end
    local cfg, err = read_site_overrides(site_id)
    if not cfg then
        return false, false, err
    end

    local changed = false
    for _, key in ipairs(keys or {}) do
        if cfg[key] ~= nil then
            cfg[key] = nil
            changed = true
        end
    end
    if not changed then
        return true, false, nil
    end

    if next(cfg) == nil then
        local ok, rm_err = os.remove(path)
        if not ok and _M.is_regular_file(path) then
            return false, false, "恢复失败：" .. tostring(rm_err or "unknown error")
        end
        return true, true, nil
    end

    local ok, werr = _M.write_site_config(site_id, cfg)
    if not ok then
        return false, false, werr
    end
    return true, true, nil
end

function _M.delete_config_key(site_id, key)
    return _M.delete_config_keys(site_id, { key })
end

-- 规则文件路径：站点规则文件存在则使用站点文件，否则回退全局文件
function _M.resolve_rule(site_id, module_id)
    local global_path = _M.global_rule_path(module_id)
    if site_id == "0" then
        return global_path, false
    end
    local site_path = _M.site_rule_path(site_id, module_id)
    if _M.is_regular_file(site_path) then
        return site_path, false
    end
    return global_path, true
end

function _M.is_rule_inherited(site_id, module_id)
    if site_id == "0" then
        return false
    end
    return not _M.is_regular_file(_M.site_rule_path(site_id, module_id))
end

-- 规则文件的继承来源：source, inherited
function _M.rule_scope(site_id, module_id)
    return _M.scope(site_id, not _M.is_rule_inherited(site_id, module_id))
end

-- 为响应附加 {config, rules} 两单元来源，供 ACL/CC/Bot 等配置与规则分开的页面使用
function _M.append_module_scopes(response, site_id, meta, config_key, module_id)
    local config_src, config_inh = _M.unit_scope(site_id, meta, config_key)
    local rules_src, rules_inh = _M.rule_scope(site_id, module_id)
    response.source = { config = config_src, rules = rules_src }
    response.inherited = { config = config_inh, rules = rules_inh }
end

-- 读取规则列表数据，返回 table, inherited, err；站点/全局文件都不存在时视为空规则集
function _M.read_rule_table(site_id, module_id)
    if not _M.is_valid_rule_module(module_id) then
        return nil, false, "param error"
    end
    local path, inherited = _M.resolve_rule(site_id, module_id)
    local rule_table, err, exists = read_json_file(path)
    if exists and not rule_table then
        return nil, inherited, err
    end
    if not rule_table then
        rule_table = { moduleName = "", rules = {}, nextId = 1 }
    end
    if type(rule_table.rules) ~= "table" then
        rule_table.rules = {}
    end
    return rule_table, inherited, nil
end

-- 读取规则文件用于写入：站点未独立时以全局规则为蓝本复制到内存，真正写入时才创建站点文件
function _M.load_rule_for_write(site_id, module_id)
    if not _M.is_valid_rule_module(module_id) then
        return nil, false, "param error"
    end
    -- 与配置写入一致：目标站点/全局配置损坏时拒绝写规则文件
    local _, cfg_err = _M.load_config_for_write(site_id)
    if cfg_err then
        return nil, false, cfg_err
    end
    local inherited = _M.is_rule_inherited(site_id, module_id)
    local path = _M.resolve_rule(site_id, module_id)
    local rule_table, err, exists = read_json_file(path)
    if exists and not rule_table then
        return nil, inherited, err
    end
    if not rule_table then
        rule_table = { moduleName = "", rules = {}, nextId = 1 }
    end
    if type(rule_table.rules) ~= "table" then
        rule_table.rules = {}
    end
    return rule_table, inherited, nil
end

function _M.save_rule_table(site_id, module_id, rule_table)
    local ok, err = config.update_site_module_rule_file(site_id, module_id, cjson_encode(rule_table))
    if not ok then
        return nil, "保存失败：" .. tostring(err or "unknown error")
    end
    return true
end

function _M.remove_site_rule(site_id, module_id)
    if site_id == "0" then
        return false, false, "param error"
    end
    local path = _M.site_rule_path(site_id, module_id)
    if not _M.is_regular_file(path) then
        return true, false, nil
    end
    local ok, err = os.remove(path)
    if not ok and _M.is_regular_file(path) then
        return false, false, "恢复失败：" .. tostring(err or "unknown error")
    end
    return true, true, nil
end

-- 敏感词文件（无 .json 后缀）：站点文件存在（即使为空）即独立，不存在则回退全局
function _M.is_words_inherited(site_id)
    if site_id == "0" then
        return false
    end
    return not _M.is_regular_file(_M.words_path(site_id))
end

-- 敏感词文件的继承来源：source, inherited
function _M.words_scope(site_id)
    return _M.scope(site_id, not _M.is_words_inherited(site_id))
end

function _M.read_words(site_id)
    if site_id == "0" then
        return file.read_file_to_string(GLOBAL_WORDS_PATH) or "", false, nil
    end
    local site_path = _M.words_path(site_id)
    if _M.is_regular_file(site_path) then
        local content = file.read_file_to_string(site_path)
        if content == nil then
            return nil, false, "读取失败：" .. site_path
        end
        return content, false, nil
    end
    return file.read_file_to_string(GLOBAL_WORDS_PATH) or "", true, nil
end

function _M.save_words(site_id, content)
    local path = _M.words_path(site_id)
    if site_id ~= "0" then
        local dir_ok, dir_err = ensure_dir(CONF_PATH .. "/sites/" .. site_id .. "/rules")
        if not dir_ok then
            return nil, "保存失败：" .. tostring(dir_err or "unknown error")
        end
    end
    local ok, err = file.write_string_to_file_atomic(path, content)
    if not ok then
        return nil, "保存失败：" .. tostring(err or "unknown error")
    end
    return true
end

function _M.remove_site_words(site_id)
    if site_id == "0" then
        return false, false, "param error"
    end
    local site_path = _M.words_path(site_id)
    if not _M.is_regular_file(site_path) then
        return true, false, nil
    end
    local ok, err = os.remove(site_path)
    if not ok and _M.is_regular_file(site_path) then
        return false, false, "恢复失败：" .. tostring(err or "unknown error")
    end
    return true, true, nil
end

return _M
