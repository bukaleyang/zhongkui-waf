-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2023 bukale bukale2022@163.com

local cjson = require "cjson"
local file = require "file_utils"
local pager = require "lib.pager"
local nkeys = require "table.nkeys"
local site_settings = require "lib.site_settings"

local tonumber = tonumber
local pairs = pairs
local insert = table.insert
local remove = table.remove
local sort = table.sort
local pcall = pcall
local cjson_decode = cjson.decode
local cjson_encode = cjson.encode

local read_file_to_string = file.read_file_to_string
local write_string_to_file_atomic = file.write_string_to_file_atomic

local _M = {}

local function decode_rule_table(json)
    local ok, rule_table = pcall(cjson_decode, json)
    if not ok or type(rule_table) ~= "table" then
        return nil
    end
    if rule_table.rules == nil then
        rule_table.rules = {}
    end
    return rule_table
end

local function build_list_response(rule_table, list_key, sort_fn)
    local response = { code = 0, data = {}, msg = "" }
    local key = list_key or "rules"
    local rules = rule_table[key]

    if sort_fn and type(rules) == "table" then
        local sorted = {}
        for i = 1, #rules do
            sorted[i] = rules[i]
        end
        sort(sorted, sort_fn)
        rules = sorted
    end

    local data = {}
    local args, err = ngx.req.get_uri_args()
    if args then
        local page = tonumber(args["page"])
        local limit = tonumber(args["limit"])

        local begin = pager.get_lua_begin(page, limit)
        local endPage = pager.get_lua_end(page, limit)
        local k = 1

        if type(rules) == "table" then
            for i = begin, endPage do
                data[k] = rules[i]
                k = k + 1
            end
        end
    else
        response.code = 500
        response.msg = err or "param error"
    end

    response.code = response.code == 500 and 500 or 0
    response.count = type(rules) == "table" and nkeys(rules) or 0
    response.data = data
    return response
end

-- 查询规则列表；sort_fn 可选，在分页前对列表排序
function _M.list_rules(file_path, list_key, sort_fn)
    local response = { code = 200, data = {}, msg = "" }

    if file_path then
        local json = read_file_to_string(file_path)
        if json then
            local rule_table = decode_rule_table(json)
            if rule_table then
                response = build_list_response(rule_table, list_key, sort_fn)
            else
                response.code = 500
                response.msg = "rule file parse error"
            end
        else
            response.code = 500
            response.msg = "rule file not found"
        end
    else
        response.code = 500
        response.msg = "file_path error"
    end

    if response.code ~= 0 then
        ngx.log(ngx.ERR, response.msg or "")
    end

    return response
end

-- 按站点和模块查询规则列表，返回显式来源（inherited/source）
function _M.list_site_rules(site_id, module_id, list_key, sort_fn)
    if not site_settings.is_valid_site_id(site_id) then
        return { code = 500, data = {}, msg = "param error" }
    end
    if module_id ~= nil and not site_settings.is_valid_rule_module(module_id) then
        return { code = 500, data = {}, msg = "param error" }
    end

    local rule_table, inherited, err = site_settings.read_rule_table(site_id, module_id)
    if not rule_table then
        local message = err or "配置加载失败"
        ngx.log(ngx.ERR, "failed to list rules: ", tostring(message))
        return { code = 500, data = {}, msg = message }
    end

    local response = build_list_response(rule_table, list_key, sort_fn)
    response.source, response.inherited = site_settings.scope(site_id, not inherited)
    return response
end

-- 根据id查询规则
function _M.get_rule(file_path, id)
    local response = { code = 200, data = {}, msg = "" }

    if file_path then
        local json = read_file_to_string(file_path)
        if json then
            local rule_table = decode_rule_table(json)
            if rule_table then
                local rules = rule_table.rules
                local rule = nil

                if not id then
                    local args, err = ngx.req.get_uri_args()
                    if not args or not args["id"] then
                        ngx.req.read_body()
                        args, err = ngx.req.get_post_args()
                    end

                    if args then
                        id = args["id"]
                    else
                        response.code = 500
                        response.msg = err
                    end
                end

                if id then
                    id = tonumber(id)
                    for _, r in pairs(rules) do
                        if r.id == id then
                            rule = r
                            break
                        end
                    end
                end

                response.data = rule
            else
                response.code = 500
                response.msg = "rule file parse error"
            end
        else
            response.code = 500
            response.msg = "rule file not found"
        end
    else
        response.code = 500
        response.msg = "file_path error"
    end

    return response
end

function _M.get_rule_from_request()
    local rule_new = nil
    local args = nil
    ngx.req.read_body()

    local body_raw = ngx.req.get_body_data()
    if not body_raw then
        local body_file = ngx.req.get_body_file()
        if body_file then
            body_raw = read_file_to_string(body_file)
        end
    end

    if body_raw and body_raw ~= "" then
        args = ngx.decode_args(body_raw, 0)
    end

    if args then
        local rule_str = args["rule"]
        if rule_str then
            local ok, decoded = pcall(cjson_decode, rule_str)
            if ok and type(decoded) == "table" then
                rule_new = decoded
            end
        end
    end

    return rule_new
end

-- 修改规则
local function save_rule_file(file_path, rule_table, response)
    local ok, err = write_string_to_file_atomic(file_path, cjson_encode(rule_table))
    if not ok then
        response.code = 500
        response.msg = "failed to save rule file: " .. tostring(err)
        return false
    end
    return true
end

function _M.save_or_update_rule(file_path, rule_new)
    local response = { code = 200, data = {}, msg = "" }

    if file_path and rule_new and nkeys(rule_new) > 0 then
        local json = read_file_to_string(file_path)
        if json then
            local rule_table = decode_rule_table(json)
            if not rule_table then
                response.code = 500
                response.msg = "rule file parse error"
            else
                local rules = rule_table.rules

                rule_new.id = tonumber(rule_new.id)
                -- 有id则是修改，否则是新增
                if rule_new.id then
                    for k, v in pairs(rules) do
                        if tonumber(v.id) == rule_new.id then
                            rules[k] = rule_new
                            break
                        end
                    end
                else
                    local nextId = tonumber(rule_table.nextId) or nkeys(rules) + 1
                    rule_new.id = nextId
                    insert(rules, rule_new)
                    rule_table.nextId = nextId + 1
                end

                save_rule_file(file_path, rule_table, response)
            end
        else
            response.code = 500
            response.msg = "rule file not found"
        end
    else
        response.code = 500
        response.msg = "param error"
    end

    if response.code ~= 200 then
        ngx.log(ngx.ERR, response.msg or "")
    end

    return response
end

-- 删除规则（id 可由调用方传入，避免解析过一次 body 后再次调用 get_post_args）
function _M.delete_rule(file_path, rule_id)
    local response = { code = 200, data = {}, msg = "" }

    if file_path then
        if rule_id == nil then
            ngx.req.read_body()
            local args, err = ngx.req.get_post_args()
            if not args then
                response.code = 500
                response.msg = err
            end
            rule_id = args and args["id"]
        end

        local id = tonumber(rule_id)

        if id then
            local json = read_file_to_string(file_path)

            if json then
                local rule_table = decode_rule_table(json)
                if not rule_table then
                    response.code = 500
                    response.msg = "rule file parse error"
                else
                    local rules = rule_table.rules

                    if rules then
                        for k, v in pairs(rules) do
                            if tonumber(v.id) == id then
                                remove(rules, k)
                                break
                            end
                        end
                    end

                    save_rule_file(file_path, rule_table, response)
                end
            else
                response.code = 500
                response.msg = "rule file not found"
            end
        else
            if response.code == 200 then
                response.code = 500
                response.msg = "param id is empty"
            end
        end
    else
        response.code = 500
        response.msg = "file_path error"
    end

    if response.code ~= 200 then
        ngx.log(ngx.ERR, response.msg or "")
    end

    return response
end

local function set_rule_scope(response, site_id, module_id)
    response.source, response.inherited = site_settings.rule_scope(site_id, module_id)
end

local function find_rule_index(rules, rule_id)
    for k, r in pairs(rules) do
        if tonumber(r.id) == rule_id then
            return k
        end
    end
    return nil
end

-- 修改站点规则开关状态；站点规则文件不存在时先复制全局规则再写入站点文件
function _M.update_site_rule_state(site_id, module_id, rule_id, state)
    local response = { code = 200, data = {}, msg = "" }
    rule_id = tonumber(rule_id)

    if site_settings.is_valid_site_id(site_id)
        and site_settings.is_valid_rule_module(module_id)
        and rule_id
        and (state == "on" or state == "off") then
        local rule_table, inherited, err = site_settings.load_rule_for_write(site_id, module_id)
        if not rule_table then
            response.code = 500
            response.msg = err or "配置加载失败"
        else
            local rules = rule_table.rules
            local changed = false
            local key = find_rule_index(rules, rule_id)

            if key and rules[key].state ~= state then
                rules[key].state = state
                changed = true
            end

            response.changed = changed
            if changed then
                local ok, werr = site_settings.save_rule_table(site_id, module_id, rule_table)
                if not ok then
                    response.code = 500
                    response.msg = werr
                elseif site_id ~= "0" and inherited then
                    response.forked = true
                end
            end
        end
    else
        response.code = 500
        response.msg = "param error"
    end

    if response.code == 200 then
        set_rule_scope(response, site_id, module_id)
    else
        ngx.log(ngx.ERR, response.msg or "")
    end

    return response
end

-- 保存或修改站点规则；站点规则文件不存在时复制全局规则后再写入站点文件
function _M.save_or_update_site_rule(site_id, module_id, rule_new)
    local response = { code = 200, data = {}, msg = "" }

    if site_settings.is_valid_site_id(site_id)
        and site_settings.is_valid_rule_module(module_id)
        and rule_new
        and nkeys(rule_new) > 0 then
        local rule_table, inherited, err = site_settings.load_rule_for_write(site_id, module_id)
        if not rule_table then
            response.code = 500
            response.msg = err or "配置加载失败"
        else
            local rules = rule_table.rules
            local changed = false

            rule_new.id = tonumber(rule_new.id)
            -- 有id则是修改，否则是新增
            if rule_new.id then
                local key = find_rule_index(rules, rule_new.id)
                if key then
                    rules[key] = rule_new
                    changed = true
                end
            else
                local nextId = tonumber(rule_table.nextId) or nkeys(rules) + 1
                rule_new.id = nextId
                insert(rules, rule_new)
                rule_table.nextId = nextId + 1
                changed = true
            end

            response.changed = changed
            if changed then
                local ok, werr = site_settings.save_rule_table(site_id, module_id, rule_table)
                if not ok then
                    response.code = 500
                    response.msg = werr
                elseif site_id ~= "0" and inherited then
                    response.forked = true
                end
            end
        end
    else
        response.code = 500
        response.msg = "param error"
    end

    if response.code == 200 then
        set_rule_scope(response, site_id, module_id)
    else
        ngx.log(ngx.ERR, response.msg or "")
    end

    return response
end

-- 删除站点规则；站点规则文件不存在时无需复制全局规则（无变化不落盘）
function _M.delete_site_rule(site_id, module_id, rule_id)
    local response = { code = 200, data = {}, msg = "" }
    rule_id = tonumber(rule_id)

    if site_settings.is_valid_site_id(site_id)
        and site_settings.is_valid_rule_module(module_id)
        and rule_id then
        local rule_table, inherited, err = site_settings.load_rule_for_write(site_id, module_id)
        if not rule_table then
            response.code = 500
            response.msg = err or "配置加载失败"
        else
            local rules = rule_table.rules
            local changed = false
            local key = find_rule_index(rules, rule_id)

            if key then
                remove(rules, key)
                changed = true
            end

            response.changed = changed
            if changed then
                local ok, werr = site_settings.save_rule_table(site_id, module_id, rule_table)
                if not ok then
                    response.code = 500
                    response.msg = werr
                elseif site_id ~= "0" and inherited then
                    -- 站点未独立时删除站点视角下的全局规则，需要复制全局规则后删除，不影响全局规则
                    response.forked = true
                end
            end
        end
    else
        response.code = 500
        response.msg = "param error"
    end

    if response.code == 200 then
        set_rule_scope(response, site_id, module_id)
    else
        ngx.log(ngx.ERR, response.msg or "")
    end

    return response
end

return _M
