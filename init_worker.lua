-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2023 bukale bukale2022@163.com

local cjson = require "cjson"
local config = require "config"
local redis_cli = require "redis_cli"
local isarray = require "table.isarray"
local sql = require "sql"
local utils = require "utils"
local constants = require "constants"
local acme = require "lib.acme"
local threat_intel = require "lib.threat_intel"

local md5 = ngx.md5
local pairs = pairs
local tonumber = tonumber
local ostime = os.time
local osdate = os.date

local cjson_decode = cjson.decode
local cjson_encode = cjson.encode

local dict_config = ngx.shared.dict_config
local dict_hits = ngx.shared.dict_config_rules_hits

local is_global_option_on = config.is_global_option_on
local is_system_option_on = config.is_system_option_on
local get_system_config = config.get_system_config

local prefix = "waf_rules_hits:"
local worker_id = ngx.worker.id()

local QPS_PREFIX = constants.KEY_QPS_PREFIX
local QPS_PREFIX_LEN = #QPS_PREFIX

local function is_legacy_qps_key(key)
    if string.sub(key, 1, QPS_PREFIX_LEN) == QPS_PREFIX then
        return true
    end
    local colon = string.find(key, ':', 1, true)
    if not colon then
        return false
    end
    local site_prefix = string.sub(key, 1, colon - 1)
    return string.match(site_prefix, '^s%d+$') ~= nil
        and string.sub(key, colon + 1, colon + QPS_PREFIX_LEN) == QPS_PREFIX
end

-- 旧版本把 QPS 桶写在 dict_req_count 中；升级后清理这些可能没有 TTL 的历史键，
-- 不动当天流量/状态/攻击类型计数，也不需要重启或 flush 整个字典
local function cleanup_legacy_qps_keys(premature)
    if premature then
        return
    end

    local dict = ngx.shared.dict_req_count
    if not dict then
        return
    end

    local keys, err = dict:get_keys(0)
    if not keys then
        ngx.log(ngx.ERR, "failed to list keys from dict_req_count: ", err)
        return
    end

    local removed = 0
    for i = 1, #keys do
        local key = keys[i]
        if is_legacy_qps_key(key) and dict:delete(key) then
            removed = removed + 1
        end
    end

    if removed > 0 then
        ngx.log(ngx.WARN, "removed legacy qps keys from dict_req_count: ", removed)
    end
end

-- 下次 03:30 的秒数，日志保留期清理放在低峰期执行
local function seconds_until_retention()
    local now = ostime()
    local t = osdate('*t', now)
    t.hour, t.min, t.sec = 3, 30, 0

    local next_run = ostime(t)
    if next_run <= now then
        next_run = next_run + 86400
    end

    return next_run - now
end

local function sort(key_str, t)
    for _, rt in pairs(t) do
        local rule_md5 = md5(rt.rule)
        local key = key_str .. '_' .. rule_md5
        local key_total = key_str .. '_total_' .. rule_md5

        local hits = nil
        local totalHits = nil

        if is_system_option_on("redis") then
            hits = redis_cli.get(prefix .. key)
            totalHits = redis_cli.get(prefix .. key_total)
        else
            hits = dict_hits:get(key)
            totalHits = dict_hits:get(key_total)
        end

        rt.hits = tonumber(hits) or 0
        rt.totalHits = tonumber(totalHits) or 0
    end

    table.sort(t, function(a, b)
        if a.hits > b.hits then
            return true
        elseif a.hits == b.hits then
            if a.totalHits > b.totalHits then
                return true
            end
        end
        return false
    end)
    return t
end

local sort_timer_handler = function(premature)
    if premature then
        return
    end

    local config_table = config.get_config_table()
    if config_table then
        for server_name, _ in pairs(config_table) do
            local json = dict_config:get(server_name)
            if json then
                local security_modules = cjson_decode(json)
                for _, module in pairs(security_modules) do
                    local rules = module.rules
                    if isarray(rules) then
                        rules = sort(server_name .. module['moduleName'], rules)
                    end
                end

                local json_new = cjson_encode(security_modules)
                dict_config:set(server_name, json_new)
            end
        end
    end
end

local get_rules_timer_handler = function(premature)
    if premature then
        return
    end

    local config_table = config.get_config_table()
    if config_table then
        for key, conf in pairs(config_table) do
            local json = dict_config:get(key)
            if json then
                local security_modules = cjson_decode(json)
                conf.security_modules = security_modules
            end
        end
    end
end

if is_global_option_on("waf") then
    if is_system_option_on('rulesSort') then
        local delay = get_system_config('rulesSort').period

        if worker_id == 0 then
            utils.start_timer_every(delay, sort_timer_handler)
        end

        utils.start_timer_every(delay, get_rules_timer_handler)
    end

end

if worker_id == 0 then
    utils.start_timer(2, cleanup_legacy_qps_keys)
end

-- 统计落库与全局 WAF 开关无关：关闭防护后请求仍要计入流量统计
if is_system_option_on("mysql") and worker_id == 0 then
    utils.start_timer(0, sql.check_table)
    utils.start_timer_every(2, sql.write_sql_queue_to_mysql, constants.KEY_ATTACK_LOG)
    utils.start_timer_every(2, sql.write_sql_queue_to_mysql, constants.KEY_IP_BLOCK_LOG)
    utils.start_timer_every(2, sql.update_waf_status)
    -- 小时流量快照每 5 秒写一次，后台小时曲线在共享字典异常时仍可从 MySQL 恢复
    utils.start_timer_every(5, sql.update_traffic_hourly)
    -- 城市级统计改为 30 秒批量 upsert：减少连接往返和唯一索引写放大
    utils.start_timer_every(30, sql.update_traffic_stats)

    -- 首次在下一个低峰期（03:30）清理过期攻击日志，之后每 24 小时一次
    utils.start_timer(seconds_until_retention(), function(premature)
        if premature then
            return
        end

        sql.purge_attack_log()
        utils.start_timer_every(24 * 3600, sql.purge_attack_log)
    end)
end

-- 免费证书自动续期：只在一个 worker 中启动，外部调度器也可调用 renew-due 接口
acme.start_auto_renew()

-- 威胁情报 IP 组每天自动更新一次
threat_intel.start_auto_refresh()

-- 启动时只检测当前 GeoIP 库是否可用，缺失时告警并等待页面/脚本下载
require("geoip").startup_check()

-- ip2region 库按 geoip.autoUpdate 间隔（默认 7 天）定时检查并更新
require("geoip.ip2region.update.auto_update").start()
