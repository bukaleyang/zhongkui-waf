-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2023 bukale bukale2022@163.com

local cjson = require "cjson"
local file_utils = require "file_utils"
local ip_utils = require "ip_utils"
local constants = require "constants"
local stringutf8 = require "stringutf8"
local nkeys = require "table.nkeys"
local ffi = require "ffi"
local ipmatcher = require "resty.ipmatcher"

local read_rule = file_utils.read_rule
local read_file_to_string = file_utils.read_file_to_string
local read_file_to_table = file_utils.read_file_to_table
local write_string_to_file_atomic = file_utils.write_string_to_file_atomic
local is_file_exists = file_utils.is_file_exists
local is_directory = file_utils.is_directory
local mkdir = file_utils.mkdir

local sub = string.sub
local concat = table.concat
local default_if_blank = stringutf8.default_if_blank
local parse_ip_lines = ip_utils.parse_ip_lines

local cjson_decode = cjson.decode
local cjson_encode = cjson.encode

local pairs = pairs
local ipairs = ipairs
local tonumber = tonumber

local _M = {}

local config = {system = {}, global = {}}

_M.ipgroups = {}

-- 站点维度：server_name → 站点id，未匹配到站点配置的请求为 0
_M.site_ids = {}
-- 站点列表（id、描述、域名），供管理端按站点筛选统计
_M.sites = {}

-- Returns true if the global config option is "on",otherwise false
function _M.is_global_option_on(option)
    return config.global.config[option].state == "on"
end

function _M.is_system_option_on(option)
    return config.system[option].state == "on"
end

function _M.is_site_option_on(option)
    local server_name = ngx.ctx.server_name or default_if_blank(ngx.var.server_name, 'unknown')
    if not config[server_name] then
        return _M.is_global_option_on(option)
    end
    return config[server_name].config[option].state == "on"
end

function _M.get_system_config(option)
    if option then
        return config.system[option]
    end
    return config.system
end

function _M.get_global_config(option)
    if option then
        return config.global.config[option]
    end
    return config.global.config
end

function _M.get_site_config(option)
    local server_name = ngx.ctx.server_name or default_if_blank(ngx.var.server_name, 'unknown')
    if not config[server_name] then
        return _M.get_global_config(option)
    end
    if option then
        return config[server_name].config[option]
    end
    return config[server_name].config
end

function _M.get_global_security_modules(module)
    if module then
        return config.global.security_modules[module]
    end
    return config.global.security_modules
end

function _M.get_site_security_modules(module)
    local server_name = ngx.ctx.server_name or default_if_blank(ngx.var.server_name, 'unknown')
    if not config[server_name] then
        return _M.get_global_security_modules(module)
    end
    if module then
        return config[server_name].security_modules[module]
    end
    return config[server_name].security_modules
end

-- 当前请求所属站点id，未匹配到站点配置返回 0
function _M.get_site_id()
    local server_name = ngx.ctx.server_name or default_if_blank(ngx.var.server_name, 'unknown')
    return _M.site_ids[server_name] or 0
end

function _M.get_sites()
    return _M.sites
end

-- 全局 WAF 是否关闭：关闭时站点级配置不生效
function _M.is_global_waf_off()
    local _, content = _M.get_site_config_file('0')
    local ok, cfg = pcall(cjson_decode, content or '')
    return ok and type(cfg) == 'table' and type(cfg.waf) == 'table'
        and cfg.waf.state == 'off'
end

function _M.get_site_config_file(site_id)
    local config_file = ''

    if site_id == '0' then
        config_file = _M.CONF_PATH .. '/global.json'
    else
        config_file = _M.CONF_PATH .. '/sites/' .. site_id .. '/config.json'
        if not is_file_exists(config_file) then
            config_file = _M.CONF_PATH .. '/global.json'
        end
    end
    return config_file, read_file_to_string(config_file)
end

function _M.update_site_config_file(site_id, str)
    local config_file = ''

    if site_id == '0' then
        config_file = _M.CONF_PATH .. '/global.json'
    else
        local site_dir = _M.CONF_PATH .. '/sites/' .. site_id
        config_file = site_dir .. '/config.json'
        if not is_directory(site_dir) then
            mkdir(site_dir)
        end
    end
    return write_string_to_file_atomic(config_file, str)
end

function _M.get_site_module_rule_file(site_id, module_id)
    local file_name = module_id .. '.json'
    local rule_file = ''

    if site_id == '0' then
        rule_file = _M.CONF_PATH .. '/global_rules/' .. file_name
    else
        rule_file = _M.CONF_PATH .. '/sites/' .. site_id .. '/rules/' .. file_name
        if not is_file_exists(rule_file) then
            rule_file = _M.CONF_PATH .. '/global_rules/' .. file_name
        end
    end

    return rule_file, read_file_to_string(rule_file)
end

function _M.update_site_module_rule_file(site_id, module_id, str)
    local file_name = module_id .. '.json'
    local rule_file = ''

    if site_id == '0' then
        rule_file = _M.CONF_PATH .. '/global_rules/' .. file_name
    else
        local site_dir = _M.CONF_PATH .. '/sites/' .. site_id
        if not is_directory(site_dir) then
            mkdir(site_dir)
        end

        local rules_dir = site_dir .. '/rules'
        if not is_directory(rules_dir) then
            mkdir(rules_dir)
        end

        rule_file = rules_dir .. '/' .. file_name
    end

    return write_string_to_file_atomic(rule_file, str)
end

-- 新增IP组：忽略空行与注释（# 及其后的内容），逐条剔除非法IP，避免一条脏数据导致整份名单失效
local function add_ip_group(group, ips)
    local ip_list = parse_ip_lines(ips)

    if nkeys(ip_list) == 0 then
        return
    end

    local matcher, err = ipmatcher.new(ip_list)
    if not matcher then
        local valid_ips = {}
        local invalid_ips = {}

        for _, ip in ipairs(ip_list) do
            if ipmatcher.new({ip}) then
                valid_ips[#valid_ips + 1] = ip
            else
                invalid_ips[#invalid_ips + 1] = ip
            end
        end

        if nkeys(invalid_ips) > 0 then
            ngx.log(ngx.ERR, 'invalid ip ignored in ip group ', group, ': ', concat(invalid_ips, ', '))
        end

        if nkeys(valid_ips) == 0 then
            return
        end

        matcher, err = ipmatcher.new(valid_ips)
        if not matcher then
            ngx.log(ngx.ERR, 'error to add ip group ' .. group, err)
            return
        end
    end

    _M.ipgroups[group] = matcher
end

function _M.get_config_table()
    return config
end

local function load_security_modules(rulePath, site_config)
    local security_modules = {}
    security_modules.blackUrl = read_rule(rulePath, "blackUrl")
    security_modules.args = read_rule(rulePath, "args")
    security_modules.whiteUrl = read_rule(rulePath, "whiteUrl")
    security_modules.post = read_rule(rulePath, "post")
    security_modules.cookie = read_rule(rulePath, "cookie")
    security_modules.headers = read_rule(rulePath, "headers")
    security_modules.httpMethod = read_rule(rulePath, "httpMethod")
    security_modules.fileExt = read_rule(rulePath, "fileExt")
    security_modules.cc = read_rule(rulePath, "cc")
    security_modules.acl = read_rule(rulePath, "acl")
    security_modules.sensitive = read_rule(rulePath, "sensitive")
    security_modules["user-agent"] = read_rule(rulePath, "user-agent")

    security_modules.sqli = { moduleName = "SQL注入检测", rules = {{ attackType = "sqli", rule = "sqli", action = "DENY", severityLevel="high" }}}
    security_modules.xss = { moduleName = "XSS检测",  rules = {{ attackType = "xss", rule = "xss", action = "DENY", severityLevel="low" }}}
    security_modules.whiteIp = { moduleName = "IP白名单检测", rules = {{ attackType = "whiteip", rule = "whiteip", action = "ALLOW", severityLevel="low" }}}
    security_modules.geoIp = { moduleName = "地域封禁", rules = {{ attackType = "geoip", rule = "geoip", action = "REDIRECT", severityLevel="high" }}}
    security_modules.blackIp = { moduleName = "IP黑名单检测", rules = {{ attackType = "blackip", rule = "blackip", action = "REDIRECT", severityLevel="high" }}}

    local trap = site_config.bot.trap
    local rule_trap = { attackType = "bot_trap", rule = "bot_trap", severityLevel="low" }
    rule_trap.action = trap.action
    rule_trap.autoIpBlock = trap.autoIpBlock
    rule_trap.ipBlockExpireInSeconds = tonumber(trap.ipBlockExpireInSeconds)
    rule_trap.uri = trap.uri
    security_modules.botTrap = { moduleName = "Bot识别",  rules = {rule_trap}}

    local captcha = site_config.bot.captcha
    local rule_captcha = { attackType = "captcha", rule = "captcha", severityLevel="low" }
    rule_captcha.action = captcha.action
    rule_captcha.autoIpBlock = captcha.autoIpBlock
    rule_captcha.ipBlockExpireInSeconds = tonumber(captcha.ipBlockExpireInSeconds)
    rule_captcha.verifyInSeconds = tonumber(captcha.verifyInSeconds)
    rule_captcha.maxFailTimes = tonumber(captcha.maxFailTimes)
    rule_captcha.expireInSeconds = tonumber(captcha.expireInSeconds)
    rule_captcha.type = captcha.type
    security_modules.captcha = { moduleName = "人机验证",  rules = {rule_captcha}}

    return security_modules
end

local function storage_security_modules(server_name, security_modules)
    local json = cjson_encode(security_modules)
    local dict_config = ngx.shared.dict_config
    dict_config:set(server_name, json)
end

-- 日志内容上限允许在 system.json 中调整；缺省或非法值回退默认值，超大值按硬上限收敛
local function normalize_log_limit(system)
    local conf = system.logLimit or {}

    local function limit(value, default)
        value = tonumber(value)
        if not value or value <= 0 then
            return default
        end
        if value > constants.MAX_LOG_FIELD_LEN then
            return constants.MAX_LOG_FIELD_LEN
        end
        return value
    end

    system.logLimit = {
        maxRequestBodyLen = limit(conf.maxRequestBodyLen, constants.DEFAULT_MAX_REQUEST_BODY_LEN),
        maxResponseBodyLen = limit(conf.maxResponseBodyLen, constants.DEFAULT_MAX_RESPONSE_BODY_LEN),
        maxHeaderLen = limit(conf.maxHeaderLen, constants.DEFAULT_MAX_HEADER_LEN)
    }
end

local function normalize_realip(system)
    local realip = system.realIp
    if type(realip) ~= "table" then
        realip = {}
    end

    local mode = "remote_addr"
    if realip.mode == "proxy" then
        mode = "proxy"
    end

    local header = realip.header
    if type(header) ~= "string" or header == "" then
        header = "X-Forwarded-For"
    end

    local trusted = realip.trustedProxies
    if type(trusted) ~= "table" then
        trusted = {}
    end

    system.realIp = {
        mode = mode,
        header = header,
        trustedProxies = trusted,
    }
end

local function load_system_config()
    local system_path = _M.CONF_PATH .. '/system.json'
    local json = read_file_to_string(system_path)
    local system = {}
    if json then
        system = cjson_decode(json)
    end

    normalize_realip(system)
    normalize_log_limit(system)

    local log_path = system.attackLog.logPath
    if log_path and #log_path > 0 then
        local last = sub(log_path, -1)
        if last ~= "/" and last ~= "\\" then
            log_path = log_path .. "/"
        end
    end

    _M.LOG_PATH = log_path or _M.ZHONGKUI_PATH .. "/logs/hack/"
    system.attackLog.logPath = _M.LOG_PATH
    system.html = read_file_to_string(_M.ZHONGKUI_PATH .. "/html/redirect.html")
    system.challenge_html = read_file_to_string(_M.ZHONGKUI_PATH .. "/html/challenge.html")

    config.system = system
end

local function load_global_config()
    local global_path = _M.CONF_PATH .. '/global.json'
    local global_config = {}
    local security_modules = {}
    local json = read_file_to_string(global_path)

    if json then
        global_config = cjson_decode(json)
        if global_config.waf.state == 'on' then
            security_modules = load_security_modules(_M.CONF_PATH .. '/global_rules/', global_config)
            storage_security_modules('global', security_modules)
        end
    end

    config.global = {config = global_config, security_modules = security_modules}

    local ip_blacklist = read_file_to_table(_M.CONF_PATH .. "/global_rules/ipBlackList")
    local ip_whitelist = read_file_to_table(_M.CONF_PATH .. "/global_rules/ipWhiteList")
    add_ip_group(constants.KEY_IP_GROUPS_BLACKLIST, ip_blacklist)
    add_ip_group(constants.KEY_IP_GROUPS_WHITELIST, ip_whitelist)
end

local function load_site_config()
    local website_path = _M.CONF_PATH .. '/website.json'
    local json = read_file_to_string(website_path)
    if json then
        local global = config.global
        local global_config = global.config
        local t = cjson_decode(json)
        local sites = t.rules

        if sites then
            _M.sites = {}
            _M.site_ids = {}
            -- rules 是数组，用 ipairs 保持配置文件顺序，避免 pairs 遍历顺序不稳定
            for _, site in ipairs(sites) do
                local site_config = {}

                local id = site.id
                local site_dir = _M.CONF_PATH .. '/sites/' .. tostring(id)
                local config_file = site_dir .. '/config.json'
                local config_str = read_file_to_string(config_file)
                if config_str then
                    site_config = cjson_decode(config_str)
                end

                -- 站点有独立设置则使用独立设置，否则使用全局设置
                for k, v in pairs(global_config) do
                    site_config[k] = site_config[k] or v
                end

                -- waf全局关闭则关闭站点waf
                if global_config.waf.state == 'off' then
                    site_config.waf.state = 'off'
                end

                local security_modules = load_security_modules(site_dir .. '/rules/', site_config)

                -- 站点有独立安全模块设置则使用独立设置，否则使用全局设置
                for k, v in pairs(global.security_modules) do
                    security_modules[k] = security_modules[k] or v
                end

                local serverNames = site.serverNames or {}
                local site_id = tonumber(id) or 0
                _M.sites[#_M.sites + 1] = {id = site_id, description = site.description, serverNames = serverNames}

                for _, server_name in ipairs(serverNames) do
                    config[server_name] = {config = site_config, security_modules = security_modules}
                    _M.site_ids[server_name] = site_id
                    storage_security_modules(server_name, security_modules)
                end
            end

            -- 按站点 id 排序，保证下拉和接口返回顺序稳定
            table.sort(_M.sites, function(a, b)
                return a.id < b.id
            end)
        end
    end
end

-- 解析IP组数据文件路径；只允许 conf 目录内的相对路径，避免路径穿越
local function resolve_ip_group_file(file_path)
    if type(file_path) ~= 'string' or file_path == '' then
        return nil
    end

    if file_path:sub(1, 1) == '/' or file_path:find('\\', 1, true) or file_path:find('..', 1, true) then
        return nil
    end

    return _M.CONF_PATH .. '/' .. file_path
end

-- 威胁情报组的内容存放在独立文件，元数据仍保留在 ipgroup.json
local function load_ip_group_entries(g)
    if g.file then
        local path = resolve_ip_group_file(g.file)
        if path then
            local content = read_file_to_string(path)
            if content then
                -- parse_ip_lines 只接受行数组，这里把整份名单切成行
                local lines = {}
                for line in content:gmatch('[^\r\n]+') do
                    lines[#lines + 1] = line
                end
                return lines
            end
            -- 首次更新前数据文件尚不存在，只有元数据表示已更新过才记录错误
            if g.lastUpdate then
                ngx.log(ngx.ERR, 'failed to read ip group data file: ', path)
            end
        else
            ngx.log(ngx.ERR, 'invalid ip group file path: ', g.file)
        end
    end

    return g.ips
end

local function load_ip_groups()
    local path = _M.CONF_PATH .. '/ipgroup.json'
    local json = read_file_to_string(path)
    if json then
        local table_rule = cjson_decode(json)
        local groups = table_rule.rules

        if groups then
            for _, g in pairs(groups) do
                add_ip_group(tonumber(g.id), load_ip_group_entries(g))
            end
        end
    end
end

-- 加载配置文件
function _M.load_config_file()
    load_system_config()
    load_global_config()
    load_site_config()
    load_ip_groups()
end

-- 获取nginx安装目录
local function join_path(prefix, child)
    if prefix == '' then
        return ''
    end

    local last = prefix:sub(-1)
    if last ~= '/' and last ~= '\\' then
        prefix = prefix .. '/'
    end

    return prefix .. child
end

-- Windows 下通过当前进程的 exe 路径定位 nginx，避免 OpenResty 使用 --prefix=. 时
-- ngx.config.prefix() 返回相对路径而受工作目录影响。
local function get_windows_process_path()
    if ffi.os ~= "Windows" then
        return nil
    end

    local ok, kernel32 = pcall(ffi.load, "kernel32")
    if not ok then
        return nil
    end

    pcall(ffi.cdef, [[
        unsigned long GetModuleFileNameW(void *hModule, uint16_t *lpFilename, unsigned long nSize);
        int WideCharToMultiByte(unsigned int CodePage, unsigned long dwFlags, const uint16_t *lpWideCharStr, int cchWideChar, char *lpMultiByteStr, int cbMultiByte, const char *lpDefaultChar, int *lpUsedDefaultChar);
    ]])

    local wbuf = ffi.new("uint16_t[?]", 32768)
    local len = kernel32.GetModuleFileNameW(nil, wbuf, 32768)
    if len == 0 then
        return nil
    end

    local size = kernel32.WideCharToMultiByte(65001, 0, wbuf, len, nil, 0, nil, nil)
    if size <= 0 then
        return nil
    end

    local buf = ffi.new("char[?]", size + 1)
    kernel32.WideCharToMultiByte(65001, 0, wbuf, len, buf, size, nil, nil)

    return ffi.string(buf, size)
end

local function get_nginx_command_path()
    if ffi.os == "Windows" then
        local process_path = get_windows_process_path()
        if process_path and is_file_exists(process_path) then
            return process_path
        end
    end

    -- OpenResty 的 prefix 在 Linux 下指向 nginx 安装根目录
    local prefix = ngx.config and ngx.config.prefix and ngx.config.prefix() or ''
    if prefix ~= '' then
        local candidate
        if ffi.os == "Windows" then
            candidate = join_path(prefix, 'nginx.exe')
            -- Windows 下 cmd 对 ./nginx.exe 形式支持不稳定，统一使用反斜杠
            candidate = candidate:gsub('/', '\\')
        else
            candidate = join_path(prefix, 'sbin/nginx')
        end

        if is_file_exists(candidate) then
            return candidate
        end
    end

    -- 兼容旧版通过脚本路径推断 OpenResty 安装目录的方式
    local script_path = debug.getinfo(1, "S").source:sub(2)
    local openresty_path = script_path:match("(.*/openresty/)")
    if openresty_path then
        return openresty_path .. 'nginx/sbin/nginx'
    end

    return ''
end

local function get_nginx_prefix()
    if ffi.os == "Windows" then
        local nginx_path = get_nginx_command_path()
        local dir = nginx_path:match("^(.*)[/\\][^/\\]+$")
        if dir and dir ~= '' then
            return dir
        end
    end

    return ngx.config and ngx.config.prefix and ngx.config.prefix() or ''
end

-- 是否Linux系统
local function is_linux()
    return ffi.os == "Linux"
end

-- 构建 nginx 命令行（Windows 需要额外处理引号）
local function build_nginx_command(action)
    local nginx_path = get_nginx_command_path()
    local prefix = get_nginx_prefix()
    local command

    if nginx_path == '' then
        command = 'nginx'
    else
        command = '"' .. nginx_path .. '"'
        -- 指定 prefix，避免 worker 的工作目录与 nginx 安装目录不同时找不到 conf/nginx.conf
        if prefix ~= '' then
            command = command .. ' -p "' .. prefix .. '" -c conf/nginx.conf'
        end
    end

    if action and action ~= '' then
        command = command .. ' ' .. action
    end

    if ffi.os == "Windows" then
        -- Windows 的 os.execute 对多个引号参数处理不一致，显式交给 cmd /c 执行
        command = 'cmd /c "' .. command .. '"'
    end

    if is_linux() then
        command = "sudo " .. command
    end

    return command
end

-- Linux 下给外部命令加超时，避免 nginx/sudo 异常时阻塞整个 worker
local timeout_checked = false
local has_timeout = false
local function with_timeout(command)
    if not is_linux() then
        return command
    end

    if not timeout_checked then
        local handle = io.popen('command -v timeout 2>/dev/null')
        if handle then
            local path = handle:read('*a')
            handle:close()
            has_timeout = path ~= nil and path ~= ''
        end
        timeout_checked = true
    end

    if has_timeout then
        return 'timeout 10 ' .. command
    end

    return command
end

function _M.test_nginx_config()
    local command = with_timeout(build_nginx_command('-t'))
    local result = os.execute(command)
    local success = (result == true or result == 0)
    if success then
        ngx.log(ngx.INFO, "nginx configuration test succeeded.")
    else
        ngx.log(ngx.ERR, "nginx configuration test failed: ", tostring(result))
    end
    return success
end

-- 执行 nginx -t 并返回详细输出，用于把语法错误回显到管理界面
function _M.test_nginx_config_detail()
    local command = with_timeout(build_nginx_command('-t'))
    local handle = io.popen(command .. ' 2>&1')
    if not handle then
        return _M.test_nginx_config(), ""
    end

    local output = handle:read('*a') or ""
    handle:close()

    local passed
    -- 先判断失败标记，避免配置值里恰好包含 "test is successful" 时被误判为通过
    if string.find(output, "test failed", 1, true)
        or string.find(output, "[emerg]", 1, true)
        or string.find(output, "[error]", 1, true) then
        passed = false
    elseif string.find(output, "test is successful", 1, true) then
        passed = true
    elseif string.find(output, "syntax is ok", 1, true) then
        passed = true
    elseif output == "" then
        -- popen 不可用时退回只返回布尔值的实现
        passed = _M.test_nginx_config()
    else
        passed = false
    end

    if passed then
        ngx.log(ngx.INFO, "nginx configuration test succeeded.")
    else
        ngx.log(ngx.ERR, "nginx configuration test failed: ", output)
    end

    return passed, output
end

-- skip_test 为 true 表示调用方已经执行过 nginx -t，避免同一流程重复校验
function _M.reload_nginx(skip_test)
    if not skip_test and not _M.test_nginx_config() then
        return false, "nginx -t failed"
    end

    local command = with_timeout(build_nginx_command('-s reload'))
    local result = os.execute(command)
    local success = (result == true or result == 0)
    if success then
        ngx.log(ngx.INFO, "nginx configuration has been successfully reloaded.")
        return true
    end

    ngx.log(ngx.ERR, "failed to reload Nginx configuration: ", tostring(result))
    return false, "nginx -s reload failed: " .. tostring(result)
end

function _M.reload_config_file(skip_test)
    return _M.reload_nginx(skip_test)
end

return _M
