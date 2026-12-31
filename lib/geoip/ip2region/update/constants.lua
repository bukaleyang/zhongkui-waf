-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- ip2region xdb 下载共享常量：分支、文件名、下载源模板。
-- 下载源只使用官方 GitHub / Gitee 仓库，顺序与 scripts/geoip-ip2region.sh 保持一致。

local _M = {
    BRANCH = "master",
    V4_FILE = "ip2region_v4.xdb",
    V6_FILE = "ip2region_v6.xdb",
    SOURCE_TEMPLATES = {
        "https://raw.githubusercontent.com/lionsoul2014/ip2region/%s/data/%s",
        "https://gitee.com/lionsoul/ip2region/raw/%s/data/%s",
    },
}

return _M
