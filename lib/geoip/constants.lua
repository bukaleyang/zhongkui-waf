-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2026 bukale bukale2022@163.com

-- GeoIP 库文件下载与上传共用的互斥锁配置。

local _M = {
    LOCK_KEY = "geoip:ip2region:download",
    LOCK_TTL = 900,
}

return _M
