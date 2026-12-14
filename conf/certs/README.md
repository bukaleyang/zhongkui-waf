# CA 信任库

威胁情报拉取（以及所有 Lua cosocket 出站 HTTPS）使用的根证书。配置写在 `admin/conf/waf.conf` 的 **http 级**：

```nginx
include /usr/local/openresty/zhongkui-waf/conf/certs/ca.conf;
```

`ca.conf` 由 `init.lua` 在每次 nginx 启动/reload 时生成，规则是：

1. `SSL_CERT_FILE` 指向的文件；
2. 系统常见路径：`/etc/ssl/certs/ca-certificates.crt`（Debian/Ubuntu）、`/etc/pki/tls/certs/ca-bundle.crt`（RHEL 6）、`/etc/ssl/ca-bundle.pem`（OpenSUSE）、`/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`（RHEL 7+）、`/etc/ssl/cert.pem`（Alpine/OpenBSD）、`/etc/pki/tls/cacert.pem`；
3. 都找不到时回退到随包的 `ca-bundle.pem`。

系统 CA 路径在发行版内是固定的，`ca.conf` 会直接写入该路径；系统更新只改文件内容，reload 后生效。

## 文件

| 文件 | 说明 |
|---|---|
| `ca.conf` | 生成结果，被 `waf.conf` include；不要手工修改 |
| `ca-bundle.pem` | 随包回退证书，来源 <https://curl.se/ca/cacert.pem>（Mozilla 根证书，curl.se 打包） |

`nginx -t` 和启动时就会读取 `ca.conf` 中指定的文件，所以文件缺失会导致配置校验失败。`init.lua` 的探测结果从下一次 reload 开始生效。

## 更新

系统 CA 由发行版维护，通常无需手动更新。回退包可这样更新：

```bash
cd /usr/local/openresty/zhongkui-waf/conf/certs
curl -fsSL https://curl.se/ca/cacert.pem -o ca-bundle.pem.new
grep -m1 'Certificate data from Mozilla' ca-bundle.pem.new   # 确认下载到的是证书包
mv ca-bundle.pem.new ca-bundle.pem
/usr/local/openresty/nginx/sbin/nginx -t && /usr/local/openresty/nginx/sbin/nginx -s reload
```

- 根证书变动很少，半年到一年检查一次即可。
- 替换后必须 reload 才会生效。
- 如有企业 TLS 中间人代理，把企业根证书追加到 `ca-bundle.pem` 末尾即可；系统 CA 存在时则需要追加到系统信任库。
