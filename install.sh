#!/bin/bash

echo "
  ______                       _  __     _ 
 |__  / |__   ___  _ __   __ _| |/ /   _(_)
   / /| '_ \ / _ \| '_ \ / _\` | ' / | | | |
  / /_| | | | (_) | | | | (_| | . \ |_| | |
 /____|_| |_|\___/|_| |_|\__, |_|\_\__,_|_|
                         |___/             
"

OPENRESTY_PATH=/usr/local/openresty
ZHONGKUI_PATH=$OPENRESTY_PATH/zhongkui-waf
GEOIP_DATABASE_PATH=/usr/local/share/GeoIP

# 固定版本，安装时下载并校验，避免运行时自动升级
LEGO_VERSION=5.5.2
LEGO_LINUX_AMD64_SHA256=2a35505089e7772c92e1e9ac144df91151ef2eca8568630db0ff91fca06d9bef
LEGO_LINUX_ARM64_SHA256=15b14ec2ab14fde69cc8396eb0204c5ce4327e31a486953225a6059b26db3e8c

# =================OpenSSL 版本判定start=================
# 系统 OpenSSL >= 3.5.10 且带开发头文件时动态链接系统库；
# 否则下载并静态编译 3.5.10（源码通过 --with-openssl 编入 nginx，不安装共享库）。
OPENSSL_MIN="${SSL_VERSION:-3.5.10}"
OPENSSL_URL1="https://www.openssl.org/source/openssl-$OPENSSL_MIN.tar.gz"
OPENSSL_URL2="https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_MIN/openssl-$OPENSSL_MIN.tar.gz"

ver_ge() {   # ver_ge A B  =>  A >= B
    [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]
}

# 以头文件版本为准：configure 编译时用的是头文件和库，不是 openssl 命令行
openssl_header_ver() {
    local h="" v=""
    for h in /usr/include/openssl/opensslv.h \
             /usr/local/include/openssl/opensslv.h \
             /usr/include/*/openssl/opensslv.h; do
        [ -f "$h" ] && break
        h=""
    done
    [ -n "$h" ] || return 1

    v=$(sed -n 's/^# *define *OPENSSL_VERSION_STR *"\([^"]*\)".*/\1/p' "$h" | head -n1)
    [ -n "$v" ] || v=$(openssl version 2>/dev/null | awk '{print $2}')
    [ -n "$v" ] || return 1
    printf '%s\n' "$v"
}

SSL_OPT=""
SYS_SSL_VER=$(openssl_header_ver 2>/dev/null)

if [ -n "$SYS_SSL_VER" ] && ver_ge "$SYS_SSL_VER" "$OPENSSL_MIN"; then
    echo -e "\033[34m[OpenSSL] 系统 $SYS_SSL_VER >= $OPENSSL_MIN，动态链接系统库\033[0m"
else
    echo -e "\033[33m[OpenSSL] 系统 ${SYS_SSL_VER:-未知} < $OPENSSL_MIN 或无开发头文件，改为静态编译 $OPENSSL_MIN\033[0m"
    # OpenSSL Configure 需要 Perl 的 FindBin 和 IPC::Cmd；RPM 系精简安装
    # 把 IPC::Cmd 拆到 perl-IPC-Cmd 包，缺了会等到 configure 阶段才报错。
    command -v perl >/dev/null 2>&1 || {
        echo -e "\033[31m[OpenSSL] 未找到 perl，静态编译 OpenSSL 需要 Perl 5\033[0m"
        exit 1
    }
    perl -MFindBin -e1 >/dev/null 2>&1 || {
        echo -e "\033[31m[OpenSSL] perl 缺少核心模块 FindBin（$(command -v perl)），请安装完整 perl\033[0m"
        exit 1
    }
    perl -MIPC::Cmd -e1 >/dev/null 2>&1 || {
        echo -e "\033[31m[OpenSSL] perl 缺少核心模块 IPC::Cmd（$(command -v perl)）；RHEL/CentOS/Alma/Rocky/openEuler 请执行 dnf install -y perl-IPC-Cmd（老系统用 yum），Debian/Ubuntu 请安装 perl 包\033[0m"
        exit 1
    }
    cd /usr/local/src || exit 1
    ssl_tar="openssl-$OPENSSL_MIN.tar.gz"

    if [ ! -f "openssl-$OPENSSL_MIN/Configure" ]; then
        # 复用已下载的完整包；上次中断留下的不完整包先删掉
        if [ -f "$ssl_tar" ] && ! gzip -t "$ssl_tar" 2>/dev/null; then
            echo -e "\033[33m[OpenSSL] $ssl_tar 不完整，重新下载\033[0m"
            rm -f "$ssl_tar"
        fi

        if [ ! -f "$ssl_tar" ]; then
            if ! wget -O "$ssl_tar" "$OPENSSL_URL1"; then
                echo -e "\033[33m[OpenSSL] 官方源下载失败，改用 GitHub 镜像\033[0m"
                if ! wget -O "$ssl_tar" "$OPENSSL_URL2"; then
                    rm -f "$ssl_tar"
                    echo -e "\033[31m[OpenSSL] 下载 $OPENSSL_MIN 源码失败，请检查网络后重试\033[0m"
                    exit 1
                fi
            fi
        fi

        if ! gzip -t "$ssl_tar" 2>/dev/null; then
            rm -f "$ssl_tar"
            echo -e "\033[31m[OpenSSL] $ssl_tar 校验失败（下载不完整），请重试\033[0m"
            exit 1
        fi

        tar zxf "$ssl_tar" || {
            rm -rf "openssl-$OPENSSL_MIN"
            echo -e "\033[31m[OpenSSL] 解压 $ssl_tar 失败\033[0m"
            exit 1
        }
    fi
    SSL_OPT="--with-openssl=/usr/local/src/openssl-$OPENSSL_MIN --with-openssl-opt=no-tests"
fi
# =================OpenSSL 版本判定end=================

cd /usr/local/src || exit 1
if [ -f "openresty-1.31.9.1.tar.gz" ] && ! gzip -t "openresty-1.31.9.1.tar.gz" 2>/dev/null; then
    echo -e "\033[33m[openresty] openresty-1.31.9.1.tar.gz 不完整，重新下载\033[0m"
    rm -f "openresty-1.31.9.1.tar.gz"
fi
if [ ! -f "openresty-1.31.9.1.tar.gz" ]; then
    wget -O "openresty-1.31.9.1.tar.gz" https://openresty.org/download/openresty-1.31.9.1.tar.gz || {
        rm -f "openresty-1.31.9.1.tar.gz"
        echo -e "\033[31m[openresty] 下载源码失败，请检查网络后重试\033[0m"
        exit 1
    }
fi
tar zxf openresty-1.31.9.1.tar.gz || {
    echo -e "\033[31m[openresty] 解压源码失败\033[0m"
    exit 1
}
cd openresty-1.31.9.1 || exit 1

./configure --prefix=$OPENRESTY_PATH \
$SSL_OPT \
--with-http_ssl_module \
--with-http_v2_module \
--with-http_realip_module \
--with-http_sub_module \
--with-http_stub_status_module \
--with-http_auth_request_module \
--with-http_secure_link_module \
--with-stream \
--with-stream_ssl_module \
--with-stream_realip_module \
--without-http_fastcgi_module \
--without-mail_pop3_module \
--without-mail_imap_module \
--without-mail_smtp_module || {
    echo -e "\033[31m[openresty] configure 失败，请检查上面的错误输出\033[0m"
    exit 1
}

make || {
    echo -e "\033[31m[openresty] make 失败，请检查上面的错误输出\033[0m"
    exit 1
}
make install || {
    echo -e "\033[31m[openresty] make install 失败\033[0m"
    exit 1
}
echo -e "\033[34m[openresty安装成功]\033[0m"


cd /usr/local/src
if [ ! -f "zhongkui-waf-master.zip" ]; then
    wget -O /usr/local/src/zhongkui-waf-master.zip https://github.com/bukaleyang/zhongkui-waf/archive/refs/heads/master.zip --no-check-certificate
fi
unzip zhongkui-waf-master.zip
mv ./zhongkui-waf-master $ZHONGKUI_PATH

mkdir -p $OPENRESTY_PATH/nginx/logs/hack
echo -e "\033[34m[hack目录已创建]\033[0m"
echo -e "\033[34m[zhongkui-waf安装成功]\033[0m"


# =================安装路径校准 + 威胁情报 CA 检查start=================
# 改了 OPENRESTY_PATH 时，替换配置里写死的默认路径
if [ "$ZHONGKUI_PATH" != "/usr/local/openresty/zhongkui-waf" ]; then
    for f in "$ZHONGKUI_PATH/admin/conf/admin.conf" \
             "$ZHONGKUI_PATH/admin/conf/waf.conf" \
             "$ZHONGKUI_PATH/admin/conf/sites.conf" \
             "$ZHONGKUI_PATH/conf/certs/ca.conf"; do
        if [ -f "$f" ]; then
            sed -i "s#/usr/local/openresty/zhongkui-waf#$ZHONGKUI_PATH#g" "$f"
        fi
    done
    echo -e "\033[34m[已将配置中的默认安装路径替换为 $ZHONGKUI_PATH]\033[0m"
    echo -e "\033[33m[提示] 若 nginx.conf 里 include 了 /usr/local/openresty/zhongkui-waf 下的配置，请一并改成 $ZHONGKUI_PATH\033[0m"
fi

# =================ip2region lua_c 扩展编译安装=================
if [ -f "$ZHONGKUI_PATH/scripts/build-ip2region-luac.sh" ]; then
    OPENRESTY_PATH="$OPENRESTY_PATH" bash "$ZHONGKUI_PATH/scripts/build-ip2region-luac.sh" || {
        echo -e "\033[33m[ip2region] lua_c 扩展编译失败，请检查 gcc/网络 后手工执行 scripts/build-ip2region-luac.sh\033[0m"
    }
fi
# =================ip2region lua_c 扩展编译安装end=================

# CA 信任库：系统 CA 优先，缺失时回退随包 ca-bundle.pem
mkdir -p "$ZHONGKUI_PATH/conf/certs"
CA_BUNDLE="$ZHONGKUI_PATH/conf/certs/ca-bundle.pem"
CA_CONF="$ZHONGKUI_PATH/conf/certs/ca.conf"

CA_SYSTEM=""
if [ -n "${SSL_CERT_FILE:-}" ] && [ -r "$SSL_CERT_FILE" ]; then
    CA_SYSTEM="$SSL_CERT_FILE"
else
    # 与 lib/ca.lua 的探测顺序保持一致
    for p in /etc/ssl/certs/ca-certificates.crt \
             /etc/pki/tls/certs/ca-bundle.crt \
             /etc/ssl/ca-bundle.pem \
             /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem \
             /etc/ssl/cert.pem \
             /etc/pki/tls/cacert.pem; do
        if [ -r "$p" ]; then
            CA_SYSTEM="$p"
            break
        fi
    done
fi

CA_ACTIVE="$CA_BUNDLE"
if [ -n "$CA_SYSTEM" ]; then
    CA_ACTIVE="$CA_SYSTEM"
    echo -e "\033[34m[系统 CA: $CA_SYSTEM]\033[0m"
elif [ -s "$CA_BUNDLE" ]; then
    echo -e "\033[34m[未找到系统 CA，使用随包 CA: $CA_BUNDLE]\033[0m"
else
    echo -e "\033[33m[警告] 系统和随包都没有可用 CA，nginx 会因 lua_ssl_trusted_certificate 加载失败而无法启动，"
    echo -e "       请执行 wget -O \"$CA_BUNDLE\" https://curl.se/ca/cacert.pem 补齐\033[0m"
fi

cat > "$CA_CONF" <<EOF
# Generated by init.lua / install.sh. Do not edit by hand.
# Prefer the system CA bundle; fall back to the bundled ca-bundle.pem.
lua_ssl_trusted_certificate $CA_ACTIVE;
lua_ssl_verify_depth 3;
EOF
echo -e "\033[34m[CA 配置: $CA_CONF -> $CA_ACTIVE]\033[0m"
# =================安装路径校准 + 威胁情报 CA 检查end=================


# =================lego免费证书客户端安装start=================
case "$(uname -m)" in
    x86_64|amd64)
        LEGO_ARCH=amd64
        LEGO_SHA256=$LEGO_LINUX_AMD64_SHA256
        ;;
    aarch64|arm64)
        LEGO_ARCH=arm64
        LEGO_SHA256=$LEGO_LINUX_ARM64_SHA256
        ;;
    *)
        echo "unsupported CPU architecture for lego: $(uname -m)"
        exit 1
        ;;
esac

LEGO_ARCHIVE=lego_v${LEGO_VERSION}_linux_${LEGO_ARCH}.tar.gz
LEGO_URL=https://github.com/go-acme/lego/releases/download/v${LEGO_VERSION}/${LEGO_ARCHIVE}
cd /usr/local/src

verify_lego() {
    if command -v sha256sum >/dev/null 2>&1; then
        echo "$LEGO_SHA256  $LEGO_ARCHIVE" | sha256sum -c -
    elif command -v shasum >/dev/null 2>&1; then
        echo "$LEGO_SHA256  $LEGO_ARCHIVE" | shasum -a 256 -c -
    else
        echo "sha256sum or shasum is required to verify lego"
        return 1
    fi
}

if [ ! -f "$LEGO_ARCHIVE" ] || ! verify_lego; then
    rm -f "$LEGO_ARCHIVE"
    wget -O "$LEGO_ARCHIVE" "$LEGO_URL" || exit 1
    verify_lego || { echo "lego checksum verification failed"; exit 1; }
fi

LEGO_TMP=$(mktemp -d)
tar -xzf "$LEGO_ARCHIVE" -C "$LEGO_TMP" lego || { rm -rf "$LEGO_TMP"; exit 1; }
mkdir -p "$ZHONGKUI_PATH/bin" "$ZHONGKUI_PATH/admin/ssl-certs"
install -m 0755 "$LEGO_TMP/lego" "$ZHONGKUI_PATH/bin/lego" || { rm -rf "$LEGO_TMP"; exit 1; }
rm -rf "$LEGO_TMP"

"$ZHONGKUI_PATH/bin/lego" --version || { echo "lego failed to run after installation"; exit 1; }

mkdir -p "$ZHONGKUI_PATH/data/acme/webroot/.well-known/acme-challenge"
mkdir -p "$ZHONGKUI_PATH/data/acme/logs"
chmod 700 "$ZHONGKUI_PATH/data/acme"
if id nginx >/dev/null 2>&1; then
    chown -R nginx "$ZHONGKUI_PATH/data/acme" "$ZHONGKUI_PATH/admin/ssl-certs"
fi
echo -e "\033[34m[lego v${LEGO_VERSION}安装并校验成功]\033[0m"
# =================lego免费证书客户端安装end=================


cd /usr/local/src
if [ ! -f "libmaxminddb-1.14.1.tar.gz" ]; then
    wget https://github.com/maxmind/libmaxminddb/releases/download/1.14.1/libmaxminddb-1.14.1.tar.gz
fi
tar -zxf libmaxminddb-1.14.1.tar.gz
cd ./libmaxminddb-1.14.1
./configure
make && make install
echo /usr/local/lib >> /etc/ld.so.conf.d/local.conf
ldconfig
echo -e "\033[34m[libmaxminddb安装成功]\033[0m"


cd /usr/local/src
if [ ! -f "libinjection-master.zip" ]; then
    wget -O /usr/local/src/libinjection-master.zip https://github.com/client9/libinjection/archive/refs/heads/master.zip
fi
unzip libinjection-master.zip
cd ./libinjection-master
make all
mv ./src/libinjection.so $OPENRESTY_PATH/lualib/libinjection.so
echo -e "\033[34m[libinjection安装成功]\033[0m"


cd /usr/local/src
if [ ! -f "luafilesystem-master.zip" ]; then
    wget -O /usr/local/src/luafilesystem-master.zip https://github.com/lunarmodules/luafilesystem/archive/refs/heads/master.zip
fi
unzip luafilesystem-master.zip
cd ./luafilesystem-master
make INCS=-I$OPENRESTY_PATH/luajit/include/luajit-2.1
mv ./src/lfs.so $OPENRESTY_PATH/lualib/lfs.so
echo -e "\033[34m[luafilesystem安装成功]\033[0m"


# =================maxminddb数据库文件自动更新start=================
cd /usr/local/src
if [ ! -f "geoipupdate_6.0.0_linux_386.tar.gz" ]; then
    wget https://github.com/maxmind/geoipupdate/releases/download/v6.0.0/geoipupdate_6.0.0_linux_386.tar.gz
fi
tar -zxf geoipupdate_6.0.0_linux_386.tar.gz
mv ./geoipupdate_6.0.0_linux_386/geoipupdate /usr/local/bin/geoipupdate


if [ -x "/usr/local/bin/geoipupdate" ]; then
    # 将配置文件GeoIP.conf写入到/usr/local/etc/目录
echo "
AccountID your AccountID
LicenseKey your LicenseKey
#EditionIDs GeoLite2-ASN GeoLite2-City GeoLite2-Country
EditionIDs GeoLite2-City
DatabaseDirectory $GEOIP_DATABASE_PATH
" >> /usr/local/etc/GeoIP.conf

    echo -e "\033[34m[GeoIP.conf安装成功]\033[0m"

    echo "32 8 * * 1,3 /usr/local/bin/geoipupdate" | crontab -
    echo -e "\033[34m[geoipupdate安装成功]\033[0m"

    mkdir -p "$GEOIP_DATABASE_PATH"
    /usr/local/bin/geoipupdate
    # 允许 worker 用户写入库目录，保证页面下载/上传与脚本权限一致
    if [ "$(id -u)" -eq 0 ]; then
        for _u in nginx www-data www nobody; do
            if id "$_u" >/dev/null 2>&1; then
                chown -R "$_u" "$GEOIP_DATABASE_PATH" 2>/dev/null || true
                break
            fi
        done
    fi
fi
# =================maxminddb数据库文件自动更新end=================


# =================ip2region 数据库下载（失败不中断安装）=================
# 库文件不随代码包分发，脚本跟踪 master 分支 data 目录并校验 xdb 文件头；
# 下载源只用 GitHub / Gitee 仓库；失败时可在管理面板「系统设置」下载或上传离线包。
GEOIP_STATE_DIR="$ZHONGKUI_PATH/conf/geoip"
mkdir -p "$GEOIP_STATE_DIR" "$GEOIP_DATABASE_PATH"
if [ "$(id -u)" -eq 0 ]; then
    for _u in nginx www-data www nobody; do
        if id "$_u" >/dev/null 2>&1; then
            # 状态目录与库目录需属 worker 用户，页面下载/上传才能写入临时文件并替换库文件
            chown -R "$_u" "$GEOIP_STATE_DIR" 2>/dev/null || true
            chown "$_u" "$GEOIP_DATABASE_PATH" 2>/dev/null || true
            break
        fi
    done
fi
if [ -f "$ZHONGKUI_PATH/scripts/geoip-ip2region.sh" ]; then
    bash "$ZHONGKUI_PATH/scripts/geoip-ip2region.sh" --dir "$GEOIP_DATABASE_PATH" || {
        echo -e "\033[33m[ip2region] IPv4 库下载失败，可稍后在管理面板「系统设置」下载或上传离线包\033[0m"
    }
    IP2REGION_FILE=ip2region_v6.xdb bash "$ZHONGKUI_PATH/scripts/geoip-ip2region.sh" --dir "$GEOIP_DATABASE_PATH" || {
        echo -e "\033[33m[ip2region] IPv6 库下载失败，可稍后在管理面板「系统设置」下载或上传离线包\033[0m"
    }
fi
# =================ip2region 数据库下载end=================
