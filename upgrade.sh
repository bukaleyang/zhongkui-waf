#!/bin/bash
# 钟馗WAF：OpenResty 平滑升级（USR2 零停机）
#
#   sudo bash upgrade.sh --help        查看用法
#   sudo bash upgrade.sh -y            升级到 OpenResty 1.31.9.1 + OpenSSL 3.5.10（静态）
#   sudo bash upgrade.sh --dynamic -y  同上，但 OpenSSL 动态链接
#   sudo bash upgrade.sh --rollback    还原最近一次备份（conf 也会回到备份时刻）
#   KEEP_OLD=0 sudo bash upgrade.sh -y 升级后立即结束旧 master（默认 1：保留，便于零停机回滚）
#
# 可用环境变量覆盖：OR_VERSION / SSL_VERSION / PREFIX / SRC_DIR / SSL_PREFIX / BACKUP_DIR /
#                   DRAIN_TIMEOUT / SMOKE_URL / KEEP_OLD
#
# 只替换 OpenResty 本体（nginx/lualib/luajit/bin），不重装 zhongkui-waf，不改 nginx.conf、不动 logs；
# 同时按新版本脚本补齐 ip2region lua_c 扩展与 GeoIP 库文件。
# 静态：OpenSSL 3.5.10 编入 nginx，无需运行时库；动态：装到 $SSL_PREFIX，nginx 用 rpath 依赖它。
# 不要用 install.sh 升级：它会把 zhongkui-waf-master 目录 mv 到已有目录里。

set -euo pipefail

OR_VERSION="${OR_VERSION:-1.31.9.1}"
SSL_VERSION="${SSL_VERSION:-3.5.10}"
PREFIX="${PREFIX:-/usr/local/openresty}"
SRC_DIR="${SRC_DIR:-/usr/local/src}"
SSL_SRC="$SRC_DIR/openssl-$SSL_VERSION"
SSL_PREFIX="${SSL_PREFIX:-/usr/local/openssl-$SSL_VERSION}"
DYNAMIC="${DYNAMIC:-0}"
NGINX_BIN="$PREFIX/nginx/sbin/nginx"
PID_FILE="$PREFIX/nginx/logs/nginx.pid"
OLD_PID_FILE="$PREFIX/nginx/logs/nginx.pid.oldbin"
BACKUP_DIR="${BACKUP_DIR:-/root}"
DRAIN_TIMEOUT="${DRAIN_TIMEOUT:-120}"
SMOKE_URL="${SMOKE_URL:-}"
KEEP_OLD="${KEEP_OLD:-1}"

MODE=upgrade
ASSUME_YES=0

usage() {
    cat <<EOF
用法: bash $0 [选项]

选项:
  -h, --help     显示本帮助并退出
  -y, --yes      跳过"继续？(yes/no)"确认
  --dynamic      OpenSSL 动态链接（默认为静态编入 nginx）
  --rollback     还原最近一次备份，并切回旧 master

环境变量:
  OR_VERSION     OpenResty 版本，默认 1.31.9.1
  SSL_VERSION    OpenSSL 版本，默认 3.5.10
  PREFIX         OpenResty 安装目录，默认 /usr/local/openresty
  SRC_DIR        源码目录，默认 /usr/local/src
  SSL_PREFIX     动态模式下 OpenSSL 安装目录，默认 /usr/local/openssl-<版本>
  BACKUP_DIR     备份目录，默认 /root
  DRAIN_TIMEOUT  等待旧 worker 排空的秒数，默认 120
  SMOKE_URL      升级后探测的 URL，可选
  KEEP_OLD       1=保留旧 master（默认），0=升级后立即结束
  DYNAMIC        1=动态链接，等同 --dynamic

示例:
  sudo bash upgrade.sh -y              静态升级
  sudo bash upgrade.sh --dynamic -y    动态升级
  sudo bash upgrade.sh --rollback      零停机回滚
  KEEP_OLD=0 sudo bash upgrade.sh -y   升级后不保留旧 master

说明:
  只替换 OpenResty 本体（nginx/lualib/luajit/bin），不重装 zhongkui-waf，
  不改 nginx.conf、不动 logs；同时检查 ip2region lua_c 扩展与 GeoIP 库文件。
  升级前会先备份整个 $PREFIX 到
  \$BACKUP_DIR/openresty-backup-<时间>.tgz（排除 logs）。
EOF
}

for arg in "$@"; do
    case "$arg" in
        -h|--help)  usage; exit 0 ;;
        -y|--yes)   ASSUME_YES=1 ;;
        --dynamic)  DYNAMIC=1 ;;
        --rollback) MODE=rollback ;;
        *) echo "unknown argument: $arg（用 --help 查看用法）" >&2; exit 1 ;;
    esac
done

info() { echo -e "\033[96m[info] $*\033[0m"; }
warn() { echo -e "\033[93m[warn] $*\033[0m"; }
die()  { echo -e "\033[91m[error] $*\033[0m" >&2; exit 1; }

# 老机器 CA 可能过期：先正常校验，失败再退回不校验
fetch() {
    wget -O "$1" "$2" || {
        warn "证书校验失败，改用 --no-check-certificate 重试：$2"
        wget --no-check-certificate -O "$1" "$2"
    }
}

PREFIX_PARENT=$(dirname "$PREFIX")
PREFIX_BASE=$(basename "$PREFIX")
SELF=$(readlink -f "$0" 2>/dev/null || echo "$0")

case "$KEEP_OLD" in
    0|1) ;;
    *) die "KEEP_OLD 只能是 0 或 1" ;;
esac

case "$DYNAMIC" in
    0|1) ;;
    *) die "DYNAMIC 只能是 0 或 1" ;;
esac

case "$DRAIN_TIMEOUT" in
    ''|*[!0-9]*) die "DRAIN_TIMEOUT 必须是整数秒" ;;
esac

if [ "$DYNAMIC" -eq 1 ]; then
    case "$SSL_PREFIX" in
        /|/usr|/usr/local|/usr/local/ssl|/opt)
            die "SSL_PREFIX 不能指向系统目录：$SSL_PREFIX" ;;
    esac
fi

# nginx 会把原始 argv 拼进进程标题，/proc/<pid>/cmdline 只剩一整串 title
master_title() {
    local pid="$1"
    [ -r "/proc/$pid/cmdline" ] || return 1
    tr '\0' '\n' < "/proc/$pid/cmdline" 2>/dev/null | sed -n '1p'
}

# pid 是否确实是一个 nginx master（防止 pid 被系统复用后误发信号）
is_master() {
    case "$(master_title "$1" 2>/dev/null || true)" in
        "nginx: master process"*) return 0 ;;
    esac
    return 1
}

# 运行中的 master 是否由 $NGINX_BIN 启动（允许通过软链路径启动）
master_uses_bin() {
    local pid="$1" title rest argv0 cwd target
    title=$(master_title "$pid") || return 1
    case "$title" in
        "nginx: master process "*) rest=${title#nginx: master process } ;;
        *) rest=$title ;;
    esac
    argv0=${rest%% *}
    [ -n "$argv0" ] || return 1
    case "$argv0" in
        /*) target=$(readlink -f "$argv0" 2>/dev/null || true) ;;
        *)  cwd=$(readlink -f "/proc/$pid/cwd" 2>/dev/null || true)
            target=$(readlink -f "$cwd/$argv0" 2>/dev/null || true) ;;
    esac
    [ "$target" = "$(readlink -f "$NGINX_BIN" 2>/dev/null || true)" ]
}

# 从 title 里取回 -c/-p（-g 等忽略；路径不能含空格）
master_start_args() (
    local pid="$1" title rest
    title=$(master_title "$pid") || exit 1
    case "$title" in
        "nginx: master process "*) rest=${title#nginx: master process } ;;
        *) rest=$title ;;
    esac
    case "$rest" in
        *" "*) rest=${rest#* } ;;
        *) exit 0 ;;
    esac
    set -f
    set -- $rest
    while [ $# -gt 0 ]; do
        case "$1" in
            -c|-p)
                if [ $# -ge 2 ]; then
                    printf '%s\0%s\0' "$1" "$2"
                    shift 2
                else
                    shift
                fi
                ;;
            *) shift ;;
        esac
    done
)

backup_latest() {
    ls -1t "$BACKUP_DIR"/openresty-backup-*.tgz 2>/dev/null | sed -n '1p'
}

restore_backup() {
    local bak="$1"
    gzip -t "$bak" || die "备份损坏：$bak"
    # 不能用 --unlink-first：遇到已存在的目录会报 "Cannot unlink: Directory not empty" 并返回 2
    tar xzf "$bak" -C "$PREFIX_PARENT" --overwrite || die "还原失败：$bak"
    info "已从 $bak 还原 $PREFIX"
}

do_rollback() {
    local bak old_pid new_pid i
    [ "$(id -u)" -eq 0 ] || die "需要 root 执行"
    bak=$(backup_latest || true)
    [ -n "$bak" ] || die "未找到备份：$BACKUP_DIR/openresty-backup-*.tgz"

    new_pid=""
    [ -f "$PID_FILE" ] && new_pid=$(cat "$PID_FILE")

    info "还原：$bak"
    restore_backup "$bak"

    if [ -f "$OLD_PID_FILE" ]; then
        old_pid=$(cat "$OLD_PID_FILE")
        if kill -0 "$old_pid" 2>/dev/null && is_master "$old_pid"; then
            info "旧 master $old_pid 仍在，HUP 让它用还原后的 lualib 重建 worker"
            kill -HUP "$old_pid"
            sleep 2
            if command -v pgrep >/dev/null 2>&1; then
                # 新 master 也是旧 master 的子进程，只认 worker
                for i in $(seq 1 10); do
                    pgrep -P "$old_pid" -f 'worker process' >/dev/null 2>&1 && break
                    sleep 1
                done
                if ! pgrep -P "$old_pid" -f 'worker process' >/dev/null 2>&1; then
                    die "旧 master $old_pid 没有拉起 worker，新 master 继续服务；文件已还原，请查 error.log 后手工重启 nginx"
                fi
            fi
            if [ -n "$new_pid" ] && [ "$new_pid" != "$old_pid" ] && is_master "$new_pid"; then
                kill -QUIT "$new_pid" 2>/dev/null || true
                for i in $(seq 1 30); do
                    kill -0 "$new_pid" 2>/dev/null || break
                    sleep 1
                done
                if kill -0 "$new_pid" 2>/dev/null; then
                    die "新 master $new_pid 30s 内未退出，当前两套 master 并存；文件已还原，请手工 kill -QUIT $new_pid"
                fi
                echo "$old_pid" > "$PID_FILE"
                rm -f "$OLD_PID_FILE"
            elif [ -n "$new_pid" ] && ! kill -0 "$new_pid" 2>/dev/null; then
                # 新 master 早已退出，pid 文件还指着它
                echo "$old_pid" > "$PID_FILE"
                rm -f "$OLD_PID_FILE"
            fi
        else
            warn "oldbin 里的 PID $old_pid 已不是旧 master（已退出或 PID 被复用），忽略"
        fi
    else
        warn "旧 master 已退出（KEEP_OLD=0 或已 QUIT）"
        if [ -n "$new_pid" ] && is_master "$new_pid"; then
            warn "文件已还原，但线上仍是新 master $new_pid 在服务"
            warn "确认要回到旧版本：kill -QUIT $new_pid，再用 $NGINX_BIN 启动"
        else
            warn "文件已还原，但 nginx 未运行，请手工启动：$NGINX_BIN"
        fi
    fi

    "$NGINX_BIN" -t
    info "回滚完成"
}

do_upgrade() {
    local ts old_pid new_pid pid i rc stale_pid a p new_libs new_ver ans
    local backup_file
    local -a nginx_args test_args ssl_opts

    [ "$(id -u)" -eq 0 ] || die "需要 root 执行"
    [ -x "$NGINX_BIN" ] || die "$NGINX_BIN 不存在"
    for cmd in make gcc perl wget tar gzip nproc find readlink sed pgrep ldd; do
        command -v "$cmd" >/dev/null 2>&1 || die "缺少命令：$cmd"
    done
    # 只有需要现场编 OpenSSL 时才依赖 OpenSSL 的 Perl 脚本：
    # Configure 第一行 use FindBin，OpenSSL::config 还 use IPC::Cmd；
    # RPM 系精简安装把 IPC::Cmd 拆到 perl-IPC-Cmd 包。
    if [ "$DYNAMIC" -eq 0 ] || [ ! -f "$SSL_PREFIX/lib/libssl.so" ]; then
        perl -MFindBin -e1 >/dev/null 2>&1 || \
            die "perl 缺少核心模块 FindBin（$(command -v perl)）；请安装完整 perl，或让 PATH 指向可用的 perl 后重试"
        perl -MIPC::Cmd -e1 >/dev/null 2>&1 || \
            die "perl 缺少核心模块 IPC::Cmd（$(command -v perl)），OpenSSL 3.x 的 Configure 需要它；RHEL/CentOS/Alma/Rocky/openEuler 请执行 dnf install -y perl-IPC-Cmd（老系统用 yum），Debian/Ubuntu 请安装 perl 包"
    fi
    [ -f "$PID_FILE" ] || die "找不到 $PID_FILE，nginx 未运行？"

    old_pid=$(cat "$PID_FILE")
    kill -0 "$old_pid" 2>/dev/null || die "master $old_pid 不在运行"

    master_uses_bin "$old_pid" || \
        die "运行中的 master 不是由 $NGINX_BIN 启动的；USR2 只执行 argv[0]，请用绝对路径重启 nginx 后再升级"

    # 复用旧 master 的 -c/-p 做配置校验（nginx 改写进程标题后，cmdline 已不是分参数形式）
    nginx_args=()
    while IFS= read -r -d '' a; do nginx_args+=("$a"); done < <(master_start_args "$old_pid")
    test_args=(-t)
    [ "${#nginx_args[@]}" -eq 0 ] || test_args=("${nginx_args[@]}" -t)

    # 本脚本按 $PREFIX/nginx/logs/nginx.pid 等新 master；-p 改了目录就等不到
    i=0
    while [ "$i" -lt "${#nginx_args[@]}" ]; do
        if [ "${nginx_args[$i]}" = "-p" ] && [ $((i + 1)) -lt "${#nginx_args[@]}" ]; then
            p=${nginx_args[$((i + 1))]}
            case "$p" in
                /*) ;;
                *)  p="$(readlink -f "/proc/$old_pid/cwd" 2>/dev/null)/$p" ;;
            esac
            [ "$(readlink -f "$p" 2>/dev/null || true)" = "$(readlink -f "$PREFIX/nginx" 2>/dev/null || true)" ] || \
                die "master 用了自定义 -p $p，nginx.pid 不在 $PID_FILE；请按标准 prefix 重启后再升级"
        fi
        i=$((i + 1))
    done

    "$NGINX_BIN" "${test_args[@]}" >/dev/null 2>&1 || die "当前配置校验失败，先修正再升级"

    info "当前版本：$("$NGINX_BIN" -V 2>&1 | sed -n '1p')"
    if [ -f "$PREFIX/nginx/sbin/nginx.old" ]; then
        warn "已有 nginx.old（上次升级遗留），本次会被 make install 覆盖，旧文件会进本次备份"
    fi
    if [ -f "$OLD_PID_FILE" ]; then
        stale_pid=$(cat "$OLD_PID_FILE")
        if kill -0 "$stale_pid" 2>/dev/null && is_master "$stale_pid"; then
            die "旧 master $stale_pid 仍在运行（$OLD_PID_FILE），先 kill -QUIT $stale_pid 再升级"
        fi
    fi

    # ---------- 1. 备份 ----------
    ts=$(date +%Y%m%d-%H%M%S)
    backup_file="$BACKUP_DIR/openresty-backup-$ts.tgz"
    mkdir -p "$BACKUP_DIR"
    info "备份到 $backup_file"
    rc=0
    # --exclude 是位置参数，必须写在成员名之前，写在后面会被忽略（新版 tar 直接报错退出 2）
    tar czf "$backup_file" -C "$PREFIX_PARENT" \
        --exclude="$PREFIX_BASE/nginx/logs/*" \
        --exclude="$PREFIX_BASE/zhongkui-waf/logs/*" \
        "$PREFIX_BASE" || rc=$?
    [ "$rc" -le 1 ] || die "备份失败（tar 退出码 $rc）"
    [ "$rc" -eq 0 ] || warn "备份期间有文件变化（tar 退出码 1），继续"

    # ---------- 2. OpenSSL 源码（静态编入 nginx，或动态装到 SSL_PREFIX） ----------
    mkdir -p "$SRC_DIR"
    cd "$SRC_DIR"
    if [ ! -f "openssl-$SSL_VERSION/Configure" ]; then
        if [ -f "openssl-$SSL_VERSION.tar.gz" ] && ! gzip -t "openssl-$SSL_VERSION.tar.gz" 2>/dev/null; then
            warn "OpenSSL 源码包不完整，重新下载"
            rm -f "openssl-$SSL_VERSION.tar.gz"
        fi
        if [ ! -f "openssl-$SSL_VERSION.tar.gz" ]; then
            fetch "openssl-$SSL_VERSION.tar.gz" \
                "https://www.openssl.org/source/openssl-$SSL_VERSION.tar.gz" || \
            fetch "openssl-$SSL_VERSION.tar.gz" \
                "https://github.com/openssl/openssl/releases/download/openssl-$SSL_VERSION/openssl-$SSL_VERSION.tar.gz"
        fi
        tar xzf "openssl-$SSL_VERSION.tar.gz"
    fi
    [ -f "$SSL_SRC/Configure" ] || die "OpenSSL 源码不完整：$SSL_SRC/Configure 不存在"
    info "OpenSSL 源码：$SSL_SRC"

    if [ "$DYNAMIC" -eq 1 ] && [ ! -f "$SSL_PREFIX/lib/libssl.so" ]; then
        info "编译安装共享 OpenSSL $SSL_VERSION 到 $SSL_PREFIX"
        cd "$SSL_SRC"
        [ ! -f Makefile ] || make clean >/dev/null 2>&1 || \
            warn "OpenSSL make clean 失败，继续尝试重新配置"
        ./config --prefix="$SSL_PREFIX" --libdir=lib shared no-tests
        make -j"$(nproc)"
        make install_sw
        [ -f "$SSL_PREFIX/lib/libssl.so" ] || die "OpenSSL 安装失败：$SSL_PREFIX/lib/libssl.so 不存在"
    fi

    # ---------- 3. 编译 OpenResty ----------
    cd "$SRC_DIR"
    if [ -f "openresty-$OR_VERSION.tar.gz" ] && ! gzip -t "openresty-$OR_VERSION.tar.gz" 2>/dev/null; then
        warn "OpenResty 源码包不完整，重新下载"
        rm -f "openresty-$OR_VERSION.tar.gz"
    fi
    [ -f "openresty-$OR_VERSION.tar.gz" ] || \
        fetch "openresty-$OR_VERSION.tar.gz" \
            "https://openresty.org/download/openresty-$OR_VERSION.tar.gz"
    tar zxf "openresty-$OR_VERSION.tar.gz"
    cd "openresty-$OR_VERSION"
    [ -f configure ] || die "OpenResty 源码不完整：$SRC_DIR/openresty-$OR_VERSION/configure 不存在"
    # tar 解压保留旧 mtime，残留的 build/ 会让 make 误判无需重编
    rm -rf build

    if [ "$DYNAMIC" -eq 1 ]; then
        info "编译 OpenResty $OR_VERSION（OpenSSL $SSL_VERSION 动态链接：$SSL_PREFIX/lib）"
        ssl_opts=(
            --with-cc-opt="-I$SSL_PREFIX/include"
            --with-ld-opt="-L$SSL_PREFIX/lib -Wl,-rpath,$SSL_PREFIX/lib"
        )
    else
        info "编译 OpenResty $OR_VERSION（OpenSSL $SSL_VERSION 静态链接）"
        ssl_opts=(--with-openssl="$SSL_SRC" --with-openssl-opt="no-tests")
    fi
    ./configure --prefix="$PREFIX" \
        "${ssl_opts[@]}" \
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
        --without-mail_smtp_module
    make -j"$(nproc)"

    # 装之前确认链接方式与 OpenSSL 版本正确
    # OpenResty 把 nginx 编在 build/nginx-<ver>/ 下，产物不在源码根目录
    built=$(find build -type f -path '*/objs/nginx' -print -quit 2>/dev/null || true)
    [ -n "$built" ] || die "未找到编译产物 build/nginx-*/objs/nginx"
    new_libs=$(ldd "$built" 2>&1 || true)
    if [ "$DYNAMIC" -eq 1 ]; then
        case "$new_libs" in
            *"$SSL_PREFIX/lib/libssl"*) info "动态链接：$SSL_PREFIX/lib/libssl.so" ;;
            *)  echo "$new_libs" | sed -n '/libssl\|libcrypto/p' || true
                die "新 nginx 未链接 $SSL_PREFIX/lib/libssl，动态构建失败"
                ;;
        esac
    else
        case "$new_libs" in
            *libssl*|*libcrypto*)
                echo "$new_libs" | grep -E 'libssl|libcrypto' || true
                die "新 nginx 仍动态链接 OpenSSL，静态构建失败"
                ;;
        esac
    fi
    new_ver=$("$built" -V 2>&1 | sed -n '/built with OpenSSL/p' || true)
    case "$new_ver" in
        *"OpenSSL $SSL_VERSION"*) info "新二进制：$new_ver" ;;
        *) die "新 nginx 的 OpenSSL 版本不是 $SSL_VERSION：${new_ver:-未找到 built with OpenSSL}" ;;
    esac

    if [ "$ASSUME_YES" -ne 1 ]; then
        echo
        warn "下一步会覆盖 $PREFIX 的 nginx/lualib/luajit/bin，并执行 USR2"
        echo -n "继续？(yes/no) "
        read -r ans || ans=no
        [ "$ans" = "yes" ] || die "已取消，未做任何改动"
    fi

    # ---------- 4. 装到同 prefix（旧 nginx 自动改名为 nginx.old） ----------
    if ! make install; then
        warn "make install 失败，自动还原"
        restore_backup "$backup_file"
        die "已还原，线上旧 master 未受影响"
    fi

    if ! "$NGINX_BIN" "${test_args[@]}"; then
        warn "新二进制配置校验失败，自动还原"
        restore_backup "$backup_file"
        die "已还原，线上旧 master 未受影响"
    fi

    # ip2region lua_c 扩展须在新 master 启动前就位，否则 worker 会缓存“扩展不可用”状态
    # OpenResty make install 不会删除 lualib 下的第三方 .so；由构建脚本按版本标记判断是否重建
    # （版本/LuaJIT 头文件变化或 .so 缺失时自动重编，未变化则直接跳过）
    if [ -f "$PREFIX/zhongkui-waf/scripts/build-ip2region-luac.sh" ]; then
        info "检查 ip2region lua_c 扩展（缺失或版本不一致时自动编译）"
        OPENRESTY_PATH="$PREFIX" bash "$PREFIX/zhongkui-waf/scripts/build-ip2region-luac.sh" || \
            warn "ip2region lua_c 扩展编译失败，请检查 gcc/网络"
    fi

    # 库文件缺失或校验失败时脚本才下载（已有效的文件直接跳过，不覆盖用户更新过的版本）
    local geoip_dir="${GEOIP_DIR:-/usr/local/share/GeoIP}"
    local geoip_state_dir="$PREFIX/zhongkui-waf/conf/geoip"
    mkdir -p "$geoip_dir" "$geoip_state_dir" 2>/dev/null || true
    if [ -f "$PREFIX/zhongkui-waf/scripts/geoip-ip2region.sh" ]; then
        info "检查 ip2region IPv4 库文件（缺失或损坏时下载到 $geoip_dir）"
        bash "$PREFIX/zhongkui-waf/scripts/geoip-ip2region.sh" --dir "$geoip_dir" || \
            warn "ip2region IPv4 下载失败，可在管理面板下载或上传离线包"
        info "检查 ip2region IPv6 库文件（缺失或损坏时下载到 $geoip_dir）"
        IP2REGION_FILE=ip2region_v6.xdb bash "$PREFIX/zhongkui-waf/scripts/geoip-ip2region.sh" --dir "$geoip_dir" || \
            warn "ip2region IPv6 下载失败，可在管理面板下载或上传离线包"
    fi
    if [ "$(id -u)" -eq 0 ]; then
        local _u
        for _u in nginx www-data www nobody; do
            if id "$_u" >/dev/null 2>&1; then
                chown -R "$_u" "$geoip_state_dir" 2>/dev/null || true
                chown "$_u" "$geoip_dir" 2>/dev/null || true
                break
            fi
        done
    fi

    # ---------- 5. USR2 起新 master ----------
    info "发送 USR2，新 master 继承监听 socket"
    kill -USR2 "$old_pid"

    new_pid=""
    for i in $(seq 1 150); do
        pid=$(cat "$PID_FILE" 2>/dev/null || true)
        if [ -n "$pid" ] && [ "$pid" != "$old_pid" ] && kill -0 "$pid" 2>/dev/null; then
            new_pid="$pid"
            break
        fi
        sleep 0.2
    done
    if [ -z "$new_pid" ]; then
        warn "新 master 未起来，自动还原文件"
        restore_backup "$backup_file"
        if kill -0 "$old_pid" 2>/dev/null && is_master "$old_pid"; then
            # USR2 失败时 nginx 可能只把 pid 改名成 .oldbin，没写回 nginx.pid
            echo "$old_pid" > "$PID_FILE"
            if [ "$(cat "$OLD_PID_FILE" 2>/dev/null || true)" = "$old_pid" ]; then
                rm -f "$OLD_PID_FILE"
            fi
            die "已还原，旧 master $old_pid 仍在服务"
        fi
        die "已还原，但旧 master $old_pid 已不在，服务可能中断；请立即启动 nginx"
    fi

    info "新 master: $new_pid   旧 master: $old_pid"
    ps -o pid,ppid,args -p "$old_pid" -p "$new_pid" || true

    if [ -n "$SMOKE_URL" ]; then
        curl -k -sS -o /dev/null -w "smoke: HTTP %{http_code}\n" "$SMOKE_URL" || \
            warn "smoke 请求失败，请手工检查业务"
    fi

    # ---------- 6. 旧 worker 优雅退出 ----------
    info "WINCH 旧 master，等待旧 worker 排空（最多 ${DRAIN_TIMEOUT}s，长连接会等它断开）"
    if kill -0 "$old_pid" 2>/dev/null; then
        kill -WINCH "$old_pid" 2>/dev/null || true
        if command -v pgrep >/dev/null 2>&1; then
            # 新 master 也是旧 master 的子进程，只能盯 worker，否则必然等满 DRAIN_TIMEOUT
            for i in $(seq 1 "$DRAIN_TIMEOUT"); do
                pgrep -P "$old_pid" -f 'worker process' >/dev/null 2>&1 || break
                sleep 1
            done
        fi
        if [ "$KEEP_OLD" -eq 1 ]; then
            info "旧 master $old_pid 保留（KEEP_OLD=1）；确认稳定后：kill -QUIT $old_pid"
        else
            kill -QUIT "$old_pid" 2>/dev/null || true
        fi
    else
        warn "旧 master $old_pid 已退出"
    fi

    info "升级完成"
    "$NGINX_BIN" -V 2>&1 | sed -n -e '1p' -e '/built with OpenSSL/p'
    if [ "$DYNAMIC" -eq 1 ]; then
        if grep -qF "$SSL_PREFIX/lib/libssl" "/proc/$new_pid/maps" 2>/dev/null; then
            info "新 master 已加载 $SSL_PREFIX/lib/libssl.so"
        else
            warn "新 master 未加载 $SSL_PREFIX/lib/libssl.so，实际加载的是："
            grep -E 'libssl|libcrypto' "/proc/$new_pid/maps" 2>/dev/null | awk '{print "    " $6}' | sort -u || true
        fi
    elif grep -qE 'libssl|libcrypto' "/proc/$new_pid/maps" 2>/dev/null; then
        warn "新 master 仍加载 libssl/libcrypto，请检查是否静态链接："
        grep -E 'libssl|libcrypto' "/proc/$new_pid/maps" 2>/dev/null | awk '{print "    " $6}' | sort -u || true
    else
        info "新 master 未加载 libssl/libcrypto（OpenSSL 已静态编入）"
    fi
    echo
    if [ "$KEEP_OLD" -eq 1 ] && kill -0 "$old_pid" 2>/dev/null; then
        echo "回滚（零停机）：sudo bash $SELF --rollback"
        echo "确认稳定后结束旧 master：kill -QUIT $old_pid"
    else
        echo "回滚（旧 master 已退出，需重启）：sudo bash $SELF --rollback"
    fi
    echo "备份：$backup_file"
    echo "稳定后可清理：$backup_file 与 $PREFIX/nginx/sbin/nginx.old"
}

if [ "$MODE" = "rollback" ]; then
    do_rollback
else
    do_upgrade
fi
