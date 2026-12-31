#!/bin/bash
# 编译并安装 ip2region lua_c 扩展到 OpenResty lualib。
#   sudo bash scripts/build-ip2region-luac.sh
#
# 源码不随项目分发：首次执行时按 release tag 下载 ip2region 源码包（默认 v3.19.0），
# 解压出编译所需的 binding 目录后校验关键源文件 sha256，再编译安装。
# release 包不可用时回退为从 Gitee / GitHub raw 逐文件下载（同样做 sha256 校验）。
# 已安装的 .so 会写入版本标记文件 xdb_searcher.so.version；版本与 LuaJIT 头文件未变化
# 且 .so 存在时直接跳过重建；升级 OpenResty 后 LuaJIT 头文件变化会自动重建。
#
# 可用环境变量：
#   OPENRESTY_PATH         默认 /usr/local/openresty
#   IP2REGION_VERSION      release tag，默认 v3.19.0（lua_c 扩展源码编译版本，与数据文件下载分支无关）
#   IP2REGION_SRC_BASE     源码与源码包缓存目录，默认 /usr/local/src
#   IP2REGION_TARBALL_URL  release 源码包地址（可选，优先于默认 GitHub release 地址）
#   IP2REGION_RAW_BASE     逐文件回退下载的源码前缀（可选，镜像/内网时使用）
#   CC                     编译器，默认 gcc
#   FORCE                  设为 1 时忽略版本标记强制重新编译

set -euo pipefail

OPENRESTY_PATH="${OPENRESTY_PATH:-/usr/local/openresty}"
IP2REGION_VERSION="${IP2REGION_VERSION:-v3.19.0}"
SRC_BASE="${IP2REGION_SRC_BASE:-/usr/local/src}"
SRC_DIR="$SRC_BASE/ip2region-${IP2REGION_VERSION}"
TARBALL="$SRC_BASE/ip2region-${IP2REGION_VERSION}.tar.gz"
CC="${CC:-gcc}"
UA='Mozilla/5.0 (compatible; zhongkui-waf-geoip-builder)'
FORCE="${FORCE:-0}"

TARGET="$OPENRESTY_PATH/lualib/xdb_searcher.so"
STAMP="$TARGET.version"

SOURCE_FILES=(
    "binding/c/xdb_api.h"
    "binding/c/xdb_util.c"
    "binding/c/xdb_searcher.c"
    "binding/lua_c/xdb_searcher.c"
)

log() {
    echo "[ip2region] $*" >&2
}

# 固定版本记录关键源文件 sha256；自定义版本时不做固定值校验
expected_sha256() {
    [ "$IP2REGION_VERSION" = "v3.19.0" ] || return 0
    case "$1" in
        binding/c/xdb_api.h)          echo "6893e6532ba66ec5800ece9ac3bc772a25120f4299c16edad9a683a794a2c41c" ;;
        binding/c/xdb_util.c)         echo "e99b2b28bd3ebdbdd6920ac6514a0b2e4f5ad910c25fba9bee8a880237f20a87" ;;
        binding/c/xdb_searcher.c)     echo "78c565e4e8303c30aabbb427225619568213afd0c4bd259b8428a4b940225099" ;;
        binding/lua_c/xdb_searcher.c) echo "56c1154f2b693debf4dce323bffbba575117de23c099fd778bf1e11d03684121" ;;
    esac
}

sha256_of() {
    local path="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$path" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$path" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$path" | awk '{print $NF}'
    else
        log "缺少 sha256sum / shasum / openssl，无法校验源码完整性"
        return 1
    fi
}

command -v "$CC" >/dev/null 2>&1 || { log "缺少命令：$CC，无法编译 ip2region lua_c 扩展"; exit 1; }

LUA_INCDIR=""
for inc in "$OPENRESTY_PATH/luajit/include/luajit-2.1" \
           "$OPENRESTY_PATH/include/luajit-2.1"; do
    if [ -f "$inc/lua.h" ]; then
        LUA_INCDIR="$inc"
        break
    fi
done
[ -n "$LUA_INCDIR" ] || { log "未找到 LuaJIT 头文件（在 $OPENRESTY_PATH 下探测失败）"; exit 1; }

LUA_H_SHA="$(sha256_of "$LUA_INCDIR/lua.h")"
EXPECTED_STAMP="version=${IP2REGION_VERSION}
luajit_lua_h=${LUA_H_SHA}"

if [ "$FORCE" != "1" ] && [ -f "$TARGET" ] && [ -f "$STAMP" ] && [ "$(cat "$STAMP")" = "$EXPECTED_STAMP" ]; then
    echo "[ip2region] lua_c 扩展已安装且版本一致，跳过重建: $TARGET"
    exit 0
fi

download_file() {
    local url="$1" dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 10 --max-time 600 --speed-time 60 --speed-limit 1024 \
            -A "$UA" -o "$dest" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 60 -t 1 -U "$UA" -O "$dest" "$url"
    else
        log "缺少 curl 或 wget"
        return 1
    fi
}

sources_valid() {
    local rel dest expected actual
    for rel in "${SOURCE_FILES[@]}"; do
        dest="$SRC_DIR/$rel"
        [ -s "$dest" ] || return 1
        expected="$(expected_sha256 "$rel")"
        if [ -n "$expected" ]; then
            actual="$(sha256_of "$dest")"
            [ "$actual" = "$expected" ] || return 1
        fi
    done
    return 0
}

# 下载 release 源码包并解压出 binding 目录；失败返回非 0，由调用方回退逐文件下载
download_release() {
    local tmp_tar="${TARBALL}.part.$$" tmp_dir="${SRC_DIR}.extract.$$"
    local url urls=()
    if [ -n "${IP2REGION_TARBALL_URL:-}" ]; then
        urls+=("$IP2REGION_TARBALL_URL")
    fi
    urls+=("https://github.com/lionsoul2014/ip2region/archive/refs/tags/${IP2REGION_VERSION}.tar.gz")

    for url in "${urls[@]}"; do
        log "尝试下载 release 源码包: $url"
        rm -f "$tmp_tar"
        if ! download_file "$url" "$tmp_tar"; then
            log "release 源码包下载失败: $url"
            continue
        fi
        rm -rf "$tmp_dir"
        mkdir -p "$tmp_dir"
        if ! tar -xzf "$tmp_tar" -C "$tmp_dir" --strip-components=1 2>/dev/null; then
            log "release 源码包解压失败: $url"
            rm -rf "$tmp_dir"
            continue
        fi
        if [ ! -d "$tmp_dir/binding" ]; then
            log "release 源码包缺少 binding 目录: $url"
            rm -rf "$tmp_dir"
            continue
        fi
        rm -rf "$SRC_DIR"
        mkdir -p "$SRC_DIR"
        cp -R "$tmp_dir/binding" "$SRC_DIR/binding"
        rm -rf "$tmp_dir"
        if sources_valid; then
            mv -f "$tmp_tar" "$TARBALL" 2>/dev/null || rm -f "$tmp_tar"
            return 0
        fi
        log "release 源码包内关键源文件校验失败: $url"
        rm -rf "$SRC_DIR"
    done
    rm -rf "$tmp_dir" "$tmp_tar"
    return 1
}

mkdir -p "$SRC_BASE" || { log "无法创建源码目录: $SRC_BASE"; exit 1; }

if sources_valid; then
    log "复用已校验的源码目录: $SRC_DIR"
else
    rm -rf "$SRC_DIR"
    if ! download_release; then
        log "release 源码包不可用，回退为逐文件下载"
        RAW_BASES=()
        if [ -n "${IP2REGION_RAW_BASE:-}" ]; then
            RAW_BASES+=("${IP2REGION_RAW_BASE%/}/${IP2REGION_VERSION}")
        fi
        RAW_BASES+=(
            "https://gitee.com/lionsoul/ip2region/raw/${IP2REGION_VERSION}"
            "https://raw.githubusercontent.com/lionsoul2014/ip2region/${IP2REGION_VERSION}"
        )
        for rel in "${SOURCE_FILES[@]}"; do
            dest="$SRC_DIR/$rel"
            mkdir -p "$(dirname "$dest")"
            fetched=0
            for base in "${RAW_BASES[@]}"; do
                url="$base/$rel"
                tmp="${dest}.part"
                rm -f "$tmp"
                if ! download_file "$url" "$tmp"; then
                    log "下载失败，尝试下一个源: $url"
                    continue
                fi
                expected="$(expected_sha256 "$rel")"
                if [ -n "$expected" ] && [ "$(sha256_of "$tmp")" != "$expected" ]; then
                    log "sha256 校验失败，尝试下一个源: $url"
                    rm -f "$tmp"
                    continue
                fi
                mv -f "$tmp" "$dest"
                fetched=1
                break
            done
            if [ "$fetched" -ne 1 ]; then
                rm -rf "$SRC_DIR"
                log "无法获取源码文件 $rel，请检查网络或通过 IP2REGION_RAW_BASE / IP2REGION_TARBALL_URL 指定可用源"
                exit 1
            fi
        done
        if ! sources_valid; then
            rm -rf "$SRC_DIR"
            log "源码文件校验失败，请清理 $SRC_BASE 后重试"
            exit 1
        fi
    fi
fi

EXTRA_LINK=""
case "$(uname -s)" in
    Darwin)
        SHARED="-bundle -undefined dynamic_lookup -fPIC"
        ;;
    MINGW*|MSYS*|CYGWIN*)
        # Windows 本地测试（MinGW）：链接 OpenResty 自带的 lua51.dll 与 Winsock
        SHARED="-shared -lws2_32"
        if [ -f "$OPENRESTY_PATH/lua51.dll" ]; then
            EXTRA_LINK="$OPENRESTY_PATH/lua51.dll"
        fi
        ;;
    *)
        SHARED="-shared -fPIC"
        ;;
esac

mkdir -p "$OPENRESTY_PATH/lualib"
TMP_TARGET="${TARGET}.tmp.$$"
trap 'rm -f "$TMP_TARGET"' EXIT

"$CC" -std=c99 -Wall -Wno-unknown-pragmas -O2 \
    -I"$SRC_DIR/binding/c" -I"$LUA_INCDIR" \
    "$SRC_DIR/binding/c/xdb_util.c" \
    "$SRC_DIR/binding/c/xdb_searcher.c" \
    "$SRC_DIR/binding/lua_c/xdb_searcher.c" \
    $SHARED $EXTRA_LINK -o "$TMP_TARGET"

mv -f "$TMP_TARGET" "$TARGET"
chmod 644 "$TARGET"
printf '%s\n' "$EXPECTED_STAMP" > "$STAMP"
chmod 644 "$STAMP"
echo "[ip2region] lua_c 扩展已安装: $TARGET（源码版本 $IP2REGION_VERSION，源码目录 $SRC_DIR）"
