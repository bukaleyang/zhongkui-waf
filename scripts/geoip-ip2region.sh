#!/bin/bash
# 钟馗WAF ip2region xdb 下载与校验：安装、升级与运维手工共用同一份实现。
#
#   bash scripts/geoip-ip2region.sh               已有且校验通过则跳过
#   bash scripts/geoip-ip2region.sh --force       强制重新下载
#   bash scripts/geoip-ip2region.sh --check       只校验当前库文件
#   bash scripts/geoip-ip2region.sh --json        输出单行 JSON（供脚本调用方解析）
#
# 可用环境变量：IP2REGION_BRANCH / IP2REGION_FILE / IP2REGION_URL / IP2REGION_SHA256(可选) / GEOIP_DIR
# 文件来源：ip2region 主仓库 master 分支 data 目录（使用最新数据而非固定 Release 版本）
# 源顺序：--url / IP2REGION_URL（可选自备源） > GitHub 官方 raw > Gitee 官方 raw；
# 下载后校验 xdb 文件头，校验通过才替换目标文件。

set -u

IP2REGION_BRANCH="${IP2REGION_BRANCH:-master}"
IP2REGION_FILE="${IP2REGION_FILE:-ip2region_v4.xdb}"
GEOIP_DIR="${GEOIP_DIR:-/usr/local/share/GeoIP}"
CONNECT_TIMEOUT=5
MAX_TIME=300
UA='Mozilla/5.0 (compatible; zhongkui-waf-geoip-updater)'

FORCE=0
JSON=0
CHECK_ONLY=0
TARGET=''
CUSTOM_URL=''

usage() {
    cat <<EOF
用法: bash $0 [选项]
  --force          忽略已有文件，重新下载
  --check          只校验当前库文件，不下载
  --json           输出单行 JSON 结果
  --dir DIR        库文件目录，默认 $GEOIP_DIR
  --url URL        指定下载地址（等同 IP2REGION_URL，优先级最高；默认只用 GitHub / Gitee 仓库）
  -h, --help       显示帮助
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --force) FORCE=1 ;;
        --json) JSON=1 ;;
        --check) CHECK_ONLY=1 ;;
        --dir) [ $# -ge 2 ] || { echo "缺少 --dir 参数" >&2; exit 1; }; GEOIP_DIR="$2"; shift ;;
        --url) [ $# -ge 2 ] || { echo "缺少 --url 参数" >&2; exit 1; }; CUSTOM_URL="$2"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "未知参数: $1" >&2; exit 1 ;;
    esac
    shift
done

TARGET="$GEOIP_DIR/$IP2REGION_FILE"

log() {
    if [ "$JSON" -ne 1 ]; then
        echo "$*" >&2
    fi
}

json_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

result_json() {
    local ok="$1" msg="$2" source="$3" sha="$4"
    printf '{"ok":%s,"branch":"%s","file":"%s","sha256":"%s","source":"%s","message":"%s"}\n' \
        "$ok" "$(json_escape "$IP2REGION_BRANCH")" "$(json_escape "$TARGET")" \
        "$(json_escape "$sha")" "$(json_escape "$source")" "$(json_escape "$msg")"
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$1" | awk '{print $NF}'
    else
        return 1
    fi
}

# 校验 xdb 文件头（结构版本/IP 版本/指针字节数）与文件大小，避免坏库上线
verify_xdb_header() {
    local path="$1" bytes b1 b2 b17 b18 b19 b20 struct_ver ip_ver ptr_bytes size max_ptr
    bytes=$(od -An -v -tu1 -N20 "$path" 2>/dev/null | tr -s ' \n' ' ')
    set -- $bytes
    [ $# -ge 20 ] || { echo "xdb 文件头不足 20 字节"; return 1; }
    b1=$1; b2=$2; b17=${17}; b18=${18}; b19=${19}; b20=${20}
    struct_ver=$((b1 + b2 * 256))
    ip_ver=$((b17 + b18 * 256))
    ptr_bytes=$((b19 + b20 * 256))

    if [ "$struct_ver" -ne 2 ] && [ "$struct_ver" -ne 3 ]; then
        echo "不支持的 xdb 结构版本: $struct_ver"
        return 1
    fi
    if [ "$struct_ver" -eq 3 ]; then
        if [ "$ip_ver" -ne 4 ] && [ "$ip_ver" -ne 6 ]; then
            echo "不支持的 xdb IP 版本: $ip_ver"
            return 1
        fi
        if [ "$ptr_bytes" -ne 4 ] && [ "$ptr_bytes" -ne 8 ]; then
            echo "不支持的 xdb 指针字节数: $ptr_bytes"
            return 1
        fi
    else
        ptr_bytes=4
    fi

    # 8 字节指针上限超过 bash 有符号整数范围，无需校验
    if [ "$ptr_bytes" -le 4 ]; then
        size=$(wc -c < "$path" | tr -d ' ')
        max_ptr=$((2 ** (ptr_bytes * 8) - 1))
        if [ "$size" -gt "$max_ptr" ]; then
            echo "xdb 文件超过指针上限: $size > $max_ptr"
            return 1
        fi
    fi
    return 0
}

verify_file() {
    local path="$1" actual header_err
    # 可选：通过 IP2REGION_SHA256 指定额外校验值；主仓库文件持续变化，默认不做固定 sha256 校验
    if [ -n "${IP2REGION_SHA256:-}" ]; then
        actual=$(sha256_of "$path") || { echo "缺少 sha256sum/shasum/openssl"; return 1; }
        if [ "$actual" != "${IP2REGION_SHA256:-}" ]; then
            echo "sha256 不匹配: 期望 $IP2REGION_SHA256，实际 $actual"
            return 1
        fi
    fi
    header_err=$(verify_xdb_header "$path") || { echo "$header_err"; return 1; }
    return 0
}

download_to() {
    local url="$1" dest="$2" start elapsed err
    start=$(date +%s)
    log "[ip2region] 尝试下载: $url"
    if command -v curl >/dev/null 2>&1; then
        err=$(curl -fsSL --connect-timeout "$CONNECT_TIMEOUT" --max-time "$MAX_TIME" --speed-time 30 --speed-limit 512 -A "$UA" -o "$dest" "$url" 2>&1) || {
            log "[ip2region] 下载失败: $err"
            return 1
        }
    elif command -v wget >/dev/null 2>&1; then
        err=$(wget -q -T "$MAX_TIME" -t 1 -U "$UA" -O "$dest" "$url" 2>&1) || {
            log "[ip2region] 下载失败: $err"
            return 1
        }
    else
        log "[ip2region] 缺少 curl 或 wget"
        return 1
    fi
    elapsed=$(( $(date +%s) - start ))
    log "[ip2region] 下载完成（${elapsed}s）"
    return 0
}

ensure_owner() {
    if [ "$(id -u)" -eq 0 ]; then
        local owner
        for owner in nginx www-data www nobody; do
            if id "$owner" >/dev/null 2>&1; then
                # 只调整库目录与 xdb 文件，使页面下载/上传能写入同一路径；不改动已有 MaxMind 文件
                chown "$owner" "$GEOIP_DIR" "$TARGET" 2>/dev/null || true
                break
            fi
        done
    fi
    return 0
}

install_file() {
    local tmp="$1"
    mv -f "$tmp" "$TARGET" || { echo "无法替换 $TARGET"; return 1; }
    chmod 644 "$TARGET" 2>/dev/null || true
    ensure_owner
    return 0
}

mkdir -p "$GEOIP_DIR" 2>/dev/null || {
    log "[ip2region] 无法创建目录 $GEOIP_DIR"
    [ "$JSON" -eq 1 ] && result_json false "无法创建目录 $GEOIP_DIR" '' ''
    exit 1
}

if [ "$CHECK_ONLY" -eq 1 ]; then
    if [ -f "$TARGET" ]; then
        err=$(verify_file "$TARGET") || {
            log "[ip2region] 校验失败: $err"
            [ "$JSON" -eq 1 ] && result_json false "$err" '' ''
            exit 1
        }
        log "[ip2region] 库文件正常: $TARGET"
        [ "$JSON" -eq 1 ] && result_json true "库文件正常" 'local' "${IP2REGION_SHA256:-}"
        exit 0
    fi
    log "[ip2region] 库文件不存在: $TARGET"
    [ "$JSON" -eq 1 ] && result_json false "库文件不存在" '' ''
    exit 1
fi

if [ "$FORCE" -ne 1 ] && [ -f "$TARGET" ]; then
    if err=$(verify_file "$TARGET"); then
        ensure_owner
        log "[ip2region] 已有有效库文件，跳过下载: $TARGET"
        [ "$JSON" -eq 1 ] && result_json true "已有有效库文件，跳过下载" 'local' "${IP2REGION_SHA256:-}"
        exit 0
    fi
    log "[ip2region] 已有库文件校验失败（$err），重新下载"
fi

URLS=()
CUSTOM_SOURCE="${IP2REGION_URL:-}"
if [ -n "$CUSTOM_URL" ]; then
    CUSTOM_SOURCE="$CUSTOM_URL"
fi
[ -n "$CUSTOM_SOURCE" ] && URLS+=("$CUSTOM_SOURCE")
# 只使用官方 GitHub / Gitee 仓库，与 lib/geoip/ip2region/update/constants.lua 保持一致
URLS+=(
    "https://raw.githubusercontent.com/lionsoul2014/ip2region/${IP2REGION_BRANCH}/data/${IP2REGION_FILE}"
    "https://gitee.com/lionsoul/ip2region/raw/${IP2REGION_BRANCH}/data/${IP2REGION_FILE}"
)

TMP=$(mktemp "$GEOIP_DIR/.${IP2REGION_FILE}.XXXXXX") || {
    log "[ip2region] 无法创建临时文件"
    [ "$JSON" -eq 1 ] && result_json false "无法创建临时文件" '' ''
    exit 1
}

LAST_ERR=''
for url in "${URLS[@]}"; do
    rm -f "$TMP"
    if ! download_to "$url" "$TMP"; then
        LAST_ERR="下载失败: $url"
        continue
    fi
    err=$(verify_file "$TMP") || {
        LAST_ERR="校验失败: $err"
        log "[ip2region] $LAST_ERR"
        continue
    }
    if ! install_file "$TMP"; then
        LAST_ERR="替换库文件失败"
        break
    fi
    log "[ip2region] 安装成功: $TARGET（来源: $url）"
    [ "$JSON" -eq 1 ] && result_json true "库文件已更新" "$url" "${IP2REGION_SHA256:-}"
    exit 0
done

rm -f "$TMP"
MSG="${LAST_ERR:-所有下载源均失败}；可手动下载 ${IP2REGION_FILE} 放到 ${TARGET} 后重试，或在管理页上传离线包"
log "[ip2region] $MSG"
[ "$JSON" -eq 1 ] && result_json false "$MSG" '' ''
exit 1
