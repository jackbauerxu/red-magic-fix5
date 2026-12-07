#!/usr/bin/env bash
# Verified dependency bootstrap; the application wizard lives in oneclick.py.
set +x
set -euo pipefail
umask 077
unset BASH_ENV ENV CDPATH

cgk_help() {
  cat <<'HELP'
Red Magic 4.26.4 — 一键安装入口

简单菜单：bash Red-Magic-Setup.run
自己登录使用（Linux / macOS）：bash Red-Magic-Setup.run --personal [向导参数]
打开个人远程工作区：bash Red-Magic-Setup.run --workspace [连接参数]
在自己的开发机准备远程工作区：bash Red-Magic-Setup.run --workspace-host [工作区参数]
项目加密备份与恢复：bash Red-Magic-Setup.run --project-recovery [恢复参数]
首次单人验收：bash Red-Magic-Setup.run --acceptance [验收参数]
受管工作区五步验收：bash Red-Magic-Setup.run --desk-acceptance [验收参数]
运行与验收中心（本机浏览器）：bash Red-Magic-Setup.run --operations [目录参数]
接入已有网关，本机开发（Linux / macOS）：bash Red-Magic-Setup.run --native-client [向导参数]
接入已有网关，独立工作台（Linux / macOS）：bash Red-Magic-Setup.run --client [向导参数]
管理员创建本机虚拟机网关（Linux / macOS）：bash Red-Magic-Setup.run --local-server [向导参数]
管理员创建服务端（Linux）：sudo bash Red-Magic-Setup.run --server [向导参数]
使用前清理（macOS）：bash Red-Magic-Setup.run --cleanup [清理参数]
手机消息接入（可选）：bash Red-Magic-Setup.run --channels [通道参数]
客户消息记录与告警（可选）：bash Red-Magic-Setup.run --audit [配置参数]
受管桌面工作区（Linux / macOS，可选）：bash Red-Magic-Setup.run --desk [配置参数]
跨机器迁移：bash Red-Magic-Setup.run --migration [迁移参数]
自动异地备份：bash Red-Magic-Setup.run --offsite [备份参数]
管理员消息服务器配置包：bash Red-Magic-Setup.run --message-server-config [导出参数]
上游兼容检查：bash Red-Magic-Setup.run --compatibility [检查参数]
真实生产条件验收：bash Red-Magic-Setup.run --production-acceptance [验收参数]
源码入口：bash bootstrap.sh [--menu|--personal|--workspace|--workspace-host|--project-recovery|--acceptance|--native-client|--client|--local-server|--server|--cleanup|--channels|--audit|--desk|--operations|--desk-acceptance|--migration|--offsite|--message-server-config|--compatibility|--production-acceptance] [向导参数]

无参数进入中文操作菜单；个人使用、手机消息接入、客户端、本机虚拟机网关及清理请使用普通用户，不要 sudo。
--help / -h 显示本说明，不解压、不安装依赖、不改动配置。
选定角色后的其他参数按原样传给 oneclick.py 对应角色。
密钥由向导隐藏输入或从权限受限的配置文件读取，请勿放在命令行。
个人使用会继续安装、本人登录、选择项目；以后直接进入记住的项目。--action install 仅准备入口。
远程工作区连接本人控制的 VPS 或虚拟机，不购买服务器或代办账号；项目在远端运行。
文件恢复写入新文件夹；真实模型任务和重连须在本人的环境验收，未执行项目不会显示为通过。
首次 Mac 使用前会先检查并备份、清理可再生缓存；--pre-use-cleanup auto/skip 可启用或跳过。
--cleanup 可单独检查或执行清理；Linux 仅提示不适用，不清理数据。
--channels 配置可选消息通道；只有明确开始才启动 AI 消息会话；配置时可只读检查并绑定本人。
网关模式的新任务默认每日 03:30（目标机本地时间）定期更新；--updates auto/check/off 可选择策略。
HELP
}

cgk_fail() { printf '%s\n' "安装入口：$*" >&2; exit 1; }

cgk_role=server
if [ "$#" -eq 0 ]; then cgk_role=menu; fi
case "${1:-}" in
  -h|--help) cgk_help; exit 0 ;;
  --menu) cgk_role=menu; shift ;;
  --personal) cgk_role=personal; shift ;;
  --workspace) cgk_role=workspace; shift ;;
  --workspace-host) cgk_role=workspace-host; shift ;;
  --project-recovery) cgk_role=project-recovery; shift ;;
  --acceptance) cgk_role=acceptance; shift ;;
  --client) cgk_role=client; shift ;;
  --native-client) cgk_role=native-client; shift ;;
  --local-server) cgk_role=local-server; shift ;;
  --cleanup) cgk_role=cleanup; shift ;;
  --channels) cgk_role=channels; shift ;;
  --audit) cgk_role=audit; shift ;;
  --desk) cgk_role=desk; shift ;;
  --operations) cgk_role=operations; shift ;;
  --desk-acceptance) cgk_role=desk-acceptance; shift ;;
  --migration) cgk_role=migration; shift ;;
  --offsite) cgk_role=offsite; shift ;;
  --message-server-config) cgk_role=message-server-config; shift ;;
  --compatibility) cgk_role=compatibility; shift ;;
  --production-acceptance) cgk_role=production-acceptance; shift ;;
  --server) shift ;;
esac
case "${1:-}" in
  -h|--help) cgk_help; exit 0 ;;
  --audit) [ "$cgk_role" = cleanup ] || cgk_fail '只能在开头选择一次使用角色。' ;;
  --menu|--personal|--workspace|--workspace-host|--project-recovery|--acceptance|--client|--native-client|--local-server|--server|--cleanup|--channels|--desk|--operations|--desk-acceptance|--migration|--offsite|--message-server-config|--compatibility|--production-acceptance) cgk_fail '只能在开头选择一次使用角色。' ;;
esac
if [ "$cgk_role" = menu ] && [ ! -t 0 ]; then
  cgk_fail '中文菜单需要交互终端。请打开终端运行；自动化请明确选择 --personal、--native-client、--client、--local-server 或 --server。'
fi

cgk_system="$(uname -s)"
case "$cgk_system:$cgk_role" in
  Linux:menu) ;;
  Linux:audit|Darwin:audit) ;;
  Linux:desk|Darwin:desk|Linux:desk-acceptance|Darwin:desk-acceptance) [ "$EUID" -ne 0 ] || cgk_fail '受管桌面开发环境请用专属普通用户运行，不要 sudo。' ;;
  Linux:migration|Darwin:migration|Linux:offsite|Darwin:offsite|Linux:message-server-config|Darwin:message-server-config|Linux:compatibility|Darwin:compatibility|Linux:production-acceptance|Darwin:production-acceptance) [ "$EUID" -ne 0 ] || cgk_fail '备份、迁移与验收请使用原安装的普通系统用户，不要 sudo。' ;;
  Darwin:menu)
    [ "$EUID" -ne 0 ] || cgk_fail 'Mac 菜单请由实际使用者运行，去掉 sudo。'
    ;;
  Darwin:workspace-host)
    cgk_fail '工作区主机需要 Linux；请在自己的 VPS 或虚拟机内准备，再从 Mac 使用 --workspace 连接。'
    ;;
  Linux:server)
    [ "$EUID" -eq 0 ] || cgk_fail '服务端需要 root；请使用 sudo bash Red-Magic-Setup.run。'
    ;;
  Linux:operations|Darwin:operations|Linux:personal|Darwin:personal|Linux:workspace|Darwin:workspace|Linux:workspace-host|Linux:project-recovery|Darwin:project-recovery|Linux:acceptance|Darwin:acceptance|Linux:client|Darwin:client|Linux:native-client|Darwin:native-client|Linux:local-server|Darwin:local-server|Linux:cleanup|Darwin:cleanup|Linux:channels|Darwin:channels)
    [ "$EUID" -ne 0 ] || cgk_fail '个人使用、手机消息接入、客户端、本机虚拟机网关及清理应由实际使用者的普通用户运行，请去掉 sudo。'
    ;;
  *) cgk_fail '服务端支持 Linux；个人使用、客户端及本机虚拟机网关支持 Linux / macOS。' ;;
esac
if [ "$cgk_role" = cleanup ] && [ "$cgk_system" = Linux ]; then
  printf '%s\n' 'Red Magic 使用前清理仅支持 macOS；当前 Linux 不适用，未更改任何数据或安装依赖。'
  exit 0
fi

cgk_dir="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
[ -f "$cgk_dir/oneclick.py" ] && [ ! -L "$cgk_dir/oneclick.py" ] || cgk_fail '安装包缺少 oneclick.py。'
if [ "$cgk_role" = menu ]; then
  [ -f "$cgk_dir/easy.py" ] && [ ! -L "$cgk_dir/easy.py" ] || cgk_fail '安装包缺少中文操作台 easy.py。'
fi
cgk_python=''
cgk_work=''
cgk_cleanup() {
  if [ -n "$cgk_work" ]; then rm -rf -- "$cgk_work"; fi
}
trap cgk_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cgk_find_python() {
  local candidate discovered
  discovered="$(command -v python3 || true)"
  # /usr/bin/python3 on a clean Mac can be an Xcode-install stub. Probe it
  # only when Command Line Tools already exist; no Xcode installation here.
  for candidate in "$discovered" \
      /Library/Frameworks/Python.framework/Versions/3.14/bin/python3 \
      /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do
    [ -n "$candidate" ] && [ -x "$candidate" ] || continue
    if [ "$cgk_system" = Darwin ] && [ "$candidate" = /usr/bin/python3 ]; then
      /usr/bin/xcode-select -p >/dev/null 2>&1 || continue
    fi
    if "$candidate" -I -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
      cgk_python="$candidate"
      return 0
    fi
  done
  return 1
}

cgk_privileged() {
  if [ "$EUID" -eq 0 ]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo -- "$@"
  else
    cgk_fail '缺少依赖且没有 sudo；请让系统管理员安装 Python 3.10+、CA 证书和 gnupg。'
  fi
}

cgk_sha256() {
  local value
  if command -v sha256sum >/dev/null 2>&1; then
    value="$(sha256sum -- "$1")"
  elif command -v shasum >/dev/null 2>&1; then
    value="$(shasum -a 256 -- "$1")"
  else
    cgk_fail '缺少 SHA256 校验工具，无法安全安装依赖。'
  fi
  printf '%s\n' "${value%% *}"
}

cgk_find_python || true
if [ "$cgk_system" = Linux ]; then
  cgk_need_packages=0
  [ -n "$cgk_python" ] || cgk_need_packages=1
  if [ "$cgk_role" = channels ] || [ "$cgk_role" = personal ] || [ "$cgk_role" = workspace-host ] || [ "$cgk_role" = project-recovery ] || [ "$cgk_role" = acceptance ] || [ "$cgk_role" = server ] || [ "$cgk_role" = native-client ] || [ "$cgk_role" = local-server ] || [ "$cgk_role" = menu ]; then
    command -v gpg >/dev/null 2>&1 || cgk_need_packages=1
    [ -s /etc/ssl/certs/ca-certificates.crt ] || cgk_need_packages=1
  fi
  if [ "$cgk_need_packages" -eq 1 ]; then
    [ -r /etc/os-release ] || cgk_fail '无法识别 Linux 发行版，请先安装 Python 3.10+。'
    cgk_distro="$(awk -F= '$1 == "ID" {gsub(/"/, "", $2); print $2; exit}' /etc/os-release)"
    case "$cgk_distro" in
      ubuntu|debian) ;;
      *) cgk_fail '依赖自动安装支持 Ubuntu / Debian；此系统请先安装 Python 3.10+、CA 证书和 gnupg。' ;;
    esac
    command -v apt-get >/dev/null 2>&1 || cgk_fail '未找到 apt-get。'
    printf '%s\n' '正在安装 Python、CA 证书和 gnupg；可能需要系统 sudo 密码。'
    cgk_privileged apt-get update
    cgk_privileged apt-get install -y python3 ca-certificates gnupg
    cgk_find_python || cgk_fail '发行版提供的 Python 低于 3.10；请升级系统或安装受支持的 Python 后重试。'
  fi
elif [ -z "$cgk_python" ]; then
  # Pinned 2026-11-13 from the official release page and signing guidance:
  # https://www.python.org/downloads/release/python-31410/
  # https://www.python.org/downloads/ (macOS installer packages)
  cgk_python_url='https://www.python.org/ftp/python/3.14.10/python-3.14.10-macos11.pkg'
  cgk_python_sha='286c7018aa2730f6747ca433dccdc2b31be45f078a9ea0ffa44d5f06368fd2d7'
  cgk_work="$(mktemp -d /tmp/claude-gateway-python.XXXXXXXX)"
  chmod 700 "$cgk_work"
  cgk_pkg="$cgk_work/python-3.14.10.pkg"
  printf '%s\n' '正在下载 Python.org 官方 Python 3.14.10 安装包；安装时可能需要系统 sudo 密码。'
  /usr/bin/curl --fail --location --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --silent --show-error --retry 2 --connect-timeout 15 --max-time 900 \
    --output "$cgk_pkg" "$cgk_python_url"
  [ "$(cgk_sha256 "$cgk_pkg")" = "$cgk_python_sha" ] || cgk_fail 'Python 安装包 SHA256 不匹配，已停止。'
  cgk_signature="$(LC_ALL=C /usr/sbin/pkgutil --check-signature "$cgk_pkg")" || cgk_fail 'Python 安装包签名校验失败。'
  printf '%s\n' "$cgk_signature" | grep -Eq \
    '^[[:space:]]*1\.[[:space:]]+Developer ID Installer: Python Software Foundation \(BMM5U3QVKW\)[[:space:]]*$' \
    || cgk_fail 'Python 安装包不是固定的 Python Software Foundation 签名身份。'
  /usr/sbin/spctl --assess --type install "$cgk_pkg" >/dev/null 2>&1 || cgk_fail 'macOS 拒绝此 Python 安装包。'
  cgk_privileged /usr/sbin/installer -pkg "$cgk_pkg" -target /
  cgk_find_python || cgk_fail 'Python 安装结束但未发现可用的 Python 3.10+。'
  # Python.org's OpenSSL can lack a configured trust bundle on first launch.
  # Reuse the OS-maintained PEM bundle for this wizard, when it is available.
  if [ -s /etc/ssl/cert.pem ]; then export SSL_CERT_FILE=/etc/ssl/cert.pem; fi
fi

[ -n "$cgk_python" ] || cgk_fail '未找到 Python 3.10+。'
# Keep this shell until the wizard returns so temporary PKG files are removed.
# -E/-s ignore injected Python environment and user site packages, while keeping
# the packaged script directory available for ordinary local-module imports.
if [ "$cgk_role" = menu ]; then
  "$cgk_python" -E -s "$cgk_dir/easy.py" "$@"
else
  "$cgk_python" -E -s "$cgk_dir/oneclick.py" "$cgk_role" "$@"
fi
