#!/usr/bin/env bash
# Red Magic — entry point. No credentials are accepted on this command line.
set -euo pipefail
task_dir="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [ "$#" -eq 0 ]; then
  exec bash "${task_dir}/bootstrap.sh" --menu
fi
case "$1" in
  menu|--menu)
    shift
    exec bash "${task_dir}/bootstrap.sh" --menu "$@"
    ;;
  personal|--personal)
    shift
    exec bash "${task_dir}/bootstrap.sh" --personal "$@"
    ;;
  workspace|--workspace)
    shift
    exec bash "${task_dir}/bootstrap.sh" --workspace "$@"
    ;;
  workspace-host|--workspace-host)
    shift
    exec bash "${task_dir}/bootstrap.sh" --workspace-host "$@"
    ;;
  project-recovery|--project-recovery)
    shift
    exec bash "${task_dir}/bootstrap.sh" --project-recovery "$@"
    ;;
  acceptance|--acceptance)
    shift
    exec bash "${task_dir}/bootstrap.sh" --acceptance "$@"
    ;;
  oneclick|--server)
    shift
    exec bash "${task_dir}/bootstrap.sh" --server "$@"
    ;;
  client|--client)
    shift
    exec bash "${task_dir}/bootstrap.sh" --client "$@"
    ;;
  native-client|--native-client)
    shift
    exec bash "${task_dir}/bootstrap.sh" --native-client "$@"
    ;;
  local-server|--local-server)
    shift
    exec bash "${task_dir}/bootstrap.sh" --local-server "$@"
    ;;
  cleanup|--cleanup)
    shift
    exec bash "${task_dir}/bootstrap.sh" --cleanup "$@"
    ;;
  channels|--channels)
    shift
    exec bash "${task_dir}/bootstrap.sh" --channels "$@"
    ;;
  audit|--audit)
    shift
    exec bash "${task_dir}/bootstrap.sh" --audit "$@"
    ;;
  desk|--desk)
    shift
    exec bash "${task_dir}/bootstrap.sh" --desk "$@"
    ;;
  operations|--operations|desk-acceptance|--desk-acceptance|migration|--migration|offsite|--offsite|message-server-config|--message-server-config|compatibility|--compatibility|production-acceptance|--production-acceptance)
    task_role="${1#--}"
    shift
    exec bash "${task_dir}/bootstrap.sh" "--${task_role}" "$@"
    ;;
  updates)
    shift
    exec python3 -E -s "${task_dir}/updates.py" "$@"
    ;;
  --help|-h)
    cat <<'HELP'
Red Magic 4.26.4 — 统一安装入口
  bash install.sh                            中文操作菜单
  bash install.sh menu                        打开中文操作菜单
  bash install.sh personal [参数]             自己登录使用官方客户端，推荐个人用户
  bash install.sh workspace [参数]            打开自己的远程工作区
  bash install.sh workspace-host [参数]       在自己的开发机准备远程工作区
  bash install.sh project-recovery [参数]     项目加密备份与恢复
  bash install.sh acceptance [参数]           首次单人验收和待办
  bash install.sh native-client [参数]        接入已有网关，在本机开发
  bash install.sh client [参数]               接入已有网关，使用独立工作台
  bash install.sh local-server [参数]         管理员在本机虚拟机中部署或继续网关
  sudo bash install.sh oneclick [参数]        管理员创建 Linux 服务端
  bash install.sh cleanup [参数]              使用前清理（macOS 普通用户；Linux 提示不适用）
  bash install.sh channels [参数]             手机消息接入（普通用户，可选）
  bash install.sh audit [参数]                客户消息记录、异常告警与加密备份
  bash install.sh desk [参数]                 受管桌面工作区（Linux / macOS 专属普通用户）
  bash install.sh operations [参数]           管理员运行与验收 GUI
  bash install.sh desk-acceptance [参数]      受管工作区五步验收
  bash install.sh migration [参数]            跨机器加密迁移
  bash install.sh offsite [参数]              管理员自动异地备份
  bash install.sh message-server-config [参数] 管理员消息服务器配置包
  bash install.sh compatibility [参数]        上游兼容检查
  bash install.sh production-acceptance [参数] 真实生产条件验收
  bash install.sh updates --state-dir DIR ... 仓库同步、版本检查和定期任务管理
  sudo bash install.sh wizard                 原个人部署向导
  python3 gateway.py --help                   原管理命令完整帮助
  python3 oneclick.py --help                  一键向导完整帮助
首次 Mac 使用前会先检查并备份、清理可再生缓存；--pre-use-cleanup auto/skip 可启用或跳过。
HELP
    exit 0
    ;;
esac
if ! command -v python3 >/dev/null 2>&1; then
  if [ "${EUID}" -ne 0 ] || ! command -v apt-get >/dev/null 2>&1; then
    echo '请先安装 Python 3.10+，然后重新运行。' >&2
    exit 1
  fi
  apt-get update
  apt-get install -y python3
fi
exec python3 -E -s "${task_dir}/gateway.py" "$@"
