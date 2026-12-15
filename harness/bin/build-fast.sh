#!/usr/bin/env bash
# build-fast.sh — 本地快速构建/测试包装脚本（透传给 cargo）
#
# 用途：
#   全量 release 构建中，libsqlite3-sys 的 bundled SQLite C 编译耗时长且位于关键路径。
#   若本机已安装 pkg-config 与系统 sqlite3 开发库，本脚本导出
#   LIBSQLITE3_SYS_USE_PKG_CONFIG=1，让 libsqlite3-sys 链接系统 SQLite、跳过 C 编译
#   （其 build.rs 支持该环境变量：即使 bundled feature 开启也优先走 pkg-config）。
#   检测不到系统 sqlite3 时不设置该变量，回落 bundled 编译，保持可移植。
#
# 用法示例（可在仓库任意目录调用；脚本会先切到仓库根，参数原样传给 cargo）：
#   harness/bin/build-fast.sh build --profile fast        # 本地快速验证（无 LTO，产物在 target/fast/）
#   harness/bin/build-fast.sh build --release             # release 构建（thin LTO）
#   harness/bin/build-fast.sh test --workspace            # 运行全部测试
#   harness/bin/build-fast.sh build --profile dist        # 发布/最终产物（fat LTO）
#
# 说明：
#   - 只做环境检测 + exec cargo "$@"，不改变 cargo 的参数与退出码语义。
#   - Cargo 中 --release 与 --profile 互斥；[profile.fast] 已继承 release，用 --profile fast 即可，不要叠加 --release。
#   - [profile.fast] 仅用于本地验证；发布/最终产物请用 --release 或 --profile dist。
set -euo pipefail

# 定位仓库根：脚本位于 <repo>/harness/bin/build-fast.sh，向上两级即仓库根。
cd "$(dirname "$0")/../.."

# 检测到 pkg-config 且系统存在 sqlite3 开发库时才走系统链接；否则保持 bundled。
if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists sqlite3; then
  export LIBSQLITE3_SYS_USE_PKG_CONFIG=1
fi

exec cargo "$@"
