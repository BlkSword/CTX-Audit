// Copyright 2026 CTX-Audit
// SPDX-License-Identifier: Apache-2.0

mod commands;
mod config;
mod database;
mod output;
mod report;
mod terminal;

use clap::{CommandFactory, Parser, Subcommand};
use miette::{IntoDiagnostic, Result};

/// CTX-Audit - 安全分析守护进程工具包
///
/// 基于确定性分析引擎的代码安全分析工具
#[derive(Parser, Debug)]
#[command(name = "ctx-audit")]
#[command(author = "CTX-Audit Contributors")]
#[command(version = VERSION)]
#[command(
    about = "CTX-Audit：确定性安全事实层与 PR 漂移闸门（人工审计取证辅助）",
    long_about = "CTX-Audit — 面向人工审计与 Agent 的确定性安全事实层：端点/鉴权覆盖、候选链与证伪、模板/扫描证据面、统一分诊板、PR 漂移闸门与人工复核记录。\n\n引擎只输出可复核的事实、证据与门禁（heuristic / structural / confirmed 严格分层）；最终判定由人或经授权的 Agent 作出。子命令各有 --help。标注为 MCP 的工具（含 Agent 专属原语与会话状态工具）不在此 CLI 面，只通过 MCP 服务器提供。"
)]
#[command(propagate_version = true)]
struct Cli {
    /// 启用详细输出
    #[arg(short, long)]
    verbose: bool,

    /// 启用调试输出
    #[arg(short, long)]
    debug: bool,

    /// 设置日志级别 (trace, debug, info, warn, error)
    #[arg(long, default_value = "info")]
    log_level: String,

    /// 输出格式 (text, json, markdown, sarif)
    #[arg(short, long, default_value = "text")]
    output: String,

    /// 配置文件路径
    #[arg(short, long)]
    config: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

const XFILE_ENV_HELP: &str = "\
跨文件（--deep / --cross-file）上限可用环境变量按 run 覆盖（默认值即历史行为）：
  CTX_AUDIT_XFILE_MAX_FLOWS                  跨文件流总数上限（默认 5000）
  CTX_AUDIT_XFILE_MAX_FLOWS_PER_SOURCE       单 source 保留流数（默认 3）
  CTX_AUDIT_XFILE_MAX_STRUCTURAL_PER_SOURCE  单 source 结构可达链上限（默认 1；0=只留数据流证据链，并跳过结构链搜索）
  CTX_AUDIT_XFILE_MIN_CONFIDENCE             保留流的最低置信度（默认 0.35）
  CTX_AUDIT_XFILE_MAX_SINKS_PER_SOURCE       每 source 的候选 sink 池（默认 8，按跳数取最近）
  CTX_AUDIT_XFILE_MAX_HOPS                   调用图 BFS 深度上限（默认 5）

MAX_FLOWS 是主要的“覆盖 vs 成本”旋钮：结构链按 source 均摊，≈ 覆盖的 source 数
（实测 18k 文件 JS 仓 --deep：500→753 findings/5.3s，1000→1249/6.1s，2000→1693/7.1s，
默认 5000→1755/7.3s；可达 source 约 1560 个，超过后不再增长）。
注：这些旋钮主要影响候选量与结构链覆盖，对总耗时影响通常在 10-30%（跨文件搜索约占 deep 的 1/4）。";

/// `ctx-audit probe` 子命令。
#[derive(Subcommand, Debug)]
enum ProbeCommand {
    /// 两点之间是否存在调用路径
    Reach {
        /// 项目根目录
        #[arg(value_name = "ROOT")]
        root: String,
        /// 源文件（相对 ROOT）
        #[arg(long)]
        from_file: String,
        /// 源行号
        #[arg(long, default_value_t = 1)]
        from_line: u32,
        /// 目标文件（相对 ROOT）
        #[arg(long)]
        to_file: String,
        /// 目标行号
        #[arg(long, default_value_t = 1)]
        to_line: u32,
        /// 输出格式 (json|md)
        #[arg(short = 'o', long, default_value = "json")]
        output: String,
    },
    /// 沿可达路径切出每步代码窗口
    Slice {
        /// 项目根目录
        #[arg(value_name = "ROOT")]
        root: String,
        #[arg(long)]
        from_file: String,
        #[arg(long, default_value_t = 1)]
        from_line: u32,
        #[arg(long)]
        to_file: String,
        #[arg(long, default_value_t = 1)]
        to_line: u32,
        /// 每步窗口行数
        #[arg(long, default_value_t = 20)]
        radius: u32,
        /// 输出格式 (json|md)
        #[arg(short = 'o', long, default_value = "json")]
        output: String,
    },
}

/// `ctx-audit payload` 子命令（载荷存活判定）。
#[derive(Subcommand, Debug)]
enum PayloadCommand {
    /// 判定入口到汇的载荷存活档位
    Viability {
        /// 项目根目录
        #[arg(value_name = "ROOT")]
        root: String,
        /// 入口文件（相对 ROOT）
        #[arg(long)]
        entry_file: String,
        /// 入口行号
        #[arg(long, default_value_t = 1)]
        entry_line: u32,
        /// 汇文件（相对 ROOT）
        #[arg(long)]
        sink_file: String,
        /// 汇行号
        #[arg(long, default_value_t = 1)]
        sink_line: u32,
        /// 载荷 archetype（sql/path/command/deser/xxe/redirect/header/...）
        #[arg(long, default_value = "command")]
        archetype: String,
        /// 输出格式 (json|md)
        #[arg(short = 'o', long, default_value = "json")]
        output: String,
    },
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// 快速规则扫描（批处理）
    ///
    /// 使用预定义规则快速扫描代码
    #[command(after_help = XFILE_ENV_HELP)]
    Scan {
        /// 项目路径
        #[arg(value_name = "PATH")]
        path: String,

        /// 规则目录路径
        #[arg(short, long)]
        rules: Option<String>,

        /// 严重程度过滤 (critical, high, medium, low, info)
        #[arg(short, long)]
        severity: Option<String>,

        /// 最低严重程度阈值（覆盖配置文件，默认使用配置文件中的 scan.min_severity）
        #[arg(long)]
        min_severity: Option<String>,

        /// 最低置信度阈值（0.0-1.0，过滤低置信度发现。CrossFileTaintAnalyzer 的 name/body based 发现默认被降权）
        #[arg(long)]
        min_confidence: Option<f32>,
        /// 是否保留跨文件“结构可达链”的原始严重度（默认降为 info 并被默认阈值过滤）
        #[arg(long)]
        include_structural: bool,

        /// 跨文件精度优先：关闭“结构可达链”(=0)、最低置信度提至 0.5（切片/取证面）
        #[arg(long, conflicts_with = "recall_first")]
        precision_first: bool,

        /// 跨文件召回优先：结构链每 source 放宽至 3 条、最低置信度回到 0.35（候选面）
        #[arg(long)]
        recall_first: bool,

        /// 文件模式过滤（如 *.rs）
        #[arg(short, long)]
        pattern: Option<String>,

        /// 输出文件路径
        #[arg(short, long)]
        output: Option<String>,

        /// 并行扫描线程数
        #[arg(short, long, default_value = "4")]
        threads: usize,

        /// 排除的目录（逗号分隔，如 test,node_modules,dist）
        #[arg(short, long, default_value = "")]
        exclude: String,

        /// 启用深度扫描（等同于 --taint --cross-file）
        #[arg(long)]
        deep: bool,

        /// 启用 AST 污点分析（单文件 source→sink 追踪）
        #[arg(long)]
        taint: bool,

        /// 启用跨文件污点追踪（隐含 --taint）
        #[arg(long)]
        cross_file: bool,

        /// 通过守护进程执行
        #[arg(long)]
        daemon: bool,

        /// 启用 SCA 依赖漏洞扫描
        #[arg(long)]
        sca: bool,

        /// 保存调用图到指定路径（用于 LLM 查询）
        #[arg(long)]
        graph_output: Option<String>,

        /// 查询模式：构建调用图但不运行规则扫描（与 MCP 工具配合使用）
        #[arg(long)]
        query_mode: bool,

        /// 输出中附加**候选派发**证据（默认关闭）。
        ///
        /// 对"解析不出目标"的间接调用点（函数指针/成员指针/表派发）给出按签名匹配的
        /// 候选目标集合（启发式，非解析结果）。只在 `-o json` 时生效：把 findings 数组
        /// 包进 `{"dispatch_candidates": …, "findings": […]}`；不加该 flag 时输出与历史
        /// 逐字节一致。
        #[arg(long)]
        dispatch_candidates: bool,
    },

    /// 单文件分析：按行窗口查看源码 / AST / 符号信息
    Analyze {
        /// 文件路径
        #[arg(value_name = "FILE")]
        file: String,

        /// 起始行号
        #[arg(short, long, default_value = "1")]
        start_line: usize,

        /// 结束行号
        #[arg(short, long)]
        end_line: Option<usize>,

        /// 显示 AST 信息
        #[arg(long)]
        ast: bool,

        /// 显示符号信息
        #[arg(long)]
        symbols: bool,

        /// 通过守护进程执行
        #[arg(long)]
        daemon: bool,
    },

    /// 管理漏洞发现
    ///
    /// 查看、更新或删除漏洞记录
    Findings {
        #[command(subcommand)]
        action: FindingsAction,
    },

    /// 配置管理
    ///
    /// 管理应用配置
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },

    /// 生成 Shell 补全提示
    ///
    /// 打印如何为 bash / zsh / fish / powershell 配置补全的提示（当前版本尚未生成补全脚本；不读取项目）
    #[command(after_help = "示例：ctx-audit completion bash；支持 bash | zsh | fish | powershell（pwsh 为同义）。")]
    Completion {
        /// Shell 类型
        #[arg(value_name = "SHELL")]
        shell: String,
    },

    /// 守护进程管理
    ///
    /// 启动、查询或停止安全分析守护进程
    Daemon {
        #[command(subcommand)]
        action: DaemonAction,
    },

    /// 守护模式：监听文件变更并增量扫描
    ///
    /// 持续监听项目文件变更，自动增量扫描并更新 SARIF 报告
    Watch {
        /// 项目路径
        #[arg(value_name = "PATH")]
        path: String,

        /// 严重程度过滤 (critical, high, medium, low)
        #[arg(short, long)]
        severity: Option<String>,

        /// 输出格式
        #[arg(short, long, default_value = "sarif")]
        output: String,

        /// SARIF 输出路径
        #[arg(long, default_value = ".ctx-audit.sarif")]
        output_path: String,

        /// 忽略的目录（逗号分隔）
        #[arg(
            long,
            default_value = "node_modules,.git,target,build,dist,__pycache__,vendor"
        )]
        ignore: String,

        /// 通过守护进程执行
        #[arg(long)]
        daemon: bool,
    },

    /// MCP Server 模式（AI agent 集成）
    ///
    /// 启动 MCP 协议服务器，通过 stdio 暴露安全分析能力给 AI agent（如 Claude Code）
    Mcp {
        /// 注册遗留细粒度工具面（默认只暴露高阶能力与基础工具）
        #[arg(long)]
        legacy_tools: bool,

        /// 只读模式：不注册写操作工具（report_finding / finish_analysis）
        #[arg(long)]
        read_only: bool,},

    /// 鉴权基线卡（链/规则/过滤器/注解消费者/被关闭的钩子）
    ///
    /// 把"这个项目的'受保护'是什么意思"压成一屏可复核的事实，
    /// 替代审计员重新读一遍安全配置的固定成本。
    Baseline {
        /// 项目路径
        #[arg(value_name = "PATH")]
        path: String,

        /// 输出格式 (text, json)
        #[arg(short = 'o', long = "output", default_value = "text")]
        output: String,
    },

    /// 法医台：候选链 / 链档 / 步骤证伪
    #[command(after_help = "链 ID 来自 --list；--id 输出人读链档（-o md 或 json）。--id <ID> --assert-step <N> [--expect line_present|line_absent] 做机械步骤证伪（可进 CI）。")]
    Chain {
        /// 项目路径
        #[arg(value_name = "PATH")]
        path: String,

        /// 列出候选链（入口→危险汇）
        #[arg(long)]
        list: bool,

        /// 链 ID（输出该链档，或与 --assert-step 合用做步骤证伪）
        #[arg(long)]
        id: Option<String>,

        /// 机械证伪第 N 步（1-based）：检查该链第 N 步的符号是否仍出现在对应源码行；需与 --id 合用；输出 chain-step-assert/v1 JSON，退出码 0=期望成立 / 1=不成立或步骤越界 / 2=参数错误
        #[arg(long = "assert-step", value_name = "STEP", requires = "id")]
        assert_step: Option<usize>,

        /// --assert-step 的期望结果：line_present（默认，该步符号仍在源码行中）或 line_absent
        #[arg(long = "expect", value_name = "line_present|line_absent", default_value = "line_present")]
        expect: String,

        /// 只保留某类危险汇（exec|eval|deserialize|reflect|file_write|sql|template|ssrf|module_access）
        #[arg(long)]
        sink: Option<String>,

        /// 只保留某类入口（如 decodeReply / 文件名子串）
        #[arg(long)]
        entry: Option<String>,

        /// 从"漏洞版 → 修复版"的 diff 自动派生词表（需配合 --before/--after）
        #[arg(long)]
        learn: bool,

        /// 漏洞版目录（--learn 用）
        #[arg(long)]
        before: Option<String>,

        /// 修复版目录（--learn 用）
        #[arg(long)]
        after: Option<String>,

        /// 外部词表 JSON（默认读 <PATH>/.ctx-audit/chain-vocab.json 或 CTX_AUDIT_CHAIN_VOCAB）
        #[arg(long)]
        vocab: Option<String>,

        /// 词表落盘路径（--learn 用；默认打印到 stdout）
        #[arg(long)]
        out: Option<String>,

        /// 只用派生词表，不使用内置汇模式（验证泛化性）
        #[arg(long)]
        no_builtin_vocab: bool,

        /// 与修复版目录对比，输出修复新增的闸门（guard delta）
        #[arg(long)]
        compare: Option<String>,

        /// 条数上限（0=全部）
        #[arg(long, default_value_t = 20)]
        limit: usize,

        /// 证据分层下限：只输出该档及以上（heuristic|structural|confirmed）
        #[arg(long)]
        min_tier: Option<String>,

        /// 输出格式 (json, md)
        #[arg(short = 'o', long = "output", default_value = "json")]
        output: String,
    },

    /// 人工/动态复核辅助（只读）：按链 ID 生成可填写的 chain-confirmation/v1 模板，或查看记录文件状态
    ChainReview {
        /// 项目路径
        #[arg(value_name = "PATH")]
        path: String,
        /// 链 ID（来自 chain --list）；生成复核模板时必填
        #[arg(long)]
        id: Option<String>,
        /// 只查看 .ctx-audit/chain-confirmations.json 的文件级状态
        #[arg(long)]
        status: bool,
        /// 输出格式 (json, md)
        #[arg(short = 'o', long = "output", default_value = "json")]
        output: String,
    },

    /// 受限动态验证（Python fixture；需设置 CTX_AUDIT_VERIFY_DIR）
    Verify {
        /// 项目根目录
        #[arg(value_name = "ROOT")]
        root: String,
        /// fixture 文件（相对 ROOT）
        #[arg(long)]
        file: String,
        /// 入口函数名
        #[arg(long)]
        function: String,
        /// 标记载荷
        #[arg(long)]
        payload: String,
        /// 载荷类型（如 sql / ssrf / command / xss / path / deser / template / jndi / xxe / redirect / header）
        #[arg(long, default_value = "sql")]
        archetype: String,
        /// 输出格式 (json|md)
        #[arg(short = 'o', long, default_value = "json")]
        output: String,
    },

    /// 载荷存活判定（ant 档位）：入口 → 汇的载荷是否被现有守卫杀死
    #[command(
        after_help = "输出 payload-ant/v1：reachable / viability / tier / steps / guards / falsify。"
    )]
    Payload {
        #[command(subcommand)]
        cmd: PayloadCommand,
    },

    /// 探针原语（路线 B）：按需可达性查询与路径切片
    #[command(after_help = "点用 file:line 表示；-o json 输出原样 envelope。")]
    Probe {
        #[command(subcommand)]
        cmd: ProbeCommand,
    },

    /// PR 安全漂移闸门：对比 base/head 两棵源码树，输出阻断判决
    #[command(after_help = "base/head 为源码目录；--format md 输出 PR 评论；有 block 时退出码 2。")]
    Gate {
        /// 基线源码目录（PR base / 合并目标）
        #[arg(long, value_name = "DIR")]
        base: String,

        /// 变更后源码目录（PR head / 当前分支）
        #[arg(long, value_name = "DIR")]
        head: String,

        /// 输出格式 (json, md)
        #[arg(short = 'o', long = "output", default_value = "json")]
        output: String,

        /// 关闭"有 block 时退出码 2"（CI 中默认开启）
        #[arg(long)]
        no_fail_on_block: bool,

        /// git 仓库模式：--base/--head 视为 git ref（自动 worktree 导出到临时目录）
        #[arg(long, value_name = "REPO")]
        git: Option<String>,

        /// 严格汇模式：受保护接口新增危险汇也阻断（默认只拦未鉴权入口）
        #[arg(long)]
        strict_sinks: bool,

        /// 严格注解模式：方法级权限注解从 covered→absent 也阻断（默认仅 warn 提示）
        #[arg(long)]
        strict_annotations: bool,

        /// 严格 UI 模式：模板/前端证据面（XSS 强汇 / URL 绑定）新增或升级为结构性也阻断（默认仅 warn 提示）
        #[arg(long)]
        strict_ui: bool,

        /// 独立复核口径（opt-in）：人工审阅确认 / 白名单本地 fixture 动态验证的链输出独立 verdict（默认 warn，不改 tier）
        #[arg(long = "reviewed-profile")]
        reviewed_profile: bool,

        /// 与 --reviewed-profile 合用：把复核确认链的 verdict 升级为 block（默认 false=warn）
        #[arg(long = "reviewed-block")]
        reviewed_block: bool,

        /// 豁免规则 JSON（也可放 <head>/.ctx-audit/gate-allow.json 自动加载）
        #[arg(long, value_name = "FILE")]
        allow: Option<String>,

        /// 快照缓存目录（CI 中配合 cache action 复用 base/head 快照）
        #[arg(long, value_name = "DIR")]
        cache_dir: Option<String>,

        /// 轻量快照模式：只做路由/守卫/汇，不做反向可达 BFS（大仓库用）
        #[arg(long)]
        light: bool,

        /// 从本次报告生成 gate-allow.json 草稿（仅新增未鉴权入口，危险类不自动豁免）
        #[arg(long, value_name = "FILE")]
        suggest_waivers: Option<String>,
    },

    /// 汇总多份 gate JSON 报告（CI artifact）：block 率、类型分布、Top 路由、耗时
    Report {
        /// 包含 gate JSON 的目录
        #[arg(long, value_name = "DIR")]
        from: String,
        /// 输出格式 (md, json)
        #[arg(short = 'o', long, default_value = "md")]
        output: String,
    },

    /// 审计驾驶舱：覆盖率摘要 + 排序待审清单 + 证据包（人用加速器）
    Audit {
        /// 项目路径
        #[arg(value_name = "PATH")]
        path: String,

        /// 输出目录
        #[arg(short = 'O', long = "out", default_value = "report")]
        out: String,

        /// 待审/证据条数上限（0 = 全部）
        #[arg(long, default_value_t = 100)]
        limit: usize,

        /// 输出格式 (text, json)
        #[arg(short = 'o', long = "output", default_value = "text")]
        output: String,
    },

    /// 自动驾驶：按预算自主循环（工作流 → 排序 → 动态验证 → PoC → 结论）
    #[command(
        after_help = "预算限制深挖链数；决策规则固定，不含随机与 LLM 推断。动态验证需 CTX_AUDIT_VERIFY_DIR。"
    )]
    Autopilot {
        /// 项目路径
        #[arg(value_name = "PATH")]
        path: String,

        /// 深挖预算（最多处理多少条链）
        #[arg(long, default_value_t = 3)]
        budget: usize,

        /// 是否尝试动态验证（需 CTX_AUDIT_VERIFY_DIR）
        #[arg(long)]
        verify: bool,

        /// 是否打包 PoC 工件
        #[arg(long, default_value_t = true)]
        poc: bool,

        /// 待审条数上限
        #[arg(long, default_value_t = 20)]
        triage_limit: usize,

        /// 候选链条数上限
        #[arg(long, default_value_t = 20)]
        chain_limit: usize,

        /// 输出格式 (json|md)
        #[arg(short = 'o', long, default_value = "json")]
        output: String,
    },

    /// PoC 工件打包：Mermaid 拓扑 + 请求骨架 + Guard Gap + 修复建议
    #[command(
        after_help = "只打包证据，不执行请求；--chain-id 或 entry/sink 坐标二选一。"
    )]
    Poc {
        /// 项目路径
        #[arg(value_name = "PATH")]
        path: String,

        /// 链 ID（来自 chain --list）
        #[arg(long)]
        chain_id: Option<String>,

        /// 入口文件（与 --entry-line 一起用）
        #[arg(long)]
        entry_file: Option<String>,

        /// 入口行号
        #[arg(long)]
        entry_line: Option<u32>,

        /// 汇文件（与 --sink-line 一起用）
        #[arg(long)]
        sink_file: Option<String>,

        /// 汇行号
        #[arg(long)]
        sink_line: Option<u32>,

        /// 输出格式 (json|md)
        #[arg(short = 'o', long, default_value = "json")]
        output: String,
    },

    /// 一键审计工作流：覆盖率 → 待审 → 候选链 → 链档 → 载荷判定（带证据 id）
    #[command(
        after_help = "阶段固定五步；--stop-after 可只跑到某阶段；证据 id 形如 EV-payload-1。"
    )]
    Workflow {
        /// 项目路径
        #[arg(value_name = "PATH")]
        path: String,

        /// 待审条数上限（0 = 全部，内部上限 200）
        #[arg(long, default_value_t = 20)]
        triage_limit: usize,

        /// 候选链条数上限
        #[arg(long, default_value_t = 20)]
        chain_limit: usize,

        /// 做链档与载荷判定的链数上限
        #[arg(long, default_value_t = 3)]
        deep_limit: usize,

        /// 只跑到该阶段（coverage|triage|chains|dossier|payload）
        #[arg(long)]
        stop_after: Option<String>,

        /// 输出格式 (json|md)
        #[arg(short = 'o', long, default_value = "json")]
        output: String,
    },

    /// 单条路由判定（verbatim 证据 + 可机械证伪的 --assert 退出码）
    #[command(after_help = "退出码：--assert 不匹配时返回 1，可用于 CI/脚本化复核。")]
    ExplainRoute {
        /// 项目路径
        #[arg(value_name = "PATH")]
        path: String,

        /// 路由（含类级前缀，如 /data/export）
        #[arg(value_name = "ROUTE")]
        route: Option<String>,

        /// 相对文件路径（与 ROUTE 二选一或并用）
        #[arg(long)]
        file: Option<String>,

        /// handler 方法名（需配合 --file）
        #[arg(long)]
        handler: Option<String>,

        /// HTTP 方法过滤（可选；区分同路径的 GET/POST 等）
        #[arg(long)]
        method: Option<String>,

        /// 断言：covered | uncovered | permitted | any（不匹配则退出码 1）
        #[arg(long, value_name = "EXPECT")]
        assert: Option<String>,

        /// 输出格式 (text, json)
        #[arg(short = 'o', long = "output", default_value = "text")]
        output: String,
    },

    /// 端点与覆盖判定的基线 diff（CI 门禁）
    ///
    /// 重复审计里真正昂贵的不是"再看一遍"，而是"判断哪些是新变的"。
    #[command(after_help = "退出码：--fail-on-new-uncovered 且存在新增未覆盖端点时返回 1。")]
    DiffRoutes {
        /// 项目路径
        #[arg(value_name = "PATH")]
        path: String,

        /// 基线文件（默认 <PATH>/.ctx-audit/routes-baseline.json）
        #[arg(long, value_name = "FILE")]
        since: Option<String>,

        /// 把当前端点表写成基线
        #[arg(long)]
        write_baseline: bool,

        /// 新增且未覆盖的端点存在时返回退出码 1
        #[arg(long)]
        fail_on_new_uncovered: bool,

        /// 输出格式 (text, json)
        #[arg(short = 'o', long = "output", default_value = "text")]
        output: String,
    },

    /// 两棵源码树的候选链信号差异（漏洞版独有 / 修复版新增 / 两边都有）
    DriftSignals {
        /// 基准树（漏洞版）
        #[arg(value_name = "BASE")]
        base: String,

        /// 对比树（修复版）
        #[arg(value_name = "HEAD")]
        head: String,

        /// 每条样本上限（0=默认 20）
        #[arg(long, default_value_t = 20)]
        limit: usize,

        /// 输出格式 (json, md)
        #[arg(short = 'o', long = "output", default_value = "json")]
        output: String,
    },

    /// 越权/IDOR 证据面（路径参数 × 按 id 查询 × 缺归属校验）
    Authz {
        /// 项目路径
        #[arg(value_name = "PATH")]
        path: String,

        /// 条数上限（0=全部）
        #[arg(long, default_value_t = 200)]
        limit: usize,

        /// 输出格式 (json, md)
        #[arg(short = 'o', long = "output", default_value = "json")]
        output: String,
    },

    /// 模板/前端 sink 证据面（.vue / .html / .tsx 等）
    ///
    /// 引擎的 AST/污点管线不解析模板；这里按规则定位 sink，并按「是否变量绑定 + 是否有净化器」分层。
    Ui {
        /// 项目路径
        #[arg(value_name = "PATH")]
        path: String,

        /// 条数上限（0=全部）
        #[arg(long, default_value_t = 200)]
        limit: usize,

        /// 输出格式 (json, md)
        #[arg(short = 'o', long = "output", default_value = "json")]
        output: String,
    },

    /// 统一分诊板：覆盖/缺权限注解事实 + 链/ui/可选 scan 线索，按优先级排序（不判决）
    Triage {
        /// 项目路径
        #[arg(value_name = "PATH")]
        path: String,

        /// 条数上限（0=全部；无 --scan 内部上限 400，带 --scan 内部上限 800）
        #[arg(long, default_value_t = 100)]
        limit: usize,

        /// 可选：同时跑规则/污点扫描（rules|taint|deep），结果并入 leads（默认不跑）
        #[arg(long)]
        scan: Option<String>,

        /// 可选：给已知真值 findings JSON（audit-truth/v1），输出 triage 的 recall/precision 评估（`evaluate_triage_truth`）
        #[arg(long = "truth-file")]
        truth_file: Option<String>,

        /// 独立复核口径（opt-in）：人工审阅确认 / 白名单本地 fixture 动态验证的链按 P1 排序（不改 tier/score/confirmed_by_engine）
        #[arg(long = "reviewed-profile")]
        reviewed_profile: bool,

        /// 输出格式 (json, md)
        #[arg(short = 'o', long = "output", default_value = "json")]
        output: String,
    },

    /// 规则管理
    ///
    /// 列出、验证自定义检测规则
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },
}

/// 漏洞管理子命令
#[derive(Subcommand, Debug)]
enum FindingsAction {
    /// 列出所有漏洞
    List {
        /// 严重程度过滤（短参数 -s 已让给 status；severity 仅 --severity）
        #[arg(long)]
        severity: Option<String>,

        /// 状态过滤 (open, fixed, ignored)
        #[arg(short, long)]
        status: Option<String>,

        /// 文件路径过滤
        #[arg(short, long)]
        file: Option<String>,

        /// JSON 格式输出
        #[arg(long)]
        json: bool,
    },

    /// 查看单个漏洞详情
    View {
        /// 漏洞 ID
        #[arg(value_name = "ID")]
        id: String,
    },

    /// 更新漏洞状态
    Update {
        /// 漏洞 ID
        #[arg(value_name = "ID")]
        id: String,

        /// 新状态 (open, fixed, ignored)
        #[arg(short, long)]
        status: String,

        /// 添加备注
        #[arg(short, long)]
        note: Option<String>,
    },

    /// 删除漏洞
    Delete {
        /// 漏洞 ID
        #[arg(value_name = "ID")]
        id: String,

        /// 确认删除（跳过确认提示）
        #[arg(long)]
        confirm: bool,
    },

    /// 导出漏洞报告
    Export {
        /// 输出文件路径
        #[arg(value_name = "FILE")]
        output: String,

        /// 导出格式 (json, markdown, sarif)
        #[arg(short, long, default_value = "json")]
        format: String,
    },
}

/// 配置管理子命令
#[derive(Subcommand, Debug)]
enum ConfigAction {
    /// 显示当前配置
    Show {
        /// 配置键（可选，显示所有配置）
        #[arg(value_name = "KEY")]
        key: Option<String>,

        /// 显示敏感信息
        #[arg(long)]
        reveal: bool,
    },

    /// 设置配置值
    Set {
        /// 配置键
        #[arg(value_name = "KEY")]
        key: String,

        /// 配置值
        #[arg(value_name = "VALUE")]
        value: String,
    },

    /// 删除配置值
    Remove {
        /// 配置键
        #[arg(value_name = "KEY")]
        key: String,
    },

    /// 列出所有配置键
    List {
        /// 显示详细信息
        #[arg(long)]
        verbose: bool,
    },

    /// 验证配置
    Validate,

    /// 重置为默认配置
    Reset {
        /// 确认重置
        #[arg(long)]
        confirm: bool,
    },
}

/// 守护进程管理子命令
#[derive(Subcommand, Debug)]
enum DaemonAction {
    /// 启动守护进程
    Start {
        /// 预加载的项目路径
        #[arg(short, long)]
        project: Option<String>,
    },

    /// 查询守护进程状态
    Status,

    /// 查询增量索引状态（冷启动 / 缓存命中 / 待重编译清单）
    Incremental {
        /// 项目路径（省略时取守护进程已加载的第一个项目）
        #[arg(short, long)]
        project: Option<String>,
    },

    /// 停止守护进程
    Stop,
}

/// 规则管理子命令
#[derive(Subcommand, Debug)]
enum RulesAction {
    /// 列出所有规则
    List {
        /// 自定义规则目录
        #[arg(short, long)]
        rules: Option<String>,
    },

    /// 验证规则文件
    Validate {
        /// 规则目录
        #[arg(short, long)]
        rules: Option<String>,
    },
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// 主线程栈大小。
///
/// Windows 给主线程 1 MB，Linux/macOS 是 8 MB。debug 构建不做栈帧复用，
/// `main` 的 async 状态机（39 个命令分支的 await 点）+ clap 构建命令树
/// 在 1 MB 栈上会直接 STATUS_STACK_OVERFLOW（0xC00000FD）——连 `--version`
/// 都进不去。这里与下方 rayon 池的 64 MB 约定保持一致，把整个 CLI 放进
/// 一条具名大栈线程执行；release 构建同样受益于余量。
const MAIN_STACK_SIZE: usize = 64 * 1024 * 1024;

fn main() -> Result<()> {
    let handle = std::thread::Builder::new()
        .name("ctx-audit-main".to_string())
        .stack_size(MAIN_STACK_SIZE)
        .spawn(run_cli)
        .into_diagnostic()?;

    // 保留 panic 的原有语义：子线程 panic 时在主线程继续展开。
    match handle.join() {
        Ok(result) => result,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

/// 在大栈线程上建立 tokio 运行时并驱动命令。
fn run_cli() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .into_diagnostic()?;
    runtime.block_on(async_main())
}

async fn async_main() -> Result<()> {
    let cli = Cli::parse();

    // 初始化日志
    // 全局 rayon 池：**先于任何并行分析**建立并给足线程栈。
    // 真实仓库（压缩产物 dist/*.js）的 AST 递归深度足以打穿默认 2MB 线程栈并直接崩溃；
    // 这里统一 64MB，与遍历器的深度上界构成纵深防御。
    let _ = rayon::ThreadPoolBuilder::new()
        .stack_size(64 * 1024 * 1024)
        .build_global();

    init_logging(&cli);

    // 执行命令
    match cli.command {
        Commands::Scan {
            path,
            rules,
            severity,
            min_severity,
            pattern,
            output,
            threads,
            exclude,
            deep,
            taint,
            cross_file,
            daemon,
            sca,
            graph_output,
            query_mode,
            min_confidence,
            include_structural,
            precision_first,
            recall_first,
            dispatch_candidates,
        } => {
            commands::scan::execute(
                path,
                rules,
                severity,
                min_severity,
                pattern,
                output,
                threads,
                cli.output.as_str(),
                deep,
                taint,
                cross_file,
                daemon,
                exclude,
                sca,
                graph_output,
                query_mode,
                min_confidence,
                include_structural,
                precision_first,
                recall_first,
                dispatch_candidates,
            )
            .await
        }

        Commands::Analyze {
            file,
            start_line,
            end_line,
            ast,
            symbols,
            daemon,
        } => {
            commands::analyze::execute(
                file,
                start_line,
                end_line,
                ast,
                symbols,
                cli.output.as_str(),
                daemon,
            )
            .await
        }

        Commands::Findings { action } => match action {
            FindingsAction::List {
                severity,
                status,
                file,
                json,
            } => commands::findings::list(severity, status, file, json, cli.output.as_str()).await,

            FindingsAction::View { id } => commands::findings::view(id, cli.output.as_str()).await,

            FindingsAction::Update { id, status, note } => {
                commands::findings::update(id, status, note).await
            }

            FindingsAction::Delete { id, confirm } => commands::findings::delete(id, confirm).await,

            FindingsAction::Export { output, format } => {
                commands::findings::export(output, format).await
            }
        },

        Commands::Config { action } => match action {
            ConfigAction::Show { key, reveal } => commands::config::show(key, reveal).await,
            ConfigAction::Set { key, value } => commands::config::set(key, value).await,
            ConfigAction::Remove { key } => commands::config::remove(key).await,
            ConfigAction::List { verbose } => commands::config::list(verbose).await,
            ConfigAction::Validate => commands::config::validate().await,
            ConfigAction::Reset { confirm } => commands::config::reset(confirm).await,
        },

        Commands::Completion { shell } => {
            generate_completion(&shell);
            Ok(())
        }

        Commands::Daemon { action } => match action {
            DaemonAction::Start { project } => commands::daemon::start(project).await,
            DaemonAction::Status => commands::daemon::status().await,
            DaemonAction::Incremental { project } => {
                commands::daemon::incremental(project).await
            }
            DaemonAction::Stop => commands::daemon::stop().await,
        },

        Commands::Watch {
            path,
            severity,
            output: _,
            output_path,
            ignore,
            daemon,
        } => commands::watch::execute(path, severity, "sarif", output_path, ignore, daemon).await,

        Commands::Mcp {
        legacy_tools,
        read_only,
    } => commands::mcp::run_mcp_server_scoped(legacy_tools, read_only)
            .await
            .map_err(|e| miette::miette!("MCP server error: {}", e)),

        Commands::Baseline { path, output } => commands::baseline::execute(path, output).await,
        Commands::Autopilot {
            path,
            budget,
            verify,
            poc,
            triage_limit,
            chain_limit,
            output,
        } => {
            commands::autopilot::execute(
                path,
                budget,
                verify,
                poc,
                triage_limit,
                chain_limit,
                output,
            )
            .await
        }
        Commands::Poc {
            path,
            chain_id,
            entry_file,
            entry_line,
            sink_file,
            sink_line,
            output,
        } => {
            commands::poc::execute(
                path,
                chain_id,
                entry_file,
                entry_line,
                sink_file,
                sink_line,
                output,
            )
            .await
        }
        Commands::Workflow {
            path,
            triage_limit,
            chain_limit,
            deep_limit,
            stop_after,
            output,
        } => {
            commands::workflow::execute(
                path,
                triage_limit,
                chain_limit,
                deep_limit,
                stop_after,
                output,
            )
            .await
        }
        Commands::Audit {
            path,
            out,
            limit,
            output,
        } => commands::audit::execute(path, out, limit, output).await,
        Commands::Chain {
            path,
            list,
            id,
            assert_step,
            expect,
            sink,
            entry,
            learn,
            before,
            after,
            vocab,
            out,
            no_builtin_vocab,
            compare,
            limit,
            min_tier,
            output,
        } => {
            commands::chain::execute(
                path,
                list,
                id,
                assert_step,
                expect,
                sink,
                entry,
                learn,
                before,
                after,
                vocab,
                out,
                no_builtin_vocab,
                compare,
                limit,
                min_tier,
                output,
            )
            .await
        }

        Commands::ChainReview { path, id, status, output } => {
            commands::chain_review::execute(path, id, status, output).await
        }

        Commands::Ui { path, limit, output } => commands::ui::execute(path, limit, output).await,
        Commands::Triage { path, limit, scan, truth_file, reviewed_profile, output } => {
            commands::triage::execute(path, limit, scan, truth_file, reviewed_profile, output).await
        }
        Commands::Authz { path, limit, output } => commands::authz::execute(path, limit, output).await,
        Commands::DriftSignals { base, head, limit, output } => {
            commands::drift::execute(base, head, limit, output).await
        }


        Commands::Payload { cmd } => commands::payload::execute(cmd).await,
        Commands::Probe { cmd } => commands::probe::execute(cmd).await,
        Commands::Report { from, output } => commands::report::execute(from, output).await,
        Commands::Verify { root, file, function, payload, archetype, output } => {
            commands::verify::execute(root, file, function, payload, archetype, output).await
        }
        Commands::Gate {
            base,
            head,
            output,
            no_fail_on_block,
            git,
            strict_sinks,
            strict_annotations,
            strict_ui,
            reviewed_profile,
            reviewed_block,
            allow,
            cache_dir,
            light,
            suggest_waivers,
        } => {
            commands::gate::execute(
                base,
                head,
                output,
                !no_fail_on_block,
                git,
                strict_sinks,
                strict_annotations,
                strict_ui,
                reviewed_profile,
                reviewed_block,
                allow,
                cache_dir,
                light,
                suggest_waivers,
            )
            .await
        }

        Commands::ExplainRoute {
            path,
            route,
            file,
            handler,
            method,
            assert,
            output,
        } => {
            commands::explain_route::execute(path, route, file, handler, method, assert, output).await
        }

        Commands::DiffRoutes {
            path,
            since,
            write_baseline,
            fail_on_new_uncovered,
            output,
        } => {
            commands::diff_routes::execute(
                path,
                since,
                write_baseline,
                fail_on_new_uncovered,
                output,
            )
            .await
        }

        Commands::Rules { action } => match action {
            RulesAction::List { rules } => commands::rules::list(rules).await,
            RulesAction::Validate { rules } => commands::rules::validate(rules).await,
        },
    }
}

/// 初始化日志系统
fn init_logging(cli: &Cli) {
    let level = if cli.debug {
        "debug"
    } else if cli.verbose {
        "info"
    } else {
        &cli.log_level
    };

    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level));

    // MCP 模式：日志只写 stderr，不能写 stdout（stdout 用于 JSON-RPC）
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();
}

/// Shell 补全提示（当前二进制未内置补全脚本生成器；只打印明确说明与正确的 --help 使用方式）。
fn generate_completion(shell: &str) {
    let cmd = Cli::command();
    let name = cmd.get_name().to_string();
    match shell {
        "bash" | "zsh" | "fish" | "powershell" | "pwsh" => {
            println!("# Shell completion for {}: not generated by this build.", name);
            println!("# 当前版本仅提供 `{} <SHELL>` 占位提示，不输出补全脚本，也不支持 `{} --completion <SHELL>`。", name, name);
            println!("# Available subcommands: see `{} --help` and `{} <SUBCOMMAND> --help` (clap-generated).", name, name);
        }
        _ => {
            eprintln!("Unknown shell: {}", shell);
            eprintln!("Supported shells: bash, zsh, fish, powershell");
            std::process::exit(1);
        }
    }
}
