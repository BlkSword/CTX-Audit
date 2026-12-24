# captured-param-confirmation 回归样例（taint-confirmation/v1）

模型是 Java TimerTask 匿名类捕获外层方法参数（`username (callback param)`）。
`src/main/java/demo/` 下三个文件是独立样例，不是真实项目源码；`confirmation-template.json` 是审阅记录格式示例。

手工复现（项目根目录已 `.ctx-audit/taint-confirmations.json` 为例）：

1. 先不放入确认文件：`ctx-audit scan <本目录> --taint --min-severity low -o json` → `AstTaintScanner` 的 `Log Injection` 为 `low`。
2. `mkdir -p .ctx-audit && cp confirmation-template.json .ctx-audit/taint-confirmations.json`。
3. 再跑同一命令 → 同一 finding 的 `severity` 变 `medium`；`taint_confirmed=true` 且 `taint_confirmation` 带 reviewer/basis/origin/engine_checks/anchors_verified。
4. 改锚点摘录、删文件、改 `callback_line` 为 `14` 之外或把 `schema` 改 `taint-confirmation/v2` → 确认不生效，finding 仍 `low`。

运行 `cargo test -p deepaudit-core source_confirmation` 会在临时目录复制同类样例并走真实扫描路径（不需要先复制本目录的 `.ctx-audit`；仓库不提交生成后的确认文件）。

边界：`reviewer` 是提供的身份字符串，不是认证；确认只恢复捕获参数源降的一档；`reviewer` 只是提供的身份字符串（非身份认证）；不替代人工复核、动态验证或漏洞最终判决。
