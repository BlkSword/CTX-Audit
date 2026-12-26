# chain-review 回归样例（chain-confirmation/v1）

`app.py` 是一个独立的最小 Python fixture（不是真实项目源码，也不来自任何审计目标）：
`GET /ping` 装饰器入口把请求实参 `host` 传入 `cmd(host)`，`cmd` 内默认 `target = host` 后调用
`os.system("ping -c 1 " + target)`；另有一行 `override = request.args.get("host")` 仅用于
说明「同函数证明」当前只认同函数 def-use，跨函数调用在引擎静态层仍是 `structural`，不是
`confirmed`。

人工/动态复核通道片段：根下 `.ctx-audit/chain-confirmations.json`（schema `chain-confirmation/v1`）。

1. 生成复核模板（只读）：`ctx-audit chain-review <本目录> --id CH-<实际链ID>`（`-o md` 人读）。
   模板的锚点摘录与整行 SHA-256 已按当前源码算好；`reviewer`/`basis`/`verdict` 留空。
   **原样保存为记录文件会被引擎忽略**（必须人工填写审阅者、依据与结论）。
2. 把填写好的 `confirmations[]` 放进 `<项目根>/.ctx-audit/chain-confirmations.json`（可只保留
   `schema` + `confirmations` 两个键）。
3. `ctx-audit chain <本目录> --list --limit 0 -o json` 看 `confirmations_summary` 与每条链的
   `confirmed_by_engine` / `reviewed_confirmed` / `dynamic_verified`；`ctx-audit chain <目录> --id CH-... -o md`
   看人读评审节。
4. 动态证据只允许受控本地 fixture：设置 `CTX_AUDIT_VERIFY_DIR=<本目录>`，运行
   `ctx-audit verify . --file app.py --function ping --payload CTXMARKER --archetype command -o json`，
   把输出的 `tier`（期望 `payload_verified`）与 `evidence_sha256` 写入记录的 `dynamic.expected_tier`
   与 `dynamic.evidence_sha256`（`dynamic.kind=local_fixture_run`、fixture/function/payload/archetype）。
   清掉 `CTX_AUDIT_VERIFY_DIR` 或把白名单指到无关目录后重新 `chain`：`dynamic_verified=false`，
   记录仍保留人工结论与 `status=not_enabled` / `outside_whitelist`。

边界：`reviewer` 是声明式标识，不是身份认证；`reviewed_confirmed` 是人工结论、不是引擎严格证明；
`dynamic_verified` 只证明白名单本地 fixture 的实跑（`verify_payload` 的既有桩行为），不是对真实目标的
动态验证；三字段独立，都不改写 `evidence.tier` / `by_tier` / triage 优先级 / truth 评测口径。
