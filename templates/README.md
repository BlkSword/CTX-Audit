# CTX-Audit 公共框架模板


> DSH 公共 harness 本体在 `harness/`，不以 `templates/dsh/` 维护。

## 目录

- `private-overlay.example/`：私有 overlay 目录结构示例（不要提交到公共仓库）

## 使用方式

### DSH

```bash
# 公共 harness 安装到本地 DSH home，再覆盖私有方法论/密钥/profile
./harness/bin/install-dsh-plugin.sh   # 把独立插件 @local/dsh-ctx-audit 装进已存在的 DSH profile
# 重开 DSH，在会话中选择 CTX-Audit Auditor 预设；/ctx-audit target <path> 或输入框目标控件选择项目
```

## 公共/私有边界

| 内容 | 应放哪里 |
|---|---|
| MCP 工具、公共 harness | 公共仓库 |
| DSH 公共 harness | `harness/` |
| 私有审计方法论、台账、registry | 私有 overlay（例如 `~/.ctx-audit/private/`） |
| DSH 真实 profile、skill、provider 配置 | 本地 `~/.dsh/` |
| API key、测试机路径、SearXNG 认证 | 环境变量 / `secrets.env`，永不入库 |
