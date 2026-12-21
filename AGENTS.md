# AGENTS.md — nibi-go-market

NIBI-GO 官方签名插件市场（公开仓）。提交指南见 [CONTRIBUTING.md](CONTRIBUTING.md)，安全报告见 [SECURITY.md](SECURITY.md)。

## 硬规则

- **不要手改 `index.json` / `index.json.sig`**：它们由 `auto-sign.yml` 在 PR 合并后自动签发。提交只新增 `submissions/<id>-<version>.json`（外部 Release ZIP / npm 元数据）或按方式 C 添加历史兼容的 `packages/*.zip`。
- **不提交**：签名私钥、凭据/令牌、本机绝对路径、内部基础设施信息、付费/私有条目、上游原生二进制（`.node`/ELF/PE/Mach-O）；npm 包只允许纯 JS（禁止 `postinstall` 等安装脚本）。
- **撤回**：`yanked.json` 仅在首次撤回时生成/追加；不得从 `index.json` 删除既有版本号再复用来绕过防回滚。
- **新增根文件必须同步 `scripts/check-leaks.mjs` 的 `ALLOWED` 白名单**，否则泄露门禁失败。
- 不修改 `main` 分支保护/`market-signing` Environment/签名密钥配置；不改 `scripts/auto-publish.mjs` 的签名流程。

## 本地门禁（Node 22+，零第三方依赖）

```bash
node scripts/validate.mjs
node scripts/check-submissions.mjs
node scripts/check-yanks.mjs
node scripts/check-leaks.mjs
node --test scripts/scan-package.test.mjs
```

CI 跑同一组门禁；`main` 需要 `public-repo-policy` 与 `validate` 通过。详见 [README.md](README.md)。
