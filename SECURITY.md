# 安全策略

## 报告问题

请不要为安全问题开公开 issue。请通过 GitHub 私密漏洞报告通道提交：

- https://github.com/Ebonyhtx/nibi-go-market/security/advisories/new （仓库 **Security → Report a vulnerability**）

请在报告中说明：

- 受影响的仓库与文件/条目（`index.json`、某个插件包等）；
- 影响与复现步骤（不要附上真实凭据）。

我们会在确认后尽快回复，并在修复后与你确认公开说明的口径。

## 范围

本仓负责官方索引与插件包的分发完整性：
签名校验、包摘要、版本/revision 规则、审查流程。发现以下问题请报告：

- 索引或包可被篡改而客户端仍接受；
- 已上架条目包含恶意/越权内容或与描述不符；
- 门禁（CI）可被绕过，或静态扫描规则存在可稳定绕过的盲区；
- 插件 id 归属绑定可被其他 GitHub 账号接管。

插件运行时的权限边界由 [NIBI-GO](https://github.com/Ebonyhtx/nibi-go) 客户端负责，相关漏洞请按 [NIBI-GO 仓的 `SECURITY.md`](https://github.com/Ebonyhtx/nibi-go/blob/main/SECURITY.md) 报告。
