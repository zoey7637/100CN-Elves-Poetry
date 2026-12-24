# 100 V4 持久账号凭证与封禁专项

此测试工程仅在独立副本运行，不使用原服务器、真实账号、Script.pvf、sk.dat 或公网。使用现有 .NET 10 SDK 和本地缓存：

- 构建：dotnet build tools/verify-credential-v4.tests/VerifyCredentialV4.csproj -c Release（离线时用 --source 指向本地 NuGet 缓存，-p:NuGetAudit=false）。
- 单独文件测试：dotnet tools/verify-credential-v4.tests/bin/Release/net10.0/VerifyCredentialV4.dll；输出会明确 PostgreSQL not run。
- Windows 真 PG 隔离测试：python tools/verify-credential-v4.tests/run-isolated-pg.py --dotnet <dotnet.exe> --pg-bin <已有 PostgreSQL bin目录> --work-dir <独立验证目录>。运行器只新建一次性 PG 集群、动态监听 127.0.0.1、随机 SCRAM 口令，finally 停止自有集群并复核状态；固定游戏端口不占用。不要把 --pg 模式指向真实数据库。

覆盖旧文件、旧 PG schema 迁移与失败回滚、并发注册冲突不替换旧密码、文件原子替换失败/PG 审计写入失败回滚、真实回环 HTTP 登录及 GM IPC、实际游戏协议 C585 登录/C8 roster/C4 选角的真实 TCP 会话、角色列表前与选中角色两条连接封禁关闭及 finally 清理、真实 relay 关闭、旧 login/handoff 票据清除、迟到旧代次 C2/C4/C8/C585 拒绝、模拟本机进程证明保持代次并在 C1 绑定路径拒绝、存储重新打开后的 ban/unban 状态和审计记录、PG SQL 错误时即使存在匹配密码的文件影子也不切换。真实 GUI 的 DNF.exe 未启动，不能把模拟进程证明当成真实 DnfBridge 启动验收。本测试不进行密码修改、找回、定时封禁或大型公共网络压力验证。

## 部署迁移与管理协议

旧 PG 先停止对应 FreshRoot，独立备份后在明确目标 root 以 ELF_STORE=postgres 执行 FreshRoot initialize-db，再 validate-db。该迁移事务为旧账号追加 credential_revision（默认 1）、banned、moderation_reason、moderation_changed_ms 以及 account_credential_audit，保留旧账号密码和角色数据，失败回滚，不把旧库降级为文件库。旧文件无需手工迁移；缺失的 credential_revision 默认 1，安全改动和审计在同一文件快照原子替换，写入失败撤回内存。建议只允许服务管理员访问 state/ 与数据库。不能在旧服务器运行中以旧二进制继续写同一文件/DB。

超管现有 owner-only GM IPC：
- moderation-account：{accountId}，读取 exists、banned、十进制 revision 字符串、reason、changedUtc、activeSessions（含未选角）。
- moderation-ban / moderation-unban：{accountId, revision, reason}；理由 1–120 字、账号 1–30 可见 ASCII、revision 是所观察精确十进制代次（不是角色会话 Guid）。原子 CAS + 同事务审计，封禁/解封都会递增代次，旧票据不可复活，成功含新 banned/revision/changedUtc、disconnectRequested 数字和 disconnectPending 布尔。状态持久化成功不代表所有角色已经离线，回读确认。不确定/拒绝均应先回读，绝不自动重试。普通 GM 不得发送这些请求。
- 不含旧凭证协议无法提供的强公网令牌能力；旧客户端 MAC/IP/本机进程仅作为已有一次性票据查找，票据与账号持久代次必须匹配。现阶段不是公网开放前的最终安全方案。
