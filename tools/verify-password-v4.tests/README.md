# 100 V4 安全密码修改专项

仅在独立检出、本机回环和全新文件/临时 PostgreSQL 测试，绝不修改真实密码、用户数据库、Script.pvf 或 sk.dat。

## 接口

- GET /health 可选 passwordChange 布尔。为 true 仅表示完整账号凭证管道支持该能力；maintenance 独立阻止修改。旧端无该字段、false 或非 bool 时不发送新请求。
- POST /auth/change-password 请求严格 JSON 三字段：account（1–30 可见 ASCII，精确）、oldPassword（1–64 字符）、newPassword（15–64 UTF16，普通空格/Unicode可用；禁止全空白、单一重复字符、控制/format字符、孤立代理、旧密码或账号相同）。两次输入新密码确认由UI负责，不传confirm；不需要MAC、无须先 /auth/login。
- 200 JSON ok=true、account、passwordChanged=true、reloginRequired=true、disconnectRequested 整数、disconnectPending 布尔。成功仅确认持久改密，不自动启动游戏或保存密码。旧登录/换线票据和已认证未选角、已选角、relay 均撤销。
- 400 bad_input/password_policy；401 generic invalid_credentials（不区分不存在、密码错、封禁）；409 credential_conflict（CAS失效）；429 rate_limited；503 maintenance/service_unavailable/outcome_unknown。outcomeUnknown=true 或网络丢失/超时必须提示未知，停止自动修改，仅以新密码正常登录核实；不要自动重试、还原或误报失败/成功。
- 只接受已有的 HTTPS（真实服务远端）或本机回环 HTTP；共用 IP 15/min 和账号单独 5/min 有界单调时钟窗口；不存在账号不直接回显区别，dummy PBKDF2 验证降低泄露。尚未统一其他认证端点的分布式账号限流，这不是完整公网安全评估。

## 可靠凭证写入

依赖 62473fd 的 credential_revision 和 account_credential_audit；不改 SchemaSql、无需额外数据库迁移。旧口令复验取得只在服务器内使用的 old hash + revision，计算新盐化 PBKDF2 hash 后进入与 ban/unban 相同的命令门。PG 更新匹配账号+旧hash+旧revision+未封禁，并同一事务写固定 credential-change:self 审计事件；文件同一个原子flush+替换快照，失败撤回内存账号与审计。审计不存口令、新旧hash或用户自由输入，moderation_reason/changed时间不改。固定审计理由保留给系统事件。所有旧账户会话和票据使用统一撤销流程，并独立请求关闭游戏/relay，失败不伪称已离线；持久代次校验仍最终拒绝旧凭证。

未读、未修改真实用户密码。无可验证的独立邮箱/手机/恢复码通道，**忘记密码找回不开放**；不支持管理员凭账户名无条件重置。本次保持现有密码hash格式，增强KDF需后续独立版本迁移。实际图形客户端启动仍需单独验收；进程证明 fixture 是合成、本机测试，不是启动真实 DNF.exe。

## 复跑

- 离线构建：dotnet build tools/verify-password-v4.tests/VerifyPasswordV4.csproj -c Release --source <已有NuGet缓存> -p:NuGetAudit=false。
- 文件模式：dotnet tools/verify-password-v4.tests/bin/Release/net10.0/VerifyPasswordV4.dll，终态明确 file only，不能冒充PG。
- 真PG模式：python tools/verify-password-v4.tests/run-isolated-pg.py --dotnet <SDK exe> --pg-bin <现有本地PostgreSQL bin> --work-dir <独立日志目录>。Windows运行器新建唯一临时PG集群、随机SCRAM、动态回环端口，finally按本次独有数据目录停机核验。禁止指向真实库；不会占7001、5052、10019等游戏固定端口。
- 测试覆盖：实际HTTP能力和严格输入/限流、旧密错误/空/新旧相同、旧密码原子替换失败、PG审计冲突回滚、真实并发两个新密码唯一胜者及旧hash/revision CAS、封禁与改密竞态、真正C585/C8/C4选择和relay、一并关闭两条实际TCP并正常finally、旧的C2/C4/C585/C8和模拟本机进程证明拒绝，新密码HTTP/会话成立；文件/真实PG重开持久化，SQL故障拒绝匹配的文件影子，新旧明文不泄漏。

机器验收：runner rc=0，PASS initdb/start-pg/password-file-and-pg/stop-owned-pg 且本次PG确实停止；内部日志必须有完整 PASS password change file + actual isolated PostgreSQL: N checks 终态，实际分支全部检查。保留端口释放证据和脱敏日志，不将 file-only 或旧源码编译视为PG通过。
