# 100 服务端 V4 隔离验收

使用 .NET 10。这个工程引用真实 FreshRoot 代码，测试进程只监听动态分配的回环端口；不占用 5052、7001 等游戏固定端口，也不依赖玩家数据库。需要离线依赖时使用项目本机 NuGet 缓存。

```powershell
dotnet run --project tools/verify-server-v4.tests/VerifyServerV4.csproj -c Release
```

- `GET /health` 保留 `ok` 和 `registration`，增加 `onlinePlayers`（当前在线游戏角色登记数量；仅注册或登录 HTTP 不计入；无 GameServer 对象时为 null）、`notice`（最多 512 个 UTF-16 代码单元的纯文本）、`maintenance`。
- 在部署副本的 `config.json` 配置 `LauncherNotice` 和 `LauncherMaintenance`，重启后生效。维护开启时新的登录和注册返回 503，不踢现有玩家，也不代表结束全部服务。不要在公告里填写敏感内容。
- 换线保留原生客户端支持的路径，但共享地址归属不明时不再选择队列中的第一人。单次消费与过期在同一把锁下处理。IPv4 映射、带端口 IPv6 和纯 IPv6 地址一致比对。仅凭兼容地址字段不构成适合公开大服的强凭证，不承诺跨网实机通过。
- 同角色重连时只清理旧连接本身；队伍恢复不能扩充服务器配置的队伍容量，重复恢复不重复占位。
- 测试覆盖动态回环 HTTP、维护请求、人数状态、64 并行重试与 16 组队伍共 4,800 次离开/重连状态转换；不等于实际公网、长时间在线、真实图形战斗或故障耐久性验证。

Moderation regression uses a uniquely named local management IPC and disposable TCP loopback pairs (dynamic ports, synthetic sessions, no account or character data store). It verifies exact account/character/revision matching, reason validation, durable audit failure refusal, actual stream closure, idempotent pending requests, and fresh login/selection generations. Normal cleanup is exercised by invoking the existing exact registration/unregistration methods; full in-game GUI/session close is a separate acceptance test. GmWeb must enforce superadmin role before forwarding mutations; local OS owner of the service remains trusted. A successful moderation kick is a disconnect request, not a ban or guarantee of immediate roster removal.
