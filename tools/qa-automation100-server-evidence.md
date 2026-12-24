# 100 自动回归：服务端、数据库及证据判定契约

## 冻结依据和判定原则

本矩阵仅适用于 100 版，不是 115 测试协议，更不是公网正式开放验收。真实证据来自冻结提交 9ac05e873f588068f3020469255b91613979b26e；2026-12-25 保存于独立副本 .git/verify/run-9ac05e8/ 和 artifacts/100-acceptance-9ac05e8.md。只读对比 85c50cd：FreshRoot、原 7 套件、TestSupport、专项 QA 和 Launcher/GM 自检脚本无源代码差异；后续提交仍必须按自己的冻结 SHA 构建、执行，不得继承旧运行结果。

每个 PASS 必须同时具备：使用本次冻结检出的 Release 产物、真实退出码 0、无超时、完整指定终态、子进程和数据库清理成功。仅构建成功、任意一条 PASS、截图、模拟数据不能替代真实执行。计数是基线断言数，不是功能数。预期拒绝（如错密码、旧会话或不可写审计）是负向断言的一部分，不能根据日志全文任意 error/FAIL 子串作全局判错。

## A. 默认自动化：本机隔离、不占游戏固定端口

从冻结检出根作为 cwd，引用同一检出 Release DLL；离线用已安装 .NET 10 SDK 和本地 NuGet 缓存。已验证设备：F:/dotnet-sdk10/dotnet.exe、C:/Users/76372/.nuget/packages。缺缓存即阻塞，不静默联网。

| 场景 / Release DLL 相对路径 | 最低通过证据，与退出码 0 一起校验 | 真实依赖 |
|---|---|---|
| tools/verify-server-v4.tests/bin/Release/net10.0/VerifyServerV4.dll | 正则 ^PASS ([0-9]+) checks: channel handoff, reconnect capacity, launcher health, maintenance, owner-only local moderation and audited exact disconnect，捕获 N>=53 | 动态回环 HTTP/TCP、真实本机 owner-only IPC、合成会话；无 PG |
| tools/TownHandoffChecks/bin/Release/net10.0/TownHandoffChecks.dll | 三条 PASS entry=35, landing once, normal movement and channel departure；PASS entry=623, landing once, normal movement and channel departure；PASS entry=0, landing once, normal movement and channel departure | 文件/内存，GamePort 数值仅模拟字段；无 PG、无监听，不传旧存档参数 |
| tools/MultiplayerThirdChecks/bin/Release/net10.0/MultiplayerThirdChecks.dll | ^PASS total ([0-9]+)$，N>=4989；独立行 file 与 PostgreSQL 都出现 | 文件 + 独立 PG |
| tools/MultiplayerFourthChecks/bin/Release/net10.0/MultiplayerFourthChecks.dll | 同正则 N>=535；两种 backend 标志 | 文件 + 独立 PG |
| tools/MultiplayerFifthChecks/bin/Release/net10.0/MultiplayerFifthChecks.dll | 同正则 N>=2474；两种 backend 标志 | 文件 + 独立 PG |
| tools/MultiplayerSixChecks/bin/Release/net10.0/MultiplayerSixChecks.dll | 同正则 N>=355；两种 backend 标志 | 文件 + 独立 PG |
| tools/MultiplayerNineChecks/bin/Release/net10.0/MultiplayerNineChecks.dll | 同正则 N>=726；且 ^PASS [0-9]+ PostgreSQL concurrent capsule spend, rune upgrade, ticket commit and clear$ | 文件 + 显式启用 PG；缺 FRESHROOT_TEST_DB_PORT 会跳过 PG，不能只凭退出码判数据库通过 |
| tools/MultiplayerTenChecks/bin/Release/net10.0/MultiplayerTenChecks.dll | 同正则 N>=479；两个 backend 标志 | 文件 + 独立 PG |

准确说是 TownHandoff 文件/内存套件 + 六个含 PG 分支的多人回归套件，不是七个 PG 套件。9ac05e8 七套均成功；六个多人套件断言计数相加为 9558（重复后端路径也计入），不能形容为 9558 个游戏功能。原始 stdout：.git/verify/run-9ac05e8/suite-db-yrsrjqvt/*Checks.stdout；53 QA：qa53.log。五个双分支套件的实际日志中各有一行 file 和一行 PostgreSQL；Nine 的 PG 证据是上表专门的 PASS 语句。

### PostgreSQL 隔离、执行、失败闭环

1. 仅使用本次 run 的唯一临时目录、独立 initdb 数据目录、随机口令、显式 127.0.0.1 和动态端口。已验证 PG 可执行目录 E:/ServerCN100/PostgreSQL/bin。initdb 用独立测试用户、SCRAM 口令，pg_ctl -D <本次目录> -w ... start，只监听回环。动态端口排除所有游戏保留端口；启动失败重试本次独立集群或各自阻塞，不能连接已占端口上的其他服务。
2. 每个测试子进程显式注入 ELF_STORE=file；FRESHROOT_TEST_DB_HOST=127.0.0.1、FRESHROOT_TEST_DB_PORT=<动态端口>、FRESHROOT_TEST_DB_USER=<测试用户>、FRESHROOT_TEST_DB_PASSWORD=<随机测试口令>、FRESHROOT_TEST_DB_MAINTENANCE=postgres。五项都校验，不允许缺失/default。TestSupport/TestDatabase.cs 缺配置会回落 localhost:5432 等默认值，不能把默认连接当安全回退。套件创建自己的唯一数据库并测试真实 PG 分支；不可用模拟 SQL 替代。Nine 缺 PORT 会静默跳过 PG。
3. TEMP、TMP、TMPDIR 全指向本次专属 run 目录；cwd 仍为冻结根，供 channel_info_s100.etc 相对路径。清除 PVF_PATH、THIRD_SNAPSHOT、FOURTH_SNAPSHOT、FIFTH_SNAPSHOT、SIX_SNAPSHOT、NINE_SNAPSHOT、TEN_SNAPSHOT；TownHandoff 不传参数。禁止继承真实客户端、旧存档或真实服务配置，禁止复制、扫描或修改 Script.pvf/sk.dat。不要将口令或数据库连接串写进命令日志、JSON 报告或错误详情。
4. 逐套子进程按明确超时（历史编排每套 400 秒）执行，分别保存 stdout/stderr 与 rc；PG 不可用/缺 PG 分支证据时标记 blocked / failed，不能把 file 通过当 PG 通过。先前独立 run 日志目录的 pg-suites.py 已实际验证此方式，不在主源码中。
5. 无论成功、异常还是超时，均先终止本次自行启动的测试子进程；按唯一数据目录 pg_ctl -D <本次目录> -w -m fast stop。即使 start 返回失败或超时也查询自有集群状态，防止启动了却未记录 pgup。确认自有 PG 确实已停、监听已释放。TestDatabase.Dispose 捕获并吞掉 DROP/临时目录删除异常，外层不能只相信套件退出码。禁止按进程名批量结束 postgres/dotnet 或停止既有服务。清理失败单独标记 failed，保留脱敏证据；只有确认目录属于本次 run 才清理。
6. 实际 PG 通过条件：initdb rc=0、pg_ctl 启动成功、每套终态与 PG 分支证据齐全、pg_ctl 停止成功且实例确实不再运行。任何一项缺失不得判全绿。无 PG 时 TownHandoff、53 QA 仍独立完成。

## B. Launcher / GM：默认非游戏 GUI 验证

- python tools/verify-launcher-v4.py <本次 DnfBridge.exe>：rc=0，须含 PASS --check-v4、PASS --check、PASS disposable profile unchanged; no account or game launched。专属 ELF_LAUNCHER_PROFILE_DIR；仅自检、不启动真实游戏（launcher-v4.log）。
- python tools/verify-gm-v4.py --dotnet <SDK.exe> --gm-dll <本次 GmWeb.dll>：Windows 独立模拟 IPC + 动态回环 HTTP。rc=0，须含 PASS GM V4 authorization suite; no original backend or player data was used.，>=40 条 PASS。覆盖两种 GM 角色、匿名拒绝、普通 GM 禁止管理操作、超管确认、拒绝/未知回复等 Web/IPC 契约；是模拟数据而非真实 PG 统计（gm-v4-fixture.log）。测试临时假凭证/项目/进程只归本次运行，不访问真实 GM 站。
- QA53 下线部分使用真实本机 owner-only IPC 和回环 TCP，通过反射构造测试 GameSession，手工调用原登记/注销验证。证明精确 TCP 关闭、旧会话重登/重选拒绝以及持久审计失败时拒绝；不代表真实游戏登录后自动 finally 清理。kick 回执 pending 不是“已离线”或封禁。

## C. 真实本机 FreshRoot + PostgreSQL + GM：仅独占窗口

旧 tools/verify-local-v4.py 无论有无 --multiplayer，都会检查固定端口、最终启动真正服务，不能当默认动态 PG 入口。9ac05e8 的 auth-gm-live.py（独立验证目录）实测补了角色、状态、真实后端拒绝、错误密码及重启验证；auth-gm-live.log 有 32 条 PASS（含启动/停止等检查，不是 32 个功能）。

- 该冻结过去的实际监听：7001（频道）、5052（认证）、10019、10068、20000–20017（20 个游戏监听）、20181（本次 relay）、5051（GM，可用 ELF_GM_PORT 更改）。100 Program.cs 明确要求 channelPort=7001、gamePort=10019，不能简单改随机端口。频道表或 relay 改动时根据本次配置计算全量占用；不能只查旧脚本的四端口。获得与 GUI 和其它真实启动互斥的独占窗口，预检全部端口（含本机通配地址绑定）；发现冲突则 blocked，不能停止未知监听或接入既有服务。继续完成 A/B。
- ELF_BIND=127.0.0.1，隔离 root/state/log/config.json、真正的新 PG 配置、随机且不同的 admin/operator token、测试账号/MAC；清除生产 TLS/credential 路径、隔离真实用户自检配置，禁止写回原 config 或访问公网。HTTP 客户端明确本机地址，不走系统代理。
- 初始化并验证 PG schema；启动服务要求本次 root 的 ready 文件出现、进程仍活着、HTTP /health 实际结果正确（ok=true、registration 开放、onlinePlayers=0、maintenance=false）。再以本次测试账号注册成功、有效密码登录成功、错误密码 401、重复注册 409 作为机器判定。ready 文件不能替代实际 HTTP。
- 真 GM 与同一个 FreshRoot 通过 owner-only IPC 通讯。匿名 dashboard 401；有效 admin/operator token 解锁分别返回 superadmin/operator；两角色 dashboard 真 PG accounts=1, characters=0, onlineCount=0，普通 GM 配置/管理/会话查询/kick 403，匿名 kick 401；超管查不存在的测试角色返回 online=false、accountId/revision=null，精确 kick 不存在目标 409。只对隔离不存在目标发管理请求，不操作真实玩家。
- 停止本次 GM/FreshRoot 和 PG，重启同一个隔离 PG 与服务，ready + 实际原测试密码登录再次成功，证明真持久化。各检查需要 rc/终态。finally 只停止本次自己的进程及 PG 数据目录，并确认端口释放，删除本次明文 token、临时密码/config。旧 verify-local-v4.py 的 finally 对 PG stop 结果不严格，外层需单独确认清理。失败/超时不能遗留自有服务，也不能结束用户既有进程。
- 独占窗口通过只证明本地真正启动、认证、GM 与 PG 持久化；不是实际 GUI 选角、进城镇、下副本或远程多人成功。缺 PG、互斥窗口或端口冲突时标记 blocked，不虚报通过。

## D. 扩展候选及验收边界

以下套件不属于 9ac05e8 已验证的七套清单。AdventureChecks、GmPrivilegeChecks、MenuChecks 使用 TestDatabase，可后续按本矩阵同样隔离验证各自终态；EpicChecks/GearChecks 可选 PG 模式由一个 host 参数启用，却硬编码 55429 端口、用当前系统用户，不能直接并入动态 PG，先改造/验证适配；PvfBaseChecks、WorkshopChecks 要求 PVF（Workshop 还含实际 HTTP/Socket），用户要求不处理 Script.pvf/sk.dat，默认不执行、不算已验收，不因缺 PVF 阻塞 A/B。其他文件型 Checks 需逐一查源码和真实终态才能添加，不能凭名称或任意 PASS 自动添加。

图形实机（登录器启动游戏、选角进入城镇、进入/游玩副本、正常离开/真正在线断开）需真实客户端和授权独占运行；Windows elevation-required 明确阻塞，不自动提升权限。跨公网多人/长期稳定性、密码修改/找回、封禁/解封、批量邮件等尚无本矩阵通过证据，不得用辅助检查或模拟状态代替。

## E. 编排机器输出

每次 run 保存冻结 SHA、独立工作目录、工具版本、开始/结束时间、场景 ID、实际断言计数、脱敏日志相对路径、rc、timeout、backend 证明及 cleanup。推荐状态 passed / failed / blocked / not_run；A/B 所有被执行的必要场景及清理应通过；C/D 未执行应显式标注，不计入通过数。输出来自真实执行及指定终态的机器判断，保留原始脱敏日志；测试契约变化要审查源代码与实际证据，不静默降断言标准。
