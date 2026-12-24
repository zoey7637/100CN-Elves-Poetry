# 100 V34.1.6.0 本地自动化回归适配

针对用户上传的雾神框架包的只读审查：Framework 的 DNF 官方项目适配是 S9A5，真实执行需配套 SPV1；Mock 是模拟实例，不等同 100 图形客户端。Driver 样例以 steps/method/JSON pointer assert(readback,equals) 断言而非仅信任动作提交；Framework registry/Registration 声明版本、能力、完成阶段和观察。Knowledge 的 game_version/driver_id 范围也有限。我们遵循这些原则，但这不是官方 100 Driver 或第三方框架插件，完全不把 S9A5 的客户端内存/动作接口硬装到 100。

本目录仅调用咱们独立 Git 副本里已实现的测试入口。每次从本机指定 commit 作独立冻结检出、从现有本机 NuGet 目录构建，绝不运行下载 ZIP 里的任何代码、安装插件、联网下载依赖、注入游戏或访问外服/现有账号数据库。

## 运行

```powershell
cd F:\100源码\100-v4-integration-20261225
python -B tools/qa-automation100/run.py --self-check
python -B tools/qa-automation100/run.py --describe
python -B tools/qa-automation100/run.py --run --commit 85c50cd
```

Linked worktree（如本次独立 D 盘整合）需显式选择当前干净工作树、完整40字符提交和全新的同盘外部证据目录：

```powershell
python -B tools/qa-automation100/run.py --run --scope offline-dynamic --commit <完整40字符提交> --use-current-linked-worktree --evidence-root D:\DNF100-Dot-Integrated-20261225\evidence\new-qa-run
```

该模式限 offline-dynamic 快速选集（避免旧专项向共享 Git 元数据落盘），禁止固定端口、禁止复用已存在的证据根或其它工作树，不向共享 .git 元数据目录写证据。旧独立 clone 默认路径不变。

默认不占固定游戏端口。已协调并确认当前没有其它任务使用游戏固定回环端口时，才追加 `--allow-fixed-loopback`，测试真实 FreshRoot 登录、GM 两角色 HTTP、独立 PG 重启。可显式指定 `--dotnet`、`--nuget`、`--pg-bin`（必须是本机可信工具）。

## 机器结果

每次在原新副本 `.git/verify/qa-automation100-<UTC>-<随机ID>/` 建全新目录。result.json 包含精确 Git commit/tree、SDK 版本、测试入口和编译产物 SHA-256、场景 ID/实际观察/断言 PASS FAIL、日志位置。退出 0 全通过，1 失败，2 有未覆盖/被阻塞的能力。固定端口未授权或占用是 BLOCKED，不会结束别的程序。真实 DNF 登录、选角色、背包图形状态、进城镇、进副本/结算均属未测的真实图形能力，始终 BLOCKED，不将服务端探针、WPF 构造自检或模拟 GM IPC 冒充实机。

## 覆盖

- launcher.offline：740 分类、WPF 构造/参数、V4 本地补丁/校验自检，不打开游戏。
- server.dynamic：53 项真实服务端动态回环、身份、重连、人数、维护及精确 GM 踢出回归。
- gm.permissions：已实现 GM HTTP/RBAC，绑定动态回环、隔离 IPC 测试夹具，不接真实库。
- postgres.multiplayer：真实独立 PostgreSQL 与 file-backed 7 个既有测试套件，涵盖频道/游戏逻辑组件；不是远程实机、多客户端或长时间压力测试。
- postgres.backup_restore：独立真实 PG 备份和恢复、损坏备份拒绝、恢复数据比较和源不变。
- server.http_gm_persistence：固定端口显式授权后，真实本机 FreshRoot + GM + 新建测试 PG，登录/密码错误/重复注册、无密钥拒绝、普通 GM/超管的 dashboard 和普通权限拒绝、重启持久化；测试结束停止本次测试进程和 PG。
- client.real_scene：缺少 V34.1.6.0 合法且已验证的场景 Driver。禁止模拟成真实已观察；保留 BLOCKED。此前真实 WPF 认证已过，初次 Windows 740，之后原版 2.0 与 V4 正常入口均出现 TCLS Parsing Failed；真实进游戏未证实。这个工具不会触发 UAC、修改保护文件或绕过校验。

所有输入是自有的隔离测试数据；仅保存结果、构建和测试证据，临时密码/令牌文件清理。若工具缺失或没有合适源版本，报告 BLOCKED；测试执行错误或断言不成立报告 FAIL。运行要有足够磁盘空间、事先协调端口。

## 真实验收与首次编排误判

已对同一个冻结源版本 85c50cdaa687646a6c844fcca0da7ba1cbd5cf6f 实际运行两轮（不修改冻结源、原日志或现有数据库）。仅在已与其它测试协调固定回环监听窗口、明确允许时运行完整命令：

```powershell
cd F:\100源码\100-v4-integration-20261225
python -B tools/qa-automation100/run.py --self-check
python -B -u tools/qa-automation100/run.py --run --commit 85c50cdaa687646a6c844fcca0da7ba1cbd5cf6f --allow-fixed-loopback --dotnet F:\dotnet-sdk10\dotnet.exe --nuget C:\Users\76372\.nuget\packages --pg-bin E:\ServerCN100\PostgreSQL\bin
```

首次运行的整体 FAIL（退出 1）不是游戏服务端真实断言失败：MultiplayerThirdChecks 进程退出 0，两种存储各六类业务终态都完成，但因 Ruby 60 层随机路径执行 4953 项断言，低于编排器不恰当地引用的历史 4989 项。原始结果及日志完整保留，见 acceptance/first-run-correction.json（摘要中包含原结果及第三套日志的 SHA-256）。修正版按每个存储分支实际业务终态、正数观测计数和真实进程退出码判断，不把随机计数当固定门槛；漏任何关键阶段即使计数更高也 FAIL。

修正后从全新冻结检出完整重跑：6 个非图形场景 PASS；7/7 组件套件 PASS；真实 PG 备份/隔离恢复、HTTP 登录及两级 GM 权限、PG 重启后登录均通过。真实图形客户端仍 BLOCKED，因此整体退出 **2**、serverAutomationStatus=PASS（不是所有实机功能通过，也不是自动化失败）。本轮所有固定回环监听释放，独立 PostgreSQL 停止，临时密码/令牌/PID 文件无残留。脱敏可审计快照 acceptance/result.json；完整原始结果保留在快照引用的 .git/verify 路径，27份证据日志的哈希均已复核。

无需为读取这份验收快照重新测试。

## 新增离线/动态快速回归（b8d3316）

服务端其它源码仍在开发时，可以从明确冻结点运行快速选集（不占固定游戏端口，也不启动 PG）：

```powershell
python -B -u tools/qa-automation100/run.py --run --scope offline-dynamic --commit b8d3316
```

- 历史 launcher.ordered_patch 仅适用于旧冻结存档，现已废弃（BLOCKED/obsolete），不得再执行混合 Script.pvf 写修复。新 launcher.safe_update_policy 替代它：8项明示离线检查及4个旧 CLI 的正确/错误参数拒绝（退出5/4）、无输入目录创建，合成NPK独立副本和临时签名，不启用生产信任或远程写入。历史验收文件保留原样。
- gm.batch_plan：编译并运行同一生产校验源码的 VerifyBatchPlan，至少30个真实纯计划校验，检查唯一精确目标、数量、限制、规范化及回放摘要等。不发邮件、不授予物品、没有服务器端提交或持久化验收；grantDeliveryVerified=false。
- 该范围只选择五个离线/动态场景，其他 PG/固定端口和真实 GUI 必须报告 BLOCKED，结果的 selectedAutomationStatus 表明选集结果；整体 exit2 仍表示存在未运行或未覆盖项。原有 full 范围及各断言不减少。其它工作完成后统一冻结再运行完整范围。

实际结果：冻结 b8d331663eaf326ed9552feb4c611ff0ba75de72 的五个快速选中场景均 PASS，四个未选/不可用场景 BLOCKED；整体退出 2、selectedAutomationStatus=PASS、serverAutomationStatus=BLOCKED。验收见 acceptance/offline-dynamic-b8d3316.json，18份实际证据日志 SHA-256 全匹配。包内三项自检也都为0。此前85c50cd完整验收记录未改。注意：旧冻结版本若不支持新命令参数，会先检查其源码明确处理的命令契约，然后报告 BLOCKED，不打开游戏或正常登录窗口。

## 持久凭证专项（提交62473fd起，完整范围）

新增 server.credentials：离线构建 VerifyCredentialV4.csproj 后调用冻结源码自带的 run-isolated-pg.py，仅创建新的动态回环 PostgreSQL。必须真实退出0、明确终态 PASS credential moderation file + actual isolated PostgreSQL: 至少89 checks、记录 PG 自有实例启动与关闭、pg_ctl 停止后的状态及 PID/临时凭据清理。file-only 或只打印单个 PASS 不足以通过。只验冻结的封禁/解封与代次、旧票据/换线/会话拒绝、真实回环协议、schema迁移和存储失败回滚，不等于密码修改/找回、GM Web 权限验收、真实客户端GUI或正式公网。既有77项早期阶段与最新89项不混淆；没有此冻结工程的旧版本一律BLOCKED。
由于涉及临时 PostgreSQL，该场景属于默认完整范围，offline-dynamic 快速选集仍只运行已定义的五个场景。动态端口专项不占游戏固定端口；真实Web联测需另外协调。6ab7ff9旧Ubuntu候选及此前报告不包含89项封禁功能。等待下一次完整冻结统一执行此场景，不把独立服务端试验冒充编排器已执行。

## 真实 Web/PG 封禁闭环（提交8a4529c起）

默认完整范围新增 gm.credentials_web；只有明确协调并追加 --allow-fixed-loopback 时才运行冻结源码自带 verify-gm-v4-credential-e2e.py。两个实际执行DLL的 SHA-256 对照本次冻结的构建证据、真实终态不少于51项、真实封禁/解封及PG/服务重启、旧票据无法恢复认证、普通GM和匿名角色拒绝、临时测试进程/PG/凭证及固定监听释放，且最终进程退出0，全部是完成条件。旧的只到业务阶段 PASS 或旧的退出1不能冒充本轮成功。检查只针对127.0.0.1或重叠通配监听；保留独立绑定在127.0.0.2的其它服务，不杀其它进程。不占固定端口的 offline-dynamic 仍不执行此场景。

## 4d608b3 最新封禁集成完整验收（真实回环）

复跑固定SHA（仅在已协调游戏回环测试端口、没有其他同地址服务时执行）：

```powershell
python -B -u tools/qa-automation100/run.py --run --commit 4d608b3c4638be55ae5f6354630150a151492576 --allow-fixed-loopback
```

已真实通过：10/10 非图形场景，包括 Launcher 三自检与格式2补丁、服务端53项、凭证89项、新GM权限68条、批量纯计划30项、原7套PG/文件多人功能回归、实际PG备份恢复、实际HTTP/两级GM/PG重启登录、真实GM Web/IPC/FreshRoot/独立PG封禁51项。本轮封禁wrapper最终真实退出0，账号状态和原密码随重启持久化、旧票据不能恢复、普通GM及匿名操作拒绝、所有测试进程/PG/临时凭据清理和精确本机/通配监听释放均通过；独立的127.0.0.2:7001既有服务前后保留。真实 DNF 图形客户端仍BLOCKED，所以整体退出2（非图形全过但整体有未验项）。不声称批量实际发放、改密码、找回、跨网、长期稳定或Ubuntu实机通过。

acceptance/full-4d608b3.json 保存完整脱敏结果、38证据日志和8嵌套证据的哈希、已复用同冻结独立检出的两份发布包SHA；Windows包内实际三自检、CRC、DLL与回归构建一致，Ubuntu Linux x64仅离线 framework-dependent 发布和30制品内容/依赖/ELF静态核验通过，真实Ubuntu仍BLOCKED。原始验收日志原封保留。


## 自助改密三层专项验收（73fa5c3）

增加独立场景：`launcher.password_change`（现有实际登录器 `--check-password-change`，76 项策略、传输分类、未显示的 WPF 控件）；`server.password_change`（实际文件及动态独立 PostgreSQL 149 项，必须匹配双存储终态与停库证明）；`launcher.password_change_live`（生产 DnfBridge DLL 真实调用本地 FreshRoot，独立文件库，23 项）。旧冻结点没有明确注册的新 CLI 不执行，缺新工程记 BLOCKED，不会因未知参数打开真实窗口。

等新的专项测试源码与编排器一起提交后，选择该完整冻结点，以只读原仓库方式复跑：

```powershell
python -B tools/qa-automation100/run.py --self-check
python -B -u tools/qa-automation100/run.py --run --scope password --commit HEAD --allow-fixed-loopback
```

该范围仅选择三个密码场景；仅 live 测试需单独协调 `127.0.0.1:5052` 窗口，其余两场景不占固定游戏端口。固定端口先查回环/通配监听并独占探测，冲突立即 BLOCKED，不关其他进程。省略 `--allow-fixed-loopback` 则 live 明确 BLOCKED；`offline-dynamic` 只增加 76 项无窗口场景，不运行 PG 或 live。非选中场景均标 BLOCKED，因此仅执行 password 范围且三个选中 PASS 时，`selectedAutomationStatus=PASS`，整体退出 2，而非完整全量通过。

73fa5c3fe8a5155a814485c19c28cfedd987f036 独立冻结验收，生产 Launcher/FreshRoot 源码与 DLL 均未改；只在该独立检出覆盖新增测试项目两个文件。首次 health 成功、普通注册失败：测试通用流式 JSON 未按现有 HTTP 读取器支持的 Content-Length 发送，未进入改密。保留首轮实际失败日志。仅修正测试普通登录/注册为有长度的 ByteArrayContent，与正常客户端兼容，同时清零临时请求字节；相同生产 DLL 重新实际跑 live 成功。两次证据都保留，独立 76 和 149 场景不重复耗时构建/测试。三项最终 76/76、149/149、23/23；三个实际阶段退出 0。真实 live 测试使用随机一次性账号、独立新文件库，普通注册、重复拒绝、旧密验证、真实改密、旧拒新通及陈旧请求拒绝。丢失响应模拟发生在实际服务器已成功提交并返回 HTTP 200 后、生产客户端获得结果之前，确认 Unknown 且只发送一次改密请求；并非伪造成功或真实网络故障演练。用户式普通登录核实新密，持久化复开；两次实际提交恰有两条审计，无自动重试或自动登录。

具体证据 `acceptance/password-73fa5c3.json`（只保留脱敏结构化断言、冻结 SHA、退出码、测试源码说明、日志哈希和清理证明）。5052 已释放、临时 live 账号目录已删除、PG 真实验证后停止，测试应用数据库由专项删除、临时口令/token/PID 文件及仍运行的本轮进程为 0；隔离 PG 集群与日志仅在本地验证目录保留作为证据。未测试真实GUI、远程TLS服务端或公开网络，不触发 UAC。此验收不代替下一次最新完整冻结全量回归。


## 发行资源只读核验专项（32cde33）

增加 `launcher.integrity_audit` 独立白名单场景。仅执行明确支持 `--check-integrity-manifest` 与 `--inspect-client-integrity` 的冻结登录器；旧冻结没有明确入口时直接 BLOCKED，不因未知参数打开正常窗口。该专项已加入默认 full 与 offline-dynamic，无 PG、真实账号、固定游戏端口、外网下载或实机 GUI。要单独复跑（新编排提交后、指定相应完整冻结点）：

```powershell
python -B tools/qa-automation100/run.py --self-check
python -B -u tools/qa-automation100/run.py --run --scope integrity --commit HEAD
```

严格要求新合成资源自检至少 46 项、默认无可信发行来源退出 5、实际清单所列资源完全匹配退出 0、缺失/大小/内容/不安全路径逐项区分退出 6、错误发行者摘要/越界/未授权路径/嵌套目录/联接清单源拒绝退出 4。真实普通 NTFS 目录联接仅在新合成夹具内部创建，必须观察到文件链接路径拒绝、清单来源链接拒绝、两个联接条目本身安全移除，并通过前后 SHA 验证原合成文件、清单、配置、登录器 DLL 和 profile 无变化。Script.pvf/sk.dat 不填入测试发行清单、非必需，不修改或读取真实客户端。无法在正常权限建立真实联接则 BLOCKED，不提权；清理失败则 FAIL。没有合规发行者清单时默认安全禁用；全客户端完整性/游戏启动不从这些结果推断。

实际使用 32cde335135d35cfb81aed13f2e706b010d44f0b 的 17 个已提交 Launcher C#/XAML/项目/配置文件，逐项与之前独立真实构建所用源码核对一致且 DnfBridge DLL SHA-256 复核一致，复用已有构建，不重复构建。首次实际 CLI 业务通过，但 Windows PowerShell 5 对 Remove-Item 处理目录联接的非交互确认报错，故准确 FAIL 并保留原报告；通过严格核对绝对位置和联接类型后，非递归删除两条本次自建联接，验证目标文件摘要前后相同。修正仅自动化清理实现，重新实际运行专项，46项自检、8项CLI及20项机器判定均 PASS，两个联接安全移除、所有合成源和元数据不变，选中1/1 PASS。仅选中专项时其余范围 BLOCKED，正常编排整体退出2。证据 `acceptance/integrity-automation-32cde33.json` 记录两轮原始日志SHA、冻结提交和最终判定；不以此次专项代替最新完整回归。


## 有界库存批次与备份预检动态专验（storage-v4）

默认 full 范围增加两项：`server.batch_items` 对应 aef83a9 的生产文件/PG/所有者 IPC 专验；`postgres.restore_preflight` 对应独立真实归档生成和随后纯离线预检。复用冻结源码中已有验证组件，`offline-dynamic` 不运行涉及 PG 的这两项；旧冻结缺验证组件则 BLOCKED。两项都不需固定游戏端口，不能接真实现存 PG 或账号。

```powershell
python -B tools/qa-automation100/run.py --self-check
python -B -u tools/qa-automation100/run.py --run --scope storage-v4 --commit HEAD
```

`server.batch_items` 必须有实际双存储终态与至少134项、每项 PASS 行总数一致、同一批次两种存储分别具备六项白名单与上限（20人、每人1000）、可验证纯预览、当前离线资格、全部目标失败原子回滚、并发同ID与异摘要、真实IPC永久回执/重开后精确一次、损坏回执防重、旧/畸形PG迁移/锁超时/回执提交失败及永不回落文件的证据；退出0、PG真实仅绑定新动态127.0.0.1端口且不在任何已知固定保留端口、真实关闭，无临时口令/PID。该场景只证明单拥有者进程六个受限物品的离线库存批次，不代表邮件、任意物品、GM Web真实发放或图形客户端。

`postgres.restore_preflight` 运行现成 verify_restore_preflight.py，仅为实际新临时源PG选动态非固定端口、保留原有集群身份核验，生成合成真实归档后确认PG先停止，再离线预检。核验唯一真实归档辅助标志指向本次私有试验根，把该未计入 check 计数的辅助日志与最终summary单独计算，不可接受任意额外PASS。校验归档SHA、完整数据流解码、真实TOC/表结构/基线、篡改时错误码、ACL/链接/路径/目标空目录、CLI不泄露数据与成功失败均不修改源/目标；新的临时源PG/目录/凭据必须清除。仅允许对剩余本次独立PGDATA且PID文件声明相同精确目录执行紧急停止，发生非正常恢复清理仍标 FAIL，绝不按端口/PID杀其他服务。

冻结生产与验证源码共同明确版本：b3fc54a旧核心结构 `legacy-core-v4` ≥52，仅核心表，不验证永久回执结构；714ea69 `receipt-aware-v4` ≥58，需真正记录完整账本表/数据TOC/实际request_id主键和字段类型，缺表、缺TABLE DATA、同名错误PK、错误类型和真实账户/回执压缩数据流损坏均明确拒绝。源码只具备部分新版能力或不认识的组合直接 BLOCKED，不降回52。新版检查仍不能证明历史回执完整性、真实恢复或业务可用。初次f591716真实旧验证器退出0且52项全过；编排将实际pg_backup生成归档的额外PASS辅助行误计入断言，准确记录初次FAIL。仅修正辅助计数与版本门槛，在相同f591716轻量worktree实际重跑旧预检52成功，不重复构建和134专项。最新714ea69两份源码已实际识别58门槛；本轮未重复运行新版58，待最新完整冻结回归。两项最终选中2/2 PASS，词义为局部范围通过、其他范围BLOCKED（正常整体退出2）。真实动态数据库均停止，临时凭据和PID文件、本轮进程、占用的测试监听均0。仅批量专项生成的私有停止PGDATA和测试日志留本地取证；预检临时目录均空。详见 `acceptance/storage-v4-f591716.json`，两轮原证据不改。


## 最新完整冻结验收及Windows/Ubuntu候选（8d2fb6c）

增加 `server.network_stability` 与 `gm.authoritative_preview`。前者真实本机动态三源IPv4/两频道/中继TCP File与PG 241项、0缺陷门槛，两支分别验证精准队伍座位、跨源组队、中继限制和回收、一次频道票据、每分支4轮×2个合成会话清理（两支共16个短churn合成会话），另检查PG不回退文件；绝非WAN/NAT、公网、安全压力或长时间实机结论。后者实际冻结DLL编译GM Web→真实owner IPC→新独立动态PG，43项，真实角色权限、六物品权威catalog/preview、库存/历史永久回执及当前在线资格，恰一条直接owner-only合成测试发放，Web发放0；无公开Web实际写入接口。两场景仅 full，不占固定游戏端口。

真实Git worktree元数据通过 `git rev-parse --absolute-git-dir` 和实际top-level/common-dir校验后使用它自己的私有verify；不伪造.git。可明确复用一个现存干净、已经在准确冻结提交、位于独立集成仓库私有验证目录下的工作树：

```powershell
python -B tools/qa-automation100/run.py --self-check
python -B -u tools/qa-automation100/run.py --run --commit 8d2fb6c3051b2a2af3aa35309665b6eae863a04e --reuse-worktree "F:\100源码\100-v4-integration-20261225\.git\verify\storage-v4-f591716\checkout" --allow-fixed-loopback
```

以上命令复现相同白名单，默认场景顺序可与本次协调窗口不同；固定端口需另行协调。此次为顺序让出115实机窗口，使用同一已提交 Runner 的 setup/observe/expectation/report，先运行固定三场景：真实改密23、HTTP/GM/PG持久化、GM封禁51，均PASS。确切回环/通配端口全部释放，既有127.0.0.2:7001不动，随后关闭allow-fixed-loopback，跑其余所有动态/离线场景一次，独立保存fixed-phase-complete.json。首次setup因Windows CRLF呈现和stat索引差异安全BLOCKED、未启动服务；逐字节核对只五个验证文本是CRLF转换，恢复实际提交blob并刷新独立索引、无任何暂存diff后重跑，保留原报告。

8d2fb6c（生产Launcher/FreshRoot/GmWeb与094e49c相同）整体构建与17个验证项目成功。18/18非图形场景全PASS，真实动态网络241/0缺陷、GM真实权威43、六物品库存134、真实改密149/23、普通权限68、批次规划30、Credential89、53动态、旧7套PG、实际备份恢复和新版receipt-aware 58均实测。唯一真实图形client.real_scene仍BLOCKED，未自动运行DNF/UAC或观测角色/城镇/副本/通关结果。原始报告59主日志、30嵌套证据SHA核验；最终仅本轮自动化过程0、临时口令/token/PID文件0，固定端口已在较早阶段释放。

同一冻结通过 Windows 41文件独立本机候选：`artifacts/ElfPoem-100-Windows-local-8d2fb6c`，精确实际GUI入口 `launcher/DnfBridge.exe`（真实apphost，而非dotnet DLL进程），同候选 `server-data`，正常前台file测试服务（新空存档、没有真实数据或密码），真实apphost脚本正常设置本机隔离根/profile，无自动提权。六文件 Launcher ZIP (8d2fb6c) 与冻结DLL逐项匹配、CRC、另解后5项实际无显示窗口自检均过。用户本人真实UAC确认/启动/选角色/进城/副本等另行实机验收，不能把此候选当作已游玩的正式服务。当前GM Web仅权威只读预览，PG-only旧账号/角色下拉兼容限制单独记录。

同一冻结真实Ubuntu 24.04 Linux x64 framework-dependent 两项目离线publish退出0，34文件内容/架构/依赖/新版永久回执预检工具静态验证通过；真实Ubuntu运行、私有同UID Unix socket、Ubuntu PG恢复及公网均未验证，仍BLOCKED。完整脱敏验收与真实制品哈希见 `acceptance/full-8d2fb6c.json`。
