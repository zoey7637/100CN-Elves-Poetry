# Ubuntu 24.04 x64 服务器及 GM 独立部署候选

本包注明冻结 Git SHA；只证明 Windows 上使用 .NET 10 SDK 和已存在的本机 NuGet 缓存实际发布并核对所有运行制品。linux-x64 framework-dependent 发布包含正确 Linux ELF SQLite 原生库，不包含 dotnet host/runtime、不会要求安装未知软件。Ubuntu 24.04 x64 上仍需由授权管理员使用可信的 .NET 10 shared runtime；当前未在 Ubuntu 本机实际执行，same-UID / Unix socket / Linux PG恢复 / 真实客户端均 **BLOCKED**。6ab7ff9 是后来凭证/封禁管理提交前的版本，不包含它们；不能标为正式版本。

## Windows 离线构建和核验

从独立100 Git副本调用本目录 publish-candidate.py。指定真实冻结 Git SHA、本地可信 dotnet.exe 和本地 NuGet 缓存。默认先 linux-x64 framework-dependent（UseAppHost=false、SelfContained=false）；仅 RID 运行包缺失时再尝试 portable DLL，不下载依赖。两个项目必须实际退出0；不覆盖同名候选包。每次的独立检出、publish 日志、candidate-result.json 在 .git/verify。没有运行游戏、服务器、数据库、Linux 指令或公网监听。

示例（本机路径）：
    python -B tools/deploy-v4/publish-candidate.py --commit 6ab7ff9 --dotnet F:\dotnet-sdk10\dotnet.exe --nuget C:\Users\76372\.nuget\packages
    python -B tools/deploy-v4/verify-candidate.py --archive artifacts/ElfPoem-100-Ubuntu24-x64-candidate-6ab7ff9-linux-x64.tar.gz

archive 校验器只读检查每个普通文件长度和 SHA-256、禁止危险路径/链接、准确文件清单、两 runtimeconfig/deps.json、Linux x64 SQLite ELF、示例配置必须回环。包内不含真实 config.json、玩家库、凭证、存档、客户端、PDB 或发行商密钥。manifest 的校验针对包内部一致性；发布者应另外用独立可信渠道发 SHA-256，不能把包内自带摘要当公钥签名。

## Ubuntu 上的下一步（需要另行授权与实机验收）

以下只给正常本机受控测试的操作约定，不是已运行的命令；不要部署到公网、安装系统单元或修改防火墙。使用已有的可信 Ubuntu 24.04 x64 和 .NET10 shared runtime，先离线校验 archive 哈希，再释放到新的、从未存在的私有版本目录。不要覆盖当前运行目录或复用测试/正式状态。整个目录中有 game/FreshRoot.dll、gm/GmWeb.dll、gm/index.html、GM 数据代码、root-data 频道列表/回环配置模板、成长活动保留和现有 PG 备份工具。GM 数据工具需真实资源及权限，不验证则停用，不从其它游戏目录搬资源。

使用一个新测试实例，先建立两个互相隔离的绝对路径：RELEASE（此不可变构建），ROOT（独立运行配置、state与log），另设单独 IPC（私有 socket 目录）。专用非root服务UID运行两进程，无需 root/管理员。ROOT、state、log 与 IPC 属于该 UID，mode0700；config.json、GM令牌 0600。所有父目录不可写入给其他UID，不能有链接。仅复制频道表，手工从 root-data/config.loopback.example.json 新建 ROOT/config.json，再填独立回环 PG 的数据库/低权限用户/私有口令；将自身发布模板的 REPLACE_IN_PRIVATE_CONFIG 改成真正的本次一次性私有口令，模板本身不启动也不改写。PG实例只允许本机回环，先单独建测试库和检查登录/备份，绝不使用已有游戏库或默认账号。若只检查文件存储，用明确 ELF_STORE=file，并在报告中标注未验PG，不可悄悄回退到file。

GM 专用超管令牌应是本次独立密码学随机32字节对应64位十六进制内容，私有文件；可配置不同的只读 operator 令牌，不分发超管私钥。ELF_STORE_PATH 必须等于 ROOT/state/store.json 的绝对路径，即使使用PG。Linux FreshRoot 根据路径计算私有Unix socket 名，GmWeb用完全同路径派生连接；双方 TMPDIR 是同一私有 IPC，必须同一个有效UID。不要把 socket 放到公共 /tmp；systemd PrivateTmp 也不能让两服务看到不同目录，不用放宽ACL来修复。

仅作为新实例的服务UID，在端口空闲时先检查环境（不启动程序）：
    python3 "$RELEASE/verify-candidate.py" --check-host --server-root "$ROOT" --ipc-dir "$IPC" --gm-key "$ADMIN_TOKEN_FILE"
如开启普通GM，可再加 --operator-key。此命令仅静态检查 Ubuntu/CPU、dotnet runtime、路径 UID/mode、回环配置及令牌格式；不证明进程运行、实际Unix socket权限或PG可访问。

启动前记录 RELEASE SHA、ROOT、IPC、PG 地址/名称（不记录口令）、配置/存档快照；确认所有回环端口 5051/5052/7001/10019/10068/20000–20017/20181 空闲，不结束其它程序。先验证 PostgreSQL 的隔离实例能连接且 schema 初始化明确：
    umask 077
    export ELF_BIND=127.0.0.1 ELF_STORE=postgres TMPDIR="$IPC"
    dotnet "$RELEASE/game/FreshRoot.dll" initialize-db --root "$ROOT"
    dotnet "$RELEASE/game/FreshRoot.dll" validate-db --root "$ROOT"
仅可对刚建立的独立空库执行初始化；不要用此入口迁移已有正式库。之后在本机第一个受控终端以前台进程启动：
    dotnet "$RELEASE/game/FreshRoot.dll" run --root "$ROOT"
观察 ready 文件、进程存活及 127.0.0.1:5052/health 实际读回，核对监听地址只有回环；不到这一步不要开 GM。确认 IPC socket owner-only mode0600、位于 IPC 0700、服务UID正确。
第二个终端用同一 UID、同一私有 TMPDIR 后才启动：
    umask 077
    export TMPDIR="$IPC" ELF_GM_TOKEN_FILE="$ADMIN_TOKEN_FILE" ELF_STORE_PATH="$ROOT/state/store.json" ELF_GM_PORT=5051
    # 如明确开启普通GM，另设 ELF_GM_OPERATOR_TOKEN_FILE 为私有独立文件
    dotnet "$RELEASE/gm/GmWeb.dll"
仅在本机访问 http://127.0.0.1:5051，匿名应被拒；验证真实超管/普通GM、IPC读回及权限而非只看窗口或进程。保持控制台/日志私有，勿打印令牌。跨UID负测、实际Linux下权限、真实数据库业务与客户端选角/城镇/副本须另验。详细角色边界以 GM-DEPLOY-CHECKLIST.md 为准（该文件有自身冻结版本）。

## 停止、备份与回滚

测试结束先正常关闭自己启动的 GM 前台（Ctrl+C），再正常停止自己启动的 FreshRoot 前台（Ctrl+C/SIGTERM）；确认固定监听及私有 socket 消失。不能 killall、删除其它进程、扩大权限或停止已有PostgreSQL。若未清理，检查进程/路径所属后仅处理该新实例，记录失败；不声称可回滚或上线。没有 systemd 操作已执行。

备份请先停对应测试服务、一致性留存该 ROOT 的配置、全部 state、日志/审计与PG备份；密码/令牌独立保护，不进发行包。包内 tools/backup-v4/pg_backup.py 是实际已有的逻辑备份/校验脚本；按其 README 显式指定本机PG地址端口、测试库名、用户名、0600 pgpass 与可信已安装的pg工具，禁止隐式真实数据库。先备份，再 verify，再 restore-drill 到从未存在的新隔离集群；核对账号、角色、状态并停止演练集群。备份不覆盖所有文件型邮件/拍卖状态、角色/系统权限、外部资源和跨PG/文件事务，也未验证Ubuntu真机；完整灾备另留一致性窗口和跨存储快照。verify_backup.py 自动 fixture 在冻结源码树下通过同一离线构建和临时PG执行，不应直接从部署包猜源码路径。

回滚只使用原已验过的版本目录、同时间点的只读备份和新建恢复ROOT/PG副本，不将更新后状态或数据库直接交给旧服务器，不对在线库自动restore。停新实例后校验恢复的测试状态，使用旧发布的明确SHA和新独立配置重新走上述全部预检、初始化/验证、启动/GM/登录步骤；若数据不兼容，不上线，不覆盖此前可用版本。未实际执行Ubuntu启动、部署或回滚，本包只能称候选。


### 新版永久回执备份预检及版本界限

若冻结源码包含 receipt-aware V4 备份预检，候选包随同原 `pg_backup.py` 提供 `restore_preflight.py`、`RESTORE-PREFLIGHT.md`、开发回归 `verify_restore_preflight.py` 和 GM-V4-OPERATIONS.md；独立归档验证会要求这些文件全部有正确哈希，并检查当前版本工具确实包含永久回执表/实际主键验证门槛。开发回归脚本需在匹配完整源码的开发检出运行；本运行候选不分发玩家数据或完整源码。备份预检不是恢复或真实历史回执完整性证明，不部署公网，也不开放GM Web发放。最新源码已在Windows隔离PG计划验证，Ubuntu候选仍只做框架依赖发布、文件和ELF静态检查，真实 Ubuntu 运行、同UID Unix socket 与恢复仍BLOCKED。
