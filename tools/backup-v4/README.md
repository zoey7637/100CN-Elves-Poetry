# 100 V4：PostgreSQL 存档备份与隔离恢复

该工具使用本机 PostgreSQL 自带的 pg_dump/pg_restore。它不访问互联网、不会删除旧备份，也没有“覆盖当前数据库”按钮。每次备份创建新目录；恢复演练只能新建全新 PostgreSQL 集群并在随机回环端口启动，验证后立即停服。无需停正在运行的 PostgreSQL 来做单库一致性快照；业务跨库、数据库外的文件或多个同时写入的数据源不在此保证内。

## 先确认存储模式

- 本轮新整合项目的 PG 验收使用 ELF_STORE=postgres，存档、账号、角色、配置表位于 PostgreSQL。工具会核对 FreshRoot 的 schema_metadata 与三个核心表；不接受任意数据库名为连接串，也不允许任意主机，仅 127.0.0.1。
- 旧云联机 Ubuntu 部署单元默认 ELF_STORE=file。不要对这种模式仅做 pg_dump：应先确认游戏、GM 完全停止，再完整备份 state、配置及适用的资源；本工具不自动转换或恢复文件模式。旧部署包的二进制不是本次新版。Ubuntu 24.04 / 4核 8–16GB 仅是候选环境，本轮不宣称已在真机测试或满载验证。
- 本工具备份游戏数据库内容，不包含集群级角色、服务端配置、内核认证配置、证书/密钥、客户端补丁、外部资源和 WAL/PITR。恢复归属、授权与业务接管需另行规划。备份与恢复建议使用同一受信 PostgreSQL 主版本，不混用陌生来源的 SQL/归档；pg_restore 会执行其中 SQL。

## 本地手动运行

需要 Python 3.10+、经过信任的 PostgreSQL 工具目录（pg_dump、pg_restore、psql；恢复另需 initdb、pg_ctl、createdb），以及仅允许指定备份账号读取该数据库的权限。先准备仅服务账号可读的 pgpass 文件；不在命令行、日志或 Git 写密码。Linux 用 0600 或 0400；Windows 备份、凭据与演练目录应通过 NTFS ACL 限制访问。备份是**未加密**的本地文件，会含账号及角色敏感数据；不要发给其他人或提交版本库。

工作目录 tools/backup-v4。Ubuntu PostgreSQL 16 的示例（目录/端口/账号按实际环境替换）：

```bash
python3 pg_backup.py --pg-bin /usr/lib/postgresql/16/bin backup --port 5432 --database elf_game --user elf_backup --passfile /etc/elf-backup/pgpass --out-root /var/backups/elf-private
python3 pg_backup.py --pg-bin /usr/lib/postgresql/16/bin verify --bundle /var/backups/elf-private/REPLACE_WITH_BUNDLE
python3 pg_backup.py --pg-bin /usr/lib/postgresql/16/bin restore-drill --bundle /var/backups/elf-private/REPLACE_WITH_BUNDLE --new-dir /srv/elf-drills/NEW_EMPTY_NAME
```

--out-root 必须是已存在的私有父目录，成功时会生成带 UTC 时间戳与随机后缀的新目录；也可用 --out 指定不存在的目录。用 --new-dir 指定的末级目录也必须不存在；别指定已有的游戏数据目录。生成的 save.pgdump 配有 manifest.json，记录 SHA-256、字节数、版本和时间。校验会检查摘要、目录和**全部压缩数据**；SHA-256 用于发现损坏，不是来源鉴定/数字签名。演练还实际恢复并检查 FreshRoot schema、账号/角色/设置数量、角色账户外键；业务端登录另测。演练保留已停止的独立数据目录和仅供演练的凭据，请在使用后按数据保留规定保管或清理；工具不代替异机灾备，且不会自动清理旧备份。

## 自动备份模板

本目录含 **未安装、未启用** 的 systemd service/timer 模板，默认按 UTC 每日执行一次且补跑错过的时间。本轮未改动本机任务计划，也未连接任何公网服务器。实际部署前须由管理员在测试主机验证 Python/PostgreSQL 路径、创建最小权限用户 elfbackup、分配私有备份目录，并安装带正确账号和端口的 pgpass；再将模板里的路径与 DB 参数改为本机值。不能将数据库账号、密码贴入服务单元。模板不碰原有服务单元、网络监听或防火墙。先手工运行服务、验证归档、进行独立恢复演练，确认空间和保留周期，再启用 timer；没有恢复成功的记录就不要声称灾备就绪。跨网络备份需独立授权，此处没有上传或外传功能。

Windows 也可以让计划任务以专用本地账号运行同一 `backup --out-root` 命令。当前版本只提供可调用入口，不自动注册系统计划。Windows 例：

```powershell
python pg_backup.py --pg-bin "E:\ServerCN100\PostgreSQL\bin" backup --port 5432 --database elf_game --user elf_backup --passfile "X:\private\pgpass.conf" --out-root "X:\private\backups"
```

## 重跑隔离验收

从新副本完成 FreshRoot Release 构建后，使用已有的本机工具及一个私有测试父目录：

```powershell
python -B verify_backup.py --pg-bin "E:\ServerCN100\PostgreSQL\bin" --dotnet "F:\dotnet-sdk10\dotnet.exe" --work-dir "..\..\.git\verify"
```

测试用 FreshRoot initialize-db 建新库，写入一次性账号、中文角色、修订号、JSON 与二进制设置，备份后在第二个新集群恢复并逐项比对；另检验拒绝覆盖已有备份、拒绝拿源库作恢复目标、损坏备份在新建目标前即拒绝、原测试库数据不变。两套 PostgreSQL 实例全部只监听本机并在结束后停止。真实玩家数据库、真实玩家文件、Ubuntu 主机和公网均不参与这项测试。
