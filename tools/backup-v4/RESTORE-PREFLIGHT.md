# 100 V4 独立离线恢复预检（不是恢复）

## 三层验证，不要混淆

1. GM 的超级管理员备份清单只检查受信私有目录中的 manifest 与归档长度；没有读取整个存档，没有验证 SHA，不提供下载、删除、执行备份或恢复。
2. 本目录新增 `restore_preflight.py`，由本机管理员在维护时明确选择自己的已完成归档和未来的隔离演练目标。它是**纯离线预检**，不连接或启动 PostgreSQL，不执行 SQL，完全不创建目标目录/数据库，不写或修改归档。成功表示目前可进入后续隔离演练的候选条件。
3. `pg_backup.py restore-drill` 是既有的实际独立集群演练工具，不是本次预检命令。执行它仍须另行评估来源可信、空间、权限、连接、版本及停服边界；本轮没有执行真实存档恢复，不能替代业务接管、登录、副本及跨网络验收。

## 支持范围与检查

- 此入口仅接受 FreshRoot PostgreSQL（`ELF_STORE=postgres`）的 `freshroot-pg-backup-v1` 完整包：恰有 `manifest.json` 和 `save.pgdump`（自定义格式），不是普通 SQL、文件模式或任意 zip。文件模式明确拒绝；旧版缺少当前 V4 账号凭据/审计表或永久批量物品 receipt 台账的备份也拒绝作为当前 V4 候选，须另走受控旧库迁移演练。
- 只接受管理员显式给定的绝对本机路径、不允许 `..` / UNC / 设备路径 / 链接 / 重解析点 / 硬链接；Windows 要求备份目录、两个文件和目标父目录的 NTFS 所有者及 DACL 只允许当前身份、SYSTEM、Administrators（OWNER RIGHTS 仅在合法所有者边界内）。Linux 要求受支持的本地挂载、所有者独享权限、可信目录链；Linux/真实 Ubuntu 尚未实机验收。
- 严格六字段 manifest，禁止重复或额外字段、非法长度、路径、格式、版本时间。对整个归档两次以流式计算 SHA-256，并检查读前/后目录、文件身份和长度；Windows 持只读、禁止新写入/删除共享句柄。读取前也检查文件私有权限。
- 使用可信 PostgreSQL 安装目录里的 `pg_restore --list` 核对自定义归档 TOC 中当前核心六表（`schema_metadata`、`accounts`、`characters`、`settings`、`account_credential_audit`、`gm_batch_item_receipts`）及必要表数据、主键、外键、角色名索引、序列条目；解码有界 public 结构文本（不包括表数据），检查当前 V4 必要列类型及空值约束、凭据默认值与修订检查，以及 `gm_batch_item_receipts` 四列及实际 `PRIMARY KEY(request_id)` 定义（不只验证 TOC 中约束名字）；只将 `schema_metadata` 的版本标记解码到有界内存，要求准确的 `serve100-postgresql-v1 / 1`。不解析/展示玩家记录。最后以 `pg_restore --file` 指向操作系统空设备，全归档解码后丢弃输出，不执行内容。匹配 TOC/核心列形态不等于所有约束/数据/新模块完整一致。**必须同时有 receipt 表与 TABLE DATA 条目；旧版仅五表即使基线标记仍为1也不通过。**
- 归档内源库与 pg_dump 版本、manifest 的 pg_dump、安装的 PostgreSQL/pg_restore 及用于未来演练的 initdb、pg_ctl、createdb、psql 主版本须一致；目标 postgres/pg_restore 小版本不得比归档所需版本旧。跨主版本需另行验证，预检直接拒绝。工具来自管理员自己的可信安装，不从网络下载、不执行归档中的 SQL。
- 未来演练目标必须是管理员预先独立准备的私有**空**父目录，与备份/工具目录互不包含；新名字仅允许 1–64 个 ASCII 字母、数字、下划线、连字符，以字母开始，不是设备保留名或路径。目标必须不存在，已有文件/目录、残留集群标记或其他内容都拒绝。验证前后重复检查，预检不预留名字，不输出可执行恢复命令。以后执行演练时仍要重新核对。
- SHA-256 仅用于完整性，不是数字签名或来源证明；受信管理员维护、备份必须离线/只读保管，不接受不可信来源或同所有者进程并发替换的归档，不应用于敌对文件系统。不能证明空间充足、真实恢复成功、业务数据一致、账号可登录、新建功能的数据表全部兼容或可公开上线。不要把未加密备份交给其他人、提交版本库或在日志贴密码。工具本身不会传输数据。
- 批量物品台账与同一份库存必须来自同一一致性备份；预检只证明归档中包含 receipt 表结构、实际主键、数据条目可完整解码，不证明所有历史 receipt 都存在或档案时点最新，也不查询/展示实际 receipt 行。恢复到旧时点或混入其他时点库存/台账可能破坏幂等。未来恢复/业务接管前必须独立核对停服边界、已提交/未知的请求ID、存档与账本同快照并完成演练；不允许只恢复库存或跳过账本。旧版 `pg_backup.py restore-drill` 的基本三表检查不能替代此新版预检，必须先独立核验新门槛。

## 使用方式

Python 3.10+，先用系统管理员方式准备备份和独立空演练父目录的私有权限。以下路径均为占位示例，不是已有实际用户数据。

Windows：

```powershell
python -I -B tools\backup-v4\restore_preflight.py --store postgres `
  --pg-bin "E:\ServerCN100\PostgreSQL\bin" `
  --bundle "X:\private-backups\REPLACE_WITH_COMPLETED_BUNDLE" `
  --target-root "X:\private-empty-drill-parent" --new-name "Drill01"
```

Ubuntu 候选（实际 PostgreSQL 主版本及目录按本机安装调整，目标父目录须预先私有且为空）：

```bash
python3 -I -B tools/backup-v4/restore_preflight.py --store postgres \
  --pg-bin /usr/lib/postgresql/16/bin \
  --bundle /var/backups/elf-private/REPLACE_WITH_COMPLETED_BUNDLE \
  --target-root /srv/elf-empty-private-drill-parent --new-name Drill01
```

退出码 0：`status=offline-candidate`，归档摘要/完整解码和当前必需结构检查通过，目标当前空且隔离；`targetCreated=false`、`databaseConnected=false`、`restoreExecuted=false`，`batchReceiptTableShapeVerified=true` 且 `batchReceiptHistoryCompletenessVerified=false`。退出码 1：`status=blocked`，提供短原因码，如 `CHECKSUM_MISMATCH`、`FRESHROOT_TOC_MISSING`、`FRESHROOT_SCHEMA_MISMATCH`、`FRESHROOT_BASELINE_UNSUPPORTED`、`BATCH_RECEIPT_KEY_MISMATCH`、`VERSION_MISMATCH`、`TARGET_EXISTS`、`TARGET_NOT_EMPTY`、`ACL_UNSAFE`、`STORE_UNSUPPORTED`。不输出账号、密码、归档哈希、绝对数据路径或 SQL；未知本机访问错误亦保守阻断。CLI 参数错误退出码 2。无论成功失败都没有修改和恢复操作。

## 可重复隔离验收

在新整合副本根目录运行：

```powershell
python -B -X utf8 tools\backup-v4\verify_restore_preflight.py --pg-bin "E:\ServerCN100\PostgreSQL\bin"
```

真实 Windows PostgreSQL 17.11 测试：仅新建一次私有临时目录和动态回环 PG，采用当前 FreshRoot 源码中的 DDL 与人工虚拟账号、角色、二进制设置及一条人工 receipt 夹具（不是实际发放）生成真实归档；再生成错误版本、缺失 V4 列/表、缺失 receipt TABLE DATA、同名错误 receipt PK、错误 receipt 列类型的真实归档。停止且确认临时端口关闭后才运行所有离线检查。额外覆盖篡改归档、重算 SHA 仍破坏压缩数据、仅 TOC/结构/标记仍可读但完整账号数据或 receipt 账本流解码失败、重复/错误 manifest、UNC/链接/硬链接、错误模式/版本、非法目录、非私有 ACL、已有目标/非空父目录、CLI 退出码和敏感输出检查。只操作新临时夹具，最后检查目标仍空、原生成归档逐字节未改、所有临时目录/数据/凭据自动清理。未访问真实玩家或真实备份，不起固定端口、不执行任何恢复；该真实 Windows 验证不替代真实 Ubuntu 部署验收。
