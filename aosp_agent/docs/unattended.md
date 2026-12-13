# 无人值守运行

`run-patches` 接收一次四字段 JSONL 和一份服务器配置，使用现有 project-first 流程逐案执行。环境准备、预算、候选、验证和恢复记录仍保存在同一批次目录中。阶段 5 的完整 20 案正式验收由使用者另行执行，本轮不执行；这里的使用说明和本地测试不表示正式验收已经通过。

## 环境和配置

需要 Linux、Git、Python 运行环境，以及支持 user namespace、mount namespace 和 OverlayFS 的主机。入口通过 `unshare` 创建私有挂载命名空间；源码、构建输出和临时目录使用独立持久 upper。无法建立或核实隔离时明确阻塞，不回退到修改共享 checkout。目录必须互不覆盖，尤其不能把缓存或隔离层放入源码、构建输出目录。

复制 [server.example.json](server.example.json)，将路径和模型提供方改为本机配置。示例不包含真实账号、凭据或案例答案，默认关闭编译。运行账号需要事先完成模型认证。`credential_reference` 只记录环境或既有 Codex 配置的引用名称，不会替你创建或导入凭据；不要将密钥写入 JSON、JSONL 或仓库。

`source_root` 是已有 AOSP 源码输入；`donor_root` 是已有 donor 对象来源；`cache_root` 保存控制器允许获取的对象；`isolation_root` 保存每案隔离层；`run_root` 保存启动器和批次证据。缺失对象只能由准备控制器从 `allowed_upstreams` 获取，模型工具仍然离线。`donor_map` 可以配置来源到本地对象目录的映射，但不能配置每案目标仓库、文件或模块。

```sh
export AOSP_AGENT_SERVER_CONFIG=/absolute/path/server.json
export AOSP_AGENT_PYTHON=/absolute/path/aosp-agent/.venv-sdk/bin/python
./run-patches --print-config
```

`--print-config` 校验并显示有效配置，不调用模型、不启动编译，也不证明服务器隔离或源码完整性已经通过。也可以每次传入 `--config /absolute/path/server.json`。入口暴露的模型、预算和目录参数可以覆盖配置；实际配置及其哈希会保存到新启动目录的 `effective-config.json`。

## 当前源码准备边界

主流程直接使用 `source_root` 指向的已有源码，在私有 namespace 中建立每案修改层及输出层；目标仓库编译版本由数据集 `target_revision` 指向的预设 manifest 决定。fs-verity、SquashFS、loop 均不是前置条件。

同一真树、同一产品的串行案例共享 `build.baseline_cache/source-checkouts/` 下的仓库检查记录。无需新增输入字段。首次无补丁的全量编译仍由环境初始化完成。升级后首次送编会建立仓库检查记录，不额外调用一次无补丁的 `m`。

| 时机 | 执行动作 |
| --- | --- |
| 首次送编或基线失效 | 对完整项目清单核对对象、HEAD 和工作区，按需在私有层补齐仓库。 |
| 每案 | 固定目标 manifest 与各仓提交。定位、补丁和编译修复首次涉及的仓库都在本案实查。未送编的案例不扫描整树元数据。 |
| 本案首次送编 | 在源码租约内核对物理真树、目标提交向量、产品、预热目录身份和文件元数据。匹配时继承其余物理仓库的 Git 核验结果。上案私有层中补入的仓库必须重新准备。 |
| 每个送编候选 | 回放当前补丁包，使用独立修改层运行无参数 `m`，核对本次退出码、撤回回执和挂载恢复。编译失败也执行恢复。 |
| 本案释放 | 卸载后再次检查物理树和输出目录身份。检查记录在送编时取走，只有验证正常结束且恢复成功才重新写入。恢复异常暂停批次。 |

在可写真树上，控制器递归读取文件元数据，包含 `.repo`、未跟踪文件、路径、设备号、inode、模式、大小、mtime 和 ctime，不跟随符号链接，不读取全部文件内容。此操作仍有目录遍历开销，受 `preparation.source_guard_timeout` 约束。请保持独占使用，避免其他程序同时更改源码。元数据指纹无法替代不可变快照，也不证明预热产物本身正确。

独立批次仍重新解析版本引用。元数据改变、缓存缺失或损坏、恢复旧任务等情况会走完整检查。未持有源码租约、使用外部 Git 对象库或切换已有仓库版本时不发布复用记录。候选、编译结果和恢复回执均不跨案复用。

从 `preparation.json` 的 `materialized` 查看本案实际核验的仓库。`source_baseline` 记录 `mode`（`full` 或 `reuse`）、继承的 `inherited_projects`、需逐案补齐的 `private_projects`、前后扫描耗时 `scan_seconds` 和 `restore_scan_seconds`、是否发布 `published` 及停用原因 `disabled_reason`（如有）。

正式产品编译在新挂载的私有源码、输出和临时层中运行。每次仍核对候选哈希、涉及仓库的版本和撤回状态，释放后核验父挂载。缺少已验证的私有构建层时保留前后完整源码审计。

runner 脚本字节、输出路径和构建参数属于构建证据。它们改变时需重新验证构建缓存；脚本内容变化本身不表示源码变化。不过现有配置恢复仍按整份配置校验，输出路径等配置变化会阻止旧任务直接恢复。这与源码证据如何复用是两件未完全解耦的事，不能修改旧记录强行续跑。

## 输入和执行

每行恰好包含四个字段。以下 SHA 是格式占位符，执行前必须替换为真实提交及其父提交：

```json
{"source_commit_sequence":["1111111111111111111111111111111111111111"],"source_parent_sequence":["2222222222222222222222222222222222222222"],"donor_repositories":["https://android.googlesource.com/platform/frameworks/base"],"target_revision":"android-12.0.0_r1"}
```

`target_revision` 指向 manifest 的 tag、branch 或 commit，不是某个目标仓库的 SHA。准备阶段将完整项目清单固定为不可变提交向量；执行过程中不重新解析移动分支。输入不能额外加入 CVE、目标仓库、目标文件、模块或参考补丁答案。

项目清单中的可变 branch/tag 优先从对应 checkout 读取本地快照。项目路径及 `.git`、`commondir` 和实际配置文件必须位于 `source_root` 内；本地任意 remote 名称的 HTTPS URL 还须与 manifest 项目来源匹配，比较时归一化末尾 `.git`。控制器先精确枚举 branch/tag 名称，再解引用 tag；同名歧义直接拒绝，不能忽略坏 ref 后选择另一个。所有本地 Git 命令禁止网络和惰性对象获取，每条最多 3 秒、stdout/stderr 合计 64 KiB。

本地来源不可信、ref 缺失或无法可靠解析时，才从允许的 HTTPS 上游精确查询 `git ls-remote` 广告，单次最多 30 秒、64 KiB。记录注明本地来源或远程广告、完整 ref、OID 和观测时间；本地结果是冻结时看到的本地快照，不承诺上游最新。两种路径都不导入未选中目标项目的对象，也不证明 OID 是 commit 或 tree/blob 已齐备；选择该项目后才物化并严格核对类型、完整性及 checkout 的固定提交。开启产品编译时，完整固定向量须由本案核验与有效的基线记录共同覆盖。

一次批次冻结中，所有 manifest 按 `(origin, requested_revision)` 共用结果，包括失败结果；resume 使用已保存的固定向量，不重新解析。比如三行输入共有 1048 个待解析的来源/ref 对，且全部本地命中，只需 1048 次本地探查，不逐行重复三轮；本地探查后再回退远程的对会另计一次远程查询。完整固定 SHA 不需要解析 ref。独立新批次重新观测本地 ref，并仅在必要时查询远程。`allow_fetch: false` 禁止远程广告和对象获取，仍允许可信本地 ref 解析；需要的固定对象缺失时明确阻塞。

```sh
./run-patches cases.jsonl --config /absolute/path/server.json
```

入口串行处理各行。输出包含 `record` 指向的 `batch-status.json` 和 `launcher` 指向的启动器状态。只检查准备和发现、不调用模型时使用 `--inspect-only`。四字段自动产品编译需要 `build.enabled=true` 且 `agent.auto_validation=true`（未指定时使用程序默认值 true），统一使用产品默认目标。`auto_validation=false` 会关闭自动验证计划；专项 harness 手动调用构建的结果不能证明这个自动入口已经完成构建。

## 默认预算

这些是当前默认值；实际运行以 `effective-config.json`、`execution-budget.json` 和 `effective_stage_limits` 为准。

| 范围 | 默认值 |
| --- | --- |
| 单次模型调用超时 | 900 秒（初始只读回合超时支持最多 1 次瞬态重试） |
| 调查轮次、最多项目数 | 3 轮、12 个项目 |
| 定位、影响判断、候选修改 | 3 次、3 次、受控产品编译 6 次（其他方式 8 次）。候选额度跨仓库和轮次累计 |
| 整案执行、调查时限 | 默认均为 14400 秒 |
| 单案工具操作、模型工具 I/O、模型调用、报告纠错 | 默认分别最多 1,000,000 次、64 GiB、512 次、128 次。可在配置中调整 |
| 单案输出、整批输出 | 单案默认 256 MiB，整批上限由 `batch_limits.max_output_bytes` 显式配置 |
| 单案准备阶段总时间 | 最多 7200 秒，覆盖查询、对象准备等受控 Git 操作 |
| 准备本地命令 | 未指定独立超时的命令默认最多 60 秒 |
| 准备对象获取 | 最多 128 次 fetch，每次最多 300 秒 |
| 准备 ref 解析 | 本地探查与远程查询合计最多 4096 次，与 fetch 独立计数 |
| 本地 ref 探查 | 每条 Git 命令最多 3 秒、stdout/stderr 合计 64 KiB；一次探查最多 3 条命令 |
| 远程 ref 广告 | 单次最多 30 秒、stdout/stderr 合计 64 KiB |
| 准备缓存与空间 | 单次 fetch/快照文件 4 GiB、缓存 32 GiB、最少剩余 2 GiB |
| 终态重试 | 最多 1 次，仅符合条件的模型超时；不重置已用额度 |

通过 `batch_limits` 可显式设置整批模型调用数、执行时间、输出上限及最低磁盘空间。默认只保留全局最低磁盘空间保护。`agent.max_read_bytes` 约束受控 ToolIO 中模型工具的 Git 捕获、文件读取、请求和回复的实际字节，包含失败与重试。未使用 ReadBudget/ToolIO 的控制器 Git 仍计入整案 `tool_operations`，直接捕获的字节用于统计。暂停调查计时期间，整案操作额度仍生效。

`preparation-budget.json` 按输入行持久保存 `ref_queries`、`local_ref_queries`、`remote_ref_queries`；前者等于后两者之和，由单案 `preparation.max_ref_queries` 限制。进入一次本地探查或远程查询前分别扣 1，失败也计数；本地探查后回退远程合计扣 2。各行可复用已固定的目标快照和成功引用记录。解析额度耗尽的行保留原错误码，同目标后续行仍可用自己的额度。准备时间与对象获取次数也按行累计，远程单次时间还受 `fetch_timeout` 约束。

`preparation.local_command_timeout` 是正整数秒，默认 `60`；大型源码树的独立构建配置可显式设为 `120`，仍执行完整的干净状态检查。它只适用于未指定独立超时的准备命令；本地 ref 的 3 秒、远程广告的单次超时、`fetch_timeout` 和切换提交的 120 秒仍优先使用各自的显式限制。所有命令继续受剩余准备时间和已激活的整案时间预算约束；该配置随有效配置及其哈希保存，恢复时不能换值刷新额度。

可选的正整数秒配置项 `preparation.ref_query_timeout` 默认 30，另受 `fetch_timeout` 和剩余准备时间限制。只在超时时重试一次只读的远程广告查询，按实际尝试逐次扣除 ref 额度。可选的 `preparation.source_guard_timeout` 用于控制器和构建事务的只读 Git 源码审计。设置后单次超时允许重试一次，仍执行完整源码前后比较、受剩余预算和恢复期限限制。缺省保留原审计时限及重试策略。

准备层使用自己的局部 ToolIO。在整案账本激活后，每次 Git 执行也会扣一次工具操作，并继承现有 I/O 额度，准备过程不计调查时长。准备账本绑定原批次输入和行号。恢复沿用该行的 ref、fetch、准备时间、模型及产物额度。原账本缺失时明确阻塞。示例配置使用迁移默认预算并关闭编译，完整构建验证可使用单独配置。

## 启用固定产品整树增量编译

先完成迁移配置，再把 `build` 替换为经过核对的服务器构建配置。例如：

```json
{
  "enabled": true,
  "runner": "/opt/aosp-agent/scripts/module-build-r760.sh",
  "product": "sdk_phone_x86_64",
  "variant": "userdebug",
  "arch": "x86_64",
  "build_system": "build system from the fixed manifest vector",
  "toolchain": "compiler prebuilts from the fixed manifest vector",
  "host": {
    "kind": "host",
    "identity": "operator-maintained-build-host-profile-v1",
    "tools": {"bash": "/bin/bash", "git": "/usr/bin/git", "python": "/usr/bin/python3"}
  },
  "identity_files": {},
  "environment": {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
  "output_root": "/srv/aosp-build/output",
  "tmp_root": "/srv/aosp-build/tmp",
  "baseline_cache": "/srv/aosp-build/baseline-cache",
  "baseline_timeout": 1800,
  "compatibility_mappings": []
}
```

这些目录必须与源码、缓存、隔离层、运行记录及彼此均不重叠。构建程序、工具、主机身份和额外配置输入必须由服务器管理员声明；外部脚本或配置文件用 `identity_files` 记录。容器配置使用 `kind: "container"` 并提供固定 `image_digest`。`HOME` 强制位于 `tmp_root/home`；不能改为真实用户主目录。受控环境不继承模型密钥或任意环境变量。

环境身份包含完整固定项目向量、manifest、受控覆盖项、产品、variant、架构、工具链、构建脚本、控制器源码和已声明主机工具身份。编译前核对完整清单。真树中清单外的额外 checkout 会阻塞构建。

在干净的目标源码树上用配置中的产品、variant 和 `OUT_DIR` 运行一次无参数 `m`，把成功产物保存在 `output_root`。同一版本和产品的候选共享这份预热输出下层。每次验证在新的私有层内施入完整候选包，执行无模块参数的 `m`，记录退出码，逆序撤回并检查相关仓库，随后释放本次构建的修改层。输出层选择依据记录在验证目录的 `environment.json` 中。

- `matching_checkout` 表示现有仓库均与目标版本匹配，沿用预热输出下层。
- `same_manifest_additions` 表示物理树与目标的 manifest 提交一致，仓库清单与磁盘匹配，所有已有仓库保持原版本，只有原本不存在的路径在本案中新增检出。允许把这些新增源码作为增量输入。`matches_checkout_at_entry` 仍为 `false`，实际挂载结果看 `reused_parent_output`。
- `empty` 表示已有仓库换版、派生版本不同或无法证实上述条件，使用空输出层。

`product_build_returncode` 记录本次构建进程的退出码，`product_build` 取 `PASS` 或 `FAIL`。交付还会核对候选身份、回放和恢复回执。原始日志随验证记录保存。编译结果只描述所选产品，补丁的语义覆盖仍由补丁阶段核验。

必要完整性审计有固定的 `audit_grace`：从首次整案硬限耗尽开始，最多 120 秒和 20000 条获准只读审计命令，两者均需满足。这是持久的墙钟截止时间和累计次数，跨 resume 不刷新；不能配置成无限，也不能用于写入、模型调用、修补、新调查或编译。`BatchBudgetExceeded` 等整批阻塞仍然生效，不会被这项宽限捕获或绕过。

旧版 Android 12 主机工具可能依赖 `libncurses.so.5` 和 `libtinfo.so.5`。预热前应核对工具在实际受控环境下能否加载这些依赖。初始化失败会单列环境原因，不消耗编译返修次数。

### 补丁质量与编译返修

`agent.candidate_attempts` 控制每案模型写入总数。使用默认六次额度时，单仓初稿和质量返修合计最多四次。hunk 声明、供体改动、守卫和语义问题合并反馈。过检、同版同问题重复出现或到达上限时，选择已通过范围检查和回放的最佳候选。多仓共用计数器，先为其他仓库预留首稿写入，按完整版本组合编译。只读检查和编译不消耗写入额度。没有可施入的版本时记录 `NO_APPLICABLE_CANDIDATE`。

编译失败且确认撤回后，`compiler_repairs` 保存对应候选和本次编译诊断。模型在同一范围内修改补丁，后续质量检查只更新评分。首次编过即交付该版，未用的写入次数都可以用于编译返修。环境初始化失败、磁盘耗尽或撤回异常单列，不能当作模型修补依据。

在已授权文件中修改只读依赖区时，系统拒绝该稿。仅在隔离工作区可验证地恢复后，才会反馈越界位置和允许修改的范围并在原预算内重试。需要扩展范围时重新定位和审查。真树、隔离或恢复状态无法确认时，暂停批次。

整树编译批次按 `results` 查看每行的 `result` 和 `reason`，按 `result_counts` 查看汇总。单案以外层 `row-*/run.json` 为准。交付稿只取有评级结果中的 `patches`。已通过编译的补丁按质量分级，`HIGH` 表示证据充分，`MEDIUM` 表示核心已证但仍有复核风险，`TENTATIVE` 表示待补证，`LOW` 表示有明确反例、冲突或实质遗漏。编译通过和返修次数不参与质量评级。

未生成有效稿、最终编译失败、回执无效或恢复未确认均为 `FAILED`，原因分别记录。可安全留存的失败稿位于 `diagnostic_candidate`，仅用于排查，不计入交付或评级。已确认无需修复的案例显示 `NOT_NEEDED`。批次 `COMPLETED` 仅表示调度已结束。

正式产品编译始终使用案例请求的完整 manifest。旧配置中的兼容映射不参与此入口的版本选择。

## 查看状态与恢复

使用启动器输出的实际路径查询批次或单案：

```sh
"$AOSP_AGENT_PYTHON" -m aosp_agent status --record /absolute/path/batch-status.json
"$AOSP_AGENT_PYTHON" -m aosp_agent status --record /absolute/path/row-0001/run.json
"$AOSP_AGENT_PYTHON" -m aosp_agent status --record /absolute/path/row-0001/run.json --details
```

状态同时给出保存的状态和实际 lease/process 状态。不要仅凭旧 `RUNNING` 字段判断任务仍在运行。原始模型事件、报告拒绝、工具读取、预算、候选历史和基线/候选构建记录都由批次与单案记录指向，不能用最终一行状态替代原始证据。

无人值守批次必须通过相同隔离入口恢复：

```sh
./run-patches --config /absolute/path/server.json --resume /absolute/path/batch-status.json
```

恢复先核对源状态、候选、配置、预算、固定对象、旧进程和 checkpoint 协议。代码哈希也必须与原记录一致；代码发生变化或旧记录缺少兼容元数据时明确阻塞，不篡改旧记录强行恢复。需要比较新代码或调整硬限时，用原四字段输入启动独立新批次，保留旧证据。独立新任务有新预算和新结果身份，不能将它称为原任务续跑。

单案输入、影响证据、补丁生成或已确认恢复的构建环境失败，会记录该案结果并继续后续案例。认证、余额、模型不可用、整批硬限、磁盘不足、活跃源 lease 或无法核实源码/子进程恢复属于共享故障，会暂停批次。先排除共享故障并检查恢复凭据，再显式恢复。

正常取消会请求停止当前工作并进入有时间上限的收尾；取消状态本身不是源码或子进程恢复成功的凭据。若恢复、旧进程或 lease 仍无法核实，后续 resume 继续阻塞；应检查记录中的具体原因，不能只因进程已退出就删除 lease 或强行续跑。

`PATCH_UNVERIFIED` 表示候选已保存但验证不足；`build_validation`、`review_status` 和 `delivery_status` 分开表达构建、复核与交付准备状态。即使 `VALIDATED`，也不表示完成设备运行时安全证明。
