## 1. 部署方式

### 前置条件

- Rust 工具链（本地直跑；开发/门禁为 `rust-toolchain.toml` 声明的 nightly，构建下限见 §7.13）或容器运行时（compose 部署）。
- Matrix 账号 + Homeserver（审批与 Bot token）。
- 生产建议 TPM 2.0 芯片；无硬件的开发机见下方 `VEIL_ALLOW_MOCK_TPM` 说明。

### 环境变量表

进程 env 的允许读取面（配置过滤集合 ∪ Config 外直读）恰为下表各具名变量。按端口选择上游的变量
（`LLM_` 前缀加端口，如 `LLM_8878`）不在读取面内：其进程 env 置位仅启动期 `warn`，请改用配置文件
`[llm.upstreams]`。白名单之外的进程 env 不影响生效配置（生效配置即 `Config`）：其中属文件专属清单者置位仅启动期
`warn` 并指引改用 `VEIL_CONFIG_FILE`，其余名一律不读取（例外见下方四条）。白名单内的配置概念维持
`env 显式 > 文件 > 内建默认`；`VEIL_CONFIG_FILE` 只从进程 env 读取，不作为文件内可声明键。Fail-closed
约束：配置文件非法（缺失/语法/未知键/权限）拒启动、自定义 PII 规则文件缺文件或解析失败拒启动、无硬件 TPM 且未显式放行拒启动；Matrix 三要素与管理 token 均可缺省——缺省即关闭对应功能（不拒启动）。

| 变量 | 默认 | 说明 |
|:-----|:-----|:-----|
| `VEIL_CONFIG_FILE` | 空（不加载） | 引导变量：可选 TOML 配置文件路径；trim 后非空时 fail-closed 加载，见下方「配置文件层（TOML）」子节 |
| `RUST_LOG` | `warn` | 日志层直读（早于配置加载）：`EnvFilter` 指令，支持 per-target 过滤；非法指令回退默认并在 stderr 说明一行。不进入 `Config`、不参与配置校验 |
| `HOME` | 进程环境 | 审计策略 `$VAR`/`~/` 展开快照使用（`HOME` 单列 + 全量 vars，见下方例外①）；仅文本展开，不回写配置 |
| `VEIL_ALLOW_MOCK_TPM` | 未设置（硬件强制） | TPM 层直读：仅 trim 后等于字面 `1` 放行 Mock TPM，其余值仍走硬件门禁 fail-closed；专供无硬件开发机与 CI，生产禁用（见下方指引） |
| `MATRIX_ACCESS_TOKEN` | 空（可选） | Matrix Bot access token（密钥注入）；缺省即关闭 Matrix 通知/审批，不拒启动 |
| `OBSERVABILITY_ADMIN_TOKEN` | 空（可选） | `/_admin` 鉴权 Token，须独立（不得复用 `MATRIX_ACCESS_TOKEN`），建议 ≥32 字符（不足仅 warn 告警）；缺省或置空即 `/_admin*` 全 404，不拒启动（密钥注入） |
| `VEILCTL_SECRET` | 空（兼容模式） | 三因子之部署密钥（密钥注入）；为空即兼容模式（写端点仍 fail-closed） |
| `VEILCTL_BINARY_HASH` | 空 | 直调哈希门禁（密钥注入）：置位时拒绝调用方冒用 veilctl 自身哈希的直调（`caller_hash == VEILCTL_BINARY_HASH` → 403）；为空时该检查兼容跳过，与 `VEILCTL_SECRET` 无联动 |
| `PII_VALUE_SAMPLE_HMAC_KEY` | 空 | 值级采样 HMAC key（密钥注入）；未设退化为 SHA256 |

- compose 专用变量 `PORT_8877`/`PORT_8878`/`PORT_8879`/`TPM_HOST_PATH`/`DB_HOST_PATH` 不经二进制读取，属**容器编排层专用、非二进制读取面**（见 `docker-compose.yml`）。
- `PROXY_ADMIN_TOKEN` 只被 `veilctl reload` 客户端读取（用作 `X-Admin-Token` 头），**不是** veil 进程 env，不在上表 9 项白名单内；在服务端进程置位不改变任何配置或行为。
- 「未列出的变量二进制不读取」的例外（仅此四处，均不影响 `Config` 生效值、亦不入白名单）：① 审计策略 `$VAR`/`${VAR}`/`~/` 展开快照——`src/service/audit/policy.rs::capture_process_env` 于策略加载时快照进程 env（`HOME` 单列 + 全量 vars），供命令文本展开（`src/service/audit/normalize.rs`）与 `~/` 家目录展开（`src/service/audit/rules.rs`）使用，结果只参与审计判定、不回写配置；② 依赖层进程 env（如 reqwest 系统代理 `HTTP(S)_PROXY`，按依赖默认行为，非本仓代码）；③ 测试期 `std::env::temp_dir`（非生产路径）；④ **已删除会话配置名的 fail-closed 预扫描**——`PII_SCOPE_KEY_HEADER` 与 `PII_SCOPE_PREV_ID_MAX_ENTRIES` **不是可读配置面**：二者在进程 env 非空置位时启动 fail-closed 拒启动，错误信息指名该变量与替代文件键（分别为 `[session].headers` / `[session].alias_max_entries`），不进入白名单/迁移清单锁步集合。该预扫描在 `filter_process_env` **之前**读取原始 map；`Config::load_from`/`load_from_with_file` 不重复检查。

### 配置文件层（TOML）

除上表白名单 env 外，可用一份 TOML 配置文件补充配置。进程 env 收敛后：**白名单概念**维持优先级
`env 显式 > 文件 > 内建默认`；**配置专属概念（文件专属清单内者）**的进程 env 面不存在，唯一来源即本文件，
优先级为 `文件 > 内建默认`。

- 引导变量：`VEIL_CONFIG_FILE` 指向文件路径，仅从进程 env 读取、不可写入文件（文件内声明 `veil_config_file`
  按未知键拒启动）；trim 后非空才加载，未设置（或仅空白）时不读盘，生效配置为「白名单 env + 内建默认」基线。
- fail-closed：已设置引导变量时，文件缺失/不可读/非普通文件/超过 1MB/TOML 语法错误/未知键/类型错误/
  枚举空串或集合外取值/正整数越界一律拒绝启动，错误信息指名 `VEIL_CONFIG_FILE`；空文件合法（等价于无文件覆盖）。
  文件值并入后复用与 env 完全相同的 `Config::load_from` 校验链，不因来源为文件而放宽。
- 合并优先级：每个**白名单**概念按 **env 显式名集合**（规范名 ∪ 存活别名）判定，集合内任一变量非空（trim 后）
  即 env 胜并记一条冲突 warn；否则取文件声明值；两处皆缺取内建默认。**文件专属**概念的进程 env 面恒空，文件恒胜。
  文件不引入新概念：下表每个键都对应一个白名单 env 名或一个文件专属概念；例外为三处声明式结构化分节
  ——`[llm.upstreams]`（按端口展开为 `LLM_<port>`）、`[llm.targets]`（文件专属上游目标覆盖，无 env 对应源，见下）与 `[command]`（文件专属下游命令配置，见 command-api 规格）
  ——以及八个文件专属标量键 `request_log.enabled`/`request_log.retention_days`/`session.headers`/
  `session.alias_max_entries`/`session.auto_idle_secs`/`session.auto_max_entries`/
  `credential.approval.lease_secs`/`credential.approval.lease_max_uses`（无 env 对应源，
  进程 env 置位不生效；`session.*` 经 `FileLayerOutcome.session`、`credential.approval.lease_*`
  经 `FileLayerOutcome.credential_approval` 直达 `Config`，不参与逐键合并）。
- 过滤边界：白名单过滤只作用于 `Config::from_env` 收集到的**进程 env**；`Config::load_from(&HashMap)` 与文件层
  「映射为规范名后注入」的通道**保持不变**（文件值到达 `Config` 的唯一路径即该注入），故测试/脚本经 map
  注入的键不受过滤影响。
- 审计 mode 层级：配置文件 `[audit].mode` > `[audit].policy_file` 所指策略文件的 `mode` > `off`
  ；配置文件 `mode` 视同显式，不得被策略文件的 `off` 静默降级为关闭审计。
- 键裁决只有一条口径：`FileConfig` 各分节 `deny_unknown_fields`。任何未登记的分节或键名与任意未知键
  同形，一律 fail-closed 拒启动并在错误中指名该键；不存在遗留键别名表、静默归一，也不存在新旧键并存
  优先级。唯一例外是 `[pii_scope]` 下两个已删除会话键的**定向预扫描**：错误额外指明替代键
  `[session].headers` / `[session].alias_max_entries` 与去重后的完整建议 `headers = [...]` 数组
  （预扫描先于 `toml::from_str`，其余未知键仍由 `deny_unknown_fields` 裁决）。
  env 侧同样不做别名：不在白名单的名字一律不读取、不生效、无提示（两个已删除会话规范名的
  fail-closed 例外见「环境变量表」例外④）。
- 密钥类文件权限门禁：文件声明 `matrix.access_token`/`admin.token`/`storage.veilctl_secret`/
  `storage.veilctl_binary_hash`/`redaction.value_sample_hmac_key` 任一键时，Unix 下要求 `mode & 0o077 == 0`（即 `chmod 600`），
  否则拒绝启动并给出修正指引；env 覆盖不豁免该门禁（密钥文本已落盘）。非 Unix 平台该检查不适用。
  密钥类键建议继续走 env 注入。
- env-only 例外（不参与文件层，写入即未知键拒启动）：`RUST_LOG`、`VEIL_ALLOW_MOCK_TPM`、`HOME`
  与 compose 专用变量（`PORT_8877`/`PORT_8878`/`PORT_8879`、`TPM_HOST_PATH`、`DB_HOST_PATH`）。
  审计 `$VAR`/`~/` 展开仍快照进程 env，不注入文件值。
- 示例：`examples/veil.toml`（各分节代表键 + 中文注释；不含密钥类键，`0644` 权限即可加载）。

文件 schema 键表（TOML 分节写法；键集由锁步测试与 `src/config/file_layer/mod.rs` 的封闭映射表逐项绑定，
`llm.targets`/`command`/`server` 为文件专属键根，`request_log.enabled`/`request_log.retention_days`/`session.headers`/`session.alias_max_entries`/`session.auto_idle_secs`/`session.auto_max_entries`/`credential.approval.lease_secs`/`credential.approval.lease_max_uses` 为文件专属标量键（均无 env 对应源，增删须同步本表）。`server` 根下仅 `listen_addr` 属纯文件专属，`server.surface_mode` 有 env 映射（`VEIL_ENTRY_MODE`），故两者分别成行；

| 文件键 | 规范 env 名 | TOML 类型 | 说明 |
|:--|:--|:--|:--|
| `server.surface_mode` | `VEIL_ENTRY_MODE` | enum `full`/`llm_only` | 暴露面模式；只接受这两个规范拼写，集合外取值拒启动；不改变任何审批口径 |
| `admin.enabled` | `ADMIN_ENABLED` | bool（正向） | `true` 才挂载 `/_admin*`；缺省 `true`。极性反向于旧 `auth.observability_disable`（旧 `true` = 新 `false`） |
| `admin.token` | `OBSERVABILITY_ADMIN_TOKEN` | string | `/_admin` 鉴权 token，建议 ≥32 字符且不得与 Matrix token 相同；密钥类（须 0600）；为空即 `/_admin*` 全 404 |
| `matrix.homeserver` | `HOMESERVER` | string | Matrix homeserver URL（概念可选：缺失即关闭 Matrix 通知/审批，不拒启动） |
| `matrix.room_id` | `ROOM_ID` | string | Matrix 审批房间 ID（概念可选：同 homeserver） |
| `matrix.access_token` | `MATRIX_ACCESS_TOKEN` | string | Matrix Bot access token；密钥类（须 0600）；概念可选（缺失即关闭 Matrix 通知/审批） |
| `audit.mode` | `AUDIT_MODE` | enum `off`/`block`/`approve` | 见上方审计 mode 层级；`approve` 须配 `approval_whitelist` |
| `audit.timeout_secs` | `AUDIT_TIMEOUT_SECS` | u64 | 审批超时秒数；须 ≥1，禁止落在 110-130 竞态区间 |
| `audit.approval_whitelist` | `APPROVAL_WHITELIST` | array of string | 审批人 MXID 列表，数组按逗号连接为 env 值；空白名单＝不过滤；Matrix 面启用时启动期以裸 stderr 告警（`RUST_LOG=off` 也输出）；生产部署必须显式配置 |
| `audit.policy_file` | `AUDIT_POLICY_FILE` | string | 审计策略文件路径；其 `mode` 低于配置文件 `mode` |
| `audit.hold_max_bytes` | `AUDIT_HOLD_MAX_BYTES` | u64 | 审计 hold **载荷字节**上限；须 ≥1，默认 1MiB。与帧数维度相互独立 |
| `audit.hold_max_frames` | `AUDIT_HOLD_MAX_FRAMES` | u64 | 审计 hold 暂存 **tool 帧数**上限；须 ≥1，默认 65536。帧数预算不得由字节预算隐式推导 |
| `credential.default_decision` | `AUTO_APPROVE` | enum `allow`/`deny`/`pending` | 未声明 `allow_mode` 的条目取用时的缺省裁决（`allow`→放行、`deny`→拒绝、`pending`→Matrix 审批）；内建默认 `allow` |
| `credential.approval.block_wait` | `CREDENTIAL_BLOCK_WAIT` | bool | 凭据审批 300s 阻塞双模开关 |
| `credential.approval.lease_secs` | `（文件专属）` | u64，`0`=禁用 | 未注册审批短期租约时长（秒，文件专属，无 env 对应源）；缺省 `0` 禁用，>0 启用；仅 `unenrolled_default_pending` 审批 `✅` 且成功取库后签发 |
| `credential.approval.lease_max_uses` | `（文件专属）` | usize | 单个租约最多命中次数（文件专属，无 env 对应源）；须 ≥1，缺省 `8`；`0` 或负数 fail-closed 拒启动 |
| `credential.authorization.ttl_secs` | `AUTHORIZATION_TTL_SECS` | u64，`0`=无期限 | 授权窗口长度（秒）；到期转审批，不自动吊销 |
| `credential.vault_backend` | `VEIL_KEEPASS_BACKEND` | enum `real`/`mock` | 凭据库后端；`mock` 仅 CI 逃生（生产禁用） |
| `request_log.enabled` | `（文件专属）` | bool | 请求记录总开关（文件专属，无 env 对应源）；缺省 `true` |
| `request_log.retention_days` | `（文件专属）` | u64，`0`=不清理 | 请求记录保留天数（文件专属，无 env 对应源）；缺省 `7` |
| `storage.data_dir` | `DATA_DIR` | string | sqlite/审计日志父目录；派生 `db_dir`/`tpm_dir`/`caller_registry_path` |
| `storage.db_dir` | `DB_DIR` | string | kdbx 库目录（缺省 `<data_dir>/db`） |
| `storage.tpm_dir` | `TPM_DIR` | string | TPM 密封目录（缺省 `<data_dir>/tpm`） |
| `storage.caller_registry_path` | `CALLER_REGISTRY_PATH` | string | 调用方注册表路径（缺省 `<data_dir>/caller_registry.json`） |
| `storage.veilctl_secret` | `VEILCTL_SECRET` | string | 三因子之部署密钥；密钥类（须 0600） |
| `storage.veilctl_binary_hash` | `VEILCTL_BINARY_HASH` | string | 直调哈希门禁；密钥类（保守纳入门禁，须 0600） |
| `llm.default_upstream` | `LLM_UPSTREAM` | string | 缺省上游 URL |
| `llm.timeout_secs` | `HTTP_TIMEOUT_SECS` | u64 | 非流/Dialog 上游整体超时秒；须 ≥1 |
| `llm.pool_max_idle_per_host` | `HTTP_POOL_MAX_IDLE_PER_HOST` | usize | 每主机空闲连接上限；须 ≥1（容器容量语义，非时长/字节预算） |
| `llm.pool_idle_timeout_secs` | `HTTP_POOL_IDLE_TIMEOUT_SECS` | u64 | 空闲连接保活秒；须 ≥1 |
| `llm.nonstream_max_bytes` | `NONSTREAM_MAX_BYTES` | u64 | 非流对话响应体上限（软限，严格 `len >` 即 502）；须 ≥1，默认 8MiB |
| `llm.sse_frame_hard_bytes` | `SSE_FRAME_HARD_BYTES` | u64 | SSE 单帧/单行硬上限；须 ≥1，默认 8MiB，超限 fail-closed 并合成终止帧 |
| `llm.upstreams` | `LLM_<port>` | table（端口字符串 → URL） | 按入口端口逐键合并，与 env 互不整表覆盖；端口须为合法 u16；每个端口键各派生一条专用监听（见「端口语义」子节） |
| `llm.targets` | `（文件专属）` | table（目标键 → 目标） | 上游请求头/请求体参数覆盖（文件专属，无 env 对应源）；目标内键为 `headers`/`params`/`override_existing`/`user_agent`/`drop_headers`/`header_replace`；目标键、硬拒清单、保留键、三段语义与条件替换见下 |
| `pii_scope.mode` | `PII_SCOPE_MODE` | enum `request`/`conversation` | 会话级关联开关 |
| `pii_scope.ttl_secs` | `PII_SCOPE_TTL_SECS` | u64 | 会话条目空闲 TTL 秒；须 ≥1（`0` 拒启动） |
| `pii_scope.max_conversations` | `PII_SCOPE_MAX_CONVERSATIONS` | usize | PII 会话条目上限；须 ≥1 |
| `session.headers` | `（文件专属）` | array of string | **唯一**会话头链（有序，首个合法非空值胜出；PII 作用域、请求记录与 `$conversation` 共用）；非空数组，每项须为合法 HTTP 头名，大小写归一后不得重复；拒绝保留鉴权/传输头（含 `cookie`）与 `x-opencode-parent-session-id`/`x-session-affinity`/`x-session-id`；缺省 `["x-veil-conversation-id", "x-opencode-session", "x-opencode-session-id"]`。头名不因配置而隐式从上游请求剔除（`x-veil-*` 仍按内部命名空间规则移除，需剔除普通名时用目标级 `drop_headers`） |
| `session.alias_max_entries` | `（文件专属）` | usize | 会话别名表容量（**按别名条目计**，须 ≥1，缺省 `1024`）；每个 Responses 响应最多写 `response.id` 与 `conversation.id` 两条，故 1024 约覆盖 512 个响应会话；与 `pii_scope.max_conversations` 解耦（需对齐时设为 2 × 会话数） |
| `session.auto_idle_secs` | `（文件专属）` | u64 | 自动会话 id 空闲复用窗口秒数（`$conversation-auto` 无锚点兜底）；须 ≥1，缺省 `30`；0 或负数 fail-closed 拒启动 |
| `session.auto_max_entries` | `（文件专属）` | usize | 自动会话状态表容量（按下游连接 key 计）；须 ≥1，缺省 `1024`；0 或负数 fail-closed 拒启动 |
| `redaction.enabled` | `REDACTION_ENABLED` | bool | 脱敏总开关；env 别名 `PII_REDACTION_ENABLED` |
| `redaction.fuzzy_restore` | `PII_FUZZY_RESTORE` | bool | 残缺占位符按序号回查还原 |
| `redaction.detection_hardening` | `PII_DETECTION_HARDENING` | bool | 严格边界复核（丢弃 ASCII 粘连与前导零 IPv4） |
| `redaction.custom_rules_file` | `PII_CUSTOM_RULES_FILE` | string | 自定义正则文件；env 别名 `PII_RULES_FILE`/`PII_CUSTOM_RULES`；缺文件/解析失败拒启动 |
| `redaction.custom_patterns_file` | `PII_CUSTOM_PATTERNS_FILE` | string | 自定义模式文件；env 别名 `PII_CUSTOM_PATTERN_FILE`/`PII_CUSTOM_PATTERNS`；fail-closed 同上 |
| `redaction.custom_dict_file` | `PII_CUSTOM_DICT_FILE` | string | 字典文件；env 别名 `PII_DICT_FILE`/`PII_SENSITIVE_DICT_FILE`/`PII_SENSITIVE_NAMES_FILE`/`PII_CUSTOM_DICT`；fail-closed 同上 |
| `redaction.value_sample_enabled` | `PII_VALUE_SAMPLE_ENABLED` | bool | 值级采样总开关 |
| `redaction.value_sample_persist` | `PII_VALUE_SAMPLE_PERSIST` | bool | 值级采样落盘 |
| `redaction.value_sample_hmac_key` | `PII_VALUE_SAMPLE_HMAC_KEY` | string | 值级采样 HMAC key；密钥类（须 0600） |
| `redaction.placeholder_prompt` | `PII_PLACEHOLDER_PROMPT` | bool | 占位符说明注入 |
| `redaction.placeholder_prompt_text` | `PII_PLACEHOLDER_PROMPT_TEXT` | string | 自定义说明文案（4KB 上限，超限截断） |
| `redaction.normalize_json_whitespace` | `PII_NORMALIZE_JSON_WHITESPACE` | bool | 请求体空白归一 |
| `command` | `（文件专属）` | table（命令配置分节） | 下游命令执行配置（文件专属，无 env 对应源）；`command.approval.block_wait` 为阻塞开关；schema 与行为见 command-api 规格 |
| `server` | `（文件专属）` | table（`listen_addr` → 监听地址） | 主监听地址（文件专属，无 env 对应源）：`listen_addr` 须为 `IP:PORT` 字面量（不接受主机名）；缺省 `127.0.0.1:8877`，容器内写 `0.0.0.0:8877`。其子键 `surface_mode` 有 env 映射（见上表首行）。已声明上游端口在此 IP 上另开专用监听（见「端口语义」子节） |

**[llm.targets] 上游覆盖（文件专属分节，无 env 对应源；未声明时零行为变化）**

- 目标键：入口端口字符串（须为合法 `u16`，且存在对应上游——env `LLM_<port>` 或本文件 `[llm.upstreams]`；无对应上游拒启动）或保留键
  `default`（缺省上游的回退覆盖；缺省上游未定义拒启动）。不同写法归一后重复的目标（如 `"0078"` 与 `"78"`）拒启动。
- 覆盖语义：客户端请求头默认**逐值原样转发**上游；唯一隐式移除是 `host`/`content-length`/`content-encoding`/`accept-encoding`、
  逐跳头与 `x-veil-*` 内部命名空间，显式移除由目标级 `drop_headers` 声明。出站请求头在上述隐式过滤与 `drop_headers` 删除之后注入配置头，
  配置值按 `override_existing` 语义与客户端同名头（大小写不敏感）合并，客户端其余头原样保留；`params` 仅对对话协议按协议子表（`chat`/`anthropic`/`responses`）生效，每协议三段
  `default`（缺则补）→ `override`（恒写）→ `drop`（删顶层键，缺失静默），注入在脱敏与占位符说明之后，参数值为配置原文；
  实际发生改写时响应带 `x-veil-normalized: json-whitespace`。
- `drop_headers` 出站头删除清单（目标级字符串数组，缺省不删除）：命中头名（大小写不敏感、删除全部值）在隐式过滤之后、`headers` 注入之前移除，
  `override_existing` 两态均生效。用于「客户端带某个头但上游不应看到」的场景（例如抑制 `x-opencode-session`）；空数组等价于未声明。
  启动期拒启动：非法头名、大小写归一后重复、与同目标 `headers` 中的头名冲突、以及任何 `x-veil-*` 名（内部命名空间已隐式移除，无需也不许重复声明）。
- `override_existing` 冲突策略（目标级布尔，缺省 `true`；旧键名 `override` 已在 0.2.0 移除）：`true` = 恒胜（上述语义）；`false` = 合并模式——headers 仅当客户端
  未发送同名头时新增，客户端自带的同名头（如 opencode 的动态 `x-opencode-session`）逐值保留，`params` 的 `default` 与 `override` 两段均仅在请求体原文缺失该顶层键时写入（客户端已有值恒保留），
    `drop` 不受开关影响（两态均删除所列顶层键）；合并模式下同一键跨段仍「后段生效」，但仅限配置段之间，绝不覆盖客户端值。
- 头值动态插值（仅 `headers` 表的值；`user_agent` 恒为字面值、不参与插值）：值内 `$` 触发展开，四种来源——
  `$conversation`（展开为会话身份的出站标识；客户端声明的锚点输出原值、服务端锚点输出 `veil-outbound-v1` 域分离 HMAC，头名取自 `[session].headers` 首项，默认 `x-veil-conversation-id`）、
  `$conversation-auto`（展开资格先于 `outbound_id` 判定：仅对 `chat`/`anthropic`/`responses` 对话协议且非 `redact_only` 生效；NonDialog 与 `count_tokens` 即使可解析出客户端锚点也跳过该条目注入、不更新自动状态、不计 `session_outbound_hmac`。资格成立时有 `outbound_id` 则与 `$conversation` 同值且不触碰自动状态、不要求 `ConnectInfo`；仅无锚点时使用进程内自动会话状态：key 为下游直连 `ConnectInfo<SocketAddr>` 的 IP + TCP 源端口 + 入口端口（不信任 `X-Forwarded-For`/`X-Real-IP` 等代理头），在 `auto_idle_secs` 空闲窗口内或在途请求复用 `current_id`，否则生成 128-bit 随机不透明 id 并轮换；同一请求多次展开得到同一 id；有界容量 `auto_max_entries` 满时按最近使用淘汰最旧空闲条目、不淘汰在途 key，全在途无可淘汰时使用不落表临时 id（完成 no-op、计 generated）。`ConnectInfo` 缺失（且无 `outbound_id`）或 CSPRNG 失败时跳过该条目且不更新状态（缺 peer 每请求至多计一次跳过计数）。自动 id 仅用于出站 header，不写入 `SessionIdentity.canonical`、不影响 PII 作用域与日志会话键，也不记录完整 id 到日志）、
  `$request-id`（入站 `x-request-id` 首值）、`$header(<入站头名>)`（镜像任意入站头首值，头名大小写不敏感）；
  `$$` 转义为字面 `$`；一个值内允许多片段与字面混排；不含 `$` 的值走静态路径逐项零变化。
  `$conversation-auto` 在 `$conversation` 之前匹配（关键字后须非 `[A-Za-z0-9_]`）；v0.2.4 中
  `$conversation-auto` 曾被解析为 `$conversation` + 字面 `-auto`，本变更有意改为单个自动会话段。
  来源缺失时该条目跳过不注入（不写、不改、不删——客户端同名头按未声明语义保留；不产生空值、不使请求失败）；
  来源头存在但值为空时按存在处理（展开为空值并照常注入）；来源头存在但其值不可解析为可见 ASCII 时按来源缺失
  处理（跳过不注入）；展开结果防御性校验失败时跳过并记一次 warn（理论不可达）。同表其余条目照常。
  非法形态在启动期拒启动（指名完整键路径 `llm.targets."<键>".headers.<头名>`）：未知变量、结尾孤立 `$`、
  未闭合/嵌套 `$header(`、空或非法头名、含 `$` 的镜像名、`$header(x-veil-*)` 内部命名空间引用。
  opencode 动态 session 配方：`headers` 写 `x-opencode-session = "$conversation"`——客户端携带会话键头时
  动态透传其首值（会话粘性随键头走），缺失时跳过（不注入伪造值）；合并模式下客户端自带该头时原样保留。
  若相反地希望上游完全看不到该头（连客户端自带的动态身份头一并抑制），在同目标 `drop_headers` 中列出该头名即可。
- `$conversation-auto` 已知限制：TCP 源端口变化（重连/NAT 等）会使同一客户端会话拆分；keep-alive 连接上的独立会话在
  `auto_idle_secs` 空闲窗口内会合并为同一自动 id；经前置代理时直连 `ConnectInfo` 为代理地址，代理后的多个客户端可能视为同一对端；
  状态仅保存在进程内存，veil 重启即丢失（不持久化、不跨实例共享）。自动 id 为 128-bit 随机不透明值（不含 IP/时间），仅用于出站 header，
  不写入 `SessionIdentity.canonical`、不影响 PII 作用域与审计/请求日志会话键，日志不记录完整 id 或原始对端地址；
  CSPRNG 失败时保留既有状态并跳过注入；容量已满且全部条目在途时使用不落表临时 id（完成 no-op、计 generated）。
  非流错误体流式化与流式错误透传在响应体读完或丢弃时完成；非流普通响应、流式正常结束与客户端中断均完成并保持重复完成幂等。
- `user_agent` 出站 `User-Agent` 恒胜覆盖（目标级字符串，与 `override_existing` 正交）：声明后出站 UA 恒为该单一配置值——
  与 `override_existing` 取值及客户端是否发送 UA 均无关；未声明时 UA 装配逐项零变化（客户端值透传、未发送则不含该头）。
  对话与 NonDialog 透传路径一致生效。值须为合法 HTTP 头值（禁 CR/LF），空/全空白/含首尾空白拒启动（不做静默修剪）；同一目标与 `headers` 中
  归一后为 `user-agent` 的键并存拒启动（两条 UA 通道语义不同，并存歧义）。opencode zen/go 兼容配方：
  `override_existing = false` + `user_agent = "opencode/<实际安装版本>"` + `headers` 补 `x-opencode-client` 等静态身份头——
  opencode CLI 的动态身份头保留、第三方客户端缺项补齐且 UA 恒被替换。
- 条件值替换（`params.<proto>.replace` 与 `header_replace`，本 change 新增）：仅当客户端值**精确等于** `from` 时改写为 `to`；这是“值相关兼容垫片”，用于静态 `override` 无法表达的兼容差异。
  - **body 规则**（`[[llm.targets."<port>".params.<proto>.replace]]`，字段 `field`/`from`/`to`/`models`）：只做**顶层标量**精确替换。`field` 须为非空顶层键、不含 `.`、不命中基线 7 保留键与 `replace` 扩展保留清单（`tools`/`previous_response_id`/`conversation`/`prompt_cache_key`/`metadata`/`user`/`safety_identifier`）、且不得与同协议 `default`/`override`/`drop` 的键重名（同字段歧义；扩展清单**仅**施加于 `replace.field`，既有 `params.chat.drop = ["tools"]` 仍可加载）。`from`/`to` 仅字符串/数字/布尔（类型保持、比较为 JSON 类型 + 值精确相等、大小写敏感），且不得相等；同一协议子表内 `(field, from)` 不得重复（`"none"` 与 `"None"`、字符串 `"1"` 与数字 `1` 视为不同规则）。
  - **header 规则**（`[[llm.targets."<port>".header_replace]]`，字段 `name`/`from`/`to`/`models`）：`name` 须为合法 HTTP 头名、不得命中硬拒清单（同 `headers`，含 `authorization`/`x-api-key`/`api-key`/`cookie`/全部 HOP 头/全部 `x-veil-*`）、不得与同目标 `headers` 或 `drop_headers` 归一后重名；目标声明 `user_agent` 时归一后不得为 `user-agent`（否则规则会被 UA 恒胜覆盖，属死配置）。`from`/`to` 须通过 HTTP 头值语义（禁 CR/LF 与非法字节）、不得相等、不得为实际 PII 占位符形态；同一目标内 `(name, from)` 不得重复（头名归一后比较）。
  - **共享语义**：`models` 省略 = 对全部模型生效；声明则须为非空字符串数组且元素非空、**精确且大小写敏感**地匹配请求体顶层 `model`（请求体无 `model` / 非字符串 / 不匹配 → 该规则跳过，不报错不告警）；`to` 为**字面值**，不做 `$` 插值（需要动态值请用 `headers` 模板）；`from`/`to` 为实际 PII 占位符形态（`__PII_<alnum/underscore>__` 或凭据私有前缀 `` + `<alnum/underscore>__`）拒启动，泛化 `*__`（如 `"v1__"`）**不**拒。
  - **执行时序**：body 为 `replace` → `default` → `override` → `drop`，在脱敏替换与占位符说明注入**之后**执行；header 为 剥离/逐跳过滤 → `drop_headers` → `header_replace` → 配置 `headers` → `user_agent`。
  - **不级联**：所有规则基于应用前的客户端值快照匹配，一条规则的 `to` 不会成为另一条规则的 `from`。
  - **只替换不注入**：字段/头缺失、类型不符或值不等一律 no-op；不新增缺失字段、不新增缺失头，不做嵌套/路径表达式、不做正则或子串匹配、不做键重命名、不做跨协议字段映射、不按模型建独立配置节、不改写响应体。
  - **多值头**：按 `HeaderMap` 的**每个值条目**逐值比较替换，未匹配值保留；逗号拼接的单个值（如 `"none, high"`）**不拆分**，按整值精确匹配，不命中即 no-op。
  - **与 `[session].headers` 的关系**：`header_replace` **可以**显式改写 `[session].headers` 中的**非 `x-veil-*`** 会话头——这是“客户端会话链头原样转发”的唯一有意例外；会话身份在到达时已确定，出站改写只影响上游缓存亲和（缓存亲和可能变化）。`x-veil-*`（含默认 `x-veil-conversation-id`）在加载期即被硬拒，规则无法声明，且默认 `x-veil-conversation-id` 在装配期已被剥离，规则不会命中。
  - **合并模式**：`override_existing = false` 与任一非空 `replace`/`header_replace` 并存**拒启动**（该模式承诺不覆盖客户端值，条件替换会静默破坏该承诺），错误指名 `override_existing` 与规则位置；`override_existing = true` 或缺省时规则合法。
  - **NonDialog / count_tokens**：NonDialog 字节透传路径只应用 `header_replace` 与 `headers`，跳过 `params`/`params.replace`（请求体字节不变）；带 `models` 的 header 规则在 NonDialog（无 body）下跳过，不带 `models` 的仍生效。`count_tokens`（redact-only）同样跳过 `params`/`params.replace`，`header_replace` 与 `headers` 照常。
  - **脱敏交互与风险登记**：规则在脱敏**之后**执行，若 `from` 的明文已被脱敏则规则不会命中——规则值**不得依赖 PII 明文**。`models` 使用客户端原始 `model`，模型改名会使规则**静默失效**（无自动告警）。`content-type` 改写**不做硬拒**：改写可能改变上游对请求体的解析语义，操作者须自行保证与请求体一致（若未来硬拒另立 change）。
- 缺省回退不命中覆盖：无端口专用上游且无缺省上游时按端口升序选 URL（端口升序兼容路径）不命中任何目标覆盖（行为不变）。
- 硬拒清单（任一项即拒启动）：`host`、`content-length`、`content-encoding`、`accept-encoding`、`transfer-encoding`、
  逐跳头（`connection`/`keep-alive`/`proxy-authenticate`/`proxy-authorization`/`te`/`trailer`/`upgrade`）、
  `x-veil-*` 前缀、鉴权身份类（`authorization`/`x-api-key`/`api-key`/`cookie`）；头名须为合法 HTTP 头名、头值禁 CR/LF、
  大小写归一后的重复头名拒启动。`accept-encoding` 由装配期剔除以保证网关仅声明自身支持集（上游只回可解码编码），
  配置重注入会破坏该不变量。
- 保留键（`default`/`override`/`drop` 任一段出现即拒启动）：`model`/`stream`/`messages`/`input`/`instructions`/`system`/`stream_options`。
  `replace.field` 在此基础上**额外**拒绝 `tools`/`previous_response_id`/`conversation`/`prompt_cache_key`/`metadata`/`user`/`safety_identifier`；该扩展清单**仅**施加于 `replace.field`，不扩大到 `default`/`override`/`drop`。
- 豁免：NonDialog 字节透传路径与 `count_tokens`（redact-only）仅注入请求头（`headers` 与 `header_replace`），忽略 `params`/`params.replace` 并记一次 warn；NonDialog 无 body，带 `models` 的 header 规则跳过。
- 结构性键（闭集，由锁步测试与 `src/config/targets.rs` 绑定，增删须同步本表；端口号/头名/参数名等用户自定义键不参与键集比较）：

| 结构键 | 出现层级 | 说明 |
|:--|:--|:--|
| `headers` | 目标内 | 出站请求头表（头名 → 字符串；值支持 `$` 动态插值，见上） |
| `params` | 目标内 | 按协议分表的请求体参数覆盖容器 |
| `override_existing` | 目标内 | 冲突策略：`true`（缺省）= 恒胜；`false` = 合并模式（仅补缺，`drop` 不受影响）。原键名 `override` 已随 0.2.0 移除（出现即拒启动），与协议段 `params.<proto>.override` 表的命名碰撞随之消失 |
| `user_agent` | 目标内 | 出站 `User-Agent` 恒胜覆盖值（与 `override_existing` 正交；未声明零变化；与 `headers."user-agent"` 归一后互斥） |
| `drop_headers` | 目标内 | 出站头删除清单（数组；在隐式过滤之后、`headers` 注入之前按名删除全部值，大小写不敏感，`override_existing` 两态均生效；空数组等价于未声明） |
| `header_replace` | 目标内 | 出站头条件替换规则数组（`name`/`from`/`to`/`models`；逐值精确匹配替换、只替换不注入、不级联、`to` 为字面值；在 `drop_headers` 之后、`headers` 之前应用；`override_existing = false` 时拒启动） |
| `chat` | params 内 | OpenAI Chat Completions 协议规则 |
| `anthropic` | params 内 | Anthropic Messages 协议规则 |
| `responses` | params 内 | OpenAI Responses 协议规则 |
| `default` | 协议段内 | 缺则补：仅当请求体缺少该顶层键时写入 |
| `override` | 协议段内 | 恒写：`override = true`（含缺省）时始终覆盖请求体同名字段；合并模式（`override = false`）降级为缺则补 |
| `drop` | 协议段内 | 删除：移除列出的请求体顶层键（缺失静默） |
| `replace` | 协议段内 | 条件替换规则数组（`field`/`from`/`to`/`models`；顶层标量精确替换、只替换不注入、不级联；与同协议 `default`/`override`/`drop` 同字段即拒启动） |
| `field` | body replace 规则内 | 请求体顶层键名（非空、无 `.`、非基线/扩展保留键、不与同协议三段重名） |
| `from` | body replace 规则内 | 命中值（JSON 字符串/数字/布尔，类型 + 值精确相等；不可为 PII 占位符形态） |
| `to` | body replace 规则内 | 替换值（同上标量约束；字面值，不做 `$` 插值） |
| `models` | body replace 规则内 | 模型门控（省略 = 全模型；声明则非空字符串数组、精确且大小写敏感；声明为空数组或含空串拒启动） |
| `name` | header replace 规则内 | 出站头名（合法、非硬拒头、不与 `headers`/`drop_headers` 重叠、声明 `user_agent` 时非 `user-agent`） |
| `from` | header replace 规则内 | 命中头值（HTTP 头值语义、精确字节相等；不可为 PII 占位符形态） |
| `to` | header replace 规则内 | 替换头值（HTTP 头值语义；字面值，不做 `$` 插值） |
| `models` | header replace 规则内 | 模型门控（语义同 body 规则；NonDialog 无 body 时带 `models` 的规则跳过） |

### 遗留变量清单

下列 7 项为遗留名（二进制一律不读取），检出置位时启动期 `warn` 指引改名（权威表与逐项改用见 §7.4 遗留变量兼容表）。

`CREDENTIAL_MASTER_PASSWORD`、`CREDENTIAL_PORT`、`ENV`、
`ALLOW_LOOPBACK_NO_TOKEN`、`CREDENTIAL_API_PORT`、`CREDENTIAL_ADMIN_TOKEN`、`AUDIT_ENABLED`。

这 7 项检出置位即 `warn`、一律**不读取**，措辞为「已置位但二进制不读取」。

env 一律不做别名：不在白名单的名字（含 0.2.0 改名前的 4 个旧名）与任意未知变量同形——
不读取、不生效、也不产生任何改名提示。

### 端口语义：主监听 + 每上游一条专用监听

**主监听一条，另有若干专用 LLM 监听，全部由同一进程承载。**

- 主监听：`[server].listen_addr` 一个地址，承载凭据 API、管理面与 LLM 代理（含按 `Host` 头选路）；
  绑定失败仍为致命错误（启动即退出）。
- 专用 LLM 监听：对 `[llm.upstreams]` 的每个端口键与 `[llm.targets]` 的每个端口目标键，
  在 `[server].listen_addr` 的 IP 上额外绑定同号端口（排除与主监听重复者，升序去重）。
  某端口是否「已声明」只由 `Config::declares_port` 判定，监听派生
  （`Config::dedicated_listener_addrs`）与请求期选路复用同一判定，两处不会漂移。
- 每条监听服务同一份 `build_router`：`AppState`、鉴权、管理面与 SSE 行为逐项一致，
  差别只有请求进入时注入的 `IngressPort` 扩展（承载端口）。
- 顶层路由 `POST /reload`（KeePass 热重载）与 `/_admin*` 一样在**所有**监听可见，不因专用 LLM 入口做 404 例外；它不在 `/_admin` 八路由表内，契约见 §8.4。
- 选路优先级：**已声明的专用监听端口 > `Host` 头派生端口 > `None`（缺省上游）**。
  专用监听端口恒胜冲突的 `Host` 头；旧部署（宿主机 8878/8879 映射到容器 8877）的请求
  落在主监听上、无专用端口，仍按 `Host` 照常工作。
- 请求日志的 `ingress_port` 记录上述**生效**选路端口，而非原始 `Host` 端口。
- 专用监听绑定失败不中止启动：`warn` 指名地址、上游 URL 与「该端口的 LLM 入口不可用，
  其余入口不受影响」，继续服务其余监听。主监听失败仍为致命错误。
- 优雅停机：`SIGINT`/`SIGTERM` 经 `tokio::sync::watch` 广播到全部监听，
  `serve` 各自优雅退出后统一 await 收敛，随后才执行一次刷盘与 `notify.shutdown()`。
- 选路上游缺省唯一生效：`resolve_target(None)` 恒返回缺省上游（未设则取端口升序
  首个 `LLM_<port>` 并 warn，序确定不依赖 `HashMap` 迭代），不按端口猜测。
- compose 三映射：`127.0.0.1:8877`（凭据 API）、`127.0.0.1:8878`、`127.0.0.1:8879`，
  后两条映射到容器内同名端口（与专用监听一一对应，宿主机端口可经 `PORT_8878/8879` 覆盖）；
  `docker-compose.yml` 只发布这三条，`Dockerfile` `EXPOSE 8877 8878 8879`。

### 管理控制台说明（四段静态资产）

- 接入方式：浏览器直接访问 `/_admin/`（或 `/_admin`）即得控制台 HTML（入口按 `Accept` 协商；脚本/`curl` 仍得 JSON 索引）；控制台自身**未鉴权**（壳内无数据）。
- 登录方式：页面向 `/_admin/health` 提交 `X-Admin-Token`，成功后由服务端 `Set-Cookie` 持久化（Cookie 模式后续免重复提交）；token 不落任何浏览器存储。
- 缓存语义：管理面统一 `Cache-Control: no-store`；不返回 `ETag`，不参与 304 协商。
- 数据来源：复用管理面八路由（含 `/_admin/commands` 与 `/_admin/requests`）；实时大盘走 `/_admin/events/stream` 的 SSE 快照事件 `event: metrics`（15s 周期，与 `/_admin/metrics` 同字段集）；审计事件事件名为 `event`，并含 `done` 终止帧。
- 图表：仅内联 SVG 渲染，不加载 Chart.js，无任何外部资源。
- 资产形态：控制台 HTML 由四段片段在**编译期**拼接（`src/handler/admin/console.rs::CONSOLE_HTML` 的 `concat!` + 四处 `include_str!`：`console.head.html` 骨架与样式、`console.app.js` 主脚本、`console.columns.js` 记录表列宽引擎、`console.tail.html` 收尾）；对外仍是**一个响应、一个 URL、零外部引用**，运行期无文件读取、无 `OnceLock`、无 `String` 分配。
- 记录表列宽：事件/命令/LLM 请求三表表头右缘可拖动调宽（键盘 `ArrowLeft`/`ArrowRight` ±8px、`Home` 重置、双击手柄恢复默认），调整结果写入 `veil_cols` Cookie（与 `veil_theme` 同机制，不写 `localStorage`/`sessionStorage`）；被截断的字段以 `title` 展示完整值，事件表沿用整行悬停 tooltip。默认列宽为合计 100% 的比例，1280×900 下不横向溢出；手动加宽后仅表格容器内部滚动。
- 界面结构：控制台采用左侧分区导航（概览 / 脱敏 / 性能 / 事件 / 命令调用 / LLM 请求）与明暗双主题。首屏默认跟随系统 `prefers-color-scheme`，侧栏按钮手动切换并以 `veil_theme` Cookie 记忆（不写 `localStorage`/`sessionStorage`）；窄屏（<860px）下侧栏折叠为顶部横排。
- 事件过滤：按 `kind`（可附 `since`）与 `limit`（默认 50、上限 200）；不提供 `model`/`upstream` 过滤。
- 范围切换：`?range=1h|24h|7d|30d`，同时作用于 SSE 重连与当前分区的数据请求。
- 「LLM 请求」分区：消费 `/_admin/requests`，十二列（时间 / 模型 / 协议 / 上游 / 会话 / 状态 / 输入·输出 / 命中率 / 耗时 / TTFT / TPS / 摘要）；会话列只展示 16-hex 摘要的前 12 位，并附人类可读的来源说明（`title` 组合「12 位摘要 + 来源说明」，例如「会话摘要：9f2c8a1b4d5e\n来源：显式会话头」）与作用域徽标（「会话」/「用户」，`none` 不渲染徽标）；来源文案恰为 `header`→显式会话头、`conversation`→Responses 会话对象、`prev_response`→前驱响应、`cache_key`→prompt_cache_key、`user_id`→用户标识、`safety_identifier`→安全标识、`user`→用户、`none`→无来源，旧库中被废弃的来源值回退为「历史来源」；`title` 只含前 12 位摘要与人类可读说明，不输出原枚举、原始会话头值、上游 `conversation.id`/`response.id`、16 位完整摘要或 64-hex 键；`request` 模式下提示行明示 PII 逐请求隔离，不暗示跨请求共享；`null` 一律渲染 `—`；分页并给出「共 N 条」，空态区分「记录功能未启用」与「范围内无请求」。全部单元格先经 `esc()` 转义再拼接（含 `title` 属性位），不对未转义文本直接拼 `innerHTML`。
- 数据绑定（时间轴与 KPI）：图表 X 轴与 tooltip 以 series 点的 `ts_start`（窗口起始 Unix 秒）按浏览器本地时间渲染，`window` 仅作内部键、不作可读标签；KPI 总量取自 `/_admin/metrics` 与 SSE `metrics` 快照的 `pii_hits`/`pii_miss`/`cred_hits` 三个 additive 字段（命中率 = `pii_hits/(pii_hits+pii_miss)`，分母为 0 显示 `—`）。
- 指标字段兼容：上述新增字段只增不改；控制台不依赖任何字段的移除或改名，旧调用方可忽略新字段。新增的「LLM 请求」分区消费 `/_admin/requests`，不改变既有分区的取数路径。
- 事件空态说明：事件表为空且 `[audit].mode` 为默认 `off` 时，页面展示说明性空态文案——审计默认关闭时事件环仅承载截断/故障类事件，属设计语义而非故障。
- `[admin].enabled = false`（旧键 `[auth].observability_disable = true`）时 `/_admin/` 与其余管理面路由一致返回 404。
- `GET /_admin`（无尾斜杠）与 `GET /_admin/` 注册为同一 handler，均按 `Accept` 协商（浏览器得控制台 HTML、
  脚本得 JSON 索引），双注册见 `src/router.rs`；`/_admin/{*rest}` 未知子路径仍 404。
- 管理面鉴权：请求头 `X-Admin-Token`（对应环境变量 `OBSERVABILITY_ADMIN_TOKEN`）优先，
  其次 `__Host-admin_token` Cookie，最后仅 SSE 回退可用 `?access_token`；非 SSE 接口以 query 传 token 恒 401。
- 管理面 Cookie：鉴权 Cookie 名 `__Host-admin_token` 优先、回退 `admin_token`（`src/handler/admin.rs::cookie_admin_token`，
  兼容 http）；经头凭证有效访问非 SSE 路由时按 `Set-Cookie` 签发登录 Cookie（`with_admin_cookie`）——https
  （`X-Forwarded-Proto` 或 RFC 7239 `Forwarded` 内 `proto=https`）走 `__Host-admin_token; HttpOnly; Secure; SameSite=Strict`，
  否则回退 http 兼容 `admin_token`；token 含非法 cookie-octet 字符时拒绝签发。

### Mock TPM 指引（仅开发，生产禁用）

- 无 TPM 硬件的开发机/CI：设置 `VEIL_ALLOW_MOCK_TPM=1`（trim 后等于字面 `1` 才放行，其余值仍走硬件门禁 fail-closed），
  compose 下同时注释掉 `docker-compose.yml` 中 `devices` 两行。
- 生产必须接 TPM 2.0 硬件且不得设置该变量；以 Mock TPM 运行会打 warn 日志，禁止生产使用。
- `scripts/api_conformance.py` 已内建该回退：TPM 门禁失败时自动以 `VEIL_ALLOW_MOCK_TPM=1` 重试并打印本指引。

### 本地直跑

```bash
cp examples/veil.toml ./veil.toml            # 按需改 [matrix].homeserver / [matrix].room_id、[storage].data_dir、[llm]
export VEIL_CONFIG_FILE="$PWD/veil.toml"
export MATRIX_ACCESS_TOKEN='syt_...'
export OBSERVABILITY_ADMIN_TOKEN="$(openssl rand -hex 32)"
# 无 TPM 硬件的开发机专用（生产禁用）：
export VEIL_ALLOW_MOCK_TPM=1

cargo run --release
```

- 部署参数（Matrix homeserver/room、数据目录、LLM 上游）仅从配置文件读取；同名进程 env 置位不生效（列入迁移清单者仅启动期告警，未列入者静默）。
- 两 token 可缺省：缺省即关闭对应功能（启动期 warn），不拒启动。

服务监听 `127.0.0.1:8877`（回环，见 `src/main.rs`）。

### 容器部署

```bash
cp examples/veil.toml ./veil.toml            # compose 以 ./veil.toml 只读挂载到 /etc/veil/veil.toml
export MATRIX_ACCESS_TOKEN='syt_...'
export OBSERVABILITY_ADMIN_TOKEN="$(openssl rand -hex 32)"

docker compose up -d --build
```

- `./veil.toml` 须先存在（缺失时会以目录形态挂载、配置加载拒启动）；两 token 可缺省：缺省即关闭对应功能（启动期 warn）。

- 三端口默认仅回环：`127.0.0.1:8877`（凭据 API + LLM 代理）、`127.0.0.1:8878`、`127.0.0.1:8879`（LLM 专用入口）。
  后两条在容器内映射到同名端口（各有独立监听，见「端口语义」子节），宿主机端口可经环境变量覆盖，
  回环绑定语义保持：`PORT_8877=19077 PORT_8878=19078 PORT_8879=19079 docker compose up -d`。
- 数据卷约定：`${DATA_DIR:-./data}:/data` 父卷在前，`/data/tpm` 与 `/data/db` 只读子卷在后。
- 默认不监听公网地址；外部访问必须经 TLS 反代。
- 反代必须透传协议头：`X-Forwarded-Proto: https` 或 RFC 7239 `Forwarded` 内 `proto=https`
  （至少其一，大小写不敏感）。二者皆缺时管理面 Cookie 判为非 https，`__Host-admin_token; Secure`
  降级为 http 兼容 `admin_token`（浏览器不再强制 Secure）。
- 无 TPM 硬件时：注释掉 `docker-compose.yml` 中 `devices` 两行，并设置 `VEIL_ALLOW_MOCK_TPM=1`（仅开发）。

### 健康检查（新人可执行）

```bash
# 存活探针（无需鉴权）
curl -fsS http://127.0.0.1:8877/health
# 期望（12 字段，向后兼容只增不减）：
# {"ok":true,"sqlite_ok":true,"sqlite_error":null,"status":"ok","unlocked":true,"pending":0,"llm_secrets":0,"pii_custom_disabled":0,"tpm_ok":true,"tpm_error":null,"master_password_cached":false,"authorization_expiring":0}
# `ok` 为派生值 `sqlite_ok && tpm_ok`，`status` 跟随（"ok"/"degraded"）；HTTP 恒 200，判活只看 `ok`。

# 管理面探针（需 X-Admin-Token）
curl -fsS -H "X-Admin-Token: $OBSERVABILITY_ADMIN_TOKEN" http://127.0.0.1:8877/_admin/health
# 期望：{"ok":true,"sqlite_ok":true,"sqlite_error":null,"pii_custom_disabled":0}
```

## 2. 三因子鉴权

`POST /credential` 按以下三因子核验，时序安全比较（HMAC 等长比较）；任一因子缺失或不一致返回 403：

| 因子 | 字段 | 说明 |
|:-----|:-----|:-----|
| 因子 1：二进制完整性 | 请求头 `X-Veilctl-Binary-Hash` | `veilctl` 二进制的 SHA256 |
| 因子 2：部署密钥 | 请求头 `X-Veilctl-Secret`（兼容 `body.secret`） | Hermes 容器与网关共享的部署密钥 |
| 因子 3：调用者身份 | 请求体 `body.auth.caller_hash` / `caller_path` | 调用脚本文件的 SHA256 与路径 |

```bash
curl -fsS http://127.0.0.1:8877/credential \
  -H 'Content-Type: application/json' \
  -H "X-Veilctl-Binary-Hash: $(sha256sum "$(which veilctl)" | cut -d' ' -f1)" \
  -H "X-Veilctl-Secret: $VEILCTL_SECRET" \
  -d '{"auth":{"caller_hash":"<sha256(脚本)>","caller_path":"/srv/job.sh"}}'
```

语义补充：

- 服务端未配置对应调用方期望哈希（未 enrolled）时**默认转 Matrix 审批**
  （`202 + E_PENDING`；`[credential].default_decision = "deny"` 时直接 `403`）——未注册调用方不直接取用凭据，
  自动放行仅对已注册调用方生效。
- 短期审批租约例外（`credential-approval-lease`，默认关闭）：`[credential.approval].lease_secs > 0` 时，仅此前同一作用域 `(caller_path, caller_hash, entry, field, use_token)` 经 Matrix `✅` 批准且成功取库签发的内存租约可免重复建票；租约命中仍逐请求校验三因子，不绕过 `deny`/`AUTO_APPROVE=false`、`hash_mismatch`、`authorization_expired`、`surface_mode = llm_only` 或 ACL，且仍受 `2s` 限流（见 §3）。`lease_secs = 0`（缺省）时与既有未注册默认转审批逐项一致；`lease_max_uses` 默认 `8` 且须 `>= 1`，`lease_max_uses = 0` 拒启动。
- `caller_hash == VEILCTL_BINARY_HASH`（终端直调而非脚本调用）拒绝 403。
- 自动放行三态（`[credential].default_decision` 文件枚举）：`allow` 放行 / `deny` 拒绝 / `pending` 转 Matrix 审批（哈希不一致走 `pending` 分支）；
  三态取值由配置文件承载，非法值拒启动（`src/config/env_parse/mod.rs::AutoApprove`）。
- 管理面鉴权优先级：`X-Admin-Token` 头 > `__Host-admin_token` Cookie > `?access_token`（仅 SSE 回退）；
  非 SSE 接口以 query 携带 token 恒 401。
- 写端点部署密钥强制：`POST /approve-hash-change`、`POST /register-caller`、
  `POST /revoke` 在部署未配置 `VEILCTL_SECRET`（compat 默认）为空时 fail-closed——
  一律 `403`（`E_AUTH`）且不执行任何注册/吊销/哈希变更动作；须配置非空部署密钥并与客户端
  `X-Veilctl-Secret`（或 `body.secret`）取值对齐。该约束**不适用于** `POST /credential` 读路径
  （compat 模式仍按既有语义跳过 Secret 因子），与三因子核验共用同一字段口径。

## 3. 限流规则

- 通用 admin 接口按源 IP 限流 `10/min`，超限返回 `429` 并携带 `Retry-After` 头（头名大小写不敏感， wire 形态为小写 `retry-after`）。
- 顶层 `POST /reload`（KeePass 热重载）与通用 admin 数据接口共用同一个 `10/min`/IP 桶（`admin::check_admin_rate`），且限流判定**先于**鉴权——携带错误 token 的探测同样计入，超限返回 `429` + `Retry-After`。它不是 `/_admin` 路由，但限流与豁免口径按本条一致。
- 豁免集为四条路径，`src/service/admin/ratelimit.rs::admin_rate_exempt_paths()` 是唯一
  **声明清单**（仅作声明/测试与文档用途，不被生产路径消费，故非运行时真源）：
  `/_admin` 与 `/_admin/`（控制台壳，`router.rs` 两条注册指向同一 handler）、
  `/_admin/health`（存活探针）、`/_admin/events/stream`（长连接）。四路不占通用限流桶；
  `metrics`/`series`/`events`/`commands`/`requests` 数据接口的 `10/min` 阈值不变。豁免的**真实实现**是对应
  handler 不调用 `admin::check_admin_rate`，每个豁免 handler 以 `debug_assert!` 锁步，
  防止被当作"漏限流"回填。
- `/_admin/events/stream` 按 IP 限制并发 `5`，超限拒绝新连接（`429 + Retry-After: 60`，固定 60 秒）
  而不影响已建连接；保活 `60s` ping，`5min` 服务端强制重连；长连接按并发维度计量，
  不占速率桶，故并发 `5/IP` 是其唯一门。
- 残留风险登记：并发上限**不能**替代速率维度对抗「连上即断」式连接 churn（churn 会释放
  并发槽）。每次建连的成本（近环回放 + 首帧快照的取数）在 `authorize` 之后，故放大路径
  需有效 admin token；未认证流量只承担静态壳与 `401` 的极低成本。若需加固，应给该路由
  单独加一个宽松的连接速率门（如 `30/min`），而非把共享 `10/min` 桶收回。
- 一次控制台刷新 = 壳 + `/_admin/health` 探针 + SSE 建连共三请求，三者均已豁免；
  速率桶只服务数据接口，故刷新频率不受 `10/min` 约束（若计入则每次刷新吃 2 格、
  约 5 次刷新即 429，且建连失败会退化为假「连接中」）。
- 控制台前端退避：SSE `error` 不暴露响应头（`EventSource` 语义），故错误后先用
  `fetch` 对同一路径探一次（读状态码与 `Retry-After` 后立即中止），`429` 时按服务端
  给出的秒数等待再重连，其余按固定 `3s`；回退轮询在退避窗口内跳过，不持续占桶。
  上限由服务端 `Retry-After` 兜底（并发超限固定 `60s`）；SSE 退避用独立字段，
  不阻塞登录探针（后者本已豁免）。
- SSE 建连过滤与近环回放：`/_admin/events/stream` 支持建连 query 过滤 `?model=&upstream=`
  （`SseFilter::from_query`）；建连时按同过滤回放最近 20 条已脱敏事件（近环回放），
  并**立即**推一帧 `event: metrics` 快照（不等 `SSE_METRICS_INTERVAL` 周期 tick，
  空环时首屏不再空置 `15s`；周期 tick 仍按原节拍续推），
  实时推送亦按该过滤维度生效（`src/handler/admin/stream.rs::admin_events_stream`）。
- `10/min` 为速率维度、`5`/IP 为并发维度，两者正交且均为有意设计；SSE 不参与速率维度。
- 限流计数按 TCP 远端地址（不采信 `X-Forwarded-For` 等代理头，防伪造绕过）；
  经反代访问时所有客户端共享反代地址的同一限流桶。
- 凭据面限流按调用方维度独立计数：凭据取用按
  `caller_path:caller_hash` 桶、窗口 `2s`（`CREDENTIAL_RATE_WINDOW_SECS`），注册按 `source`
  桶、窗口 `1s`（`REGISTER_RATE_WINDOW_SECS`）；同一调用方窗口内第二次 `429`，其他调用方
  不受影响（跨方故障隔离）。该维度按调用方分桶而非全局单桶——
  全局单桶下任一调用方高频会阻塞所有调用方（跨方 DoS 面）。回退条款：若运维要求严格
  全局单桶，须另行交付，本条不静默改行为。
- 审批幂等重试豁免：`2s` 窗口仅对同时满足两个条件的重试跳过：本次请求进入审批通道
  （决策为 `None`/`Pending`，或未注册且非 `Deny`），且决策表对该 `pending_key` 已存在任一条目
  （在途或已决）。此类重试不计数、不返回 `429`，继续返回 `202 + E_PENDING` 直至终态。首次建单
  （决策表尚无该键）仍受限流；自动放行取库（不产生审批票的 `Allow`）同样始终受限流。豁免只发生在
  限流判定处，不改变建单与审批落定语义。
- 短期审批租约命中（`credential-approval-lease`）**不属于**上述审批幂等重试豁免：租约只免建票与审批等待，不免 `2s` 调用方限流；窗口内仍返回 `429`，且 `429` 不消耗租约次数、不删除租约。
- `/_admin/series` 的 `since` 仅接受 `[dhm]<整数>` 形态（与 `day_key`/`hour_key`/`five_min_key`
  产出同形）；非法值返回 `400 + E_BAD_REQUEST`（消息列明合法形态），**不以全量无过滤回退**
  （不接受 `i64::MIN` 哨兵）。epoch 或日期形态支持须另行交付。

```bash
# 超限示例（同一 IP 一分钟内第 11 次调用通用 admin 接口）
# -> 429 {"error":{"code":"E_RATE_LIMITED",...}} + Retry-After: <秒数>
for i in $(seq 1 11); do
  curl -s -o /dev/null -w "%{http_code}\n" \
    -H "X-Admin-Token: $OBSERVABILITY_ADMIN_TOKEN" http://127.0.0.1:8877/_admin/metrics
done
```

### 旧查询兼容（已弃用，新口径优先）

旧大盘可继续工作，响应附 `deprecated` + `compat` 标注；新调用方请直接用新口径：

| 旧查询 | 兼容行为 | 新口径 |
|:-------|:---------|:-------|
| `series?range=1h/24h/7d/30d` | 映射 `1h→five_min`、`24h→hourly`、`7d/30d→daily`，与同窗新口径等价 | `series?granularity=daily\|hourly\|five_min&since=&protocol=` |
| `metrics/events?model=&upstream=` | 忽略过滤（全局口径，避免空结果误导）+ 弃用标注 | `series?protocol=` 按协议查询 |
| `events?verdict=<旧值>` | 接受 `allow/allowed/pass/approved/block/blocked/deny/rejected/need_approval/pending/approve` 并归一；命中环内 `kind` 才过滤，否则忽略过滤 + 弃用标注 | `events?kind=&since=&limit=` |

诚实声明：token 文件加载仅 `cfg(test)` 生效（生产 fail-closed 口径不变），限流 e2e 为用例级自建 App 隔离桶（生产共享桶语义不变）。

## 4. 阈值表

下表差异均为有意设计（不同检查点），超限行为统一为
`429 + Retry-After`（限流）、`413`（body 超限）与 `502`（非流对话响应超限）。

| 维度 | 取值 | 超限行为 | 是否接入口 | 说明 |
|:-----|:-----|:---------|:-----------|:-----|
| 通用 admin 接口限流 | `10/min`/IP | `429` + `Retry-After` | 是 | 速率维度；按 TCP 远端地址计数，不采信代理头；豁免 `/_admin`、`/_admin/`、`/_admin/health`、`/_admin/events/stream` 四路（数据接口阈值不变） |
| SSE 并发 | `5`/IP | 拒绝新连接，已建连接不受影响 | 是 | 并发维度；不占速率桶（见上行豁免集）；`60s` ping + `5min` 强制重连 |
| 通用请求体上限 | `10MB` | `413` | 是（入口唯一 enforcement） | 通用 JSON 检查点 |
| 非流对话响应上限 | `[llm].nonstream_max_bytes` 默认 `8MB` | `502` + `response_too_large` JSON 体（`error.type`，见 `src/handler/llm/nonstream.rs::oversize_response`） | 是（入口 enforcement） | 对话尾缀（chat/completions、v1/messages、v1/responses）响应体严格超限；`Protocol::NonDialog` 透传不受限；与审计 ceiling `AUDIT_SUBLIMIT_CEILING_BYTES`（子限锚点、非入口 enforcement）分属不同检查点，不可互相替代；本仓超限分支无独立指标与 warning、无状态门 |
| 审计类上限 | `8MB` | — | 否（纯 ceiling 锚点） | 策略子限 ceiling（`AUDIT_SUBLIMIT_CEILING_BYTES` 回归锚点：现网可配子限如 `[audit].hold_max_bytes` 默认 1MB 均不得超过它）；与入口 `10MB` 属不同检查点、差异有意 |
| 审计日志轮转 | `10MB` x 5，`0600` | 写失败双层 fail-closed | 先脱敏后截断，零明文 |
| 审批超时 | `[audit].timeout_secs` 默认 `90`s | — | 禁止落在 `110`-`130`s 竞态区间 |
| 凭据审批超时 | `300`s | — | 与审计 `[audit].timeout_secs` 分表 |

`GET /health` 的 `pending` 计数在审批终态（批准/拒绝/超时）即时归零：内存侧与矩阵侧 pending
在同批终态清理，不依赖空闲票 `60s` 孤儿清扫延迟。

审批票回收两口径并存、不可混用：**空闲票 60s 回收上限**——
无阻塞等待者的孤儿票按分支 TTL（审计类 `60s`）清扫；**有阻塞等待者凭据类票 300s 阻塞 TTL**——
凭据/注册/命令/吊销类存在阻塞等待者的未决票在其自身 `300s` 阻塞超时前不被回收（`HashChange` 仅作原因标签、不建票）。前者是清扫延迟上限，
后者是阻塞等待保留时长，维度不同（详见 §8.4）。内存侧 `PendingApprovals` 清扫与矩阵侧同口径按记录 TTL
执行（凭据/注册/吊销/命令类票 `300s`、空闲/审计类 `60s`），不再对全部记录一律 `60s`。

`GET /health` 与 `/_admin/health` 的 `pii_custom_disabled`（只增字段）为已停用自定义规则计数
（`disabled_snapshot()` 口径）：ReDoS 守卫连续 3 次超时停用的
规则在此可见，无停用为 `0`；既有探针字段不变。

### 4.1 内部常量附录（未列即内部实现细节）

附录为可审计登记，不构成外部契约；未列出的常量均属内部实现细节。

| 符号 | 取值 | 来源 |
|:-----|:-----|:-----|
| `CREDENTIAL_RATE_WINDOW_SECS` | `2` | `src/config/env_parse/mod.rs` |
| `REGISTER_RATE_WINDOW_SECS` | `1` | `src/config/env_parse/mod.rs` |
| `PENDING_TTL_SECS` | `60` | `src/approval.rs` |
| `OLD_HASH_GRACE_SECS` | `3600` | `src/registry/entry.rs` |
| `RateTable::MAX_ENTRIES` | `4096` | `src/service/credential/ratelimit.rs` |
| `RateTable::SWEEP_LEN` | `1000` | `src/service/credential/ratelimit.rs` |
| `RateTable::SWEEP_SECS` | `60` | `src/service/credential/ratelimit.rs` |
| `SSE_FRAME_SOFT_BYTES` | `1MiB` | `src/config/env_parse/mod.rs` |
| `SSE_FRAME_HARD_BYTES` | `8MiB`（默认；配置文件可覆写，解析值运行时注入解析器） | `src/config/env_parse/mod.rs` |
| `EVENT_IDLE_TIMEOUT` | `30s` | `src/config/env_parse/mod.rs` |
| `KEEPALIVE_INTERVAL` | `10s` | `src/config/env_parse/mod.rs` |
| `RING_CAP` | `10000` | `src/service/metrics/aggregate.rs` |
| `METRICS_FLUSH_INTERVAL_SECS` | `60` | `src/service/metrics/store.rs` |
| `AGGS_MAX_ENTRIES` | `4096` | `src/service/metrics/aggregate.rs` |
| `AGGS_DAILY_KEEP` / `AGGS_HOURLY_KEEP` / `AGGS_FIVE_MIN_KEEP` | `32` / `170` / `13` | `src/service/metrics/aggregate.rs` |
| `REQUEST_QUEUE_CAP` | `4096` | `src/service/request_log/store.rs` |
| `FLUSH_BATCH_ROWS` | `64` | `src/service/request_log/store.rs` |
| `FLUSH_INTERVAL_SECS` / `PURGE_INTERVAL_SECS` | `2` / `60` | `src/service/request_log/store.rs` |
| `ROLLUP_KEEP` | `d 32` / `h 170` / `m 13` | `src/service/request_log/store.rs` |
| `ADMIN_RATE_MAX_ENTRIES` | `4096` | `src/service/admin/ratelimit.rs` |

## 5. Go 客户端对接指引

存量 Go `veilctl` 客户端无需修改即可对接：网关保持其所用路径与方法不变。客户端源码
内置本仓 `veilctl/`（模块路径与二进制名不变），`202 + E_PENDING`
轮询语义与退出码约定见本节末条。

| 用途 | 方法与路径 | 鉴权 |
|:-----|:-----------|:-----|
| 取用凭据 | `POST /credential` | 三因子（`X-Veilctl-Binary-Hash` + `X-Veilctl-Secret`/`body.secret` + `body.auth.caller_hash`/`caller_path`） |
| 查看注册 | `GET /registrations` | 管理面鉴权（`X-Admin-Token` 或部署密钥 `X-Veilctl-Secret`，两者皆缺/不匹配 401）；对接脚本须带凭据，Go `veilctl list` 经部署密钥可用 |
| 注册调用方 | `POST /register-caller` | 三因子（同取用；重名 409） |
| 吊销注册 | `POST /revoke`，紧急吊销 `POST /revoke/emergency` | 常规三因子；紧急吊销只认管理 token，无 token 须先过三因子（见 7.5） |
| 批准哈希变更 | `POST /approve-hash-change` | 三因子 |
| 命令目录 | `GET /commands` | 三因子写口径（头携带 `X-Veilctl-Binary-Hash`、`X-Veilctl-Secret`、`X-Caller-Hash`、`X-Caller-Path`） |
| 命令调用 | `POST /commands/{id}/invoke` | 三因子写口径 + `downstreams.allow_commands` 授权 |
| 命令调用日志 | `GET /_admin/commands` | 管理面鉴权（同其余 `/_admin` 路由） |
| 逐请求明细 | `GET /_admin/requests` | 管理面鉴权（通用 `10/min`/IP 限流，**不**豁免；响应统一 `Cache-Control: no-store`） |
| KeePass 热重载 | `POST /reload` | 仅管理面 `X-Admin-Token` 头（Cookie/query 不放行，非 `POST` 405；管理面未启用 404；共享 `10/min`/IP 桶） |
| LLM 代理透传 | 任意 `/{tail}`（含 `GET`；未知 admin 子路径除外） | 无（上游透传） |
| 存活探针 | `GET /health` | 无 |

`POST /reload` 是**顶层路由，不属于 `/_admin` 八条路由**；其鉴权、限流、库选择、失败语义与响应字段的完整契约见 §8.4。

`GET /_admin/requests` 是管理面第八条路由，读 `metrics.sqlite` 的 `llm_requests` 表（口径与字段语义见 §7.14）。参数：

- `range`（`1h|24h|7d|30d`）：按 `ts_secs` **精确**过滤，不做窗口对齐，故 `boundary_slack_secs` 恒 `0`；下界即 `now - span`。
- `model` / `protocol`：等值匹配；空串视为不过滤。`status` 取 `2xx|4xx|5xx|error`，其中 `error` = `status IS NULL OR status >= 400`，其余取值 `400`。
- `session`：`session_id` **前缀**匹配，少于 4 字符 `400`（`%`/`_`/`\` 已转义，不作通配）。`scope` 取 `session|user|any`，`any` 等同不过滤。
- `limit`：默认 `50`，取值收敛到 `1..=200`（`limit=500` 得 200、`limit=0` 得 1，均不报错）；`offset`：默认 `0`，上限 `10000`，超出 `400`。响应回显收敛后的 `limit`/`offset`。
- 无 `range` 时响应**省略** `range`/`since_ts`/`boundary_slack_secs` 三个键（不以 `null` 冒充全局口径），`coverage_secs` 取 `now - 该 WHERE 下最早记录 ts`，`partial=false`。
- 记录功能关闭（`[request_log].enabled = false`）时短路为 `{"ok":true,"enabled":false,"rows":[],"total":0}`，不解析其余参数。
- 顶层 `sum_cached_read`/`sum_cache_input_tokens`/`hit_rate` 与 `rows` **同 WHERE**（`total` 也是），`hit_rate` 为 `SUM/SUM`，分母 `0` 时为 `null`。

```bash
# 取用（脱敏值，默认）
veilctl credential 网易 授权码
# 取用原文（仅限脚本内调用，终端直调被 403 拒绝）
veilctl credential 网易 授权码 --raw
# 注册 / 吊销
veilctl register --name "check-mail" --entry "网易" --fields "授权码" --desc "检查邮件" --auto
veilctl revoke --name "check-mail"
```

- `allow_mode` 契约：`POST /register-caller` 的 `allow_mode` 接受 `auto`（等价自动放行
  `true`）与 `manual`（等价转审批 `none`），与 Go `veilctl register --auto` 对齐；
  未知非空值回退 `auto` 布尔并记 `warn` 日志。
- 写端点部署密钥前置：`POST /register-caller`、`POST /revoke`、
  `POST /approve-hash-change` 要求部署已配置 `VEILCTL_SECRET`；compat 默认
  （未配置）下三者恒 `403`（`E_AUTH`）不执行动作。Go `veilctl` 实发
  `X-Veilctl-Secret`，配置后无需改客户端。`POST /credential` 取用路径不受影响。

- `POST /revoke` 异步 `202` 轮询契约：默认模式（`[credential.approval].block_wait` 未开启）下
  与 `POST /credential` 同口径——`202 + E_PENDING`（`{"error":{"code":"E_PENDING",...}}`）表示**已建单
  待审批**，**不代表吊销已完成**；调用方 SHALL 对同一请求轮询重试（建议指数退避），批准后吊销生效
  （条目 `revoked=true`/`enabled=false`），拒绝/超时返回 `403`，重试不重复建单。`[credential.approval].block_wait = true`
  时同请求阻塞返回终态、无需轮询。紧急吊销转常规审批路径**不受** `credential_block_wait` 影响，恒返回 `202 + E_PENDING`（`src/service/credential/vault_ops.rs::emergency_revoke` 经决策闭环异步落定）。

- `POST /revoke` 定位顺序 `key → caller_path → caller_hash → name`：
  `veilctl revoke --name "check-mail"` 命中未吊销同名条目；重名 409——未吊销条目重名注册直接拒绝，
  已吊销条目的名称释放可复用。

- 注册表存储语义：加载 fail-closed——解析失败或完整性
  sha256 失配一律拒绝加载（不回落空表放行）；落盘原子且同步——tmp 写后 `sync_all`、rename 后
  父目录 `sync_all`，保证掉电后已确认写不丢失；条目按 `BTreeMap` 键序稳定排序（完整性哈希与
  diff 可复现，插入序不作承诺）；`[storage].db_dir` 所指目录扫描排序取末位 `.kdbx`，仅当存在同名 `.key` 才配对
  （不取首个 `.key`，避免配错库）。

- 三因子字段：`X-Veilctl-Binary-Hash` + `X-Veilctl-Secret`（或 `body.secret`）+ `body.auth.caller_hash` /
  `caller_path`；齐全时按既有语义放行或进入审批，缺失时返回明确的鉴权失败（403），不会空响应或挂起。
- 凭据审批 `202` 轮询语义：默认（`[credential.approval].block_wait` 未开启）待审请求返回
  `202 + E_PENDING` 即已建单，客户端应对同一请求轮询重试（建议指数退避），批准后重试返回凭据、
  拒绝后 `403`；`[credential.approval].block_wait = true` 时无需轮询（同请求阻塞等待，批准返回凭据、拒绝/超时 `403`）。
  超时码归并：阻塞超时按拒绝返回 `403`（`VeilError::Auth`），与拒绝同码，下游重试语义一律按拒绝处理（见 §6.7）。
- Go `202` 处理（`veilctl/`，本仓内置客户端）：`veilctl revoke` / `veilctl register` / `veilctl credential` 在收到
  `202 + E_PENDING` 后按退避轮询**同一请求**（服务端经决策表幂等复用既有票，不重复建单）直至终态：
  批准 → 成功（吊销生效 / 注册生效 / 返回凭据），拒绝或超时 → `403` 报错；间隔与时限由
  `PROXY_APPROVAL_POLL`（默认 `500ms`，逐次翻倍至 `10s`）与 `PROXY_APPROVAL_TIMEOUT`（默认 `300s`）控制。
  `--no-wait` 或 `PROXY_APPROVAL_WAIT=0` 时仅提交审批单并以**退出码 `2`** 表示「已受理未完成」
  （不再把 `202` 当成功）；`[credential.approval].block_wait = true` 时服务端阻塞返回终态，客户端单次调用即完成。
  错误体兼容（`ErrMessage`：网关对象取 `message`、兼容字符串形态错误体）与 `/credential`
  成功信封 `{"ok":true,"credential":{...}}` 不变；`202` 体不再报「解析响应失败」。
- Go 客户端环境变量（`veilctl/`，本仓内置）：`PROXY_URL`（网关基址，默认 `http://127.0.0.1:8877`）、
  `PROXY_HTTP_TIMEOUT`（单次 HTTP 超时秒数，默认 `300`；非法值回退默认并向 stderr 告警，
  fail-closed 不回退 `30s`）、`PROXY_APPROVAL_WAIT`（默认 `1`；`0` 立即返回待审批）、
  `PROXY_APPROVAL_TIMEOUT`（审批终态总时限，默认 `300s`）、`PROXY_APPROVAL_POLL`（轮询起始间隔，
  默认 `500ms`，逐次翻倍至 `10s`）。**须写带单位的 `PROXY_APPROVAL_POLL=500ms`**：解析器对
  纯数字按**秒**处理，`PROXY_APPROVAL_POLL=500` 会被当成 `500` 秒（不是 `500ms`）。
  审批真实网关 E2E（`veilctl/internal/approval_e2e_test.go`）由
  `VEIL_APPROVAL_E2E_URL`（网关基址）与 `VEIL_APPROVAL_E2E_CALLER`（一次性调用方名）共同启用，
  二者未同时设置即 `t.Skip`；该用例会向网关提交对 `VEIL_APPROVAL_E2E_CALLER` 的**真实吊销审批单**
  （破坏性，仅限可弃用调用方）。
- `veilctl reload` 专用客户端变量 `PROXY_ADMIN_TOKEN`：作为 `X-Admin-Token` 头调用 `POST /reload`；未设置时子命令以非零退出并给出提示。它只属 `veilctl` 客户端，**不是** veil 服务端 env，§1 的 9 项服务端 env 白名单不变。
- SSE 语义对 Go 透明：被审计阻断的流恒以终止帧闭合，客户端视为正常结束，不重试、不挂起。

### 5.1 下游命令执行（`[command]`）

命令能力由配置文件 `[command]` 分节承载（无 env 对应源）；`enabled = false`（缺省）时
`GET /commands` 与 `POST /commands/{id}/invoke` 均返回 404，其余面零行为差异。

- 定义：`hosts`（本期仅 `kind = "local"`，其他 kind 启动期拒绝）、`groups`（host 集合）、
  `commands`（绝对路径 `program` + `argv` 模板 `args`、`parameters`、`timeout_secs`、
  `requires_approval`）与 `downstreams`（`callers` 绑定注册表 `caller_path`、`allow_commands`、
  静态 `auto_approve` 规则）。未知键、悬空引用、非绝对路径、未声明参数占位与未实现 kind
  一律拒绝启动并指明键路径。
- 执行：argv 数组直传内核，SHALL NOT 经 shell；固定工作目录、最小环境变量、超时 kill、
  stdout/stderr 有界截断（超限标记 `truncated`）。
- 鉴权：复用三因子与调用者注册表，采用写口径（`VEILCTL_SECRET` 未配置即 403）。
  自动放行（`requires_approval = false`、`auto_approve`、accept-always）仅在调用方已注册
  且哈希匹配时生效；未注册/哈希失配仅当 `caller_path` 已绑定、命令在 `allow_commands` 内、
  目标在 `hosts` 范围内时转审批，否则 403。
- 审批：`MatrixBranch::Command`，`✅` 批准一次、`❎` 拒绝、`♾️` 批准并持久化 accept-always
  （`data_dir/command_grants.json`，`0600` 原子写，损坏按空）；超时（默认 300s）按拒绝。
  默认 `202 + E_PENDING`，`[command.approval].block_wait = true` 时阻塞至终态。
- 幂等：同一次审批至多执行一次；并发/重复重入返回同一终态（不会重复执行）。
- 日志：`data_dir/commands.sqlite` 的 `command_invocations` 表记录审批状态、执行状态、
  退出码、耗时与脱敏截断后的参数/输出摘要；`GET /_admin/commands` 提供分页与过滤
  （`limit` 默认 50、上限 200），控制台「命令调用」分区消费同一数据源与 SSE `kind="command"`。

## 6. 行为语义与关键约束

本章登记运行时语义与 fail-closed 约束；配置键见 §1，传输声明见 §7，遗留决策见 §8。

### 6.1 脱敏总开关默认开启

- 脱敏总开关（`[redaction].enabled`）缺省时默认开启；关闭需显式 `enabled = false`。

### 6.2 PII 值采样持久默认开启落盘

- `[redaction].value_sample_persist` 默认开启（掩码 + hash 落盘 `pii_value_samples` 表，7 天滚动）；采样总开关 `[redaction].value_sample_enabled` 默认关闭，仅在其开启后持久语义才生效。
- 未设 `PII_VALUE_SAMPLE_HMAC_KEY` 时 hash 为无盐 SHA256，低熵 PII 可被离线字典枚举（仅趋势参考，生产必须配置 HMAC key 并经 env 注入，不落盘）。

### 6.3 容量分表与序号分配

- 容量：凭据 `MAX_TOKEN_ENTRIES=5000`、PII `PII_MAX_ENTRIES=1000`，均按真 LRU 驱逐（仅作容量复核锚点）。
- 序号分配：`PiiScope` 用游标 + 在用序号集合 O(1) 均摊分配（淘汰释放的序号可复用）；请求表维护独立序号空间，可观测不变量为表内「一个在用条目 ↔ 一个序号」（不出现重复序号）。在用序号集覆盖 `1..=PII_MAX_ENTRIES` 时下一次分配返回饱和哨兵 `PII_MAX_ENTRIES + 1`（表内至多一个在用条目持有），紧随的 LRU 淘汰释放空洞；按序号回查的 `fuzzy` 还原仅查请求表，未知序号不还原（完整未注册 token 形态随后原样透传，见 §7.8）；聚合上界为 `PII_MAX_ENTRIES`/会话。序号值非对外契约，不可预测性由 `rand8`（CSPRNG）承担。

### 6.4 流式审批挂起语义

- `[audit].mode = "approve"` 下流式网关危险调用转 pending 记录，不阻塞流、不合成阻断帧、不等待真人 reaction；拒绝/过期语义由凭据审批链承载。
- 路径：`audit-hold` 仅插入内存 pending 记录（建单点 `src/handler/llm/pump/spawn/event_loop.rs::handle_event`），不建 Matrix 审批票（无 tracked 发送、无真实 `event_id` 键建单）；审批建单路径白名单见 §6.7。
- 「危险调用被拦」在流式面表现为 pending 建单而非阻断帧，监控须查 pending 事件环而非流内阻断帧。

### 6.5 检索调用审计口径

- `file_search_call`/`web_search_call`（含 `file_search`/`web_search` 前缀事件与条目类型）流式与非流式统一计为 tool 调用：名按类型派生（`file_search`/`web_search`），参按 `arguments/input/args` 优先、`queries/query` 回退序列化。
- 检索结果（`results`）不进审计 hold（体量风险，只看查询）；verdict 与其他 tool 调用同通道（流/非流同调用同结论）。

### 6.6 回环免 token 未启用（ENV=dev / ALLOW_LOOPBACK_NO_TOKEN）

- 二进制不读取 `ENV` 与 `ALLOW_LOOPBACK_NO_TOKEN`，回环来源与外部来源同等鉴权（`X-Admin-Token` / Cookie / 仅 SSE 回退 query；无 token 恒 401）。
- dev 环境须显式配置 `OBSERVABILITY_ADMIN_TOKEN` 并携带 `X-Admin-Token`。

### 6.7 凭据审批默认异步 `202` 与阻塞模式

- 默认（`[credential.approval].block_wait` 未开启）：enrolled 哈希篡改/未 enrolled 待审请求立即返回 `202` + `E_PENDING`，先经 tracked 发送取真实 Bot Matrix event id 并以之为 pending 键建单，再即返回；同一请求不阻塞。
- 阻塞模式（`[credential.approval].block_wait = true`）：同请求阻塞至 `300`s，批准返回凭据、拒绝或超时按拒绝返回 `403`（`VeilError::Auth`，`src/service/credential/approval.rs`）。
- 发送路由：审批建单走 `NotificationSink::send_text_tracked`（需真实回执——真实 `event_id` 是反应回调命中 pending 的唯一键；发送失败/取不到 id 即 fail-closed 返回 `403`，不建不可决单）；事件环/失败通知走 `notify_text` 有界 spool 的 best-effort 路径（可丢、不计回执）。二者共用同一 Bot。
- 审批建单路径白名单：仅凭据、注册、命令、吊销（`MatrixBranch::Revoke`）四类路径经 `send_text_tracked` 以真实 `event_id` 建单；`audit-hold` 仅内存 pending（见 §6.4）、哈希变更经 best-effort `notify_text` 通知（`src/service/credential/approval.rs::notify_hash_change`），两者不建 Matrix 审批票。`unlock` 分支已删除（无建单路径，见 §8.4）。
- 轮询语义：`202 + E_PENDING` = 已建单等待 Matrix 人工审批；客户端应轮询重试同一请求（建议指数退避），批准后重试返回凭据、拒绝后 `403`。本仓内置 Go 客户端（`veilctl/`）按契约自动轮询，并以退出码 `2` 区分「已受理未完成」（见 §5）。待审期间的幂等重试不受 `2s` 凭据限流约束（见 §3 豁免条），故 500ms 级轮询不会换来 `429`；该重试的 `202` 响应日志为 `debug` 级、文案「已受理待审批」，不再以 WARN「请求失败」记录（见 §6.12）。
- 短期审批租约（`[credential.approval].lease_secs > 0`）：仅对未注册 `unenrolled_default_pending` 审批 `✅` 且 `query_keepass` 成功签发的内存租约生效；后续同作用域 `(caller_path, caller_hash, entry, field, use_token)` 命中时直接取库返回 `200`，默认异步 `202` 与 `block_wait` 阻塞两模式均不建票、不阻塞，且仍受 `2s` 限流（`429` 不消耗租约次数）。租约表有界 `4096`、仅内存、进程重启丢失；`lock`/`forget`/成功 `reload` 清空全部，`revoke`/`revoke/emergency`/哈希变更 `❎` 禁用按调用方清除，失败 `reload` 保留；`lock`/`forget` 回执包含 `leases_cleared`（仅计清理前未过期有效条目）。启用时 Credential 票面增加「免审租约：{lease_secs}s / 最多 {lease_max_uses} 次」事实行，不新增 reaction，`♾️` 在 `Credential` 分支仍不受理。`lease_secs = 0`（缺省）时无租约、行为与上述双模一致。
- 租约只读观测：`/_admin/metrics` 与 SSE `metrics` 快照顶层新增 `credential_lease_table_size`（读取时清理过期后的当前活跃条目数）、`credential_lease_granted_total`（审批成功签发累计）、`credential_lease_hit_total`（租约命中消费累计）；空窗值为 `0`，租约表锁不可用/中毒时三键降级为 `0` 且不影响其余指标；指标不含调用方哈希、路径、条目、字段、明文或 token 原值。
- 注册审批链：`POST /register-caller` 写入中立条目（`enabled=false`）后建 `MatrixBranch::Register` 审批单，复用同一双模口径（默认 `202 + E_PENDING` 抛单，阻塞模式至 `300s`）。三态落定：`✅` 置 `enabled=true` 并保留注册声明的 `allow_mode`、`♾️` 置 `enabled=true` 且 `allow_mode = allow`、`❎` 与等待超时置 `revoked=true`（fail-closed）。同一未决注册请求的重试经决策表幂等：返回同一 `202 + E_PENDING`、不重复建单、不返回 `409`；终态后重试返回终态（`✅`/`♾️` 放行、`❎`/超时 `403`），与 §5 revoke `202` 轮询契约同口径。
- 审批 reaction 四分支受理矩阵（常量 → 动作全局唯一，分支只决定受不受理）：

  | 分支 | `✅` | `♾️` | `❎` |
  | :-- | :-- | :-- | :-- |
  | 注册（`Register`） | 激活，保留注册 `allow_mode` | 激活 + `allow_mode = allow` | 吊销 |
  | 命令（`Command`） | 批准本次 | 批准 + 持久化 accept-always | 拒绝 |
  | 吊销（`Revoke`） | 执行吊销 | **不受理**（回执，票保持未决） | 不吊销 |
  | 凭据（`Credential`） | 批准本次 | **不受理**（回执，票保持未决） | 拒绝 |

  `HashChange`/`Audit` 无 Matrix 建单路径（仅原因分类标签），reaction 一律不落定。分支不受理与未知表情（含已退役的旧解锁表情）均回一条说明性消息且票保持未决；非白名单成员、非建单分支、失配 event id 保持静默（无回执）。审批默认异步 `202 + E_PENDING`，等待超时按 `403` 落定（不是 `408`）。

### 6.8 三因子 `caller_path`/`caller_hash` 双必填

- `POST /credential`/`POST /register-caller` 等三因子接口要求 `body.auth.caller_hash` 与 `body.auth.caller_path` 双必填，缺任一返回 `403`（`Auth`，`src/service/credential/auth.rs::handle_credential`）。
- `caller_path` 是注册表 ACL/吊销定位主键，`pending_key` 由 `caller_path:caller_hash` 构成；调用方须在 `body.auth` 补齐 `caller_path`（调用脚本的绝对路径）。放宽为 hash-only 会退化审批定位与审计关联。

### 6.9 内外网判定：IP 字面量一律非内网

- 审计网络外传判定中，IP 字面量一律非内网（可能外传）——RFC1918 `10.`/`172.16-31.`/`192.168.`、环回 `127.`/`::1`、链路本地 `169.254.`/`fe80::`、CGNAT `100.64.` 均不豁免；空/无法提取 host 亦按非内网 fail-closed 拦截。
- 仅 `localhost`/`.local`/`.internal` 内建豁免；其余内网域名请加入策略文件（`[audit].policy_file`）的 `internal_suffixes` 显式清单。目标为裸 IP 时无豁免手段（有意偏严）。

### 6.10 非法审计值拒启动

- 审计模式来源为配置文件 `[audit].mode`（另有 `[audit].policy_file` 所指策略文件的 `mode` 兜底，见 §6.11）；遗留 `AUDIT_ENABLED` 不被读取，置位仅启动期 `warn`、不改变生效模式。
- `[audit].timeout_secs`（须 ≥1 且避开 `110-130` 竞态区间）与 `[audit].hold_max_bytes`/`[audit].hold_max_frames`（均须 ≥1 正整数）取值非法时拒启动，启动错误信息给出合法区间；不静默回落（fail-closed，防静默关闭审计）。
- 审计 hold 的四个有界维度各自独立判定、任一超限即 fail-closed 阻断（`[blocked: audit-hold-overflow]`）：① 载荷字节——缓冲帧只按**参数载荷**（真正进审计的 `arguments` 文本）计费，`total_bytes` 与缓冲载荷**共享同一 `audit_hold_max_bytes` 上限但各自判超、不求和**，确保 1MiB 配置即 1MiB 可用；② 帧数——`[audit].hold_max_frames`（默认 65536），与字节维度并行，单个大 tool 调用即使分片上万帧（参数总量仍在字节预算内）也不得被判为洪泛；③ 零载荷帧——载荷为 0 的帧不增字节，另设固定 4096 帧上限约束其洪泛；④ 信封字节——SSE 前缀 + JSON 外壳单独成账，受固定 8MiB 预算约束，**不占用**载荷预算（旧实现把整帧计入载荷预算，几千个合法分片的信封即独吞整份 1MiB，是本缺陷成因）。聚合槽条目（`args_by_index`/`responses_slots`）仍固定受 `AUDIT_HOLD_MAX_ENTRIES`（4096）约束，与该配置键无关。

### 6.11 审计策略文件 fail-closed

- 审计策略文件（`[audit].policy_file` 所指路径）在启动期 fail-fast 加载并注入共享运行时状态（请求路径零读盘、零 env 快照）；不可读、含未知键、孤立列表项、非法 `mode`、无法解析行或列表段形态错误时拒启动，不降级为「无审计」空策略。加载早于 TPM 门禁、sqlite 初始化与后台任务。
- 策略 `mode` 参与运行模式判定并注入运行时配置（`state.config.audit_mode`）；优先级为配置文件 `[audit].mode` > 策略文件 `mode` > 默认 `off`。`dangerous:` 段兼容对象形 `{pattern, reason, network}`（YAML mapping 与 JSON 对象，`network` 缺省 `false`）与字符串形。
- 最终生效模式为 `approve`（无论来源）且 `[audit].approval_whitelist` 为空时，启动以配置错误拒绝。
- `[audit].approval_whitelist` 为空或未声明时审批白名单层不过滤；非空时非成员 reaction 与文本指令（`lock`/`status`/`forget`）均被忽略，且文本指令不产生回执（审计 `approve` 空名单由上述启动门禁兜底）。Matrix 面启用（homeserver/room/token 三要素齐备）且名单为空时，启动期以裸 stderr 输出不可被 `RUST_LOG` 抑制的告警（`RUST_LOG=off` 也输出）；生产部署必须显式配置。
- `[redaction].custom_rules_file`/`custom_patterns_file`/`custom_dict_file` 读取前施加 1MB（`1_048_576` 字节）上限，超限具名拒绝启动，恰 1MB 放行。
- 审计日志（`[storage].data_dir/audit.log`）创建即 `0600`（`OpenOptionsExt::mode`），轮转产物同样 `0600`。

### 6.12 日志层默认可见

- 进程启动第一步即安装 tracing 订阅者，默认向 stderr 输出 `warn` 及以上人类可读日志（无 ANSI），stdout 保持零输出。`RUST_LOG` 自此生效（`EnvFilter` 指令，支持 per-target 过滤；非法指令不拒启动，回退默认级别并在 stderr 说明一行）。
- 降级类告警（`mlockall` 失败、sqlite 降级 memory-only、凭据 alternation 回退）走日志层，默认 `warn` 级别可见且可被 `RUST_LOG` 抑制；进程终止类诊断（fail-fast 启动失败、TPM 门禁、端口绑定失败、`serve` 异常退出）与缺 HMAC 安全配置告警（`[redaction].value_sample_enabled = true` 且未设 `PII_VALUE_SAMPLE_HMAC_KEY`）以及空白名单弱授权告警（Matrix 面启用且 `[audit].approval_whitelist` 为空，见 §6.11）保留裸 stderr，不受 `RUST_LOG` 影响（含 `RUST_LOG=off`）。`[server].surface_mode != full` 的降级告警不在此列：它是可被 `RUST_LOG` 抑制的日志层 `warn`。
- 响应日志三档（`VeilError` 的 `IntoResponse`，`src/error.rs`）：`202` 待审批（`PendingApproval`）记 `debug`、文案「已受理待审批」；4xx 记 `warn`、文案「请求被拒绝」；5xx 记 `error`、文案「请求失败」。三档均带 `code` 与数值 `status` 字段，`RateLimited`（`429`）另带 `retry_after`。意图是让预期结果不稀释告警：`202` 与常规 4xx 不落 `error`，故默认 `warn` 级别下看不到 202 行。
- 请求作用域字段：每个 HTTP 请求建立 `request_id`/`method`/`route` 三个字段（`route` 为静态路由模式，如 `/`、`/{*tail}`、`/_admin/{*rest}`），响应日志与请求处理期日志自动继承，为继续处理同一请求而派生的异步任务（上游分发、流式泵、审批等待、命令审批等待）显式继承；`request_id` 取入站 `x-request-id`（限 `1..=64` 字节、字符集 `[A-Za-z0-9._-]`），不满足则进程生成。该字段不新增任何响应头。
- 看 `202` 受理行需显式放开 `veil::error` 到 `debug`：用 `RUST_LOG=warn,veil::error=debug`。**不要**只写 `RUST_LOG=veil::error=debug`，那样 `EnvFilter` 的默认级别变为 `off`，按 target 前缀匹配会把 `veil::router` 的 ERROR span 一并关闭，`202` 行反而丢了 `request_id`/`method`/`route`，无法定位。
- 更多细节设 `RUST_LOG=info`/`RUST_LOG=debug`；噪声大用 per-target 指令（如 `RUST_LOG=warn,veil::handler::llm=error`）。`RUST_LOG` 登记见 §1「环境变量表」。

### 6.13 出口透传、响应侧 PII 分类计数下线与凭据前缀

- 未注册/未授权完整占位符 token 原样透传：响应出口不遮蔽、不移除未注册的完整 PII token 形（`__PII_<seq>_<rand8>__`）与未授权完整凭据 token 形（`__CRED_*__`），逐字节原样透出（不还原、不移除）；残缺形态仍按既有口径剥离。
- `/_admin/metrics` 不返回响应侧 PII 分类计数对象：`unregistered`/`malformed`/`fuzzy`/已遮蔽四类跳过点计数及其指标族、admin JSON 键与 console 面板行均不提供。
- 凭据占位符前缀统一为 `__CRED_`：`make_cred_token` 产出 `__CRED_%06d__`，两处硬编码字节偏移为 `7`；外部脚本按此前缀做字符串匹配。

## 7. 传输与兼容声明

### 7.1 逐跳（HOP）头集

网关双向过滤 RFC 9110 §7.6.1 逐跳头固定 8 项（大小写不敏感）：
`connection`、`keep-alive`、`proxy-authenticate`、`proxy-authorization`、
`te`、`trailer`、`transfer-encoding`、`upgrade`，
外加 `Connection` 头内列名的动态项。解码开启时（默认）额外剥离
`content-encoding`/`content-length`（已解码，对外统一 `identity`：如上游回
`content-encoding: gzip`，下游响应无该头与 `content-length`），
每次剥离经 `src/service/llm_gateway/metrics.rs::GatewayMetrics::record_hop_filtered` 计数（读取侧
`src/service/llm_gateway/metrics.rs::GatewayMetrics::hop_filtered_count`；`hop_filtered_total{dir}` 为其
Prometheus **度量名**约定、非可解析的 Rust 符号）并打 `tracing::debug`（`header`/`dir` 字段）。
网关固定剥 RFC 9110 §7.6.1 全集 8 项 + `Connection` 头内列名的动态项
（`src/service/llm_gateway/hop.rs::HOP_HEADERS`，经 `llm_gateway/mod.rs` 重导出亦可用），
解码配对开关见同文件 `src/service/llm_gateway/hop.rs::DECODE_ENABLED`，
其中 `host` 由 `src/handler/llm/mod.rs::forward_headers` 单独剥；
编码剥离即对外统一 `identity`，见同文件 `filter_hop_headers_counted` 内联注释与单测 `gzip_stripped_as_identity_a5`）。

解码配对补充：转发上游前 `src/handler/llm/mod.rs::forward_headers` 剥离下游
`accept-encoding`，由 reqwest 注入网关支持集（`gzip`/`br`/`deflate`）；`content-encoding`
仅在 reqwest 实际解压后（tower-http 已连同 `content-length` 移除）才对外 `identity`。
上游若仍回网关不支持编码（如未启用 feature 的 `zstd`）、别名（`x-gzip`）或多值编码，
该头与 `content-length` 保留供下游自解（`src/service/llm_gateway/hop.rs::downstream_decode_enabled`），
不得出现「无编码头 + 压缩字节」；支持集内的编码解码与剥头由同一判定配对。

### 7.2 usage 口径

多源 usage 取最大值（`max` 口径，不双计）：流式增量与完成帧 usage 按
`prompt_tokens`/`completion_tokens`/`total_tokens` 三列各自取 max。
`total_tokens` 显式优先与求和回退（互斥，勿混用）：若任一事件显式携带 `total_tokens`/`total`，
取显式值 `max`（保留上游声明）；若全部事件均未显式携带，最终按合并后的
`prompt_tokens_max + completion_tokens_max` **求和回退**（Anthropic `message_start` 输入 +
`message_delta` 输出必须求和而非取 max，见 `src/service/llm_gateway/usage.rs::merge_usage`）。
回退仅在无显式 total 时生效，不覆盖上游声明值。
Responses 取数顶层优先：非流按顶层 `usage` → `response.usage` → `response.response.usage`
三级回退，流式同口径（含 `response.completed` 事件；`src/service/llm_gateway/usage.rs::extract_usage_nonstream`
与同文件 `extract_usage_stream` 共用 `usage_from_paths` 同口径）；定制双层体仍经回退命中不断链。
缓存列 `cached_read`/`cached_write` 同样按列取 max：Anthropic 取顶层
`cache_read_input_tokens`/`cache_creation_input_tokens`，Responses 取
`input_tokens_details.cached_tokens`，Chat 取
`prompt_tokens_details.cached_tokens`（细节对象 `null`/缺失归零；
非 Anthropic 的 `cached_write` 恒零）。`model` 分桶与缓存列只加不改旧列。
这三列也是输入缓存命中率的分子/分母输入，命中率的分母按协议不同（Anthropic 须把缓存读写加回
`input_tokens`），逐请求记录与范围级求和口径见 §7.14。

Chat 显式 false 即放弃流式用量，按 key 合并保留不覆写：Chat 请求自带
`stream_options={"include_usage":false}` 时转发体保留 `false`，不覆写为 `true`
（按 key 合并语义，见 `src/service/llm_gateway/protocol.rs` 与
`src/handler/llm/rewrite.rs`）；此时流式无 usage 帧，metrics 空 usage 桶为预期而非异常。
`stream_options` 注入范围**仅 Chat**：注入判定的唯一来源为
`src/service/llm_gateway/protocol.rs::should_inject_stream_options`，其对非 Chat 协议 SHALL 直接返假。
Chat 三态保留：键**缺失**时注入
`{"include_usage":true}`；值为 `null`（用户显式第三态）时**原样保留 `null`**，不注入、不替换；
值为对象时仅在缺 `include_usage` 时按 key 合并，已含 `include_usage`（含 `false`）时原样保留；
字符串/数组等畸形形态维持 warn + 整体替换，不静默丢键。
Responses 系**不注入** `stream_options`（官方规范仅接受 `include_obfuscation`，无
`include_usage`），其流式用量一律经
`response.completed.response.usage` 三级回退记录，用户自带键逐字节保留；Anthropic `messages` 系同样
**不注入**（官方无该参数）。

下游发送语义 `Speed` 由 `audit_mode` 派生：
`src/handler/llm/pump/spawn/setup.rs` 按 `AuditMode::Off → Speed::Fast`、其余 → `Speed::Slow` 派生
（`src/service/sse/emit.rs::select_emit` 与同文件 `Speed` 定义），MUST NOT 作为独立配置项暴露；
两档仅描述下游发送节奏（`Slow` 见文即吐、`Fast` 的实际边界为 `FAST_EMIT_THRESHOLD_BYTES`（4096 字节）；下游 SSE 聚合缓冲（`agg`）恒以帧终止 `\n\n` 结尾，标点分支生产不可达（`is_punct_boundary` 保留为 API，不改 `agg` 切分）），
与 keepalive 10s 节奏无关，亦不构成「脱敏完整性」的判据。

流式 model 三级回退与三协议阻断帧回显：
流式模型提取按顶层 `model` → Anthropic 嵌套 `message.model` → Responses 嵌套 `response.model` 三级回退
（`src/handler/llm/pump/event.rs::stream_model_of`，与 `src/service/llm_gateway/tool.rs::extract_conv_id`
的 `response.id` 回退对称），使 Responses `response.completed` 携带的 `response.model` 参与分桶，
不再流式恒回退请求模型而与上游回显口径分裂；三协议流式阻断帧（`src/service/block_inject/frames.rs`
的生产入口 `protocol_block_frames_modeled` 及其分派 `anthropic_block_frames_modeled`/
`responses_block_frames_at_modeled`/`responses_failed_frame_modeled`，`chat_block_frames_full` 仍由生产内调用）
回显已知会话标识与请求/归一模型名（缺失才回退 `blocked-0`/`unknown_model`），与非流
`src/service/block_inject/frames.rs::nonstream_block_body` 的三协议回显口径一致。
非阻断合成终止帧同样回显模型：`synthesize_truncation_modeled` 与 `empty_stream_frames_modeled`
将流模型名写入 `response.failed.response.model`（此前恒 `unknown_model`），故 Responses 截断/真空合成的
`response.failed.response.model` 为真实模型名。
legacy 非 `_modeled` 包装（`chat_block_frames`/`protocol_block_frames`/`anthropic_block_frames`/
`anthropic_block_frames_full`/`responses_block_frames`/`responses_block_frames_at`/
`responses_truncated_frames`/`responses_failed_frame`/`synthesize_truncation`/`empty_stream_frames`）
现已 `#[cfg(test)]` 收编，SHALL NOT 被生产路径调用，以防模型回显被静默回退。

Anthropic `error` 终端观测：Anthropic 流中 `type:"error"`
作为终端透出且此前未发终端时，除既有终端语义外 `truncated_mode` 记 `upstream_error`（非 `None`、
非 `open_ended`），使「上游错误即终端」的第四态在 Anthropic 面可见（Chat 带顶层 `error` 且无 `choices`
的帧同记 `upstream_error`；Responses 走 `synthesized_failed` 自有路径）。

中途断流终端策略：上游 `chunk()` 报错或异常 EOF（流未发终端即结束）时，
网关按协议收尾并记 `truncated_mode` 观测；`chunk()` 报错另记 warn（含错误与已读字节），
不静默按正常 EOF 退出。Chat 补恰一 `data: [DONE]` 并记 `open_ended`（与既有
`finish_reason` 后补发合并为同一收尾路径，`finish_reason` 后到达的 usage 尾帧照常透传
不丢；上游已发 `[DONE]` 时不重复补发）；Anthropic 不合成 `message_stop`（不伪造成功
终止），仅记 `open_ended`；Responses 已发帧时合成恰一 `response.failed` 并记
`synthesized_failed`，零帧维持真空流最小终止（见 §8.6）。三协议合成终端恒恰一
（终端决策的单一所有者为 `src/handler/llm/pump/spawn/terminator.rs::StreamTerminator` 的
`plan_midstream`/`commit`；帧发送与计数仍留在 `src/handler/llm/pump/synth_flush.rs` 的
`flush_pre_terminal`/`midstream_terminal`，二者非终端决策所有者）。

SSE 出口信封保真：出口在 `event:` 重放基础上
保真透出 `id:`（WHATWG last-event-id——最近一次出现的 `id` 对后续无 `id` 事件持续有效，
空值 `id:` 重置）与合法整数 `retry:`（非数字值不透出）；上游把 `event:`/`id:` 与 `data:`
分置于不同块时，网关按 `event` FIFO、`id` 最近值跨块暂存并与后续含 `data` 块**同块重建**，
不产生无 `data` 的孤立 `event:` 块；跨块暂存不改事件/帧计数语义——分块信封流与同内容同块流的
`sse_event_count`、`add_sse_event()` 计数与转发帧数逐一致（见
`src/service/sse/parser.rs`、`src/handler/llm/pump/spawn.rs`）。

SSE 超长行有界混合（勿截断）：单行/单事件或未终结行尾（`text_carry`）超过软限 `SSE_FRAME_SOFT_BYTES`
（1MiB）时**完整缓冲并原样交付**，事件带 `oversize` 标记（取代旧 `truncated`），并记
`oversize_frame_bytes`/`oversize_frames`；`truncated_line_dropped_bytes` 退役为生产恒 0（字段保留兼容）。
超过可配硬上限 `[llm].sse_frame_hard_bytes`（默认 8MiB，配置文件可配、运行时注入解析器生效）时 fail-closed：
置 `carry_fatal`、停止解析并由既有中途断流收尾路径合成协议正确终止帧（Chat 恰一 `data: [DONE]`、
Anthropic 零合成帧、Responses 单帧
`response.failed`），观测复用 `TruncatedMode::OpenEnded`（Chat/Anthropic）/`SynthesizedFailed`（Responses），
不新增截断态；客户端不收到任何半截 JSON，解析缓冲有界（见 `src/service/sse/parser.rs`）。

Anthropic `message_start` 会话/模型提取：会话标识
从嵌套 `message.id` 提取，模型名顶层 `model` 优先、回退 `message.model`，使 `message_start`
之后不再恒为 `unknown_model`（见 `src/service/llm_gateway/tool.rs::extract_conv_id`、
`src/handler/llm/pump/spawn.rs`）。

Anthropic 阻断帧 index 与参数累积清洁：阻断帧
使用触发本次阻断的**真实 content block index**（仅无法获知时回退 `0`），多块流中不再错位；
`content_block_start` 的空占位 `input`（`{}`/空串/null）不计入参数累积，避免审计参数出现
`"{}{...}"` 前缀污染，非空完整 `input` 与 `partial_json` 语义不变（见
`src/service/block_inject/frames.rs`、`src/service/llm_gateway/tool.rs`）。

Responses 断序容忍：流中 `sequence_number` 不连续（跳号/回退）时帧原样透传、不 panic、
不丢帧，终端恰一，不因断序升级为错误日志（见 `src/handler/llm/pump/event.rs::extract_responses_seq`）。

Responses `error` 事件统一为失败终端：流中 `type:"error"` 合成恰一 `response.failed`，
不出现 `response.completed`、无重复终端（终端决策见
`src/handler/llm/pump/spawn/terminator.rs::StreamTerminator::plan_responses_error`，调用点为
`src/handler/llm/pump/spawn/event_loop.rs::handle_event` 的 Responses error 臂）。

Responses 失败帧诊断字段（lossy 边界）：合成 `response.failed.response.error`
兼容上游 error 事件的**两种形态**——官方 `ResponseErrorEvent`（`code`/`message`/`param`/
`sequence_number` 位于**顶层**）与既有嵌套 `error` 对象形态；嵌套字段优先，顶层
`code`/`param`/`message` 仅补缺。`sequence_number` 可得时写入合成 `response.failed`
载荷顶层。缺失 `message`（合并后为空）或 error 非对象时回退既有 `{"id","status"}` 形态；
error 对象中 `type`/`code`/`param`/`message` 之外的其余字段不保留，属已声明 lossy 范围，
下游诊断依赖须以本清单为准（见 `src/handler/llm/pump/event.rs::responses_error_object`、
`src/service/block_inject/frames.rs::responses_failed_frame_modeled`）。

空 usage 桶排查指引：观测到某模型空 usage 桶时，先查请求是否显式 `false`
（转发体保留原值即用户放弃流式用量），再判上游异常或采样缺失，不得直接按故障报修。

凭据占位符说明注入门控口径：`__CRED_` 门控要求序号 `\d{6,}`（生产 token 恒 6 位），
窄于 vault 还原侧 `\d{4,}`（兼容历史 4-5 位幻觉形）；4-5 位形态不触发说明注入属**有意保守**
（注入宜漏不宜误，还原侧仍按宽松口径处理，见 `src/service/llm_gateway/placeholder.rs`）。

非流阻断与错误状态声明：
非流上游为 **2xx** 且审计命中 `Block` 时，下游恒收 `200 + nonstream_block_body`；与流式路径对称的是
**阻断帧正文**（非流 `nonstream_block_body`、流式按协议注入阻断帧），**状态码不构成对称判据**——
流式上游 2xx 逐字透传原状态码（见下段）；
错误状态的 JSON 体（如 400 `truncation:disabled`）仍进完整后处理链
（用量记录＋审计判定＋还原），审计照记（`audit_blocks` 列 + warn 日志），但下游
**不合成阻断体**、状态码与正文保留、非字节等价为有意行为；`status>=400` 的非 JSON
错误体（429 限流文案、500 HTML、404 说明，含空体）原样透传状态码与正文字节，
不再合成 `502 E_EMPTY_BODY`（见 `src/handler/llm/nonstream.rs`）。

非流空体/非 JSON 错误码正面档：`E_EMPTY_BODY` 触发于非流对话上游
**仅 `status == 200`** 返回空体或非 JSON 体 → 下游 `502`（`src/error.rs::VeilError::code` 的码映射与
`src/error.rs::VeilError::status_code` 的 `EmptyBody → BAD_GATEWAY`）。错误体的字段形态为 `{"error":{"code":"E_EMPTY_BODY","message":"上游返回空响应体"}}`
（网关级装配见 `src/handler/llm/mod.rs::empty_body_response`；入口级故障如上流未配置亦以同码 `502` 返回，
见 `src/handler/llm/dispatch.rs::gateway_serve` 的 `resolve_upstream` 未配置分支）。判定先后关系：非流响应体上限（`[llm].nonstream_max_bytes`，超限 → `502`
`response_too_large`，见 §4 阈值表）判定**先于**空体/非 JSON 的 `E_EMPTY_BODY` 判定——有界读取先于空体
分类（`src/handler/llm/nonstream.rs::serve_nonstream`）；`status>=400` 的错误体不受二者改写，按上段透传语义保留
状态码与正文字节。注意两枚 502 错误体的字段名不同：`E_EMPTY_BODY` 用 `error.code`，超限 `response_too_large`
用 `error.type`（`src/handler/llm/nonstream.rs::oversize_response`）。

空体 502 四分支一致性：① 流式空流（零有效分片）SHALL 补
最小可解析终止帧后按正常流闭合，**SHALL NOT 转 502**（见 §8.6）；② 非流空体/非 JSON（**仅 `status == 200`**）
→ 502 `E_EMPTY_BODY`；③ 上游 `502`/`401` 原样透传、不改写；④ 非对话尾豁免（原文透传、不转 502、不计
对话用量，见 §7.6）。502 SHALL 仅适用于非流式空体/非 JSON，且**仅 `status == 200` 触发 `NonStreamTo502`**（唯一入口
`src/service/llm_gateway/mod.rs::classify_empty`）；其余非错误状态（`201`/`204`/`304` 等）按 `PassthroughOk` 透传。

流式上游错误状态透传：
`stream:true` 请求仅在
上游 `status<400` 且响应 `content-type` 为 `text/event-stream` 时进入 SSE 泵；
上游 `status>=400`（4xx/5xx 的 JSON/HTML/空体）或 2xx 非 `text/event-stream`
正文一律按非流口径保状态与正文字节透传（hop 头过滤 + `x-veil-protocol`，受
`[llm].nonstream_max_bytes` 约束），不改写为 200 SSE 假流；进入 SSE 泵的上游 2xx（`status<400` 且
`content-type: text/event-stream`）下游 SHALL 逐字携带上游原状态码（如 `201`/`202`/`206`），
SHALL NOT 硬编码改写为 `200`（实现见
`src/handler/llm/pump/event.rs::build_sse_response`），`<400` 入泵门不放宽；仅非错误状态（`status<400`）
严格超限走 502 `response_too_large`（见 `src/handler/llm/dispatch.rs::stream_upstream_passthrough`）。
有界读：透传读取先判上游 `content-length`，再按 `[llm].nonstream_max_bytes`
有界读，不先全量缓冲；超限 502 **严格作用于非错误状态**，4xx/5xx 错误体不因体大
改写状态或正文（有界读/流式转发仅为内存安全，错误体按透传语义不改写，与 §4
「错误体按透传语义不改写」一致）。内部头隔离：透传前剔除上游所有
`x-veil-*` 内部头（大小写不敏感），网关自置 `x-veil-protocol`/`x-veil-normalized`
在剔除后写入，上游同名声不得覆盖或泄漏。

流式/非流超时口径：流式（SSE）转发使用
启动期构造的独立 client，**不设**覆盖整响应体读取的总超时，故长流不因
`[llm].timeout_secs`（默认 `30`s）被截断；该 client 当前**不配置读空闲超时**
（默认禁用/无），失活连接依赖 TCP keepalive，如需回收须另行交付。
`[llm].timeout_secs` 仅约束非流与 NonDialog 透传路径（保持既有 fail-fast 语义）。
两类 client 均于启动期构造并注入 `AppState`（`http_client`/`http_stream_client`），
请求路径不新建 `reqwest::Client`（见 `src/state.rs::build_stream_http_client`）。

Matrix sync 长轮询超时口径：Bot 的 `/_matrix/client/v3/sync`
向服务端声明 `timeout=SYNC_TIMEOUT_MS`（`30`s），**并**为该请求单独设置 per-request
总超时 `sync_request_timeout()`（长轮询窗口 + `SYNC_TIMEOUT_MARGIN_MS`=`15`s = `45`s），
逐请求覆盖共享 client 的 `[llm].timeout_secs`（reqwest `RequestBuilder::timeout` 语义：
仅作用于本请求并覆盖 `ClientBuilder::timeout`）。二者相等时服务端在窗口到点后再叠加
一个 RTT 才返回，客户端 deadline 恒先触发，空闲窗口每次都被截断为假失败（warn + 退避），
故窗口与余量均不得压缩；`whoami`/发送等短请求不带该覆盖，仍受 `[llm].timeout_secs`
约束（见 `src/service/matrix/branch.rs::sync_request_timeout`）。

sync 失败退避：常规序列 `1s→2s→4s→…→60s`（`sync_backoff_secs`，`1 << failures` 封顶 `60s`）；
当存在未决审批票时（`approval.pending_len() > 0`，含已决但尚未移除的条目）退避 SHALL 封顶
`2s`，以缩短 reaction 送达延迟（`sync_delay_secs(failures, pending)`）；待审清空后恢复常规范式。

非流请求遇上游 SSE 口径：非流请求（`stream` 未显式为 `true`）
而上游仍返回 `status<400` 且 `content-type: text/event-stream` 时，网关**复用已取得**的上游响应经
字节泵转发，SHALL NOT 重发上游请求（非幂等）；该路径受**非流 client 的 `[llm].timeout_secs`
总超时**约束（含响应体读取），超时按中途断流终端路径 fail-closed 收尾；需长流者 SHALL 显式
`stream:true` 以获独立无总超时 client。该口径不引入新增 `502`/错误码等 wire 行为。

上游重试分类：**拿头前**（`send()` 返回
`Ok` 之前）的 connect/timeout/请求层瞬断（reqwest `is_connect`/`is_timeout`/`is_request`）
统一退避重试，序列 `0.5s→1s→2s`、最多 3 次（初次 + 3 = 最多 4 次请求）；一旦拿到
响应头（`send()` 返回 `Ok`）即不重试，中段断连按上文「中途断流终端策略」
fail-closed 收尾。档位硬编码，见 `src/service/llm_gateway/mod.rs::RETRY_DELAYS_MS`
与 `MAX_RETRY_ATTEMPTS`。

非流超限观测口径：`[llm].nonstream_max_bytes`
严格超限（仅 `status<400`）恒返回 502 `response_too_large`，`len == cap` 放行、
`status>=400` 错误体不改写；超限判定先于空体/非 JSON 502 生效。本仓超限分支**无独立
指标与 warning、无状态门**；该选择记录见对应设计说明。

### 7.3 请求隔离声明

PII 映射**默认**按请求隔离（`Scope::pii` 请求级容器，请求结束即销毁，跨请求不互见）；
凭据 `vault` 与 PII `detector` 为进程单例只读复用（还原不断链）。口径（与
`src/service/metrics.rs` 模块文档**同字**）：**默认**请求级隔离为隐私硬要求；`[pii_scope].mode = "conversation"`
显式启用时在**有界、非持久**窗口内允许会话级关联。本仓默认隐私更严，代价是跨请求
prompt-cache 命中率下降，属有意权衡：命中率差异本地不测量（wont-measure）——命中率是上游
provider 侧计费指标，网关侧不可见真值，即使代价未知也不回退默认口径。

会话作用域模式（`[pii_scope].mode = "conversation"`，默认 `request`）：显式启用后，
会话键成功推导时同一会话键内的同一明文跨轮铸造同一 token，使发往上游的前缀字节逐轮稳定
（缓存友好）；**凭据仍为请求级授权（见下段），会话级仅承载 PII**。

- 隐私增量（不得隐藏）：启用 `conversation` 后明文在 TTL 窗口（`[pii_scope].ttl_secs`，默认 `1800`s）
  内常驻内存（相对「请求结束即销毁」属回归）；会话内关联可接受（上游 provider 本就关联同一
  上下文轮次）；跨会话隔离保持。
- MUST NOT 承诺清单：不承诺 provider 缓存命中率可测量的提升（wont-measure 保持）、跨会话 token
  稳定性、**Responses 标量 `input` 形态的会话级 token 稳定**、**序号空间饱和后的 `fuzzy`
  还原确定性**、凭据占位符稳定性、零明文常驻、网关重启后 token 稳定、键推导含糊时的任何行为。
- 前置条件（会话级缓存友好**当且仅当**会话键成功推导时成立）：键按统一优先级首个命中者胜——
  同一个 `SessionIdentity` 同时服务 PII 作用域、请求记录与 `$conversation`，不再区分 PII 窄链与遥测宽链：
  ① `[session].headers` 有序链首个合法非空值（≤256 字节、可见 ASCII；经租户命名空间 + HMAC，原值绝不作键）；
  ② Responses `conversation`（字符串或 `{id}`；**先经别名表解析**，命中返回绑定 canonical，未命中才按
  `scoped_key` 派生）；
  ③ Responses `previous_response_id`（**仅别名表命中**；未命中视为该来源未命中并继续下一级，不设锚点、
  不新建键）；
  ④ Chat/Responses `prompt_cache_key`（≤256 字节、可见 ASCII；Anthropic 不接受）；
  ⑤ 稳定前缀（要求 `tools` + `system` + 首个 user turn 三者齐备，对脱敏前规范化前缀做 HMAC；**只产生 PII 键**，
  不产生日志会话来源与出站锚点）；
  ⑥ 逐请求。
  三个不可信客户端标识头 `x-opencode-parent-session-id`/`x-session-affinity`/`x-session-id` **没有 opt-in
  路径**（启动期即拒绝）；只发送它们的请求日志 `session_source=none`、PII 逐请求——宁可损失跨轮 token 稳定，
  也不让共享头把两个客户端并进同一作用域。原因是 PII 作用域的隔离边界只剩会话键值本身：上游 API key 由
  `[llm.targets].headers` 注入时客户端不带凭据头，`tenant_fingerprint` 对所有客户端取值相同；若纳入上述
  基础设施头，两个逻辑客户端会落到同一会话键、共享同一 `PiiScope` 占位符注册表，一方的明文可被还原进
  另一方响应；
  ②–④ 协议原生键**按协议白名单，不跨协议接受**：Anthropic MUST NOT 接受 `prompt_cache_key`/
  `previous_response_id`；Chat MUST NOT 接受 `previous_response_id`；协议不匹配的原生字段**静默忽略**
  （不命中、不改变后续级别、不告警、不计数）。⑤ 的字段提取同样按协议白名单——Anthropic 取原生顶层
   `system` 或 `messages` 首条（索引 0）；Chat 仅 `messages` 首条（索引 0）；Responses 取 `instructions`（首个 user turn 取**数组形**
  `input`），协议外字段不越界参与。①②④ 依赖客户端配合，⑤ 依赖请求形态齐备。
- 降级行为：**纯多轮 `messages` 请求（无工具、无会话键头、无协议原生键）即便
  `[pii_scope].mode = "conversation"` 亦落第 ⑥ 级逐请求**，不获跨轮 token 稳定；**Responses 标量（字符串）
  `input` 简写形态的第 ⑤ 级不可命中**（标量 `input` 是「当前轮全文」、随轮次增长，不作稳定 turn 锚点），
  同样落第 ⑥ 级逐请求并由既有 `record_request_fallback()` 计入观测；以上降级**不报错、不伪造键**
  （缓存失配属预期降级，非缺陷）。
- 缓存稳定性边界（已成立但 MUST NOT 作为稳定承诺）：(a) 第 ⑤ 级要求 `tools` + `system` +
  首个 user turn 的**内容跨轮冻结**，改写其内容即换键（键序/工具序扰动已由规范化归一，不在此列）；
  (b) 租户指纹纳入**完整上游基址（含 path/query）**与归一化客户端凭据头，切换上游基址或轮换凭据
  即换命名空间、此前铸造的键不可解析（缓存失配/重新铸造，不报错）；(c) 会话期间修改
  `[redaction].placeholder_prompt_text`（或切换注入开关）改变发往上游的前缀字节，应冻结该配置；(d)
  `src/service/json_walk.rs::SCAN_INPUT_LIMIT`（1 MiB）、`::CONTAINER_NEST_LIMIT`（128 层）、
  `::DEPTH_LIMIT`（5 层 stringified JSON）为回退阈值，超限正文回退原样处理，可能改变该请求的
  序列化形状。以上边界均不改变 token 还原正确性。
- 占位符说明注入的跨轮边界：注入仅在脱敏后请求体**仍含占位符 token** 时发生
  （`src/handler/llm/rewrite.rs` 经 `src/service/llm_gateway/placeholder.rs::has_placeholder_tokens` 判定），
  故「同会话两轮前缀字节一致」仅对**两轮均含 token**成立；token 首次出现的那一轮 SHALL 允许头部新增
  说明、前缀字节较前一轮增长（合法增长，非缓存失稳缺陷）。与 §7.7 同口径。
- 会话键头转发与保留名校验：客户端请求头默认**逐值原样转发上游**——包括整个会话头链
  （`x-opencode-session`、`x-opencode-session-id`、`x-opencode-parent-session-id`、
  `x-session-affinity`、`x-session-id`）与 `[session].headers` 中声明的任意普通客户端头名，
  行为与 `[pii_scope].mode` 取值无关（默认 `request` 模式同样转发）。
  仅有的隐式移除是传输层口径：逐跳头（§7.1）、`host`/`content-length`/`content-encoding`/`accept-encoding`
  与 `x-veil-*` 内部命名空间（默认链首项 `x-veil-conversation-id` 属该命名空间，故恒被移除）。
  需要上游看不到某个头时，由**目标级 `drop_headers` 显式声明**（大小写不敏感、删除全部值，
  在隐式过滤之后、`headers` 注入之前生效，`override_existing` 两态均生效）。
  `override_existing` 只决定配置头与客户端同名头冲突时的取舍（`true` = 配置恒胜，`false` = 保留客户端副本、仅补缺），
  不删除任何客户端头。
  `[session].headers` 中的头名仅用于推导会话作用域与展开 `$conversation`；头名与取值 MUST NOT 出现在任何日志行
  （与是否转发无关，日志隐私口径不变；`Config` 的 debug 输出亦对头链脱敏）。该键在启动期做完整校验
  （fail-closed）：非空数组、每项须为合法 HTTP 头名、大小写归一后不得重复、命中保留鉴权/传输头名
  （`authorization`/`x-api-key`/`api-key`/HOP 集/`host`/`content-length`/`content-encoding`/
  `accept-encoding`/`transfer-encoding`/`cookie`）或不可信客户端标识头
  （`x-opencode-parent-session-id`/`x-session-affinity`/`x-session-id`）即拒启动。
- 熵源故障 fail-closed：PII 注册失败区分两类——待注册值**本身即 token 形态/保留前缀**时
  静默跳过（既有语义，不替换、不改写、不失败）；`rand8` 的 `OsRng` **熵源/内部故障**时记 `warn!`
  （不含明文/token/键/头值）并计入指标，且**拒绝以未脱敏正文转发上游**：请求以 HTTP `502` + 错误码
  `E_PII_UNAVAILABLE`（码字面定义于 `src/error.rs`）收敛。
- 会话别名表容量与写回观测：容量由 `[session].alias_max_entries` 承载（按**别名条目**计，缺省 `1024`，
  与 `pii_scope.max_conversations` 解耦；每个 Responses 响应最多写 `response.id` 与 `conversation.id` 两条，
  故 1024 约覆盖 512 个响应会话）；达容量逐出最旧条目时计 `session_alias_evict`。写回仅限 Responses **2xx**
  响应（`src/service/redaction/writeback.rs::ConversationWriteback` 绑定，`CaptureTracker` 计数；
  入口为 `src/handler/llm/pump/spawn/event_loop.rs`、`src/handler/llm/nonstream.rs` 与
  `dispatch::stream_upstream_passthrough`）：`response.id` 恒绑定到请求时 canonical，`conversation.id` 仅在请求
  未携带 `conversation` 字段时绑定；错误响应、`error.id`/`message.id`/`data.id` 与非 Responses 响应一律不写。
  `conversation_writeback_miss` 仅在「Responses 2xx 缺 `response.id` 且存在会话级 `PiiScope`」时每响应计一次；
  `session_bind_miss` 仅在「已取得可用上游 id 但无 canonical」时每响应计一次；二者互斥、不双计。
  流式仅在**干净完成**（非截断、非传输错误、非 hold 溢出）时判定；`status >= 400` 与流中段截断不计入。
- 会话键回退可观测：仅三类**可判定**降级事件记 `tracing::warn!`（不含键/头值/明文/token）
  与内部计数——键推导返 `None` 落第 ⑥ 级、`ConversationScopeStore` 缺失、显式会话键头存在但非法被
  静默丢弃；「中途换键/变级」因键推导为逐请求无状态纯函数而不可观测，登记为非目标，**不新增**下游
  可观测响应头（`x-veil-scope` 及等价物非目标）。
- 模式开关：`[pii_scope].mode` 默认 `request`；`[pii_scope].ttl_secs`
  （默认 `1800`）、`[pii_scope].max_conversations`（默认 `1024`）为 `conversation` 模式参数；
  会话头链 `[session].headers`（默认 `["x-veil-conversation-id", "x-opencode-session",
  "x-opencode-session-id"]`）与别名容量 `[session].alias_max_entries`（默认 `1024`）与模式正交生效；
  非法值一律拒启动（fail-closed）。
- `$conversation-auto` 观测：`/_admin/metrics` 的 `pii_scope` 对象只读暴露
  `conversation_auto_generated`/`conversation_auto_reused`/`conversation_auto_skipped_missing_peer`
  三计数；不记录完整自动 id、原始对端地址或 key，自动 id 不进入请求日志/审计会话列。

凭据还原授权：响应侧凭据
还原为**请求级授权**——仅当 token 属「本请求脱敏实际产出」（minted-set，随请求销毁）时才
调用 vault 还原；调用方自带的 `__CRED_<n>__` 字面量不还原（原样透传），不借进程单例的历史映射还原。
字面 token 无法还原属**有意收紧**（授权判据：非本请求产出者不还原）；依赖该行为的调用方须改由
请求侧真实脱敏产出 token。

PII 与凭据计数口径：

- `pii_hits` = 同一请求内内置/字典 PII 命中**既有作用域映射**（未新铸）的出现次数；`pii_miss` = 新铸占位符次数。
  两者按**出现点**逐个判定（同一字符串叶内同一值出现两次时，第一次计 `pii_miss`、第二次计 `pii_hits`）；
  `pii_miss` 为新增列，在 `metrics_daily` / `metrics_hourly` /
  `metrics_five_min` 三表同窗同协议累加（旧库启动期以幂等 `ALTER TABLE ... ADD COLUMN` 补列，只加不改既有列）。
- 由配置文件自定义规则（`[redaction].custom_rules_file`/`custom_patterns_file`/`custom_dict_file`）命中的值**显式排除**：不计入 `pii_hits`/`pii_miss`（该口径只覆盖内置与字典 PII）。
- `cred_hits` = 本次 LLM 请求内凭据明文**被替换的出现次数**；与凭据 API 侧计数
  **不同源、不可直接对账**；本仓不提供 `cred_miss`（请求路径不新铸凭据 token）。
- 作用域：`[pii_scope].mode = "request"`（默认）下两项 PII 计数仅反映同一请求内复用；`conversation` 模式下可跨轮命中，
  与进程级持久映射不同源（与本节上文请求隔离条目同口径）。
- 范围与暴露面：三项计数仅由**请求侧**脱敏路径产出（响应侧占位符还原不计入），仅对对话端点
  （非 `NonDialog`、非 `redact_only`）计数；总量在 `/_admin/metrics` 快照顶层与 SSE `metrics` 快照指标树中
  以同名字段暴露，并按窗口落在 `/_admin/series` 行内（快照为环内累计、series 为按窗口切分，口径一致）。
- 值级采样接线：`[redaction].value_sample_enabled` 开启后，chat-tail 请求命中 PII 时经真实请求路径调用
  `PiiValueSampler::sample`，`upstream` 取入口端口字符串、不得为空串；未配置
  `PII_VALUE_SAMPLE_HMAC_KEY` 时启动输出告警；采样只落掩码与 hash、不落明文。
- series 点时间字段：`/_admin/series` 与 SSE 快照的每个点新增 additive `ts_start`（`i64`，窗口起始 Unix 秒 =
  `window` 序号 × 桶跨度：`daily` 86400、`hourly` 3600、`five_min`/`5min` 300）；`window` 仍为内部键
  （`d`/`h`/`m` 前缀 + 整数序号），仅用于排序/过滤/驱逐，其形态与整数序不变量（`window_ord`、`since` 过滤、
  retention 驱逐）不变；SSE 快照与 REST 的 series 行继续同形。

### 7.4 遗留变量兼容表

| 遗留变量 | 状态 | 改用 |
|:---------|:-----|:-----|
| `CREDENTIAL_MASTER_PASSWORD` | 二进制不读取 | 主密码口令改走 TPM 解封（`startup_tpm_in`） |
| `CREDENTIAL_PORT` | 二进制不读取 | 宿主机端口改用 `PORT_8877/8878/8879`（仅改映射） |
| `ENV` | 二进制不读取（置位启动 warn） | dev 环境显式配置 `OBSERVABILITY_ADMIN_TOKEN` 并携带 `X-Admin-Token`（回环免 token 未迁移，见 §6.6） |
| `ALLOW_LOOPBACK_NO_TOKEN` | 二进制不读取（置位启动 warn） | 回环免 token 未迁移：dev 环境显式配置 `OBSERVABILITY_ADMIN_TOKEN` 并携带 `X-Admin-Token`（见 §6.6） |
| `CREDENTIAL_API_PORT` | 二进制不读取（置位启动 warn） | 入口统一走 `[server].surface_mode` + 单端口 `8877`（见 §8.4） |
| `CREDENTIAL_ADMIN_TOKEN` | 二进制不读取（置位启动 warn） | 无替代：启动期交叉校验已废除；管理面/紧急吊销统一用 `OBSERVABILITY_ADMIN_TOKEN`（独立 token 由部署面保证，见 §7.5） |
| `AUDIT_ENABLED` | 二进制不读取（置位启动 warn） | 审计模式改用配置文件的 `[audit].mode`；env 真值回退（→ `block`）已移除（见 §6.10） |

上表 7 项是**检出置位即 warn、一律不读取**的遗留名，与 `LEGACY_IGNORED_VARS` 逐项锁步；
须改用「改用」列给出的新形态。

四个非规范拼写（`AUDIT_TIMEOUT`、`NORMALIZE_JSON_WHITESPACE`、`PII_PREV_ID_MAX_ENTRIES`、
`OBSERVABILITY_DISABLE`）与任意未知 env **完全不可区分**：不在白名单、不在迁移清单，置位既不改变生效值、
也不产生任何告警。对应概念只由配置文件承载（规范键见 §1 键表）；管理面为**正向**开关
`[admin].enabled`（缺省 `true`，`false` 才关闭）。另有两个已删除会话规范名不属此列——它们非空置位即
fail-closed 拒启动（见 §1 例外④）。

### 7.5 吊销与注册鉴权声明

- 写端点鉴权前置：常规吊销 `POST /revoke`、注册 `POST /register-caller`、
  哈希变更 `POST /approve-hash-change` 的三因子守卫在部署未配置部署密钥
  （`VEILCTL_SECRET` 为空）时 fail-closed，动作前返回 `403`（`E_AUTH`）；
  须配置非空部署密钥。紧急吊销 `POST /revoke/emergency` 只认管理 token（见下）。
- 紧急吊销 `POST /revoke/emergency`：**必须**携带有效管理 token（请求体 `admin_token`
  或 `X-Admin-Token` 头，源为 `OBSERVABILITY_ADMIN_TOKEN`）；命中即直接吊销，不建审批单。
  未携带/无效时**网络位置不再构成任何放行依据**（客户端自证字段一律不受理），
  须先通过三因子校验（`body.auth` + `body.secret`，与写端点同源），不成立返回 `401`/`403`
  且**不建审批单**；三因子成立才转常规审批（`202 + E_PENDING`，条目未吊销）。
  容器内对端恒为 docker 网关地址，旧的按对端网段判定等于同网络任意容器可无 token 吊销，
  故已删除（`src/service/credential/vault_ops.rs::emergency_revoke`）。
- **Break-glass 前提（运维必读）**：无管理 token 的三因子路径需要建 Matrix 审批票，
  因此**依赖 Matrix homeserver 可达**；Matrix 不可达时建票失败，接口返回 `403` 而非 `202`。
  即"无 `OBSERVABILITY_ADMIN_TOKEN` + Matrix 宕机"等于**无法紧急吊销**。
  `OBSERVABILITY_ADMIN_TOKEN` 必须作为托管凭据长期持有，不能假设三因子通道总能兜底；
  上线前应演练一次"Matrix 宕机 + 紧急吊销"以确认 token 可用。
  调用示例：

  ```bash
  curl -sS -X POST http://127.0.0.1:8877/revoke/emergency \
    -H "X-Admin-Token: $OBSERVABILITY_ADMIN_TOKEN" \
    -H "content-type: application/json" \
    -d '{"caller_path":"/s/job.sh"}'
  ```
- 常规吊销 `POST /revoke`：经 Matrix 审批确认后执行——
  建单（`MatrixBranch::Revoke`，预置 `✅`/`❎`）后仅 `✅` 置 `revoked=true` 且 `enabled=false`；
  `♾️` 不受理（回执，票保持未决）、`❎` 与等待超时**保持条目原状**（不做破坏性动作）。
  默认 `202` 抛单，`[credential.approval].block_wait = true` 阻塞至 `300s`。
- `GET /registrations`：要求管理面鉴权（`X-Admin-Token` 或部署密钥
  `X-Veilctl-Secret`，见 `src/handler/credential.rs::registrations_handler`），两者皆缺/不匹配 401。
  Go `veilctl list` 携带部署密钥可用。
- 哈希变更 `POST /approve-hash-change`：`reaction` **必填**——
  `♾️` 批准新哈希并置 `allow_mode = allow`（自动放行）；`✅` 批准新哈希并降级为人工审批
  （`allow_mode = pending`）；`❎` 置 `enabled=false`。三态均写入旧哈希宽限
  （`old_hash` + `old_hash_expires_at = now + 3600s`）并更新 `script_sha256`。
  `reg_id` 仍可缺省回退 `caller_path`；`reaction` 缺省/空串/旧解锁表情/集合外取值返回 `400`
  并列出合法取值 `♾️`/`✅`/`❎`。
- 旧格式迁移：`[storage].caller_registry_path` 指向旧格式
  （`version`/`callers`/`allowed_entries` 形态）时，加载期一次性迁移——先备份 `.bak`（备份失败
  拒绝覆盖写，fail-closed），随后以新格式写回并返回内存态；新格式文件直读、不生成 `.bak`、不改写。
  只读挂载下备份失败会拒绝启动（报错指明 `.bak` 原因），调整挂载权限后重启即可，不会损坏旧文件。
- 审批消息内容：**票面为人类可读文本，不是机读契约**——不要按分隔符解析它，也不要依赖
  其行序；需要结构化数据请读 `/_admin/*` 事件环、审计日志或注册表。消息按行呈现：
  标题行（`⏳` + 业务称谓 + 本次请求对象）、调用方行、零至两条事实行、reaction 图例行。
  必含可读原因（机器原因串映射为短语；映射缺失时省略该段，绝不回落原文）、调用方身份，
  以及凭据场景的条目/字段元数据
  （如 `和风天气 / 授权码`）；已注册调用方呈现注册 `name`，未注册呈现路径并标注未注册。
  未注册调用方在身份后标注「（未注册）」；命令票的下游身份标签与未注册标注同现。
  正文**不含** Matrix 房间标识（消息本身即发往该房间），**不含**调用方哈希——完整哈希
  仅存于审计日志、注册表与内部 pending 键（`caller_path:caller_hash`，该键同时是限流与
  去重维度，不参与展示）。唯一例外是脚本哈希变更票：它呈现期望与实际哈希各 8 位短前缀，
  因为该票的审批对象就是"哈希变了"这件事。敏感值（凭据明文、部署 Secret）不落消息。

### 7.6 非对话透传声明

- 非对话路径（`Protocol::NonDialog`，如模型列表等非 `chat/messages/responses`
  尾缀）保持字节透传： hop 头过滤后原文转发，不做用量记录、审计判定与
  凭据/PII 还原。
- 入站 query 随 path 一并转发：网关保留请求目标的原始 query 切片（`Uri::query()`），
  按「path + `?` + 原始 query」拼接上游 URL，**保序、保 `%` 编码与 `+` 形态**，
  不重排、不重编码；无 query 时不追加 `?`。该转发**不改写 body**，也不触发
  审计判定与用量记录（与 §5「LLM 代理透传任意 `/{tail}`」口径一致，消除漂移）。
  上游基址自带 query（`?x=y`）时把入站 query 以 `&` 合并到基址 query 之后，不产生双 `?`。
- 每次透传记 `GatewayMetrics.nondialog_passthrough`（流量验证用）；
  若流量验证表明该臂承载对话体需补还原/审计/用量，另立任务跟进。
- 非对话尾的空响应按 §7.2「空体 502 四分支一致性」的**非对话豁免**分支原文透传：不转 502、
  不计对话用量。

### 7.7 请求归一化声明（`x-veil-normalized`，注入即声明）

- 下游响应头 `x-veil-normalized: json-whitespace` 当且仅当转发前请求体被重序列化为紧凑 JSON
  时置位；未置位时无此头（不以空值占位）。该头只发下游，不向上游转发。
- 置位条件三选一：① Chat `stream_options` 注入分支（恒经 `to_vec` 重序列化，与配置开关无关，
  无条件置位，见 `src/handler/llm/rewrite.rs`；Responses 不注入，故不因此置位）；② `[redaction].normalize_json_whitespace = true` 且请求体可解析为
  JSON（紧凑化重序列化）；③ 占位符说明注入分支（经 `to_string` 紧凑重序列化）。
  纯脱敏替换与原文透传口径：JSON 容器内的脱敏替换经 `json_walk` loads→walk→dumps
  紧凑重序列化（`scope.rs::redact_request`），重序列化即置位 `x-veil-normalized`
  （`normalized_out` 随实际重序列化置位，不再有缺口）；原文透传（零替换）
  与非 JSON 字节级替换不置位。
- 响应侧字节保真与请求侧已知偏离：响应帧除占位符还原写回（含 RFC 8259 JSON 转义写回）
  外逐字节透传，不触发 `loads→walk→dumps` 全帧重序列化；键序、数字表示（如 `1e3`）
  与空白均不改写，还原写回仅改占位符 span，不引入键序、数字表示或空白改写。请求侧重序列化
  路径（上「置位条件」②③与 JSON 容器内脱敏替换）保持对象键序（`serde_json` `preserve_order`），
  但数字表示与空白仍可能被 `serde_json` 规整（已知偏离，如 `1e3` → `1000.0`），
  对上游实际收到的请求体做字节级比对须以此为准。
- 非流两处响应与 SSE 流响应均按同一 `normalized_out` 置位（见 `src/handler/llm/nonstream.rs`、
  `src/handler/llm/pump/event.rs::build_sse_response`，  经 `pump.rs` 与 `handler/llm/mod.rs` 重导出亦可用。
- 占位符说明注入的跨轮前缀增长边界（与 §7.3 同口径）：说明注入分支（置位条件③）仅在
  脱敏后请求体仍含占位符 token 时发生（经 `src/service/llm_gateway/placeholder.rs::has_placeholder_tokens`
  判定），故「同会话两轮前缀字节一致」仅对两轮均含 token 成立；token 首次出现的那一轮允许头部新增
  说明、前缀字节较前一轮增长（合法增长，非缓存失稳）；既有幂等守卫（已含说明不重复前插、返回原字节）
  不变。容器缺失时三协议不对称（Anthropic 缺 `system` 新建、Chat/Responses 容器缺失即不注入）见
  `src/service/llm_gateway/placeholder.rs::placeholder_schema_ok` 与本节上文「置位条件」。

### 7.8 PII 还原超集与残缺清理语义

- fuzzy 还原超集：`[redaction].fuzzy_restore`（默认关闭）开启时按序号回查的宽松还原属
  **有意超集**——截断/改写形（大小写漂移等）亦可还原；边界锁定为**仅请求表可还原**，
  未知序号 SHALL NOT 被解析为任何明文（该步不还原；完整 token 形态随后按本节下条原样透传）。
  开关关闭时仅精确形态还原，口径与既有行为一致。生产建议保持默认关闭。
- 未注册/未授权完整 token 原样透传：响应出口在 PII 还原之后不遮蔽或移除——
  完整未注册 PII token 形（`__PII_<seq>_<rand8>__`）与未授权完整凭据 token 形（`__CRED_*__`）
  逐字节原样透出（不还原、不移除、不掩码）；已注册完整 token（含 `conversation` 模式同会话键
  早期轮次注册者）照常还原，SHALL NOT 被移除。「跳过点分类可观测」的移除见 §6.13。
- 残缺占位符剥离为**有意收窄**：仅剥离确证残缺续段（`__PI` + 可选 `I` +
  可选 `_序号` + 可选 hex 段，且后随边界）；无序号 hex 形（如 `__PII_AB`）与后随合法
  单词字符的正文（如 `__PIXEL`/`__PII_DATA`）**不剥**，避免误删用户数据；
  完整形态的负向前瞻豁免正是完整未注册 token 得以原样透传的机制（PII 侧与凭据侧同一机制），SHALL NOT 改为对完整形态剥离。
- 引擎错误为**已声明降级**：两条残缺剥离模式经 `try_replacen` 执行（MUST NOT 用任何内部
  `unwrap` 的 `replace_all`），正则引擎返回 `Err`（含回溯步数超限）时**原样返回输入**并记一条
  60 秒限流的 `warn`（文案只含场景与输入字节数，不含请求内容），不 panic、不终止进程。
  降级不会泄漏已脱敏明文这一点，SHALL 按调用路径分别判定，MUST NOT 一概而论：
  ① 请求侧全部调用点在脱敏之后（`redaction/scope.rs:246,248,280`）；
  ② 响应侧非流式全部调用点在还原之后（`scope.rs:293,310`、`handler/llm/nonstream.rs:413,722`）；
  ③ 响应侧 SSE 残余帧在还原**之前**（`service/sse/parser.rs:85` 的 `Utf8ByteBuffer::flush_text`，
  经 `SseParser::residual_json_aware` 由 `handler/llm/pump/spawn/terminal.rs:269` 的终端收尾调用），
  作用于**上游原始残余字节**，入参规模受 `[llm].sse_frame_hard_bytes`（默认 8MiB、可配置、
  无上界）约束——该路径上 `Err` 原样返回等价于「跳过残缺剥离」，因该文本本就发往客户端而
  不新增明文暴露面，但 MUST NOT 据此推断其入参不含明文；新增其它前置调用点时同样按此判定。
  可达性由「回溯步数上界随输入长度线性增长（基础余量 1,000,000 + 8 × 字节数，硬上限
  268,435,456）」与「单次调用声明上限 `GATEWAY_BODY_LIMIT_BYTES`（10MiB）」共同保证为
  不可达；余量以「同一最坏输入在 `limit / 2` 下仍返回 `Ok`」自证 ≥2×。实现见
  `src/service/pii/chunk/strip.rs::backtrack_limit_for`。
- **内置联合正则残留限制（MUST 显式声明）**：内置 7 recognizer 的联合正则迭代扫描不再经
  `.flatten()` 吞掉 `Err`——某区间返回 `Err` 时按 ≤8KiB 窗口递归对半重扫（交叠
  ≥512 字节，地板 1KiB），`bank_card` 的前 64 / 后 16 字节上下文取自**原始全文**，
  命中偏移为相对全文的绝对下标（见 `src/service/pii/chunk/scan.rs::scan_range`）。
  重扫使用按窗口尺寸标定的正则实例（`detector.rs::combined_re_window`，上界约
  1MiB + 8 × 8KiB ≈ 1.07M 步）而非整叶实例：整叶实例的上界是 `1MiB + 8 × 叶长`，
  一个 8KiB 窗口在 10MiB 叶里会分到 ≈81M 步预算，递归叠乘后最坏为
  `O(窗口数 × 8 × 叶长)`；按窗口标定后每窗每轮预算恒为常数，总步数预算回到 `O(n)`。
  8KiB 对当前构建的最小 `Err` 阈值（`@` / `_` 类 ≈512KiB）留 ≈64× 余量，取值为钉住重扫
  成本并远低于 `SCAN_INPUT_LIMIT`（1MiB），不是贴着阈值；联合正则约 10–15 步/字节，
  故 ≈512KiB 及以上的分块**本就会** `Err` 一次并进入重扫（成本约 2×、有界），属设计内行为。
  重扫仍失败时限流 `warn` 并**保留已得命中**，MUST NOT 以零命中冒充「无 PII」。
  残留限制：**单个 token 的宽度超过 512 字节交叠量时，恰好跨越窗口边界仍可能漏检**
  （`api_key` 的 `[A-Za-z0-9_-]{16,}` 无上界，其余内置形态均远小于 512 字节）；
  该限制是既有缺陷的残留，本机制只缩小不消除。

### 7.10 掩码边缘与别名

- kind 别名集：`mask_pii_value` 受理 `bankcard`（等价 `bank_card`）、
  `id_card`（与 `bank_card` 同分支）与 `apikey`（等价 `api_key`），行为与主名逐字一致，
  属已声明兼容超集；别名集以本条登记为准。
- 非 4 段 IPv4 形：字符数 `<8` → 首 1/尾 1
  （如 `123456` → `1****6`），`>=8` → 前 4/后 4（如 `12345678` → `1234****5678`）；
  4 段形仍为 `{前}.{二}.**.**`。
- email：域名含 `.` → `***@***.<suffix>`；含 `@`
  但域名无 `.` → `***@***`（如 `a@b` → `***@***`）；无 `@` 落短值口径。
  其余分支与 64 字符截断上限不变。
- 摘要引擎兜底：管理面事件摘要引擎 `redact_summary`
  对 IPv4（4 段形）、身份证（17 位 + 数字/`X`）、卡号（13-19 位连续数字）三类形态兜底替换为
  `[REDACTED:ipv4]`/`[REDACTED:id_card]`/`[REDACTED:bank_card]`（检出形态与 `sample_mask`
  对应分支同口径）；摘要输出不含三类明文。

### 7.11 Anthropic 扩展思考签名连续性声明

会话级 token 稳定（`[pii_scope].mode = "conversation"` 且会话键成功推导，见 §7.3）是 Anthropic 扩展思考
（extended thinking）`signature` 连续性的**必要条件**（非充分条件）。本仓**不**承诺签名连续性——
MUST NOT 声称已实现或已验证。残余限制（三项）：① 网关**不校验**上游签名（`thinking_delta` 文本还原为
明文，`signature` 为对**占位符文本**的 opaque 签名）；② 会话条目淘汰/进程重启后 token 重新铸造；
③ 其他 provider 的签名 thinking 不在范围内。

本声明自 2026-09-16 起**生效**。

缓存稳定性边界（与 §7.3 同口径的 MUST NOT 承诺登记）：会话级 token 稳定（及本节签名连续性的
必要条件）仅在下列条件同时成立时才有意义——(a) 第 3 级稳定前缀的 `tools`/`system`/首个 user turn 内容
跨轮冻结；(b) 完整上游基址（含 path/query）与客户端凭据头归一不变；(c) `[redaction].placeholder_prompt_text`
与注入开关在会话期间冻结；(d) 正文未触发 `json_walk` 回退阈值（`src/service/json_walk.rs::SCAN_INPUT_LIMIT`
1 MiB / `::CONTAINER_NEST_LIMIT` 128 层 / `::DEPTH_LIMIT` 5 层 stringified JSON）。任一不满足即可能换键或
改变前缀字节，属已登记边界，不改变 token 还原正确性。

### 7.13 出站 TLS 信任根与构建期密码学依赖

`reqwest` 经 `rustls` feature 与 `rustls-platform-verifier` 取**操作系统信任库**，
故出站 HTTPS 的信任根来源为「OS 信任库」，属安全姿态声明：

- 运行环境必须提供系统 CA（容器 runtime 已装 `ca-certificates`，见 `Dockerfile`）；
  最小镜像缺 CA 即握手失败。
- OS 中注入的企业 MITM CA 会一并被信任。若要求「只信内置根、不信任系统注入 CA」，
  `0.13` 无对应 feature，须自配 rustls provider/roots，属另行交付。
- 构建期密码学依赖：`rustls` 经 `aws-lc-rs`（`aws-lc-sys`）编译 C/C++ 源码，需要
  C++ 编译器与 `cmake`；Dockerfile builder 阶段已显式安装 `g++ cmake make`
  （`rust:slim` 仅自带 gcc/cc/perl，缺则 `docker build` 失败）。
- 构建期工具链下限：源码使用 `str::floor_char_boundary`/`ceil_char_boundary`
  （`src/service/pii/chunk.rs`、`src/service/sse/parser.rs`），在 `1.89` 上仍为
  unstable（`E0658`）。两轴分工显式登记：
  **开发/门禁**工具链由 `rust-toolchain.toml` 声明为 nightly（`gate.sh` 的
  `cargo fmt --check`/`clippy` 依赖 nightly 的 rustfmt 不稳定选项，配置真源为仓库根
  `rustfmt.toml`）；
  **构建**工具链下限由 `Cargo.toml` 的 `package.rust-version` 声明（= `1.98.1`，
  即 Docker builder 已验证版本），任何更旧工具链（含 Dockerfile base tag 落后）在
  cargo 处即 fail-fast，不再等到 E0658。Docker builder 用 stable 即可（不跑 fmt/
  clippy，因此无需 nightly、不触发构建期下载）；base tag 须 ≥ 该下限，改动任一侧须
  重跑 `docker build` 验证，不得改用滚动 tag。

### 7.14 逐请求记录与 `range` 口径

`[request_log].enabled`（默认 `true`）开启时，每个 LLM 请求落一行到
`metrics.sqlite` 的 `llm_requests` 表（与指标同库、不同表），并由 `counted_metrics=1` 的行
聚合出 `request_model_rollup` 投影（粒度/窗口/协议/模型四键）。写入路径为有界队列
（`REQUEST_QUEUE_CAP` = 4096，满则丢最旧并计 `dropped`）+ 2 秒或积压 ≥64 行的单事务批量写，
关闭路径 `flush_blocking` 兜底。`llm_requests` 按 `[request_log].retention_days`
（默认 `7`，`0` = 不清理）删除；`request_model_rollup` 随窗口数驱逐（`d` 32 / `h` 170 / `m` 13）。
本表只存元数据与脱敏摘要，不存请求/响应正文；`upstream` 只记 `host:port`。

`session_id` 取同一个 `SessionIdentity` 做带域分离的 HMAC 摘要（保留 16 hex）：会话级来源
（① `[session].headers` 有序链 ② Responses `conversation` ③ 别名命中的 `previous_response_id`
④ `prompt_cache_key`）对 `identity.canonical` 计算；用户级来源（`metadata.user_id`/`safety_identifier`/
`user`）对 `log_user.value` 计算同一公式。`session_source` 恰为
`header`/`conversation`/`prev_response`/`cache_key`/`user_id`/`safety_identifier`/`user`/`none`
八档（旧库遗留的 `prev_message` 由控制台显示为「历史来源」，不作为现行来源）；原始值不落库。
摘要域串与 `conversation_key` 不同，同一原文两条路径结果不等。
**日志与 PII 同源**：`conversation` 模式下会话级来源使用同一 canonical；`request` 模式允许日志显示会话来源
而 PII 逐请求（预期语义）；稳定前缀级只产生 PII canonical，日志回落到用户级或 `none`。仅发送
`x-opencode-parent-session-id`/`x-session-affinity`/`x-session-id` 的请求不产生会话来源（三者无 opt-in 路径）。
未设 `PII_VALUE_SAMPLE_HMAC_KEY` 时该列为 `NULL`、`session_scope` 为 `none`，不退化为无密钥哈希。
`session_scope` 区分会话级来源（头 / `conversation` / `previous_response_id` / `prompt_cache_key`）
与用户级来源（`metadata.user_id` / `safety_identifier` / `user`），供 `/_admin/requests?scope=` 过滤。

**`range` 分档**（`/_admin/metrics`、`/_admin/requests`、`/_admin/events`、`/_admin/commands`
及 SSE 快照共用；`/_admin/series` 只把 `range` 折算为窗口键 `since`）：

| `range` | 取数路径 | `boundary_slack_secs` |
|:--|:--|:--|
| `1h` | 内存环最早样本 ≤ `now-3600` 时按 `ts_secs` 秒级过滤；否则退回 `five_min` 窗口求和（`AGGS_FIVE_MIN_KEEP` = 13 窗 = 当前窗 + 12 个完整窗，恰好覆盖 60 分钟），并置 `partial=true` | 环路径 `0`，兜底 `300` |
| `24h` | `hourly` 窗口求和（`AGGS_HOURLY_KEEP` = 170） | `3600` |
| `7d` / `30d` | `daily` 窗口求和（`AGGS_DAILY_KEEP` = 32） | `86400` |

窗口路径的下界是**窗口对齐**的：`since_ts` 取包含 `now - span` 的窗口起点，最多比 `now - span`
早一个粒度跨度；当前窗尚未走完，其计数同样不完整。这两个方向合起来由 `boundary_slack_secs`
声明为一个粒度跨度的误差上界。环路径的 `since_ts` 精确为 `now - span`。
`/_admin/requests`/`events`/`commands` 按 `ts_secs` 精确过滤（无窗口对齐），其
`boundary_slack_secs` 恒 `0`。`/_admin/events` 同时给出 `range` 与显式 `since` 时取较晚
（更大）的那个下界；`/_admin/series` 的 `range` 只折算为 `[dhm]<整数>` 形态的 `since`，
显式 `since` 优先（两者跨粒度数值不可比，故不取 max）。

**覆盖与精度**：

- `coverage_secs = now - max(下界, earliest_available_ts)`。`earliest_available_ts` 取环内最早
  样本（环路径）或最早保留窗口起点（窗口路径）；下界对范围快照取**未对齐**的 `now - span`
  （`src/service/metrics/aggregate/range.rs::snapshot_in_range`），对
  `/_admin/requests`/`events`/`commands` 取响应里的 `since_ts`。无可回答数据时为 `0`。
- 范围快照（`/_admin/metrics`）的 `partial` = `coverage_secs < span`，或 `1h` 档未能走环而退回窗口
  兜底（精度必然降级）。`/_admin/requests`/`events`/`commands` 只有前者一个条件。
- `all_samples_precise`：环路径取范围内各样本 `MetricSample.is_precise` 的与；窗口路径只能
  判「覆盖是否满整段」（`coverage_secs >= span`）。
- `is_precise = !partial && span >= 3600 && samples >= 100 && coverage_secs >= span && all_samples_precise`。
  故 `partial` 与 `is_precise` 互斥；刚启动 10 分钟查 `1h` 必为 `false`。
- 未给 `range` 时 `/_admin/metrics` 输出既有全局快照，**不出现** `range`/`since_ts`/
  `boundary_slack_secs`/`coverage_secs`/`partial` 任何一键（全局口径不冒充范围口径）。
  `/_admin/requests`/`events`/`commands` 未给 `range` 时同样省略前三键，但仍回
  `coverage_secs`（`now - 最早记录 ts`）与 `partial=false`。SSE `data` 恒为六键，
  `data.range` 缺失时为 `null`，范围字段只进 `data.metrics`。

**`per_model` 来源**：范围快照的模型分布读 `request_model_rollup`，即请求表 `llm_requests` 中
`counted_metrics=1` 行的投影（与 KPI `requests` 同集合）。按请求下界推算粒度（≤1h 取 `m`、
≤24h 取 `h`、否则 `d`）后 `SUM(count) GROUP BY model`。记录功能关闭或读数失败时退化为空分布并置
`per_model_partial=true`，**不**回退为含失败请求的环内口径（宁缺勿错：宁可标空，不给不可对账的数）。

**输入缓存命中率**：分母按协议物化到 `cache_input_tokens`（`src/service/request_log/store.rs::cache_input_tokens`）。Chat/Responses 的
`prompt_tokens` 已含缓存，直接用；Anthropic 的 `input_tokens` 不含缓存读写，须
`prompt_tokens + cached_read + cached_write` 加回。于是：

- 行级：`cache_hit_rate = cached_read / cache_input_tokens`（写比率同理 `cached_write / cache_input_tokens`）。
- 范围级：`hit_rate = sum_cached_read / sum_cache_input_tokens`，即先分别求和再相除，
  **绝不对逐请求比率取平均**（分母为零的行会让平均失真，且求和口径才与计费侧可对账）。
- 分母为 `0` 时比率为 `null`，由调用方/前端渲染为 `—`。

**`ttft_ms` / `tps`（流式专属）**：

- `ttft_ms` = 请求起始 → **首个生成 token 真正下行**，由
  `src/handler/llm/pump/ttft.rs::carries_output_token` 单一判定：只认承载 token 文本的帧，
  协议簿记帧（Anthropic `message_start`/`content_block_start`、Responses `response.created`/
  `response.in_progress`/`response.output_item.added`、Chat 仅带 `role` 的增量）与
  signature/citation/工具参数增量一律不定格，否则 TTFT 退化为首字节时延。
- 推理 token 视同生成 token（`completion_tokens` 含推理）：Chat `delta.reasoning_content`/
  `reasoning`、Anthropic `thinking_delta`、Responses `response.reasoning_text.delta`/
  `response.reasoning_summary_text.delta` 均定格。
- `tps = completion_tokens / ((latency_ms - ttft_ms)/1000)`，窗口 `[首个生成 token .. 流结束]`，
  分子为全部生成 token，两端口径自洽。
- **非流请求恒为 `null`**：响应体一次性读完、无逐 token 时间轴；若拿整体生成耗时当 TTFT，
  分母只剩毫秒级残差，会算出数万 tok/s 的假值。`latency_ms` 与 token 计数照常填充。
- 纯工具调用流（无任何 token 文本帧）同样 `ttft_ms = null`、`tps = null`。

## 8. 遗留决策记录

本节锁定遗留决策与口径，后续变更不得静默漂移。

### 8.1 NonDialog 透传

- 非对话路径（`Protocol::NonDialog`）字节透传：hop 头过滤后原文转发，不做用量记录、审计判定与
  凭据/PII 还原（细节见 §7.6）。
- 每次透传记 `GatewayMetrics.nondialog_passthrough`（流量验证用）；若该臂承载对话体需补
  还原/审计/用量，另立任务跟进，不扩张本条范围。

### 8.2 调试落盘缺失

- 本仓无请求四件落盘调试功能。
- 排障代替指引：网关日志（stderr，人类可读，级别见 §1 `RUST_LOG`）+ `[audit].policy_file` 审计面；恢复落盘需另行交付，
  且落盘即涉密、须配套脱敏方案。

### 8.3 Go 对接验证

- 存量 Go `veilctl` 客户端对接指引见 §5；三项验证覆盖：`5.1` 存量 Go 直连全链路、`5.2` 三因子
  齐全/缺失两场景、`5.3` 阻断流终止（收到终止帧且无重试挂起）。端到端 runner：
  `scripts/go_interop_e2e.py`（共 14 项）。

### 8.4 入口与审批语义

- `[server].surface_mode` 两态：`full`（默认）/ `llm_only`，只接受这两个规范拼写，集合外取值拒启动。
- `[server].surface_mode` **不改变任何审批口径**：`allow_mode = pending` 的条目在任一取值下都每次建票。
  需要自动放行的部署须在条目上显式声明 `allow_mode = allow`，使决策可被注册表与审批记录审计。
- `llm_only` 入口下凭据面整体不可用（取用返回鉴权失败），`approve_hash_change` 亦降级为阻断
  （见 `src/service/credential/vault_ops.rs::approve_hash_change`）。
- Matrix 审批返回 `None` 即 rejected 并清理；审批票回收两口径并存、不得混用：
  **空闲票 60s 回收上限**——无阻塞等待者的孤儿票（`Audit`/`Unknown`）按分支 TTL `60s` 清扫；
  **有阻塞等待者凭据类票 300s 阻塞 TTL**——凭据/注册/命令/吊销类存在阻塞等待者的未决票，
  在其自身 `300s` 阻塞超时前不被回收（`HashChange` 仅作原因标签、不建票）；
  两口径对矩阵侧票与内存侧 `PendingApprovals` 一致适用。
- 文本指令 `lock`/`forget` 经网关侧清理接线：
  `lock` 清口令缓存 + KeePass 会话 + TPM 派生主密码缓存（清除并零化，**不阻止下次取用**——再次取用仍经 TPM 解封）+ 内存/矩阵 pending + PII 会话作用域（`pii_scope_mode = conversation` 时的跨请求共享存储，`request` 模式无该存储、回执报 `0`）+ 会话别名表 + 短期审批租约；`forget` 清 token 映射与短期审批租约，并以 `ForgetCleanupReport { vault_cleared, leases_cleared }` 分别真实回执。`lock` 报告的 `leases_cleared` 与 `forget` 的 `leases_cleared` 均只计清理前未过期的有效租约条目（过期条目不计）。
  明确不在 `lock` 清理范围的两项：`DecisionTable`（已落定的审批结论，条目本身按 TTL 自然过期，清它等于让「已批准」变成「无记录」）与 `previous_response_map`（只存 HMAC 派生会话键、不含明文 PII 或口令材料）；**短期审批租约在清理范围内**。清理范围以 `service::matrix::GatewayCleanup::lock_cleanup` 的 `LockCleanupReport` 为准，回执条数取自其真实返回值。发送者须经与 reaction 相同的白名单判定（`[audit].approval_whitelist`）；非成员发送的 `lock`/`status`/`forget` 在指令解析前被丢弃（`debug` 日志），不产生回执。

**KeePass 热重载（`POST /reload`、Unix `SIGHUP`、`veilctl reload`）**：三种触发面调用同一实现，失败不改变旧快照的服务状态。

- 鉴权与暴露面：`POST /reload` 是顶层路由（不占 `/_admin` 八路由表）；仅接受 `X-Admin-Token` 请求头，`__Host-admin_token` Cookie 与 query token 恒 `401`（写端点不接受 Cookie 通道，消除 CSRF 面）；非 `POST` 返回 `405`；管理面未启用（`[admin].enabled = false` 或 `OBSERVABILITY_ADMIN_TOKEN` 为空）时与 `/_admin*` 同门禁返回 `404`。与通用 admin 数据接口共用 `10/min`/IP 桶且限流先于鉴权，超限 `429` + `Retry-After`。
- 库选择：重载重新解析 `db_dir`，恰一个 `.kdbx` 才继续（同名 `.key` 重新读取，允许重命名或替换单个库文件）；零个或目录不存在（`ENOENT`，如卷未挂载）为 `503`（`E_UNAVAILABLE`）；目录存在但读取失败（权限等非 `ENOENT`）为 `500`（`E_KEEPASS`）；多于一个 `409`（`E_CONFLICT`）并指名候选、不重载。这比启动期「排序取末位」更严格，避免误加载备份/测试库。
- 全有或全无：与取用共用同一 permit-1 串行点；解密成功后才原子替换内存快照，读文件/TPM 解封/主密码派生/解密任一失败保留旧快照，且不清 token 映射与短期审批租约。
- 方案 B（token 失效）：成功替换后清空全局凭据 token 映射并推进代际，旧 token 不再还原、同一明文重查得到新 token 且编号不复用；同时清空全部短期审批租约（未注册调用方需重新审批）。失败不清 token 与租约。重载与 token 铸造之间允许极短窗口的过度失效，不承诺跨线程线性化。
- 清理范围与 `lock` 的差异：重载**不**清理审批 pending、PII 会话作用域、会话别名表（这些仅 `lock` 清）；重载成功清空短期审批租约、失败保留；重载失败不发 Matrix 失败通知。
- TPM 主密码：重载为按**当前** seal 重新解封，会先清主密码缓存；若本次已解封成功则缓存保留本次新派生值，失败不回退旧派生值。这不属于 `lock` 式清理，pending/PII/别名均不受影响。
- 竞争与在途：`lock` 在重载解密期间清空快照时，重载在替换前放弃并返回 `409`，MUST NOT 在 `lock` 之后写回快照；冷缓存取用解密期间发生 `lock` 时，该次取用返回 `503`（`E_UNAVAILABLE`，message「KeePass 已锁定」）且不回填快照。在途对话的响应可能收到字面 token（客户端应重查凭据），条目被重查之前其旧明文在请求侧不再脱敏（与进程启动、`forget` 后一致）。

`POST /reload` 唯一状态表（契约以 `code` 为准）：

| 场景 | 状态 | code |
|:--|:--|:--|
| 管理面未启用 | 404 | `E_NOT_FOUND` |
| token 缺失/为空/不符（含仅 Cookie/query） | 401 | `E_UNAUTHORIZED` |
| 非 `POST` | 405 | 无 |
| 多 `.kdbx`、并发重载、`lock` 竞争中止 | 409 | `E_CONFLICT` |
| 超 `10/min`/IP | 429 | `E_RATE_LIMITED` |
| 无 `.kdbx`（含目录不存在） | 503 | `E_UNAVAILABLE` |
| 目录不可读、读文件/派生/解密失败 | 500 | `E_KEEPASS` |

`500` 的对外 message 固定为「内部错误」，具体原因只进日志；不引入 `400`。成功响应为 `200` JSON，含 `ok`、`db_path`（Mock 后端为 `null`）、`tokens_invalidated`（本次作废的映射条数）、`elapsed_ms`（从进入编排到替换与作废完成的整数毫秒，含等待 permit 的时间）；响应字段集合保持不变。信号触发遇到进行中重载时记 warn 并跳过；`veilctl reload` 按 HTTP 状态映射退出码，`PROXY_ADMIN_TOKEN` 仅属客户端，不是 veil 服务端 env。本变更不新增配置键，服务端 9 项 env 白名单不变，`GET /health` 与 `/_admin/health` 的字段集合不变。

清理范围对比（`lock` / `forget` / `reload`）：

| 动作 | KeePass 快照 | token 映射 | TPM 主密码缓存 | 审批 pending | PII 会话作用域 | 会话别名 | 短期审批租约 |
|:--|:--|:--|:--|:--|:--|:--|:--|
| `lock` | 清 | 清 | 清（并零化） | 清 | 清 | 清 | 清（`leases_cleared`，仅计未过期有效条目） |
| `forget` | 保留 | 清 | 保留 | 保留 | 保留 | 保留 | 清（`ForgetCleanupReport.leases_cleared`，仅计未过期有效条目） |
| `reload` | 成功时原子替换；失败保留 | 成功时清空并推进代际；失败保留 | 重载前清以便按当前 seal 重新解封；失败不回退旧派生值 | 保留 | 保留 | 保留 | 成功时清空全部；失败保留 |

- 吊销与哈希变更按调用方清除租约：`revoke_caller`（常规吊销、`revoke_caller_with_approval` 批准后与 `POST /revoke/emergency` 成功路径复用）成功落盘后按 `caller_path` 清除该调用方全部短期审批租约；`approve_hash_change` 仅在 `HashChangeOutcome::Disable` 成功落定后按 `caller_path` 清除，`ApproveAlways`/`DemoteManual` 与失败路径不清。其他调用方租约不受影响。

- `MatrixBranch::Unlock` 已删除：`unlock`/`解锁` 前缀原因在 `from_reason` 直接返回错误，
  `record_pending` fail-closed（不建一张永远不可决的票）。
- `[credential].default_decision` 三态：`allow` 放行 / `deny` 拒绝 / `pending` 转 Matrix 审批（见 §2）。

授权生命周期（`[credential.authorization].ttl_secs`，规范 env 名 `AUTHORIZATION_TTL_SECS`——该名不在白名单内，进程 env 置位仅触发迁移告警、不改变生效配置）：

- 条目可选带授权窗口：`authorized_at`（落定时刻）+ `authorized_ttl_secs`（窗口长度）。两者任一为
  `null` 即**无期限**（缺省），行为与未引入该特性前完全一致。配置值 `0` 归一为无期限（与 `null` 同义）。
- 到期语义是**重新询问**而非拒绝：条目到期后，其有效 `allow_mode` 被覆盖为 `pending`，
  取用返回 `202` + `E_PENDING` 并建票，原因标签为 `authorization_expired`。到期 SHALL NOT 写
  `revoked`、SHALL NOT 改 `enabled`——不存在「到期自动吊销」。
- 判定顺序：先 ACL（`check_entry_allowed`），后到期覆盖。条目本身无权访问该 entry/field 时仍直接
  `403`、不建票——否则到期会变成越权探测的放大器。
- 落定写窗口：`✅` 批准写 `authorized_at` 为落定时刻，TTL 取「请求声明值优先、未声明取配置缺省、显式 `0` 为无期限」；`♾️` 批准写
  `authorized_at` 且 TTL 置 `null`（永久）；`❎` 与超时不写。到期票（原因 `authorization_expired`）
  在 `✅` 落定时刷新 `authorized_at`、保留原 TTL（原为 `null` 则保持无期限），即实现续期——无单独
  续期端点；普通审批票（`auto_approve_none`/`hash_mismatch`）批准不改变授权窗口。
- `GET /health` 的 `authorization_expiring` 为「24h 内到期且 `enabled && !revoked`」的条目数，
  每次请求现算（不缓存，避免与吊销/`lock` 产生失效同步问题）；`null` 不出现，无符合条目为 `0`。
  边界为 `(now, now+86400]`；面板只拿到读锁的瞬时值，写锁被占时本次探测按 `0` 计并留 debug 日志
  （预警字段的可接受近似，下一次探测即恢复真值）。
- 已知弱点：`authorized_at` 来自系统时钟，时钟回拨会让已到期条目重新变有效。不引入 TPM/monotonic
  依据（需持久化启动基线，超出本特性范围）。

部署前提（TPM 密封对象）：

- `GET /health` 的 `tpm_ok` 由「启动期门禁结果 + 60s 周期后台探测」构成，探测项为 `tpm2_pcrread sha256:0`
  与 `seal.pub`/`seal.priv` 在位检查。它回答的是「TPM 设备与其工具链当前是否可用」，**不校验密封对象与
  运行时状态的绑定关系**。
- 当前密封对象（`<tpm_dir>/seal.pub`、`seal.priv`）**未绑定 PCR policy**：解封不校验启动度量值，
  因而无法阻止同一枚 TPM 上的其它 OS 解封同一对象。补上该绑定需在部署侧**重新生成**密封对象
  （`tpm2_create -L`/`-p` 带 policy 并 `tpm2_policypcr`），属运维动作而非本仓代码变更；在此之前
  TPM 提供的是「密钥不出设备」而非「仅本系统可解封」。

### 8.5 测试口径注明

- 录制回放由 `tests/sentinel_check_tests.rs` + `tests/fixtures/` 覆盖。
- 本仓真 SDK 一致性口径为脚本 `scripts/api_conformance.py` **24 项（脚本口径，live 实测）**（脚本侧覆盖三协议 SDK 与阻断相）。
  **已纳入 gate 步骤**：`bash scripts/gate.sh` 第 6 步执行真 SDK 一致性
  （24 项 = 14 常规 + 4 阻断 + 5 取用 + 1 无库 503，由 gate 第 6 步 live 实测登记），第 7 步在 `veilctl/` 内执行 Go 客户端 `go vet ./...`
  与 `go test ./...`，与 fmt/clippy/test/文档路径/文件大小五步串联为七个步骤，任一失败整体非零退出。
  前置条件（第 6 步）：Python venv（默认 `<仓库根>/.venv/bin/python`，依赖 pin 见 `scripts/requirements-conformance.txt`；可用 `VEIL_CONFORMANCE_PYTHON` 覆盖）与 SDK pin `openai==3.5.0`/`anthropic==1.1.0` + `pykeepass`；无 TPM 硬件时脚本内建 `VEIL_ALLOW_MOCK_TPM=1` 回退（仅开发/CI，生产接 TPM 2.0 硬件）。
  前置条件（第 7 步）：本机 Go 工具链，在 `veilctl/` 目录内执行；**Go 版本由 `veilctl/go.mod`（`go 1.26`）
  在 `vet`/`test` 阶段强制**——Go ≥1.21 的 `GOTOOLCHAIN=auto` 会依 `go.mod` 自动选型/下载，
  Go <1.21 时版本指令在 `vet`/`test` 阶段明确报错并非零退出（fail-closed）。gate **SHALL NOT**
  增加版本字符串比较（会把本可成功的环境误判失败）。
  跳过语义：缺前置条件默认显式报错并非零退出；`GATE_SKIP_CONFORMANCE=1`（第 6 步）与
  `GATE_SKIP_GO=1`（第 7 步）为显式跳过并打印跳过理由与文档位置，不出现无输出的静默跳过。
- 第 5 步文件大小门禁（`python3 scripts/check_file_sizes.py`，budget rule v2，纯路径分类零解析）：
  生产 `.rs`（非测试）限 800 行、测试 `.rs` 限 1200 行，静态资产 `src/**/*.html` **与
  `src/**/*.js`** 同为 1600 行。`.js` 单列分类是本版新增的红线：控制台脚本拆出为独立片段后
  不再借 HTML 的预算池；超线即非零退出并列文件、类别、行数与红线，无白名单（全仓强制）。
  控制台资产四段（`console.head.html` / `console.app.js` / `console.columns.js` / `console.tail.html`）
  各自受 1600 行约束，编译期由 `src/handler/admin/console.rs::CONSOLE_HTML` 的 `concat!` 拼成一个响应，
  对外仍是一个 URL、零外部引用。

### 8.6 空流三协议语义

- 行为：三协议真空流（零字节零残余）均补最小可解析终止——Chat 恰一 `data: [DONE]`
  （传输层终止标记，不伪造 `finish_reason`/内容/usage）；Anthropic 最小
  `message_start`+`message_stop`（空 content、null `stop_reason`、usage 全 0，不含
  `content_block_*`，不声称语义 stop_reason）；Responses 保持恰一 `response.failed` 全序列
  （失败语义，不伪造完成）。**SHALL NOT 转 502**（空体 502 仅适用非流，见 §7.2 四分支）。
  Anthropic 三态区分：**审计阻断**下游恰一五件套
  （`message_start` → `content_block_start` → `content_block_stop` → `message_delta` → `message_stop`，
  `message_start` 恒恰一且为首帧——上游首帧已下行时注入省略首帧、以下行在前的上游真帧充当首帧并保留其
  id/model/usage，未下行时注入合成首帧；
  定义于 `src/service/block_inject/frames.rs::anthropic_block_frames_modeled`）；**真空流**最小二帧
  （上述 `message_start`+`message_stop`）；**正常上游结束** SHALL NOT 合成任何终止帧，透传原始终端。
  `truncated_mode` 口径保留：Chat/Anthropic 记 `open_ended`（metrics 观测），Responses 记
  `synthesized_failed`——`open_ended` 仅余观测口径，不再代表「不发终止帧」。实现见
`src/service/block_inject/frames.rs::empty_stream_frames_modeled`（真空最小终止帧定义）与
`src/handler/llm/pump/spawn/terminator.rs::StreamTerminator::plan_empty_stream` 空流合成守门
（终端决策单一所有者）；三协议对照由单测 `vacuum_stream_three_protocol_e2e_comparison` 锁定。
- 语义面只补线级终止，不伪造内容/usage/成功（Anthropic `error` 本身即终端，其后不注入 `message_stop`）。
- 风险：Anthropic 严格 SDK 若要求 `message_delta` 才认流闭合，最小信封可能被拒收；
  以本节「真空流最小终止」语义为准，实测需要时另行补帧。
- 中途断流与真空流区分：真空流（零字节零残余）走本节的
  `empty_stream_frames_modeled` 最小终止；中途断流（已发内容帧或有截断信号后异常收尾）走
  「中途断流终端策略」（见 §7.2）——Chat 补恰一 `[DONE]`、Anthropic 仅记 `open_ended`
  不合成 `message_stop`、Responses 已发帧合成恰一 `response.failed`。两路径均保持三协议
  合成终端恒恰一，`truncated_mode` 观测口径保留（Chat/Anthropic `open_ended`、
  Responses `synthesized_failed`）。
