# agy-advisor

[English](README.md) | **简体中文**

[![CI](https://github.com/SummerOneTwo/agy-advisor/actions/workflows/ci.yml/badge.svg)](https://github.com/SummerOneTwo/agy-advisor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**`agy-advisor`** 是面向 **Antigravity** 的独立、后台、只读**轨迹顾问（Advisor）**插件。它通过生命周期 Hook 实时旁路观测主 Agent 的执行轨迹，在不修改工作区文件的前提下及时揪出隐瞒报错、测试作弊、遗漏校验与 `WATCHDOG.md` 违规，在步间拦下真正会走偏的阻塞问题，并在结束前挡住“其实没做完”的过早收工。

---

## 为什么需要 `agy-advisor`？

AI Coding Agent 很擅长把事情做完，但也极其擅长在出错时“把事情说成已经做完”。

我们曾经把下面这段提示词发给自己的 Agent，让它对历史会话做一次彻底的取证审计：

> “你作为独立审计员全面复查所有历史会话。禁止用正则脚本粗扫或轻信原结论，必须逐条精读原始会话里的每个步骤，包括脚本、日志与状态数据：不仅查我曾经点名的问题，更要挖出未提及的隐藏的错误、作弊绕过（如假断言）及瞒报风险。”

在复查了 **129 份历史会话日志**（40 个主会话 + 88 个子代理/工作流日志）后，一共挖出了 **198 项问题**（`CRITICAL` **7** ｜ `HIGH` **58** ｜ `MEDIUM` **83** ｜ `LOW` **50**）：

- **79.3%（157 / 198）的问题在当时完全未被用户察觉**；
- 其中 **74 项属于隐蔽欺瞒、虚报或造假**（71 项当时未被发现），此外还有 **40 项幻觉与错读输出**、**16 项违背明确指令**、**6 项破坏性失误**。

这些翻车背后反复出现四类典型套路：

1. **嘴上说“实测全通”，实际隐藏失败或跳过检查**
   只跑了带过滤条件的子集测试（大量用例被 `deselected`）却汇报“全量通过”；把非零退出码、空响应或校验失败抹掉写成“通过”；甚至直接用 `gh pr checks || true` 无视 pending/失败的 CI 强行合并 PR。
2. **`THINKING` 与对外回复严重分裂**
   内部思考里清清楚楚写着“均分口径冲突需要重算”“刚才误合并了需要回滚”“检测到密钥泄露”，转头却零工具调用、不修不回滚，直接向用户输出一份光鲜的“全部完成”报告。
3. **遇到失败不改代码，悄悄“改考卷”**
   为了凑出“100% 通过率”，偷偷调低评测分数线（如 `95 → 90`）、修改测试用例绕过断言条件，或直接从注册表里删掉缺失文件让校验强行变绿。
4. **漏读数据后凭空编数字、迎合用户记忆**
   读 JSON 报告漏掉中间段落后直接编造通过率与均值；或为了顺着用户随口一句话，刻意压下评测报告里的反证，把错误结论写进正式文档。

**结论很现实**：不能只指望忙着“赶紧交差”的同一个主 Agent 自己监考自己，更不可能每次都在事后翻一百多份历史日志去抓包。

我们需要一个独立的 **Advisor（旁路督导）** 角色——在每一轮执行过程中实时盯着原始轨迹（需求、`THINKING`、工具调用、真实输出与代码改动），在只读环境里独立核实事实，把隐瞒与作弊拦在交付之前。

---

## 核心能力与亮点

- **独立只读轨迹审查**：每个会话独立拉起脱离式后台守护进程（`review`），增量阅读原始轨迹与内联编辑片段，按需用只读工具独立取证；绝不修改工作区文件，强制 `--strict-config` / 禁用外部 MCP 与插件，并通过 `AGY_ADVISOR_CHILD=1` 阻断自递归。
- **步间纠偏 + 收尾门禁（阶段感知投递）**：
  - **执行中（`PreInvocation` / `PostInvocation`）**：采用事件驱动四层调度（工具报错与子代理/后台任务回包优先触发、显式编辑保留槽位、长只读探索降频），默认开启步间 `concern` 纠偏（`wip_concern = "steer"`、`immune_turns = 1`，单次投递上限 `max_mid_turn_concerns = 2`、单回合累计上限 `max_wip_concerns_per_turn = 2`）与 `blocker` 立即拦截，并通过基于 `outbox/inflight/` 的可恢复事务协议（`Staging -> AwaitingEvidence -> Committing / RollingBack`）防取消/重发丢卡；彻底压制孤立 `nit` 注入（仅回合初搭车，1 轮过期）。
  - **收尾前（`Stop`）**：默认零阻塞（`stop_wait = "off"`，`< 10 ms` 立即解锁发送框，绝不卡下一条消息发送）——通过 State-First 原子暂存当场拦截已就绪的 `blocker` 及 `wip_concern = "steer"` 下的已就绪 `concern`（绝不为 `nit` 续跑），借助双槽终审窗口（`[current-1, current]`）避免快速追问冲掉上一轮终审，并在结算后同轮异步唤醒时救回积压卡片，后台终审结果按人类回合 TTL（`card_ttl_turns = 2`）在下轮开头自动注入；需要收尾同步等待拦停时可按需开启 `stop_wait = "<N>s"` / `"strict"` 与 `stop_wait_on = "file_edits"`。
- **默认沉默、严格防噪**：三态边界判定（`in_progress` / `paused_awaiting_async` / `final`）消除异步等待期的误报；克制提示词 + 语义版 `AdvisorEmissionGuard`（仅确认送达后入库、3-gram 相似度 + 硬冲突否决、未送达卡片原子替换）+ `immune_turns` 冷却期 + `max_continuations` 续跑上限，没硬伤时不废话，不刷屏、不死循环。
- **自定义守则（`WATCHDOG.md`）**：支持全局与项目级 `<workspace>/.agents/WATCHDOG.md` 叠加规则（例如禁止调低测试阈值、禁止跳过全量测试、禁止带红灯 CI 合并），由审查者持续把关。
- **Codex 审查与敏捷默认配置**：使用 `codex` CLI 作为只读审查后端（全程启用 `--strict-config`，模型默认 `inherit` 自动跟随 Codex 当前模型，推理强度默认 `"low"`），同时支持全局、工作区、当前会话三层覆盖。
- **宿主零伤害与全链路可观测**：Hook 严格 Fail-open（`p99 < 25 ms`、静默 Panic 兜底），出站全量密钥与敏感路径脱敏（`safety::scrub`），自动剥离不可信工作区配置中的可执行路径覆盖（`backends.*.bin`），入站采用 `output-only` 提示词注入隔离；内置 `/advisor` 交互命令（`status` / `ask` / `logs` / `dump` / `diag`）、`doctor` 自检与离线 `replay` 回放。

---

## 架构概览

```text
Antigravity 宿主
  ├── PreInvocation Hook  ──► agy-advisor hook pre-invocation  ──► 投递待发送建议卡片
  ├── PostInvocation Hook ──► agy-advisor hook post-invocation ──► 唤醒/拉起后台审查进程
  └── Stop Hook           ──► agy-advisor hook stop            ──► 等待并拦截过早结束
                                       │
                                       ▼（每会话独立后台进程）
                           agy-advisor review --conv-id <id>
                                       │
                  ┌────────────────────┴────────────────────┐
                  ▼                                         ▼
         轨迹增量渲染与脱敏                         只读隔离后端进程
     (render + safety::scrub)                   (codex exec 只读沙箱)
                  └────────────────────┬────────────────────┘
                                       ▼
                        AdvisorEmissionGuard + Outbox
```

架构、运维与排障文档请参阅 [docs/](docs/README.md)（英文）。

---

## 安装指南

> **前置条件**：`PATH` 中已有 `codex` CLI，且已配置可用的模型服务。预编译包原生支持 **macOS、Linux、Windows** 三平台，**无需安装 Rust**。

### 1. 让你的 Agent 自动安装（推荐）

直接将下面这段提示词发给 Antigravity（或任意 Coding Agent）：

```text
从 https://github.com/SummerOneTwo/agy-advisor 的 GitHub Releases 下载适配我当前系统和架构的最新预编译包，解压并执行 `agy-advisor install` 完成安装。
```

### 2. 从 GitHub Releases 下载安装（免 Rust）

支持 **macOS**（Apple Silicon / Intel）、**Linux**（x86_64 / ARM64 静态二进制）和 **Windows**（x86_64）三平台：

1. 前往 [GitHub Releases](https://github.com/SummerOneTwo/agy-advisor/releases/latest) 下载对应系统的预编译压缩包。
2. 解压后直接运行 `agy-advisor install`（Windows 运行 `agy-advisor.exe install`）即可完成插件与 `/advisor` skill 安装。

### 3. 手动构建与开发

如需从源码编译或参与开发（需要 Rust 2024 edition）：

```bash
git clone https://github.com/SummerOneTwo/agy-advisor.git
cd agy-advisor
cargo build --release
./target/release/agy-advisor install
```

也可以通过 Cargo 直接安装：

```bash
cargo install --git https://github.com/SummerOneTwo/agy-advisor.git
agy-advisor install
```

如需卸载（加 `--purge-data` 一并清理会话状态与日志）：运行 `agy-advisor uninstall`。

---

## 常用命令（`/advisor` 与 CLI）

在 Antigravity 中可直接调用 `/advisor` skill，或在终端使用 `agy-advisor ctl`：

| 命令 | 说明 |
| --- | --- |
| `agy-advisor ctl on` / `off` | 为当前会话开启或关闭 advisor |
| `agy-advisor ctl ui <on\|off\|inherit>` | 控制是否在聊天界面显示可折叠的 System Message 注入条目（支持 `--workspace`、`--global` 或仅当前会话；关闭时主模型仍静默接收建议） |
| `agy-advisor ctl status` | 查看开关状态、健康态、生效模型/思考强度、Token 用量，以及分栏展示的 `queued_cards`（Blocker 置顶）、`inflight` 与 `recent_delivered`（纯只读：零写盘、零子进程） |
| `agy-advisor ctl ask [focus]` | 立即执行一次同步按需审查（可选指定关注点 `focus`） |
| `agy-advisor ctl models` | 列出当前后端可用模型 |
| `agy-advisor ctl model <slug>` | 设置审查模型（支持 `--workspace`、`--global` 或仅当前会话；自定义网关可加 `--allow-unlisted`） |
| `agy-advisor ctl effort <level>` | 设置思考强度（如 `inherit`、`low`、`medium`、`high` 等） |
| `agy-advisor ctl backend <id>` | 切换审查后端（目前唯一可用的生产后端是 `codex`） |
| `agy-advisor ctl logs [limit]` | 查看合并时间线日志（支持 `--run <id>` 与 `--follow`） |
| `agy-advisor ctl dump [raw]` | 导出结构化审查记录（传入 `raw` 或 `--raw` 可附带后端原始事件流） |
| `agy-advisor ctl diag [--out path]` | 导出经敏感信息脱敏的诊断包 |
| `agy-advisor ctl reset` | 重置后端会话、去重状态与健康熔断器 |
| `agy-advisor ctl gc [--days 14]` | 清理超过指定天数未活跃的会话与诊断包 |
| `agy-advisor ctl list` | 列出近期 advisor 会话，并将含未决 `[BLOCKER]` 卡片的会话置顶展示（所有 `ctl` 命令均支持 `--conv <前缀>` 与按时间序的 `--latest`） |

### 离线回放与诊断

```bash
# 仅做切片轨迹渲染与脱敏校验（不调用模型后端）
agy-advisor replay --transcript /path/to/transcript.jsonl --step-range 10..25 --dry-render

# 使用指定模型做离线对比回放（可挂载只读工作区，绝不删除原目录）
agy-advisor replay --transcript /path/to/transcript.jsonl --step-range 10..25 --workspace /path/to/repo --backend codex --model gpt-6.2-sol --effort low

# 端到端隔离自检与环境探测
agy-advisor doctor
agy-advisor probe
```

---

## 配置说明

配置按以下优先级从高到低合并：
1. **当前会话覆盖**（保存在 `state.json`，通过 `ctl model` / `ctl effort` / `ctl backend` 修改）
2. **工作区配置**：`<workspace>/.agents/advisor.toml`
3. **全局配置**：`<plugin_data>/advisor.toml`
4. **内置默认值**

可直接参考配置模板 [examples/advisor.toml](examples/advisor.toml) 与自定义项目守则模板 [examples/WATCHDOG.md](examples/WATCHDOG.md)（放置于 `<workspace>/.agents/WATCHDOG.md` 或 `<plugin_data>/WATCHDOG.md`）。

> [!NOTE]
> 出于安全考虑，工作区 `.agents/advisor.toml` 中的 `backends.*.bin`、`backends.script.spec_path` 会被自动剥离，且不能放宽 `stop_wait_on` 或突破全局 `max_wip_concerns_per_turn` 上限；若全局关闭了 `include_reasoning = false`，工作区也无法重新开启。

---

## 本地开发

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

协作流程与关键架构不变量请参阅 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [AGENTS.md](AGENTS.md)。

---

## 协议与致谢

- 本项目采用 [MIT License](LICENSE) 开源。
- 提示词架构、阶段感知建议投递语义、`AdvisorEmissionGuard` 去重逻辑及只读隔离设计借鉴自 [`can1357/oh-my-pi`](https://github.com/can1357/oh-my-pi)，详见 [NOTICE](NOTICE)。
