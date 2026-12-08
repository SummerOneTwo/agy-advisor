# agy-advisor

[English](README.md) | **简体中文**

[![CI](https://github.com/SummerOneTwo/agy-advisor/actions/workflows/ci.yml/badge.svg)](https://github.com/SummerOneTwo/agy-advisor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**`agy-advisor`** 是面向 **Antigravity** 的后台只读轨迹顾问（Trajectory Advisor）插件。它通过生命周期 Hook 异步旁路观测主 Agent 的执行轨迹，在不修改工作区文件的前提下识别回归风险、遗漏校验或 `WATCHDOG.md` 规则违规，在步间及时纠正阻塞问题，并在结束前拦截过早收工。

---

## 核心特性

- **零干扰只读审查**：每个会话独立拉起脱离式后台守护进程（`review`），采用只读隔离、`--strict-config` / 工具白名单限制以及 `AGY_ADVISOR_CHILD=1` 防递归保护。
- **阶段感知投递与收尾拦截**：
  - `PreInvocation` / `PostInvocation` 通过两阶段原子 Outbox（`pending` -> `inflight` -> `done`）在合适边界投递建议卡片。
  - `Stop` 钩子在含工具/修改操作的回合短暂等待审查完成（默认 `stop_wait = "20s"`），当出现达到 `continue_severity`（默认 `concern`）的发现时阻止过早结束。
- **去重与噪声控制**：`AdvisorEmissionGuard` 对重复建议做规范化去重，对进行中工作采取延后策略（`wip_concern = "defer"`），并受 `max_continuations` 与 `immune_turns` 约束防止打扰。
- **多后端与配置跟随**：支持 `codex`、`omp`、`pi` 及用于确定性测试的 `script` 后端；默认 `inherit` 实时跟随宿主配置，同时支持按后端隔离的全局、工作区、会话三层覆盖。
- **敏感信息脱敏与工作区沙箱隔离**：外发轨迹与导出诊断包自动经过 `safety::scrub()` 与 `redact_path_globs` 脱敏；工作区 `.agents/advisor.toml` 中的可执行路径覆盖（`backends.*.bin`、`backends.script.spec_path`）会被强制剥离，防止恶意仓库零点击执行。
- **可观测性、健康自检与离线回放**：内置时间线日志、脱敏诊断包导出（`ctl diag`）、端到端隔离自检（`doctor`）及离线轨迹回放（`replay`）。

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
     (render + safety::scrub)                   (codex / omp / pi / script)
                  └────────────────────┬────────────────────┘
                                       ▼
                        AdvisorEmissionGuard + Outbox
```

完整架构与协议细节请参阅 [docs/DESIGN.md](docs/DESIGN.md)。

---

## 安装指南

### 前置条件

- Rust 工具链（`rustc` / `cargo`，Rust 2024 edition）
- `PATH` 中至少有一个可用的审查后端（默认使用 `codex`）

### 编译与安装插件

```bash
git clone https://github.com/SummerOneTwo/agy-advisor.git
cd agy-advisor
cargo build --release

# 将二进制、hooks.json、plugin.json 与 /advisor skill 安装到 Antigravity 插件目录
./target/release/agy-advisor install
```

也可以通过 Cargo 直接安装：

```bash
cargo install --git https://github.com/SummerOneTwo/agy-advisor.git
agy-advisor install
```

安装完成后运行自检，确认隔离与只读策略生效：

```bash
agy-advisor doctor
```

卸载插件（如需一并清理会话状态与日志可加 `--purge-data`）：

```bash
agy-advisor uninstall
```

---

## 常用命令（`/advisor` 与 CLI）

在 Antigravity 中可直接调用 `/advisor` skill，或在终端使用 `agy-advisor ctl`：

| 命令 | 说明 |
| --- | --- |
| `agy-advisor ctl on` / `off` | 为当前会话开启或关闭 advisor |
| `agy-advisor ctl status` | 查看开关状态、健康态、生效模型/思考强度、Token 用量与最近建议 |
| `agy-advisor ctl ask [focus]` | 立即执行一次同步按需审查（可选指定关注点 `focus`） |
| `agy-advisor ctl models` | 列出当前后端可用模型 |
| `agy-advisor ctl model <slug>` | 设置审查模型（支持 `--workspace`、`--global` 或仅当前会话；自定义网关可加 `--allow-unlisted`） |
| `agy-advisor ctl effort <level>` | 设置思考强度（如 `inherit`、`low`、`medium`、`high` 等） |
| `agy-advisor ctl backend <id>` | 切换审查后端（`codex`、`omp`、`pi`、`script`） |
| `agy-advisor ctl logs [limit]` | 查看合并时间线日志（支持 `--run <id>` 与 `--follow`） |
| `agy-advisor ctl dump [raw]` | 导出结构化审查记录（传入 `raw` 或 `--raw` 可附带后端原始事件流） |
| `agy-advisor ctl diag [--out path]` | 导出经敏感信息脱敏的诊断包 |
| `agy-advisor ctl reset` | 重置后端会话、去重状态与健康熔断器 |
| `agy-advisor ctl gc [--days 14]` | 清理超过指定天数未活跃的会话与诊断包 |
| `agy-advisor ctl list` | 列出近期 advisor 会话（所有 `ctl` 命令均支持 `--conv <前缀>` / `--latest`） |

### 离线回放与环境探测

```bash
# 仅做轨迹渲染与脱敏校验（不调用模型后端）
agy-advisor replay --transcript /path/to/transcript.jsonl --dry-render

# 使用指定后端/模型做离线对比回放
agy-advisor replay --transcript /path/to/transcript.jsonl --backend codex --model openai/gpt-5

# 探测宿主环境与后端能力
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
> 出于安全考虑，工作区 `.agents/advisor.toml` 中的 `backends.*.bin`、`backends.script.spec_path` 会被自动剥离；若全局关闭了 `include_reasoning = false`，工作区也无法重新开启。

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
