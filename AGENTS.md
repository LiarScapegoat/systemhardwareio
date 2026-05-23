# Skills

可用的技能清单。使用时直接说技能名即可（如："/grill-me 帮我审查登录功能"）。

## 推荐工作流

```
新需求 → /grill-with-docs（盘问+建立共同语言）
       → /to-prd（生成 PRD）
       → /to-issues（拆成独立 issue）
       → /tdd（逐个实现）
出 Bug → /diagnose
代码腐化 → /improve-codebase-architecture（每几天跑一次）
```

## 工程技能

| 技能 | 用途 |
|------|------|
| `/grill-with-docs` | 盘问你的计划，同步领域术语和 ADR |
| `/tdd` | 红-绿-重构测试驱动开发 |
| `/triage` | Issue 状态机分类 |
| `/diagnose` | 系统化调试：复现→最小化→假设→插桩→修复→回归 |
| `/to-issues` | PRD/计划 → 独立 issue 拆解 |
| `/to-prd` | 对话内容 → PRD |
| `/zoom-out` | 从系统全局视角解释代码 |
| `/improve-codebase-architecture` | 发现架构深化机会 |
| `/prototype` | 快速构建抛弃型原型验证设计 |

## 生产力技能

| 技能 | 用途 |
|------|------|
| `/grill-me` | 反复盘问计划直到每个决策分支都明确 |
| `/caveman` | 超级压缩模式，省 ~75% token |
| `/handoff` | 压缩对话为交接文档 |
| `/write-a-skill` | 创建新技能 |

## 配置

### Issue tracker

Issues live as local markdown files under `.scratch/<feature-slug>/`. See `docs/agents/issue-tracker.md`.

### Triage labels

Default canonical labels (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context layout — one `CONTEXT.md` + `docs/adr/` at the repo root. See `docs/agents/domain.md`.
