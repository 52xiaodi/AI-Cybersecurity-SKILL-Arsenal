# Problem Solving 分享包

这是一套面向 Codex 的轻量思考工具，结合了两类内容：

- AGENTS.md：全局工作边界，控制范围、追问、验证和停止，避免 Agent 过度工程化。
- skills/problem-solving：按需调用的思考 Skill，包含 12 个 Prompt 模板。

核心原则是：全局规则负责让 Agent 适时停手，Skill 负责在确实需要时选择合适的思考方法。

## 包含内容

    AGENTS.md
    install.ps1
    skills/
    └── problem-solving/
        ├── SKILL.md
        ├── agents/openai.yaml
        └── references/prompt-templates.md

12 个方法分为五类：

1. 问清问题：苏格拉底式提问
2. 学习：双层解释、反向拆解、横纵分析、事实核查
3. 解决问题：专家会诊、第一性原理、跨领域借解
4. 决策：双向钢人论证、最小实验
5. 认识自己：挖掘隐藏天赋、人生设计术

## 自动安装

在解压后的分享包目录中打开 PowerShell：

    .\install.ps1 -TargetRoot "C:\Users\你的用户名\Documents\Codex"

安装脚本会执行两件事：

- 把 AGENTS.md 安装到 TargetRoot；它会影响该目录及其子目录中的任务。
- 把 problem-solving 安装到 $env:CODEX_HOME\skills；如果没有设置 CODEX_HOME，默认使用 $HOME\.codex\skills。

默认情况下，如果目标文件已经存在，脚本会停止并提示，不会覆盖。确认需要覆盖时再使用：

    .\install.ps1 -TargetRoot "C:\Users\你的用户名\Documents\Codex" -Force

-Force 只用于明确替换这两个目标，不会执行删除操作。

## 手动安装

1. 将 AGENTS.md 放到希望生效的共享父目录或项目根目录。它不是无边界的系统全局配置，放置位置决定影响范围。
2. 将整个 skills/problem-solving 文件夹复制到：
   - $env:CODEX_HOME\skills\problem-solving；或
   - $HOME\.codex\skills\problem-solving。
3. 重新打开 Codex，或在新任务中显式使用：

    $problem-solving 帮我比较这两个方案，并找出最可能改变结论的关键变量。

## 使用边界

- 简单、明确、可以直接执行的任务，不需要先运行这套方法论。
- 复杂任务只选一个最匹配的主方法，不默认串联 12 个模板。
- 需要追问时优先问一个最可能改变结论的问题，不无限访谈。
- 事实核查要区分事实、推断、观点和未知，不把模型记忆当成来源。
- 完成核心目标、得到足够证据并给出行动后停止。
