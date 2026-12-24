# AI网络安全SKILL武器库集合

![学习软件安全逆向 · AI逆向 —— 学技术，学的是真本事；有收获，赚的是真回报](assets/ai-reverse-engineering-banner.png)

> **学习软件安全逆向，AI 逆向——学技术，学的是真本事；有收获，赚的是真回报！**

面向 AI 安全智能体的网络安全 SKILL 武器库：覆盖信息搜集、漏洞扫描、漏洞利用、后渗透、代码审计、逆向分析、数字取证、免杀规避、社工钓鱼、云安全、内网渗透、红蓝对抗等方向。共 **2056 个 `SKILL.md`**、**1437 个顶层技能目录**、2 万余个文件（约 609 MB）。

## 在这里你能得到什么

这里不只是一堆教程链接，而是一套可以直接装进 AI 智能体、拿来就用的网络安全技能武器库，也是一个围绕 **软件安全逆向 + AI 逆向** 的实战学习入口。

- **一套完整的 AI 安全 SKILL 武器库**：2056 个 `SKILL.md`、1437 个顶层技能目录，覆盖信息搜集、Web 攻击、漏洞利用、代码审计、权限提升、横向移动、后渗透、免杀规避、逆向分析、数字取证、云安全、大模型安全等方向，遇到实战场景可以直接查、直接套、直接改。
- **软件安全逆向实战体系**：PE / ELF / APK / .NET 逆向、加壳与脱壳（DIE 识别 → 静态 / 动态脱壳 → OEP → dump → Scylla 修 IAT）、动态调试、Hook 与注入、密码算法识别、恶意样本分析、固件分析，从入门到完整脱壳链路一次打通。
- **AI 逆向新范式**：把 AI Agent 接入 IDA、x64dbg、radare2、Frida、Ghidra 等工具链，用 Skills 驱动自动化反汇编、协议还原、漏洞挖掘和 PoC 生成，让 AI 真正成为你的逆向搭子。
- **红队 / 蓝队 / 漏洞挖掘全链路**：从资产侦察、打点、利用、提权、免杀到报告撰写，再到红蓝对抗、威胁狩猎、应急响应、SOC 运营的防御视角，攻防两端一起补齐。
- **装进你的 Agent 即可开干**：每个技能以 `SKILL.md` 为入口，复制到 `~/.grok/skills/`、`~/.claude/skills/` 等技能目录即可加载；部分技能自带 `scripts/`、`references/`、`assets/`，按需读取即可使用。
- **持续更新与实战交流**：仓库持续收录、整理、更新高价值技能；更多软件安全逆向、AI 逆向的实战内容、课程与经验分享，见下方 B 站主页和微信。

## 关注与联系

- **B 站主页（小迪老师）**：[https://space.bilibili.com/414271158](https://space.bilibili.com/414271158?spm_id_from=333.1007.0.0)
- **微信**：`i-xiaodi`（备用：`ixiaodi668`）

学习软件安全逆向、AI 逆向，学的是真本事，拿的是真回报。关注 B 站、加上微信，一起把技术练成硬实力。

## 内容结构

```text
NewWork/
├── README.md                      # 本文件
├── assets/
│   └── ai-reverse-engineering-banner.png   # README 顶部宣传图
├── native-skills-catalog.json     # 技能目录索引
└── native-skills/
    ├── README.md                  # Skills 系统使用指南
    ├── 技能目录.csv               # 全量技能清单
    └── xiaodi_<技能目录>/
        └── SKILL.md               # 每个技能的主体说明（部分附 scripts/、references/、assets/）
```

`native-skills/` 下的组织方式：

- **顶层目录**：以 `xiaodi_` 开头，例如 `xiaodi_pentest-*`、`xiaodi_src-hunter`、`xiaodi_reasonix-code-agent`、`xiaodi_漏洞利用-Exploitation/`、`xiaodi_大模型安全-LLMSecurity/`、`xiaodi_reverse-skill-main/`。
- **技能入口**：每个技能以 `SKILL.md` 为入口，部分附带 `scripts/`、`references/`、`assets/`；分类目录下包含多个技能子目录，例如 `xiaodi_Linux提权类/Capabilities与特殊权限/`。

## 使用方式

1. 将需要的技能目录复制到你的 Agent Skills 目录（例如 `~/.grok/skills/`、`~/.claude/skills/` 或对应框架的 skills 路径）。
2. 每个技能以 `SKILL.md` 为入口，按需读取同目录下的 `scripts/`、`references/`、`assets/`。
3. `native-skills/README.md` 给出了 SKILL.md 的 front matter 格式与 `read_skill` 工具的加载说明。
4. 全量清单见 `native-skills/技能目录.csv`，机器可读索引见 `native-skills-catalog.json`。

## 说明

- 部分内容整理自第三方开源技能包，其原始许可与署名保留在各技能目录内。
- 技能文本包含攻击性安全技术的操作说明，仅在自建实验环境或获得明确授权的测试中使用。
