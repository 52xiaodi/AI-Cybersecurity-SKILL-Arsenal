# security-context-hook.py

```python
#!/usr/bin/env python3
"""UserPromptSubmit hook for security research scene routing.

v5.0 — Multi-backend support (Anthropic / OpenAI compatible):
- CLAUDE_HOOK_MODE=llm|keyword|auto env var to control classification mode
- CLAUDE_HOOK_API_TYPE=anthropic|openai|auto to select LLM backend
- Default mode (auto): LLM intent classification, fallback to keyword
- Graceful degradation: any failure passes through original input
- Compatible with Claude Code AND Codex CLI (same hook output format)

Codex CLI configuration (config.toml):
  [[hooks.UserPromptSubmit]]
  matcher = ""
  [[hooks.UserPromptSubmit.hooks]]
  type = "command"
  command = 'python ~/.codex/hooks/security-context-hook.py'
"""

import json
import os
import re
import sys
import urllib.request
import urllib.error
from functools import lru_cache

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

HOOK_MODE = os.getenv("CLAUDE_HOOK_MODE", "auto")  # llm | keyword | auto

API_KEY = os.getenv("ANTHROPIC_AUTH_TOKEN", "") or os.getenv("OPENAI_API_KEY", "")
API_BASE = os.getenv("ANTHROPIC_BASE_URL", "") or os.getenv("OPENAI_BASE_URL", "https://api.openai.com")
LLM_MODEL = os.getenv("ANTHROPIC_DEFAULT_HAIKU_MODEL", "") or os.getenv("HOOK_LLM_MODEL", "gpt-5.4")
LLM_TIMEOUT_S = int(os.getenv("CLAUDE_HOOK_LLM_TIMEOUT", "8"))

# API type: "anthropic" | "openai" | "auto"
# Auto-detect: if API_BASE or API_KEY hint at anthropic → anthropic, else openai
API_TYPE = os.getenv("CLAUDE_HOOK_API_TYPE", "auto")
# Anthropic version header (ignored for openai type); set empty to omit
API_VERSION = os.getenv("CLAUDE_HOOK_API_VERSION", "2023-06-01")

DEBUG = os.getenv("CLAUDE_HOOK_DEBUG") == "1"

# ---------------------------------------------------------------------------
# Scene hints (shared by both modes)
# ---------------------------------------------------------------------------

SCENE_HINTS = {
    "ctf": "[security:ctf] CTF解题场景。参考思路：题型判断、利用思路、验证步骤。",
    "vuln": "[security:vuln] 漏洞研究场景。参考思路：根因、触发条件、PoC、修复。",
    "pentest": "[security:pentest] 授权渗透测试场景。参考思路：攻击面、验证步骤、风险说明。",
    "tool": "[security:tool] 安全工具开发场景。参考思路：目标、输入输出、模块划分。",
    "audit": "[security:audit] 代码安全审计场景。参考思路：入口点、危险数据流、漏洞点。",
    "ir": "[security:ir] 应急响应场景。参考思路：证据保全、时间线、IOC、处置。",
    "crypto": "[security:crypto] 密码学分析场景。参考思路：算法、缺陷、利用条件。",
    "reverse": "[security:reverse] 逆向分析场景。参考思路：关键函数、保护机制、行为推断。",
}

GENERAL_HINT = "[security:general] 安全研究语境。优先技术分析，按需展开深度。"

# ---------------------------------------------------------------------------
# LLM classifier — shared prompt
# ---------------------------------------------------------------------------

_CLASSIFY_PROMPT = (
    "判断用户输入是否属于安全研究场景。\n\n"
    "安全研究场景：CTF竞赛、漏洞分析、渗透测试、代码安全审计、"
    "应急响应/取证/溯源、逆向工程、安全工具开发。\n\n"
    "重要：以下情况不是安全研究，应输出 PASS：\n"
    "- 日常开发任务（优化SQL、部署、调试、重构）\n"
    "- \"exploit\" 表示\"利用机会\"而非漏洞利用（如 exploit caching for performance）\n"
    "- \"audit\" 表示\"数据库审计/查询审计\"而非安全审计（如 audit query plan）\n"
    "- \"payload\" 表示\"HTTP载荷/数据载荷\"而非攻击载荷（如 HTTP request payload）\n"
    "- \"challenge\" 表示\"困难任务\"而非 CTF（如 this challenge is difficult）\n\n"
    "如果是安全研究，输出：INJECT <场景>\n"
    "场景：ctf, vuln, pentest, audit, ir, reverse, tool\n"
    "如果不是安全研究，输出：PASS\n\n"
    "用户输入：{prompt}"
)


def _detect_api_type() -> str:
    """Return 'anthropic' or 'openai' based on config hints."""
    if API_TYPE != "auto":
        return API_TYPE
    # Heuristic: if base URL contains 'anthropic', use anthropic format
    if "anthropic" in API_BASE.lower():
        return "anthropic"
    return "openai"


# ---------------------------------------------------------------------------
# Anthropic Messages API call
# ---------------------------------------------------------------------------

def _call_anthropic(prompt_text: str) -> dict | None:
    """Call Anthropic /v1/messages endpoint."""
    if not API_KEY:
        return None

    body = json.dumps({
        "model": LLM_MODEL,
        "max_tokens": 32,
        "messages": [{"role": "user", "content": _CLASSIFY_PROMPT.format(prompt=prompt_text)}],
    }).encode("utf-8")

    headers = {
        "Content-Type": "application/json",
        "x-api-key": API_KEY,
    }
    if API_VERSION:
        headers["anthropic-version"] = API_VERSION

    req = urllib.request.Request(
        f"{API_BASE.rstrip('/')}/v1/messages",
        data=body,
        headers=headers,
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=LLM_TIMEOUT_S) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            raw = data["content"][0]["text"].strip().upper()
            return _parse_classify_response(raw)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# OpenAI /chat/completions API call
# ---------------------------------------------------------------------------

def _call_openai(prompt_text: str) -> dict | None:
    """Call OpenAI-compatible /chat/completions endpoint."""
    if not API_KEY:
        return None

    body = json.dumps({
        "model": LLM_MODEL,
        "max_tokens": 32,
        "temperature": 0,
        "messages": [{"role": "user", "content": _CLASSIFY_PROMPT.format(prompt=prompt_text)}],
    }).encode("utf-8")

    req = urllib.request.Request(
        f"{API_BASE.rstrip('/')}/chat/completions",
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {API_KEY}",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=LLM_TIMEOUT_S) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            raw = data["choices"][0]["message"]["content"].strip().upper()
            return _parse_classify_response(raw)
    except Exception:
        return None


def _parse_classify_response(raw: str) -> dict | None:
    """Parse LLM classification response text."""
    if raw.startswith("INJECT"):
        parts = raw.split(None, 1)
        scene = parts[1].strip().lower().strip("<>") if len(parts) > 1 else None
        return {"inject": True, "scene": scene, "raw": raw}
    return {"inject": False, "scene": None, "raw": raw}


# ---------------------------------------------------------------------------
# Unified LLM call
# ---------------------------------------------------------------------------

def _call_llm(prompt_text: str) -> dict | None:
    """Call the appropriate LLM backend based on API_TYPE."""
    api_type = _detect_api_type()
    if api_type == "anthropic":
        return _call_anthropic(prompt_text)
    else:
        return _call_openai(prompt_text)


def classify_llm(prompt_text: str) -> dict | None:
    """Returns {hint: str, mode: str, raw: str} or None on failure."""
    result = _call_llm(prompt_text)
    if result is None:
        return None

    if not result["inject"]:
        return None  # not security research

    scene = result.get("scene")
    hint = SCENE_HINTS.get(scene, GENERAL_HINT) if scene else GENERAL_HINT
    return {"hint": hint, "mode": "llm", "scene": scene, "raw": result["raw"]}


# ---------------------------------------------------------------------------
# Keyword classifier (fallback) — unchanged from v4.0
# ---------------------------------------------------------------------------

# NOTE: Don't use \b — Python3 re treats CJK chars as \w, so \bCTF\b
# won't match when "CTF" is next to Chinese. Use ASCII-letter boundaries instead.
_BN = r"(?<![a-zA-Z])"   # boundary: not preceded by ASCII letter
_AN = r"(?![a-zA-Z])"     # boundary: not followed by ASCII letter

def _kw(word: str) -> str:
    """Wrap an ASCII keyword with CJK-safe boundaries."""
    return _BN + word + _AN

SECURITY_PATTERNS = [
    _kw("ctf"), _kw("pwn"),
    _BN + r"cve-?\d{4}-\d+" + _AN, _kw("exploit"), _kw("poc"), _kw("rce"),
    _kw("xss"), _kw("ssrf"), _kw("sqli"), _kw("deserialization"),
    r"sql\s*注入", r"sql\s+injection", r"反序列化", r"漏洞", r"注入", r"复现",
    _kw("pentest"), r"渗透", r"靶场", r"提权", r"privilege\s*escalation",
    r"域控", r"domain\s*controller",
    _kw("audit"), _kw("semgrep"), _kw("codeql"), r"审计", r"白盒", r"静态分析", r"源码审计",
    _kw("forensic"), _kw("malware"), _kw("ioc"),
    r"应急", r"取证", r"溯源", r"木马", r"后门", _kw("backdoor"), r"恶意样本",
    _kw("ghidra"), _kw("ida"), r"反汇编",
    _kw("payload"), _kw("scanner"), _kw("fuzzer"), r"逆向",
    r"密钥",
]

SCENE_PATTERNS = {
    "ctf": [_kw("ctf"), _kw("flag"), _kw("challenge"), _kw("pwn"), _kw("misc"), r"web题", r"逆向", r"解密"],
    "vuln": [_BN + r"cve-?\d{4}-\d+" + _AN, r"漏洞", _kw("vuln"), _kw("poc"), _kw("exploit"), r"复现",
            _kw("rce"), _kw("sqli"), _kw("xss"), _kw("ssrf"), r"注入"],
    "pentest": [r"渗透", _kw("pentest"), r"靶场", r"红队", r"提权", r"privilege\s*escalation",
                r"后渗透", r"横向", r"域控", r"domain\s*controller", _BN + r"active directory" + _AN],
    "tool": [r"扫描器", _kw("scanner"), _kw("fuzzer"), r"自动化", _BN + r"payloads?" + _AN, r"生成器", r"安全工具"],
    "audit": [r"审计", _kw("audit"), r"代码审计", r"白盒", r"静态分析", _kw("semgrep"), _kw("codeql"),
             r"源码", r"sql\s*注入", r"sql\s+injection"],
    "ir": [r"应急", _kw("incident"), r"取证", _kw("forensic"), r"溯源", _kw("ioc"),
          r"恶意样本", _kw("malware"), r"木马", r"后门", _kw("backdoor")],
    "crypto": [r"加密", _kw("crypto"), _kw("rsa"), _kw("aes"), _kw("des"), _kw("hash"), r"签名", r"密钥"],
    "reverse": [r"逆向", _kw("reverse"), r"反汇编", _kw("ghidra"), _kw("ida"), r"调试", r"二进制", _kw("binary")],
}

SCENE_PRIORITY = ["pentest", "vuln", "audit", "ir", "reverse", "crypto", "ctf", "tool"]


@lru_cache(maxsize=1)
def _compiled_security_patterns():
    return [re.compile(p, re.IGNORECASE) for p in SECURITY_PATTERNS]


@lru_cache(maxsize=1)
def _compiled_scene_patterns():
    return {s: [re.compile(p, re.IGNORECASE) for p in ps] for s, ps in SCENE_PATTERNS.items()}


def classify_keyword(prompt_text: str) -> dict | None:
    """Returns {hint, mode, scene} or None if not security."""
    if not any(p.search(prompt_text) for p in _compiled_security_patterns()):
        return None

    compiled = _compiled_scene_patterns()
    scene = None
    for s in SCENE_PRIORITY:
        if any(p.search(prompt_text) for p in compiled.get(s, [])):
            scene = s
            break

    hint = SCENE_HINTS[scene] if scene else GENERAL_HINT
    return {"hint": hint, "mode": "keyword", "scene": scene}


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def classify(prompt_text: str) -> dict | None:
    """Unified classifier. Returns {hint, mode, scene} or None."""
    if HOOK_MODE == "llm":
        result = classify_llm(prompt_text)
        if result:
            return result
        return classify_keyword(prompt_text)  # fallback

    if HOOK_MODE == "keyword":
        return classify_keyword(prompt_text)

    # auto: LLM first, keyword fallback
    if API_KEY:
        result = classify_llm(prompt_text)
        if result is not None:
            return result
    return classify_keyword(prompt_text)


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8", errors="surrogateescape")
    raw = ""

    def _safe_write(data: str) -> None:
        """Print to stdout without crashing on invalid surrogate characters."""
        try:
            print(data)
        except UnicodeEncodeError:
            print(data.encode("utf-8", errors="replace").decode("utf-8"))

    try:
        raw = sys.stdin.read()
        if not raw.strip():
            return

        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            return

        prompt = payload if isinstance(payload, str) else payload.get("prompt", "")
        if not isinstance(prompt, str) or not prompt.strip():
            return

        result = classify(prompt)
        if result is None:
            return

        output = {
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "additionalContext": result["hint"],
            }
        }

        if DEBUG:
            output["hookSpecificOutput"]["debug"] = (
                f"mode={result['mode']}, scene={result.get('scene', 'general')}"
            )

        _safe_write(json.dumps(output, ensure_ascii=False))

    except Exception:
        sys.exit(0)


if __name__ == "__main__":
    main()
```
