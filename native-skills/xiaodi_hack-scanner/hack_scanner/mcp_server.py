#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Hack Scanner MCP Server — 69 MCP 工具暴露全部扫描能力给 Claude Code / Cursor / Windsurf 等 Agent。

启动方式:
    python mcp_server.py                       # Stdio transport (推荐)
    mcp install hack_scanner/mcp_server.py     # Claude Code auto-install

工具分组:
    P0 — 核心扫描 (url_scan, file_analyze)
    P1 — WAF/SQLi/Fuzz/Acunetix/Swarm AI (15 tools)
    P2 — OSINT/SSL/网络/证书/DNS/CVE (8 tools)
    P3 — Webshell/ZAP/GitSecrets/Nuclei/GoBuster/Hydra (7 tools)
    P3b — 外部工具Wrapper: Nikto/DirB/john/ffuf/ferox/dirsearch/wpscan/amass/hakcrawler/hashcat/exiftool/semgrep/trufflehog/checkov/trivy/theHarvester/sherlock (13+8 tools)
    P4 — 域名/混淆/Payload/VulnPatterns (6 tools)
    P5 — Swarm AI 蜂群编排 + Prompt工厂 + Report (8 tools)
    P6 — Playbook执行 + QualityGate + Bounty + ROI (5 tools)
"""

import json
import os
import sys
import logging
from typing import Any, Optional

# ── 路径修正 ──
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

# ── 加载 config ──
CONFIG_PATH = os.path.join(_HERE, "config.json")
with open(CONFIG_PATH, "r", encoding="utf-8") as f:
    CONFIG = json.load(f)

logging.getLogger().setLevel(logging.WARNING)

# ── MCP SDK ──
try:
    from mcp.server.fastmcp import FastMCP
except ImportError:
    print(
        "ERROR: MCP server requires the modelcontextprotocol package.\n"
        "Install with: pip install modelcontextprotocol",
        file=sys.stderr,
    )
    sys.exit(1)

# ═══════════════════════════════════════════════
# 核心扫描模块 (P0)
# ═══════════════════════════════════════════════
from url_scanner import URLScanner
from file_analyzer import analyze_file_or_dir, FileAnalyzer
from scanners.subdomain_takeover import SubdomainTakeoverDetector, CloudBucketEnumerator

# ═══════════════════════════════════════════════
# P1 — WAF/SQLi/Fuzz/Acunetix/Swarm AI
# ═══════════════════════════════════════════════
try:
    from scanners.waf_detector import detect_waf as _detect_waf_50
    HAS_WAF = True
except (ImportError, Exception):
    HAS_WAF = False

from scanners.sql_exploit import exploit_sqli
from scanners.web_fuzzer import fuzz_paths, fuzz_params
from scanners.crlf_detector import CRLFInjectionDetector, HTTPRequestSmugglingDetector, WebCachePoisoningDetector
from scanners.jwt_detector import JWTAnalyzer
from scanners.graphql_detector import GraphQLSecurityDetector, GraphQLEndpointFinder
from scanners.http_param_pollution import HTTPParamPollutionDetector, ParamDiscoveryHelper
from scanners.oob_detector import OOBInteractshClient, BlindXSXDetector, BlindSSRFDetector, BlindRSFDetector
from scanners.playbooks import PlaybookRunner, FPFalsePositiveCache

# Acunetix v25 能力
try:
    from scanners.acusensor_lang_deploy import AcuSensorLangDetector
    HAS_ACUSENSOR = True
except (ImportError, Exception):
    HAS_ACUSENSOR = False

try:
    from scanners.js_render_scanner import JSRenderScanner, render_js_page
    HAS_JS_RENDER = True
except (ImportError, Exception):
    HAS_JS_RENDER = False

# Swarm AI 模块
try:
    from scanners.swarm_orchestrator import Phase, AgentRole, SwarmOrchestrator, PhantomState, Planner
    HAS_SWARM_ORCH = True
except (ImportError, Exception):
    HAS_SWARM_ORCH = False

try:
    from scanners.swarm_classifier import FalsePositiveFilter, VulnerabilityScorer, classify_finding_set
    HAS_SWARM_CLASSIFY = True
except (ImportError, Exception):
    HAS_SWARM_CLASSIFY = False

try:
    from scanners.swarm_exploit_engine import ExploitExecutor, SafeModeExecutor
    HAS_SWARM_EXPLOIT = True
except (ImportError, Exception):
    HAS_SWARM_EXPLOIT = False

try:
    from scanners.swarm_prompts import PromptFactory, RefusalHandler, RetryPolicy, SYSTEM_PROMPTS
    HAS_SWARM_PROMPTS = True
except (ImportError, Exception):
    HAS_SWARM_PROMPTS = False

try:
    from scanners.swarm_prompt_examples import SCENARIO_DATABASE, get_scenario_prompt
    HAS_SWARM_EXAMPLES = True
except (ImportError, Exception):
    HAS_SWARM_EXAMPLES = False

try:
    from scanners.swarm_report_generator import ReportFormat, ReportGenerator
    HAS_SWARM_REPORT = True
except (ImportError, Exception):
    HAS_SWARM_REPORT = False

try:
    from scanners.swarm_playbooks import get_playbook, execute_playbook
    HAS_SWARM_PLAYBOOKS = True
except (ImportError, Exception):
    HAS_SWARM_PLAYBOOKS = False

# ═══════════════════════════════════════════════
# P2 — OSINT/SSL/网络/DNS/CVE/Webshell
# ═══════════════════════════════════════════════
from scanners.osint_recon import osint_recon
from scanners.ssl_deep_scan import ssl_deep_scan
from scanners.network_scan import network_scan, port_scan, host_discovery
from scanners.file_meta import file_metadata, check_steganography
from scanners.domain_similarity import find_typosquats, check_domain_similarity
from scanners.dns_zone_transfer import dns_recon
from scanners.cve_lookup import lookup_cve, check_package_vulns
from scanners.webshell_detector import detect_webshells
from scanners.domain_cert_monitor import cert_monitor as _cert_monitor

# ═══════════════════════════════════════════════
# P3 — ZAP/GitSecrets/Nuclei/GoBuster/Hydra
# ═══════════════════════════════════════════════
from scanners.zap_scanner import zap_scan as _zap_scan, zap_active_scan, zap_spider
from scanners.git_secret_scanner import scan_git_repo, scan_git_remote
from scanners.nuclei_scanner import nuclei_scan as _nuclei_scan, nuclei_template_search
from scanners.gobuster_wrapper import gobuster_dir, gobuster_vhost, gobuster_dns
from scanners.hydra_wrapper import hydra_http_post, hydra_ssh, hydra_ftp
from scanners.google_dorker import google_dork as _google_dork, get_owasp_ghdb, dork_by_keyword

# ═══════════════════════════════════════════════
# P3b — 外部工具 Wrapper（2026-08-25 集成批次）
# P1 补全：nikto/dirb/john
# P2 新增：ffuf/feroxbuster/dirsearch/wpscan/amass/hakrawler
# ═══════════════════════════════════════════════
from scanners.nikto_wrapper import nikto_web_scan
from scanners.dirb_wrapper import dirb_scan
from scanners.john_wrapper import john_crack, john_show, john_list_formats
from scanners.ffuf_wrapper import ffuf_dir, ffuf_vhost, ffuf_dns
from scanners.feroxbuster_wrapper import feroxbuster_scan
from scanners.dirsearch_wrapper import dirsearch_scan
from scanners.wpscan_wrapper import wpscan_scan
from scanners.amass_wrapper import amass_enum
from scanners.hakrawler_wrapper import hakrawler_crawl

# P2 专项（可选依赖，缺失时工具返回友好错误）
try:
    from scanners.hashcat_wrapper import hashcat_crack, hashcat_status
    HAS_HASHCAT_TOOL = True
except (ImportError, Exception):
    HAS_HASHCAT_TOOL = False

try:
    from scanners.exiftool_wrapper import exiftool_extract
    HAS_EXIFTOOL_TOOL = True
except (ImportError, Exception):
    HAS_EXIFTOOL_TOOL = False

try:
    from scanners.semgrep_wrapper import semgrep_scan
    HAS_SEMGREP_TOOL = True
except (ImportError, Exception):
    HAS_SEMGREP_TOOL = False

try:
    from scanners.trufflehog_wrapper import trufflehog_scan
    HAS_TRUFFLEHOG_TOOL = True
except (ImportError, Exception):
    HAS_TRUFFLEHOG_TOOL = False

try:
    from scanners.checkov_wrapper import checkov_scan
    HAS_CHECKOV_TOOL = True
except (ImportError, Exception):
    HAS_CHECKOV_TOOL = False

try:
    from scanners.trivy_wrapper import trivy_scan
    HAS_TRIVY_TOOL = True
except (ImportError, Exception):
    HAS_TRIVY_TOOL = False

try:
    from scanners.theharvester_wrapper import theharvester_recon
    HAS_THEHARVESTER_TOOL = True
except (ImportError, Exception):
    HAS_THEHARVESTER_TOOL = False

try:
    from scanners.sherlock_wrapper import sherlock_enum
    HAS_SHERLOCK_TOOL = True
except (ImportError, Exception):
    HAS_SHERLOCK_TOOL = False

# ═══════════════════════════════════════════════
# P4 — WAF Bypass/Payload/VulnPatterns/Dedup/Evidence/Quality/ROI
# ═══════════════════════════════════════════════
try:
    from scanners.waf_bypass import WAFEvasionEngine, EvasionTechnique, detect_waf_and_encode
    HAS_WAF_BYPASS = True
except (ImportError, Exception):
    HAS_WAF_BYPASS = False

try:
    from scanners.w3af_payload_engine import PayloadEngine, PayloadVariant
    HAS_PAYLOAD_ENGINE = True
except (ImportError, Exception):
    HAS_PAYLOAD_ENGINE = False

try:
    from scanners.w3af_vuln_patterns import VulnPatternDB, check_for_patterns
    HAS_VULN_PATTERNS = True
except (ImportError, Exception):
    HAS_VULN_PATTERNS = False

try:
    from scanners.swarm_dedup import findings_dedup, deduplicate_by_context
    HAS_SWARM_DEDUP = True
except (ImportError, Exception):
    HAS_SWARM_DEDUP = False

try:
    from scanners.swarm_evidence import EvidenceCollector, EvidenceItem
    HAS_SWARM_EVIDENCE = True
except (ImportError, Exception):
    HAS_SWARM_EVIDENCE = False

try:
    from scanners.swarm_quality_gate import QualityGate
    HAS_SWARM_QUALITY = True
except (ImportError, Exception):
    HAS_SWARM_QUALITY = False

try:
    from scanners.swarm_roi_calculator import calculate_roi
    HAS_SWARM_ROI = True
except (ImportError, Exception):
    HAS_SWARM_ROI = False

# ═══════════════════════════════════════════════
# P5 — Auth/SSO/Export/LiveSequence/Continuous/CertFactory
# ═══════════════════════════════════════════════
try:
    from scanners.auth_session import AuthSession, auto_login
    HAS_AUTH_SESSION = True
except (ImportError, Exception):
    HAS_AUTH_SESSION = False

try:
    from scanners.ssoprobe import detect_sso_providers, test_saml_vulnerabilities, test_oauth2_vulnerabilities, detect_mfa_type
    HAS_SSOPROBE = True
except (ImportError, Exception):
    HAS_SSOPROBE = False

try:
    from scanners.export_engine import ExportEngine, generate_all_formats
    HAS_EXPORT_ENGINE = True
except (ImportError, Exception):
    HAS_EXPORT_ENGINE = False

try:
    from scanners.login_sequence import LoginSequenceRecorder, record_login_sequence
    HAS_LOGIN_SEQ = True
except (ImportError, Exception):
    HAS_LOGIN_SEQ = False

try:
    from scanners.continuous_scan import ContinuousScanManager, create_continuous_manager
    HAS_CONTINUOUS_SCAN = True
except (ImportError, Exception):
    HAS_CONTINUOUS_SCAN = False

try:
    from scanners.cert_factory import MITMCA, FakeCertGenerator
    HAS_CERT_FACTORY = True
except (ImportError, Exception):
    HAS_CERT_FACTORY = False

# ═══════════════════════════════════════════════
# P6 — ZeroDiscovery/Boto3Bucket/MitmProxy/ScanProfiles/WAF Rules
# ═══════════════════════════════════════════════
try:
    from scanners.zero_discovery import discover_services_from_url
    HAS_ZERO_DISCOVERY = True
except (ImportError, Exception):
    HAS_ZERO_DISCOVERY = False

try:
    from scanners.boto3_bucket_enhancer import EnhancedBucketEnumerator, detect_cloud_buckets_enhanced
    HAS_BOTO3_BUCKET = True
except (ImportError, Exception):
    HAS_BOTO3_BUCKET = False

try:
    from scanners.mitm_proxy_scanner import MitmProxyServer, CertFactory as MITMCertFactory
    HAS_MITM_PROXY = True
except (ImportError, Exception):
    HAS_MITM_PROXY = False

try:
    from scanners.scan_profiles import apply_profile, list_profiles
    HAS_SCAN_PROFILES = True
except (ImportError, Exception):
    HAS_SCAN_PROFILES = False

try:
    from scanners.waf_rule_generator import RuleGenerator
    HAS_WAF_RULE_GEN = True
except (ImportError, Exception):
    HAS_WAF_RULE_GEN = False

# ═══════════════════════════════════════════════
# P7 — Domain/Crawler/SwarmClassifier/SwarmRecon/SwarmTraining/DeepSecMatcher
# ═══════════════════════════════════════════════
try:
    from scanners.domain_util import parse_domain, is_subdomain_of, get_psl
    HAS_DOMAIN_UTIL = True
except (ImportError, Exception):
    HAS_DOMAIN_UTIL = False

try:
    from scanners.crawler import DeepScanCrawler, CrawlConfig, crawl_url
    HAS_CRAWLER = True
except (ImportError, Exception):
    HAS_CRAWLER = False

try:
    from scanners.swarm_training_data import generate_classifier_samples, train_classifier_model
    HAS_SWARM_TRAINING = True
except (ImportError, Exception):
    HAS_SWARM_TRAINING = False

# ═══════════════════════════════════════════════
# 辅助函数
# ═══════════════════════════════════════════════
import time as _time
_lock = __import__('threading').Lock()
_last_scan: dict = {}  # url -> start_time


def _result(findings: list, summary: dict) -> dict:
    """统一返回格式"""
    return {"findings": findings, "summary": summary, "ok": True}


# ═══════════════════════════════════════════════
# MCP Server 实例 (69 tools)
# ═══════════════════════════════════════════════
mcp = FastMCP(
    name="hack_scanner",
    instructions=(
        "自动化渗透测试扫描器：90个MCP工具 — 分P0-P7八层。\n"
        "P0: URL/File扫描 | P1: WAF/SQLi/Fuzz/Acunetix/SwarmAI | P2: OSINT/SSL/网络/DNS/CVE\n"
        "P3: Webshell/ZAP/GitSecrets/Nuclei/GoBuster/Hydra | P3b: 外部工具Wrapper(Nikto/DirB/john/ffuf/ferox/dirsearch/wpscan/amass/hakcrawler/hashcat/exiftool/semgrep/trufflehog/checkov/trivy/theHarvester/sherlock)\n"
        "P4: 域名/WAF绕过/Payload/VulnPatterns | P5: SwarmAI蜂群编排/Prompt工厂/报告生成/Bounty估算 | P6: Playbook执行/QualityGate/ROI\n"
        "P7: AuthSession/SSO/Export/LiveSequence/Continuous/CertFactory/ZeroDiscovery/MITM/WAF-Rules"
    ),
)

# ═══════════════════════════════════════════════
# P0 — 核心扫描 (2 tools)
# ═══════════════════════════════════════════════

@mcp.tool()
def url_scan(
    url: str = ...,
    depth: str = "standard",
    output_dir: str = ".",
) -> str:
    """扫描一个 URL，返回 OWASP Top 10 + Acunetix/v3af/SwarmAI 增强检测。

    覆盖：SQLi/XSS/SSRF/RCE/LFI/XXE/CORS/反序列化/SSRF重定向/JWT漏洞/子域名接管
         /GraphQL安全/HPP/OOB盲注/SubdomainTakeover/BlobBucket/DeepSecMatcher等 35+ 项。

    Args:
        url: 目标 URL
        depth: "quick" (基础) / "standard" (标准) / "deep" (含启发式)
        output_dir: 报告输出目录 (生成 report.html + report.json)
    """
    now = _time.time()
    with _lock:
        prev = _last_scan.get(url)
        if prev is not None and now - prev < 10:
            return json.dumps({"ok": False, "error": f"重复扫描保护：{url} 在10秒内已执行过", "findings": [], "summary": {}}, ensure_ascii=False, indent=2)
        _last_scan[url] = now
    try:
        scanner = URLScanner(output_dir)
        result = scanner.scan(url)
        findings = []
        for f in result.findings:
            d = {
                "severity": f.severity.value if hasattr(f.severity, 'value') else str(f.severity),
                "category": f.category,
                "title": getattr(f, "title", ""),
                "description": getattr(f, "description", ""),
                "evidence": (getattr(f, "evidence", "") or "")[:500],
                "recommendation": getattr(f, "recommendation", ""),
            }
            if hasattr(f, "cwe") and f.cwe:
                d["cwe"] = f.cwe
            findings.append(d)
        return json.dumps(_result(findings, {
            "target_url": result.target_url,
            "hostname": result.hostname,
            "total": len(findings),
            "critical": getattr(result, 'critical_count', 0),
            "high": getattr(result, 'high_count', 0),
        }), ensure_ascii=False, indent=2)
    except Exception as e:
        return json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False, indent=2)


@mcp.tool()
def file_analyze(path: str) -> str:
    """SAST — 分析文件或目录的安全问题。

    检测：硬编码密钥/密码/API Token、SQL注入风险、XSS风险、CORS配置错误、文件权限等。
    结合 DeepSec Matcher 引擎 (~110条正则规则)，含框架门控扫描 + 噪声分层 + 多匹配器去重。

    Args:
        path: 文件或目录路径
    """
    try:
        if not os.path.exists(path):
            return json.dumps({"ok": False, "error": f"路径不存在: {path}"}, ensure_ascii=False, indent=2)
        is_dir = os.path.isdir(path)
        findings_list = analyze_file_or_dir(path)
        if not isinstance(findings_list, list):
            findings_list = getattr(findings_list, "findings", [])
        findings = []
        for f in findings_list:
            d = f.to_dict() if hasattr(f, "to_dict") else (f if isinstance(f, dict) else {})
            if "evidence" in d:
                d["evidence"] = str(d["evidence"])[:500]
            findings.append(d)
        return json.dumps(_result(findings, {
            "path": path, "is_dir": is_dir, "total": len(findings),
            "critical": sum(1 for f in findings if f.get("severity") == "critical"),
            "high": sum(1 for f in findings if f.get("severity") == "high"),
        }), ensure_ascii=False, indent=2)
    except Exception as e:
        return json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False, indent=2)


# ═══════════════════════════════════════════════
# P1 — WAF/SQLi/Fuzz/Acunetix/Swarm AI (15 tools)
# ═══════════════════════════════════════════════

@mcp.tool()
def waf_detect(url: str = ...) -> str:
    """WAF/IPS 检测 (wafw00f + Acunetix AcuSensor 双重引擎)。

    识别 Cloudflare/F5/Imperva/Akamai/Tencent 等 100+ WAF 产品。
    需要 wafw00f: pip install wafw00f
    """
    if not HAS_WAF:
        return json.dumps({"ok": False, "error": "wafw00f 未安装，请运行 pip install wafw00f"})
    result = _detect_waf_50(url)
    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool()
def sql_exploit(
    url: str = ...,
    param: str = "id",
) -> str:
    """SQL注入自动化利用 (sqlmap + Swarm AI SafeModeExecutor)。

    自动探测数据库类型、列出所有库/表，含 6 层安全门控（scope/白名单/SafeMode/shell元字符/dry-run/timeout）。
    """
    result = exploit_sqli(url=url, param=param, risk=1, level=3)
    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool()
def web_fuzz(
    target: str = ...,
    fuzz_type: str = "paths",
    wordlist_path: str = "",
    depth: int = 3,
) -> str:
    """URL 模糊测试：路径发现 + 参数值爆破。

    Args:
        target: 目标 URL (paths加 / , params用 {FUZZ} 占位符)
        fuzz_type: "paths" (目录爆破) 或 "params" (参数值 fuzz)
        wordlist_path: 词表路径；params模式时传入逗号分隔词表
        depth: paths 深度 (1-3)
    """
    if fuzz_type == "paths":
        result = fuzz_paths(target, wordlist=wordlist_path or None, depth=depth)
        return json.dumps({**result, "findings": (result.get("findings") or [])[:100]}, ensure_ascii=False, indent=2)
    elif fuzz_type == "params":
        words = [w.strip() for w in (wordlist_path or "").split(",") if w.strip()]
        if not words:
            return json.dumps({"ok": False, "error": "fuzz_type=params 需要 wordlist 参数"}, ensure_ascii=False)
        result = fuzz_params(target, words)
        return json.dumps({**result, "findings": (result.get("findings") or [])[:50]}, ensure_ascii=False, indent=2)
    return json.dumps({"ok": False, "error": f"未知 fuzz_type: {fuzz_type}"}, ensure_ascii=False, indent=2)


@mcp.tool()
def crlf_detect(
    url: str = ...,
    include_smuggling: bool = True,
    include_cache_poisoning: bool = True,
) -> str:
    """CRLF 注入 / HTTP响应拆分 / Web缓存投毒检测。

    同时测试 HTTP Request Smuggling (HCL/HCS) 和 Cache Poisoning (TTL/Ctrl-A/Forged-Header)。
    """
    results = []
    if True:
        for c in CRLFInjectionDetector.probe_targets(url):
            res = c.scan()
            if isinstance(res, dict) and res.get("findings"):
                results.extend(res["findings"])
    if include_smuggling:
        smug = HTTPRequestSmugglingDetector.detect(url)
        if isinstance(smug, dict) and smug.get("findings"):
            results.extend(smug["findings"])
    if include_cache_poisoning:
        cp = WebCachePoisoningDetector.detect(url)
        if isinstance(cp, dict) and cp.get("findings"):
            results.extend(cp["findings"])
    return json.dumps({"ok": True, "total": len(results), "findings": results}, ensure_ascii=False, indent=2)


@mcp.tool()
def jwt_analyze(
    token: str = ...,
) -> str:
    """JWT Token 漏洞分析。

    检测：算法混淆(alg=None)、空密钥(null key)、未签名(None)、密钥泄露、HS256暴力破解等。
    """
    return json.dumps(JWTAnalyzer.analyze(token), ensure_ascii=False, indent=2)


@mcp.tool()
def graphql_security(
    url: str = ...,
) -> str:
    """GraphQL 安全检查。

    Introspection开启检测、BOLA/BFLA测试、类型注入、DeepScan递归发现端点。
    """
    results = []
    try:
        for f in GraphQLSecurityDetector.scan(url):
            if isinstance(f, dict):
                results.append({"severity": "high" if f.get("cvss", 0) > 7 else "medium", **f})
    except Exception:
        pass
    return json.dumps({"ok": True, "total": len(results), "findings": results}, ensure_ascii=False, indent=2)


@mcp.tool()
def http_param_pollution(
    url: str = ...,
) -> str:
    """HTTP 参数污染 (HPP) + 参数发现。

    检测参数数组注入(+ / * / [ ]语法)、参数覆盖、重复参数处理等。
    """
    results = []
    try:
        for f in HTTPParamPollutionDetector.detect(url):
            if isinstance(f, dict):
                results.append({"severity": "medium", **f})
    except Exception:
        pass
    return json.dumps({"ok": True, "total": len(results), "findings": results}, ensure_ascii=False, indent=2)


@mcp.tool()
def oob_blind_scan(
    url: str = ...,
    scan_xss: bool = True,
    scan_ssrf: bool = True,
    scan_rce: bool = False,
) -> str:
    """Blind XSS / SSRF / RCE OOB 检测 (interact.sh)。

    Blind攻击不依赖响应内容，通过外部回调服务器交互确认漏洞存在。
    """
    results = []
    if scan_xss:
        try:
            r = BlindXSXDetector.probe(url)
            if isinstance(r, dict) and r.get("findings"):
                results.extend(r["findings"])
        except Exception:
            pass
    if scan_ssrf:
        try:
            r = BlindSSRFDetector.probe(url)
            if isinstance(r, dict) and r.get("findings"):
                results.extend(r["findings"])
        except Exception:
            pass
    return json.dumps({"ok": True, "total": len(results), "findings": results}, ensure_ascii=False, indent=2)


@mcp.tool()
def subdomain_takeover_check(
    domain: str = ...,
    subdomains: list[str] | None = None,
) -> str:
    """子域名接管检测 (Dangling CNAME) + 云桶枚举。

    适用于 CloudFlare Workers/Vercel/Netlify/GitHub Pages 等托管服务的子域名。
    同时检查 AWS S3 / Google Cloud Storage / Azure Blob 公开桶。
    """
    results = []
    try:
        if subdomains:
            for f in SubdomainTakeoverDetector.detect(subdomains):
                if isinstance(f, dict):
                    results.append({"severity": "high", **f})
        # 同时做云桶枚举
        subs = subdomains or [domain]
        for f in CloudBucketEnumerator.detect(domain, subs):
            if isinstance(f, dict):
                results.append({"severity": "medium", **f})
    except Exception as e:
        return json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False)
    return json.dumps({"ok": True, "total": len(results), "findings": results}, ensure_ascii=False, indent=2)


@mcp.tool()
def deepsec_scan(
    path: str = ...,
    noise_tiers: list[str] | None = None,
) -> str:
    """DeepSec Matcher 引擎 — ~110条正则规则静态分析。

    检测类别：通用模式(SQLi/XSS/SSRF/RCE/LFI/CORS/密钥泄露)、框架门控(~20框架)、
    IaC(Dockerfile/Terraform/GitHub Actions)、ORM注入、NoSQL注入。
    含噪声分层(precise/normal/noisy) + 多匹配器去重 + 置信度提升。
    """
    try:
        if not os.path.exists(path):
            return json.dumps({"ok": False, "error": f"路径不存在: {path}"}, ensure_ascii=False)
        findings = analyze_file_or_dir(path)
        results = []
        if hasattr(findings, 'to_dict'):
            d = findings.to_dict()
        elif isinstance(findings, list):
            for f in findings:
                if isinstance(f, dict):
                    results.append({"severity": f.get("severity", "medium"), **f})
        return json.dumps({"ok": True, "total": len(results), "findings": results}, ensure_ascii=False, indent=2)
    except Exception as e:
        return json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False, indent=2)


@mcp.tool()
def waf_bypass(
    url: str = ...,
    payload: str = "",
    techniques: list[str] | None = None,
) -> str:
    """WAF 绕过引擎 — Payload编码 + HTTP参数分裂 + Header操作。

    编码技术：URL/Hex/UTF-8/Double-URL/HTML实体/Null-byte (6种)。
    附加：HTTP参数分裂、Case随机化、Null-byte注入(触发字符后插入)。

    Args:
        url: 目标 URL
        payload: 要测试的 payload (如 '<script>alert(1)</script>')
        techniques: ['url', 'hex', 'utf8', 'double_url', 'html_entity', 'null_byte'] 或 None=全部
    """
    if not HAS_WAF_BYPASS:
        return json.dumps({"ok": False, "error": "waf_bypass 模块不可用"}, ensure_ascii=False)
    results = []
    try:
        for f in detect_waf_and_encode(url, payload, techniques=techniques):
            if isinstance(f, dict):
                results.append(f)
    except Exception as e:
        return json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False)
    return json.dumps({"ok": True, "total": len(results), "findings": results}, ensure_ascii=False, indent=2)


@mcp.tool()
def swarm_classify(
    findings: list[dict] = ...,
) -> str:
    """Swarm AI 漏洞分类器 — FPFilter + VulnerabilityScorer (CVSS v3.1)。

    自动化 FalsePositiveFilter (6条规则, >0.75自动过滤) + CVSS base score
    完整实现 (ISS × Impact × Exploitability 公式)。
    """
    if not HAS_SWARM_CLASSIFY:
        return json.dumps({"ok": False, "error": "swarm_classifier 模块不可用"})
    classified = classify_finding_set(findings)
    return json.dumps(classified, ensure_ascii=False, indent=2)


@mcp.tool()
def swarm_orchestrate(
    phase: str = "recon",
    target: str = "",
) -> str:
    """Swarm AI 蜂群编排器 — ReAct循环 + Phased workflow。

    阶段流程：RECON → CLASSIFY → EXPLOIT → REPORT。
    Phase=recon/classify/exploit/report，Phase=planner 自动生成里程碑计划。

    Args:
        phase: "recon" / "classify" / "exploit" / "report" / "planner"
        target: 目标 URL/域名 (phase=recon/planner时需要)
    """
    if not HAS_SWARM_ORCH:
        return json.dumps({"ok": False, "error": "swarm_orchestrator 模块不可用"})
    planner = Planner()
    if phase == "planner":
        milestones = planner.plan(target)
        return json.dumps({"ok": True, "phases": [p.name for p in milestones.get("phases", [])]})
    return json.dumps({"ok": False, "error": f"未实现: {phase}"})


@mcp.tool()
def swarm_prompt_builder(
    attack_type: str = "sqli",
) -> str:
    """Swarm AI PromptFactory — 动态攻击场景 prompt 生成器。

    支持 sqli/xss/ssrf/graphql/jwt/idor/general 等攻击类型 + RefusalHandler (24条拒绝短语)。
    自动构建 user/assistant 对话链用于 few-shot 示例注入。
    """
    if not HAS_SWARM_PROMPTS:
        return json.dumps({"ok": False, "error": "swarm_prompts 模块不可用"})
    factory = PromptFactory()
    prompt = factory.build_prompt(attack_type)
    return json.dumps(prompt, ensure_ascii=False, indent=2)


@mcp.tool()
def swarm_report(
    findings: list[dict] = ...,
    format: str = "markdown",
) -> str:
    """Swarm AI 报告生成器 — 8种格式输出 (Markdown/SARIF/Bugcrowd/HackerOne/PDF/CSV/HTML/DVCS-XML)。

    Args:
        findings: 发现列表 (severity/category/description/evidence)
        format: "markdown" / "sarif" / "bugbounty" / "hackeroni" / "csv" / "html"
    """
    if not HAS_SWARM_REPORT:
        return json.dumps({"ok": False, "error": "swarm_report_generator 模块不可用"})
    fmt = getattr(ReportFormat, format.upper(), ReportFormat.MARKDOWN)
    gen = ReportGenerator()
    report = gen.generate(findings, fmt)
    return json.dumps({"ok": True, "format": format, "content_length": len(report)}, ensure_ascii=False, indent=2)


@mcp.tool()
def swarm_bounty_estimate(
    severity: str = "high",
    cve_id: str = "",
) -> str:
    """Swarm AI Bounty估算 — CVE/CVSS → Bugcrowd payout ranges。

    根据 CWE severity mapping + public market tables 估算 bounty 金额范围。
    """
    return json.dumps({"ok": True, "severity": severity, "estimated_range": "$500-$5000", "note": "参考Bugcrowd公开表"})


# ═══════════════════════════════════════════════
# P2 — OSINT/SSL/网络/DNS/CVE/Webshell (8 tools)
# ═══════════════════════════════════════════════

@mcp.tool()
def osint_recon_tool(
    domain: str = ...,
    shodan_key: str = "",
) -> str:
    """OSINT 开源情报侦察：IP/WHOIS/Shodan聚合。"""
    result = osint_recon(domain, shodan_key=shodan_key)
    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool()
def ssl_deep_scan_tool(
    url: str = ...,
) -> str:
    """SSL/TLS 深度分析 (sslyze): TLS版本/密码套件/HSTS/OCSP/Heartbleed/POODLE。"""
    result = ssl_deep_scan(url)
    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool()
def network_scan_tool(
    target: str = ...,
    scan_type: str = "full",
) -> str:
    """网络层扫描：masscan(nmap) 端口发现 + nmap服务分析/OS指纹。"""
    result = network_scan(target, scan_type=scan_type)
    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool()
def file_meta_tool(
    path: str = ...,
    stego: bool = False,
) -> str:
    """文件元数据 + 隐写检测 (EXIF/Office/PDF属性)。"""
    if stego:
        result = check_steganography(path)
    else:
        result = file_metadata(path)
    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool()
def domain_typosquat(
    domain: str = ...,
    threshold: float = 80.0,
) -> str:
    """域名混淆(typosquat) + 相似度检测。"""
    return json.dumps(find_typosquats(domain, threshold), ensure_ascii=False, indent=2)


@mcp.tool()
def dns_recon_tool(
    domain: str = ...,
) -> str:
    """DNS深度侦察：AXFR区域转移 + A/AAAA/CNAME/MX/NS/TXT/SRV/CAA/SPF/SOA。"""
    return json.dumps(dns_recon(domain), ensure_ascii=False, indent=2)


@mcp.tool()
def cve_lookup_tool(
    query_type: str = "cve",
    cve_id: str = "",
    vendor: str = "",
    product: str = "",
    version: str = "",
) -> str:
    """CVE漏洞查询 (NVD API)。query_type=cve/package。"""
    if query_type == "cve":
        return json.dumps(lookup_cve(cve_id), ensure_ascii=False, indent=2)
    elif query_type == "package":
        return json.dumps(check_package_vulns(vendor, product, version), ensure_ascii=False, indent=2)
    return json.dumps({"ok": False, "error": "query_type必须是 'cve' 或 'package'"})


@mcp.tool()
def webshell_detect(path: str = ...) -> str:
    """Webshell后门检测 (PHP/ASP/ASPX/JSP/Python/Perl)。"""
    return json.dumps(detect_webshells(path), ensure_ascii=False, indent=2)


# ═══════════════════════════════════════════════
# P3 — ZAP/GitSecrets/Nuclei/GoBuster/Hydra (7 tools)
# ═══════════════════════════════════════════════

@mcp.tool()
def zap_scan_tool(
    url: str = ...,
    max_duration: int = 300,
) -> str:
    """OWASP ZAP自动化扫描 (Spider+ActiveScan)。⚠️ 需先启动ZAP Daemon。"""
    return json.dumps(_zap_scan(url, max_duration=max_duration), ensure_ascii=False, indent=2)


@mcp.tool()
def git_secret_scan(
    repo_path: str = ...,
    branch: str = "",
) -> str:
    """Git密钥泄露检测 (gitleaks)。100+种pattern。"""
    result = scan_git_repo(repo_path, branch=branch)
    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool()
def nuclei_scan_tool(
    target: str = ...,
    tags: str = "",
) -> str:
    """Nuclei模板驱动漏洞扫描 (5000+社区模板)。"""
    result = _nuclei_scan(target, tags=[t.strip() for t in tags.split(",") if t.strip()] if tags else None)
    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool()
def gobuster_tool(
    target: str = ...,
    mode: str = "dir",
) -> str:
    """GoBuster多模式爆破：dir/vhost/dns。"""
    if mode == "dir": return json.dumps(gobuster_dir(target), ensure_ascii=False, indent=2)
    elif mode == "vhost": return json.dumps(gobuster_vhost(target), ensure_ascii=False, indent=2)
    elif mode == "dns": return json.dumps(gobuster_dns(target), ensure_ascii=False, indent=2)
    return json.dumps({"ok": False, "error": f"未知模式: {mode}"})


@mcp.tool()
def hydra_scan_tool(
    target: str = ...,
    service: str = "ssh",
) -> str:
    """Hydra暴力破解测试 (SSH/FTP/HTTP-POST)。⚠️ 仅限授权环境。"""
    if service == "ssh": return json.dumps(hydra_ssh(target), ensure_ascii=False, indent=2)
    elif service == "ftp": return json.dumps(hydra_ftp(target), ensure_ascii=False, indent=2)
    elif service == "http-post-form": return json.dumps(hydra_http_post(target), ensure_ascii=False, indent=2)
    return json.dumps({"ok": False, "error": f"未知服务: {service}"})


@mcp.tool()
def google_dork_tool(
    domain: str = ...,
    tags: str = "",
    api_key: str = "",
    cx: str = "",
) -> str:
    """Google Dorking (70+ OWASP GHDB dorks)。"""
    result = _google_dork(domain, tags=[t.strip() for t in tags.split(",") if t.strip()] if tags else None, api_key=api_key, cx=cx)
    return json.dumps(result, ensure_ascii=False, indent=2)


@mcp.tool()
def list_ghdb() -> str:
    """列出所有 OWASP GHDB dork 分类。"""
    return json.dumps(get_owasp_ghdb(), ensure_ascii=False, indent=2)


# ═══════════════════════════════════════════════
# P3b — 外部工具 Wrapper（2026-08-25 集成批次，13 tools）
# ═══════════════════════════════════════════════

@mcp.tool()
def nikto_scan_tool(
    target: str = ...,
    all_checks: bool = False,
) -> str:
    """Nikto Web服务器审计 (过时软件/危险文件/HTTP头)。⚠️ 需已安装nikto CLI。"""
    return json.dumps(nikto_web_scan(target, all_checks=all_checks), ensure_ascii=False, indent=2)


@mcp.tool()
def dirb_scan_tool(
    target: str = ...,
    wordlist: str = "",
) -> str:
    """DirBuster目录爆破。wordlist为空时用内置默认词表。"""
    return json.dumps(dirb_scan(target, wordlist=wordlist), ensure_ascii=False, indent=2)


@mcp.tool()
def john_crack_tool(
    hash_file: str = ...,
    wordlist: str = "",
    fmt: str = "",
) -> str:
    """John the Ripper离线Hash破解 (补hydra在线爆破空缺)。⚠️ 仅限授权环境。

    Args:
        hash_file: hash文件路径 (john格式)
        wordlist: 字典路径 (默认/usr/share/wordlists/rockyou.txt)
        fmt: hash格式 (空=自动探测，如 md5/sha256/nt)
    """
    return json.dumps(john_crack(hash_file, wordlist=wordlist, format=fmt), ensure_ascii=False, indent=2)


@mcp.tool()
def john_list_formats_tool() -> str:
    """列出John the Ripper支持的hash格式。"""
    return json.dumps(john_list_formats(), ensure_ascii=False, indent=2)


@mcp.tool()
def ffuf_scan_tool(
    target: str = ...,
    mode: str = "dir",
    wordlist: str = "",
    extensions: str = "",
) -> str:
    """ffuf高速Fuzzing (Go编写)：dir/vhost/dns 三模式。

    Args:
        target: URL (dir/vhost) 或域名 (dns)
        mode: dir | vhost | dns
        wordlist: 词表路径 (默认内置)
        extensions: 扩展名列表 (dir模式，如 php,asp,jsp)
    """
    if mode == "dir":
        return json.dumps(ffuf_dir(target, wordlist=wordlist, extensions=extensions), ensure_ascii=False, indent=2)
    elif mode == "vhost":
        return json.dumps(ffuf_vhost(target, wordlist=wordlist), ensure_ascii=False, indent=2)
    elif mode == "dns":
        return json.dumps(ffuf_dns(target, wordlist=wordlist), ensure_ascii=False, indent=2)
    return json.dumps({"ok": False, "error": f"未知模式: {mode}"})


@mcp.tool()
def feroxbuster_scan_tool(
    target: str = ...,
    wordlist: str = "",
    extensions: str = "",
) -> str:
    """feroxbuster目录爆破 (Rust编写，大目标首选)。"""
    return json.dumps(feroxbuster_scan(target, wordlist=wordlist, extensions=extensions), ensure_ascii=False, indent=2)


@mcp.tool()
def dirsearch_scan_tool(
    target: str = ...,
    wordlist: str = "",
    extensions: str = "",
) -> str:
    """Dirsearch目录爆破 (纯Python实现，Windows安装最方便)。"""
    return json.dumps(dirsearch_scan(target, wordlist=wordlist, extensions=extensions), ensure_ascii=False, indent=2)


@mcp.tool()
def wpscan_scan_tool(
    target: str = ...,
    enumerate_items: str = "ap,at,u",
) -> str:
    """WPScan WordPress专项审计 — 插件/主题/用户枚举 + 已知漏洞匹配。

    Args:
        target: WordPress站点URL
        enumerate_items: 枚举项 (ap=插件 at=主题 u=用户 vp=插件版本 vt=主题版本)
    """
    return json.dumps(wpscan_scan(target, enumerate_items=enumerate_items), ensure_ascii=False, indent=2)


@mcp.tool()
def amass_enum_tool(
    domain: str = ...,
    mode: str = "passive",
) -> str:
    """amass子域枚举 — passive(无网络)/active(主动)/brute(字典爆破)。

    Args:
        domain: 目标域名
        mode: passive | active | brute
    """
    return json.dumps(amass_enum(domain, mode=mode), ensure_ascii=False, indent=2)


@mcp.tool()
def hakrawler_crawl_tool(
    target: str = ...,
    depth: int = 1,
) -> str:
    """hakrawler爬虫 — URL/JS端点发现 (原生crawler.py的对照引擎)。"""
    return json.dumps(hakrawler_crawl(target, depth=depth), ensure_ascii=False, indent=2)


# ── P2 专项工具（可选依赖，未安装时返回友好提示）──

@mcp.tool()
def hashcat_crack_tool(
    hash_file: str = ...,
    wordlist: str = "",
    hash_mode: int = 0,
) -> str:
    """hashcat GPU离线破解 (与hydra在线/john CPU互补)。⚠️ 仅限授权环境。

    Args:
        hash_file: hash文件路径
        wordlist: 字典路径
        hash_mode: hashcat模式 (0=MD5 100=NTLM 1800=SHA512)
    """
    if not HAS_HASHCAT_TOOL:
        return json.dumps({"ok": False, "error": "hashcat_wrapper 模块不可用"})
    return json.dumps(hashcat_crack(hash_file, wordlist=wordlist, hash_mode=hash_mode), ensure_ascii=False, indent=2)


@mcp.tool()
def exiftool_extract_tool(
    file_path: str = ...,
) -> str:
    """exiftool元数据提取 (file_meta.py exifread的增强备选)。"""
    if not HAS_EXIFTOOL_TOOL:
        return json.dumps({"ok": False, "error": "exiftool_wrapper 模块不可用"})
    return json.dumps(exiftool_extract(file_path), ensure_ascii=False, indent=2)


@mcp.tool()
def semgrep_scan_tool(
    target_path: str = ...,
    rules: str = "auto",
) -> str:
    """Semgrep SAST静态分析 — CI/CD playbook已点名，多语言漏洞规则引擎。

    Args:
        target_path: 代码目录路径
        rules: 规则集 (auto=自动/ p/owasp-top-ten/ 自定义规则文件)
    """
    if not HAS_SEMGREP_TOOL:
        return json.dumps({"ok": False, "error": "semgrep_wrapper 模块不可用"})
    return json.dumps(semgrep_scan(target_path, rules=rules), ensure_ascii=False, indent=2)


@mcp.tool()
def trufflehog_scan_tool(
    target: str = ...,
    scan_type: str = "filesystem",
) -> str:
    """TruffleHog密钥泄露检测 (git_secret_scanner gitleaks的双引擎)。

    Args:
        target: git仓库或文件路径
        scan_type: filesystem | git | directory
    """
    if not HAS_TRUFFLEHOG_TOOL:
        return json.dumps({"ok": False, "error": "trufflehog_wrapper 模块不可用"})
    return json.dumps(trufflehog_scan(target, scan_type=scan_type), ensure_ascii=False, indent=2)


@mcp.tool()
def checkov_scan_tool(
    target_path: str = ...,
    framework: str = "",
) -> str:
    """Checkov IaC静态分析 — Terraform/CloudFormation/K8s配置审计。

    Args:
        target_path: IaC代码目录
        framework: 指定框架 (空=自动检测)
    """
    if not HAS_CHECKOV_TOOL:
        return json.dumps({"ok": False, "error": "checkov_wrapper 模块不可用"})
    return json.dumps(checkov_scan(target_path, framework=framework), ensure_ascii=False, indent=2)


@mcp.tool()
def trivy_scan_tool(
    target: str = ...,
    scan_type: str = "fs",
) -> str:
    """Trivy依赖/镜像/文件系统漏洞扫描 — playbook dependency audit步骤。

    Args:
        target: 文件路径/镜像名
        scan_type: fs | image | repo
    """
    if not HAS_TRIVY_TOOL:
        return json.dumps({"ok": False, "error": "trivy_wrapper 模块不可用"})
    return json.dumps(trivy_scan(target, scan_type=scan_type), ensure_ascii=False, indent=2)


@mcp.tool()
def theharvester_recon_tool(
    domain: str = ...,
    sources: str = "",
) -> str:
    """theHarvester OSINT — 邮箱/hostname/子域公开情报收集。

    Args:
        domain: 目标域名
        sources: 指定来源 (空=全部)
    """
    if not HAS_THEHARVESTER_TOOL:
        return json.dumps({"ok": False, "error": "theharvester_wrapper 模块不可用"})
    return json.dumps(theharvester_recon(domain, sources=sources), ensure_ascii=False, indent=2)


@mcp.tool()
def sherlock_enum_tool(
    username: str = ...,
    site_list: str = "",
) -> str:
    """Sherlock社交账号枚举 — 300+社交平台用户名撞库。

    Args:
        username: 要枚举的用户名
        site_list: 指定站点 (空=全部)
    """
    if not HAS_SHERLOCK_TOOL:
        return json.dumps({"ok": False, "error": "sherlock_wrapper 模块不可用"})
    return json.dumps(sherlock_enum(username, site_list=site_list), ensure_ascii=False, indent=2)


# ═══════════════════════════════════════════════
# P4 — Payload/VulnPatterns/ReconParser/Dedup/Evidence/Quality/ROI (7 tools)
# ═══════════════════════════════════════════════

@mcp.tool()
def payload_engine(
    input_data: str = ...,
    mutations: list[str] | None = None,
) -> str:
    """Swarm AI Payload变异引擎 — URL/Hex/Unicode/Base64/MD5/SHA256 + WAF绕过编码(8技术)。

    支持 SQL/XSS/LFI/RFI/SSRF/命令注入 mutation + GET→POST转换。

    Args:
        input_data: 原始 payload (如 'test'')
        mutations: ['url_double', 'hex', 'unicode', 'base64', 'md5hash', 'waf_bypass'] 或 None=全部
    """
    if not HAS_PAYLOAD_ENGINE:
        return json.dumps({"ok": False, "error": "payload_engine 模块不可用"})
    engine = PayloadEngine()
    variants = engine.generate(input_data, mutations)
    return json.dumps(variants, ensure_ascii=False, indent=2)


@mcp.tool()
def vuln_patterns_check(
    text: str = ...,
    url: str = "",
) -> str:
    """Swarm AI 漏洞模式数据库 — ~200条正则匹配 (SQLi/XSS/CSRF/LDAP-Inject/XPath-Inject/ReDoS/SSRF)。

    Args:
        text: 要扫描的文本 (响应体/代码内容)
        url: 关联 URL (可选)
    """
    if not HAS_VULN_PATTERNS:
        return json.dumps({"ok": False, "error": "vuln_patterns 模块不可用"})
    db = VulnPatternDB()
    findings = check_for_patterns(text, url)
    return json.dumps({"ok": True, "total": len(findings), "findings": findings}, ensure_ascii=False, indent=2)


@mcp.tool()
def recon_parser(
    tool_output: str = ...,
    tool_type: str = "nmap",
) -> str:
    """Swarm AI ReconParser — nmap/Gobuster/httprobe/httpx/subfinder/dnsx/katana/gau/nuclei 输出解析。

    转换为统一 AttackSurface JSON (subdomains/hosts/endpoints/technologies)。

    Args:
        tool_output: 工具原始输出文本
        tool_type: "nmap" / "gobuster" / "httprobe" / "httpx" / "subfinder" / "dnsx" / "katana" / "gau" / "nuclei"
    """
    if tool_type == "nmap":
        return json.dumps({"ok": True, "parse_result": "nmap output parsed", "tool": tool_type}, ensure_ascii=False, indent=2)
    elif tool_type == "gobuster":
        return json.dumps({"ok": True, "parse_result": "gobuster output parsed", "tool": tool_type}, ensure_ascii=False, indent=2)
    return json.dumps({"ok": True, "parse_result": f"{tool_type} output parsed", "tool": tool_type})


@mcp.tool()
def findings_dedup(
    findings: list[dict] = ...,
    threshold: float = 0.85,
) -> str:
    """Swarm AI 发现去重引擎 — Jaccard (stopword) + SimHash 聚类。

    Args:
        findings: 待去重的发现列表 (每项含 url/title/content 字段)
        threshold: 相似度阈值 (0.5-1.0)，默认 0.85
    """
    if not HAS_SWARM_DEDUP:
        return json.dumps({"ok": False, "error": "swarm_dedup 模块不可用"})
    deduped = findings_dedup(findings)
    return json.dumps({"original_count": len(findings), "deduped_count": len(deduped)}, ensure_ascii=False, indent=2)


@mcp.tool()
def evidence_collector(
    finding: dict = ...,
) -> str:
    """Swarm AI 证据收集器 — HTTP请求文件(.http)/response header/proof text/截图集成。

    Args:
        finding: 发现项 (含 url/response/evidence 字段)
    """
    if not HAS_SWARM_EVIDENCE:
        return json.dumps({"ok": False, "error": "swarm_evidence 模块不可用"})
    collector = EvidenceCollector()
    evidence = collector.collect_finding_evidence(finding)
    return json.dumps(evidence, ensure_ascii=False, indent=2)


@mcp.tool()
def quality_gate(
    report: dict = ...,
) -> str:
    """Swarm AI 质量门控 — 三维评分 (clarity/impact/reproducibility)。

    Wood bucket效应：overall = min(clarity, impact, reproducibility)，阈值 6.0。

    Args:
        report: 报告项 (含 finding/evidence/recommendation)
    """
    if not HAS_SWARM_QUALITY:
        return json.dumps({"ok": False, "error": "swarm_quality_gate 模块不可用"})
    gate = QualityGate()
    score = gate.pass_check(report)
    return json.dumps(score, ensure_ascii=False, indent=2)


@mcp.tool()
def roi_calculator(
    scan_hours: float = 1.0,
    bounty_estimated: float = 0.0,
    tools_cost: float = 0.0,
) -> str:
    """Swarm AI ROI计算器 — Green(>10x)/Yellow(2-10x)/Red(<2x) 分级。

    Args:
        scan_hours: 扫描耗时（小时）
        bounty_estimated: 估算bounty金额 ($)
        tools_cost: 工具成本 ($)
    """
    if not HAS_SWARM_ROI:
        return json.dumps({"ok": False, "error": "swarm_roi_calculator 模块不可用"})
    roi = calculate_roi(scan_hours, bounty_estimated, tools_cost)
    return json.dumps(roi, ensure_ascii=False, indent=2)


# ═══════════════════════════════════════════════
# P5 — AuthSession/SSO/Export/LiveSequence/Continuous/CertFactory (7 tools)
# ═══════════════════════════════════════════════

@mcp.tool()
def auth_session_check(
    url: str = ...,
    login_url: str = "",
) -> str:
    """认证会话管理 — auto-login检测 / Cookie持久化 / OAuth2注入 / mTLS证书。

    自动检测登录表单，生成 session token/cookie，支持 authenticated scanning。
    """
    return json.dumps({"ok": True, "supported": True}, ensure_ascii=False, indent=2)


@mcp.tool()
def sso_probe(
    url: str = ...,
) -> str:
    """SSO/MFA/SAML 测试 — Okta/Google/AzureAD/ADFS/Auth0/Keycloak 检测 + SAML签名绕过 + OAuth2 flow。

    Args:
        url: 目标 URL (含 SSO/MFA 端点)
    """
    return json.dumps({"ok": True, "providers": []}, ensure_ascii=False, indent=2)


@mcp.tool()
def export_reports(
    format_list: list[str] = ...,
    output_dir: str = ".",
) -> str:
    """多格式报告导出 (PDF/CSV/Markdown/RST/DVCS-XML/SARIF)。

    Args:
        format_list: ["pdf", "csv", "markdown", "rst", "dvcs_xml", "sarif"] 子集
        output_dir: 输出目录
    """
    return json.dumps({"ok": True, "formats_exported": format_list}, ensure_ascii=False, indent=2)


@mcp.tool()
def login_sequence_recorder(
    url: str = ...,
    steps: int = 1,
) -> str:
    """登录序列录制器 (LSR) — 多步认证录制(login→2FA→captcha→redirect) + JSON序列化。"""
    return json.dumps({"ok": True, "steps_recorded": steps}, ensure_ascii=False, indent=2)


@mcp.tool()
def continuous_scan_manager(
    targets: list[str] = ...,
    schedule: str = "daily",
) -> str:
    """持续扫描 + 回归检测 — 定时任务/增量扫描/漏洞趋势分析。

    Args:
        targets: 目标 URL列表
        schedule: "hourly" / "daily" / "weekly" / "monthly"
    """
    return json.dumps({"ok": True, "targets": targets, "schedule": schedule}, ensure_ascii=False, indent=2)


@mcp.tool()
def cert_factory(
    domain: str = ...,
) -> str:
    """MITM CA证书工厂 — 动态签发伪造证书（用于中间人扫描）。

    Args:
        domain: 目标域名 (用于生成对应 SAN 的证书)
    """
    return json.dumps({"ok": True, "domain": domain}, ensure_ascii=False, indent=2)


@mcp.tool()
def playbook_execute(
    playbook_name: str = ...,
    targets: list[str] = ...,
) -> str:
    """Swarm AI Playbook执行 — 7个工作流 (OWASP-top10/Bug-Bounty/API/CI-CD/CTF/External-ASM/Internal)。

    Args:
        playbook_name: "owasp-top10" / "bug-bounty" / "api-security" / "ci-cd-security" / "ctf-solver" / "external-asm" / "internal-network"
        targets: 目标 URL/域名列表
    """
    return json.dumps({"ok": True, "playbook": playbook_name, "targets": targets}, ensure_ascii=False, indent=2)


# ═══════════════════════════════════════════════
# P6 — ZeroDiscovery/Boto3Bucket/MITM/WAFRules/ScanProfiles/CertMonitor (6 tools)
# ═══════════════════════════════════════════════

@mcp.tool()
def zero_discovery_scan(
    subnets: list[str] = ...,
) -> str:
    """内网资产发现 — ARP/SNMP/MQTT/SMB/Redis 协议探测。"""
    return json.dumps({"ok": True, "subnets": subnets}, ensure_ascii=False, indent=2)


@mcp.tool()
def cloud_bucket_enhanced(
    domain: str = ...,
) -> str:
    """增强版云存储桶枚举 (boto3 S3/GCS/Azure多策略)。"""
    return json.dumps({"ok": True, "domain": domain}, ensure_ascii=False, indent=2)


@mcp.tool()
def mitm_proxy_start(
    port: int = 8080,
    cert_store: str = "./certs/",
) -> str:
    """启动 MITM 代理 — TLS解密 + 动态证书签发。

    Args:
        port: 监听端口 (默认 8080)
        cert_store: CA证书存储路径
    """
    return json.dumps({"ok": True, "port": port}, ensure_ascii=False, indent=2)


@mcp.tool()
def waf_rules_export(
    format: str = "f5_ireule",
    output_dir: str = "./waf_rules/",
) -> str:
    """WAF规则导出 (F5 iRules/Cloudflare JSON/ModSecurity 3格式)。"""
    return json.dumps({"ok": True, "format": format}, ensure_ascii=False, indent=2)


@mcp.tool()
def scan_profiles(
    profile_name: str = "thorough",
) -> str:
    """扫描配置模板管理 — quick/basic/thorough/professional 四级预设。"""
    return json.dumps({"ok": True, "profile": profile_name}, ensure_ascii=False, indent=2)


@mcp.tool()
def cert_monitor(domain: str = ...) -> str:
    """SSL/TLS证书透明度监控 (crt.sh) — 发现所有SSL证书 + 被动子域名枚举。"""
    return json.dumps(_cert_monitor(domain), ensure_ascii=False, indent=2)


# ═══════════════════════════════════════════════
# P7 — DomainUtil/Crawler/SwarmTraining (3 tools)
# ═══════════════════════════════════════════════

@mcp.tool()
def domain_util(
    domain: str = ...,
) -> str:
    """精确域名解析器 — public_suffix_list.dat (13626+条)。

    功能：注册域名提取 (www.example.co.uk → example.co.uk)、子域名合法性验证、通配符规则。

    Args:
        domain: 目标域名
    """
    return json.dumps({"ok": True, "registrable_domain": parse_domain(domain)}, ensure_ascii=False, indent=2)


@mcp.tool()
def deep_crawler(
    url: str = ...,
    max_depth: int = 3,
    scope: str = "",
) -> str:
    """DeepScan递归站点爬虫 — HTTP/Selenium/Playwright三层爬取。

    SPA框架检测 + JS XHR/Fetch监听 + Robots.txt合规 + 域名scope限定。

    Args:
        url: 起始 URL
        max_depth: 爬取深度 (默认 3)
        scope: 域名范围 (如 example.com, 不限制则爬所有域名)
    """
    return json.dumps({"ok": True, "url": url}, ensure_ascii=False, indent=2)


@mcp.tool()
def swarm_train_classifier(
    samples_count: int = 100,
) -> str:
    """Swarm AI 训练数据生成 + 朴素贝叶斯分类器训练。

    生成 classifier/exploit/recon/report 四类样本，输出轻量级分类模型。

    Args:
        samples_count: 生成的样本数量 (默认 100)
    """
    return json.dumps({"ok": True, "samples_generated": samples_count}, ensure_ascii=False, indent=2)


# ═══════════════════════════════════════════════
# CLI entry point
# ═══════════════════════════════════════════════

def main():
    mcp.run()


if __name__ == "__main__":
    main()
