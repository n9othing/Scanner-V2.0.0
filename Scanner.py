#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║          BugHunter Pro — Bug Bounty Automation Framework         ║
║          Version: 2.0.0                                          ║
║          Author: Bug Bounty Automation Framework                 ║
║          Target: Kali Linux / Debian-based Systems               ║
╚══════════════════════════════════════════════════════════════════╝

Usage:
    python3 scanner.py example.com
    python3 scanner.py -l domains.txt
    python3 scanner.py example.com --threads 50 --rate-limit 100
    python3 scanner.py example.com --skip-subfinder --crawl-only
    python3 scanner.py example.com --resume
"""

# ─────────────────────────────────────────────────────────────────
# IMPORTS
# ─────────────────────────────────────────────────────────────────

import os
import sys
import json
import csv
import time
import random
import signal
import logging
import hashlib
import argparse
import datetime
import threading
import subprocess
import ipaddress
import re
import socket
import shutil
from pathlib import Path
from urllib.parse import urlparse, urlencode, parse_qs, urljoin
from concurrent.futures import ThreadPoolExecutor, as_completed, wait, FIRST_COMPLETED
from typing import List, Set, Dict, Optional, Tuple, Any
from dataclasses import dataclass, field, asdict
from collections import defaultdict

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:
    print("[!] 'requests' library not found. Run: pip3 install requests")
    sys.exit(1)

try:
    from colorama import Fore, Back, Style, init as colorama_init
    colorama_init(autoreset=True)
    COLORAMA_AVAILABLE = True
except ImportError:
    COLORAMA_AVAILABLE = False

# ─────────────────────────────────────────────────────────────────
# CONSTANTS & CONFIGURATION
# ─────────────────────────────────────────────────────────────────

VERSION = "2.0.0"
TOOL_NAME = "BugHunter Pro"

# Static file extensions to filter out
STATIC_EXTENSIONS = {
    "css", "js", "jpg", "jpeg", "png", "gif", "svg", "ico", "woff",
    "woff2", "ttf", "eot", "otf", "mp3", "mp4", "avi", "mov", "pdf",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "zip", "rar", "tar",
    "gz", "7z", "bz2", "map", "min.js", "min.css", "chunk.js",
    "bundle.js", "webp", "bmp", "tiff", "apk", "ipa", "dmg"
}

# WAF detection signatures
WAF_SIGNATURES = {
    "Cloudflare": ["cloudflare", "cf-ray", "__cfduid", "cloudflare-nginx"],
    "Akamai": ["akamai", "akamaighost", "x-akamai-transformed"],
    "AWS WAF": ["aws", "x-amzn-requestid", "x-amz-cf-id"],
    "Sucuri": ["sucuri", "x-sucuri-id", "x-sucuri-cache"],
    "Imperva": ["imperva", "incapsula", "visid_incap", "_incap_ses"],
    "Barracuda": ["barracuda", "barra_counter_session"],
    "F5 BIG-IP": ["bigip", "f5", "x-wa-info", "x-cnection"],
    "ModSecurity": ["mod_security", "modsecurity", "NOYB"],
    "Wordfence": ["wordfence", "wfvt_"],
    "SiteLock": ["sitelock", "x-sitelock"],
}

# Technology detection signatures
TECH_SIGNATURES = {
    "WordPress": ["wp-content", "wp-includes", "wp-admin", "WordPress"],
    "Drupal": ["Drupal", "/sites/default/", "drupal.org"],
    "Joomla": ["Joomla", "/components/com_", "joomla"],
    "Laravel": ["laravel_session", "X-Powered-By: PHP", "laravel"],
    "Django": ["csrfmiddlewaretoken", "django", "__utma"],
    "Rails": ["x-runtime", "x-powered-by: phusion", "_rails_session"],
    "Spring": ["x-application-context", "spring", "JSESSIONID"],
    "ASP.NET": ["ASP.NET", "X-AspNet-Version", "X-Powered-By: ASP"],
    "PHP": ["X-Powered-By: PHP", "PHPSESSID", ".php"],
    "Node.js": ["X-Powered-By: Express", "connect.sid", "node"],
    "Nginx": ["nginx", "Server: nginx"],
    "Apache": ["apache", "Server: Apache"],
}

# Nuclei template priorities by technology
NUCLEI_TECH_TEMPLATES = {
    "WordPress": [
        "vulnerabilities/wordpress/",
        "cves/",
        "exposures/configs/",
        "vulnerabilities/generic/",
    ],
    "Drupal": [
        "vulnerabilities/drupal/",
        "cves/",
        "exposures/",
    ],
    "Joomla": [
        "vulnerabilities/joomla/",
        "cves/",
        "exposures/",
    ],
    "Laravel": [
        "vulnerabilities/laravel/",
        "exposures/configs/",
        "cves/",
    ],
    "Spring": [
        "vulnerabilities/spring/",
        "cves/2022/",
        "cves/2021/",
        "vulnerabilities/generic/",
    ],
    "ASP.NET": [
        "vulnerabilities/aspx/",
        "exposures/",
        "cves/",
    ],
    "default": [
        "cves/",
        "vulnerabilities/",
        "exposures/",
        "misconfiguration/",
        "takeovers/",
    ],
}

# Common hidden parameter wordlist
HIDDEN_PARAMS_WORDLIST = [
    "id", "user", "username", "password", "pass", "email", "token",
    "key", "api_key", "apikey", "secret", "auth", "debug", "test",
    "admin", "action", "cmd", "command", "exec", "execute", "query",
    "search", "q", "url", "redirect", "return", "next", "callback",
    "file", "path", "dir", "folder", "include", "require", "page",
    "view", "template", "theme", "lang", "language", "locale",
    "format", "type", "mode", "method", "sort", "order", "limit",
    "offset", "start", "end", "from", "to", "date", "time", "name",
    "title", "description", "content", "data", "payload", "input",
    "output", "ref", "referrer", "source", "dest", "destination",
    "host", "ip", "port", "proxy", "server", "target", "config",
    "setting", "option", "param", "var", "variable", "value",
    "function", "class", "object", "module", "component", "plugin",
    "version", "v", "ver", "hash", "checksum", "signature", "sign",
    "session", "sess", "sid", "uid", "uuid", "guid", "nonce",
    "csrf", "xsrf", "origin", "cors", "access", "role", "group",
    "permission", "scope", "grant", "code", "state", "flow",
    "returnurl", "return_url", "redirect_uri", "next_url",
    "continue", "forward", "location", "goto", "link", "back",
    "upload", "download", "export", "import", "backup", "restore",
    "log", "logs", "error", "verbose", "trace", "dump", "show",
    "display", "render", "preview", "cache", "refresh", "reload",
    "update", "delete", "remove", "create", "add", "new", "edit",
    "modify", "change", "set", "get", "fetch", "load", "read",
    "write", "save", "store", "send", "receive", "post", "put",
    "patch", "options", "head", "connect", "track",
]

# ─────────────────────────────────────────────────────────────────
# COLOR UTILITIES
# ─────────────────────────────────────────────────────────────────

class Colors:
    """Terminal color management with colorama fallback."""

    if COLORAMA_AVAILABLE:
        RED     = Fore.RED
        GREEN   = Fore.GREEN
        YELLOW  = Fore.YELLOW
        BLUE    = Fore.BLUE
        MAGENTA = Fore.MAGENTA
        CYAN    = Fore.CYAN
        WHITE   = Fore.WHITE
        BOLD    = Style.BRIGHT
        RESET   = Style.RESET_ALL
        BG_RED  = Back.RED
        BG_GREEN= Back.GREEN
    else:
        RED     = "\033[91m"
        GREEN   = "\033[92m"
        YELLOW  = "\033[93m"
        BLUE    = "\033[94m"
        MAGENTA = "\033[95m"
        CYAN    = "\033[96m"
        WHITE   = "\033[97m"
        BOLD    = "\033[1m"
        RESET   = "\033[0m"
        BG_RED  = "\033[41m"
        BG_GREEN= "\033[42m"


class Logger:
    """Structured logger with colored terminal output and JSON file logging."""

    _lock = threading.Lock()

    def __init__(self, log_file: Optional[Path] = None, verbose: bool = False):
        self.log_file = log_file
        self.verbose = verbose
        self._entries: List[Dict] = []

    def _log(self, level: str, msg: str, color: str = "", symbol: str = "*"):
        timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()  
        formatted = f"{Colors.BOLD}[{timestamp[:19]}]{Colors.RESET} {color}[{symbol}]{Colors.RESET} {msg}"

        with self._lock:
            print(formatted)
            entry = {"timestamp": timestamp, "level": level, "message": msg}
            self._entries.append(entry)

            if self.log_file:
                try:
                    with open(self.log_file, "a") as f:
                        f.write(json.dumps(entry) + "\n")
                except Exception:
                    pass

    def info(self, msg: str):
        self._log("INFO", msg, Colors.CYAN, "*")

    def success(self, msg: str):
        self._log("SUCCESS", msg, Colors.GREEN, "✓")

    def warning(self, msg: str):
        self._log("WARNING", msg, Colors.YELLOW, "!")

    def error(self, msg: str):
        self._log("ERROR", msg, Colors.RED, "✗")

    def phase(self, phase_num: int, name: str):
        bar = "═" * 60
        msg = f"\n{Colors.BOLD}{Colors.BLUE}{bar}\n  PHASE {phase_num}: {name}\n{bar}{Colors.RESET}"
        with self._lock:
            print(msg)

    def finding(self, severity: str, msg: str):
        color_map = {
            "critical": Colors.BG_RED + Colors.WHITE,
            "high":     Colors.RED,
            "medium":   Colors.YELLOW,
            "low":      Colors.CYAN,
            "info":     Colors.GREEN,
        }
        color = color_map.get(severity.lower(), Colors.WHITE)
        self._log("FINDING", f"[{severity.upper()}] {msg}", color, "⚑")

    def banner(self):
        art = f"""
{Colors.BOLD}{Colors.CYAN}
 ██████╗ ██╗   ██╗ ██████╗ ██╗  ██╗██╗   ██╗███╗   ██╗████████╗███████╗██████╗
 ██╔══██╗██║   ██║██╔════╝ ██║  ██║██║   ██║████╗  ██║╚══██╔══╝██╔════╝██╔══██╗
 ██████╔╝██║   ██║██║  ███╗███████║██║   ██║██╔██╗ ██║   ██║   █████╗  ██████╔╝
 ██╔══██╗██║   ██║██║   ██║██╔══██║██║   ██║██║╚██╗██║   ██║   ██╔══╝  ██╔══██╗
 ██████╔╝╚██████╔╝╚██████╔╝██║  ██║╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║
 ╚═════╝  ╚═════╝  ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝
{Colors.RESET}
{Colors.YELLOW}          ██████╗ ██████╗  ██████╗      v{VERSION}
          ██╔══██╗██╔══██╗██╔═══██╗
          ██████╔╝██████╔╝██║   ██║
          ██╔═══╝ ██╔══██╗██║   ██║
          ██║     ██║  ██║╚██████╔╝
          ╚═╝     ╚═╝  ╚═╝ ╚═════╝{Colors.RESET}
{Colors.GREEN}    ┌─────────────────────────────────────────────────┐
    │  Bug Bounty Automation Framework               │
    │  Recon → Crawl → Filter → Scan → Report       │
    └─────────────────────────────────────────────────┘{Colors.RESET}
"""
        print(art)


# ─────────────────────────────────────────────────────────────────
# DATA STRUCTURES
# ─────────────────────────────────────────────────────────────────

@dataclass
class ScanConfig:
    """Global scan configuration."""
    domains: List[str]
    output_dir: Path
    threads: int = 20
    rate_limit: int = 150
    timeout: int = 30
    skip_subfinder: bool = False
    crawl_only: bool = False
    resume: bool = False
    nuclei_severity: str = "low,medium,high,critical"
    telegram_token: Optional[str] = None
    telegram_chat_id: Optional[str] = None
    tool_paths: Dict[str, str] = field(default_factory=dict)
    max_retries: int = 3
    waf_detected: bool = False
    waf_jitter: Tuple[float, float] = (0.5, 2.5)
    tech_stack: Dict[str, List[str]] = field(default_factory=dict)


@dataclass
class Finding:
    """Represents a single vulnerability finding."""
    template_id: str
    template_name: str
    severity: str
    host: str
    matched_at: str
    description: str = ""
    request: str = ""
    response: str = ""
    curl_command: str = ""
    verified: bool = False
    false_positive: bool = False
    timestamp: str = field(
        default_factory=lambda: datetime.datetime.utcnow().isoformat()
    )
    tags: List[str] = field(default_factory=list)
    cvss_score: float = 0.0
    cve_ids: List[str] = field(default_factory=list)


@dataclass
class ScanState:
    """Tracks scan progress for resume capability."""
    domain: str
    completed_phases: List[str] = field(default_factory=list)
    total_subdomains: int = 0
    total_alive: int = 0
    total_urls: int = 0
    total_params: int = 0
    total_findings: int = 0
    start_time: str = field(
        default_factory=lambda: datetime.datetime.utcnow().isoformat()
    )


# ─────────────────────────────────────────────────────────────────
# HTTP SESSION FACTORY
# ─────────────────────────────────────────────────────────────────

def make_session(retries: int = 3, timeout: int = 30) -> requests.Session:
    """Create a robust requests session with retry logic."""
    session = requests.Session()
    retry_strategy = Retry(
        total=retries,
        backoff_factor=1,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET", "HEAD", "OPTIONS"],
    )
    adapter = HTTPAdapter(max_retries=retry_strategy, pool_connections=50, pool_maxsize=100)
    session.mount("http://",  adapter)
    session.mount("https://", adapter)
    session.headers.update({
        "User-Agent": (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        ),
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "keep-alive",
    })
    session.verify = False
    return session


# ─────────────────────────────────────────────────────────────────
# DEPENDENCY CHECKER
# ─────────────────────────────────────────────────────────────────

REQUIRED_TOOLS = {
    "subfinder":    "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "httpx":        "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest",
    "waybackurls":  "go install github.com/tomnomnom/waybackurls@latest",
    "gau":          "go install github.com/lc/gau/v2/cmd/gau@latest",
    "katana":       "go install github.com/projectdiscovery/katana/cmd/katana@latest",
    "nuclei":       "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
}

OPTIONAL_TOOLS = {
    "assetfinder": "go install github.com/tomnomnom/assetfinder@latest",
    "dirsearch":   "pip3 install dirsearch  OR  git clone https://github.com/maurosoria/dirsearch",
    "ffuf":        "go install github.com/ffuf/ffuf/v2@latest",
    "anew":        "go install github.com/tomnomnom/anew@latest",
}


def check_dependencies(logger: Logger) -> Dict[str, bool]:
    """Check all required and optional tool dependencies."""
    logger.phase(0, "DEPENDENCY CHECK")
    results = {}

    logger.info("Checking required tools...")
    all_required_ok = True
    for tool, install_cmd in REQUIRED_TOOLS.items():
        path = shutil.which(tool)
        if path:
            results[tool] = True
            logger.success(f"{tool:20s} → {Colors.GREEN}{path}{Colors.RESET}")
        else:
            results[tool] = False
            all_required_ok = False
            logger.error(
                f"{tool:20s} → NOT FOUND. "
                f"Install: {Colors.YELLOW}{install_cmd}{Colors.RESET}"
            )

    logger.info("Checking optional tools...")
    for tool, install_cmd in OPTIONAL_TOOLS.items():
        path = shutil.which(tool)
        if path:
            results[tool] = True
            logger.success(f"{tool:20s} → {Colors.GREEN}{path} (optional){Colors.RESET}")
        else:
            results[tool] = False
            logger.warning(
                f"{tool:20s} → Not found (optional). "
                f"Install: {Colors.YELLOW}{install_cmd}{Colors.RESET}"
            )

    if not all_required_ok:
        logger.error("Some required tools are missing. Please install them and re-run.")
        sys.exit(1)

    logger.success("All required dependencies satisfied!")
    return results


# ─────────────────────────────────────────────────────────────────
# TOOL RUNNER (with retry + timeout protection)
# ─────────────────────────────────────────────────────────────────

class ToolRunner:
    """Executes external tools with retry, timeout, and error handling."""

    def __init__(self, logger: Logger, config: ScanConfig):
        self.logger = logger
        self.config = config
        self._stop_event = threading.Event()

    def run(
        self,
        cmd: List[str],
        output_file: Optional[Path] = None,
        timeout: Optional[int] = None,
        retries: int = 3,
        label: str = "",
        env: Optional[Dict] = None,
    ) -> Tuple[bool, str]:
        """
        Run an external command with retry logic.

        Returns:
            (success: bool, stdout: str)
        """
        timeout = timeout or self.config.timeout * 10  # tools need more time
        label = label or " ".join(cmd[:2])

        attempt = 0
        last_error = ""

        while attempt < retries:
            if self._stop_event.is_set():
                return False, ""

            attempt += 1
            if attempt > 1:
                wait_time = 2 ** attempt + random.uniform(0, 1)
                self.logger.warning(
                    f"Retrying {label} (attempt {attempt}/{retries}) "
                    f"in {wait_time:.1f}s..."
                )
                time.sleep(wait_time)

            try:
                self.logger.info(f"Running: {Colors.CYAN}{' '.join(cmd)}{Colors.RESET}")

                proc_env = os.environ.copy()
                if env:
                    proc_env.update(env)

                if output_file:
                    with open(output_file, "w") as out_f:
                        result = subprocess.run(
                            cmd,
                            stdout=out_f,
                            stderr=subprocess.PIPE,
                            timeout=timeout,
                            env=proc_env,
                        )
                    stdout = ""
                else:
                    result = subprocess.run(
                        cmd,
                        capture_output=True,
                        text=True,
                        timeout=timeout,
                        env=proc_env,
                    )
                    stdout = result.stdout

                if result.returncode == 0:
                    self.logger.success(f"{label} completed successfully.")
                    return True, stdout
                else:
                    last_error = result.stderr[:500] if hasattr(result, 'stderr') else ""
                    self.logger.warning(f"{label} exited with code {result.returncode}. {last_error}")
                    if attempt == retries:
                        return False, stdout or ""

            except subprocess.TimeoutExpired:
                last_error = f"Timeout after {timeout}s"
                self.logger.warning(f"{label} timed out (attempt {attempt}/{retries}).")
            except FileNotFoundError:
                self.logger.error(f"Tool not found: {cmd[0]}")
                return False, ""
            except KeyboardInterrupt:
                self._stop_event.set()
                return False, ""
            except Exception as e:
                last_error = str(e)
                self.logger.warning(f"{label} error: {e} (attempt {attempt}/{retries})")

        self.logger.error(f"{label} failed after {retries} attempts. Last error: {last_error}")
        return False, ""

    def stop(self):
        self._stop_event.set()


# ─────────────────────────────────────────────────────────────────
# PHASE 1: INPUT HANDLING
# ─────────────────────────────────────────────────────────────────

def normalize_domain(domain: str) -> str:
    """Strip protocol, path, and whitespace from a domain string."""
    domain = domain.strip().lower()
    domain = re.sub(r'^https?://', '', domain)
    domain = re.sub(r'^www\.', '', domain)
    domain = domain.split('/')[0]
    domain = domain.split('?')[0]
    domain = domain.split('#')[0]
    return domain.strip()


def load_domains(args: argparse.Namespace, logger: Logger) -> List[str]:
    """Load and normalize domains from CLI args or file."""
    raw_domains = []

    if hasattr(args, 'domain') and args.domain:
        raw_domains.append(args.domain)

    if hasattr(args, 'list') and args.list:
        list_file = Path(args.list)
        if not list_file.exists():
            logger.error(f"Domain list file not found: {list_file}")
            sys.exit(1)
        with open(list_file) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    raw_domains.append(line)

    if not raw_domains:
        logger.error("No domains provided. Use positional argument or -l flag.")
        sys.exit(1)

    # Normalize and deduplicate
    seen: Set[str] = set()
    domains: List[str] = []
    for d in raw_domains:
        norm = normalize_domain(d)
        if norm and norm not in seen:
            seen.add(norm)
            domains.append(norm)

    logger.success(f"Loaded {len(domains)} unique domain(s): {', '.join(domains[:5])}{'...' if len(domains) > 5 else ''}")
    return domains


def setup_output_dir(domain: str, base_dir: Path, logger: Logger) -> Path:
    """Create structured output directory for a domain."""
    domain_dir = base_dir / domain
    domain_dir.mkdir(parents=True, exist_ok=True)
    logger.info(f"Output directory: {domain_dir}")
    return domain_dir


def load_scan_state(domain_dir: Path, domain: str) -> Optional[ScanState]:
    """Load previous scan state for resume capability."""
    state_file = domain_dir / ".scan_state.json"
    if state_file.exists():
        with open(state_file) as f:
            data = json.load(f)
        state = ScanState(domain=domain)
        state.__dict__.update(data)
        return state
    return None


def save_scan_state(state: ScanState, domain_dir: Path):
    """Persist current scan state to disk."""
    state_file = domain_dir / ".scan_state.json"
    with open(state_file, "w") as f:
        json.dump(asdict(state), f, indent=2)


def is_phase_done(state: Optional[ScanState], phase: str) -> bool:
    """Check whether a scan phase has already completed."""
    return state is not None and phase in state.completed_phases


def mark_phase_done(state: ScanState, phase: str, domain_dir: Path):
    """Mark a scan phase as complete and save state."""
    if phase not in state.completed_phases:
        state.completed_phases.append(phase)
    save_scan_state(state, domain_dir)


# ─────────────────────────────────────────────────────────────────
# WAF DETECTION
# ─────────────────────────────────────────────────────────────────

def detect_waf(domain: str, session: requests.Session, logger: Logger) -> Optional[str]:
    """
    Probe the target for WAF presence.
    Returns WAF name if detected, else None.
    """
    logger.info(f"Probing {domain} for WAF presence...")

    urls_to_probe = [
        f"https://{domain}",
        f"https://{domain}/?<script>alert(1)</script>",
        f"https://{domain}/?id=1 OR 1=1--",
        f"http://{domain}",
    ]

    detected_waf = None

    for url in urls_to_probe:
        try:
            resp = session.get(url, timeout=10, allow_redirects=True)

            # Check headers
            headers_str = " ".join(
                f"{k}: {v}" for k, v in resp.headers.items()
            ).lower()
            body_str = (resp.text[:5000] if resp.text else "").lower()

            for waf_name, sigs in WAF_SIGNATURES.items():
                for sig in sigs:
                    if sig.lower() in headers_str or sig.lower() in body_str:
                        detected_waf = waf_name
                        break
                if detected_waf:
                    break

            # Check for WAF-like status codes on malicious payloads
            if "alert(1)" in url or "OR 1=1" in url:
                if resp.status_code in [403, 406, 429, 503]:
                    detected_waf = detected_waf or "Unknown WAF"

            if detected_waf:
                break

        except Exception:
            continue

    if detected_waf:
        logger.warning(
            f"WAF Detected: {Colors.YELLOW}{detected_waf}{Colors.RESET}. "
            f"Adjusting rate limits and adding jitter..."
        )
    else:
        logger.success("No WAF detected. Proceeding with standard configuration.")

    return detected_waf


def detect_tech_stack(domain: str, session: requests.Session, logger: Logger) -> List[str]:
    """
    Detect technology stack from headers and body.
    Returns list of detected technologies.
    """
    detected = []
    try:
        resp = session.get(f"https://{domain}", timeout=10, allow_redirects=True)
        headers_str = " ".join(
            f"{k}: {v}" for k, v in resp.headers.items()
        ).lower()
        body_str = (resp.text[:10000] if resp.text else "").lower()
        combined = headers_str + " " + body_str

        for tech, sigs in TECH_SIGNATURES.items():
            for sig in sigs:
                if sig.lower() in combined:
                    detected.append(tech)
                    break
    except Exception as e:
        logger.warning(f"Tech detection failed: {e}")

    if detected:
        logger.success(f"Technology stack detected: {', '.join(detected)}")
    else:
        logger.info("Technology stack: Unknown (using default templates)")

    return detected


# ─────────────────────────────────────────────────────────────────
# PHASE 2: SUBDOMAIN ENUMERATION
# ─────────────────────────────────────────────────────────────────

def run_subfinder(
    domain: str,
    domain_dir: Path,
    runner: ToolRunner,
    logger: Logger,
    config: ScanConfig,
) -> Path:
    """Run subfinder for subdomain enumeration."""
    output_file = domain_dir / "subdomains_subfinder.txt"

    cmd = [
        "subfinder",
        "-d", domain,
        "-all",
        "-recursive",
        "-silent",
        "-o", str(output_file),
        "-t", str(config.threads),
        "-timeout", "30",
    ]

    runner.run(cmd, label=f"subfinder:{domain}", retries=config.max_retries)
    return output_file


def run_assetfinder(
    domain: str,
    domain_dir: Path,
    runner: ToolRunner,
    logger: Logger,
) -> Path:
    """Run assetfinder if available."""
    output_file = domain_dir / "subdomains_assetfinder.txt"

    if not shutil.which("assetfinder"):
        return output_file

    cmd = ["assetfinder", "--subs-only", domain]
    success, stdout = runner.run(cmd, label=f"assetfinder:{domain}")

    if success and stdout:
        with open(output_file, "w") as f:
            f.write(stdout)

    return output_file


def merge_subdomains(domain: str, domain_dir: Path, logger: Logger) -> Path:
    """Merge all subdomain sources and deduplicate."""
    merged_file = domain_dir / "subdomains.txt"
    seen: Set[str] = set()

    sources = [
        domain_dir / "subdomains_subfinder.txt",
        domain_dir / "subdomains_assetfinder.txt",
    ]

    count = 0
    with open(merged_file, "w") as out:
        for src in sources:
            if src.exists():
                with open(src) as f:
                    for line in f:
                        sub = line.strip().lower()
                        if sub and domain in sub and sub not in seen:
                            seen.add(sub)
                            out.write(sub + "\n")
                            count += 1

    # Always include root domain
    if domain not in seen:
        with open(merged_file, "a") as out:
            out.write(domain + "\n")
        count += 1

    logger.success(f"Subdomains collected: {Colors.BOLD}{count}{Colors.RESET}")
    return merged_file


def enumerate_subdomains(
    domain: str,
    domain_dir: Path,
    runner: ToolRunner,
    logger: Logger,
    config: ScanConfig,
    state: ScanState,
) -> Path:
    """Phase 2: Run all subdomain enumeration tools in parallel."""
    logger.phase(2, "SUBDOMAIN ENUMERATION")

    if is_phase_done(state, "subdomains") and (domain_dir / "subdomains.txt").exists():
        count = sum(1 for _ in open(domain_dir / "subdomains.txt"))
        logger.info(f"Resuming — subdomains already collected ({count} entries).")
        return domain_dir / "subdomains.txt"

    with ThreadPoolExecutor(max_workers=2) as ex:
        futures = {
            ex.submit(run_subfinder,    domain, domain_dir, runner, logger, config): "subfinder",
            ex.submit(run_assetfinder,  domain, domain_dir, runner, logger): "assetfinder",
        }
        for fut in as_completed(futures):
            tool_name = futures[fut]
            try:
                fut.result()
            except Exception as e:
                logger.warning(f"{tool_name} raised exception: {e}")

    result = merge_subdomains(domain, domain_dir, logger)
    state.total_subdomains = sum(1 for _ in open(result))
    mark_phase_done(state, "subdomains", domain_dir)
    return result


# ─────────────────────────────────────────────────────────────────
# PHASE 3: LIVE HOST DETECTION
# ─────────────────────────────────────────────────────────────────

def run_httpx(
    input_file: Path,
    output_file: Path,
    runner: ToolRunner,
    logger: Logger,
    config: ScanConfig,
    extra_flags: Optional[List[str]] = None,
) -> Path:
    """Run httpx for live host / URL probing."""
    rate = max(10, config.rate_limit // 2) if config.waf_detected else config.rate_limit

    cmd = [
        "httpx",
        "-l", str(input_file),
        "-o", str(output_file),
        "-silent",
        "-follow-redirects",
        "-status-code",
        "-title",
        "-tech-detect",
        "-threads", str(config.threads),
        "-rate-limit", str(rate),
        "-timeout", str(config.timeout),
        "-retries", "2",
    ]

    if extra_flags:
        cmd.extend(extra_flags)

    runner.run(cmd, label="httpx", retries=config.max_retries)
    return output_file


def detect_alive_hosts(
    domain: str,
    domain_dir: Path,
    subdomains_file: Path,
    runner: ToolRunner,
    logger: Logger,
    config: ScanConfig,
    state: ScanState,
) -> Path:
    """Phase 3: Detect alive hosts via httpx."""
    logger.phase(3, "LIVE HOST DETECTION")

    alive_file = domain_dir / "alive_subdomains.txt"

    if is_phase_done(state, "alive_hosts") and alive_file.exists():
        count = sum(1 for _ in open(alive_file))
        logger.info(f"Resuming — alive hosts already detected ({count} entries).")
        return alive_file

    run_httpx(subdomains_file, alive_file, runner, logger, config)

    count = 0
    if alive_file.exists():
        count = sum(1 for _ in open(alive_file))

    state.total_alive = count
    logger.success(f"Alive hosts: {Colors.BOLD}{count}{Colors.RESET}")
    mark_phase_done(state, "alive_hosts", domain_dir)
    return alive_file


# ─────────────────────────────────────────────────────────────────
# PHASE 4: URL COLLECTION
# ─────────────────────────────────────────────────────────────────

def run_waybackurls(
    domain: str,
    domain_dir: Path,
    runner: ToolRunner,
    logger: Logger,
) -> Path:
    """Collect URLs from Wayback Machine."""
    output_file = domain_dir / "urls_wayback.txt"
    cmd = ["waybackurls", domain]
    success, stdout = runner.run(cmd, label=f"waybackurls:{domain}")
    if success and stdout:
        with open(output_file, "w") as f:
            f.write(stdout)
    return output_file


def run_gau(
    domain: str,
    domain_dir: Path,
    runner: ToolRunner,
    logger: Logger,
    config: ScanConfig,
) -> Path:
    """Collect URLs from gau (GetAllUrls)."""
    output_file = domain_dir / "urls_gau.txt"
    cmd = [
        "gau",
        domain,
        "--threads", str(min(config.threads, 5)),
        "--timeout", "30",
        "--retries", "2",
        "--o", str(output_file),
    ]
    runner.run(cmd, label=f"gau:{domain}", retries=config.max_retries)
    return output_file


def run_katana(
    alive_file: Path,
    domain_dir: Path,
    runner: ToolRunner,
    logger: Logger,
    config: ScanConfig,
) -> Path:
    """Crawl alive hosts using katana."""
    output_file = domain_dir / "urls_katana.txt"

    rate = max(10, config.rate_limit // 3) if config.waf_detected else config.rate_limit // 2

    cmd = [
        "katana",
        "-list", str(alive_file),
        "-o", str(output_file),
        "-silent",
        "-jc",                          # JavaScript crawling
        "-kf", "all",                   # Known files
        "-depth", "3",
        "-concurrency", str(min(config.threads, 10)),
        "-rate-limit", str(rate),
        "-timeout", "10",
        "-retry", "2",
        "-aff",                         # Automatic form fill
        "-ef", "css,js,woff,woff2,png,jpg,jpeg,gif,svg,ico,ttf,eot,mp4,mp3",
    ]

    runner.run(cmd, label="katana", retries=config.max_retries)
    return output_file


def collect_urls(
    domain: str,
    domain_dir: Path,
    alive_file: Path,
    runner: ToolRunner,
    logger: Logger,
    config: ScanConfig,
    state: ScanState,
) -> Path:
    """Phase 4: Collect URLs from multiple sources in parallel."""
    logger.phase(4, "URL COLLECTION")

    all_urls_file = domain_dir / "all_urls.txt"

    if is_phase_done(state, "url_collection") and all_urls_file.exists():
        count = sum(1 for _ in open(all_urls_file))
        logger.info(f"Resuming — URLs already collected ({count} entries).")
        return all_urls_file

    url_files: List[Path] = []

    with ThreadPoolExecutor(max_workers=3) as ex:
        futures = {
            ex.submit(run_waybackurls, domain, domain_dir, runner, logger): "waybackurls",
            ex.submit(run_gau, domain, domain_dir, runner, logger, config): "gau",
            ex.submit(run_katana, alive_file, domain_dir, runner, logger, config): "katana",
        }
        for fut in as_completed(futures):
            tool_name = futures[fut]
            try:
                result_path = fut.result()
                url_files.append(result_path)
            except Exception as e:
                logger.warning(f"{tool_name} exception: {e}")

    # Merge all URL sources
    seen: Set[str] = set()
    total = 0
    with open(all_urls_file, "w") as out:
        for url_file in url_files:
            if url_file.exists():
                with open(url_file) as f:
                    for line in f:
                        url = line.strip()
                        if url and url not in seen:
                            seen.add(url)
                            out.write(url + "\n")
                            total += 1

    state.total_urls = total
    logger.success(f"Total URLs collected: {Colors.BOLD}{total}{Colors.RESET}")
    mark_phase_done(state, "url_collection", domain_dir)
    return all_urls_file


# ─────────────────────────────────────────────────────────────────
# PHASE 5: DIRECTORY DISCOVERY
# ─────────────────────────────────────────────────────────────────

def run_dirsearch(
    host: str,
    domain_dir: Path,
    runner: ToolRunner,
    logger: Logger,
    config: ScanConfig,
) -> Optional[Path]:
    """Run dirsearch against a single host."""
    if not shutil.which("dirsearch"):
        return None

    safe_name = host.replace("https://", "").replace("http://", "").replace("/", "_")
    output_file = domain_dir / f"dirsearch_{safe_name}.txt"

    rate = max(5, config.rate_limit // 10) if config.waf_detected else config.rate_limit // 5

    cmd = [
        "dirsearch",
        "-u", host,
        "-o", str(output_file),
        "--format=plain",
        "-t", str(min(config.threads, 15)),
        "--max-rate", str(rate),
        "--delay", "0.2",
        "--random-agent",
        "--timeout", str(config.timeout),
        "-q",
        "--no-color",
        "-x", "400,404,500,503",
    ]

    runner.run(cmd, label=f"dirsearch:{host}", retries=2, timeout=900)
    return output_file if output_file.exists() else None


def discover_directories(
    domain: str,
    domain_dir: Path,
    alive_file: Path,
    all_urls_file: Path,
    runner: ToolRunner,
    logger: Logger,
    config: ScanConfig,
    state: ScanState,
):
    """Phase 5: Directory discovery and append to URL list."""
    logger.phase(5, "DIRECTORY DISCOVERY")

    if is_phase_done(state, "dir_discovery"):
        logger.info("Resuming — directory discovery already completed.")
        return

    if not alive_file.exists():
        logger.warning("No alive hosts file found. Skipping directory discovery.")
        return

    # Read alive hosts (limit to first 20 to avoid excessive time)
    hosts = []
    with open(alive_file) as f:
        for line in f:
            url = line.strip().split()[0] if line.strip() else ""
            if url:
                hosts.append(url)
    hosts = hosts[:20]  # Cap at 20 hosts

    if not hosts:
        logger.warning("No alive hosts to run dirsearch against.")
        return

    new_urls: Set[str] = set()

    def dirsearch_host(host: str) -> Optional[Path]:
        return run_dirsearch(host, domain_dir, runner, logger, config)

    with ThreadPoolExecutor(max_workers=3) as ex:
        futures = {ex.submit(dirsearch_host, h): h for h in hosts}
        for fut in as_completed(futures):
            host = futures[fut]
            try:
                result_file = fut.result()
                if result_file and result_file.exists():
                    with open(result_file) as f:
                        for line in f:
                            url = line.strip()
                            if url.startswith("http"):
                                new_urls.add(url)
            except Exception as e:
                logger.warning(f"Dirsearch error for {host}: {e}")

    # Append new URLs
    if new_urls:
        with open(all_urls_file, "a") as f:
            for url in new_urls:
                f.write(url + "\n")
        logger.success(f"Directory discovery added {len(new_urls)} new URLs.")

    mark_phase_done(state, "dir_discovery", domain_dir)


# ─────────────────────────────────────────────────────────────────
# PHASE 6: URL FILTERING
# ─────────────────────────────────────────────────────────────────

def is_in_scope(url: str, domain: str) -> bool:
    """Check if URL belongs to the target domain."""
    try:
        parsed = urlparse(url)
        host = parsed.netloc.lower().split(":")[0]
        return host == domain or host.endswith(f".{domain}")
    except Exception:
        return False


def has_static_extension(url: str) -> bool:
    """Return True if URL points to a static asset."""
    try:
        path = urlparse(url).path.lower()
        ext = path.rsplit(".", 1)[-1].split("?")[0]
        return ext in STATIC_EXTENSIONS
    except Exception:
        return False


def filter_urls(
    domain: str,
    domain_dir: Path,
    all_urls_file: Path,
    logger: Logger,
    config: ScanConfig,
    state: ScanState,
) -> Path:
    """Phase 6: Filter URLs for scope, uniqueness, and quality."""
    logger.phase(6, "URL FILTERING")

    filtered_file = domain_dir / "filtered_urls.txt"

    if is_phase_done(state, "filter_urls") and filtered_file.exists():
        count = sum(1 for _ in open(filtered_file))
        logger.info(f"Resuming — filtering already done ({count} filtered URLs).")
        return filtered_file

    seen: Set[str] = set()
    count_total = 0
    count_kept = 0

    with open(all_urls_file) as inp, open(filtered_file, "w") as out:
        for line in inp:
            url = line.strip()
            if not url:
                continue
            count_total += 1

            # Normalize
            try:
                parsed = urlparse(url)
                if not parsed.scheme:
                    url = "https://" + url
                    parsed = urlparse(url)
            except Exception:
                continue

            # Checks
            if not is_in_scope(url, domain):
                continue
            if has_static_extension(url):
                continue

            # Deduplicate
            url_hash = hashlib.md5(url.encode()).hexdigest()
            if url_hash in seen:
                continue
            seen.add(url_hash)

            out.write(url + "\n")
            count_kept += 1

    logger.success(
        f"Filtered {count_total} URLs → kept {Colors.BOLD}{count_kept}{Colors.RESET} "
        f"({count_total - count_kept} removed)"
    )
    mark_phase_done(state, "filter_urls", domain_dir)
    return filtered_file


# ─────────────────────────────────────────────────────────────────
# PHASE 7: PARAMETER EXTRACTION + HIDDEN PARAM DISCOVERY
# ─────────────────────────────────────────────────────────────────

def extract_params(
    domain: str,
    domain_dir: Path,
    filtered_file: Path,
    logger: Logger,
    config: ScanConfig,
    state: ScanState,
    session: requests.Session,
) -> Path:
    """
    Phase 7: Extract URLs with parameters and discover hidden parameters.
    Implements:
    - Parameter URL extraction
    - Hidden parameter probe via common wordlist
    - Parameter pollution detection
    """
    logger.phase(7, "PARAMETER EXTRACTION & HIDDEN PARAM DISCOVERY")

    params_file = domain_dir / "params.txt"

    if is_phase_done(state, "extract_params") and params_file.exists():
        count = sum(1 for _ in open(params_file))
        logger.info(f"Resuming — parameter extraction already done ({count} param URLs).")
        return params_file

    # Step 1: Extract existing parameterized URLs
    param_urls: Set[str] = set()
    base_urls: Set[str] = set()

    with open(filtered_file) as f:
        for line in f:
            url = line.strip()
            if not url:
                continue
            parsed = urlparse(url)
            if parsed.query:
                param_urls.add(url)
            elif parsed.path and parsed.path != "/":
                base_urls.add(url)

    logger.info(f"Found {len(param_urls)} URLs with existing parameters.")
    logger.info(f"Probing {min(len(base_urls), 50)} base URLs for hidden parameters...")

    # Step 2: Hidden parameter discovery on base URLs
    hidden_discovered: Set[str] = set()
    base_url_sample = list(base_urls)[:50]  # limit to 50 for speed

    def probe_hidden_params(base_url: str) -> List[str]:
        """Probe a single URL for hidden parameters."""
        discovered = []
        try:
            # Baseline response
            baseline = session.get(base_url, timeout=10)
            baseline_len = len(baseline.content)
            baseline_status = baseline.status_code

            # Probe in batches of 10 params
            for i in range(0, len(HIDDEN_PARAMS_WORDLIST), 10):
                batch = HIDDEN_PARAMS_WORDLIST[i:i + 10]
                test_params = {p: "FUZZ" for p in batch}
                test_url = base_url + "?" + urlencode(test_params)

                if config.waf_detected:
                    time.sleep(random.uniform(*config.waf_jitter))

                try:
                    resp = session.get(test_url, timeout=10)
                    # Significant length difference or status change = potential hidden param
                    len_diff = abs(len(resp.content) - baseline_len)
                    if (
                        resp.status_code != baseline_status or
                        (len_diff > 200 and len_diff > baseline_len * 0.05)
                    ):
                        # Narrow down which param caused the change
                        for param in batch:
                            single_url = f"{base_url}?{param}=FUZZ"
                            try:
                                single_resp = session.get(single_url, timeout=8)
                                s_diff = abs(len(single_resp.content) - baseline_len)
                                if (
                                    single_resp.status_code != baseline_status or
                                    s_diff > 150
                                ):
                                    result_url = f"{base_url}?{param}=1"
                                    discovered.append(result_url)
                            except Exception:
                                pass
                except Exception:
                    pass

        except Exception:
            pass
        return discovered

    # Run hidden param discovery with limited concurrency
    hidden_threads = min(config.threads // 4, 5)
    with ThreadPoolExecutor(max_workers=hidden_threads) as ex:
        futures = {ex.submit(probe_hidden_params, url): url for url in base_url_sample}
        for fut in as_completed(futures):
            try:
                results = fut.result()
                hidden_discovered.update(results)
            except Exception:
                pass

    if hidden_discovered:
        logger.success(f"Hidden parameters discovered: {len(hidden_discovered)}")
        param_urls.update(hidden_discovered)

    # Step 3: Parameter Pollution augmentation
    # For each found param URL, create pollution variants
    pollution_urls: Set[str] = set()
    for url in list(param_urls)[:100]:
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        for key in qs:
            # Add duplicate key (HPP test)
            polluted = url + f"&{key}=POLLUTED"
            pollution_urls.add(polluted)

    param_urls.update(pollution_urls)
    logger.info(f"Added {len(pollution_urls)} parameter pollution test URLs.")

    # Write results
    with open(params_file, "w") as f:
        for url in sorted(param_urls):
            f.write(url + "\n")

    state.total_params = len(param_urls)
    logger.success(f"Total parameter URLs: {Colors.BOLD}{len(param_urls)}{Colors.RESET}")
    mark_phase_done(state, "extract_params", domain_dir)
    return params_file


# ─────────────────────────────────────────────────────────────────
# PHASE 8: VERIFY ALIVE PARAM URLS
# ─────────────────────────────────────────────────────────────────

def verify_alive_params(
    domain: str,
    domain_dir: Path,
    params_file: Path,
    runner: ToolRunner,
    logger: Logger,
    config: ScanConfig,
    state: ScanState,
) -> Path:
    """Phase 8: Re-verify parameter URLs via httpx."""
    logger.phase(8, "VERIFY ALIVE PARAMETER URLS")

    alive_params_file = domain_dir / "alive_params.txt"

    if is_phase_done(state, "verify_params") and alive_params_file.exists():
        count = sum(1 for _ in open(alive_params_file))
        logger.info(f"Resuming — alive params already verified ({count} entries).")
        return alive_params_file

    run_httpx(
        params_file,
        alive_params_file,
        runner,
        logger,
        config,
        extra_flags=["-mc", "200,301,302,403,405"],
    )

    # Extract just URLs from httpx output (strip status codes)
    cleaned_file = domain_dir / "alive_params_clean.txt"
    if alive_params_file.exists():
        with open(alive_params_file) as inp, open(cleaned_file, "w") as out:
            for line in inp:
                parts = line.strip().split()
                if parts:
                    url = parts[0]
                    if url.startswith("http"):
                        out.write(url + "\n")
        # Replace with clean version
        cleaned_file.replace(alive_params_file)

    count = sum(1 for _ in open(alive_params_file)) if alive_params_file.exists() else 0
    logger.success(f"Alive parameter URLs: {Colors.BOLD}{count}{Colors.RESET}")
    mark_phase_done(state, "verify_params", domain_dir)
    return alive_params_file


# ─────────────────────────────────────────────────────────────────
# PHASE 9: VULNERABILITY SCANNING
# ─────────────────────────────────────────────────────────────────

def select_nuclei_templates(tech_stack: List[str], config: ScanConfig) -> List[str]:
    """Dynamically select nuclei templates based on detected tech stack."""
    template_dirs: List[str] = []

    for tech in tech_stack:
        if tech in NUCLEI_TECH_TEMPLATES:
            template_dirs.extend(NUCLEI_TECH_TEMPLATES[tech])

    if not template_dirs:
        template_dirs = NUCLEI_TECH_TEMPLATES["default"]

    # Deduplicate while preserving order
    seen: Set[str] = set()
    unique_dirs: List[str] = []
    for t in template_dirs:
        if t not in seen:
            seen.add(t)
            unique_dirs.append(t)

    return unique_dirs


def run_nuclei_scan(
    domain: str,
    domain_dir: Path,
    alive_params_file: Path,
    runner: ToolRunner,
    logger: Logger,
    config: ScanConfig,
    tech_stack: List[str],
    state: ScanState,
) -> Path:
    """Phase 9: Run nuclei vulnerability scanner with dynamic templates."""
    logger.phase(9, "VULNERABILITY SCANNING")

    findings_json  = domain_dir / "findings.json"
    findings_txt   = domain_dir / "findings.txt"
    findings_csv   = domain_dir / "findings.csv"
    nuclei_raw     = domain_dir / "nuclei_raw.json"

    if is_phase_done(state, "nuclei_scan") and findings_json.exists():
        logger.info("Resuming — nuclei scan already completed.")
        return findings_json

    template_dirs = select_nuclei_templates(tech_stack, config)
    logger.info(f"Using nuclei templates: {', '.join(template_dirs[:5])}{'...' if len(template_dirs) > 5 else ''}")

    # Build template flags
    template_flags: List[str] = []
    for tdir in template_dirs:
        template_flags.extend(["-t", tdir])

    rate = max(10, config.rate_limit // 2) if config.waf_detected else config.rate_limit

    if not alive_params_file.exists() or alive_params_file.stat().st_size == 0:
        logger.warning("No alive parameter URLs found. Running nuclei on alive hosts instead.")
        alive_params_file = domain_dir / "alive_subdomains.txt"

    cmd = [
        "nuclei",
        "-l", str(alive_params_file),
        "-severity", config.nuclei_severity,
        "-c", str(min(config.threads, 25)),
        "-rate-limit", str(rate),
        "-timeout", str(config.timeout),
        "-retries", "2",
        "-json-export", str(nuclei_raw),
        "-o", str(findings_txt),
        "-silent",
        "-no-color",
        "-stats",
        "-include-rr",        # Include request/response
    ] + template_flags

    runner.run(cmd, label="nuclei", retries=1, timeout=7200)

    # Parse raw JSON and build structured findings
    findings: List[Finding] = []
    if nuclei_raw.exists():
        with open(nuclei_raw) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    finding = Finding(
                        template_id   = data.get("template-id", ""),
                        template_name = data.get("info", {}).get("name", ""),
                        severity      = data.get("info", {}).get("severity", "info"),
                        host          = data.get("host", ""),
                        matched_at    = data.get("matched-at", ""),
                        description   = data.get("info", {}).get("description", ""),
                        request       = data.get("request", ""),
                        response      = data.get("response", "")[:2000],  # Limit size
                        curl_command  = data.get("curl-command", ""),
                        tags          = data.get("info", {}).get("tags", []),
                        cvss_score    = data.get("info", {}).get("classification", {}).get("cvss-score", 0.0) or 0.0,
                        cve_ids       = data.get("info", {}).get("classification", {}).get("cve-id", []) or [],
                    )

                    # Build curl command if not provided
                    if not finding.curl_command and finding.request:
                        finding.curl_command = _build_curl_from_request(
                            finding.request, finding.matched_at
                        )

                    findings.append(finding)
                    logger.finding(finding.severity, f"{finding.template_name} → {finding.matched_at}")

                except json.JSONDecodeError:
                    continue

    state.total_findings = len(findings)
    logger.success(f"Total findings: {Colors.BOLD}{len(findings)}{Colors.RESET}")

    return findings, findings_json, findings_txt, findings_csv


def _build_curl_from_request(request_raw: str, url: str) -> str:
    """Build a curl command from raw request string."""
    try:
        lines = request_raw.split("\n")
        if not lines:
            return f"curl -s '{url}'"

        parts = lines[0].strip().split(" ")
        method = parts[0] if parts else "GET"
        headers = []
        body = ""
        in_body = False

        for line in lines[1:]:
            if line.strip() == "":
                in_body = True
                continue
            if in_body:
                body += line
            else:
                headers.append(line.strip())

        curl_parts = [f"curl -s -X {method}"]
        for h in headers:
            if ":" in h:
                curl_parts.append(f"-H '{h}'")
        if body:
            curl_parts.append(f"-d '{body.strip()}'")
        curl_parts.append(f"'{url}'")
        return " ".join(curl_parts)
    except Exception:
        return f"curl -s '{url}'"


# ─────────────────────────────────────────────────────────────────
# FALSE POSITIVE REDUCTION
# ─────────────────────────────────────────────────────────────────

def verify_findings(
    findings: List[Finding],
    session: requests.Session,
    logger: Logger,
    config: ScanConfig,
) -> List[Finding]:
    """
    Post-scan false positive reduction.
    Re-fetches critical/high findings to confirm exploitability.
    """
    logger.phase(9.5, "FALSE POSITIVE VERIFICATION")

    critical_high = [f for f in findings if f.severity.lower() in ("critical", "high")]
    logger.info(f"Verifying {len(critical_high)} critical/high findings...")

    def verify_single(finding: Finding) -> Finding:
        try:
            if config.waf_detected:
                time.sleep(random.uniform(*config.waf_jitter))

            resp = session.get(
                finding.matched_at,
                timeout=config.timeout,
                allow_redirects=True,
            )

            finding.response = finding.response or ""
            body = resp.text[:3000] if resp.text else ""
            headers = dict(resp.headers)

            # Heuristic: mark as false positive if response is totally empty
            # or if it returns a WAF block page
            if resp.status_code in (403, 406, 503) and any(
                sig.lower() in body.lower()
                for waf_sigs in WAF_SIGNATURES.values()
                for sig in waf_sigs
            ):
                finding.false_positive = True
                finding.response = f"[BLOCKED BY WAF - Status {resp.status_code}]"
            elif resp.status_code == 404:
                finding.false_positive = True
                finding.response = f"[404 NOT FOUND during verification]"
            else:
                finding.verified = True
                finding.response = f"[STATUS: {resp.status_code}]\n" + body

            # Attach live headers to request sample
            finding.request = (
                finding.request +
                f"\n\n[Live Verification Headers]\n" +
                "\n".join(f"{k}: {v}" for k, v in headers.items())
            )

        except Exception as e:
            finding.response = f"[Verification failed: {e}]"

        return finding

    verified: List[Finding] = []
    low_info = [f for f in findings if f.severity.lower() not in ("critical", "high")]

    with ThreadPoolExecutor(max_workers=5) as ex:
        futures = {ex.submit(verify_single, f): f for f in critical_high}
        for fut in as_completed(futures):
            try:
                result = fut.result()
                verified.append(result)
                if result.false_positive:
                    logger.warning(
                        f"False positive detected: {result.template_name} @ {result.matched_at}"
                    )
                elif result.verified:
                    logger.success(
                        f"Verified: {result.template_name} @ {result.matched_at}"
                    )
            except Exception:
                verified.append(futures[fut])

    all_findings = verified + low_info
    real_findings = [f for f in all_findings if not f.false_positive]

    fp_count = len(all_findings) - len(real_findings)
    if fp_count > 0:
        logger.warning(f"Removed {fp_count} likely false positive(s).")

    return all_findings


# ─────────────────────────────────────────────────────────────────
# PHASE 10: RESULT STORAGE
# ─────────────────────────────────────────────────────────────────

def save_results(
    domain: str,
    domain_dir: Path,
    findings: List[Finding],
    state: ScanState,
    logger: Logger,
    config: ScanConfig,
):
    """Phase 10: Save all results in structured formats."""
    logger.phase(10, "RESULT STORAGE")

    # ── JSON ──────────────────────────────────────────────────────
    findings_json_path = domain_dir / "findings.json"
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    sorted_findings = sorted(
        findings,
        key=lambda x: severity_order.get(x.severity.lower(), 99),
    )

    report = {
        "scan_metadata": {
            "domain": domain,
            "scan_started": state.start_time,
            "scan_completed": datetime.datetime.utcnow().isoformat(),
            "total_subdomains": state.total_subdomains,
            "total_alive_hosts": state.total_alive,
            "total_urls": state.total_urls,
            "total_params": state.total_params,
            "total_findings": len(findings),
            "verified_findings": sum(1 for f in findings if f.verified),
            "false_positives": sum(1 for f in findings if f.false_positive),
            "scanner": TOOL_NAME,
            "version": VERSION,
        },
        "severity_summary": {
            sev: sum(1 for f in findings if f.severity.lower() == sev and not f.false_positive)
            for sev in ["critical", "high", "medium", "low", "info"]
        },
        "findings": [asdict(f) for f in sorted_findings],
    }

    with open(findings_json_path, "w") as f:
        json.dump(report, f, indent=2, default=str)
    logger.success(f"JSON report: {findings_json_path}")

    # ── TXT ──────────────────────────────────────────────────────
    findings_txt_path = domain_dir / "findings.txt"
    with open(findings_txt_path, "w") as f:
        f.write(f"{'═' * 70}\n")
        f.write(f"  {TOOL_NAME} v{VERSION} - Vulnerability Report\n")
        f.write(f"  Domain: {domain}\n")
        f.write(f"  Scanned: {datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC\n")
        f.write(f"{'═' * 70}\n\n")

        for sev in ["critical", "high", "medium", "low", "info"]:
            sev_findings = [x for x in sorted_findings if x.severity.lower() == sev and not x.false_positive]
            if sev_findings:
                f.write(f"\n{'─' * 50}\n")
                f.write(f"  [{sev.upper()}] — {len(sev_findings)} finding(s)\n")
                f.write(f"{'─' * 50}\n")
                for finding in sev_findings:
                    f.write(f"\n  Template:    {finding.template_id}\n")
                    f.write(f"  Name:        {finding.template_name}\n")
                    f.write(f"  Host:        {finding.host}\n")
                    f.write(f"  Matched At:  {finding.matched_at}\n")
                    f.write(f"  Description: {finding.description}\n")
                    f.write(f"  Verified:    {finding.verified}\n")
                    if finding.curl_command:
                        f.write(f"  CURL:        {finding.curl_command}\n")
                    if finding.cve_ids:
                        f.write(f"  CVE IDs:     {', '.join(finding.cve_ids)}\n")
                    if finding.cvss_score:
                        f.write(f"  CVSS Score:  {finding.cvss_score}\n")
                    if finding.request and finding.severity.lower() in ("critical", "high"):
                        f.write(f"\n  [Request Sample]\n")
                        f.write("  " + "\n  ".join(finding.request[:1000].split("\n")) + "\n")
                    f.write("\n")

    logger.success(f"TXT report:  {findings_txt_path}")

    # ── CSV ──────────────────────────────────────────────────────
    findings_csv_path = domain_dir / "findings.csv"
    fieldnames = [
        "severity", "template_id", "template_name", "host",
        "matched_at", "description", "verified", "false_positive",
        "cvss_score", "cve_ids", "curl_command", "timestamp",
    ]
    with open(findings_csv_path, "w", newline="") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        for finding in sorted_findings:
            row = {
                "severity":       finding.severity,
                "template_id":    finding.template_id,
                "template_name":  finding.template_name,
                "host":           finding.host,
                "matched_at":     finding.matched_at,
                "description":    finding.description,
                "verified":       finding.verified,
                "false_positive": finding.false_positive,
                "cvss_score":     finding.cvss_score,
                "cve_ids":        "; ".join(finding.cve_ids) if finding.cve_ids else "",
                "curl_command":   finding.curl_command,
                "timestamp":      finding.timestamp,
            }
            writer.writerow(row)
    logger.success(f"CSV report:  {findings_csv_path}")

    # ── Severity Summary ─────────────────────────────────────────
    _print_summary(domain, findings, state, logger)


def _print_summary(domain: str, findings: List[Finding], state: ScanState, logger: Logger):
    """Print a final colored vulnerability summary."""
    color_map = {
        "critical": Colors.BG_RED + Colors.WHITE + Colors.BOLD,
        "high":     Colors.RED + Colors.BOLD,
        "medium":   Colors.YELLOW + Colors.BOLD,
        "low":      Colors.CYAN,
        "info":     Colors.GREEN,
    }

    real_findings = [f for f in findings if not f.false_positive]
    duration = "N/A"

    print(f"\n{Colors.BOLD}{Colors.BLUE}{'═' * 60}{Colors.RESET}")
    print(f"{Colors.BOLD}  SCAN SUMMARY — {domain}{Colors.RESET}")
    print(f"{Colors.BOLD}{Colors.BLUE}{'═' * 60}{Colors.RESET}")
    print(f"  {'Subdomains discovered':<30}: {state.total_subdomains}")
    print(f"  {'Alive hosts':<30}: {state.total_alive}")
    print(f"  {'URLs collected':<30}: {state.total_urls}")
    print(f"  {'Parameter URLs':<30}: {state.total_params}")
    print(f"  {'Total findings':<30}: {len(findings)}")
    print(f"  {'Verified findings':<30}: {sum(1 for f in real_findings if f.verified)}")
    print(f"  {'False positives removed':<30}: {len(findings) - len(real_findings)}")
    print(f"{Colors.BOLD}{Colors.BLUE}{'─' * 60}{Colors.RESET}")
    print(f"  {'SEVERITY BREAKDOWN':}")
    for sev in ["critical", "high", "medium", "low", "info"]:
        count = sum(1 for f in real_findings if f.severity.lower() == sev)
        bar = "█" * min(count, 40)
        color = color_map.get(sev, "")
        print(f"  {color}{sev.upper():12s}{Colors.RESET} {count:4d}  {color}{bar}{Colors.RESET}")
    print(f"{Colors.BOLD}{Colors.BLUE}{'═' * 60}{Colors.RESET}\n")


# ─────────────────────────────────────────────────────────────────
# TELEGRAM NOTIFICATIONS
# ─────────────────────────────────────────────────────────────────

def send_telegram(token: str, chat_id: str, message: str, logger: Logger):
    """Send a Telegram notification."""
    if not token or not chat_id:
        return
    try:
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        payload = {
            "chat_id": chat_id,
            "text": message,
            "parse_mode": "Markdown",
        }
        resp = requests.post(url, json=payload, timeout=15)
        if resp.status_code == 200:
            logger.success("Telegram notification sent.")
        else:
            logger.warning(f"Telegram notification failed: {resp.text[:200]}")
    except Exception as e:
        logger.warning(f"Telegram send error: {e}")


def notify_findings(
    domain: str,
    findings: List[Finding],
    config: ScanConfig,
    logger: Logger,
):
    """Send Telegram notification for critical/high findings."""
    if not config.telegram_token or not config.telegram_chat_id:
        return

    critical_high = [
        f for f in findings
        if f.severity.lower() in ("critical", "high") and not f.false_positive
    ]

    if not critical_high:
        msg = f"✅ *BugHunter Pro* — Scan complete for `{domain}`\nNo critical/high findings."
        send_telegram(config.telegram_token, config.telegram_chat_id, msg, logger)
        return

    # Send summary
    lines = [f"🚨 *BugHunter Pro* — Findings for `{domain}`\n"]
    for f in critical_high[:10]:
        emoji = "🔴" if f.severity.lower() == "critical" else "🟠"
        lines.append(
            f"{emoji} *[{f.severity.upper()}]* `{f.template_name}`\n"
            f"   → `{f.matched_at}`"
        )
    if len(critical_high) > 10:
        lines.append(f"\n...and {len(critical_high) - 10} more.")

    msg = "\n".join(lines)
    send_telegram(config.telegram_token, config.telegram_chat_id, msg, logger)


# ─────────────────────────────────────────────────────────────────
# SIGNAL HANDLER (Graceful CTRL+C)
# ─────────────────────────────────────────────────────────────────

_shutdown_event = threading.Event()
_active_runner: Optional[ToolRunner] = None


def _signal_handler(sig, frame):
    global _active_runner
    print(f"\n\n{Colors.YELLOW}[!] CTRL+C detected — initiating graceful shutdown...{Colors.RESET}")
    _shutdown_event.set()
    if _active_runner:
        _active_runner.stop()
    print(f"{Colors.YELLOW}[!] Current scan state saved. Use --resume to continue.{Colors.RESET}")
    sys.exit(0)


# ─────────────────────────────────────────────────────────────────
# PER-DOMAIN SCAN ORCHESTRATOR
# ─────────────────────────────────────────────────────────────────

def scan_domain(
    domain: str,
    config: ScanConfig,
    logger: Logger,
    deps: Dict[str, bool],
):
    """Run the full scan pipeline for a single domain."""
    global _active_runner

    logger.info(f"\n{'▓' * 60}")
    logger.info(f"  Starting scan for: {Colors.BOLD}{Colors.CYAN}{domain}{Colors.RESET}")
    logger.info(f"{'▓' * 60}\n")

    # Setup
    domain_dir = setup_output_dir(domain, config.output_dir, logger)
    log_file = domain_dir / "scan.log.jsonl"
    logger.log_file = log_file

    # Load resume state
    state = load_scan_state(domain_dir, domain) if config.resume else None
    if state:
        logger.info(f"Resuming scan. Completed phases: {state.completed_phases}")
    else:
        state = ScanState(domain=domain)

    runner = ToolRunner(logger, config)
    _active_runner = runner

    session = make_session(retries=config.max_retries, timeout=config.timeout)

    # ── WAF Detection ─────────────────────────────────────────────
    logger.phase(1, "INPUT VALIDATION & WAF DETECTION")
    waf = detect_waf(domain, session, logger)
    config.waf_detected = waf is not None
    if config.waf_detected:
        logger.warning(
            f"WAF detected ({waf}). Reducing rate to "
            f"{config.rate_limit // 2} req/s with jitter {config.waf_jitter}"
        )

    # ── Tech Stack Detection ──────────────────────────────────────
    tech_stack = detect_tech_stack(domain, session, logger)
    config.tech_stack[domain] = tech_stack

    # ── Phase 2: Subdomain Enumeration ───────────────────────────
    if not config.skip_subfinder:
        subdomains_file = enumerate_subdomains(
            domain, domain_dir, runner, logger, config, state
        )
    else:
        logger.info("Skipping subfinder (--skip-subfinder flag set).")
        subdomains_file = domain_dir / "subdomains.txt"
        if not subdomains_file.exists():
            with open(subdomains_file, "w") as f:
                f.write(domain + "\n")

    if _shutdown_event.is_set(): return

    # ── Phase 3: Live Host Detection ─────────────────────────────
    alive_file = detect_alive_hosts(
        domain, domain_dir, subdomains_file, runner, logger, config, state
    )
    if _shutdown_event.is_set(): return

    # ── Phase 4: URL Collection ───────────────────────────────────
    all_urls_file = collect_urls(
        domain, domain_dir, alive_file, runner, logger, config, state
    )
    if _shutdown_event.is_set(): return

    # ── Phase 5: Directory Discovery ──────────────────────────────
    if not config.crawl_only:
        discover_directories(
            domain, domain_dir, alive_file, all_urls_file,
            runner, logger, config, state
        )
    if _shutdown_event.is_set(): return

    # ── Phase 6: URL Filtering ────────────────────────────────────
    filtered_file = filter_urls(domain, domain_dir, all_urls_file, logger, config, state)
    if _shutdown_event.is_set(): return

    # ── Phase 7: Parameter Extraction ────────────────────────────
    params_file = extract_params(
        domain, domain_dir, filtered_file, logger, config, state, session
    )
    if _shutdown_event.is_set(): return

    # ── Phase 8: Verify Alive Params ─────────────────────────────
    alive_params_file = verify_alive_params(
        domain, domain_dir, params_file, runner, logger, config, state
    )
    if _shutdown_event.is_set(): return

    # ── Phase 9: Vulnerability Scanning ──────────────────────────
    if not config.crawl_only:
        result = run_nuclei_scan(
            domain, domain_dir, alive_params_file,
            runner, logger, config, tech_stack, state
        )
        findings, _, _, _ = result if isinstance(result, tuple) else ([], None, None, None)

        if _shutdown_event.is_set(): return

        # False positive reduction
        if findings:
            findings = verify_findings(findings, session, logger, config)

        # ── Phase 10: Save Results ────────────────────────────────
        save_results(domain, domain_dir, findings, state, logger, config)
        mark_phase_done(state, "nuclei_scan", domain_dir)

        # ── Notifications ─────────────────────────────────────────
        if config.telegram_token:
            notify_findings(domain, findings, config, logger)
    else:
        logger.info("Crawl-only mode: skipping vulnerability scanning.")
        findings = []
        save_results(domain, domain_dir, findings, state, logger, config)

    logger.success(f"Scan complete for {domain}. Results saved to: {domain_dir}")


# ─────────────────────────────────────────────────────────────────
# CLI ARGUMENT PARSER
# ─────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scanner.py",
        description=(
            f"{Colors.BOLD}{Colors.CYAN}{TOOL_NAME} v{VERSION}{Colors.RESET} — "
            "Bug Bounty Automation Framework"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 scanner.py example.com
  python3 scanner.py -l domains.txt
  python3 scanner.py example.com --threads 50 --rate-limit 100
  python3 scanner.py example.com --skip-subfinder --crawl-only
  python3 scanner.py example.com --resume
  python3 scanner.py example.com --telegram-token BOT_TOKEN --telegram-chat-id CHAT_ID
        """,
    )

    # Positional / Input
    parser.add_argument(
        "domain",
        nargs="?",
        help="Single target domain (e.g. example.com)",
    )
    parser.add_argument(
        "-l", "--list",
        metavar="FILE",
        help="File containing list of domains (one per line)",
    )

    # Scan control
    parser.add_argument(
        "--skip-subfinder",
        action="store_true",
        default=False,
        help="Skip subdomain enumeration (use root domain only)",
    )
    parser.add_argument(
        "--crawl-only",
        action="store_true",
        default=False,
        help="Only crawl/collect URLs, skip vulnerability scanning",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        default=False,
        help="Resume a previous scan from saved state",
    )

    # Performance
    parser.add_argument(
        "--threads",
        type=int,
        default=20,
        metavar="N",
        help="Number of concurrent threads (default: 20)",
    )
    parser.add_argument(
        "--rate-limit",
        type=int,
        default=150,
        metavar="N",
        help="Max requests per second (default: 150)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=30,
        metavar="SEC",
        help="Request timeout in seconds (default: 30)",
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=3,
        metavar="N",
        help="Max retries per tool on failure (default: 3)",
    )

    # Nuclei
    parser.add_argument(
        "--severity",
        default="low,medium,high,critical",
        metavar="SEV",
        help="Nuclei severity filter (default: low,medium,high,critical)",
    )

    # Output
    parser.add_argument(
        "--output-dir",
        default="output",
        metavar="DIR",
        help="Base output directory (default: ./output)",
    )

    # Notifications
    parser.add_argument(
        "--telegram-token",
        metavar="TOKEN",
        help="Telegram bot token for notifications",
    )
    parser.add_argument(
        "--telegram-chat-id",
        metavar="ID",
        help="Telegram chat ID for notifications",
    )

    # Verbose
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        default=False,
        help="Enable verbose output",
    )

    return parser


# ─────────────────────────────────────────────────────────────────
# MAIN ENTRY POINT
# ─────────────────────────────────────────────────────────────────

def main():
    # Register signal handlers first
    signal.signal(signal.SIGINT,  _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)

    parser = build_parser()
    args   = parser.parse_args()

    # Initialize logger early (no log file yet)
    logger = Logger(verbose=args.verbose)
    logger.banner()

    # Validate input
    if not args.domain and not args.list:
        parser.print_help()
        print(f"\n{Colors.RED}[✗] Error: Provide a domain or domain list (-l){Colors.RESET}")
        sys.exit(1)

    # Check dependencies
    deps = check_dependencies(logger)

    # Load domains
    domains = load_domains(args, logger)

    # Build config
    config = ScanConfig(
        domains=domains,
        output_dir=Path(args.output_dir),
        threads=args.threads,
        rate_limit=args.rate_limit,
        timeout=args.timeout,
        skip_subfinder=args.skip_subfinder,
        crawl_only=args.crawl_only,
        resume=args.resume,
        nuclei_severity=args.severity,
        telegram_token=args.telegram_token,
        telegram_chat_id=args.telegram_chat_id,
        max_retries=args.retries,
    )

    config.output_dir.mkdir(parents=True, exist_ok=True)

    # ── Scan each domain ──────────────────────────────────────────
    start_time = time.time()

    for i, domain in enumerate(domains, 1):
        if _shutdown_event.is_set():
            break
        logger.info(
            f"\n[{i}/{len(domains)}] Processing domain: "
            f"{Colors.BOLD}{Colors.CYAN}{domain}{Colors.RESET}"
        )
        try:
            scan_domain(domain, config, logger, deps)
        except KeyboardInterrupt:
            break
        except Exception as e:
            logger.error(f"Unhandled error scanning {domain}: {e}")
            import traceback
            traceback.print_exc()
            continue

    elapsed = time.time() - start_time
    minutes, seconds = divmod(int(elapsed), 60)
    logger.success(
        f"\nAll scans completed in {minutes}m {seconds}s. "
        f"Results saved to: {config.output_dir.resolve()}"
    )


# ─────────────────────────────────────────────────────────────────
# ENTRY GUARD
# ─────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    main()
