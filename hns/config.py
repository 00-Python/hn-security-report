"""Configuration management — loads from ~/.config/hns/config.yaml with defaults."""

import os
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class ScannerConfig:
    hits_per_page: int = 200
    max_pages_per_query: int = 5
    request_delay: float = 0.6
    concurrent_requests: int = 5
    timeout: int = 15
    retries: int = 3


@dataclass
class OutputConfig:
    default_format: str = "terminal"  # terminal, markdown, json
    min_points: int = 1
    max_show: int = 50
    max_results: int = 2000


@dataclass
class CacheConfig:
    enabled: bool = True
    dir: str = "~/.cache/hns"
    ttl_hours: int = 24


@dataclass
class FilterConfig:
    exclude_domains: list[str] = field(default_factory=list)
    exclude_keywords: list[str] = field(default_factory=list)
    min_comments: int = 0
    min_points: int = 0


@dataclass
class Config:
    scanner: ScannerConfig = field(default_factory=ScannerConfig)
    output: OutputConfig = field(default_factory=OutputConfig)
    cache: CacheConfig = field(default_factory=CacheConfig)
    filters: FilterConfig = field(default_factory=FilterConfig)
    extra_queries: list[tuple[str, str]] = field(default_factory=list)


def _expand(path: str) -> str:
    return os.path.expanduser(os.path.expandvars(path))


def _load_yaml(path: str) -> dict:
    """Load YAML without PyYAML — basic key:value parsing for our flat config."""
    data: dict = {}
    if not os.path.isfile(path):
        return data

    with open(path) as f:
        content = f.read()

    current_section: str | None = None
    for line in content.split("\n"):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if not stripped.startswith(" ") and stripped.endswith(":"):
            current_section = stripped[:-1].strip()
            data[current_section] = {}
            continue

        if current_section and ":" in stripped:
            key, _, val = stripped.partition(":")
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if val.lower() == "true":
                val = True
            elif val.lower() == "false":
                val = False
            elif val.isdigit():
                val = int(val)
            elif val.replace(".", "").isdigit():
                val = float(val)

            if current_section not in data:
                data[current_section] = {}
            data[current_section][key] = val

    return data


def load_config(config_path: str | None = None) -> Config:
    """Load configuration from file, falling back to defaults.

    Looks in:
      1. Explicit config_path if provided
      2. HNS_CONFIG env var
      3. ~/.config/hns/config.yaml
    """
    if config_path:
        paths = [config_path]
    elif os.environ.get("HNS_CONFIG"):
        paths = [os.environ["HNS_CONFIG"]]
    else:
        paths = [
            os.path.expanduser("~/.config/hns/config.yaml"),
            os.path.expanduser("~/.hns.yaml"),
        ]

    raw: dict = {}
    for p in paths:
        if os.path.isfile(p):
            raw = _load_yaml(p)
            break

    cfg = Config()

    # Scanner
    sc = raw.get("scanner", {})
    if sc:
        cfg.scanner = ScannerConfig(
            hits_per_page=sc.get("hits_per_page", 200),
            max_pages_per_query=sc.get("max_pages_per_query", 5),
            request_delay=sc.get("request_delay", 0.6),
            concurrent_requests=sc.get("concurrent_requests", 5),
            timeout=sc.get("timeout", 15),
            retries=sc.get("retries", 3),
        )

    # Output
    out = raw.get("output", {})
    if out:
        cfg.output = OutputConfig(
            default_format=out.get("default_format", "terminal"),
            min_points=out.get("min_points", 1),
            max_show=out.get("max_show", 50),
            max_results=out.get("max_results", 2000),
        )

    # Cache
    ca = raw.get("cache", {})
    if ca:
        cfg.cache = CacheConfig(
            enabled=ca.get("enabled", True),
            dir=ca.get("dir", "~/.cache/hns"),
            ttl_hours=ca.get("ttl_hours", 24),
        )

    # Filters
    fi = raw.get("filters", {})
    if fi:
        exclude_domains = fi.get("exclude_domains", "")
        exclude_keywords = fi.get("exclude_keywords", "")
        cfg.filters = FilterConfig(
            exclude_domains=[d.strip() for d in str(exclude_domains).split(",") if d.strip()],
            exclude_keywords=[k.strip() for k in str(exclude_keywords).split(",") if k.strip()],
            min_comments=fi.get("min_comments", 0),
            min_points=fi.get("min_points", 0),
        )

    # Extra queries
    extra = raw.get("extra_queries", {})
    if extra:
        for k, v in extra.items():
            cfg.extra_queries.append((k, v))

    return cfg


def get_default_config_path() -> str:
    return os.path.expanduser("~/.config/hns/config.yaml")


def write_default_config(path: str | None = None) -> str:
    """Write a default config file to disk."""
    target = path or get_default_config_path()
    os.makedirs(os.path.dirname(target), exist_ok=True)

    default = """# HNS (HN Security Report) Configuration
# https://github.com/00-Python/hn-security-report

# ── Scanner settings ──
scanner:
  hits_per_page: 200
  max_pages_per_query: 5
  request_delay: 0.6
  concurrent_requests: 5
  timeout: 15
  retries: 3

# ── Output defaults ──
output:
  default_format: terminal
  min_points: 1
  max_show: 50
  max_results: 2000

# ── Cache settings ──
cache:
  enabled: true
  dir: ~/.cache/hns
  ttl_hours: 24

# ── Filters ──
filters:
  exclude_domains: ""
  exclude_keywords: ""

# ── Custom queries (merged with built-in) ──
extra_queries:
  # my-custom: "specific search terms here"
"""
    with open(target, "w") as f:
        f.write(default)

    return target
