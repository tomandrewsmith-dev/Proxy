import os
from pydantic import BaseModel, Field
from typing import List, Set
from ipaddress import ip_network


class Settings(BaseModel):
    auth_username: str | None = Field(default=None)
    auth_password: str | None = Field(default=None)
    ip_whitelist: List[str] = Field(default_factory=list)
    blocked_cidrs: List[str] = Field(default_factory=lambda: [
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "0.0.0.0/8",
        "100.64.0.0/10",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "240.0.0.0/4",
    ])
    timeout_seconds: float = 20.0
    max_redirects: int = 5
    allow_https: bool = True
    strip_headers: List[str] = Field(default_factory=lambda: [
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-forwarded-for",
        "x-real-ip",
        "x-forwarded-proto",
        "x-forwarded-host",
        "forwarded",
        "via",
    ])
    allowed_methods: Set[str] = Field(default_factory=lambda: {
        "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"
    })
    log_level: str = "info"


def load_settings() -> Settings:
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except Exception:
        pass

    ip_whitelist = os.getenv("IP_WHITELIST", "").strip()
    ip_whitelist_list = [s.strip() for s in ip_whitelist.split(",") if s.strip()] if ip_whitelist else []

    blocked_cidrs = os.getenv("BLOCKED_CIDRS", "").strip()
    blocked_list = [s.strip() for s in blocked_cidrs.split(",") if s.strip()] if blocked_cidrs else None

    strip_headers = os.getenv("STRIP_HEADERS", "").strip()
    strip_list = [s.strip().lower() for s in strip_headers.split(",") if s.strip()] if strip_headers else None

    allowed_methods = os.getenv("ALLOWED_METHODS", "").strip()
    methods_set = set([s.strip().upper() for s in allowed_methods.split(",") if s.strip()]) if allowed_methods else None

    return Settings(
        auth_username=os.getenv("AUTH_USERNAME"),
        auth_password=os.getenv("AUTH_PASSWORD"),
        ip_whitelist=ip_whitelist_list,
        blocked_cidrs=blocked_list if blocked_list is not None else Settings().blocked_cidrs,
        timeout_seconds=float(os.getenv("TIMEOUT", 20.0)),
        max_redirects=int(os.getenv("MAX_REDIRECTS", 5)),
        allow_https=os.getenv("ALLOW_HTTPS", "true").lower() in ("1", "true", "yes"),
        strip_headers=strip_list if strip_list is not None else Settings().strip_headers,
        allowed_methods=methods_set if methods_set else Settings().allowed_methods,
        log_level=os.getenv("LOG_LEVEL", "info"),
    )


settings = load_settings()
BLOCKED_NETWORKS = [ip_network(cidr, strict=False) for cidr in settings.blocked_cidrs]
