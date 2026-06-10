import base64
from typing import Optional
from fastapi import Request, HTTPException, status
from ipaddress import ip_address, ip_network

from config import settings, BLOCKED_NETWORKS


def verify_basic_auth(request: Request) -> None:
    if settings.auth_username is None and settings.auth_password is None:
        return
    auth = request.headers.get("authorization")
    if not auth or not auth.lower().startswith("basic "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized",
            headers={"WWW-Authenticate": "Basic"},
        )
    try:
        decoded = base64.b64decode(auth.split(" ", 1)[1]).decode("utf-8")
        user, pwd = decoded.split(":", 1)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized",
            headers={"WWW-Authenticate": "Basic"},
        )
    if user != settings.auth_username or pwd != settings.auth_password:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized",
            headers={"WWW-Authenticate": "Basic"},
        )


def client_ip_allowed(request: Request) -> None:
    if not settings.ip_whitelist:
        return
    xff = request.headers.get("x-forwarded-for")
    candidates = []
    if xff:
        for part in xff.split(","):
            ip = part.strip()
            if ip:
                candidates.append(ip)
    if request.client and request.client.host:
        candidates.append(request.client.host)
    for ip_str in candidates:
        try:
            ip_obj = ip_address(ip_str)
            for allowed in settings.ip_whitelist:
                try:
                    net = ip_network(allowed, strict=False)
                    if ip_obj in net:
                        return
                except ValueError:
                    if ip_str == allowed:
                        return
        except ValueError:
            continue
    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Client IP not allowed")


def is_ip_blocked(ip_str: str) -> bool:
    try:
        ip_obj = ip_address(ip_str)
        return any(ip_obj in net for net in BLOCKED_NETWORKS)
    except ValueError:
        return True


def strip_sensitive_headers(headers: dict) -> dict:
    cleaned = {}
    for k, v in headers.items():
        if k.lower() not in settings.strip_headers:
            cleaned[k] = v
    return cleaned
