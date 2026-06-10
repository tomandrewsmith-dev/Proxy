import asyncio
import socket
from typing import Tuple, Optional, Dict, AsyncIterator
import httpx
from ipaddress import ip_address

from config import settings
from security import is_ip_blocked


class SafeResolver:
    """Resolve DNS and enforce SSRF destination checks."""

    async def resolve(self, host: str, port: int) -> Tuple[str, int]:
        loop = asyncio.get_event_loop()
        try:
            infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except Exception as e:
            raise RuntimeError(f"DNS resolution failed for {host}: {e}")

        for family, _, _, _, sockaddr in infos:
            ip = sockaddr[0]
            try:
                if is_ip_blocked(ip):
                    continue
                ip_address(ip)  # validates it is a valid IP
                return ip, sockaddr[1]
            except Exception:
                continue

        raise RuntimeError(f"No allowed destination IP for {host}")


def build_client() -> httpx.AsyncClient:
    timeout = httpx.Timeout(
        connect=settings.timeout_seconds,
        read=settings.timeout_seconds,
        write=settings.timeout_seconds,
        pool=settings.timeout_seconds,
    )
    limits = httpx.Limits(
        max_keepalive_connections=100,
        max_connections=200,
        keepalive_expiry=30.0,
    )
    return httpx.AsyncClient(
        http2=True,
        timeout=timeout,
        limits=limits,
        follow_redirects=False,
        verify=True,
    )


async def stream_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    headers: Dict[str, str],
    body_iter: Optional[AsyncIterator[bytes]],
) -> httpx.Response:
    request = client.build_request(method, url, headers=headers, content=body_iter)
    return await client.send(request, stream=True)
