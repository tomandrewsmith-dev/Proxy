from typing import AsyncIterator, Optional, Dict
from urllib.parse import urlparse

from fastapi import FastAPI, Request, HTTPException, status, Query
from fastapi.responses import StreamingResponse
import httpx

from config import settings
from security import verify_basic_auth, client_ip_allowed, strip_sensitive_headers
from networking import build_client, SafeResolver, stream_request

app = FastAPI(title="Secure Forward Proxy", version="1.0.0")
client: httpx.AsyncClient | None = None
resolver = SafeResolver()


@app.on_event("startup")
async def on_startup():
    global client
    client = build_client()


@app.on_event("shutdown")
async def on_shutdown():
    global client
    if client:
        await client.aclose()


def validate_target_url(raw_url: str) -> str:
    if not raw_url:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Missing url parameter")
    parsed = urlparse(raw_url)
    if parsed.scheme not in ("http", "https"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only http and https schemes are allowed")
    if parsed.scheme == "https" and not settings.allow_https:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="HTTPS not allowed by policy")
    if not parsed.netloc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid destination URL")
    return raw_url


async def resolve_and_check(raw_url: str) -> None:
    p = urlparse(raw_url)
    host = p.hostname
    port = p.port or (443 if p.scheme == "https" else 80)
    try:
        await resolver.resolve(host, port)
    except RuntimeError as e:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(e))


def prepare_outgoing_headers(
    incoming_headers: Dict[str, str],
    target_url: str,
    client_host: Optional[str],
) -> Dict[str, str]:
    h = strip_sensitive_headers(incoming_headers)

    parsed = urlparse(target_url)
    h["host"] = parsed.netloc

    if client_host:
        prior = h.get("X-Forwarded-For")
        h["X-Forwarded-For"] = f"{prior}, {client_host}" if prior else client_host
    h["X-Forwarded-Proto"] = parsed.scheme
    h["X-Forwarded-Host"] = parsed.netloc

    # Remove hop-by-hop headers per RFC 7230
    hop_by_hop = {
        "connection", "keep-alive", "te", "transfer-encoding",
        "upgrade", "proxy-authorization", "proxy-authenticate", "trailers",
    }
    for k in list(h.keys()):
        if k.lower() in hop_by_hop:
            del h[k]

    return h


async def iter_request_body(request: Request) -> AsyncIterator[bytes]:
    async for chunk in request.stream():
        yield chunk


def sanitize_response_headers(headers: Dict[str, str]) -> Dict[str, str]:
    excluded = {
        "transfer-encoding", "connection", "keep-alive",
        "proxy-authenticate", "proxy-authorization",
        "te", "trailer", "upgrade",
    }
    return {k: v for k, v in headers.items() if k.lower() not in excluded}


@app.api_route("/proxy", methods=list(settings.allowed_methods))
async def proxy(request: Request, url: str = Query(..., description="Destination URL")):
    # Security checks
    verify_basic_auth(request)
    client_ip_allowed(request)

    # Validate and SSRF-check the target
    target = validate_target_url(url)
    await resolve_and_check(target)

    if request.method.upper() not in settings.allowed_methods:
        raise HTTPException(status_code=status.HTTP_405_METHOD_NOT_ALLOWED, detail="Method not allowed")

    client_host = request.client.host if request.client else None
    outgoing_headers = prepare_outgoing_headers(dict(request.headers), target, client_host)

    body_iter = None
    if request.method.upper() in {"POST", "PUT", "PATCH"}:
        body_iter = iter_request_body(request)

    assert client is not None

    try:
        upstream_response = await stream_request(
            client=client,
            method=request.method.upper(),
            url=target,
            headers=outgoing_headers,
            body_iter=body_iter,
        )
    except httpx.ConnectTimeout:
        raise HTTPException(status_code=status.HTTP_504_GATEWAY_TIMEOUT, detail="Connection timeout to upstream")
    except httpx.ReadTimeout:
        raise HTTPException(status_code=status.HTTP_504_GATEWAY_TIMEOUT, detail="Read timeout from upstream")
    except httpx.ConnectError as e:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"Connection error: {e}")
    except httpx.HTTPError as e:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"Upstream HTTP error: {e}")
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"Proxy error: {e}")

    async def response_body_generator() -> AsyncIterator[bytes]:
        async with upstream_response:
            async for chunk in upstream_response.aiter_bytes():
                yield chunk

    return StreamingResponse(
        response_body_generator(),
        status_code=upstream_response.status_code,
        headers=sanitize_response_headers(dict(upstream_response.headers)),
        media_type=upstream_response.headers.get("content-type"),
    )
