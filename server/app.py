"""aiohttp application factory (listeners are started only by main, not tests)."""

from __future__ import annotations

from typing import Any

from aiohttp import web

from server.service import ReportService


def create_app(service: ReportService) -> web.Application:
    app = web.Application(client_max_size=service.max_body_bytes)
    app["thm_service"] = service
    app.router.add_get("/v1/health/live", handle_health)
    app.router.add_post("/v1/reports", handle_reports)
    return app


async def handle_health(request: web.Request) -> web.Response:
    service: ReportService = request.app["thm_service"]
    # Fail closed at the HTTP edge if audit protection is unavailable.
    # Service handlers also gate; this keeps entry points consistent.
    if not service.audit.ready:
        return web.json_response({"ok": False, "error": "unavailable"}, status=503)
    result = await service.handle_health(
        health_header=request.headers.get("X-Health-Token"),
        remote_ip=_remote_ip(request),
    )
    return web.json_response(result.body, status=result.status)


async def handle_reports(request: web.Request) -> web.Response:
    service: ReportService = request.app["thm_service"]
    if not service.audit.ready:
        return web.json_response({"ok": False, "error": "unavailable"}, status=503)
    content_length = request.content_length
    # Read at most max_body_bytes + 1 to detect overflow without unbounded memory.
    body = await request.content.read(service.max_body_bytes + 1)
    result = await service.handle_report(
        remote_ip=_remote_ip(request),
        authorization=request.headers.get("Authorization"),
        device_id_header=request.headers.get("X-Device-Id"),
        body=body,
        content_length=content_length,
    )
    return web.json_response(result.body, status=result.status)


def _remote_ip(request: web.Request) -> str:
    peername = request.transport.get_extra_info("peername") if request.transport else None
    if peername and isinstance(peername, tuple) and peername:
        return str(peername[0])
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        # Not trusted in v1 Tailscale-direct deployments; ignore for auth decisions.
        pass
    return request.remote or "0.0.0.0"


def build_service_from_parts(**kwargs: Any) -> ReportService:
    return ReportService(**kwargs)
