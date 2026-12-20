from __future__ import annotations

import json
import logging
import urllib.request
from collections.abc import Callable

from lazarus import __version__
from lazarus.detection import Event

logger = logging.getLogger("lazarus.alerter")

WEBHOOK_TIMEOUT = 5.0
# Discord's edge refuses urllib's default agent ("Python-urllib/3.x") with a 403, error 1010.
USER_AGENT = f"lazarus/{__version__} (+https://github.com/omnifern/lazarus)"


def format_alert(event: Event) -> dict:
    inc = event.incident
    verb = "RESOLVED" if event.kind == "closed" else "FIRING"
    label = f"{inc.host}: {inc.type}" + (f" ({inc.target})" if inc.target else "")
    if event.kind == "opened" and inc.reason:
        label += f": {inc.reason}"
    return {
        "content": f"[{verb}] {label}",
        "reason": inc.reason,
        "host": inc.host,
        "type": inc.type,
        "target": inc.target,
        "state": event.kind,
    }


def _post(url: str, payload: dict, timeout: float) -> None:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
    )
    with urllib.request.urlopen(req, timeout=timeout):
        pass


def send_alert(
    webhook: str | None, payload: dict, poster: Callable = _post, timeout: float = WEBHOOK_TIMEOUT
) -> bool:
    if not webhook:
        logger.warning("no webhook configured; skipping alert: %s", payload.get("content"))
        return False
    try:
        poster(webhook, payload, timeout)
        return True
    except Exception as exc:
        logger.warning("failed to post alert: %s", exc)
        return False
