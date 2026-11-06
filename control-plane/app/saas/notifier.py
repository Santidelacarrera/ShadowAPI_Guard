"""Alert fan-out: the operator-wide webhook (existing `ALERT_WEBHOOK_URL`) plus the tenant's own
Slack webhook when its plan includes Slack. Fire-and-forget, de-duplicated, never raises."""
import logging
import threading
import time
from urllib.parse import urlparse

from .. import notify
from . import plans

log = logging.getLogger("saas.notify")
_seen: dict[str, float] = {}
DEDUPE_SECONDS = 300
ALLOWED_SLACK_HOSTS = ("hooks.slack.com",)


def valid_slack_url(url: str) -> bool:
    """Only https URLs on Slack's webhook host: stops the setting from being used to make the server call arbitrary hosts."""
    u = urlparse(url)
    return u.scheme == "https" and u.hostname in ALLOWED_SLACK_HOSTS and not u.username and not u.password and u.port in (None, 443)


def emit(tenant: dict, kind: str, key: str, text: str) -> bool:
    k = f"{tenant['id']}:{kind}:{key}"
    now = time.time()
    if now - _seen.get(k, 0) < DEDUPE_SECONDS:
        return False
    _seen[k] = now
    message = f"[{tenant['id']}] {text}"
    notify.notify(f"{tenant['id']}:{kind}", key, message)
    url = tenant.get("slack_webhook_url")
    if url and plans.has_feature(tenant["plan"], "slack") and valid_slack_url(url):
        payload = {"text": f"[ShadowAPI Guard] {message}"}
        if notify._sender:      # synchronous under test
            notify._post(url, payload)
        else:
            threading.Thread(target=notify._post, args=(url, payload), daemon=True).start()
    return True


def reset() -> None:
    _seen.clear()
