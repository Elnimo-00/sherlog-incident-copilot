"""Tiny JSON-over-HTTP helper (stdlib only)."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class ConnectorError(RuntimeError):
    pass


def get_json(
    base: str, path: str, params: dict[str, Any], headers: dict[str, str], timeout: float = 30
) -> Any:
    if not base.startswith(("http://", "https://")):
        raise ConnectorError(f"url must be http(s): {base!r}")
    url = base.rstrip("/") + path + "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"Accept": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as err:
        body = err.read(300).decode(errors="replace")
        raise ConnectorError(f"{base}{path}: HTTP {err.code} {body}") from err
    except (OSError, json.JSONDecodeError) as err:
        raise ConnectorError(f"{base}{path}: {err}") from err
