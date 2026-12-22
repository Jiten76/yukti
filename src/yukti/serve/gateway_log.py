"""Read a gateway's own log line from S3-compatible storage (ADR-0002 part 3).

Yukti checks an enforcement instruction against the gateway's independent record,
never against the gateway's acknowledgement alone (gateway-interface section 3 item 4).
The record is one JSON line per call, written to a compliance-locked bucket under an
identity the agent cannot assume (section 4). Yukti reads it with a read-only identity.

Requests are signed with AWS Signature Version 4 using the standard library; ``httpx``
is already a dependency. No other package is added.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import urllib.parse
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from xml.etree import ElementTree

import httpx

from yukti.core.identity import normalize_principal

_LOGS_ENV = "YUKTI_GATEWAY_LOGS"
_REGION_ENV = "YUKTI_GATEWAY_LOG_REGION"
#: One call's line is small; anything larger is not a gateway log line.
MAX_LINE_BYTES = 64 * 1024
#: A log object name as the gateway writes it: relative, no ``..``, plain characters.
_KEY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,511}")

#: ``log_object -> (line, None)`` or ``(None, why it could not be read)``
LogReader = Callable[[str], Awaitable[tuple[dict[str, Any] | None, str | None]]]
#: ``(prefix, delimiter) -> (keys, common prefixes, None)`` or ``([], [], why)``
#: (prefix, delimiter, modified_after) -> (keys, common prefixes, problem). ``modified_after``
#: (epoch seconds) keeps only objects the store says were written at or after it.
LogLister = Callable[[str, str | None, float | None], Awaitable[tuple[list[str], list[str], str | None]]]
#: objects one listing walks before it gives up (one agent, one target, one hour)
MAX_LIST_KEYS = 100_000


class GatewayLogConfigError(ValueError):
    """The gateway log configuration is malformed; the server refuses to start."""


def key_env_name(kind: str, relay: str) -> str:
    return f"YUKTI_GATEWAY_LOG_{kind}_" + re.sub(r"[^A-Z0-9]", "_", relay.upper())


def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


@dataclass(frozen=True)
class S3LogReader:
    """Reads ``<bucket>/<log_object>`` with SigV4. Never raises: a failure is returned
    as the reason the line could not be read."""

    endpoint: str
    bucket: str
    access_key: str
    secret_key: str
    region: str = "us-east-1"
    timeout: float = 5.0

    def __repr__(self) -> str:  # never print the credential
        return f"S3LogReader(endpoint={self.endpoint!r}, bucket={self.bucket!r})"

    def signed_headers(self, path: str, now: datetime, query: str = "") -> dict[str, str]:
        url = urllib.parse.urlsplit(self.endpoint)
        amz_date, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        payload_hash = hashlib.sha256(b"").hexdigest()
        headers = {"host": url.netloc, "x-amz-content-sha256": payload_hash, "x-amz-date": amz_date}
        signed = ";".join(sorted(headers))
        canonical = "\n".join([
            "GET", path, query, "".join(f"{h}:{headers[h]}\n" for h in sorted(headers)),
            signed, payload_hash,
        ])
        scope = f"{day}/{self.region}/s3/aws4_request"
        to_sign = "\n".join([
            "AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest(),
        ])
        k = _sign(_sign(_sign(_sign(("AWS4" + self.secret_key).encode(), day), self.region), "s3"),
                  "aws4_request")
        sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
        headers["authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={self.access_key}/{scope}, "
            f"SignedHeaders={signed}, Signature={sig}"
        )
        del headers["host"]
        return headers

    async def __call__(self, log_object: str) -> tuple[dict[str, Any] | None, str | None]:
        if not _KEY_RE.fullmatch(log_object) or ".." in log_object.split("/"):
            return None, "log object name rejected"
        path = "/" + self.bucket + "/" + urllib.parse.quote(log_object, safe="/-_.~")
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                r = await client.get(
                    self.endpoint.rstrip("/") + path,
                    headers=self.signed_headers(path, datetime.now(UTC)),
                )
        except httpx.HTTPError as exc:
            return None, f"log store unreachable ({type(exc).__name__})"
        if r.status_code != 200:
            return None, f"log store answered HTTP {r.status_code}"
        return parse_line(r.content)


    async def list_keys(
        self, prefix: str, delimiter: str | None, modified_after: float | None = None
    ) -> tuple[list[str], list[str], str | None]:
        """ListObjectsV2 under ``prefix``, following continuation tokens. With
        ``modified_after``, only objects whose LastModified is at or after it (an object
        with no readable LastModified is kept). Never raises."""
        if prefix and (not _KEY_RE.fullmatch(prefix) or ".." in prefix.split("/")):
            return [], [], "list prefix rejected"
        path = "/" + self.bucket
        keys: list[str] = []
        prefixes: list[str] = []
        token: str | None = None
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                while True:
                    params = {"list-type": "2", "prefix": prefix}
                    if delimiter:
                        params["delimiter"] = delimiter
                    if token:
                        params["continuation-token"] = token
                    query = "&".join(
                        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
                        for k, v in sorted(params.items())
                    )
                    r = await client.get(
                        f"{self.endpoint.rstrip('/')}{path}?{query}",
                        headers=self.signed_headers(path, datetime.now(UTC), query),
                    )
                    if r.status_code != 200:
                        return [], [], f"log store answered HTTP {r.status_code} to a listing"
                    entries, page_prefixes, token = parse_listing_entries(r.content)
                    keys.extend(k for k, t in entries
                                if modified_after is None or t is None or t >= modified_after)
                    prefixes.extend(page_prefixes)
                    if len(keys) > MAX_LIST_KEYS:
                        return [], [], f"listing holds more than {MAX_LIST_KEYS} objects"
                    if not token:
                        return keys, prefixes, None
        except httpx.HTTPError as exc:
            return [], [], f"log store unreachable ({type(exc).__name__})"
        except ValueError as exc:  # parse_listing_entries turns XML errors into ValueError
            return [], [], f"listing is not readable ({exc})"


def parse_listing(body: bytes) -> tuple[list[str], list[str], str | None]:
    """Keys, common prefixes and the next continuation token of a ListObjectsV2 page.
    Raises ``ValueError`` on anything that is not a readable listing."""
    entries, prefixes, token = parse_listing_entries(body)
    return [k for k, _ in entries], prefixes, token


def parse_listing_entries(body: bytes) -> tuple[list[tuple[str, float | None]], list[str], str | None]:
    """Like :func:`parse_listing`, with each key's LastModified (epoch seconds, or
    ``None`` when absent or unreadable)."""
    if b"<!DOCTYPE" in body or b"<!ENTITY" in body:
        raise ValueError("listing carries a document type declaration")
    try:
        root = ElementTree.fromstring(body)
    except ElementTree.ParseError as exc:
        raise ValueError(f"listing is not XML ({exc})") from exc
    ns = root.tag[: root.tag.index("}") + 1] if root.tag.startswith("{") else ""
    entries: list[tuple[str, float | None]] = []
    for item in root.iter(f"{ns}Contents"):
        t = item.findtext(f"{ns}LastModified")
        when: float | None = None
        if t:
            try:
                when = datetime.fromisoformat(t.strip().replace("Z", "+00:00")).timestamp()
            except ValueError:
                when = None
        entries.append((item.findtext(f"{ns}Key") or "", when))
    prefixes = [cp.findtext(f"{ns}Prefix") or "" for cp in root.iter(f"{ns}CommonPrefixes")]
    truncated = (root.findtext(f"{ns}IsTruncated") or "").strip().lower() == "true"
    token = root.findtext(f"{ns}NextContinuationToken") if truncated else None
    if truncated and not token:
        raise ValueError("truncated listing without a continuation token")
    return entries, prefixes, token


def parse_line(body: bytes) -> tuple[dict[str, Any] | None, str | None]:
    if len(body) > MAX_LINE_BYTES:
        return None, "log object is too large to be one line"
    lines = [ln for ln in body.splitlines() if ln.strip()]
    if len(lines) != 1:
        return None, f"log object holds {len(lines)} lines, expected 1"
    try:
        line = json.loads(lines[0])
    except ValueError:
        return None, "log line is not JSON"
    if not isinstance(line, dict):
        return None, "log line is not an object"
    return line, None


def parse_log_readers(
    raw: str, env: Mapping[str, str], relays: set[str] | frozenset[str]
) -> dict[str, LogReader]:
    """Parse ``YUKTI_GATEWAY_LOGS`` (``relay=http(s)://host:port/bucket,...``), with each
    relay's read-only identity in ``YUKTI_GATEWAY_LOG_ACCESS_KEY_<RELAY>`` and
    ``YUKTI_GATEWAY_LOG_SECRET_KEY_<RELAY>``. ``relays`` are the instruction targets."""
    out: dict[str, LogReader] = {}
    region = env.get(_REGION_ENV, "").strip() or "us-east-1"
    for entry in raw.split(","):
        if not entry.strip():
            continue
        relay, sep, url = entry.strip().partition("=")
        name = normalize_principal(relay)
        m = re.fullmatch(r"(https?://[^\s/]+)/([a-z0-9][a-z0-9.-]{1,62})/?", url.strip())
        if not sep or not name or m is None:
            raise GatewayLogConfigError(
                f"gateway log {entry.strip()!r} is not 'relay=http(s)://host[:port]/bucket'"
            )
        if name in out:
            raise GatewayLogConfigError(f"gateway log for {name!r} is listed twice")
        if name not in relays:
            raise GatewayLogConfigError(
                f"gateway log {name!r} names a relay that takes no instructions"
            )
        access = env.get(key_env_name("ACCESS_KEY", name), "").strip()
        secret = env.get(key_env_name("SECRET_KEY", name), "").strip()
        if not access or not secret:
            raise GatewayLogConfigError(
                f"gateway log {name!r} needs {key_env_name('ACCESS_KEY', name)} and "
                f"{key_env_name('SECRET_KEY', name)}"
            )
        out[name] = S3LogReader(m.group(1), m.group(2), access, secret, region)
    return out


def parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo is not None else t.replace(tzinfo=UTC)
