"""Write-once storage for sealed ledger segments (any S3-compatible store with object
lock). A segment counts as stored only after the store itself reports a compliance lock
that nobody, the account's root included, can shorten: a plain bucket is refused."""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime


class StorageError(RuntimeError):
    """The store refused, did not answer, or does not lock what it is given."""


def _mac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


@dataclass(frozen=True)
class LockedStorage:
    endpoint: str
    bucket: str
    prefix: str
    access_key: str
    secret_key: str
    region: str = "us-east-1"
    timeout: float = 30.0

    def __repr__(self) -> str:  # never print the credential
        return f"LockedStorage({self.endpoint}/{self.bucket}/{self.prefix})"

    @classmethod
    def from_env(
        cls, env: Callable[[str], str | None], region: str | None = None
    ) -> LockedStorage | None:
        """``YUKTI_LEDGER_STORAGE=http(s)://host/bucket/prefix`` and its two keys. With
        regions the address must contain ``{region}``, so that no region's records are
        written to another region's bucket."""
        raw = (env("YUKTI_LEDGER_STORAGE") or "").strip()
        if not raw:
            return None
        if "{region}" in raw:
            raw = raw.replace("{region}", region or "default")
        url = urllib.parse.urlsplit(raw)
        bucket, _, prefix = url.path.strip("/").partition("/")
        access, secret = (env(f"YUKTI_LEDGER_STORAGE_{k}_KEY") or "" for k in ("ACCESS", "SECRET"))
        if url.scheme not in ("http", "https") or not url.netloc or not bucket:
            raise ValueError("YUKTI_LEDGER_STORAGE must be http(s)://host/bucket/prefix")
        if not access or not secret:
            raise ValueError("YUKTI_LEDGER_STORAGE needs YUKTI_LEDGER_STORAGE_ACCESS_KEY and "
                             "YUKTI_LEDGER_STORAGE_SECRET_KEY")
        return cls(f"{url.scheme}://{url.netloc}", bucket, prefix, access, secret)

    def key(self, name: str) -> str:
        return f"{self.prefix}/{name}" if self.prefix else name

    def _request(
        self, method: str, name: str, body: bytes = b"", extra: dict[str, str] | None = None
    ) -> tuple[int, dict[str, str], bytes]:
        url = urllib.parse.urlsplit(self.endpoint)
        path = f"/{self.bucket}/" + urllib.parse.quote(self.key(name), safe="/-_.~")
        now = datetime.now(UTC)
        stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        digest = hashlib.sha256(body).hexdigest()
        headers = {"host": url.netloc, "x-amz-content-sha256": digest, "x-amz-date": stamp,
                   **(extra or {})}
        signed = ";".join(sorted(headers))
        canonical = "\n".join([
            method, path, "", "".join(f"{h}:{headers[h]}\n" for h in sorted(headers)), signed, digest,
        ])
        scope = f"{day}/{self.region}/s3/aws4_request"
        to_sign = "\n".join([
            "AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest(),
        ])
        k = _mac(_mac(_mac(_mac(("AWS4" + self.secret_key).encode(), day), self.region), "s3"),
                 "aws4_request")
        headers["authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={self.access_key}/{scope}, SignedHeaders={signed}, "
            f"Signature={hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()}"
        )
        del headers["host"]
        kind = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
        conn = kind(url.netloc, timeout=self.timeout)
        try:
            conn.request(method, path, body=body if method == "PUT" else None, headers=headers)
            r = conn.getresponse()
            return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
        except (OSError, http.client.HTTPException) as exc:
            raise StorageError(f"{method} {self.key(name)}: {type(exc).__name__}: {exc}") from exc
        finally:
            conn.close()

    def put(self, name: str, body: bytes) -> dict[str, str]:
        """Store ``body`` and return where, once the store confirms it holds these bytes
        under a compliance lock. Repeating a put is safe: the name carries the content's
        hash, so a second one adds an identical version."""
        md5 = base64.b64encode(hashlib.md5(body, usedforsecurity=False).digest()).decode()
        status, headers, said = self._request("PUT", name, body, {"content-md5": md5})
        if status != 200:
            raise StorageError(f"PUT {self.key(name)}: {status} {said[:200]!r}")
        status, held, _ = self._request("HEAD", name)
        until = held.get("x-amz-object-lock-retain-until-date", "")
        if status != 200 or held.get("content-length") != str(len(body)):
            raise StorageError(f"{self.key(name)}: not readable back ({status})")
        if held.get("x-amz-object-lock-mode") != "COMPLIANCE" or not until:
            raise StorageError(
                f"{self.key(name)}: stored without a compliance lock; set default retention "
                f"on bucket {self.bucket!r}"
            )
        return {"key": self.key(name), "version": headers.get("x-amz-version-id", ""),
                "locked_until": until}

    def get(self, name: str) -> bytes:
        status, _, body = self._request("GET", name)
        if status != 200:
            raise StorageError(f"GET {self.key(name)}: {status}")
        return body
