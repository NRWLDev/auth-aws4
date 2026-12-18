from __future__ import annotations

import datetime as dt
import typing as t
from dataclasses import dataclass

if t.TYPE_CHECKING:
    from httpx import Auth as HttpxAuth
else:
    try:
        from httpx import Auth as HttpxAuth
    except ImportError:  # pragma: no cover
        HttpxAuth = object

import aws4
import aws4.key_pair

if t.TYPE_CHECKING:
    import httpx


@dataclass(frozen=True)
class HttpxAWS4Auth(HttpxAuth):
    """AWS4-HMAC auth implementation for httpx."""

    key_pair: aws4.key_pair.KeyPair
    service: str
    region: str
    auth_schema: aws4.AuthSchema = aws4.AWSAuthSchema
    sign_payload: bool | None = None
    """Whether the signature covers the body; see aws4.sign_request."""

    @property
    def schema(self) -> aws4.AuthSchema:
        """Auth schema used to sign requests."""
        return self.auth_schema

    def auth_flow(self, request: "httpx.Request") -> t.Generator["httpx.Request", "httpx.Response", None]:  # noqa: UP037
        """Update the request, with signed headers."""
        date = dt.datetime.now(tz=dt.UTC)
        request.headers[f"{self.auth_schema.header_prefix}-date"] = aws4.to_amz_date(date)
        request.headers["host"] = request.url.netloc.decode("utf-8")

        aws4.sign_request(
            service_name=self.service,
            method=str(request.method),
            url=request.url,
            region=self.region,
            headers=request.headers,
            # Signed as bytes: binary bodies are valid, and httpx already sets the matching Content-Length.
            content=request.content,
            access_key_id=self.key_pair.access_key_id,
            secret_access_key=self.key_pair.secret_access_key,
            date=date,
            auth_schema=self.auth_schema,
            sign_payload=self.sign_payload,
        )

        yield request
