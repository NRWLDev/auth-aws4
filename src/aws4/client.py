from __future__ import annotations

import typing as t
from datetime import UTC, datetime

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


class HttpxAWS4Auth(HttpxAuth):  # noqa: PLW1641
    """AWS4-HMAC auth implementation for httpx."""

    def __init__(
        self,
        key_pair: aws4.key_pair.KeyPair,
        service: str,
        region: str,
        auth_schema: aws4.AuthSchema = aws4.AWSAuthSchema,
    ) -> None:
        self.key_pair = key_pair
        self.service = service
        self.region = region
        self.schema = auth_schema

    def auth_flow(self, request: "httpx.Request") -> t.Generator["httpx.Request", "httpx.Response", None]:  # noqa: UP037
        """Update the request, with signed headers."""
        dt = datetime.now(tz=UTC)
        request.headers[f"{self.schema.header_prefix}-date"] = aws4.to_amz_date(dt)
        request.headers["host"] = request.url.netloc.decode("utf-8")

        body = request.content.decode("utf-8")
        if body:
            request.headers["Content-Length"] = str(len(body))

        aws4.sign_request(
            service_name=self.service,
            method=str(request.method),
            url=request.url,
            region=self.region,
            headers=request.headers,
            content=body,
            access_key_id=self.key_pair.access_key_id,
            secret_access_key=self.key_pair.secret_access_key,
            date=dt,
            auth_schema=self.schema,
        )

        yield request

    def __eq__(self, other: object) -> bool:  # noqa: D105
        return isinstance(other, HttpxAWS4Auth) and other.key_pair == self.key_pair
