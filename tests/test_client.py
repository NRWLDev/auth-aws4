import hashlib
from unittest import mock

import httpx
import pytest
from freezegun import freeze_time

import aws4
from aws4.client import HttpxAWS4Auth
from aws4.key_pair import KeyPair


def test_eq():
    kp1 = KeyPair("access-key-id", "secret-access-key")
    kp2 = KeyPair("access-key", "secret-access")
    auth1 = HttpxAWS4Auth(kp1, "service", "region")
    auth2 = HttpxAWS4Auth(KeyPair("access-key-id", "secret-access-key"), "service", "region")

    assert auth1 == auth2
    assert hash(auth1) == hash(auth2)
    assert auth1 != HttpxAWS4Auth(kp2, "service", "region")
    assert auth1 != HttpxAWS4Auth(kp1, "other-service", "region")
    assert auth1 != HttpxAWS4Auth(kp1, "service", "other-region")
    assert auth1 != HttpxAWS4Auth(kp1, "service", "region", aws4.AuthSchema("CUSTOM-HMAC-SHA256", "x-custom"))
    assert len({auth1, auth2}) == 1


def test_schema():
    schema = aws4.AuthSchema("CUSTOM-HMAC-SHA256", "x-custom")
    auth = HttpxAWS4Auth(KeyPair("access-key-id", "secret-access-key"), "service", "region", auth_schema=schema)

    assert auth.schema is schema


def sign(request: httpx.Request) -> httpx.Request:
    auth = HttpxAWS4Auth(KeyPair("access-key-id", "secret-access-key"), "service", "region")
    return next(auth.auth_flow(request))


def credential_header(signed_headers: str) -> str:
    return (
        "AWS4-HMAC-SHA256 Credential=access-key-id/20240102/region/service/aws4_request, "
        f"SignedHeaders={signed_headers}, Signature=signature"
    )


@freeze_time("2024-01-02T03:04")
def test_http_request(monkeypatch):
    monkeypatch.setattr(aws4, "generate_signature", mock.Mock(return_value="signature"))

    request = sign(httpx.Request("POST", "http://hostname/path", content=b"content"))

    assert dict(request.headers) == {
        "host": "hostname",
        "content-length": "7",
        "x-amz-date": "20240102T030400Z",
        "x-amz-content-sha256": "ed7002b439e9ac845f22357d822bac1444730fbdb6016d3ec9432297b9ec9f73",
        "authorization": credential_header("content-length;host;x-amz-content-sha256;x-amz-date"),
    }


@freeze_time("2024-01-02T03:04")
def test_https_request(monkeypatch):
    monkeypatch.setattr(aws4, "generate_signature", mock.Mock(return_value="signature"))

    request = sign(httpx.Request("GET", "https://hostname/path"))

    assert dict(request.headers) == {
        "host": "hostname",
        "x-amz-date": "20240102T030400Z",
        "x-amz-content-sha256": "UNSIGNED-PAYLOAD",
        "authorization": credential_header("host;x-amz-content-sha256;x-amz-date"),
    }


@freeze_time("2024-01-02T03:04")
def test_body_request(monkeypatch):
    monkeypatch.setattr(aws4, "generate_signature", mock.Mock(return_value="signature"))

    request = sign(httpx.Request("POST", "https://hostname/path", content=b"content"))

    assert dict(request.headers) == {
        "host": "hostname",
        "content-length": "7",
        "x-amz-date": "20240102T030400Z",
        "x-amz-content-sha256": "UNSIGNED-PAYLOAD",
        "authorization": credential_header("content-length;host;x-amz-content-sha256;x-amz-date"),
    }


@pytest.mark.parametrize(
    "content",
    [
        pytest.param("é".encode(), id="non-ascii"),
        pytest.param(b"\xff\xfe\x00binary", id="binary"),
    ],
)
@freeze_time("2024-01-02T03:04")
def test_body_bytes_are_signed_unchanged(content):
    request = sign(httpx.Request("POST", "http://hostname/path", content=content))

    # Content-Length counts bytes, and the signed payload hash is of the bytes sent.
    assert request.headers["content-length"] == str(len(content))
    assert request.headers["x-amz-content-sha256"] == hashlib.sha256(content).hexdigest()


@freeze_time("2024-01-02T03:04")
def test_sign_payload_over_https():
    auth = HttpxAWS4Auth(KeyPair("access-key-id", "secret-access-key"), "service", "region", sign_payload=True)
    request = next(auth.auth_flow(httpx.Request("POST", "https://hostname/path", content=b"content")))

    assert request.headers["x-amz-content-sha256"] == hashlib.sha256(b"content").hexdigest()
