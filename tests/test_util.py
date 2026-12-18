import datetime as dt
from unittest import mock

import multidict
import pytest

from aws4 import (
    AWS4Exception,
    InvalidDateError,
    InvalidHeaderError,
    _canonical_request_hash,
    _parse_authorization,
    _parse_credential,
    _parse_key_date,
)


def test_parse_authorization():
    authorization = "AWS4-HMAC-SHA256 Credential=AKIA0SYLV9QT8A6LKRD6/20230809/ksa/iam/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=297e52e0243a99ef3fd140f1c8a605593be6b742bd92b19a23acc97e0a2053bb"
    auth_type, credential, signed_headers, signature = _parse_authorization(authorization, ["AWS4-HMAC-SHA256"])
    assert auth_type == "AWS4-HMAC-SHA256"
    assert credential == "AKIA0SYLV9QT8A6LKRD6/20230809/ksa/iam/aws4_request"
    assert signed_headers == "host;x-amz-content-sha256;x-amz-date"
    assert signature == "297e52e0243a99ef3fd140f1c8a605593be6b742bd92b19a23acc97e0a2053bb"


@pytest.mark.parametrize(
    "authorization",
    [
        "",
        "Bearer bearer-token",
        "AWS4-HMAC-SHA256 SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=297e52e0243a99ef3fd140f1c8a605593be6b742bd92b19a23acc97e0a2053bb",
        "AWS4-HMAC-SHA256 Credential=AKIA0SYLV9QT8A6LKRD6/20230809/ksa/iam/aws4_request, Signature=297e52e0243a99ef3fd140f1c8a605593be6b742bd92b19a23acc97e0a2053bb",
        "AWS4-HMAC-SHA256 Credential=AKIA0SYLV9QT8A6LKRD6/20230809/ksa/iam/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date",
    ],
)
def test_parse_authorization_invalid_auth_type(authorization):
    with pytest.raises(InvalidHeaderError):
        _parse_authorization(authorization, ["AWS4-HMAC-SHA256"])


@pytest.mark.parametrize(
    "drift",
    [10, -10],
)
def test_parse_key_date_drift(drift):
    timestamp = (dt.datetime.now(dt.UTC) + dt.timedelta(seconds=drift)).strftime(
        "%Y%m%dT%H%M%SZ",
    )
    headers = multidict.CIMultiDict(
        [
            ("host", "localhost:9004"),
            ("x-amz-content-sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            ("x-amz-date", timestamp),
        ],
    )

    with pytest.raises(Exception, match=r"Replay/drift detected in date."):
        _parse_key_date(headers)


def test_parse_key_date_missing():
    headers = multidict.CIMultiDict(
        [
            ("host", "localhost:9004"),
            ("x-amz-content-sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        ],
    )

    with pytest.raises(Exception):  # noqa: B017, PT011
        _parse_key_date(headers)


def test_canonical_request_hash_signing():
    request_hash, signed_headers = _canonical_request_hash(
        "GET",
        mock.Mock(path="/a/path", query=b"foo=bar"),
        {"foo": "hello    world", "BaZ": "wut", "Authorization": "xxx"},  # pragma: no-spell-check
        "content-sha-256",
    )

    assert request_hash == "2a7fc799f682d7c56c49803400da06065ac615b78d592424902b44505fb57cc1"
    assert signed_headers == "baz;foo"


def test_canonical_request_hash_validating():
    request_hash, signed_headers = _canonical_request_hash(
        "GET",
        mock.Mock(path="/a/path", query=b"foo=bar"),
        {"foo": "hello    world", "BaZ": "wut", "Authorization": "xxx", "extra": "unsigned"},  # pragma: no-spell-check
        "content-sha-256",
        "baz;foo",
    )

    assert request_hash == "2a7fc799f682d7c56c49803400da06065ac615b78d592424902b44505fb57cc1"
    assert signed_headers == "baz;foo"


def test_canonical_request_hash_validating_missing_signed_header():
    # The client's SignedHeaders is used as sent, so a signed header missing from the request changes the hash.
    request_hash, signed_headers = _canonical_request_hash(
        "GET",
        mock.Mock(path="/a/path", query=b"foo=bar"),
        {"foo": "hello    world"},
        "content-sha-256",
        "baz;foo",
    )

    assert request_hash != "2a7fc799f682d7c56c49803400da06065ac615b78d592424902b44505fb57cc1"
    assert signed_headers == "baz;foo"


@pytest.mark.parametrize(
    "key_date",
    [
        pytest.param("garbage", id="garbage"),
        pytest.param("20230809T010203", id="no-timezone"),
        pytest.param("2023-08-09T01:02:03+00:00", id="iso-format"),
        pytest.param("", id="empty"),
    ],
)
def test_parse_key_date_invalid(key_date):
    with pytest.raises(InvalidDateError, match="Invalid date header"):
        _parse_key_date({"x-amz-date": key_date})


def test_parse_credential():
    assert _parse_credential("AKIA0SYLV9QT8A6LKRD6/20230809/ksa/iam/aws4_request") == (
        "AKIA0SYLV9QT8A6LKRD6",
        "20230809/ksa/iam/aws4_request",
    )


@pytest.mark.parametrize(
    "credential",
    [
        "bad",
        "AKIA0SYLV9QT8A6LKRD6",
        "AKIA0SYLV9QT8A6LKRD6/20230809/ksa",
        "AKIA0SYLV9QT8A6LKRD6/20230809/ksa/iam/aws4_request/extra",
        "/20230809/ksa/iam/aws4_request",
    ],
)
def test_parse_credential_invalid(credential):
    with pytest.raises(InvalidHeaderError, match="Invalid credential scope"):
        _parse_credential(credential)

    # Callers catching AWS4Exception (to return a 401/403) catch these too.
    assert issubclass(InvalidHeaderError, AWS4Exception)
    assert issubclass(InvalidDateError, AWS4Exception)
