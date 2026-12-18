import datetime as dt
from unittest import mock

import pytest
from freezegun import freeze_time

from aws4 import (
    AuthSchema,
    AWS4Exception,
    Challenge,
    InvalidDateError,
    InvalidHeaderError,
    InvalidSignatureError,
    MissingHeaderError,
    UnsignedPayloadError,
    generate_challenge,
    generate_signature,
    generate_signing_key,
    sign_request,
    validate_challenge,
)


@freeze_time("2023-08-09T01:02:03Z")
def test_generate_challenge():
    challenge = generate_challenge(
        method="PUT",
        url=mock.Mock(scheme="http", path="/my/path", query=b"foo=bar"),
        headers={
            "foo": "hello    world",
            "BaZ": "wut",  # pragma: no-spell-check
            "Authorization": "AWS4-HMAC-SHA256 Credential=access-key/20230809/ksa/service/aws4_request, SignedHeaders=baz;foo, Signature=342103018e8cccefa7bd30ec2f41cbb9f9c5e5c9e9e9b434b773b95dc7dd5cbc",
            "x-amz-date": "20230809T010203Z",
            "x-amz-content-sha256": "651c1a60e695ffb695a3eb972fe3a661c97d7fb573b8d0bbfb439a7879fd952e",
        },
        content=b"somecontent",
    )

    assert challenge.algorithm == "AWS4-HMAC-SHA256"
    assert challenge.access_key_id == "access-key"
    assert challenge.scope == "20230809/ksa/service/aws4_request"
    assert (
        challenge.string_to_sign
        == """AWS4-HMAC-SHA256
20230809T010203Z
20230809/ksa/service/aws4_request
651c1a60e695ffb695a3eb972fe3a661c97d7fb573b8d0bbfb439a7879fd952e"""
    )
    assert challenge.signature == "342103018e8cccefa7bd30ec2f41cbb9f9c5e5c9e9e9b434b773b95dc7dd5cbc"


@freeze_time("2023-08-09T01:02:03Z")
def test_generate_challenge_no_auth_header():
    with pytest.raises(MissingHeaderError):
        generate_challenge(
            method="PUT",
            url=mock.Mock(scheme="http", path="/my/path", query=b"foo=bar"),
            headers={
                "foo": "hello    world",
                "BaZ": "wut",  # pragma: no-spell-check
                "x-amz-date": "20230809T010203Z",
                "x-amz-content-sha256": "651c1a60e695ffb695a3eb972fe3a661c97d7fb573b8d0bbfb439a7879fd952e",
            },
            content=b"somecontent",
        )


@freeze_time("2023-08-09T01:02:03Z")
def test_generate_challenge_url_string():
    challenge = generate_challenge(
        method="PUT",
        url="http://localhost/my/path?foo=bar",
        headers={
            "foo": "hello    world",
            "BaZ": "wut",  # pragma: no-spell-check
            "Authorization": "AWS4-HMAC-SHA256 Credential=access-key/20230809/ksa/service/aws4_request, SignedHeaders=baz;foo, Signature=342103018e8cccefa7bd30ec2f41cbb9f9c5e5c9e9e9b434b773b95dc7dd5cbc",
            "x-amz-date": "20230809T010203Z",
            "x-amz-content-sha256": "651c1a60e695ffb695a3eb972fe3a661c97d7fb573b8d0bbfb439a7879fd952e",
        },
        content=b"somecontent",
    )

    assert challenge.algorithm == "AWS4-HMAC-SHA256"
    assert challenge.access_key_id == "access-key"
    assert challenge.scope == "20230809/ksa/service/aws4_request"
    assert (
        challenge.string_to_sign
        == """AWS4-HMAC-SHA256
20230809T010203Z
20230809/ksa/service/aws4_request
651c1a60e695ffb695a3eb972fe3a661c97d7fb573b8d0bbfb439a7879fd952e"""
    )
    assert challenge.signature == "342103018e8cccefa7bd30ec2f41cbb9f9c5e5c9e9e9b434b773b95dc7dd5cbc"


@freeze_time("2023-08-09T01:02:03Z")
def test_generate_challenge_custom_algorithm():
    challenge = generate_challenge(
        method="PUT",
        url=mock.Mock(scheme="http", path="/my/path", query=b"foo=bar"),
        headers={
            "foo": "hello    world",
            "BaZ": "wut",  # pragma: no-spell-check
            "Authorization": "CUSTOM4-HMAC-SHA256 Credential=access-key/20230809/ksa/service/cust4_request, SignedHeaders=baz;foo, Signature=342103018e8cccefa7bd30ec2f41cbb9f9c5e5c9e9e9b434b773b95dc7dd5cbc",
            "x-cust-date": "20230809T010203Z",
            "x-cust-content-sha256": "651c1a60e695ffb695a3eb972fe3a661c97d7fb573b8d0bbfb439a7879fd952e",
        },
        content=b"somecontent",
        supported_schemas=[AuthSchema("CUSTOM4-HMAC-SHA256", "x-cust")],
    )

    assert challenge.algorithm == "CUSTOM4-HMAC-SHA256"
    assert challenge.access_key_id == "access-key"
    assert challenge.scope == "20230809/ksa/service/cust4_request"
    assert (
        challenge.string_to_sign
        == """CUSTOM4-HMAC-SHA256
20230809T010203Z
20230809/ksa/service/cust4_request
651c1a60e695ffb695a3eb972fe3a661c97d7fb573b8d0bbfb439a7879fd952e"""
    )
    assert challenge.signature == "342103018e8cccefa7bd30ec2f41cbb9f9c5e5c9e9e9b434b773b95dc7dd5cbc"


@freeze_time("2023-08-09T01:02:03Z")
def test_generate_challenge_https():
    challenge = generate_challenge(
        method="PUT",
        url=mock.Mock(scheme="http", path="/my/path", query=b"foo=bar"),
        headers={
            "foo": "hello    world",
            "BaZ": "wut",  # pragma: no-spell-check
            "Authorization": "AWS4-HMAC-SHA256 Credential=access-key/20230809/ksa/service/aws4_request, SignedHeaders=baz;foo, Signature=f9a71a1bcce70ed6b1a27726f254fa400500821c81ab0e900f3df8c6278ca6a3",
            "x-amz-date": "20230809T010203Z",
            "x-amz-content-sha256": "UNSIGNED-PAYLOAD",
        },
        content=b"somecontent",
    )

    assert challenge.access_key_id == "access-key"
    assert challenge.scope == "20230809/ksa/service/aws4_request"
    assert (
        challenge.string_to_sign
        == """AWS4-HMAC-SHA256
20230809T010203Z
20230809/ksa/service/aws4_request
4728c2c554a0f3d622f903be4ab4f1f4586aaa446a853984e5a1a69d2b87b849"""
    )
    assert challenge.signature == "f9a71a1bcce70ed6b1a27726f254fa400500821c81ab0e900f3df8c6278ca6a3"


def test_validate_challenge():
    r = validate_challenge(
        Challenge(
            algorithm="AWS4-HMAC-SHA256",
            scope="20230809/ksa/service/aws4_request",
            string_to_sign="""AWS4-HMAC-SHA256
20230809T010203Z
20230809/ksa/service/aws4_request
651c1a60e695ffb695a3eb972fe3a661c97d7fb573b8d0bbfb439a7879fd952e""",
            signature="342103018e8cccefa7bd30ec2f41cbb9f9c5e5c9e9e9b434b773b95dc7dd5cbc",
        ),
        secret_access_key="secret-key",
    )

    assert r is None


def test_validate_challenge_custom_algorithm():
    r = validate_challenge(
        Challenge(
            algorithm="XXX4-HMAC-SHA256",
            scope="20230809/ksa/service/xxx4_request",
            string_to_sign="""XXX4-HMAC-SHA256
20230809T010203Z
20230809/ksa/service/xxx4_request
651c1a60e695ffb695a3eb972fe3a661c97d7fb573b8d0bbfb439a7879fd952e""",
            signature="2fad0489f8ff94db188cbad27aa2f8c52ee9873b91833cac67e529e7aecb49db",
        ),
        secret_access_key="secret-key",
        supported_schemas=[AuthSchema("XXX4-HMAC-SHA256", "x-xxx")],
    )

    assert r is None


@pytest.mark.parametrize(
    ("invalid_key"),
    [
        "scope",
        "string_to_sign",
        "signature",
        "secret_access_key",
    ],
)
def test_validate_challenge_invalid(invalid_key):
    kwargs = {
        "scope": "20230809/ksa/service/aws4_request",
        "string_to_sign": """AWS4-HMAC-SHA256
20230809T010203Z
20230809/ksa/service/aws4_request
651c1a60e695ffb695a3eb972fe3a661c97d7fb573b8d0bbfb439a7879fd952e""",
        "signature": "cf575a792cdda849ac5623947b863084f1e5a213eb46ab834a171f2fc72a7c09",
        "secret_access_key": "secret-key",
    }
    invalid_value = "invalid" if invalid_key != "scope" else "invalid/invalid/invalid/invalid"
    kwargs[invalid_key] = invalid_value

    secret_access_key = kwargs.pop("secret_access_key")
    challenge = Challenge(algorithm="AWS4-HMAC-SHA256", **kwargs)
    with pytest.raises(Exception, match="Invalid signature"):
        validate_challenge(challenge, secret_access_key)


@pytest.mark.parametrize(
    ("headers", "error"),
    [
        pytest.param(
            {
                "Authorization": "AWS4-HMAC-SHA256 Credential=bad, SignedHeaders=host;x-amz-date, Signature=abc",
                "x-amz-date": "20230809T010203Z",
            },
            InvalidHeaderError,
            id="credential-without-scope",
        ),
        pytest.param(
            {
                "Authorization": "AWS4-HMAC-SHA256 Credential=AKIA/20230809/ksa/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc",
                "x-amz-date": "garbage",
            },
            InvalidDateError,
            id="invalid-date",
        ),
        pytest.param(
            {
                "Authorization": "AWS4-HMAC-SHA256 Credential=AKIA/20230809/ksa/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc",
                "x-amz-date": "20230809T010203",
            },
            InvalidDateError,
            id="date-without-timezone",
        ),
    ],
)
def test_generate_challenge_malformed_headers(headers, error):
    with pytest.raises(error):
        generate_challenge(
            method="GET",
            url="http://localhost/path",
            headers={"host": "localhost", **headers},
            content=None,
        )


def test_validate_challenge_invalid_does_not_log_expected_signature(aws4_debug_logs):
    string_to_sign = """AWS4-HMAC-SHA256
20230809T010203Z
20230809/ksa/service/aws4_request
651c1a60e695ffb695a3eb972fe3a661c97d7fb573b8d0bbfb439a7879fd952e"""
    challenge = Challenge(
        algorithm="AWS4-HMAC-SHA256",
        scope="20230809/ksa/service/aws4_request",
        string_to_sign=string_to_sign,
        signature="0" * 64,
        access_key_id="AKIA0SYLV9QT8A6LKRD6",
    )
    with pytest.raises(Exception, match="Invalid signature"):
        validate_challenge(challenge, "secret-key")

    expected = generate_signature(
        generate_signing_key("secret-key", "20230809", "ksa", "service", "AWS4"),
        string_to_sign,
    )
    logs = aws4_debug_logs.getvalue()
    assert "Signature mismatch" in logs
    assert expected not in logs


def test_validate_challenge_non_ascii_signature():
    challenge = Challenge(
        algorithm="AWS4-HMAC-SHA256",
        scope="20230809/ksa/service/aws4_request",
        string_to_sign="AWS4-HMAC-SHA256\n20230809T010203Z\n20230809/ksa/service/aws4_request\nhash",
        signature="é" * 64,
    )
    with pytest.raises(Exception, match="Invalid signature"):
        validate_challenge(challenge, "secret-key")


def signed_headers(url, content, **kwargs):
    return sign_request(
        service_name="s3",
        method="PUT",
        url=url,
        region="us-east-1",
        headers={"host": "localhost", "x-amz-date": "20230809T010203Z"},
        content=content,
        access_key_id="AKIA0SYLV9QT8A6LKRD6",
        secret_access_key="secret-key",
        date=dt.datetime(2023, 8, 9, 1, 2, 3, tzinfo=dt.UTC),
        **kwargs,
    )


@pytest.mark.parametrize(
    ("url", "sign_payload", "expected"),
    [
        pytest.param("http://localhost/path", None, "signed", id="http-default"),
        pytest.param("https://localhost/path", None, "UNSIGNED-PAYLOAD", id="https-default"),
        pytest.param("https://localhost/path", True, "signed", id="https-signed"),
        pytest.param("http://localhost/path", False, "UNSIGNED-PAYLOAD", id="http-unsigned"),
    ],
)
def test_sign_request_sign_payload(url, sign_payload, expected):
    headers = signed_headers(url, b"content", sign_payload=sign_payload)

    expected = "ed7002b439e9ac845f22357d822bac1444730fbdb6016d3ec9432297b9ec9f73" if expected == "signed" else expected
    assert headers["x-amz-content-sha256"] == expected


@freeze_time("2023-08-09T01:02:03Z")
@pytest.mark.parametrize("require_signed_payload", [False, True])
def test_signed_payload_round_trip(require_signed_payload):
    headers = signed_headers("https://localhost/path", b"content", sign_payload=True)

    challenge = generate_challenge(
        method="PUT",
        url="https://localhost/path",
        headers=headers,
        content=b"content",
        require_signed_payload=require_signed_payload,
    )
    validate_challenge(challenge, "secret-key")


@freeze_time("2023-08-09T01:02:03Z")
def test_signed_payload_rejects_changed_body():
    headers = signed_headers("https://localhost/path", b"content", sign_payload=True)

    challenge = generate_challenge(method="PUT", url="https://localhost/path", headers=headers, content=b"changed")
    with pytest.raises(InvalidSignatureError):
        validate_challenge(challenge, "secret-key")


@freeze_time("2023-08-09T01:02:03Z")
def test_unsigned_payload_accepted_by_default():
    # MinIO style: https requests send UNSIGNED-PAYLOAD, and the body is not covered.
    headers = signed_headers("https://localhost/path", b"content")

    challenge = generate_challenge(method="PUT", url="https://localhost/path", headers=headers, content=b"changed")
    validate_challenge(challenge, "secret-key")


@freeze_time("2023-08-09T01:02:03Z")
@pytest.mark.parametrize("content_header", ["UNSIGNED-PAYLOAD", None])
def test_require_signed_payload_rejects_unsigned(content_header):
    headers = dict(signed_headers("https://localhost/path", b"content"))
    if content_header is None:
        del headers["x-amz-content-sha256"]

    with pytest.raises(UnsignedPayloadError, match="Signed payload required"):
        generate_challenge(
            method="PUT",
            url="https://localhost/path",
            headers=headers,
            content=b"content",
            require_signed_payload=True,
        )
    assert issubclass(UnsignedPayloadError, AWS4Exception)


@pytest.mark.parametrize(
    ("now", "max_drift", "valid"),
    [
        pytest.param("2023-08-09T01:02:08Z", None, True, id="default-at-limit"),
        pytest.param("2023-08-09T01:02:09Z", None, False, id="default-past-limit"),
        pytest.param("2023-08-09T01:01:57Z", None, False, id="default-past-limit-before"),
        pytest.param("2023-08-09T01:02:33Z", dt.timedelta(seconds=30), True, id="wider"),
        pytest.param("2023-08-09T01:02:34Z", dt.timedelta(seconds=30), False, id="wider-past-limit"),
        pytest.param("2023-08-09T01:02:04Z", dt.timedelta(0), False, id="none-allowed"),
    ],
)
def test_generate_challenge_max_drift(now, max_drift, valid):
    headers = signed_headers("http://localhost/path", b"content")
    kwargs = {} if max_drift is None else {"max_drift": max_drift}

    with freeze_time(now):
        if valid:
            generate_challenge(method="PUT", url="http://localhost/path", headers=headers, content=b"content", **kwargs)
        else:
            with pytest.raises(InvalidDateError, match="Replay/drift"):
                generate_challenge(
                    method="PUT",
                    url="http://localhost/path",
                    headers=headers,
                    content=b"content",
                    **kwargs,
                )
