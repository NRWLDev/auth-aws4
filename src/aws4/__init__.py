from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import logging
import re
import typing as t
import urllib.parse
from dataclasses import dataclass

logger = logging.getLogger(__name__)

_MULTI_SPACE_REGEX = re.compile(r"( +)")
_AMZ_DATE_FORMAT = "%Y%m%dT%H%M%SZ"
UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD"
DEFAULT_MAX_DRIFT = dt.timedelta(seconds=5)

# Headers carrying credentials, redacted in debug logs.
_SENSITIVE_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie"})
_REDACTED = "<redacted>"


def _is_sensitive_header(name: str) -> bool:
    name = name.lower()
    return name in _SENSITIVE_HEADERS or name.endswith("-security-token")


def _redact_headers(headers: t.Mapping[str, str]) -> dict[str, str]:
    """Copy headers for logging, with credential carrying values redacted."""
    return {key: _REDACTED if _is_sensitive_header(key) else value for key, value in headers.items()}


def _redact_canonical_request(canonical_request: str) -> str:
    """Redact credential carrying header values (`name:value` lines) in a canonical request for logging."""
    lines = []
    for line in canonical_request.split("\n"):
        name, sep, _ = line.partition(":")
        lines.append(f"{name}:{_REDACTED}" if sep and _is_sensitive_header(name) else line)
    return "\n".join(lines)


class AWS4Exception(Exception):  # noqa: N818
    """Base class exception."""


class InvalidDateError(AWS4Exception):
    """Date drift detected."""


class MissingHeaderError(AWS4Exception):
    """Missing required header."""


class InvalidHeaderError(AWS4Exception):
    """Invalid header."""


class InvalidSignatureError(AWS4Exception):
    """Provided and generated signatures do not match."""


class UnsignedPayloadError(InvalidHeaderError):
    """Payload signature required, but the request was sent with an unsigned payload."""


@dataclass(frozen=True)
class AuthSchema:
    """Configuration for a supported schema."""

    algorithm: str
    header_prefix: str

    @property
    def schema(self) -> str:
        """Extract the algorithm prefix."""
        return self.algorithm.split("-")[0]


AWSAuthSchema = AuthSchema("AWS4-HMAC-SHA256", "x-amz")


class URL(t.Protocol):
    """Abstract definition of a URL object suitable for AWS4 signing."""

    @property
    def scheme(self) -> str:
        """Specified URL scheme for the request."""

    @property
    def query(self) -> str | bytes:
        """URL query component.

        The query component, that contains non-hierarchical data, that along with data
        in path component, identifies a resource in the scope of URI's scheme and
        network location.
        """

    @property
    def path(self) -> str:
        """The hierarchical path, such as the path to a file to download."""


@dataclass
class Challenge:
    """Components of a challenge for validation."""

    algorithm: str
    scope: str
    string_to_sign: str
    signature: str
    access_key_id: str | None = None


def _parse_authorization(authorization: str, supported_schemas: t.Collection[str]) -> tuple[str, str, str, str]:
    """Extract credentials from AWS4 authorization header."""
    auth_type, _, credentials = authorization.partition(" ")
    parts = credentials.split(", ")
    data = {}
    for part in parts:
        k, _, v = part.partition("=")
        data[k.lower()] = v

    if auth_type not in supported_schemas or any(k not in data for k in ["credential", "signedheaders", "signature"]):
        msg = "Invalid header format"
        raise InvalidHeaderError(msg)

    return auth_type, data["credential"], data["signedheaders"], data["signature"]


def _parse_credential(credential: str) -> tuple[str, str]:
    """Split a credential into its access key id and scope (`date/region/service/terminator`)."""
    access_key_id, _, scope = credential.partition("/")
    if not access_key_id or len(scope.split("/")) != 4:  # noqa: PLR2004
        msg = "Invalid credential scope"
        raise InvalidHeaderError(msg)

    return access_key_id, scope


def _parse_key_date(
    headers: t.Mapping[str, str],
    prefix: str = "x-amz",
    max_drift: dt.timedelta = DEFAULT_MAX_DRIFT,
) -> str:
    """Extract date header and check for drift/replay attacks."""
    key_date = headers.get(f"{prefix}-date")
    if key_date is None:
        msg = "Missing supported date header"
        raise MissingHeaderError(msg)

    try:
        header = dt.datetime.strptime(key_date, _AMZ_DATE_FORMAT).replace(tzinfo=dt.UTC)
    except ValueError as e:
        msg = "Invalid date header, expected YYYYMMDD'T'HHMMSS'Z'."
        raise InvalidDateError(msg) from e

    now = dt.datetime.now(dt.UTC)
    if abs(now - header) > max_drift:
        msg = "Replay/drift detected in date."
        raise InvalidDateError(msg)

    return key_date


def sha256_hash(data: bytes | str | None) -> str:
    """Compute SHA-256 of data and return hash as hex encoded value."""
    data = data or b""
    data_ = data.encode() if isinstance(data, str) else data
    return hashlib.sha256(data_).hexdigest()


def _hmac_hash_hex(
    key: bytes | bytearray,
    data: bytes,
) -> str:
    """Generate HMacSHA256 digest of given key and data."""
    hasher = hmac.new(key, data, hashlib.sha256)
    return hasher.hexdigest()


def _hmac_hash(
    key: bytes | bytearray,
    data: bytes,
) -> bytes:
    """Generate HMacSHA256 digest of given key and data."""
    hasher = hmac.new(key, data, hashlib.sha256)
    return hasher.digest()


def _quote(
    resource: str,
    safe: str = "/",
    encoding: str | None = None,
    errors: str | None = None,
) -> str:
    return urllib.parse.quote(
        resource,
        safe=safe,
        encoding=encoding,
        errors=errors,
    ).replace("%7E", "~")


def _to_utc(value: dt.datetime) -> dt.datetime:
    """Convert to UTC time if value is not naive."""
    return value.astimezone(dt.UTC).replace(tzinfo=None) if value.tzinfo else value


def to_amz_date(value: dt.datetime) -> str:
    """Format datetime into AMZ date formatted string."""
    return _to_utc(value).strftime(_AMZ_DATE_FORMAT)


def to_signer_date(value: dt.datetime) -> str:
    """Format datetime into SignatureV4 date formatted string."""
    return _to_utc(value).strftime("%Y%m%d")


# Headers left out of the signature when signing: added or changed by proxies and clients along the way.
_UNSIGNED_HEADERS = frozenset({"authorization", "user-agent", "accept", "accept-encoding", "connection"})


def _canonical_headers(headers: t.Mapping[str, str], signed_headers: str | None = None) -> tuple[str, str]:
    """Get canonical and signed headers.

    signed_headers selects the headers to include: None when signing, to sign every header except _UNSIGNED_HEADERS;
    the request's SignedHeaders when validating, to include exactly the headers the client signed.

    CanonicalHeaders -
        The request headers, that will be signed, and their values, separated by newline characters.
        Header names must use lowercase characters, must appear in alphabetical order,
        and must be followed by a colon (:). For the values, trim any leading or trailing spaces,
        convert sequential spaces to a single space, and separate the values for a multi-value header using commas.
        You must include the host header (HTTP/1.1) or the :authority header (HTTP/2),
        and any x-amz-* headers in the signature.
        You can optionally include other standard headers in the signature, such as content-type.

    SignedHeaders -
        The list of headers that you included in CanonicalHeaders, separated by semicolons (;).
        This indicates which headers are part of the signing process.
        Header names must use lowercase characters and must appear in alphabetical order.
    """
    selected = None if signed_headers is None else set(signed_headers.split(";"))
    canonical_headers = {}
    for key, values in headers.items():
        name = key.lower()
        if (name in _UNSIGNED_HEADERS) if selected is None else (name not in selected):
            continue
        values_ = values if isinstance(values, (list, tuple)) else [values]
        canonical_headers[name] = ",".join(_MULTI_SPACE_REGEX.sub(" ", value).strip() for value in values_)

    names = sorted(canonical_headers)
    return "\n".join(f"{name}:{canonical_headers[name]}" for name in names), ";".join(names)


def _generate_canonical_query_string(query: bytes | str) -> str:
    """Get canonical query string.

    CanonicalQueryString -
        The URL-encoded query string parameters, separated by ampersands (&). Percent-encode reserved characters,
        including the space character. Encode names and values separately.
        If there are empty parameters, append the equals sign to the parameter name before encoding.
        After encoding, sort the parameters alphabetically by key name.
        If there is no query string, use an empty string ("").
    """
    query = query or ""
    query_: str = query.decode() if isinstance(query, bytes) else query

    # The query arrives percent-encoded however the client chose to encode it: decode each name and value, then encode
    # them the SigV4 way (everything but unreserved characters, space as %20 and `+` as %2B).
    pairs = []
    for param in query_.split("&"):
        if not param:
            continue
        name, _, value = param.partition("=")
        pairs.append(
            (_quote(urllib.parse.unquote(name), safe="-_.~"), _quote(urllib.parse.unquote(value), safe="-_.~")),
        )

    return "&".join(f"{name}={value}" for name, value in sorted(pairs))


def _canonical_request_hash(
    method: str,
    url: URL,
    headers: t.Mapping[str, str],
    content_sha256: str,
    signed_headers: str | None = None,
) -> tuple[str, str]:
    r"""Get canonical request hash and signed headers.

    signed_headers is None when signing, and the request's SignedHeaders when validating; it is used unchanged in the
    canonical request, so headers the client signed but that are missing from the request fail validation.

    https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html

    Create a canonical request by concatenating the following strings, separated by newline characters.
    This helps ensure that the signature that you calculate and the signature that the server calculates can match.

        HTTPMethod
        CanonicalUri
        CanonicalQueryString
        CanonicalHeaders
        SignedHeaders
        HashedPayload

    HTTPMethod -
        The HTTP method.

    CanonicalUri -
        The URI-encoded version of the absolute path component URL
        (everything between the host and the question mark character (?) that starts the query string parameters).
        If the absolute path is empty, use a forward slash character (/).

    CanonicalQueryString -
        The URL-encoded query string parameters, separated by ampersands (&). Percent-encode reserved characters,
        including the space character. Encode names and values separately.
        If there are empty parameters, append the equals sign to the parameter name before encoding.
        After encoding, sort the parameters alphabetically by key name.
        If there is no query string, use an empty string ("").

    CanonicalHeaders -
        The request headers, that will be signed, and their values, separated by newline characters.
        Header names must use lowercase characters, must appear in alphabetical order,
        and must be followed by a colon (:). For the values, trim any leading or trailing spaces,
        convert sequential spaces to a single space, and separate the values for a multi-value header using commas.
        You must include the host header (HTTP/1.1) or the :authority header (HTTP/2),
        and any x-amz-* headers in the signature.
        You can optionally include other standard headers in the signature, such as content-type.

    SignedHeaders -
        The list of headers that you included in CanonicalHeaders, separated by semicolons (;).
        This indicates which headers are part of the signing process.
        Header names must use lowercase characters and must appear in alphabetical order.

    HashedPayload -
        A string created using the payload in the body of the HTTP request as input to a hash function.
        This string uses lowercase hexadecimal characters. If the payload is empty,
        use an empty string as the input to the hash function.

    CanonicalRequest =
      HTTPRequestMethod + '\n' +
      CanonicalURI + '\n' +
      CanonicalQueryString + '\n' +
      CanonicalHeaders + '\n\n' +
      SignedHeaders + '\n' +
      HashedPayload
    """
    canonical_headers, signed_headers_ = _canonical_headers(headers, signed_headers)
    signed_headers = signed_headers_ if signed_headers is None else signed_headers
    canonical_query_string = _generate_canonical_query_string(url.query)

    path = _quote(url.path or "/")

    canonical_request = (
        f"{method}\n{path}\n{canonical_query_string}\n{canonical_headers}\n\n{signed_headers}\n{content_sha256}"
    )
    logger.debug(_redact_canonical_request(canonical_request))

    return sha256_hash(canonical_request), signed_headers


def generate_challenge(  # noqa: PLR0913
    method: str,
    url: str | URL,
    headers: t.Mapping[str, str],
    content: str | bytes | None,
    supported_schemas: t.Sequence[AuthSchema] = (AWSAuthSchema,),
    *,
    require_signed_payload: bool = False,
    max_drift: dt.timedelta = DEFAULT_MAX_DRIFT,
) -> Challenge:
    """Generate a challenge from request components.

    Args:
    ----
        method: Http request method
        url: Full url being called (querystring included)
        headers: Http request headers, case insensitive multidict
        content: Http request content
        supported_schemas: Supported algorithm/header prefix settings.
        require_signed_payload: Reject requests sent with an unsigned payload (no content hash header, or
            UNSIGNED-PAYLOAD), so the signature always covers the body.
        max_drift: How far the request date may be from now, in either direction.

    Raises:
    ------
        MissingHeaderError: The Authorization or date header is missing.
        InvalidHeaderError: The Authorization header is malformed.
        UnsignedPayloadError: require_signed_payload is set and the payload is unsigned.
        InvalidDateError: The date header is malformed or outside max_drift.
    """
    if isinstance(url, str):
        url = urllib.parse.urlparse(url)
    _schemas = {as_.algorithm: as_ for as_ in supported_schemas}
    try:
        authorization = headers["Authorization"]
    except KeyError as e:
        msg = "Missing Authorization header"
        raise MissingHeaderError(msg) from e

    algorithm, credential, signed_headers, signature = _parse_authorization(
        authorization,
        list(_schemas.keys()),
    )
    auth_schema = _schemas[algorithm]

    unsigned = headers.get(f"{auth_schema.header_prefix}-content-sha256", UNSIGNED_PAYLOAD) == UNSIGNED_PAYLOAD
    if unsigned and require_signed_payload:
        msg = "Signed payload required"
        raise UnsignedPayloadError(msg)
    content_sha256 = UNSIGNED_PAYLOAD if unsigned else sha256_hash(content)

    access_key_id, scope = _parse_credential(credential)
    key_date = _parse_key_date(headers, auth_schema.header_prefix, max_drift)

    canonical_request_hash, _ = _canonical_request_hash(method, url, headers, content_sha256, signed_headers)

    string_to_sign = f"{auth_schema.algorithm}\n{key_date}\n{scope}\n{canonical_request_hash}"

    return Challenge(
        algorithm,
        scope,
        string_to_sign,
        signature,
        access_key_id,
    )


def generate_signing_key(
    secret_access_key: str,
    date: str,
    region: str,
    service_name: str,
    schema: str = "AWS4",
) -> bytes:
    """Generate a signing key.

    DateKey -
    HMAC-SHA256("AWS4" + <SecretAccessKey>, <yyyymmdd>)

    DateRegionKey -
    HMAC-SHA256(DateKey, <region>)

    DateRegionServiceKey -
    HMAC-SHA256(DateRegionKey, <service>)

    SigningKey -
    HMAC-SHA256(DateRegionServiceKey, "aws4_request")
    """
    date_key = _hmac_hash(
        (schema + secret_access_key).encode(),
        date.encode(),
    )
    date_region_key = _hmac_hash(date_key, region.encode())
    date_region_service_key = _hmac_hash(
        date_region_key,
        service_name.encode(),
    )
    return _hmac_hash(date_region_service_key, f"{schema.lower()}_request".encode())


def generate_signature(signing_key: bytes, string_to_sign: str) -> str:
    """Generate signature.

    Signature -
    Hex(HMAX-SHA256(SigningKey, StringToSign))
    """
    return _hmac_hash_hex(signing_key, string_to_sign.encode())


def validate_challenge(
    challenge: Challenge,
    secret_access_key: str,
    supported_schemas: t.Sequence[AuthSchema] = (AWSAuthSchema,),
) -> None:
    """Validate a provided challenge was signed by provided secret key.

    Args:
    ----
        challenge: Generated challenge for a request
        secret_access_key: Key pair private component
        supported_schemas: Supported algorithm/header prefix settings.

    Raises:
    ------
        InvalidSignatureError: Provided signature and generated signature do not match.
    """
    _schemas = {as_.algorithm: as_ for as_ in supported_schemas}
    auth_schema = _schemas[challenge.algorithm]
    date, region, service_name = challenge.scope.split("/")[:-1]
    signing_key = generate_signing_key(
        secret_access_key,
        date,
        region,
        service_name,
        auth_schema.schema,
    )

    signature_ = generate_signature(signing_key, challenge.string_to_sign)

    # Constant time comparison, so response timing does not reveal how much of a forged signature is correct. Compared
    # as bytes: compare_digest rejects str containing non-ASCII characters, and the signature comes from the request.
    if not hmac.compare_digest(signature_.encode(), challenge.signature.encode()):
        # The expected signature is not logged: it would be a valid signature for anyone reading the logs.
        logger.debug("Signature mismatch, string_to_sign: %s", challenge.string_to_sign)
        msg = "Invalid signature"
        raise InvalidSignatureError(msg)


def sign_request(  # noqa: PLR0913
    *,
    service_name: str,
    method: str,
    url: str | URL,
    region: str,
    headers: t.MutableMapping[str, str],
    content: str | bytes | None,
    access_key_id: str,
    secret_access_key: str,
    date: dt.datetime,
    auth_schema: AuthSchema = AWSAuthSchema,
    sign_payload: bool | None = None,
) -> t.MutableMapping[str, str]:
    """Sign request components with given access key pair.

    Args:
    ----
        service_name: Name of service being called
        method: Http request method
        url: Full url being called (querystring included)
        region: Service region
        headers: Http request headers, case insensitive multidict
        content: Http request content
        access_key_id: Key pair public component
        secret_access_key: Key pair private component
        date: Request date time
        auth_schema: Optional custom schema definition
        sign_payload: Whether the signature covers the payload. None (the default) signs it over http and sends
            UNSIGNED-PAYLOAD over https, as MinIO does; True always signs it, False never does.

    Returns:
    -------
        Original headers with Authorization injected.
    """
    if isinstance(url, str):
        url = urllib.parse.urlparse(url)
    logger.debug("url: %s", url)
    logger.debug("headers: %s", _redact_headers(headers))

    if sign_payload is None:
        sign_payload = url.scheme == "http"
    content_sha256 = sha256_hash(content) if sign_payload else UNSIGNED_PAYLOAD
    content_header = f"{auth_schema.header_prefix}-content-sha256"
    if content_header not in headers:
        headers[content_header] = content_sha256

    scope = f"{to_signer_date(date)}/{region}/{service_name}/{auth_schema.schema.lower()}_request"
    logger.debug("scope: %s", scope)

    canonical_request_hash, signed_headers = _canonical_request_hash(method, url, headers, content_sha256)
    string_to_sign = f"{auth_schema.algorithm}\n{to_amz_date(date)}\n{scope}\n{canonical_request_hash}"
    logger.debug("string_to_sign: %s", string_to_sign)

    signing_key = generate_signing_key(
        secret_access_key,
        to_signer_date(date),
        region,
        service_name,
        auth_schema.schema,
    )

    signature = generate_signature(signing_key, string_to_sign)

    headers["Authorization"] = (
        f"{auth_schema.algorithm} Credential={access_key_id}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
    return headers
