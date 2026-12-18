# Usage

For usage examples I will be using `httpx`, but any other python request
library should be similar.

## Validation

```python
from aws4 import generate_challenge, validate_challenge


def fetch_secret_access_key(access_key_id) -> str:
    return "my-secret-access-key"


challenge = generate_challenge(
    method=request.method,
    url=request.url,
    headers=request.headers,
    content=request.content,
)

secret_access_key = fetch_access_key(challenge.access_key_id)

validate_challenge(challenge, secret_access_key)
```

## Signing

An example of an httpx AWS4 request signing. As part of the sign_request method
the `Authorization` header is injected into `request.headers`

```
from datetime import datetime, timezone

import aws4


service = "s3"
region = "us-east-1"
access_key_id = "my-access-key-id"
secret_access_key = "my-secret-access-key"

def http_aws4_auth(request: httpx.Request):
    dt = datetime.now(tz=timezone.utc)
    request.headers["x-amz-date"] = aws4.to_amz_date(dt)
    request.headers["host"] = request.url.netloc.decode("utf-8")

    aws4.sign_request(
        service_name=service,
        method=request.method,
        url=request.url,
        region=region,
        headers=request.headers,
        content=request.content,  # bytes; httpx sets Content-Length
        access_key_id=access_key_id,
        secret_access_key=secret_access_key,
        date=dt,
    )

with httpx.Client() as client:
    r = client.request(
        url="http://localhost",
        auth=http_aws4_auth,
    )
```

## Payload signing

By default the payload is signed over `http`, and sent as `UNSIGNED-PAYLOAD`
over `https`, which matches how MinIO signs requests. Pass `sign_payload` to
`sign_request` (or `HttpxAWS4Auth`) to choose: `True` always signs the payload,
so the signature covers the body, and `False` never does.

```python
auth = HttpxAWS4Auth(key_pair, "s3", "us-east-1", sign_payload=True)
```

Validation accepts both. To reject unsigned payloads, so a captured request
cannot be replayed with a different body, pass `require_signed_payload=True`.
The request date may differ from the server's clock by 5 seconds by default;
`max_drift` changes that.

```python
import datetime as dt

challenge = generate_challenge(
    method=request.method,
    url=request.url,
    headers=request.headers,
    content=request.content,
    require_signed_payload=True,
    max_drift=dt.timedelta(seconds=30),
)
```

## Generate user keys

To generate user key pairs, `aws4.key_pair` provides some helpful utility functions.

```python
import aws4.key_pair

key_pair = aws4.key_pair.generate_key_pair()

ak = key_pair.access_key_id
sk = key_pair.secret_access_key
```
