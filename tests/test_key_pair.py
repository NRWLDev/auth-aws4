import string

from aws4 import key_pair

ALPHABET = set(string.ascii_uppercase + "234567")


def test_generate_secret_key():
    secret_access_key = key_pair.generate_secret_access_key()
    assert len(secret_access_key) == 40  # noqa: PLR2004


def test_generate_access_key_id():
    access_key_id = key_pair.generate_access_key_id()
    assert len(access_key_id) == 20  # noqa: PLR2004
    assert access_key_id.startswith("AKIA")
    assert set(access_key_id[4:]) <= ALPHABET


def test_generate_access_key_id_with_prefix():
    access_key_id = key_pair.generate_access_key_id(prefix="ABCD")
    assert len(access_key_id) == 20  # noqa: PLR2004
    assert access_key_id.startswith("ABCD")


def test_generate_access_key_id_uses_whole_alphabet():
    # The alphabet once repeated K and left out X.
    characters = set().union(*(key_pair.generate_access_key_id()[4:] for _ in range(500)))
    assert characters == ALPHABET


def test_generate_access_key_id_is_unique():
    assert len({key_pair.generate_access_key_id() for _ in range(100)}) == 100  # noqa: PLR2004


def test_generate_key_pair():
    kp = key_pair.generate_key_pair()
    assert len(kp.secret_access_key) == 40  # noqa: PLR2004
    assert kp.access_key_id.startswith("AKIA")


def test_generate_key_pair_with_prefix():
    kp = key_pair.generate_key_pair(prefix="ABCD")
    assert len(kp.secret_access_key) == 40  # noqa: PLR2004
    assert kp.access_key_id.startswith("ABCD")
