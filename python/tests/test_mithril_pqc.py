import json
import pathlib

import pytest

import mithril_pqc as m

V = json.loads((pathlib.Path(__file__).resolve().parents[2] / "vectors" / "v1.json").read_text())
h = bytes.fromhex


def code(fn):
    try:
        fn()
    except m.MpqcError as e:
        return e.code
    return "accepted"


@pytest.mark.parametrize("v", V["vectors"], ids=lambda v: v["name"])
def test_positive_vector(v):
    assert V["spec_version"] == m.SPEC_VERSION
    kp = m.generate_key_pair(h(v["secret_key"]))
    assert kp.public_key.hex() == v["public_key"]
    assert m.public_key_from_secret_key(h(v["secret_key"])).hex() == v["public_key"]
    assert m.fingerprint_hex(kp.public_key) == v["fingerprint"]
    assert m.kem_decapsulate(h(v["kem_ciphertext"]), kp.secret_key).hex() == v["kem_shared_secret"]
    eseed = h(v["eseed"])
    env = m._seal_deterministic_from_mlkem(
        h(v["plaintext"]), h(v["aad"]), kp.public_key, h(v["kem_ciphertext"])[:1088], h(v["mlkem_shared_secret"]), eseed[32:]
    )
    assert env.hex() == v["envelope"]
    assert m.open(h(v["envelope"]), h(v["aad"]), kp.secret_key).hex() == v["plaintext"]
    assert m.open_json(v["envelope_json"], h(v["aad"]), kp.secret_key).hex() == v["plaintext"]
    assert m.open_json(json.dumps(v["envelope_json"]), h(v["aad"]), kp.secret_key).hex() == v["plaintext"]
    assert m.envelope_to_json(h(v["envelope"])) == v["envelope_json"]


@pytest.mark.parametrize("n", V["negative_open"], ids=lambda n: n["name"])
def test_negative_open(n):
    assert code(lambda: m.open(h(n["envelope"]), h(n["aad"]), h(n["secret_key"]))) == n["error"]


@pytest.mark.parametrize("n", V["negative_open_json"], ids=lambda n: n["name"])
def test_negative_open_json(n):
    assert code(lambda: m.open_json(n["json"], h(n["aad"]), h(n["secret_key"]))) == n["error"]


@pytest.mark.parametrize("n", V["negative_seal"], ids=lambda n: n["name"])
def test_negative_seal(n):
    assert code(lambda: m.seal(b"x", b"", h(n["public_key"]))) == n["error"]


def test_random_round_trip():
    kp = m.generate_key_pair()
    a = m.seal(b"secret", b"ctx", kp.public_key)
    b = m.encapsulate(b"secret", b"ctx", kp.public_key)
    assert a != b
    assert len(a) == m.HEADER_LENGTH + m.KEM_CIPHERTEXT_LENGTH + 6 + m.TAG_LENGTH
    assert m.open(a, b"ctx", kp.secret_key) == b"secret"
    assert m.decapsulate(b, b"ctx", kp.secret_key) == b"secret"
    assert m.open_json(m.seal_json(b"secret", b"ctx", kp.public_key), b"ctx", kp.secret_key) == b"secret"
    ct, ss = m.kem_encapsulate(kp.public_key)
    assert m.kem_decapsulate(ct, kp.secret_key) == ss


def test_bit_flips_rejected():
    kp = m.generate_key_pair()
    env = m.seal(b"bitflip", b"a", kp.public_key)
    for i in range(0, len(env), 7):
        e = bytearray(env)
        e[i] ^= 1 << (i % 8)
        assert code(lambda: m.open(bytes(e), b"a", kp.secret_key)) != "accepted", i


def test_duplicate_json_member_rejected():
    j = json.dumps(V["vectors"][1]["envelope_json"])
    assert code(lambda: m.envelope_from_json(j[:-1] + ',"v":1}')) == "format"


def test_secret_key_zeroize():
    kp = m.generate_key_pair()
    assert repr(kp.secret_key) == "SecretKey(..)"
    with kp.secret_key as sk:
        pass
    assert bytes(sk) == bytes(32)
    assert code(lambda: m.SecretKey(b"\x00" * 31)) == "invalid_key"


def test_base64url_strict():
    assert m.base64url_encode(b"foob") == "Zm9vYg"
    assert m.base64url_decode("Zm9vYg") == b"foob"
    assert code(lambda: m.base64url_decode("Zm9vYh")) == "format"
    assert code(lambda: m.base64url_decode("Zm9vYg==")) == "format"


X = json.loads((pathlib.Path(__file__).resolve().parents[2] / "vectors" / "xwing-draft-11.json").read_text())


@pytest.mark.parametrize("v", X["vectors"])
def test_xwing_draft_11_vector(v):
    # cryptography has no derandomized ML-KEM encapsulation, so check keygen and decapsulation.
    assert m.public_key_from_secret_key(h(v["sk"])).hex() == v["pk"]
    assert m.kem_decapsulate(h(v["ct"]), h(v["sk"])).hex() == v["ss"]
