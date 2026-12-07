import pytest
import struct
import stat
import os
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

import AES as test_As


@pytest.fixture()
def signing_keys_env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    with patch("getpass.getpass", side_effect=["password1234", "password1234"]):
        test_As.generate_signing_keys()

    plain_file = tmp_path / "secret.txt"
    data = b"Confidential security payload"
    plain_file.write_bytes(data)

    enc_file = tmp_path / "encrypted.enc"
    dec_file = tmp_path / "decrypted.txt"

    return {
        "dir": tmp_path,
        "plain": plain_file,
        "enc": enc_file,
        "dec": dec_file,
        "data": data,
    }
@pytest.fixture()
def multi_recipient_env(signing_keys_env):

    env = signing_keys_env

    alice_private = env["dir"] / "alice_private.key"
    alice_public = env["dir"] / "alice_public.key"
    bob_private = env["dir"] / "bob_private.key"
    bob_public = env["dir"] / "bob_public.key"

    with patch("getpass.getpass", side_effect=["alice_password","alice_password"]):
        test_As.generate_recipient_keys(str(alice_private),str(alice_public))

    with patch("getpass.getpass", side_effect=["bob_password","bob_password"]):
        test_As.generate_recipient_keys(str(bob_private),str(bob_public))

    env.update({
                   "alice_private": alice_private,
                   "alice_public": alice_public,
                   "bob_private": bob_private,
                   "bob_public": bob_public,
                   
               })
    return env

def test_memory_cleaner():
    password = bytearray(b"password1234")
    test_As.memory_cleaner(password)
    assert password == bytearray(len(password))


def test_memory_cleaner_empty_buffer():
    password = bytearray(b"")
    test_As.memory_cleaner(password)
    assert password == bytearray()


def test_memory_cleaner_invalid_type():
    password = "password123"
    result = test_As.memory_cleaner(password)
    assert result is None

def test_derive_chunk_nonce():
    nonce = os.urandom(test_As.NONCE_SIZE)
    result = test_As.derive_chunk_nonce(nonce, 1)
    assert len(result) == test_As.NONCE_SIZE
    assert isinstance(result, bytes)


def test_derive_chunk_nonce_zero_index():
    nonce = os.urandom(test_As.NONCE_SIZE)
    result = test_As.derive_chunk_nonce(nonce, 0)
    assert result == nonce


def test_derive_chunk_nonce_invalid_index():
    with pytest.raises(TypeError):
        test_As.derive_chunk_nonce(os.urandom(test_As.NONCE_SIZE), "string")

def test_atomic_write_secret_success(tmp_path):
    secret_file = tmp_path / "private.key"
    data = b"secretData"

    test_As.atomic_write_secret(secret_file, data)

    assert secret_file.exists()
    assert secret_file.read_bytes() == data


def test_atomic_write_secret_permissions(tmp_path):
    secret_file = tmp_path / "private.key"
    data = b"secretData"

    test_As.atomic_write_secret(secret_file, data)

    assert stat.S_IMODE(secret_file.stat().st_mode) == 0o600

    
# GENERATE SIGNING KEYS
def test_generate_signing_keys_success(signing_keys_env):
    assert Path("signing_private.key").exists()
    assert Path("signing_public.key").exists()


def test_generate_signing_keys_already_exist(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    Path("signing_private.key").write_bytes(b"data")
    Path("signing_public.key").write_bytes(b"data")

    with pytest.raises(FileExistsError):
        test_As.generate_signing_keys()


def test_generate_signing_keys_password_mismatch(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ValueError):
        with patch("getpass.getpass", side_effect=["12345", "456gf"]):
            test_As.generate_signing_keys()


# LOAD PRIVATE KEY

def test_load_private_key_success(signing_keys_env):
    with patch("getpass.getpass", return_value="password1234"):
        result = test_As.load_private_key()

    public_key = test_As.load_public_key()

    assert result.public_key().public_bytes_raw() == public_key.public_bytes_raw()


def test_load_private_key_insecure_permissions(signing_keys_env, capsys):
    Path("signing_private.key").chmod(0o644)

    with patch("getpass.getpass", return_value="password1234"):
        test_As.load_private_key()

    captured = capsys.readouterr()
    assert "Warning: insecure permissions" in captured.out

    Path("signing_private.key").chmod(0o600)


def test_load_private_key_not_found(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    with pytest.raises(FileNotFoundError):
        test_As.load_private_key()


def test_load_private_key_corrupted(signing_keys_env):
    Path("signing_private.key").write_bytes(b"data")

    with patch("getpass.getpass", return_value="password1234"):
        with pytest.raises(ValueError):
            test_As.load_private_key()


# LOAD PUBLIC KEY

def test_load_public_key_success(signing_keys_env):
    result = test_As.load_public_key()

    actual_pem = result.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    assert actual_pem == Path("signing_public.key").read_bytes()

# pad_data and unpad_data
@pytest.mark.parametrize("size",[0,1,15,4095,4096,4097,8192])
def test_pad_and_unpad_boundary_size(size):
    raw = os.urandom(size)
    padded = test_As.pad_data(raw)

    assert len(padded) > len(raw)
    assert len(padded) % test_As.PADDING_BLOCK_SIZE == 0
    assert test_As.unpad_data(padded) == raw

def test_pad_data_exact_block_adds_full_padding_block():
    raw = b"1" * test_As.PADDING_BLOCK_SIZE
    padded = test_As.pad_data(raw)

    assert len(padded) == test_As.PADDING_BLOCK_SIZE * 2
    assert padded[test_As.PADDING_BLOCK_SIZE] == 0x80
    assert test_As.unpad_data(padded) == raw

def test_unpad_data_missing_marker():
    corrupted = b"\x00" * test_As.PADDING_BLOCK_SIZE
    
    with pytest.raises(ValueError, match="marker not found"):
        test_As.unpad_data(corrupted)

def test_unpad_data_non_zero_after_marker():

    padded = bytearray(test_As.pad_data(b"test", 64))

    padded[-1] = 0x01

    with pytest.raises(ValueError):
        test_As.unpad_data(padded)

def test_generate_and_load_recipient_keys_success(tmp_path,monkeypatch):

    monkeypatch.chdir(tmp_path)

    with patch("getpass.getpass", side_effect=["1234","1234"]):
        test_As.generate_recipient_keys()

    private_path = Path(test_As.RECIPIENT_PRIVATE_FILE)
    public_path = Path(test_As.RECIPIENT_PUBLIC_FILE)

    assert private_path.exists()
    assert public_path.exists()

    if os.name == "posix":
        assert stat.S_IMODE(private_path.stat().st_mode) == 0o600

    public_key = test_As.load_recipient_public_key(public_path)

    assert len(test_As.compute_key_id(public_key)) == test_As.KEY_ID_SIZE

def test_generate_recipient_keys_already_exist(tmp_path,monkeypatch):

    Path(test_As.RECIPIENT_PRIVATE_FILE).write_bytes(b"data")
    Path(test_As.RECIPIENT_PUBLIC_FILE).write_bytes(b"data")

    with pytest.raises(FileExistsError):
        test_As.generate_recipient_keys()

def test_load_recipient_public_key_wrong_type(signing_keys_env):

    with pytest.raises(TypeError, match="Not an X25519 public key"):
        test_As.load_recipient_public_key(test_As.PUBLIC_KEY_FILE)
    
def test_load_recipient_private_key_wrong_type(signing_keys_env):

    with patch("getpass.getpass", return_value="password1234"):
        with pytest.raises(TypeError, match="Not an X25519 private key"):
            test_As.load_recipient_private_key(test_As.PRIVATE_KEY_FILE)

def test_wrap_and_unwrap_dek_success():

    dek = bytearray(os.urandom(test_As.KEY_SIZE))
    expected = bytearray(dek)

    eph_private = X25519PrivateKey.generate()
    eph_public_bytes = eph_private.public_key().public_bytes_raw()

    alice_private_key = X25519PrivateKey.generate()
    alice_public_key = alice_private_key.public_key()

    slot = test_As.wrap_dek_for_recipient(dek,eph_private,alice_public_key)

    dek_result = test_As.unwrap_dek_for_recipient(slot,eph_public_bytes,alice_private_key)

    assert len(slot) == test_As.SLOT_SIZE
    assert expected == dek_result
    
def test_unwrap_dek_wrong_recipient_fails():

    dek = bytearray(os.urandom(test_As.KEY_SIZE))

    expected = bytearray(dek)

    eph_private = X25519PrivateKey.generate()
    eph_public = eph_private.public_key().public_bytes_raw()

    alice_private_key = X25519PrivateKey.generate()
    alice_public_key = alice_private_key.public_key()

    bob_private_key = X25519PrivateKey.generate()
    bob_public_key = bob_private_key.public_key()

    slot = test_As.wrap_dek_for_recipient(dek,eph_private,alice_public_key)

    with pytest.raises(ValueError, match="Failed to unwrap DEK"):
        test_As.unwrap_dek_for_recipient(slot,eph_public,bob_private_key)

def test_unwrap_dek_corrupted_slot_fails():

    dek = bytearray(os.urandom(test_As.KEY_SIZE))

    eph_private_key = X25519PrivateKey.generate()
    eph_public_key = eph_private_key.public_key().public_bytes_raw()
    
    alice_private_key = X25519PrivateKey.generate()
    alice_public_key = alice_private_key.public_key()

    slot = bytearray( test_As.wrap_dek_for_recipient(dek,eph_private_key,alice_public_key))

    slot[-1] ^= 0xFF

    with pytest.raises(ValueError, match="Failed to unwrap DEK"):
        test_As.unwrap_dek_for_recipient(slot,eph_public_key,alice_private_key)

# decrypt

def test_multi_recipient_encrypt_and_decrypt_both(multi_recipient_env):

    env = multi_recipient_env

    with patch("getpass.getpass", return_value="password1234"):
        test_As.encrypt_file(str(env["plain"]), str(env["enc"]), [str(env["alice_public"]), str(env["bob_public"])])

    alice_out = env["dir"] / "alice_decrypted.txt"

    with patch("getpass.getpass", return_value="alice_password"):
        test_As.decrypt_file(str(env["enc"]), str(alice_out), str(env["alice_private"]))

    assert alice_out.read_bytes() == env["data"]

    bob_out = env["dir"] / "bob_decrypt.txt"

    with patch("getpass.getpass", return_value="bob_password"):
        test_As.decrypt_file(str(env["enc"]), str(bob_out), str(env["bob_private"]))

    assert bob_out.read_bytes() == env["data"]

def test_encrypt_duplicate_recipients_rejected(multi_recipient_env):

    env = multi_recipient_env

    with pytest.raises(ValueError, match="Duplicate recipient key"):
        with patch("getpass.getpass", return_value="password1234"):
            test_As.encrypt_file(str(env["plain"]), str(env["enc"]), [str(env["alice_public"]), str(env["alice_public"])])

def test_encrypt_empty_recipients_rejected(multi_recipient_env):

    env = multi_recipient_env

    with pytest.raises(ValueError, match="No recipient keys"):
        with patch("getpass.getpass", return_value="password1234"):
            test_As.encrypt_file(str(env["plain"]), str(env["enc"]), [])

def test_padding_hides_exact_file_size(multi_recipient_env):

    env = multi_recipient_env

    small_file = env["dir"] / "small.txt"
    medium_file = env["dir"] / "medium.txt"

    small_file.write_bytes(b"a" * 10)
    medium_file.write_bytes(b"b" * 3500)

    small_enc = env["dir"] / "small.enc"
    medium_enc = env["dir"] / "medium.enc"

    with patch("getpass.getpass", return_value="password1234"):
        test_As.encrypt_file(str(small_file), str(small_enc), [str(env["alice_public"])])
        test_As.encrypt_file(str(medium_file), str(medium_enc), [str(env["alice_public"])])

    assert small_enc.stat().st_size == medium_enc.stat().st_size

def test_decrypt_access_denied_for_unauthorized_key(multi_recipient_env):

    env = multi_recipient_env

    with patch("getpass.getpass", return_value="password1234"):
        test_As.encrypt_file(str(env["plain"]), str(env["enc"]), [str(env["alice_public"])])

    alice_out = env["dir"] / "alice_decrypted.txt"

    with pytest.raises(ValueError, match="Access denied"):
        with patch("getpass.getpass", return_value="bob_password"):
            test_As.decrypt_file(str(env["enc"]), str(alice_out), str(env["bob_private"]))


def test_decrypt_fail_fast_on_tampered_signature(multi_recipient_env):
    env = multi_recipient_env

    with patch("getpass.getpass", return_value="password1234"):
        test_As.encrypt_file(str(env["plain"]), str(env["enc"]), [str(env["alice_public"])])

    raw = bytearray(env["enc"].read_bytes())
    raw[-1] ^= 0xFF
    env["enc"].write_bytes(raw)

    with patch("getpass.getpass") as pwd_mock:
        with pytest.raises(ValueError, match="Invalid signature"):
            test_As.decrypt_file(str(env["enc"]), str(env["dec"]), str(env["alice_private"]))

    pwd_mock.assert_not_called()
    assert not env["dec"].exists()


def test_decrypt_multiple_chunks_large_file(multi_recipient_env):
    env = multi_recipient_env

    large_data = os.urandom(test_As.CHUNK_SIZE * 2 + 123)
    env["plain"].write_bytes(large_data)

    with patch("getpass.getpass", return_value="password1234"):
        test_As.encrypt_file(str(env["plain"]),str(env["enc"]),[str(env["alice_public"]), str(env["bob_public"])],)

    with patch("getpass.getpass", return_value="bob_password"):
        test_As.decrypt_file(str(env["enc"]), str(env["dec"]), str(env["bob_private"]))

    assert env["dec"].read_bytes() == large_data
