import pytest
import struct
import stat
import os
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization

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
def test_pad_and_upad_boundary_size(size):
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
