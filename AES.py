import os
import stat
import argparse
import getpass
import ctypes
import struct
import hashlib
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PrivateFormat,
    PublicFormat,
    BestAvailableEncryption,
    load_pem_private_key,
    load_pem_public_key,
)
from cryptography.exceptions import InvalidSignature, InvalidTag

MAGIC = b"AESS"
VERSION = 3
CHUNK_SIZE = 64 * 1024
PADDING_BLOCK_SIZE = 4096
MAX_RECIPIENTS = 255

# Size
KEY_SIZE = 32
NONCE_SIZE = 12
GCM_TAG_SIZE = 16
KEY_ID_SIZE = 8
BLAKE2b_DIGEST_SIZE = 32
ED25519_SIG_SIZE = 64
HKDF_INFO = b"cryptostream-v3-dek-wrap"

# STRUCT
BASE_HEADER_FORMAT = ">4sB12s32sB"
BASE_HEADER_SIZE = struct.calcsize(BASE_HEADER_FORMAT)

SLOT_FORMAT = ">8s12s48s"
SLOT_SIZE = struct.calcsize(SLOT_FORMAT)

# File name
RECIPIENT_PRIVATE_FILE = "encryption_private.key"
RECIPIENT_PUBLIC_FILE = "encryption_public.key"
PRIVATE_KEY_FILE = "signing_private.key"
PUBLIC_KEY_FILE = "signing_public.key"


def pad_data(data_chunk: bytes, block_size: int = PADDING_BLOCK_SIZE) -> bytes:
    remainder = len(data_chunk) % block_size
    pad_len = block_size - remainder
    return data_chunk + b"\x80" + bytes(pad_len - 1)


def unpad_data(data_chunk: bytes) -> bytes:
    idx = data_chunk.rfind(b"\x80")
    if idx == -1:
        raise ValueError("Invalid padding: marker not found")
    if any(b != 0 for b in data_chunk[idx + 1:]):
        raise ValueError("Invalid padding: non-zero bytes after marker")
    return data_chunk[:idx]


def memory_cleaner(buffer: bytearray):
    if not isinstance(buffer, bytearray) or len(buffer) == 0:
        return
    ptr = ctypes.addressof(ctypes.c_char.from_buffer(buffer))
    ctypes.memset(ptr, 0, len(buffer))


def derive_chunk_nonce(base_nonce: bytes, chunk_index: int) -> bytes:
    base_int = int.from_bytes(base_nonce, byteorder="big")
    chunk_int = base_int ^ chunk_index
    return chunk_int.to_bytes(NONCE_SIZE, byteorder="big")


def atomic_write_secret(path: Path, data: bytes):
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except Exception:
        if path.exists():
            path.unlink()
        raise


def get_password_bytearray(prompt: str) -> bytearray:
    password_str = getpass.getpass(prompt)
    return bytearray(password_str.encode("utf-8"))

def generate_recipient_keys(priv_file: str = RECIPIENT_PRIVATE_FILE, pub_file: str = RECIPIENT_PUBLIC_FILE):
    private_path = Path(priv_file)
    public_path = Path(pub_file)

    if private_path.exists() or public_path.exists():
        raise FileExistsError("Encryption keys already exist. Remove old files first.")

    key_pwd1 = get_password_bytearray("Enter password for X25519 private key: ")
    key_pwd2 = get_password_bytearray("Repeat password: ")

    try:
        if len(key_pwd1) == 0 or key_pwd1 != key_pwd2:
            raise ValueError("Passwords do not match or empty")

        private_key = X25519PrivateKey.generate()
        public_key = private_key.public_key()

        private_bytes = private_key.private_bytes(
            encoding=Encoding.PEM,
            format=PrivateFormat.PKCS8,
            encryption_algorithm=BestAvailableEncryption(bytes(key_pwd1)),
        )
        public_bytes = public_key.public_bytes(
            encoding=Encoding.PEM,
            format=PublicFormat.SubjectPublicKeyInfo,
        )

        atomic_write_secret(private_path, private_bytes)
        public_path.write_bytes(public_bytes)
    finally:
        memory_cleaner(key_pwd1)
        memory_cleaner(key_pwd2)

    print(f"Encryption keys saved: {priv_file}, {pub_file}")


def compute_key_id(pub_key: X25519PublicKey) -> bytes:
    return hashlib.blake2b(pub_key.public_bytes(Encoding.Raw, PublicFormat.Raw), digest_size=KEY_ID_SIZE).digest()


def load_recipient_public_key(path: str) -> X25519PublicKey:
    pub_path = Path(path)
    if not pub_path.is_file():
        raise FileNotFoundError(f"Public key not found: {path}")

    key = load_pem_public_key(pub_path.read_bytes())
    if not isinstance(key, X25519PublicKey):
        raise TypeError(f"Not an X25519 public key: {path}")
    return key


def load_recipient_private_key(recipient_private_file: str = RECIPIENT_PRIVATE_FILE) -> X25519PrivateKey:
    priv_path = Path(recipient_private_file)
    if not priv_path.is_file():
        raise FileNotFoundError(f"Private key not found: {recipient_private_file}")

    if os.name == "posix":
        mode = stat.S_IMODE(priv_path.stat().st_mode)
        if mode != 0o600:
            print(f"Warning: insecure permissions ({oct(mode)}) for {recipient_private_file}. 0o600 is recommended.")

    key_pwd = get_password_bytearray("Enter private encryption key password: ")
    try:
        key = load_pem_private_key(priv_path.read_bytes(), bytes(key_pwd))
        if not isinstance(key, X25519PrivateKey):
            raise TypeError(f"Not an X25519 private key: {recipient_private_file}")
        return key
    finally:
        memory_cleaner(key_pwd)


def generate_signing_keys():
    priv_path = Path(PRIVATE_KEY_FILE)
    pub_path = Path(PUBLIC_KEY_FILE)

    if priv_path.exists() or pub_path.exists():
        raise FileExistsError("Signing keys already exist. Remove old files first.")

    key_pwd1 = get_password_bytearray("Enter password for Ed25519 private key: ")
    key_pwd2 = get_password_bytearray("Repeat password: ")

    try:
        if len(key_pwd1) == 0 or key_pwd1 != key_pwd2:
            raise ValueError("Passwords do not match or empty")

        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key()

        private_bytes = private_key.private_bytes(
            encoding=Encoding.PEM,
            format=PrivateFormat.PKCS8,
            encryption_algorithm=BestAvailableEncryption(bytes(key_pwd1)),
        )
        public_bytes = public_key.public_bytes(
            encoding=Encoding.PEM,
            format=PublicFormat.SubjectPublicKeyInfo,
        )

        atomic_write_secret(priv_path, private_bytes)
        pub_path.write_bytes(public_bytes)
    finally:
        memory_cleaner(key_pwd1)
        memory_cleaner(key_pwd2)

    print(f"Signing keys saved: {PRIVATE_KEY_FILE}, {PUBLIC_KEY_FILE}")


def load_private_key() -> Ed25519PrivateKey:
    priv_path = Path(PRIVATE_KEY_FILE)
    if not priv_path.is_file():
        raise FileNotFoundError(f"Signing private key not found: {PRIVATE_KEY_FILE}")

    if os.name == "posix":
        mode = stat.S_IMODE(priv_path.stat().st_mode)
        if mode != 0o600:
            print(f"Warning: insecure permissions ({oct(mode)}) for {PRIVATE_KEY_FILE}. 0o600 is recommended.")

    key_pwd = get_password_bytearray("Enter private signing key password: ")
    try:
        key = load_pem_private_key(priv_path.read_bytes(), password=bytes(key_pwd))
        if not isinstance(key, Ed25519PrivateKey):
            raise TypeError(f"Not an Ed25519 private key: {PRIVATE_KEY_FILE}")
        return key
    finally:
        memory_cleaner(key_pwd)


def load_public_key() -> Ed25519PublicKey:
    pub_path = Path(PUBLIC_KEY_FILE)
    if not pub_path.is_file():
        raise FileNotFoundError(f"Signing public key not found: {PUBLIC_KEY_FILE}")

    key = load_pem_public_key(pub_path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError(f"Not an Ed25519 public key: {PUBLIC_KEY_FILE}")
    return key


def derive_kek(shared_secret: bytearray, ephemeral_pub_bytes: bytes, recipient_pub_bytes: bytes) -> bytearray:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=ephemeral_pub_bytes + recipient_pub_bytes,
        info=HKDF_INFO,
    )
    return bytearray(hkdf.derive(bytes(shared_secret)))


def wrap_dek_for_recipient(dek: bytearray, eph_priv: X25519PrivateKey, recipient_pub: X25519PublicKey) -> bytes:
    key_id = compute_key_id(recipient_pub)
    eph_pub_bytes = eph_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    rec_pub_bytes = recipient_pub.public_bytes(Encoding.Raw, PublicFormat.Raw)

    shared_secret = bytearray(eph_priv.exchange(recipient_pub))
    kek = None

    try:
        kek = derive_kek(shared_secret, eph_pub_bytes, rec_pub_bytes)
        wrap_nonce = os.urandom(NONCE_SIZE)
        wrapped_dek = AESGCM(bytes(kek)).encrypt(wrap_nonce, bytes(dek), key_id)
        return struct.pack(SLOT_FORMAT, key_id, wrap_nonce, wrapped_dek)
    finally:
        memory_cleaner(shared_secret)
        if kek is not None:
            memory_cleaner(kek)


def unwrap_dek_for_recipient(slot_bytes: bytes, eph_pub_bytes: bytes, recipient_priv: X25519PrivateKey) -> bytearray:
    key_id, wrap_nonce, wrapped_dek = struct.unpack(SLOT_FORMAT, slot_bytes)
    eph_pub = X25519PublicKey.from_public_bytes(eph_pub_bytes)
    shared_secret = bytearray(recipient_priv.exchange(eph_pub))
    rec_pub_bytes = recipient_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    kek = None
    try:
        kek = derive_kek(shared_secret, eph_pub_bytes, rec_pub_bytes)
        try:
            plaintext_dek = AESGCM(bytes(kek)).decrypt(wrap_nonce, wrapped_dek, key_id)
        except InvalidTag:
            raise ValueError("Failed to unwrap DEK: wrong key or corrupted slot")
        return bytearray(plaintext_dek)
    finally:
        memory_cleaner(shared_secret)
        if kek is not None:
            memory_cleaner(kek)

def encrypt_file(input_file: str, output_file: str, recipient_pub_paths: list[str]):
    input_path = Path(input_file)
    output_path = Path(output_file)
    tmp_path = output_path.with_suffix(output_path.suffix + ".tmp")

    if not recipient_pub_paths:
        raise ValueError("No recipient keys provided")
    if len(recipient_pub_paths) > MAX_RECIPIENTS:
        raise ValueError(f"Too many recipients (max {MAX_RECIPIENTS})")
    if not input_path.is_file():
        raise FileNotFoundError(f"Input file not found: {input_file}")
    if input_path.resolve() == output_path.resolve():
        raise ValueError("Input and output paths must be different")

    recipient_pubs = []
    seen_ids = set()
    for path in recipient_pub_paths:
        key = load_recipient_public_key(path)
        key_id = compute_key_id(key)
        if key_id in seen_ids:
            raise ValueError(f"Duplicate recipient key: {path}")
        seen_ids.add(key_id)
        recipient_pubs.append(key)

    private_key = load_private_key()
    base_nonce = os.urandom(NONCE_SIZE)
    dek = bytearray(os.urandom(KEY_SIZE))
    eph_priv = X25519PrivateKey.generate()

    try:
        aes = AESGCM(bytes(dek))
        eph_pub = eph_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

        base_header = struct.pack(
            BASE_HEADER_FORMAT, MAGIC, VERSION, base_nonce, eph_pub, len(recipient_pubs)
        )

        slots = b"".join(wrap_dek_for_recipient(dek, eph_priv, pub) for pub in recipient_pubs)
        header = base_header + slots

        hasher = hashlib.blake2b(digest_size=BLAKE2b_DIGEST_SIZE)
        hasher.update(header)

        print(f"Encrypting for {len(recipient_pubs)} recipient(s)...")
        with open(input_path, "rb") as f_in, open(tmp_path, "wb") as f_out:
            f_out.write(header)
            chunk_index = 0

            while True:
                chunk = f_in.read(CHUNK_SIZE)
                is_last = len(f_in.peek(1)) == 0

                chunk_nonce = derive_chunk_nonce(base_nonce, chunk_index)
                aad = header + struct.pack(">Q?", chunk_index, is_last)

                if is_last:
                    chunk = pad_data(chunk)

                cipher_text = aes.encrypt(chunk_nonce, chunk, aad)
                length_prefix = struct.pack(">I", len(cipher_text))

                hasher.update(length_prefix)
                hasher.update(cipher_text)

                f_out.write(length_prefix)
                f_out.write(cipher_text)

                chunk_index += 1
                if is_last:
                    break

            signature = private_key.sign(hasher.digest())
            f_out.write(signature)
            f_out.flush()
            os.fsync(f_out.fileno())

        os.replace(tmp_path, output_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise
    finally:
        memory_cleaner(dek)

    print(f"Done. Saved to {output_file}")


def decrypt_file(input_file: str, output_file: str, recipient_priv_path: str = RECIPIENT_PRIVATE_FILE):
    encrypted_path = Path(input_file)
    output_path = Path(output_file)
    tmp_path = output_path.with_suffix(output_path.suffix + ".tmp")

    if not encrypted_path.is_file():
        raise FileNotFoundError(f"Encrypted file not found: {input_file}")
    if encrypted_path.resolve() == output_path.resolve():
        raise ValueError("Input and output paths must be different")

    file_size = encrypted_path.stat().st_size
    min_size = BASE_HEADER_SIZE + SLOT_SIZE + 4 + PADDING_BLOCK_SIZE + GCM_TAG_SIZE + ED25519_SIG_SIZE
    if file_size < min_size:
        raise ValueError("File is too small or corrupted")

    public_signing_key = load_public_key()
    dek = None

    try:
        with open(encrypted_path, "rb") as f_in:
            print("Verifying signature...")
            base_header = f_in.read(BASE_HEADER_SIZE)
            magic, version, base_nonce, eph_pub_bytes, recipient_count = struct.unpack(
                BASE_HEADER_FORMAT, base_header
            )

            if magic != MAGIC:
                raise ValueError("Invalid magic bytes")
            if version != VERSION:
                raise ValueError(f"Unsupported version: {version}")
            if recipient_count <= 0:
                raise ValueError("Invalid recipient count")

            slots_total_size = recipient_count * SLOT_SIZE
            full_header_size = BASE_HEADER_SIZE + slots_total_size
            if file_size < full_header_size + ED25519_SIG_SIZE:
                raise ValueError("File truncated in header")

            slots_data = f_in.read(slots_total_size)
            header = base_header + slots_data

            hasher = hashlib.blake2b(digest_size=BLAKE2b_DIGEST_SIZE)
            hasher.update(header)

            bytes_left = file_size - full_header_size - ED25519_SIG_SIZE

            while bytes_left > 0:
                len_bytes = f_in.read(4)
                if len(len_bytes) != 4:
                    raise ValueError("Unexpected EOF reading chunk length")
                bytes_left -= 4

                (chunk_len,) = struct.unpack(">I", len_bytes)
                if chunk_len < GCM_TAG_SIZE or chunk_len > bytes_left:
                    raise ValueError("Corrupted chunk length")

                cipher_text = f_in.read(chunk_len)
                if len(cipher_text) != chunk_len:
                    raise ValueError("Unexpected EOF reading chunk")
                bytes_left -= chunk_len

                hasher.update(len_bytes)
                hasher.update(cipher_text)

            signature = f_in.read(ED25519_SIG_SIZE)
            if len(signature) != ED25519_SIG_SIZE:
                raise ValueError("Missing signature")

            try:
                public_signing_key.verify(signature, hasher.digest())
            except InvalidSignature:
                raise ValueError("Invalid signature! File may be tampered with.")

            recipient_priv = load_recipient_private_key(recipient_priv_path)
            my_key_id = compute_key_id(recipient_priv.public_key())

            matched_slot = None
            for i in range(recipient_count):
                slot = slots_data[i * SLOT_SIZE : (i + 1) * SLOT_SIZE]
                if slot[:KEY_ID_SIZE] == my_key_id:
                    matched_slot = slot
                    break

            if matched_slot is None:
                raise ValueError("Access denied: no matching slot for your key")

            dek = unwrap_dek_for_recipient(matched_slot, eph_pub_bytes, recipient_priv)
            aes_key = AESGCM(bytes(dek))

            print("Decrypting...")
            f_in.seek(full_header_size)
            bytes_left = file_size - full_header_size - ED25519_SIG_SIZE

            with open(tmp_path, "wb") as output_f:
                chunk_index = 0
                while bytes_left > 0:
                    (chunk_len,) = struct.unpack(">I", f_in.read(4))
                    bytes_left -= 4

                    cipher_text = f_in.read(chunk_len)
                    bytes_left -= chunk_len

                    is_last = bytes_left == 0
                    chunk_nonce = derive_chunk_nonce(base_nonce, chunk_index)
                    aad = header + struct.pack(">Q?", chunk_index, is_last)

                    try:
                        plain_chunk = aes_key.decrypt(chunk_nonce, cipher_text, aad)
                    except InvalidTag:
                        raise ValueError(f"Decryption failed on chunk {chunk_index}")

                    if is_last:
                        plain_chunk = unpad_data(plain_chunk)

                    output_f.write(plain_chunk)
                    chunk_index += 1

                output_f.flush()
                os.fsync(output_f.fileno())

        os.replace(tmp_path, output_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise
    finally:
        if dek is not None:
            memory_cleaner(dek)

    print(f"Decrypted to {output_file}")


def main():
    parser = argparse.ArgumentParser(description="Multi-recipient file encryption utility")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("keygen", help="Generate Ed25519 signing keys")

    rec_parser = subparsers.add_parser("keygen-recipient", help="Generate X25519 recipient keys")
    rec_parser.add_argument("--priv", default=RECIPIENT_PRIVATE_FILE, help="Private key output path")
    rec_parser.add_argument("--pub", default=RECIPIENT_PUBLIC_FILE, help="Public key output path")

    enc_parser = subparsers.add_parser("encrypt", help="Encrypt and sign file")
    enc_parser.add_argument("input", help="Input file")
    enc_parser.add_argument("output", help="Output file")
    enc_parser.add_argument("-r", "--recipient", action="append", dest="recipient_keys", required=True, help="Recipient public key")

    dec_parser = subparsers.add_parser("decrypt", help="Verify and decrypt file")
    dec_parser.add_argument("input", help="Encrypted file")
    dec_parser.add_argument("output", help="Decrypted output file")
    dec_parser.add_argument("-k", "--key", default=RECIPIENT_PRIVATE_FILE, help="Recipient private key")

    args = parser.parse_args()

    try:
        if args.command == "keygen":
            generate_signing_keys()
        elif args.command == "keygen-recipient":
            generate_recipient_keys(args.priv, args.pub)
        elif args.command == "encrypt":
            encrypt_file(args.input, args.output, args.recipient_keys)
        elif args.command == "decrypt":
            decrypt_file(args.input, args.output, args.key)
    except Exception as e:
        print(f"Error: {e}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
