import os
import stat
import argparse
import getpass
import ctypes
import struct
import hashlib
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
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
CHUNK_SIZE = 64 * 1024  # 64 KB
PADDING_BLOCK_SIZE = 4096 # 4 KB
MAX_RECIPIENTS = 255

# Size
KEY_SIZE = 32
NONCE_SIZE = 12
GCM_TAG_SIZE = 16
X25519_KEY_SIZE = 32
KEY_ID_SIZE = 8
BLAKE2b_DIGEST_SIZE = 32
ED25519_SIG_SIZE = 64
WRAPPED_DEK_SIZE = KEY_SIZE + GCM_TAG_SIZE
HKDF_INFO = b"cryptostream-v3-dek-wrap"

# STRUCT
BASE_HEADER_FORMAT = ">4sB12s32sB"
BASE_HEADER_SIZE = struct.calcsize(BASE_HEADER_FORMAT)

SLOT_FORMAT = ">8s12s48s"
SLOT_SIZE = struct.calcsize(SLOT_FORMAT)

#File name
RECIPIENT_PRIVATE_FILE = "encryption_private.key"
RECIPIENT_PUBLIC_FILE = "encryption_public.key" 

PRIVATE_KEY_FILE = "signing_private.key"
PUBLIC_KEY_FILE = "signing_public.key"


# ==========================================
# HELPER FUNCTIONS AND SECURITY
# ==========================================

def pad_data(data_chunk: bytes, block_size: int = PADDING_BLOCK_SIZE) -> bytes:

    remainder = len(data_chunk) % block_size
    
    pad_len = block_size - remainder

    return data_chunk + b"\x80" + bytes(pad_len - 1)

def unpad_data(data_chunk: bytes) -> bytes:
    
    idx = data_chunk.rfind(b"\x80")

    if idx == -1:
        raise ValueError("Invalid padding")
    if any(b != 0 for b in data_chunk[idx + 1:]):
        raise ValueError("Invalid padding")

    return data_chunk[:idx]

def generate_recipient_keys() -> None:

        private_path = Path(RECIPIENT_PRIVATE_FILE)
        public_path = Path(RECIPIENT_PUBLIC_FILE)

        if private_path.exists() or public_path.exists():
            raise ValueError("Encryption keys already exist. Delete or move the old ones first.")

        key_pwd1 = get_password_bytearray("Enter a password to protect the X25519 private key")
        key_pwd2 = get_password_bytearray("Repead password")

        try:
            if key_pwd1 != key_pwd2 or len(key_pwd1) == 0:
                raise ValueError("Key password do not match or are empty.")

            private_key = X25519PrivateKey.generate()
            public_key = private_key.public_key()

            private_bytes = private_key.private_bytes(
                encoding = Encoding.PEM,
                format = PrivateFormat.PKCS8,
                encryption_algorithm= BestAvailableEncryption(bytes(key_pwd1))
            )
            public_bytes = public_key.public_bytes(
                encoding= Encoding.PEM,
                format= PublicFormat.SubjectPublicKeyInfo
            )

            atomic_write_secret(private_path,private_bytes)
            public_path.write_bytes(public_bytes)
        finally:
            memory_cleaner(key_pwd1)
            memory_cleaner(key_pwd2)

        print("[+] Encryption keys successfully generated")

def compute_key_id(pub_key: X25519PublicKey) -> bytes:

    return hashlib.blake2b(pub_key.public_bytes(Encoding.Raw, PublicFormat.Raw),digest_size=KEY_ID_SIZE).digest()

def load_recipient_public_key(path: str) -> X25519PublicKey:

    pub_path = Path(path)

    if not pub_path.exists():
        raise FileNotFoundError("Recipient public key '{path}' not found")

    key = load_pem_public_key(pub_path.read_bytes())

    if not isinstance(key,X25519PublicKey):
        raise TypeError("Key '{path}' is not a valid x25519 public key")
    
    return key

def load_recipient_private_key(recipient_private_file: str = RECIPIENT_PRIVATE_FILE) -> X25519PrivateKey:

    priv_path = Path(recipient_private_file)

    if not priv_path.exists():
        raise FileNotFoundError("Recipient private key '{path}' not found")

    if os.name == "posix":
        mode = stat.S_IMODE(priv_path.stat().st_mode)
        if mode != 0o600:
            print("[!] Warning: insecure permissions ({oct(mode)}) for {path}. 0o600 is recommended.")

    key_pwd = get_password_bytearray("Enter the private encryption key password")

    try:
        key_data = priv_path.read_bytes()
        key = load_pem_private_key(key_data,bytes(key_pwd))

        if not isinstance(key,X25519PrivateKey):
            raise TypeError("Key '{path}' is not a valid X25519 private key")
        return key
    finally:
        memory_cleaner(key_pwd)
    

def memory_cleaner(buffer: bytearray) -> None:
    """Clears the contents of a bytearray in memory."""
    if not isinstance(buffer, bytearray) or len(buffer) == 0:
        return
    ptr = ctypes.addressof(ctypes.c_char.from_buffer(buffer))
    ctypes.memset(ptr, 0, len(buffer))


def derive_chunk_nonce(base_nonce: bytes, chunk_index: int) -> bytes:
    """Generates a unique nonce for each chunk based on the base nonce and index."""
    base_int = int.from_bytes(base_nonce, byteorder="big")
    chunk_int = base_int ^ chunk_index
    return chunk_int.to_bytes(NONCE_SIZE, byteorder="big")


def atomic_write_secret(path: Path, data: bytes) -> None:
    """Atomically writes a secret file with 0o600 permissions."""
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
    """Securely prompts for a password and returns it as a mutable bytearray."""
    password_str = getpass.getpass(prompt)
    return bytearray(password_str.encode("utf-8"))

def generate_signing_keys() -> None:

    priv_path = Path(PRIVATE_KEY_FILE)
    pub_path = Path(PUBLIC_KEY_FILE)

    if priv_path.exists() or pub_path.exists():
        raise FileExistsError("Keys already exist. Delete or move the old ones before generating new keys.")

    key_pwd1 = get_password_bytearray("Enter a password to protect the Ed25519 private key: ")
    key_pwd2 = get_password_bytearray("Repeat password: ")

    try:
        if len(key_pwd1) == 0 or key_pwd1 != key_pwd2:
            raise ValueError("Key passwords do not match or are empty.")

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

    print("[+] Keys successfully generated:")
    print(f"    Private key: {PRIVATE_KEY_FILE}")
    print(f"    Public key: {PUBLIC_KEY_FILE}")

def derive_kek(
    shared_secret: bytearray,
    ephemeral_pub_bytes: bytes,
    recipient_pub_bytes: bytes
    ) -> bytearray:
        
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=KEY_SIZE,
            salt=ephemeral_pub_bytes + recipient_pub_bytes,
            info=HKDF_INFO
        )
        return bytearray(hkdf.derive(bytes(shared_secret)))

def wrap_dek_for_recipient(
    dek: bytearray,
    ephermial_priv: X25519PrivateKey,
    recipient_pub: X25519PublicKey
    ) -> bytes:

        key_id = compute_key_id(recipient_pub)
        eph_pub_bytes = ephermial_priv.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        rec_pub_bytes = recipient_pub.public_bytes(Encoding.Raw,PublicFormat.Raw)

        shared_secret = bytearray(ephermial_priv.exchange(recipient_pub))

        kek = None

        try:
            kek = derive_kek(shared_secret,eph_pub_bytes,rec_pub_bytes)
            wrap_nonce = os.urandom(NONCE_SIZE)
            wrapped_dek = AESGCM(bytes(kek)).encrypt(wrap_nonce,bytes(dek),key_id)
            return struct.pack(SLOT_FORMAT,key_id,wrap_nonce,wrapped_dek)
        finally:
            memory_cleaner(shared_secret)
            if kek is not None:
                memory_cleaner(kek)

def unwrap_dek_for_recipient(
    slot_bytes: bytes,
    eph_pub_bytes: bytes,
    recipient_priv: X25519PrivateKey
    ) -> bytearray:

        key_id, wrap_nonce,wrapped_dek = struct.unpack(SLOT_FORMAT,slot_bytes)
        eph_pub = X25519PublicKey.from_public_bytes(eph_pub_bytes)
        shared_secret = bytearray(recipient_priv.exchange(eph_pub))
        rec_pub_bytes = recipient_priv.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)

        kek = None
        try:
            kek = derive_kek(shared_secret,eph_pub_bytes,rec_pub_bytes)
            plaintext_dek = AESGCM(bytes(kek)).decrypt(wrap_nonce,wrapped_dek,key_id)
            return bytearray(plaintext_dek)

        finally:
            memory_cleaner(shared_secret)
            if kek is None:
                memory_cleaner(kek)
            

def load_private_key() -> Ed25519PrivateKey:

    priv_path = Path(PRIVATE_KEY_FILE)
    if not priv_path.is_file():
        raise FileNotFoundError(
            f"Private key '{PRIVATE_KEY_FILE}' not found. Run the keygen command first."
        )

    if os.name == "posix":
        mode = stat.S_IMODE(priv_path.stat().st_mode)
        if mode != 0o600:
            print(
                f"[!] WARNING: insecure permissions ({oct(mode)}) for {PRIVATE_KEY_FILE}. "
                "0o600 is recommended."
            )

    key_pwd = get_password_bytearray("Enter the private signing key password: ")
    try:
        key_data = priv_path.read_bytes()
        return load_pem_private_key(key_data, password=bytes(key_pwd))
    finally:
        memory_cleaner(key_pwd)


def load_public_key() -> Ed25519PublicKey:

    pub_path = Path(PUBLIC_KEY_FILE)
    if not pub_path.is_file():
        raise FileNotFoundError(f"Public key '{PUBLIC_KEY_FILE}' not found.")
    return load_pem_public_key(pub_path.read_bytes())

def encrypt_file(input_file: str, output_file: str, recipient_pub_paths: list[str]) -> None:

    input_path = Path(input_file)
    output_path = Path(output_file)
    tmp_path = output_path.with_suffix(output_path.suffix + ".tmp")

    if len(recipient_pub_paths) == 0:
        raise ValueError("The list of user public keys is empty!")
    if len(recipient_pub_paths) > MAX_RECIPIENTS:
        raise ValueError("The list of public keys of users exceeds 255 elements")
    
    if not input_path.is_file():
        raise FileNotFoundError(f"Input file '{input_file}' not found.")
    if input_path.resolve() == output_path.resolve():
        raise ValueError("Input and output files cannot be the same.")

    print("[*] Loading signing key and generating parameters...")
    private_key = load_private_key()

    recipient_pubs = []
    for path in recipient_pub_paths:
        key = load_recipient_public_key(path)
        recipient_pub_paths.append(key)
        
    base_nonce = os.urandom(NONCE_SIZE)
    dek = bytearray(os.urandom(KEY_SIZE))
    eph_priv = X25519PrivateKey.generate()  

    try:
        
        aes = AESGCM(bytes(dek))
        eph_pub = eph_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        
        base_header = struct.pack(
            BASE_HEADER_FORMAT,
            MAGIC,
            VERSION,
            base_nonce,
            eph_pub,
            len(recipient_pub_paths)
        )

        slots = b""
        for rec_pub in recipient_pubs:
            slots += wrap_dek_for_recipient(dek,eph_priv,rec_pub)

        header = base_header + slots
        
        hasher = hashlib.blake2b(digest_size=BLAKE2b_DIGEST_SIZE)
        hasher.update(header)

        print("[*] Encrypting file...")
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

    print(f"[+] Encryption and signing completed. Result: '{output_file}'.")

def decrypt_file(input_file: str, output_file: str, recipient_priv_path: str = RECIPIENT_PRIVATE_FILE) -> None:

    encrypted_path = Path(input_file)
    output_path = Path(output_file)
    tmp_path = output_path.with_suffix(output_path.suffix + ".tmp")

    if not encrypted_path.exists():
        raise FileNotFoundError("")

    if encrypted_path.resolve() == output_path.resolve():
        raise ValueError("")

    file_size = encrypted_path.stat().st_size
    min_size = BASE_HEADER_SIZE + SLOT_SIZE + 4 + PADDING_BLOCK_SIZE + GCM_TAG_SIZE + ED25519_SIG_SIZE

    if file_size < min_size:
        raise ValueError("")

    public_signing_key = load_public_key()
    dek = None

    try:
        with open(encrypted_path, "rb") as f_in:
            base_header = f_in.read(BASE_HEADER_SIZE)

            magic, version, base_nonce, eph_pub_bytes, recipient_count = struct.unpack(BASE_HEADER_FORMAT,base_header)

            if magic != MAGIC:
                raise ValueError("")

            if version != VERSION:
                raise ValueError("")

            if recipient_count <= 0:
                raise ValueError("")

            slots_total_size = recipient_count * SLOT_SIZE
            full_header_size = BASE_HEADER_SIZE + slots_total_size

            slots_data = f_in.read(slots_total_size)
            header = base_header + slots_data

            hasher = hashlib.blake2b(digest_size=BLAKE2b_DIGEST_SIZE)
            hasher.update(header)

            bytes_left = file_size - len(header) - ED25519_SIG_SIZE

            while bytes_left > 0:

                  len_bytes = f_in.read(4)
                  
                  if len_bytes != 4:
                      raise ValueError("")

                  bytes_left -= 4

                  (chunk_len,) = struct.unpack(">I",len_bytes)

                  cipher_text = f_in.read(chunk_len)

                  bytes_left -= chunk_len

                  hasher.update(len_bytes)
                  hasher.update(cipher_text)
          
            signature = f_in.read(ED25519_SIG_SIZE)
            if len(signature) != ED25519_SIG_SIZE:
                raise ValueError("")

            try:
                public_signing_key.verify(signature,hasher.digest())
            except InvalidSignature:
                raise ValueError("")

            recipient_priv = load_recipient_private_key(recipient_priv_path)
            my_key_id = compute_key_id(recipient_priv.public_key())
            
        

def main() -> None:
    parser = argparse.ArgumentParser(
        description="File encryption and signing utility (AES-256-GCM + Ed25519)"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("keygen", help="Generate an Ed25519 signing key pair")

    subparsers.add_parser("keygen-recipient", help= "Generate an X25519 recipient encryption key pair")

    enc_parser = subparsers.add_parser("encrypt", help="Encrypt and sign a file")
    enc_parser.add_argument("input", help="Input file")
    enc_parser.add_argument("output", help="Encrypted output file")
    enc_parser.add_argument(
        "-r",
        "--recipient"
        action="append",
        dest="recipient_keys",
        required=True,
        help="Public key of recipient"
    )

    dec_parser = subparsers.add_parser("decrypt", help="Verify signature and decrypt a file")
    dec_parser.add_argument("input", help="Encrypted file")
    dec_parser.add_argument("output", help="Decrypted output file")
    dec_parser.add_argument(
        "-k",
        "--key",
        default=RECIPIENT_PRIVATE_FILE,
        help=f"Recipient X25519 private key (default: {RECIPIENT_PRIVATE_FILE})"
    )

    args = parser.parse_args()

    try:
        if args.command == "keygen":
            generate_signing_keys()

        elif args.comand == "keygen-recipient":
            generate_recipient_keys()

        elif args.command == "encrypt":
                encrypt_file(args.input, args.output, pwd1, args.reci)

        elif args.command == "decrypt":
            decrypt_file(args.input, args.output,args.key)

    except Exception as e:
        print(f"[-] Error: {e}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
