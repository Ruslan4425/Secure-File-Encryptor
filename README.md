<div align="center">

🌐 **Language:** **English** | [Русский](README.ru.md)

# 🔐 Secure File Encryptor (v3.0.0)

**A command-line utility for hybrid streaming file encryption for multiple recipients and digital signatures using the Envelope Encrypt-then-Sign scheme**

</div>

---

## 📋 Table of Contents

1. [About the Project & Solved Problems](#-about-the-project--solved-problems)
2. [Cryptographic & System Stack](#️-cryptographic--system-stack)
3. [Architecture & Workflow (Envelope Encrypt-then-Sign)](#-architecture--workflow-envelope-encrypt-then-sign)
4. [Binary Container Specification (AESS v3)](#-binary-container-specification-aess-v3)
5. [Threat Model: What the System Protects Against](#-threat-model-what-the-system-protects-against)
6. [Honest Breakdown of All Limitations & Potential Issues](#️-honest-breakdown-of-all-limitations--potential-issues)
7. [Installation & Quick Start](#-installation--quick-start)
8. [CLI Commands & Flags Reference](#-cli-commands--flags-reference)
9. [Security Testing](#-security-testing)
10. [Version History (Roadmap)](#-version-history-roadmap)
11. [Disclaimer](#️-disclaimer)

---

## 📖 About the Project & Solved Problems

**Secure File Encryptor** is a console tool for securely exchanging sensitive files of any size without transmitting shared passwords over the network. The `3.0.0` architecture is inspired by modern cryptographic utilities (such as `age`) and implements **Hybrid Envelope Encryption** combined with strict sender authenticity verification.

### Engineering problems solved by the project:
* **Sending a file to a group of recipients in a single pass:** The file is encrypted only once with a random session key (`DEK`), while this key is individually "wrapped" for each recipient (from 1 to 255 people) using their `X25519` public keys.
* **File-level Forward Secrecy:** For each encryption, a new one-time `X25519` key pair (`ephemeral_priv` / `ephemeral_pub`) is generated and destroyed immediately after forming the header.
* **Streaming processing with constant RAM usage:** The file is read, encrypted, and hashed in `64 KB` chunks. This enables processing archives and disk images tens of gigabytes in size while consuming less than 10 MB of RAM.
* **Traffic Analysis protection:** The final data block is padded to a `4096-byte` (4 KB) boundary using the `ISO/IEC 7816-4` standard, hiding the exact size of the original file.
* **Tampering and DoS protection during decryption (Fail-Fast):** The `Ed25519` digital signature is verified before prompting for the decryption key password and before starting cryptographic chunk processing.

---

## 🛡️ Cryptographic & System Stack

| Layer / Task | Algorithm / Standard | Technical Implementation in `AES.py` |
| :--- | :--- | :--- |
| **Key Exchange (ECDH)** | `X25519` (Curve25519) | Derives a 32-byte shared secret between the sender's ephemeral key and the recipient's static key. |
| **Key Encryption Key Derivation** | `HKDF-SHA256` | Derives a 256-bit `KEK` with salt `ephemeral_pub + recipient_pub` and context `b"cryptostream-v3-dek-wrap"`. |
| **Key Wrapping** | `AES-256-GCM` | Encrypts a random 256-bit `DEK` with the `KEK` using a random 96-bit `wrap_nonce` and binding `Key ID` in `AAD`. |
| **Stream Encryption** | `AES-256-GCM` (64 KB) | Encrypts chunks with the `DEK` using a deterministic `Nonce = base_nonce ^ chunk_index` and binding `AAD`. |
| **Size Padding** | `ISO/IEC 7816-4` (4 KB) | Pads the final block with byte `0x80` followed by `0x00` bytes up to a multiple of `4096` bytes. |
| **Hashing & Signing** | `BLAKE2b-256` + `Ed25519` | Streaming hash of the header, all slots, and all chunks, verified via a 64-byte signature at the end of the file. |
| **Key Identification** | `BLAKE2b-64` (`Key ID`) | The first 8 bytes of the raw public key (`Raw`) hash for slot lookup and Out-of-Band fingerprint verification. |
| **RAM & Disk Protection** | `ctypes.memset` + POSIX I/O | Wipes `DEK`, `KEK`, and `shared_secret` while holding a buffer lock (`from_buffer`); creates keys via `os.open(..., 0o600)`. |

---

## ⚙️ Architecture & Workflow (Envelope Encrypt-then-Sign)

```mermaid
flowchart LR
    A[📄 Source File<br/>64 KB Chunks] --> B[🎲 Random DEK<br/>256-bit Key]
    C[👥 Recipient Public Keys<br/>X25519] --> D[✉️ Recipient Slots<br/>ECDH + HKDF + AES-GCM]
    B --> D
    B --> E[🔒 AES-256-GCM Stream<br/>Nonce ^ index + 4 KB Padding]
    D --> F[🧬 BLAKE2b-256 Hash<br/>+ Ed25519 Signature]
    E --> F
    F --> G[📦 Binary Container<br/>.enc + Atomic Replace]

    style A fill:#1e293b,stroke:#38bdf8,color:#fff
    style B fill:#1e293b,stroke:#a855f7,color:#fff
    style C fill:#1e293b,stroke:#ec4899,color:#fff
    style D fill:#1e293b,stroke:#8b5cf6,color:#fff
    style E fill:#1e293b,stroke:#10b981,color:#fff
    style F fill:#1e293b,stroke:#f59e0b,color:#fff
    style G fill:#0f172a,stroke:#64748b,color:#fff
```

### How Encryption Works (`encrypt`):
1. Checks for duplicate recipient public keys using their 8-byte `Key ID` and prints each recipient's fingerprint to the console.
2. Loads the sender's private signing key (`signing_private.key`, `Ed25519`).
3. Generates a random `base_nonce` (12 bytes), a random file key `dek` (32 bytes in a `bytearray`), and an ephemeral `X25519` key pair (`eph_priv`).
4. For each recipient, computes the shared secret `shared_secret = eph_priv.exchange(recipient_pub)`, passes it through `HKDF-SHA256` to derive `KEK`, and encrypts `DEK` with `KEK` into a 68-byte slot. Temporary `shared_secret` and `KEK` values are immediately zeroed out in memory.
5. Assembles the full header (`base header + all slots`), writes it to a temporary `.tmp` file, and feeds it into the streaming `BLAKE2b` hasher.
6. Reads the file in `64 KB` chunks. The final chunk is padded to a `4096`-byte boundary using `ISO/IEC 7816-4`. Each chunk is encrypted with a unique `nonce` and `AAD` containing the entire header, chunk index, and end-of-file flag.
7. Appends the 64-byte `Ed25519` signature to the end of the file, calls `os.fsync()`, atomically replaces the target file with the temporary file via `os.replace()`, and wipes `dek` in a `finally` block.

### How Decryption Works (`decrypt`):
1. **Fail-Fast Stage:** Reads the header and the entire chunk stream (without decrypting) to compute the `BLAKE2b` hash, then verifies the `Ed25519` signature using the sender's public key (`signing_public.key`). If the file has been modified, truncated, or forged, execution aborts immediately **before prompting for a password**.
2. Loads the recipient's `X25519` private key, computes `my_key_id`, and searches for a matching slot in the header.
3. Extracts `DEK` from the matched slot (via `X25519` + `HKDF` + `AES-GCM`), then wipes temporary secrets from RAM.
4. Resets the read cursor to the start of the chunks (`f_in.seek(full_header_size)`), decrypts the stream, removes the `ISO/IEC 7816-4` padding from the last block, and atomically saves the output to disk.
## 📦 Binary Container Specification (AESS v3)

All multi-byte integers are packed in network byte order (**Big-Endian**, `>` prefix in Python's `struct` module).

### 1. Base Header (`BASE_HEADER_FORMAT = ">4sB12s32sB"`, exactly 50 bytes)

| Offset | Size | Field | Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0` | 4 B | `MAGIC` | `bytes` | Format signature: `b"AESS"` (`0x41455353`) |
| `4` | 1 B | `VERSION` | `uint8` | Protocol version: `3` |
| `5` | 12 B | `base_nonce` | `bytes` | Random base initialization vector for the chunk stream |
| `17` | 32 B | `ephemeral_pub` | `bytes` | Sender's one-time `X25519` public key (Raw) |
| `49` | 1 B | `recipient_count` | `uint8` | Number of recipient slots (`1 .. 255`) |

### 2. Recipient Slots (`SLOT_FORMAT = ">8s12s48s"`, `N × 68` bytes)

| Slot Offset | Size | Field | Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0` | 8 B | `key_id` | `bytes` | `BLAKE2b(recipient_pub_raw, digest_size=8)` |
| `8` | 12 B | `wrap_nonce` | `bytes` | Random 96-bit nonce for encrypting `DEK` |
| `20` | 48 B | `wrapped_dek` | `bytes` | Encrypted `DEK` (32 B) + `AES-GCM` tag (16 B) with `AAD = key_id` |

### 3. Encrypted Chunk Stream (`M` chunks)

Each chunk is written as:
```text
[ chunk_len: 4 B (uint32) ] [ cipher_text: up to 65536 B + 16 B GCM tag ]
```
* **Chunk Nonce:** `int.from_bytes(base_nonce, "big") ^ chunk_index` (12 bytes).
* **Chunk AAD:** `full_header + struct.pack(">Q?", chunk_index, is_last)` (the entire 50-byte base header + all 68-byte slots + 8-byte chunk index + 1-byte end-of-file flag).

### 4. Container Signature (File Trailer, exactly 64 bytes)

* **`signature` (64 bytes):** `Ed25519` signature over the 32-byte `BLAKE2b` hash covering `full_header` and all `[chunk_len + cipher_text]` pairs.

---

## 🎯 Threat Model: What the System Protects Against

* **Data Tampering / Bit-Flipping:** Modifying even a single bit in the header, recipient slots, chunk lengths, or ciphertext causes `Ed25519` signature verification or `AES-GCM` tag validation to fail.
* **Truncation & Reordering Attacks:** An attacker cannot delete trailing chunks (protected by the `is_last` flag in `AAD` and the overall stream signature) or swap chunk order (protected by the 64-bit `chunk_index` in `AAD` and `Nonce`).
* **Recipient Slot Substitution:** The entire slot list is included in every chunk's `AAD` and signed by the sender's key, while each slot is bound to its `Key ID` and public keys inside the `HKDF` salt.
* **Exact Source File Size Leakage:** Padding the final block to a `4096`-byte boundary using `ISO/IEC 7816-4` masks the exact data size (e.g., 10-byte and 3500-byte files produce containers of identical size).
* **Nonce Reuse:** Each file gets a unique random `DEK` and a new `base_nonce`, and each chunk computes a unique `base_nonce ^ chunk_index`.
* **Permission Race Conditions & Symlink Attacks (TOCTOU):** Private keys are created at the OS kernel level via `os.open` with `os.O_CREAT | os.O_EXCL | os.O_WRONLY` flags and `0o600` permissions.
* **Target File Corruption on Failure (Partial Write):** Data is written to a temporary `.tmp` file, flushed to physical storage via `os.fsync()`, and atomically swapped via `os.replace()`. Any error deletes the `.tmp` file.

---

## ⚠️ Honest Breakdown of All Limitations & Potential Issues

This section outlines the real technical boundaries of the tool that must be considered during operation:

### 1. Lack of Public Key Infrastructure (MitM during `.pub` transfer)
* **Issue:** The utility does not use X.509 certificates or Certificate Authorities (PKI). If an attacker intercepts `alice_public.key` or `signing_public.key` over an insecure channel and replaces it with their own key, the program will accept the forged key without warning.
* **Mitigation:** The tool displays a 16-character hex fingerprint (`Key ID`) during key generation, when loading recipient keys during encryption, and before signature verification during decryption. Sender and recipient must verify these fingerprints over an independent trusted channel (voice call or in-person meeting).

### 2. Recipient Metadata Leakage in the Header
* **Issue:** Each 68-byte slot stores the recipient's 8-byte `Key ID` in plaintext. While an outsider cannot decrypt the file, anyone possessing a specific user's public key can compute their `Key ID` and confirm that the file was encrypted for them.
* **Design Rationale:** This is an intentional architectural trade-off enabling `O(1)` slot lookup without performing expensive `X25519` operations for every slot in the header (unlike `age`, which iterates over all slots to preserve recipient anonymity).

### 3. RAM Wiping Limitations in Python
* **Issue:** Working cryptographic secrets (`DEK`, `KEK`, `shared_secret`) are allocated in mutable `bytearray` buffers, passed directly into `AESGCM` and `HKDF` (avoiding intermediate `bytes` copies), and physically zeroed out in `finally` blocks using `ctypes.memset` with a buffer lock (`(ctypes.c_char * len(buffer)).from_buffer(buffer)`). However:
  * **Keyboard Passwords:** Python's standard `getpass.getpass()` returns an immutable `str` object that cannot be overwritten on the interpreter heap. Artificial wiping of password copies is therefore intentionally omitted.
  * **Swap & OS Buffers:** Cross-platform Python without administrator privileges does not invoke `mlock()` / `VirtualLock()`, meaning the OS could theoretically page memory out to disk (`Swap` / `pagefile.sys`) under low-RAM conditions.

### 4. Single-Threaded `memory_cleaner` Operation
* **Issue:** Holding a reference via `.from_buffer(buffer)` prevents buffer resizing within a single thread. If module functions are integrated into a third-party multithreaded application, other threads must not resize key buffers before the `finally` block completes.

### 5. Hardcoded Sender Public Key Path
* **Issue:** During decryption, `decrypt_file` always looks for the sender's public signing key at `signing_public.key` in the current working directory. If you receive files from multiple senders, their public signing keys must be kept in separate directories or swapped out as `signing_public.key` prior to decryption.

### 6. Predictable `.tmp` Filename Attacks in Shared Directories
* **Issue:** Temporary files are created alongside the output path with a `.tmp` suffix (e.g., `secret.enc.tmp`). Do not run encryption or decryption targeting world-writable shared directories (such as `/tmp`), where another local user could pre-create a symlink with the same name. Always use private user directories.

### 7. Irreversible Key Loss & Host Compromise
* **Issue:** There are no master passwords or backdoors. Losing `encryption_private.key` or its password makes data recovery impossible. Additionally, the utility does not protect against keyloggers, trojans, or memory dumps performed by `root` / Administrator processes on an already compromised host.
## 🚀 Installation & Quick Start

### Requirements
* **Python 3.10+** (uses modern type annotation syntax such as `X | Y` and `list[str]`).
* **`cryptography`** library (and `pytest` for running the test suite).

### Installation
```bash
cd Secure-File-Encryptor
python3 -m venv .venv
source .venv/bin/activate 
pip install -r requirements.txt
```

### Full Workflow Example (Sender + Alice + Bob)

```bash
# 1. Sender generates a digital signature key pair (Ed25519)
python AES.py keygen
# Output:
# Signing key id: 4a8f19c20e7b31d5
# Signing keys saved: signing_private.key, signing_public.key

# 2. Recipients (Alice and Bob) generate their encryption key pairs (X25519)
python AES.py keygen-recipient --priv alice.key --pub alice.pub
# Output:
# Encryption keys saved: alice.key, alice.pub
# Recipient key ID: 91d4e0a7b2c38810

python AES.py keygen-recipient --priv bob.key --pub bob.pub
# Output:
# Encryption keys saved: bob.key, bob.pub
# Recipient key ID: 3f77b12c90e451a2

# 3. Public Key Exchange (Out-of-Band with Key ID verification):
# — Alice and Bob send alice.pub and bob.pub to the Sender
# — Sender shares signing_public.key with Alice and Bob

# 4. Sender encrypts and signs the file for both Alice and Bob
python AES.py encrypt report.pdf report.enc -r alice.pub -r bob.pub
# Output:
# Load recipient 'alice.pub' Key ID: 91d4e0a7b2c38810
# Load recipient 'bob.pub' Key ID: 3f77b12c90e451a2
# Encrypting for 2 recipient(s)...
# Done. Saved to report.enc

# 5. Alice verifies the signature (using signing_public.key in the current folder) and decrypts the file
python AES.py decrypt report.enc report_alice.pdf -k alice.key
# Output:
# Verifying signature with signing key id: 4a8f19c20e7b31d5
# Decrypting...
# Decrypted to report_alice.pdf

# 6. Bob independently verifies the signature and decrypts the exact same file with his key
python AES.py decrypt report.enc report_bob.pdf -k bob.key
# Output:
# Verifying signature with signing key id: 4a8f19c20e7b31d5
# Decrypting...
# Decrypted to report_bob.pdf
```

---

## 💻 CLI Commands & Flags Reference

| Command | Arguments & Flags | Description |
| :--- | :--- | :--- |
| **`keygen`** | *None* | Generates an `Ed25519` signing key pair (`signing_private.key` with `0o600` permissions and `signing_public.key`). |
| **`keygen-recipient`** | `--priv <path>` (default: `encryption_private.key`)<br>`--pub <path>` (default: `encryption_public.key`) | Generates an `X25519` encryption key pair for a recipient and prints its 64-bit `Key ID`. |
| **`encrypt`** | `<input>` — source file<br>`<output>` — output `.enc` file<br>`-r, --recipient <path>` *(required, repeatable)* | Encrypts a file for one or more recipients (up to 255) and signs the container with the `Ed25519` key. |
| **`decrypt`** | `<input>` — encrypted `.enc` file<br>`<output>` — decrypted file<br>`-k, --key <path>` (default: `encryption_private.key`) | Verifies the `Ed25519` signature, locates the recipient slot, decrypts the stream, and strips 4 KB padding. |

---

## 🧪 Security Testing

The project includes a suite of automated unit and integration tests powered by `pytest` (`test_encryptor.py`). Tests verify both normal workflows and resilience against data corruption or active attacks.

### Running Tests

Make sure `pytest` is installed, then run from the project root directory:

```bash
pytest -v
```

### What Is Tested

* **Core Cryptographic Primitives:** Correctness of padding at block boundaries, deterministic generation of unique chunk `nonce` values, and DEK wrapping/unwrapping via `X25519` + `HKDF` + `AES-GCM`.
* **End-to-End Lifecycle & Edge Cases:** Full encryption and decryption across varying file sizes—from completely empty (`0 bytes`) to multi-chunk files (exceeding the 64 KB buffer size).
* **Multi-Recipient Addressing:** Simultaneous encryption for multiple recipients, verifying that each authorized recipient can decrypt the file while unauthorized recipients are rejected.
* **Tamper Resistance:**
  * **Fail-Fast on Signature Forgery:** Flipping even a single bit in the encrypted payload or recipient slots causes immediate rejection during `Ed25519` verification before decryption begins.
  * **Chunk Reordering & Truncation Protection:** Attempts to swap ciphertext blocks or truncate the trailing block are blocked by chunk index and end-of-file flag checks in `AAD`.
  * **Invalid Signing Key Rejection:** Attempting to verify a file with an unauthorized sender public key raises an error.
* **Security & Privacy:**
  * Masking exact source file size via block-boundary alignment.
  * Rejecting duplicate recipient keys during encryption.
  * Atomic file operations: if decryption or signature verification fails, the target file is neither created nor overwritten, and temporary `.tmp` files are automatically cleaned up.

---

## 🗺️ Version History (Roadmap)

* **[v1.0.0]:** Initial prototype (MVP) featuring a JSON + Base64 container, `Argon2id` key derivation, `Encrypt-then-Sign` scheme, and initial negative tests.
* **[v2.0.0]:** Migrated to a streaming binary format (`AESS v2`, 64 KB chunks) for arbitrary file sizes, streaming `BLAKE2b` signatures, `AAD` chunk truncation/reordering protection, atomic writes, and RAM wiping via `ctypes.memset`.
* **[v3.0.0] (Current Release):** Upgraded to hybrid asymmetric encryption (`X25519` + `HKDF-SHA256`), support for up to 255 recipients per container, `ISO/IEC 7816-4` (4 KB) final block padding, and `Key ID` fingerprint output.

---

## ⚠️ Disclaimer

This project was created for educational purposes to demonstrate secure software engineering principles (**AppSec**) and applied cryptography. The software is provided **"AS IS"** without warranties of any kind, express or implied. Always maintain backups of important files before encrypting them.
