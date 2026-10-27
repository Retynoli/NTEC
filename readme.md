# Encryption Service with WASM Module

An encryption service built with Rust (tokio, axum) and a WebAssembly module for client-side hashing and decryption.

## Overview

This project consists of three main components:

1. **Server** - An async encryption service built with tokio and axum
2. **WASM Module** - A WebAssembly module for client-side file hashing and decryption
3. **Integration Tests** - End-to-end tests verifying the complete workflow

### Architecture

```
┌─────────────┐         ┌──────────────┐
│   Client    │         │   Server     │ 
│  (WASM)     │────────▶│   (tokio)    │
│             │         │              │
│ 1. Hash     │         │ 2. Encrypt   │ 
│ 3. Decrypt  │         │              │ 
│ 4. Hash     │◀────────│              │
│ 5. Verify   │         │              │
└─────────────┘         └──────────────┘ 
```

## Features

- **Server**: Async encryption service with two endpoints
    - `/encrypt` - Queues an uploaded file for encryption
    - `/encrypt-corrupt` - Queues encryption and deliberate corruption for testing
    - `/jobs/{job_id}` - Returns a queued job's status
    - `/jobs/{job_id}/result` - Returns the completed job's data
- **WASM Module**: Client-side WebAssembly module for:
    - Computing SHA-256 hashes of files
    - Incrementally hashing and decrypting streamed data
- **End-to-End Testing**: Integration tests covering both positive and negative scenarios

## Tech Stack

- **Server**: Rust, tokio, axum, X25519 key agreement, ChaCha20-Poly1305 authenticated encryption
- **WASM**: Rust, wasm-bindgen, WebAssembly
- **Testing**: wasm-bindgen-test, web-sys
- **Encryption**: Per-upload X25519 key agreement and ChaCha20-Poly1305; SHA-256 hashing

## Project Structure

```
.
├── server/                  # Server application
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs
│       ├── crypto.rs
│       ├── error.rs
│       └── handlers.rs
├── wasm-module/             # WASM client module
│   ├── Cargo.toml
│   └── src/
│       └── lib.rs
│   └── tests/
│       └── e2e.rs
└── README.md
```

## Installation

### Prerequisites

- [Rust](https://www.rust-lang.org/tools/install) (latest stable)
- [wasm-pack](https://rustwasm.github.io/wasm-pack/installer/) for WASM compilation
- [Firefox](https://www.mozilla.org/firefox/) for headless testing (optional)

### Building

1. Clone the repository:

```bash
git clone <repository-url>
cd encryption-service
```

2. Build the server:

```bash
cd server
cargo build --release
```

3. Build the WASM module:

```bash
cd wasm-module
wasm-pack build --target bundler
```

## Usage

### Starting the Server

```bash
cd server
cargo run
```

The server will start on `http://localhost:3000`.

### Available Endpoints

| Endpoint           | Method | Description                                                 |
|--------------------|--------|-------------------------------------------------------------|
| `/encrypt`         | POST   | Queues an uploaded `file` and 32-byte `public_key` field    |
| `/encrypt-corrupt` | POST   | Same fields; corrupts ciphertext for authentication testing |
| `/jobs/{job_id}`   | GET    | Returns `queued`, `running`, `completed`, or `failed` status|
| `/jobs/{job_id}/result` | GET | Returns the completed bytes; fetch once the job is complete |

The POST endpoints return `202 Accepted` with a `job_id`, `status_url`, and
`result_url`. Poll the status URL until its status is `completed`, then fetch
the result URL. Uploads are spooled to disk in chunks, with a 5 GiB per-file
limit. At most two jobs can hold temporary files at once; a slot is released
after the result is fetched. Ensure the server's temporary directory has enough
free space. Job metadata is held in memory and is not persisted across restarts.

For each upload, create a fresh WASM `ClientKeyPair`; it generates its private
key with browser Web Crypto and keeps it in WASM memory. Add
`clientKeyPair.public_key()` as the multipart `public_key` field. Append the
browser `File` directly as `file`; do not first call `arrayBuffer()`.

Consume the result with `response.body.getReader()`. Read the 36-byte stream
header (ephemeral public key and random nonce prefix), then create a
`StreamDecryptor` with `clientKeyPair.create_decryptor(header)`. HTTP stream
chunks do not necessarily align with encryption records, so buffer only enough
bytes to assemble the current 4-byte big-endian record length, ciphertext, and
16-byte tag. Pass each record to `decryptor.decrypt_chunk(counter, record)`,
then write the returned plaintext chunk to the desired output sink. Chunks are
at most 64 KiB. Process the authenticated zero-size end record and don't treat
the file as complete until it authenticates. Use `Sha256State.update` as file
chunks are read or decrypted, then call `finalize` to hash without retaining
the entire file in memory. Use HTTPS in production to protect the upload and
public-key exchange. The server still receives and processes the original
plaintext.

## Running Tests

### WASM Module Tests

⚠️ **Important**: The server must be running before executing WASM tests!

```bash
# Terminal 1 - Start the server
cd server
cargo run

# Terminal 2 - Run WASM tests
cd wasm-module
wasm-pack test --headless --firefox
```

## Security Notes

There is no shared encryption key embedded in the server or WASM module. Each
response is encrypted to the client-provided one-time public key using an
ephemeral server key. Never reuse client keypairs between uploads, and keep
each private key out of requests and logs. Integration tests generate their
client keypairs with the browser's Web Crypto API.

## Scenarios Covered

### Positive Scenario

1. WASM computes hash of original file
2. File is sent to `/encrypt` endpoint
3. Server encrypts the file
4. WASM authenticates and decrypts the response with the client's private key
5. WASM computes hash of decrypted data
6. Hashes match → integrity preserved ✅

### Negative Scenario

1. File is sent to `/encrypt-corrupt` endpoint
2. Server encrypts and corrupts the data
3. WASM rejects the corrupted response during authentication ✅

## Troubleshooting

### Server won't start

- Check if port 3000 is already in use
- Run `cargo clean` and rebuild

### WASM tests fail

- Ensure server is running (`cargo run` in separate terminal)
- Check CORS configuration
- Verify Firefox is installed for headless testing

### CORS errors

- CORS is enabled by default in the server
- For custom CORS configuration, modify `main.rs`
