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
    - Decrypting data received from the server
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
the result URL. The queue is in-memory, bounded to 100 waiting jobs, and uses
two background workers. Completed results expire 30 minutes after processing,
and failed-job records expire after 10 minutes; jobs are also removed when their
completed results are fetched. Queued and running jobs are not expired by this
cleanup. Jobs are not persisted across server restarts.

Uploads are limited to 256 MiB per file. The server buffers the upload and
encrypted result in memory, so large files still require substantial available
server memory while processing. The WASM client also buffers the encrypted
and decrypted data in memory.

For each upload, create a fresh `ClientKey` in the WASM module. It generates an
X25519 keypair with the browser's cryptographic random-number generator and
keeps the private key in WASM. Send only `clientKey.public_key()` as the
multipart `public_key` field. After fetching the encrypted response, call
`clientKey.decrypt_data(encrypted_bytes)`. This consumes and zeroizes the
private key whether decryption succeeds or fails; the key cannot be reused.
Call `clientKey.free()` when done to release the WASM key object, especially if
it is abandoned before decryption. The encrypted response is encoded as the
server's ephemeral public key (32 bytes), nonce (12 bytes), then authenticated
ciphertext. Use HTTPS in production to protect the upload and public-key
exchange. This protects the returned ciphertext from parties without the
private key; the server still receives and processes the original plaintext.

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
