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

- **Server**: Rust, tokio, axum, ChaCha20 encryption
- **WASM**: Rust, wasm-bindgen, WebAssembly
- **Testing**: wasm-bindgen-test, web-sys
- **Encryption**: ChaCha20 stream cipher, SHA-256 hashing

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
| `/encrypt`         | POST   | Queues uploaded file (multipart/form-data, field: "file")   |
| `/encrypt-corrupt` | POST   | Queues encryption and corrupts the result (for testing)     |
| `/jobs/{job_id}`   | GET    | Returns `queued`, `running`, `completed`, or `failed` status|
| `/jobs/{job_id}/result` | GET | Returns the completed bytes; fetch once the job is complete |

The POST endpoints return `202 Accepted` with a `job_id`, `status_url`, and
`result_url`. Poll the status URL until its status is `completed`, then fetch
the result URL. The queue is in-memory, bounded to 100 waiting jobs, and uses
two background workers; job results are removed after they are fetched. Jobs
are not persisted across server restarts.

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

### Encryption Key

⚠️ **IMPORTANT**: The encryption key is hardcoded in the source for **testing purposes only**!

## Scenarios Covered

### Positive Scenario

1. WASM computes hash of original file
2. File is sent to `/encrypt` endpoint
3. Server encrypts the file
4. WASM decrypts the response
5. WASM computes hash of decrypted data
6. Hashes match → integrity preserved ✅

### Negative Scenario

1. WASM computes hash of original file
2. File is sent to `/encrypt-corrupt` endpoint
3. Server encrypts and corrupts the data
4. WASM decrypts the corrupted data
5. WASM computes hash of decrypted data
6. Hashes don't match → corruption detected ✅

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
