//! Browser-based end-to-end tests for the WebAssembly client and HTTP server.
//!
//! The server must be running on `localhost:3000` before these tests are
//! executed. The tests submit files for encryption and verify both successful
//! decryption and rejection of tampered ciphertext.

#[cfg(test)]
mod tests {
    use reqwest::multipart;
    use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};
    use wasm_module::{compute_hash, ClientKey};

    wasm_bindgen_test_configure!(run_in_browser);

    /// Uploads bytes and a recipient public key, then polls until the job result
    /// is ready and returns the encrypted response.
    async fn post_file(url: &str, bytes: Vec<u8>, public_key: [u8; 32]) -> Vec<u8> {
        let client = reqwest::Client::new();
        let form = multipart::Form::new()
            .part(
                "file",
                multipart::Part::bytes(bytes)
                    .file_name("data.bin")
                    .mime_str("application/octet-stream")
                    .unwrap(),
            )
            .part(
                "public_key",
                multipart::Part::bytes(public_key.to_vec()).file_name("public-key.bin"),
            );

        let response = client
            .post(url)
            .multipart(form)
            .send()
            .await
            .expect("Failed to send POST request");

        assert_eq!(response.status(), 202, "Encryption job should be queued");

        let accepted: serde_json::Value =
            serde_json::from_slice(&response.bytes().await.expect("Failed to read job response"))
                .expect("Invalid job response");

        let job_id = accepted["job_id"].as_u64().expect("Missing job ID");
        let status_url = format!("http://localhost:3000/jobs/{job_id}");

        for _ in 0..100 {
            let response = client
                .get(&status_url)
                .send()
                .await
                .expect("Failed to check job status");

            assert!(response.status().is_success(), "Job status should succeed");

            let status: serde_json::Value =
                serde_json::from_slice(&response.bytes().await.expect("Failed to read job status"))
                    .expect("Invalid job status");

            match status["status"].as_str() {
                Some("completed") => {
                    let result_url = status["result_url"]
                        .as_str()
                        .expect("Completed job is missing its result URL");

                    let result = client
                        .get(format!("http://localhost:3000{result_url}"))
                        .send()
                        .await
                        .expect("Failed to fetch job result");

                    assert!(result.status().is_success(), "Job result should be ready");

                    return result
                        .bytes()
                        .await
                        .expect("Failed to read encrypted result")
                        .into();
                }
                Some("failed") => panic!("Encryption job failed"),
                Some("queued" | "running") => {}
                _ => panic!("Unexpected job status"),
            }
        }

        panic!("Encryption job did not complete in time")
    }

    /// Verifies that a file survives encryption and decryption without changes.
    #[wasm_bindgen_test]
    async fn test_positive_scenario() {
        let test_data = include_bytes!("test_file.txt").to_vec();

        let original_hash = compute_hash(&test_data);
        assert_eq!(original_hash.len(), 64);

        let mut client_key = ClientKey::new();

        let public_key: [u8; 32] = client_key
            .public_key()
            .expect("Public key should be available")
            .try_into()
            .expect("X25519 public key should be 32 bytes");

        let encrypted = post_file("http://localhost:3000/encrypt", test_data, public_key).await;

        let decrypted = client_key
            .decrypt_data(&encrypted)
            .expect("Encrypted response should decrypt");

        let decrypted_hash = compute_hash(&decrypted);

        assert_eq!(original_hash, decrypted_hash, "Integrity compromised");
        assert!(
            client_key.public_key().is_err(),
            "Private key should be consumed"
        );
    }

    /// Verifies that decryption rejects ciphertext deliberately corrupted by the server.
    #[wasm_bindgen_test]
    async fn test_negative_scenario() {
        let test_data = include_bytes!("test_file.txt").to_vec();

        let mut client_key = ClientKey::new();
        let public_key: [u8; 32] = client_key
            .public_key()
            .expect("Public key should be available")
            .try_into()
            .expect("X25519 public key should be 32 bytes");

        let encrypted = post_file(
            "http://localhost:3000/encrypt-corrupt",
            test_data,
            public_key,
        )
        .await;

        assert!(client_key.decrypt_data(&encrypted).is_err());
        assert_eq!(
            client_key
                .decrypt_data(&encrypted)
                .unwrap_err()
                .as_string()
                .as_deref(),
            Some("Private key has already been used"),
            "Private key should be consumed after failed decryption"
        );
    }
}
