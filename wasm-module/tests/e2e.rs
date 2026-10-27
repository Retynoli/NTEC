#[cfg(test)]
mod tests {
    use reqwest::multipart;
    use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};
    use wasm_module::{compute_hash, ClientKeyPair, Sha256State};

    wasm_bindgen_test_configure!(run_in_browser);

    fn client_keypair() -> (ClientKeyPair, [u8; 32]) {
        let key_pair = ClientKeyPair::new().expect("Web Crypto should generate a keypair");
        let public_key = key_pair.public_key().try_into().unwrap();
        (key_pair, public_key)
    }

    fn decrypt_stream(encrypted: &[u8], key_pair: &ClientKeyPair) -> Vec<u8> {
        const HEADER_LEN: usize = 36;
        const RECORD_HEADER_LEN: usize = 4;
        const TAG_LEN: usize = 16;

        assert!(
            encrypted.len() >= HEADER_LEN,
            "Missing encrypted stream header"
        );
        let header = &encrypted[..HEADER_LEN];
        let decryptor = key_pair
            .create_decryptor(header)
            .expect("Stream header should be valid");
        let mut offset = HEADER_LEN;
        let mut counter = 0;
        let mut plaintext = Vec::new();

        loop {
            assert!(
                encrypted.len() - offset >= RECORD_HEADER_LEN + TAG_LEN,
                "Truncated encrypted chunk"
            );
            let chunk_len = u32::from_be_bytes(
                encrypted[offset..offset + RECORD_HEADER_LEN]
                    .try_into()
                    .unwrap(),
            ) as usize;
            let record_len = RECORD_HEADER_LEN + chunk_len + TAG_LEN;
            let end = offset + record_len;
            let chunk = decryptor
                .decrypt_chunk(counter, &encrypted[offset..end])
                .expect("Encrypted chunk should authenticate");
            offset = end;
            counter += 1;

            if chunk_len == 0 {
                assert_eq!(offset, encrypted.len(), "Unexpected data after end marker");
                break;
            }
            plaintext.extend_from_slice(&chunk);
        }
        plaintext
    }

    fn multi_chunk_test_data() -> Vec<u8> {
        (0..(64 * 1024 * 2 + 137))
            .map(|index| (index % 251) as u8)
            .collect()
    }

    async fn post_file(url: &str, bytes: Vec<u8>, public_key: [u8; 32]) -> Vec<u8> {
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

        let response = reqwest::Client::new()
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
        let client = reqwest::Client::new();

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

    #[wasm_bindgen_test]
    async fn test_positive_scenario() {
        let test_data = multi_chunk_test_data();

        let original_hash = compute_hash(&test_data);
        assert_eq!(original_hash.len(), 64);
        let mut incremental_hash = Sha256State::new();
        for chunk in test_data.chunks(64 * 1024) {
            incremental_hash.update(chunk);
        }
        assert_eq!(incremental_hash.finalize(), original_hash);

        let (key_pair, public_key) = client_keypair();
        let encrypted = post_file("http://localhost:3000/encrypt", test_data, public_key).await;
        let decrypted = decrypt_stream(&encrypted, &key_pair);
        let decrypted_hash = compute_hash(&decrypted);

        assert_eq!(original_hash, decrypted_hash, "Integrity compromised");
    }

    #[wasm_bindgen_test]
    async fn test_negative_scenario() {
        let test_data = multi_chunk_test_data();

        let (key_pair, public_key) = client_keypair();
        let encrypted = post_file(
            "http://localhost:3000/encrypt-corrupt",
            test_data,
            public_key,
        )
        .await;

        let header = &encrypted[..36];
        let decryptor = key_pair
            .create_decryptor(header)
            .expect("Stream header should be valid");
        let record_len =
            4 + u32::from_be_bytes(encrypted[36..40].try_into().unwrap()) as usize + 16;
        assert!(
            decryptor
                .decrypt_chunk(0, &encrypted[36..36 + record_len])
                .is_err(),
            "Corrupted ciphertext should fail authentication"
        );
    }
}
