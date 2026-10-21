#[cfg(test)]
mod tests {
    use reqwest::multipart;
    use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};
    use wasm_module::{compute_hash, decrypt_data};

    wasm_bindgen_test_configure!(run_in_browser);

    async fn post_file(url: &str, bytes: Vec<u8>) -> Vec<u8> {
        let form = multipart::Form::new().part(
            "file",
            multipart::Part::bytes(bytes)
                .file_name("data.bin")
                .mime_str("application/octet-stream")
                .unwrap(),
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
        let test_data = include_bytes!("test_file.txt").to_vec();

        let original_hash = compute_hash(&test_data);
        assert_eq!(original_hash.len(), 64);

        let encrypted = post_file("http://localhost:3000/encrypt", test_data).await;
        let decrypted = decrypt_data(&encrypted);
        let decrypted_hash = compute_hash(&decrypted);

        assert_eq!(original_hash, decrypted_hash, "Integrity compromised");
    }

    #[wasm_bindgen_test]
    async fn test_negative_scenario() {
        let test_data = include_bytes!("test_file.txt").to_vec();

        let original_hash = compute_hash(&test_data);
        assert_eq!(original_hash.len(), 64);

        let encrypted = post_file("http://localhost:3000/encrypt-corrupt", test_data).await;
        let decrypted = decrypt_data(&encrypted);
        let decrypted_hash = compute_hash(&decrypted);

        assert_ne!(original_hash, decrypted_hash, "Corruption not detected");
    }
}
