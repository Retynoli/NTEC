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

        assert_eq!(response.status(), 200, "Encryption should succeed");

        response
            .bytes()
            .await
            .expect("Failed to read encrypted response")
            .into()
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
