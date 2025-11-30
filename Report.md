# Project Report: Image Steganography Tool

## Architecture

The application follows a modular design, separating the core logic from the user interface.

-   **GUI Layer (`StegApp` class):** Built with `tkinter`, this layer handles user interactions, file selection, and input validation. It manages two main tabs: "Encode" and "Decode".
-   **Core Logic Layer:** Contains standalone functions for:
    -   **Steganography:** `encode_data_into_image`, `extract_bits_from_image`
    -   **Cryptography:** `encrypt_payload`, `try_decrypt_payload`, `derive_key`
    -   **Compression:** `compress_data`, `decompress_data`
    -   **Utility:** `to_binary`, `from_bits_to_bytes`, `ga_pixel_selection`

## Features & Workflow

1.  **Secure Encoding:**
    -   **Compression:** The secret message is first compressed using `zlib` to reduce size.
    -   **Encryption:** The compressed data is encrypted using AES-GCM (Galois/Counter Mode). A random salt and nonce are generated for each operation. The key is derived from the user's password using PBKDF2.
    -   **Embedding:** The encrypted payload (including salt, nonce, and tag) is embedded into the image pixels.
    -   **Pixel Selection:** Instead of sequential embedding, a deterministic random shuffle (seeded by the password) is used to scatter bits across the image, making detection harder.

2.  **Secure Decoding:**
    -   **Extraction:** The application regenerates the random pixel order using the password and extracts bits.
    -   **Reassembly:** Bits are converted back to bytes. The application looks for a specific "Magic" header (`STEG`) to identify the payload.
    -   **Decryption:** The payload is parsed to retrieve the salt, nonce, tag, and ciphertext. AES-GCM verifies the tag and decrypts the data.
    -   **Decompression:** The decrypted data is decompressed to reveal the original message.

## Algorithms

### 1. Encryption & Security
-   **Algorithm:** **AES-GCM (Advanced Encryption Standard - Galois/Counter Mode)**.
    -   Provides both confidentiality (encryption) and authenticity (integrity check via authentication tag).
-   **Key Derivation:** **PBKDF2 (Password-Based Key Derivation Function 2)**.
    -   Iterates 200,000 times (HMAC-SHA256) to derive a 32-byte key from the user's password and a random 16-byte salt.
-   **Randomness:** Uses `Crypto.Random.get_random_bytes` for generating secure salts and nonces.

### 2. Steganography
-   **Technique:** **LSB (Least Significant Bit)** substitution.
    -   The least significant bit of the Red, Green, and Blue channels of pixels is replaced with message bits.
-   **Pixel Selection:** **Deterministic Genetic Algorithm / Random Shuffle**.
    -   `ga_pixel_selection`: Uses the password to seed a pseudo-random number generator (`random.Random`). This generates a unique, reproducible sequence of pixel indices for embedding. This acts as a "keyed" steganography approach, where the location of data is unknown without the password.

### 3. Compression
-   **Algorithm:** **zlib**.
    -   Standard DEFLATE compression is applied to the plaintext before encryption to maximize embedding capacity and add a slight layer of obfuscation.
