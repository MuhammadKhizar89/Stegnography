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

## Function Reference

### Utility Functions
-   **`to_binary(data)`**: Converts input data (string, bytes, or integer) into a binary string representation (0s and 1s).
-   **`from_bits_to_bytes(bitstring)`**: Converts a string of bits back into a bytes object. Handles padding if the bitstring length is not a multiple of 8.

### Compression Helpers
-   **`compress_data(data_bytes)`**: Compresses the input bytes using `zlib` to reduce payload size.
-   **`decompress_data(data_bytes)`**: Decompresses `zlib`-compressed bytes back to their original form.

### Encryption Helpers
-   **`derive_key(password, salt)`**: Derives a 32-byte AES key from the given password and salt using PBKDF2 (HMAC-SHA256) with 200,000 iterations.
-   **`encrypt_payload(plaintext_bytes, password)`**: Encrypts the data using AES-GCM. Generates a random salt and nonce, derives the key, and returns a structured payload containing the magic header, version, flag, length, salt, nonce, tag, and ciphertext.
-   **`try_decrypt_payload(payload_bytes, password)`**: Parses the encrypted payload to extract metadata (salt, nonce, tag) and ciphertext. Derives the key and attempts to decrypt and verify the data. Raises `ValueError` if the password is wrong or data is corrupted.

### Pixel Selection
-   **`ga_pixel_selection(width, height, password="")`**: Implements the "Genetic Algorithm" (or rather, a deterministic shuffle) for pixel selection. Uses the password to seed a random number generator, creating a unique, reproducible order of pixel indices for embedding/extraction.

### Steganography Core
-   **`encode_data_into_image(img, payload_bytes, password="")`**: Embeds the binary representation of the payload into the least significant bits (LSB) of the image pixels. Uses `ga_pixel_selection` to determine the embedding order. Checks if the image has enough capacity.
-   **`extract_bits_from_image(img, password="")`**: Extracts the LSBs from all pixels in the order determined by `ga_pixel_selection` and returns them as a continuous bitstring.

### GUI Class (`StegApp`)
-   **`__init__(self)`**: Initializes the main Tkinter window and sets up the tabbed interface (Encode/Decode).
-   **`build_encode_tab(self, parent)`**: Constructs the UI elements for the "Encode" tab (file input, message box, password field, buttons).
-   **`build_decode_tab(self, parent)`**: Constructs the UI elements for the "Decode" tab.
-   **`browse_image_encode(self)`**: Opens a file dialog for the user to select a cover image for encoding.
-   **`encode_and_save(self)`**: Orchestrates the encoding process: validates inputs, compresses and encrypts the message, embeds it into the image, and saves the resulting stego image.
-   **`browse_image_decode(self)`**: Opens a file dialog for the user to select a stego image for decoding.
-   **`decode_image(self)`**: Orchestrates the decoding process: extracts bits from the image, parses the payload, decrypts and decompresses the data, and displays the secret message.
