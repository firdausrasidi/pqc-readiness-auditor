use ed25519_dalek::SigningKey;
use rustls::ClientConfig;

pub fn build(key: SigningKey, config: ClientConfig) -> (SigningKey, ClientConfig) {
    let _cipher = ChaCha20Poly1305;
    let _name = "ml-kem";
    (key, config)
}
