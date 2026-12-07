use rsa::RsaPrivateKey;

pub fn describe<'a>(key: &'a RsaPrivateKey) -> &'a str {
    let _ = key;
    "rsa"
}
