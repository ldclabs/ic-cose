use super::format_error;

use k256::ecdsa::signature::hazmat::PrehashVerifier;

pub use k256::{ecdsa, schnorr};

/// Verifies an ECDSA signature using secp256k1 curve.
///
/// # Arguments
/// * `public_key` - SEC1 encoded public key bytes
/// * `message_hash` - 32-byte message hash to verify
/// * `signature` - ECDSA signature bytes
///
/// # Returns
/// Ok(()) if verification succeeds, Err(String) with error message otherwise
pub fn secp256k1_verify_ecdsa(
    public_key: &[u8],
    message_hash: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if message_hash.len() != 32 {
        return Err("message_hash must be 32 bytes".to_string());
    }
    let key = ecdsa::VerifyingKey::from_sec1_bytes(public_key).map_err(format_error)?;
    let sig = ecdsa::Signature::try_from(signature).map_err(format_error)?;
    match key.verify_prehash(message_hash, &sig).is_ok() {
        true => Ok(()),
        false => Err("secp256k1 signature verification failed".to_string()),
    }
}

/// Verifies ECDSA signature against multiple public keys.
///
/// # Arguments
/// * `public_keys` - List of SEC1 encoded public keys
/// * `message_hash` - 32-byte message hash to verify
/// * `signature` - ECDSA signature bytes
///
/// # Returns
/// Ok(()) if any key verifies the signature, Err(String) otherwise
pub fn secp256k1_verify_ecdsa_any(
    public_keys: &[ecdsa::VerifyingKey],
    message_hash: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if message_hash.len() != 32 {
        return Err("message_hash must be 32 bytes".to_string());
    }

    let sig = ecdsa::Signature::try_from(signature).map_err(format_error)?;
    match public_keys
        .iter()
        .any(|key| key.verify_prehash(message_hash, &sig).is_ok())
    {
        true => Ok(()),
        false => Err("secp256k1 signature verification failed".to_string()),
    }
}

/// Verifies BIP-340 Schnorr signature using secp256k1 curve.
///
/// # Arguments
/// * `public_key` - Compressed SEC1 or 32-byte x-only public key
/// * `message` - Message to verify (raw bytes)
/// * `signature` - Signature to verify (64 bytes)
///
/// # Returns
/// Ok(()) if verification succeeds, Err(String) with error message otherwise
pub fn secp256k1_verify_bip340(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let key_bytes = if public_key.len() == 33 {
        if !matches!(public_key[0], 0x02 | 0x03) {
            return Err("invalid compressed secp256k1 public key prefix".to_string());
        }
        &public_key[1..]
    } else {
        public_key
    };
    if key_bytes.len() != 32 {
        return Err(format!(
            "public_key must be 32 bytes or 33 bytes with prefix, got {}",
            public_key.len()
        ));
    }
    if signature.len() != 64 {
        return Err(format!(
            "signature must be 64 bytes, got {}",
            signature.len()
        ));
    }
    let key_bytes = k256::FieldBytes::try_from(key_bytes).map_err(format_error)?;
    let key = schnorr::VerifyingKey::from_bytes(&key_bytes).map_err(format_error)?;
    let sig = schnorr::Signature::try_from(signature).map_err(format_error)?;
    match key.verify_raw(message, &sig).is_ok() {
        true => Ok(()),
        false => Err("schnorr secp256k1 signature verification failed".to_string()),
    }
}

/// Verifies BIP-340 Schnorr signature against multiple public keys.
///
/// # Arguments
/// * `public_keys` - List of BIP-340 public keys
/// * `message` - Raw message bytes to verify
/// * `signature` - 64-byte signature to verify
///
/// # Returns
/// Ok(()) if any key verifies the signature, Err(String) otherwise
pub fn secp256k1_verify_bip340_any(
    public_keys: &[schnorr::VerifyingKey],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if signature.len() != 64 {
        return Err(format!(
            "signature must be 64 bytes, got {}",
            signature.len()
        ));
    }
    let sig = schnorr::Signature::try_from(signature).map_err(format_error)?;
    match public_keys
        .iter()
        .any(|key| key.verify_raw(message, &sig).is_ok())
    {
        true => Ok(()),
        false => Err("schnorr secp256k1 signature verification failed".to_string()),
    }
}

#[cfg(test)]
mod test {
    use hex::decode;
    use k256::ecdsa::signature::hazmat::PrehashSigner;

    use super::*;

    #[test]
    fn secp256k1_verify_works() {
        // generated with:
        // dfx canister call ic_cose_canister ecdsa_public_key '(opt record {
        //     ns = "_";
        //     derivation_path = vec {};
        //   })' --ic
        let pk =
            decode("025ddf616f61959973238149361b788ec6bb8e01d896c80a6b82538cf27f61b934").unwrap();

        // generated with:
        // dfx canister call ic_cose_canister ecdsa_sign '(record {
        //     ns = "_";
        //     derivation_path = vec {};
        //     message = blob "\62\33\97\68\50\d2\fc\6a\b6\53\30\6b\33\2d\de\43\89\a4\e8\7b\79\d5\21\a3\31\68\3c\f9\01\02\c4\78";
        //   })' --ic
        let message =
            decode("6233976850d2fc6ab653306b332dde4389a4e87b79d521a331683cf90102c478").unwrap();
        let signature = decode("f17f8cb96a9e8845a3fd9a33fee76d9c54c1949b16ca23537d4f6f75a07ecdd355dd7ac662b9ae7a2d779ea6cb1ad399240f450024eef46d6e6ab1493fe1eb95").unwrap();
        assert!(secp256k1_verify_ecdsa(&pk, &message, &signature).is_ok());

        let signature = decode("6d8983dbeaf2977d2a41d69e0a6fb46b51fb7c1616a8ddd8bb948e1b08bb10e31eee92ef0f8b44ff62f231e6afd7f443a132414d431b57a6ce6dd23ffac8f878").unwrap();
        assert!(secp256k1_verify_ecdsa(&pk, &message, &signature).is_ok());
        assert!(secp256k1_verify_bip340(&pk, &message, &signature).is_err());
    }

    #[test]
    fn schnorr_secp256k1_verify_works() {
        // generated with:
        // dfx canister call ic_cose_canister schnorr_public_key '(variant { bip340secp256k1 }, opt record {
        //     ns = "_";
        //     derivation_path = vec {};
        //   })' --ic
        let pk =
            decode("0387f4b6c52971d340eade21f7d73a65111f5345ade1b13cac845a93bb87255129").unwrap();

        // generated with:
        // dfx canister call ic_cose_canister schnorr_sign '(variant { bip340secp256k1 }, record {
        //     ns = "_";
        //     derivation_path = vec {};
        //     message = blob "\62\33\97\68\50\d2\fc\6a\b6\53\30\6b\33\2d\de\43\89\a4\e8\7b\79\d5\21\a3\31\68\3c\f9\01\02\c4\78";
        //   })' --ic
        let message =
            decode("6233976850d2fc6ab653306b332dde4389a4e87b79d521a331683cf90102c478").unwrap();
        let signature = decode("a45e4cb08af0dd0eecc1afe26d6d65fc86de0fac1a5e81fb9e85f776afafb3165278ca25ddc3f53114bae8e42938cedbc3bdcbd423ce5cb8104a8c0c46b4c17b").unwrap();
        assert!(secp256k1_verify_bip340(&pk, &message, &signature).is_ok());
        assert!(secp256k1_verify_ecdsa(&pk, &message, &signature).is_err());
    }

    #[test]
    fn secp256k1_ecdsa_error_paths_work() {
        let signing_key = ecdsa::SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
        let verifying_key = *signing_key.verifying_key();
        let message = [9u8; 32];
        let signature: ecdsa::Signature = signing_key.sign_prehash(&message).unwrap();
        let signature = signature.to_bytes();
        let public_key = verifying_key.to_sec1_point(true);

        assert!(secp256k1_verify_ecdsa(public_key.as_bytes(), &message, &signature).is_ok());
        assert!(secp256k1_verify_ecdsa_any(&[verifying_key], &message, &signature).is_ok());
        assert_eq!(
            secp256k1_verify_ecdsa(public_key.as_bytes(), &[1, 2], &signature).unwrap_err(),
            "message_hash must be 32 bytes"
        );
        assert!(secp256k1_verify_ecdsa(&[1, 2, 3], &message, &signature).is_err());
        assert!(secp256k1_verify_ecdsa(public_key.as_bytes(), &message, &[1]).is_err());
        assert_eq!(
            secp256k1_verify_ecdsa(public_key.as_bytes(), &[8u8; 32], &signature).unwrap_err(),
            "secp256k1 signature verification failed"
        );
        assert_eq!(
            secp256k1_verify_ecdsa_any(&[verifying_key], &[1, 2], &signature).unwrap_err(),
            "message_hash must be 32 bytes"
        );
        assert!(secp256k1_verify_ecdsa_any(&[verifying_key], &message, &[1]).is_err());
        assert_eq!(
            secp256k1_verify_ecdsa_any(&[], &message, &signature).unwrap_err(),
            "secp256k1 signature verification failed"
        );
    }

    #[test]
    fn secp256k1_bip340_any_paths_work() {
        let pk =
            decode("0387f4b6c52971d340eade21f7d73a65111f5345ade1b13cac845a93bb87255129").unwrap();
        let message =
            decode("6233976850d2fc6ab653306b332dde4389a4e87b79d521a331683cf90102c478").unwrap();
        let signature = decode("a45e4cb08af0dd0eecc1afe26d6d65fc86de0fac1a5e81fb9e85f776afafb3165278ca25ddc3f53114bae8e42938cedbc3bdcbd423ce5cb8104a8c0c46b4c17b").unwrap();
        let key_bytes = k256::FieldBytes::try_from(&pk[1..]).unwrap();
        let verifying_key = schnorr::VerifyingKey::from_bytes(&key_bytes).unwrap();

        assert!(secp256k1_verify_bip340(&pk[1..], &message, &signature).is_ok());
        let mut invalid = pk.clone();
        invalid[0] = 0x04;
        assert!(secp256k1_verify_bip340(&invalid, &message, &signature).is_err());
        assert!(secp256k1_verify_bip340_any(&[verifying_key], &message, &signature).is_ok());
        assert!(secp256k1_verify_bip340(&[1, 2, 3], &message, &signature).is_err());
        assert!(secp256k1_verify_bip340(&pk, &message, &[1, 2]).is_err());
        assert_eq!(
            secp256k1_verify_bip340(&pk, b"wrong", &signature).unwrap_err(),
            "schnorr secp256k1 signature verification failed"
        );
        assert!(secp256k1_verify_bip340_any(&[verifying_key], &message, &[1]).is_err());
        assert_eq!(
            secp256k1_verify_bip340_any(&[], &message, &signature).unwrap_err(),
            "schnorr secp256k1 signature verification failed"
        );
    }
}
