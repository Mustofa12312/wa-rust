use crate::error::CryptoError;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use prost::Message;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use wa_proto::adv::{AdvDeviceIdentity, AdvSignedDeviceIdentity, AdvSignedDeviceIdentityHmac};

type HmacSha256 = Hmac<Sha256>;

const ADV_ACCOUNT_SIG_PREFIX: &[u8] = &[0x06, 0x00];
const ADV_DEVICE_SIG_PREFIX: &[u8] = &[0x06, 0x01];

/// Verifies `ADVSignedDeviceIdentityHMAC` sent by the primary phone during QR pairing.
pub fn verify_adv_hmac(
    signed_hmac: &AdvSignedDeviceIdentityHmac,
    adv_secret_key: &[u8; 32],
) -> Result<AdvSignedDeviceIdentity, CryptoError> {
    let details = signed_hmac
        .details
        .as_ref()
        .ok_or_else(|| CryptoError::MissingState("missing ADV HMAC details".into()))?;
    let expected_mac = signed_hmac
        .hmac
        .as_ref()
        .ok_or_else(|| CryptoError::MissingState("missing ADV HMAC tag".into()))?;

    let mut mac = <HmacSha256 as Mac>::new_from_slice(adv_secret_key)
        .map_err(|_| CryptoError::InvalidKeyLength { expected: 32, actual: adv_secret_key.len() })?;
    mac.update(details);
    let computed = mac.finalize().into_bytes();
    if computed.as_slice().ct_eq(expected_mac.as_ref()).unwrap_u8() != 1 {
        return Err(CryptoError::InvalidMac);
    }

    Ok(AdvSignedDeviceIdentity::decode(details.as_ref())?)
}

/// Generates an `ADVSignedDeviceIdentityHMAC` (used by test harness or primary signer simulation).
pub fn create_adv_hmac(
    identity: &AdvSignedDeviceIdentity,
    adv_secret_key: &[u8; 32],
) -> Result<AdvSignedDeviceIdentityHmac, CryptoError> {
    let details = identity.encode_to_vec();
    let mut mac = <HmacSha256 as Mac>::new_from_slice(adv_secret_key)
        .map_err(|_| CryptoError::InvalidKeyLength { expected: 32, actual: adv_secret_key.len() })?;
    mac.update(&details);
    let tag = mac.finalize().into_bytes().to_vec();
    Ok(AdvSignedDeviceIdentityHmac {
        details: Some(details.into()),
        hmac: Some(tag.into()),
        account_type: Some(0),
    })
}

/// Signs companion `ADVDeviceIdentity` details with the companion's Ed25519 signing key
/// (`ADV_DEVICE_SIG_PREFIX || details || account_signature_key`).
pub fn sign_companion_device_identity(
    signed_id: &mut AdvSignedDeviceIdentity,
    companion_signing_key: &SigningKey,
) -> Result<AdvDeviceIdentity, CryptoError> {
    let details = signed_id
        .details
        .as_ref()
        .ok_or_else(|| CryptoError::MissingState("missing ADV details".into()))?;
    let account_sig_key = signed_id
        .account_signature_key
        .as_ref()
        .ok_or_else(|| CryptoError::MissingState("missing account_signature_key".into()))?;

    let mut msg = Vec::with_capacity(2 + details.len() + account_sig_key.len());
    msg.extend_from_slice(ADV_DEVICE_SIG_PREFIX);
    msg.extend_from_slice(details);
    msg.extend_from_slice(account_sig_key);

    let sig: Signature = companion_signing_key.sign(&msg);
    signed_id.device_signature = Some(sig.to_bytes().to_vec().into());
    Ok(AdvDeviceIdentity::decode(details.as_ref())?)
}

/// Verifies both `account_signature` and `device_signature` on an `ADVSignedDeviceIdentity`.
pub fn verify_signed_device_identity(
    signed_id: &AdvSignedDeviceIdentity,
    companion_public_key: &[u8; 32],
) -> Result<AdvDeviceIdentity, CryptoError> {
    let details = signed_id
        .details
        .as_ref()
        .ok_or_else(|| CryptoError::MissingState("missing ADV details".into()))?;
    let acc_key_bytes = signed_id
        .account_signature_key
        .as_ref()
        .ok_or_else(|| CryptoError::MissingState("missing account_signature_key".into()))?;
    let acc_sig_bytes = signed_id
        .account_signature
        .as_ref()
        .ok_or_else(|| CryptoError::MissingState("missing account_signature".into()))?;
    let dev_sig_bytes = signed_id
        .device_signature
        .as_ref()
        .ok_or_else(|| CryptoError::MissingState("missing device_signature".into()))?;

    let acc_vk = VerifyingKey::from_bytes(
        acc_key_bytes
            .as_ref()
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength { expected: 32, actual: acc_key_bytes.len() })?,
    )
    .map_err(|_| CryptoError::InvalidSignature)?;
    let acc_sig = Signature::from_slice(acc_sig_bytes).map_err(|_| CryptoError::InvalidSignature)?;

    let mut acc_msg = Vec::with_capacity(2 + details.len() + companion_public_key.len());
    acc_msg.extend_from_slice(ADV_ACCOUNT_SIG_PREFIX);
    acc_msg.extend_from_slice(details);
    acc_msg.extend_from_slice(companion_public_key);
    acc_vk
        .verify(&acc_msg, &acc_sig)
        .map_err(|_| CryptoError::InvalidSignature)?;

    let dev_vk = VerifyingKey::from_bytes(companion_public_key)
        .map_err(|_| CryptoError::InvalidSignature)?;
    let dev_sig = Signature::from_slice(dev_sig_bytes).map_err(|_| CryptoError::InvalidSignature)?;

    let mut dev_msg = Vec::with_capacity(2 + details.len() + acc_key_bytes.len());
    dev_msg.extend_from_slice(ADV_DEVICE_SIG_PREFIX);
    dev_msg.extend_from_slice(details);
    dev_msg.extend_from_slice(acc_key_bytes);
    dev_vk
        .verify(&dev_msg, &dev_sig)
        .map_err(|_| CryptoError::InvalidSignature)?;

    Ok(AdvDeviceIdentity::decode(details.as_ref())?)
}

/// Helper for tests/simulations to produce primary account signature over companion ADV details.
pub fn sign_account_device_identity(
    details: &[u8],
    account_signing_key: &SigningKey,
    companion_public_key: &[u8; 32],
) -> AdvSignedDeviceIdentity {
    let acc_pub = account_signing_key.verifying_key().to_bytes();
    let mut acc_msg = Vec::with_capacity(2 + details.len() + companion_public_key.len());
    acc_msg.extend_from_slice(ADV_ACCOUNT_SIG_PREFIX);
    acc_msg.extend_from_slice(details);
    acc_msg.extend_from_slice(companion_public_key);
    let acc_sig = account_signing_key.sign(&acc_msg);

    AdvSignedDeviceIdentity {
        details: Some(details.to_vec().into()),
        account_signature_key: Some(acc_pub.to_vec().into()),
        account_signature: Some(acc_sig.to_bytes().to_vec().into()),
        device_signature: None,
    }
}
