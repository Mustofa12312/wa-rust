use crate::error::CryptoError;
use crate::signal::xed_sign;
use hmac::{Hmac, Mac};
use prost::Message;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use wa_proto::adv::{
    AdvDeviceIdentity, AdvEncryptionType, AdvSignedDeviceIdentity, AdvSignedDeviceIdentityHmac,
};
use xeddsa::xed25519::PublicKey as XedPublicKey;
use xeddsa::Verify;

type HmacSha256 = Hmac<Sha256>;

const ADV_ACCOUNT_SIG_PREFIX: &[u8] = &[0x06, 0x00];
const ADV_DEVICE_SIG_PREFIX: &[u8] = &[0x06, 0x01];
const ADV_HOSTED_ACCOUNT_SIG_PREFIX: &[u8] = &[0x06, 0x05];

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

    let mut mac = <HmacSha256 as Mac>::new_from_slice(adv_secret_key).map_err(|_| {
        CryptoError::InvalidKeyLength {
            expected: 32,
            actual: adv_secret_key.len(),
        }
    })?;
    if signed_hmac.account_type == Some(AdvEncryptionType::Hosted as i32) {
        mac.update(ADV_HOSTED_ACCOUNT_SIG_PREFIX);
    }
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
    let mut mac = <HmacSha256 as Mac>::new_from_slice(adv_secret_key).map_err(|_| {
        CryptoError::InvalidKeyLength {
            expected: 32,
            actual: adv_secret_key.len(),
        }
    })?;
    mac.update(&details);
    let tag = mac.finalize().into_bytes().to_vec();
    Ok(AdvSignedDeviceIdentityHmac {
        details: Some(details.into()),
        hmac: Some(tag.into()),
        account_type: Some(0),
    })
}

/// Verifies `account_signature` on an `ADVSignedDeviceIdentity` using XEd25519
/// (`[6, 0] || details || companion_identity_pub` signed by primary account's Curve25519 key).
pub fn verify_account_signature(
    signed_id: &AdvSignedDeviceIdentity,
    companion_identity_pub: &[u8; 32],
    is_hosted: bool,
) -> Result<AdvDeviceIdentity, CryptoError> {
    let details = signed_id
        .details
        .as_ref()
        .ok_or_else(|| CryptoError::MissingState("missing ADV details".into()))?;
    let acc_key_bytes: [u8; 32] = signed_id
        .account_signature_key
        .as_ref()
        .ok_or_else(|| CryptoError::MissingState("missing account_signature_key".into()))?
        .as_ref()
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength {
            expected: 32,
            actual: 0,
        })?;
    let acc_sig: [u8; 64] = signed_id
        .account_signature
        .as_ref()
        .ok_or_else(|| CryptoError::MissingState("missing account_signature".into()))?
        .as_ref()
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;

    let prefix = if is_hosted {
        ADV_HOSTED_ACCOUNT_SIG_PREFIX
    } else {
        ADV_ACCOUNT_SIG_PREFIX
    };

    let mut acc_msg = Vec::with_capacity(2 + details.len() + companion_identity_pub.len());
    acc_msg.extend_from_slice(prefix);
    acc_msg.extend_from_slice(details);
    acc_msg.extend_from_slice(companion_identity_pub);

    XedPublicKey(acc_key_bytes)
        .verify(&acc_msg, &acc_sig)
        .map_err(|_| CryptoError::InvalidSignature)?;

    Ok(AdvDeviceIdentity::decode(details.as_ref())?)
}

/// Signs companion `ADVDeviceIdentity` details using XEd25519 with the companion's Curve25519
/// identity private key (`[6, 1] || details || companion_pub || account_signature_key`).
pub fn sign_companion_device_identity(
    signed_id: &mut AdvSignedDeviceIdentity,
    companion_identity_priv: &[u8; 32],
    companion_identity_pub: &[u8; 32],
) -> Result<AdvDeviceIdentity, CryptoError> {
    let details = signed_id
        .details
        .as_ref()
        .ok_or_else(|| CryptoError::MissingState("missing ADV details".into()))?;
    let account_sig_key = signed_id
        .account_signature_key
        .as_ref()
        .ok_or_else(|| CryptoError::MissingState("missing account_signature_key".into()))?;

    let mut msg = Vec::with_capacity(2 + details.len() + 32 + account_sig_key.len());
    msg.extend_from_slice(ADV_DEVICE_SIG_PREFIX);
    msg.extend_from_slice(details);
    msg.extend_from_slice(companion_identity_pub);
    msg.extend_from_slice(account_sig_key);

    let sig: [u8; 64] = xed_sign(companion_identity_priv, &msg);
    signed_id.device_signature = Some(sig.to_vec().into());
    Ok(AdvDeviceIdentity::decode(details.as_ref())?)
}

/// Verifies both `account_signature` and `device_signature` on an `ADVSignedDeviceIdentity` via XEd25519.
pub fn verify_signed_device_identity(
    signed_id: &AdvSignedDeviceIdentity,
    companion_identity_pub: &[u8; 32],
) -> Result<AdvDeviceIdentity, CryptoError> {
    let parsed = verify_account_signature(signed_id, companion_identity_pub, false)?;

    let details = signed_id.details.as_ref().unwrap();
    let acc_key_bytes = signed_id.account_signature_key.as_ref().unwrap();
    let dev_sig: [u8; 64] = signed_id
        .device_signature
        .as_ref()
        .ok_or_else(|| CryptoError::MissingState("missing device_signature".into()))?
        .as_ref()
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;

    let mut dev_msg = Vec::with_capacity(2 + details.len() + 32 + acc_key_bytes.len());
    dev_msg.extend_from_slice(ADV_DEVICE_SIG_PREFIX);
    dev_msg.extend_from_slice(details);
    dev_msg.extend_from_slice(companion_identity_pub);
    dev_msg.extend_from_slice(acc_key_bytes);

    XedPublicKey(*companion_identity_pub)
        .verify(&dev_msg, &dev_sig)
        .map_err(|_| CryptoError::InvalidSignature)?;

    Ok(parsed)
}

/// Helper for tests/simulations to produce primary account XEd25519 signature over companion ADV details.
pub fn sign_account_device_identity(
    details: &[u8],
    account_priv: &[u8; 32],
    account_pub: &[u8; 32],
    companion_public_key: &[u8; 32],
) -> AdvSignedDeviceIdentity {
    let mut acc_msg = Vec::with_capacity(2 + details.len() + companion_public_key.len());
    acc_msg.extend_from_slice(ADV_ACCOUNT_SIG_PREFIX);
    acc_msg.extend_from_slice(details);
    acc_msg.extend_from_slice(companion_public_key);
    let acc_sig: [u8; 64] = xed_sign(account_priv, &acc_msg);

    AdvSignedDeviceIdentity {
        details: Some(details.to_vec().into()),
        account_signature_key: Some(account_pub.to_vec().into()),
        account_signature: Some(acc_sig.to_vec().into()),
        device_signature: None,
    }
}
