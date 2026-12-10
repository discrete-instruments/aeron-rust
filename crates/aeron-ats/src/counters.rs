use aeron_common::ats::AtsSecurityMode;
use aeron_common::concurrent::{AtomicCounter, CountersManager};
use aeron_common::counters::{
    ATS_AEAD_ERRORS_TYPE_ID, ATS_BYTES_DECRYPTED_TYPE_ID, ATS_BYTES_ENCRYPTED_TYPE_ID,
    ATS_DISCARDS_NON_ATS_TYPE_ID, ATS_DROPPED_SM_TYPE_ID, ATS_EC_KEY_SIG_ERRORS_TYPE_ID,
    ATS_RSA_KEY_UNKNOWN_TYPE_ID, ATS_TRANSPORTS_TYPE_ID,
    ATS_UNICAST_RE_KEYING_RSA_KEY_MISMATCH_TYPE_ID, ATS_UNICAST_RE_KEYINGS_TYPE_ID,
};
use aeron_common::error::Result;
pub use aeron_common::counters::is_legacy_ats_counter;

/// ATS telemetry counters allocated at IDs `65..=74` in the driver's CnC counters buffer.
pub struct AtsCounters {
    pub transports: AtomicCounter,
    pub discards_non_ats: AtomicCounter,
    pub bytes_encrypted: AtomicCounter,
    pub bytes_decrypted: AtomicCounter,
    pub aead_errors: AtomicCounter,
    pub rsa_key_unknown: AtomicCounter,
    pub ec_key_sig_errors: AtomicCounter,
    pub unicast_rekeyings: AtomicCounter,
    pub unicast_rekeying_rsa_key_mismatch: AtomicCounter,
    pub dropped_sm: AtomicCounter,
}

impl AtsCounters {
    pub fn allocate(
        cm: &mut CountersManager,
        mode: AtsSecurityMode,
        identity_alg: &str,
    ) -> Result<Self> {
        let kem = match mode {
            AtsSecurityMode::Hybrid => "SecP384r1MLKEM1024",
            AtsSecurityMode::Cnsa2 => "ML-KEM-1024",
            AtsSecurityMode::Classical => "P-384",
        };
        let transports_label = format!(
            "ATS transports [mode={mode}, kem={kem}, sig={identity_alg}, aead=AES_256_GCM_SHA384]"
        );

        let alloc = |cm: &mut CountersManager, type_id: i32, label: &str| -> Result<AtomicCounter> {
            cm.new_counter(type_id, &type_id.to_le_bytes(), label)
        };

        Ok(Self {
            transports: alloc(cm, ATS_TRANSPORTS_TYPE_ID, &transports_label)?,
            discards_non_ats: alloc(
                cm,
                ATS_DISCARDS_NON_ATS_TYPE_ID,
                "ATS packets discarded because non-ATS on secured channel",
            )?,
            bytes_encrypted: alloc(cm, ATS_BYTES_ENCRYPTED_TYPE_ID, "ATS bytes encrypted")?,
            bytes_decrypted: alloc(cm, ATS_BYTES_DECRYPTED_TYPE_ID, "ATS bytes decrypted")?,
            aead_errors: alloc(cm, ATS_AEAD_ERRORS_TYPE_ID, "ATS AEAD authentication errors")?,
            rsa_key_unknown: alloc(
                cm,
                ATS_RSA_KEY_UNKNOWN_TYPE_ID,
                "ATS packets dropped due to unknown peer identity key",
            )?,
            ec_key_sig_errors: alloc(
                cm,
                ATS_EC_KEY_SIG_ERRORS_TYPE_ID,
                "ATS packets dropped due to invalid ephemeral key signature",
            )?,
            unicast_rekeyings: alloc(
                cm,
                ATS_UNICAST_RE_KEYINGS_TYPE_ID,
                "ATS unicast session re-keyings",
            )?,
            unicast_rekeying_rsa_key_mismatch: alloc(
                cm,
                ATS_UNICAST_RE_KEYING_RSA_KEY_MISMATCH_TYPE_ID,
                "ATS unicast re-keyings rejected due to identity key mismatch",
            )?,
            dropped_sm: alloc(
                cm,
                ATS_DROPPED_SM_TYPE_ID,
                "ATS incoming status messages dropped",
            )?,
        })
    }
}
