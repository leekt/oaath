//! One-time encrypted artifact release.
//!
//! ```text
//! state and owner        the artifact record's `claimedAt` owns "released"
//! transitions            sealed -> claimed, exactly once
//! terminal               claimed; a second claim fails closed
//! retry positively safe? only when the caller's transaction rolled back. The
//!                        claim commits before the KMS is asked to decrypt, so
//!                        a decrypt or transport failure burns the artifact
//!                        instead of risking a second release
//! crash/reload           a crash before commit leaves the artifact claimable
//! ```

use crate::authentication::RelayCaller;
use crate::error::{RelayErrorCode, RelayResult};
use crate::records::EncryptedArtifactRecord;
use crate::store::RelayTransaction;

/// The claimed record; the caller opens its `ciphertext_ref` after the commit.
pub async fn claim_encrypted_artifact(
    transaction: &mut dyn RelayTransaction,
    caller: &RelayCaller,
    artifact_id: &str,
    claimed_at: u64,
) -> RelayResult<EncryptedArtifactRecord> {
    // An artifact bound to another client is indistinguishable from an unknown one.
    let record = transaction
        .lock_encrypted_artifact(artifact_id)
        .await?
        .filter(|record| record.client_id == caller.client_id)
        .ok_or(RelayErrorCode::NotFound)?;
    if record.claimed_at.is_some() {
        return Err(RelayErrorCode::ArtifactAlreadyClaimed);
    }
    if !transaction
        .claim_encrypted_artifact(artifact_id, claimed_at)
        .await?
    {
        return Err(RelayErrorCode::StateAmbiguous);
    }
    Ok(record)
}
