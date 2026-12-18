//! Follow filenames already identify peers. Fetching every profile here would resolve
//! every homeserver concurrently, before the inbox scheduler can pace the work.

use super::{canonical_pubky, Result, TransportError};
use pubky_messenger::pubky::{
    self, errors::RequestError, PubkyResource, PublicKey, PublicStorage, StatusCode,
};
use std::{collections::HashSet, time::Duration};

const DIRECTORY: &str = "/pub/pubky.app/follows/";

pub(super) async fn list(storage: &PublicStorage, owner: PublicKey) -> Result<Vec<String>> {
    let entries = tokio::time::timeout(Duration::from_secs(15), read_directory(storage, &owner))
        .await
        .map_err(|_| TransportError::Messenger("follow listing timed out".into()))?
        .map_err(|e| TransportError::Messenger(format!("list follows: {e}")))?;
    Ok(peer_keys(&owner, entries))
}

async fn read_directory(
    storage: &PublicStorage,
    owner: &PublicKey,
) -> pubky::Result<Vec<PubkyResource>> {
    let directory = PubkyResource::new(owner.clone(), DIRECTORY)?;
    match storage.list(directory)?.shallow(true).send().await {
        Err(pubky::Error::Request(RequestError::Server { status, .. }))
            if status == StatusCode::NOT_FOUND || status == StatusCode::GONE =>
        {
            Ok(Vec::new())
        }
        result => result,
    }
}

fn peer_keys(owner: &PublicKey, entries: Vec<PubkyResource>) -> Vec<String> {
    let mut seen = HashSet::new();
    entries
        .iter()
        .filter(|entry| &entry.owner == owner)
        .filter_map(|entry| entry.path.as_str().strip_prefix(DIRECTORY))
        .filter(|name| !name.contains('/'))
        .filter_map(|name| canonical_pubky(name).ok())
        .filter(|key| seen.insert(key.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_unique_direct_follows_of_the_owner_are_registered() {
        let owner: PublicKey = pkarr::Keypair::random().public_key().into();
        let keys: Vec<_> = (0..2)
            .map(|_| pkarr::Keypair::random().public_key().to_string())
            .collect();
        let entry =
            |name: &str| PubkyResource::new(owner.clone(), format!("{DIRECTORY}{name}")).unwrap();
        let mut entries: Vec<_> = keys.iter().map(|key| entry(key)).collect();
        entries.push(entry("invalid"));
        entries.push(entry(&keys[0]));
        let other: PublicKey = pkarr::Keypair::random().public_key().into();
        entries.push(entry(&format!("nested/{}", other.z32())));
        entries.push(
            PubkyResource::new(other.clone(), format!("{DIRECTORY}{}", other.z32())).unwrap(),
        );
        entries.push(
            PubkyResource::new(owner.clone(), format!("/pub/other/{}", other.z32())).unwrap(),
        );
        assert_eq!(peer_keys(&owner, entries), keys);
    }
}
