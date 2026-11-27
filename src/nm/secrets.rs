//! Secret Service storage for Wi-Fi PSKs.
//!
//! nmrui reads the two item formats that desktop tools write to
//! `org.freedesktop.secrets`:
//!
//! * **nm-applet / GNOME** — one item per secret key, with the string
//!   attributes `connection-uuid`, `setting-name` and `setting-key` (schema
//!   `org.freedesktop.NetworkManager.Connection`); the secret value is the
//!   plain string. nmrui also *writes* this format.
//! * **plasma-nm** (QtKeychain) — one item per setting, with the attributes
//!   `xdg:schema=org.qt.keychain`, `server=Network Management` and
//!   `user={uuid};{setting-name}`; the secret value is a compact JSON object of
//!   that setting's secrets, e.g. `{"psk":"…"}`.
//!
//! A lookup never unlocks a locked collection: unlocking is the desktop
//! session's job (PAM unlocks ksecretd on this machine). A locked item is
//! treated as a miss.

use std::{collections::HashMap, future::Future, pin::Pin, sync::Mutex};

use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::action::Secret;

/// The setting that holds a Wi-Fi PSK.
pub const SETTING_WIRELESS_SECURITY: &str = "802-11-wireless-security";

/// The Wi-Fi pre-shared key inside that setting.
pub const KEY_PSK: &str = "psk";

/// plasma-nm's schema name.
pub const PLASMA_SCHEMA: &str = "org.qt.keychain";

/// plasma-nm's `server` attribute value.
pub const PLASMA_SERVER: &str = "Network Management";

/// A store operation failed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StoreError {
    /// The collection holding the item is locked.
    #[error("wallet is locked")]
    Locked,
    /// No Secret Service (or no session bus) is reachable.
    #[error("secret service is unavailable")]
    Unavailable,
    /// Any other backend failure.
    #[error("{0}")]
    Backend(String),
}

impl StoreError {
    /// Whether this failure means the wallet cannot be used at all this run.
    ///
    /// A locked or missing wallet disables the "remember" toggle and shows one
    /// warning toast.
    #[must_use]
    pub fn is_unavailable(&self) -> bool {
        matches!(self, Self::Locked | Self::Unavailable)
    }
}

impl From<secret_service::Error> for StoreError {
    fn from(error: secret_service::Error) -> Self {
        match error {
            secret_service::Error::Locked => Self::Locked,
            secret_service::Error::Unavailable => Self::Unavailable,
            other => Self::Backend(other.to_string()),
        }
    }
}

/// A boxed future, so [`SecretStore`] stays object-safe behind `Arc<dyn …>`.
pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Persistent storage for Wi-Fi PSKs, keyed by connection UUID.
///
/// The methods are async and the trait is `Send + Sync`, so one store can be
/// shared between the secret-agent glue and the worker.
pub trait SecretStore: Send + Sync + 'static {
    /// Find the stored PSK for `uuid`, or `None` when there is no item.
    ///
    /// A locked or unavailable wallet is reported as an error so the caller can
    /// disable remembering; it must never trigger an unlock prompt.
    fn lookup_psk(&self, uuid: Uuid) -> StoreFuture<'_, Result<Option<Secret>, StoreError>>;

    /// Store `secret` as the nm-applet item for `uuid`.
    fn store_psk<'a>(
        &'a self,
        uuid: Uuid,
        connection_id: &'a str,
        secret: &'a Secret,
    ) -> StoreFuture<'a, Result<(), StoreError>>;

    /// Delete every stored PSK item for `uuid`.
    fn delete(&self, uuid: Uuid) -> StoreFuture<'_, Result<(), StoreError>>;
}

/// Whether `attributes` are the nm-applet item for `uuid`'s Wi-Fi PSK.
#[must_use]
pub fn is_nm_applet_psk(attributes: &HashMap<String, String>, uuid: &str) -> bool {
    attributes.get("connection-uuid").map(String::as_str) == Some(uuid)
        && attributes.get("setting-name").map(String::as_str) == Some(SETTING_WIRELESS_SECURITY)
        && attributes.get("setting-key").map(String::as_str) == Some(KEY_PSK)
}

/// The kind of plasma-nm item found for a Wi-Fi PSK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlasmaItem {
    /// A `type=plaintext` item whose secret is JSON.
    Plaintext,
    /// The legacy `type=map` binary format, which nmrui cannot read.
    Map,
}

/// Classify a plasma-nm item for `uuid`'s Wi-Fi PSK, if `attributes` match.
#[must_use]
pub fn plasma_nm_item(attributes: &HashMap<String, String>, uuid: &str) -> Option<PlasmaItem> {
    if attributes.get("xdg:schema").map(String::as_str) != Some(PLASMA_SCHEMA) {
        return None;
    }
    if attributes.get("server").map(String::as_str) != Some(PLASMA_SERVER) {
        return None;
    }
    let user = plasma_user(uuid);
    if attributes.get("user").map(String::as_str) != Some(user.as_str()) {
        return None;
    }
    match attributes.get("type").map(String::as_str) {
        Some("plaintext") => Some(PlasmaItem::Plaintext),
        Some("map") => Some(PlasmaItem::Map),
        _ => None,
    }
}

/// Parse a plasma-nm `type=plaintext` secret and take its `psk`.
///
/// Malformed JSON, a non-string value, or a missing `psk` is a miss with a
/// debug log. The other values are zeroized before the map is dropped.
#[must_use]
pub fn plasma_nm_psk(secret: &[u8]) -> Option<Secret> {
    let mut secrets: HashMap<String, String> = match serde_json::from_slice(secret) {
        Ok(secrets) => secrets,
        Err(error) => {
            tracing::debug!(%error, "ignoring malformed plasma-nm secret");
            return None;
        }
    };
    let psk = secrets.remove(KEY_PSK);
    // `psk` moves into the zeroizing `Secret`; wipe the other secrets now.
    for value in secrets.values_mut() {
        value.zeroize();
    }
    match psk {
        Some(psk) => Some(Secret::new(psk)),
        None => {
            tracing::debug!("ignoring plasma-nm secret without a psk");
            None
        }
    }
}

/// The `user` attribute of the plasma-nm item for `uuid`'s Wi-Fi PSK:
/// `{<uuid>};802-11-wireless-security`, with literal braces around the UUID
/// (plasma-nm's `"{" + uuid + "};" + settingName`).
fn plasma_user(uuid: &str) -> String {
    format!("{{{uuid}}};{SETTING_WIRELESS_SECURITY}")
}

/// Schema name nm-applet stores its items under (libsecret writes it as the
/// `xdg:schema` attribute).
pub const NM_APPLET_SCHEMA: &str = "org.freedesktop.NetworkManager.Connection";

/// Attributes that select the nm-applet item for `uuid`'s Wi-Fi PSK.
///
/// `xdg:schema` is not part of the search: nm-applet's schema is
/// `SECRET_SCHEMA_DONT_MATCH_NAME`, so items written without it still count.
fn nm_applet_search(uuid: &str) -> HashMap<String, String> {
    HashMap::from([
        ("connection-uuid".to_owned(), uuid.to_owned()),
        (
            "setting-name".to_owned(),
            SETTING_WIRELESS_SECURITY.to_owned(),
        ),
        ("setting-key".to_owned(), KEY_PSK.to_owned()),
    ])
}

/// Label and attributes of the item nmrui writes for `uuid`'s Wi-Fi PSK, the
/// same as nm-applet's `secret_password_storev` call produces.
fn nm_applet_item(uuid: &str, connection_id: &str) -> (String, HashMap<String, String>) {
    let label = format!("Network secret for {connection_id}/{SETTING_WIRELESS_SECURITY}/{KEY_PSK}");
    let mut attributes = nm_applet_search(uuid);
    attributes.insert("xdg:schema".to_owned(), NM_APPLET_SCHEMA.to_owned());
    (label, attributes)
}

/// Attributes that select the plasma-nm item for `uuid`'s Wi-Fi PSK.
///
/// `type` is deliberately not part of the search so a legacy `map` item is
/// found and logged instead of silently ignored.
fn plasma_nm_search(uuid: &str) -> HashMap<String, String> {
    HashMap::from([
        ("xdg:schema".to_owned(), PLASMA_SCHEMA.to_owned()),
        ("server".to_owned(), PLASMA_SERVER.to_owned()),
        ("user".to_owned(), plasma_user(uuid)),
    ])
}

/// Borrow an owned attribute map in the form `secret-service` takes.
fn borrowed(attributes: &HashMap<String, String>) -> HashMap<&str, &str> {
    attributes
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect()
}

/// The real Secret Service backend.
pub struct SecretServiceStore {
    service: secret_service::SecretService<'static>,
}

impl SecretServiceStore {
    /// Connect to the session bus and open a Secret Service session.
    pub async fn connect() -> Result<Self, StoreError> {
        let service =
            secret_service::SecretService::connect(secret_service::EncryptionType::Dh).await?;
        Ok(Self { service })
    }
}

impl SecretStore for SecretServiceStore {
    fn lookup_psk(&self, uuid: Uuid) -> StoreFuture<'_, Result<Option<Secret>, StoreError>> {
        Box::pin(async move {
            let uuid = uuid.to_string();
            let mut saw_locked = false;

            // nm-applet / GNOME first.
            let found = self
                .service
                .search_items(borrowed(&nm_applet_search(&uuid)))
                .await?;
            if let Some(item) = found.unlocked.first() {
                let attributes = item.get_attributes().await?;
                if is_nm_applet_psk(&attributes, &uuid) {
                    let bytes = Zeroizing::new(item.get_secret().await?);
                    return Ok(Some(Secret::new(
                        String::from_utf8_lossy(&bytes).into_owned(),
                    )));
                }
            }
            saw_locked |= !found.locked.is_empty();

            // plasma-nm next.
            let found = self
                .service
                .search_items(borrowed(&plasma_nm_search(&uuid)))
                .await?;
            for item in &found.unlocked {
                let attributes = item.get_attributes().await?;
                match plasma_nm_item(&attributes, &uuid) {
                    Some(PlasmaItem::Plaintext) => {
                        let bytes = Zeroizing::new(item.get_secret().await?);
                        return Ok(plasma_nm_psk(&bytes));
                    }
                    Some(PlasmaItem::Map) => {
                        tracing::debug!("skipping legacy plasma-nm map secret");
                    }
                    None => {}
                }
            }
            saw_locked |= !found.locked.is_empty();

            if saw_locked {
                Err(StoreError::Locked)
            } else {
                Ok(None)
            }
        })
    }

    fn store_psk<'a>(
        &'a self,
        uuid: Uuid,
        connection_id: &'a str,
        secret: &'a Secret,
    ) -> StoreFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let collection = self.service.get_default_collection().await?;
            // Refuse rather than let `create_item` raise an interactive unlock
            // prompt; the desktop session owns unlocking.
            if collection.is_locked().await? {
                return Err(StoreError::Locked);
            }
            let (label, attributes) = nm_applet_item(&uuid.to_string(), connection_id);
            collection
                .create_item(
                    &label,
                    borrowed(&attributes),
                    secret.expose().as_bytes(),
                    true,
                    "text/plain",
                )
                .await?;
            Ok(())
        })
    }

    fn delete(&self, uuid: Uuid) -> StoreFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            let uuid = uuid.to_string();
            let mut saw_locked = false;

            // Remove both formats so forgetting a profile does not leave a
            // stale PSK behind. Locked items are skipped, never unlocked.
            let found = self
                .service
                .search_items(borrowed(&nm_applet_search(&uuid)))
                .await?;
            saw_locked |= !found.locked.is_empty();
            for item in found.unlocked {
                item.delete().await?;
            }
            let found = self
                .service
                .search_items(borrowed(&plasma_nm_search(&uuid)))
                .await?;
            saw_locked |= !found.locked.is_empty();
            for item in found.unlocked {
                item.delete().await?;
            }

            if saw_locked {
                Err(StoreError::Locked)
            } else {
                Ok(())
            }
        })
    }
}

/// A store used when the Secret Service could not be opened at startup.
///
/// It never finds or writes anything, so nmrui keeps running without a wallet.
#[derive(Debug, Default)]
pub struct NoneStore;

impl SecretStore for NoneStore {
    fn lookup_psk(&self, _uuid: Uuid) -> StoreFuture<'_, Result<Option<Secret>, StoreError>> {
        Box::pin(async { Ok(None) })
    }

    fn store_psk<'a>(
        &'a self,
        _uuid: Uuid,
        _connection_id: &'a str,
        _secret: &'a Secret,
    ) -> StoreFuture<'a, Result<(), StoreError>> {
        Box::pin(async { Ok(()) })
    }

    fn delete(&self, _uuid: Uuid) -> StoreFuture<'_, Result<(), StoreError>> {
        Box::pin(async { Ok(()) })
    }
}

/// How a [`FakeStore`] should behave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FakeMode {
    /// Lookups and writes behave normally.
    #[default]
    Ready,
    /// Every operation reports a locked wallet.
    Locked,
    /// Every operation reports an unreachable wallet.
    Unavailable,
}

/// In-memory [`SecretStore`] for tests.
#[derive(Debug, Default)]
pub struct FakeStore {
    inner: Mutex<FakeInner>,
}

#[derive(Debug, Default)]
struct FakeInner {
    entries: HashMap<Uuid, Secret>,
    mode: FakeMode,
    stored: Vec<(Uuid, String, Secret)>,
    deleted: Vec<Uuid>,
    lookups: usize,
}

impl FakeStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed the PSK a lookup should find for `uuid`.
    pub fn set_psk(&self, uuid: Uuid, psk: &str) {
        self.inner
            .lock()
            .expect("fake store lock")
            .entries
            .insert(uuid, Secret::new(psk.to_owned()));
    }

    /// Simulate a locked or unavailable wallet.
    pub fn set_mode(&self, mode: FakeMode) {
        self.inner.lock().expect("fake store lock").mode = mode;
    }

    /// Every `store_psk` call, as `(uuid, connection_id, psk)`.
    #[must_use]
    pub fn stored(&self) -> Vec<(Uuid, String, String)> {
        self.inner
            .lock()
            .expect("fake store lock")
            .stored
            .iter()
            .map(|(uuid, id, secret)| (*uuid, id.clone(), secret.expose().to_owned()))
            .collect()
    }

    /// Every `delete` call, in order.
    #[must_use]
    pub fn deleted(&self) -> Vec<Uuid> {
        self.inner.lock().expect("fake store lock").deleted.clone()
    }

    /// How many lookups were attempted.
    #[must_use]
    pub fn lookups(&self) -> usize {
        self.inner.lock().expect("fake store lock").lookups
    }
}

impl SecretStore for FakeStore {
    fn lookup_psk(&self, uuid: Uuid) -> StoreFuture<'_, Result<Option<Secret>, StoreError>> {
        Box::pin(async move {
            let mut inner = self.inner.lock().expect("fake store lock");
            inner.lookups += 1;
            match inner.mode {
                FakeMode::Ready => Ok(inner.entries.get(&uuid).cloned()),
                FakeMode::Locked => Err(StoreError::Locked),
                FakeMode::Unavailable => Err(StoreError::Unavailable),
            }
        })
    }

    fn store_psk<'a>(
        &'a self,
        uuid: Uuid,
        connection_id: &'a str,
        secret: &'a Secret,
    ) -> StoreFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let mut inner = self.inner.lock().expect("fake store lock");
            match inner.mode {
                FakeMode::Ready => {
                    inner
                        .stored
                        .push((uuid, connection_id.to_owned(), secret.clone()));
                    Ok(())
                }
                FakeMode::Locked => Err(StoreError::Locked),
                FakeMode::Unavailable => Err(StoreError::Unavailable),
            }
        })
    }

    fn delete(&self, uuid: Uuid) -> StoreFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            let mut inner = self.inner.lock().expect("fake store lock");
            match inner.mode {
                FakeMode::Ready => {
                    inner.deleted.push(uuid);
                    Ok(())
                }
                FakeMode::Locked => Err(StoreError::Locked),
                FakeMode::Unavailable => Err(StoreError::Unavailable),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FakeMode, FakeStore, PlasmaItem, SecretStore, StoreError, is_nm_applet_psk, nm_applet_item,
        nm_applet_search, plasma_nm_item, plasma_nm_psk, plasma_nm_search,
    };
    use std::collections::HashMap;
    use uuid::Uuid;

    fn attributes(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    const UUID: &str = "11111111-1111-1111-1111-111111111111";

    /// Expected values below are literals copied from real data, never built
    /// with the helpers under test: plasma-nm's item as read from a real
    /// ksecretd wallet, nm-applet's from `applet-agent.c`.
    fn literal(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        attributes(pairs)
    }

    #[test]
    fn plasma_nm_search_matches_a_real_plasma_nm_item() {
        // Attributes of plasma-nm's QtKeychain item for a real profile
        // (`type` is left out of the search on purpose).
        assert_eq!(
            plasma_nm_search("06af421b-116a-481d-b3da-386a780f4947"),
            literal(&[
                ("xdg:schema", "org.qt.keychain"),
                ("server", "Network Management"),
                (
                    "user",
                    "{06af421b-116a-481d-b3da-386a780f4947};802-11-wireless-security"
                ),
            ])
        );
    }

    #[test]
    fn nm_applet_search_uses_the_applet_attributes() {
        assert_eq!(
            nm_applet_search("06af421b-116a-481d-b3da-386a780f4947"),
            literal(&[
                ("connection-uuid", "06af421b-116a-481d-b3da-386a780f4947"),
                ("setting-name", "802-11-wireless-security"),
                ("setting-key", "psk"),
            ])
        );
    }

    #[test]
    fn written_item_matches_what_nm_applet_writes() {
        let (label, attributes) = nm_applet_item("06af421b-116a-481d-b3da-386a780f4947", "AKWL");
        assert_eq!(
            label,
            "Network secret for AKWL/802-11-wireless-security/psk"
        );
        assert_eq!(
            attributes,
            literal(&[
                ("xdg:schema", "org.freedesktop.NetworkManager.Connection"),
                ("connection-uuid", "06af421b-116a-481d-b3da-386a780f4947"),
                ("setting-name", "802-11-wireless-security"),
                ("setting-key", "psk"),
            ])
        );
        // What nmrui writes must also be what its own lookup accepts.
        assert!(is_nm_applet_psk(
            &attributes,
            "06af421b-116a-481d-b3da-386a780f4947"
        ));
    }

    #[test]
    fn nm_applet_attributes_match_only_the_psk_item() {
        let matching = attributes(&[
            ("connection-uuid", UUID),
            ("setting-name", "802-11-wireless-security"),
            ("setting-key", "psk"),
        ]);
        assert!(is_nm_applet_psk(&matching, UUID));

        assert!(!is_nm_applet_psk(&matching, "other-uuid"));
        let wrong_key = attributes(&[
            ("connection-uuid", UUID),
            ("setting-name", "802-11-wireless-security"),
            ("setting-key", "wep-key0"),
        ]);
        assert!(!is_nm_applet_psk(&wrong_key, UUID));
        assert!(!is_nm_applet_psk(&HashMap::new(), UUID));
    }

    #[test]
    fn plasma_nm_attributes_classify_plaintext_and_map() {
        let plaintext = attributes(&[
            ("xdg:schema", "org.qt.keychain"),
            ("server", "Network Management"),
            (
                "user",
                "{11111111-1111-1111-1111-111111111111};802-11-wireless-security",
            ),
            ("type", "plaintext"),
        ]);
        assert_eq!(
            plasma_nm_item(&plaintext, UUID),
            Some(PlasmaItem::Plaintext)
        );

        let legacy = attributes(&[
            ("xdg:schema", "org.qt.keychain"),
            ("server", "Network Management"),
            (
                "user",
                "{11111111-1111-1111-1111-111111111111};802-11-wireless-security",
            ),
            ("type", "map"),
        ]);
        assert_eq!(plasma_nm_item(&legacy, UUID), Some(PlasmaItem::Map));

        // A different setting (e.g. 802-1x) or UUID is not a Wi-Fi PSK.
        let other_setting = attributes(&[
            ("xdg:schema", "org.qt.keychain"),
            ("server", "Network Management"),
            ("user", "{11111111-1111-1111-1111-111111111111};802-1x"),
            ("type", "plaintext"),
        ]);
        assert_eq!(plasma_nm_item(&other_setting, UUID), None);
        assert_eq!(plasma_nm_item(&plaintext, "other-uuid"), None);
    }

    #[test]
    fn plasma_nm_secret_parses_plaintext_json() {
        assert_eq!(
            plasma_nm_psk(br#"{"psk":"hunter2"}"#).unwrap().expose(),
            "hunter2"
        );
        // Other keys, an escaped quote and a backslash.
        assert_eq!(
            plasma_nm_psk(br#"{"key-mgmt":"wpa-psk","psk":"a\"b\\c"}"#)
                .unwrap()
                .expose(),
            "a\"b\\c"
        );
        // A `\uXXXX` escape and a UTF-16 surrogate pair.
        assert_eq!(
            plasma_nm_psk(br#"{"psk":"\u00e9t\u00e9"}"#)
                .unwrap()
                .expose(),
            "été"
        );
        assert_eq!(
            plasma_nm_psk(br#"{"psk":"p\ud83d\ude00ss"}"#)
                .unwrap()
                .expose(),
            "p😀ss"
        );
    }

    #[test]
    fn plasma_nm_secret_rejects_malformed_or_non_string() {
        assert!(plasma_nm_psk(b"not json").is_none());
        assert!(plasma_nm_psk(br#"{"psk":"unterminated}"#).is_none());
        assert!(plasma_nm_psk(br#"{"psk":123}"#).is_none());
        assert!(plasma_nm_psk(br#"{"other":"value"}"#).is_none());
        assert!(plasma_nm_psk(b"\xff\xfe").is_none());
    }

    #[tokio::test]
    async fn fake_store_round_trips_and_reports_modes() {
        let store = FakeStore::new();
        let uuid = Uuid::from_u128(7);
        store.set_psk(uuid, "hunter2");
        assert_eq!(
            store.lookup_psk(uuid).await.unwrap().unwrap().expose(),
            "hunter2"
        );
        assert!(
            store
                .lookup_psk(Uuid::from_u128(8))
                .await
                .unwrap()
                .is_none()
        );

        store
            .store_psk(uuid, "home", &crate::action::Secret::new("new".into()))
            .await
            .unwrap();
        assert_eq!(
            store.stored(),
            vec![(uuid, "home".to_owned(), "new".to_owned())]
        );
        store.delete(uuid).await.unwrap();
        assert_eq!(store.deleted(), vec![uuid]);

        store.set_mode(FakeMode::Locked);
        assert!(matches!(
            store.lookup_psk(uuid).await,
            Err(StoreError::Locked)
        ));
        store.set_mode(FakeMode::Unavailable);
        assert!(matches!(
            store.lookup_psk(uuid).await,
            Err(StoreError::Unavailable)
        ));
    }
}
