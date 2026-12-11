use std::collections::HashMap;
use std::env::VarError;
use std::future::Future;
use std::sync::{Arc, LazyLock, PoisonError, RwLock};

static SET: LazyLock<RwLock<HashMap<String, Option<String>>>> = LazyLock::new(Default::default);

tokio::task_local! {
    static TASK_SETTINGS: Arc<RwLock<HashMap<String, Option<String>>>>;
}

/// Task-local settings scope isolating concurrent tunnel instances (e.g. FFI / library callers)
/// from mutating or colliding on the process-wide settings map.
#[derive(Clone, Default)]
pub struct RuntimeContext {
    overrides: Arc<RwLock<HashMap<String, Option<String>>>>,
}

impl RuntimeContext {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut map = HashMap::new();
        for (k, v) in pairs {
            map.insert(k.into(), Some(v.into()));
        }
        Self {
            overrides: Arc::new(RwLock::new(map)),
        }
    }

    pub fn set(&self, key: impl AsRef<str>, value: impl AsRef<str>) {
        self.overrides
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.as_ref().to_string(), Some(value.as_ref().to_string()));
    }

    pub fn remove(&self, key: impl AsRef<str>) {
        self.overrides
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.as_ref().to_string(), None);
    }

    pub fn snapshot(&self) -> HashMap<String, String> {
        self.overrides
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter_map(|(k, v)| v.as_ref().map(|val| (k.clone(), val.clone())))
            .collect()
    }

    pub async fn scope<F: Future>(&self, future: F) -> F::Output {
        TASK_SETTINGS.scope(self.overrides.clone(), future).await
    }
}

pub fn var(key: impl AsRef<str>) -> Result<String, VarError> {
    let key = key.as_ref();
    if let Ok(local) = TASK_SETTINGS.try_with(|map| {
        let guard = map.read().unwrap_or_else(PoisonError::into_inner);
        guard.get(key).cloned()
    }) {
        match local {
            Some(Some(value)) => return Ok(value),
            Some(None) => return Err(VarError::NotPresent),
            None => {}
        }
    }
    let set = SET.read().unwrap_or_else(PoisonError::into_inner);
    match set.get(key) {
        Some(Some(value)) => Ok(value.clone()),
        Some(None) => Err(VarError::NotPresent),
        None => std::env::var(key),
    }
}

pub fn is_truthy(value: &str) -> bool {
    matches!(
        value.trim().to_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

pub fn flag(key: impl AsRef<str>) -> bool {
    var(key).is_ok_and(|value| is_truthy(&value))
}

pub fn set(key: impl AsRef<str>, value: impl AsRef<str>) {
    let key_str = key.as_ref().to_string();
    let val_str = value.as_ref().to_string();
    if TASK_SETTINGS
        .try_with(|map| {
            map.write()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(key_str.clone(), Some(val_str.clone()));
        })
        .is_ok()
    {
        return;
    }
    SET.write()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key_str, Some(val_str));
}

pub(crate) struct Fresh;

pub(crate) fn fresh() -> Fresh {
    clear();
    Fresh
}

impl Drop for Fresh {
    fn drop(&mut self) {
        clear();
    }
}

fn clear() {
    if TASK_SETTINGS
        .try_with(|map| {
            map.write()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
        })
        .is_ok()
    {
        return;
    }
    SET.write().unwrap_or_else(PoisonError::into_inner).clear();
}

pub fn remove(key: impl AsRef<str>) {
    let key_str = key.as_ref().to_string();
    if TASK_SETTINGS
        .try_with(|map| {
            map.write()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(key_str.clone(), None);
        })
        .is_ok()
    {
        return;
    }
    SET.write()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key_str, None);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_setting_shadows_the_environment_and_a_removal_hides_it() {
        let key = "AETHER_SETTINGS_TEST_ONLY";
        assert_eq!(var(key), Err(VarError::NotPresent));

        set(key, "on");
        assert_eq!(var(key).as_deref(), Ok("on"));

        set(key, String::from("off"));
        assert_eq!(var(key).as_deref(), Ok("off"));

        remove(key);
        assert_eq!(var(key), Err(VarError::NotPresent));
    }

    #[test]
    fn a_flag_is_on_for_the_spellings_of_yes_only() {
        let key = "AETHER_SETTINGS_FLAG_TEST_ONLY";
        assert!(!flag(key));
        for on in ["1", "true", " Yes ", "ON"] {
            set(key, on);
            assert!(flag(key), "{on:?}");
        }
        for off in ["0", "false", "no", "off", "", "h2"] {
            set(key, off);
            assert!(!flag(key), "{off:?}");
        }
        remove(key);
        assert!(!flag(key));
    }

    #[test]
    fn an_untouched_key_is_read_from_the_environment() {
        let path = std::env::var("PATH");
        assert_eq!(var("PATH"), path);
    }

    #[tokio::test]
    async fn runtime_context_isolates_concurrent_instances_and_shadows_removals() {
        let shadow_key = "AETHER_CTX_SHADOW_GLOBAL_TEST";
        set(shadow_key, "global_val");

        let ctx_a = RuntimeContext::from_pairs([("AETHER_CTX_ISO_TEST", "alpha")]);
        let ctx_b = RuntimeContext::from_pairs([("AETHER_CTX_ISO_TEST", "beta")]);
        ctx_b.remove(shadow_key);

        let (seen_a, seen_b) = tokio::join!(
            ctx_a.scope(async {
                set("AETHER_CTX_ISO_MUT", "only_a");
                tokio::task::yield_now().await;
                (
                    var("AETHER_CTX_ISO_TEST").ok(),
                    var("AETHER_CTX_ISO_MUT").ok(),
                    var(shadow_key).ok(),
                )
            }),
            ctx_b.scope(async {
                tokio::task::yield_now().await;
                (
                    var("AETHER_CTX_ISO_TEST").ok(),
                    var("AETHER_CTX_ISO_MUT").ok(),
                    var(shadow_key).ok(),
                )
            })
        );

        assert_eq!(
            seen_a,
            (
                Some("alpha".to_string()),
                Some("only_a".to_string()),
                Some("global_val".to_string()),
            )
        );
        assert_eq!(seen_b, (Some("beta".to_string()), None, None));
        assert!(var("AETHER_CTX_ISO_MUT").is_err());
        assert_eq!(var(shadow_key).as_deref(), Ok("global_val"));
        let snap_b = ctx_b.snapshot();
        assert_eq!(
            snap_b.get("AETHER_CTX_ISO_TEST").map(String::as_str),
            Some("beta")
        );
        assert!(!snap_b.contains_key(shadow_key));
        remove(shadow_key);
    }
}
