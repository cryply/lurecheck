//! Local JSON cache in ~/.cache/lurecheck/, so the same site or the same
//! repository revision is not looked up twice.
//!
//! - domains.json: facts per domain, reused for DOMAIN_TTL_DAYS. The verdict
//!   is recomputed on every run, because a domain's age changes with today.
//! - repos.json: findings per owner/name@tree-sha. A tree sha names exact
//!   content, so these entries never go stale.
//!
//! Only complete results are stored: a lookup that failed is retried next time.
//! A later shared server will use the same keys.

use chrono::NaiveDate;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const DOMAIN_TTL_DAYS: i64 = 7;

#[derive(Serialize, Deserialize)]
struct Entry<T> {
    checked: NaiveDate,
    value: T,
}

pub struct Cache<T> {
    path: PathBuf,
    map: BTreeMap<String, Entry<T>>,
}

fn dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))?;
    Some(base.join("lurecheck"))
}

impl<T: Serialize + DeserializeOwned + Clone> Cache<T> {
    pub fn open(file: &str) -> Self {
        let path = dir()
            .unwrap_or_else(|| PathBuf::from(".lurecheck-cache"))
            .join(file);
        let map = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Cache { path, map }
    }

    /// Value and the day it was checked, if younger than `max_age_days`.
    pub fn get(&self, key: &str, max_age_days: i64, today: NaiveDate) -> Option<(T, NaiveDate)> {
        let e = self.map.get(key)?;
        ((today - e.checked).num_days() <= max_age_days).then(|| (e.value.clone(), e.checked))
    }

    /// Best effort: a cache that cannot be written is not an error.
    pub fn put(&mut self, key: &str, value: T, today: NaiveDate) {
        self.map.insert(
            key.to_string(),
            Entry {
                checked: today,
                value,
            },
        );
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_vec_pretty(&self.map) {
            let tmp = self.path.with_extension("tmp");
            if std::fs::write(&tmp, json).is_ok() {
                let _ = std::fs::rename(&tmp, &self.path);
            }
        }
    }
}
