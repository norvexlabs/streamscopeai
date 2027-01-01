//! The stores an operator declares: a file that names them, and a file with the
//! secrets they are signed in with.
//!
//! ```yaml
//! stores:
//!   - name: main
//!     kind: vault
//!     address: https://vault.example.com
//!     mount: secret
//!     sign_in: { method: approle, role_id: 2f1c }
//! ```
//!
//! ```yaml
//! main: { secret_id: 5e1d }
//! ```
//!
//! Each store is read alone. One that cannot be used (a kind this version does not
//! know, a wrong setting) is declared and unusable, with a sentence that says why:
//! it never takes another store with it, nor the start of the process.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use serde::Deserialize;
use yaml_serde::Value;

use super::backend::Backend;
use super::kinds;
use super::reference::StoreName;

/// The file that names the stores.
pub const STORES_FILE: &str = "SECRET_STORES_FILE";
/// The file with what they are signed in with.
pub const SIGN_IN_FILE: &str = "SECRET_STORE_SIGN_IN_FILE";

/// What a kind is made from: its own settings and its own secrets.
pub struct Settings {
    pub settings: Value,
    pub secrets: Secrets,
}

impl Settings {
    /// The kind's settings. Its type refuses a setting it does not know.
    pub fn read<T: serde::de::DeserializeOwned>(&self) -> Result<T, String> {
        yaml_serde::from_value(self.settings.clone()).map_err(|e| e.to_string())
    }
}

/// The named values one store is signed in with. No `Debug`.
#[derive(Clone, Default)]
pub struct Secrets(BTreeMap<String, String>);

impl Secrets {
    pub fn new(values: impl IntoIterator<Item = (String, String)>) -> Self {
        Self(values.into_iter().collect())
    }

    /// The value `name`, which the sign-in needs.
    pub fn need(&self, name: &str) -> Result<Arc<str>, String> {
        match self.0.get(name).map(|v| v.trim()).filter(|v| !v.is_empty()) {
            Some(value) => Ok(value.into()),
            None => Err(format!("the sign-in file has no `{name}` for this store")),
        }
    }
}

/// What a kind gives: the backend, and how often its secrets are read when the
/// operator does not say.
pub struct Made {
    pub backend: Box<dyn Backend>,
    pub refresh: Duration,
    /// Reads per minute, of this process.
    pub reads_per_minute: u32,
}

impl Made {
    /// Every 5 minutes, and a number of reads that a server on one's own premises takes.
    pub fn new(backend: impl Backend + 'static) -> Self {
        Self { backend: Box::new(backend), refresh: Duration::from_secs(300), reads_per_minute: 600 }
    }

    pub fn every(self, refresh: Duration) -> Self {
        Self { refresh, ..self }
    }

    pub fn at_most(self, reads_per_minute: u32) -> Self {
        Self { reads_per_minute, ..self }
    }
}

/// One store of the file.
pub struct Store {
    pub name: StoreName,
    pub kind: String,
    /// Why it cannot be used, in the operator's words.
    pub made: Result<Made, String>,
}

/// The settings every kind has.
#[derive(Deserialize)]
struct Common {
    name: String,
    kind: String,
    refresh_secs: Option<u64>,
    reads_per_minute: Option<u32>,
}

/// Every declared store, by name.
#[derive(Default)]
pub struct Stores {
    stores: BTreeMap<StoreName, Store>,
    /// What is wrong with a file as a whole, or with an entry that has no usable name.
    pub problems: Vec<String>,
}

impl Stores {
    pub fn get(&self, name: &StoreName) -> Option<&Store> {
        self.stores.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Store> {
        self.stores.values()
    }

    /// One store that a test made.
    #[cfg(test)]
    pub fn of(name: &str, made: Made) -> Self {
        let name = StoreName::parse(name).expect("a store's name");
        let store = Store { name: name.clone(), kind: "test".into(), made: Ok(made) };
        Self { stores: [(name, store)].into(), problems: Vec::new() }
    }

    /// The stores of the two files' texts. An empty text declares none.
    pub fn parse(stores: &str, sign_in: &str) -> Self {
        #[derive(Default, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct File {
            #[serde(default)]
            stores: Vec<Value>,
        }
        let mut this = Self::default();
        if stores.trim().is_empty() {
            return this;
        }
        let file: File = yaml_serde::from_str(stores).unwrap_or_else(|e| {
            this.problems.push(format!("the file of the stores cannot be read: {e}"));
            File::default()
        });
        // Its error could quote a secret, so it is not repeated.
        let mut secrets: BTreeMap<String, Value> = if sign_in.trim().is_empty() {
            BTreeMap::new()
        } else {
            yaml_serde::from_str(sign_in).unwrap_or_else(|_| {
                this.problems.push("the sign-in file is not a map from a store's name to its named texts".into());
                BTreeMap::new()
            })
        };
        for (n, entry) in file.stores.into_iter().enumerate() {
            let common: Common = match yaml_serde::from_value(entry.clone()) {
                Ok(common) => common,
                Err(e) => {
                    this.problems.push(format!("store {} of the file: {e}", n + 1));
                    continue;
                }
            };
            let Ok(name) = StoreName::parse(&common.name) else {
                this.problems.push(format!("store {} of the file: a name is lower-case letters, digits and '-'", n + 1));
                continue;
            };
            let made = named_texts(secrets.remove(&common.name)).and_then(|secrets| made(&common, entry, secrets));
            let store = Store { name: name.clone(), kind: common.kind, made };
            if this.stores.insert(name.clone(), store).is_some() {
                // Which of the two a reference means cannot be known.
                this.stores.insert(
                    name.clone(),
                    Store { name, kind: String::new(), made: Err("two stores of the file have this name".into()) },
                );
            }
        }
        for name in secrets.keys() {
            this.problems.push(format!("the sign-in file names the store `{name}`, which is not declared"));
        }
        this
    }

    /// The stores of the files the environment names.
    fn load() -> Self {
        let mut problems = Vec::new();
        let mut text = |variable| {
            let path = std::env::var(variable).ok().filter(|p| !p.is_empty()).map(PathBuf::from)?;
            match std::fs::read_to_string(&path) {
                Ok(text) => Some(text),
                Err(e) => {
                    problems.push(format!("{variable} cannot be read: {e}"));
                    None
                }
            }
        };
        let (stores, sign_in) = (text(STORES_FILE).unwrap_or_default(), text(SIGN_IN_FILE).unwrap_or_default());
        let mut this = Self::parse(&stores, &sign_in);
        this.problems.splice(0..0, problems);
        for problem in &this.problems {
            tracing::error!("secret stores: {problem}");
        }
        for store in this.iter() {
            match &store.made {
                Ok(_) => tracing::info!(store = store.name.as_str(), kind = store.kind, "secret store declared"),
                Err(why) => tracing::error!(store = store.name.as_str(), kind = store.kind, "secret store cannot be used: {why}"),
            }
        }
        this
    }
}

/// One store's part of the sign-in file. What is wrong names a value, and never quotes it.
fn named_texts(part: Option<Value>) -> Result<Secrets, String> {
    let texts = match part {
        None | Some(Value::Null) => return Ok(Secrets::default()),
        Some(Value::Mapping(texts)) => texts,
        Some(_) => return Err("its part of the sign-in file is not a map of named texts".into()),
    };
    texts
        .into_iter()
        .map(|(name, value)| match (name, value) {
            (Value::String(name), Value::String(value)) => Ok((name, value)),
            (Value::String(name), _) => Err(format!("`{name}` in the sign-in file is not a text: write it between quotes")),
            _ => Err("a name in its part of the sign-in file is not a text".into()),
        })
        .collect::<Result<_, _>>()
        .map(Secrets)
}

fn made(common: &Common, entry: Value, secrets: Secrets) -> Result<Made, String> {
    let Value::Mapping(mut settings) = entry else { return Err("a store is a map of settings".into()) };
    for common in ["name", "kind", "refresh_secs", "reads_per_minute"] {
        settings.remove(common);
    }
    let mut made = kinds::make(&common.kind, &Settings { settings: Value::Mapping(settings), secrets })?;
    if let Some(secs) = common.refresh_secs {
        if !(10..=86_400).contains(&secs) {
            return Err("`refresh_secs` is from 10 to 86400".into());
        }
        made.refresh = Duration::from_secs(secs);
    }
    if let Some(reads) = common.reads_per_minute {
        if reads == 0 {
            return Err("`reads_per_minute` is at least 1".into());
        }
        made.reads_per_minute = reads;
    }
    Ok(made)
}

/// The process's stores, read once: a changed file comes with a new container.
pub fn stores() -> &'static Stores {
    static STORES: LazyLock<Stores> = LazyLock::new(Stores::load);
    &STORES
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT: &str = "address: https://vault.example.com, mount: secret, sign_in: { method: approle, role_id: r }";

    fn why(stores: &Stores, name: &str) -> String {
        match &stores.get(&StoreName::parse(name).unwrap()).unwrap().made {
            Ok(_) => String::new(),
            Err(why) => why.clone(),
        }
    }

    #[test]
    fn one_wrong_store_never_takes_another_with_it() {
        let text = format!(
            "stores:\n  - {{ name: main, kind: vault, {VAULT} }}\n  - {{ name: later, kind: not-yet-made, x: 1 }}\n  \
             - {{ name: typo, kind: vault, adress: x, {VAULT} }}\n  - {{ name: bare, kind: vault, {VAULT} }}\n  - {{ kind: vault }}\n  \
             - {{ name: Upper, kind: vault, {VAULT} }}\n"
        );
        let stores = Stores::parse(&text, "main: { secret_id: s }\ntypo: { secret_id: s }\ngone: { secret_id: s }\n");
        assert_eq!(why(&stores, "main"), "");
        assert!(why(&stores, "later").contains("not-yet-made"));
        assert!(why(&stores, "typo").contains("adress"), "{}", why(&stores, "typo"));
        assert!(why(&stores, "bare").contains("secret_id"));
        assert_eq!(stores.problems.len(), 3, "{:?}", stores.problems);
        assert_eq!(stores.iter().count(), 4);
    }

    #[test]
    fn a_wrong_sign_in_stops_its_store_alone_and_is_never_quoted() {
        let text = format!(
            "stores:\n  - {{ name: main, kind: vault, {VAULT} }}\n  - {{ name: number, kind: vault, {VAULT} }}\n  \
             - {{ name: nested, kind: vault, {VAULT} }}\n  - {{ name: list, kind: vault, {VAULT} }}\n  - {{ name: none, kind: vault, {VAULT} }}\n"
        );
        let sign_in = "main: { secret_id: s }\nnumber: { secret_id: 12345678 }\nnested: { secret_id: { key: hunter2 } }\nlist: [hunter2]\nnone:\n";
        let stores = Stores::parse(&text, sign_in);
        assert_eq!(why(&stores, "main"), "");
        for (name, says) in [("number", "`secret_id`"), ("nested", "`secret_id`"), ("list", "not a map"), ("none", "has no `secret_id`")] {
            let why = why(&stores, name);
            assert!(why.contains(says) && !why.contains("hunter2") && !why.contains("1234"), "{name}: {why}");
        }
        assert!(stores.problems.is_empty(), "{:?}", stores.problems);
    }

    #[test]
    fn two_stores_of_one_name_are_neither() {
        let text = format!("stores:\n  - {{ name: main, kind: vault, {VAULT} }}\n  - {{ name: main, kind: vault, {VAULT} }}\n");
        assert!(why(&Stores::parse(&text, "main: { secret_id: s }"), "main").contains("two stores"));
    }

    #[test]
    fn an_empty_file_declares_none_and_a_broken_one_quotes_no_secret() {
        for text in ["", " \n", "stores: []", "{}"] {
            let stores = Stores::parse(text, "");
            assert!(stores.iter().count() == 0 && stores.problems.is_empty(), "{text:?}");
        }
        assert_eq!(Stores::parse("stores: 5", "").problems.len(), 1);
        let broken = Stores::parse("stores: []", "- hunter2");
        assert!(broken.problems.len() == 1 && !broken.problems[0].contains("hunter2"));
    }

    #[test]
    fn a_store_says_how_often_it_is_read_within_limits() {
        let with = |more: &str| {
            let stores = Stores::parse(&format!("stores:\n  - {{ name: main, kind: vault, {more}, {VAULT} }}"), "main: { secret_id: s }");
            let store = stores.get(&StoreName::parse("main").unwrap()).unwrap();
            store.made.as_ref().map(|m| (m.refresh.as_secs(), m.reads_per_minute)).map_err(Clone::clone)
        };
        assert_eq!(with("refresh_secs: 10, reads_per_minute: 1"), Ok((10, 1)));
        assert_eq!(with("refresh_secs: 86400"), Ok((86_400, 600)));
        for bad in ["refresh_secs: 9", "refresh_secs: 86401", "reads_per_minute: 0"] {
            assert!(with(bad).is_err(), "{bad}");
        }
    }
}
