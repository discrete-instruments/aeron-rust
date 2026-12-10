use std::collections::HashMap;
use std::path::{Path, PathBuf};

use agrona::system_util::{PropertyAction, SystemUtil};

use crate::error::{AeronError, Result};

/// Hierarchical property resolution matching Aeron configuration conventions:
///
/// Precedence (highest first):
/// 1. Explicit code/CLI overrides (`-Dkey=value` / programmatic `.set(...)`)
/// 2. OS environment variables (`KEY` exact, `aeron_...` / `AERON_...` upper-snake mapping)
/// 3. Properties files loaded in order (later files override earlier files)
/// 4. Call-site default
#[derive(Debug, Clone, Default)]
pub struct PropertyStore {
    overrides: HashMap<String, String>,
    files: HashMap<String, String>,
}

pub const MAX_PROPERTIES_BYTES: u64 = 16 * 1024 * 1024;

impl PropertyStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses CLI arguments supporting `-Dkey=value` system properties and positional `.properties` files.
    ///
    /// Returns `(PropertyStore, remaining_args)`.
    pub fn from_cli_args<I, S>(args: I) -> Result<(Self, Vec<String>)>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut store = Self::new();
        let mut rest = Vec::new();
        let mut file_paths = Vec::new();

        for arg in args {
            let s = arg.as_ref();
            if let Some(prop) = s.strip_prefix("-D") {
                if let Some((k, v)) = prop.split_once('=') {
                    let key = k.trim();
                    let val = if key.ends_with(".original.channel.fragment") {
                        v
                    } else {
                        v.trim()
                    };
                    store.set_override(key, val);
                } else {
                    store.set_override(prop.trim(), "true");
                }
            } else if Path::new(s).extension().is_some_and(|e| e == "properties") {
                file_paths.push(PathBuf::from(s));
            } else {
                rest.push(s.to_string());
            }
        }

        for path in &file_paths {
            store.load_file(path)?;
        }

        Ok((store, rest))
    }

    pub fn set_override(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.overrides.insert(key.into(), value.into());
    }

    pub fn load_file(&mut self, path: &Path) -> Result<()> {
        let bytes = crate::mapped_file::read_regular_file_bounded(path, MAX_PROPERTIES_BYTES)?;
        let content = String::from_utf8(bytes).map_err(|_| {
            AeronError::IllegalArgument(format!(
                "properties file is not valid UTF-8: {}",
                path.display()
            ))
        })?;
        self.load_str(&content);
        Ok(())
    }

    pub fn load_str(&mut self, content: &str) {
        if content.as_bytes().contains(&b'\r') {
            let mut normalized = String::with_capacity(content.len());
            let mut chars = content.chars().peekable();
            while let Some(c) = chars.next() {
                if c == '\r' {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    normalized.push('\n');
                } else {
                    normalized.push(c);
                }
            }
            SystemUtil::parse_properties_str(&normalized, PropertyAction::Replace, &mut self.files);
        } else {
            SystemUtil::parse_properties_str(content, PropertyAction::Replace, &mut self.files);
        }
    }

    pub fn get(&self, key: &str) -> Option<String> {
        if let Some(v) = self.overrides.get(key) {
            return filter_null_property(v.clone());
        }
        if let Some(v) = lookup_env_property(key) {
            return filter_null_property(v);
        }
        self.files.get(key).cloned().and_then(filter_null_property)
    }

    pub fn get_file_only(&self, key: &str) -> Option<String> {
        self.files.get(key).cloned().and_then(filter_null_property)
    }

    fn parse_bool_property(key: &str, raw: Option<String>, default_value: bool) -> Result<bool> {
        let Some(raw) = raw else {
            return Ok(default_value);
        };
        match raw.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(true),
            "false" | "0" | "no" => Ok(false),
            other => Err(AeronError::IllegalArgument(format!(
                "invalid boolean for {key}: {other}"
            ))),
        }
    }

    pub fn get_file_only_bool(&self, key: &str, default_value: bool) -> Result<bool> {
        Self::parse_bool_property(key, self.get_file_only(key), default_value)
    }

    pub fn get_or(&self, key: &str, default_value: &str) -> String {
        self.get(key).unwrap_or_else(|| default_value.to_string())
    }

    pub fn get_bool(&self, key: &str, default_value: bool) -> Result<bool> {
        Self::parse_bool_property(key, self.get(key), default_value)
    }

    pub fn get_i32(&self, key: &str, default_value: i32) -> Result<i32> {
        let Some(raw) = self.get(key) else {
            return Ok(default_value);
        };
        raw.trim().parse::<i32>().map_err(|_| {
            AeronError::IllegalArgument(format!("invalid i32 for {key}: {raw}"))
        })
    }

    pub fn get_i64(&self, key: &str, default_value: i64) -> Result<i64> {
        let Some(raw) = self.get(key) else {
            return Ok(default_value);
        };
        raw.trim().parse::<i64>().map_err(|_| {
            AeronError::IllegalArgument(format!("invalid i64 for {key}: {raw}"))
        })
    }

    pub fn get_size(&self, key: &str, default_value: i64) -> Result<i64> {
        let Some(raw) = self.get(key) else {
            return Ok(default_value);
        };
        Ok(SystemUtil::parse_size(key, raw.trim())?)
    }

    pub fn get_duration_ns(&self, key: &str, default_value_ns: i64) -> Result<i64> {
        let Some(raw) = self.get(key) else {
            return Ok(default_value_ns);
        };
        Ok(SystemUtil::parse_duration(key, raw.trim())?)
    }

    pub fn keys_with_prefix<'a>(&'a self, prefix: &'a str) -> Vec<String> {
        let mut keys = std::collections::BTreeSet::new();
        for k in self.files.keys() {
            if k.starts_with(prefix) {
                keys.insert(k.clone());
            }
        }
        for k in self.overrides.keys() {
            if k.starts_with(prefix) {
                keys.insert(k.clone());
            }
        }
        let upper_prefix = property_key_to_env(prefix);
        for (k, val) in std::env::vars() {
            if filter_null_property(val).is_none() {
                continue;
            }
            if k.starts_with(prefix) {
                keys.insert(k);
            } else if !upper_prefix.is_empty() && k.starts_with(&upper_prefix) {
                let suffix = k[upper_prefix.len()..]
                    .to_ascii_lowercase()
                    .replace('_', ".");
                keys.insert(format!("{prefix}{suffix}"));
            }
        }
        keys.into_iter()
            .filter(|k| self.get(k).is_some())
            .collect()
    }
}

fn filter_null_property(v: String) -> Option<String> {
    if v == SystemUtil::NULL_PROPERTY_VALUE {
        None
    } else {
        Some(v)
    }
}

fn property_key_to_env(key: &str) -> String {
    key.chars()
        .map(|c| {
            if c == '.' || c == '-' {
                '_'
            } else {
                c.to_ascii_uppercase()
            }
        })
        .collect()
}

fn lookup_env_property(key: &str) -> Option<String> {
    if let Ok(v) = std::env::var(key) {
        return Some(v);
    }
    let upper = property_key_to_env(key);
    std::env::var(upper).ok()
}

/// Unescapes Java `.properties` escape sequences (`\=`, `\:`, `\\`, `\t`, `\n`, `\r`, `\ `).
#[deprecated(note = "use PropertyStore / SystemUtil::parse_properties_str instead")]
pub fn unescape_properties_value(input: &str) -> String {
    let mut map = HashMap::new();
    let line = format!("k={input}");
    SystemUtil::parse_properties_str(&line, PropertyAction::Replace, &mut map);
    map.remove("k").unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precedence_override_beats_later_file_beats_earlier_file() {
        let mut store = PropertyStore::new();
        store.load_str("a.b=first\nc.d=from_first\ne.f=10m\ng.h=250ms\n");
        store.load_str("a.b=second\n");
        store.set_override("c.d", "from_override");

        assert_eq!(store.get("a.b").as_deref(), Some("second"));
        assert_eq!(store.get("c.d").as_deref(), Some("from_override"));
        assert_eq!(store.get_or("missing", "fallback"), "fallback");
        assert_eq!(store.get_size("e.f", 0).unwrap(), 10 * 1024 * 1024);
        assert_eq!(store.get_duration_ns("g.h", 0).unwrap(), 250_000_000);
    }

    #[test]
    fn unescapes_java_properties_regex_fragment() {
        let mut store = PropertyStore::new();
        store.load_str(r"frag=alias\=foo(\\||$)");
        assert_eq!(store.get("frag").as_deref(), Some(r"alias=foo(\||$)"));
    }

    #[test]
    fn preserves_escaped_windows_paths_and_continuations() {
        let mut store = PropertyStore::new();
        store.load_str("dir=C:\\\\Users\\\\runneradmin\\\\temp\nmulti=hello \\\n  world\n");
        assert_eq!(
            store.get("dir").as_deref(),
            Some(r"C:\Users\runneradmin\temp")
        );
        assert_eq!(store.get("multi").as_deref(), Some("hello world"));
    }

    #[test]
    fn null_sentinel_acts_as_absent() {
        let mut store = PropertyStore::new();
        store.load_str("x.y=set_in_file\n");
        store.set_override("x.y", "@null");
        assert_eq!(store.get("x.y"), None);
    }

    #[test]
    fn bare_cr_splits_properties_lines_like_lf() {
        let mut store = PropertyStore::new();
        store.load_str("a=1\rb=2\rc=3\r\nd=4");
        assert_eq!(store.get("a").as_deref(), Some("1"));
        assert_eq!(store.get("b").as_deref(), Some("2"));
        assert_eq!(store.get("c").as_deref(), Some("3"));
        assert_eq!(store.get("d").as_deref(), Some("4"));
    }

    #[test]
    fn file_only_accessors_ignore_overrides() {
        let mut store = PropertyStore::new();
        store.load_str("private.key.file=file.key\ninclude.pq.identity.key=true\n");
        store.set_override("private.key.file", "override.key");
        store.set_override("include.pq.identity.key", "false");
        assert_eq!(store.get("private.key.file").as_deref(), Some("override.key"));
        assert_eq!(store.get_file_only("private.key.file").as_deref(), Some("file.key"));
        assert!(store.get_file_only_bool("include.pq.identity.key", false).unwrap());
    }

    #[test]
    fn keys_with_prefix_includes_env_vars_and_ignores_null() {
        let env_set = "AERON_TEST_PREFIX_TEST_BAR_BAZ";
        let env_null = "AERON_TEST_PREFIX_TEST_EMPTY";
        std::env::set_var(env_set, "42");
        std::env::set_var(env_null, SystemUtil::NULL_PROPERTY_VALUE);

        let store = PropertyStore::new();
        let keys = store.keys_with_prefix("aeron.test.prefix.test.");

        std::env::remove_var(env_set);
        std::env::remove_var(env_null);

        assert!(keys.contains(&"aeron.test.prefix.test.bar.baz".to_string()));
        assert!(!keys.contains(&"aeron.test.prefix.test.empty".to_string()));
    }

    #[test]
    #[allow(deprecated)]
    fn uri_02_keys_with_prefix_respects_null_and_unescape_parity() {
        let mut store = PropertyStore::new();
        store.load_str("aeron.p.one=1\naeron.p.two=2\n");
        store.set_override("aeron.p.two", SystemUtil::NULL_PROPERTY_VALUE);
        let keys = store.keys_with_prefix("aeron.p.");
        assert_eq!(keys, vec!["aeron.p.one".to_string()]);
        assert_eq!(unescape_properties_value(r"a\u0041b\n"), "aAb\n");
    }
}
