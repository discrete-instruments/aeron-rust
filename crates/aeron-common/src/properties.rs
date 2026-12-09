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
                    store.set_override(k.trim(), unescape_properties_value(v.trim()));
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
        let content = std::fs::read_to_string(path)?;
        self.load_str(&content);
        Ok(())
    }

    pub fn load_str(&mut self, content: &str) {
        let mut temp = HashMap::new();
        let joined = join_property_continuations(content);
        SystemUtil::parse_properties_str(&joined, PropertyAction::Replace, &mut temp);
        for (k, v) in temp {
            let unescaped_key = unescape_properties_value(&k);
            let unescaped_val = unescape_properties_value(&v);
            self.files.insert(unescaped_key, unescaped_val);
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

    pub fn get_or(&self, key: &str, default_value: &str) -> String {
        self.get(key).unwrap_or_else(|| default_value.to_string())
    }

    pub fn get_bool(&self, key: &str, default_value: bool) -> Result<bool> {
        let Some(raw) = self.get(key) else {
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
        keys.into_iter().collect()
    }
}

fn filter_null_property(v: String) -> Option<String> {
    if v == SystemUtil::NULL_PROPERTY_VALUE {
        None
    } else {
        Some(v)
    }
}

fn lookup_env_property(key: &str) -> Option<String> {
    if let Ok(v) = std::env::var(key) {
        return Some(v);
    }
    let upper = key
        .chars()
        .map(|c| {
            if c == '.' || c == '-' {
                '_'
            } else {
                c.to_ascii_uppercase()
            }
        })
        .collect::<String>();
    std::env::var(upper).ok()
}

fn join_property_continuations(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    let mut carry = false;
    for raw in content.lines() {
        let line = if carry { raw.trim_start() } else { raw };
        let trailing_backslashes = line.chars().rev().take_while(|&c| c == '\\').count();
        if trailing_backslashes % 2 == 1 {
            out.push_str(&line[..line.len() - 1]);
            carry = true;
        } else {
            out.push_str(line);
            out.push('\n');
            carry = false;
        }
    }
    out
}

/// Unescapes Java `.properties` escape sequences (`\=`, `\:`, `\\`, `\t`, `\n`, `\r`, `\ `).
pub fn unescape_properties_value(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('=') => out.push('='),
                Some(':') => out.push(':'),
                Some('\\') => out.push('\\'),
                Some(' ') => out.push(' '),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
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
    fn null_sentinel_acts_as_absent() {
        let mut store = PropertyStore::new();
        store.load_str("x.y=set_in_file\n");
        store.set_override("x.y", "@null");
        assert_eq!(store.get("x.y"), None);
    }
}
