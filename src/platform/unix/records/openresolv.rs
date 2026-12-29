use crate::platform::unix::detect;
use crate::{Error, Result};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Default, Debug)]
pub(super) struct Config(BTreeMap<String, String>);

impl Config {
    pub(super) fn read() -> Result<Self> {
        match detect::read_config(Path::new("/etc/resolvconf.conf")) {
            Ok(data) => Self::parse(std::str::from_utf8(&data).map_err(|_| unsupported())?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }
    fn parse(input: &str) -> Result<Self> {
        let mut conf = Self::default();
        for line in input
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            let (name, value) = parse_literal_assignment(line).ok_or_else(unsupported)?;
            match name {
                "resolv_conf" if !Path::new(value).is_absolute() => return Err(unsupported()),
                "state_dir" if !matches!(value, "/run/resolvconf" | "/var/run/resolvconf") => {
                    return Err(unsupported());
                }
                "resolvconf" | "libc" if !matches!(value, "YES" | "yes" | "true" | "1") => {
                    return Err(unsupported());
                }
                "resolv_conf_passthrough" if !matches!(value, "NO" | "no" | "false" | "0") => {
                    return Err(unsupported());
                }
                _ => {}
            }
            if conf.0.insert(name.into(), value.into()).is_some() {
                return Err(unsupported());
            }
        }
        Ok(conf)
    }
    pub(super) fn get(&self, key: &str) -> Option<&str> {
        self.0
            .get(key)
            .map(String::as_str)
            .filter(|value| !value.is_empty())
    }
    pub(super) fn output(&self) -> &Path {
        Path::new(self.get("resolv_conf").unwrap_or("/etc/resolv.conf"))
    }
    pub(super) fn state_dir(&self) -> &Path {
        Path::new(self.get("state_dir").unwrap_or("/var/run/resolvconf"))
    }
    pub(super) fn local_resolver(&self) -> bool {
        [
            "dnsmasq_conf",
            "unbound_conf",
            "named_options",
            "named_zones",
            "pdnsd_conf",
            "pdns_conf",
            "dnscrypt_proxy_conf",
        ]
        .iter()
        .any(|k| self.get(k).is_some())
    }
    pub(super) fn overrides(&self) -> bool {
        [
            "public_keys",
            "private_keys",
            "nosearch_keys",
            "exclusive_keys",
            "inclusive_keys",
            "public_interfaces",
            "private_interfaces",
            "exclusive_interfaces",
            "inclusive_interfaces",
            "allow_interfaces",
            "deny_interfaces",
            "allow_keys",
            "deny_keys",
            "replace",
            "replace_sub",
            "IF_PRIVATE",
            "IF_NOSEARCH",
            "IF_EXCLUSIVE",
            "IF_METRIC",
        ]
        .iter()
        .any(|k| self.get(k).is_some())
    }
}
fn unsupported() -> Error {
    Error::BackendUnavailable(
        "Openresolv configuration is disabled, ambiguous, redirected or in passthrough mode".into(),
    )
}

fn parse_literal_assignment(line: &str) -> Option<(&str, &str)> {
    let (key, value) = line.split_once('=')?;
    if key.is_empty()
        || key.trim() != key
        || value.trim() != value
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_alphabetic() || byte.is_ascii_digit() || byte == b'_')
    {
        return None;
    }
    Some((key, parse_literal_value(value)?))
}

fn parse_literal_value(value: &str) -> Option<&str> {
    if value.trim() != value {
        return None;
    }
    if let Some(inner) = value
        .strip_prefix('\'')
        .and_then(|value| value.strip_suffix('\''))
    {
        return safe_literal_value(inner, true);
    }
    if let Some(inner) = value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
    {
        return safe_literal_value(inner, true);
    }
    safe_literal_value(value, false)
}

fn safe_literal_value(value: &str, quoted: bool) -> Option<&str> {
    if value.chars().any(|character| {
        (character.is_whitespace() && !quoted)
            || matches!(
                character,
                '$' | '`' | '\\' | '\'' | '"' | ';' | '|' | '&' | '(' | ')' | '<' | '>'
            )
            || (!quoted
                && (character == '#'
                    || matches!(character, '*' | '?' | '[' | ']' | '{' | '}' | '!' | '~')))
    }) {
        return None;
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn config_is_data_never_a_shell_program() {
        let conf = Config::parse(
            "resolv_conf='/etc/resolv.conf'\nname_servers=127.0.0.1\npublic_keys='*'",
        )
        .unwrap();
        assert_eq!(conf.output(), Path::new("/etc/resolv.conf"));
        assert!(conf.overrides());
        for script in [
            "x=$(id)",
            "resolvconf=NO",
            "resolv_conf_passthrough=YES",
            "resolv_conf=relative",
            "state_dir=/tmp",
            "source /etc/other",
        ] {
            assert!(Config::parse(script).is_err(), "{script}");
        }
    }
}
