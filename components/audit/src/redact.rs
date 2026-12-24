//! Finds sensitive data and hides it before anything is stored or exported. What was found is
//! reported by rule and number, never by value.

use crate::crypto::sha256;
use anyhow::{Context, Result, ensure};
use regex::{Captures, Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use url::Url;

const MAX_CUSTOM_RULES: usize = 100;
const MARK: &str = "[hidden:";

/// Rules that apply to a place in the data rather than to a pattern.
pub(crate) const HEADER: (&str, &str) = ("http-header", "value of an HTTP header not known safe");
pub(crate) const BODY: (&str, &str) = ("http-body", "content of a request or response");
const COOKIE: (&str, &str) = ("cookie", "value of a cookie");
const FIELD: (&str, &str) = ("secret-field", "field whose name says that it is secret");
const PICTURE: (&str, &str) = ("trace-picture", "picture inside a trace");
const QUERY: (&str, &str) = ("url-query", "query or fragment of a web address");
const URL_LOGIN: (&str, &str) = ("url-login", "name or password in a web address");
const URL_BROKEN: (&str, &str) = ("url-unreadable", "web address that cannot be checked");
const PLACES: [(&str, &str); 8] = [
    HEADER, BODY, COOKIE, FIELD, PICTURE, QUERY, URL_LOGIN, URL_BROKEN,
];

/// The ID, the reason, and a pattern. Only the first group is hidden, if the pattern has one.
const PATTERNS: [(&str, &str, &str); 11] = [
    (
        "private-key",
        "private key",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)",
    ),
    (
        "github-token",
        "GitHub token",
        r"\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]+",
    ),
    (
        "aws-key",
        "AWS access key ID",
        r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
    ),
    ("google-key", "Google API key", r"\bAIza[A-Za-z0-9_-]{35}"),
    (
        "slack-token",
        "Slack token",
        r"\bxox[abeprs]-[A-Za-z0-9-]{10,}",
    ),
    (
        "ai-key",
        "API key of an AI service",
        r"\bsk-[A-Za-z0-9_-]{20,}",
    ),
    (
        "jwt",
        "signed web token",
        r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*",
    ),
    (
        "authorization",
        "HTTP login",
        r#"(?i)\b(?:bearer|authorization["']?\s*[:=]\s*["']?(?:basic|token))\s+([A-Za-z0-9+/=._~-]{3,})"#,
    ),
    (
        "assignment",
        "value named as a secret",
        r#"(?i)\b(?:password|passwd|passphrase|(?:client[_-]?)?secret|api[_-]?key|(?:access|refresh|auth)?[_-]?token)["']?\s*[=:]\s*["']?([^\s"'&,;\[]{3,})"#,
    ),
    (
        "payment-card",
        "number with a valid payment card checksum",
        r"\b[3-6][0-9](?:[ -]?[0-9]){11,17}\b",
    ),
    (
        "email",
        "email address",
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b",
    ),
];

const SECRET_NAMES: [&str; 13] = [
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "authorization",
    "cookie",
    "credential",
    "privatekey",
    "session",
    "csrf",
    "xsrf",
];

const SAFE_HEADERS: [&str; 24] = [
    "accept",
    "accept-encoding",
    "accept-language",
    "accept-ranges",
    "access-control-allow-headers",
    "access-control-allow-methods",
    "access-control-allow-origin",
    "age",
    "cache-control",
    "connection",
    "content-encoding",
    "content-length",
    "content-security-policy",
    "content-type",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "date",
    "expires",
    "host",
    "last-modified",
    "strict-transport-security",
    "transfer-encoding",
    "user-agent",
    "vary",
];

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CustomRule {
    pub id: String,
    pub reason: String,
    pub pattern: String,
}

/// Turns one rule off for one source, for example `http-body` for `evidence`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    pub rule: String,
    pub source: String,
    pub because: String,
}

/// The user's additions to the built-in rules.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    #[serde(default)]
    pub rules: Vec<CustomRule>,
    #[serde(default)]
    pub exceptions: Vec<Exception>,
}

/// Explains one kind of hidden data without repeating it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub rule: String,
    pub reason: String,
    pub count: u64,
}

struct Pattern {
    id: String,
    reason: String,
    regex: Regex,
}

pub struct Redactor {
    patterns: Vec<Pattern>,
    urls: Regex,
    allowed: Vec<String>,
    home: Option<String>,
    findings: BTreeMap<String, Finding>,
    /// Numbers each different value, so that equal placeholders stand for equal values.
    numbers: HashMap<String, usize>,
}

impl Redactor {
    pub fn new(rules: &Rules, source: &str, home: Option<&Path>) -> Result<Self> {
        ensure!(
            rules.rules.len() <= MAX_CUSTOM_RULES,
            "Use at most {MAX_CUSTOM_RULES} detection rules"
        );
        let mut patterns = Vec::new();
        for (id, reason, pattern) in PATTERNS {
            patterns.push(Pattern {
                id: id.into(),
                reason: reason.into(),
                regex: Regex::new(pattern)?,
            });
        }
        for rule in &rules.rules {
            ensure!(
                !rule.id.is_empty()
                    && rule.id.len() <= 64
                    && rule.id.bytes().all(|byte| byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || byte == b'-')
                    && !known(&patterns, &rule.id),
                "Detection rule \"{}\" needs its own ID of a-z, 0-9 and hyphens",
                rule.id
            );
            let regex = RegexBuilder::new(&rule.pattern)
                .size_limit(1 << 20)
                .build()
                .with_context(|| format!("Detection rule \"{}\" is not valid", rule.id))?;
            ensure!(
                !regex.is_match(""),
                "Detection rule \"{}\" matches everything",
                rule.id
            );
            patterns.push(Pattern {
                id: rule.id.clone(),
                reason: rule.reason.clone(),
                regex,
            });
        }
        for exception in &rules.exceptions {
            ensure!(
                known(&patterns, &exception.rule),
                "There is no detection rule \"{}\" to make an exception for",
                exception.rule
            );
        }
        Ok(Self {
            patterns,
            urls: Regex::new(r#"\b[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>\\]+"#)?,
            allowed: rules
                .exceptions
                .iter()
                .filter(|exception| exception.source == source)
                .map(|exception| exception.rule.clone())
                .collect(),
            home: home
                .and_then(Path::to_str)
                .filter(|home| home.len() > 1)
                .map(Into::into),
            findings: BTreeMap::new(),
            numbers: HashMap::new(),
        })
    }

    pub fn findings(&self) -> Vec<Finding> {
        self.findings.values().cloned().collect()
    }

    pub(crate) fn allows(&self, rule: &str) -> bool {
        self.allowed.iter().any(|allowed| allowed == rule)
    }

    /// Returns what takes the value's place.
    pub(crate) fn hide(&mut self, (rule, reason): (&str, &str), value: &str) -> String {
        if value.is_empty() || value.starts_with(MARK) {
            return value.into();
        }
        if self.allows(rule) {
            return self.text(value);
        }
        self.findings
            .entry(rule.into())
            .or_insert_with(|| Finding {
                rule: rule.into(),
                reason: reason.into(),
                count: 0,
            })
            .count += 1;
        let next = self.numbers.len() + 1;
        let number = *self
            .numbers
            .entry(sha256(&[value.as_bytes()]))
            .or_insert(next);
        format!("{MARK}{rule}:{number}]")
    }

    pub fn text(&mut self, text: &str) -> String {
        let urls = self.urls.clone();
        let mut text = replace(&urls, text, |url| self.url(url));
        for index in 0..self.patterns.len() {
            let pattern = &self.patterns[index];
            if self.allows(&pattern.id) || !pattern.regex.is_match(&text) {
                continue;
            }
            let (id, reason, regex) = (
                pattern.id.clone(),
                pattern.reason.clone(),
                pattern.regex.clone(),
            );
            text = replace(&regex, &text, |value| {
                if id == "payment-card" && !has_card_checksum(value) {
                    value.into()
                } else {
                    self.hide((&id, &reason), value)
                }
            });
        }
        match &self.home {
            Some(home) => text.replace(home.as_str(), "~"),
            None => text,
        }
    }

    fn url(&mut self, found: &str) -> String {
        let end = found
            .trim_end_matches(['.', ',', ';', ':', ')', ']', '}'])
            .len();
        let (address, rest) = found.split_at(end);
        let Ok(mut url) = Url::parse(address) else {
            return self.hide(URL_BROKEN, address) + rest;
        };
        let login = !url.username().is_empty() || url.password().is_some();
        let query = (url.query().is_some() || url.fragment().is_some()) && !self.allows(QUERY.0);
        if !login && !query {
            return found.into();
        }
        if login {
            if url.set_username("").is_err() || url.set_password(None).is_err() {
                return self.hide(URL_BROKEN, address) + rest;
            }
            self.hide(URL_LOGIN, address);
        }
        if query {
            self.hide(QUERY, address);
            url.set_query(None);
            url.set_fragment(None);
        }
        format!("{url}{rest}")
    }

    /// Text that may itself be JSON, such as a request body or a file.
    pub(crate) fn document(&mut self, text: &str) -> Result<String> {
        match serde_json::from_str::<Value>(text) {
            Ok(mut value) if value.is_object() || value.is_array() => {
                self.json(&mut value);
                Ok(serde_json::to_string(&value)?)
            }
            _ => Ok(self.text(text)),
        }
    }

    pub(crate) fn json(&mut self, value: &mut Value) {
        match value {
            Value::String(text) => *text = self.text(text),
            Value::Array(items) => items.iter_mut().for_each(|item| self.json(item)),
            Value::Object(fields) => {
                // {"name": "x-api-key", "value": "..."} is a field too.
                let pair = fields.get("name").and_then(Value::as_str).map(is_secret);
                for (name, value) in fields.iter_mut() {
                    if name == "headers" {
                        self.headers(value);
                    } else if name == "cookies" {
                        self.values(value, COOKIE);
                    } else if name == "queryString" {
                        self.values(value, QUERY);
                    } else if name == "snapshot"
                        && value.as_str().is_some_and(|text| text.len() > 1000)
                    {
                        self.hide_value(PICTURE, value);
                    } else if is_secret(name) || (name == "value" && pair == Some(true)) {
                        self.hide_value(FIELD, value);
                    } else {
                        self.json(value);
                    }
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    /// Hides text and lists. Numbers stay: `max_tokens: 100` is not a secret.
    pub(crate) fn hide_value(&mut self, rule: (&str, &str), value: &mut Value) {
        match value {
            Value::String(text) => *text = self.hide(rule, text),
            Value::Array(items) => items
                .iter_mut()
                .for_each(|item| self.hide_value(rule, item)),
            Value::Object(fields) => fields
                .values_mut()
                .for_each(|value| self.hide_value(rule, value)),
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    /// Hides the values of a list of names and values.
    fn values(&mut self, list: &mut Value, rule: (&str, &str)) {
        let Value::Array(items) = list else {
            return self.hide_value(rule, list);
        };
        for item in items {
            match item {
                Value::Object(fields) => {
                    for (name, value) in fields.iter_mut() {
                        if name == "value" {
                            self.hide_value(rule, value);
                        } else {
                            self.json(value);
                        }
                    }
                }
                other => self.hide_value(rule, other),
            }
        }
    }

    fn headers(&mut self, headers: &mut Value) {
        match headers {
            Value::Array(items) => {
                for item in items {
                    let name = item["name"].as_str().unwrap_or_default().to_owned();
                    match item.get_mut("value") {
                        Some(value) => self.header(&name, value),
                        None => self.hide_value(HEADER, item),
                    }
                }
            }
            Value::Object(fields) => {
                for (name, value) in fields.iter_mut() {
                    self.header(name, value);
                }
            }
            other => self.hide_value(HEADER, other),
        }
    }

    fn header(&mut self, name: &str, value: &mut Value) {
        if SAFE_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
            self.json(value);
        } else {
            self.hide_value(HEADER, value);
        }
    }
}

fn known(patterns: &[Pattern], id: &str) -> bool {
    patterns.iter().any(|pattern| pattern.id == id) || PLACES.iter().any(|(place, _)| *place == id)
}

fn is_secret(name: &str) -> bool {
    let name: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|character| character.to_ascii_lowercase())
        .collect();
    SECRET_NAMES.iter().any(|secret| name.contains(secret))
}

/// Replaces the first group of every match, or the whole match if there is no group.
fn replace(regex: &Regex, text: &str, mut change: impl FnMut(&str) -> String) -> String {
    regex
        .replace_all(text, |captures: &Captures<'_>| {
            let whole = captures.get(0).map_or("", |found| found.as_str());
            let start = captures.get(0).map_or(0, |found| found.start());
            match captures.get(1) {
                Some(part) => format!(
                    "{}{}{}",
                    &whole[..part.start() - start],
                    change(part.as_str()),
                    &whole[part.end() - start..]
                ),
                None => change(whole),
            }
        })
        .into_owned()
}

fn has_card_checksum(text: &str) -> bool {
    let sum: u32 = text
        .chars()
        .rev()
        .filter_map(|character| character.to_digit(10))
        .enumerate()
        .map(|(index, digit)| match (index % 2, digit * 2) {
            (0, _) => digit,
            (_, double) if double > 9 => double - 9,
            (_, double) => double,
        })
        .sum();
    sum.is_multiple_of(10)
}
