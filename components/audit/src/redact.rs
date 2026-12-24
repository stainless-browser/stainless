use url::Url;

const HIDDEN: &str = "[hidden]";
const MAX_CHARS: usize = 2000;
/// Token formats whose prefix alone identifies a secret.
const TOKEN_PREFIXES: [&str; 8] = [
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "Bearer=",
    "token=",
];

/// Removes credentials, URL queries and the home folder's path from text for the log.
pub fn redact(text: &str, home: Option<&str>) -> String {
    let mut hide_next = false;
    let mut result: Vec<String> = Vec::new();
    for word in text.split_whitespace() {
        let after_scheme = std::mem::replace(
            &mut hide_next,
            word.eq_ignore_ascii_case("bearer") || word.eq_ignore_ascii_case("authorization:"),
        );
        // "Authorization: Bearer X" hides X, not the word before it.
        result.push(if after_scheme && !hide_next {
            HIDDEN.into()
        } else {
            redact_word(word)
        });
    }
    let mut text = result.join(" ");
    if let Some(home) = home.filter(|home| home.len() > 1) {
        text = text.replace(home, "~");
    }
    if text.chars().count() > MAX_CHARS {
        text = text.chars().take(MAX_CHARS).collect::<String>() + "...";
    }
    text
}

fn redact_word(word: &str) -> String {
    if TOKEN_PREFIXES.iter().any(|prefix| word.contains(prefix)) {
        return HIDDEN.into();
    }
    let Some(scheme_end) = word.find("://") else {
        return word.into();
    };
    let start = word[..scheme_end]
        .rfind(|character: char| !character.is_ascii_alphanumeric())
        .map_or(0, |index| index + 1);
    let end = word
        .trim_end_matches(['.', ',', ';', ':', ')', '>', '"', '\''])
        .len();
    if start >= end {
        return HIDDEN.into();
    }
    let Ok(mut url) = Url::parse(&word[start..end]) else {
        return HIDDEN.into();
    };
    let secret = !url.username().is_empty() || url.password().is_some();
    if secret && (url.set_username("").is_err() || url.set_password(None).is_err()) {
        return HIDDEN.into();
    }
    url.set_query(None);
    url.set_fragment(None);
    format!("{}{url}{}", &word[..start], &word[end..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hides_credentials_queries_and_the_home_folder() {
        for (text, expected) in [
            ("No newer preview.", "No newer preview."),
            ("sent ghp_synthetic123 to", "sent [hidden] to"),
            ("x=github_pat_synthetic, next", "[hidden] next"),
            (
                "Authorization: Bearer abc.def end",
                "Authorization: Bearer [hidden] end",
            ),
            ("bearer abc", "bearer [hidden]"),
            (
                "failed (https://user:pass@mirror.example.test/a?key=1#x): 404",
                "failed (https://mirror.example.test/a): 404",
            ),
            (
                "Downloaded from https://mirror.example.test/stainless/.",
                "Downloaded from https://mirror.example.test/stainless/.",
            ),
            ("odd https://[broken", "odd [hidden]"),
            (
                "Cannot read /Users/orion/Library/x.json",
                "Cannot read ~/Library/x.json",
            ),
        ] {
            assert_eq!(redact(text, Some("/Users/orion")), expected, "{text}");
        }
    }

    #[test]
    fn limits_the_length_without_splitting_a_character() {
        let text = redact(&"é".repeat(MAX_CHARS + 5), None);
        assert_eq!(text.chars().count(), MAX_CHARS + 3);
    }
}
