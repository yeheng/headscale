//! The Rust port of `hscontrol/dns/`.
//!
//! Four exports cross the bridge: `ProviderNames` and `SettingNames`
//! (`hscontrol/dns/provider.go:102` and `:108`), which tell the configuration which providers
//! are compiled in and what settings each of them takes, and `IsProviderSetting` and
//! `IsProviderMapSetting` (`:310` and `:317`), which tell it whether a name it does not know is
//! a provider setting or a map of them. `hscontrol/config` uses them to list the providers in
//! the reference configuration, to accept only the compiled-in ones, and to keep a setting that
//! looks like a path out of the settings read from a file.
//!
//! All four answer from one thing: the compiled-in provider registry of
//! `hscontrol/dns/provider.go:59`. Go reads that registry with reflection over the provider
//! libraries' structs, so what the port carries as data is the shape Go reflects over: the
//! `json` tag of every configurable field of every provider, the kind of the field, and the
//! fields of the struct a map of settings holds. The tags come from the provider libraries
//! themselves - `github.com/libdns/acmedns` (under headscale's own `acmeDNS` wrapper),
//! `github.com/libdns/cloudflare`, `github.com/kradalby/libdns-gigahost`,
//! `github.com/libdns/googleclouddns`, `github.com/libdns/hetzner/v2`,
//! `github.com/libdns/powerdns` and `github.com/libdns/rfc2136`. A library that adds, renames
//! or drops a field changes the table here, exactly as it changes what Go reflects over.
//!
//! The other six exports of the package stay in Go: they take or return pointers, `any`,
//! `time.Duration` or `tailcfg.DNSRecord`, which the bridge cannot carry (ADR-009, ADR-016).
//!
//! Two details of the bridge shape the port's signatures. `SettingNames` answers a nil slice
//! for a provider it does not know, so the port answers `None` there and the bridge carries it
//! as JSON, where a nil slice and an empty one differ. `ProviderNames` never answers a nil
//! slice, so the port answers a plain list and the bridge carries it over the binary wire -
//! the only path that works for a function without arguments, as the Go side sends no argument
//! list at all. The wire reader that path makes for such a function is never read, so the
//! crate allows `unused_variables` (`Cargo.toml`); the generated files are written again by
//! every `rust-anything refresh` and cannot carry the allowance themselves.

#![forbid(unsafe_code)]

/// The kind of a setting, as Go's `reflect.Kind` names it.
///
/// Only the two kinds the providers use are here. `TestProviderSettingKinds`
/// (`hscontrol/dns/provider_test.go:67`) holds that every setting of every provider is a
/// string or a map, so a provider that grows a third kind needs a third variant here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// `reflect.String`: a plain value, such as a token.
    String,
    /// `reflect.Map`: a map of names to values, such as acme-dns's registrations.
    Map,
}

/// A setting of a provider: the `json` tag of the field, the kind of the field, and the
/// settings of the struct the field holds, if it holds one.
///
/// `nested` is Go's recursion into the field's type: `hasSetting`
/// (`hscontrol/dns/provider.go:341`) looks into the struct a field holds, which is how
/// acme-dns's `fulldomain` - a setting of a registration, not of the provider - is found.
struct Setting {
    /// The `json` tag of the field, without the options after the comma.
    tag: &'static str,
    /// The kind of the field.
    kind: Kind,
    /// The settings of the struct this field holds, empty for a field that holds none.
    nested: &'static [Setting],
}

/// A provider of the compiled-in registry (`hscontrol/dns/provider.go:59`).
struct Provider {
    /// The name the configuration spells the provider with.
    name: &'static str,
    /// The settings of the provider, in the order its struct declares them.
    settings: &'static [Setting],
}

/// A setting that holds a plain value.
const fn plain(tag: &'static str) -> Setting {
    Setting {
        tag,
        kind: Kind::String,
        nested: &[],
    }
}

/// The settings of one acme-dns registration (`acmedns.DomainConfig`,
/// `github.com/libdns/acmedns@v0.5.0/provider.go:17`).
///
/// The registrations are the values of the provider's `config` map, so their settings are
/// settings of the provider as well, one level down.
const REGISTRATION: &[Setting] = &[
    plain("username"),
    plain("password"),
    plain("subdomain"),
    plain("fulldomain"),
    plain("server_url"),
];

/// The compiled-in providers (`providers`, `hscontrol/dns/provider.go:59`).
///
/// Go's registry holds a builder per provider; the fields it reflects over are the provider
/// libraries', and are listed here with the tags those libraries give them. The names are in
/// the order the Go map literal writes them, and `ProviderNames` sorts them as Go sorts the
/// map's keys.
const PROVIDERS: &[Provider] = &[
    // acme-dns: one account, or one registration per name.
    Provider {
        name: "acmedns",
        settings: &[
            Setting {
                tag: "config",
                kind: Kind::Map,
                nested: REGISTRATION,
            },
            plain("username"),
            plain("password"),
            plain("subdomain"),
            plain("server_url"),
        ],
    },
    // cloudflare: api_token authenticates writes; zone_token only zone lookups.
    Provider {
        name: "cloudflare",
        settings: &[plain("api_token"), plain("zone_token")],
    },
    // gigahost.
    Provider {
        name: "gigahost",
        settings: &[plain("api_key")],
    },
    // googleclouddns.
    Provider {
        name: "googleclouddns",
        settings: &[plain("gcp_project"), plain("gcp_application_default")],
    },
    // hetzner.
    Provider {
        name: "hetzner",
        settings: &[plain("api_token")],
    },
    // powerdns.
    Provider {
        name: "powerdns",
        settings: &[
            plain("server_url"),
            plain("server_id"), // recorded-literal: the powerdns library's own field tag.
            plain("api_token"),
            plain("debug"),
        ],
    },
    // rfc2136: every request is TSIG-signed.
    Provider {
        name: "rfc2136",
        settings: &[
            plain("key_name"),
            plain("key_alg"),
            plain("key"),
            plain("server"),
        ],
    },
];

/// Port of `ProviderNames` (`hscontrol/dns/provider.go:102`).
///
/// The names of the compiled-in providers, sorted as Go sorts the registry's keys.
pub fn provider_names() -> Result<Vec<String>, String> {
    let mut names: Vec<String> = PROVIDERS
        .iter()
        .map(|provider| provider.name.to_string())
        .collect();
    names.sort();

    // Go's `slices.Sorted` never answers a nil slice, and the registry is never empty.
    Ok(names)
}

/// Port of `SettingNames` (`hscontrol/dns/provider.go:108`).
///
/// The names of the named provider's settings, sorted; `None` for an unknown provider, which
/// is Go's nil slice.
pub fn setting_names(provider: String) -> Result<Option<Vec<String>>, String> {
    let name = go_to_lower(&provider);

    let Some(entry) = PROVIDERS.iter().find(|provider| provider.name == name) else {
        return Ok(None);
    };

    let mut names: Vec<String> = entry
        .settings
        .iter()
        .map(|setting| setting.tag.to_string())
        .collect();
    names.sort();

    Ok(Some(names))
}

/// Port of `IsProviderSetting` (`hscontrol/dns/provider.go:310`).
///
/// Whether a compiled-in provider has a setting named `name`, the registrations' settings
/// included.
pub fn is_provider_setting(name: String) -> Result<bool, String> {
    Ok(PROVIDERS
        .iter()
        .any(|provider| has_setting(provider.settings, &name, |_| true)))
}

/// Port of `IsProviderMapSetting` (`hscontrol/dns/provider.go:317`).
///
/// Whether a compiled-in provider has a map setting named `name`, whose keys are names, such
/// as acme-dns's registrations, rather than settings.
pub fn is_provider_map_setting(name: String) -> Result<bool, String> {
    Ok(PROVIDERS
        .iter()
        .any(|provider| has_setting(provider.settings, &name, |kind| kind == Kind::Map)))
}

/// Go's `hasSetting` (`hscontrol/dns/provider.go:341`): a setting of the provider, or of a
/// struct one of its settings holds, matched as the decoder matches it.
///
/// `matches` is Go's `match` argument: the kind of the setting has to be the one the caller
/// asks for.
fn has_setting(settings: &[Setting], name: &str, matches: fn(Kind) -> bool) -> bool {
    for setting in settings {
        if equal_fold(setting.tag, name) && matches(setting.kind) {
            return true;
        }

        if has_setting(setting.nested, name, matches) {
            return true;
        }
    }

    false
}

/// Go's `strings.ToLower`: the simple lowercase mapping of every rune, as `unicode.ToLower`
/// gives it.
///
/// Rust's `char::to_lowercase` is the full mapping, which differs for `İ` (U+0130): Go
/// lowercases it to `i`, the full mapping to `i` plus a combining dot above it. The first
/// rune of the full mapping is Go's simple one for every rune there is.
fn go_to_lower(s: &str) -> String {
    let mut out = String::with_capacity(s.len());

    for c in s.chars() {
        let mut lower = c.to_lowercase();
        // INFALLIBLE: `to_lowercase` yields at least the character itself, so there is always
        // a first rune to take.
        out.push(lower.next().unwrap_or(c));
    }

    out
}

/// Go's `strings.EqualFold`: the two strings are equal under simple Unicode case folding.
///
/// The setting names Go compares are the `json` tags of the provider libraries, which are
/// ASCII, so the fold orbits that matter are the ASCII ones: a letter folds with its other
/// case, `k` also with the Kelvin sign (U+212A) and `s` also with the long s (U+017F). No
/// other ASCII letter has a member outside ASCII.
fn equal_fold(a: &str, b: &str) -> bool {
    let mut a = a.chars();
    let mut b = b.chars();

    loop {
        match (a.next(), b.next()) {
            (None, None) => return true,
            (None, Some(_)) | (Some(_), None) => return false,
            (Some(x), Some(y)) => {
                if x == y {
                    continue;
                }

                // Go's ASCII fast path: one upper case letter and its lower case one.
                if x.is_ascii() && y.is_ascii() {
                    let (low, high) = if x < y { (x, y) } else { (y, x) };
                    if low.is_ascii_uppercase() && high == low.to_ascii_lowercase() {
                        continue;
                    }

                    return false;
                }

                // Go's general case: the runes fold together when they are in one fold orbit.
                // An ASCII rune is the smaller of the two, as every other rune is above ASCII.
                let (low, high) = if x < y { (x, y) } else { (y, x) };
                if !low.is_ascii() {
                    // INFALLIBLE: both runes are then outside ASCII, which cannot happen: the
                    // names Go compares are the ASCII `json` tags of the provider libraries.
                    return false;
                }

                if fold_orbit(low).contains(&high) {
                    continue;
                }

                return false;
            }
        }
    }
}

/// The runes that fold together with the ASCII letter `c`, as Go's `unicode.SimpleFold`
/// orbit has them.
fn fold_orbit(c: char) -> &'static [char] {
    match c {
        'k' | 'K' => &['K', 'k', '\u{212A}'],
        's' | 'S' => &['S', 's', '\u{017F}'],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The settings of a provider, as `SettingNames` answers them.
    fn settings_of(provider: &str) -> Vec<String> {
        setting_names(provider.to_string())
            .expect("no error")
            .expect("a known provider")
    }

    #[test]
    fn provider_names_are_the_compiled_in_providers_sorted() {
        let names = provider_names().expect("no error");
        assert_eq!(
            names,
            vec![
                "acmedns",
                "cloudflare",
                "gigahost",
                "googleclouddns",
                "hetzner",
                "powerdns",
                "rfc2136",
            ]
        );
    }

    #[test]
    fn provider_names_hold_no_duplicates() {
        let names = provider_names().expect("no error");
        let mut sorted = names.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), names.len());
    }

    #[test]
    fn every_provider_name_is_lower_case() {
        // Go looks the provider up as `strings.ToLower(name)`, so a name that is not lower
        // case could never be found.
        for provider in PROVIDERS {
            assert_eq!(provider.name, go_to_lower(provider.name));
        }
    }

    #[test]
    fn setting_names_are_the_settings_of_the_provider_sorted() {
        assert_eq!(
            settings_of("acmedns"),
            vec!["config", "password", "server_url", "subdomain", "username"]
        );
        assert_eq!(settings_of("cloudflare"), vec!["api_token", "zone_token"]);
        assert_eq!(settings_of("gigahost"), vec!["api_key"]);
        assert_eq!(
            settings_of("googleclouddns"),
            vec!["gcp_application_default", "gcp_project"]
        );
        assert_eq!(settings_of("hetzner"), vec!["api_token"]);
        assert_eq!(
            settings_of("powerdns"),
            vec!["api_token", "debug", "server_id", "server_url"]
        );
        assert_eq!(
            settings_of("rfc2136"),
            vec!["key", "key_alg", "key_name", "server"]
        );
    }

    #[test]
    fn setting_names_answer_the_provider_as_new_provider_names_it() {
        // `NewProvider` looks the provider up as `strings.ToLower(name)`.
        assert_eq!(settings_of("CloudFlare"), settings_of("cloudflare"));
        assert_eq!(settings_of("CLOUDFLARE"), settings_of("cloudflare"));
        assert_eq!(settings_of("googleclouddns"), settings_of("GoogleCloudDNS"));
    }

    #[test]
    fn setting_names_of_an_unknown_provider_are_nil() {
        assert_eq!(setting_names("route53".to_string()), Ok(None));
        assert_eq!(setting_names(String::new()), Ok(None));
        assert_eq!(setting_names(" cloudflare".to_string()), Ok(None));
        assert_eq!(setting_names("cloudflare ".to_string()), Ok(None));
    }

    #[test]
    fn is_provider_setting_finds_the_settings_of_every_provider() {
        for name in [
            "api_token",
            "zone_token",
            "api_key",
            "gcp_project",
            "gcp_application_default",
            "server_url",
            "server_id",
            "debug",
            "key_name",
            "key_alg",
            "key",
            "server",
            "username",
            "password",
            "subdomain",
            "config",
        ] {
            assert!(
                is_provider_setting(name.to_string()).expect("no error"),
                "{name} is a setting"
            );
        }
    }

    #[test]
    fn is_provider_setting_finds_the_settings_of_a_registration() {
        // `fulldomain` is a setting of an acme-dns registration, one level down.
        assert!(is_provider_setting("fulldomain".to_string()).expect("no error"));
    }

    #[test]
    fn is_provider_setting_matches_as_the_decoder_matches() {
        assert!(is_provider_setting("API_Token".to_string()).expect("no error"));
        assert!(is_provider_setting("Config".to_string()).expect("no error"));
        assert!(is_provider_setting("FULLDOMAIN".to_string()).expect("no error"));
        // The Kelvin sign folds with `k`, as Go's `strings.EqualFold` has it.
        assert!(is_provider_setting("API_TO\u{212A}EN".to_string()).expect("no error"));
    }

    #[test]
    fn is_provider_setting_rejects_a_name_that_is_not_a_setting() {
        assert!(!is_provider_setting("api_token_path".to_string()).expect("no error"));
        assert!(!is_provider_setting("".to_string()).expect("no error"));
        assert!(!is_provider_setting("nonsense".to_string()).expect("no error"));
        assert!(!is_provider_setting("api_token ".to_string()).expect("no error"));
    }

    #[test]
    fn is_provider_map_setting_finds_only_the_map_settings() {
        assert!(is_provider_map_setting("config".to_string()).expect("no error"));
        assert!(is_provider_map_setting("CONFIG".to_string()).expect("no error"));
        assert!(!is_provider_map_setting("api_token".to_string()).expect("no error"));
        assert!(!is_provider_map_setting("fulldomain".to_string()).expect("no error"));
        assert!(!is_provider_map_setting("".to_string()).expect("no error"));
    }

    #[test]
    fn every_setting_is_a_string_or_a_map() {
        // Go's `TestProviderSettingKinds` holds this of the registry.
        for provider in PROVIDERS {
            for setting in provider.settings {
                assert!(
                    matches!(setting.kind, Kind::String | Kind::Map),
                    "{} {}",
                    provider.name,
                    setting.tag
                );
            }
        }
    }

    #[test]
    fn a_provider_holds_no_setting_twice() {
        // Go collects the settings in a map, so a tag twice would be one setting there.
        for provider in PROVIDERS {
            let mut tags: Vec<&str> = provider.settings.iter().map(|s| s.tag).collect();
            tags.sort();
            let before = tags.len();
            tags.dedup();
            assert_eq!(tags.len(), before, "{} repeats a setting", provider.name);
        }
    }

    #[test]
    fn the_registry_holds_every_provider_the_package_documents() {
        // The names in the `providers` map of `hscontrol/dns/provider.go:59`.
        let names: Vec<&str> = PROVIDERS.iter().map(|p| p.name).collect();
        assert_eq!(
            names,
            vec![
                "acmedns",
                "cloudflare",
                "gigahost",
                "googleclouddns",
                "hetzner",
                "powerdns",
                "rfc2136",
            ]
        );
    }

    #[test]
    fn go_to_lower_is_the_simple_lowercase_mapping() {
        assert_eq!(go_to_lower("CloudFlare"), "cloudflare");
        assert_eq!(go_to_lower("ACMEDNS"), "acmedns");
        assert_eq!(go_to_lower(""), "");
        // Go's `unicode.ToLower` maps `İ` to `i`, the full mapping to `i` and a dot.
        assert_eq!(go_to_lower("\u{0130}"), "i");
        // The Kelvin sign lowercases to `k`.
        assert_eq!(go_to_lower("\u{212A}"), "k");
        // The long s has no lower case of its own.
        assert_eq!(go_to_lower("\u{017F}"), "\u{017F}");
        // Sigma lowercases to sigma, not to the final sigma.
        assert_eq!(go_to_lower("Σ"), "σ");
    }

    #[test]
    fn equal_fold_is_the_simple_case_folding() {
        assert!(equal_fold("api_token", "API_TOKEN"));
        assert!(equal_fold("api_token", "api_token"));
        assert!(equal_fold("config", "Config"));
        assert!(!equal_fold("api_token", "api_token_path"));
        assert!(!equal_fold("api_token", "api token"));
        assert!(!equal_fold("", "a"));
        // The Kelvin sign folds with `k`, the long s with `s`.
        assert!(equal_fold("token", "toKen"));
        assert!(equal_fold("server", "ſerver"));
        // The dotless i does not fold with `i`, and `İ` does not either.
        assert!(!equal_fold("i", "\u{0131}"));
        assert!(!equal_fold("i", "\u{0130}"));
    }

    #[test]
    fn the_fold_orbits_hold_the_runes_go_folds_with() {
        assert!(fold_orbit('k').contains(&'\u{212A}'));
        assert!(fold_orbit('K').contains(&'\u{212A}'));
        assert!(fold_orbit('s').contains(&'\u{017F}'));
        assert!(fold_orbit('S').contains(&'\u{017F}'));
        assert!(!fold_orbit('a').contains(&'\u{212A}'));
        assert!(!fold_orbit('i').contains(&'\u{0131}'));
    }
}
