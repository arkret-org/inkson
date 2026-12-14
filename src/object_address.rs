//! Client-side shareable object links (inbound half).
//!
//! A user can paste a shared Realm / Strand / Message link. This module is the
//! inkson-side glue on top of the SDK's client-agnostic addressing grammar
//! ([`arkret_wire::parse_address`] / [`build_address`]):
//!
//! * [`OpenedLink`] — the result of parsing a pasted link and routing its canonical hierarchy
//!   locally.
//!
//! ## Privacy / fail-closed posture
//! * The HTTPS landing form puts the target + token in the URL FRAGMENT (everything after `#`). The
//!   landing host never receives the object id or the invite token — that is the whole point of
//!   using the fragment.
//! * The open-link path never distinguishes `not_found` from `unauthorized`: any resolve failure
//!   collapses to a single friendly `object_link.error.unavailable` message (anti-enumeration).
//! * Reference links carry no authorization. Invite and preview links bind a `TargetDescriptor`
//!   digest so a token minted for object A cannot be replayed onto object B (scope-confusion
//!   defence lives in the SDK's [`arkret_wire::verify_token_target`]).
//! * inkson never registers a `web+arkret:` web protocol handler:
//!   `navigator.registerProtocolHandler` is only privacy safe when the template substitutes `%s`
//!   INSIDE its own fragment, and the HTTPS-fragment landing link is leak-proof with no
//!   registration at all.

use arkret_wire::{ParsedAddress, RealmRef, parse_address};

use crate::routes::Route;

/// A parsed shareable link plus the local route it resolves to. `address` is
/// the SDK [`ParsedAddress`]; `token` is lifted out for the resolve request
/// body (present iff the link was an invite or preview link).
#[derive(Clone, PartialEq, Eq)]
pub struct OpenedLink {
    pub address: ParsedAddress,
    pub token: Option<String>,
}

impl std::fmt::Debug for OpenedLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenedLink")
            .field("address", &self.address)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl OpenedLink {
    /// Parse a pasted `web+arkret:` or HTTPS-fragment link. Fails closed on
    /// any malformed grammar (the SDK parser owns the fail-closed rules).
    pub fn parse(input: &str) -> anyhow::Result<Self> {
        let address =
            parse_address(input.trim()).map_err(|err| anyhow::anyhow!("invalid link: {err}"))?;
        let token = address.token.clone();
        Ok(OpenedLink { address, token })
    }

    /// Map the parsed hierarchy onto the local route. The public Directory can
    /// resolve Realm ids only; Strand and Message routing is entirely local.
    ///
    /// inkson routes a Realm through the default Realm surface, a Strand to its
    /// Board task deep link, and a Message to the Realm discussion surface.
    pub fn route(&self) -> Route {
        if let Some(msg) = self.address.message.as_deref() {
            return match typed_realm_route_id(&self.address.realm) {
                Some(realm_id) => Route::Chat {
                    realm_id,
                    message: typed_message(msg),
                },
                None => Route::Directory,
            };
        }
        if self.address.strand.is_some() {
            return match (
                typed_realm_route_id(&self.address.realm),
                self.address.strand.as_deref(),
            ) {
                (Some(realm_id), Some(strand)) => Route::KanbanTask {
                    realm_id,
                    task_id: typed_strand(strand),
                    tab: String::new(),
                },
                _ => Route::Directory,
            };
        }
        match typed_realm_route_id(&self.address.realm) {
            Some(realm_id) => Route::Realm { realm_id },
            None => Route::Directory,
        }
    }
}

/// Build a canonical `web+arkret:` share URI for a Realm, Strand, or Message (`G-26`).
pub fn build_share_web_arkret_uri(
    realm_id: &str,
    strand_id: Option<&str>,
    message_id: Option<&str>,
) -> String {
    let bare_realm = realm_id.strip_prefix("ak:realm:").unwrap_or(realm_id);
    let mut uri = format!("web+arkret:realm/{bare_realm}");
    if let Some(strand) = strand_id.filter(|s| !s.trim().is_empty()) {
        let bare = strand.strip_prefix("ak:strand:").unwrap_or(strand);
        uri.push_str(&format!("/strand/{bare}"));
    }
    if let Some(message) = message_id.filter(|m| !m.trim().is_empty()) {
        let bare = message.strip_prefix("ak:message:").unwrap_or(message);
        uri.push_str(&format!("/m/{bare}"));
    }
    uri
}

fn typed_realm(bare: &str) -> String {
    if bare.starts_with("ak:realm:") {
        bare.to_owned()
    } else {
        format!("ak:realm:{bare}")
    }
}

fn typed_realm_route_id(realm: &RealmRef) -> Option<String> {
    match realm {
        RealmRef::RealmId(token) => Some(typed_realm(token)),
        RealmRef::Alias(_) => None,
    }
}

fn typed_strand(bare: &str) -> String {
    if bare.starts_with("ak:strand:") {
        bare.to_owned()
    } else {
        format!("ak:strand:{bare}")
    }
}

fn typed_message(bare: &str) -> String {
    if bare.starts_with("ak:message:") {
        bare.to_owned()
    } else {
        format!("ak:message:{bare}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: &str = "ASJxhbdgpkgbgjZdFxJI9alVkyjdkTIoiU4EsA9SC_TU";
    const F: &str = "Ae5NKrBlFWIp8_rB4VWC0WK2l3QJSfUEOQ796BrZ7XPc";

    #[test]
    fn realm_target_routes_to_realm() {
        let opened = OpenedLink::parse(&format!("web+arkret:realm/{R}")).unwrap();
        match opened.route() {
            Route::Realm { realm_id } => assert_eq!(
                realm_id,
                "ak:realm:ASJxhbdgpkgbgjZdFxJI9alVkyjdkTIoiU4EsA9SC_TU".to_owned()
            ),
            other => panic!("expected Realm route, got {other:?}"),
        }
    }

    #[test]
    fn alias_realm_routes_to_directory() {
        let opened = OpenedLink::parse("web+arkret:realm/team.example.com").unwrap();
        assert_eq!(opened.route(), Route::Directory);
    }

    #[test]
    fn parse_fails_closed_on_garbage() {
        assert!(OpenedLink::parse("not-a-link").is_err());
        assert!(OpenedLink::parse(&format!("web+arkret:space/{R}")).is_err());
        assert!(OpenedLink::parse(&format!("web+arkret:realm/{R}/strand/{F}")).is_ok());
    }

    #[test]
    fn share_uri_round_trips_realm_strand_and_message() {
        const M: &str = "AQM8rE4gp8l4axkSbbb9_dkqwWE8ZPYHwFsC24o2mrIL";

        let strand_uri = build_share_web_arkret_uri(&format!("ak:realm:{R}"), Some(F), None);
        assert_eq!(
            OpenedLink::parse(&strand_uri).unwrap().route(),
            Route::KanbanTask {
                realm_id: format!("ak:realm:{R}"),
                task_id: format!("ak:strand:{F}"),
                tab: String::new(),
            }
        );

        let msg_uri = build_share_web_arkret_uri(
            &format!("ak:realm:{R}"),
            Some(&format!("ak:strand:{F}")),
            Some(&format!("ak:message:{M}")),
        );
        assert_eq!(
            OpenedLink::parse(&msg_uri).unwrap().route(),
            Route::Chat {
                realm_id: format!("ak:realm:{R}"),
                message: format!("ak:message:{M}"),
            }
        );
    }
}
