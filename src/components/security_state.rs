//! One visual vocabulary for verified encryption state across Realm surfaces.
use std::rc::Rc;

use glory::prelude::*;
#[cfg(target_arch = "wasm32")]
use sha2::{Digest, Sha256};

use crate::presentation::widgets::paragraph;
use crate::presentation::{InksonContext, View};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncryptionState {
    Encrypted,
    Unencrypted,
    Unknown,
}

impl EncryptionState {
    pub fn from_verified(value: Option<bool>) -> Self {
        match value {
            Some(true) => Self::Encrypted,
            Some(false) => Self::Unencrypted,
            None => Self::Unknown,
        }
    }

    fn icon(self) -> &'static str {
        match self {
            Self::Encrypted => "shield-check",
            Self::Unencrypted => "shield-off",
            Self::Unknown => "shield-question",
        }
    }

    fn class(self) -> &'static str {
        match self {
            Self::Encrypted => "encrypted",
            Self::Unencrypted => "plaintext",
            Self::Unknown => "unknown",
        }
    }

    fn label_key(self) -> &'static str {
        match self {
            Self::Encrypted => "realm.security_encrypted",
            Self::Unencrypted => "realm.security_unencrypted",
            Self::Unknown => "realm.security_unknown_short",
        }
    }

    pub fn title_key(self) -> &'static str {
        match self {
            Self::Encrypted => "realm.security_encrypted_title",
            Self::Unencrypted => "realm.security_plaintext_title",
            Self::Unknown => "realm.security_unknown_title",
        }
    }
}

#[derive(Clone, Default)]
pub struct SecurityStateBadgeProps {
    pub encrypted: bool,
    pub compact: bool,
    pub test_id: Option<String>,
    pub unknown: bool,
}

fn badge(
    scope: &Scope,
    context: &InksonContext,
    state: EncryptionState,
    compact: bool,
    extra: &str,
) -> glory::ui::View {
    let mut children = vec![super::ui_icon(state.icon())];
    if !compact {
        children.push(paragraph(
            "security-state-badge-label",
            context.translated(scope, state.label_key()),
        ));
    }
    glory::ui::view()
        .class(format!(
            "security-state-badge security-state-badge--{}{} {extra}",
            state.class(),
            if compact {
                " security-state-badge--compact"
            } else {
                ""
            }
        ))
        .role(glory::render::Role::Group)
        .name(context.translated(scope, state.label_key()))
        .fill(children)
}

pub fn security_state_badge(
    scope: &Scope,
    context: Rc<InksonContext>,
    props: SecurityStateBadgeProps,
) -> View {
    let state = EncryptionState::from_verified(if props.unknown {
        None
    } else {
        Some(props.encrypted)
    });
    Box::new(badge(
        scope,
        &context,
        state,
        props.compact,
        props.test_id.as_deref().unwrap_or_default(),
    ))
}

/// The same state, icon and accessible description in compact navigation and full headers.
pub fn realm_security_indicator(
    scope: &Scope,
    context: Rc<InksonContext>,
    encrypted: Option<bool>,
    compact: bool,
    key: &str,
) -> View {
    let state = EncryptionState::from_verified(encrypted);
    // Apace cannot mount tooltip layers. Keep the same visible badge and
    // accessible name on native, as on the web trigger.
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = key;
        Box::new(
            badge(
                scope,
                &context,
                state,
                compact,
                "realm-encryption-indicator",
            )
            .name(context.translated(scope, state.title_key())),
        )
    }
    #[cfg(target_arch = "wasm32")]
    {
        let hint_key = format!(
            "realm-encryption-{}-{}",
            scope.id().slot(),
            &hex::encode(Sha256::digest(key.as_bytes()))[..20]
        );
        let mut visual = Some(
            badge(
                scope,
                &context,
                state,
                compact,
                "realm-encryption-indicator",
            )
            .name(context.translated(scope, state.title_key())),
        );
        Box::new(
            sapid::tooltip(hint_key)
                .unstyled()
                .class("security-state-tooltip")
                .label(context.translated(scope, state.label_key()))
                .name(context.translated(scope, state.title_key()))
                .text(context.translated(scope, state.title_key()))
                .target(move |target| target.view(visual.take().unwrap_or_else(glory::ui::view))),
        )
    }
}
