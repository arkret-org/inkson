//! Settings navigation taxonomy: the `SettingsSection` enum (one variant per
//! settings surface, with slug/label/route mapping) and the nav-group consts
//! that drive the settings sidebar.

use crate::routes::Route;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SettingsSection {
    Account,
    Agents,
    Server,
    Devices,
    Storage,
    Encryption,
    Recovery,
    Mimi,
    Notifications,
    Privacy,
    Contacts,
    /// U4 invite_receive_policy (`/settings/invite-policy`).
    InvitePolicy,
    /// Holder-private consent surface (`/settings/consent`).
    Consent,
    /// G3.Y3 — personal blocklist (`/settings/blocklist`).
    Blocklist,
    /// G3.Y3 — capability authority viewer (`/settings/capabilities`).
    Capabilities,
    Theme,
    /// Deep link to the access-audit filter within Activity & diagnostics.
    Audit,
    /// Unified device-local activity history and session diagnostics.
    Developer,
    About,
}

impl SettingsSection {
    pub(super) fn from_slug(slug: Option<&str>) -> Self {
        match slug.unwrap_or("account") {
            "account" => Self::Account,
            "agents" => Self::Agents,
            "devices" => Self::Devices,
            "storage" => Self::Storage,
            "encryption" => Self::Encryption,
            "security" | "key-backup" | "recovery" => Self::Recovery,
            "mimi" => Self::Mimi,
            "push" | "notifications" => Self::Notifications,
            "privacy" => Self::Privacy,
            "contacts" => Self::Contacts,
            "invite-policy" | "invite_policy" => Self::InvitePolicy,
            "consent" => Self::Consent,
            "blocklist" | "blocked-users" => Self::Blocklist,
            "capabilities" => Self::Capabilities,
            "audit" | "audit-log" => Self::Audit,
            "developer" | "developer-tools" | "release" => Self::Developer,
            "about" => Self::About,
            "theme" => Self::Theme,
            _ => Self::Server,
        }
    }

    pub(super) fn slug(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::Agents => "agents",
            Self::Server => "server",
            Self::Devices => "devices",
            Self::Storage => "storage",
            Self::Encryption => "encryption",
            Self::Recovery => "recovery",
            Self::Mimi => "mimi",
            Self::Notifications => "notifications",
            Self::Privacy => "privacy",
            Self::Contacts => "contacts",
            Self::InvitePolicy => "invite-policy",
            Self::Consent => "consent",
            Self::Blocklist => "blocklist",
            Self::Capabilities => "capabilities",
            Self::Theme => "theme",
            Self::Audit => "audit",
            Self::Developer => "developer",
            Self::About => "about",
        }
    }

    /// i18n key for the section label. Render sites resolve it through
    /// [`crate::i18n::tr`]; terminology was humanised here (Capabilities →
    /// App authorizations, Blocked actors → Block list, Consent → Invites &
    /// consent, Diagnostics → Release status).
    pub(super) fn label_key(self) -> &'static str {
        match self {
            Self::Account => "settings.section.account",
            Self::Agents => "settings.section.agents",
            Self::Server => "settings.section.server",
            Self::Devices => "settings.section.devices",
            Self::Storage => "settings.section.storage",
            Self::Encryption => "settings.section.encryption",
            Self::Recovery => "settings.section.recovery",
            Self::Mimi => "settings.section.mimi",
            Self::Notifications => "settings.section.notifications",
            Self::Privacy => "settings.section.privacy",
            Self::Contacts => "settings.section.contacts",
            Self::InvitePolicy => "settings.section.invite_policy",
            Self::Consent => "settings.section.consent",
            Self::Blocklist => "settings.section.blocklist",
            Self::Capabilities => "settings.section.capabilities",
            Self::Theme => "settings.section.theme",
            Self::Audit | Self::Developer => "settings.section.developer",
            Self::About => "settings.section.about",
        }
    }

    /// Resolve the section label in the active locale.
    pub(super) fn label(self) -> String {
        crate::i18n::tr(self.label_key())
    }

    /// Public control labels in this section, never account values or secrets.
    pub(super) fn search_label_keys(self) -> &'static [&'static str] {
        match self {
            Self::Account => &[
                "settings.profile.display_name",
                "settings.profile.biography",
                "settings.account.handles",
            ],
            Self::Devices => &[
                "settings.devices.title",
                "settings.devices.accept_title",
                "settings.devices.accept_code_title",
            ],
            Self::Recovery => &["recovery.recovery_key_section"],
            Self::Encryption => &["settings.mls_recovery.title", "settings.key_backup.title"],
            Self::Notifications => &[
                "settings.notifications.sound_on",
                "settings.notifications.dnd",
                "settings.notifications.kind_mention",
                "settings.notifications.kind_reaction",
                "settings.notifications.kind_message",
            ],
            Self::Privacy => &[
                "settings.privacy.presence_visibility",
                "settings.privacy.status_title",
                "settings.read_receipts.send_default",
                "settings.read_receipts.display_default",
            ],
            Self::Theme => &[
                "settings.language.title",
                "settings.theme.light",
                "settings.theme.night",
                "settings.theme.system",
            ],
            Self::About => &[
                "settings.section.server",
                #[cfg(all(feature = "desktop", not(target_arch = "wasm32")))]
                "settings.update.title",
                "settings.about.client_version",
                "settings.about.spec_version",
                "settings.about.release_date",
                "settings.about.build",
            ],
            Self::Developer => &[
                "settings.session_diagnostics.title",
                "settings.proof_mode.label",
                "settings.signer.label",
                "diagnostics.filter.audit",
                "diagnostics.filter.attention",
            ],
            Self::Storage => &[
                "settings.storage.quota_title",
                "settings.storage.clear_realm",
                "settings.storage_risks.title",
            ],
            _ => &[],
        }
    }

    pub(super) fn route(self) -> Route {
        match self {
            Self::Devices => Route::SettingsDevices,
            Self::Recovery => Route::SettingsRecovery,
            Self::Audit => Route::Audit,
            Self::Developer => Route::Developer,
            _ => Route::SettingsSection {
                section: self.slug().to_owned(),
                filter: String::new(),
            },
        }
    }
}

// Read-only server information lives under About. Its existing URL remains valid.
pub(super) const SETTINGS_NAV_GROUPS: &[(&str, &[SettingsSection])] = &[
    (
        "settings.group.preferences",
        &[
            SettingsSection::Account,
            SettingsSection::Theme,
            SettingsSection::Notifications,
        ],
    ),
    (
        "settings.group.privacy",
        &[
            SettingsSection::Privacy,
            SettingsSection::Contacts,
            SettingsSection::Blocklist,
            SettingsSection::InvitePolicy,
            SettingsSection::Consent,
        ],
    ),
    (
        "settings.group.security",
        &[
            SettingsSection::Devices,
            SettingsSection::Recovery,
            SettingsSection::Encryption,
            SettingsSection::Capabilities,
        ],
    ),
    (
        "settings.group.advanced",
        &[
            SettingsSection::Storage,
            SettingsSection::Developer,
            SettingsSection::About,
        ],
    ),
];
