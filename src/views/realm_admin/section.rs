use crate::routes::Route;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RealmAdminSection {
    Overview,
    Profile,
    Boards,
    Chats,
    Access,
    Security,
    Federation,
    Moderation,
    Repair,
}

impl RealmAdminSection {
    pub(crate) fn from_slug(slug: Option<&str>) -> Self {
        match slug.unwrap_or_default() {
            "chats" => Self::Chats,
            "boards" => Self::Boards,
            "profile" => Self::Profile,
            "access" => Self::Access,
            "security" => Self::Security,
            "federation" => Self::Federation,
            "moderation" => Self::Moderation,
            "repair" => Self::Repair,
            _ => Self::Overview,
        }
    }

    pub(crate) fn slug(self) -> Option<&'static str> {
        match self {
            Self::Overview => None,
            Self::Boards => Some("boards"),
            Self::Chats => Some("chats"),
            Self::Profile => Some("profile"),
            Self::Access => Some("access"),
            Self::Security => Some("security"),
            Self::Federation => Some("federation"),
            Self::Moderation => Some("moderation"),
            Self::Repair => Some("repair"),
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Boards => "Boards",
            Self::Chats => "Chats",
            Self::Profile => "Profile",
            Self::Access => "Access",
            Self::Security => "Security & MLS",
            Self::Federation => "Federation",
            Self::Moderation => "Moderation",
            Self::Repair => "Repair & Danger",
        }
    }

    pub(crate) fn route(self, realm_id: String) -> Route {
        match self.slug() {
            Some(slug) => Route::RealmAdminSection {
                realm_id,
                section: slug.to_owned(),
            },
            None => Route::RealmAdmin { realm_id },
        }
    }
}

pub(super) const REALM_ADMIN_NAV_GROUPS: &[&[RealmAdminSection]] = &[
    &[
        RealmAdminSection::Overview,
        RealmAdminSection::Profile,
        RealmAdminSection::Boards,
        RealmAdminSection::Chats,
    ],
    &[
        RealmAdminSection::Access,
        RealmAdminSection::Security,
        RealmAdminSection::Federation,
        RealmAdminSection::Moderation,
    ],
    &[RealmAdminSection::Repair],
];
