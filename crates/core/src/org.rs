//! Organisations, their members and invites.
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::{repo::RepoResult, user::Email};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Owner,
    Member,
}

impl Role {
    /// The stored and wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Member => "member",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "owner" => Some(Self::Owner),
            "member" => Some(Self::Member),
            _ => None,
        }
    }
}

/// `Debug` leaves out the wrapped DEK, so key material cannot reach a log line.
#[derive(Clone, PartialEq)]
pub struct Organisation {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub timezone: String,
    pub kek_version: Option<i32>,
    pub wrapped_dek: Option<Vec<u8>>,
    pub created_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for Organisation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Organisation")
            .field("id", &self.id)
            .field("slug", &self.slug)
            .field("name", &self.name)
            .field("timezone", &self.timezone)
            .field("kek_version", &self.kek_version)
            .field("created_at", &self.created_at)
            .field("deleted_at", &self.deleted_at)
            .finish_non_exhaustive()
    }
}

/// `id` is chosen by the caller: the DEK is wrapped bound to it before the row exists.
#[derive(Debug, Clone)]
pub struct NewOrganisation {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub timezone: String,
    pub kek_version: i32,
    pub wrapped_dek: Vec<u8>,
    pub signup_source: Option<SignupSource>,
}

/// Where a sign-up came from. Plain strings, each clamped to `SignupSource::MAX` chars.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SignupSource {
    pub utm_source: Option<String>,
    pub utm_medium: Option<String>,
    pub utm_campaign: Option<String>,
    pub referrer: Option<String>,
    pub landing_path: Option<String>,
}

impl SignupSource {
    pub const MAX: usize = 200;

    /// Every value stripped of control characters (NUL breaks jsonb), cut to `MAX` chars; empty is `None`.
    #[must_use]
    pub fn clamped(self) -> Self {
        let cut = |v: Option<String>| {
            v.map(|s| {
                s.chars()
                    .filter(|c| !c.is_control())
                    .take(Self::MAX)
                    .collect::<String>()
            })
            .filter(|s| !s.is_empty())
        };
        Self {
            utm_source: cut(self.utm_source),
            utm_medium: cut(self.utm_medium),
            utm_campaign: cut(self.utm_campaign),
            referrer: cut(self.referrer),
            landing_path: cut(self.landing_path),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct OrganisationPatch {
    pub name: Option<String>,
    pub timezone: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Member {
    pub id: Uuid,
    pub organisation_id: Uuid,
    pub user_id: Uuid,
    pub email: Email,
    pub name: Option<String>,
    pub role: Role,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Invite {
    pub id: Uuid,
    pub organisation_id: Uuid,
    pub email: Email,
    pub role: Role,
    pub expires_at: DateTime<Utc>,
    pub accepted_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[async_trait]
pub trait OrganisationsRepo: Send + Sync {
    /// `Conflict("slug")` when the slug is taken; does not abort an enclosing transaction.
    async fn insert(&self, new: NewOrganisation) -> RepoResult<Organisation>;
    async fn get(&self, organisation_id: Uuid) -> RepoResult<Option<Organisation>>;
    /// Holds the organisation row until the transaction ends (serialises owner changes). A
    /// no-op outside a transaction; `MemStore` ignores it, so race tests run on Pg only.
    async fn lock(&self, organisation_id: Uuid) -> RepoResult<()>;
    /// The live organisation `slug` and `user_id`'s membership of it.
    async fn membership(
        &self,
        slug: &str,
        user_id: Uuid,
    ) -> RepoResult<Option<(Organisation, Member)>>;
    /// The live organisation `slug`, for staff routes outside an organisation scope.
    async fn by_slug(&self, slug: &str) -> RepoResult<Option<Organisation>>;
    /// Live organisations `user_id` belongs to, with the role held.
    async fn list_for_user(&self, user_id: Uuid) -> RepoResult<Vec<(Organisation, Role)>>;
    async fn update(
        &self,
        organisation_id: Uuid,
        patch: OrganisationPatch,
    ) -> RepoResult<Organisation>;
    async fn soft_delete(&self, organisation_id: Uuid, at: DateTime<Utc>) -> RepoResult<()>;
    /// True for a soft-deleted or missing organisation.
    async fn is_deleted(&self, organisation_id: Uuid) -> RepoResult<bool>;
    async fn add_member(
        &self,
        organisation_id: Uuid,
        user_id: Uuid,
        role: Role,
    ) -> RepoResult<Member>;
    async fn members(&self, organisation_id: Uuid) -> RepoResult<Vec<Member>>;
    /// Removes the member and cancels the user's pending invites to the organisation; false
    /// when `member_id` is not a member of `organisation_id`.
    async fn remove_member(&self, organisation_id: Uuid, member_id: Uuid) -> RepoResult<bool>;
    /// Changes the role of a member of `organisation_id`; `None` when it is not one.
    async fn set_member_role(
        &self,
        organisation_id: Uuid,
        member_id: Uuid,
        role: Role,
    ) -> RepoResult<Option<Member>>;
    async fn owner_count(&self, organisation_id: Uuid) -> RepoResult<u64>;
    async fn insert_invite(
        &self,
        organisation_id: Uuid,
        email: &Email,
        role: Role,
        token_hash: &str,
        expires_at: DateTime<Utc>,
    ) -> RepoResult<Invite>;
    /// Pending invites to the organisation not expired at `now`.
    async fn pending_invites(&self, organisation_id: Uuid, now: DateTime<Utc>) -> RepoResult<u64>;
    /// Pending, unexpired invites to the organisation, newest first.
    async fn list_invites(
        &self,
        organisation_id: Uuid,
        now: DateTime<Utc>,
    ) -> RepoResult<Vec<Invite>>;
    /// Marks a pending invite revoked (an accepted or expired one is left alone); false when
    /// `invite_id` is not an invite of `organisation_id`.
    async fn revoke_invite(&self, organisation_id: Uuid, invite_id: Uuid) -> RepoResult<bool>;
    /// Marks a pending, unexpired invite accepted, once.
    async fn take_invite(&self, token_hash: &str, now: DateTime<Utc>)
        -> RepoResult<Option<Invite>>;
}

/// The web app's address of an organisation's in-app pages: `{web_base_url}/o/{slug}`. Slugs
/// are `[a-z0-9-]`, so they need no escaping.
pub fn org_web_base(web_base_url: &str, slug: &str) -> String {
    format!("{}/o/{slug}", web_base_url.trim_end_matches('/'))
}

/// URL slug from an org name: lowercase ASCII alphanumerics and single dashes, at most 48.
pub fn slugify(name: &str) -> String {
    let mut s = String::new();
    for c in name.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            s.push(c);
        } else if !s.ends_with('-') {
            s.push('-');
        }
    }
    let s = s.trim_matches('-');
    if s.is_empty() {
        "org".into()
    } else {
        s.chars().take(48).collect()
    }
}

/// A text-direction override or isolate (spoofs how mail text reads).
pub fn is_bidi(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// The trimmed name, or why it is not acceptable.
pub fn valid_name(raw: &str) -> Result<String, &'static str> {
    let n = raw.trim();
    if n.is_empty() || n.chars().count() > 100 {
        return Err("name must be 1 to 100 characters");
    }
    // Names reach mail subjects and bodies: no line breaks or text-direction overrides.
    if n.chars().any(|c| c.is_ascii_control() || is_bidi(c)) {
        return Err("name must not contain control characters");
    }
    Ok(n.into())
}

#[cfg(test)]
mod tests {
    use super::{org_web_base, slugify, valid_name, Role, SignupSource};

    #[test]
    fn clamped_drops_control_chars_and_empties() {
        let s = SignupSource {
            utm_source: Some("a\u{0}b\n".into()),
            utm_medium: Some("\u{0}".into()),
            ..Default::default()
        }
        .clamped();
        assert_eq!(s.utm_source.as_deref(), Some("ab"));
        assert_eq!(s.utm_medium, None);
    }

    #[test]
    fn org_web_base_prefixes_the_slug_and_drops_a_trailing_slash() {
        assert_eq!(
            org_web_base("https://x.test/", "acme"),
            "https://x.test/o/acme"
        );
        assert_eq!(
            org_web_base("https://x.test", "acme"),
            "https://x.test/o/acme"
        );
    }

    #[test]
    fn names_reject_control_and_bidi_characters() {
        for bad in [
            "A\nB",
            "A\rB",
            "A\u{7}B",
            "A\u{202E}B",
            "A\u{2066}B",
            "A\tB",
        ] {
            assert!(valid_name(bad).is_err(), "{bad:?}");
        }
        assert_eq!(valid_name("  Acme Ltd – Ops ").unwrap(), "Acme Ltd – Ops");
    }

    #[test]
    fn slugs_are_dashed_ascii() {
        assert_eq!(slugify("  Acme Ltd – Ops "), "acme-ltd-ops");
        assert_eq!(slugify("–"), "org");
    }

    #[test]
    fn roles_round_trip_stored_names() {
        for r in [Role::Owner, Role::Member] {
            assert_eq!(Role::parse(r.as_str()), Some(r));
        }
        assert_eq!(Role::parse("admin"), None);
    }
}
