//! Which items of a catalog a profile runs: the transform programs of a
//! `kind='transform'` profile, the experts of a `kind='expert'` one. An item is
//! made in its catalog and belongs to no profile; a profile says "on" or "off" of
//! it, one row each, and [`profile_switches`] settles what runs. A new kind of
//! profile that picks among named things is a [`Catalog`], never a second set of
//! these functions.
//!
//! A row holds what an administrator said, never a computed difference from the
//! Default: a Layered profile that says "on" keeps the item when the Default stops
//! running it.
//!
//! INVARIANT: no row says an item is on once that item is deleted. Every writer of
//! a row, and the delete of an item, takes [`lock_profiles`] first.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use streamscope_core::config::profile_switches::{self, Switches};
use streamscope_core::ids::ProfileId;
use utoipa::ToSchema;
use uuid::Uuid;

use super::profiles::{DefaultChange, FromTo};
use super::{ApiError, ApiErrorCode};
use crate::db::tenant::{Scoped, TenantId};

/// A catalog whose items the profiles of one kind switch on and off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Catalog {
    Programs,
    Experts,
}

/// The statements of one catalog. Every one binds the tenant as `$1`.
struct Sql {
    lock: &'static str,
    profiles: &'static str,
    switches: &'static str,
    items: &'static str,
    recent: &'static str,
    clear: &'static str,
    insert: &'static str,
    release: &'static str,
}

macro_rules! catalog_sql {
    (kind: $kind:literal, items: $items:literal, name: $name:literal, switches: $switches:literal, item: $item:literal) => {
        Sql {
            // `NO KEY` leaves a workspace's assignment (a foreign-key check) free to go on.
            lock: concat!("SELECT id FROM profiles WHERE tenant_id = $1 AND kind = '", $kind, "' ORDER BY id FOR NO KEY UPDATE"),
            profiles: concat!("SELECT id, name, is_default, standalone FROM profiles WHERE tenant_id = $1 AND kind = '", $kind, "'"),
            switches: concat!("SELECT profile_id, ", $item, ", enabled FROM ", $switches, " WHERE tenant_id = $1"),
            items: concat!("SELECT id, ", $name, " FROM ", $items, " WHERE tenant_id = $1 AND NOT suppressed ORDER BY ", $name),
            // Newer than the tenant's first profile: what came with the tenant is not new.
            recent: concat!(
                "SELECT i.id FROM ", $items, " i WHERE i.tenant_id = $1 AND i.seeded AND NOT i.suppressed \
                   AND i.created_at > now() - interval '30 days' \
                   AND i.created_at > (SELECT min(p.created_at) + interval '1 hour' FROM profiles p WHERE p.tenant_id = $1) \
                   AND NOT EXISTS (SELECT 1 FROM ", $switches, " s WHERE s.tenant_id = $1 AND s.", $item, " = i.id)"
            ),
            clear: concat!("DELETE FROM ", $switches, " WHERE tenant_id = $1 AND profile_id = $2"),
            insert: concat!(
                "INSERT INTO ", $switches, " (tenant_id, profile_id, ", $item, ", enabled) \
                 SELECT $1, $2, s.id, s.enabled FROM unnest($3::uuid[], $4::boolean[]) AS s(id, enabled)"
            ),
            release: concat!("DELETE FROM ", $switches, " WHERE tenant_id = $1 AND ", $item, " = $2"),
        }
    };
}

const PROGRAMS: Sql =
    catalog_sql!(kind: "transform", items: "transform_programs", name: "name", switches: "transform_profile_programs", item: "program_id");
const EXPERTS: Sql =
    catalog_sql!(kind: "expert", items: "agent_experts", name: "axis", switches: "expert_profile_members", item: "expert_id");

impl Catalog {
    fn sql(self) -> &'static Sql {
        match self {
            Self::Programs => &PROGRAMS,
            Self::Experts => &EXPERTS,
        }
    }

    fn item(self) -> &'static str {
        match self {
            Self::Programs => "program",
            Self::Experts => "expert",
        }
    }

    fn in_use(self) -> ApiErrorCode {
        match self {
            Self::Programs => ApiErrorCode::TransformInUse,
            Self::Experts => ApiErrorCode::ExpertInUse,
        }
    }
}

/// One item of the catalog in a profile.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ProfileSwitch {
    pub id: Uuid,
    pub name: String,
    /// What the profile says itself; `null` where it says nothing: a Layered
    /// profile then follows the Default, any other does not run it.
    pub own: Option<bool>,
    /// Whether the Default runs it, for a Layered profile; `null` for any other,
    /// which follows no profile.
    pub inherited: Option<bool>,
    /// Whether it runs for this profile.
    pub runs: bool,
}

/// A switch to change. An item that is not named keeps its own.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SwitchChange {
    pub id: Uuid,
    /// On or off; `null` follows the Default again, on a Layered profile only.
    /// Always stated: a change that leaves it out is refused.
    #[serde(deserialize_with = "Option::deserialize")]
    #[schema(required = true)]
    pub enabled: Option<bool>,
}

/// A profile that runs an item.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ProfileUse {
    pub id: Uuid,
    pub name: String,
}

fn failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("profile switches ({what}): {e}");
        ApiError::internal("failed to read or change what the profile runs")
    }
}

/// Take the lock under which the switches and the items they name change together:
/// all the tenant's profiles of the kind, in id order, before any item's row.
pub(crate) async fn lock_profiles(conn: &mut Scoped, tenant_id: TenantId, catalog: Catalog) -> Result<(), ApiError> {
    sqlx::query(catalog.sql().lock).bind(tenant_id.as_uuid()).execute(&mut *conn).await.map_err(failed("lock"))?;
    Ok(())
}

struct CatalogProfile {
    name: String,
    layered: bool,
    is_default: bool,
    own: Switches,
}

/// Every profile of a catalog's kind with what it says.
pub(crate) struct CatalogProfiles(BTreeMap<ProfileId, CatalogProfile>);

impl CatalogProfiles {
    pub(crate) async fn load(conn: &mut Scoped, tenant_id: TenantId, catalog: Catalog) -> Result<Self, sqlx::Error> {
        let mut profiles: BTreeMap<ProfileId, CatalogProfile> =
            sqlx::query_as::<_, (Uuid, String, bool, bool)>(catalog.sql().profiles)
                .bind(tenant_id.as_uuid())
                .fetch_all(&mut *conn)
                .await?
                .into_iter()
                .map(|(id, name, is_default, standalone)| {
                    (ProfileId::new(id), CatalogProfile { name, is_default, layered: !is_default && !standalone, own: Switches::new() })
                })
                .collect();
        let switches: Vec<(Uuid, Uuid, bool)> =
            sqlx::query_as(catalog.sql().switches).bind(tenant_id.as_uuid()).fetch_all(&mut *conn).await?;
        for (profile, item, enabled) in switches {
            // A profile committed between the two reads is in the next one: its own
            // insert is a change of the configuration.
            if let Some(profile) = profiles.get_mut(&ProfileId::new(profile)) {
                profile.own.insert(item, enabled);
            }
        }
        Ok(Self(profiles))
    }

    fn base(&self) -> Option<&Switches> {
        self.0.values().find(|p| p.is_default).map(|p| &p.own)
    }

    /// The items a profile runs; none for an unknown one.
    pub(crate) fn running(&self, profile: ProfileId) -> BTreeSet<Uuid> {
        self.0
            .get(&profile)
            .map(|p| profile_switches::running(&p.own, self.base().filter(|_| p.layered)))
            .unwrap_or_default()
    }

    /// Each profile with the items it runs.
    pub(crate) fn all_running(&self) -> impl Iterator<Item = (ProfileId, BTreeSet<Uuid>)> {
        self.0.keys().map(|id| (*id, self.running(*id)))
    }

    /// Whether a profile runs the item, whichever workspaces it applies to.
    pub(crate) fn runs_somewhere(&self) -> BTreeSet<Uuid> {
        self.all_running().flat_map(|(_, items)| items).collect()
    }

    /// The profiles that run each item: the Default first, then by name.
    pub(crate) fn used_by(&self) -> HashMap<Uuid, Vec<ProfileUse>> {
        let mut by_item: HashMap<Uuid, Vec<ProfileUse>> = HashMap::new();
        for (id, items) in self.all_running() {
            for item in items {
                by_item.entry(item).or_default().push(ProfileUse { id: id.uuid(), name: self.0[&id].name.clone() });
            }
        }
        for uses in by_item.values_mut() {
            let not_default = |of: &ProfileUse| !self.0[&ProfileId::new(of.id)].is_default;
            uses.sort_by(|a, b| (not_default(a), &a.name).cmp(&(not_default(b), &b.name)));
        }
        by_item
    }

    /// The names of the profiles that say an item is on. What runs anywhere starts
    /// with one of them.
    fn switched_on_in(&self, item: Uuid) -> Vec<&str> {
        let mut names: Vec<&str> =
            self.0.values().filter(|p| p.own.get(&item) == Some(&true)).map(|p| p.name.as_str()).collect();
        names.sort_unstable();
        names
    }

    /// The switches a new profile starts with to run what `source` runs. A copy of
    /// the Default built on the Default says nothing itself; a Layered copy of a
    /// Layered profile says the same; a profile built on nothing states what runs.
    fn copied(&self, source: ProfileId, layered: bool) -> Switches {
        let Some(from) = self.0.get(&source) else { return Switches::new() };
        let runs = self.running(source);
        let on = runs.iter().map(|id| (*id, true));
        if !layered {
            return on.collect();
        }
        if from.is_default {
            return Switches::new();
        }
        if from.layered {
            return from.own.clone();
        }
        let left_out =
            self.base().into_iter().flatten().filter(|(id, on)| **on && !runs.contains(*id)).map(|(id, _)| (*id, false));
        on.chain(left_out).collect()
    }
}

/// How many items each profile runs.
pub(crate) async fn running_counts(conn: &mut Scoped, tenant_id: TenantId, catalog: Catalog) -> Result<HashMap<Uuid, i64>, ApiError> {
    let profiles = CatalogProfiles::load(conn, tenant_id, catalog).await.map_err(failed("count"))?;
    Ok(profiles.all_running().map(|(id, items)| (id.uuid(), count(items.len()))).collect())
}

fn count(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// The profiles that run each item, and the items a release brought that no
/// profile says anything of yet: they run nowhere, and nobody has decided it.
pub(crate) struct CatalogUses {
    used_by: HashMap<Uuid, Vec<ProfileUse>>,
    new: HashSet<Uuid>,
}

impl CatalogUses {
    pub(crate) async fn load(conn: &mut Scoped, tenant_id: TenantId, catalog: Catalog) -> Result<Self, ApiError> {
        let used_by = CatalogProfiles::load(conn, tenant_id, catalog).await.map_err(failed("used by"))?.used_by();
        let new: Vec<Uuid> =
            sqlx::query_scalar(catalog.sql().recent).bind(tenant_id.as_uuid()).fetch_all(&mut *conn).await.map_err(failed("new"))?;
        Ok(Self { used_by, new: new.into_iter().collect() })
    }

    /// Where `item` runs, and whether it is new.
    pub(crate) fn take(&mut self, item: Uuid) -> (Vec<ProfileUse>, bool) {
        (self.used_by.remove(&item).unwrap_or_default(), self.new.contains(&item))
    }
}

/// Refuse to do `what` to an item while a profile switches it on. The caller holds
/// [`lock_profiles`].
pub(crate) async fn refuse_in_use(
    conn: &mut Scoped,
    tenant_id: TenantId,
    catalog: Catalog,
    item: Uuid,
    what: &'static str,
) -> Result<(), ApiError> {
    let profiles = CatalogProfiles::load(conn, tenant_id, catalog).await.map_err(failed("in use"))?;
    let names = profiles.switched_on_in(item);
    if names.is_empty() {
        return Ok(());
    }
    Err(ApiError::conflict(
        format!("The {} cannot {what}: it is switched on in these profiles: {}. Switch it off there first", catalog.item(), names.join(", ")),
        catalog.in_use(),
    ))
}

/// Refuse to delete an item a profile switches on, and remove what the others say
/// of it. The caller holds [`lock_profiles`] and deletes the item next.
pub(crate) async fn release(conn: &mut Scoped, tenant_id: TenantId, catalog: Catalog, item: Uuid) -> Result<(), ApiError> {
    refuse_in_use(conn, tenant_id, catalog, item, "be deleted").await?;
    sqlx::query(catalog.sql().release).bind(tenant_id.as_uuid()).bind(item).execute(&mut *conn).await.map_err(failed("release"))?;
    Ok(())
}

/// Replace all that a profile says. The caller holds [`lock_profiles`].
pub(crate) async fn store_all(
    conn: &mut Scoped,
    tenant_id: TenantId,
    catalog: Catalog,
    profile: ProfileId,
    switches: &Switches,
) -> Result<(), ApiError> {
    sqlx::query(catalog.sql().clear).bind(tenant_id.as_uuid()).bind(profile.uuid()).execute(&mut *conn).await.map_err(failed("clear"))?;
    let (ids, on): (Vec<Uuid>, Vec<bool>) = switches.iter().map(|(id, on)| (*id, *on)).unzip();
    sqlx::query(catalog.sql().insert)
        .bind(tenant_id.as_uuid())
        .bind(profile.uuid())
        .bind(&ids)
        .bind(&on)
        .execute(&mut *conn)
        .await
        .map_err(|e| {
            // The profile was deleted meanwhile.
            if super::is_foreign_key_violation(&e) {
                return ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound);
            }
            failed("store")(e)
        })?;
    Ok(())
}

/// Make a new profile run what the one it copies runs. Returns how many items that is.
pub(crate) async fn copy_switches(
    conn: &mut Scoped,
    tenant_id: TenantId,
    catalog: Catalog,
    copy: FromTo,
) -> Result<i64, ApiError> {
    lock_profiles(conn, tenant_id, catalog).await?;
    let profiles = CatalogProfiles::load(conn, tenant_id, catalog).await.map_err(failed("copy"))?;
    let layered = profiles.0.get(&copy.to).is_some_and(|p| p.layered);
    store_all(conn, tenant_id, catalog, copy.to, &profiles.copied(copy.from, layered)).await?;
    Ok(count(profiles.running(copy.from).len()))
}

/// What a promotion changes for the workspaces that follow the Default, by name.
pub(crate) struct Promotion {
    pub started: Vec<String>,
    pub stopped: Vec<String>,
}

/// Write out what the new Default runs, before it stops being built on the Default. The
/// caller holds [`lock_profiles`]. The outgoing Default keeps all it says.
pub(crate) async fn promote(
    conn: &mut Scoped,
    tenant_id: TenantId,
    catalog: Catalog,
    change: DefaultChange,
) -> Result<Promotion, ApiError> {
    let profiles = CatalogProfiles::load(conn, tenant_id, catalog).await.map_err(failed("promote"))?;
    let (before, after) = (profiles.running(change.old), profiles.running(change.new));
    store_all(conn, tenant_id, catalog, change.new, &after.iter().map(|id| (*id, true)).collect()).await?;
    let names = items(conn, tenant_id, catalog).await?;
    let named = |ids: BTreeSet<Uuid>| names.iter().filter(|(id, _)| ids.contains(id)).map(|(_, name)| name.clone()).collect();
    Ok(Promotion { started: named(&after - &before), stopped: named(&before - &after) })
}

/// The items of the catalog, by name.
async fn items(conn: &mut Scoped, tenant_id: TenantId, catalog: Catalog) -> Result<Vec<(Uuid, String)>, ApiError> {
    sqlx::query_as(catalog.sql().items).bind(tenant_id.as_uuid()).fetch_all(&mut *conn).await.map_err(failed("catalog"))
}

/// Every item of the catalog as `profile` has it, by name; 404 when it is no
/// profile of the kind.
pub(crate) async fn switches_of(
    conn: &mut Scoped,
    tenant_id: TenantId,
    catalog: Catalog,
    profile: ProfileId,
) -> Result<Vec<ProfileSwitch>, ApiError> {
    let items = items(conn, tenant_id, catalog).await?;
    let profiles = CatalogProfiles::load(conn, tenant_id, catalog).await.map_err(failed("read"))?;
    let profile = profiles
        .0
        .get(&profile)
        .ok_or_else(|| ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound))?;
    let base = profiles.base().filter(|_| profile.layered);
    Ok(items
        .into_iter()
        .map(|(id, name)| {
            let own = profile.own.get(&id).copied();
            let inherited = base.map(|b| profile_switches::runs(b.get(&id).copied(), None));
            ProfileSwitch { id, name, own, inherited, runs: profile_switches::runs(own, inherited) }
        })
        .collect())
}

/// Store the switches of `changes`, all of them or none, on a profile that stands
/// at `before`. The caller holds [`lock_profiles`].
pub(crate) async fn change(
    conn: &mut Scoped,
    tenant_id: TenantId,
    catalog: Catalog,
    profile: ProfileId,
    before: &[ProfileSwitch],
    changes: &[SwitchChange],
) -> Result<(), ApiError> {
    let settled = settled(before, changes).map_err(|why| ApiError::bad_request(why).code(ApiErrorCode::ValidationFailed))?;
    if settled.is_empty() {
        return Ok(());
    }
    let mut own: Switches = before.iter().filter_map(|s| Some((s.id, s.own?))).collect();
    for (id, enabled) in settled {
        match enabled {
            Some(on) => own.insert(id, on),
            None => own.remove(&id),
        };
    }
    store_all(conn, tenant_id, catalog, profile, &own).await
}

fn settled(before: &[ProfileSwitch], changes: &[SwitchChange]) -> Result<BTreeMap<Uuid, Option<bool>>, &'static str> {
    let mut settled = BTreeMap::new();
    for change in changes {
        let Some(item) = before.iter().find(|s| s.id == change.id) else {
            return Err("one or more ids are not in the catalog");
        };
        if change.enabled.is_none() && item.inherited.is_none() {
            return Err("only a Layered profile follows the Default: say on or off");
        }
        if settled.insert(change.id, change.enabled).is_some() {
            return Err("an id is named twice");
        }
    }
    Ok(settled)
}

/// What a profile says, as an audit row shows it: by name, without what it says
/// nothing of.
pub(crate) fn audited(switches: &[ProfileSwitch]) -> BTreeMap<&str, bool> {
    switches.iter().filter_map(|s| Some((s.name.as_str(), s.own?))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT: ProfileId = ProfileId::new(Uuid::from_u128(100));
    const LAYERED: ProfileId = ProfileId::new(Uuid::from_u128(101));
    const STANDALONE: ProfileId = ProfileId::new(Uuid::from_u128(102));
    const NEW: ProfileId = ProfileId::new(Uuid::from_u128(103));

    fn program(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    /// The Default runs 1 and 2; the Layered profile leaves 2 out and adds 3; the
    /// Standalone one runs 2 and 4.
    fn profiles() -> CatalogProfiles {
        let one = |name: &str, is_default, layered, own: &[(u128, bool)]| CatalogProfile {
            name: name.to_string(),
            is_default,
            layered,
            own: own.iter().map(|(n, on)| (program(*n), *on)).collect(),
        };
        CatalogProfiles(BTreeMap::from([
            (DEFAULT, one("Default", true, false, &[(1, true), (2, true), (3, false)])),
            (LAYERED, one("Layered", false, true, &[(2, false), (3, true)])),
            (STANDALONE, one("Standalone", false, false, &[(2, true), (4, true)])),
        ]))
    }

    fn ids(list: &[u128]) -> BTreeSet<Uuid> {
        list.iter().map(|n| program(*n)).collect()
    }

    #[test]
    fn each_profile_runs_what_its_mode_says() {
        let p = profiles();
        assert_eq!(p.running(DEFAULT), ids(&[1, 2]));
        assert_eq!(p.running(LAYERED), ids(&[1, 3]));
        assert_eq!(p.running(STANDALONE), ids(&[2, 4]));
        assert!(p.running(NEW).is_empty());
    }

    #[test]
    fn a_copy_runs_what_its_source_runs_whatever_the_two_modes() {
        for source in [DEFAULT, LAYERED, STANDALONE] {
            for layered in [false, true] {
                let mut p = profiles();
                let own = p.copied(source, layered);
                p.0.insert(NEW, CatalogProfile { name: "New".into(), is_default: false, layered, own });
                assert_eq!(p.running(NEW), p.running(source), "from {source}, layered {layered}");
            }
        }
    }

    #[test]
    fn a_layered_copy_of_the_default_goes_on_following_it() {
        assert!(profiles().copied(DEFAULT, true).is_empty());
        // The positive control: a copy built on nothing states what it runs.
        assert_eq!(profiles().copied(DEFAULT, false).len(), 2);
    }

    #[test]
    fn a_program_is_used_where_it_runs_and_held_where_it_is_on() {
        let p = profiles();
        let used: Vec<String> = p.used_by().remove(&program(1)).unwrap().into_iter().map(|u| u.name).collect();
        assert_eq!(used, ["Default", "Layered"]);
        assert_eq!(p.switched_on_in(program(1)), ["Default"]);
        assert_eq!(p.switched_on_in(program(3)), ["Layered"]);
        assert!(p.switched_on_in(program(9)).is_empty());
        assert!(!p.used_by().contains_key(&program(9)));
    }

    #[test]
    fn a_change_states_what_it_wants() {
        let read = |v: serde_json::Value| serde_json::from_value::<SwitchChange>(v);
        let id = program(1);
        assert_eq!(read(serde_json::json!({ "id": id, "enabled": null })).unwrap().enabled, None);
        assert_eq!(read(serde_json::json!({ "id": id, "enabled": false })).unwrap().enabled, Some(false));
        assert!(read(serde_json::json!({ "id": id })).is_err());
    }

    #[test]
    fn a_change_is_of_a_known_item_once_and_follows_only_where_there_is_a_default() {
        let item = |n: u128, inherited| ProfileSwitch { id: program(n), name: n.to_string(), own: None, inherited, runs: false };
        let change = |n: u128, enabled| SwitchChange { id: program(n), enabled };
        let layered = [item(1, Some(true)), item(2, Some(false))];
        let standalone = [item(1, None)];
        assert_eq!(settled(&layered, &[change(1, None), change(2, Some(true))]).unwrap().len(), 2);
        assert!(settled(&layered, &[]).unwrap().is_empty());
        assert!(settled(&layered, &[change(3, Some(true))]).is_err());
        assert!(settled(&layered, &[change(1, Some(true)), change(1, Some(false))]).is_err());
        assert!(settled(&standalone, &[change(1, None)]).is_err());
        assert!(settled(&standalone, &[change(1, Some(false))]).is_ok());
    }
}
