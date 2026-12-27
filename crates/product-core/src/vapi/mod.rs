//! Native operations on a serialized session. No session pointer escapes Core.
mod sni;

use crate::{ErrorCode, ProductCore};
pub(crate) use sakamoto_product_native_sys::*;
use std::sync::atomic::{AtomicU64, Ordering};

static SUBJECT_MAP_REVISION_SEQ: AtomicU64 = AtomicU64::new(1);

impl ProductCore {
    pub fn publish_network(&mut self, snapshot: &ProductNetworkSnapshot) -> u32 {
        let Some(session) = self.session else {
            return ErrorCode::StaleHandle.raw();
        };
        unsafe {
            sakamoto_product_session_publish_network(session.as_ptr(), self.generation, snapshot)
        }
    }

    pub fn stop_root(&mut self, stopped: &mut u32) -> u32 {
        let Some(session) = self.session else {
            return ErrorCode::StaleHandle.raw();
        };
        unsafe { sakamoto_product_session_stop_root(session.as_ptr(), self.generation, stopped) }
    }

    pub fn ct_fastpath_config(
        &mut self,
        enable: bool,
        flush_slot_mask: u32,
    ) -> Result<(bool, u32), ErrorCode> {
        let Some(session) = self.session else {
            return Err(ErrorCode::StaleHandle);
        };
        let mut active_enabled: u8 = 0;
        let mut flushed_entries: u32 = 0;
        let code = unsafe {
            sakamoto_product_session_ct_fastpath_config(
                session.as_ptr(),
                self.generation,
                u8::from(enable),
                flush_slot_mask,
                &mut active_enabled,
                &mut flushed_entries,
            )
        };
        let err = ErrorCode::from_raw(code);
        if err == ErrorCode::Ok {
            Ok((active_enabled != 0, flushed_entries))
        } else {
            Err(err)
        }
    }

    pub fn fail_closed_config(&mut self, enable: bool) -> Result<bool, ErrorCode> {
        let Some(session) = self.session else {
            return Err(ErrorCode::StaleHandle);
        };
        let mut active_enabled: u8 = 0;
        let code = unsafe {
            sakamoto_product_session_fail_closed_config(
                session.as_ptr(),
                self.generation,
                u8::from(enable),
                &mut active_enabled,
            )
        };
        let err = ErrorCode::from_raw(code);
        if err == ErrorCode::Ok {
            Ok(active_enabled != 0)
        } else {
            Err(err)
        }
    }

    /// Atomically publish a `uid -> subject_id[1..=6]` table snapshot to VPP
    /// over `sakamoto_product_session_publish_subject_map` (which chunks by 64
    /// with `BEGIN`..`COMMIT`).
    pub fn publish_subject_map(&mut self, entries: &[SubjectMapEntry]) -> Result<u64, ErrorCode> {
        let Some(session) = self.session else {
            return Err(ErrorCode::StaleHandle);
        };
        let revision = SUBJECT_MAP_REVISION_SEQ.fetch_add(1, Ordering::Relaxed);
        let platform = match sakamoto_control_ipc::TargetPlatform::current() {
            sakamoto_control_ipc::TargetPlatform::Android => SUBJECT_PLATFORM_ANDROID,
            sakamoto_control_ipc::TargetPlatform::Linux => SUBJECT_PLATFORM_LINUX,
        };
        let mut active_revision = 0u64;
        let mut active_count = 0u32;
        let ptr = if entries.is_empty() {
            std::ptr::null()
        } else {
            entries.as_ptr()
        };
        let code = unsafe {
            sakamoto_product_session_publish_subject_map(
                session.as_ptr(),
                self.generation,
                revision,
                platform,
                ptr,
                entries.len() as u32,
                &mut active_revision,
                &mut active_count,
            )
        };
        let err = ErrorCode::from_raw(code);
        if err == ErrorCode::Ok {
            Ok(active_revision)
        } else {
            Err(err)
        }
    }
}

pub const SUBJECT_MAP_MAX_ENTRIES: usize = 4096;

/// Deterministically build the bounded VPP `uid -> subject_id[1..=6]` table from
/// an application catalog snapshot, prioritizing subjects explicitly referenced
/// by active policy rules / network gates when either per-UID aliases exceed
/// [`SUBJECT_MAP_MAX_IDS_PER_UID`] (6) or total UIDs exceed
/// [`SUBJECT_MAP_MAX_ENTRIES`] (4096).
///
/// Returns `(entries, observation_subjects, observation_uid_subjects, digest)`.
pub fn build_subject_map_entries(
    items: &[sakamoto_control_ipc::AppCatalogItem],
    prioritized_subject_ids: &std::collections::HashSet<u64>,
) -> (Vec<SubjectMapEntry>, Vec<(u64, String)>, Vec<(u32, String)>, u64) {
    use std::collections::BTreeMap;
    let mut by_uid: BTreeMap<u32, Vec<(bool, String, u64)>> = BTreeMap::new();
    let mut subjects = Vec::with_capacity(items.len());
    let mut uid_subjects = Vec::with_capacity(items.len());
    for item in items {
        if item.subject.is_empty() {
            continue;
        }
        let sid = if item.subject_id != 0 {
            item.subject_id
        } else {
            sakamoto_control_ipc::subject_id(&item.subject)
        };
        if sid == 0 {
            continue;
        }
        subjects.push((sid, item.subject.clone()));
        if item.uid != u32::MAX {
            let list = by_uid.entry(item.uid).or_default();
            let prio = prioritized_subject_ids.contains(&sid);
            if !list.iter().any(|(_, _, existing_sid)| *existing_sid == sid) {
                list.push((prio, item.subject.clone(), sid));
            }
        }
    }

    let mut ranked_uids: Vec<(bool, u32, SubjectMapEntry)> = Vec::with_capacity(by_uid.len());
    for (uid, mut aliases) in by_uid {
        aliases.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });
        if let Some((_, primary_subject, _)) = aliases.first() {
            uid_subjects.push((uid, primary_subject.clone()));
        }
        let any_prio = aliases.iter().any(|(p, _, _)| *p);
        if aliases.len() > SUBJECT_MAP_MAX_IDS_PER_UID {
            eprintln!(
                "subject_map: UID {uid} has {} sharedUserId aliases (max {}); retaining top {} (policy-referenced first)",
                aliases.len(),
                SUBJECT_MAP_MAX_IDS_PER_UID,
                SUBJECT_MAP_MAX_IDS_PER_UID
            );
            aliases.truncate(SUBJECT_MAP_MAX_IDS_PER_UID);
        }
        let mut fixed = [0u64; SUBJECT_MAP_MAX_IDS_PER_UID];
        for (dst, (_, _, sid)) in fixed.iter_mut().zip(aliases.iter()) {
            *dst = *sid;
        }
        ranked_uids.push((
            any_prio,
            uid,
            SubjectMapEntry {
                uid,
                subject_count: aliases.len() as u8,
                reserved: [0u8; 3],
                subject_ids: fixed,
            },
        ));
    }

    if ranked_uids.len() > SUBJECT_MAP_MAX_ENTRIES {
        eprintln!(
            "subject_map: catalog contains {} distinct UIDs (max {}); retaining top {} (policy-referenced UIDs first)",
            ranked_uids.len(),
            SUBJECT_MAP_MAX_ENTRIES,
            SUBJECT_MAP_MAX_ENTRIES
        );
        ranked_uids.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        ranked_uids.truncate(SUBJECT_MAP_MAX_ENTRIES);
        ranked_uids.sort_by_key(|(_, uid, _)| *uid);
    }

    let entries: Vec<SubjectMapEntry> = ranked_uids.into_iter().map(|(_, _, e)| e).collect();
    let digest = subject_map_entries_digest(&entries);
    (entries, subjects, uid_subjects, digest)
}

fn subject_map_entries_digest(entries: &[SubjectMapEntry]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x100000001b3);
        }
    };
    mix(&(entries.len() as u64).to_le_bytes());
    for e in entries {
        mix(&e.uid.to_le_bytes());
        mix(&[e.subject_count]);
        for &sid in &e.subject_ids[..usize::from(e.subject_count).min(SUBJECT_MAP_MAX_IDS_PER_UID)] {
            mix(&sid.to_le_bytes());
        }
    }
    hash
}

impl ProductCore {
    pub fn subject_map_digest_changed(&self, digest: u64) -> bool {
        self.last_subject_map_digest != Some(digest)
    }

    /// Publish pre-built `SubjectMapEntry` slice and record its digest on success.
    pub fn publish_subject_map_entries(
        &mut self,
        entries: &[SubjectMapEntry],
        digest: u64,
    ) -> Result<u64, ErrorCode> {
        let rev = self.publish_subject_map(entries)?;
        self.last_subject_map_digest = Some(digest);
        Ok(rev)
    }

    /// Build and publish the VPP `uid -> subject_id[]` map (supporting Android
    /// `sharedUserId` multiple packages per UID) with policy-referenced priority,
    /// and register the reverse `subject_id -> subject` directory in the live
    /// observation store.
    pub fn publish_subject_map_from_catalog_with_priority(
        &mut self,
        items: &[sakamoto_control_ipc::AppCatalogItem],
        prioritized_subject_ids: &std::collections::HashSet<u64>,
    ) -> Result<u64, ErrorCode> {
        let (entries, subjects, uid_subjects, digest) =
            build_subject_map_entries(items, prioritized_subject_ids);
        self.register_observation_subjects(subjects, uid_subjects);
        self.publish_subject_map_entries(&entries, digest)
    }

    /// Build and publish the VPP `uid -> subject_id[]` map (supporting Android
    /// `sharedUserId` multiple packages per UID) and also register the reverse
    /// `subject_id -> subject` directory in the live observation store.
    pub fn publish_subject_map_from_catalog(
        &mut self,
        items: &[sakamoto_control_ipc::AppCatalogItem],
    ) -> Result<u64, ErrorCode> {
        let empty = std::collections::HashSet::new();
        self.publish_subject_map_from_catalog_with_priority(items, &empty)
    }
}
