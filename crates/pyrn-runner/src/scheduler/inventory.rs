//! Dynamic execution after pytest has seen the full selection on each worker.
use super::{
    DiscoveredFile, ResourceLane, WorkerGroups, fixture_affinity_groups, needs_fixture_affinity,
};
use std::collections::{HashMap, HashSet, VecDeque};

/// A file index (the root of an affinity group) and a shard within that file.
pub(crate) type Job = (usize, usize);

#[derive(Debug)]
pub(crate) struct Inventory {
    pub(super) roots: Vec<usize>,
    pub(super) splits: Vec<usize>,
    costs: Vec<f64>,
    transactional: Vec<bool>,
    django_db: Vec<bool>,
    capacity: usize,
    replicas: usize,
    started: usize,
    active_clean_sessions: usize,
    ready: Option<Ready>,
}

#[derive(Debug)]
struct Ready {
    digest: String,
    groups: Vec<usize>,
    counts: Vec<usize>,
    group_transactional: Vec<bool>,
    job_needs_clean_django: HashSet<Job>,
    pending: VecDeque<Job>,
}

impl Inventory {
    pub(super) fn plan(
        files: &[DiscoveredFile],
        groups: &WorkerGroups,
        paths: &[String],
        workers: usize,
        estimate: impl Fn(&DiscoveredFile, bool) -> (f64, usize),
    ) -> Self {
        let indices: HashMap<_, _> = paths.iter().enumerate().map(|(i, p)| (p, i)).collect();
        let mut roots: Vec<_> = (0..paths.len()).collect();
        fn find(roots: &mut [usize], mut i: usize) -> usize {
            while roots[i] != i {
                roots[i] = roots[roots[i]];
                i = roots[i];
            }
            i
        }
        let union = |roots: &mut [usize], a: usize, b: usize| {
            let ra = find(roots, a);
            let rb = find(roots, b);
            if ra != rb {
                roots[ra.max(rb)] = ra.min(rb);
            }
        };
        for group in fixture_affinity_groups(files, groups) {
            if let Some((first, rest)) = group.split_first() {
                let first_idx = indices[&first.rel_path];
                for file in rest {
                    union(&mut roots, first_idx, indices[&file.rel_path]);
                }
            }
        }
        // Pin all SerialExternal files into a single unsharded component so
        // exclusive external resources never run concurrently across replicas
        // while independent files still execute in parallel.
        let mut serial_leader = None;
        for f in files {
            if f.lane == ResourceLane::SerialExternal {
                let i = indices[&f.rel_path];
                if let Some(leader) = serial_leader {
                    union(&mut roots, leader, i);
                } else {
                    serial_leader = Some(i);
                }
            }
        }
        for i in 0..roots.len() {
            roots[i] = find(&mut roots, i);
        }
        let mut costs = vec![0.; paths.len()];
        let mut splits = vec![1; paths.len()];
        let mut transactional = vec![false; paths.len()];
        let mut django_db = vec![false; paths.len()];
        for f in files {
            let i = indices[&f.rel_path];
            let pinned =
                needs_fixture_affinity(f, groups) || f.lane == ResourceLane::SerialExternal;
            (costs[i], splits[i]) = estimate(f, pinned);
            transactional[i] = f.has_transactional_django_db;
            django_db[i] = f.lane == ResourceLane::SqliteDjango || f.has_transactional_django_db;
        }
        for (i, &root) in roots.iter().enumerate() {
            if i != root {
                splits[root] = 1;
                splits[i] = 1;
            }
        }
        let capacity: usize = roots
            .iter()
            .enumerate()
            .filter(|&(i, root)| *root == i)
            .map(|(i, _)| splits[i])
            .sum();
        Self {
            roots,
            costs,
            transactional,
            django_db,
            splits,
            capacity,
            replicas: workers.min(capacity),
            started: 0,
            active_clean_sessions: 0,
            ready: None,
        }
    }

    pub(super) fn capacity(&self) -> usize {
        self.capacity
    }

    pub(super) fn replicas(&self) -> usize {
        self.replicas
    }

    /// Refuse inconsistent group membership before that peer executes anything.
    /// No worker ranks or hash iteration order enter the queue.
    fn accept(
        &mut self,
        digest: String,
        groups: Vec<usize>,
        counts: Vec<usize>,
        clean_django_jobs: Option<Vec<Job>>,
        flushed_django_db: bool,
    ) -> bool {
        if self.started >= self.replicas || digest.is_empty() {
            return false;
        }
        if let Some(ref ready) = self.ready {
            if ready.digest != digest || ready.groups != groups || ready.counts != counts {
                return false;
            }
        } else {
            if groups.len() != self.roots.len() || counts.len() != groups.len() {
                return false;
            }
            let mut costs = vec![0.; groups.len()];
            let mut group_transactional = vec![false; groups.len()];
            let mut group_django_db = vec![false; groups.len()];
            for (i, &group) in groups.iter().enumerate() {
                if groups.get(group) != Some(&group)
                    || groups[self.roots[i]] != group
                    || counts[i] > self.splits[i]
                    || (i != group && (counts[i] != 0 || counts[group] > 1))
                {
                    return false;
                }
                costs[group] += self.costs[i];
                group_transactional[group] |= self.transactional[i];
                group_django_db[group] |= self.django_db[i];
            }
            let mut job_needs_clean_django = HashSet::new();
            if let Some(clean_jobs) = clean_django_jobs {
                for &(root, shard) in &clean_jobs {
                    if counts.get(root).is_none_or(|&count| shard >= count) {
                        return false;
                    }
                    job_needs_clean_django.insert((root, shard));
                }
            } else {
                for (root, count) in counts.iter().copied().enumerate() {
                    if group_django_db[root] {
                        for shard in 0..count {
                            job_needs_clean_django.insert((root, shard));
                        }
                    }
                }
            }
            let mut jobs = Vec::new();
            for (root, count) in counts.iter().copied().enumerate() {
                for shard in 0..count {
                    let job = (root, shard);
                    // Tier 0: ordinary (non-transactional) jobs so clean workers finish ordinary
                    //         Django DB work first.
                    // Tier 1: mixed Django jobs (transactional + needs unflushed DB) so clean
                    //         workers consume them before pure-transactional jobs flush the DB.
                    // Tier 2: pure-transactional Django jobs — reuse flushed workers with 0 recycles.
                    let tier: u8 = if !group_transactional[root] {
                        0
                    } else if job_needs_clean_django.contains(&job) {
                        1
                    } else {
                        2
                    };
                    jobs.push((tier, costs[root] / count as f64, job));
                }
            }
            jobs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.total_cmp(&a.1)));
            self.ready = Some(Ready {
                digest,
                groups,
                counts,
                group_transactional,
                job_needs_clean_django,
                pending: jobs.into_iter().map(|(_, _, job)| job).collect(),
            });
        }
        self.started += 1;
        if !flushed_django_db {
            self.active_clean_sessions += 1;
        }
        true
    }

    /// Reserve a first job for each peer still collecting. Beyond that, jobs
    /// belong to the next available worker, never a predetermined bucket.
    /// Once a session has flushed Django DB state, it skips only jobs that need
    /// an unflushed Django DB (ordinary/mixed), continuing to drain pure-transactional
    /// and non-Django jobs in the same worker with zero recycles.
    fn pull(&mut self, session_flushed: bool) -> (Vec<Job>, bool, bool) {
        let ready = self.ready.as_mut().expect("worker announced collection");
        let remaining_peers = self.replicas - self.started;
        // The queue is sorted by tier then descending cost. Giving even the first
        // two jobs to one worker can serialize most of a skewed suite.
        let next_job = if session_flushed {
            if ready.pending.len() <= remaining_peers {
                None
            } else {
                ready
                    .pending
                    .iter()
                    .position(|job| !ready.job_needs_clean_django.contains(job))
                    .and_then(|pos| ready.pending.remove(pos))
            }
        } else {
            ready.pending.pop_front()
        };
        let became_transactional = next_job
            .as_ref()
            .is_some_and(|&(root, _)| ready.group_transactional[root]);
        let now_flushed = session_flushed || became_transactional;
        let has_more_for_session = ready.pending.len() > remaining_peers
            && (!now_flushed
                || ready
                    .pending
                    .iter()
                    .any(|job| !ready.job_needs_clean_django.contains(job)));
        let jobs = next_job.into_iter().collect();
        (jobs, !has_more_for_session, became_transactional)
    }

    /// Return `true` when pending ordinary/mixed Django DB jobs still need more
    /// clean (non-flushed) sessions than are currently active or reserved to start.
    fn needs_clean_replacement(&self) -> bool {
        let Some(ref ready) = self.ready else {
            return false;
        };
        let mut unclaimed_mixed_django = 0usize;
        let mut unclaimed_ord_django = 0usize;
        for &job in &ready.pending {
            if ready.job_needs_clean_django.contains(&job) {
                if ready.group_transactional[job.0] {
                    unclaimed_mixed_django += 1;
                } else {
                    unclaimed_ord_django += 1;
                }
            }
        }
        let needed_clean = unclaimed_mixed_django.max(usize::from(unclaimed_ord_django > 0));
        let clean_capacity = self.active_clean_sessions + (self.replicas - self.started);
        needed_clean > clean_capacity && self.started > 0
    }

    pub(crate) fn unclaimed(&self) -> usize {
        self.ready.as_ref().map_or(0, |r| r.pending.len())
    }
}

/// Protocol state belongs to a single pytest session, while the pending jobs
/// belong to the shared inventory. A reply is acknowledged by UnitCollected
/// before any item starts. This keeps interrupted transfers observable.
#[derive(Default)]
pub(crate) struct InventorySession {
    digest: Option<String>,
    awaiting_ack: bool,
    finished: bool,
    ran_transactional: bool,
    counted_clean: bool,
    last_assigned: Vec<Job>,
}

impl InventorySession {
    pub(crate) fn assign(
        &mut self,
        plan: &mut Inventory,
        expected_id: &str,
        request: crate::protocol::WorkerEvent,
    ) -> Option<(Vec<Job>, bool)> {
        use crate::protocol::WorkerEvent;
        if self.finished || self.awaiting_ack {
            return None;
        }
        match request {
            WorkerEvent::InventoryReady {
                unit_id,
                inventory_digest,
                file_groups,
                file_counts,
                clean_django_jobs,
                flushed_django_db,
                ..
            } if unit_id == expected_id && self.digest.is_none() => {
                if !plan.accept(
                    inventory_digest.clone(),
                    file_groups,
                    file_counts,
                    clean_django_jobs,
                    flushed_django_db,
                ) {
                    return None;
                }
                self.digest = Some(inventory_digest);
                self.ran_transactional = flushed_django_db;
                self.counted_clean = !flushed_django_db;
            }
            WorkerEvent::InventoryNext {
                unit_id,
                flushed_django_db,
            } if unit_id == expected_id && self.digest.is_some() => {
                if flushed_django_db {
                    self.ran_transactional = true;
                    self.release_clean(plan);
                }
            }
            _ => return None,
        }
        let (jobs, last, became_transactional) = plan.pull(self.ran_transactional);
        if became_transactional {
            self.ran_transactional = true;
            self.release_clean(plan);
        }
        self.last_assigned.clone_from(&jobs);
        self.awaiting_ack = true;
        self.finished = last;
        Some((jobs, last))
    }

    pub(crate) fn reject(&mut self, plan: Option<&mut Inventory>) -> (Vec<Job>, bool) {
        if let Some(plan) = plan {
            self.release_clean(plan);
        }
        self.digest = None;
        self.last_assigned.clear();
        self.awaiting_ack = true;
        self.finished = true;
        (Vec::new(), true)
    }

    /// Return jobs rejected by a flushed worker before item 0 back to `plan.pending`
    /// and mark them as requiring a clean (unflushed) Django worker.
    pub(crate) fn reject_for_clean_worker(
        &mut self,
        plan: &mut Inventory,
        rejected_jobs: &[Job],
    ) -> bool {
        if !self.awaiting_ack
            || self.digest.is_none()
            || rejected_jobs.is_empty()
            || rejected_jobs != self.last_assigned.as_slice()
        {
            return false;
        }
        let Some(ref mut ready) = plan.ready else {
            return false;
        };
        for &(root, shard) in rejected_jobs {
            if ready.counts.get(root).is_none_or(|&count| shard >= count) {
                return false;
            }
        }
        for &job in rejected_jobs.iter().rev() {
            ready.job_needs_clean_django.insert(job);
            if !ready.pending.contains(&job) {
                ready.pending.push_front(job);
            }
        }
        self.ran_transactional = true;
        self.release_clean(plan);
        self.last_assigned.clear();
        self.awaiting_ack = false;
        self.finished = true;
        true
    }

    pub(crate) fn acknowledge(&mut self, digest: Option<String>) -> bool {
        if !self.awaiting_ack || (self.digest.is_some() && self.digest != digest) {
            return false;
        }
        self.last_assigned.clear();
        self.awaiting_ack = false;
        true
    }

    pub(crate) fn release_clean(&mut self, plan: &mut Inventory) {
        if self.counted_clean {
            self.counted_clean = false;
            plan.active_clean_sessions = plan.active_clean_sessions.saturating_sub(1);
        }
    }

    /// Complete a healthy inventory session and return `true` if the worker
    /// should recycle into a fresh session to drain remaining ordinary/mixed
    /// jobs that could not run on a flushed worker.
    pub(crate) fn finish(&mut self, plan: &mut Inventory) -> bool {
        self.release_clean(plan);
        if self.digest.is_none() || self.awaiting_ack || !plan.needs_clean_replacement() {
            return false;
        }
        plan.started -= 1;
        true
    }

    /// A replacement repeats collection and checks the same digest, but
    /// can only claim pending jobs. Already assigned items recover by ID.
    pub(crate) fn replace_crashed(&mut self, plan: &mut Inventory) -> bool {
        self.release_clean(plan);
        let need_clean = plan.needs_clean_replacement();
        if self.digest.is_none()
            || self.awaiting_ack
            || (!need_clean && (self.finished || plan.unclaimed() <= plan.replicas - plan.started))
        {
            return false;
        }
        plan.started -= 1;
        true
    }

    pub(crate) fn awaiting_ack(&self) -> bool {
        self.awaiting_ack
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::WorkerEvent;

    fn example() -> Inventory {
        Inventory {
            roots: vec![0, 0, 2, 3, 4],
            splits: vec![1, 1, 1, 2, 1],
            costs: vec![1., 4., 4., 12., 1.],
            transactional: vec![false; 5],
            django_db: vec![false; 5],
            capacity: 5,
            replicas: 2,
            started: 0,
            active_clean_sessions: 0,
            ready: None,
        }
    }

    #[test]
    fn dynamic_edges_merge_only_the_connected_files_and_leave_shards_stealable() {
        let mut plan = example();
        let first = || WorkerEvent::InventoryReady {
            unit_id: "a".into(),
            inventory_digest: "agree".into(),
            item_count: 9,
            file_groups: vec![0, 0, 0, 3, 4],
            file_counts: vec![1, 0, 0, 2, 1],
            clean_django_jobs: Some(Vec::new()),
            flushed_django_db: false,
        };
        let next = || WorkerEvent::InventoryNext {
            unit_id: "a".into(),
            flushed_django_db: false,
        };
        let mut worker = InventorySession::default();
        assert_eq!(worker.assign(&mut plan, "a", next()), None);
        assert_eq!(
            worker.assign(&mut plan, "a", first()),
            Some((vec![(0, 0)], false))
        );
        assert_eq!(worker.assign(&mut plan, "a", next()), None);
        assert!(!worker.acknowledge(None));
        assert!(worker.acknowledge(Some("agree".into())));
        assert_eq!(
            worker.assign(&mut plan, "a", next()),
            Some((vec![(3, 0)], false))
        );
        let mut peer = InventorySession::default();
        assert_eq!(
            peer.assign(&mut plan, "a", first()),
            Some((vec![(3, 1)], false))
        );
        assert!(peer.acknowledge(Some("agree".into())));
        assert_eq!(
            peer.assign(&mut plan, "a", next()),
            Some((vec![(4, 0)], true))
        );
        assert!(peer.acknowledge(Some("agree".into())));
        assert_eq!(peer.assign(&mut plan, "a", next()), None);
        assert_eq!(plan.unclaimed(), 0);
    }

    #[test]
    fn invalid_membership_and_disagreement_never_claim_work() {
        let mut plan = example();
        let groups = vec![0, 0, 2, 3, 4];
        let counts = vec![1, 0, 1, 2, 1];
        for (owners, jobs) in [
            (vec![0, 1, 2, 3, 4], counts.clone()), // splits static group
            (vec![0, 0, 2, 5, 4], counts.clone()), // unknown root
            (groups.clone(), vec![1, 1, 1, 2, 1]), // non-root job
            (groups.clone(), vec![1, 0, 1, 3, 1]), // excessive splits
            (vec![0, 0, 2, 3, 3], vec![1, 0, 1, 2, 0]), // splits merged group
        ] {
            assert!(!plan.accept("a".into(), owners, jobs, None, false));
        }
        assert!(plan.accept("a".into(), groups.clone(), counts.clone(), None, false));
        assert!(!plan.accept("b".into(), groups.clone(), counts.clone(), None, false));
        assert!(!plan.accept("a".into(), groups, vec![1, 0, 1, 1, 1], None, false));
        assert_eq!(plan.unclaimed(), 5);
        assert_eq!(plan.started, 1);
    }

    #[test]
    fn a_long_tail_of_tiny_files_keeps_the_most_expensive_groups_separate() {
        let groups: Vec<_> = (0..550).collect();
        let mut plan = Inventory {
            roots: groups.clone(),
            splits: vec![1; groups.len()],
            costs: vec![1.; groups.len()],
            transactional: vec![false; groups.len()],
            django_db: vec![false; groups.len()],
            capacity: groups.len(),
            replicas: 12,
            started: 0,
            active_clean_sessions: 0,
            ready: None,
        };
        plan.costs[..4].copy_from_slice(&[31_000., 17_000., 17_000., 12_000.]);
        for i in 0..4 {
            assert!(plan.accept(
                "a".into(),
                groups.clone(),
                vec![1; groups.len()],
                None,
                false
            ));
            let (jobs, last, _) = plan.pull(false);
            assert_eq!((jobs, last), (vec![(i, 0)], false));
        }
        assert_eq!(plan.unclaimed(), groups.len() - 4);
    }

    #[test]
    fn one_runtime_group_runs_on_the_first_ready_worker() {
        let mut plan = example();
        for expected in [vec![(0, 0)], vec![]] {
            assert!(plan.accept("a".into(), vec![0; 5], vec![1, 0, 0, 0, 0], None, false));
            let (jobs, last, _) = plan.pull(false);
            assert_eq!((jobs, last), (expected, true));
        }
    }

    #[test]
    fn serial_external_files_pin_into_one_unsharded_component_while_others_stay_parallel() {
        let make = |name: &str, lane: ResourceLane| DiscoveredFile {
            rel_path: name.to_owned(),
            abs_path: std::path::PathBuf::from(name),
            lane,
            estimated_tests: 10,
            line_count: 50,
            has_module_fixture: false,
            has_transactional_django_db: false,
            likely_mixed_django_db: false,
            package_fixture_roots: Vec::new(),
            speculative_custom_file: false,
        };
        let files = vec![
            make("tests/test_a.py", ResourceLane::Hermetic),
            make("tests/test_pg_1.py", ResourceLane::SerialExternal),
            make("tests/test_b.py", ResourceLane::Hermetic),
            make("tests/test_pg_2.py", ResourceLane::SerialExternal),
        ];
        let paths: Vec<String> = files.iter().map(|f| f.rel_path.clone()).collect();
        let groups = WorkerGroups::new();
        let mut plan = Inventory::plan(&files, &groups, &paths, 4, |_, pinned| {
            (10.0, if pinned { 1 } else { 2 })
        });
        assert_eq!(plan.roots, vec![0, 1, 2, 1]);
        assert_eq!(plan.splits, vec![2, 1, 2, 1]);
        assert_eq!(plan.replicas(), 4);
        // Attempting to split the two SerialExternal files across groups must fail closed.
        assert!(!plan.accept("d".into(), vec![0, 1, 2, 3], vec![2, 1, 2, 1], None, false));
        // Keeping SerialExternal files together in root 1 is accepted.
        assert!(plan.accept("d".into(), vec![0, 1, 2, 1], vec![2, 1, 2, 0], None, false));

        // All-SerialExternal suites collapse to 1 replica so no extra workers are spawned.
        let serial_only = vec![
            make("tests/test_pg_1.py", ResourceLane::SerialExternal),
            make("tests/test_pg_2.py", ResourceLane::SerialExternal),
        ];
        let serial_paths: Vec<String> = serial_only.iter().map(|f| f.rel_path.clone()).collect();
        let serial_plan = Inventory::plan(&serial_only, &groups, &serial_paths, 4, |_, pinned| {
            (10.0, if pinned { 1 } else { 2 })
        });
        assert_eq!(serial_plan.roots, vec![0, 0]);
        assert_eq!(serial_plan.splits, vec![1, 1]);
        assert_eq!(serial_plan.replicas(), 1);
    }

    #[test]
    fn inventory_orders_ordinary_before_heavy_transactional_files() {
        let make = |name: &str, tx: bool| DiscoveredFile {
            rel_path: name.to_owned(),
            abs_path: std::path::PathBuf::from(name),
            lane: ResourceLane::SqliteDjango,
            estimated_tests: 10,
            line_count: 50,
            has_module_fixture: false,
            has_transactional_django_db: tx,
            likely_mixed_django_db: false,
            package_fixture_roots: Vec::new(),
            speculative_custom_file: false,
        };
        let files = vec![
            make("tests/test_tx_heavy.py", true),
            make("tests/test_ord_light.py", false),
            make("tests/test_ord_medium.py", false),
            make("tests/test_tx_light.py", true),
        ];
        let paths: Vec<String> = files.iter().map(|f| f.rel_path.clone()).collect();
        let groups = WorkerGroups::new();
        let mut plan = Inventory::plan(&files, &groups, &paths, 2, |f, _| {
            let cost = match f.rel_path.as_str() {
                "tests/test_tx_heavy.py" => 20_000.0,
                "tests/test_ord_light.py" => 10.0,
                "tests/test_ord_medium.py" => 200.0,
                _ => 50.0,
            };
            (cost, 1)
        });
        assert!(plan.accept("d".into(), vec![0, 1, 2, 3], vec![1, 1, 1, 1], None, false));
        let mut pulled = Vec::new();
        while plan.unclaimed() > 0 {
            let (jobs, _, _) = plan.pull(false);
            pulled.extend(jobs.into_iter().map(|(root, _)| root));
        }
        // Ordinary LPT (2, 1) -> transactional LPT (0, 3).
        assert_eq!(pulled, vec![2, 1, 0, 3]);
    }

    #[test]
    fn dirty_inventory_session_skips_django_jobs_drains_hermetic_and_requests_clean_replacement() {
        let make = |name: &str, lane: ResourceLane, tx: bool| DiscoveredFile {
            rel_path: name.to_owned(),
            abs_path: std::path::PathBuf::from(name),
            lane,
            estimated_tests: 5,
            line_count: 20,
            has_module_fixture: false,
            has_transactional_django_db: tx,
            likely_mixed_django_db: false,
            package_fixture_roots: Vec::new(),
            speculative_custom_file: false,
        };
        // 2 replicas, 3 transactional Django files (0, 1, 2) + 1 non-Django Hermetic file (3).
        let files = vec![
            make("tests/test_tx_0.py", ResourceLane::SqliteDjango, true),
            make("tests/test_tx_1.py", ResourceLane::SqliteDjango, true),
            make("tests/test_tx_2.py", ResourceLane::SqliteDjango, true),
            make("tests/test_hermetic.py", ResourceLane::Hermetic, false),
        ];
        let paths: Vec<String> = files.iter().map(|f| f.rel_path.clone()).collect();
        let groups = WorkerGroups::new();
        let mut plan = Inventory::plan(&files, &groups, &paths, 2, |f, _| {
            let cost = match f.rel_path.as_str() {
                "tests/test_tx_0.py" => 300.0,
                "tests/test_tx_1.py" => 200.0,
                "tests/test_tx_2.py" => 100.0,
                _ => 50.0,
            };
            (cost, 1)
        });
        let ready_ev = || WorkerEvent::InventoryReady {
            unit_id: "u".into(),
            inventory_digest: "d".into(),
            item_count: 8,
            file_groups: vec![0, 1, 2, 3],
            file_counts: vec![1, 1, 1, 1],
            clean_django_jobs: Some(vec![(0, 0), (1, 0), (2, 0)]),
            flushed_django_db: false,
        };
        let next_ev = || WorkerEvent::InventoryNext {
            unit_id: "u".into(),
            flushed_django_db: false,
        };

        let mut w0 = InventorySession::default();
        let mut w1 = InventorySession::default();
        // Clean w0 pulls Hermetic (tier 0) first, stays clean!
        assert_eq!(
            w0.assign(&mut plan, "u", ready_ev()),
            Some((vec![(3, 0)], false))
        );
        assert!(w0.acknowledge(Some("d".into())));
        // Clean w1 pulls tx_0 (tier 1), becomes dirty; no non-Django jobs left so final=true!
        assert_eq!(
            w1.assign(&mut plan, "u", ready_ev()),
            Some((vec![(0, 0)], true))
        );
        assert!(w1.acknowledge(Some("d".into())));
        // Clean w0 pulls tx_1 (tier 1), becomes dirty; only tx_2 remains so final=true!
        assert_eq!(
            w0.assign(&mut plan, "u", next_ev()),
            Some((vec![(1, 0)], true))
        );
        assert!(w0.acknowledge(Some("d".into())));
        assert_eq!(plan.unclaimed(), 1);

        // When dirty w1 finishes, tx_2 still needs 1 clean session (> 0 active clean) -> recycles!
        assert!(w1.finish(&mut plan));
        assert!(!w0.finish(&mut plan));

        // Recycled fresh session drains tx_2 cleanly.
        let mut w1_fresh = InventorySession::default();
        assert_eq!(
            w1_fresh.assign(&mut plan, "u", ready_ev()),
            Some((vec![(2, 0)], true))
        );
        assert!(w1_fresh.acknowledge(Some("d".into())));
        assert!(!w1_fresh.finish(&mut plan));
        assert_eq!(plan.unclaimed(), 0);
    }

    #[test]
    fn flushed_inventory_session_reuses_worker_for_pure_tx_and_recycles_only_for_mixed() {
        let make = |name: &str, lane: ResourceLane, tx: bool| DiscoveredFile {
            rel_path: name.to_owned(),
            abs_path: std::path::PathBuf::from(name),
            lane,
            estimated_tests: 5,
            line_count: 20,
            has_module_fixture: false,
            has_transactional_django_db: tx,
            likely_mixed_django_db: false,
            package_fixture_roots: Vec::new(),
            speculative_custom_file: false,
        };
        // 1 worker: 1 ordinary (0), 2 mixed (1, 2), 2 pure-tx (3, 4).
        let files = vec![
            make("tests/test_ord.py", ResourceLane::SqliteDjango, false),
            make("tests/test_mixed_0.py", ResourceLane::SqliteDjango, true),
            make("tests/test_mixed_1.py", ResourceLane::SqliteDjango, true),
            make("tests/test_pure_tx_0.py", ResourceLane::SqliteDjango, true),
            make("tests/test_pure_tx_1.py", ResourceLane::SqliteDjango, true),
        ];
        let paths: Vec<String> = files.iter().map(|f| f.rel_path.clone()).collect();
        let groups = WorkerGroups::new();
        let mut plan = Inventory::plan(&files, &groups, &paths, 1, |f, _| {
            let cost = match f.rel_path.as_str() {
                "tests/test_pure_tx_0.py" => 500.0,
                "tests/test_pure_tx_1.py" => 400.0,
                "tests/test_mixed_0.py" => 300.0,
                "tests/test_mixed_1.py" => 200.0,
                _ => 100.0,
            };
            (cost, 1)
        });
        let ready_ev = || WorkerEvent::InventoryReady {
            unit_id: "u".into(),
            inventory_digest: "d".into(),
            item_count: 7,
            file_groups: vec![0, 1, 2, 3, 4],
            file_counts: vec![1, 1, 1, 1, 1],
            // Only ord (0) and mixed (1, 2) need an unflushed Django DB; pure-tx (3, 4) do not!
            clean_django_jobs: Some(vec![(0, 0), (1, 0), (2, 0)]),
            flushed_django_db: false,
        };
        let next_ev = |flushed: bool| WorkerEvent::InventoryNext {
            unit_id: "u".into(),
            flushed_django_db: flushed,
        };

        let mut w0 = InventorySession::default();
        // Clean w0 pulls ord (0) -> mixed_0 (1, flushes) -> pure_tx_0 (3) -> pure_tx_1 (4) -> last=true!
        assert_eq!(
            w0.assign(&mut plan, "u", ready_ev()),
            Some((vec![(0, 0)], false))
        );
        assert!(w0.acknowledge(Some("d".into())));
        assert_eq!(
            w0.assign(&mut plan, "u", next_ev(false)),
            Some((vec![(1, 0)], false))
        );
        assert!(w0.acknowledge(Some("d".into())));
        assert_eq!(
            w0.assign(&mut plan, "u", next_ev(true)),
            Some((vec![(3, 0)], false))
        );
        assert!(w0.acknowledge(Some("d".into())));
        assert_eq!(
            w0.assign(&mut plan, "u", next_ev(true)),
            Some((vec![(4, 0)], true))
        );
        assert!(w0.acknowledge(Some("d".into())));
        // Only mixed_1 (2) remains -> needs exactly 1 clean replacement recycle!
        assert_eq!(plan.unclaimed(), 1);
        assert!(w0.finish(&mut plan));

        let mut w0_fresh = InventorySession::default();
        assert_eq!(
            w0_fresh.assign(&mut plan, "u", ready_ev()),
            Some((vec![(2, 0)], true))
        );
        assert!(w0_fresh.acknowledge(Some("d".into())));
        assert!(!w0_fresh.finish(&mut plan));
        assert_eq!(plan.unclaimed(), 0);
    }

    #[test]
    fn runtime_clean_django_rejection_requeues_job_for_clean_replacement() {
        let make = |name: &str, tx: bool| DiscoveredFile {
            rel_path: name.to_owned(),
            abs_path: std::path::PathBuf::from(name),
            lane: ResourceLane::SqliteDjango,
            estimated_tests: 5,
            line_count: 20,
            has_module_fixture: false,
            has_transactional_django_db: tx,
            likely_mixed_django_db: false,
            package_fixture_roots: Vec::new(),
            speculative_custom_file: false,
        };
        let files = vec![
            make("tests/test_tx_0.py", true),
            make("tests/test_mixed_late.py", true),
        ];
        let paths: Vec<String> = files.iter().map(|f| f.rel_path.clone()).collect();
        let groups = WorkerGroups::new();
        let mut plan = Inventory::plan(&files, &groups, &paths, 1, |_, _| (100.0, 1));
        let ready_ev = || WorkerEvent::InventoryReady {
            unit_id: "u".into(),
            inventory_digest: "d".into(),
            item_count: 3,
            file_groups: vec![0, 1],
            file_counts: vec![1, 1],
            clean_django_jobs: Some(Vec::new()),
            flushed_django_db: false,
        };
        let mut w0 = InventorySession::default();
        assert_eq!(
            w0.assign(&mut plan, "u", ready_ev()),
            Some((vec![(0, 0)], false))
        );
        assert!(w0.acknowledge(Some("d".into())));
        assert_eq!(
            w0.assign(
                &mut plan,
                "u",
                WorkerEvent::InventoryNext {
                    unit_id: "u".into(),
                    flushed_django_db: true,
                }
            ),
            Some((vec![(1, 0)], true))
        );
        // Simulate runtime rejection before item 0.
        assert!(w0.reject_for_clean_worker(&mut plan, &[(1, 0)]));
        assert_eq!(plan.unclaimed(), 1);
        assert!(w0.finish(&mut plan));

        let mut w0_fresh = InventorySession::default();
        assert_eq!(
            w0_fresh.assign(&mut plan, "u", ready_ev()),
            Some((vec![(1, 0)], true))
        );
        assert!(w0_fresh.acknowledge(Some("d".into())));
        assert!(!w0_fresh.finish(&mut plan));
        assert_eq!(plan.unclaimed(), 0);
    }
}
