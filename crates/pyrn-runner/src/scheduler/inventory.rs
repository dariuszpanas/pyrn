//! Dynamic execution after pytest has seen the full selection on each worker.
use super::{
    DiscoveredFile, ResourceLane, WorkerGroups, django_db_order_tier, file_has_ordinary_django_db,
    fixture_affinity_groups, needs_fixture_affinity,
};
use std::collections::{HashMap, VecDeque};

/// A file index (the root of an affinity group) and a shard within that file.
pub(crate) type Job = (usize, usize);

#[derive(Debug)]
pub(crate) struct Inventory {
    pub(super) roots: Vec<usize>,
    pub(super) splits: Vec<usize>,
    costs: Vec<f64>,
    transactional: Vec<bool>,
    ordinary: Vec<bool>,
    replicas: usize,
    started: usize,
    ready: Option<Ready>,
}

#[derive(Debug)]
struct Ready {
    digest: String,
    groups: Vec<usize>,
    counts: Vec<usize>,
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
        let mut ordinary = vec![false; paths.len()];
        for f in files {
            let i = indices[&f.rel_path];
            let pinned =
                needs_fixture_affinity(f, groups) || f.lane == ResourceLane::SerialExternal;
            (costs[i], splits[i]) = estimate(f, pinned);
            transactional[i] = f.has_transactional_django_db;
            ordinary[i] = file_has_ordinary_django_db(f);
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
            ordinary,
            splits,
            replicas: workers.min(capacity),
            started: 0,
            ready: None,
        }
    }

    pub(super) fn replicas(&self) -> usize {
        self.replicas
    }

    /// Refuse inconsistent group membership before that peer executes anything.
    /// No worker ranks or hash iteration order enter the queue.
    fn accept(&mut self, digest: String, groups: Vec<usize>, counts: Vec<usize>) -> bool {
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
            let mut group_ordinary = vec![false; groups.len()];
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
                group_ordinary[group] |= self.ordinary[i];
            }
            let mut jobs = Vec::new();
            for (root, count) in counts.iter().copied().enumerate() {
                let tier = django_db_order_tier(group_transactional[root], group_ordinary[root]);
                for shard in 0..count {
                    jobs.push((tier, costs[root] / count as f64, (root, shard)));
                }
            }
            jobs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.total_cmp(&a.1)));
            self.ready = Some(Ready {
                digest,
                groups,
                counts,
                pending: jobs.into_iter().map(|(_, _, job)| job).collect(),
            });
        }
        self.started += 1;
        true
    }

    /// Reserve a first job for each peer still collecting. Beyond that, jobs
    /// belong to the next available worker, never a predetermined bucket.
    fn pull(&mut self) -> (Vec<Job>, bool) {
        let ready = self.ready.as_mut().expect("worker announced collection");
        // The queue is sorted by descending cost. Giving even the first
        // two jobs to one worker can serialize most of a skewed suite.
        let jobs = ready.pending.pop_front().into_iter().collect();
        (jobs, ready.pending.len() <= self.replicas - self.started)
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
                ..
            } if unit_id == expected_id && self.digest.is_none() => {
                if !plan.accept(inventory_digest.clone(), file_groups, file_counts) {
                    return None;
                }
                self.digest = Some(inventory_digest);
            }
            WorkerEvent::InventoryNext { unit_id }
                if unit_id == expected_id && self.digest.is_some() => {}
            _ => return None,
        }
        let (jobs, last) = plan.pull();
        self.awaiting_ack = true;
        self.finished = last;
        Some((jobs, last))
    }

    pub(crate) fn reject(&mut self) -> (Vec<Job>, bool) {
        self.digest = None;
        self.awaiting_ack = true;
        self.finished = true;
        (Vec::new(), true)
    }

    pub(crate) fn acknowledge(&mut self, digest: Option<String>) -> bool {
        if !self.awaiting_ack || (self.digest.is_some() && self.digest != digest) {
            return false;
        }
        self.awaiting_ack = false;
        true
    }

    /// A replacement repeats collection and checks the same digest, but
    /// can only claim pending jobs. Already assigned items recover by ID.
    pub(crate) fn replace_crashed(&self, plan: &mut Inventory) -> bool {
        if self.digest.is_none()
            || self.awaiting_ack
            || self.finished
            || plan.unclaimed() <= plan.replicas - plan.started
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
            ordinary: vec![false; 5],
            replicas: 2,
            started: 0,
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
        };
        let next = || WorkerEvent::InventoryNext {
            unit_id: "a".into(),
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
            assert!(!plan.accept("a".into(), owners, jobs));
        }
        assert!(plan.accept("a".into(), groups.clone(), counts.clone()));
        assert!(!plan.accept("b".into(), groups.clone(), counts.clone()));
        assert!(!plan.accept("a".into(), groups, vec![1, 0, 1, 1, 1]));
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
            ordinary: vec![false; groups.len()],
            replicas: 12,
            started: 0,
            ready: None,
        };
        plan.costs[..4].copy_from_slice(&[31_000., 17_000., 17_000., 12_000.]);
        for i in 0..4 {
            assert!(plan.accept("a".into(), groups.clone(), vec![1; groups.len()]));
            assert_eq!(plan.pull(), (vec![(i, 0)], false));
        }
        assert_eq!(plan.unclaimed(), groups.len() - 4);
    }

    #[test]
    fn one_runtime_group_runs_on_the_first_ready_worker() {
        let mut plan = example();
        for expected in [vec![(0, 0)], vec![]] {
            assert!(plan.accept("a".into(), vec![0; 5], vec![1, 0, 0, 0, 0]));
            assert_eq!(plan.pull(), (expected, true));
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
            has_ordinary_django_db: false,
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
        assert!(!plan.accept("d".into(), vec![0, 1, 2, 3], vec![2, 1, 2, 1]));
        // Keeping SerialExternal files together in root 1 is accepted.
        assert!(plan.accept("d".into(), vec![0, 1, 2, 1], vec![2, 1, 2, 0]));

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
    fn inventory_orders_ordinary_then_mixed_then_heavy_transactional_files() {
        let make = |name: &str, tx: bool, ord: bool| DiscoveredFile {
            rel_path: name.to_owned(),
            abs_path: std::path::PathBuf::from(name),
            lane: ResourceLane::SqliteDjango,
            estimated_tests: 10,
            line_count: 50,
            has_module_fixture: false,
            has_transactional_django_db: tx,
            has_ordinary_django_db: ord,
            package_fixture_roots: Vec::new(),
            speculative_custom_file: false,
        };
        let files = vec![
            make("tests/test_tx_heavy.py", true, false),
            make("tests/test_ord_light.py", false, true),
            make("tests/test_ord_medium.py", false, true),
            make("tests/test_tx_light.py", true, false),
            make("tests/test_mixed_medium.py", true, true),
        ];
        let paths: Vec<String> = files.iter().map(|f| f.rel_path.clone()).collect();
        let groups = WorkerGroups::new();
        let mut plan = Inventory::plan(&files, &groups, &paths, 2, |f, _| {
            let cost = match f.rel_path.as_str() {
                "tests/test_tx_heavy.py" => 20_000.0,
                "tests/test_mixed_medium.py" => 10_000.0,
                "tests/test_ord_light.py" => 10.0,
                "tests/test_ord_medium.py" => 200.0,
                _ => 50.0,
            };
            (cost, 1)
        });
        assert!(plan.accept("d".into(), vec![0, 1, 2, 3, 4], vec![1, 1, 1, 1, 1]));
        let mut pulled = Vec::new();
        while plan.unclaimed() > 0 {
            let (jobs, _) = plan.pull();
            pulled.extend(jobs.into_iter().map(|(root, _)| root));
        }
        // Pure ordinary LPT (2, 1) -> mixed (4) -> pure transactional LPT (0, 3).
        assert_eq!(pulled, vec![2, 1, 4, 0, 3]);
    }
}
