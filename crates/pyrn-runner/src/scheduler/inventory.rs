//! Dynamic execution after pytest has seen the full selection on each worker.
use super::{DiscoveredFile, WorkerGroups, fixture_affinity_groups, needs_fixture_affinity};
use std::collections::{HashMap, VecDeque};

/// A file index (the root of an affinity group) and a shard within that file.
pub(crate) type Job = (usize, usize);

#[derive(Debug)]
pub(crate) struct Inventory {
    pub(super) roots: Vec<usize>,
    pub(super) splits: Vec<usize>,
    costs: Vec<f64>,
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
        for group in fixture_affinity_groups(files, groups) {
            let root = group.iter().map(|f| indices[&f.rel_path]).min().unwrap();
            for file in group {
                roots[indices[&file.rel_path]] = root;
            }
        }
        let mut costs = vec![0.; paths.len()];
        let mut splits = vec![1; paths.len()];
        for f in files {
            let i = indices[&f.rel_path];
            (costs[i], splits[i]) = estimate(f, needs_fixture_affinity(f, groups));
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
            for (i, &group) in groups.iter().enumerate() {
                if groups.get(group) != Some(&group)
                    || groups[self.roots[i]] != group
                    || counts[i] > self.splits[i]
                    || (i != group && (counts[i] != 0 || counts[group] > 1))
                {
                    return false;
                }
                costs[group] += self.costs[i];
            }
            let mut jobs = Vec::new();
            for (root, count) in counts.iter().copied().enumerate() {
                for shard in 0..count {
                    jobs.push((costs[root] / count as f64, (root, shard)));
                }
            }
            jobs.sort_by(|a, b| b.0.total_cmp(&a.0));
            self.ready = Some(Ready {
                digest,
                groups,
                counts,
                pending: jobs.into_iter().map(|(_, job)| job).collect(),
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
}
