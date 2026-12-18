use super::*;

const FIRST: &str = "tests/test_partial_0.py";
const FULL: &str = "tests/test_full.py";
const PRODUCER: &str = "tests/test_producer.py";

fn queue(partials: u32, failed_first: bool) -> AffinityWorkQueue {
    let mut history = TimingHistory::default();
    history.collection_reflection.insert(PRODUCER.to_owned());
    let mut exclusions = BTreeMap::new();
    // LPT puts the partially cached files first, then the unfiltered file,
    // then a producer which itself has a cached family.
    let files: Vec<_> = (0..partials)
        .map(|i| format!("tests/test_partial_{i}.py"))
        .chain([FULL.to_owned(), PRODUCER.to_owned()])
        .zip(0_u32..)
        .map(|(path, i)| {
            history.file_ms.insert(path.clone(), 1000.0 - f64::from(i));
            if path != FULL {
                exclusions.insert(path.clone(), vec![format!("{path}::test_cached")]);
            }
            DiscoveredFile {
                abs_path: Path::new("/repo").join(&path),
                rel_path: path,
                lane: ResourceLane::Hermetic,
                estimated_tests: 2,
                line_count: 10,
                has_module_fixture: false,
                has_transactional_django_db: false,
                likely_mixed_django_db: false,
                package_fixture_roots: Vec::new(),
                speculative_custom_file: false,
            }
        })
        .collect();
    let priority = failed_first.then(|| BTreeSet::from([FIRST.to_owned()]));
    let (mut queue, _, _) = AffinityWorkQueue::build_with_nodeid_filters_and_priority(
        &files,
        &history,
        2,
        false,
        &BTreeMap::new(),
        Some(&exclusions),
        priority.as_ref(),
    );
    queue.prefer_collection_reflection(&history, 2);
    queue
}

fn pop(queue: &mut AffinityWorkQueue, slot: usize) -> WorkUnit {
    let PopDecision::Run(unit) = queue.pop_for_worker(
        slot,
        ResourceLane::Hermetic,
        &HashSet::new(),
        &BTreeSet::new(),
        false,
        false,
    ) else {
        panic!("expected work for slot {slot}");
    };
    unit
}

#[test]
fn collection_reflection_protects_partial_hits_only_when_stealing() {
    let mut q = queue(2, false);
    assert_eq!(pop(&mut q, 0).paths, [PRODUCER]);
    assert_eq!(pop(&mut q, 1).paths, [FIRST]);
    assert_eq!(pop(&mut q, 0).paths, [FULL]);
    let last = pop(&mut q, 0);
    assert_eq!(last.paths, ["tests/test_partial_1.py"]);
    assert_eq!(
        last.exclude_nodeids,
        Some(vec![format!("{}::test_cached", last.paths[0])])
    );
}

#[test]
fn collection_reflection_limits_stealing_to_first_32_units() {
    assert_eq!(pop(&mut queue(31, false), 0).paths, [FULL]);
    assert_eq!(pop(&mut queue(32, false), 0).paths, [FIRST]);
}

#[test]
fn collection_reflection_limits_the_last_few_jobs_to_one_bypass() {
    let mut q = queue(1, false);
    assert_eq!(pop(&mut q, 0).paths, [PRODUCER]);
    let mut other = q.hermetic.back().unwrap().clone();
    other.unit_id = "another".to_owned();
    other.paths = vec!["tests/test_another.py".to_owned()];
    q.hermetic.push_back(other);
    assert_eq!(pop(&mut q, 0).paths, [FULL]);
    assert_eq!(pop(&mut q, 0).paths, [FIRST]);
    assert_eq!(pop(&mut q, 0).paths, ["tests/test_another.py"]);
}

#[test]
fn collection_reflection_bounds_repeated_steals_across_windows() {
    for dominant in [false, true] {
        let mut q = queue(1, false);
        assert_eq!(pop(&mut q, 0).paths, [PRODUCER]);
        let mut other = q.hermetic.back().unwrap().clone();
        for i in 1..64 {
            other.unit_id = format!("other_{i}");
            other.paths = vec![format!("tests/test_other_{i}.py")];
            q.hermetic.push_back(other.clone());
        }
        if dominant {
            q.hermetic.front_mut().unwrap().estimated_ms = 100_000.0;
        }
        for _ in 0..if dominant { 1 } else { 16 } {
            assert_ne!(pop(&mut q, 0).paths, [FIRST]);
        }
        assert_eq!(pop(&mut q, 0).paths, [FIRST]);
    }
}

#[test]
fn collection_reflection_steal_preserves_conftest_scopes() {
    let dir = PathBuf::from("/repo/tests");
    for (loaded, narrower) in [(false, true), (true, true), (true, false)] {
        let mut q = queue(1, false);
        assert_eq!(pop(&mut q, 0).paths, [PRODUCER]);
        q.has_non_isolated_conftests = true;
        for path in [FIRST, FULL] {
            let nested = narrower && path == FULL;
            let parent_dir = if nested {
                dir.join("nested")
            } else {
                dir.clone()
            };
            q.file_conftest_scopes.insert(
                path.to_owned(),
                FileConftestScope {
                    non_isolated_conftests: if loaded || nested {
                        BTreeSet::from([parent_dir.clone()])
                    } else {
                        BTreeSet::new()
                    },
                    parent_dir,
                },
            );
        }
        // Even with another clean worker, a steal must leave this worker
        // eligible to run the partial file on its next turn.
        q.active_worker_slots.insert(
            1,
            WorkerSlotState {
                lane: ResourceLane::Hermetic,
                loaded_subdir_conftests: BTreeSet::new(),
                tainted_dynamic_plugin: false,
                flushed_django_db: false,
            },
        );
        let scopes = if loaded {
            BTreeSet::from([dir.clone()])
        } else {
            BTreeSet::new()
        };
        let PopDecision::Run(unit) = q.pop_for_worker(
            0,
            ResourceLane::Hermetic,
            &HashSet::new(),
            &scopes,
            false,
            false,
        ) else {
            panic!("expected compatible work");
        };
        assert_eq!(unit.paths, [if narrower { FIRST } else { FULL }]);
    }
}

#[test]
fn collection_reflection_preserves_partial_priority_retries_and_affinity() {
    assert_eq!(pop(&mut queue(1, true), 0).paths, [FIRST]);
    let mut q = queue(1, false);
    let mut retry = pop(&mut q, 1);
    retry.retry_attempt = 1;
    q.push_front(retry);
    assert_eq!(pop(&mut q, 0).paths, [FIRST]);

    let sticky = HashSet::from([FIRST.to_owned()]);
    let PopDecision::Run(unit) = queue(1, false).pop_for_worker(
        0,
        ResourceLane::Hermetic,
        &sticky,
        &BTreeSet::new(),
        false,
        false,
    ) else {
        panic!("expected sticky work");
    };
    assert_eq!(unit.paths, [FIRST]);

    let mut q = queue(1, false);
    let dir = PathBuf::from("/repo/tests");
    q.file_conftest_scopes.insert(
        FIRST.to_owned(),
        FileConftestScope {
            parent_dir: dir.clone(),
            non_isolated_conftests: BTreeSet::new(),
        },
    );
    // Both the producer and unfiltered work lack a compatible scope.
    let PopDecision::Run(unit) = q.pop_for_worker(
        0,
        ResourceLane::Hermetic,
        &HashSet::new(),
        &BTreeSet::from([dir]),
        false,
        false,
    ) else {
        panic!("expected compatible partial work");
    };
    assert_eq!(unit.paths, [FIRST]);
}
