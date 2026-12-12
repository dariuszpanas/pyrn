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
fn collection_reflection_preserves_partial_priority_retries_and_affinity() {
    assert_eq!(pop(&mut queue(1, true), 0).paths, [FIRST]);
    let mut q = queue(1, false);
    let mut retry = pop(&mut q, 1);
    retry.retry_attempt = 1;
    q.push_front(retry);
    assert_eq!(pop(&mut q, 0).paths, [FIRST]);

    let sticky = HashSet::from([FIRST.to_owned()]);
    let PopDecision::Run(unit) =
        queue(1, false).pop_for_worker(0, ResourceLane::Hermetic, &sticky, &BTreeSet::new(), false)
    else {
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
    ) else {
        panic!("expected compatible partial work");
    };
    assert_eq!(unit.paths, [FIRST]);
}
