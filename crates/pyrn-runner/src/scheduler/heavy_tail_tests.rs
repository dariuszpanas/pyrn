use super::*;

fn synthetic_file(path: &str, lane: ResourceLane, estimated_tests: usize) -> DiscoveredFile {
    DiscoveredFile {
        rel_path: path.to_owned(),
        abs_path: PathBuf::from(path),
        lane,
        estimated_tests,
        line_count: 100,
        has_module_fixture: false,
        has_transactional_django_db: false,
        likely_mixed_django_db: false,
        package_fixture_roots: Vec::new(),
        speculative_custom_file: false,
    }
}

#[test]
fn warm_heavy_small_count_files_lift_item_cap_without_over_sharding_fast_files() {
    let cases: &[(&str, &[f64], usize)] = &[
        ("tests/test_two_slow.py", &[2000.0, 2000.0], 2),
        ("tests/test_three_slow.py", &[2000.0, 1500.0, 1000.0], 3),
        (
            "tests/test_four_slow.py",
            &[1200.0, 1200.0, 1200.0, 1200.0],
            4,
        ),
        ("tests/test_three_fast.py", &[150.0, 150.0, 150.0], 1),
        ("tests/test_one_slow_one_fast.py", &[3000.0, 5.0], 1),
        ("tests/test_two_slow_one_tiny.py", &[2000.0, 2000.0, 5.0], 2),
    ];
    let mut files: Vec<_> = cases
        .iter()
        .map(|(rel, durs, _)| synthetic_file(rel, ResourceLane::Hermetic, durs.len()))
        .collect();
    let mut history = TimingHistory::default();
    for &(rel, durs, _) in cases {
        history.file_ms.insert(rel.to_owned(), durs.iter().sum());
        for (idx, &ms) in durs.iter().enumerate() {
            history.test_ms.insert(format!("{rel}::test_{idx}"), ms);
        }
    }
    for i in 0..16 {
        let rel = format!("tests/test_unit_{i:02}.py");
        files.push(synthetic_file(&rel, ResourceLane::Hermetic, 5));
        history.file_ms.insert(rel, 10.0);
    }
    let shards_of = |q: &AffinityWorkQueue, rel: &str| {
        q.hermetic
            .iter()
            .filter(|u| u.paths.iter().any(|p| p == rel))
            .count()
    };

    let (q8, _, _) = AffinityWorkQueue::build(&files, &history, 8, true, None, None);
    for &(rel, _, expected) in cases {
        assert_eq!(shards_of(&q8, rel), expected, "{rel}");
    }
    // Worker budget still caps lifted shards (`workers = 2` caps a 3-test heavy file at 2).
    let (q2, _, _) = AffinityWorkQueue::build(&files[1..2], &history, 2, true, None, None);
    assert_eq!(shards_of(&q2, "tests/test_three_slow.py"), 2);
}

#[test]
fn lpt_bin_packing_balances_shards_and_preserves_declaration_order() {
    let rel = "tests/test_heavy_explicit.py";
    let files = vec![synthetic_file(rel, ResourceLane::Hermetic, 6)];
    let nids: Vec<String> = (0..6).map(|i| format!("{rel}::test_{i}")).collect();
    // Adversarial for round-robin (`idx % 2`): indices 0 and 2 are both 5000ms.
    let durs = [5000.0, 10.0, 5000.0, 10.0, 2500.0, 2500.0];
    let mut history = TimingHistory::default();
    history.file_ms.insert(rel.to_owned(), durs.iter().sum());
    for (nid, &ms) in nids.iter().zip(&durs) {
        history.test_ms.insert(nid.clone(), ms);
    }
    let filters = BTreeMap::from([(rel.to_owned(), nids.clone())]);
    let build_plan = |h: &TimingHistory, w: usize, f: &BTreeMap<String, Vec<String>>| {
        AffinityWorkQueue::build_with_nodeid_filters(&files, h, w, true, f, None)
            .0
            .hermetic
            .into_iter()
            .map(|u| u.explicit_nodeids.unwrap())
            .collect::<Vec<_>>()
    };

    let plan_a = build_plan(&history, 2, &filters);
    assert_eq!(plan_a.len(), 2);
    assert_eq!(plan_a, build_plan(&history, 2, &filters));
    let mut seen = BTreeSet::new();
    for subset in &plan_a {
        let idxs: Vec<usize> = subset
            .iter()
            .map(|n| nids.iter().position(|x| x == n).unwrap())
            .collect();
        assert!(idxs.windows(2).all(|w| w[0] < w[1]), "{idxs:?}");
        let load: f64 = idxs.iter().map(|&i| durs[i]).sum();
        assert!(load <= 7510.0, "unbalanced LPT shard load {load}");
        seen.extend(idxs);
    }
    assert_eq!(seen.len(), nids.len());

    // Partial `test_ms` history still splits 3-test slow explicit subsets cleanly.
    let mut partial = TimingHistory::default();
    partial.test_ms.insert(nids[0].clone(), 2000.0);
    partial.test_ms.insert(nids[2].clone(), 2000.0);
    let partial_plan = build_plan(
        &partial,
        3,
        &BTreeMap::from([(rel.into(), nids[..3].to_vec())]),
    );
    assert_eq!(partial_plan.len(), 3);
    assert_eq!(
        partial_plan
            .into_iter()
            .flatten()
            .collect::<BTreeSet<_>>()
            .len(),
        3
    );

    // Skewed whole-file LPT (`[4000, 1000x5]`) beats 6000ms round-robin via unconstrained fallback.
    let dir = tempfile::tempdir().unwrap();
    let skewed_rel = "test_skewed.py";
    let skewed_abs = dir.path().join(skewed_rel);
    fs::write(
        &skewed_abs,
        (0..6)
            .map(|i| format!("def test_{i}(): pass\n"))
            .collect::<String>(),
    )
    .unwrap();
    let skewed_file = DiscoveredFile {
        abs_path: skewed_abs,
        line_count: 6,
        ..synthetic_file(skewed_rel, ResourceLane::Hermetic, 6)
    };
    let costs = [4000.0, 1000.0, 1000.0, 1000.0, 1000.0, 1000.0];
    let mut skewed_hist = TimingHistory::default();
    skewed_hist
        .file_ms
        .insert(skewed_rel.into(), costs.iter().sum());
    for (i, &ms) in costs.iter().enumerate() {
        skewed_hist
            .test_ms
            .insert(format!("{skewed_rel}::test_{i}"), ms);
    }
    let (q_skew, _, _) =
        AffinityWorkQueue::build(&[skewed_file], &skewed_hist, 2, true, None, None);
    let pos = q_skew.shard_positions(&q_skew.hermetic[0]);
    let mut loads = [0.0; 2];
    for (i, &s) in pos.iter().enumerate() {
        loads[s] += costs[i];
    }
    assert!(loads.iter().all(|&ms| ms <= 5000.0), "{loads:?}");
    assert!(q_skew.hermetic[0].estimated_ms >= q_skew.hermetic[1].estimated_ms);
}

#[test]
fn overlapping_explicit_selectors_never_split_across_shards() {
    let rel = "tests/test_overlap.py";
    let files = vec![synthetic_file(rel, ResourceLane::Hermetic, 4)];
    let mut history = TimingHistory::default();
    history.file_ms.insert(rel.to_owned(), 3000.0);
    history
        .test_ms
        .insert(format!("{rel}::test_slow[a]"), 700.0);
    history
        .test_ms
        .insert(format!("{rel}::test_slow[b]"), 700.0);
    history
        .test_ms
        .insert(format!("{rel}::TestSuite::test_m[x::y]"), 800.0);
    history.test_ms.insert(format!("{rel}::test_other"), 800.0);

    let build_plan = |sels: Vec<String>| {
        let filters = BTreeMap::from([(rel.to_owned(), sels)]);
        AffinityWorkQueue::build_with_nodeid_filters(&files, &history, 4, true, &filters, None)
            .0
            .hermetic
            .into_iter()
            .map(|u| u.explicit_nodeids.unwrap())
            .collect::<Vec<_>>()
    };

    // Parent + parametrized child alone must stay in 1 shard (no duplicate execution of `test_slow[a]`).
    let parent_child = vec![format!("{rel}::test_slow"), format!("{rel}::test_slow[a]")];
    assert_eq!(build_plan(parent_child.clone()), vec![parent_child]);

    // Class + method + parametrized method with `::` inside parameter ID stay co-located.
    let class_overlap = vec![
        format!("{rel}::TestSuite"),
        format!("{rel}::TestSuite::test_m"),
        format!("{rel}::TestSuite::test_m[x::y]"),
    ];
    assert_eq!(build_plan(class_overlap.clone()), vec![class_overlap]);

    // Exact duplicate slow selectors stay in 1 shard instead of running twice across workers.
    let dup = vec![format!("{rel}::test_other"), format!("{rel}::test_other")];
    assert_eq!(build_plan(dup.clone()), vec![dup]);

    // Overlapping pair alongside a disjoint slow test splits into 2 shards, keeping parent+child
    // together in declaration order while running the disjoint slow test on the other shard.
    let mixed = vec![
        format!("{rel}::test_slow"),
        format!("{rel}::test_other"),
        format!("{rel}::test_slow[a]"),
    ];
    let mixed_plan = build_plan(mixed);
    assert_eq!(mixed_plan.len(), 2);
    assert_eq!(
        mixed_plan[0],
        vec![format!("{rel}::test_slow"), format!("{rel}::test_slow[a]")]
    );
    assert_eq!(mixed_plan[1], vec![format!("{rel}::test_other")]);
}

#[test]
fn measured_heavy_tail_beats_empty_candidates_while_keeping_ff_and_cold_seeding() {
    let files = [
        "tests/test_empty_a.py",
        "tests/test_empty_b.py",
        "tests/test_fast.py",
        "tests/test_heavy.py",
        "tests/test_failed.py",
    ]
    .map(|p| synthetic_file(p, ResourceLane::Hermetic, 2));
    let empty = BTreeSet::from([
        "tests/test_empty_a.py".into(),
        "tests/test_empty_b.py".into(),
    ]);
    let mut warm = TimingHistory::default();
    warm.file_ms.insert("tests/test_heavy.py".into(), 4000.0);
    warm.test_ms
        .insert("tests/test_heavy.py::test_a".into(), 2000.0);
    warm.test_ms
        .insert("tests/test_heavy.py::test_b".into(), 2000.0);
    warm.file_ms.insert("tests/test_fast.py".into(), 15.0);
    warm.file_ms.insert("tests/test_failed.py".into(), 10.0);

    let build = |h: &TimingHistory, w, shard, ff: Option<&BTreeSet<String>>| {
        AffinityWorkQueue::build_with_nodeid_filters_priority_and_empty_candidates(
            &files,
            h,
            w,
            shard,
            &BTreeMap::new(),
            None,
            ff,
            Some(&empty),
        )
        .0
    };
    let pop = |q: &mut AffinityWorkQueue, slot| {
        let PopDecision::Run(u) = q.pop_for_worker(
            slot,
            ResourceLane::Hermetic,
            &HashSet::new(),
            &BTreeSet::new(),
            false,
            false,
        ) else {
            panic!("expected unit for slot {slot}");
        };
        u
    };

    let mut q_warm = build(&warm, 4, true, None);
    assert_eq!(pop(&mut q_warm, 0).paths, ["tests/test_heavy.py"]);
    assert_eq!(pop(&mut q_warm, 1).paths, ["tests/test_heavy.py"]);
    let empty_unit = pop(&mut q_warm, 2);
    assert!(!empty_unit.priority);
    assert!(empty_unit.paths.iter().all(|p| empty.contains(p)));

    let ff = BTreeSet::from(["tests/test_failed.py".into()]);
    let q_ff = build(&warm, 4, true, Some(&ff));
    assert_eq!(q_ff.hermetic[0].paths, ["tests/test_failed.py"]);
    assert!(q_ff.hermetic[0].priority);
    assert_eq!(q_ff.hermetic[1].paths, ["tests/test_heavy.py"]);
    assert!(!q_ff.hermetic[1].priority);

    let q_cold = build(&TimingHistory::default(), 2, false, None);
    assert!(q_cold.hermetic[0].priority);
    assert!(q_cold.hermetic[0].paths.iter().all(|p| empty.contains(p)));

    // Batched fast measured files (individually < 400ms, batch sum >= 400ms) must not
    // demote `empty_candidates` when no measured heavy-tail file exists.
    let mut fast_batch_files: Vec<_> = (0..20)
        .map(|i| {
            synthetic_file(
                &format!("tests/test_fast_{i:02}.py"),
                ResourceLane::Hermetic,
                2,
            )
        })
        .collect();
    fast_batch_files.push(synthetic_file(
        "tests/test_empty_a.py",
        ResourceLane::Hermetic,
        2,
    ));
    let mut fast_hist = TimingHistory::default();
    for i in 0..20 {
        fast_hist
            .file_ms
            .insert(format!("tests/test_fast_{i:02}.py"), 25.0);
    }
    let (q_fast_batch, _, _) =
        AffinityWorkQueue::build_with_nodeid_filters_priority_and_empty_candidates(
            &fast_batch_files,
            &fast_hist,
            1,
            false,
            &BTreeMap::new(),
            None,
            None,
            Some(&empty),
        );
    assert!(q_fast_batch.hermetic[0].priority);
    assert_eq!(q_fast_batch.hermetic[0].paths, ["tests/test_empty_a.py"]);
}

#[test]
fn cold_start_estimation_ranks_io_wait_and_subprocess_files_above_fast_unit_files() {
    let tmp = tempfile::tempdir().unwrap();
    let tests = tmp.path().join("tests");
    fs::create_dir_all(&tests).unwrap();
    fs::write(tests.join("__init__.py"), "").unwrap();
    fs::write(
        tests.join("helper.py"),
        "import subprocess\ndef run_cli(fn):\n    def wrap(): subprocess.run(['python', '-V'])\n    return wrap\n",
    )
    .unwrap();
    fs::write(
        tests.join("test_fast_mocked.py"),
        (0..50)
            .map(|i| format!("def test_m_{i:02}(): assert {i} == {i}\n"))
            .collect::<String>(),
    )
    .unwrap();
    fs::write(
        tests.join("test_io_small.py"),
        "import requests\ndef test_a(): requests.get('http://localhost')\ndef test_b(): requests.get('http://localhost/2')\n",
    )
    .unwrap();
    fs::write(
        tests.join("test_sleep_small.py"),
        "import time\ndef test_a(): time.sleep(2.0)\ndef test_b(): time.sleep(1.0)\n",
    )
    .unwrap();
    fs::write(
        tests.join("test_subproc_small.py"),
        "from .helper import run_cli\n@run_cli\ndef test_a(): pass\n@run_cli\ndef test_b(): pass\n",
    )
    .unwrap();

    let files = crate::discovery::discover_test_files(
        tmp.path(),
        &["tests".into()],
        None,
        &pyrn_core::PyrnConfig::default(),
    )
    .unwrap();
    let cold = TimingHistory::default();
    let est =
        |rel: &str| estimate_file_ms(files.iter().find(|f| f.rel_path == rel).unwrap(), &cold);
    let (mocked_ms, io_ms, sleep_ms, subproc_ms) = (
        est("tests/test_fast_mocked.py"),
        est("tests/test_io_small.py"),
        est("tests/test_sleep_small.py"),
        est("tests/test_subproc_small.py"),
    );
    assert!(sleep_ms > io_ms && io_ms > mocked_ms && subproc_ms > mocked_ms);

    let (q, _, _) = AffinityWorkQueue::build(&files, &cold, 4, false, None, None);
    let order: Vec<&str> = q.hermetic.iter().map(|u| u.paths[0].as_str()).collect();
    let mocked_pos = order
        .iter()
        .position(|&p| p == "tests/test_fast_mocked.py")
        .unwrap();
    for heavy in [
        "tests/test_sleep_small.py",
        "tests/test_io_small.py",
        "tests/test_subproc_small.py",
    ] {
        let pos = order.iter().position(|&p| p == heavy).unwrap();
        assert!(
            pos < mocked_pos,
            "{heavy} (pos {pos}) must precede fast unit file ({mocked_pos})"
        );
    }
}
