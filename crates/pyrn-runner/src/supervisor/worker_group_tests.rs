use super::*;

#[test]
fn worker_group_id_rejects_special_and_out_of_range_values() {
    assert_eq!(worker_group_id(0), None);
    assert_eq!(worker_group_id(1), None);
    assert_eq!(worker_group_id(u32::MAX), None);
    assert_eq!(worker_group_id(52_014).unwrap().as_raw_pid(), 52_014);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn dropping_exited_launcher_stops_its_surviving_group() {
    // The background process sleeps on a private pipe. Even if an assertion
    // fails, dropping the writer wakes it without signalling a recycled PID.
    let mut child = Command::new("/bin/sh")
        .args(["-c", "exec 3<&0; (printf R; read -r stop <&3) &"])
        .process_group(0)
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id().unwrap();
    let _keep_open = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    let mut launcher = LaunchedProcess::new(pid, child);

    // Observe exit without reaping. Drop must still signal the group.
    tokio::time::timeout(Duration::from_secs(5), async {
        assert_eq!(output.read_u8().await.unwrap(), b'R');
        while launcher.startup_exit().unwrap().is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(launcher.child_mut().id(), Some(pid));
    })
    .await
    .expect("launcher did not exit with its child ready");

    let mut byte = [0];
    assert!(
        tokio::time::timeout(Duration::from_millis(50), output.read(&mut byte))
            .await
            .is_err(),
        "grandchild closed stdout before Drop"
    );
    drop(launcher);
    let count = tokio::time::timeout(Duration::from_secs(5), output.read(&mut byte))
        .await
        .expect("grandchild survived launcher Drop")
        .unwrap();
    assert_eq!(count, 0);
}
