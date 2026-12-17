#![forbid(unsafe_code)]

mod action_reports_tests;
mod bottleneck_diagnostics_tests;
mod changed_paths_157_tests;
mod cli_hardening_159_tests;
mod cli_targets_tests;
mod collection_lifetime_tests;
mod completion_tests;
mod config_authority_tests;
mod fixture_evidence_tests;
mod pre_push_tests;
mod round2_cli_tests;
mod self_update_owner_tests;
mod self_update_tests;
#[cfg(unix)]
mod self_update_unix_tests;
mod trace_action_tests;

pub(crate) fn run_output_retry_busy(
    cmd: &mut std::process::Command,
    context: &str,
) -> std::process::Output {
    const ATTEMPTS: usize = 20;
    for attempt in 1..=ATTEMPTS {
        match cmd.output() {
            Ok(output) => return output,
            Err(err)
                if err.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < ATTEMPTS =>
            {
                // A parallel test can fork while a fixture executable is open for writing.
                // The inherited descriptor stays open until that child calls exec.
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(err) => panic!("{context}: {err}"),
        }
    }
    unreachable!("the last attempt returns or fails the test")
}

pub(crate) fn sha256_file_hex(path: &std::path::Path) -> String {
    use std::fmt::Write as _;
    use std::io::Read as _;

    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }

    let mut file = std::fs::File::open(path).expect("open executable for sha256");
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut total: u64 = 0;
    let mut tail = [0u8; 64];
    let mut tail_len = 0usize;
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf).expect("read executable bytes");
        if n == 0 {
            break;
        }
        total = total.wrapping_add(n as u64);
        let mut slice = &buf[..n];
        if tail_len > 0 {
            let need = 64 - tail_len;
            if slice.len() >= need {
                tail[tail_len..64].copy_from_slice(&slice[..need]);
                compress(&mut state, &tail);
                tail_len = 0;
                slice = &slice[need..];
            } else {
                tail[tail_len..tail_len + slice.len()].copy_from_slice(slice);
                tail_len += slice.len();
                slice = &[];
            }
        }
        let (blocks, rem) = slice.as_chunks::<64>();
        for b in blocks {
            compress(&mut state, b);
        }
        if !rem.is_empty() {
            tail[..rem.len()].copy_from_slice(rem);
            tail_len = rem.len();
        }
    }
    tail[tail_len] = 0x80;
    tail_len += 1;
    if tail_len > 56 {
        tail[tail_len..64].fill(0);
        compress(&mut state, &tail);
        tail_len = 0;
    }
    tail[tail_len..56].fill(0);
    tail[56..64].copy_from_slice(&total.wrapping_mul(8).to_be_bytes());
    compress(&mut state, &tail);

    let mut hex = String::with_capacity(64);
    for w in state {
        let _ = write!(&mut hex, "{w:08x}");
    }
    hex
}

pub(crate) fn write_standalone_receipt(exe: &std::path::Path, version: &str) {
    let sha = sha256_file_hex(exe);
    let exe_name = exe
        .file_name()
        .and_then(|s| s.to_str())
        .expect("exe file name");
    let receipt_path = exe
        .parent()
        .expect("exe parent dir")
        .join(".pyrn-native-receipt");
    std::fs::write(
        receipt_path,
        format!("pyrn-native-install-v1 {version}\n{sha}  {exe_name}\n"),
    )
    .expect("write .pyrn-native-receipt");
}
