use super::write_tty_line;
use std::io::Write;

#[test]
fn tty_redraw_writes_each_replacement_and_tail_erase_together() {
    #[derive(Default)]
    struct Recorder {
        writes: Vec<Vec<u8>>,
        flushes: usize,
    }
    impl Write for Recorder {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.writes.push(buf.to_vec());
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    let mut output = Recorder::default();
    write_tty_line(&mut output, "\x1b[36m⠋ collecting tests…\x1b[0m").unwrap();
    write_tty_line(&mut output, "2 passed").unwrap();
    assert_eq!(output.writes.len(), 2);
    assert_eq!(
        output.writes[0],
        "\r\x1b[36m⠋ collecting tests…\x1b[0m\x1b[K".as_bytes()
    );
    assert_eq!(output.writes[1], b"\r2 passed\x1b[K");
    assert_eq!(output.flushes, 2);
}
