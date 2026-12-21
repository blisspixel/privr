//! Progress reporting for work that takes long enough to notice.
//!
//! Three rules:
//!
//! Progress goes to standard error. Standard output carries results, so a
//! spinner must never appear in a pipe, a redirect, or an agent's parse.
//!
//! Progress appears only on a terminal. A non-interactive run gets nothing,
//! rather than a stream of control sequences in a log file.
//!
//! The spinner always clears itself, including when the work fails or the
//! process unwinds, so it can never leave a half-drawn line behind.
//!
//! Each frame is one line: the phase label, elapsed time once the work is
//! noticeable, and an optional hint once one step runs long. The line is cut
//! to the terminal width so it never wraps. Terminals known to accept the
//! OSC 9;4 progress sequence also get taskbar progress, cleared on finish.

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Braille frames, which animate smoothly and occupy one cell.
const UNICODE_FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
/// The fallback for terminals that cannot render the above.
const ASCII_FRAMES: [&str; 4] = ["|", "/", "-", "\\"];

const INTERVAL: Duration = Duration::from_millis(80);
const MIN_DISPLAY_DURATION: Duration = Duration::from_millis(200);
/// Elapsed time appears only once the work is long enough to wonder about.
const SHOW_ELAPSED: Duration = Duration::from_secs(2);
/// A step's hint appears once that step alone has run this long.
const SHOW_HINT: Duration = Duration::from_secs(8);

/// OSC 9;4 taskbar progress: indeterminate, a percentage, or cleared.
const OSC_BUSY: &str = "\x1b]9;4;3;0\x07";
const OSC_CLEAR: &str = "\x1b]9;4;0;0\x07";

/// Whether the terminal is known to accept OSC 9;4 progress sequences.
///
/// Unknown terminals may print the sequence as text, so only terminals that
/// document support qualify: Windows Terminal, ConEmu and Ghostty.
pub fn taskbar_supported(
    wt_session: bool,
    conemu_ansi: Option<&str>,
    program: Option<&str>,
) -> bool {
    wt_session || conemu_ansi == Some("ON") || program == Some("ghostty")
}

fn taskbar_from_env() -> bool {
    taskbar_supported(
        std::env::var_os("WT_SESSION").is_some(),
        std::env::var("ConEmuANSI").ok().as_deref(),
        std::env::var("TERM_PROGRAM").ok().as_deref(),
    )
}

/// The current label, the step's hint and real completion counts, if any.
#[derive(Clone, Default)]
struct State {
    message: String,
    hint: Option<String>,
    since: Option<Instant>,
    fraction: Option<(usize, usize)>,
}

/// Format elapsed time as m:ss.
fn clock(elapsed: Duration) -> String {
    let secs = elapsed.as_secs();
    format!("{}:{:02}", secs / 60, secs % 60)
}

/// Compose one progress line and cut it to `width` characters.
fn compose(frame: &str, state: &State, elapsed: Duration, now: Instant, width: usize) -> String {
    let mut line = format!("{frame} {}", state.message);
    if elapsed >= SHOW_ELAPSED {
        line.push_str("  ");
        line.push_str(&clock(elapsed));
    }
    if let (Some(hint), Some(since)) = (&state.hint, state.since)
        && now.duration_since(since) >= SHOW_HINT
    {
        line.push_str("  ");
        line.push_str(hint);
    }
    // Leave the last column free; some terminals wrap on a full line.
    let limit = width.saturating_sub(1).max(10);
    if line.chars().count() > limit {
        line = line.chars().take(limit.saturating_sub(3)).collect();
        line.push_str("...");
    }
    line
}

/// The OSC 9;4 sequence for the current state.
fn taskbar(state: &State) -> String {
    match state.fraction {
        Some((done, total)) if total > 0 => {
            format!("\x1b]9;4;1;{}\x07", (done.min(total) * 100) / total)
        }
        _ => OSC_BUSY.to_owned(),
    }
}

fn stderr_width() -> usize {
    terminal_size::terminal_size_of(std::io::stderr())
        .map(|(width, _)| usize::from(width.0))
        .unwrap_or(80)
}

/// Whether a spinner may draw.
///
/// Motion is limited to a colour-capable terminal. `TERM=dumb`, a pipe, and
/// JSON produce no frames and no escape sequences.
pub fn motion_allowed(is_terminal: bool, term: Option<&str>) -> bool {
    is_terminal && term != Some("dumb")
}

/// A running spinner. Stops and clears when dropped.
pub struct Spinner {
    message: Arc<Mutex<State>>,
    running: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    start_time: Option<std::time::Instant>,
    cleanup: Option<Box<dyn FnOnce() + Send>>,
}

impl Spinner {
    /// Start a spinner, or return an inert one when output is not a terminal.
    ///
    /// `TERM=dumb` draws nothing. A dumb terminal ignores the clear sequence,
    /// so the next line would overprint the spinner text.
    pub fn start(message: &str, unicode: bool) -> Self {
        let term = std::env::var("TERM").ok();
        if !motion_allowed(std::io::stderr().is_terminal(), term.as_deref()) {
            return Self::inert();
        }

        let osc = taskbar_from_env();
        Self::start_inner(
            message,
            unicode,
            osc,
            stderr_width,
            || Box::new(anstream::stderr()) as Box<dyn Write + Send>,
            Box::new(move || {
                let mut err = anstream::stderr();
                let _ = write!(err, "\r\x1b[2K");
                if osc {
                    let _ = write!(err, "{OSC_CLEAR}");
                }
                let _ = err.flush();
            }),
        )
    }

    /// Start a spinner with an explicit terminal availability flag and custom writer.
    pub fn start_with_writer<F>(
        message: &str,
        unicode: bool,
        is_terminal: bool,
        writer_factory: F,
        cleanup: Box<dyn FnOnce() + Send>,
    ) -> Self
    where
        F: Fn() -> Box<dyn Write + Send> + Send + 'static,
    {
        if !is_terminal {
            return Self::inert();
        }
        Self::start_inner(message, unicode, false, || 80, writer_factory, cleanup)
    }

    fn start_inner<F>(
        message: &str,
        unicode: bool,
        osc: bool,
        width: fn() -> usize,
        writer_factory: F,
        cleanup: Box<dyn FnOnce() + Send>,
    ) -> Self
    where
        F: Fn() -> Box<dyn Write + Send> + Send + 'static,
    {
        let frames: &'static [&'static str] = if unicode {
            &UNICODE_FRAMES
        } else {
            &ASCII_FRAMES
        };

        let start_time = Instant::now();
        let state = State {
            message: message.to_owned(),
            ..State::default()
        };
        // Draw initial frame immediately for zero-latency feedback.
        {
            let mut err = writer_factory();
            let line = compose(frames[0], &state, Duration::ZERO, start_time, width());
            let _ = write!(err, "\r\x1b[2K{line}");
            if osc {
                let _ = write!(err, "{}", taskbar(&state));
            }
            let _ = err.flush();
        }

        let running = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&running);
        let message = Arc::new(Mutex::new(state));
        let current = Arc::clone(&message);

        let handle = thread::spawn(move || {
            let mut index = 1;
            let mut last_osc = String::new();
            while flag.load(Ordering::Relaxed) {
                thread::sleep(INTERVAL);
                if !flag.load(Ordering::Relaxed) {
                    break;
                }
                let state = current.lock().expect("progress message").clone();
                let now = Instant::now();
                let line = compose(
                    frames[index % frames.len()],
                    &state,
                    now.duration_since(start_time),
                    now,
                    width(),
                );
                let mut err = writer_factory();
                // Carriage return and clear-to-end, so each frame overwrites
                // the previous one rather than accumulating lines.
                let _ = write!(err, "\r\x1b[2K{line}");
                if osc {
                    let sequence = taskbar(&state);
                    if sequence != last_osc {
                        let _ = write!(err, "{sequence}");
                        last_osc = sequence;
                    }
                }
                let _ = err.flush();
                index = index.wrapping_add(1);
            }
        });

        Self {
            message,
            running,
            handle: Some(handle),
            start_time: Some(start_time),
            cleanup: Some(cleanup),
        }
    }

    /// A spinner that draws nothing, for non-interactive use.
    pub fn inert() -> Self {
        Self {
            message: Arc::default(),
            running: Arc::new(AtomicBool::new(false)),
            handle: None,
            start_time: None,
            cleanup: None,
        }
    }

    /// Whether this spinner is actually drawing.
    pub fn is_active(&self) -> bool {
        self.handle.is_some()
    }

    /// Replace the label without restarting the animation for each target.
    pub(crate) fn update(&self, message: String) {
        self.update_step(message, None, None);
    }

    /// Replace the label, with a hint shown if this step runs long and the
    /// real completed and total counts when they are known.
    pub(crate) fn update_step(
        &self,
        message: String,
        hint: Option<&str>,
        fraction: Option<(usize, usize)>,
    ) {
        if self.is_active() {
            let mut state = self.message.lock().expect("progress message");
            if state.message != message {
                state.since = Some(Instant::now());
            }
            state.message = message;
            state.hint = hint.map(str::to_owned);
            state.fraction = fraction;
        }
    }

    /// Stop and erase the line.
    pub fn finish(&mut self) {
        if self.running.swap(false, Ordering::Relaxed) {
            if let Some(start_time) = self.start_time.take() {
                let elapsed = start_time.elapsed();
                if elapsed < MIN_DISPLAY_DURATION {
                    thread::sleep(MIN_DISPLAY_DURATION - elapsed);
                }
            }
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
            if let Some(cleanup) = self.cleanup.take() {
                cleanup();
            }
        }
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        // Clearing on drop rather than only on an explicit stop means an early
        // return or an unwind cannot leave a partial frame on the terminal.
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_spinner_is_inert_when_output_is_not_a_terminal() {
        // Test output is captured, so this exercises the real branch: no
        // control sequences may reach a redirected stream.
        let spinner = Spinner::start("checking", true);
        assert!(!spinner.is_active());
    }

    #[test]
    fn an_inert_spinner_stops_cleanly_and_repeatedly() {
        let mut spinner = Spinner::inert();
        assert!(!spinner.is_active());
        spinner.finish();
        // Finishing twice must not panic or block, because Drop also finishes.
        spinner.finish();
    }

    #[test]
    fn an_active_spinner_runs_and_finishes_cleanly() {
        let buffer = Arc::new(std::sync::Mutex::new(Vec::new()));
        let b1 = Arc::clone(&buffer);
        let b2 = Arc::clone(&buffer);

        struct BufWriter(Arc<std::sync::Mutex<Vec<u8>>>);
        impl Write for BufWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut spinner = Spinner::start_with_writer(
            "scanning controls",
            true,
            true,
            move || Box::new(BufWriter(Arc::clone(&b1))),
            Box::new(move || {
                let mut w = BufWriter(b2);
                let _ = write!(w, "\r\x1b[2K");
            }),
        );
        assert!(spinner.is_active());
        spinner.finish();
        assert!(!spinner.is_active());
        // Second finish call must be idempotent.
        spinner.finish();

        let out = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
        assert!(out.contains("scanning controls"));
        assert!(out.contains("\x1b[2K"));
    }

    #[test]
    fn an_active_ascii_spinner_cleans_up_on_drop() {
        let buffer = Arc::new(std::sync::Mutex::new(Vec::new()));
        let b1 = Arc::clone(&buffer);
        let b2 = Arc::clone(&buffer);

        struct BufWriter(Arc<std::sync::Mutex<Vec<u8>>>);
        impl Write for BufWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let spinner = Spinner::start_with_writer(
            "ascii scanning",
            false,
            true,
            move || Box::new(BufWriter(Arc::clone(&b1))),
            Box::new(move || {
                let mut w = BufWriter(b2);
                let _ = write!(w, "\r\x1b[2K");
            }),
        );
        assert!(spinner.is_active());
        drop(spinner);
    }

    #[test]
    fn a_dumb_terminal_allows_no_spinner_motion() {
        assert!(!motion_allowed(true, Some("dumb")));
        assert!(!motion_allowed(false, Some("xterm-256color")));
        assert!(motion_allowed(true, Some("xterm-256color")));
        assert!(motion_allowed(true, None));
    }

    #[test]
    fn a_line_shows_elapsed_time_and_a_late_hint_and_never_wraps() {
        let start = Instant::now();
        let mut state = State {
            message: "Scanning 1/4 | User temporary files".into(),
            hint: Some("Skip with --exclude temp".into()),
            since: Some(start),
            fraction: None,
        };
        let quick = compose("|", &state, Duration::from_secs(1), start, 120);
        assert_eq!(quick, "| Scanning 1/4 | User temporary files");
        let slow = compose(
            "|",
            &state,
            Duration::from_secs(75),
            start + Duration::from_secs(9),
            120,
        );
        assert!(slow.ends_with("1:15  Skip with --exclude temp"), "{slow}");
        let narrow = compose("|", &state, Duration::from_secs(75), start, 30);
        assert_eq!(narrow.chars().count(), 29);
        assert!(narrow.ends_with("..."));
        state.since = None;
        let no_hint = compose("|", &state, Duration::from_secs(9), start, 120);
        assert!(!no_hint.contains("exclude"));
    }

    #[test]
    fn taskbar_progress_is_limited_to_known_terminals_and_real_counts() {
        assert!(taskbar_supported(true, None, None));
        assert!(taskbar_supported(false, Some("ON"), None));
        assert!(taskbar_supported(false, None, Some("ghostty")));
        assert!(!taskbar_supported(false, Some("OFF"), Some("vscode")));
        assert!(!taskbar_supported(false, None, None));
        let mut state = State::default();
        assert_eq!(taskbar(&state), OSC_BUSY);
        state.fraction = Some((3, 4));
        assert_eq!(taskbar(&state), "\x1b]9;4;1;75\x07");
        state.fraction = Some((9, 4));
        assert_eq!(taskbar(&state), "\x1b]9;4;1;100\x07");
        state.fraction = Some((0, 0));
        assert_eq!(taskbar(&state), OSC_BUSY);
        assert_eq!(clock(Duration::from_secs(3_725)), "62:05");
    }

    #[test]
    fn frame_sets_are_single_width_and_non_empty() {
        for frame in UNICODE_FRAMES {
            assert_eq!(frame.chars().count(), 1, "frame {frame} is not one cell");
        }
        for frame in ASCII_FRAMES {
            assert_eq!(frame.len(), 1);
            assert!(frame.is_ascii());
        }
    }
}
