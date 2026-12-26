//! Synchronous, allocation-free early boot diagnostics.
use core::fmt::{self, Write};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

fn record(
    out: &mut impl Write,
    minimum: Level,
    level: Level,
    source: &str,
    msg: fmt::Arguments,
) -> fmt::Result {
    if level < minimum {
        return Ok(());
    }
    let label = match level {
        Level::Trace => "TRACE",
        Level::Debug => "DEBUG",
        Level::Info => "INFO",
        Level::Warn => "WARN",
        Level::Error => "ERROR",
    };
    write!(out, "[{}] [{}] {}\r\n", label, source, msg)
}

#[cfg(not(test))]
struct Com1;
#[cfg(not(test))]
impl Write for Com1 {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if crate::serial(s.as_bytes()) {
            Ok(())
        } else {
            Err(fmt::Error)
        }
    }
}
#[cfg(not(test))]
pub fn log(level: Level, source: &str, msg: fmt::Arguments) {
    let _ = record(&mut Com1, Level::Trace, level, source, msg);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn labels() {
        for (level, label) in [
            (Level::Trace, "TRACE"),
            (Level::Debug, "DEBUG"),
            (Level::Info, "INFO"),
            (Level::Warn, "WARN"),
            (Level::Error, "ERROR"),
        ] {
            let mut s = String::new();
            record(
                &mut s,
                Level::Trace,
                level,
                "memory",
                format_args!("pages={}", 123),
            )
            .unwrap();
            assert_eq!(s, format!("[{label}] [memory] pages=123\r\n"));
        }
    }
    #[test]
    fn threshold() {
        let mut s = String::new();
        for level in [
            Level::Trace,
            Level::Debug,
            Level::Info,
            Level::Warn,
            Level::Error,
        ] {
            record(&mut s, Level::Warn, level, "boot", format_args!("test")).unwrap();
        }
        assert_eq!(s, "[WARN] [boot] test\r\n[ERROR] [boot] test\r\n");
    }
    #[test]
    fn failed_writer() {
        struct Offline;
        impl Write for Offline {
            fn write_str(&mut self, _: &str) -> fmt::Result {
                Err(fmt::Error)
            }
        }
        assert!(record(
            &mut Offline,
            Level::Trace,
            Level::Error,
            "panic",
            format_args!("failure")
        )
        .is_err());
    }
}
