//! Diagnostics: errors, warnings and informational messages.
//!
//! The linker never prints by itself. Everything it has to say goes to a
//! [`DiagnosticHandler`] chosen by the caller: the `oxld` executable prints
//! to stderr ([`StderrHandler`]), while a program using oxld as a library can
//! collect, filter or forward the messages.
//!
//! e.g. collecting warnings:
//!
//! ```
//! use std::sync::{Arc, Mutex};
//! use oxld::{Diagnostic, Severity};
//!
//! let seen = Arc::new(Mutex::new(Vec::new()));
//! let sink = seen.clone();
//! let handler = Arc::new(move |d: &Diagnostic| {
//!     if d.severity == Severity::Warning {
//!         sink.lock().unwrap().push(d.to_string());
//!     }
//! });
//! let _ = oxld::link(&["/bogus-option", "missing.obj"], handler);
//! assert!(seen.lock().unwrap()[0].contains("LNK4044"));
//! ```
//!
//! Routing all output through one place is modeled on mold's
//! `common/error.rs`; unlike mold, nothing is printed or exits the process.
//! SPDX-License-Identifier: MIT (mold: common/error.rs)

use std::fmt;
use std::sync::Arc;

use crate::error::Error;

/// How serious a [`Diagnostic`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Progress or statistics requested by the user (`/VERBOSE`, `/TIME`).
    Message,
    /// Something suspicious that does not stop the link. e.g. LNK4044.
    Warning,
    /// The link fails. Several errors may be reported before it stops
    /// (e.g. every duplicate symbol), then [`crate::link`] returns the final one.
    Error,
}

/// One message from the linker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: Severity,
    /// The file the message is about, or `LINK` for none. Empty for messages.
    /// e.g. `hello.obj`, `libcmt.lib(exe_main.obj)`.
    pub origin: String,
    /// link.exe's message number, e.g. `Some(2019)` for LNK2019. `None` for
    /// messages, and for warnings link.exe has no number for (e.g. LLVM's
    /// warnings during LTO).
    pub code: Option<u32>,
    pub message: String,
}

/// Formats like link.exe, so that MSBuild and IDEs can parse it:
/// `hello.obj : error LNK2019: unresolved external symbol foo`.
/// A message prints as just its text; a warning or error without a code as
/// `origin : warning: text`.
impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(code) = self.code else {
            return match self.severity {
                Severity::Message => f.write_str(&self.message),
                Severity::Warning => write!(f, "{} : warning: {}", self.origin, self.message),
                Severity::Error => write!(f, "{} : error: {}", self.origin, self.message),
            };
        };
        let severity = match self.severity {
            Severity::Error if (1000..2000).contains(&code) => "fatal error",
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Message => "message",
        };
        write!(
            f,
            "{} : {severity} LNK{code}: {}",
            self.origin, self.message
        )
    }
}

impl From<&Error> for Diagnostic {
    fn from(e: &Error) -> Self {
        Self {
            severity: Severity::Error,
            origin: e.origin.clone(),
            code: Some(e.code),
            message: e.message.clone(),
        }
    }
}

/// Receives the linker's diagnostics.
///
/// Called from several threads at once (parts of the link run in parallel),
/// hence `Send + Sync`. Any `Fn(&Diagnostic)` closure is a handler.
pub trait DiagnosticHandler: Send + Sync {
    fn handle(&self, diagnostic: &Diagnostic);
}

impl<F: Fn(&Diagnostic) + Send + Sync> DiagnosticHandler for F {
    fn handle(&self, diagnostic: &Diagnostic) {
        self(diagnostic)
    }
}

/// Prints every diagnostic to stderr, one per line, like link.exe.
#[derive(Debug, Default, Clone, Copy)]
pub struct StderrHandler;

impl DiagnosticHandler for StderrHandler {
    fn handle(&self, d: &Diagnostic) {
        use std::io::Write;
        // One `write_all` per line, so lines from parallel threads don't interleave.
        let _ = std::io::stderr().write_all(format!("{d}\n").as_bytes());
    }
}

/// The handler of one link, shared by all its phases (cheap to clone).
#[derive(Clone)]
pub(crate) struct Diag(Arc<dyn DiagnosticHandler>);

impl Default for Diag {
    fn default() -> Self {
        Self(Arc::new(StderrHandler))
    }
}

impl fmt::Debug for Diag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Diag")
    }
}

impl Diag {
    pub fn new(handler: Arc<dyn DiagnosticHandler>) -> Self {
        Self(handler)
    }

    /// e.g. `diag.warn("LINK", 4044, "unrecognized option '/foo'; ignored")`.
    pub fn warn(&self, origin: &str, code: u32, message: impl fmt::Display) {
        self.0.handle(&Diagnostic {
            severity: Severity::Warning,
            origin: origin.to_string(),
            code: Some(code),
            message: message.to_string(),
        });
    }

    /// A warning link.exe has no number for. e.g. one from LLVM during LTO.
    pub fn warn_uncoded(&self, origin: &str, message: impl fmt::Display) {
        self.0.handle(&Diagnostic {
            severity: Severity::Warning,
            origin: origin.to_string(),
            code: None,
            message: message.to_string(),
        });
    }

    /// Reports an error without stopping (the caller fails the link later).
    pub fn error(&self, e: &Error) {
        self.0.handle(&Diagnostic::from(e));
    }

    /// A `/VERBOSE` or `/TIME` line.
    pub fn message(&self, message: impl fmt::Display) {
        self.0.handle(&Diagnostic {
            severity: Severity::Message,
            origin: String::new(),
            code: None,
            message: message.to_string(),
        });
    }
}
