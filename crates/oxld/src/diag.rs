// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use crate::error::{Error, Lnk};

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
    /// link.exe's message number, e.g. `Some(Lnk::UnresolvedExternalReferenced)`
    /// for LNK2019. `None` for
    /// messages, and for warnings link.exe has no number for (e.g. LLVM's
    /// warnings during LTO).
    pub code: Option<Lnk>,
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
            Severity::Error if code.is_fatal() => "fatal error",
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Message => "message",
        };
        write!(f, "{} : {severity} {code}: {}", self.origin, self.message)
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

/// `/WX[:NO|:nnnn,...]`: which warnings fail the link.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum WarningsAsErrors {
    /// `/WX:NO` or not given.
    #[default]
    No,
    /// `/WX`: every warning.
    All,
    /// `/WX:4044,4099`: only these.
    Only(Vec<u32>),
}

/// How warnings are treated, set from the command line after parsing.
#[derive(Debug, Default)]
struct Policy {
    /// `/IGNORE:nnnn,...`: warnings not reported at all.
    ignore: Vec<u32>,
    wx: WarningsAsErrors,
    /// Warnings reported before the policy was set (while parsing the
    /// command line), so `/WX` given after e.g. an unknown option still
    /// counts that option's LNK4044, like link.exe.
    early: Vec<Option<Lnk>>,
    set: bool,
}

impl Policy {
    /// Whether `/WX` makes warning `code` an error.
    fn is_error(&self, code: Option<Lnk>) -> bool {
        match &self.wx {
            WarningsAsErrors::No => false,
            WarningsAsErrors::All => true,
            WarningsAsErrors::Only(codes) => code.is_some_and(|c| codes.contains(&c.number())),
        }
    }
}

/// The handler of one link, shared by all its phases (cheap to clone).
#[derive(Clone)]
pub(crate) struct Diag {
    handler: Arc<dyn DiagnosticHandler>,
    policy: Arc<RwLock<Policy>>,
    /// Set when a warning that `/WX` turns into an error was reported.
    failed_by_wx: Arc<AtomicBool>,
}

impl Default for Diag {
    fn default() -> Self {
        Self::new(Arc::new(StderrHandler))
    }
}

impl fmt::Debug for Diag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Diag")
    }
}

impl Diag {
    pub fn new(handler: Arc<dyn DiagnosticHandler>) -> Self {
        Self {
            handler,
            policy: Arc::default(),
            failed_by_wx: Arc::default(),
        }
    }

    /// Applies `/IGNORE` and `/WX` (from the command line) to later warnings.
    pub fn set_policy(&self, ignore: Vec<u32>, wx: WarningsAsErrors) {
        let mut p = self.policy.write().unwrap_or_else(|e| e.into_inner());
        p.ignore = ignore;
        p.wx = wx;
        p.set = true;
        if std::mem::take(&mut p.early)
            .into_iter()
            .any(|c| p.is_error(c))
        {
            self.failed_by_wx.store(true, Ordering::Relaxed);
        }
    }

    /// Whether a warning was reported that `/WX` makes an error
    /// (the link must then fail with LNK1218 and write no output).
    pub fn failed_by_wx(&self) -> bool {
        self.failed_by_wx.load(Ordering::Relaxed)
    }

    /// e.g. `diag.warn("LINK", Lnk::UnrecognizedOption, "unrecognized option '/foo'; ignored")`.
    ///
    /// Dropped if `/IGNORE` lists `code`; marks the link failed if `/WX` covers it.
    pub fn warn(&self, origin: &str, code: Lnk, message: impl fmt::Display) {
        if self.record_warning(Some(code)) {
            return;
        }
        self.handler.handle(&Diagnostic {
            severity: Severity::Warning,
            origin: origin.to_string(),
            code: Some(code),
            message: message.to_string(),
        });
    }

    /// A warning link.exe has no number for. e.g. one from LLVM during LTO.
    pub fn warn_uncoded(&self, origin: &str, message: impl fmt::Display) {
        self.record_warning(None);
        self.handler.handle(&Diagnostic {
            severity: Severity::Warning,
            origin: origin.to_string(),
            code: None,
            message: message.to_string(),
        });
    }

    /// Applies the policy to a warning about to be reported; returns whether
    /// it is ignored (`/IGNORE`). `None` = a warning without a number.
    fn record_warning(&self, code: Option<Lnk>) -> bool {
        let mut p = self.policy.write().unwrap_or_else(|e| e.into_inner());
        if !p.set {
            p.early.push(code);
            return false;
        }
        if code.is_some_and(|c| p.ignore.contains(&c.number())) {
            return true;
        }
        if p.is_error(code) {
            self.failed_by_wx.store(true, Ordering::Relaxed);
        }
        false
    }

    /// Reports an error without stopping (the caller fails the link later).
    pub fn error(&self, e: &Error) {
        self.handler.handle(&Diagnostic::from(e));
    }

    /// A `/VERBOSE` or `/TIME` line.
    pub fn message(&self, message: impl fmt::Display) {
        self.handler.handle(&Diagnostic {
            severity: Severity::Message,
            origin: String::new(),
            code: None,
            message: message.to_string(),
        });
    }
}
