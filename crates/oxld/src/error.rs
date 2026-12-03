//! Error type and diagnostics.
//!
//! link.exe prints diagnostics like:
//!
//! ```text
//! hello.obj : error LNK2019: unresolved external symbol foo referenced in function main
//! LINK : warning LNK4044: unrecognized option '/bogus'; ignored
//! ```
//!
//! We follow the same `<origin> : <severity> LNK<code>: <message>` shape so that
//! IDEs/MSBuild that parse link.exe output keep working.

use std::fmt;

#[derive(Debug)]
pub struct Error {
    /// e.g. `"hello.obj"` or `"LINK"` (when there is no specific file).
    pub origin: String,
    /// link.exe error number, e.g. 2019 for "unresolved external symbol".
    pub code: u32,
    pub message: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let severity = if (1000..2000).contains(&self.code) {
            "fatal error"
        } else {
            "error"
        };
        write!(
            f,
            "{} : {severity} LNK{}: {}",
            self.origin, self.code, self.message
        )
    }
}

impl std::error::Error for Error {}

pub type Result<T, E = Error> = core::result::Result<T, E>;

/// Builds an [`Error`].
///
/// e.g. `err!("hello.obj", 1107, "invalid or corrupt file")`.
#[macro_export]
macro_rules! err {
    ($origin:expr, $code:expr, $($arg:tt)*) => {
        $crate::error::Error { origin: ($origin).to_string(), code: $code, message: format!($($arg)*) }
    };
}

/// `return Err(err!(...))`.
#[macro_export]
macro_rules! bail {
    ($($arg:tt)*) => { return Err($crate::err!($($arg)*)) };
}

/// Prints a warning in link.exe style.
///
/// e.g. `warn("LINK", 4044, "unrecognized option '/foo'; ignored")`.
pub fn warn(origin: &str, code: u32, message: impl fmt::Display) {
    eprintln!("{origin} : warning LNK{code}: {message}");
}
