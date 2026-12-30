//! Rama embeds [Roto](https://codeberg.org/NLnetLabs/roto), a typed scripting language
//! from NLnet Labs. Define your application's building blocks in Rust and let scripts
//! choose how to combine them. Expose your own services, middleware and utilities
//! alongside Rama's built-ins or on their own.
//!
//! Start with [`Library::default()`](Library) to define the API for a trusted
//! script. Each [`module!`] groups your functions under a name the script uses.
//! The [binding tests](https://github.com/plabayo/rama/blob/main/rama-roto/tests/bindings.rs)
//! show how to register your own functions and types in an empty library.
//!
//! To add the protocols enabled by your Cargo features, see
//! [`rama::roto`](https://ramaproxy.org/docs/rama/roto/).
//! The [Rust example](https://github.com/plabayo/rama/blob/main/examples/src/roto_custom.rs)
//! exposes a service, a layer and a helper to its
//! [Roto script](https://github.com/plabayo/rama/blob/main/examples/src/roto_custom.roto).
//!
//! Use [`Library::reference`] before compilation to generate documentation
//! for the functions and types you registered.
//!
//! ## Trusted scripts
//!
//! Register only capabilities appropriate to the host. Scripts run native
//! code in this process and are not sandboxed. Host functions must not panic.
//! Keep blocking work off the request path. Hosts forwarding log records
//! to tracing can set `cranelift_jit=warn,cranelift_codegen=warn` to avoid
//! logging the full compiler output for each function.

mod compile_error;
mod docs;
mod editor;
mod env;
mod host;
mod library;
mod macros;
mod octets;
mod program;
mod time;
mod value;

pub use compile_error::{CompileError, SourceLocation};
pub use docs::{Binding, Documentation, Example, Reference};
pub use library::{Library, RegistrationError};
pub use program::{Declaration, Diagnostics, Program, Startup};
pub use value::{Inline, Object, Prefix, Text, Type};
