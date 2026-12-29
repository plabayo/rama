//! Opt-in access to non-secret process configuration for trusted scripts.

use crate::{Diagnostics, Library, RegistrationError};
use std::{
    env::{VarError, var},
    net::SocketAddr,
};

fn read(name: &str, fallback: String, errors: &Diagnostics, binding: &str) -> String {
    match var(name) {
        Ok(value) => value,
        Err(VarError::NotPresent) => fallback,
        Err(VarError::NotUnicode(_)) => {
            errors.error_at(binding, format!("{name} must be UTF-8"));
            fallback
        }
    }
}

impl Library {
    /// Allow trusted scripts to read process environment variables as plain text.
    /// Hosts must opt in. Keep credentials in opaque secret bindings.
    pub fn register_env(&mut self) -> Result<(), RegistrationError> {
        if self.reference().has_function("env", "get_or") {
            return Ok(());
        }
        let errors = self.diagnostics();
        let sockets = errors.clone();
        crate::module!(self, env, "Read non-secret startup configuration.", {
            /// Return the variable, including an empty value, or the fallback if unset.
            /// A value that is not valid UTF-8 is a configuration error.
            fn get_or(name: String, fallback: String) {
                read(&name, fallback, &errors, "get_or")
            }

            /// Read an IP address with a port. Use the fallback only if unset.
            /// Empty or malformed values fail startup and identify the variable.
            fn socket_addr_or(name: String, fallback: String) {
                let value = read(&name, fallback, &sockets, "socket_addr_or");
                if value.parse::<SocketAddr>().is_err() {
                    sockets.error_at(
                        "socket_addr_or",
                        format!("{name} requires an IP address and port"),
                    );
                }
                value
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reading_environment_requires_host_opt_in() {
        let source = r#"fn main() { let value = env.get_or("RAMA_TEST_ENV", ""); }"#;
        let mut lib = Library::default();
        assert!(Library::default().compile_str("env.roto", source).is_err());
        lib.register_env().unwrap();
        lib.compile_str("env.roto", source).unwrap().run().unwrap();
    }
}
