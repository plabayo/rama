use crate::value::Value;
use rama_core::error::BoxError;
use roto::runtime::context::NoCtx;
use std::sync::Arc;

type Task = std::pin::Pin<Box<dyn Future<Output = Result<(), BoxError>> + Send>>;

/// Initialization work requested while resolving services. Await it before
/// accepting traffic. A validation-only host may drop it without doing I/O.
#[derive(Default)]
#[must_use]
pub struct Startup(Vec<Task>);

impl Startup {
    pub async fn prepare(self) -> Result<(), BoxError> {
        for task in self.0 {
            task.await?;
        }
        Ok(())
    }
}

/// A compiled script. Typed functions retain their compiled code.
pub struct Program(
    pub(crate) roto::Blob<NoCtx>,
    pub(crate) Diagnostics,
    pub(crate) Startup,
);

impl Program {
    /// Queue a native initializer outside synchronous script execution.
    pub fn defer(&mut self, task: impl Future<Output = Result<(), BoxError>> + Send + 'static) {
        self.2.0.push(Box::pin(task));
    }

    /// Take all initializers after resolving the final service graph.
    pub fn take_startup(&mut self) -> Startup {
        std::mem::take(&mut self.2)
    }

    pub fn run(&mut self) -> Result<(), BoxError> {
        self.call("main")
    }

    /// Invoke a typed, zero-argument entry point and check host diagnostics.
    pub fn call<R: Value>(&mut self, name: &str) -> Result<R, BoxError> {
        let value = self
            .0
            .get_function::<fn() -> R::Raw>(name)
            .map_err(|e| e.to_string())?
            .call();
        self.1.check()?;
        Ok(R::read(value))
    }

    /// Discover a unary callback by signature during startup, without invoking it.
    pub fn function_names<A: Value, R: Value>(&mut self) -> impl Iterator<Item = &str> {
        self.0
            .get_functions_by_signature::<fn(A::Raw) -> R::Raw>()
            .map(|(name, _)| name)
    }

    /// Discover filters by their input, accepted and rejected types.
    pub fn filter_names<A: Value, B: Value, R: Value>(&mut self) -> impl Iterator<Item = &str> {
        use roto::value::Verdict;

        self.0
            .get_functions_by_signature::<fn(A::Raw) -> Verdict<B::Raw, R::Raw>>()
            .map(|(name, _)| name)
    }

    pub fn function<A: Value, R: Value>(
        &mut self,
        name: &str,
    ) -> Result<impl Fn(A) -> R + Send + Sync + use<A, R>, BoxError> {
        self.optional_function(name)?
            .ok_or_else(|| format!("missing Roto function {name}").into())
    }

    /// Missing callbacks return None. A declared callback with an incompatible signature is an error.
    pub fn optional_function<A: Value, R: Value>(
        &mut self,
        name: &str,
    ) -> Result<Option<impl Fn(A) -> R + Send + Sync + use<A, R>>, BoxError> {
        let f = match self.0.get_function::<fn(A::Raw) -> R::Raw>(name) {
            Ok(f) => f,
            Err(roto::FunctionRetrievalError::DoesNotExist { .. }) => return Ok(None),
            Err(error) => return Err(error.to_string().into()),
        };
        Ok(Some(move |a: A| R::read(f.call(a.write()))))
    }

    pub fn filter<A: Value, B: Value, R: Value>(
        &mut self,
        name: &str,
    ) -> Result<impl Fn(A) -> Result<B, R> + Send + Sync + use<A, B, R>, BoxError> {
        self.optional_filter(name)?
            .ok_or_else(|| format!("missing Roto filter {name}").into())
    }

    /// Missing callbacks return None. A declared callback with an incompatible signature is an error.
    pub fn optional_filter<A: Value, B: Value, R: Value>(
        &mut self,
        name: &str,
    ) -> Result<Option<impl Fn(A) -> Result<B, R> + Send + Sync + use<A, B, R>>, BoxError> {
        use roto::value::Verdict;
        let f = match self
            .0
            .get_function::<fn(A::Raw) -> Verdict<B::Raw, R::Raw>>(name)
        {
            Ok(f) => f,
            Err(roto::FunctionRetrievalError::DoesNotExist { .. }) => return Ok(None),
            Err(error) => return Err(error.to_string().into()),
        };
        Ok(Some(move |a: A| match f.call(a.write()) {
            Verdict::Accept(b) => Ok(B::read(b)),
            Verdict::Reject(r) => Err(R::read(r)),
        }))
    }
}

/// A startup declaration that must be completed before serving.
#[derive(Clone, Default)]
pub struct Declaration(Arc<std::sync::atomic::AtomicBool>);

impl Declaration {
    pub fn complete(&self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
}

#[derive(Default)]
struct Messages {
    compiled: bool,
    source: Option<(std::path::PathBuf, crate::editor::Locations)>,
    errors: Vec<String>,
    pending: Vec<(Declaration, String)>,
}

/// Startup errors recorded by host functions, checked before binding listeners.
#[derive(Default, Clone)]
pub struct Diagnostics(Arc<parking_lot::Mutex<Messages>>);

impl Diagnostics {
    /// Check a startup count before narrowing. Roto accepts wide literals
    /// for narrow parameters, which can truncate before a binding runs.
    pub fn count(&self, binding: &str, value: u64) -> Option<core::num::NonZeroU32> {
        let n = u32::try_from(value)
            .ok()
            .and_then(core::num::NonZeroU32::new);
        if n.is_none() {
            self.error_at(
                binding,
                format!("{binding} requires a positive count up to {}", u32::MAX),
            );
        }
        n
    }

    pub(crate) fn set_source(&self, path: &std::path::Path, text: &str) {
        let locations = crate::editor::Locations::new(text);
        self.0.lock().source = Some((path.to_owned(), locations));
    }

    /// Show the unique call in the entry script when available. Never guess
    /// between repeated calls or print a line containing credentials.
    pub fn error_at(&self, binding: &str, error: impl Into<String>) {
        let error = error.into();
        let mut messages = self.0.lock();
        let message = match &messages.source {
            Some((path, locations)) => match locations.get(binding) {
                Some((line, column)) => format!("{}:{line}:{column}: {error}", path.display()),
                None => format!("{}: {binding}: {error}", path.display()),
            },
            None => error,
        };
        messages.errors.push(message);
    }

    pub fn error(&self, error: impl Into<String>) {
        self.0.lock().errors.push(error.into());
    }

    /// Report invalid input while the compiler evaluates script constants.
    /// Later calls from request handlers must handle errors locally.
    pub fn constant_error(&self, message: &'static str) {
        let mut messages = self.0.lock();
        if !messages.compiled {
            messages.errors.push(message.into());
        }
    }

    pub(crate) fn finish_compilation(&self) -> Result<(), BoxError> {
        let mut messages = self.0.lock();
        messages.compiled = true;
        if messages.errors.is_empty() {
            Ok(())
        } else {
            Err(messages.errors.join("\n").into())
        }
    }

    /// Require a later call, such as attaching a service to a listener.
    pub fn declaration(&self, message: impl Into<String>) -> Declaration {
        let handle = Declaration::default();
        self.0.lock().pending.push((handle.clone(), message.into()));
        handle
    }

    pub fn check(&self) -> Result<(), BoxError> {
        let mut messages = self.0.lock();
        messages
            .pending
            .retain(|(declaration, _)| !declaration.0.load(std::sync::atomic::Ordering::Acquire));
        if let Some((_, message)) = messages.pending.first() {
            return Err(message.clone().into());
        }
        if messages.errors.is_empty() {
            Ok(())
        } else {
            Err(messages.errors.join("\n").into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_locations_use_compiled_input() {
        let messages = Diagnostics::default();
        messages.set_source(
            std::path::Path::new("memory.roto"),
            "fn main() {\n    demo.call(42);\n}",
        );
        messages.error_at("call", "bad parameter");
        let text = messages.check().unwrap_err().to_string();
        assert!(text.contains("memory.roto:2:10: bad parameter"), "{text}");
        assert!(!text.contains("42"));
    }
}
