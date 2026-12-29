use crate::{Diagnostics, Documentation, Inline, Object, Program, Reference, Type, host::Host};
use rama_core::error::{BoxError, BoxErrorExt as _, ErrorExt as _};
use roto::{
    runtime::items::{self, Registerable},
    value::Val,
};
use std::{
    any::TypeId,
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

fn duplicate(namespace: &str, name: &str) -> BoxError {
    BoxError::from_static_str("duplicate binding")
        .context_str_field("symbol", format!("{namespace}.{name}"))
}

/// Error returned by generated registration functions.
pub type RegistrationError = BoxError;

/// The API a Rust application exposes to scripts.
///
/// Start with [`Library::default()`](Self) for an application-specific API.
/// Add functions with [`crate::module!`]. Their signatures and descriptions
/// also drive the documentation returned by [`Self::reference`].
#[derive(Default)]
pub struct Library {
    items: items::Library,
    modules: BTreeMap<String, items::Module>,
    types: BTreeSet<TypeId>,
    reference: Reference,
    namespace: String,
    native: Option<&'static str>,
    diagnostics: Diagnostics,
}

impl Library {
    pub fn diagnostics(&self) -> Diagnostics {
        self.diagnostics.clone()
    }

    /// Check for an existing shared binding before adding it from another crate.
    pub fn is_registered<T: Type>(&self) -> bool {
        self.types.contains(&TypeId::of::<T>())
    }

    pub fn register<T: Type>(&mut self, doc: &str) -> Result<(), BoxError> {
        self.register_value::<T, Object<T>>(doc)
    }

    /// Register a metadata view carried by value.
    pub fn register_inline<T: Type + Clone + PartialEq>(
        &mut self,
        doc: &str,
    ) -> Result<(), BoxError> {
        self.register_value::<T, Inline<T>>(doc)
    }

    fn register_value<T: Type, V: Clone + Send + Sync + PartialEq + 'static>(
        &mut self,
        doc: &str,
    ) -> Result<(), BoxError> {
        items::Type::clone::<Val<V>>(T::NAME, doc, roto::location!())
            .map_err(|e| e.to_string())?
            .add_to_lib(&mut self.items);
        self.types.insert(TypeId::of::<T>());
        self.reference
            .native_types
            .insert(T::NAME, std::any::type_name::<T>());
        self.reference
            .push(T::NAME, T::NAME, Documentation(doc, T::rust_path()));
        Ok(())
    }

    /// Contribute bindings to a namespace. Multiple crates can contribute
    /// distinct functions to the same module. The first sets its description.
    /// Register shared types on the root before exposing functions that use
    /// them. A type registered inside a module is scoped to that namespace.
    pub fn module(
        &mut self,
        name: &str,
        doc: &str,
        build: impl FnOnce(&mut Self) -> Result<(), BoxError>,
    ) -> Result<(), BoxError> {
        let m = items::Module::new(name, doc, roto::location!()).map_err(|e| e.to_string())?;
        let mut child = Self {
            diagnostics: self.diagnostics.clone(),
            namespace: name.into(),
            ..Self::default()
        };
        build(&mut child)?;
        self.merge_bindings(&child)?;
        child.finish_modules();
        let module = self.modules.entry(name.into()).or_insert_with(|| {
            self.reference.module(name, doc);
            m
        });
        self.reference.extend(child.reference);
        module.add(child.items);
        Ok(())
    }

    fn merge_bindings(&mut self, child: &Self) -> Result<(), BoxError> {
        for binding in child.reference.bindings() {
            if let Some((name, _)) = binding.signature.split_once('(')
                && self.reference.has_function(binding.namespace, name)
            {
                return Err(duplicate(binding.namespace, name));
            }
        }
        self.types.extend(&child.types);
        Ok(())
    }

    /// Resolve native links against the public Rama documentation in a Cargo
    /// documentation directory. Only needed when generating documentation.
    pub fn resolve_rustdoc(&mut self, root: &Path) -> Result<(), BoxError> {
        self.reference.resolve_rustdoc(root)
    }

    fn finish_modules(&mut self) {
        for module in std::mem::take(&mut self.modules).into_values() {
            module.add_to_lib(&mut self.items);
        }
    }

    pub fn methods<T: Type>(
        &mut self,
        build: impl FnOnce(&mut Self) -> Result<(), BoxError>,
    ) -> Result<(), BoxError> {
        self.value_methods::<T, Object<T>>(build)
    }

    /// Attach methods to an inline metadata view.
    pub fn inline_methods<T: Type + Clone + PartialEq>(
        &mut self,
        build: impl FnOnce(&mut Self) -> Result<(), BoxError>,
    ) -> Result<(), BoxError> {
        self.value_methods::<T, Inline<T>>(build)
    }

    fn value_methods<T: Type, V: Clone + Send + Sync + PartialEq + 'static>(
        &mut self,
        build: impl FnOnce(&mut Self) -> Result<(), BoxError>,
    ) -> Result<(), BoxError> {
        let mut m = items::Impl::new::<Val<V>>(roto::location!());
        let mut child = Self {
            diagnostics: self.diagnostics.clone(),
            namespace: T::NAME.into(),
            native: T::rust_path(),
            ..Self::default()
        };
        build(&mut child)?;
        self.merge_bindings(&child)?;
        child.finish_modules();
        self.reference.extend(child.reference);
        m.add(child.items);
        m.add_to_lib(&mut self.items);
        Ok(())
    }

    /// Low-level registration for names discovered at runtime, such as CLI flags.
    /// Include the receiver in method signatures. Prefer [`crate::module!`] and
    /// [`crate::methods!`] for static bindings so parameter names come from Rust.
    pub fn function<'a, A>(
        &mut self,
        signature: &str,
        doc: impl Into<Documentation<'a>>,
        f: impl Host<A>,
    ) -> Result<(), BoxError> {
        let doc = doc.into();
        let (name, args) = signature
            .split_once('(')
            .ok_or_else(|| BoxError::from_static_str("missing parameter list"))?;
        if self.reference.has_function(&self.namespace, name) {
            return Err(duplicate(&self.namespace, name));
        }
        let args = args
            .strip_suffix(')')
            .ok_or_else(|| BoxError::from_static_str("expected a signature ending in ')'"))?;
        let params: Vec<_> = args
            .split(',')
            .filter(|a| !a.is_empty())
            .map(str::trim)
            .collect();
        let (types, result) = f.types();
        if params.len() != types.len() {
            return Err(format!("wrong parameter count for {name}").into());
        }
        let names = params
            .iter()
            .zip(types)
            .filter_map(|(&name, t)| (name != "self").then(|| format!("{name}: {t}")))
            .collect::<Vec<_>>()
            .join(", ");
        let mut signature = format!("{name}({names})");
        if result != "()" {
            signature.push_str(&format!(" -> {result}"))
        }
        f.bind(name, params, doc.0)?.add_to_lib(&mut self.items);
        let inferred = self
            .native
            .filter(|_| doc.1.is_none())
            .map(|ty| format!("{ty}::{name}"));
        self.reference.push(
            &self.namespace,
            &signature,
            Documentation(doc.0, doc.1.or(inferred.as_deref())),
        );
        Ok(())
    }

    pub fn reference(&self) -> &Reference {
        &self.reference
    }

    /// Parse and type-check a script or package without generating machine
    /// code or executing the program. A Cargo build script can register the
    /// same bindings as the application and call this on its embedded files.
    /// Track changes with Cargo's `rerun-if-changed` directive. This requires
    /// host build dependencies, even when cross-compiling. It cannot validate
    /// runtime values, listener conflicts or the availability of files.
    pub fn check(mut self, path: impl AsRef<Path>) -> Result<(), BoxError> {
        self.finish_modules();
        let runtime = roto::Runtime::from_lib(self.items).map_err(|e| e.to_string())?;
        runtime
            .check(path.as_ref())
            .map_err(|error| report(&error))?;
        self.diagnostics.finish_compilation()
    }

    /// Compile once during startup. This is a blocking operation.
    pub fn compile(self, path: impl AsRef<Path>) -> Result<Program, BoxError> {
        use roto::load::{FileSpec, FileTree, SourceFile};

        let path = path.as_ref();
        let tree = if path.extension().is_some_and(|ext| ext == "roto") && !path.is_dir() {
            let file = SourceFile::read(path)
                .map_err(|e| BoxError::from(e.err).context_str_field("script", e.path))?;
            self.diagnostics.set_source(path, &file.contents);
            FileTree::file_spec(FileSpec::File(file))
        } else {
            // Leave package discovery and implicit extensions to Roto.
            self.diagnostics.set_source(path, "");
            FileTree::read(path)
                .map_err(|e| BoxError::from(e.err).context_str_field("script", e.path))?
        };
        self.compile_tree(tree)
    }

    /// Compile one in-memory script without reading its source from disk.
    /// The name identifies the script in diagnostics. Use [Self::compile]
    /// for a package containing multiple files.
    pub fn compile_str(self, name: &str, source: impl Into<String>) -> Result<Program, BoxError> {
        use roto::load::{FileSpec, FileTree, SourceFile};

        let contents = source.into();
        self.diagnostics.set_source(Path::new(name), &contents);
        self.compile_tree(FileTree::file_spec(FileSpec::File(SourceFile {
            name: name.into(),
            module_name: "pkg".into(),
            contents,
            location_offset: 0,
            children: Vec::new(),
        })))
    }

    fn compile_tree(mut self, tree: roto::load::FileTree) -> Result<Program, BoxError> {
        self.finish_modules();
        let runtime = roto::Runtime::from_lib(self.items).map_err(|e| e.to_string())?;
        let compiled = runtime.compile(tree).map_err(|error| report(&error))?;
        self.diagnostics.finish_compilation()?;
        Ok(Program(
            compiled,
            self.diagnostics,
            crate::Startup::default(),
        ))
    }
}

fn report(error: &roto::RotoReport) -> BoxError {
    let mut message = String::new();
    let _written = error.write(&mut message, false);
    let location = primary_location(error, &message);
    CompileError { message, location }.into()
}

/// A Roto compiler report. Display includes the original diagnostic and
/// potentially sensitive source snippets. Do not send it to untrusted clients.
#[derive(Debug)]
pub struct CompileError {
    message: String,
    pub location: Option<SourceLocation>,
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(&self.message)
    }
}

impl std::error::Error for CompileError {}

/// Best-effort editor hint. Line and Unicode scalar column are one-based.
/// A declaration name is included only inside a recognized function body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceLocation {
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub declaration: Option<String>,
}

// Roto 0.14 keeps its primary span private. Isolate the Ariadne display
// adapter here. Check the source name and position against the compiler's
// original input and gracefully omit the hint on unknown output formats.
fn primary_location(report: &roto::RotoReport, message: &str) -> Option<SourceLocation> {
    let line_ref = message
        .lines()
        .nth(1)?
        .trim()
        .strip_prefix("╭─[ ")?
        .strip_suffix(" ]")?;
    let (prefix, column) = line_ref.rsplit_once(':')?;
    let (name, line) = prefix.rsplit_once(':')?;
    let file = report.files.iter().find(|f| f.name() == name)?;
    let line = line.parse::<usize>().ok()?;
    let column = column.parse::<usize>().ok()?;
    let line_idx = line.checked_sub(file.location_offset)?.checked_sub(1)?;
    let row = file.contents.split('\n').nth(line_idx)?;
    let col = column.checked_sub(1)?;
    let end = row
        .char_indices()
        .map(|(i, _)| i)
        .chain([row.len()])
        .nth(col)?;
    let offset = file.contents.substr_range(row)?.start.checked_add(end)?;
    let declaration = enclosing_declaration(file.contents.get(..offset)?);
    Some(SourceLocation {
        file: file.name.clone(),
        line,
        column,
        declaration,
    })
}

fn enclosing_declaration(prefix: &str) -> Option<String> {
    let (tokens, _) = crate::editor::tokens(prefix);
    let mut name = None;
    let mut depth = 0usize;
    let mut iter = tokens.into_iter();
    while let Some(token) = iter.next() {
        match token {
            "fn" | "filter" | "filtermap" if depth == 0 => name = iter.next(),
            "{" => depth = depth.saturating_add(1),
            "}" => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    name = None;
                }
            }
            _ => {}
        }
    }
    if depth == 0 {
        return None;
    }
    name.filter(|s| !s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || c == '_'))
        .map(str::to_owned)
}
