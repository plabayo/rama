/// Define the script names of Rust types and a function that registers them.
/// Public Rama types with matching names infer native links by default.
/// Use [`crate::Library::resolve_rustdoc`] to check the published API. For aliases,
/// set the public path once with `#[rust = "rama::net::uri::PathRef"]`.
/// Override methods without a same-named native counterpart with an explicit
/// public path. Rust reports defining paths, which can include private modules.
/// Use `inline fn` for cheap metadata values passed as [`crate::Inline`].
#[macro_export]
macro_rules! types {
    (inline $vis:vis fn $register:ident $body:tt) => {
        $crate::types!(@register register_inline, $vis fn $register $body);
    };

    ($vis:vis fn $register:ident $body:tt) => {
        $crate::types!(@register register, $vis fn $register $body);
    };

    (@register $register_type:ident, $vis:vis fn $register:ident {
        $(
            $(#[doc = $doc:literal])+
            $(#[rust $($native:tt)*])?
            type $name:ident = $ty:ty;
        )+
    }) => {
        $(
            impl $crate::Type for $ty {
                const NAME: &'static str = stringify!($name);

                $(
                    fn rust_path() -> Option<&'static str> {
                        Some($crate::__native_symbol!(Self; $($native)*))
                    }
                )?
            }
        )+

        $vis fn $register(lib: &mut $crate::Library) -> Result<(), $crate::RegistrationError> {
            $(lib.$register_type::<$ty>(concat!($($doc),+).trim())?;)+
            Ok(())
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __native_symbol {
    ($ty:ty;) => {
        ::std::any::type_name::<$ty>()
    };

    ($ty:ty; = $path:literal) => {
        $path
    };

    ($ty:ty; = $native:ident) => {
        ::std::any::type_name::<$native>()
    };

    ($ty:ty; = $native:ident::$method:ident) => {
        ::std::any::type_name_of_val(&$native::$method)
    };
}

/// Register a module of synchronous Rust functions. Argument names and
/// types, return types and doc comments drive the generated API reference.
/// Attach `#[rust = Type]` or `#[rust = Type::method]` to infer a native link
/// from an imported type. Use a quoted public path for aliases or private modules.
/// Place `#[cfg(...)]` before or after the doc comments.
///
/// Bindings support up to seven parameters including a method receiver. Use
/// `()`, `bool`, `u8`, `u16`, `u32`, `u64`, `i32`, `String`, [`crate::Text`],
/// `IpAddr`, [`crate::Prefix`],
/// [`crate::Object<T>`], `Option<T>` or `Vec<T>`. Return types can be inferred.
/// Each body captures by value. For shared state, clone an `Arc` into a separate
/// variable per binding before invoking the macro.
///
/// ```compile_fail,E0277
/// use rama_roto::{Library, RegistrationError};
///
/// fn register(lib: &mut Library) -> Result<(), RegistrationError> {
///     rama_roto::module!(lib, app, "Application", {
///         /// Use a fixed-width integer for script values.
///         fn size(value: usize) -> usize {
///             value
///         }
///     })
/// }
/// ```
#[macro_export]
macro_rules! module {
    ($lib:expr, $name:ident, $description:expr, $body:tt) => {
        $lib.module(stringify!($name), $description, |module| {
            $crate::functions!(module, $body)
        })
    };
}

/// Add documented functions to an existing module. Bindings may capture
/// application state by value, like a `move` closure. See [`crate::module!`] for supported signatures.
#[macro_export]
macro_rules! functions {
    ($lib:expr, {
        $(
            $(#[cfg($cfg:meta)])?
            $(#[doc = $doc:literal])+
            $(#[cfg($after:meta)])?
            $(#[rust = $($path:tt)+])?
            fn $name:ident($($param:ident: $ty:ty),* $(,)?) $(-> $ret:ty)? $body:block
        )+
    }) => {{
        $(
            $(#[cfg($cfg)])?
            $(#[cfg($after)])?
            $lib.function(
                concat!(stringify!($name), "(", stringify!($($param),*), ")"),
                (concat!($($doc),+).trim() $(, $crate::__native_symbol!(() ; = $($path)+))?),
                move |$($param: $ty),*| $(-> $ret)? { $body },
            )?;
        )+
        Ok::<(), $crate::RegistrationError>(())
    }};
}

/// Register methods on an opaque type. The first parameter is the receiver
/// and is typed as `Object<T>` automatically. Use `mut` for copy-on-write.
/// Methods accept up to six additional parameters. See [`crate::module!`] for supported values.
#[macro_export]
macro_rules! methods {
    ($lib:expr, inline $ty:ty, $body:tt) => {
        $crate::methods!(@impl $lib, $ty, inline_methods, Inline, $body)
    };

    ($lib:expr, $ty:ty, $body:tt) => {
        $crate::methods!(@impl $lib, $ty, methods, Object, $body)
    };

    (@impl $lib:expr, $ty:ty, $register:ident, $wrapper:ident, {
        $(
            $(#[cfg($cfg:meta)])?
            $(#[doc = $doc:literal])+
            $(#[cfg($after:meta)])?
            $(#[rust = $($path:tt)+])?
            fn $name:ident($receiver:pat_param $(, $param:ident: $arg:ty)* $(,)?) $(-> $ret:ty)? $body:block
        )+
    }) => {
        $lib.$register::<$ty>(|methods| {
            $(
                $(#[cfg($cfg)])?
                $(#[cfg($after)])?
                methods.function(
                    concat!(stringify!($name), "(self", $(", ", stringify!($param),)* ")"),
                    (concat!($($doc),+).trim() $(, $crate::__native_symbol!(() ; = $($path)+))?),
                    move |$receiver: $crate::$wrapper<$ty> $(, $param: $arg)*| $(-> $ret)? { $body },
                )?;
            )+
            Ok(())
        })
    };
}

/// Embed one Roto file relative to the calling Rust source. The compiler
/// tracks the file like `include_str!`. At startup the supplied library
/// compiles the embedded source with the application's live bindings.
///
/// Use [Library::check](crate::Library::check) from a build script for
/// build-time type checking.
#[macro_export]
macro_rules! include_roto {
    ($library:expr, $path:literal $(,)?) => {
        $crate::Library::compile_str($library, $path, ::core::include_str!($path))
    };
}
