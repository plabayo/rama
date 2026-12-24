use roto::value::{List, RotoString, Val};
use std::{net::IpAddr, ops::Deref, sync::Arc};

/// A cheap, opaque handle. Script equality compares object identity.
pub struct Object<T>(Arc<T>);

impl<T> Object<T> {
    pub fn new(value: T) -> Self {
        Self(Arc::new(value))
    }

    /// Reuse existing shared storage without allocating a second handle.
    pub fn from_arc(value: Arc<T>) -> Self {
        Self(value)
    }

    /// Whether another strong handle currently exists. A hint for choosing
    /// between borrowing and consuming a value, never a uniqueness guarantee.
    #[inline]
    pub fn is_shared(&self) -> bool {
        Arc::strong_count(&self.0) > 1
    }

    pub fn into_inner(self) -> T
    where
        T: Clone,
    {
        Arc::unwrap_or_clone(self.0)
    }

    pub fn make_mut(&mut self) -> &mut T
    where
        T: Clone,
    {
        Arc::make_mut(&mut self.0)
    }
}

impl<T> Clone for Object<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> Deref for Object<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> PartialEq for Object<T> {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// An opaque value copied directly by the script runtime. Use for small
/// metadata views with cheap clones and value equality. Prefer [`Object`]
/// for service builders and other shared state.
#[derive(Clone, PartialEq)]
pub struct Inline<T>(pub T);

impl<T> Deref for Inline<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Type + Clone + PartialEq> Value for Inline<T> {
    type Raw = Val<Self>;

    fn name() -> String {
        T::NAME.into()
    }

    fn read(value: Self::Raw) -> Self {
        value.0
    }

    fn write(self) -> Self::Raw {
        Val(self)
    }
}

/// A network literal such as `192.0.2.0/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefix(inetnum::addr::Prefix);

impl Prefix {
    /// Test a single address using the literal's address family.
    pub fn contains(self, address: IpAddr) -> bool {
        self.0.contains(address)
    }

    /// True if every address in `other` belongs to this prefix.
    pub fn covers(self, other: Self) -> bool {
        self.0.covers(other.0)
    }

    pub fn into_parts(self) -> (IpAddr, u8) {
        self.0.addr_and_len()
    }
}

/// Register an opaque Rust type once for use across modules.
pub trait Type: Send + Sync + 'static {
    const NAME: &'static str;

    /// Native documentation for this type and its same-named methods.
    fn rust_path() -> Option<&'static str> {
        let path = std::any::type_name::<Self>();
        (path.starts_with("rama_")
            && !path.contains("::roto::")
            && path.rsplit("::").next() == Some(Self::NAME))
        .then_some(path)
    }
}

/// A shared script string. Passing it through a Rust binding preserves the
/// underlying UTF-8 bytes. Use `String` when you need an owned mutable buffer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Text(RotoString);

impl From<&str> for Text {
    fn from(value: &str) -> Self {
        Self(value.into())
    }
}

impl Deref for Text {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<[u8]> for Text {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl Value for Text {
    type Raw = RotoString;

    fn name() -> String {
        "String".into()
    }

    fn read(value: Self::Raw) -> Self {
        Self(value)
    }

    fn write(self) -> Self::Raw {
        self.0
    }
}

#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a supported Rama Roto value",
    note = "use (), bool, u8, u16, u32, u64, i32, String, Text, IpAddr, Prefix, Object<T>, Option<T> or Vec<T>"
)]
pub trait Value: Sized + 'static {
    fn name() -> String;

    type Raw: roto::value::Value + Clone;

    fn read(value: Self::Raw) -> Self;

    fn write(self) -> Self::Raw;
}

macro_rules! native {
    ($($t:ty),*) => {
        $(
            impl Value for $t {
                type Raw = Self;

                fn name() -> String {
                    stringify!($t).rsplit("::").next().unwrap_or_default().into()
                }

                fn read(value: Self) -> Self { value }

                fn write(self) -> Self { self }
            }
        )*
    };
}

native!((), bool, u8, u16, u32, u64, i32, std::net::IpAddr);

impl Value for Prefix {
    fn name() -> String {
        "Prefix".into()
    }

    type Raw = inetnum::addr::Prefix;

    fn read(v: Self::Raw) -> Self {
        Self(v)
    }

    fn write(self) -> Self::Raw {
        self.0
    }
}

impl Value for String {
    fn name() -> String {
        "String".into()
    }

    type Raw = RotoString;

    fn read(v: Self::Raw) -> Self {
        v.to_string()
    }

    fn write(self) -> Self::Raw {
        self.into()
    }
}

impl<T: Type> Value for Object<T> {
    fn name() -> String {
        T::NAME.into()
    }

    type Raw = Val<Self>;

    fn read(v: Self::Raw) -> Self {
        v.0
    }

    fn write(self) -> Self::Raw {
        Val(self)
    }
}

impl<T: Value> Value for Option<T> {
    fn name() -> String {
        format!("Optional[{}]", T::name())
    }

    type Raw = Option<T::Raw>;

    fn read(v: Self::Raw) -> Self {
        v.map(T::read)
    }

    fn write(self) -> Self::Raw {
        self.map(T::write)
    }
}

impl<T: Value> Value for Vec<T>
where
    <T::Raw as roto::value::Value>::Transformed: PartialEq,
{
    fn name() -> String {
        format!("List[{}]", T::name())
    }

    type Raw = List<T::Raw>;

    fn read(v: Self::Raw) -> Self {
        v.into_iter().map(T::read).collect()
    }

    fn write(self) -> Self::Raw {
        self.into_iter().map(T::write).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_keeps_the_script_buffer() {
        let raw = RotoString::from("a shared value");
        let text = Text::read(raw.clone());

        assert_eq!(text.as_ptr(), raw.as_ptr());
        assert_eq!(text.write().as_ptr(), raw.as_ptr());
    }
}
