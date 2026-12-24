use crate::value::Value;
use rama_core::error::BoxError;
use roto::runtime::items;

#[diagnostic::on_unimplemented(
    message = "invalid Rama Roto function signature",
    note = "use at most seven parameters including the method receiver",
    note = "supported values are (), bool, u8, u16, u32, u64, i32, String, Text, IpAddr, Prefix, Object<T>, Option<T> and Vec<T>"
)]
pub trait Host<Args>: Sized {
    fn types(&self) -> (Vec<String>, String);

    fn bind(self, name: &str, params: Vec<&str>, doc: &str) -> Result<items::Function, BoxError>;
}

macro_rules! host {
    ($($a:ident:$v:ident),*) => {
        impl<F, R: Value, $($a: Value,)*> Host<($($a,)*)> for F
        where
            F: Fn($($a),*) -> R + Send + Sync + 'static,
        {
            fn types(&self) -> (Vec<String>, String) {
                (vec![$($a::name()),*], R::name())
            }

            fn bind(
                self, name: &str, params: Vec<&str>, doc: &str,
            ) -> Result<items::Function, BoxError> {
                Ok(items::Function::new(
                    name, doc, params,
                    move |$($v: $a::Raw),*| self($($a::read($v)),*).write(),
                    roto::location!(),
                ).map_err(|e| e.to_string())?)
            }
        }
    };
}

host!();
host!(A:a);
host!(A:a, B:b);
host!(A:a, B:b, C:c);
host!(A:a, B:b, C:c, D:d);
host!(A:a, B:b, C:c, D:d, E:e);
host!(A:a, B:b, C:c, D:d, E:e, G:g);
host!(A:a, B:b, C:c, D:d, E:e, G:g, H:h);
