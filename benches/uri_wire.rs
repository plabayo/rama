#![expect(
    clippy::unwrap_used,
    reason = "bench: panic-on-error is the standard pattern for harnesses"
)]

use divan::black_box;
use rama::net::uri::Uri;

mod bench_alloc;

struct VecWriter<'a>(&'a mut Vec<u8>);

impl core::fmt::Write for VecWriter<'_> {
    fn write_str(&mut self, value: &str) -> core::fmt::Result {
        self.0.extend_from_slice(value.as_bytes());
        Ok(())
    }
}

fn main() {
    divan::main();
}

const URI_SHAPES: &[&str] = &[
    "http://proxy-target.example:8080/api/v1/items/123?include=metadata&format=json",
    "http://[2001:db8::8]:8080/resource?q=1",
    "http://proxy-target.example",
    "https://user:secret@proxy-target.example/a%2Fb?next=%2Fhome",
    "ftp://user:pw@example.org/f",
    "ftp://user%20name:p%2fw@example.org/f",
    "ftp://jöhn:p ass@example.org/f",
];

fn uri(shape: usize) -> Uri {
    URI_SHAPES[shape].parse().unwrap()
}

fn write_fmt_http_absolute_form(
    uri: &Uri,
    writer: &mut impl core::fmt::Write,
) -> core::fmt::Result {
    writer.write_str(uri.scheme().unwrap().as_str())?;
    writer.write_str(":")?;
    if let Some(authority) = uri.authority() {
        writer.write_str("//")?;
        authority.write_address_with_port(writer, uri.port())?;
    }
    if let Some(path) = uri.path().filter(|path| !path.is_empty()) {
        write!(writer, "{path}")?;
    } else {
        writer.write_str("/")?;
    }
    if let Some(query) = uri.query() {
        write!(writer, "?{query}")?;
    }
    Ok(())
}

/// HTTP/1 forward-proxy request-target hot path.
#[divan::bench(args = [0_usize, 1, 2, 3, 4, 5, 6], sample_count = 100)]
fn http_absolute_direct(bencher: divan::Bencher, shape: usize) {
    let uri = uri(shape);
    let mut output = Vec::with_capacity(128);
    bencher.bench_local(|| {
        output.clear();
        black_box(&uri)
            .write_http_absolute_form(&mut output)
            .unwrap();
        black_box(output.as_slice());
        output.len()
    });
}

/// Keep the escaped prefix identical so a late error exposes rescanning.
#[divan::bench(args = ["", " x", "%ZZ", "ö"], sample_count = 100)]
fn long_userinfo(bencher: divan::Bencher, suffix: &str) {
    let prefix = "user%20name:p%2fw".repeat(16);
    let uri = Uri::parse(format!("ftp://{prefix}{suffix}@example.org/f")).unwrap();
    let mut output = Vec::with_capacity(512);
    bencher.bench_local(|| {
        output.clear();
        black_box(&uri)
            .write_http_absolute_form(&mut output)
            .unwrap();
        black_box(output.as_slice());
        output.len()
    });
}

/// A formatter-based projection as baseline for the direct writer: identical
/// bytes, including stripping userinfo and normalizing an empty path to `/`.
#[divan::bench(args = [0_usize, 1, 2, 3], sample_count = 100)]
fn absolute_fmt_projection(bencher: divan::Bencher, shape: usize) {
    let uri = uri(shape);
    let mut output = Vec::with_capacity(128);
    bencher.bench_local(|| {
        output.clear();
        let mut writer = VecWriter(&mut output);
        write_fmt_http_absolute_form(black_box(&uri), &mut writer).unwrap();
        black_box(output.as_slice());
        output.len()
    });
}

mod form {
    use divan::black_box;
    use rama::net::codec::form;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Query<'a> {
        a: u32,
        b: Option<u32>,
        name: Option<&'a str>,
    }

    #[divan::bench(args = [
        "a=13",
        "a=13&b=42",
        "a=13&b=42&name=alice&d=4&e=5&f=6",
        "a=13&arg1=x&arg2=y&arg3=z",
    ])]
    fn query(input: &str) -> (u32, Option<u32>, Option<&str>) {
        let Query { a, b, name } = form::from_str(black_box(input)).unwrap();
        (a, b, name)
    }

    #[divan::bench(args = ["tag=one&%74ag=two", "name=Ada+L&city=S%C3%A3o"])]
    fn owned_fields(input: &str) -> std::collections::BTreeMap<String, Vec<String>> {
        form::from_str(black_box(input)).unwrap()
    }
}
