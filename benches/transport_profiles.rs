//! Compare the same bench with `--features ua,tcp,udp` and with
//! `ua-embed-profiles` added. Keep browser loading separate from fixture replay.

mod bench_alloc;

use divan::Bencher;
use rama::ua::profile::selection::database::UserAgentDatabase as Database;

fn main() {
    divan::main();
}

#[divan::bench]
fn empty(bencher: Bencher<'_, '_>) {
    bencher.bench_local(Database::default);
}

#[cfg(feature = "ua-embed-profiles")]
mod profiles {
    #![expect(clippy::unwrap_used, reason = "the fixture archive must be valid")]

    use super::{Bencher, Database};
    use divan::black_box;
    use rama::ua::profile::selection::database::transport::Selection;
    use rama::{
        extensions::Extensions,
        net::{
            ip::{io::PacketCapabilities, profile::Path},
            transport::replay::Mode,
        },
    };

    const SET: &[u8] = include_bytes!("../rama-ua/tests/transport_profiles/profiles.bin");

    #[divan::bench]
    fn load_browser_database(bencher: Bencher<'_, '_>) {
        bencher.bench_local(|| Database::try_embedded().unwrap());
    }

    #[divan::bench(sample_size = 1)]
    fn first_browser_database_index(bencher: Bencher<'_, '_>) {
        bencher
            .with_inputs(|| Database::try_embedded().unwrap())
            .bench_local_refs(|db| db.transport_variants().unwrap().count());
    }

    #[divan::bench]
    fn decode_fixture(bencher: Bencher<'_, '_>) {
        bencher.bench_local(|| Database::try_from_compiled(black_box(SET)).unwrap());
    }

    #[divan::bench]
    fn lookup_fixture(bencher: Bencher<'_, '_>) {
        let db = Database::try_from_compiled(SET).unwrap();
        let row = db
            .transport_variants()
            .unwrap()
            .find(|r| r.name.as_ref() == "near")
            .unwrap();
        bencher.bench_local(|| {
            db.select_transport(black_box(&row.key), black_box(&row.name))
                .unwrap()
        });
    }

    #[divan::bench]
    fn prepare_flow_from_fixture(bencher: Bencher<'_, '_>) {
        let db = Database::try_from_compiled(SET).unwrap();
        let row = db
            .transport_variants()
            .unwrap()
            .find(|r| r.name.as_ref() == "near")
            .unwrap();
        let path = Path {
            family: row.key.family,
            mtu: 1500,
            endpoint: PacketCapabilities::new(1500, 1, 1),
        };
        bencher.bench_local(|| {
            let ext = Extensions::new();
            db.select_transport(black_box(&row.key), black_box(&row.name))
                .unwrap()
                .publish(&ext)
                .unwrap();
            let prepared = Selection::of(&ext)
                .unwrap()
                .tcp()
                .unwrap()
                .prepare(path, Mode::Strict)
                .unwrap();
            (ext, prepared)
        });
    }
}
