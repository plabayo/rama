use std::panic::catch_unwind;

use super::*;

const HOME: NonZeroU32 = NonZeroU32::new(23).unwrap();
const FOREIGN: NonZeroU32 = HOME.saturating_add(1);

thread_local! {
    static CURRENT: Cell<u32> = const { Cell::new(HOME.get()) };
    static FAIL_SET: Cell<Option<u32>> = const { Cell::new(None) };
    static REENTER_ON_SET: Cell<bool> = const { Cell::new(false) };
    static GETS: Cell<u32> = const { Cell::new(0) };
    static SETS: Cell<u32> = const { Cell::new(0) };
}

fn build<T>(target: Option<NonZeroU32>, open: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    with_compartment(
        || Ok((target, ())),
        || {
            GETS.set(GETS.get() + 1);
            CURRENT.get()
        },
        set,
        set,
        open,
    )
    .map(|(socket, ())| socket)
}

fn set(id: u32) -> io::Result<()> {
    SETS.set(SETS.get() + 1);
    if REENTER_ON_SET.get() {
        assert_nested_open_busy(None);
    }
    if FAIL_SET.get() == Some(id) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    CURRENT.set(id);
    Ok(())
}

fn assert_nested_open_busy(target: Option<NonZeroU32>) {
    let error = build::<()>(target, || panic!("nested socket open")).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
    assert!(error.get_ref().is_none());
}

#[test]
fn native_and_current_compartment_skip_switching() {
    assert_eq!(build(None, || Ok(CURRENT.get())).unwrap(), HOME.get());
    assert_eq!(GETS.get(), 0);
    assert_eq!(build(Some(HOME), || Ok(CURRENT.get())).unwrap(), HOME.get());
    assert_eq!(GETS.get(), 1);
    assert_eq!(SETS.get(), 0);
}

#[test]
fn failed_switch_skips_build_and_restore() {
    FAIL_SET.set(Some(FOREIGN.get()));
    let error = build::<()>(Some(FOREIGN), || panic!("build after failed switch")).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(CURRENT.get(), HOME.get());
    assert_eq!(SETS.get(), 1);
    assert_eq!(STATE.get(), State::Idle);
}

#[test]
fn nested_opens_fail_during_entry_creation_and_restore() {
    REENTER_ON_SET.set(true);
    build(Some(FOREIGN), || {
        assert_eq!(CURRENT.get(), FOREIGN.get());
        assert_nested_open_busy(None);
        assert_nested_open_busy(Some(FOREIGN.saturating_add(1)));
        Ok(())
    })
    .unwrap();
    assert_eq!(build(None, || Ok(CURRENT.get())).unwrap(), HOME.get());
    assert_eq!(GETS.get(), 1);
    assert_eq!(SETS.get(), 2);
}

#[test]
fn foreign_build_restores_on_success_and_error() {
    assert_eq!(
        build(Some(FOREIGN), || Ok(CURRENT.get())).unwrap(),
        FOREIGN.get()
    );
    assert_eq!(CURRENT.get(), HOME.get());

    let error = build(Some(FOREIGN), || -> io::Result<()> {
        assert_eq!(CURRENT.get(), FOREIGN.get());
        Err(io::ErrorKind::AddrNotAvailable.into())
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
    assert_eq!(CURRENT.get(), HOME.get());
    assert_eq!(SETS.get(), 4);

    FAIL_SET.set(Some(HOME.get()));
    let error = build::<()>(
        Some(FOREIGN),
        || Err(io::ErrorKind::AddrNotAvailable.into()),
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(STATE.get(), State::Owed(HOME.get()));
    FAIL_SET.set(None);
    assert_eq!(build(None, || Ok(CURRENT.get())).unwrap(), HOME.get());
}

#[test]
fn failed_restore_drops_socket_and_retries_before_native_build() {
    #[derive(Debug)]
    struct Opened<'a>(&'a Cell<bool>);

    impl Drop for Opened<'_> {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    let dropped = Cell::new(false);
    FAIL_SET.set(Some(HOME.get()));
    let error = build(Some(FOREIGN), || Ok(Opened(&dropped))).unwrap_err();
    assert!(dropped.get());
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(
        error
            .to_string()
            .contains("restore the calling thread's Windows network compartment")
    );
    assert_eq!(SETS.get(), 2);

    for _ in 0..2 {
        let error = with_compartment::<(), ()>(
            || panic!("validate before restoring home"),
            || panic!("read current compartment before restoring home"),
            |_| panic!("enter another compartment before restoring home"),
            set,
            || panic!("build before restoring home"),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(CURRENT.get(), FOREIGN.get());
        assert_eq!(STATE.get(), State::Owed(HOME.get()));
    }
    assert_eq!(GETS.get(), 1);
    assert_eq!(SETS.get(), 4);

    std::thread::spawn(|| {
        assert_eq!(build(None, || Ok(CURRENT.get())).unwrap(), HOME.get());
        assert_eq!(SETS.get(), 0);
    })
    .join()
    .unwrap();

    FAIL_SET.set(None);
    REENTER_ON_SET.set(true);
    assert_eq!(build(None, || Ok(CURRENT.get())).unwrap(), HOME.get());
    assert_eq!(STATE.get(), State::Idle);
    assert_eq!(SETS.get(), 5);
    build(None, || Ok(())).unwrap();
    assert_eq!(SETS.get(), 5);
}

#[test]
fn unwind_restores_or_records_debt() {
    for fail_restore in [false, true] {
        FAIL_SET.set(fail_restore.then_some(HOME.get()));
        let panic = catch_unwind(|| {
            build(Some(FOREIGN), || -> io::Result<()> {
                assert_eq!(CURRENT.get(), FOREIGN.get());
                panic!("interrupted build");
            })
        })
        .unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"interrupted build"));

        if fail_restore {
            assert_eq!(CURRENT.get(), FOREIGN.get());
            assert_eq!(STATE.get(), State::Owed(HOME.get()));
            FAIL_SET.set(None);
            assert_eq!(build(None, || Ok(CURRENT.get())).unwrap(), HOME.get());
        }
        assert_eq!(CURRENT.get(), HOME.get());
        assert_eq!(STATE.get(), State::Idle);
    }
}
