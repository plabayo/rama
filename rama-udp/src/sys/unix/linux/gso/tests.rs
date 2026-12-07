use super::*;

/// The kernel that introduced UDP GSO is the boundary itself: the
/// release before it is refused and that release is already accepted.
/// Getting this off by one either loses segmentation offload on every
/// 4.18 kernel or asks a 4.17 one for an option it does not have.
#[test]
fn gso_support_starts_at_the_kernel_release_that_added_it() {
    assert!(!supported_by_kernel_release("3.19.8"));
    assert!(!supported_by_kernel_release("4.17.19-generic"));
    assert!(supported_by_kernel_release("4.18.0-generic"));
    assert!(supported_by_kernel_release("6.8.0-59-generic"));
}

/// A release no version can be read from disables the feature rather
/// than assuming it is there, which would push the failure out to a
/// `sendmsg` the kernel cannot honour.
#[test]
fn a_kernel_release_that_cannot_be_read_disables_gso() {
    for release in ["", "linux", "6", "6.x", "-generic"] {
        assert!(
            !supported_by_kernel_release(release),
            "unreadable release {release:?}"
        );
    }
}

#[test]
fn parse_current_kernel_version_release_string() {
    let release = kernel_version_string().unwrap();
    KernelVersion::from_str(&release).unwrap();
}

#[test]
fn parse_kernel_version_release_string() {
    // These are made up for the test
    assert_eq!(
        KernelVersion::from_str("4.14"),
        Some(KernelVersion {
            version: 4,
            major_revision: 14
        })
    );
    assert_eq!(
        KernelVersion::from_str("4.18"),
        Some(KernelVersion {
            version: 4,
            major_revision: 18
        })
    );
    // These were seen in the wild
    assert_eq!(
        KernelVersion::from_str("4.14.186-27095505"),
        Some(KernelVersion {
            version: 4,
            major_revision: 14
        })
    );
    assert_eq!(
        KernelVersion::from_str("6.8.0-59-generic"),
        Some(KernelVersion {
            version: 6,
            major_revision: 8
        })
    );
}
