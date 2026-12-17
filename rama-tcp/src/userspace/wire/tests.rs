use super::*;

#[test]
fn control_bits_round_trip_through_the_fixed_header() {
    // The wire layout can represent even combinations rejected by send policy.
    for value in 0..=u8::MAX {
        let header = Header {
            flags: Flags::from_bits(value).unwrap(),
            ..Header::default()
        };
        let mut bytes = [0; FIXED_LEN];
        header.write(&mut bytes, FIXED_LEN);
        assert_eq!(bytes[13], value);
        assert_eq!(Header::read(&bytes), (header, FIXED_LEN));
    }
}

#[test]
fn option_kinds_retain_unknown_values() {
    for value in 0..=u8::MAX {
        assert_eq!(u8::from(OptionKind::from(value)), value);
    }
    assert_eq!(OptionKind::from(253), OptionKind::Unknown(253));
}

#[test]
fn prepared_options_do_not_bypass_header_checks() {
    let options = PreparedOptions::established(crate::userspace::Layout::EMPTY, || (0, 0));
    let prefix = PseudoHeader::new([192, 0, 2, 1].into(), [192, 0, 2, 2].into()).unwrap();
    let mut out = [0xa5; FIXED_LEN];
    for header in [
        Header {
            flags: Flags::FIN | Flags::SYN,
            ..Header::default()
        },
        Header {
            reserved: 1,
            ..Header::default()
        },
    ] {
        assert_eq!(
            options.encode(header, &prefix, (&[], &[]), &mut out),
            Err(Error::Flags)
        );
        assert_eq!(out, [0xa5; FIXED_LEN]);
    }
}

#[test]
fn common_layouts_match_full_validation_after_every_byte_edit() {
    let policy = crate::userspace::Policy::default();
    for layout in [policy.syn.options, policy.ack.options] {
        let template = layout.bytes();
        let mut bytes = template.to_vec();
        for i in 0..bytes.len() {
            for value in 0..=u8::MAX {
                bytes[i] = value;
                for flags in [Flags::SYN, Flags::ACK, Flags::SYN | Flags::ACK, Flags::RST] {
                    assert_eq!(
                        options::validate(flags, &bytes),
                        options::validate_options(flags, &bytes)
                    );
                }
            }
            bytes[i] = template[i];
        }
    }

    let mut invalid = policy.syn.options.bytes().to_vec();
    invalid[2..4].fill(0);
    assert_eq!(options::validate(Flags::SYN, &invalid), Err(Error::Options));
}
