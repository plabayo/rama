//! Encode HTTPS and SVCB (Service Binding) record data. Keep validated
//! parameters borrowed and merge only explicit address hint and ECH changes
//! in numeric key order. The target name is always emitted literally.

use super::{EncodeError, writer::Writer};
use crate::wire::{ServiceBinding, SvcParam, SvcParamKey, service_binding::valid_ech_config_list};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Default)]
pub(super) struct BindingChanges<'a> {
    ipv4: Option<Vec<Ipv4Addr>>,
    ipv6: Option<Vec<Ipv6Addr>>,
    ech: Ech<'a>,
}

#[derive(Default)]
enum Ech<'a> {
    #[default]
    Original,
    Remove,
    Publish(&'a [u8]),
}

impl<'a> BindingChanges<'a> {
    pub(super) fn unchanged(&self) -> bool {
        self.ipv4.is_none() && self.ipv6.is_none() && matches!(self.ech, Ech::Original)
    }

    pub(super) fn update_ech(
        &mut self,
        binding: &ServiceBinding,
        value: Option<&'a [u8]>,
    ) -> Result<(), EncodeError> {
        if binding.is_alias_mode() {
            return if value.is_some() {
                Err(EncodeError::AliasMode)
            } else {
                Ok(())
            };
        }
        self.ech = match value {
            value if value == binding.ech_config_list().map(AsRef::as_ref) => Ech::Original,
            Some(bytes) if valid_ech_config_list(bytes) => Ech::Publish(bytes),
            Some(_) => return Err(EncodeError::InvalidEch),
            None if binding.is_mandatory(SvcParamKey::Ech) => {
                return Err(EncodeError::Mandatory(SvcParamKey::Ech));
            }
            None => Ech::Remove,
        };
        Ok(())
    }

    pub(super) fn retain_hints(
        &mut self,
        binding: &ServiceBinding,
        mut keep: impl FnMut(IpAddr) -> bool,
    ) -> Result<(), EncodeError> {
        filter(&mut self.ipv4, binding.ipv4_hints(), |ip| {
            keep(IpAddr::V4(ip))
        });
        filter(&mut self.ipv6, binding.ipv6_hints(), |ip| {
            keep(IpAddr::V6(ip))
        });

        for (key, empty) in [
            (
                SvcParamKey::Ipv4Hint,
                self.ipv4.as_ref().is_some_and(Vec::is_empty),
            ),
            (
                SvcParamKey::Ipv6Hint,
                self.ipv6.as_ref().is_some_and(Vec::is_empty),
            ),
        ] {
            if empty && binding.is_mandatory(key) {
                return Err(EncodeError::Mandatory(key));
            }
        }
        Ok(())
    }
}

// Call the predicate exactly once per remaining hint. Only allocate a
// replacement list after the first rejection.
fn filter<T: Copy>(
    edited: &mut Option<Vec<T>>,
    original: Option<&[T]>,
    mut keep: impl FnMut(T) -> bool,
) {
    if let Some(list) = edited {
        list.retain(|&ip| keep(ip));
    } else if let Some(list) = original
        && let Some(index) = list.iter().position(|&ip| !keep(ip))
    {
        let mut retained = Vec::with_capacity(list.len() - 1);
        retained.extend_from_slice(&list[..index]);
        retained.extend(list[index + 1..].iter().copied().filter(|&ip| keep(ip)));
        *edited = Some(retained);
    }
}

impl Writer<'_> {
    pub(super) fn binding(
        &mut self,
        binding: &ServiceBinding,
        changes: &BindingChanges<'_>,
    ) -> Result<(), EncodeError> {
        self.word(binding.priority())?;
        // RFC 9460 §2.2 prohibits compression of TargetName.
        self.bytes(binding.target().as_wire())?;

        // Merge a new ECH parameter at its numeric position, including
        // before any unknown keys. Existing values are replaced in place.
        let mut insert = match changes.ech {
            Ech::Publish(bytes) => Some(bytes),
            _ => None,
        };
        for param in binding.params() {
            let key = param.key();
            if u16::from(key) >= u16::from(SvcParamKey::Ech)
                && let Some(bytes) = insert.take()
            {
                self.ech(bytes)?;
            }
            if key == SvcParamKey::Ech && !matches!(changes.ech, Ech::Original) {
                continue;
            }

            // An exhausted optional list disappears with its key and length.
            match param {
                SvcParam::Ipv4Hint(_) if changes.ipv4.as_ref().is_some_and(Vec::is_empty) => {
                    continue;
                }
                SvcParam::Ipv6Hint(_) if changes.ipv6.as_ref().is_some_and(Vec::is_empty) => {
                    continue;
                }
                _ => {}
            }
            self.word(key.into())?;
            self.sized(|out| out.param(param, changes))?;
        }
        if let Some(bytes) = insert {
            self.ech(bytes)?;
        }
        Ok(())
    }

    fn ech(&mut self, value: &[u8]) -> Result<(), EncodeError> {
        self.word(SvcParamKey::Ech.into())?;
        self.sized(|out| out.bytes(value))
    }

    fn param(&mut self, param: &SvcParam, changes: &BindingChanges<'_>) -> Result<(), EncodeError> {
        match param {
            SvcParam::Mandatory(keys) => keys.iter().try_for_each(|&key| self.word(key.into())),
            SvcParam::Alpn(list) => self.bytes(list.as_wire()),
            SvcParam::NoDefaultAlpn => Ok(()),
            SvcParam::Port(port) => self.word(*port),
            SvcParam::Ipv4Hint(list) => changes
                .ipv4
                .as_deref()
                .unwrap_or(list)
                .iter()
                .try_for_each(|ip| self.bytes(&ip.octets())),
            SvcParam::Ipv6Hint(list) => changes
                .ipv6
                .as_deref()
                .unwrap_or(list)
                .iter()
                .try_for_each(|ip| self.bytes(&ip.octets())),
            SvcParam::Ech(bytes) | SvcParam::Unknown { value: bytes, .. } => self.bytes(bytes),
        }
    }
}
