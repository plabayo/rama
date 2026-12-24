use crate::{HeaderMap, HeaderName, HeaderValue};
use rama_core::bytes::Bytes;
use rama_roto::{Object, Text};
use rama_utils::collections::smallvec::SmallVec;

// Roto can retain the original value across a method call. Copy only pending
// edits when a script branches. The accepted branch updates the native map once.
#[derive(Clone, Default, PartialEq)]
pub(super) struct Changes(Option<Object<HeaderEdits>>);

impl Changes {
    pub(super) fn edit(&mut self) -> &mut HeaderEdits {
        self.0
            .get_or_insert_with(|| Object::new(HeaderEdits::default()))
            .make_mut()
    }

    pub(super) fn add(&mut self, header: Object<HeaderEdits>) {
        if self.0.is_none() {
            self.0 = Some(header);
        } else {
            let edits = self.edit();
            edits.invalid |= header.invalid;
            edits.entries.extend(header.entries.iter().cloned());
        }
    }

    pub(super) fn invalid(&self) -> bool {
        self.0.as_ref().is_some_and(|e| e.invalid)
    }

    pub(super) fn get<'a>(
        &'a self,
        original: &'a HeaderMap,
        name: &str,
    ) -> Option<&'a HeaderValue> {
        match &self.0 {
            Some(edits) => edits.get(original, name),
            None => original.get(name),
        }
    }

    pub(super) fn apply(self, headers: &mut HeaderMap) {
        let Some(edits) = self.0 else {
            return;
        };

        // A prepared Header is shared with the script's constant pool. Copy
        // just the name and value directly into the map, bypassing a cloned
        // SmallVec and its iteration and destruction for this common case.
        if let [(name, Edit::Set(value))] = &edits.entries[..]
            && edits.is_shared()
        {
            headers.insert(name.clone(), value.clone());
            return;
        }

        edits.into_inner().apply(headers);
    }
}

#[derive(Clone, Default)]
pub(super) struct HeaderEdits {
    entries: SmallVec<[(HeaderName, Edit); 1]>,
    pub(super) invalid: bool,
}

#[derive(Clone)]
enum Edit {
    Set(HeaderValue),
    Append(HeaderValue),
    Remove,
}

impl HeaderEdits {
    pub(super) fn set(&mut self, name: &str, value: Text) {
        self.write(name, value, Edit::Set);
    }

    pub(super) fn append(&mut self, name: &str, value: Text) {
        self.write(name, value, Edit::Append);
    }

    fn write(&mut self, name: &str, value: Text, edit: fn(HeaderValue) -> Edit) {
        match (
            name.parse::<HeaderName>(),
            HeaderValue::from_maybe_shared(Bytes::from_owner(value)),
        ) {
            (Ok(name), Ok(value)) => self.entries.push((name, edit(value))),
            _ => self.invalid = true,
        }
    }

    pub(super) fn remove(&mut self, name: &str) {
        if let Ok(name) = name.parse::<HeaderName>() {
            self.entries.push((name, Edit::Remove));
        } else {
            self.invalid = true;
        }
    }

    pub(super) fn get<'a>(&'a self, original: &'a HeaderMap, key: &str) -> Option<&'a HeaderValue> {
        let mut appended = None;
        for (name, edit) in self.entries.iter().rev() {
            if name == key {
                match edit {
                    Edit::Set(value) => return Some(value),
                    Edit::Remove => return appended,
                    Edit::Append(value) => appended = Some(value),
                }
            }
        }
        original.get(key).or(appended)
    }

    pub(super) fn apply(self, headers: &mut HeaderMap) {
        for (name, value) in self.entries {
            match value {
                Edit::Set(value) => {
                    headers.insert(name, value);
                }
                Edit::Append(value) => {
                    headers.append(name, value);
                }
                Edit::Remove => {
                    headers.remove(name);
                }
            }
        }
    }
}
