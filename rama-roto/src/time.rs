use crate::{Inline, Library, RegistrationError, Type, value::Value};
use std::time::Duration;

impl Type for Duration {
    const NAME: &'static str = "Duration";
}

impl Value for Duration {
    type Raw = <Inline<Self> as Value>::Raw;

    fn name() -> String {
        Self::NAME.into()
    }

    fn read(value: Self::Raw) -> Self {
        Inline::<Self>::read(value).0
    }

    fn write(self) -> Self::Raw {
        Inline(self).write()
    }
}

impl Library {
    /// Register the shared time namespace once, even in a host with multiple protocols.
    pub fn register_time(&mut self) -> Result<(), RegistrationError> {
        if self.is_registered::<Duration>() {
            return Ok(());
        }
        self.register_inline::<Duration>("A span of time with explicit units.")?;
        crate::module!(
            self,
            time,
            "Construct durations for timeouts, intervals and rates.",
            {
                /// A duration in milliseconds.
                fn millis(count: u32) {
                    Duration::from_millis(count.into())
                }

                /// A duration in seconds.
                fn seconds(count: u32) {
                    Duration::from_secs(count.into())
                }

                /// A duration in minutes.
                fn minutes(count: u32) {
                    Duration::from_mins(count.into())
                }

                /// A duration in hours.
                fn hours(count: u32) {
                    Duration::from_hours(count.into())
                }
            }
        )
    }
}
