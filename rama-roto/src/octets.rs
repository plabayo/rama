use crate::{Library, RegistrationError};
use rama_utils::octets;

impl Library {
    /// Register the shared byte-count helpers once across all host modules.
    pub fn register_octets(&mut self) -> Result<(), RegistrationError> {
        if self.reference().has_function("octets", "kib") {
            return Ok(());
        }

        crate::module!(
            self,
            octets,
            "Byte counts for limits, bursts and transfer rates. Traffic and body limits reject saturated counts.",
            {
                /// Convert kibibytes to bytes, saturating at the largest u64.
                #[rust = "rama::utils::octets::kib_u64"]
                fn kib(count: u64) {
                    octets::kib_u64(count)
                }

                /// Convert mebibytes to bytes, saturating at the largest u64.
                #[rust = "rama::utils::octets::mib_u64"]
                fn mib(count: u64) {
                    octets::mib_u64(count)
                }

                /// Convert gibibytes to bytes, saturating at the largest u64.
                #[rust = "rama::utils::octets::gib_u64"]
                fn gib(count: u64) {
                    octets::gib_u64(count)
                }
            }
        )
    }
}
