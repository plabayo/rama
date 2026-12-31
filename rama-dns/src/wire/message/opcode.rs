use rama_utils::macros::enums::enum_builder;

enum_builder! {
    /// The four-bit DNS operation field. All 16 values must round-trip,
    /// including unassigned operations in requests we cannot handle.
    ///
    /// The strict numeric representation rejects values above 15 even
    /// when constructed outside the header parser.
    #[non_exhaustive]
    @U8
    #[strict]
    pub enum OpCode {
        /// Standard query.
        Query => 0,
        /// Inverse query (obsolete).
        IQuery => 1,
        /// Server status request.
        Status => 2,
        /// Unassigned wire value 3.
        Unassigned3 => 3,
        /// Zone change notification.
        Notify => 4,
        /// Dynamic update.
        Update => 5,
        /// DNS Stateful Operations.
        Dso => 6,
        /// Unassigned wire value 7.
        Unassigned7 => 7,
        /// Unassigned wire value 8.
        Unassigned8 => 8,
        /// Unassigned wire value 9.
        Unassigned9 => 9,
        /// Unassigned wire value 10.
        Unassigned10 => 10,
        /// Unassigned wire value 11.
        Unassigned11 => 11,
        /// Unassigned wire value 12.
        Unassigned12 => 12,
        /// Unassigned wire value 13.
        Unassigned13 => 13,
        /// Unassigned wire value 14.
        Unassigned14 => 14,
        /// Unassigned wire value 15.
        Unassigned15 => 15,
    }
}

impl OpCode {
    /// Accept only values that fit the four-bit field.
    #[must_use]
    pub fn maybe_from_bits(value: u8) -> Option<Self> {
        Self::try_from(value).ok()
    }

    /// Unshifted wire value.
    #[must_use]
    pub const fn bits(self) -> u8 {
        // The cast follows declaration order. Keep the variants in wire
        // order so this const accessor agrees with the generated From impl.
        self as u8
    }
}
