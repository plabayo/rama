use super::DnsResponse;
use crate::wire::{
    CompleteMessage, CompleteMessageErrorKind, EncodeError, MessageHeader, RecordClass,
    ResponseCode,
};
use rama_core::bytes::Bytes;

impl DnsResponse {
    // A protected transaction, for example, cannot receive a locally
    // encoded unsigned error. Never fall back to forwarding the request.
    pub(super) fn from_encoded_reply(result: Result<Bytes, EncodeError>) -> Self {
        result.map_or(Self::NoResponse, Self::Reply)
    }

    pub(super) fn refuse(request: &CompleteMessage, recursion_available: bool) -> Self {
        Self::from_encoded_reply(
            request
                .error_response(ResponseCode::Refused)
                .with_recursion_available(recursion_available)
                .encode(),
        )
    }
}

// A complete parse is required even for local answers. A late transaction
// signature changes whether we can issue any unsigned response at all.
pub(super) fn admit(
    packet: &Bytes,
    recursion_available: bool,
) -> Result<CompleteMessage, DnsResponse> {
    // Do not decode unsolicited response sections on the request path.
    let Ok(header) = MessageHeader::parse(packet) else {
        return Err(DnsResponse::NoResponse);
    };
    if header.is_response() {
        return Err(DnsResponse::NoResponse);
    }

    let request = match CompleteMessage::parse_bytes(packet) {
        Ok(message) => message,
        Err(error) => {
            if matches!(
                error.kind(),
                CompleteMessageErrorKind::TooLong
                    | CompleteMessageErrorKind::SignaturePlacement
                    | CompleteMessageErrorKind::InvalidSignature
            ) || !header.permits_unsigned_error(packet)
            {
                return Err(DnsResponse::NoResponse);
            }
            return Err(DnsResponse::from_encoded_reply(
                header
                    .error_response(error.response_code())
                    .with_recursion_available(recursion_available)
                    .encode(),
            ));
        }
    };

    let error = |code| {
        DnsResponse::from_encoded_reply(
            request
                .error_response(code)
                .with_recursion_available(recursion_available)
                .encode(),
        )
    };
    if request.edns().is_some_and(|opt| opt.version() != 0) {
        return Err(error(ResponseCode::BADVERS));
    }
    // A real incremental transfer may include a Start of Authority
    // record in the authority section. Refuse it before the QUERY checks.
    let question = request.question();
    if question.is_some_and(|q| q.record_type().is_zone_transfer()) {
        return Err(DnsResponse::refuse(&request, recursion_available));
    }
    if !request.has_valid_query_sections() {
        return Err(error(ResponseCode::FormErr));
    }

    if question.is_some_and(|q| q.class() != RecordClass::IN) {
        return Err(DnsResponse::refuse(&request, recursion_available));
    }
    Ok(request)
}
