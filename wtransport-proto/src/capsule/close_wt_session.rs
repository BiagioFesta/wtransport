use crate::bytes::BytesWriter;
use crate::capsule::capsule_types::CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION;
use crate::capsule::Capsule;
use crate::capsule::CapsuleKind;
use crate::error::ErrorCode;
use crate::frame::Frame;
use crate::varint::VarInt;
use std::borrow::Cow;

/// Capsules for WebTransport session termination.
#[derive(Debug)]
pub struct CloseWebTransportSession {
    error_code: u32,
    reason: String,
}

impl CloseWebTransportSession {
    /// Maximum reason length in bytes.
    pub const MAX_REASON_LEN: usize = 1024;

    /// Creates a session close capsule.
    ///
    /// Truncates the reason at a UTF-8 character boundary to fit
    /// [`Self::MAX_REASON_LEN`] bytes.
    pub fn new<S>(error_code: u32, reason: S) -> Self
    where
        S: AsRef<str>,
    {
        let reason = reason.as_ref();
        let limit = reason.len().min(Self::MAX_REASON_LEN);

        let end = (0..=limit)
            .rfind(|&i| reason.is_char_boundary(i))
            .unwrap_or(0);

        Self {
            error_code,
            reason: reason[..end].to_owned(),
        }
    }

    /// Parses from [`Capsule`].
    ///
    /// # Panics
    ///
    /// Panics if `capsule` is not
    /// [`CloseWebTransportSession`](CapsuleKind::CloseWebTransportSession) type.
    pub fn with_capsule(capsule: &Capsule) -> Result<Self, ErrorCode> {
        assert!(matches!(
            capsule.kind(),
            CapsuleKind::CloseWebTransportSession
        ));

        let payload = capsule.payload();

        if payload.len() < 4 || payload.len() > 4 + Self::MAX_REASON_LEN {
            return Err(ErrorCode::Datagram);
        }

        let error_code =
            u32::from_be_bytes(payload[..4].try_into().expect("4B to u32 should succeed"));
        let reason = std::str::from_utf8(&payload[4..])
            .map_err(|_| ErrorCode::Datagram)?
            .to_string();

        Ok(Self { error_code, reason })
    }

    /// Generates a DATA [`Frame`] containing this capsule.
    pub fn generate_frame(&self) -> Frame<'static> {
        let kind = CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION;
        let code = self.error_code.to_be_bytes();
        let payload_len = code.len() + self.reason.len();
        let length = VarInt::try_from(payload_len as u64).expect("Close reason is bounded");

        let mut capsule = Vec::with_capacity(kind.size() + length.size() + payload_len);
        capsule.put_varint(kind).expect("Vec does not have EOF");
        capsule.put_varint(length).expect("Vec does not have EOF");
        capsule.extend_from_slice(&code);
        capsule.extend_from_slice(self.reason.as_bytes());

        Frame::new_data(Cow::Owned(capsule))
    }

    /// Returns the error code sent over this capsule.
    pub fn error_code(&self) -> VarInt {
        VarInt::from_u32(self.error_code)
    }

    /// Returns the reason sent over this capsule.
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_preserves_a_character_ending_at_the_byte_limit() {
        let reason = "é".repeat(CloseWebTransportSession::MAX_REASON_LEN / "é".len());
        let code = 0x0123_4567;

        let close = CloseWebTransportSession::new(code, format!("{reason}!"));
        let frame = close.generate_frame();
        let capsule = Capsule::with_frame(&frame).unwrap();
        let close = CloseWebTransportSession::with_capsule(&capsule).unwrap();

        assert_eq!(close.error_code(), VarInt::from_u32(code));
        assert_eq!(close.reason(), reason);
    }
}
