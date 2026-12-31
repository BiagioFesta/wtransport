use crate::driver::streams::session::StreamSession;
use crate::driver::streams::ControlStreamFuture;
use crate::driver::streams::ProtoReadError;
use crate::driver::DriverError;
use crate::error::ApplicationClose;
use tracing::debug;
use wtransport_proto::bytes::IoReadError;
use wtransport_proto::capsule::capsules::CloseWebTransportSession;
use wtransport_proto::capsule::Capsule;
use wtransport_proto::capsule::CapsuleKind;
use wtransport_proto::error::ErrorCode;
use wtransport_proto::frame::FrameKind;
use wtransport_proto::varint::VarInt;

pub struct ConnectStream {
    reader: ControlStreamFuture,
}

impl ConnectStream {
    pub fn empty() -> Self {
        Self {
            reader: ControlStreamFuture::default(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.reader.is_empty()
    }

    pub fn set_stream(&mut self, stream: StreamSession) {
        self.reader.set(Self::read_capsules(stream));
    }

    pub async fn run(&mut self) -> DriverError {
        self.reader.run().await
    }

    async fn read_capsules(mut stream: StreamSession) -> DriverError {
        loop {
            return match stream.read_frame().await {
                Ok(frame) => {
                    if !matches!(frame.kind(), FrameKind::Data) {
                        debug!("Skipping non-data frame of kind {:?}", frame.kind());
                        continue;
                    }

                    let capsule = match Capsule::with_frame(&frame) {
                        Some(capsule)
                            if matches!(capsule.kind(), CapsuleKind::CloseWebTransportSession) =>
                        {
                            capsule
                        }
                        // Unknown capsule, skip it
                        _ => {
                            debug!(
                                "Unknown capsule of kind {:?} of {}B",
                                frame.kind(),
                                frame.payload().len()
                            );

                            continue;
                        }
                    };

                    let close_session = match CloseWebTransportSession::with_capsule(&capsule) {
                        Ok(close_session) => close_session,
                        Err(error_code) => return DriverError::Proto(error_code),
                    };

                    // reset right away to avoid receiving additional data which requires resetting with ErrorCode::Message.
                    stream.reset(ErrorCode::NoError.to_code());

                    DriverError::ApplicationClosed(ApplicationClose::new(
                        close_session.error_code(),
                        close_session
                            .reason()
                            .as_bytes()
                            .to_vec()
                            .into_boxed_slice(),
                    ))
                }
                Err(ProtoReadError::H3(error_code)) => DriverError::Proto(error_code),
                Err(ProtoReadError::IO(io_error)) => match io_error {
                    // Cleanly terminating a CONNECT stream without a CLOSE_WEBTRANSPORT_SESSION
                    // capsule SHALL be semantically equivalent to terminating it with a
                    // CLOSE_WEBTRANSPORT_SESSION capsule that has an error code of 0 and an empty error string.
                    IoReadError::ImmediateFin => DriverError::ApplicationClosed(
                        ApplicationClose::new(VarInt::from_u32(0), Box::new([])),
                    ),
                    IoReadError::UnexpectedFin | IoReadError::Reset => {
                        DriverError::Proto(ErrorCode::ClosedCriticalStream)
                    }
                    IoReadError::NotConnected => DriverError::NotConnected,
                },
            };
        }
    }
}
