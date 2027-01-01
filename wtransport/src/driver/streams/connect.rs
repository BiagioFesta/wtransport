use crate::driver::streams::session::StreamSession;
use crate::driver::streams::ProtoReadError;
use crate::driver::DriverError;
use crate::error::ApplicationClose;
use std::time::Duration;
use tokio::time::timeout;
use tracing::debug;
use wtransport_proto::bytes::IoReadError;
use wtransport_proto::capsule::capsules::CloseWebTransportSession;
use wtransport_proto::capsule::Capsule;
use wtransport_proto::capsule::CapsuleKind;
use wtransport_proto::error::ErrorCode;
use wtransport_proto::frame::FrameKind;

const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

pub async fn close(mut stream: StreamSession, capsule: CloseWebTransportSession) {
    let shutdown = async {
        if let Err(error) = stream.write_frame(capsule.generate_frame()).await {
            debug!(?error, "Failed to write close capsule");
            return;
        }

        stream.finish().await;
        stream.wait_for_peer_fin_or_reset().await;
    };

    if timeout(CLOSE_TIMEOUT, shutdown).await.is_err() {
        debug!("Timed out closing WebTransport session");
    }
}

fn peer_closed(capsule: CloseWebTransportSession) -> DriverError {
    DriverError::ApplicationClosed(ApplicationClose::new(
        capsule.error_code(),
        capsule.reason().as_bytes().into(),
    ))
}

pub async fn read_capsules(stream: &mut StreamSession) -> DriverError {
    loop {
        let frame = match stream.read_frame().await {
            Ok(frame) => frame,
            Err(ProtoReadError::H3(code)) => return DriverError::Proto(code),
            Err(ProtoReadError::IO(IoReadError::ImmediateFin)) => {
                return peer_closed(CloseWebTransportSession::new(0, ""));
            }
            Err(ProtoReadError::IO(IoReadError::NotConnected)) => return DriverError::NotConnected,
            Err(ProtoReadError::IO(IoReadError::UnexpectedFin | IoReadError::Reset)) => {
                return DriverError::Proto(ErrorCode::ClosedCriticalStream);
            }
        };

        if !matches!(frame.kind(), FrameKind::Data) {
            debug!(kind = ?frame.kind(), "Skipping non-DATA frame on CONNECT");
            continue;
        }

        let Some(capsule) = Capsule::with_frame(&frame) else {
            debug!("Skipping unknown or incomplete capsule on CONNECT");
            continue;
        };

        match capsule.kind() {
            CapsuleKind::CloseWebTransportSession => {
                let close = match CloseWebTransportSession::with_capsule(&capsule) {
                    Ok(close) => close,
                    Err(code) => return DriverError::Proto(code),
                };

                // Data after a close capsule would require an H3_MESSAGE_ERROR reset.
                stream.reset(ErrorCode::NoError.to_code());
                return peer_closed(close);
            }
        }
    }
}
