use crate::datagram::Datagram;
use crate::driver::streams::biremote::StreamBiRemoteH3;
use crate::driver::streams::biremote::StreamBiRemoteWT;
use crate::driver::streams::session::StreamSession;
use crate::driver::streams::uniremote::StreamUniRemoteWT;
use crate::driver::streams::Stream;
use crate::driver::utils::shared_result;
use crate::driver::utils::SharedResultGet;
use crate::driver::utils::SharedResultSet;
use crate::error::ApplicationClose;
use crate::error::SendDatagramError;
use crate::stream::OpeningBiStream;
use crate::stream::OpeningUniStream;
use crate::SessionId;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::sync::Mutex;
use tracing::debug;
use tracing::debug_span;
use tracing::instrument;
use tracing::trace;
use tracing::Instrument;
use wtransport_proto::capsule::capsules::CloseWebTransportSession;
use wtransport_proto::error::ErrorCode;
use wtransport_proto::frame::Frame;
use wtransport_proto::session::SessionRequest;
use wtransport_proto::settings::Settings;

#[derive(Clone, Debug)]
pub enum DriverError {
    Proto(ErrorCode),
    ApplicationClosed(ApplicationClose),
    LocallyClosed,
    NotConnected,
}

#[derive(Debug)]
struct CloseRequest {
    capsule: CloseWebTransportSession,
    _driver_keepalive: Arc<Driver>,
}

#[derive(Debug)]
pub struct Driver {
    quic_connection: quinn::Connection,
    ready_settings: Mutex<mpsc::Receiver<Settings>>,
    ready_sessions: Mutex<mpsc::Receiver<StreamSession>>,
    registered_sessions: mpsc::Sender<StreamSession>,
    close_requests: mpsc::Sender<CloseRequest>,
    ready_uni_wt_streams: Mutex<mpsc::Receiver<StreamUniRemoteWT>>,
    ready_bi_wt_streams: Mutex<mpsc::Receiver<StreamBiRemoteWT>>,
    ready_datagrams: Mutex<mpsc::Receiver<Datagram>>,
    driver_result: SharedResultGet<DriverError>,
}

impl Driver {
    pub fn init(quic_connection: quinn::Connection) -> Self {
        Self::start(quic_connection, None)
    }

    /// Starts the driver on a server connection still in its handshake (0.5-RTT).
    ///
    /// `handshake` is the future returned by [`quinn::Connecting::into_0rtt`].
    pub fn init_0rtt(
        quic_connection: quinn::Connection,
        handshake: quinn::ZeroRttAccepted,
    ) -> Self {
        Self::start(quic_connection, Some(handshake))
    }

    fn start(
        quic_connection: quinn::Connection,
        handshake: Option<quinn::ZeroRttAccepted>,
    ) -> Self {
        let ready_settings = mpsc::channel(1);
        let ready_sessions = mpsc::channel(1);
        let registered_sessions = mpsc::channel(1);
        let close_requests = mpsc::channel(1);
        let ready_uni_wt_streams = mpsc::channel(4);
        let ready_bi_wt_streams = mpsc::channel(1);
        let ready_datagrams = mpsc::channel(1);
        let driver_result = shared_result();

        tokio::spawn(
            worker::Worker::new(
                quic_connection.clone(),
                ready_settings.0,
                ready_sessions.0,
                ready_uni_wt_streams.0,
                ready_bi_wt_streams.0,
                ready_datagrams.0,
                driver_result.0,
            )
            .run(handshake, registered_sessions.1, close_requests.1)
            .instrument(debug_span!("Driver", quic_id = quic_connection.stable_id())),
        );

        Self {
            quic_connection,
            ready_settings: Mutex::new(ready_settings.1),
            ready_sessions: Mutex::new(ready_sessions.1),
            registered_sessions: registered_sessions.0,
            close_requests: close_requests.0,
            ready_uni_wt_streams: Mutex::new(ready_uni_wt_streams.1),
            ready_bi_wt_streams: Mutex::new(ready_bi_wt_streams.1),
            ready_datagrams: Mutex::new(ready_datagrams.1),
            driver_result: driver_result.1,
        }
    }

    pub fn close_session(self: &Arc<Self>, error_code: u32, reason: &str) {
        if let Ok(slot) = self.close_requests.try_reserve() {
            slot.send(CloseRequest {
                capsule: CloseWebTransportSession::new(error_code, reason),
                _driver_keepalive: self.clone(),
            });
        }
    }

    pub async fn accept_settings(&self) -> Result<Settings, DriverError> {
        let mut lock = self.ready_settings.lock().await;

        match lock.recv().await {
            Some(settings) => Ok(settings),
            None => Err(self.result().await),
        }
    }

    pub async fn accept_session(&self) -> Result<StreamSession, DriverError> {
        match self.ready_sessions.lock().await.recv().await {
            Some(session) => Ok(session),
            None => Err(self.result().await),
        }
    }

    pub async fn open_session(
        &self,
        session_request: SessionRequest,
    ) -> Result<StreamSession, DriverError> {
        let stream = Stream::open_bi(&self.quic_connection)
            .await
            .ok_or(DriverError::NotConnected)?
            .upgrade()
            .into_session(session_request);

        Ok(stream)
    }

    pub async fn register_session(&self, stream_session: StreamSession) -> Result<(), DriverError> {
        match self.registered_sessions.send(stream_session).await {
            Ok(()) => Ok(()),
            Err(_) => Err(self.result().await),
        }
    }

    pub async fn accept_uni(
        &self,
        session_id: SessionId,
    ) -> Result<StreamUniRemoteWT, DriverError> {
        let mut lock = self.ready_uni_wt_streams.lock().await;

        loop {
            let Some(stream) = lock.recv().await else {
                return Err(self.result().await);
            };

            if stream.session_id() == session_id {
                return Ok(stream);
            }

            debug!(
                "Discarding WT stream (stream_id: {}, session_id: {})",
                stream.id(),
                stream.session_id()
            );

            stream
                .into_stream()
                .stop(ErrorCode::BufferedStreamRejected.to_code())
                .expect("Stream not already stopped");
        }
    }

    pub async fn accept_bi(&self, session_id: SessionId) -> Result<StreamBiRemoteWT, DriverError> {
        let mut lock = self.ready_bi_wt_streams.lock().await;

        loop {
            let Some(stream) = lock.recv().await else {
                return Err(self.result().await);
            };

            if stream.session_id() == session_id {
                return Ok(stream);
            }

            debug!(
                "Discarding WT stream (stream_id: {}, session_id: {})",
                stream.id(),
                stream.session_id()
            );

            stream
                .into_stream()
                .1
                .stop(ErrorCode::BufferedStreamRejected.to_code())
                .expect("Stream not already stopped");
        }
    }

    pub async fn receive_datagram(&self, session_id: SessionId) -> Result<Datagram, DriverError> {
        let mut lock = self.ready_datagrams.lock().await;

        loop {
            let Some(datagram) = lock.recv().await else {
                return Err(self.result().await);
            };

            if datagram.session_id() == session_id {
                return Ok(datagram);
            }

            debug!(
                "Incoming datagram discarded (session_id: {})",
                datagram.session_id()
            );
        }
    }

    pub async fn open_uni(&self, session_id: SessionId) -> Result<OpeningUniStream, DriverError> {
        let quic_stream = Stream::open_uni(&self.quic_connection)
            .await
            .ok_or(DriverError::NotConnected)?;

        Ok(OpeningUniStream::new(session_id, quic_stream))
    }

    pub async fn open_bi(&self, session_id: SessionId) -> Result<OpeningBiStream, DriverError> {
        let quic_stream = Stream::open_bi(&self.quic_connection)
            .await
            .ok_or(DriverError::NotConnected)?;

        Ok(OpeningBiStream::new(session_id, quic_stream))
    }

    pub fn send_datagram(
        &self,
        session_id: SessionId,
        payload: &[u8],
    ) -> Result<(), SendDatagramError> {
        let quic_datagram = Datagram::write(session_id, payload).into_quic_bytes();

        match self.quic_connection.send_datagram(quic_datagram) {
            Ok(()) => Ok(()),
            Err(quinn::SendDatagramError::UnsupportedByPeer) => {
                Err(SendDatagramError::UnsupportedByPeer)
            }
            Err(quinn::SendDatagramError::Disabled) => {
                unreachable!()
            }

            Err(quinn::SendDatagramError::TooLarge) => Err(SendDatagramError::TooLarge),
            Err(quinn::SendDatagramError::ConnectionLost(_)) => {
                Err(SendDatagramError::NotConnected)
            }
        }
    }

    async fn result(&self) -> DriverError {
        match self.driver_result.result().await {
            Some(error) => error,
            None => panic!("Driver worker panic!"),
        }
    }
}

mod worker {
    use super::*;
    use crate::driver::streams::qpack::RemoteQPackDecStream;
    use crate::driver::streams::qpack::RemoteQPackEncStream;
    use crate::driver::streams::settings::LocalSettingsStream;
    use crate::driver::streams::settings::RemoteSettingsStream;
    use crate::driver::streams::unilocal::StreamUniLocalQuic;
    use crate::driver::streams::uniremote::StreamUniRemoteH3;
    use crate::driver::streams::ProtoReadError;
    use crate::driver::streams::ProtoWriteError;
    use std::pin::pin;
    use streams::connect;
    use tokio::task::JoinSet;
    use utils::varint_w2q;
    use wtransport_proto::frame::FrameKind;
    use wtransport_proto::headers::Headers;
    use wtransport_proto::session::HeadersParseError;
    use wtransport_proto::stream_header::StreamHeader;
    use wtransport_proto::stream_header::StreamKind;

    pub struct Worker {
        quic_connection: quinn::Connection,
        ready_settings: mpsc::Sender<Settings>,
        ready_sessions: mpsc::Sender<StreamSession>,
        ready_uni_wt_streams: mpsc::Sender<StreamUniRemoteWT>,
        ready_bi_wt_streams: mpsc::Sender<StreamBiRemoteWT>,
        ready_datagrams: mpsc::Sender<Datagram>,
        driver_result: SharedResultSet<DriverError>,
        local_settings_stream: LocalSettingsStream,
        remote_settings_stream: RemoteSettingsStream,
        remote_qpack_enc_stream: RemoteQPackEncStream,
        remote_qpack_dec_stream: RemoteQPackDecStream,
    }

    impl Worker {
        pub fn new(
            quic_connection: quinn::Connection,
            ready_settings: mpsc::Sender<Settings>,
            ready_sessions: mpsc::Sender<StreamSession>,
            ready_uni_wt_streams: mpsc::Sender<StreamUniRemoteWT>,
            ready_bi_wt_streams: mpsc::Sender<StreamBiRemoteWT>,
            ready_datagrams: mpsc::Sender<Datagram>,
            driver_result: SharedResultSet<DriverError>,
        ) -> Self {
            Self {
                quic_connection,
                ready_settings,
                ready_sessions,
                ready_uni_wt_streams,
                ready_bi_wt_streams,
                ready_datagrams,
                driver_result,
                local_settings_stream: LocalSettingsStream::empty(),
                remote_settings_stream: RemoteSettingsStream::empty(),
                remote_qpack_enc_stream: RemoteQPackEncStream::empty(),
                remote_qpack_dec_stream: RemoteQPackDecStream::empty(),
            }
        }

        pub(super) async fn run(
            mut self,
            handshake: Option<quinn::ZeroRttAccepted>,
            registration: mpsc::Receiver<StreamSession>,
            close_requests: mpsc::Receiver<CloseRequest>,
        ) {
            debug!("Started");

            let error = self
                .run_session(handshake, registration, close_requests)
                .await
                .expect_err("Worker must return an error");

            debug!("Ended with error: {:?}", error);

            match &error {
                DriverError::ApplicationClosed(_) | DriverError::LocallyClosed => {
                    // TODO Reset send sides of all streams with SessionGone error
                    self.quic_connection
                        .close(varint_w2q(ErrorCode::NoError.to_code()), b"");
                }
                DriverError::Proto(error_code) => {
                    self.quic_connection
                        .close(varint_w2q(error_code.to_code()), b"");
                }
                DriverError::NotConnected => (),
            }

            self.driver_result.set(error);
        }

        async fn run_session(
            &mut self,
            handshake: Option<quinn::ZeroRttAccepted>,
            mut registration: mpsc::Receiver<StreamSession>,
            mut close_requests: mpsc::Receiver<CloseRequest>,
        ) -> Result<(), DriverError> {
            let mut incoming = pin!(self.handle_incoming(handshake));

            let mut stream = tokio::select! {
                result = &mut incoming => return result,
                Some(stream) = registration.recv() => stream,
            };

            tokio::select! {
                result = incoming => result,
                error = connect::read_capsules(&mut stream) => Err(error),
                Some(request) = close_requests.recv() => {
                    close_requests.close();
                    connect::close(stream, request.capsule).await;
                    Err(DriverError::LocallyClosed)
                }
            }
        }

        async fn handle_incoming(
            &mut self,
            mut handshake: Option<quinn::ZeroRttAccepted>,
        ) -> Result<(), DriverError> {
            let mut remote_settings_watcher = self.remote_settings_stream.subscribe();
            let mut ready_uni_h3_streams = mpsc::channel(4);
            let mut ready_bi_h3_streams = mpsc::channel(1);

            let driver_result = self.driver_result.clone();

            tokio::select! {
                result = self.open_and_send_settings(&mut handshake) => result?,
                () = driver_result.closed() => return Err(DriverError::NotConnected),
            }

            // In 0.5-RTT only the SETTINGS go out early: nothing is read from the peer before the
            // handshake completes.
            if let Some(handshake) = handshake {
                tokio::select! {
                    _ = handshake => {}
                    () = driver_result.closed() => return Err(DriverError::NotConnected),
                }
            }

            let mut stream_tasks = JoinSet::new();

            loop {
                tokio::select! {
                    slot = ready_uni_h3_streams.0.clone().reserve_owned() => {
                        trace!("H3 uni queue capacity: {}", ready_uni_h3_streams.0.capacity());
                        stream_tasks.spawn(Self::accept_uni(
                            self.quic_connection.clone(),
                            slot.expect("Receiver cannot be dropped"),
                            self.ready_uni_wt_streams.clone(),
                        ));
                    }

                    slot = ready_bi_h3_streams.0.clone().reserve_owned() => {
                        trace!("H3 bi queue capacity: {}", ready_bi_h3_streams.0.capacity());
                        stream_tasks.spawn(Self::accept_bi(
                            self.quic_connection.clone(),
                            slot.expect("Receiver cannot be dropped"),
                            self.ready_bi_wt_streams.clone(),
                        ));
                    }

                    Some(result) = stream_tasks.join_next() => match result {
                        Ok(result) => result?,
                        Err(error) => tracing::error!("Incoming stream task failed: {error}"),
                    },

                    result = Self::accept_datagram(&self.quic_connection,
                                                   &self.ready_datagrams) => {
                        result?;
                    }

                    uni_h3_stream = ready_uni_h3_streams.1.recv() => {
                        let uni_h3_stream = uni_h3_stream.expect("Sender cannot be dropped")?;
                        self.handle_uni_h3_stream(uni_h3_stream)?;
                    }

                    bi_h3_stream = ready_bi_h3_streams.1.recv() => {
                        let (bi_h3_stream, first_frame) = bi_h3_stream.expect("Sender cannot be dropped")?;
                        self.handle_bi_h3_stream(bi_h3_stream, first_frame)?;
                    }

                    settings = remote_settings_watcher.accept_settings() => {
                        let settings = settings.expect("Channel cannot be dropped");
                        self.handle_remote_settings(settings)?;
                    }

                    error = Self::run_control_streams(&mut self.local_settings_stream,
                                                      &mut self.remote_settings_stream,
                                                      &mut self.remote_qpack_enc_stream,
                                                      &mut self.remote_qpack_dec_stream) => {
                        return Err(error);
                    }

                    () = self.driver_result.closed() => {
                        return Err(DriverError::NotConnected);
                    }
                }
            }
        }

        async fn open_and_send_settings(
            &mut self,
            handshake: &mut Option<quinn::ZeroRttAccepted>,
        ) -> Result<(), DriverError> {
            assert!(self.local_settings_stream.is_empty());

            let stream = match Self::open_control_stream(&self.quic_connection, handshake)
                .await
                .ok_or(DriverError::NotConnected)?
                .upgrade(StreamHeader::new_control())
                .await
            {
                Ok(h3_stream) => h3_stream,
                Err(ProtoWriteError::NotConnected) => return Err(DriverError::NotConnected),
                Err(ProtoWriteError::Stopped) => {
                    return Err(DriverError::Proto(ErrorCode::ClosedCriticalStream));
                }
            };

            self.local_settings_stream.set_stream(stream);
            self.local_settings_stream.send_settings().await
        }

        /// Opens the local control stream.
        ///
        /// In 0.5-RTT the peer's stream limits may not be known yet when the opener first runs,
        /// and quinn raises them from the peer's transport parameters without waking an opener
        /// that found none. So when the handshake completes first, a fresh opener is polled: a
        /// missed wake-up then costs the timing of a driver started after the handshake, never
        /// the control stream. `handshake` is left `None` once it has resolved.
        async fn open_control_stream(
            quic_connection: &quinn::Connection,
            handshake: &mut Option<quinn::ZeroRttAccepted>,
        ) -> Option<StreamUniLocalQuic> {
            if let Some(pending) = handshake {
                tokio::select! {
                    biased;
                    stream = Stream::open_uni(quic_connection) => return stream,
                    _ = pending => {}
                }
                *handshake = None;
            }

            Stream::open_uni(quic_connection).await
        }

        async fn accept_uni(
            quic_connection: quinn::Connection,
            h3_slot: mpsc::OwnedPermit<Result<StreamUniRemoteH3, DriverError>>,
            ready_uni_wt_streams: mpsc::Sender<StreamUniRemoteWT>,
        ) -> Result<(), DriverError> {
            let wt_slot = ready_uni_wt_streams
                .reserve()
                .await
                .map_err(|_| DriverError::NotConnected)?;

            let stream_quic = Stream::accept_uni(&quic_connection)
                .await
                .ok_or(DriverError::NotConnected)?;

            let stream_id = stream_quic.id();
            debug!("New incoming uni stream ({})", stream_id);

            async move {
                let stream_h3 = match stream_quic.upgrade().await {
                    Ok(stream_h3) => stream_h3,
                    Err(ProtoReadError::H3(error_code)) => {
                        h3_slot.send(Err(DriverError::Proto(error_code)));
                        return;
                    }
                    Err(ProtoReadError::IO(_)) => {
                        return;
                    }
                };

                let stream_kind = stream_h3.kind();
                debug!("Type: {:?}", stream_kind);

                if matches!(stream_kind, StreamKind::WebTransport) {
                    let stream_wt = stream_h3.upgrade();
                    wt_slot.send(stream_wt);
                } else {
                    h3_slot.send(Ok(stream_h3));
                }
            }
            .instrument(debug_span!("Stream", "id={}", stream_id))
            .await;

            Ok(())
        }

        async fn accept_bi(
            quic_connection: quinn::Connection,
            h3_slot: mpsc::OwnedPermit<Result<(StreamBiRemoteH3, Frame<'static>), DriverError>>,
            ready_bi_wt_streams: mpsc::Sender<StreamBiRemoteWT>,
        ) -> Result<(), DriverError> {
            let wt_slot = ready_bi_wt_streams
                .reserve()
                .await
                .map_err(|_| DriverError::NotConnected)?;

            let stream_quic = Stream::accept_bi(&quic_connection)
                .await
                .ok_or(DriverError::NotConnected)?;

            let stream_id = stream_quic.id();
            debug!("New incoming bi stream ({})", stream_id);

            async move {
                let mut stream_h3 = stream_quic.upgrade();

                let frame = loop {
                    match stream_h3.read_frame().await {
                        Ok(frame) => {
                            debug!("Frame kind: {:?}", frame.kind());
                            if !matches!(frame.kind(), FrameKind::Exercise(_)) {
                                break frame;
                            }
                        }
                        Err(ProtoReadError::H3(error_code)) => {
                            h3_slot.send(Err(DriverError::Proto(error_code)));
                            return;
                        }
                        Err(ProtoReadError::IO(_)) => {
                            return;
                        }
                    }
                };

                debug!("First frame: {:?}", frame);

                match frame.session_id() {
                    Some(session_id) => {
                        let stream_wt = stream_h3.upgrade(session_id);
                        wt_slot.send(stream_wt);
                    }
                    None => {
                        h3_slot.send(Ok((stream_h3, frame)));
                    }
                }
            }
            .instrument(debug_span!("Stream", "id={}", stream_id))
            .await;

            Ok(())
        }

        async fn accept_datagram(
            quic_connection: &quinn::Connection,
            ready_datagrams: &mpsc::Sender<Datagram>,
        ) -> Result<(), DriverError> {
            let slot = match ready_datagrams.reserve().await {
                Ok(slot) => slot,
                Err(mpsc::error::SendError(_)) => return Err(DriverError::NotConnected),
            };

            let quic_dgram = quic_connection
                .read_datagram()
                .await
                .map_err(|_| DriverError::NotConnected)?;

            let datagram = match Datagram::read(quic_dgram) {
                Ok(datagram) => datagram,
                Err(error_code) => return Err(DriverError::Proto(error_code)),
            };

            trace!(
                "New incoming datagram (session_id: {})",
                datagram.session_id()
            );

            slot.send(datagram);

            Ok(())
        }

        fn handle_uni_h3_stream(&mut self, stream: StreamUniRemoteH3) -> Result<(), DriverError> {
            match stream.kind() {
                StreamKind::Control => {
                    if !self.remote_settings_stream.is_empty() {
                        return Err(DriverError::Proto(ErrorCode::StreamCreation));
                    }

                    self.remote_settings_stream.set_stream(stream);
                }
                StreamKind::QPackEncoder => {
                    if !self.remote_qpack_enc_stream.is_empty() {
                        return Err(DriverError::Proto(ErrorCode::StreamCreation));
                    }

                    self.remote_qpack_enc_stream.set_stream(stream);
                }
                StreamKind::QPackDecoder => {
                    if !self.remote_qpack_dec_stream.is_empty() {
                        return Err(DriverError::Proto(ErrorCode::StreamCreation));
                    }

                    self.remote_qpack_dec_stream.set_stream(stream);
                }
                StreamKind::WebTransport => unreachable!(),
                StreamKind::Exercise(_) => {}
            }

            Ok(())
        }

        #[instrument(skip_all, name = "Stream", fields(id = %stream.id()))]
        fn handle_bi_h3_stream(
            &mut self,
            mut stream: StreamBiRemoteH3,
            first_frame: Frame<'static>,
        ) -> Result<(), DriverError> {
            match first_frame.kind() {
                FrameKind::Data => {
                    return Err(DriverError::Proto(ErrorCode::FrameUnexpected));
                }
                FrameKind::Headers => {
                    let headers = match Headers::with_frame(&first_frame) {
                        Ok(headers) => headers,
                        Err(error_code) => return Err(DriverError::Proto(error_code)),
                    };

                    debug!("Headers: {:?}", headers);

                    let stream_session = match SessionRequest::try_from(headers) {
                        Ok(session_request) => stream.into_session(session_request),
                        Err(HeadersParseError::MethodNotConnect) => {
                            stream
                                .stop(ErrorCode::RequestRejected.to_code())
                                .expect("Stream not already stopped");
                            return Ok(());
                        }
                        // TODO(biagio): we might have more granularity with errors
                        Err(_) => {
                            stream
                                .stop(ErrorCode::Message.to_code())
                                .expect("Stream not already stopped");
                            return Ok(());
                        }
                    };

                    match self.ready_sessions.try_send(stream_session) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(mut stream)) => {
                            debug!("Discarding session request: sessions queue is full");
                            stream
                                .stop(ErrorCode::RequestRejected.to_code())
                                .expect("Stream not already stopped");
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            return Err(DriverError::NotConnected)
                        }
                    }
                }
                FrameKind::Settings => {
                    return Err(DriverError::Proto(ErrorCode::FrameUnexpected));
                }
                FrameKind::WebTransport => unreachable!(),
                FrameKind::Exercise(_) => {}
            }

            Ok(())
        }

        async fn run_control_streams(
            local_settings: &mut LocalSettingsStream,
            remote_settings: &mut RemoteSettingsStream,
            remote_qpack_enc: &mut RemoteQPackEncStream,
            remote_qpack_dec: &mut RemoteQPackDecStream,
        ) -> DriverError {
            tokio::select! {
                error = local_settings.run() => error,
                error = remote_settings.run() => error,
                error = remote_qpack_enc.run() => error,
                error = remote_qpack_dec.run() => error,
            }
        }

        fn handle_remote_settings(&mut self, settings: Settings) -> Result<(), DriverError> {
            debug!("Received: {:?}", settings);

            match self.ready_settings.try_send(settings) {
                Ok(()) => Ok(()),
                Err(mpsc::error::TrySendError::Closed(_)) => Err(DriverError::NotConnected),
                Err(mpsc::error::TrySendError::Full(_)) => {
                    unreachable!("No more than 1 setting frame can be processed")
                }
            }
        }
    }
}

pub(crate) mod streams;
pub(crate) mod utils;
