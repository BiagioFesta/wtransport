use crate::config::ClientConfig;
use crate::config::DnsResolver;
use crate::config::ServerConfig;
use crate::connection::Connection;
use crate::driver::streams::session::StreamSession;
use crate::driver::streams::ProtoReadError;
use crate::driver::streams::ProtoWriteError;
use crate::driver::utils::varint_w2q;
use crate::driver::Driver;
use crate::error::ConnectingError;
use crate::error::ConnectionError;
use crate::VarInt;
use quinn::TokioRuntime;
use std::collections::HashMap;
use std::future::Future;
use std::future::IntoFuture;
use std::net::SocketAddr;
use std::net::SocketAddrV4;
use std::net::SocketAddrV6;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::task::Context;
use std::task::Poll;
use std::time::Duration;
use tokio::sync::OwnedSemaphorePermit;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::debug;
use url::Host;
use url::Url;
use wtransport_proto::error::ErrorCode;
use wtransport_proto::frame::FrameKind;
use wtransport_proto::headers::Headers;
use wtransport_proto::session::ReservedHeader;
use wtransport_proto::session::SessionRequest as SessionRequestProto;
use wtransport_proto::session::SessionResponse as SessionResponseProto;

/// Helper structure for Endpoint types.
pub mod endpoint_side {
    use super::*;

    /// Type of endpoint accepting multiple WebTransport connections.
    ///
    /// Use [`Endpoint::server`] to create and server-endpoint.
    pub struct Server {
        pub(super) pending_session_slots: Arc<Semaphore>,
        pub(super) session_establishment_timeout: Duration,
        pub(super) runtime_handle: tokio::runtime::Handle,
    }

    /// Type of endpoint opening a WebTransport connection.
    ///
    /// Use [`Endpoint::client`] to create and client-endpoint.
    pub struct Client {
        pub(super) dns_resolver: Arc<dyn DnsResolver + Send + Sync>,
    }
}

/// Entrypoint for creating client or server connections.
///
/// A single endpoint can be used to accept or connect multiple connections.
/// Each endpoint internally binds an UDP socket.
///
/// # Server
/// Use [`Endpoint::server`] for creating a server-side endpoint.
/// Afterwards use the method [`Endpoint::accept`] for awaiting on incoming session request.
///
/// ```no_run
/// # use anyhow::Result;
/// # use wtransport::ServerConfig;
/// # use wtransport::Identity;
/// use wtransport::Endpoint;
///
/// # async fn run() -> Result<()> {
/// # let config = ServerConfig::builder()
/// #       .with_bind_default(4433)
/// #       .with_identity(Identity::self_signed(["doc"]).unwrap())
/// #       .build();
/// let server = Endpoint::server(config)?;
/// loop {
///     let incoming_session = server.accept().await;
///     // Spawn task that handles client incoming session...
/// }
/// # Ok(())
/// # }
/// ```
///
/// # Client
/// Use [`Endpoint::client`] for creating a client-side endpoint and use [`Endpoint::connect`]
/// to connect to a server specifying the URL.
///
/// ```no_run
/// # use anyhow::Result;
/// use wtransport::ClientConfig;
/// use wtransport::Endpoint;
///
/// # async fn run() -> Result<()> {
/// let connection = Endpoint::client(ClientConfig::default())?
///     .connect("https://localhost:4433")
///     .await?;
/// # Ok(())
/// # }
/// ```
pub struct Endpoint<Side> {
    endpoint: quinn::Endpoint,
    side: Side,
}

impl<Side> Endpoint<Side> {
    /// Closes all of this endpoint's connections immediately and cease accepting new connections.
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        self.endpoint.close(varint_w2q(error_code), reason);
    }

    /// Waits for all connections on the endpoint to be cleanly shut down.
    pub async fn wait_idle(&self) {
        self.endpoint.wait_idle().await;
    }

    /// Gets the local [`SocketAddr`] the underlying socket is bound to.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Get the number of connections that are currently open.
    pub fn open_connections(&self) -> usize {
        self.endpoint.open_connections()
    }
}

impl Endpoint<endpoint_side::Server> {
    /// Creates a server endpoint.
    ///
    /// Returns [`std::io::ErrorKind::InvalidInput`] if the pending session limit is zero or above
    /// the supported maximum, or the session establishment timeout is unrepresentable. Automatic
    /// expiry cleanup requires the endpoint's Tokio runtime to keep running.
    pub fn server(server_config: ServerConfig) -> std::io::Result<Self> {
        let endpoint_config = server_config.endpoint_config;
        let quic_config = server_config.quic_config;
        let session_establishment_timeout = server_config.session_establishment_timeout;
        let max_pending_sessions = server_config.max_pending_sessions;

        if max_pending_sessions == 0 || max_pending_sessions > Semaphore::MAX_PERMITS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "max_pending_sessions must be between 1 and Semaphore::MAX_PERMITS",
            ));
        }

        if Instant::now()
            .checked_add(session_establishment_timeout)
            .is_none()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "session_establishment_timeout is not representable",
            ));
        }

        let runtime_handle = tokio::runtime::Handle::current();
        let socket = server_config.bind_address_config.bind_socket()?;
        let runtime = Arc::new(TokioRuntime);

        let endpoint = quinn::Endpoint::new(endpoint_config, Some(quic_config), socket, runtime)?;

        Ok(Self {
            endpoint,
            side: endpoint_side::Server {
                pending_session_slots: Arc::new(Semaphore::new(max_pending_sessions)),
                session_establishment_timeout,
                runtime_handle,
            },
        })
    }

    /// Returns the next incoming connection attempt.
    ///
    /// The endpoint enforces its pending session limit and deadline after accepting. Excess
    /// connections are refused immediately. Unpolled handles and futures expire automatically at
    /// the deadline. Quinn separately bounds attempts waiting for this call; no deadline applies
    /// to packet arrival. Once a [`SessionRequest`] is returned, the application owns the accept
    /// or reject decision.
    pub async fn accept(&self) -> IncomingSession {
        loop {
            let quic_incoming = self
                .endpoint
                .accept()
                .await
                .expect("Endpoint cannot be closed");

            match Arc::clone(&self.side.pending_session_slots).try_acquire_owned() {
                Ok(pending_session_permit) => {
                    let remote_address = quic_incoming.remote_address();
                    let remote_address_validated = quic_incoming.remote_address_validated();

                    let now = Instant::now();
                    let Some(establishment_deadline) =
                        now.checked_add(self.side.session_establishment_timeout)
                    else {
                        drop(pending_session_permit);
                        quic_incoming.refuse();
                        tokio::task::yield_now().await;
                        continue;
                    };

                    let pending = PendingSession {
                        _permit: pending_session_permit,
                        state: PendingSessionState::Incoming(Box::new(quic_incoming)),
                    };
                    let attempt = SessionEstablishment::new(
                        pending,
                        establishment_deadline,
                        &self.side.runtime_handle,
                    );

                    debug!("New incoming QUIC connection");
                    return IncomingSession {
                        attempt,
                        remote_address,
                        remote_address_validated,
                    };
                }
                Err(_) => {
                    debug!("Refusing incoming connection: pending session limit reached");
                    quic_incoming.refuse();
                    tokio::task::yield_now().await;
                }
            }
        }
    }

    /// Reloads the server configuration.
    ///
    /// Refreshes TLS and QUIC settings without disrupting existing connections. Reload preserves
    /// both the session establishment timeout and the pending session limit.
    ///
    /// # Arguments
    ///
    /// * `server_config` - The new configuration for the server.
    /// * `rebind` - A boolean indicating whether the server should rebind its socket.
    ///   If `true`, the server will bind to a new socket with the provided configuration.
    ///   If `false`, the bind address configuration will be ignored.
    pub fn reload_config(&self, server_config: ServerConfig, rebind: bool) -> std::io::Result<()> {
        if rebind {
            let socket = server_config.bind_address_config.bind_socket()?;
            self.endpoint.rebind(socket)?;
        }

        let quic_config = server_config.quic_config;
        self.endpoint.set_server_config(Some(quic_config));

        Ok(())
    }
}

impl Endpoint<endpoint_side::Client> {
    /// Constructs a *client* endpoint.
    pub fn client(client_config: ClientConfig) -> std::io::Result<Self> {
        let endpoint_config = client_config.endpoint_config;
        let quic_config = client_config.quic_config;
        let socket = client_config.bind_address_config.bind_socket()?;
        let runtime = Arc::new(TokioRuntime);

        let mut endpoint = quinn::Endpoint::new(endpoint_config, None, socket, runtime)?;

        endpoint.set_default_client_config(quic_config);

        Ok(Self {
            endpoint,
            side: endpoint_side::Client {
                dns_resolver: client_config.dns_resolver,
            },
        })
    }

    /// Establishes a WebTransport connection to a specified URL.
    ///
    /// This method initiates a WebTransport connection to the specified URL.
    /// It validates the URL, and performs necessary steps to establish a secure connection.
    ///
    /// # Arguments
    ///
    /// * `options` - Connection options specifying the URL and additional headers.
    ///   It can be simply an [URL](https://en.wikipedia.org/wiki/URL) string representing
    ///   the WebTransport endpoint to connect to. It must have an `https` scheme.
    ///   The URL can specify either an IP address or a hostname.
    ///   When specifying a hostname, the method will internally perform DNS resolution,
    ///   configured with
    ///   [`ClientConfigBuilder::dns_resolver`](crate::config::ClientConfigBuilder::dns_resolver).
    ///
    /// # Examples
    ///
    /// Connect using a URL with a hostname (DNS resolution is performed):
    ///
    /// ```no_run
    /// # use anyhow::Result;
    /// # use wtransport::endpoint::endpoint_side::Client;
    /// # async fn example(endpoint: wtransport::Endpoint<Client>) -> Result<()> {
    /// let url = "https://example.com:4433/webtransport";
    /// let connection = endpoint.connect(url).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Connect using a URL with an IP address:
    ///
    /// ```no_run
    /// # use anyhow::Result;
    /// # use wtransport::endpoint::endpoint_side::Client;
    /// # async fn example(endpoint: wtransport::Endpoint<Client>) -> Result<()> {
    /// let url = "https://127.0.0.1:4343/webtransport";
    /// let connection = endpoint.connect(url).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Connect adding an additional header:
    ///
    /// ```no_run
    /// # use anyhow::Result;
    /// # use wtransport::endpoint::endpoint_side::Client;
    /// # use wtransport::endpoint::ConnectOptions;
    /// # async fn example(endpoint: wtransport::Endpoint<Client>) -> Result<()> {
    /// let options = ConnectOptions::builder("https://example.com:4433/webtransport")
    ///     .add_header("Authorization", "AuthToken")
    ///     .build();
    /// let connection = endpoint.connect(options).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn connect<O>(&self, options: O) -> Result<Connection, ConnectingError>
    where
        O: IntoConnectOptions,
    {
        let options = options.into_options();

        let url = Url::parse(&options.url)
            .map_err(|parse_error| ConnectingError::InvalidUrl(parse_error.to_string()))?;

        if url.scheme() != "https" {
            return Err(ConnectingError::InvalidUrl(
                "WebTransport URL scheme must be 'https'".to_string(),
            ));
        }

        let host = url.host().expect("https scheme must have an host");
        let port = url.port().unwrap_or(443);

        let (socket_address, server_name) = match host {
            Host::Domain(domain) => {
                let socket_address = self
                    .side
                    .dns_resolver
                    .resolve(&format!("{domain}:{port}"))
                    .await
                    .map_err(ConnectingError::DnsLookup)?
                    .ok_or(ConnectingError::DnsNotFound)?;

                (socket_address, domain.to_string())
            }
            Host::Ipv4(address) => {
                let socket_address = SocketAddr::V4(SocketAddrV4::new(address, port));
                (socket_address, address.to_string())
            }
            Host::Ipv6(address) => {
                let socket_address = SocketAddr::V6(SocketAddrV6::new(address, port, 0, 0));
                (socket_address, address.to_string())
            }
        };

        let quic_connection = self
            .endpoint
            .connect(socket_address, &server_name)
            .map_err(ConnectingError::with_connect_error)?
            .await
            .map_err(|connection_error| {
                ConnectingError::ConnectionError(connection_error.into())
            })?;

        let driver = Driver::init(quic_connection.clone());

        let _settings = driver.accept_settings().await.map_err(|driver_error| {
            ConnectingError::ConnectionError(ConnectionError::with_driver_error(
                driver_error,
                &quic_connection,
            ))
        })?;

        // TODO(biagio): validate settings

        let mut session_request_proto =
            SessionRequestProto::new(url.as_ref()).expect("Url has been already validate");

        for (k, v) in options.additional_headers {
            session_request_proto
                .insert(k.clone(), v)
                .map_err(|ReservedHeader| ConnectingError::ReservedHeader(k))?;
        }

        let mut stream_session = match driver.open_session(session_request_proto).await {
            Ok(stream_session) => stream_session,
            Err(driver_error) => {
                return Err(ConnectingError::ConnectionError(
                    ConnectionError::with_driver_error(driver_error, &quic_connection),
                ))
            }
        };

        let session_id = stream_session.session_id();

        match stream_session
            .write_frame(stream_session.request().headers().generate_frame())
            .await
        {
            Ok(()) => {}
            Err(ProtoWriteError::Stopped) => {
                return Err(ConnectingError::SessionRejected);
            }
            Err(ProtoWriteError::NotConnected) => {
                return Err(ConnectingError::with_no_connection(&quic_connection));
            }
        }

        let frame = loop {
            let frame = match stream_session.read_frame().await {
                Ok(frame) => frame,
                Err(ProtoReadError::H3(error_code)) => {
                    quic_connection.close(varint_w2q(error_code.to_code()), b"");
                    return Err(ConnectingError::ConnectionError(
                        ConnectionError::local_h3_error(error_code),
                    ));
                }
                Err(ProtoReadError::IO(_io_error)) => {
                    return Err(ConnectingError::with_no_connection(&quic_connection));
                }
            };

            if let FrameKind::Exercise(_) = frame.kind() {
                continue;
            }
            break frame;
        };

        if !matches!(frame.kind(), FrameKind::Headers) {
            quic_connection.close(varint_w2q(ErrorCode::FrameUnexpected.to_code()), b"");
            return Err(ConnectingError::ConnectionError(
                ConnectionError::local_h3_error(ErrorCode::FrameUnexpected),
            ));
        }

        let headers = match Headers::with_frame(&frame) {
            Ok(headers) => headers,
            Err(error_code) => {
                quic_connection.close(varint_w2q(error_code.to_code()), b"");
                return Err(ConnectingError::ConnectionError(
                    ConnectionError::local_h3_error(error_code),
                ));
            }
        };

        let Ok(session_response) = SessionResponseProto::try_from(headers) else {
            quic_connection.close(varint_w2q(ErrorCode::Message.to_code()), b"");
            return Err(ConnectingError::ConnectionError(
                ConnectionError::local_h3_error(ErrorCode::Message),
            ));
        };

        if session_response.code().is_successful() {
            match driver.register_session(stream_session).await {
                Ok(()) => {}
                Err(driver_error) => {
                    return Err(ConnectingError::ConnectionError(
                        ConnectionError::with_driver_error(driver_error, &quic_connection),
                    ))
                }
            }
        } else {
            return Err(ConnectingError::SessionRejected);
        }

        Ok(Connection::new(
            quic_connection,
            driver,
            session_id,
            Some(session_response),
        ))
    }
}

/// Options for establishing a client WebTransport connection.
///
/// Used in [`Endpoint::connect`].
///
/// # Examples
///
/// ```no_run
/// # use anyhow::Result;
/// # use wtransport::endpoint::endpoint_side::Client;
/// # use wtransport::endpoint::ConnectOptions;
/// # async fn example(endpoint: wtransport::Endpoint<Client>) -> Result<()> {
/// let options = ConnectOptions::builder("https://example.com:4433/webtransport")
///     .add_header("Authorization", "AuthToken")
///     .build();
/// let connection = endpoint.connect(options).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct ConnectOptions {
    url: String,
    additional_headers: HashMap<String, String>,
}

impl ConnectOptions {
    /// Creates a new `ConnectOptions` using a builder pattern.
    ///
    /// # Arguments
    ///
    /// * `url` - A [URL](https://en.wikipedia.org/wiki/URL) string representing the WebTransport
    ///   endpoint to connect to. It must have an `https` scheme.
    ///   The URL can specify either an IP address or a hostname.
    ///   When specifying a hostname, the method will internally perform DNS resolution,
    ///   configured with
    ///   [`ClientConfigBuilder::dns_resolver`](crate::config::ClientConfigBuilder::dns_resolver).
    pub fn builder<S>(url: S) -> ConnectRequestBuilder
    where
        S: ToString,
    {
        ConnectRequestBuilder {
            url: url.to_string(),
            additional_headers: Default::default(),
        }
    }

    /// Gets the URL which this will connect to.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Gets the additional headers that will be passed when connecting.
    pub fn additional_headers(&self) -> &HashMap<String, String> {
        &self.additional_headers
    }
}

/// A trait for converting types into `ConnectOptions`.
pub trait IntoConnectOptions {
    /// Perform value-to-value conversion into [`ConnectOptions`].
    fn into_options(self) -> ConnectOptions;
}

/// A builder for [`ConnectOptions`].
///
/// See [`ConnectOptions::builder`].
pub struct ConnectRequestBuilder {
    url: String,
    additional_headers: HashMap<String, String>,
}

impl ConnectRequestBuilder {
    /// Adds a header to the connection options.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use wtransport::endpoint::ConnectOptions;
    ///
    /// let options = ConnectOptions::builder("https://example.com:4433/webtransport")
    ///     .add_header("Authorization", "AuthToken")
    ///     .build();
    /// ```
    pub fn add_header<K, V>(mut self, key: K, value: V) -> Self
    where
        K: ToString,
        V: ToString,
    {
        self.additional_headers
            .insert(key.to_string(), value.to_string());
        self
    }

    /// Constructs the [`ConnectOptions`] from the builder configuration.
    pub fn build(self) -> ConnectOptions {
        ConnectOptions {
            url: self.url,
            additional_headers: self.additional_headers,
        }
    }
}

impl IntoConnectOptions for ConnectRequestBuilder {
    fn into_options(self) -> ConnectOptions {
        self.build()
    }
}

impl IntoConnectOptions for ConnectOptions {
    fn into_options(self) -> ConnectOptions {
        self
    }
}

impl<S> IntoConnectOptions for S
where
    S: ToString,
{
    fn into_options(self) -> ConnectOptions {
        ConnectOptions::builder(self).build()
    }
}

type DynFutureIncomingSession =
    dyn Future<Output = Result<SessionRequest, ConnectionError>> + Send + Sync;

struct PendingSession {
    _permit: OwnedSemaphorePermit,
    state: PendingSessionState,
}

enum PendingSessionState {
    Incoming(Box<quinn::Incoming>),
    Establishing(IncomingSessionFuture),
}

struct SessionEstablishment {
    pending: Arc<Mutex<Option<PendingSession>>>,
    timer: JoinHandle<()>,
    deadline: Instant,
}

impl SessionEstablishment {
    fn new(
        pending: PendingSession,
        deadline: Instant,
        runtime_handle: &tokio::runtime::Handle,
    ) -> Self {
        let pending = Arc::new(Mutex::new(Some(pending)));
        let weak = Arc::downgrade(&pending);
        let timer = runtime_handle.spawn(async move {
            tokio::time::sleep_until(deadline).await;

            let Some(pending) = weak.upgrade() else {
                return;
            };

            let resources = pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();

            drop(resources);
        });

        Self {
            pending,
            timer,
            deadline,
        }
    }

    fn take_pending(&self) -> Option<PendingSession> {
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();

        self.timer.abort();
        pending
    }

    fn expire(&self) -> Poll<Result<SessionRequest, ConnectionError>> {
        let _pending = self.take_pending();

        Poll::Ready(Err(ConnectionError::TimedOut))
    }
}

impl Drop for SessionEstablishment {
    fn drop(&mut self) {
        let _pending = self.take_pending();
    }
}

/// Represents a pending incoming session.
///
/// Holds one pending session slot and its absolute deadline. Endpoint admissions expire
/// automatically even while unpolled. Expiry refuses the connection. Dropping the handle or
/// calling [`retry`](Self::retry), [`refuse`](Self::refuse), or [`ignore`](Self::ignore) releases
/// the slot. Retry, refuse, and ignore do nothing after expiry.
pub struct IncomingSession {
    attempt: SessionEstablishment,
    remote_address: SocketAddr,
    remote_address_validated: bool,
}

impl IncomingSession {
    /// The peer's UDP address.
    pub fn remote_address(&self) -> SocketAddr {
        self.remote_address
    }

    /// Whether the socket address that is initiating this connection has been validated.
    ///
    /// This means that the sender of the initial packet has proved that they can receive traffic
    /// sent to `self.remote_address()`.
    pub fn remote_address_validated(&self) -> bool {
        self.remote_address_validated
    }

    fn into_incoming(self) -> Option<quinn::Incoming> {
        if Instant::now() >= self.attempt.deadline {
            return None;
        }

        let PendingSession { state, .. } = self.attempt.take_pending()?;

        match state {
            PendingSessionState::Incoming(incoming) => Some(*incoming),
            PendingSessionState::Establishing(_) => unreachable!(),
        }
    }

    /// Respond with a retry packet, requiring the client to retry with address validation
    ///
    /// # Panics
    ///
    /// If `remote_address_validated()` is true.
    pub fn retry(self) {
        if let Some(incoming) = self.into_incoming() {
            incoming.retry().expect("remote address already verified");
        }
    }

    /// Reject this incoming connection attempt.
    pub fn refuse(self) {
        if let Some(incoming) = self.into_incoming() {
            incoming.refuse();
        }
    }

    /// Ignore this incoming connection attempt, not sending any packet in response.
    pub fn ignore(self) {
        if let Some(incoming) = self.into_incoming() {
            incoming.ignore();
        }
    }
}

impl IntoFuture for IncomingSession {
    type IntoFuture = IncomingSessionFuture;
    type Output = Result<SessionRequest, ConnectionError>;

    fn into_future(self) -> Self::IntoFuture {
        let IncomingSession { attempt, .. } = self;

        IncomingSessionFuture(Box::pin(attempt))
    }
}

/// Represents a pending session establishment.
///
/// Endpoint-created futures expire automatically even while unpolled or parked. Once a
/// [`SessionRequest`] is returned, the application decides whether to accept or reject it.
///
/// Once the client's `ClientHello` has been processed, the server sends its HTTP/3 SETTINGS
/// without waiting for the handshake to complete (0.5-RTT data), so that the client can send
/// its session request one round trip sooner. Nothing is read from the client before the
/// handshake completes.
pub struct IncomingSessionFuture(Pin<Box<DynFutureIncomingSession>>);

impl IncomingSessionFuture {
    /// Creates a future from [`quinn::Incoming`].
    ///
    /// The returned future resolves to a [`SessionRequest`] once the QUIC connection
    /// is established and the WebTransport session has been accepted.
    ///
    /// This standalone path bypasses endpoint limits and automatic expiry.
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    pub fn with_quic_incoming(quic_incoming: quinn::Incoming) -> Self {
        Self::new(quic_incoming)
    }

    /// Creates a future from [`quinn::Connecting`].
    ///
    /// This is useful when a [`quinn::Connecting`] is already available and needs to be
    /// driven to completion to accept an incoming WebTransport session.
    ///
    /// The returned future resolves to a [`SessionRequest`] once the QUIC connection
    /// is established and the WebTransport session has been accepted.
    ///
    /// This standalone path bypasses endpoint limits and automatic expiry.
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    pub fn with_quic_connecting(quic_connecting: quinn::Connecting) -> Self {
        Self(Box::pin(Self::accept_connecting(quic_connecting)))
    }

    fn new(quic_incoming: quinn::Incoming) -> Self {
        Self(Box::pin(async move {
            Self::accept_connecting(quic_incoming.accept()?).await
        }))
    }

    /// Starts the HTTP/3 driver as soon as the client's whole `ClientHello` has been processed,
    /// so that the server's SETTINGS leave with its first flight (0.5-RTT).
    ///
    /// A client must not send its extended CONNECT before it has the server's SETTINGS, so a
    /// driver started only once the handshake completes costs every session one round trip.
    ///
    /// quinn takes the client's transport parameters, and so its stream limits, in the step in
    /// which rustls writes the `ServerHello` and picks the ALPN. But it signals the handshake
    /// data as soon as rustls knows the SNI, and a `ClientHello` that draws a
    /// `HelloRetryRequest` and carries SNI makes it signal one round trip before that step. Such
    /// a connection keeps the driver started after the handshake.
    async fn accept_connecting(
        mut quic_connecting: quinn::Connecting,
    ) -> Result<SessionRequest, ConnectionError> {
        if protocol_negotiated(quic_connecting.handshake_data().await?) {
            match quic_connecting.into_0rtt() {
                Ok((quic_connection, handshake)) => {
                    return Self::accept(quic_connection, Some(handshake)).await;
                }
                Err(connecting) => quic_connecting = connecting,
            }
        }

        Self::accept(quic_connecting.await?, None).await
    }

    async fn accept(
        quic_connection: quinn::Connection,
        handshake: Option<quinn::ZeroRttAccepted>,
    ) -> Result<SessionRequest, ConnectionError> {
        let driver = match handshake {
            Some(handshake) => Driver::init_0rtt(quic_connection.clone(), handshake),
            None => Driver::init(quic_connection.clone()),
        };

        let _settings = driver.accept_settings().await.map_err(|driver_error| {
            ConnectionError::with_driver_error(driver_error, &quic_connection)
        })?;

        // TODO(biagio): validate settings

        let stream_session = driver.accept_session().await.map_err(|driver_error| {
            ConnectionError::with_driver_error(driver_error, &quic_connection)
        })?;

        Ok(SessionRequest::new(quic_connection, driver, stream_session))
    }
}

/// Whether rustls has picked the application protocol, which it does as it writes the
/// `ServerHello`: quinn applies the peer's transport parameters in that same step.
fn protocol_negotiated(handshake_data: Box<dyn std::any::Any>) -> bool {
    handshake_data
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .is_ok_and(|handshake_data| handshake_data.protocol.is_some())
}

impl Future for IncomingSessionFuture {
    type Output = Result<SessionRequest, ConnectionError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Future::poll(self.0.as_mut(), cx)
    }
}

impl Future for SessionEstablishment {
    type Output = Result<SessionRequest, ConnectionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        if Instant::now() >= this.deadline {
            return this.expire();
        }

        if Pin::new(&mut this.timer).poll(cx).is_ready() {
            return this.expire();
        }

        let mut pending_guard = this
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(mut pending) = pending_guard.take() else {
            drop(pending_guard);

            return this.expire();
        };

        let mut future = match pending.state {
            PendingSessionState::Incoming(incoming) => IncomingSessionFuture::new(*incoming),
            PendingSessionState::Establishing(future) => future,
        };

        let result = Pin::new(&mut future).poll(cx);

        match result {
            Poll::Pending => {
                pending.state = PendingSessionState::Establishing(future);
                *pending_guard = Some(pending);
                Poll::Pending
            }
            Poll::Ready(result) => {
                drop(pending_guard);
                this.timer.abort();

                if Instant::now() >= this.deadline {
                    return Poll::Ready(Err(ConnectionError::TimedOut));
                }

                Poll::Ready(result)
            }
        }
    }
}

/// A incoming client session request.
///
/// Server should use methods [`accept`](Self::accept), [`forbidden`](Self::forbidden),
/// or [`not_found`](Self::not_found) in order to validate or reject the client request.
pub struct SessionRequest {
    quic_connection: quinn::Connection,
    driver: Driver,
    stream_session: StreamSession,
}

impl SessionRequest {
    pub(crate) fn new(
        quic_connection: quinn::Connection,
        driver: Driver,
        stream_session: StreamSession,
    ) -> Self {
        Self {
            quic_connection,
            driver,
            stream_session,
        }
    }

    /// Returns the peer's UDP address.
    ///
    /// **Note**: as QUIC supports migration, remote address may change
    /// during connection. Furthermore, when IPv6 support is enabled, IPv4
    /// addresses may be mapped to IPv6.
    #[inline(always)]
    pub fn remote_address(&self) -> SocketAddr {
        self.quic_connection.remote_address()
    }

    /// Returns the `:authority` field of the request.
    pub fn authority(&self) -> &str {
        self.stream_session.request().authority()
    }

    /// Returns the `:path` field of the request.
    pub fn path(&self) -> &str {
        self.stream_session.request().path()
    }

    /// Returns the `origin` field of the request if present.
    pub fn origin(&self) -> Option<&str> {
        self.stream_session.request().origin()
    }

    /// Returns the `user-agent` field of the request if present.
    pub fn user_agent(&self) -> Option<&str> {
        self.stream_session.request().user_agent()
    }

    /// Returns all header fields associated with the request.
    pub fn headers(&self) -> &HashMap<String, String> {
        self.stream_session.request().headers().as_ref()
    }

    /// Accepts the client request with headers.
    pub async fn accept_with_headers<I, K, V>(
        self,
        headers: I,
    ) -> Result<Connection, ConnectionError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.accept_impl(
            headers
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        )
        .await
    }

    /// Accepts the client request and it establishes the WebTransport session.
    pub async fn accept(self) -> Result<Connection, ConnectionError> {
        self.accept_impl(HashMap::new()).await
    }

    /// Rejects the client request by replying with `403` status code.
    pub async fn forbidden(self) {
        self.reject(SessionResponseProto::forbidden()).await;
    }

    /// Rejects the client request by replying with `404` status code.
    pub async fn not_found(self) {
        self.reject(SessionResponseProto::not_found()).await;
    }

    /// Rejects the client request by replying with `429` status code.
    pub async fn too_many_requests(self) {
        self.reject(SessionResponseProto::too_many_requests()).await;
    }

    async fn accept_impl(
        mut self,
        headers: HashMap<String, String>,
    ) -> Result<Connection, ConnectionError> {
        let mut response = SessionResponseProto::ok();

        for (key, value) in headers {
            response.add(key, value);
        }

        self.send_response(response).await?;

        let session_id = self.stream_session.session_id();

        self.driver
            .register_session(self.stream_session)
            .await
            .map_err(|driver_error| {
                ConnectionError::with_driver_error(driver_error, &self.quic_connection)
            })?;

        Ok(Connection::new(
            self.quic_connection,
            self.driver,
            session_id,
            None,
        ))
    }

    async fn reject(mut self, response: SessionResponseProto) {
        let _ = self.send_response(response).await;
        self.stream_session.finish().await;
    }

    async fn send_response(
        &mut self,
        response: SessionResponseProto,
    ) -> Result<(), ConnectionError> {
        let frame = response.headers().generate_frame();

        match self.stream_session.write_frame(frame).await {
            Ok(()) => Ok(()),
            Err(ProtoWriteError::NotConnected) => {
                Err(ConnectionError::no_connect(&self.quic_connection))
            }
            Err(ProtoWriteError::Stopped) => {
                self.quic_connection
                    .close(varint_w2q(ErrorCode::ClosedCriticalStream.to_code()), b"");

                Err(ConnectionError::local_h3_error(
                    ErrorCode::ClosedCriticalStream,
                ))
            }
        }
    }
}

#[cfg(all(test, feature = "self-signed"))]
mod tests {
    use super::*;
    use crate::config::DnsLookupFuture;
    use crate::driver::streams::connect;
    use crate::driver::streams::settings::RemoteSettingsStream;
    use crate::driver::streams::Stream;
    use crate::driver::DriverError;
    use crate::tls::client::build_default_tls_config;
    use crate::tls::client::ServerHashVerification;
    use crate::tls::Identity;
    use crate::tls::Sha256Digest;
    use rustls::pki_types::CertificateDer;
    use rustls::RootCertStore;
    use std::net::IpAddr;
    use std::net::Ipv4Addr;
    use std::time::Duration;
    use tokio::net::UdpSocket;
    use tokio::time::timeout as io_timeout;
    use wtransport_proto::settings::SettingId;

    #[tokio::test]
    async fn dropping_driver_with_incomplete_stream_closes_quic_connection() {
        let (server, client) = quic_connection_pair(quinn::TransportConfig::default()).await;
        let driver = Driver::init(server);

        let mut incomplete = client.open_uni().await.unwrap();
        incomplete.write_all(&[0x40]).await.unwrap();

        // SETTINGS on a later stream proves the driver accepted the incomplete one.
        let mut control = client.open_uni().await.unwrap();
        control.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
        driver.accept_settings().await.unwrap();
        assert!(client.close_reason().is_none());

        drop(driver);
        assert!(matches!(
            client.closed().await,
            quinn::ConnectionError::ApplicationClosed(_)
        ));
    }

    #[tokio::test]
    async fn client_can_read_connect_response_headers() {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let hash = identity.certificate_chain().as_slice()[0].hash();
        let loopback = SocketAddr::from(([127, 0, 0, 1], 0));

        let mut config = ServerConfig::builder()
            .with_bind_address(loopback)
            .with_identity(identity)
            .build();

        config.set_session_establishment_timeout(Duration::from_millis(300));
        config.set_max_pending_sessions(1);

        let server = Endpoint::server(config).unwrap();

        let client = Endpoint::client(
            ClientConfig::builder()
                .with_bind_address(loopback)
                .with_server_certificate_hashes([hash])
                .build(),
        )
        .unwrap();

        let url = format!("https://{}", server.local_addr().unwrap());

        for expected in [Some("example"), None] {
            let accept = async {
                let request = server.accept().await.await.unwrap();
                match expected {
                    Some(value) => request.accept_with_headers([("x-session-id", value)]).await,
                    None => request.accept().await,
                }
            };
            let (server_connection, client_connection) =
                tokio::time::timeout(Duration::from_secs(5), async {
                    tokio::join!(accept, client.connect(url.as_str()))
                })
                .await
                .unwrap();

            let server_connection = server_connection.unwrap();
            assert!(server_connection.response_headers().is_none());
            assert_eq!(server.side.pending_session_slots.available_permits(), 1);

            let client_connection = client_connection.unwrap();
            let headers = client_connection.response_headers().unwrap();
            assert_eq!(headers.get(":status").map(String::as_str), Some("200"));
            assert_eq!(headers.get("x-session-id").map(String::as_str), expected);

            tokio::time::pause();
            tokio::time::advance(Duration::from_millis(600)).await;
            tokio::time::resume();

            let datagram = io_timeout(utils::IO_TIMEOUT, async {
                client_connection.send_datagram(b"ok").unwrap();
                server_connection.receive_datagram().await
            })
            .await
            .unwrap()
            .unwrap();
            assert_eq!(datagram.payload().as_ref(), b"ok");
        }
    }

    /// Connects a plain QUIC client to a server [`Endpoint`], returning the server's and
    /// the client's side of the connection.
    async fn quic_connection_pair(
        transport_config: quinn::TransportConfig,
    ) -> (quinn::Connection, quinn::Connection) {
        let identity = Identity::self_signed(["localhost"]).unwrap();

        let mut root_store = RootCertStore::empty();
        for certificate in identity.certificate_chain().as_slice() {
            root_store
                .add(CertificateDer::from(certificate.der().to_vec()))
                .unwrap();
        }

        let server = Endpoint::server(
            ServerConfig::builder()
                .with_bind_address(SocketAddr::from(([127, 0, 0, 1], 0)))
                .with_identity(identity)
                .build(),
        )
        .unwrap();
        let server_address = server.local_addr().unwrap();

        let tls_config = build_default_tls_config(Arc::new(root_store), None);
        let mut client_config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls_config).unwrap(),
        ));
        client_config.transport_config(Arc::new(transport_config));

        let mut client = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        client.set_default_client_config(client_config);

        let connecting = client.connect(server_address, "localhost").unwrap();
        let quic_connection = server
            .accept()
            .await
            .into_incoming()
            .unwrap()
            .await
            .unwrap();
        let client_connection = connecting.await.unwrap();

        (quic_connection, client_connection)
    }

    #[tokio::test]
    async fn dropping_driver_before_settings_closes_quic_connection() {
        let mut transport_config = quinn::TransportConfig::default();
        transport_config.max_concurrent_uni_streams(0u32.into());
        transport_config.keep_alive_interval(Some(Duration::from_millis(200)));
        let (quic_connection, client_connection) = quic_connection_pair(transport_config).await;

        let driver = Driver::init(quic_connection.clone());
        drop(driver);
        drop(quic_connection);

        assert!(
            tokio::time::timeout(Duration::from_secs(5), client_connection.closed())
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn connect_resumes_close_capsule_after_cancelled_read() {
        let (server, client) = quic_connection_pair(quinn::TransportConfig::default()).await;

        // DATA carrying CLOSE_WEBTRANSPORT_SESSION with code 42 and reason "ok".
        let frame = [0x00, 9, 0x68, 0x43, 6, 0, 0, 0, 42, b'o', b'k'];
        for split in 1..frame.len() {
            let (mut send, _recv) = client.open_bi().await.unwrap();
            send.write_all(&frame[..split]).await.unwrap();

            let stream = Stream::accept_bi(&server).await.unwrap().upgrade();
            let request = SessionRequestProto::new("https://localhost/").unwrap();
            let mut session = stream.into_session(request);
            let mut capsule_read = std::pin::pin!(connect::read_capsules(&mut session));

            tokio::select! {
                biased;
                error = &mut capsule_read => panic!("unexpected close at byte {split}: {error:?}"),
                () = std::future::ready(()) => {}
            }

            send.write_all(&frame[split..]).await.unwrap();
            send.finish().unwrap();

            let DriverError::ApplicationClosed(close) = capsule_read.await else {
                panic!("expected application close at split {split}");
            };
            assert_eq!(close.code(), VarInt::from_u32(42));
            assert_eq!(close.reason(), b"ok");
        }
    }

    #[tokio::test]
    async fn control_resumes_settings_after_cancelled_read() {
        let (server, client) = quic_connection_pair(quinn::TransportConfig::default()).await;

        // Control stream and SETTINGS header. The payload alone looks like empty HEADERS.
        let mut send = client.open_uni().await.unwrap();
        send.write_all(&[0x00, 0x04, 0x02]).await.unwrap();

        let stream = Stream::accept_uni(&server)
            .await
            .unwrap()
            .upgrade()
            .await
            .unwrap();
        let mut control = RemoteSettingsStream::empty();
        let mut watcher = control.subscribe();
        control.set_stream(stream);

        tokio::select! {
            biased;
            error = control.run() => panic!("unexpected close before payload: {error:?}"),
            () = std::future::ready(()) => {}
        }

        send.write_all(&[0x01, 0x00]).await.unwrap();

        let settings = tokio::select! {
            error = control.run() => panic!("unexpected close: {error:?}"),
            settings = watcher.accept_settings() => settings.unwrap(),
            () = tokio::time::sleep(Duration::from_secs(5)) => panic!("missing SETTINGS"),
        };

        assert_eq!(
            settings.get(SettingId::QPackMaxTableCapacity),
            Some(VarInt::from_u32(0))
        );
    }

    #[tokio::test]
    async fn establishment_timeout_closes_stalled_pre_settings_connection() {
        let (server, address, client) =
            utils::setup_server_and_quic_client(Duration::from_millis(500), 1);

        let connecting = client.connect(address, "localhost").unwrap();

        let (result, client_connection) = io_timeout(utils::IO_TIMEOUT, async {
            tokio::join!(async { server.accept().await.await }, async {
                connecting.await.unwrap()
            })
        })
        .await
        .unwrap();

        assert!(matches!(result, Err(ConnectionError::TimedOut)));
        assert!(io_timeout(utils::IO_TIMEOUT, client_connection.closed())
            .await
            .is_ok());
        assert_eq!(server.side.pending_session_slots.available_permits(), 1);
    }

    #[tokio::test]
    async fn establishment_timeout_closes_settings_only_connection_with_keepalive() {
        let (server, address, client) =
            utils::setup_server_and_quic_client(Duration::from_millis(500), 1);

        let connecting = client.connect(address, "localhost").unwrap();

        let (result, (client_connection, _control)) = io_timeout(utils::IO_TIMEOUT, async {
            tokio::join!(async { server.accept().await.await }, async {
                let connection = connecting.await.unwrap();
                let mut control = connection.open_uni().await.unwrap();
                control.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
                (connection, control)
            })
        })
        .await
        .unwrap();

        assert!(matches!(result, Err(ConnectionError::TimedOut)));
        assert!(io_timeout(utils::IO_TIMEOUT, client_connection.closed())
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn pending_session_limit_refuses_excess_connection() {
        let (server, address, client) = utils::setup_server_and_quic_client(utils::IO_TIMEOUT, 1);

        let _first = client.connect(address, "localhost").unwrap();
        let first_incoming = io_timeout(utils::IO_TIMEOUT, server.accept())
            .await
            .unwrap();

        assert_eq!(server.side.pending_session_slots.available_permits(), 0);

        let excess = client.connect(address, "localhost").unwrap();

        let excess_result = tokio::select! {
            result = excess => result,
            _ = server.accept() => panic!("accepted above limit"),
            _ = tokio::time::sleep(utils::IO_TIMEOUT) => panic!("timeout waiting for refusal"),
        };

        assert!(matches!(
            excess_result,
            Err(quinn::ConnectionError::ConnectionClosed(close))
                if close.error_code == quinn::TransportErrorCode::CONNECTION_REFUSED
        ));

        drop(first_incoming);
        assert_eq!(server.side.pending_session_slots.available_permits(), 1);
    }

    #[tokio::test]
    async fn establishment_error_releases_pending_session_slot() {
        let (server, address, client) = utils::setup_server_and_quic_client(utils::IO_TIMEOUT, 1);

        let connecting = client.connect(address, "localhost").unwrap();

        let (result, _connection) = io_timeout(utils::IO_TIMEOUT, async {
            tokio::join!(async { server.accept().await.await }, async {
                let connection = connecting.await.unwrap();
                connection.close(quinn::VarInt::from_u32(42), b"bye");
                connection
            })
        })
        .await
        .unwrap();

        assert!(result.is_err());
        assert_eq!(server.side.pending_session_slots.available_permits(), 1);
    }

    #[tokio::test]
    async fn expired_handle_releases_pending_session_slot_before_poll() {
        let (server, address, client) =
            utils::setup_server_and_quic_client(Duration::from_secs(1), 1);

        let connecting = client.connect(address, "localhost").unwrap();
        let incoming = io_timeout(utils::IO_TIMEOUT, server.accept())
            .await
            .unwrap();

        assert_eq!(server.side.pending_session_slots.available_permits(), 0);

        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(1) + Duration::from_millis(1)).await;
        let _slot = io_timeout(
            Duration::from_secs(2),
            server.side.pending_session_slots.acquire(),
        )
        .await
        .unwrap()
        .unwrap();

        assert!(matches!(incoming.await, Err(ConnectionError::TimedOut)));

        tokio::time::resume();
        drop(connecting);
    }

    #[tokio::test]
    async fn expired_unpolled_future_releases_pending_session_slot_before_poll() {
        let (server, address, client) =
            utils::setup_server_and_quic_client(Duration::from_secs(1), 1);

        let connecting = client.connect(address, "localhost").unwrap();
        let incoming = io_timeout(utils::IO_TIMEOUT, server.accept())
            .await
            .unwrap();
        let future = incoming.into_future();

        assert_eq!(server.side.pending_session_slots.available_permits(), 0);

        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(1) + Duration::from_millis(1)).await;
        let _slot = io_timeout(
            Duration::from_secs(2),
            server.side.pending_session_slots.acquire(),
        )
        .await
        .unwrap()
        .unwrap();

        assert!(matches!(future.await, Err(ConnectionError::TimedOut)));

        tokio::time::resume();
        drop(connecting);
    }

    #[tokio::test]
    async fn parked_stalled_future_closes_peer_and_releases_slot_without_poll() {
        let (server, address, client) =
            utils::setup_server_and_quic_client(Duration::from_millis(500), 1);

        let connecting = client.connect(address, "localhost").unwrap();
        let incoming = io_timeout(utils::IO_TIMEOUT, server.accept())
            .await
            .unwrap();
        let mut future = incoming.into_future();

        let client_connection = io_timeout(utils::IO_TIMEOUT, async {
            tokio::select! {
                biased;
                result = &mut future => {
                    panic!("unexpected early result: {:?}", result.err())
                }
                result = connecting => result.unwrap(),
            }
        })
        .await
        .unwrap();

        assert!(io_timeout(utils::IO_TIMEOUT, client_connection.closed())
            .await
            .is_ok());
        assert_eq!(server.side.pending_session_slots.available_permits(), 1);

        let result = io_timeout(utils::IO_TIMEOUT, &mut future).await.unwrap();
        assert!(matches!(result, Err(ConnectionError::TimedOut)));
    }

    #[tokio::test]
    async fn server_rejects_unrepresentable_timeout() {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let mut config = ServerConfig::builder()
            .with_bind_address(SocketAddr::from(([127, 0, 0, 1], 0)))
            .with_identity(identity)
            .build();

        config.set_session_establishment_timeout(Duration::MAX);

        let result = Endpoint::server(config);
        assert!(matches!(result, Err(error) if error.kind() == std::io::ErrorKind::InvalidInput));
    }

    #[tokio::test]
    async fn server_rejects_invalid_pending_limits() {
        for max_pending_sessions in [0, Semaphore::MAX_PERMITS + 1] {
            let identity = Identity::self_signed(["localhost"]).unwrap();
            let mut config = ServerConfig::builder()
                .with_bind_address(SocketAddr::from(([127, 0, 0, 1], 0)))
                .with_identity(identity)
                .build();

            config.set_max_pending_sessions(max_pending_sessions);

            let result = Endpoint::server(config);
            assert!(
                matches!(result, Err(error) if error.kind() == std::io::ErrorKind::InvalidInput)
            );
        }
    }

    #[tokio::test]
    async fn zero_timeout_releases_pending_session_slot() {
        let (server, address, client) = utils::setup_server_and_quic_client(Duration::ZERO, 1);

        let _connecting = client.connect(address, "localhost").unwrap();
        let incoming = io_timeout(utils::IO_TIMEOUT, server.accept())
            .await
            .unwrap();

        assert!(matches!(incoming.await, Err(ConnectionError::TimedOut)));
        assert_eq!(server.side.pending_session_slots.available_permits(), 1);
    }

    #[tokio::test]
    async fn retry_and_ignore_release_pending_session_slots() {
        let (server, address, client) = utils::setup_server_and_quic_client(utils::IO_TIMEOUT, 1);

        let _connecting = client.connect(address, "localhost").unwrap();
        let first = io_timeout(utils::IO_TIMEOUT, server.accept())
            .await
            .unwrap();
        first.retry();
        assert_eq!(server.side.pending_session_slots.available_permits(), 1);

        let second = io_timeout(utils::IO_TIMEOUT, server.accept())
            .await
            .unwrap();
        second.ignore();
        assert_eq!(server.side.pending_session_slots.available_permits(), 1);
    }

    #[tokio::test]
    async fn expiry_timer_survives_accept_runtime_shutdown() {
        let (server, address, client) =
            utils::setup_server_and_quic_client(Duration::from_secs(1), 1);

        let connecting = client.connect(address, "localhost").unwrap();
        let (server, incoming) = tokio::task::spawn_blocking(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let incoming = runtime.block_on(async { server.accept().await });
            drop(runtime);

            (server, incoming)
        })
        .await
        .unwrap();

        assert_eq!(server.side.pending_session_slots.available_permits(), 0);

        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(1) + Duration::from_millis(1)).await;
        let _slot = io_timeout(
            Duration::from_secs(2),
            server.side.pending_session_slots.acquire(),
        )
        .await
        .unwrap()
        .unwrap();

        let result = io_timeout(utils::IO_TIMEOUT, incoming).await.unwrap();
        assert!(matches!(result, Err(ConnectionError::TimedOut)));

        tokio::time::resume();
        drop(connecting);
    }

    #[tokio::test]
    async fn abort_preserves_quic_code_and_binary_reason() {
        let (server, client) = utils::session_pair().await;

        server.abort(VarInt::MAX, b"\xff");
        let error = io_timeout(utils::IO_TIMEOUT, client.closed())
            .await
            .unwrap();

        let ConnectionError::ApplicationClosed(close) = error else {
            panic!("expected a QUIC application close, got {error:?}");
        };
        assert_eq!(close.code(), VarInt::MAX);
        assert_eq!(close.reason(), b"\xff");
    }

    #[tokio::test]
    async fn close_sends_code_and_reason_in_capsule() {
        let (server, client) = utils::session_pair().await;

        server.close(42, "bye");

        utils::assert_session_close(&client, 42, "bye").await;
    }

    #[tokio::test]
    async fn immediate_close_survives_dropping_the_last_handle() {
        let (server, client) = utils::session_pair().await;

        client.close(3, "violation");
        drop(client);

        utils::assert_session_close(&server, 3, "violation").await;
    }

    #[tokio::test]
    async fn first_close_wins_across_clones() {
        let (server, client) = utils::session_pair().await;

        client.clone().close(1, "first");
        client.close(2, "second");

        utils::assert_session_close(&server, 1, "first").await;
    }

    #[tokio::test]
    async fn close_truncates_the_peer_reason_at_a_character_boundary() {
        let (server, client) = utils::session_pair().await;
        let prefix = "a".repeat(1023);

        server.close(u32::MAX, format!("{prefix}é"));

        utils::assert_session_close(&client, u32::MAX, &prefix).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn close_reports_local_closure_to_the_initiator() {
        let (_server, client) = utils::session_pair().await;

        client.close(7, "bye");

        io_timeout(utils::IO_TIMEOUT, async {
            let (bi, uni, datagram) = tokio::join!(
                client.accept_bi(),
                client.accept_uni(),
                client.receive_datagram()
            );

            assert!(matches!(bi, Err(ConnectionError::LocallyClosed)), "{bi:?}");
            assert!(matches!(uni, Err(ConnectionError::LocallyClosed)));
            assert!(matches!(datagram, Err(ConnectionError::LocallyClosed)));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn close_waits_for_peer_fin() {
        let mut session = utils::read_close_capsule().await;
        tokio::time::pause();
        assert!(io_timeout(Duration::from_secs(1), session.client.closed())
            .await
            .is_err());
        tokio::time::resume();

        session.send.finish().unwrap();

        session.assert_no_error_close_before_timeout().await;
    }

    #[tokio::test]
    async fn close_accepts_peer_reset() {
        let mut session = utils::read_close_capsule().await;

        session.send.reset(0u32.into()).unwrap();

        session.assert_no_error_close_before_timeout().await;
    }

    #[tokio::test]
    async fn close_times_out_on_silent_peer() {
        let session = utils::read_close_capsule().await;
        tokio::time::pause();

        assert!(io_timeout(Duration::from_secs(1), session.client.closed())
            .await
            .is_err());
        tokio::time::advance(Duration::from_secs(1)).await;

        let result = io_timeout(Duration::from_millis(10), session.client.closed()).await;
        assert!(matches!(result, Ok(quinn::ConnectionError::LocallyClosed)));
    }

    mod utils {
        use super::*;

        pub(super) const IO_TIMEOUT: Duration = Duration::from_secs(5);

        pub(super) struct ClosingSession {
            pub(super) client: quinn::Connection,
            peer: quinn::Connection,
            pub(super) send: quinn::SendStream,
        }

        impl ClosingSession {
            pub(super) async fn assert_no_error_close_before_timeout(&self) {
                let error = io_timeout(Duration::from_secs(1), self.peer.closed())
                    .await
                    .unwrap();
                let quinn::ConnectionError::ApplicationClosed(close) = error else {
                    panic!("expected an H3_NO_ERROR close, got {error:?}");
                };

                assert_eq!(close.error_code, varint_w2q(ErrorCode::NoError.to_code()));
            }
        }

        pub(super) async fn read_close_capsule() -> ClosingSession {
            io_timeout(IO_TIMEOUT, async {
                let (peer, client) = quic_connection_pair(quinn::TransportConfig::default()).await;
                let driver = Arc::new(Driver::init(client.clone()));
                let request = SessionRequestProto::new("https://localhost/").unwrap();
                let stream = driver.open_session(request).await.unwrap();
                driver.register_session(stream).await.unwrap();

                driver.close_session(3, "");
                let (send, mut recv) = peer.accept_bi().await.unwrap();
                let frame = recv.read_to_end(64).await.unwrap();
                assert_eq!(frame, [0, 7, 0x68, 0x43, 4, 0, 0, 0, 3]);

                ClosingSession { client, peer, send }
            })
            .await
            .unwrap()
        }

        pub(super) async fn session_pair() -> (Connection, Connection) {
            let (server, client) = setup_endpoints(IO_TIMEOUT, 1);
            let url = format!("https://{}", server.local_addr().unwrap());
            let accept = async { server.accept().await.await.unwrap().accept().await.unwrap() };
            let (server, client) = io_timeout(IO_TIMEOUT, async {
                tokio::join!(accept, client.connect(url))
            })
            .await
            .unwrap();

            (server, client.unwrap())
        }

        pub(super) async fn assert_session_close(conn: &Connection, code: u32, reason: &str) {
            let result = io_timeout(IO_TIMEOUT, conn.accept_bi()).await.unwrap();
            let Err(ConnectionError::ApplicationClosed(close)) = result else {
                panic!("expected a session close, got {result:?}");
            };

            assert_eq!(close.code(), VarInt::from_u32(code));
            assert_eq!(close.reason(), reason.as_bytes());
        }

        pub(super) fn setup_server_and_quic_client(
            timeout: Duration,
            max_pending_sessions: usize,
        ) -> (Endpoint<endpoint_side::Server>, SocketAddr, quinn::Endpoint) {
            let (server, client) = setup_endpoints(timeout, max_pending_sessions);
            let address = server.local_addr().unwrap();

            (server, address, client.endpoint)
        }

        fn setup_endpoints(
            timeout: Duration,
            max_pending_sessions: usize,
        ) -> (
            Endpoint<endpoint_side::Server>,
            Endpoint<endpoint_side::Client>,
        ) {
            let identity = Identity::self_signed(["localhost"]).unwrap();
            let hash = identity.certificate_chain().as_slice()[0].hash();
            let loopback = SocketAddr::from(([127, 0, 0, 1], 0));

            let client = Endpoint::client(
                ClientConfig::builder()
                    .with_bind_address(loopback)
                    .with_server_certificate_hashes([hash])
                    .keep_alive_interval(Some(Duration::from_millis(100)))
                    .build(),
            )
            .unwrap();

            let mut config = ServerConfig::builder()
                .with_bind_address(loopback)
                .with_identity(identity)
                .build();

            config.set_session_establishment_timeout(timeout);
            config.set_max_pending_sessions(max_pending_sessions);

            let server = Endpoint::server(config).unwrap();

            (server, client)
        }
    }

    /// Where the test endpoints bind. On macOS a dual-stack socket on `[::]:0` and an IPv4
    /// socket on `127.0.0.1:0` can get the same port, and the proxy's datagrams then reach the
    /// IPv4 socket only.
    const LOOPBACK: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    /// How long the proxy holds each datagram, each way: far longer than a busy machine takes
    /// for one step, so that no datagram is counted in the wrong round trip.
    const DELAY: Duration = Duration::from_millis(100);

    #[derive(Default)]
    struct Rounds {
        to_server: u32,
        to_client: u32,
        first_flight: usize,
    }

    /// A UDP proxy on loopback between one client and a server, which numbers the round trips
    /// by the order of the datagrams alone: a client datagram belongs to the round trip after
    /// the last one whose server datagrams reached the client, and a server datagram to the
    /// last round trip whose client datagrams reached the server. So the count does not depend
    /// on how long the machine takes for each step.
    struct RoundTripProxy {
        address: SocketAddr,
        rounds: Arc<Mutex<Rounds>>,
    }

    impl RoundTripProxy {
        /// `hold` holds the client datagram of that index that much longer; the datagrams
        /// after it wait behind it.
        async fn start(server: SocketAddr, hold: Option<(usize, Duration)>) -> Self {
            let outside = Arc::new(UdpSocket::bind(LOOPBACK).await.unwrap());
            let inside = Arc::new(UdpSocket::bind(LOOPBACK).await.unwrap());
            inside.connect(server).await.unwrap();
            let address = outside.local_addr().unwrap();
            let rounds = Arc::new(Mutex::new(Rounds::default()));
            let client = Arc::new(Mutex::new(None::<SocketAddr>));

            let (up, mut up_queue) = tokio::sync::mpsc::unbounded_channel();
            tokio::spawn({
                let (outside, rounds, client) = (outside.clone(), rounds.clone(), client.clone());
                async move {
                    let mut buffer = vec![0; 65_536];
                    for index in 0.. {
                        let Ok((len, from)) = outside.recv_from(&mut buffer).await else {
                            break;
                        };
                        *client.lock().unwrap() = Some(from);
                        let mut rounds = rounds.lock().unwrap();
                        let round = rounds.to_client + 1;
                        rounds.first_flight += usize::from(round == 1);
                        let held = match hold {
                            Some((at, more)) if at == index => more,
                            _ => Duration::ZERO,
                        };
                        let _ =
                            up.send((Instant::now() + DELAY + held, round, buffer[..len].to_vec()));
                    }
                }
            });
            tokio::spawn({
                let (inside, rounds) = (inside.clone(), rounds.clone());
                async move {
                    while let Some((at, round, datagram)) = up_queue.recv().await {
                        tokio::time::sleep_until(at).await;
                        let _ = inside.send(&datagram).await;
                        let mut rounds = rounds.lock().unwrap();
                        rounds.to_server = rounds.to_server.max(round);
                    }
                }
            });

            let (down, mut down_queue) = tokio::sync::mpsc::unbounded_channel();
            tokio::spawn({
                let rounds = rounds.clone();
                async move {
                    let mut buffer = vec![0; 65_536];
                    while let Ok(len) = inside.recv(&mut buffer).await {
                        let round = rounds.lock().unwrap().to_server;
                        let _ = down.send((Instant::now() + DELAY, round, buffer[..len].to_vec()));
                    }
                }
            });
            tokio::spawn({
                let rounds = rounds.clone();
                async move {
                    while let Some((at, round, datagram)) = down_queue.recv().await {
                        tokio::time::sleep_until(at).await;
                        let Some(client) = *client.lock().unwrap() else {
                            continue;
                        };
                        let _ = outside.send_to(&datagram, client).await;
                        let mut rounds = rounds.lock().unwrap();
                        rounds.to_client = rounds.to_client.max(round);
                    }
                }
            });

            Self { address, rounds }
        }

        /// The last round trip whose server datagrams reached the client.
        fn round(&self) -> u32 {
            self.rounds.lock().unwrap().to_client
        }

        /// How many datagrams the client sent in its first round trip.
        fn first_flight(&self) -> usize {
            self.rounds.lock().unwrap().first_flight
        }
    }

    #[derive(Debug)]
    struct Resolve(SocketAddr);

    impl DnsResolver for Resolve {
        fn resolve(&self, _host: &str) -> Pin<Box<dyn DnsLookupFuture>> {
            let address = self.0;
            Box::pin(async move { Ok(Some(address)) })
        }
    }

    fn test_server() -> (Endpoint<endpoint_side::Server>, Sha256Digest) {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let hash = identity.certificate_chain().as_slice()[0].hash();
        let server = Endpoint::server(
            ServerConfig::builder()
                .with_bind_address(LOOPBACK)
                .with_identity(identity)
                .build(),
        )
        .unwrap();
        (server, hash)
    }

    fn client_tls(hash: Sha256Digest) -> rustls::ClientConfig {
        build_default_tls_config(
            Arc::new(RootCertStore::empty()),
            Some(Arc::new(ServerHashVerification::new([hash]))),
        )
    }

    /// A key exchange group the server's crypto provider does not support (secp521r1).
    #[derive(Debug)]
    struct UnsupportedGroup;

    static UNSUPPORTED_GROUP: UnsupportedGroup = UnsupportedGroup;

    impl rustls::crypto::SupportedKxGroup for UnsupportedGroup {
        fn start(&self) -> Result<Box<dyn rustls::crypto::ActiveKeyExchange>, rustls::Error> {
            Ok(Box::new(UnsupportedShare))
        }

        fn name(&self) -> rustls::NamedGroup {
            rustls::NamedGroup::secp521r1
        }
    }

    struct UnsupportedShare;

    impl rustls::crypto::ActiveKeyExchange for UnsupportedShare {
        fn complete(
            self: Box<Self>,
            _peer_public_key: &[u8],
        ) -> Result<rustls::crypto::SharedSecret, rustls::Error> {
            Err(rustls::Error::General("never selected".into()))
        }

        fn pub_key(&self) -> &[u8] {
            &[4; 133]
        }

        fn group(&self) -> rustls::NamedGroup {
            rustls::NamedGroup::secp521r1
        }
    }

    /// A client whose first `ClientHello` draws a `HelloRetryRequest`: it lists first a group
    /// the server does not support and sends its only key share for it.
    fn retry_tls(hash: Sha256Digest) -> rustls::ClientConfig {
        let mut provider =
            rustls::crypto::CryptoProvider::clone(client_tls(hash.clone()).crypto_provider());
        provider
            .kx_groups
            .retain(|group| group.name() == rustls::NamedGroup::X25519);
        provider.kx_groups.insert(0, &UNSUPPORTED_GROUP);

        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ServerHashVerification::new([hash])))
            .with_no_client_auth();
        tls.alpn_protocols = [crate::tls::WEBTRANSPORT_ALPN.to_vec()].to_vec();
        tls
    }

    async fn accept_session(server: &Endpoint<endpoint_side::Server>) -> Connection {
        server.accept().await.await.unwrap().accept().await.unwrap()
    }

    /// Opens a session through `proxy` to `localhost`, so that the `ClientHello` carries SNI,
    /// while `accept` accepts it on the server; returns the round trip in which the client
    /// got the server's response.
    async fn open_session<F>(tls: rustls::ClientConfig, proxy: &RoundTripProxy, accept: F) -> u32
    where
        F: Future<Output = Connection>,
    {
        let client = Endpoint::client(
            ClientConfig::builder()
                .with_bind_address(LOOPBACK)
                .with_custom_tls(tls)
                .dns_resolver(Resolve(proxy.address))
                .build(),
        )
        .unwrap();
        let url = format!("https://localhost:{}", proxy.address.port());

        let connect = async {
            let connection = client.connect(url).await.unwrap();
            (connection, proxy.round())
        };
        let (_server_connection, (_client_connection, round)) =
            tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(accept, connect)
            })
            .await
            .expect("no session opened in 5 s");

        round
    }

    #[tokio::test]
    async fn session_opens_in_two_round_trips() {
        let (server, hash) = test_server();
        let proxy = RoundTripProxy::start(server.local_addr().unwrap(), None).await;

        let round = open_session(client_tls(hash), &proxy, accept_session(&server)).await;

        assert_eq!(round, 2);
    }

    // quinn takes the client's stream limits from its transport parameters only once the whole
    // ClientHello is in: a driver started on the first of two datagrams would find no limit.
    #[tokio::test]
    async fn client_hello_in_two_datagrams_held_apart_opens_in_two_round_trips() {
        let (server, hash) = test_server();
        let proxy = RoundTripProxy::start(
            server.local_addr().unwrap(),
            Some((1, Duration::from_millis(200))),
        )
        .await;
        let mut tls = client_tls(hash);
        tls.alpn_protocols
            .extend((0..6).map(|index| vec![b'a' + index; 200]));

        let round = open_session(tls, &proxy, accept_session(&server)).await;

        assert_eq!(proxy.first_flight(), 2);
        assert_eq!(round, 2);
    }

    // The retry costs one round trip, and the driver starts once the handshake completes, as
    // it did before 0.5-RTT.
    #[tokio::test]
    async fn client_hello_drawing_a_retry_with_sni_opens_in_four_round_trips() {
        let (server, hash) = test_server();
        let proxy = RoundTripProxy::start(server.local_addr().unwrap(), None).await;

        let round = open_session(retry_tls(hash), &proxy, accept_session(&server)).await;

        assert_eq!(round, 4);
    }

    // A connection turned to 0.5-RTT on the first ClientHello of a client that draws a retry
    // and sends SNI has no stream limit yet, and the second ClientHello raises the limits
    // without waking the driver's opener: the control stream must still open once the
    // handshake completes.
    #[tokio::test]
    async fn control_stream_opens_after_a_missed_stream_limit_wake_up() {
        let (server, hash) = test_server();
        let proxy = RoundTripProxy::start(server.local_addr().unwrap(), None).await;

        let accept = async {
            let mut quic_connecting = server
                .accept()
                .await
                .into_incoming()
                .unwrap()
                .accept()
                .unwrap();
            let handshake_data = quic_connecting
                .handshake_data()
                .await
                .unwrap()
                .downcast::<quinn::crypto::rustls::HandshakeData>()
                .unwrap();
            assert_eq!(handshake_data.server_name.as_deref(), Some("localhost"));
            assert_eq!(handshake_data.protocol, None);

            let Ok((quic_connection, handshake)) = quic_connecting.into_0rtt() else {
                panic!("a server connection is always converted into 0.5-RTT");
            };
            IncomingSessionFuture::accept(quic_connection, Some(handshake))
                .await
                .unwrap()
                .accept()
                .await
                .unwrap()
        };

        let round = open_session(retry_tls(hash), &proxy, accept).await;

        assert_eq!(round, 4);
    }
}
