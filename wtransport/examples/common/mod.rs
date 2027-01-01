use anyhow::Result;
use std::time::Duration;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tracing::info;
use wtransport::Connection;
use wtransport::RecvStream;
use wtransport::SendStream;
use wtransport::VarInt;

const STREAM_BUFFER_SIZE: usize = 65_536;
const STREAM_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ACTIVE_STREAMS: usize = 16;
const STREAM_STOP_CODE: VarInt = VarInt::from_u32(1);

/// Per-connection stream work limits used by the examples.
///
/// The defaults are demo values rather than tuned production limits: at most
/// 16 active stream tasks per connection and a 5 second lifetime per task.
#[derive(Debug, Clone)]
pub(crate) struct ConnectionLimits {
    /// Maximum number of stream tasks running at once for one connection.
    pub(crate) max_active_streams: usize,
    /// Maximum lifetime of one stream task, including its ACK write.
    pub(crate) stream_timeout: Duration,
    #[cfg(test)]
    pub(crate) accepted_stream: Option<tokio::sync::mpsc::UnboundedSender<()>>,
}

impl ConnectionLimits {
    pub(crate) const DEFAULT: Self = Self {
        max_active_streams: MAX_ACTIVE_STREAMS,
        stream_timeout: STREAM_TIMEOUT,
        #[cfg(test)]
        accepted_stream: None,
    };
}

pub(crate) async fn handle_connection(
    connection: Connection,
    limits: ConnectionLimits,
) -> Result<()> {
    let mut streams = JoinSet::new();

    let result = accept_loop(&connection, &mut streams, limits).await;

    streams.abort_all();
    while streams.join_next().await.is_some() {}

    result
}

async fn accept_loop(
    connection: &Connection,
    streams: &mut JoinSet<Result<()>>,
    limits: ConnectionLimits,
) -> Result<()> {
    loop {
        // CANCEL SAFETY:
        // - `streams.join_next()`: cancel safe per `JoinSet::join_next`.
        // - `accept_bi()` and `accept_uni()`: cancel safe per `Connection`.
        // - `receive_datagram()`: cancel safe; no item is removed before completion.
        tokio::select! {
            Some(result) = streams.join_next() => {
                result??;
            }
            stream = connection.accept_bi() => {
                let (send, recv) = stream?;
                info!("Accepted BI stream");

                if streams.len() >= limits.max_active_streams {
                    info!("Stopping BI stream: stream limit reached");
                    stop_bi_stream(send, recv);
                } else {
                    streams.spawn(handle_bi_stream(send, recv, limits.stream_timeout));
                    limits.notify_accepted();
                }
            }
            stream = connection.accept_uni() => {
                let recv = stream?;
                info!("Accepted UNI stream");

                if streams.len() >= limits.max_active_streams {
                    info!("Stopping UNI stream: stream limit reached");
                    recv.stop(STREAM_STOP_CODE);
                } else {
                    streams.spawn(handle_uni_stream(
                        connection.clone(),
                        recv,
                        limits.stream_timeout,
                    ));
                    limits.notify_accepted();
                }
            }
            datagram = connection.receive_datagram() => {
                let dgram = datagram?;
                let str_data = std::str::from_utf8(&dgram)?;

                info!("Received (dgram) '{str_data}' from client");

                connection.send_datagram(b"ACK")?;
            }
        }
    }
}

async fn handle_bi_stream(
    mut send: SendStream,
    mut recv: RecvStream,
    stream_timeout: Duration,
) -> Result<()> {
    let mut buffer = vec![0; STREAM_BUFFER_SIZE].into_boxed_slice();

    let result = timeout(stream_timeout, async {
        let Some(bytes_read) = recv.read(&mut buffer).await? else {
            return Ok(());
        };

        let str_data = std::str::from_utf8(&buffer[..bytes_read])?;

        info!("Received (bi) '{str_data}' from client");

        send.write_all(b"ACK").await?;
        Ok::<(), anyhow::Error>(())
    })
    .await;

    match result {
        Ok(result) => result,
        Err(_) => {
            info!("Stopping stalled BI stream");
            stop_bi_stream(send, recv);
            Ok(())
        }
    }
}

async fn handle_uni_stream(
    connection: Connection,
    mut recv: RecvStream,
    stream_timeout: Duration,
) -> Result<()> {
    let mut buffer = vec![0; STREAM_BUFFER_SIZE].into_boxed_slice();

    let result = timeout(stream_timeout, async {
        let Some(bytes_read) = recv.read(&mut buffer).await? else {
            return Ok(());
        };

        let str_data = std::str::from_utf8(&buffer[..bytes_read])?;

        info!("Received (uni) '{str_data}' from client");

        let mut stream = connection.open_uni().await?.await?;
        stream.write_all(b"ACK").await?;
        Ok::<(), anyhow::Error>(())
    })
    .await;

    match result {
        Ok(result) => result,
        Err(_) => {
            info!("Stopping stalled UNI stream");
            recv.stop(STREAM_STOP_CODE);
            Ok(())
        }
    }
}

fn stop_bi_stream(mut send: SendStream, recv: RecvStream) {
    recv.stop(STREAM_STOP_CODE);
    let _ = send.reset(STREAM_STOP_CODE);
}

impl ConnectionLimits {
    fn notify_accepted(&self) {
        #[cfg(test)]
        if let Some(accepted) = &self.accepted_stream {
            let _ = accepted.send(());
        }
    }
}
