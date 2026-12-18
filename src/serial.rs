use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::sync::Arc;
use futures::channel::mpsc::UnboundedSender;
use futures::AsyncReadExt;
use futures::io::BufWriter;
use log::{error, info};
use serialport::TTYPort;
use shvrpc::framerw::{FrameReader, FrameWriter};
use shvrpc::rpcmessage::PeerId;
use shvrpc::serialrw::{SerialFrameReader, SerialFrameWriter};
use smol::Async;
use smol::io::BufReader;
use crate::brokerimpl::BrokerCommand;
use crate::config::SharedBrokerConfig;
use crate::peer::peer_loop;
use crate::peer::peer_log;

fn serial_settings(port_name: &str) -> serialport::SerialPortBuilder {
    serialport::new(port_name, 115_200)
        .data_bits(serialport::DataBits::Eight)
        .stop_bits(serialport::StopBits::One)
        .parity(serialport::Parity::None)
}

fn async_tty(port: &TTYPort) -> io::Result<Async<File>> {
    // SAFETY: `port` owns this descriptor for the lifetime of the borrow.
    let fd = unsafe { BorrowedFd::borrow_raw(port.as_raw_fd()) };
    Async::new(File::from(fd.try_clone_to_owned()?))
}

fn open_serial(port_name: &str) -> shvrpc::Result<(TTYPort, Async<File>)> {
    info!("Opening serial port: {port_name}");
    let port = serial_settings(port_name).open_native()?;
    let stream = async_tty(&port)?;
    info!("open serial port OK");
    Ok((port, stream))
}

pub(crate) async fn try_serial_peer_loop(
    peer_id: PeerId,
    broker_writer: UnboundedSender<BrokerCommand>,
    port_name: String,
    broker_config: SharedBrokerConfig,
    ex: Arc<smol::Executor<'static>>,
) -> shvrpc::Result<()> {
    peer_log!(peer_id, info, "Entering serial peer loop, port: {port_name}.");
    match serial_peer_loop(peer_id, broker_writer.clone(), &port_name, broker_config, &ex).await {
        Ok(()) => {
            peer_log!(peer_id, info, "Serial peer loop exit OK");
        }
        Err(e) => {
            peer_log!(peer_id, error, "Serial peer loop exit ERROR, error: {e}");
        }
    }
    broker_writer.unbounded_send(BrokerCommand::PeerGone { peer_id })?;
    Ok(())
}
async fn serial_peer_loop(
    peer_id: PeerId,
    broker_writer: UnboundedSender<BrokerCommand>,
    port_name: &str,
    broker_config: SharedBrokerConfig,
    ex: &smol::Executor<'static>,
) -> shvrpc::Result<()> {
    let (_port, frame_reader, frame_writer) = create_serial_frame_reader_writer(port_name, peer_id)?;
    peer_loop(peer_id, None, broker_writer, frame_reader, frame_writer, broker_config, ex).await
}

pub(crate) fn create_serial_frame_reader_writer(port_name: &str, peer_id: PeerId) -> shvrpc::Result<(TTYPort, impl FrameReader + use<>, impl FrameWriter + use<>)> {
    // Keep the TTYPort alive for the session so its drop clears TIOCEXCL.
    let (port, stream) = open_serial(port_name)?;
    let (serial_reader, serial_writer) = stream.split();

    let brd = BufReader::new(serial_reader);
    let bwr = BufWriter::new(serial_writer);

    let frame_reader = SerialFrameReader::new(brd).with_crc_check(true).with_peer_id(peer_id);
    let frame_writer = SerialFrameWriter::new(bwr).with_crc_check(true).with_peer_id(peer_id);

    Ok((port, frame_reader, frame_writer))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::time::Duration;

    use futures::AsyncWriteExt;
    use futures::StreamExt;
    use serialport::SerialPort;
    use shvrpc::RpcMessageMetaTags;
    use shvrpc::rpcframe::Protocol;
    use smol::Timer;
    use smol::future::FutureExt as _;

    use super::*;
    use crate::config::BrokerConnectionConfig;
    use crate::peer::broker_as_client_peer_loop_with_reconnect;

    async fn accept_login(
        reader: &mut (impl FrameReader + Send),
        writer: &mut (impl FrameWriter + Send),
    ) -> shvrpc::Result<()> {
        while reader.receive_frame().await?.protocol != Protocol::ResetSession {}
        let hello = reader.receive_frame().await?;
        assert_eq!(hello.method(), Some("hello"));
        writer.send_result(hello.meta, shvproto::make_map!("nonce" => "test-nonce").into()).await?;
        let login = reader.receive_frame().await?;
        assert_eq!(login.method(), Some("login"));
        writer.send_result(login.meta, ().into()).await
    }

    #[test]
    fn serial_peer_reopens_on_first_retry_after_read_timeout() -> shvrpc::Result<()> {
        smol::block_on(async {
            let (master, slave) = TTYPort::pair()?;
            let mut config = BrokerConnectionConfig::default();
            config.client.url = format!("serial:{}", slave.name().unwrap()).parse()?;
            config.client.heartbeat_interval = Duration::from_millis(200);
            config.client.reconnect_interval = Some(Duration::from_millis(10));
            let (broker_tx, mut broker_rx) = futures::channel::mpsc::unbounded();
            let peer_id = 2;
            let peer = broker_as_client_peer_loop_with_reconnect(peer_id, config, broker_tx);
            let remote = async {
                // Keep the original slave open so the master can read across
                // the gap between broker sessions.
                let _slave = slave;
                let (reader, writer) = async_tty(&master)?.split();
                let mut reader = SerialFrameReader::new(BufReader::new(reader)).with_crc_check(true);
                let mut writer = SerialFrameWriter::new(BufWriter::new(writer)).with_crc_check(true);

                accept_login(&mut reader, &mut writer).await?;
                let Some(BrokerCommand::NewPeer { sender, .. }) = broker_rx.next().await else {
                    panic!("first session did not register");
                };
                // Keep the broker channel open and stop answering serial
                // requests, so the read watchdog is what ends the session.
                assert!(matches!(broker_rx.next().await, Some(BrokerCommand::PeerGone { peer_id: 2 })));
                drop(sender);

                accept_login(&mut reader, &mut writer).await?;
                assert!(matches!(broker_rx.next().await, Some(BrokerCommand::NewPeer { peer_id: 2, .. })));
                Ok(())
            };
            let deadline = async {
                Timer::after(Duration::from_secs(5)).await;
                Err("serial peer did not reconnect".into())
            };
            remote.or(peer).or(deadline).await
        })
    }

    #[test]
    fn cancelled_serial_write_releases_port() -> shvrpc::Result<()> {
        smol::block_on(async {
            let (_master, slave) = TTYPort::pair()?;
            let port_name = slave.name().unwrap();
            drop(slave);
            let (port, stream) = open_serial(&port_name)?;
            let (reader, mut writer) = stream.split();
            let bytes = vec![0; 1024 * 1024];
            // Nothing is reading the master. The write must yield once the
            // kernel's output queue fills and release its half when cancelled.
            let write = async move { writer.write_all(&bytes).await.map(|()| false) };
            let timed_out = write.or(async {
                Timer::after(Duration::from_millis(50)).await;
                Ok(true)
            }).await?;
            assert!(timed_out);
            drop(reader);
            drop(port);
            open_serial(&port_name)?;
            Ok(())
        })
    }
}
