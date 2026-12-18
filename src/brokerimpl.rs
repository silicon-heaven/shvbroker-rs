use crate::config::{AccessConfig, ConnectionMountSettings, Listen, Password, SharedBrokerConfig, UpdateSqlOperation};
pub use crate::config::{Policy, Policies};
use crate::shvnode::{
    AppNode, BROKER_CLIENT_ACCESS_LEVEL, BrokerAccessLastLoginNode, BrokerAccessMountsNode, BrokerAccessPoliciesNode, BrokerAccessRolesNode, BrokerAccessUsersNode, BrokerCurrentClientNode, BrokerNode, DIR_APP, DIR_BROKER, DIR_BROKER_ACCESS_LAST_LOGIN, DIR_BROKER_ACCESS_MOUNTS, DIR_BROKER_ACCESS_POLICIES, DIR_BROKER_ACCESS_ROLES, DIR_BROKER_ACCESS_USERS, DIR_BROKER_CLIENT, DIR_BROKER_CURRENT_CLIENT, DIR_SHV2_BROKER_APP, DIR_SHV2_BROKER_ETC_ACL_MOUNTS, DIR_SHV2_BROKER_ETC_ACL_ROLES, DIR_SHV2_BROKER_ETC_ACL_USERS, METH_LS, METH_SUBSCRIBE, METH_UNSUBSCRIBE, ProcessRequestRetval, RequestedGranted, SIG_LSMOD, SIG_MNTMOD, Shv2BrokerAppNode, ShvNode, process_local_dir_ls
};
use crate::spawn::spawn_and_log_error;
use crate::sql::{TBL_LAST_LOGIN, update_sql};
use crate::tunnelnode::TunnelNode;
use crate::peer::peer_log;
#[cfg(unix)]
use crate::serial;
use crate::{cut_prefix, peer};
use futures::channel::mpsc::{UnboundedReceiver, UnboundedSender, unbounded};
use futures::channel::oneshot;
use futures::stream::FuturesUnordered;
use futures::{AsyncRead, AsyncWrite, FutureExt};
use futures::StreamExt;
use futures::select;
use futures_rustls::pki_types::{CertificateDer, PrivateKeyDer};
use flexi_logger::LogSpecification;
use log::Level;
use log::{debug, error, info, log, warn};
use shvproto::{DateTime, Map, MetaMap, RpcValue};
use shvrpc::metamethod::AccessLevel;
use shvrpc::rpc::{Glob, ShvRI, SubscriptionParam};
use shvrpc::rpcframe::RpcFrame;
use shvrpc::rpcmessage::Tag::RevCallerIds;
use shvrpc::rpcmessage::{PeerId, Response, RpcError, RpcErrorCode, Tag};
use shvrpc::util::{find_longest_path_prefix, join_path, sha1_hash, split_glob_on_match, starts_with_path};
use shvrpc::{RpcMessage, RpcMessageMetaTags};
use smol_timeout::TimeoutExt;
use url::Url;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, RwLock as StdRwLock};
use smol::lock::RwLock;
use std::time::{Duration, Instant};
use peer::SESSION_TOKEN_PREFIX;

#[derive(Debug)]
pub(crate) struct Subscription {
    pub(crate) param: SubscriptionParam,
    pub(crate) glob: Glob,
    pub(crate) subscribed: Instant,
}
#[derive(Debug)]
pub(crate) struct ForwardedSubscription {
    pub(crate) param: SubscriptionParam,
    pub(crate) count: u32,
}

impl Subscription {
    pub(crate) fn new(subpar: &SubscriptionParam) -> shvrpc::Result<Self> {
        let glob = subpar.ri.to_glob()?;
        Ok(Self {
            param: subpar.clone(),
            glob,
            subscribed: Instant::now(),
        })
    }
    pub(crate) fn match_shv_ri(&self, shv_ri: &ShvRI) -> bool {
        self.glob.match_shv_ri(shv_ri)
    }
}

pub struct SessionToken(pub String);

#[derive(Debug)]
pub enum BrokerCommand {
    CheckAuth {
        sender: oneshot::Sender<Option<SessionToken>>,
        peer_id: PeerId,
        ip_addr: Option<core::net::IpAddr>,
        nonce: Option<String>,
        user: String,
        password: String,
        login_type: String,
    },
    CheckToken {
        sender: oneshot::Sender<Option<(String, SessionToken)>>,
        peer_id: PeerId,
        ip_addr: Option<core::net::IpAddr>,
        token: String,
    },
    #[cfg(any(feature = "entra-id", feature = "google-auth"))]
    SetOAuth2Groups {
        sender: oneshot::Sender<SessionToken>,
        peer_id: PeerId,
        user: String,
        groups: Vec<String>,
    },
    NewPeer {
        peer_id: PeerId,
        peer_kind: PeerKind,
        sender: UnboundedSender<BrokerToPeerMessage>,
        /// When set, the result of the peer registration is reported back through this channel
        /// instead of disconnecting the peer with `DisconnectByBroker` on failure.
        /// The error string is the message meant for the peer.
        result_sender: Option<oneshot::Sender<Result<(), String>>>,
    },
    FrameReceived {
        originating_peer_id: PeerId,
        frame: RpcFrame,
    },
    PeerGone {
        peer_id: PeerId,
    },
    RpcCall {
        peer_id: PeerId,
        request: RpcMessage,
        response_sender: UnboundedSender<RpcFrame>,
    },
}

#[derive(Debug)]
pub enum BrokerToPeerMessage {
    SendFrame(RpcFrame),
    DisconnectByBroker {
        reason: Option<String>,
    },
}

const SUBSCRIBE_PATH_API_V2: &str = ".broker/app";
const SUBSCRIBE_PATH_API_V3: &str = ".broker/currentClient";

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub(crate) enum SubscribeApi {
    V2,
    V3,
}

impl SubscribeApi {
    pub(crate) fn path(self) -> &'static str {
        match self {
            SubscribeApi::V2 => SUBSCRIBE_PATH_API_V2,
            SubscribeApi::V3 => SUBSCRIBE_PATH_API_V3,
        }
    }
}

#[derive(Debug, Clone)]
pub enum PeerKind {
    Client {
        user: String,
    },
    Broker(ConnectionMountSettings),
    Device {
        user: String,
        device_id: Option<String>,
        mount_point: Option<String>,
    },
}

impl PeerKind {
    pub fn user(&self) -> &str {
        match self {
            PeerKind::Client { user } | PeerKind::Device { user, .. } => user,
            PeerKind::Broker(connection_settings) => &connection_settings.exported_root_user,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Peer {
    pub(crate) id: PeerId,
    pub(crate) kind: PeerKind,
    pub(crate) sender: UnboundedSender<BrokerToPeerMessage>,
    pub(crate) mount_point: Option<String>,
    pub(crate) subscribe_api: Option<SubscribeApi>,
    pub(crate) subscriptions: Vec<Subscription>,
    pub(crate) forwarded_subscriptions: Vec<ForwardedSubscription>,
}

impl Peer {
    pub(crate) fn is_signal_subscribed(&self, signal: &ShvRI) -> bool {
        self.subscriptions.iter().any(|subscr| subscr.match_shv_ri(signal))
    }

    pub(crate) fn add_forwarded_subscription(&mut self, ri: &ShvRI, subscr_tx: &UnboundedSender<SubscriptionCommand>) -> shvrpc::Result<bool> {
        peer_log!(self.id, debug, target: "Subscr", "add_forwarded_subscription, ri: {ri}");
        let Some((subscribe_path, forwarded_ri)) = self.forwarded_subscription_params(ri)? else {
            return Ok(false)
        };
        debug!(target: "Subscr", "  forwarded_ri: {forwarded_ri}");
        if let Some(subscr) = self.forwarded_subscriptions.iter_mut().find(|subscr| subscr.param.ri == forwarded_ri) {
            subscr.count += 1;
            debug!(target: "Subscr", "  refcount increased to: {refcount}", refcount = subscr.count);
            return Ok(false)
        }

        debug!(target: "Subscr", "  new subscription on the peer");
        let subscr_param = SubscriptionParam {
            ri: forwarded_ri,
            ttl: None,
        };

        self.forwarded_subscriptions.push(ForwardedSubscription {
            param: subscr_param.clone(),
            count: 1,
        });

        Ok(subscr_tx.unbounded_send(SubscriptionCommand {
            peer_id: self.id,
            api: subscribe_path,
            param: subscr_param,
            action: SubscriptionAction::Subscribe,
        })
        .map(|()| true)?)
    }

    pub(crate) fn remove_forwarded_subscription(&mut self, ri: &ShvRI, subscr_tx: &UnboundedSender<SubscriptionCommand>) -> shvrpc::Result<bool> {
        peer_log!(self.id, debug, target: "Subscr", "remove_forwarded_subscription, ri: {ri}");
        let Some((subscribe_api, forwarded_ri)) = self.forwarded_subscription_params(ri)? else {
            return Ok(false)
        };
        debug!(target: "Subscr", "  forwarded_ri: {forwarded_ri}");
        let Some(subscr_idx) = self.forwarded_subscriptions.iter().position(|subscr| subscr.param.ri == forwarded_ri) else {
            return Ok(false)
        };
        let subscr = self.forwarded_subscriptions.get_mut(subscr_idx).expect("We got the index from position()");
        if subscr.count > 1 {
            subscr.count -= 1;
            debug!(target: "Subscr", "  refcount decreased to: {refcount}", refcount = subscr.count);
            return Ok(false)
        }
        debug!(target: "Subscr", "  remove subscription from the peer");
        let subscr = self.forwarded_subscriptions.remove(subscr_idx);

        subscr_tx.unbounded_send(SubscriptionCommand {
            peer_id: self.id,
            api: subscribe_api,
            param: subscr.param,
            action: SubscriptionAction::Unsubscribe,
        })?;
       Ok(true)
    }

    fn forwarded_subscription_params(&self, ri: &ShvRI) -> shvrpc::Result<Option<(SubscribeApi, ShvRI)>> {
        let (Some(mount_point), Some(subscribe_api)) = (&self.mount_point, self.subscribe_api) else {
            return Ok(None)
        };
        let Ok(Some((_, forwarded_path))) = split_glob_on_match(ri.path(), mount_point) else {
            return Ok(None)
        };
        let forwarded_ri = ShvRI::from_path_method_signal(forwarded_path, ri.method(), ri.signal())?;
        Ok(Some((subscribe_api, forwarded_ri)))
    }
}

pub(crate) struct SubscriptionCommand {
    peer_id: PeerId,
    api: SubscribeApi,
    param: SubscriptionParam,
    action: SubscriptionAction,
}

#[derive(Debug, Clone, Copy)]
enum SubscriptionAction {
    Subscribe,
    Unsubscribe,
}

impl SubscriptionAction {
    fn method_name(self) -> &'static str {
        match self {
            SubscriptionAction::Subscribe => METH_SUBSCRIBE,
            SubscriptionAction::Unsubscribe => METH_UNSUBSCRIBE,
        }
    }
}

fn shv_path_glob_to_prefix(path: &str) -> String {
    path
        .split('/')
        .take_while(|segment| !segment.contains('*'))
        .collect::<Vec<_>>()
        .join("/")
}

static G_PEER_COUNT: AtomicI64 = AtomicI64::new(0);
pub fn next_peer_id() -> i64 {
    let old_id = G_PEER_COUNT.fetch_add(1, Ordering::SeqCst);
    old_id + 1
}

pub(crate) enum Mount {
    Peer(PeerId),
    Node,
}

#[derive(Debug, Clone)]
pub struct ParsedAccessRule {
    pub(crate) glob: shvrpc::rpc::Glob,
    // Needed in order to pass 'dot_local' in 'Access' meta-attribute
    // to support the dot_local hack on older brokers
    pub(crate) access: String,
    pub(crate) access_level: AccessLevel,
}

pub(crate) struct PendingRpcCall {
    pub(crate) peer_id: PeerId,
    pub(crate) request_meta: MetaMap,
    pub(crate) response_sender: UnboundedSender<RpcFrame>,
    pub(crate) started: Instant,
}

pub(crate) async fn broker_loop(mut broker: BrokerImpl, mut command_receiver: UnboundedReceiver<BrokerCommand>, ex: Arc<smol::Executor<'static>>) {
    let session_token_expiration_task = {
        let session_tokens = broker.session_tokens.clone();

        ex.spawn(async move {
            loop {
                let mut interval = futures::FutureExt::fuse(smol::Timer::interval(Duration::from_hours(1)));
                select! {
                    _ = interval => {
                        let mut session_tokens = session_tokens.write().await;
                        const HOURS_BEFORE_EXPIRATION: i64 = 12;
                        let threshold = shvproto::DateTime::now().add_hours(-HOURS_BEFORE_EXPIRATION);
                        session_tokens.retain(|session| {
                            session.last_activity >= threshold
                        });
                    },
                    complete => break,
                }
            }
            log::debug!("periodic sync task finished");
        })
    };

    let deactivate_inactive_users_task = {
        let config = broker.config.clone();
        let access = broker.access.clone();
        let last_login = broker.last_login.clone();
        let sql_connection = broker.sql_connection.clone();

        ex.spawn(async move {
            let start = Instant::now();
            let mut interval = futures::FutureExt::fuse(smol::Timer::interval_at(start, Duration::from_hours(24)));
            loop {
                select! {
                    _ = interval => {
                        let deactivate_after_days = config.deactivate_after_days;
                        if deactivate_after_days == 0 {
                            continue;
                        }
                        let threshold = shvproto::DateTime::now().add_days(-i64::from(deactivate_after_days));
                        let last_login_map = last_login.read().await.get().clone();
                        let mut access = access.write().await;
                        let users_to_deactivate: Vec<_> = access.users().iter()
                            .filter_map(|(user_id, user)| {
                                if user.deactivated {
                                    return None;
                                }

                                let last_login_time = last_login_map.get(user_id)?;

                                if *last_login_time >= threshold {
                                    return None;
                                }

                                Some(user_id.clone())
                            }).collect();

                        if !users_to_deactivate.is_empty() {
                            if let Some(sql_conn) = sql_connection.as_ref() {
                                for user_id in &users_to_deactivate {
                                    if let Some(user) = access.users().get(user_id).cloned() {
                                        let mut modified_user = user;
                                        modified_user.deactivated = true;
                                        modified_user.deactivated_reason = Some("auto_inactivity".to_string());
                                        if let Err(e) = access.set_access_user(user_id, Some(modified_user), sql_conn).await {
                                            error!("Failed to deactivate user {user_id}: {e}");
                                        }
                                    }
                                }
                            }
                            info!("Auto-deactivated {} users due to inactivity: {:?}", users_to_deactivate.len(), users_to_deactivate);
                        }
                    },
                    complete => break,
                }
            }
            log::debug!("deactivate inactive users task finished");
        })
    };

    while let Some(command) = command_receiver.next().await {
        if let Err(err) = broker.process_broker_command(command, &ex).await {
            warn!("Process broker command error: {err}");
        }
    }

    session_token_expiration_task.cancel().await;
    deactivate_inactive_users_task.cancel().await;
}

#[derive(Copy, Clone)]
pub(crate) enum ServerMode {
    Tcp,
    WebSocket,
}

struct TlsConfig {
    cert: String,
    key: String,
}

pub(crate) fn load_certs(path: &str) -> std::io::Result<Vec<CertificateDer<'static>>> {
    rustls_pemfile::certs(&mut std::io::BufReader::new(std::fs::File::open(path)?))
        .collect::<Result<Vec<_>,_>>()
}

fn load_private_key(path: &str) -> std::io::Result<PrivateKeyDer<'static>> {
    rustls_pemfile::private_key(&mut std::io::BufReader::new(std::fs::File::open(path)?))?
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, format!("No private key found in {path}")))
}

pub(crate) trait AsyncReadWrite: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite> AsyncReadWrite for T {}

pub(crate) type AsyncReadWriteBox = Box<dyn AsyncReadWrite + Unpin + Send>;

async fn server_accept_loop(
    address: String,
    tls_config: Option<TlsConfig>,
    server_mode: ServerMode,
    broker_sender: UnboundedSender<BrokerCommand>,
    broker_config: SharedBrokerConfig,
    valve: stream_cancel::Valve,
    ex: Arc<smol::Executor<'static>>,
) -> shvrpc::Result<()> {
    let listener = smol::net::TcpListener::bind(&address)
        .await
        .map_err(|err| format!("Cannot listen on address {address}: {err}"))?;

    let scheme = match (server_mode, tls_config.is_some()) {
        (ServerMode::Tcp, false) => "tcp",
        (ServerMode::Tcp, true) => "ssl",
        (ServerMode::WebSocket, false) => "ws",
        (ServerMode::WebSocket, true) => "wss",
    };
    info!("Listening on {scheme}://{address}");

    let tls_acceptor = if let Some(tls_config) = &tls_config {
        info!("TLS enabled");
        let server_config = futures_rustls::rustls::ServerConfig::builder_with_provider(Arc::new(futures_rustls::rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(load_certs(&tls_config.cert)?, load_private_key(&tls_config.key)?)?;
        Some(futures_rustls::TlsAcceptor::from(Arc::new(server_config)))
    } else {
        None
    };

    let mut incoming = valve.wrap(listener.incoming());
    while let Some(stream) = incoming.next().await {
        let stream = match stream {
            Ok(stream) => stream,
            Err(err) => {
                error!("Failed to accept a TCP connection at {address}: {err}, waiting one second before accepting another connection");
                smol::Timer::after(Duration::from_secs(1)).await;
                continue;
            }
        };

        let peer_id = next_peer_id();
        let peer_addr = stream.peer_addr().as_ref().map(core::net::SocketAddr::ip).ok();
        peer_log!(peer_id, info, "Accepted TCP connection from peer: {peer_addr:?}");

        let tls_acceptor = tls_acceptor.clone();
        let broker_sender = broker_sender.clone();
        let broker_config = broker_config.clone();
        let peer_ex = ex.clone();
        spawn_and_log_error(&ex, async move {
            let stream: AsyncReadWriteBox = if let Some(tls_acceptor) = tls_acceptor {
                match tls_acceptor.accept(stream).timeout(Duration::from_secs(10)).await {
                    Some(Ok(stream)) => {
                        peer_log!(peer_id, info, "TLS handshake OK, peer: {peer_addr:?}");
                        Box::new(stream)
                    }
                    Some(Err(err)) => {
                        error!("TLS handshake FAILED, peer: {peer_addr:?}, err: {err}");
                        smol::Timer::after(Duration::from_secs(1)).await;
                        return Ok(());
                    }
                    None => {
                        error!("TLS handshake timed out, peer: {peer_addr:?}");
                        return Ok(());
                    }
                }
            } else {
                Box::new(stream)
            };

            peer::try_peer_loop(peer_id, peer_addr, server_mode, broker_sender, stream, broker_config, peer_ex).await
        }).detach();
    }
    Ok(())
}

pub async fn run_broker(broker_impl: BrokerImpl, command_receiver: UnboundedReceiver<BrokerCommand>, exit_receiver: oneshot::Receiver<()>, ex: Arc<smol::Executor<'static>>) -> shvrpc::Result<()> {
    let broker_sender = broker_impl.command_sender.clone();
    let broker_config = broker_impl.config.clone();
    let broker_task = ex.spawn(broker_loop(broker_impl, command_receiver, ex.clone()));
    let (trigger, valve) = stream_cancel::Valve::new();
    let mut listen_tasks = vec![];
    for Listen { url } in &broker_config.listen {
        let address_string = |url: &Url| {
            format!("{host}:{port}",
                host = url.host_str().unwrap_or("localhost"),
                port = url.port().unwrap_or_else(||
                    match url.scheme() {
                        "tcp" => 3755,
                        "ssl" => 3756,
                        "ws" => 8755,
                        "wss" => 8766,
                        scheme => {
                            info!("Unknown scheme: '{scheme}', assuming tcp");
                            3755
                        },
                    })
            )
        };
        let tls_config = |url: &Url| {
            let cert = url
                .query_pairs()
                .find_map(|(k, v)| (k == "cert").then_some(v))
                .ok_or_else(|| format!("Unspecified `cert` option in url: {url}"))?;
            let key = url
                .query_pairs()
                .find_map(|(k, v)| (k == "key").then_some(v))
                .ok_or_else(|| format!("Unspecified `key` option in url: {url}"))?;
            Ok::<_, String>(TlsConfig {
                cert: cert.into(),
                key: key.into(),
            })
        };

        let task = match url.scheme() {
            "tcp" => spawn_and_log_error(&ex, server_accept_loop(address_string(url), None, ServerMode::Tcp, broker_sender.clone(), broker_config.clone(), valve.clone(), ex.clone())),
            "ssl" => spawn_and_log_error(&ex, server_accept_loop(address_string(url), Some(tls_config(url)?), ServerMode::Tcp, broker_sender.clone(), broker_config.clone(), valve.clone(), ex.clone())),
            "ws" => spawn_and_log_error(&ex, server_accept_loop(address_string(url), None, ServerMode::WebSocket, broker_sender.clone(), broker_config.clone(), valve.clone(), ex.clone())),
            "wss" => spawn_and_log_error(&ex, server_accept_loop(address_string(url), Some(tls_config(url)?), ServerMode::WebSocket, broker_sender.clone(), broker_config.clone(), valve.clone(), ex.clone())),
            #[cfg(unix)]
            "serial" | "tty" => spawn_and_log_error(&ex, serial::try_serial_peer_loop(next_peer_id(), broker_sender.clone(), url.path().into(), broker_config.clone(), ex.clone())),
            #[cfg(not(unix))]
            "serial" | "tty" => {
                error!("URL scheme {} is not supported on this platform", url.scheme());
                continue;
            }
            _ => { spawn_and_log_error(&ex, async move { Ok(()) })}
        };
        listen_tasks.push(task);
    }

    let broker_peers = &broker_config.connections;
    for peer_config in broker_peers {
        debug!("{} enabled: {}", peer_config.name, peer_config.enabled);
        if !peer_config.enabled {
            continue
        }
        let scheme = peer_config.client.url.scheme();
        if !(matches!(scheme, "tcp" | "ssl") || cfg!(unix) && scheme == "serial") {
            if !cfg!(feature = "can") || scheme != "can" {
                // CAN connections are handled below
                error!("URL scheme {scheme} is not supported for a broker connection");
            }
            continue
        }
        let peer_id = next_peer_id();
        spawn_and_log_error(&ex, peer::broker_as_client_peer_loop_with_reconnect(peer_id, peer_config.clone(), broker_sender.clone())).detach();
    }

    #[cfg(feature = "can")]
    for can_interface_config in can_interfaces_config(&broker_config) {
        spawn_and_log_error(&ex, peer::can_interface_task(can_interface_config, broker_sender.clone(), broker_config.clone(), ex.clone())).detach();
    }

    ex.spawn(async move {
        if let Err(err) = exit_receiver.await {
            info!("exit_receiver cancelled: {err}");
        }
        broker_sender.close_channel();
        drop(trigger);
    }).detach();

    broker_task.await;

    for task in listen_tasks {
        task.await;
    }
    Ok(())
}

#[cfg(feature = "can")]
#[derive(Clone,Debug)]
pub(crate) struct CanConnectionConfig {
    pub local_address: u8,
    pub peer_address: u8,
    pub login_params: shvrpc::client::LoginParams,
    pub connection_settings: ConnectionMountSettings,
    pub reconnect_interval: Duration,
}

#[cfg(feature = "can")]
#[derive(Debug,Default)]
pub(crate) struct CanInterfaceConfig {
    pub interface: String,
    pub listen_addrs: Vec<u8>,
    pub connections: Vec<CanConnectionConfig>,
}

#[cfg(feature = "can")]
fn can_interfaces_config(broker_config: &crate::config::BrokerConfig) -> Vec<CanInterfaceConfig> {
    let mut interfaces: HashMap<String, CanInterfaceConfig> = HashMap::new();

    for Listen { url } in &broker_config.listen {
        if url.scheme() != "can" {
            continue
        }

        let iface = url.path();

        let Some(listen_addr) = url
            .query_pairs()
            .find(|(k, _)| k == "address")
            .and_then(|(_,v)| v
                .parse::<u8>()
                .inspect_err(|e| error!("Cannot parse CAN address from URL: {url}, {e}")).ok()
            ) else
        {
            continue
        };

        let iface_cfg = interfaces
            .entry(iface.to_string())
            .or_insert_with(|| CanInterfaceConfig { interface: iface.into(), ..Default::default() });

        iface_cfg.listen_addrs.push(listen_addr);
    }

    for connection_config in &broker_config.connections {
        let client_config = &connection_config.client;
        if !connection_config.enabled || client_config.url.scheme() != "can" {
            continue
        }

        let iface = client_config.url.path();

        let Some(local_address) = client_config.url
            .query_pairs()
            .find(|(k, _)| k == "local_address")
            .and_then(|(_,v)| v
                .parse::<u8>()
                .inspect_err(|e| error!("Cannot parse local CAN address from URL: {url}, {e}", url = client_config.url)).ok()
            ) else
        {
            continue
        };

        let Some(peer_address) = client_config.url
            .query_pairs()
            .find(|(k, _)| k == "peer_address")
            .and_then(|(_,v)| v
                .parse::<u8>()
                .inspect_err(|e| error!("Cannot parse peer CAN address from URL: {url}, {e}", url = client_config.url)).ok()
            ) else
        {
            continue
        };

        let login_params = crate::peer::login_params_from_client_config(client_config);
        let connection_settings = connection_config.connection_settings.clone();

        let reconnect_interval = connection_config.client.reconnect_interval.unwrap_or_else(|| {
            const DEFAULT_RECONNECT_INTERVAL_SEC: u64 = 10;
            debug!("Peer broker connection reconnect interval is not set explicitly, default value {DEFAULT_RECONNECT_INTERVAL_SEC}s will be used.");
            std::time::Duration::from_secs(DEFAULT_RECONNECT_INTERVAL_SEC)
        });

        let iface_cfg = interfaces
            .entry(iface.to_string())
            .or_insert_with(|| CanInterfaceConfig { interface: iface.into(), ..Default::default() });

        iface_cfg.connections.push(CanConnectionConfig { local_address, peer_address, login_params, reconnect_interval, connection_settings });
    }

    interfaces.into_values().collect()
}


struct DisconnectPeerReason {
    msg: String,
    msg_for_peer: Option<String>,
}

// Fetches base defined roles for a user.
pub(crate) fn user_base_roles(oauth2_user_groups: &BTreeMap<PeerId, Vec<String>>, access_config: &AccessConfig, peer: &Peer) -> Vec<String> {
    if let Some(roles) = oauth2_user_groups.get(&peer.id) {
        return roles.clone()
    }

    access_config
        .access_user(peer.kind.user())
        .map_or_default(|user| user.roles.clone())
}

#[derive(Debug)]
pub(crate) struct Session {
    last_activity: DateTime,
    user: String,
    token: String,
    oauth2_user_groups: Vec<String>,
}

#[derive(Debug, Default)]
pub struct LastLogin(BTreeMap<String, shvproto::DateTime>);

impl LastLogin {
    pub fn new(map: BTreeMap<String, shvproto::DateTime>) -> Self {
        Self(map)
    }

    pub fn get(&self) -> &BTreeMap<String, shvproto::DateTime> {
        &self.0
    }

    pub async fn set_last_login(&mut self, id: &str, timestamp: shvproto::DateTime, sql_connection: Option<&async_sqlite::Client>) -> shvrpc::Result<Option<shvproto::DateTime>> {
        let json = serde_json::to_string(&timestamp).unwrap_or_else(|e| {
            error!("Generate SQL entry error: {e}");
            "".to_string()
        });
        if let Some(sql_connection) = sql_connection {
            let sqlop = if self.0.contains_key(id) {
                UpdateSqlOperation::Update { table: TBL_LAST_LOGIN, id, json }
            } else {
                UpdateSqlOperation::Insert { table: TBL_LAST_LOGIN, id, json }
            };

            update_sql(vec![sqlop], sql_connection).await?;
        }

        Ok(self.0.insert(id.to_string(), timestamp))
    }
}

pub struct BrokerImpl {
    config: SharedBrokerConfig,
    nodes: BTreeMap<String, Box<dyn ShvNode>>,

    peers: Arc<RwLock<BTreeMap<PeerId, Peer>>>,
    mounts: BTreeMap<String, Mount>,
    access: Arc<RwLock<AccessConfig>>,

    oauth2_user_groups: Arc<RwLock<BTreeMap<PeerId, Vec<String>>>>,

    // session_token -> username
    session_tokens: Arc<RwLock<Vec<Session>>>,

    last_login: Arc<RwLock<LastLogin>>,
    policies: Arc<RwLock<Policies>>,

    command_sender: UnboundedSender<BrokerCommand>,
    subscr_cmd_sender: UnboundedSender<SubscriptionCommand>,

    sql_connection: Option<async_sqlite::Client>,

    pending_rpc_calls: Vec<PendingRpcCall>,
}

fn split_last_fragment(mount_point: &str) -> (&str, &str) {
    mount_point.rfind('/').map_or(("", mount_point), |ix| {
        #[expect(clippy::string_slice, reason = "We expect ASCII strings")]
        let dir = &mount_point[ix + 1..];
        #[expect(clippy::string_slice, reason = "We expect ASCII strings")]
        let prefix = &mount_point[..ix];
        (prefix, dir)
    })
}

async fn forward_subscriptions_task(
    mut subscr_cmd_receiver: UnboundedReceiver<SubscriptionCommand>,
    broker_command_sender: UnboundedSender<BrokerCommand>,
) -> shvrpc::Result<()>
{
    const TIMEOUT: Duration = Duration::from_secs(10);
    const RETRY_DELAY: Duration = Duration::from_secs(10);

    #[derive(Debug)]
    struct SubscriptionParamWrapper(SubscriptionParam);

    impl PartialEq for SubscriptionParamWrapper {
        fn eq(&self, other: &Self) -> bool {
            self.0.ri == other.0.ri
        }
    }

    impl Eq for SubscriptionParamWrapper { }

    impl std::hash::Hash for SubscriptionParamWrapper {
        fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
            self.0.ri.hash(state);
        }
    }

    let mut scheduled_retries: HashMap<(PeerId, SubscribeApi, SubscriptionParamWrapper), Instant> = HashMap::new();

    async fn call_subscribe_action(
        action: SubscriptionAction,
        peer_id: PeerId,
        subscribe_api: SubscribeApi,
        subscription: SubscriptionParam,
        broker_command_sender: &UnboundedSender<BrokerCommand>,
    ) -> shvrpc::Result<()> {
        let path = subscribe_api.path();
        let method = action.method_name();
        let param = match subscribe_api {
            SubscribeApi::V2 => {
                let ri = &subscription.ri;
                shvproto::make_map!(
                    "path" => shv_path_glob_to_prefix(ri.path()),
                    "source" => if ri.method() == "*" { "" } else { ri.method() },
                    "method" => ri.signal().unwrap_or_default(),
                    "signal" => ri.signal().unwrap_or_default(),
                ).into()
            }
            SubscribeApi::V3 => match action {
                SubscriptionAction::Subscribe => subscription.to_rpcvalue(),
                SubscriptionAction::Unsubscribe => subscription.ri.to_string().into(),
            },
        };
        peer_log!(peer_id, debug, target: "Subscr", "calling {method}, path: {path}, param: {param}");
        let (response_sender, mut response_receiver) = unbounded();
        let cmd = BrokerCommand::RpcCall {
            peer_id,
            request: RpcMessage::new_request(path, method).with_param(param),
            response_sender,
        };
        broker_command_sender
            .unbounded_send(cmd)?;
        response_receiver
            .recv()
            .await?
            .to_rpcmesage()?;
        Ok(())
    }

    async fn call_subscribe_action_with_timeout(
        action: SubscriptionAction,
        peer_id: PeerId,
        subscribe_api: SubscribeApi,
        subscription: SubscriptionParam,
        broker_command_sender: &UnboundedSender<BrokerCommand>,
        timeout: Duration,
    ) -> Result<(), ()> {
        let method = action.method_name();
        let res = call_subscribe_action(
            action,
            peer_id,
            subscribe_api,
            subscription.clone(),
            broker_command_sender,
        )
        .timeout(timeout)
        .await;

        match res {
            Some(Ok(())) => {
                peer_log!(peer_id, debug, target: "Subscr", "call {method} SUCCESS, subscription: {subscription:?}");
                Ok(())
            }
            Some(Err(e)) => {
                peer_log!(peer_id, error, target: "Subscr", "call {method} error: {e}, subscription: {subscription:?}");
                // Do not retry the subscribe on an RpcError unless it's timeout.
                // We assume that the call would end up with the same error, so
                // we rather return Ok here and just log the error.
                Ok(())
            }
            None => {
                peer_log!(peer_id, error, target: "Subscr", "call {method} TIMEOUT after {timeout:?}, subscription: {subscription:?}");
                Err(())
            }
        }
    }

    loop {
        let next_retry_time = scheduled_retries
            .values()
            .min()
            .copied();
        let now = Instant::now();
        let next_delay = next_retry_time
            .map(|t| t.saturating_duration_since(now));

        let mut next_cmd_fut = subscr_cmd_receiver.next().fuse();
        let mut sleep_fut = std::pin::pin!(FutureExt::fuse(
                async move {
                    if let Some(delay) = next_delay {
                        smol::Timer::after(delay).await;
                    } else {
                        futures::future::pending::<()>().await;
                    }
                }
        ));

        debug!(target: "Subscr", "scheduled retries: {scheduled_retries:?}");

        futures::select! {
            maybe_cmd = next_cmd_fut => {
                let Some(SubscriptionCommand { peer_id, api, param, action }) = maybe_cmd else {
                    break
                };

                let key = (peer_id, api, SubscriptionParamWrapper(param.clone()));

                match action {
                    SubscriptionAction::Unsubscribe => {
                        scheduled_retries.remove(&key);
                        call_subscribe_action_with_timeout(action, peer_id, api, param, &broker_command_sender, TIMEOUT).await.ok();
                    }

                    SubscriptionAction::Subscribe => {
                        let result = call_subscribe_action_with_timeout(action, peer_id, api, param, &broker_command_sender, TIMEOUT).await;

                        if result.is_err() {
                            scheduled_retries.insert(key, Instant::now() + RETRY_DELAY);
                        } else {
                            scheduled_retries.remove(&key);
                        }
                    }
                }
            }

            () = sleep_fut => {
                let now = Instant::now();
                let results = scheduled_retries
                    .iter()
                    .filter_map(|(key, time)| (*time <= now).then_some(key))
                    .map(|(peer_id, api, SubscriptionParamWrapper(param))| {
                        let (peer_id, api, param) = (*peer_id, *api, param.clone());
                        let broker_command_sender = broker_command_sender.clone();
                        async move {
                            let res = call_subscribe_action_with_timeout(SubscriptionAction::Subscribe, peer_id, api, param.clone(), &broker_command_sender, TIMEOUT).await;
                            ((peer_id, api, SubscriptionParamWrapper(param)), res)
                        }
                    })
                    .collect::<FuturesUnordered<_>>()
                    .collect::<Vec<_>>()
                    .await;

                for (key, res) in results {
                    if res.is_err() {
                        scheduled_retries.insert(key, Instant::now() + RETRY_DELAY);
                    } else {
                        scheduled_retries.remove(&key);
                    }
                }
            }
        }
    }

    Ok(())
}

async fn set_subscribe_api(peers: &RwLock<BTreeMap<PeerId, Peer>>, peer_id: PeerId, subscribe_api: Option<SubscribeApi>) -> shvrpc::Result<()> {
    let mut peers = peers.write().await;
    let peer = peers.get_mut(&peer_id).ok_or("Peer not found")?;
    peer.subscribe_api = subscribe_api;
    Ok(())
}

async fn check_subscribe_api(peers: &RwLock<BTreeMap<PeerId, Peer>>, command_sender: UnboundedSender<BrokerCommand>, peer_id: PeerId) -> shvrpc::Result<Option<SubscribeApi>> {
    peer_log!(peer_id, debug, target: "Subscr", "check_subscribe_api");
    let broker_command_sender = command_sender.clone();
    let subscribe_api = {
        let (response_sender, mut response_receiver) = unbounded();
        let request = RpcMessage::new_request(".broker", METH_LS);
        let cmd = BrokerCommand::RpcCall {
            peer_id,
            request,
            response_sender,
        };
        broker_command_sender.unbounded_send(cmd)?;
        let resp = response_receiver.recv().await?.to_rpcmesage()?;
        match resp.response() {
            // Ok => this is a broker, and only V2 brokers have "clients", otherwise we'll assume V3.
            // Rust broker with SHV2 compatibility do not have "clients", just "client".
            Ok(Response::Success(result)) => {
                if result.as_list().iter().any(|elem| elem.as_str() == "clients") {
                    Some(SubscribeApi::V2)
                } else {
                    Some(SubscribeApi::V3)
                }
            }
            Ok(Response::Delay(_)) => return Err("Delay messages are not supported in SHV API version discovery.".into()),
            // .broker:ls failed, so this is not a broker.
            Err(_) => None,
        }
    };

    peer_log!(peer_id, debug, target: "Subscr", "Device subscribe API detected: {subscribe_api:?}");
    set_subscribe_api(peers, peer_id, subscribe_api).await?;
    Ok(subscribe_api)
}

impl BrokerImpl {
    #[expect(clippy::too_many_arguments, reason = "It's fine.")]
    pub fn new(
        config: SharedBrokerConfig,
        access: AccessConfig,
        last_login: LastLogin,
        policies: Policies,
        command_sender: UnboundedSender<BrokerCommand>,
        sql_connection: Option<async_sqlite::Client>,
        log_specification: Arc<StdRwLock<LogSpecification>>,
        ex: Arc<smol::Executor<'static>>
    ) -> Self {
        let (subscr_cmd_sender, subscr_cmd_receiver) = futures::channel::mpsc::unbounded();
        spawn_and_log_error(&ex, forward_subscriptions_task(subscr_cmd_receiver, command_sender.clone())).detach();
        let mut nodes: BTreeMap<String, Box<dyn ShvNode>> = BTreeMap::default();
        let mut mounts: BTreeMap<String, Mount> = BTreeMap::default();
        let peers = Arc::<RwLock<BTreeMap<PeerId, Peer>>>::default();
        let access = Arc::new(RwLock::new(access));
        let oauth2_user_groups = Arc::new(RwLock::new(BTreeMap::default()));
        let last_login = Arc::new(RwLock::new(last_login));
        let policies = Arc::new(RwLock::new(policies));
        let mut add_node = |path: &str, node: Box<dyn ShvNode>| {
            mounts
                .insert(path.into(), Mount::Node);
            nodes.insert(path.into(), node);
        };
        add_node(DIR_APP, Box::new(AppNode::new()));
        if config.tunnelling.enabled {
            add_node(".app/tunnel", Box::new(TunnelNode::new(peers.clone(), ex.clone())));
            if let Some(tsub_dir) = &config.tunnelling.tsub_dir {
                add_node(tsub_dir, Box::new(TunnelNode::new(peers.clone(), ex.clone())));
            }
        }
        add_node(DIR_BROKER, Box::new(BrokerNode::new(peers.clone(), config.clone(), sql_connection.clone(), oauth2_user_groups.clone(), access.clone(), policies.clone(), log_specification, ex)));
        add_node(
            DIR_BROKER_CURRENT_CLIENT,
            Box::new(BrokerCurrentClientNode::new(peers.clone(), subscr_cmd_sender.clone(), sql_connection.clone(), access.clone(), oauth2_user_groups.clone())),
        );
        add_node(
            DIR_BROKER_ACCESS_MOUNTS,
            Box::new(BrokerAccessMountsNode::new(sql_connection.clone(), access.clone())),
        );
        add_node(
            DIR_BROKER_ACCESS_USERS,
            Box::new(BrokerAccessUsersNode::new(sql_connection.clone(), access.clone())),
        );
        add_node(
            DIR_BROKER_ACCESS_ROLES,
            Box::new(BrokerAccessRolesNode::new(sql_connection.clone(), access.clone())),
        );
        add_node(
            DIR_BROKER_ACCESS_POLICIES,
            Box::new(BrokerAccessPoliciesNode::new(sql_connection.clone(), policies.clone())),
        );
        add_node(
            DIR_BROKER_ACCESS_LAST_LOGIN,
            Box::new(BrokerAccessLastLoginNode::new(last_login.clone())),
        );
        if config.shv2_compatibility {
            add_node(
                DIR_SHV2_BROKER_APP,
                Box::new(Shv2BrokerAppNode::new(peers.clone(), subscr_cmd_sender.clone())),
            );
            add_node(
                DIR_SHV2_BROKER_ETC_ACL_MOUNTS,
                Box::new(BrokerAccessMountsNode::new(sql_connection.clone(), access.clone())),
            );
            add_node(
                DIR_SHV2_BROKER_ETC_ACL_USERS,
                Box::new(BrokerAccessUsersNode::new(sql_connection.clone(), access.clone())),
            );
            add_node(
                DIR_SHV2_BROKER_ETC_ACL_ROLES,
                Box::new(BrokerAccessRolesNode::new(sql_connection.clone(), access.clone())),
            );
        }

        Self {
            nodes,
            pending_rpc_calls: vec![],
            command_sender,
            config,
            peers,
            mounts,
            access,
            oauth2_user_groups,
            subscr_cmd_sender,
            sql_connection,
            session_tokens: Arc::new(RwLock::default()),
            last_login,
            policies,
        }
    }

    async fn process_rpc_frame(&mut self, peer_id: PeerId, frame: RpcFrame) -> shvrpc::Result<()> {
        if frame.is_request() {
            let mut frame = frame;
            if let Some(mut req_user_id) = frame.user_id() {
                let peers = self.peers.read().await;
                let peer = peers.get(&peer_id).ok_or_else(|| RpcError::new(RpcErrorCode::MethodNotFound, "Peer not found"))?;
                let user_roles = user_base_roles(&*self.oauth2_user_groups.read().await, &*self.access.read().await, peer);
                let flatten_roles = self.access.read().await.flatten_roles(user_roles.as_slice());
                let user = peer.kind.user();

                // We only trust user_id chains from peers with the trusted_user_ids_role.
                if !flatten_roles.contains(&self.config.trusted_user_ids_role) {
                    req_user_id = "";
                }

                let broker_id = self.config.name.as_ref()
                    .map_or_default(|broker_id| format!(":{broker_id}"));
                let user_id_chain = format!("{req_user_id}{maybe_semicolon}{user}{broker_id}", maybe_semicolon = if !req_user_id.is_empty() {";"} else {""});
                frame.set_user_id(&user_id_chain);
            }
            let shv_path = frame.shv_path().unwrap_or_default().to_string();
            let method = frame.method().unwrap_or_default().to_string();
            let response_meta = RpcFrame::prepare_response_meta(&frame.meta)?;
            let access = Self::access_level_for_request_params(
                &self.peers,
                &self.oauth2_user_groups,
                &self.access,
                peer_id,
                &shv_path,
                &method,
                frame.tag(Tag::AccessLevel as i32).map(RpcValue::as_i32)).await;
            let (grant_access_level, grant_access) = match access {
                Ok(grant) => grant,
                Err(err) => {
                    Self::send_response(&self.peers, peer_id, response_meta, Err(err)).await?;
                    return Ok(());
                }
            };
            let required = BROKER_CLIENT_ACCESS_LEVEL;
            if starts_with_path(&shv_path, DIR_BROKER_CLIENT)
                && grant_access_level.is_none_or(|granted| granted < required as i32)
            {
                let err = RpcError::new(
                    RpcErrorCode::PermissionDenied,
                    format!("Insufficient permissions. Method '{shv_path}:{method}()' requires {required:?}"),
                );
                Self::send_response(&self.peers, peer_id, response_meta, Err(err)).await?;
                return Ok(());
            }
            let local_result = process_local_dir_ls(&self.mounts, &frame);
            if let Some(result) = local_result {
                Self::send_response(&self.peers, peer_id, response_meta, result).await?;
                return Ok(());
            }
            //let self.= self.read().map_err(|e| e.to_string())?;
            let paths = find_longest_path_prefix(
                &self.mounts,
                &shv_path,
            );
            if let Some((mount_point, node_path)) = paths {
                enum Action {
                    ToPeer(UnboundedSender<BrokerToPeerMessage>, BrokerToPeerMessage),
                    NodeRequest {
                        node_id: String,
                        frame: RpcFrame,
                        ctx: NodeRequestContext,
                    },
                }
                let action = {
                    let mut frame = frame;
                    frame.push_caller_id(peer_id);
                    frame.set_shvpath(node_path);
                    frame.set_tag(Tag::AccessLevel as i32, grant_access_level.map(RpcValue::from));
                    frame.set_tag(Tag::Access as i32, grant_access.map(RpcValue::from));
                    match self.mounts.get(mount_point).expect("Should be mounted") {
                        Mount::Peer(device_peer_id) => {
                            let sender = self
                                .peers
                                .read()
                                .await
                                .get(device_peer_id)
                                .ok_or("peer ID must exist")?
                                .sender
                                .clone();
                            Action::ToPeer(sender, BrokerToPeerMessage::SendFrame(frame))
                        }
                        Mount::Node => Action::NodeRequest {
                            node_id: mount_point.to_string(),
                            frame,
                            ctx: NodeRequestContext {
                                peer_id,
                                node_path: node_path.to_string(),
                            },
                        },
                    }
                };
                match action {
                    Action::ToPeer(sender, msg) => {
                        sender.unbounded_send(msg)?;
                        return Ok(());
                    }
                    Action::NodeRequest { node_id, frame, ctx, } => {
                        let node = self.nodes.get(&node_id).expect("Should be mounted");
                        match node.is_request_granted(&frame, &ctx).await {
                            RequestedGranted::Granted => {
                                let result = match node.process_request_and_dir_ls(&frame, &ctx).await {
                                    Err(e) => Err(RpcError::new(
                                        RpcErrorCode::MethodCallException,
                                        e.to_string(),
                                    )),
                                    Ok(ProcessRequestRetval::MethodNotFound) => Err(RpcError::new(
                                        RpcErrorCode::MethodNotFound,
                                        format!(
                                            "Method {}:{} not found.",
                                            shv_path,
                                            frame.method().unwrap_or_default()
                                        ),
                                    )),
                                    Ok(ProcessRequestRetval::RetvalDeferred) => return Ok(()),
                                    Ok(ProcessRequestRetval::Retval(result)) => Ok(result),
                                };
                                Self::send_response(&self.peers, peer_id, response_meta, result).await?;
                            },
                            RequestedGranted::Denied {required, granted} => {
                                let err = RpcError::new(
                                    RpcErrorCode::PermissionDenied,
                                    format!("Insufficient permissions. \
                                        Method '{}:{}()' \
                                        called with access level {:?}, required {} ({:?})",
                                        shv_path,
                                        frame.method().unwrap_or_default(),
                                        granted,
                                        required as i32,
                                        required,
                                    ),
                                );
                                Self::send_response(&self.peers, peer_id, response_meta, Err(err)).await?;
                            },
                            RequestedGranted::NotFound => {
                                let err = RpcError::new(
                                    RpcErrorCode::MethodNotFound,
                                    format!(
                                        "Unknown method on path '{}:{}()'",
                                        shv_path,
                                        frame.method().unwrap_or_default()
                                    ),
                                );
                                Self::send_response(&self.peers, peer_id, response_meta, Err(err)).await?;

                            },
                        }
                        // } else {
                    }
                }
            } else {
                let err = RpcError::new(
                    RpcErrorCode::MethodNotFound,
                    format!("Invalid shv path {shv_path}:{method}()"),
                );
                Self::send_response(&self.peers, peer_id, response_meta, Err(err)).await?;
            }
            return Ok(());
        } else if frame.is_response() {
            if self.peers.read().await.get(&peer_id).is_some_and(|peer| peer.mount_point.is_none()) {
                return Err("Ignoring a response from a non-mounted peer".into());
            }
            let mut frame = frame;
            if let Some(fwd_peer_id) = frame.pop_caller_id() {
                if frame.tag(RevCallerIds as i32).is_some() {
                    frame.push_caller_id(peer_id);
                }
                let sender = self
                    .peers
                    .read()
                    .await
                    .get(&fwd_peer_id)
                    .map(|p| p.sender.clone());
                if let Some(sender) = sender {
                    sender.unbounded_send(BrokerToPeerMessage::SendFrame(frame))?;
                } else {
                    warn!("Cannot find peer for response peer-id: {fwd_peer_id}");
                }
            } else {
                self.process_pending_broker_rpc_call(peer_id, frame)?;
            }
        } else if frame.is_signal() {
            Self::emit_rpc_signal_frame(&self.peers, peer_id, &frame).await?;
        }
        Ok(())
    }
    pub(crate) async fn emit_rpc_signal_frame(
        peers: &RwLock<BTreeMap<PeerId, Peer>>,
        originating_peer_id: PeerId,
        signal_frame: &RpcFrame,
    ) -> shvrpc::Result<()> {
        assert!(signal_frame.is_signal());
        let frames: Vec<_> = {
            let mut shv_path = signal_frame.shv_path().unwrap_or_default().to_string();
            if let Some(peer) = peers.read().await.get(&originating_peer_id) {
                if let PeerKind::Broker(connection_settings) = &peer.kind {
                    // remove imported_shv_root in notifications coming from broker
                    if let Some(new_path) = cut_prefix(&shv_path, &connection_settings.imported_shv_root) {
                        shv_path = new_path;
                    }
                }

                if let Some(mount_point) = &peer.mount_point {
                    shv_path = join_path(mount_point, &shv_path);
                } else {
                    return Err("Ignoring a signal from a non-mounted peer".into());
                }
            }
            let ri = ShvRI::from_path_method_signal(
                &shv_path,
                signal_frame.source().unwrap_or("get"),
                signal_frame.method(),
            )?;
            peers
                .read()
                .await
                .values()
                .filter(|peer| peer.is_signal_subscribed(&ri))
                .map(|peer| {
                    let mut frame = signal_frame.clone();
                    frame.set_shvpath(&shv_path);
                    (frame, peer.sender.clone())
                })
                .collect()
        };
        for (frame, sender) in frames {
            sender.unbounded_send(BrokerToPeerMessage::SendFrame(frame))?;
        }
        Ok(())
    }

    async fn start_broker_rpc_call(
        &mut self,
        request: RpcMessage,
        pending_call: PendingRpcCall,
    ) -> shvrpc::Result<()> {
        let sender = self
            .peers
            .read()
            .await
            .get(&pending_call.peer_id)
            .ok_or_else(|| format!("Invalid peer ID: {}", pending_call.peer_id))?
            .sender
            .clone();
        // let rqid = data.request.request_id().ok_or("Missing request ID")?;
        self.pending_rpc_calls.push(pending_call);
        sender.unbounded_send(BrokerToPeerMessage::SendFrame(request.to_frame()?))?;
        Ok(())
    }

    fn process_pending_broker_rpc_call(
        &mut self,
        peer_id: PeerId,
        response_frame: RpcFrame,
    ) -> shvrpc::Result<()> {
        assert!(response_frame.is_response());
        assert_eq!(response_frame.caller_ids().as_slice(), [] as [i64; 0]);
        let rqid = response_frame
            .request_id()
            .ok_or("Request ID must be set.")?;
        let pending_call_ix = self.pending_rpc_calls.iter().position(|pc| {
            let request_id = pc.request_meta.request_id().unwrap_or_default();
            request_id == rqid && pc.peer_id == peer_id
        });
        if let Some(ix) = pending_call_ix {
            let pending_call = self.pending_rpc_calls.remove(ix);
            pending_call.response_sender.unbounded_send(response_frame)?;
        }
        Self::gc_pending_rpc_calls(&mut self.pending_rpc_calls)?;
        Ok(())
    }

    fn gc_pending_rpc_calls(pending_rpc_calls: &mut Vec<PendingRpcCall>) -> shvrpc::Result<()> {
        let now = Instant::now();
        const TIMEOUT: Duration = Duration::from_mins(1);
        let timed_out = pending_rpc_calls
            .extract_if(.., |pending_call| now.duration_since(pending_call.started) > TIMEOUT);
        for timed_out_pending_call in timed_out {
            let mut msg = RpcMessage::from_meta(timed_out_pending_call.request_meta.clone());
            msg.set_error(RpcError::new(
                    RpcErrorCode::MethodCallTimeout,
                    "Method call timeout",
            ));
            timed_out_pending_call.response_sender.unbounded_send(msg.to_frame()?)?;
        }
        Ok(())
    }

    async fn user_is_allowed_to_login(&self, peer_id: PeerId, user: &str, ip_addr: Option<core::net::IpAddr>) -> bool {
        if let Some(ip_addr) = ip_addr && !self.login_allowed_from_ip(peer_id, user, ip_addr).await {
            peer_log!(peer_id, info, "login disallowed, because the peer's IP address ({ip_addr}) is not allowed");
            return false;
        }

        if self.user_deactivated(user).await {
            return false;
        }

        if self.user_expired(user).await {
            peer_log!(peer_id, info, "login disallowed, because the user ({user}) has expired");
            return false;
        }

        true
    }

    async fn get_or_create_token(&self, user: &str, oauth2_user_groups: Vec<String>) -> SessionToken {
        let mut session_tokens = self.session_tokens.write().await;
        let token = if let Some(Session { token, ..}) = session_tokens.iter().find(|session| session.user == user) {
            token.clone()
        } else {
            let token = uuid::Uuid::new_v4().to_string();
            session_tokens.push(Session {
                last_activity: shvproto::DateTime::now(),
                user: user.to_string(),
                token: token.clone(),
                oauth2_user_groups,
            });
            token
        };

        SessionToken(format!("{SESSION_TOKEN_PREFIX}{token}"))
    }

    async fn process_broker_command(&mut self, broker_command: BrokerCommand, ex: &smol::Executor<'static>) -> shvrpc::Result<()> {
        match broker_command {
            BrokerCommand::FrameReceived {
                originating_peer_id: peer_id,
                frame,
            } => {
                if let Err(err) = self.process_rpc_frame(peer_id, frame).await {
                    warn!("Process RPC frame error: {err}");
                }
            }
            BrokerCommand::NewPeer {
                peer_id: new_peer_id,
                peer_kind,
                sender,
                result_sender,
            } => {
                let user = peer_kind.user();
                let previous_login = self.last_login.write().await
                    .set_last_login(user, shvproto::DateTime::now(), self.sql_connection.as_ref())
                    .await
                    .inspect_err(|err| log::error!("Unable to set last_login for {user}: {err}"))
                    .ok();
                peer_log!(new_peer_id, debug, "New peer, user: {user:?}, last_login: {previous_login:?}");
                let peer_add_result = self.add_peer(new_peer_id, peer_kind, sender.clone()).await;
                match (peer_add_result, result_sender) {
                    (Err(DisconnectPeerReason {msg, msg_for_peer}), Some(result_sender)) => {
                        result_sender.send(Err(msg_for_peer.unwrap_or_else(|| "Peer registration failed".to_string()))).ok();
                        return Err(msg.into());
                    }
                    (Err(DisconnectPeerReason {msg, msg_for_peer}), None) => {
                        sender.unbounded_send(BrokerToPeerMessage::DisconnectByBroker {reason: msg_for_peer})?;
                        return Err(msg.into());
                    }
                    (Ok(()), Some(result_sender)) => {
                        result_sender.send(Ok(())).ok();
                    }
                    (Ok(()), None) => {}
                }

                let mount_point = Self::mount_point(&self.peers, new_peer_id).await;
                if let Some(mount_point) = mount_point {
                    let (shv_path, dir) = split_last_fragment(&mount_point);
                    let msg = RpcMessage::new_signal_with_source(shv_path, SIG_LSMOD, METH_LS)
                        .with_param(Map::from([(dir.to_string(), true.into())]));
                    Self::emit_rpc_signal_frame(&self.peers, 0, &msg.to_frame()?)
                        .await?;

                    let msg = RpcMessage::new_signal(&mount_point, SIG_MNTMOD)
                        .with_param(true);
                    Self::emit_rpc_signal_frame(&self.peers, 0, &msg.to_frame()?)
                        .await?;

                    let peers = self.peers.clone();
                    let command_sender = self.command_sender.clone();
                    let subscr_cmd_sender = self.subscr_cmd_sender.clone();

                    spawn_and_log_error(ex, async move {
                        if check_subscribe_api(peers.as_ref(), command_sender, new_peer_id).await?.is_none() {
                            return Ok(());
                        }
                        let forwarded_ris = peers.read()
                            .await
                            .iter()
                            .filter_map(|(peer_id, peer)| (*peer_id != new_peer_id).then_some(peer))
                            .flat_map(|peer| peer.subscriptions.iter().map(|s| s.param.ri.clone()))
                            .collect::<Vec<_>>();
                        if let Some(new_peer) = peers.write().await.get_mut(&new_peer_id) {
                            for ri in forwarded_ris {
                                new_peer
                                    .add_forwarded_subscription(&ri, &subscr_cmd_sender)
                                    .inspect_err(|e| peer_log!(new_peer_id, warn, "Cannot add forwarded subscription: {ri}, err: {e}"))
                                    .ok();
                                }
                        }
                        Ok(())
                    }).detach();
                }
            }
            BrokerCommand::PeerGone { peer_id } => {
                peer_log!(peer_id, debug, "Peer gone");
                let mount_point = self.remove_peer(peer_id).await?;
                if let Some(mount_point) = mount_point {
                    let mut lsmod_path = mount_point.as_ref();
                    let mut lsmod_value = "";
                    while !mount_point.is_empty() {
                        (lsmod_path, lsmod_value) = split_last_fragment(lsmod_path);
                        if self.mounts.keys().map(|path| split_last_fragment(path).0).any(|path| path == lsmod_path) {
                            break;
                        }
                    }

                    peer_log!(peer_id, debug, "Unmounting peer from: {mount_point}.");
                    let msg = RpcMessage::new_signal_with_source( lsmod_path, SIG_LSMOD, METH_LS)
                        .with_param(Map::from([(lsmod_value.to_string(), false.into())]));
                    Self::emit_rpc_signal_frame(&self.peers, 0, &msg.to_frame()?)
                        .await?;

                    let msg = RpcMessage::new_signal( &mount_point, SIG_MNTMOD)
                        .with_param(false);
                    Self::emit_rpc_signal_frame(&self.peers, 0, &msg.to_frame()?)
                        .await?;
                }
                self.pending_rpc_calls.retain(|c| c.peer_id != peer_id);
            }
            BrokerCommand::CheckToken { sender, peer_id, ip_addr, token } => {
                let result = 'result: {
                    let mut session_tokens = self.session_tokens.write().await;
                    let Some(Session { last_activity, user, oauth2_user_groups, ..}) = session_tokens.iter_mut().find(|session| session.token == token) else {
                        break 'result None;
                    };

                    if !self.user_is_allowed_to_login(peer_id, user, ip_addr).await {
                        break 'result None;
                    }

                    *last_activity = shvproto::DateTime::now();

                    // Restore oauth2 groups associated with this session token to the new peer_id.
                    self
                        .oauth2_user_groups
                        .write()
                        .await
                        .insert(peer_id, oauth2_user_groups.clone());

                    Some((user.clone(), SessionToken(token)))
                };

                if sender.send(result).is_err() {
                    debug!("CheckToken receiver dropped before sending the response");
                }
            },
            BrokerCommand::CheckAuth {
                sender,
                ip_addr,
                peer_id,
                nonce,
                user,
                password,
                login_type
            } => {
                let result = 'result: {
                    if !self.user_is_allowed_to_login(peer_id, &user, ip_addr).await {
                        break 'result false;
                    }

                    let Some(shapwd) = self.sha_password(&user).await else {
                        break 'result false;
                    };

                    match login_type.as_str() {
                        "PLAIN" => {
                            let client_shapass = sha1_hash(password.as_bytes());
                            client_shapass == shapwd
                        },
                        "SHA1" => {
                            nonce.as_ref().map_or_else(|| {
                                peer_log!(peer_id, debug, "user tried SHA1 login without using `:hello`");
                                false
                            }, |nonce| {
                                let mut data = nonce.as_bytes().to_vec();
                                data.extend_from_slice(shapwd.as_bytes());
                                password == sha1_hash(&data)
                            })
                        },
                        _ => {
                            peer_log!(peer_id, debug, "unknown login type '{login_type}'");
                            false
                        }
                    }
                };

                let result = if result {
                    Some(self.get_or_create_token(&user, vec![]).await)
                } else {
                    None
                };
                if sender.send(result).is_err() {
                    debug!("CheckAuth receiver dropped before sending the response");
                }
            }
            #[cfg(any(feature = "entra-id", feature = "google-auth"))]
            BrokerCommand::SetOAuth2Groups { peer_id, sender, user, groups } => {
                self
                    .oauth2_user_groups
                    .write()
                    .await
                    .insert(peer_id, groups.clone());

                let session_token = self.get_or_create_token(&user, groups).await;
                if sender.send(session_token).is_err() {
                    debug!("SetOAuth2Groups receiver dropped before sending the response");
                }
            }
            BrokerCommand::RpcCall {
                peer_id,
                request,
                response_sender,
            } => {
                let request_meta = request.meta().clone();
                let mut rq2 = request;
                // broker calls can have any access level, set 'su' to bypass client access control
                rq2.set_access_level(AccessLevel::Superuser);
                self.start_broker_rpc_call(
                    rq2,
                    PendingRpcCall {
                        peer_id,
                        request_meta,
                        response_sender,
                        started: Instant::now(),
                    },
                ).await?;
            }
        }
        Ok(())
    }

    async fn mount_point(peers: &RwLock<BTreeMap<PeerId, Peer>>, peer_id: PeerId) -> Option<String> {
        peers
            .read()
            .await
            .get(&peer_id)
            .and_then(|peer| peer.mount_point.clone())
    }

    pub(crate) async fn access_level_for_request_params(
        peers: &RwLock<BTreeMap<PeerId, Peer>>,
        oauth2_user_groups: &RwLock<BTreeMap<PeerId, Vec<String>>>,
        access: &RwLock<AccessConfig>,
        peer_id: PeerId,
        shv_path: &str,
        method: &str,
        access_level: Option<i32>,
    ) -> Result<(Option<i32>, Option<String>), RpcError>
    {
        if method.is_empty() {
            return Err(RpcError::new(
                RpcErrorCode::PermissionDenied,
                "Method is empty",
            ));
        }
        let peers = peers.read().await;
        let peer = peers
            .get(&peer_id)
            .ok_or_else(|| RpcError::new(RpcErrorCode::MethodNotFound, "Peer not found"))?;
        let ri = match ShvRI::from_path_method_signal(shv_path, method, None) {
            Ok(ri) => ri,
            Err(e) => return Err(RpcError::new(RpcErrorCode::InvalidRequest, e)),
        };
        log!(target: "Access", Level::Debug, "SHV RI: {ri}");

        let oauth2_user_groups = oauth2_user_groups.read().await;
        let access_config = access.read().await;
        let user_roles = user_base_roles(&oauth2_user_groups, &access_config, peer);
        // request from logged-in user,
        // it can be client, device, child broker or parent broker as client
        let flatten_roles = access_config.flatten_roles(user_roles.as_slice());
        log!(target: "Access", Level::Debug, "User: '{user}', flatten roles: {:?}", flatten_roles, user = peer.kind.user());

        let access_level_from_flatten_roles = async |flatten_roles: Vec<String>| {
            let found_grant = flatten_roles
                .into_iter()
                .filter_map(|role_name| access_config.role_access_rules().get(&role_name)
                    .inspect(|_| log!(target: "Access", Level::Debug, "----------- access for role: {role_name}"))
                )
                .find_map(|rules| {
                    rules
                        .iter()
                        .inspect(|rule| log!(target: "Access", Level::Debug, "\trule: {}", rule.glob.as_str()))
                        .find(|rule| rule.glob.match_shv_ri(&ri))
                })
                .inspect(|_| log!(target: "Access", Level::Debug, "\t\t HIT"))
                .map(|rule| (rule.access_level as i32, rule.access.clone()));

            match found_grant {
                Some((access_level, access)) => Ok((Some(access_level), Some(access))),
                None => Err(
                    RpcError::new(
                        RpcErrorCode::PermissionDenied,
                        format!("Access denied for client: {peer_id}, user: '{user}'", user = peer.kind.user()),
                    )
                ),
            }
        };
        // client (especially parent broker) can set access level for its request
        // cap it to the maximum level allowed by its access rights configured in the broker
        let mut max_level = access_level_from_flatten_roles(flatten_roles).await;
        if let Ok((Some(max_level), _access)) = &mut max_level
            && let Some(access_level) = access_level
                && *max_level > access_level {
                    log!(target: "Access", Level::Debug, "\tAccess level requested by client: {access_level} capped to: {max_level}");
                    *max_level = access_level;
                }
        max_level
    }

    async fn remove_peer(&mut self, peer_id: PeerId) -> shvrpc::Result<Option<String>> {
        let mount_point = Self::mount_point(&self.peers, peer_id).await;
        if let Some(mount_point) = mount_point.as_ref() {
            peer_log!(peer_id, info, "Unmounting peer at: {mount_point}");
        }
        let mut peers = self.peers.write().await;
        if let Some(removed_peer) = peers.remove(&peer_id) {
            for subscr in removed_peer.subscriptions {
                let ri = subscr.param.ri;
                for peer in peers.values_mut() {
                    peer.remove_forwarded_subscription(&ri, &self.subscr_cmd_sender)
                        .inspect_err(|e| peer_log!(peer_id, warn, "Cannot remove forwarded subscription: {ri}, err: {e}"))
                        .ok();
                }
            }
        }
        self.mounts.retain(|_k, v| {
            if let Mount::Peer(id) = v
                && *id == peer_id {
                    return false;
                }
            true
        });

        self.oauth2_user_groups.write().await.remove(&peer_id);
        Ok(mount_point)
    }

    async fn add_peer(&mut self, peer_id: PeerId, peer_kind: PeerKind, sender: UnboundedSender<BrokerToPeerMessage>) -> Result<(), DisconnectPeerReason> {
        // this might happen when connection to parent broker is restored
        // after parent broker reset
        assert!(!self.peers.read().await.contains_key(&peer_id), "Peer ID: {peer_id} exists already!");
        let client_path = join_path(DIR_BROKER_CLIENT, peer_id.to_string());
        let (effective_mount_point, via_device_id, is_broker_as_client_mount) = match &peer_kind {
            PeerKind::Client { .. } => (None, false, false),
            PeerKind::Broker(connection_settings) => {
                if connection_settings.mount_point.is_empty() {
                    (None, false, false)
                } else {
                    (Some(connection_settings.mount_point.clone()), false, true)
                }
            }
            PeerKind::Device {
                device_id,
                mount_point,
                ..
            } => 'find_mount: {
                if let Some(mount_point) = mount_point {
                    peer_log!(peer_id, info, "mounted on path: '{mount_point}'");
                    break 'find_mount (Some(mount_point.clone()), false, false);
                }

                if let Some(device_id) = &device_id {
                    match self.access.read().await.access_mount(device_id) {
                        None => {
                            let msg = format!("Cannot find mount point for device ID: '{device_id}'");
                            return Err(DisconnectPeerReason {
                                msg_for_peer: Some(msg.clone()),
                                msg,
                            });
                        }
                        Some(mount) => {
                            let mount_point = mount.mount_point.clone();
                            peer_log!(peer_id, info, "device id: {device_id} mounted on path: '{mount_point}'");
                            break 'find_mount (Some(mount_point), true, false);
                        }
                    }
                }
                (None, false, false)
            }
        };

        let peer = Peer {
            id: peer_id,
            kind: peer_kind,
            sender,
            mount_point: effective_mount_point.clone(),
            subscribe_api: None,
            subscriptions: vec![],
            forwarded_subscriptions: vec![],
        };

        if user_base_roles(&*self.oauth2_user_groups.read().await, &*self.access.read().await, &peer).is_empty() {
            return Err(DisconnectPeerReason { msg: format!("peer({peer_id}): Login rejected, because no roles were found"), msg_for_peer: Some("Unauthorized".into()) });
        }

        if let Some(mount_point) = effective_mount_point.as_ref() {
            if let Some(mount) = self.mounts.get(mount_point) {
                return Err(DisconnectPeerReason {
                    msg: format!("peer({peer_id}): can't mount on {mount_point}, because it is already mounted as: {mount}", mount = match mount {
                        Mount::Peer(id) => format!("peer_id({id})"),
                        Mount::Node => "internal-node".to_string(),
                    }),
                    msg_for_peer: Some(format!("Can't mount on {mount_point}, because it is already mounted")),
                });
            }

            let user = peer.kind.user();

            if !is_broker_as_client_mount && !self.mount_allowed_for_user(&peer, mount_point, via_device_id).await {
                return Err(DisconnectPeerReason {
                    msg: format!("peer({peer_id}): mount to '{mount_point}' not allowed for user '{user}'"),
                    msg_for_peer: Some(format!("Mount to '{mount_point}' is not allowed")),
                });
            }
            peer_log!(peer_id, info, "Mounting peer at: {mount_point}");
            self.mounts.insert(mount_point.clone(), Mount::Peer(peer_id));
        }

        self.mounts.insert(client_path, Mount::Peer(peer_id));

        self.peers.write().await.insert(peer_id, peer);
        Ok(())
    }

    async fn user_deactivated(&self, user: &str) -> bool {
        self.access.read().await.access_user(user).is_some_and(|user| user.deactivated)
    }

    async fn user_expired(&self, user: &str) -> bool {
        self.access.read().await.access_user(user).is_some_and(|user| {
            user.expires.is_some_and(|expires| DateTime::now() > expires)
        })
    }

    async fn login_allowed_from_ip(&self, peer_id: PeerId, user: &str, ip: core::net::IpAddr) -> bool {
        let oauth2_user_groups = self.oauth2_user_groups.read().await;
        let access = self.access.read().await;

        let user_roles = oauth2_user_groups.get(&peer_id).cloned().unwrap_or_else(|| access.access_user(user).map_or_default(|u| u.roles.clone()));
        let flatten_roles = access.flatten_roles(&user_roles);

        let mut any_role_has_ip_policy = false;
        let policies = self.policies.read().await;

        for role_name in &flatten_roles {
            if let Some(policy) = policies.access_policy(role_name) && let Some(allowed_ips) = &policy.allowed_ip {
                any_role_has_ip_policy = true;
                if allowed_ips.iter().any(|allowed_ip| allowed_ip.contains(&ip)) {
                    return true;
                }
            }
        }

        !any_role_has_ip_policy
    }

    async fn mount_allowed_for_user(&self, peer: &Peer, mount_point: &str, via_device_id: bool) -> bool {
        let oauth2_user_groups = self.oauth2_user_groups.read().await;
        let access = self.access.read().await;
        let user_roles = user_base_roles(&oauth2_user_groups, &access, peer);
        let flatten_roles = access.flatten_roles(&user_roles);
        let policies = self.policies.read().await;

        for role_name in &flatten_roles {
            if let Some(policy) = policies.access_policy(role_name) {
                if via_device_id {
                    if policy.can_mount_via_device_id {
                        return true;
                    }
                } else if policy.allowed_mounts.iter().any(|allowed_mount| starts_with_path(mount_point, allowed_mount)) {
                    return true;
                }
            }
        }

        false
    }

    async fn sha_password(&self, user: &str) -> Option<String> {
        self.access.read().await.access_user(user).map(|user| match &user.password {
            Password::Plain(password) => sha1_hash(password.as_bytes()),
            Password::Sha1(password) => password.clone(),
        })
    }

    pub(crate) async fn send_response(peers: &RwLock<BTreeMap<PeerId, Peer>>, peer_id: PeerId, meta: MetaMap, result: Result<RpcValue, RpcError>) -> shvrpc::Result<()> {
        let peer_sender = peers
            .read()
            .await
            .get(&peer_id)
            .ok_or("Invalid peer ID")?
            .sender
            .clone();
        let mut msg = RpcMessage::from_meta(meta);
        msg.set_result_or_error(result);
        peer_sender.unbounded_send(BrokerToPeerMessage::SendFrame(RpcFrame::from_rpcmessage(&msg)?))?;
        Ok(())
    }
}

pub(crate) struct NodeRequestContext {
    pub(crate) peer_id: PeerId,
    pub(crate) node_path: String,
}

#[cfg(test)]
mod test {
    use futures::channel::mpsc::unbounded;
    use futures::channel::oneshot;
    use std::collections::BTreeMap;

    use crate::brokerimpl::BrokerCommand;
    use crate::brokerimpl::BrokerToPeerMessage;
    use crate::brokerimpl::LastLogin;
    use crate::brokerimpl::Peer;
    use crate::brokerimpl::PeerKind;
    use crate::brokerimpl::Policies;
    use crate::brokerimpl::Policy;
    use crate::brokerimpl::shv_path_glob_to_prefix;
    use crate::brokerimpl::BrokerImpl;
    use crate::config::AccessConfig;
    use crate::config::Password;
    use crate::config::{BrokerConfig, SharedBrokerConfig};
    use shvrpc::rpcmessage::PeerId;
    use shvrpc::{RpcMessage, RpcMessageMetaTags};

    smol_macros::test! {
        async fn test_broker() {
            let config = BrokerConfig::default();
            let access = config.access;
            let roles = access.flatten_roles(access.access_user("child-broker").unwrap().roles.as_slice());
            assert_eq!(
                roles,
                vec![
                    "child-broker",
                    "device",
                    "client",
                    "ping",
                    "subscribe",
                    "browse"
                ]
            );
        }
    }

    smol_macros::test! {
        async fn test_check_auth(ex: std::sync::Arc<smol::Executor<'static>>) {
            let config = BrokerConfig::default();
            let access = config.access.clone();
            let mut users = access.users().clone();
            users.insert("deactivated_user".to_string(), crate::config::User {
                password: Password::Plain("some_pw".to_string()),
                roles: Vec::default(),
                deactivated: true,
                expires: None,
                deactivated_reason: Some("manual".to_string()),
            });

            users.insert("localhost_user".to_string(), crate::config::User {
                password: Password::Plain("some_pw".to_string()),
                roles: vec!["localhost_role".to_string()],
                deactivated: false,
                expires: None,
                deactivated_reason: None,
            });

            let mut policies_map = BTreeMap::new();
            policies_map.insert("localhost_role".to_string(), Policy {
                allowed_ip: Some(vec!["127.0.0.1/24".parse().unwrap()]),
                can_mount_via_device_id: false,
                allowed_mounts: vec![],
            });
            let policies = Policies::new(policies_map);
            let access = AccessConfig::new(users, access.roles().clone(), access.mounts().clone()).unwrap();

            for ((user, password, ip_addr), expected_result) in [
                (("viewer", "viewer", None), true),
                (("viewer", "wrong-password", None), false),
                (("nonexisting_user", "some_pw", None), false),
                (("deactivated_user", "some_pw", None), false),
                (("localhost_user", "some_pw", None), true),
                (("localhost_user", "some_pw", Some("127.0.0.1".parse().unwrap())), true),
                (("localhost_user", "some_pw", Some("127.0.0.2".parse().unwrap())), true),
                (("localhost_user", "some_pw", Some("10.0.0.1".parse().unwrap())), false),
            ] {
                let (command_sender, _) = unbounded();
                let access = access.clone();
                let mut broker = BrokerImpl::new(SharedBrokerConfig::new(config.clone()), access, LastLogin::default(), policies.clone(), command_sender, None, std::sync::Arc::new(std::sync::RwLock::new(flexi_logger::LogSpecification::info())), ex.clone());

                let peer = Peer {
                    id: 0,
                    kind: PeerKind::Client {
                        user: user.to_string(),
                    },
                    sender: unbounded().0,
                    mount_point: None,
                    subscribe_api: None,
                    subscriptions: vec![],
                    forwarded_subscriptions: vec![],
                };
                broker.peers.write().await.insert(0, peer);

                let (sender, mut reader) = oneshot::channel();
                broker.process_broker_command(BrokerCommand::CheckAuth {
                    sender,
                    peer_id: 0,
                    ip_addr,
                    nonce: None,
                    user: user.to_string(),
                    password: password.to_string(),
                    login_type: "PLAIN".to_string()
                }, &ex).await.expect("Sending commands must work");

                let resp = reader.try_recv().expect("Receiving responses must work").expect("We need to have a value");
                assert_eq!(resp.is_some(), expected_result);
            }
        }
    }

    smol_macros::test! {
        async fn test_unmounted_peer_responses_are_ignored(ex: std::sync::Arc<smol::Executor<'static>>) {
            let config = BrokerConfig::default();
            let access = config.access.clone();
            let (command_sender, _) = unbounded();
            let mut broker = BrokerImpl::new(
                SharedBrokerConfig::new(config),
                access,
                LastLogin::default(),
                Policies::default(),
                command_sender,
                None,
                std::sync::Arc::new(std::sync::RwLock::new(flexi_logger::LogSpecification::info())),
                ex.clone(),
            );

            let unmounted_peer_id: PeerId = 1;
            let mounted_peer_id: PeerId = 2;
            let caller_peer_id: PeerId = 3;
            let (unmounted_sender, mut unmounted_receiver) = unbounded::<BrokerToPeerMessage>();
            let (caller_sender, mut caller_receiver) = unbounded();
            broker.peers.write().await.extend([
                (unmounted_peer_id, Peer {
                    id: unmounted_peer_id,
                    kind: PeerKind::Client {
                        user: "test".to_string(),
                    },
                    sender: unmounted_sender,
                    mount_point: None,
                    subscribe_api: None,
                    subscriptions: vec![],
                    forwarded_subscriptions: vec![],
                }),
                (mounted_peer_id, Peer {
                    id: mounted_peer_id,
                    kind: PeerKind::Device {
                        user: "test".to_string(),
                        device_id: None,
                        mount_point: Some("test/device".to_string()),
                    },
                    sender: unbounded().0,
                    mount_point: Some("test/device".to_string()),
                    subscribe_api: None,
                    subscriptions: vec![],
                    forwarded_subscriptions: vec![],
                }),
                (caller_peer_id, Peer {
                    id: caller_peer_id,
                    kind: PeerKind::Client {
                        user: "test".to_string(),
                    },
                    sender: caller_sender,
                    mount_point: None,
                    subscribe_api: None,
                    subscriptions: vec![],
                    forwarded_subscriptions: vec![],
                }),
            ]);

            let mut forwarded_request = RpcMessage::new_request("test/device", "method");
            forwarded_request.push_caller_id(caller_peer_id);
            let forwarded_response = forwarded_request.prepare_response().unwrap().to_frame().unwrap();
            // Caller-ID responses from unmounted peers are ignored without disconnecting them.
            broker.process_broker_command(BrokerCommand::FrameReceived {
                originating_peer_id: unmounted_peer_id,
                frame: forwarded_response.clone(),
            }, &ex).await.unwrap();
            assert!(caller_receiver.try_recv().is_err());
            assert!(unmounted_receiver.try_recv().is_err());
            assert!(broker.peers.read().await.contains_key(&unmounted_peer_id));

            // Caller-ID responses from mounted peers are still forwarded.
            broker.process_broker_command(BrokerCommand::FrameReceived {
                originating_peer_id: mounted_peer_id,
                frame: forwarded_response,
            }, &ex).await.unwrap();
            assert!(matches!(caller_receiver.try_recv().unwrap(), BrokerToPeerMessage::SendFrame(_)));
        }
    }

    #[test]
    fn test_shv_path_glob_to_prefix() {
        for (glob, prefix) in [
            ("**", ""),
            ("*", ""),
            ("**/", ""),
            ("*/", ""),
            ("a", "a"),
            ("a/b", "a/b"),
            ("*/b", ""),
            ("a/*/c", "a"),
            ("a/**/c", "a"),
            ("a/b/c/**", "a/b/c"),
            ("a/b/c/*", "a/b/c"),
            ("a/b/c/**/d", "a/b/c"),
            ("a/b/c/*/d", "a/b/c"),
            ("a/b/c/foo*/d", "a/b/c"),
            ("a/b/c/*foo/d", "a/b/c"),
        ] {
            let res = shv_path_glob_to_prefix(glob);
            assert_eq!(res, prefix);
        }
    }
}
