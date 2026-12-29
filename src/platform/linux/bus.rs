use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use futures_lite::future;
use ordered_stream::{Join, OrderedStreamExt, join};
use zbus::fdo::{DBusProxy, NameOwnerChanged};
use zbus::message::Sequence;
use zbus::names::{BusName, OwnedUniqueName};
use zbus::{Connection, MatchRule, Message, MessageStream};
pub(super) use zruntime::block_on;
use zruntime::lock::Mutex;
use zruntime::{Event, SharedRuntime};

use crate::capability::BackendKind;
use crate::error::{Error, Result};
use crate::ownership::ResourceId;
use crate::watch::{DnsEvent, WatchCallback, WatchHandle, WatchWorker};

pub(super) struct SystemBus(Mutex<Connection>);

impl SystemBus {
    pub(super) fn new(connection: Connection) -> Self {
        Self(Mutex::new(connection))
    }

    pub(super) async fn connection(&self) -> zbus::Result<Connection> {
        let mut connection = self.0.lock().await;
        if connection.is_closed() {
            *connection = connect().await?;
        }
        Ok(connection.clone())
    }

    pub(super) async fn service(
        &self,
        name: &'static str,
    ) -> zbus::Result<(Connection, OwnedUniqueName)> {
        let connection = self.connection().await?;
        let owner = owner(&connection, name).await?;
        Ok((connection, owner))
    }

    pub(super) fn verified_connection(
        &self,
        service: &'static str,
        kind: BackendKind,
    ) -> Result<(Connection, OwnedUniqueName)> {
        let (connection, owner, pid) = block_on(async {
            let connection = self.connection().await?;
            let bus = DBusProxy::new(&connection).await?;
            let owner = bus.get_name_owner(BusName::try_from(service)?).await?;
            let pid = bus.get_connection_unix_process_id((&*owner).into()).await?;
            Ok::<_, zbus::Error>((connection, owner, pid))
        })
        .map_err(|error| Error::platform(kind, error))?;
        if std::fs::read_link("/proc/thread-self/ns/net")?
            != std::fs::read_link(format!("/proc/{pid}/ns/net"))?
        {
            return Err(Error::unsupported(
                kind,
                "the DNS service controls a different network namespace",
            ));
        }
        Ok((connection, owner))
    }
}

pub(super) async fn connect() -> zbus::Result<Connection> {
    let timeout = Duration::from_secs(10);
    let runtime = SharedRuntime::current()?;
    future::or(
        zbus::connection::Builder::system()
            .method_timeout(timeout)
            .build(),
        async {
            runtime.sleep(timeout).await;
            Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "system D-Bus handshake").into())
        },
    )
    .await
}

#[cfg(feature = "test-util")]
pub(super) fn unavailable(error: zbus::Error) -> Error {
    Error::BackendUnavailable(format!("cannot connect to the system D-Bus: {error}"))
}

pub(super) async fn owner(
    connection: &Connection,
    service: &'static str,
) -> zbus::Result<OwnedUniqueName> {
    Ok(DBusProxy::new(connection)
        .await?
        .get_name_owner(BusName::try_from(service)?)
        .await?)
}

struct Subscription {
    topology: super::route::Monitor,
    topology_first: bool,
    _connection: Connection,
    messages: Join<MessageStream, MessageStream>,
    owner_snapshot: Option<Sequence>,
    owner: Option<OwnedUniqueName>,
}

pub(super) enum Change {
    Topology(Vec<(u32, bool)>),
    Effective,
    #[cfg(feature = "systemd-resolved")]
    Resource(ResourceId),
    Resync,
    OwnerChanged,
    Disconnected,
}

impl Subscription {
    async fn open(service: &'static str, path: &'static str) -> zbus::Result<Self> {
        let topology = super::route::Monitor::open()?;
        let conn = connect().await?;
        let bus = DBusProxy::new(&conn).await?;
        let owners = MessageStream::for_match_rule(
            MatchRule::builder()
                .msg_type(zbus::message::Type::Signal)
                .sender("org.freedesktop.DBus")
                .interface("org.freedesktop.DBus")
                .path("/org/freedesktop/DBus")
                .member("NameOwnerChanged")
                .arg(0, service)
                .build()?,
            &conn,
            None,
        )
        .await?;
        let rule = MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender(service)
            .interface("org.freedesktop.DBus.Properties")
            .member("PropertiesChanged")
            .path_namespace(path)
            .build()?;
        let properties = MessageStream::for_match_rule(rule, &conn, None).await?;
        let (owner, owner_snapshot) =
            match bus.inner().call_method("GetNameOwner", &(service,)).await {
                Ok(reply) => (
                    Some(reply.body().deserialize()?),
                    Some(reply.recv_position()),
                ),
                Err(zbus::Error::FDO(error))
                    if matches!(*error, zbus::fdo::Error::NameHasNoOwner(_)) =>
                {
                    (None, None)
                }
                Err(error) => return Err(error),
            };
        Ok(Self {
            topology,
            topology_first: false,
            _connection: conn,
            messages: join(owners, properties),
            owner_snapshot,
            owner,
        })
    }

    async fn next(
        &mut self,
        resyncing: bool,
        change: fn(Message) -> Result<Option<Change>>,
    ) -> Option<Change> {
        // future::or polls the left side first. Alternate priority so a burst
        // of PropertiesChanged signals cannot starve route invalidations.
        self.topology_first = !self.topology_first;
        let bus = async { Ok(self.messages.next().await) };
        let topology = async { Err(self.topology.changed().await) };
        let next = if self.topology_first {
            future::or(topology, bus).await
        } else {
            future::or(bus, topology).await
        };
        let message = match next {
            // Re-open on ENOBUFS, malformed messages and overruns. The
            // subscription is installed before scanning authoritative state.
            Err(Err(_)) => return Some(Change::Disconnected),
            Err(Ok(links)) => return Some(Change::Topology(links)),
            Ok(message) => message,
        };
        if let Some(Ok(message)) = message {
            if message
                .header()
                .sender()
                .is_some_and(|sender| sender.as_str() == "org.freedesktop.DBus")
            {
                let position = message.recv_position();
                if self
                    .owner_snapshot
                    .is_some_and(|snapshot| position <= snapshot)
                {
                    return None;
                }
                let signal = NameOwnerChanged::from_message(message)?;
                let Ok(args) = signal.args() else {
                    return Some(Change::Disconnected);
                };
                let owner = args
                    .new_owner()
                    .as_ref()
                    .map(|owner| owner.to_owned().into());
                if owner != self.owner {
                    self.owner = owner;
                    return Some(Change::OwnerChanged);
                }
                return None;
            }
            let owner = self.owner.as_ref()?;
            if resyncing || message.header().sender() != Some(&**owner) {
                return None;
            }
            return change(message).unwrap_or(Some(Change::Resync));
        }
        Some(Change::Disconnected)
    }
}

fn scan() -> Result<HashSet<ResourceId>> {
    super::list_interfaces()?
        .into_iter()
        .map(|link| super::link::resource(link.index))
        .collect()
}

pub(super) fn watch(
    kind: BackendKind,
    service: &'static str,
    path: &'static str,
    change: fn(Message) -> Result<Option<Change>>,
    callback: WatchCallback,
) -> Result<WatchHandle> {
    let flag = Arc::new(AtomicBool::new(false));
    let stopped = Arc::new(Event::new());
    let recovering = Arc::new(AtomicBool::new(true));
    let worker_recovering = Arc::clone(&recovering);
    let worker_flag = Arc::clone(&flag);
    let worker_stop = Arc::clone(&stopped);
    let (ready, started) = mpsc::sync_channel(1);
    let worker = thread::Builder::new()
        .name("osdns-dbus-watch".into())
        .spawn(move || {
            let _lifetime = WatchWorker(Arc::clone(&worker_flag));
            // Keep the subscription, its timer and its cancellation listener
            // on the same runtime until shutdown, including during reconnection.
            block_on(async {
                let cancelled = async {
                    let listener = worker_stop.listen();
                    if !worker_flag.load(Ordering::Acquire) {
                        listener.await;
                    }
                };
                let mut cancelled = std::pin::pin!(cancelled);
                let initial = Subscription::open(service, path)
                    .await
                    .map_err(|error| Error::platform(kind, error))
                    .and_then(|subscription| Ok((subscription, scan()?)));
                let (subscription, mut known) = match initial {
                    Ok(initial) => initial,
                    Err(error) => {
                        let _ = ready.send(Err(error));
                        return;
                    }
                };
                worker_recovering.store(subscription.owner.is_none(), Ordering::Release);
                if ready.send(Ok(())).is_err() {
                    return;
                }
                let mut subscription = Some(subscription);
                let mut retry: Option<Instant> = None;
                let mut delay = RETRY_INITIAL;
                loop {
                    let next = future::or(
                        async {
                            cancelled.as_mut().await;
                            None
                        },
                        future::or(
                            async {
                                let Some(at) = retry else {
                                    return future::pending().await;
                                };
                                let runtime = SharedRuntime::current().ok()?;
                                runtime
                                    .sleep(at.saturating_duration_since(Instant::now()))
                                    .await;
                                Some(Wake::Retry)
                            },
                            async {
                                let Some(subscription) = &mut subscription else {
                                    return future::pending().await;
                                };
                                Some(Wake::Signal(
                                    subscription.next(retry.is_some(), change).await,
                                ))
                            },
                        ),
                    )
                    .await;
                    match next {
                        None => return,
                        Some(Wake::Signal(Some(Change::Topology(links)))) => {
                            // Link events maintain only the set of IDs for
                            // invalidations. Binding still uses a fresh dump.
                            if retry.is_none()
                                && subscription.as_ref().is_some_and(|s| s.owner.is_some())
                            {
                                for (index, present) in links {
                                    let Ok(resource) = super::link::resource(index) else {
                                        continue;
                                    };
                                    if present && known.insert(resource.clone()) {
                                        callback(&DnsEvent::ResourceChanged { resource });
                                    } else if !present && known.remove(&resource) {
                                        callback(&DnsEvent::ResourceRemoved { resource });
                                    }
                                }
                            }
                            callback(&DnsEvent::TopologyChanged);
                        }
                        Some(Wake::Signal(Some(Change::Effective))) => {
                            callback(&DnsEvent::EffectiveConfigurationChanged);
                        }
                        #[cfg(feature = "systemd-resolved")]
                        Some(Wake::Signal(Some(Change::Resource(resource)))) => {
                            known.insert(resource.clone());
                            callback(&DnsEvent::ResourceChanged { resource });
                        }
                        Some(Wake::Signal(None)) => {}
                        Some(Wake::Signal(Some(Change::Disconnected))) => {
                            worker_recovering.store(true, Ordering::Release);
                            callback(&DnsEvent::TopologyChanged);
                            subscription = None;
                            retry = Some(Instant::now() + RETRY_INITIAL);
                            delay = RETRY_INITIAL;
                        }
                        Some(Wake::Signal(Some(Change::OwnerChanged))) => {
                            worker_recovering.store(true, Ordering::Release);
                            callback(&DnsEvent::TopologyChanged);
                            retry = subscription
                                .as_ref()
                                .filter(|s| s.owner.is_some())
                                .map(|_| Instant::now());
                            delay = RETRY_INITIAL;
                        }
                        Some(Wake::Signal(Some(Change::Resync))) => {
                            worker_recovering.store(true, Ordering::Release);
                            retry.get_or_insert_with(Instant::now);
                        }
                        Some(Wake::Retry) => {
                            if subscription.is_none() {
                                match future::or(
                                    async {
                                        cancelled.as_mut().await;
                                        None
                                    },
                                    async { Some(Subscription::open(service, path).await) },
                                )
                                .await
                                {
                                    None => return,
                                    Some(Ok(replacement)) => {
                                        subscription = Some(replacement);
                                        delay = RETRY_INITIAL;
                                    }
                                    Some(Err(_)) => {
                                        schedule_retry(&mut retry, &mut delay);
                                        continue;
                                    }
                                }
                            }
                            if subscription.as_ref().is_some_and(|s| s.owner.is_none()) {
                                retry = None;
                                continue;
                            }
                            let Ok(current) = scan() else {
                                schedule_retry(&mut retry, &mut delay);
                                continue;
                            };
                            for resource in known.union(&current) {
                                if worker_flag.load(Ordering::Acquire) {
                                    return;
                                }
                                let resource = resource.clone();
                                if current.contains(&resource) {
                                    callback(&DnsEvent::ResourceChanged { resource });
                                } else {
                                    callback(&DnsEvent::ResourceRemoved { resource });
                                }
                            }
                            callback(&DnsEvent::TopologyChanged);
                            known = current;
                            retry = None;
                            delay = RETRY_INITIAL;
                            worker_recovering.store(false, Ordering::Release);
                        }
                    }
                }
            });
        })
        .map_err(|error| {
            Error::platform(kind, format_args!("cannot spawn D-Bus watch: {error}"))
        })?;
    let initialized = started
        .recv()
        .map_err(|error| Error::platform(kind, error))
        .and_then(|result| result);
    if let Err(error) = initialized {
        let _ = worker.join();
        return Err(error);
    }
    let mut handle = WatchHandle::new(flag, move || {
        stopped.notify(1);
        let _ = worker.join();
    });
    handle.recovering = Some(recovering);
    Ok(handle)
}

const RETRY_INITIAL: Duration = Duration::from_millis(100);

enum Wake {
    Signal(Option<Change>),
    Retry,
}

fn schedule_retry(retry: &mut Option<Instant>, delay: &mut Duration) {
    *retry = Some(Instant::now() + *delay);
    *delay = (*delay * 2).min(Duration::from_secs(5));
}
