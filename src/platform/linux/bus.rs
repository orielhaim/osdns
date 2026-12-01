use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use futures_lite::future;
use ordered_stream::{Join, OrderedStreamExt, join};
use zbus::fdo::{DBusProxy, NameOwnerChanged};
use zbus::message::Sequence;
use zbus::names::{BusName, OwnedUniqueName};
use zbus::{Connection, MatchRule, Message, MessageStream, block_on};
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
    conn: Connection,
    messages: Join<MessageStream, MessageStream>,
    owner_snapshot: Option<Sequence>,
    owner: Option<OwnedUniqueName>,
}

pub(super) enum Change {
    Resource(ResourceId),
    Resync,
    Disconnected,
}

impl Subscription {
    async fn open(service: &'static str, path: &'static str) -> zbus::Result<Self> {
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
        let properties = MessageStream::for_match_rule(rule, &conn, None).await?;
        Ok(Self {
            conn,
            messages: join(owners, properties),
            owner_snapshot,
            owner,
        })
    }

    async fn next(
        &mut self,
        change: &mut impl AsyncFnMut(&Connection, &OwnedUniqueName, Message) -> Result<Option<Change>>,
    ) -> Change {
        while let Some(Ok(message)) = self.messages.next().await {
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
                    continue;
                }
                let Some(signal) = NameOwnerChanged::from_message(message) else {
                    continue;
                };
                let Ok(args) = signal.args() else {
                    return Change::Disconnected;
                };
                let owner = args
                    .new_owner()
                    .as_ref()
                    .map(|owner| owner.to_owned().into());
                if owner != self.owner {
                    self.owner = owner;
                    if self.owner.is_some() {
                        return Change::Resync;
                    }
                }
                continue;
            }
            let Some(owner) = self.owner.as_ref() else {
                continue;
            };
            if message.header().sender() != Some(&**owner) {
                continue;
            }
            match change(&self.conn, owner, message).await {
                Ok(Some(change)) => return change,
                Ok(None) => continue,
                Err(_) => return Change::Resync,
            }
        }
        Change::Disconnected
    }
}

pub(super) fn watch(
    kind: BackendKind,
    service: &'static str,
    path: &'static str,
    scan: fn() -> Result<HashSet<ResourceId>>,
    mut change: impl AsyncFnMut(&Connection, &OwnedUniqueName, Message) -> Result<Option<Change>>
    + Send
    + 'static,
    callback: WatchCallback,
) -> Result<WatchHandle> {
    let flag = Arc::new(AtomicBool::new(false));
    let stopped = Arc::new(Event::new());
    let worker_flag = Arc::clone(&flag);
    let worker_stop = Arc::clone(&stopped);
    let (ready, started) = mpsc::sync_channel(1);
    let worker = thread::Builder::new()
        .name("osdns-dbus-watch".into())
        .spawn(move || {
            let _lifetime = WatchWorker(Arc::clone(&worker_flag));
            let cancelled = async {
                let listener = worker_stop.listen();
                if !worker_flag.load(Ordering::Acquire) {
                    listener.await;
                }
            };
            let mut cancelled = std::pin::pin!(cancelled);
            let initial = block_on(Subscription::open(service, path))
                .map_err(|error| Error::platform(kind, error))
                .and_then(|subscription| Ok((subscription, scan()?)));
            let (mut subscription, mut known) = match initial {
                Ok(initial) => initial,
                Err(error) => {
                    let _ = ready.send(Err(error));
                    return;
                }
            };
            if ready.send(Ok(())).is_err() {
                return;
            }
            loop {
                match block_on(future::or(
                    async {
                        cancelled.as_mut().await;
                        None
                    },
                    async { Some(subscription.next(&mut change).await) },
                )) {
                    None => return,
                    Some(Change::Resource(resource)) => {
                        known.insert(resource.clone());
                        callback(&DnsEvent::ResourceChanged { resource });
                        continue;
                    }
                    Some(Change::Resync) => {}
                    Some(Change::Disconnected) => {
                        drop(subscription);
                        let replacement = block_on(future::or(
                            async {
                                cancelled.as_mut().await;
                                None
                            },
                            async {
                                let runtime = SharedRuntime::current().ok()?;
                                let mut delay = Duration::from_millis(100);
                                loop {
                                    runtime.sleep(delay).await;
                                    if let Ok(subscription) =
                                        Subscription::open(service, path).await
                                    {
                                        return Some(subscription);
                                    }
                                    delay = (delay * 2).min(Duration::from_secs(5));
                                }
                            },
                        ));
                        let Some(replacement) = replacement else {
                            return;
                        };
                        subscription = replacement;
                        if subscription.owner.is_none() {
                            continue;
                        }
                    }
                }
                let current = scan().ok();
                for resource in known.iter().chain(
                    current
                        .iter()
                        .flat_map(|current| current.difference(&known)),
                ) {
                    if worker_flag.load(Ordering::Acquire) {
                        return;
                    }
                    if current
                        .as_ref()
                        .is_some_and(|current| !current.contains(resource))
                    {
                        callback(&DnsEvent::ResourceRemoved {
                            resource: resource.clone(),
                        });
                    } else {
                        callback(&DnsEvent::ResourceChanged {
                            resource: resource.clone(),
                        });
                    }
                }
                if let Some(current) = current {
                    known = current;
                }
            }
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
    Ok(WatchHandle::new(flag, move || {
        stopped.notify(1);
        let _ = worker.join();
    }))
}
