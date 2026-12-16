//! Asyncio bindings for ncmesh multiplexed streams.
use ncmesh::dns::Hosts;
use ncmesh::service::{MeshService, MeshServiceConfig, TransportKind};
use ncmesh::stream::{MeshStream, MeshStreamListener, MeshStreamMux, PORT_NORMFS, PORT_WEB};
use ncmesh::{MeshAddress, MeshError, NodeId};
use pyo3::exceptions::{PyConnectionError, PyTimeoutError, PyValueError};
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
use pyo3_async_runtimes::tokio::{future_into_py, get_runtime};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

fn mesh_error(error: MeshError) -> PyErr {
    match error {
        MeshError::Timeout => PyTimeoutError::new_err(error.to_string()),
        MeshError::InvalidArgument(_) => PyValueError::new_err(error.to_string()),
        _ => PyConnectionError::new_err(error.to_string()),
    }
}

fn peer_id(value: &str) -> PyResult<NodeId> {
    let id = NodeId::from_b64url_or_hex(value).map_err(mesh_error)?;
    if id == NodeId::ZERO {
        return Err(PyValueError::new_err("empty Mesh ID"));
    }
    Ok(id)
}

fn address_id(uri: &str) -> PyResult<NodeId> {
    let id = peer_id(uri.strip_prefix("ncmesh://").unwrap_or_default())?;
    if uri != MeshAddress::new(id).to_uri() {
        return Err(PyValueError::new_err("expected ncmesh://<mesh-id>"));
    }
    Ok(id)
}

#[pyfunction]
fn parse_address(uri: &str) -> PyResult<String> {
    Ok(address_id(uri)?.to_b64url())
}

#[pyclass]
struct Endpoint {
    mux: MeshStreamMux,
    worker: Option<JoinHandle<()>>,
    allowed: Arc<Vec<NodeId>>,
}

impl Endpoint {
    fn begin_shutdown(&mut self) -> Option<JoinHandle<()>> {
        let worker = self.worker.take()?;
        let mux = self.mux.clone();
        Some(get_runtime().spawn(async move {
            mux.shutdown().await;
            mux.handle().shutdown().await;
            let _ = worker.await;
        }))
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.begin_shutdown();
    }
}

#[pyfunction]
fn start<'py>(
    py: Python<'py>,
    state_dir: PathBuf,
    listen: &str,
    relays: Vec<String>,
    tcp_relays: Vec<String>,
    relay_only: bool,
    allowed_peers: Vec<String>,
) -> PyResult<Bound<'py, PyAny>> {
    let listen = listen
        .parse()
        .map_err(|_| PyValueError::new_err("expected an IP:port listener"))?;
    let mut config = MeshServiceConfig::new(state_dir, listen);
    config.set_relays(&relays, &tcp_relays)?;
    config.relay_only = relay_only;
    let allowed = Arc::new(
        allowed_peers
            .iter()
            .map(|value| peer_id(value))
            .collect::<PyResult<Vec<_>>>()?,
    );
    future_into_py(py, async move {
        let (handle, events, worker) = MeshService::start(config).await?;
        let (mux, _) = MeshStreamMux::new(handle, events);
        Ok(Endpoint {
            mux,
            worker: Some(worker),
            allowed,
        })
    })
}

#[pymethods]
impl Endpoint {
    #[getter]
    fn mesh_id(&self) -> String {
        self.mux.handle().local_node_id().to_b64url()
    }

    #[getter]
    fn local_addr(&self) -> String {
        self.mux.handle().local_addr().to_string()
    }

    fn peer_status<'py>(&self, py: Python<'py>, mesh_id: &str) -> PyResult<Bound<'py, PyAny>> {
        let id = peer_id(mesh_id)?;
        let handle = self.mux.handle().clone();
        future_into_py(py, async move {
            Ok(handle.peer_status(id).await.map(|status| {
                let (transport, endpoint) = match status.transport {
                    Some(TransportKind::Direct(addr)) => (Some("direct"), Some(addr)),
                    Some(TransportKind::Relayed { relay, .. }) => (Some("relay-udp"), Some(relay)),
                    Some(TransportKind::RelayedTcp { relay, .. }) => {
                        (Some("relay-tcp"), Some(relay))
                    }
                    None => (None, None),
                };
                (
                    status.peer_id.to_b64url(),
                    status.connected,
                    status.is_initiator,
                    status.floor,
                    transport,
                    endpoint.map(|addr| addr.to_string()),
                    status
                        .relay_trace
                        .iter()
                        .flat_map(|t| t.hops())
                        .map(|h| (h.id_hex(), if h.tcp { "tcp" } else { "udp" }))
                        .collect::<Vec<_>>(),
                    status.rtt_ms,
                    status.loss_bp,
                )
            }))
        })
    }

    fn create_invite<'py>(&self, py: Python<'py>, ttl: u32) -> PyResult<Bound<'py, PyAny>> {
        if ttl == 0 {
            return Err(PyValueError::new_err("expected a positive lifetime"));
        }
        let handle = self.mux.handle().clone();
        future_into_py(py, async move {
            handle
                .create_invite(Duration::from_secs(u64::from(ttl)), true, false)
                .await
                .map(|contact| contact.to_uri())
                .map_err(mesh_error)
        })
    }

    fn connect<'py>(
        &self,
        py: Python<'py>,
        uri: &str,
        port: u16,
        direct: Vec<String>,
        timeout: f64,
    ) -> PyResult<Bound<'py, PyAny>> {
        let parsed =
            MeshAddress::parse(uri).map_err(|_| PyValueError::new_err("invalid mesh address"))?;
        let id = parsed.node_id;
        if parsed.invite.is_none() {
            address_id(uri)?;
        } else if uri != parsed.to_uri() || uri.contains(['@', '?', '#']) {
            return Err(PyValueError::new_err(
                "expected a private address without routing hints",
            ));
        }
        if port == 0 || !timeout.is_finite() || !(0.0 < timeout && timeout <= 86400.0) {
            return Err(PyValueError::new_err(
                "expected a nonzero port and a timeout in (0, 86400] seconds",
            ));
        }
        let (ips, hosts) = Hosts::parse(&[], &[], &direct)?;
        let mut address = parsed.with_direct_addrs(ips.direct);
        address.hosts = hosts;
        let mux = self.mux.clone();
        let limit = Duration::from_secs_f64(timeout);
        future_into_py(py, async move {
            tokio::time::timeout(limit, async {
                mux.handle().connect_address(address).await?;
                mux.wait_peer_connected(id, limit).await?;
                mux.connect_timeout(id, port, limit).await
            })
            .await
            .map_err(|_| mesh_error(MeshError::Timeout))?
            .map(Stream::new)
            .map_err(mesh_error)
        })
    }

    fn listen<'py>(&self, py: Python<'py>, port: u16) -> PyResult<Bound<'py, PyAny>> {
        let mux = self.mux.clone();
        let allowed = self.allowed.clone();
        future_into_py(py, async move {
            let listener = mux.listen(port).await.map_err(mesh_error)?;
            Ok(Listener {
                listener: Arc::new(Mutex::new(listener)),
                allowed,
            })
        })
    }

    fn shutdown<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let shutdown = self.begin_shutdown();
        future_into_py(py, async move {
            if let Some(task) = shutdown {
                task.await
                    .map_err(|err| PyConnectionError::new_err(err.to_string()))?;
            }
            Ok(())
        })
    }
}

#[pyclass]
struct Listener {
    listener: Arc<Mutex<MeshStreamListener>>,
    allowed: Arc<Vec<NodeId>>,
}

#[pymethods]
impl Listener {
    fn accept<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let listener = self.listener.clone();
        let allowed = self.allowed.clone();
        future_into_py(py, async move {
            let mut listener = listener.lock().await;
            while let Some((id, stream)) = listener.accept().await {
                // A previously authenticated peer can outlive an allow-list change.
                if allowed.contains(&id) {
                    return Ok(Stream::new(stream));
                }
            }
            Err(PyConnectionError::new_err("Mesh listener closed"))
        })
    }
}

#[pyclass]
struct Stream {
    #[pyo3(get)]
    peer_id: String,
    rx: Arc<Mutex<ReadHalf<MeshStream>>>,
    tx: Arc<Mutex<WriteHalf<MeshStream>>>,
    // Dropping the stream wakes pending I/O, even if the remote peer stays idle.
    lifetime: watch::Sender<()>,
}

impl Stream {
    fn new(stream: MeshStream) -> Self {
        let peer_id = stream.peer_id().to_b64url();
        let (rx, tx) = tokio::io::split(stream);
        Self {
            peer_id,
            rx: Arc::new(Mutex::new(rx)),
            tx: Arc::new(Mutex::new(tx)),
            lifetime: watch::channel(()).0,
        }
    }
}

#[pymethods]
impl Stream {
    fn read<'py>(&self, py: Python<'py>, size: usize) -> PyResult<Bound<'py, PyAny>> {
        let rx = self.rx.clone();
        let mut closed = self.lifetime.subscribe();
        future_into_py(py, async move {
            let mut buf = vec![0; size.min(256 * 1024)];
            let n = tokio::select! {
                result = async { rx.lock().await.read(&mut buf).await } => result?,
                _ = closed.changed() => 0,
            };
            buf.truncate(n);
            Ok(buf)
        })
    }

    fn write_all<'py>(&self, py: Python<'py>, data: PyBackedBytes) -> PyResult<Bound<'py, PyAny>> {
        let tx = self.tx.clone();
        let mut closed = self.lifetime.subscribe();
        future_into_py(py, async move {
            tokio::select! {
                result = async { tx.lock().await.write_all(&data).await } => result?,
                _ = closed.changed() => return Err(PyConnectionError::new_err("Mesh stream closed")),
            }
            Ok(())
        })
    }
}

#[pymodule]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("PORT_NORMFS", PORT_NORMFS)?;
    module.add("PORT_WEB", PORT_WEB)?;
    module.add_function(wrap_pyfunction!(start, module)?)?;
    module.add_function(wrap_pyfunction!(parse_address, module)?)?;
    Ok(())
}
