//! Asyncio bindings for ncmesh multiplexed streams.
use ncmesh::dns::Hosts;
use ncmesh::service::{
    CLOSE_REASON_SESSION_REPLACED, ConnectDecision, DEFAULT_WAITING_AUTH_RETRY_MS, MeshService,
    MeshServiceConfig, PeerConnectHook, TransportKind,
};
use ncmesh::stream::{MeshStream, MeshStreamListener, MeshStreamMux, PORT_NORMFS, PORT_WEB};
use ncmesh::{MeshAddress, MeshError, NodeId};
use pyo3::IntoPyObjectExt;
use pyo3::exceptions::{PyConnectionError, PyRuntimeError, PyTimeoutError, PyValueError};
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
use std::collections::HashSet;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::runtime::{Builder, Handle, Runtime};
use tokio::sync::{Mutex, watch};
use tokio::task::{AbortHandle, JoinHandle};

mod settings {
    use std::time::Duration;

    pub(crate) const fn max_read_chunk() -> usize {
        256 * 1024
    }

    pub(crate) const fn runtime_shutdown_timeout() -> Duration {
        Duration::from_secs(5)
    }
}

enum RuntimeState {
    Idle,
    Running(Runtime),
    Stopped,
}

static RUNTIME: StdMutex<RuntimeState> = StdMutex::new(RuntimeState::Idle);

fn runtime_handle() -> PyResult<Handle> {
    let mut state = RUNTIME
        .lock()
        .map_err(|_| PyRuntimeError::new_err("ncmesh runtime lock poisoned"))?;
    match &*state {
        RuntimeState::Running(rt) => Ok(rt.handle().clone()),
        RuntimeState::Stopped => Err(PyRuntimeError::new_err("ncmesh runtime has shut down")),
        RuntimeState::Idle => {
            let rt = Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|err| PyRuntimeError::new_err(err.to_string()))?;
            let handle = rt.handle().clone();
            *state = RuntimeState::Running(rt);
            Ok(handle)
        }
    }
}

fn spawn_if_running<F>(fut: F) -> Option<JoinHandle<()>>
where
    F: Future<Output = ()> + Send + 'static,
{
    let state = RUNTIME.lock().ok()?;
    match &*state {
        RuntimeState::Running(rt) => Some(rt.spawn(fut)),
        RuntimeState::Idle | RuntimeState::Stopped => None,
    }
}

#[pyclass]
struct CheckedCompletor;

#[pymethods]
impl CheckedCompletor {
    fn __call__(
        &self,
        py: Python<'_>,
        future: &Bound<'_, PyAny>,
        complete: &Bound<'_, PyAny>,
        value: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        if !future
            .call_method0(pyo3::intern!(py, "done"))?
            .is_truthy()?
        {
            complete.call1((value,))?;
        }
        Ok(())
    }
}

#[pyclass]
struct CancelOnDone {
    handle: Option<AbortHandle>,
}

#[pymethods]
impl CancelOnDone {
    fn __call__(&mut self, py: Python<'_>, future: &Bound<'_, PyAny>) -> PyResult<()> {
        if let Some(handle) = self.handle.take()
            && future
                .call_method0(pyo3::intern!(py, "cancelled"))?
                .is_truthy()?
        {
            handle.abort();
        }
        Ok(())
    }
}

/// Bridges a Tokio future to a Python `asyncio.Future` without spawning detached
/// blocking threads that can race with `Py_FinalizeEx()`. All `Py<PyAny>` handles
/// are dropped while attached to Python, and `atexit` drains the Tokio runtime
/// before interpreter finalization begins.
fn future_into_py<'py, F, T>(py: Python<'py>, fut: F) -> PyResult<Bound<'py, PyAny>>
where
    F: Future<Output = PyResult<T>> + Send + 'static,
    T: for<'a> IntoPyObject<'a> + Send + 'static,
{
    let handle = runtime_handle()?;
    let event_loop = py
        .import(pyo3::intern!(py, "asyncio"))?
        .call_method0(pyo3::intern!(py, "get_running_loop"))?;
    let py_fut = event_loop.call_method0(pyo3::intern!(py, "create_future"))?;
    let py_loop: Py<PyAny> = event_loop.unbind();
    let py_fut_bg: Py<PyAny> = py_fut.clone().unbind();

    let task = handle.spawn(async move {
        let result = fut.await;
        Python::attach(move |py| {
            let bound_fut = py_fut_bg.bind(py);
            let is_done = bound_fut
                .call_method0(pyo3::intern!(py, "done"))
                .and_then(|v| v.is_truthy())
                .unwrap_or(true);
            if !is_done {
                let bound_loop = py_loop.bind(py);
                let outcome = match result {
                    Ok(val) => match val.into_bound_py_any(py) {
                        Ok(obj) => bound_fut
                            .getattr(pyo3::intern!(py, "set_result"))
                            .map(|cb| (cb, obj)),
                        Err(err) => bound_fut
                            .getattr(pyo3::intern!(py, "set_exception"))
                            .map(|cb| (cb, err.into_value(py).into_any().into_bound(py))),
                    },
                    Err(err) => bound_fut
                        .getattr(pyo3::intern!(py, "set_exception"))
                        .map(|cb| (cb, err.into_value(py).into_any().into_bound(py))),
                };
                if let Ok((complete, value)) = outcome {
                    let _ = bound_loop.call_method1(
                        pyo3::intern!(py, "call_soon_threadsafe"),
                        (CheckedCompletor, bound_fut, complete, value),
                    );
                }
            }
            drop(py_fut_bg);
            drop(py_loop);
        });
    });

    py_fut.call_method1(
        pyo3::intern!(py, "add_done_callback"),
        (CancelOnDone {
            handle: Some(task.abort_handle()),
        },),
    )?;
    Ok(py_fut)
}

#[pyfunction]
fn _shutdown_runtime(py: Python<'_>) {
    let runtime = RUNTIME.lock().ok().and_then(|mut state| {
        let prev = std::mem::replace(&mut *state, RuntimeState::Stopped);
        match prev {
            RuntimeState::Running(rt) => Some(rt),
            RuntimeState::Idle | RuntimeState::Stopped => None,
        }
    });
    if let Some(rt) = runtime {
        // Release the GIL so any completing Tokio task can finish `Python::attach`
        // and drop its `Py<PyAny>` handles before `Py_FinalizeEx()` tears down CPython.
        py.detach(move || rt.shutdown_timeout(settings::runtime_shutdown_timeout()));
    }
}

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

struct PyCallback(Option<Py<PyAny>>);

impl PyCallback {
    fn from_opt(cb: Option<Bound<'_, PyAny>>) -> PyResult<Option<Self>> {
        match cb {
            None => Ok(None),
            Some(obj) if obj.is_none() => Ok(None),
            Some(obj) => {
                if !obj.is_callable() {
                    return Err(PyValueError::new_err("allow_peer must be callable or None"));
                }
                Ok(Some(Self(Some(obj.unbind()))))
            }
        }
    }

    fn clone_ref(&self, py: Python<'_>) -> Option<Py<PyAny>> {
        self.0.as_ref().map(|obj| obj.clone_ref(py))
    }

    fn take(&mut self) -> Option<Py<PyAny>> {
        self.0.take()
    }
}

impl Drop for PyCallback {
    fn drop(&mut self) {
        if let Some(obj) = self.0.take() {
            Python::attach(|_py| drop(obj));
        }
    }
}

struct PeerPolicyState {
    allowed: Vec<NodeId>,
    dialed: HashSet<NodeId>,
    callback: Option<PyCallback>,
}

struct PeerPolicy {
    state: StdMutex<PeerPolicyState>,
}

impl PeerPolicy {
    fn new(allowed: Vec<NodeId>, callback: Option<PyCallback>) -> Arc<Self> {
        Arc::new(Self {
            state: StdMutex::new(PeerPolicyState {
                allowed,
                dialed: HashSet::new(),
                callback,
            }),
        })
    }

    fn mark_dialed(&self, id: NodeId) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.dialed.insert(id);
    }

    fn unmark_dialed(&self, id: NodeId) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.dialed.remove(&id);
    }

    fn set_callback(&self, py: Python<'_>, next: Option<PyCallback>) {
        let prev = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut guard.callback, next)
        };
        if let Some(mut old) = prev {
            let _ = py;
            drop(old.take());
        }
    }

    fn clear_callback(&self, py: Python<'_>) {
        self.set_callback(py, None);
    }

    fn connect_decision(&self, id: NodeId) -> ConnectDecision {
        let (has_cb, static_ok) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let has_cb = guard.callback.is_some();
            let static_ok = guard.allowed.contains(&id) || guard.dialed.contains(&id);
            (has_cb, static_ok)
        };
        if !has_cb {
            return ConnectDecision::from(static_ok);
        }
        self.eval_callback(id)
    }

    fn is_allowed_accept(&self, id: NodeId) -> bool {
        let (has_cb, allowed_empty, in_allowed) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                guard.callback.is_some(),
                guard.allowed.is_empty(),
                guard.allowed.contains(&id),
            )
        };
        if !has_cb {
            return in_allowed;
        }
        if !allowed_empty && !in_allowed {
            return false;
        }
        matches!(self.eval_callback(id), ConnectDecision::Allow)
    }

    fn eval_callback(&self, id: NodeId) -> ConnectDecision {
        let id_str = id.to_b64url();
        Python::attach(|py| {
            let cb = {
                let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                guard.callback.as_ref().and_then(|c| c.clone_ref(py))
            };
            let Some(cb) = cb else {
                return ConnectDecision::Deny;
            };
            match cb.call1(py, (id_str,)) {
                Ok(res) => {
                    let bound = res.bind(py);
                    let Ok(decision_cls) = py
                        .import(pyo3::intern!(py, "ncmesh"))
                        .and_then(|m| m.getattr(pyo3::intern!(py, "ConnectDecision")))
                    else {
                        return ConnectDecision::Deny;
                    };
                    if !bound.is_instance(&decision_cls).unwrap_or(false) {
                        return ConnectDecision::Deny;
                    }
                    let Ok(kind) = bound
                        .getattr(pyo3::intern!(py, "kind"))
                        .and_then(|v| v.extract::<String>())
                    else {
                        return ConnectDecision::Deny;
                    };
                    match kind.as_str() {
                        "allow" => ConnectDecision::Allow,
                        "deny" => ConnectDecision::Deny,
                        "waiting_auth" => {
                            let retry_after = bound
                                .getattr(pyo3::intern!(py, "retry_after_ms"))
                                .ok()
                                .and_then(|v| v.extract::<Option<u64>>().ok())
                                .flatten()
                                .map(Duration::from_millis);
                            ConnectDecision::WaitingAuth { retry_after }
                        }
                        _ => ConnectDecision::Deny,
                    }
                }
                Err(_) => ConnectDecision::Deny,
            }
        })
    }

    fn connect_hook(self: &Arc<Self>) -> PeerConnectHook {
        let policy = Arc::clone(self);
        Arc::new(move |id| policy.connect_decision(id))
    }
}

#[pyclass]
struct Endpoint {
    mux: MeshStreamMux,
    worker: Option<JoinHandle<()>>,
    policy: Arc<PeerPolicy>,
}

impl Endpoint {
    fn begin_shutdown(&mut self) -> Option<JoinHandle<()>> {
        let worker = self.worker.take()?;
        let mux = self.mux.clone();
        spawn_if_running(async move {
            mux.shutdown().await;
            mux.handle().shutdown().await;
            let _ = worker.await;
        })
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.begin_shutdown();
    }
}

#[pyfunction]
#[pyo3(signature = (state_dir, listen, relays, tcp_relays, relay_only, allowed_peers, allow_peer=None, community_relays=false))]
#[allow(clippy::too_many_arguments)]
fn start<'py>(
    py: Python<'py>,
    state_dir: PathBuf,
    listen: &str,
    relays: Vec<String>,
    tcp_relays: Vec<String>,
    relay_only: bool,
    allowed_peers: Vec<String>,
    allow_peer: Option<Bound<'py, PyAny>>,
    community_relays: bool,
) -> PyResult<Bound<'py, PyAny>> {
    let listen = listen
        .parse()
        .map_err(|_| PyValueError::new_err("expected an IP:port listener"))?;
    let mut config = MeshServiceConfig::new(state_dir, listen);
    config.set_relays(&relays, &tcp_relays)?;
    config.relay_only = relay_only;
    config.enable_community_relays = community_relays;
    let allowed = allowed_peers
        .iter()
        .map(|value| peer_id(value))
        .collect::<PyResult<Vec<_>>>()?;
    let callback = PyCallback::from_opt(allow_peer)?;
    let policy = PeerPolicy::new(allowed, callback);
    config.connect_hook = Some(policy.connect_hook());
    future_into_py(py, async move {
        let (handle, events, worker) = MeshService::start(config).await?;
        let (mux, _) = MeshStreamMux::new(handle, events);
        Ok(Endpoint {
            mux,
            worker: Some(worker),
            policy,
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
                        .flat_map(|t| t.links())
                        .map(|h| (h.id_hex(), h.incoming.as_str()))
                        .collect::<Vec<_>>(),
                    status.rtt_ms,
                    status.loss_bp,
                    status.state.as_str(),
                    status.next_auth_retry_ms,
                )
            }))
        })
    }

    fn private_address<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let handle = self.mux.handle().clone();
        future_into_py(py, async move {
            handle
                .private_address(false)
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
        let policy = Arc::clone(&self.policy);
        let limit = Duration::from_secs_f64(timeout);
        future_into_py(py, async move {
            policy.mark_dialed(id);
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

    fn set_allow_peer<'py>(
        &self,
        py: Python<'py>,
        allow_peer: Option<Bound<'py, PyAny>>,
    ) -> PyResult<()> {
        let callback = PyCallback::from_opt(allow_peer)?;
        self.policy.set_callback(py, callback);
        Ok(())
    }

    fn notify_auth_updated<'py>(
        &self,
        py: Python<'py>,
        mesh_id: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let id = peer_id(mesh_id)?;
        let handle = self.mux.handle().clone();
        future_into_py(py, async move {
            handle.notify_auth_updated(id).await.map_err(mesh_error)
        })
    }

    #[pyo3(signature = (mesh_id, reason=0))]
    fn disconnect_peer<'py>(
        &self,
        py: Python<'py>,
        mesh_id: &str,
        reason: u8,
    ) -> PyResult<Bound<'py, PyAny>> {
        let id = peer_id(mesh_id)?;
        let mux = self.mux.clone();
        let policy = Arc::clone(&self.policy);
        future_into_py(py, async move {
            policy.unmark_dialed(id);
            mux.disconnect_peer(id, reason).await.map_err(mesh_error)
        })
    }

    fn listen<'py>(&self, py: Python<'py>, port: u16) -> PyResult<Bound<'py, PyAny>> {
        let mux = self.mux.clone();
        let policy = Arc::clone(&self.policy);
        future_into_py(py, async move {
            let listener = mux.listen(port).await.map_err(mesh_error)?;
            Ok(Listener {
                listener: Arc::new(Mutex::new(listener)),
                policy,
            })
        })
    }

    fn shutdown<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        self.policy.clear_callback(py);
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
    policy: Arc<PeerPolicy>,
}

#[pymethods]
impl Listener {
    fn accept<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let listener = self.listener.clone();
        let policy = Arc::clone(&self.policy);
        future_into_py(py, async move {
            let mut listener = listener.lock().await;
            while let Some((id, stream)) = listener.accept().await {
                // Re-check policy at accept time in case a peer outlived a policy change.
                if policy.is_allowed_accept(id) {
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
            let mut buf = vec![0; size.min(settings::max_read_chunk())];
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
fn _native(py: Python<'_>, module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("PORT_NORMFS", PORT_NORMFS)?;
    module.add("PORT_WEB", PORT_WEB)?;
    module.add(
        "CLOSE_REASON_SESSION_REPLACED",
        CLOSE_REASON_SESSION_REPLACED,
    )?;
    module.add(
        "DEFAULT_WAITING_AUTH_RETRY_MS",
        DEFAULT_WAITING_AUTH_RETRY_MS,
    )?;
    module.add_function(wrap_pyfunction!(start, module)?)?;
    module.add_function(wrap_pyfunction!(parse_address, module)?)?;
    let shutdown_fn = wrap_pyfunction!(_shutdown_runtime, module)?;
    py.import(pyo3::intern!(py, "atexit"))?
        .call_method1(pyo3::intern!(py, "register"), (shutdown_fn,))?;
    Ok(())
}
