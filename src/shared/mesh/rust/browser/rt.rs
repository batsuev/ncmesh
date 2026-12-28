//! The browser side of [`crate::rt`].
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::ops::Add;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::sync::{Notify, oneshot};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_name = setTimeout)]
    fn set_timeout(callback: &js_sys::Function, ms: i32) -> JsValue;
    #[wasm_bindgen(js_name = clearTimeout)]
    fn clear_timeout(id: &JsValue);
    #[wasm_bindgen(js_namespace = performance, js_name = now)]
    fn performance_now() -> f64;
}

thread_local! {
    // Last reading of both clocks in milliseconds, and their combined total.
    static CLOCK: Cell<(f64, f64, f64)> =
        Cell::new((performance_now(), js_sys::Date::now(), 0.0));
}

pub fn unix_now_ms() -> u64 {
    let ms = js_sys::Date::now();
    if ms.is_finite() && ms > 0.0 {
        ms as u64
    } else {
        0
    }
}

/// Milliseconds that never run backwards and include time asleep. Browsers
/// may stop `performance.now()` while the machine sleeps, and the wall clock
/// can be changed. Add the larger step of the two, so a wall clock set
/// forward ages sessions early and one set back changes nothing.
fn elapsed_ms() -> f64 {
    CLOCK.with(|clock| {
        let (last_mono, last_wall, total) = clock.get();
        let (mono, wall) = (performance_now(), js_sys::Date::now());
        let total = total + (mono - last_mono).max(wall - last_wall).max(0.0);
        clock.set((mono, wall, total));
        total
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant(Duration);

pub type TimerInstant = Instant;

impl Instant {
    pub fn now() -> Self {
        Self(Duration::from_secs_f64(elapsed_ms() / 1000.0))
    }

    pub fn elapsed(&self) -> Duration {
        Self::now().0.saturating_sub(self.0)
    }
}

impl Add<Duration> for Instant {
    type Output = Self;
    fn add(self, rhs: Duration) -> Self {
        Self(self.0 + rhs)
    }
}

#[derive(Default)]
struct TimerState {
    fired: Cell<bool>,
    waker: RefCell<Option<Waker>>,
}

/// One page timer, cancelled on drop.
pub struct Sleep {
    state: Rc<TimerState>,
    id: JsValue,
    _callback: Closure<dyn FnMut()>,
}

pub fn sleep(duration: Duration) -> Sleep {
    let state = Rc::new(TimerState::default());
    let shared = Rc::clone(&state);
    let callback = Closure::new(move || {
        shared.fired.set(true);
        if let Some(waker) = shared.waker.take() {
            waker.wake();
        }
    });
    // Round up: an early timer would spin. The page's limit is 2^31 - 1 ms.
    let ms = i32::try_from(duration.as_micros().div_ceil(1000)).unwrap_or(i32::MAX);
    let id = set_timeout(callback.as_ref().unchecked_ref(), ms);
    Sleep {
        state,
        id,
        _callback: callback,
    }
}

pub fn sleep_until(deadline: Instant) -> Sleep {
    sleep(deadline.0.saturating_sub(Instant::now().0))
}

impl Future for Sleep {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.state.fired.get() {
            return Poll::Ready(());
        }
        *self.state.waker.borrow_mut() = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl Drop for Sleep {
    fn drop(&mut self) {
        if !self.state.fired.get() {
            clear_timeout(&self.id);
        }
    }
}

#[derive(Debug)]
pub struct Elapsed;

pub async fn timeout<F: Future>(limit: Duration, future: F) -> Result<F::Output, Elapsed> {
    let mut future = pin!(future);
    tokio::select! {
        biased;
        value = &mut future => Ok(value),
        () = sleep(limit) => Err(Elapsed),
    }
}

/// A page may run timers late, at most once a second in a hidden tab. Missed
/// ticks are never repeated.
pub enum MissedTickBehavior {
    Skip,
}

pub struct Interval {
    period: Duration,
    sleep: Option<Sleep>,
}

/// The first tick completes at once.
pub fn interval(period: Duration) -> Interval {
    Interval {
        period,
        sleep: None,
    }
}

impl Interval {
    pub fn set_missed_tick_behavior(&mut self, _: MissedTickBehavior) {}

    /// Keeps its timer if a caller drops the returned future.
    pub async fn tick(&mut self) {
        if let Some(sleep) = &mut self.sleep {
            sleep.await;
        }
        self.sleep = Some(sleep(self.period));
    }
}

pub struct JoinHandle<T> {
    cancel: Arc<Notify>,
    done: oneshot::Receiver<T>,
}

impl<T> JoinHandle<T> {
    pub fn abort(&self) {
        self.cancel.notify_one();
    }
}

impl<T> Future for JoinHandle<T> {
    type Output = Result<T, oneshot::error::RecvError>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.done).poll(cx)
    }
}

pub fn spawn<F>(future: F) -> JoinHandle<F::Output>
where
    F: Future + 'static,
    F::Output: 'static,
{
    let cancel = Arc::new(Notify::new());
    let cancelled = Arc::clone(&cancel);
    let (tx, done) = oneshot::channel();
    wasm_bindgen_futures::spawn_local(async move {
        // Own the future in this block, so that it is gone before `done` ends.
        let value = {
            let future = future;
            tokio::select! {
                biased;
                () = cancelled.notified() => None,
                value = future => Some(value),
            }
        };
        if let Some(value) = value {
            let _ = tx.send(value);
        }
    });
    JoinHandle { cancel, done }
}

/// Stands in for the UDP socket that a page cannot have. It never receives,
/// and a relay-only service never sends on it.
pub struct UdpSocket(SocketAddr);

impl UdpSocket {
    pub async fn bind(addr: SocketAddr) -> io::Result<Self> {
        Ok(Self(addr))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.0)
    }

    pub async fn recv_from(&self, _: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        std::future::pending().await
    }
}
