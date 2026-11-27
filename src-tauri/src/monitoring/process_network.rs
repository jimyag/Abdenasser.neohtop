use block2::{Block, RcBlock};
use core_foundation::{
    base::{CFType, TCFType},
    dictionary::{CFDictionary, CFDictionaryRef},
    number::CFNumber,
    string::CFStringRef,
};
use dispatch2::{DispatchQueue, DispatchRetained};
use libloading::Library;
use objc2::{ffi::objc_release, rc::autoreleasepool, runtime::Bool};
use std::{
    collections::HashMap,
    ffi::c_void,
    ptr::{self, NonNull},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
type Handle = *mut c_void;
type SourceBlock = Block<dyn Fn(Handle)>;
type DictionaryBlock = Block<dyn Fn(Handle)>;
type Completion = Block<dyn Fn()>;

// These symbols are private. Resolve them at runtime so an unavailable API
// leaves the optional columns empty without preventing launch.
struct Api {
    create: unsafe extern "C" fn(*const c_void, *const DispatchQueue, *mut SourceBlock) -> Handle,
    destroy: unsafe extern "C" fn(Handle),
    add_tcp: unsafe extern "C" fn(Handle) -> Bool,
    add_udp: unsafe extern "C" fn(Handle) -> Bool,
    query: unsafe extern "C" fn(Handle, *mut Completion),
    describe: unsafe extern "C" fn(Handle),
    on_description: unsafe extern "C" fn(Handle, *mut DictionaryBlock),
    on_counts: unsafe extern "C" fn(Handle, *mut DictionaryBlock),
    on_removed: unsafe extern "C" fn(Handle, *mut Completion),
    pid: usize,
    unique_pid: usize,
    start_time: usize,
    received: usize,
    sent: usize,
    _library: Library,
}

impl Api {
    fn get() -> Option<&'static Self> {
        static API: OnceLock<Option<Api>> = OnceLock::new();
        API.get_or_init(Self::load).as_ref()
    }

    fn load() -> Option<Self> {
        unsafe {
            let library = Library::new(
                "/System/Library/PrivateFrameworks/NetworkStatistics.framework/NetworkStatistics",
            )
            .ok()?;
            let key = |name: &[u8]| -> Option<usize> {
                let value = **library.get::<*const CFStringRef>(name).ok()?;
                (!value.is_null()).then_some(value as usize)
            };
            Some(Self {
                create: *library.get(b"NStatManagerCreate").ok()?,
                destroy: *library.get(b"NStatManagerDestroy").ok()?,
                add_tcp: *library.get(b"NStatManagerAddAllTCP").ok()?,
                add_udp: *library.get(b"NStatManagerAddAllUDP").ok()?,
                query: *library.get(b"NStatManagerQueryAllSources").ok()?,
                describe: *library.get(b"NStatSourceQueryDescription").ok()?,
                on_description: *library.get(b"NStatSourceSetDescriptionBlock").ok()?,
                on_counts: *library.get(b"NStatSourceSetCountsBlock").ok()?,
                on_removed: *library.get(b"NStatSourceSetRemovedBlock").ok()?,
                pid: key(b"kNStatSrcKeyPID")?,
                unique_pid: key(b"kNStatSrcKeyUPID")?,
                start_time: key(b"kNStatSrcKeyStartAbsoluteTime")?,
                received: key(b"kNStatSrcKeyRxBytes")?,
                sent: key(b"kNStatSrcKeyTxBytes")?,
                _library: library,
            })
        }
    }

    fn owner(&self, values: &CFDictionary) -> Option<Owner> {
        let unique_id = number(values, self.unique_pid)?;
        (unique_id != 0).then_some(Owner {
            pid: number(values, self.pid)?.try_into().ok()?,
            unique_id,
        })
    }
}

fn number(values: &CFDictionary, key: usize) -> Option<u64> {
    let raw = *values.find(key as *const c_void)?;
    if raw.is_null() {
        return None;
    }
    let value = unsafe { CFType::wrap_under_get_rule(raw) };
    value.downcast::<CFNumber>()?.to_i64()?.try_into().ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Owner {
    pid: u32,
    unique_id: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Bytes {
    received: u64,
    sent: u64,
}

impl Bytes {
    fn since(self, previous: Self) -> Self {
        Self {
            received: self.received.saturating_sub(previous.received),
            sent: self.sent.saturating_sub(previous.sent),
        }
    }

    fn accumulate(&mut self, delta: Self) {
        self.received = self.received.saturating_add(delta.received);
        self.sent = self.sent.saturating_add(delta.sent);
    }

    fn per_second(self, elapsed: Duration) -> Self {
        let rate = |bytes: u64| (bytes as f64 / elapsed.as_secs_f64()).round() as u64;
        Self {
            received: rate(self.received),
            sent: rate(self.sent),
        }
    }
}

#[derive(Debug, Default)]
struct Flow {
    owner: Option<Owner>,
    opened: Option<u64>,
    last: Option<Bytes>,
    unattributed: Option<Bytes>,
}

#[derive(Clone, Copy, Debug)]
struct Boundary {
    at: Instant,
    wall_ms: u64,
    continuous_ticks: u64,
}

extern "C" {
    fn mach_continuous_time() -> u64;
}

impl Boundary {
    fn now() -> Self {
        Self {
            at: Instant::now(),
            wall_ms: crate::sampling::now_ms(),
            continuous_ticks: unsafe { mach_continuous_time() },
        }
    }
}

#[derive(Debug)]
struct Sample {
    start: Boundary,
    completed_at: Instant,
    rates: HashMap<u32, Bytes>,
}

#[derive(Debug, Default)]
struct State {
    flows: HashMap<usize, Flow>,
    pending: HashMap<u32, (u64, Bytes)>,
    previous: Option<Boundary>,
    query_started: Option<Instant>,
    latest: Option<Sample>,
}

impl State {
    fn describe(&mut self, source: usize, owner: Owner, opened: Option<u64>) {
        let Some(flow) = self.flows.get_mut(&source) else {
            return;
        };
        if flow.owner != Some(owner) {
            flow.last = None;
            flow.owner = Some(owner);
        }
        flow.opened = opened.or(flow.opened);
        if let Some(counts) = flow.unattributed.take() {
            self.update(source, counts);
        }
    }

    fn update(&mut self, source: usize, current: Bytes) {
        let Some(flow) = self.flows.get_mut(&source) else {
            return;
        };
        let Some(owner) = flow.owner else {
            // The kernel can send final counts before a closing flow's description.
            flow.unattributed = Some(current);
            return;
        };
        let last = flow.last.replace(current);
        // An existing flow's first count is a baseline. A flow opened in this
        // interval can contribute its first count, including at removal.
        let delta = last.map_or_else(
            || match (flow.opened, self.previous) {
                (Some(opened), Some(previous)) if opened >= previous.continuous_ticks => current,
                _ => Bytes::default(),
            },
            |previous| current.since(previous),
        );
        let entry = self.pending.entry(owner.pid).or_default();
        if entry.0 < owner.unique_id {
            *entry = (owner.unique_id, Bytes::default());
        }
        if entry.0 == owner.unique_id {
            entry.1.accumulate(delta);
        }
    }

    fn complete(&mut self, now: Boundary) {
        self.query_started = None;
        let totals = std::mem::take(&mut self.pending);
        self.latest = self.previous.replace(now).and_then(|start| {
            let elapsed = now.at.checked_duration_since(start.at)?;
            (!elapsed.is_zero()).then(|| Sample {
                start,
                completed_at: now.at,
                rates: totals
                    .into_iter()
                    .map(|(pid, (_, total))| (pid, total.per_second(elapsed)))
                    .collect(),
            })
        });
    }
}

pub struct ProcessNetwork {
    manager: NonNull<c_void>,
    api: &'static Api,
    state: Arc<Mutex<State>>,
    _queue: DispatchRetained<DispatchQueue>,
}

// Only the sampling hub issues commands to the manager under its mutex.
// Callbacks share the state, not the manager pointer.
unsafe impl Send for ProcessNetwork {}

impl std::fmt::Debug for ProcessNetwork {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProcessNetwork")
            .finish_non_exhaustive()
    }
}

impl ProcessNetwork {
    pub fn start() -> Option<Self> {
        let api = Api::get()?;
        let queue = DispatchQueue::new("neohtop.process-network", None);
        let state = Arc::new(Mutex::new(State::default()));
        let shared = Arc::clone(&state);
        let on_source: RcBlock<dyn Fn(Handle)> = RcBlock::new(move |source: Handle| {
            if source.is_null() {
                return;
            }
            let id = source as usize;
            let Ok(mut state) = shared.lock() else { return };
            state.flows.insert(id, Flow::default());
            drop(state);

            let events = Arc::clone(&shared);
            let description = RcBlock::new(move |raw: Handle| {
                if raw.is_null() {
                    return;
                }
                let values = unsafe { CFDictionary::wrap_under_get_rule(raw as CFDictionaryRef) };
                if let (Some(owner), Ok(mut state)) = (api.owner(&values), events.lock()) {
                    state.describe(id, owner, number(&values, api.start_time));
                }
            });
            let events = Arc::clone(&shared);
            let counts = RcBlock::new(move |raw: Handle| {
                if raw.is_null() {
                    return;
                }
                let values = unsafe { CFDictionary::wrap_under_get_rule(raw as CFDictionaryRef) };
                let (Some(received), Some(sent)) =
                    (number(&values, api.received), number(&values, api.sent))
                else {
                    return;
                };
                if let Ok(mut state) = events.lock() {
                    if let Some(owner) = api.owner(&values) {
                        state.describe(id, owner, number(&values, api.start_time));
                    }
                    state.update(id, Bytes { received, sent });
                }
            });
            let events = Arc::clone(&shared);
            let removed = RcBlock::new(move || {
                if let Ok(mut state) = events.lock() {
                    state.flows.remove(&id);
                }
            });
            // The framework retains the blocks; they own their shared state.
            unsafe {
                (api.on_description)(source, RcBlock::as_ptr(&description));
                (api.on_counts)(source, RcBlock::as_ptr(&counts));
                (api.on_removed)(source, RcBlock::as_ptr(&removed));
                (api.describe)(source);
            }
        });
        autoreleasepool(|_| {
            let manager = NonNull::new(unsafe {
                (api.create)(ptr::null(), &*queue, RcBlock::as_ptr(&on_source))
            })?;
            let monitor = Self {
                manager,
                api,
                state,
                _queue: queue,
            };
            let subscribed = unsafe {
                (api.add_tcp)(manager.as_ptr()).as_bool()
                    && (api.add_udp)(manager.as_ptr()).as_bool()
            };
            subscribed.then_some(monitor)
        })
    }

    pub fn is_stale(&self) -> bool {
        self.state.lock().map_or(true, |state| {
            state
                .query_started
                .is_some_and(|start| start.elapsed() > QUERY_TIMEOUT)
        })
    }

    pub fn apply(&self, processes: &mut [super::ProcessInfo], interval: Duration) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if let Some(sample) = state.latest.as_ref().filter(|sample| {
            sample.completed_at.elapsed() <= interval.saturating_mul(2).max(QUERY_TIMEOUT)
        }) {
            for process in processes {
                // sysinfo reports whole seconds. Skip the boundary second to avoid PID reuse.
                if process.start_time != 0 && process.start_time < sample.start.wall_ms / 1000 {
                    if let Some(rate) = sample.rates.get(&process.pid) {
                        process.network_receive_rate = Some(rate.received);
                        process.network_send_rate = Some(rate.sent);
                    }
                }
            }
        }
        if state.query_started.is_some() {
            return;
        }
        state.query_started = Some(Instant::now());
        drop(state);

        let state = Arc::clone(&self.state);
        let completion = RcBlock::new(move || {
            if let Ok(mut state) = state.lock() {
                state.complete(Boundary::now());
            }
        });
        autoreleasepool(|_| unsafe {
            (self.api.query)(self.manager.as_ptr(), RcBlock::as_ptr(&completion));
        });
    }
}

impl Drop for ProcessNetwork {
    fn drop(&mut self) {
        autoreleasepool(|_| unsafe {
            (self.api.destroy)(self.manager.as_ptr());
            // Destroy invalidates the manager but does not release Create's reference.
            objc_release(self.manager.as_ptr().cast());
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baselines_existing_connections_and_counts_closed_ones() {
        let start = Boundary {
            at: Instant::now(),
            wall_ms: 1000,
            continuous_ticks: 10,
        };
        let mut state = State::default();
        state.flows.insert(
            1,
            Flow {
                owner: Some(Owner {
                    pid: 42,
                    unique_id: 7,
                }),
                opened: Some(1),
                ..Flow::default()
            },
        );
        state.update(
            1,
            Bytes {
                received: 1000,
                sent: 500,
            },
        );
        state.complete(start);
        assert!(state.latest.is_none());
        state.update(
            1,
            Bytes {
                received: 1200,
                sent: 530,
            },
        );
        state.flows.insert(2, Flow::default());
        state.update(
            2,
            Bytes {
                received: 400,
                sent: 50,
            },
        );
        state.describe(
            2,
            Owner {
                pid: 42,
                unique_id: 7,
            },
            Some(11),
        );
        state.flows.remove(&2);
        state.complete(Boundary {
            at: start.at + Duration::from_secs(2),
            ..start
        });
        assert_eq!(
            state.latest.unwrap().rates[&42],
            Bytes {
                received: 300,
                sent: 40
            }
        );
    }

    #[test]
    fn late_updates_for_a_reused_pid_do_not_mix_byte_counts() {
        let mut state = State::default();
        for (source, unique_id) in [(1, 7), (2, 8)] {
            state.flows.insert(
                source,
                Flow {
                    owner: Some(Owner { pid: 42, unique_id }),
                    last: Some(Bytes::default()),
                    ..Flow::default()
                },
            );
        }
        state.update(
            1,
            Bytes {
                received: 1000,
                sent: 500,
            },
        );
        state.update(
            2,
            Bytes {
                received: 100,
                sent: 50,
            },
        );
        state.update(
            1,
            Bytes {
                received: 2000,
                sent: 1000,
            },
        );
        assert_eq!(
            state.pending[&42],
            (
                8,
                Bytes {
                    received: 100,
                    sent: 50
                }
            )
        );
    }
}
