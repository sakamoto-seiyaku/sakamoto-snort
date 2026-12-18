use product_core::ProductCore;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};

struct ActiveSession<T> {
    core: Arc<Mutex<T>>,
    generation: u64,
}

struct SlotState<T> {
    active: Option<ActiveSession<T>>,
    in_flight: usize,
    observation_store: PathBuf,
}

pub(super) struct ActiveSessionSlot<T = ProductCore> {
    state: Mutex<SlotState<T>>,
    drained: Condvar,
}

pub(super) struct SessionLease<T> {
    slot: Arc<ActiveSessionSlot<T>>,
    session: Option<ActiveSession<T>>,
    observation_store: PathBuf,
}

impl<T> ActiveSessionSlot<T> {
    pub(super) fn new(observation_store: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(SlotState {
                active: None,
                in_flight: 0,
                observation_store,
            }),
            drained: Condvar::new(),
        })
    }

    pub(super) fn attach(
        &self,
        core: Arc<Mutex<T>>,
        generation: u64,
        observation_store: Option<PathBuf>,
    ) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Atomically stop any new callers from entering the prior generation and
        // drain in-flight calls before publishing the new active session.
        state.active = None;
        state = self
            .drained
            .wait_while(state, |s| s.in_flight > 0)
            .unwrap_or_else(|e| e.into_inner());
        if let Some(store) = observation_store {
            state.observation_store = store;
        }
        state.active = Some(ActiveSession { core, generation });
    }

    pub(super) fn detach(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.active = None;
        let _guard = self
            .drained
            .wait_while(state, |s| s.in_flight > 0)
            .unwrap_or_else(|e| e.into_inner());
    }

    pub(super) fn acquire(self: &Arc<Self>) -> SessionLease<T> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let observation_store = state.observation_store.clone();
        let session = state.active.as_ref().map(|active| ActiveSession {
            core: Arc::clone(&active.core),
            generation: active.generation,
        });
        if session.is_some() {
            state.in_flight += 1;
        }
        SessionLease {
            slot: Arc::clone(self),
            session,
            observation_store,
        }
    }
}

impl<T> SessionLease<T> {
    pub(super) fn observation_store(&self) -> &Path {
        &self.observation_store
    }

    pub(super) fn generation(&self) -> Option<u64> {
        self.session.as_ref().map(|s| s.generation)
    }

    pub(super) fn core(&self) -> Option<&Arc<Mutex<T>>> {
        self.session.as_ref().map(|s| &s.core)
    }
}

impl<T> Drop for SessionLease<T> {
    fn drop(&mut self) {
        // Drop the Arc<Mutex<T>> clone BEFORE decrementing in_flight and notifying
        // detach waiters, guaranteeing strong_count returns to 1 before detach returns.
        if self.session.take().is_some() {
            let mut state = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
            state.in_flight -= 1;
            if state.in_flight == 0 {
                self.slot.drained.notify_all();
            }
        }
    }
}
