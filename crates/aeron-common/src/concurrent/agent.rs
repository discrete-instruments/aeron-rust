use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use crate::concurrent::IdleStrategy;
use crate::error::{AeronError, Result};

pub type ErrorHandler = Arc<dyn Fn(&AeronError) + Send + Sync>;

pub fn default_error_handler() -> ErrorHandler {
    Arc::new(|err| {
        eprintln!("Aeron error: {err}");
    })
}

/// Cooperative duty-cycle agent matching Agrona's `Agent` interface.
pub trait Agent: Send {
    fn on_start(&mut self) -> Result<()> {
        Ok(())
    }

    fn do_work(&mut self) -> Result<usize>;

    fn on_close(&mut self) {}

    fn role_name(&self) -> &str;
}

/// Combines multiple `Agent` instances into a single duty cycle.
pub struct CompositeAgent {
    agents: Vec<Box<dyn Agent>>,
    role_name: String,
}

impl CompositeAgent {
    pub fn new(role_name: impl Into<String>, agents: Vec<Box<dyn Agent>>) -> Self {
        Self {
            agents,
            role_name: role_name.into(),
        }
    }
}

impl Agent for CompositeAgent {
    fn on_start(&mut self) -> Result<()> {
        for agent in &mut self.agents {
            agent.on_start()?;
        }
        Ok(())
    }

    fn do_work(&mut self) -> Result<usize> {
        let mut work = 0usize;
        for agent in &mut self.agents {
            work += agent.do_work()?;
        }
        Ok(work)
    }

    fn on_close(&mut self) {
        for agent in &mut self.agents {
            agent.on_close();
        }
    }

    fn role_name(&self) -> &str {
        &self.role_name
    }
}

/// Drives an `Agent` on a dedicated OS thread with an `IdleStrategy` and clean RAII shutdown.
pub struct AgentRunner {
    running: Arc<AtomicBool>,
    join_handle: Option<JoinHandle<()>>,
    role_name: String,
}

impl AgentRunner {
    pub fn start<A: Agent + 'static>(
        mut agent: A,
        mut idle_strategy: Box<dyn IdleStrategy>,
        error_handler: ErrorHandler,
    ) -> Result<Self> {
        let role_name = agent.role_name().to_string();
        let running = Arc::new(AtomicBool::new(true));
        let thread_running = Arc::clone(&running);

        let handle = thread::Builder::new()
            .name(role_name.clone())
            .spawn(move || {
                if let Err(err) = agent.on_start() {
                    error_handler(&err);
                    agent.on_close();
                    thread_running.store(false, Ordering::Release);
                    return;
                }

                while thread_running.load(Ordering::Acquire) {
                    match agent.do_work() {
                        Ok(work_count) => idle_strategy.idle(work_count),
                        Err(err @ AeronError::AgentTermination(_)) => {
                            error_handler(&err);
                            thread_running.store(false, Ordering::Release);
                            break;
                        }
                        Err(err) => {
                            error_handler(&err);
                            idle_strategy.idle(0);
                        }
                    }
                }

                agent.on_close();
                thread_running.store(false, Ordering::Release);
            })?;

        Ok(Self {
            running,
            join_handle: Some(handle),
            role_name,
        })
    }

    #[inline]
    pub fn role_name(&self) -> &str {
        &self.role_name
    }

    #[inline]
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub fn close(&mut self) {
        self.running.store(false, Ordering::Release);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for AgentRunner {
    fn drop(&mut self) {
        self.close();
    }
}

/// Runs an `Agent` on the caller's thread via explicit `invoke()` calls.
pub struct AgentInvoker<A: Agent> {
    agent: A,
    error_handler: ErrorHandler,
    is_started: bool,
    is_closed: bool,
}

impl<A: Agent> AgentInvoker<A> {
    pub fn new(agent: A, error_handler: ErrorHandler) -> Self {
        Self {
            agent,
            error_handler,
            is_started: false,
            is_closed: false,
        }
    }

    pub fn start(&mut self) {
        if !self.is_started && !self.is_closed {
            self.is_started = true;
            if let Err(err) = self.agent.on_start() {
                (self.error_handler)(&err);
                self.close();
            }
        }
    }

    pub fn invoke(&mut self) -> usize {
        if self.is_closed {
            return 0;
        }
        if !self.is_started {
            self.start();
            if self.is_closed {
                return 0;
            }
        }
        match self.agent.do_work() {
            Ok(work) => work,
            Err(err @ AeronError::AgentTermination(_)) => {
                (self.error_handler)(&err);
                self.close();
                0
            }
            Err(err) => {
                (self.error_handler)(&err);
                0
            }
        }
    }

    #[inline]
    pub fn agent(&self) -> &A {
        &self.agent
    }

    #[inline]
    pub fn agent_mut(&mut self) -> &mut A {
        &mut self.agent
    }

    #[inline]
    pub fn is_started(&self) -> bool {
        self.is_started
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.is_closed
    }

    pub fn close(&mut self) {
        if !self.is_closed {
            self.is_closed = true;
            self.agent.on_close();
        }
    }
}

impl<A: Agent> Drop for AgentInvoker<A> {
    fn drop(&mut self) {
        self.close();
    }
}
