//! Typestate connect flow.
//!
//! Each state consumes `self` when it transitions, so a double submit or a
//! success followed by a retry is a compile error: the transition methods live
//! on the typed [`Flow`] states, not on the runtime [`ConnectFlow`] union.
//! Runtime races (a stale worker result) are handled by matching [`AttemptId`]
//! in `App::dispatch`.

use std::{fmt, time::Instant};

use tui_input::{Input, InputRequest};
use zeroize::Zeroize;

use crate::action::{Command, Secret};
use crate::nm::{AppError, Target};
use crate::state::mode::{Browse, Mode};

/// Monotonic identifier for one activation attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AttemptId(u64);

impl AttemptId {
    #[must_use]
    pub fn new(value: u64) -> Self {
        Self(value)
    }

    #[must_use]
    pub fn get(self) -> u64 {
        self.0
    }
}

/// Password input that wipes its buffer on drop and when submitted.
#[derive(Default)]
pub struct SecretInput {
    input: Input,
}

impl SecretInput {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn handle(&mut self, request: InputRequest) {
        let _ = self.input.handle(request);
    }

    #[must_use]
    pub fn value(&self) -> &str {
        self.input.value()
    }

    #[must_use]
    pub fn cursor(&self) -> usize {
        self.input.cursor()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.value().is_empty()
    }

    fn take(mut self) -> String {
        self.input.value_and_reset()
    }
}

impl fmt::Debug for SecretInput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretInput(***)")
    }
}

impl Drop for SecretInput {
    fn drop(&mut self) {
        let mut value = self.input.value_and_reset();
        value.zeroize();
    }
}

/// A connect flow with shared attempt metadata and state-specific data.
#[derive(Debug)]
pub struct Flow<S> {
    attempt: AttemptId,
    target: Target,
    state: S,
}

/// The flow is waiting for a password.
#[derive(Debug, Default)]
pub struct NeedPassword {
    input: SecretInput,
}

/// The activation is running in a worker child task.
#[derive(Debug)]
pub struct InFlight {
    started: Instant,
}

/// The last attempt failed.
#[derive(Debug)]
pub struct Failed {
    error: AppError,
    retry: RetryPlan,
}

/// What to do when the user retries a failed attempt.
#[derive(Debug, Clone)]
pub enum RetryPlan {
    /// Re-send an activation without a secret, using the original target.
    Silent,
    /// Ask for a password for `target`, then activate with that secret.
    Password(Target),
}

/// The result of retrying a failed flow.
#[derive(Debug)]
pub enum RetryOutcome {
    PromptPassword(Flow<NeedPassword>),
    Activate(Flow<InFlight>, Command),
}

impl<S> Flow<S> {
    #[must_use]
    pub fn attempt(&self) -> AttemptId {
        self.attempt
    }

    #[must_use]
    pub fn target(&self) -> &Target {
        &self.target
    }
}

impl Flow<NeedPassword> {
    /// Start a flow that waits for a password for `target`.
    #[must_use]
    pub fn prompt(target: Target, attempt: AttemptId) -> Self {
        Self {
            attempt,
            target,
            state: NeedPassword::default(),
        }
    }

    /// Read-only access to the password input for rendering.
    #[must_use]
    pub fn input(&self) -> &SecretInput {
        &self.state.input
    }

    pub fn input_mut(&mut self) -> &mut SecretInput {
        &mut self.state.input
    }

    /// Submit the password and move to `InFlight`.
    ///
    /// This consumes the `NeedPassword` flow, so submitting twice cannot
    /// compile.
    #[must_use]
    pub fn submit(self) -> (Flow<InFlight>, Command) {
        let secret = self.state.input.take();
        let command = Command::Activate {
            attempt: self.attempt,
            target: self.target.clone(),
            secret: Some(Secret::new(secret)),
        };
        let next = Flow::start(self.target, self.attempt);
        (next, command)
    }

    /// Abandon the flow without activating anything.
    #[must_use]
    pub fn cancel(self) -> Mode {
        Mode::Browse(Browse::new())
    }
}

impl Flow<InFlight> {
    /// Start an activation flow.
    #[must_use]
    pub fn start(target: Target, attempt: AttemptId) -> Self {
        Self {
            attempt,
            target,
            state: InFlight {
                started: Instant::now(),
            },
        }
    }

    #[must_use]
    pub fn started(&self) -> Instant {
        self.state.started
    }

    /// Turn an in-flight flow into a failed flow while preserving metadata.
    #[must_use]
    pub fn fail(self, error: AppError, retry: RetryPlan) -> Flow<Failed> {
        Flow {
            attempt: self.attempt,
            target: self.target,
            state: Failed { error, retry },
        }
    }

    /// Successful connection: go straight to browse, with no lingering modal.
    #[must_use]
    pub fn succeed(self) -> Mode {
        Mode::Browse(Browse::new())
    }

    /// Cancel the attempt. The worker aborts the child task and only
    /// deactivates the connection this attempt actually started.
    #[must_use]
    pub fn cancel(self) -> (Mode, Command) {
        (
            Mode::Browse(Browse::new()),
            Command::CancelActivation {
                attempt: self.attempt,
                target: self.target,
            },
        )
    }
}

impl Flow<Failed> {
    #[must_use]
    pub fn error(&self) -> &AppError {
        &self.state.error
    }

    /// Retry the failed flow with a fresh attempt id.
    ///
    /// The retry plan decides whether the user must enter a password first.
    #[must_use]
    pub fn retry(self, attempt: AttemptId) -> RetryOutcome {
        match self.state.retry {
            RetryPlan::Password(target) if target.needs_password() => {
                RetryOutcome::PromptPassword(Flow::prompt(target, attempt))
            }
            RetryPlan::Password(target) => {
                let command = Command::Activate {
                    attempt,
                    target: target.clone(),
                    secret: None,
                };
                RetryOutcome::Activate(Flow::start(target, attempt), command)
            }
            RetryPlan::Silent => {
                let command = Command::Activate {
                    attempt,
                    target: self.target.clone(),
                    secret: None,
                };
                RetryOutcome::Activate(Flow::start(self.target, attempt), command)
            }
        }
    }

    /// Close the failed flow without retrying.
    #[must_use]
    pub fn cancel(self) -> Mode {
        Mode::Browse(Browse::new())
    }
}

/// Runtime union of the connect typestate, used only for storage and matching.
#[derive(Debug)]
pub enum ConnectFlow {
    NeedPassword(Flow<NeedPassword>),
    InFlight(Flow<InFlight>),
    Failed(Flow<Failed>),
}

impl ConnectFlow {
    #[must_use]
    pub fn attempt(&self) -> AttemptId {
        match self {
            Self::NeedPassword(flow) => flow.attempt,
            Self::InFlight(flow) => flow.attempt,
            Self::Failed(flow) => flow.attempt,
        }
    }

    #[must_use]
    pub fn target(&self) -> &Target {
        match self {
            Self::NeedPassword(flow) => &flow.target,
            Self::InFlight(flow) => &flow.target,
            Self::Failed(flow) => &flow.target,
        }
    }

    #[must_use]
    pub fn is_in_flight(&self) -> bool {
        matches!(self, Self::InFlight(_))
    }

    #[must_use]
    pub fn started(&self) -> Option<Instant> {
        match self {
            Self::InFlight(flow) => Some(flow.state.started),
            _ => None,
        }
    }

    #[must_use]
    pub fn error(&self) -> Option<&AppError> {
        match self {
            Self::Failed(flow) => Some(&flow.state.error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SecretInput;
    use tui_input::InputRequest;

    #[test]
    fn secret_input_debug_does_not_leak_the_password() {
        let mut input = SecretInput::new();
        input.handle(InputRequest::InsertChar('h'));
        input.handle(InputRequest::InsertChar('i'));
        let rendered = format!("{input:?}");
        assert!(!rendered.contains('h'));
        assert!(!rendered.contains('i'));
        assert_eq!(rendered, "SecretInput(***)");
    }
}
