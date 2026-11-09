//! Typestate connect flow.
//!
//! Each state consumes `self` when it transitions, so a double submit or a
//! success followed by a retry is a compile error. Runtime races (a stale
//! worker result) are handled by matching [`AttemptId`] in `App::dispatch`.

use std::time::Instant;

use tui_input::{Input, InputRequest};
use zeroize::Zeroize;

use crate::action::Command;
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
#[derive(Debug, Default)]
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
    /// Read-only access to the password input for rendering.
    #[must_use]
    pub fn input(&self) -> &SecretInput {
        &self.state.input
    }

    pub fn input_mut(&mut self) -> Option<&mut SecretInput> {
        Some(&mut self.state.input)
    }
}

impl Flow<InFlight> {
    #[must_use]
    pub fn started(&self) -> Instant {
        self.state.started
    }
}

impl Flow<Failed> {
    #[must_use]
    pub fn error(&self) -> &AppError {
        &self.state.error
    }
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
}

/// Runtime union of the connect typestate.
#[derive(Debug)]
pub enum ConnectFlow {
    NeedPassword(Flow<NeedPassword>),
    InFlight(Flow<InFlight>),
    Failed(Flow<Failed>),
}

impl ConnectFlow {
    #[must_use]
    pub fn need_password(target: Target, attempt: AttemptId) -> Self {
        Self::NeedPassword(Flow {
            attempt,
            target,
            state: NeedPassword::default(),
        })
    }

    #[must_use]
    pub fn in_flight(target: Target, attempt: AttemptId) -> Self {
        Self::InFlight(Flow {
            attempt,
            target,
            state: InFlight {
                started: Instant::now(),
            },
        })
    }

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

    pub fn input_mut(&mut self) -> Option<&mut SecretInput> {
        match self {
            Self::NeedPassword(flow) => Some(&mut flow.state.input),
            _ => None,
        }
    }

    /// Submit the password and move to `InFlight`.
    ///
    /// Returns `self` unchanged when called in the wrong state so the caller can
    /// keep its invariant without an unreachable branch.
    pub fn submit_password(self) -> Result<(Self, Command), Box<Self>> {
        match self {
            Self::NeedPassword(flow) => {
                let secret = flow.state.input.take();
                let command = Command::Activate {
                    attempt: flow.attempt,
                    target: flow.target.clone(),
                    secret: Some(crate::action::Secret::new(secret)),
                };
                Ok((
                    Self::InFlight(Flow {
                        attempt: flow.attempt,
                        target: flow.target,
                        state: InFlight {
                            started: Instant::now(),
                        },
                    }),
                    command,
                ))
            }
            other => Err(Box::new(other)),
        }
    }

    /// Turn an in-flight flow into a failed flow while preserving metadata.
    #[must_use]
    pub fn fail(self, error: AppError) -> Self {
        match self {
            Self::InFlight(flow) => Self::Failed(Flow {
                attempt: flow.attempt,
                target: flow.target,
                state: Failed { error },
            }),
            other => other,
        }
    }

    /// Successful connection: go straight to browse, with no lingering modal.
    #[must_use]
    pub fn succeed(self) -> Mode {
        Mode::Browse(Browse::new())
    }

    /// Retry a failed flow with a fresh attempt id.
    #[must_use]
    pub fn retry(self, attempt: AttemptId) -> (Self, Option<Command>) {
        match self {
            Self::Failed(flow) => {
                if let Target::Wifi { security, .. } = &flow.target
                    && security.needs_password()
                {
                    return (Self::need_password(flow.target, attempt), None);
                }
                let command = Command::Activate {
                    attempt,
                    target: flow.target.clone(),
                    secret: None,
                };
                (Self::in_flight(flow.target, attempt), Some(command))
            }
            other => (other, None),
        }
    }

    /// Cancel the current flow. In-flight cancellation also asks the worker to
    /// abort the child task and deactivate the target server-side.
    #[must_use]
    pub fn cancel(self) -> (Mode, Option<Command>) {
        match self {
            Self::InFlight(flow) => (
                Mode::Browse(Browse::new()),
                Some(Command::CancelActivation {
                    attempt: flow.attempt,
                    target: flow.target,
                }),
            ),
            _ => (Mode::Browse(Browse::new()), None),
        }
    }
}
