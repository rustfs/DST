// Copyright 2026 RustFS Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Deterministic async yield-point cancellation harness for verifying Rust
//! `Future` cancel safety across every `Poll::Pending` boundary.
//!
//! Dropping an in-flight `Future` at an arbitrary `.await` yield point (for
//! example via `tokio::select!`, request timeout, or client disconnect) must
//! never leak locks, leave torn metadata/data, or wedge subsequent operations.
//! [`CancelAtPending`] and [`sweep_all_yield_boundaries`] systematically drop
//! a future at every single pending poll boundary `0, 1, 2, ...` until the
//! operation runs to completion.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// Outcome of polling a future under a deterministic pending-poll budget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CancelOutcome<T> {
    /// The future completed before reaching the configured cancellation boundary.
    Completed { value: T, pending_polls: usize },
    /// The future was dropped after observing `pending_polls` `Poll::Pending` yields.
    Cancelled { pending_polls: usize },
}

impl<T> CancelOutcome<T> {
    pub const fn is_cancelled(&self) -> bool {
        matches!(self, Self::Cancelled { .. })
    }

    pub const fn is_completed(&self) -> bool {
        matches!(self, Self::Completed { .. })
    }

    pub const fn pending_polls(&self) -> usize {
        match self {
            Self::Completed { pending_polls, .. } | Self::Cancelled { pending_polls } => {
                *pending_polls
            }
        }
    }
}

/// Future wrapper that drops the inner future deterministically after
/// `cancel_at_pending` `Poll::Pending` transitions.
///
/// - `cancel_at_pending == 0`: drops the inner future immediately before its
///   first poll (pre-start cancellation).
/// - `cancel_at_pending == k` (`k >= 1`): polls the inner future normally and
///   drops it immediately on the `k`-th `Poll::Pending` return.
pub struct CancelAtPending<F> {
    inner: Option<Pin<Box<F>>>,
    cancel_at_pending: usize,
    pending_seen: usize,
}

impl<F> CancelAtPending<F> {
    pub fn new(fut: F, cancel_at_pending: usize) -> Self {
        Self {
            inner: Some(Box::pin(fut)),
            cancel_at_pending,
            pending_seen: 0,
        }
    }
}

impl<F: Future> Future for CancelAtPending<F> {
    type Output = CancelOutcome<F::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.cancel_at_pending == 0 {
            this.inner = None;
            return Poll::Ready(CancelOutcome::Cancelled { pending_polls: 0 });
        }

        let Some(fut) = this.inner.as_mut() else {
            return Poll::Ready(CancelOutcome::Cancelled {
                pending_polls: this.pending_seen,
            });
        };

        match fut.as_mut().poll(cx) {
            Poll::Ready(value) => {
                this.inner = None;
                Poll::Ready(CancelOutcome::Completed {
                    value,
                    pending_polls: this.pending_seen,
                })
            }
            Poll::Pending => {
                this.pending_seen += 1;
                if this.pending_seen >= this.cancel_at_pending {
                    // Explicitly drop the pinned future right at this yield boundary so
                    // every Drop guard inside the async state machine runs synchronously.
                    this.inner = None;
                    Poll::Ready(CancelOutcome::Cancelled {
                        pending_polls: this.pending_seen,
                    })
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

/// Poll `fut` until it either completes or hits its `cancel_at_pending`-th
/// `Poll::Pending` yield boundary, at which point `fut` is dropped immediately.
pub async fn cancel_after_pending<F: Future>(
    fut: F,
    cancel_at_pending: usize,
) -> CancelOutcome<F::Output> {
    CancelAtPending::new(fut, cancel_at_pending).await
}

/// Summary of an exhaustive yield-boundary cancellation sweep.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExhaustiveCancelReport {
    /// Number of `Poll::Pending` transitions observed on the final completing run.
    pub total_yield_boundaries: usize,
    /// Number of distinct cancellation cuts (`0..=total_yield_boundaries`) executed.
    pub cancellations_tested: usize,
    /// `true` iff the operation completed cleanly within `max_steps`.
    pub completed_on_final_step: bool,
}

/// Exhaustively drop an async operation at every yield boundary `0, 1, ..., N`
/// until it completes cleanly, calling `verify_after_step` after every cut.
pub async fn sweep_all_yield_boundaries<Factory, Fut, Verify, VerifyFut, T>(
    max_steps: usize,
    mut make_op: Factory,
    mut verify_after_step: Verify,
) -> ExhaustiveCancelReport
where
    Factory: FnMut(usize) -> Fut,
    Fut: Future<Output = T>,
    Verify: FnMut(usize, &CancelOutcome<T>) -> VerifyFut,
    VerifyFut: Future<Output = ()>,
{
    let mut cancellations_tested = 0usize;
    for cut in 0..=max_steps {
        let outcome = cancel_after_pending(make_op(cut), cut).await;
        verify_after_step(cut, &outcome).await;
        match outcome {
            CancelOutcome::Cancelled { .. } => {
                cancellations_tested += 1;
            }
            CancelOutcome::Completed { pending_polls, .. } => {
                return ExhaustiveCancelReport {
                    total_yield_boundaries: pending_polls,
                    cancellations_tested,
                    completed_on_final_step: true,
                };
            }
        }
    }
    ExhaustiveCancelReport {
        total_yield_boundaries: max_steps,
        cancellations_tested,
        completed_on_final_step: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct DropCounterGuard {
        active: Arc<AtomicUsize>,
        disarmed: bool,
    }

    impl DropCounterGuard {
        fn acquire(active: Arc<AtomicUsize>) -> Self {
            active.fetch_add(1, Ordering::SeqCst);
            Self {
                active,
                disarmed: false,
            }
        }

        fn release(mut self) {
            self.disarmed = true;
            self.active.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl Drop for DropCounterGuard {
        fn drop(&mut self) {
            if !self.disarmed {
                self.active.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    struct YieldOnce(bool);

    impl Future for YieldOnce {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            if self.0 {
                Poll::Ready(())
            } else {
                self.0 = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    fn yield_once() -> YieldOnce {
        YieldOnce(false)
    }

    fn block_on_noop<F: Future>(fut: F) -> F::Output {
        let mut fut = Box::pin(fut);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        loop {
            if let Poll::Ready(val) = fut.as_mut().poll(&mut cx) {
                return val;
            }
        }
    }

    #[test]
    fn sweep_hits_every_yield_boundary_and_runs_drop_guards() {
        let active_guards = Arc::new(AtomicUsize::new(0));
        let cuts_seen = Arc::new(AtomicUsize::new(0));

        let active_for_op = active_guards.clone();
        let cuts_for_verify = cuts_seen.clone();
        let active_for_verify = active_guards.clone();

        let report = block_on_noop(sweep_all_yield_boundaries(
            16,
            move |_cut| {
                let active = active_for_op.clone();
                async move {
                    let guard = DropCounterGuard::acquire(active);
                    for _ in 0..4 {
                        yield_once().await;
                    }
                    guard.release();
                    42usize
                }
            },
            move |_cut, outcome| {
                let active = active_for_verify.clone();
                let cuts = cuts_for_verify.clone();
                let is_cancelled = outcome.is_cancelled();
                async move {
                    assert_eq!(
                        active.load(Ordering::SeqCst),
                        0,
                        "cancel-safe guard must never leak across yield boundary"
                    );
                    if is_cancelled {
                        cuts.fetch_add(1, Ordering::SeqCst);
                    }
                }
            },
        ));

        assert!(report.completed_on_final_step);
        assert_eq!(report.total_yield_boundaries, 4);
        // Cuts 0 (pre-start), 1, 2, 3, 4 all cancel; cut 5 completes cleanly.
        assert_eq!(report.cancellations_tested, 5);
        assert_eq!(cuts_seen.load(Ordering::SeqCst), 5);
    }

    #[test]
    fn harness_detects_non_cancel_safe_leaked_lock() {
        let leaked_locks = Arc::new(AtomicUsize::new(0));
        let leaked_for_op = leaked_locks.clone();

        // Intentionally non-cancel-safe: increments counter before `.await` without Drop cleanup.
        let outcome = block_on_noop(cancel_after_pending(
            async move {
                leaked_for_op.fetch_add(1, Ordering::SeqCst);
                yield_once().await;
                leaked_for_op.fetch_sub(1, Ordering::SeqCst);
            },
            1,
        ));

        assert!(outcome.is_cancelled());
        assert_eq!(
            leaked_locks.load(Ordering::SeqCst),
            1,
            "non-cancel-safe operation must expose the leaked lock at yield boundary 1"
        );
    }
}
