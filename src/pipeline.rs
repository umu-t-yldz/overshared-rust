//! Bounded-concurrency async runner — the scheduling primitive for the crawl/enumeration
//! pipeline.
//!
//! The PowerShell tool fans work out across hosts with a fixed-size runspace pool. The Rust
//! enumeration path currently uses a rayon thread pool, but the pure-Rust SMB client is
//! `async`, so the eventual crawl pipeline needs an `async` fan-out with the same property the
//! runspace pool gives us: **at most N units of work in flight at once**, to cap open SMB
//! sessions (lockout / detection thresholds) and memory.
//!
//! [`run_bounded`] is that primitive, isolated from any I/O so it can be unit-tested
//! deterministically: it drives an arbitrary async closure over a sequence of items, never
//! letting more than `concurrency` futures run simultaneously, and returns the results **in
//! input order** regardless of the order they complete in. Per-item error isolation is the
//! caller's job — make the closure return a `Result` and collect; one item's failure never
//! aborts the batch (a panicking task is the one exception, and it propagates).
//!
//! This is a standalone building block: wiring it into the live crawl path is a separate,
//! larger change. Keeping it here, fully covered, means that migration starts from a verified
//! scheduler rather than inventing one inline.

use std::future::Future;
use std::sync::Arc;

use tokio::sync::Semaphore;

/// Run `f` over every item in `items`, with at most `concurrency` invocations in flight at any
/// moment, returning the results in the same order as `items`.
///
/// `concurrency` is clamped to a minimum of 1 (a limit of 0 would otherwise deadlock). The
/// closure is invoked eagerly as permits free up, so at most ~`concurrency` futures are spawned
/// and pending at once — large inputs don't materialise all their futures up front.
///
/// Results preserve input order: the future produced for `items[i]` lands at output index `i`,
/// even if it finishes long after later items. If a spawned task panics, the panic is
/// propagated here.
///
/// ```ignore
/// // (illustrative — not run as a doctest: this target is `x86_64-pc-windows-gnu`, where
/// // rustdoc's test harness can't locate the MinGW runtime to link. The behavior shown here
/// // is covered by the unit tests in this module.)
/// use sharemapper::pipeline::run_bounded;
/// let squares = run_bounded(0..5, 2, |n| async move { n * n }).await;
/// assert_eq!(squares, vec![0, 1, 4, 9, 16]);
/// ```
pub async fn run_bounded<I, F, Fut, T>(items: I, concurrency: usize, mut f: F) -> Vec<T>
where
    I: IntoIterator,
    F: FnMut(I::Item) -> Fut,
    Fut: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut handles = Vec::new();

    for item in items {
        // Acquire a permit *before* spawning so the spawn loop itself throttles: the number of
        // tasks that exist but haven't finished stays bounded by `concurrency`. `acquire_owned`
        // only errors on a closed semaphore, which we never close.
        let permit = Arc::clone(&sem)
            .acquire_owned()
            .await
            .expect("pipeline semaphore closed unexpectedly");
        let fut = f(item);
        handles.push(tokio::spawn(async move {
            // Hold the permit for the lifetime of the work, releasing it on completion.
            let _permit = permit;
            fut.await
        }));
    }

    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        out.push(h.await.expect("pipeline task panicked"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    /// A limit of 2 must never let a third invocation overlap the first two.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrency_never_exceeds_limit() {
        let current = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        let out = run_bounded(0..50, 2, |n| {
            let current = Arc::clone(&current);
            let peak = Arc::clone(&peak);
            async move {
                let now = current.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(2)).await;
                current.fetch_sub(1, Ordering::SeqCst);
                n
            }
        })
        .await;

        assert_eq!(out.len(), 50);
        assert!(
            peak.load(Ordering::SeqCst) <= 2,
            "peak concurrency {} exceeded the limit of 2",
            peak.load(Ordering::SeqCst)
        );
        assert_eq!(current.load(Ordering::SeqCst), 0, "a permit leaked");
    }

    /// Output order follows the input, not completion order: give earlier items longer delays so
    /// they finish last, and the result must still be sorted by input index.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn results_preserve_input_order() {
        let out = run_bounded(0..20u64, 8, |n| async move {
            // Earlier items sleep longer, so completion order is reversed from input order.
            tokio::time::sleep(Duration::from_millis((20 - n) % 7)).await;
            n * 10
        })
        .await;

        let expected: Vec<u64> = (0..20u64).map(|n| n * 10).collect();
        assert_eq!(out, expected);
    }

    /// Per-item `Result`s are carried through untouched, at their input positions.
    #[tokio::test]
    async fn errors_are_carried_through_in_place() {
        let out = run_bounded(0..6, 3, |n| async move {
            if n % 2 == 0 {
                Ok(n)
            } else {
                Err(format!("odd:{n}"))
            }
        })
        .await;

        assert_eq!(out[0], Ok(0));
        assert_eq!(out[1], Err("odd:1".to_string()));
        assert_eq!(out[2], Ok(2));
        assert_eq!(out[3], Err("odd:3".to_string()));
        let ok_count = out.iter().filter(|r| r.is_ok()).count();
        assert_eq!(ok_count, 3);
    }

    #[tokio::test]
    async fn empty_input_yields_empty_output() {
        let out = run_bounded(Vec::<u32>::new(), 4, |n| async move { n }).await;
        assert!(out.is_empty());
    }

    /// A limit of 0 is clamped to 1 rather than deadlocking, and work runs strictly serially.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn zero_concurrency_is_clamped_to_one() {
        let current = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        let out = run_bounded(0..10, 0, |n| {
            let current = Arc::clone(&current);
            let peak = Arc::clone(&peak);
            async move {
                let now = current.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(1)).await;
                current.fetch_sub(1, Ordering::SeqCst);
                n
            }
        })
        .await;

        assert_eq!(out, (0..10).collect::<Vec<_>>());
        assert_eq!(peak.load(Ordering::SeqCst), 1, "limit of 0 must serialise");
    }

    /// The closure may be a `FnMut` carrying state across invocations (they run sequentially in
    /// the spawn loop, so a counter is well-defined).
    #[tokio::test]
    async fn closure_may_be_fnmut() {
        let mut seq = 0u32;
        let out = run_bounded(['a', 'b', 'c'], 2, |c| {
            seq += 1;
            let tag = seq;
            async move { (c, tag) }
        })
        .await;
        assert_eq!(out, vec![('a', 1), ('b', 2), ('c', 3)]);
    }
}
