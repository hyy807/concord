use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::PROBE_CONCURRENCY;
use super::ctx::Ctx;
use super::fetch::acquire;

pub(super) async fn acquire_probe(
    slots: &Arc<Semaphore>,
    ctx: &Ctx,
    pressured: impl Fn() -> bool,
) -> Option<OwnedSemaphorePermit> {
    if !pressured() {
        let permit = acquire(slots, ctx).await?;
        if !pressured() {
            return Some(permit);
        }
        // Never upgrade in place: two waiters holding one permit each would deadlock.
        drop(permit);
    }
    let all = u32::try_from(PROBE_CONCURRENCY).ok()?;
    tokio::select! {
        biased;
        _ = ctx.done() => None,
        result = slots.clone().acquire_many_owned(all) => {
            let mut permit = result.ok()?;
            if ctx.err().is_some() {
                None
            } else if pressured() {
                Some(permit)
            } else {
                permit.split(1)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::time::Duration;

    #[tokio::test]
    async fn a_queued_probe_observes_pressure_before_starting() {
        let slots = Arc::new(Semaphore::new(PROBE_CONCURRENCY));
        let ctx = Ctx::new(Duration::from_secs(5));
        let pressure = Cell::new(false);
        let mut active = Vec::new();
        for _ in 0..PROBE_CONCURRENCY {
            active.push(
                acquire_probe(&slots, &ctx, || pressure.get())
                    .await
                    .unwrap(),
            );
        }
        let mut queued = std::pin::pin!(acquire_probe(&slots, &ctx, || pressure.get()));
        assert!(futures_util::poll!(&mut queued).is_pending());
        pressure.set(true);
        active.pop();
        assert!(futures_util::poll!(&mut queued).is_pending());
        drop(active);
        let exclusive = queued.await.unwrap();
        assert_eq!(slots.available_permits(), 0);
        drop(exclusive);
        assert_eq!(slots.available_permits(), PROBE_CONCURRENCY);
    }

    #[tokio::test]
    async fn an_expired_probe_never_takes_the_pool_under_pressure() {
        let slots = Arc::new(Semaphore::new(PROBE_CONCURRENCY));
        let ctx = Ctx::new(Duration::ZERO);
        assert!(acquire_probe(&slots, &ctx, || true).await.is_none());
        assert_eq!(slots.available_permits(), PROBE_CONCURRENCY);
    }

    #[tokio::test]
    async fn cancelling_a_pressure_wait_returns_partially_reserved_slots() {
        let slots = Arc::new(Semaphore::new(PROBE_CONCURRENCY));
        let ctx = Ctx::new(Duration::from_secs(5));
        let active = slots.try_acquire().unwrap();
        let mut queued = std::pin::pin!(acquire_probe(&slots, &ctx, || true));
        assert!(futures_util::poll!(&mut queued).is_pending());
        ctx.cancel();
        assert!(queued.await.is_none());
        drop(active);
        assert_eq!(slots.available_permits(), PROBE_CONCURRENCY);
    }

    #[tokio::test]
    async fn a_waiter_keeps_only_one_slot_when_pressure_eases() {
        let slots = Arc::new(Semaphore::new(PROBE_CONCURRENCY));
        let ctx = Ctx::new(Duration::from_secs(5));
        let pressure = Cell::new(true);
        let active = slots.try_acquire().unwrap();
        let mut queued = std::pin::pin!(acquire_probe(&slots, &ctx, || pressure.get()));
        assert!(futures_util::poll!(&mut queued).is_pending());
        pressure.set(false);
        drop(active);
        let _permit = queued.await.unwrap();
        assert_eq!(slots.available_permits(), PROBE_CONCURRENCY - 1);
    }
}
