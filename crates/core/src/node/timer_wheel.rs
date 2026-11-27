//! Hashed timing wheel: a slot array indexed by `(now + delay) % wheel_len`,
//! each slot a FIFO of the items due in that tick. Timeouts are rounded up
//! to the tick and clamped to the wheel duration. The owner drives
//! [`TimerWheel::advance`] and [`TimerWheel::purge`] from its timer loop.

use std::collections::VecDeque;
use std::time::Duration;

use crate::time::Instant;

#[derive(Debug)]
pub struct TimerWheel<T> {
    current: usize,
    wheel_len: usize,
    last_tick: Option<Instant>,
    tick_duration: Duration,
    wheel_duration: Duration,
    wheel: Vec<VecDeque<T>>,
    expired: VecDeque<T>,
    /// Items in the wheel plus expired items not yet purged.
    len: usize,
    /// When the earliest item in the wheel fires (kept by [`TimerWheel::add`]
    /// and [`TimerWheel::advance`], so [`TimerWheel::next_tick`] is cheap).
    next_due: Option<Instant>,
}

impl<T> TimerWheel<T> {
    /// `min` is the tick resolution, `max` the longest timeout tracked.
    /// The wheel has `max/min + 2` slots so a maximum timeout
    /// added at the current tick still fits.
    pub fn new(min: Duration, max: Duration) -> TimerWheel<T> {
        let min = if min.is_zero() {
            Duration::from_nanos(1)
        } else {
            min
        };
        let wheel_len = (max.as_nanos() / min.as_nanos()) as usize + 2;
        TimerWheel {
            current: 0,
            wheel_len,
            last_tick: None,
            tick_duration: min,
            wheel_duration: max,
            wheel: (0..wheel_len).map(|_| VecDeque::new()).collect(),
            expired: VecDeque::new(),
            len: 0,
            next_due: None,
        }
    }

    /// Number of items tracked (scheduled or expired but not purged).
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns the timestamp when the earliest scheduled item becomes due so
    /// the caller can sleep directly until then rather than waking every tick.
    pub fn next_tick(&self) -> Option<Instant> {
        if self.len == 0 {
            return None;
        }
        let Some(last) = self.last_tick else {
            return Some(Instant::now());
        };
        if !self.expired.is_empty() {
            return Some(last);
        }
        self.next_due
    }

    /// When the item in slot `i` fires.
    fn due(&self, last: Instant, i: usize) -> Instant {
        let k = (i + self.wheel_len - self.current) % self.wheel_len;
        last + self.tick_duration * k as u32
    }

    /// Schedules `v` after `timeout`. Advance the wheel first so the proper
    /// slot is used.
    pub fn add(&mut self, v: T, timeout: Duration) {
        let i = self.find_wheel(timeout);
        self.wheel[i].push_back(v);
        self.len += 1;
        if let Some(last) = self.last_tick {
            let due = self.due(last, i);
            self.next_due = Some(self.next_due.map_or(due, |d| d.min(due)));
        }
    }

    pub fn purge(&mut self) -> Option<T> {
        let v = self.expired.pop_front();
        if v.is_some() {
            self.len -= 1;
        }
        v
    }

    /// Slot for `timeout` relative to the current tick.
    pub(crate) fn find_wheel(&self, timeout: Duration) -> usize {
        let timeout = timeout.clamp(self.tick_duration, self.wheel_duration);
        let tick = ((timeout.as_nanos() - 1) / self.tick_duration.as_nanos()) as usize + 1;
        // One more since the current tick may be almost over.
        let mut tick = tick + self.current + 1;
        if tick >= self.wheel_len {
            tick -= self.wheel_len;
        }
        tick
    }

    pub fn advance(&mut self, now: Instant) {
        let last = *self.last_tick.get_or_insert(now);
        let elapsed = now.saturating_duration_since(last);
        let adv = (elapsed.as_nanos() / self.tick_duration.as_nanos()) as u64;
        let ticks = (adv as usize).min(self.wheel_len);
        for _ in 0..ticks {
            self.current += 1;
            if self.current >= self.wheel_len {
                self.current = 0;
            }
            let slot = &mut self.wheel[self.current];
            if !slot.is_empty() {
                self.expired.append(slot);
            }
        }
        let last = last + self.tick_duration * (adv as u32);
        self.last_tick = Some(last);
        self.next_due = (1..=self.wheel_len)
            .map(|k| (self.current + k) % self.wheel_len)
            .find(|&i| !self.wheel[i].is_empty())
            .map(|i| self.due(last, i));
    }

    #[cfg(test)]
    pub(crate) fn slot_len(&self, i: usize) -> usize {
        self.wheel[i].len()
    }

    #[cfg(test)]
    pub(crate) fn set_current(&mut self, c: usize) {
        self.current = c;
    }

    #[cfg(test)]
    pub(crate) fn slot(&self, i: usize) -> &VecDeque<T> {
        &self.wheel[i]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    #[test]
    fn new_timer_wheel() {
        let tw: TimerWheel<u32> = TimerWheel::new(S, S * 10);
        assert_eq!(tw.wheel_len, 12);
        assert_eq!(tw.current, 0);
        assert!(tw.last_tick.is_none());
        assert_eq!(tw.tick_duration, S);
        assert_eq!(tw.wheel_duration, S * 10);
        assert_eq!(tw.wheel.len(), 12);

        let tw: TimerWheel<u32> = TimerWheel::new(S * 3, S * 10);
        assert_eq!(tw.wheel_len, 5);
        let tw: TimerWheel<u32> = TimerWheel::new(S * 120, S * 600);
        assert_eq!(tw.wheel_len, 7);

        let mut tw: TimerWheel<u32> = TimerWheel::new(S, S * 10);
        assert!(tw.purge().is_none());
    }

    #[test]
    fn find_wheel() {
        let mut tw: TimerWheel<u32> = TimerWheel::new(S, S * 10);
        assert_eq!(tw.wheel.len(), 12);
        assert_eq!(tw.find_wheel(S), 2);
        assert_eq!(tw.find_wheel(Duration::from_millis(1)), 2);
        assert_eq!(tw.find_wheel(S * 10), 11);
        assert_eq!(tw.find_wheel(S * 11), 11);
        tw.set_current(1);
        assert_eq!(tw.find_wheel(S), 3);
        assert_eq!(tw.find_wheel(S * 10), 0);
    }

    #[test]
    fn add() {
        let mut tw: TimerWheel<u32> = TimerWheel::new(S, S * 10);
        tw.add(1, S);
        assert_eq!(tw.slot(2).iter().copied().collect::<Vec<_>>(), vec![1]);
        tw.add(2, S);
        assert_eq!(tw.slot(2).iter().copied().collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!(tw.len(), 2);

        for min in 1..100u64 {
            for max in min..100u64 {
                let mut tw: TimerWheel<u32> =
                    TimerWheel::new(Duration::from_nanos(min), Duration::from_nanos(max));
                for current in 0..tw.wheel_len {
                    tw.set_current(current);
                    for timeout in 0..=max {
                        let tick = tw.find_wheel(Duration::from_nanos(timeout));
                        assert!(
                            tick < tw.wheel_len,
                            "min {min} max {max} len {} current {current} timeout {timeout} tick {tick}",
                            tw.wheel_len
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn purge() {
        let mut tw: TimerWheel<u32> = TimerWheel::new(S, S * 10);
        assert!(tw.last_tick.is_none());
        let start = Instant::now();
        tw.advance(start);
        assert!(tw.last_tick.is_some());
        assert_eq!(tw.current, 0);

        tw.add(1, S);
        tw.add(2, S);
        tw.add(3, S * 2);
        tw.add(4, S * 2);
        assert_eq!(tw.slot_len(2), 2);
        assert_eq!(tw.slot_len(3), 2);

        let ta = start + S * 3;
        let last = tw.last_tick.unwrap();
        tw.advance(ta);
        assert_eq!(tw.current, 3);
        assert!(tw.last_tick.unwrap() > last);

        for i in 1..=4 {
            assert_eq!(tw.purge(), Some(i));
        }
        assert!(tw.purge().is_none());
        assert!(tw.expired.is_empty());
        assert_eq!(tw.len(), 0);

        let ta = ta + S * 5;
        tw.advance(ta);
        assert_eq!(tw.current, 8);
        let ta = ta + S * 2;
        tw.advance(ta);
        assert_eq!(tw.current, 10);
        let ta = ta + S;
        tw.advance(ta);
        assert_eq!(tw.current, 11);
        let ta = ta + S;
        tw.advance(ta);
        assert_eq!(tw.current, 0);
    }

    #[test]
    fn advance_keeps_fractional_time() {
        let mut tw: TimerWheel<u32> = TimerWheel::new(S, S * 10);
        let start = Instant::now();
        tw.advance(start);
        tw.add(1, S);
        tw.advance(start + Duration::from_millis(1500));
        assert_eq!(tw.current, 1);
        assert_eq!(tw.last_tick, Some(start + S));
        assert!(tw.purge().is_none());
        tw.advance(start + Duration::from_millis(2100));
        assert_eq!(tw.current, 2);
        assert_eq!(tw.purge(), Some(1));
        assert_eq!(tw.next_tick(), None);
    }

    #[test]
    fn next_tick_is_the_earliest_item() {
        let mut tw: TimerWheel<u32> = TimerWheel::new(S, S * 10);
        let start = Instant::now();
        tw.advance(start);
        tw.add(1, S * 5);
        tw.add(2, S * 3);
        let due = tw.next_tick().unwrap();
        tw.advance(due - Duration::from_millis(1));
        assert!(tw.purge().is_none(), "nothing before it");
        tw.advance(due);
        assert_eq!(tw.purge(), Some(2), "the earliest at it");
        let due = tw.next_tick().unwrap();
        tw.advance(due);
        assert_eq!(tw.purge(), Some(1));
        assert_eq!(tw.next_tick(), None);
    }
}
