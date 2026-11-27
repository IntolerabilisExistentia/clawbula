//! Randomness helpers for the core: uses the OS RNG in production and an
//! optional thread-local seeded RNG in tests for reproducible simulations.

#[cfg(test)]
thread_local! {
    static TEST_RNG: std::cell::RefCell<Option<rand::rngs::StdRng>> =
        const { std::cell::RefCell::new(None) };
}

/// Sets or clears (`None`) the thread-local test RNG seed.
#[cfg(test)]
pub(crate) fn seed(seed: Option<u64>) {
    use rand::SeedableRng;
    TEST_RNG.with(|r| *r.borrow_mut() = seed.map(rand::rngs::StdRng::seed_from_u64));
}

fn with_rng<R>(f: impl FnOnce(&mut dyn rand::RngCore) -> R) -> R {
    #[cfg(test)]
    {
        let mut f = Some(f);
        let seeded = TEST_RNG.with(|r| {
            let mut r = r.borrow_mut();
            r.as_mut().map(|g| (f.take().expect("unused"))(g))
        });
        match seeded {
            Some(v) => v,
            None => (f.take().expect("unused"))(&mut rand::rng()),
        }
    }
    #[cfg(not(test))]
    f(&mut rand::rng())
}

/// A uniformly random value in `lo..=hi` (`lo` if the range is empty).
pub fn in_range(lo: usize, hi: usize) -> usize {
    use rand::Rng;
    if hi <= lo {
        return lo;
    }
    with_rng(|r| r.random_range(lo..=hi))
}

pub fn duration(lo: std::time::Duration, hi: std::time::Duration) -> std::time::Duration {
    use rand::Rng;
    if hi <= lo {
        return lo;
    }
    with_rng(|r| r.random_range(lo..=hi))
}

pub fn bytes(buf: &mut [u8]) {
    with_rng(|r| r.fill_bytes(buf));
}

pub fn jitter(d: std::time::Duration, frac: f64) -> std::time::Duration {
    use rand::Rng;
    let f: f64 = with_rng(|r| r.random_range(-frac..=frac));
    d.mul_f64(1.0 + f)
}
