#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Stage { Faults, Platform, Map, Frames, Heap, Verified, Display }

pub const ORDER: [Stage; 7] = [
    Stage::Faults, Stage::Platform, Stage::Map, Stage::Frames,
    Stage::Heap, Stage::Verified, Stage::Display,
];

pub struct Progress {
    next: usize,
    origin: Option<u64>,
    stamps: [Option<u64>; 7],
}

impl Progress {
    pub fn new(origin: Option<u64>) -> Self {
        Self { next: 0, origin, stamps: [None; 7] }
    }

    pub fn advance(&mut self, stage: Stage, stamp: Option<u64>) -> Result<(), (Option<Stage>, Stage)> {
        let expected = ORDER.get(self.next).copied();
        if expected != Some(stage) {
            return Err((expected, stage));
        }
        self.stamps[self.next] = stamp;
        self.next += 1;
        Ok(())
    }

    pub fn completed(&self) -> usize { self.next }

    pub fn complete(&self) -> bool {
        self.next == ORDER.len()
    }

    // Reject missing or backwards readings, including a wrapped counter.
    // The total is the difference between the last timestamp and the origin.
    pub fn timing(&self) -> Option<([u64; 7], u64)> {
        if !self.complete() { return None; }
        let origin = self.origin?;
        let mut last = origin;
        let mut deltas = [0; 7];
        for (i, stamp) in self.stamps.iter().copied().enumerate() {
            let now = stamp?;
            deltas[i] = now.checked_sub(last)?;
            last = now;
        }
        Some((deltas, last - origin))
    }
}

// Use the discovered TSC frequency only; preserve raw ticks when it is unknown.
pub fn ticks_to_ns(ticks: u64, hz: u64) -> Option<u64> {
    if hz == 0 { return None; }
    u64::try_from(u128::from(ticks) * 1_000_000_000 / u128::from(hz)).ok()
}

#[test]
fn rejects_skipped_repeated_and_late_stages() {
    let mut p = Progress::new(Some(10));
    for (i,stage) in ORDER.into_iter().enumerate() {
        assert_eq!(p.completed(),i);
        assert!(!p.complete());
        assert_eq!(p.timing(),None);
        for other in ORDER {
            if other != stage {
                assert_eq!(p.advance(other,Some(0)), Err((Some(stage), other)));
            }
        }
        p.advance(stage,Some(15 + i as u64 * 2)).unwrap();
    }
    assert!(p.complete());
    assert_eq!(p.completed(),ORDER.len());
    for stage in ORDER {
        assert_eq!(p.advance(stage,Some(0)), Err((None, stage)));
    }
    assert_eq!(p.timing(),Some(([5,2,2,2,2,2,2],17)));
}

#[test]
fn rejects_missing_or_regressing_clock() {
    for case in 0..3 {
        let mut p = Progress::new(if case == 0 { None } else { Some(10) });
        for (i,stage) in ORDER.into_iter().enumerate() {
            let stamp = if i == 3 && case == 1 { None }
                else if i == 3 && case == 2 { Some(9) }
                else { Some(10 + i as u64) };
            p.advance(stage,stamp).unwrap();
        }
        assert!(p.complete());
        assert_eq!(p.timing(),None);
    }
    let mut p = Progress::new(Some(u64::MAX));
    for stage in ORDER { p.advance(stage,Some(u64::MAX)).unwrap(); }
    assert_eq!(p.timing(),Some(([0;7],0)));
}

#[test]
fn frequency_and_overflow() {
    assert_eq!(ticks_to_ns(10,0),None);
    assert_eq!(ticks_to_ns(3,2_000_000_000),Some(1));
    assert_eq!(ticks_to_ns(5,1_000_000),Some(5000));
    assert_eq!(ticks_to_ns(u64::MAX,1),None);
    assert_eq!(ticks_to_ns(u64::MAX,1_000_000_000),Some(u64::MAX));
}
