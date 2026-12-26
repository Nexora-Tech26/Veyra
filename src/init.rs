#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Stage { Faults, Platform, Map, Frames, Heap, Verified, Display }

const ORDER: [Stage; 7] = [
    Stage::Faults, Stage::Platform, Stage::Map, Stage::Frames,
    Stage::Heap, Stage::Verified, Stage::Display,
];

#[derive(Default)]
pub struct Progress(usize);

impl Progress {
    pub fn advance(&mut self, stage: Stage) -> Result<(), (Option<Stage>, Stage)> {
        let expected = ORDER.get(self.0).copied();
        if expected != Some(stage) {
            return Err((expected, stage));
        }
        self.0 += 1;
        Ok(())
    }

    pub fn complete(&self) -> bool {
        self.0 == ORDER.len()
    }
}

#[test]
fn rejects_skipped_repeated_and_late_stages() {
    let mut p = Progress::default();
    for stage in ORDER {
        assert!(!p.complete());
        for other in ORDER {
            if other != stage {
                assert_eq!(p.advance(other), Err((Some(stage), other)));
            }
        }
        p.advance(stage).unwrap();
    }
    assert!(p.complete());
    for stage in ORDER {
        assert_eq!(p.advance(stage), Err((None, stage)));
    }
}
