//! The memory that programs may hold together.
//!
//! Programs have a share of the gateway's memory of their own, beside those of model requests, the
//! response cache and the sessions: a full one refuses programs and nothing else. Each thing a
//! program holds is counted **before it is kept**, by the rule of [`streamscope_core::memory_budget`]:
//!
//! - its instance while it computes: a whole one, set aside for each thread there is;
//! - what it is saved as while it waits, with the calls it makes;
//! - each answer from the first byte read of the tool's server, at [`READ_FOOTPRINT`], until the
//!   program has read it.
//!
//! One person holds [`PERSONS_PART`] of it at most. What a call holds beside its answer (its audit
//! record, its server's connection) is what a direct call holds, and is counted nowhere.

use std::sync::{Arc, Mutex, PoisonError};

use streamscope_core::memory_budget::{Hold, MemoryBudget};
use streamscope_sandbox::program;

/// The least that lets a useful number of programs run: the default share of 1 GiB.
pub(super) const LEAST: u64 = 200 << 20;
/// What a program holds from its start: its source, the names of its tools, its calls' state.
pub(super) const EACH: u64 = 256 << 10;
/// Held for each byte of an answer being read: the body, its parsed form, the one the program's
/// handler reads and its text.
const READ_FOOTPRINT: u64 = 4;
/// The part one person may hold: one in this many.
const PERSONS_PART: u64 = 4;
/// The part instances may take: one in this many, but always one instance.
const COMPUTING_PART: u64 = 3;

const INSTANCE: u64 = program::MEMORY as u64;

/// Others hold what was needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::mcp) struct NoMemory;

pub(in crate::mcp) const NO_MEMORY: &str =
    "this gateway has no memory free for programs now: make fewer calls at the same time, ask for less, or try again later";

pub(super) struct Memory {
    /// All of it but the instances'.
    kept: MemoryBudget,
    /// How many programs compute at once.
    pub(super) threads: usize,
}

impl Memory {
    /// `None` when `limit` is too small for programs. `threads`: the most that may compute.
    pub(super) fn new(limit: u64, threads: usize) -> Option<Self> {
        if limit < LEAST {
            return None;
        }
        let fit = usize::try_from(limit / COMPUTING_PART / INSTANCE).unwrap_or(usize::MAX);
        let threads = threads.min(fit).max(1);
        Some(Self { kept: MemoryBudget::exactly(limit - threads as u64 * INSTANCE), threads })
    }

    pub(super) fn persons(&self) -> MemoryBudget {
        MemoryBudget::exactly(self.kept.limit_bytes() / PERSONS_PART)
    }

    pub(super) fn share(&self, person: &MemoryBudget) -> Share {
        Share(Mutex::new((person.hold(), self.kept.hold())))
    }

    pub(super) fn limit_bytes(&self) -> u64 {
        self.kept.limit_bytes() + self.threads as u64 * INSTANCE
    }

    /// `computing`: the programs that compute now.
    pub(super) fn held_bytes(&self, computing: usize) -> u64 {
        self.kept.held_bytes() + computing as u64 * INSTANCE
    }
}

/// What one program, or one answer, holds: of its person's part and of the whole. Given back when
/// dropped.
pub(in crate::mcp) struct Share(Mutex<(Hold, Hold)>);

impl Share {
    /// Holds at least `bytes`. Refused, it holds what it did.
    pub(super) fn grow_to(&self, bytes: u64) -> Result<(), NoMemory> {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (person, all) = &mut *held;
        let before = u64::from(person.held()) * 1024;
        person.grow_to(bytes).map_err(|_| NoMemory)?;
        all.grow_to(bytes).map_err(|_| {
            person.shrink_to(before);
            NoMemory
        })
    }

    /// Holds `bytes`, more or less than before.
    pub(super) fn set(&self, bytes: u64) -> Result<(), NoMemory> {
        self.grow_to(bytes)?;
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        held.0.shrink_to(bytes);
        held.1.shrink_to(bytes);
        Ok(())
    }

    /// `read` bytes of the answer were received, before they are kept.
    pub(in crate::mcp) fn reading(&self, read: u64) -> Result<(), NoMemory> {
        self.grow_to(read.saturating_mul(READ_FOOTPRINT))
    }
}

tokio::task_local! {
    static ANSWER: Arc<Share>;
}

/// Makes a program's call: what is read of its answer is counted in `share`.
pub(super) async fn answer_in<F: Future>(share: Arc<Share>, call: F) -> F::Output {
    ANSWER.scope(share, call).await
}

/// Where the answer being read is counted; `None` for one that is not a program's. A task the call
/// spawns takes it along.
pub(in crate::mcp) fn answers_share() -> Option<Arc<Share>> {
    ANSWER.try_with(Arc::clone).ok()
}

/// Runs `call` as a program's, whose answer may hold `room` bytes.
#[cfg(test)]
pub(in crate::mcp) async fn with_room<F: Future>(room: u64, call: F) -> F::Output {
    let memory = Memory::new(LEAST, 1).expect("enough memory");
    let share = memory.share(&MemoryBudget::exactly(room));
    answer_in(Arc::new(share), call).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;

    #[test]
    fn instances_are_set_aside_and_never_take_it_all() {
        assert!(Memory::new(LEAST - 1, 8).is_none());
        for (limit, asked, threads) in [(LEAST, 8, 1), (384 * MIB - 1, 8, 1), (384 * MIB, 8, 2), (384 * MIB, 1, 1), (4096 * MIB, 4, 4), (LEAST, 0, 1)] {
            let memory = Memory::new(limit, asked).unwrap();
            assert_eq!(memory.threads, threads, "{limit} {asked}");
            assert_eq!(memory.limit_bytes(), limit.div_ceil(1024) * 1024);
            assert_eq!(memory.held_bytes(memory.threads), threads as u64 * INSTANCE);
        }
    }

    #[test]
    fn a_person_has_their_part_and_a_refusal_takes_nothing() {
        let memory = Memory::new(LEAST, 1).unwrap();
        let (all, part) = (LEAST - INSTANCE, (LEAST - INSTANCE) / PERSONS_PART);
        let people: Vec<_> = (0..PERSONS_PART + 1).map(|_| memory.persons()).collect();
        let shares: Vec<_> = people.iter().map(|p| memory.share(p)).collect();
        assert_eq!(shares[0].grow_to(part + 1), Err(NoMemory));
        assert_eq!(shares[0].grow_to(part), Ok(()));
        assert_eq!(memory.share(&people[0]).grow_to(1), Err(NoMemory), "all their programs together");
        for share in &shares[1..PERSONS_PART as usize] {
            assert_eq!(share.grow_to(part), Ok(()));
        }
        assert_eq!(memory.held_bytes(0), all);
        // The gateway's is full: the last person's own part is given back.
        assert_eq!(shares[PERSONS_PART as usize].grow_to(1), Err(NoMemory));
        assert_eq!(people[PERSONS_PART as usize].held_bytes(), 0);
        assert_eq!(shares[0].set(1024), Ok(()));
        assert_eq!((people[0].held_bytes(), memory.held_bytes(0)), (1024, all - part + 1024));
        drop(shares);
        assert_eq!(memory.held_bytes(0), 0);
    }

    #[tokio::test]
    async fn only_a_program_s_answer_is_counted() {
        assert!(answers_share().is_none());
        let memory = Memory::new(LEAST, 1).unwrap();
        let person = memory.persons();
        answer_in(Arc::new(memory.share(&person)), async {
            assert_eq!(answers_share().unwrap().reading(MIB), Ok(()));
            assert_eq!(memory.held_bytes(0), READ_FOOTPRINT * MIB);
            assert_eq!(answers_share().unwrap().reading(MIB / 2), Ok(()), "counted once");
            assert_eq!(memory.held_bytes(0), READ_FOOTPRINT * MIB);
        })
        .await;
        assert_eq!(memory.held_bytes(0), 0);
    }
}
