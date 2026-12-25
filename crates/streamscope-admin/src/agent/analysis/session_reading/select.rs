//! What to keep of a session that does not fit: for each event, how many bytes
//! of its text are shown, or that it is left out.
//!
//! INVARIANT: what the chosen events take never passes the budget, and no kind
//! of telling event crowds another out: they are taken in turn, one of each kind.

/// Why an event is worth keeping, the most telling first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Rank {
    /// The session's last answer.
    Outcome,
    /// What a user asked.
    Request,
    /// A call a rule refused.
    Refused,
    /// A turn or a tool that is known to have failed.
    Failed,
    Other,
}

/// One event, as the choice sees it.
#[derive(Debug, Clone)]
pub(super) struct Piece {
    /// Bytes its line takes besides the text.
    pub frame: usize,
    /// Bytes of its text.
    pub text: usize,
    pub rank: Rank,
    /// A tool's call or result: long ones get less room than a message.
    pub tool: bool,
    /// The call this result answers: they are kept or left out together.
    pub of: Option<usize>,
}

/// Room for the line that stands for the events left out before a shown one.
pub(super) const GAP_LINE: usize = 48;
/// The least of its text a telling event is shown with, and any other.
const LEAST_TELLING: usize = 600;
const LEAST_OTHER: usize = 500;
/// Under it, a text says nothing.
const LEAST_SAID: usize = 40;
/// How much of the budget a session that must be cut takes. INVARIANT: not all of
/// it: a judge finds less in a longer text, and a longer one costs more.
const CUT_PERCENT: usize = 75;
/// The most the telling events take before the others get theirs.
const TELLING_PERCENT: usize = 60;

/// The room of each piece's text; `None` is left out. All are whole when they
/// fit.
pub(super) fn rooms(pieces: &[Piece], budget: usize) -> Vec<Option<usize>> {
    if pieces.iter().map(|p| p.frame + p.text).sum::<usize>() <= budget {
        return pieces.iter().map(|p| Some(p.text)).collect();
    }
    let budget = budget * CUT_PERCENT / 100;
    // One line may stand after the last shown event too.
    let mut left = budget.saturating_sub(GAP_LINE);
    let mut rooms = vec![None; pieces.len()];
    // A call and its results are one unit, at the call's place.
    let mut units: Vec<Vec<usize>> = vec![Vec::new(); pieces.len()];
    for (at, piece) in pieces.iter().enumerate() {
        units[piece.of.filter(|&call| call < at).unwrap_or(at)].push(at);
    }
    units.retain(|unit| !unit.is_empty());
    let (telling, mut others): (Vec<_>, Vec<_>) =
        units.into_iter().partition(|unit| rank_of(pieces, unit) != Rank::Other);

    let ceiling = |at: usize| pieces[at].text.min(budget / if pieces[at].tool { 8 } else { 4 });
    let mut for_telling = left * TELLING_PERCENT / 100;
    left -= for_telling;
    let mut taken = Vec::new();
    let telling = in_turn(pieces, telling);
    // In a small room each gets less, so that one of every kind still has some.
    let first: Vec<usize> = telling.iter().filter(|(round, _)| *round <= 1).flat_map(|(_, unit)| unit.iter().copied()).collect();
    let frames: usize = first.iter().map(|&at| GAP_LINE + pieces[at].frame).sum();
    let least = (for_telling.saturating_sub(frames) / first.len().max(1)).clamp(LEAST_SAID, LEAST_TELLING);
    for (_, unit) in telling {
        // What finds no room here competes with the others.
        match admit(pieces, &unit, least, &mut for_telling, &mut rooms) {
            true => taken.extend(unit),
            false => others.push(unit),
        }
    }
    grow(&taken, &mut rooms, &mut for_telling, ceiling);
    left += for_telling;

    others.sort_unstable();
    for at in spread(others.len()) {
        if admit(pieces, &others[at], LEAST_OTHER.min(budget / 8), &mut left, &mut rooms) {
            taken.extend(&others[at]);
        }
    }
    grow(&taken, &mut rooms, &mut left, ceiling);
    grow(&taken, &mut rooms, &mut left, |at| pieces[at].text);
    rooms
}

fn rank_of(pieces: &[Piece], unit: &[usize]) -> Rank {
    unit.iter().map(|&at| pieces[at].rank).min().unwrap_or(Rank::Other)
}

/// The telling units in the order they get room: the last answer and the first
/// request, then in each round one of each kind, the newest first. Each with its
/// round.
fn in_turn(pieces: &[Piece], units: Vec<Vec<usize>>) -> Vec<(usize, Vec<usize>)> {
    let first_request = units.iter().position(|unit| rank_of(pieces, unit) == Rank::Request);
    let mut seen = std::collections::HashMap::new();
    let mut ordered: Vec<_> = units
        .into_iter()
        .enumerate()
        .rev()
        .map(|(at, unit)| {
            let rank = rank_of(pieces, &unit);
            if Some(at) == first_request {
                return ((0, rank), unit);
            }
            let nth = seen.entry(rank).or_insert(0usize);
            *nth += 1;
            ((if rank == Rank::Outcome { 0 } else { *nth }, rank), unit)
        })
        .collect();
    ordered.sort_by_key(|(key, _)| *key);
    ordered.into_iter().map(|((round, _), unit)| (round, unit)).collect()
}

/// `0..count` in an order whose every beginning is spread over the whole.
fn spread(count: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..count).collect();
    order.sort_by_key(|at| at.reverse_bits());
    order
}

/// Give each event of `unit` its least room, when `left` holds them all.
fn admit(pieces: &[Piece], unit: &[usize], least: usize, left: &mut usize, rooms: &mut [Option<usize>]) -> bool {
    let cost: usize = unit.iter().map(|&at| GAP_LINE + pieces[at].frame + pieces[at].text.min(least)).sum();
    if cost > *left {
        return false;
    }
    *left -= cost;
    for &at in unit {
        rooms[at] = Some(pieces[at].text.min(least));
    }
    true
}

/// Share `left` out over the texts not yet at their `most`.
fn grow(taken: &[usize], rooms: &mut [Option<usize>], left: &mut usize, most: impl Fn(usize) -> usize) {
    let wants: Vec<usize> = taken.iter().map(|&at| most(at).saturating_sub(rooms[at].unwrap_or(0))).collect();
    for (&at, more) in taken.iter().zip(share_out(&wants, left)) {
        rooms[at] = rooms[at].map(|room| room + more);
    }
}

/// `left` shared out over `wants`, the smallest first: one that wants less than
/// its fair share leaves the rest to the others.
pub(super) fn share_out(wants: &[usize], left: &mut usize) -> Vec<usize> {
    let mut given = vec![0; wants.len()];
    let mut by_want: Vec<usize> = (0..wants.len()).collect();
    by_want.sort_by_key(|&k| wants[k]);
    for (done, &k) in by_want.iter().enumerate() {
        given[k] = wants[k].min(*left / (wants.len() - done));
        *left -= given[k];
    }
    given
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn piece(rank: Rank, text: usize) -> Piece {
        Piece { frame: 20, text, rank, tool: false, of: None }
    }

    #[test]
    fn a_session_of_exactly_the_budget_is_whole() {
        let pieces = vec![piece(Rank::Request, 1000), piece(Rank::Other, 3000)];
        assert_eq!(rooms(&pieces, 4040), [Some(1000), Some(3000)]);
        let cut: usize = rooms(&pieces, 4039).into_iter().flatten().sum();
        assert!((2700..=4039 * CUT_PERCENT / 100).contains(&cut), "a cut session leaves room unused, and no more than that: {cut}");
    }

    /// One failure among a thousand ordinary events, wherever it stands, is
    /// kept, and so is the call that failed.
    #[test]
    fn a_failure_is_kept_wherever_it_stands() {
        for at in [1, 333, 500, 997] {
            let mut pieces = vec![piece(Rank::Other, 900); 1000];
            pieces[at + 1] = Piece { of: Some(at), tool: true, ..piece(Rank::Failed, 900) };
            let rooms = rooms(&pieces, 20_000);
            assert!(rooms[at].is_some() && rooms[at + 1].is_some(), "{at}");
            assert!(rooms.iter().filter(|r| r.is_some()).count() > 5, "the others have their part");
        }
    }

    /// A thousand failures leave the requests, the refused call and the last
    /// answer in, and events of no special kind too.
    #[test]
    fn no_kind_crowds_another_out() {
        let mut pieces = vec![piece(Rank::Request, 900)];
        pieces.extend(vec![piece(Rank::Failed, 900); 500]);
        pieces.push(piece(Rank::Refused, 900));
        pieces.push(piece(Rank::Request, 900));
        pieces.extend(vec![piece(Rank::Failed, 900); 500]);
        pieces.extend(vec![piece(Rank::Other, 900); 50]);
        pieces.push(piece(Rank::Outcome, 900));
        let rooms = rooms(&pieces, 20_000);
        for at in [0, 501, 502, pieces.len() - 1] {
            assert!(rooms[at].is_some(), "{at}");
        }
        assert!(rooms[1003..1053].iter().any(Option::is_some));
    }

    /// The other way round: a thousand requests leave the one refused call and
    /// the one failure in.
    #[test]
    fn a_flood_of_requests_hides_no_failure() {
        let mut pieces = vec![piece(Rank::Request, 900); 1000];
        pieces[300].rank = Rank::Refused;
        pieces[600].rank = Rank::Failed;
        let rooms = rooms(&pieces, 20_000);
        for at in [0, 300, 600, 999] {
            assert!(rooms[at].is_some(), "{at}");
        }
    }

    /// In a room for few more than their lines too, long requests leave the one failure, and
    /// the call that failed, in.
    #[test]
    fn a_small_room_keeps_one_of_every_kind() {
        let mut pieces = vec![piece(Rank::Other, 900); 100];
        for at in [0, 50, 80] {
            pieces[at].rank = Rank::Request;
        }
        pieces[40].rank = Rank::Refused;
        pieces[99].rank = Rank::Outcome;
        pieces[34] = Piece { of: Some(33), tool: true, ..piece(Rank::Failed, 900) };
        for budget in (1750..=9000).step_by(250) {
            let rooms = rooms(&pieces, budget);
            for at in [0, 33, 34, 40, 80, 99] {
                assert!(rooms[at].is_some(), "{at} in {budget}");
            }
        }
    }

    /// The others are spread over the session, not taken from one end.
    #[test]
    fn the_others_are_spread() {
        let rooms = rooms(&vec![piece(Rank::Other, 900); 800], 40_000);
        for quarter in rooms.chunks(200) {
            assert!(quarter.iter().flatten().count() >= 10, "{rooms:?}");
        }
    }

    #[test]
    fn room_is_shared_smallest_first() {
        let mut left = 100;
        assert_eq!(share_out(&[90, 10, 90], &mut left), [45, 10, 45]);
        assert_eq!(left, 0);
        let mut left = 100;
        assert_eq!(share_out(&[5, 10], &mut left), [5, 10]);
        assert_eq!(left, 85);
        assert!(share_out(&[], &mut left).is_empty());
    }

    proptest! {
        /// Whatever the session and the budget: never more than the budget, no
        /// text given more than it has, and a result never without its call.
        #[test]
        fn the_budget_holds(
            parts in prop::collection::vec((0usize..60, 0usize..5000, 0u8..5, any::<bool>(), prop::option::of(0usize..40)), 0..80),
            budget in 0usize..60_000,
        ) {
            let pieces: Vec<Piece> = parts.iter().enumerate().map(|(at, &(frame, text, rank, tool, of))| Piece {
                frame, text, tool,
                rank: [Rank::Outcome, Rank::Request, Rank::Refused, Rank::Failed, Rank::Other][usize::from(rank)],
                // A call answers nothing itself.
                of: of.filter(|&call| call < at && parts[call].4.is_none_or(|c| c >= call)),
            }).collect();
            let rooms = rooms(&pieces, budget);
            prop_assert_eq!(rooms.len(), pieces.len());
            let whole = rooms.iter().zip(&pieces).all(|(room, p)| *room == Some(p.text));
            let gap = if whole { 0 } else { GAP_LINE };
            let taken: usize = rooms.iter().zip(&pieces).filter_map(|(room, p)| room.map(|r| gap + p.frame + r)).sum();
            prop_assert!(taken + if taken > 0 { gap } else { 0 } <= budget || taken == 0, "{taken} of {budget}");
            for (at, piece) in pieces.iter().enumerate() {
                prop_assert!(rooms[at].is_none_or(|room| room <= piece.text));
                if let (Some(call), Some(_)) = (piece.of, rooms[at]) {
                    prop_assert!(rooms[call].is_some(), "{at} without {call}");
                }
            }
        }
    }
}
