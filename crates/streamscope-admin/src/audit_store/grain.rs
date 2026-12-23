//! How wide one point of a chart over a period is: the one rule every
//! dashboard's series reads its buckets by.

use chrono::{DateTime, TimeDelta, Utc};

/// The width of a series' buckets, a divisor of a day, so that midnight UTC
/// always starts one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Grain {
    secs: i32,
}

const MINUTE: i32 = 60;
const HOUR: i32 = 60 * MINUTE;

/// The widths a period can be read in. None is under five minutes: a gateway
/// reports its own figures about once a minute, and a bucket holds several.
const WIDTHS: [i32; 9] =
    [5 * MINUTE, 15 * MINUTE, 30 * MINUTE, HOUR, 2 * HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR, 24 * HOUR];

/// The most points a period is drawn in. A chart of half a page is some 500
/// pixels wide: past this a column is thinner than the gap that sets it apart.
const MOST_POINTS: i64 = 100;

impl Grain {
    pub(crate) const HOUR: Self = Self { secs: HOUR };
    pub(crate) const DAY: Self = Self { secs: 24 * HOUR };

    /// The narrowest width that draws the period in at most [`MOST_POINTS`]; a
    /// day where none does.
    pub(crate) fn of(start: DateTime<Utc>, end: DateTime<Utc>) -> Self {
        let period = (end - start).num_seconds();
        let fits = |secs: &i32| period <= i64::from(*secs) * MOST_POINTS;
        WIDTHS.into_iter().find(fits).map_or(Self::DAY, |secs| Self { secs })
    }

    pub(crate) fn secs(self) -> i64 {
        i64::from(self.secs)
    }

    /// The SQL bucket of the timestamp `col`: [`Self::floor`], in the database.
    pub(crate) fn sql(self, col: &'static str) -> String {
        format!("date_bin(INTERVAL '{} seconds', {col}, TIMESTAMPTZ '1970-01-01 00:00:00+00')", self.secs)
    }

    /// The start of the bucket holding `at`.
    pub(crate) fn floor(self, at: DateTime<Utc>) -> DateTime<Utc> {
        let secs = at.timestamp();
        DateTime::from_timestamp(secs - secs.rem_euclid(self.secs()), 0).unwrap_or(at)
    }

    /// The start of every bucket of `[start, end)`, traffic or not.
    pub(crate) fn axis(self, start: DateTime<Utc>, end: DateTime<Utc>) -> Vec<DateTime<Utc>> {
        let step = TimeDelta::seconds(self.secs());
        std::iter::successors(Some(self.floor(start)), |at| at.checked_add_signed(step)).take_while(|at| *at < end).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).unwrap()
    }

    fn width_of(hours: i64) -> i64 {
        Grain::of(at(0), at(hours * 3600)).secs() / 60
    }

    #[test]
    fn a_period_is_read_in_the_narrowest_width_that_fits() {
        assert_eq!([1, 6, 8].map(width_of), [5, 5, 5]);
        assert_eq!(width_of(24), 15, "a day in quarters of an hour");
        assert_eq!(width_of(48), 30);
        assert_eq!(width_of(7 * 24), 2 * 60, "a week is not seven points");
        assert_eq!(width_of(30 * 24), 12 * 60);
        assert_eq!(width_of(90 * 24), 24 * 60);
        assert_eq!(width_of(400 * 24), 24 * 60, "never wider than a day");
    }

    #[test]
    fn a_width_holds_up_to_its_hundredth_point_and_no_further() {
        for pair in WIDTHS.windows(2) {
            let most = i64::from(pair[0]) * MOST_POINTS;
            assert_eq!(Grain::of(at(0), at(most)).secs, pair[0]);
            assert_eq!(Grain::of(at(0), at(most + 1)).secs, pair[1]);
        }
    }

    proptest! {
        /// Every instant of a period falls in a bucket of its axis, and the axis
        /// holds each bucket once, in order.
        #[test]
        fn the_axis_covers_the_period(start in 0i64..4_000_000_000, len in 1i64..20_000_000, into in 0.0f64..1.0) {
            let (from, to) = (at(start), at(start + len));
            let grain = Grain::of(from, to);
            let axis = grain.axis(from, to);
            let inside = at(start + ((len - 1) as f64 * into) as i64);
            prop_assert!(axis.binary_search(&grain.floor(inside)).is_ok());
            prop_assert!(axis.windows(2).all(|w| (w[1] - w[0]).num_seconds() == grain.secs()));
            prop_assert!(axis.len() as i64 <= MOST_POINTS + 1 || grain == Grain::DAY);
        }
    }
}
