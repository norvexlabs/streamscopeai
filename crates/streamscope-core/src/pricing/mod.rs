//! Generic pricing: what a provider counts, and what each count costs.
//!
//! Two halves that meet in [`Rates::cost`]:
//!
//! * [`Units`] — the **measured** side. What the provider reported it counted
//!   for one request. Always read from the provider's own response; never
//!   recomputed by us. Vendors already convert modalities into their billing
//!   units their own way (fixed tokens per image, per second of audio), and the
//!   result is inside the counts they return, so recomputing produces a
//!   plausible number that is not the one being invoiced.
//! * [`Rates`] — the **priced** side. A map from unit to price, plus the
//!   currency those prices are quoted in. Data, not code: a provider inventing
//!   a new way to charge is a seed refresh, not a release.
//!
//! Adding a billing dimension therefore means adding a [`Unit`] variant,
//! populating it where the provider reports it, and seeding a rate.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};

/// How a unit's stored rate relates to one unit of it.
///
/// The stored number is always in the unit's **natural** scale — what price
/// feeds publish and what an operator types. Text prices (tokens, characters)
/// are quoted per million; everything else per single unit. The fold divides by
/// this exactly once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scale {
    /// The rate is quoted per 1,000,000 units.
    PerMillion,
    /// The rate is quoted per single unit.
    PerUnit,
}

impl Scale {
    /// Divisor applied to the counted units before multiplying by the rate.
    pub const fn divisor(self) -> f64 {
        match self {
            Scale::PerMillion => 1_000_000.0,
            Scale::PerUnit => 1.0,
        }
    }
}

/// One thing a provider counts and charges for.
///
/// A closed vocabulary. Each variant declares its wire key, its [`Scale`] and
/// its [`Unit::partition`] in ONE place, because each of those is an axis where
/// a wrong answer still produces a plausible number: a wrong divisor mis-bills
/// by a factor of a million, and a missed partition bills the same tokens
/// twice.
///
/// Declaration order is the JSON key order — keep related units adjacent so a
/// serialized rate map reads sensibly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, utoipa::ToSchema)]
#[schema(as = PriceUnit, rename_all = "snake_case")]
pub enum Unit {
    /// Prompt tokens, inclusive of every token unit that [`Unit::partition`]s
    /// into it.
    InputToken,
    /// Completion tokens, inclusive of every token unit that partitions into
    /// it. Reasoning tokens are part of this count, not a unit of their own:
    /// every provider bills them at the output rate.
    OutputToken,
    /// Prompt tokens written into the provider's prompt cache, at its default
    /// lifetime.
    CacheWriteToken,
    /// Prompt tokens written into a 1-hour prompt cache, which Anthropic bills
    /// apart from (and above) the default lifetime's writes.
    #[schema(rename = "cache_write_1h_token")]
    CacheWrite1hToken,
    /// Prompt tokens served from the provider's prompt cache.
    CacheReadToken,
    /// Prompt tokens that carried audio.
    AudioInputToken,
    /// Completion tokens that carried audio.
    AudioOutputToken,
    /// Characters of input text, counted as Unicode scalar values.
    ///
    /// The dimension text-to-speech is billed in: the response is audio and
    /// carries no usage at all, so the request's own text is the only thing
    /// there is to count. A TTS model priced per token instead publishes no
    /// rate for this and stays unpriced-and-badged rather than mismeasured.
    InputCharacter,
    /// Images the model produced.
    ImageOutput,
    /// Seconds of audio, on the audio endpoints.
    AudioSecond,
    /// Seconds of video, on the video endpoints.
    VideoSecond,
    /// Web searches a provider's own search tool ran for the request
    /// (Anthropic `usage.server_tool_use.web_search_requests`), billed per
    /// search beside the tokens its results add.
    WebSearchRequest,
}

/// A unit carved out of a larger count, and what it costs when the provider
/// publishes no separate price for it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Partition {
    /// The count this unit is reported *inside*.
    pub parent: Unit,
    /// Multiple of the parent's rate to charge when this unit has no rate of
    /// its own. A partitioned unit is therefore priced whenever its parent is.
    pub fallback_multiplier: f64,
}

impl Unit {
    /// Every unit, in declaration order.
    ///
    /// The vocabulary holds only units the gateway can actually measure. A rate
    /// for something nothing counts would sit in the map forever contributing
    /// nothing, and a unit emitted on every request whether or not the provider
    /// charges for it would badge every model as unpriced.
    pub const ALL: [Unit; 12] = [
        Unit::InputToken,
        Unit::OutputToken,
        Unit::CacheWriteToken,
        Unit::CacheWrite1hToken,
        Unit::CacheReadToken,
        Unit::AudioInputToken,
        Unit::AudioOutputToken,
        Unit::InputCharacter,
        Unit::ImageOutput,
        Unit::AudioSecond,
        Unit::VideoSecond,
        Unit::WebSearchRequest,
    ];

    /// Stable key used by the seed, the database and the API. Never rename one:
    /// a renamed key silently reads as an unknown unit, which drops the rate.
    pub const fn wire(self) -> &'static str {
        match self {
            Unit::InputToken => "input_token",
            Unit::OutputToken => "output_token",
            Unit::CacheWriteToken => "cache_write_token",
            Unit::CacheWrite1hToken => "cache_write_1h_token",
            Unit::CacheReadToken => "cache_read_token",
            Unit::AudioInputToken => "audio_input_token",
            Unit::AudioOutputToken => "audio_output_token",
            Unit::InputCharacter => "input_character",
            Unit::ImageOutput => "image_output",
            Unit::AudioSecond => "audio_second",
            Unit::VideoSecond => "video_second",
            Unit::WebSearchRequest => "web_search_request",
        }
    }

    /// Parse a wire key. An unrecognised key is not an error at the call sites
    /// that matter — a rate map written by a newer admin is folded in with the
    /// unknown entries dropped, exactly as an unknown profile kind is.
    pub fn from_wire(key: &str) -> Option<Unit> {
        Unit::ALL.into_iter().find(|u| u.wire() == key)
    }

    /// The scale the rate for this unit is quoted in.
    pub const fn scale(self) -> Scale {
        match self {
            Unit::InputToken
            | Unit::OutputToken
            | Unit::CacheWriteToken
            | Unit::CacheWrite1hToken
            | Unit::CacheReadToken
            | Unit::AudioInputToken
            | Unit::AudioOutputToken
            // Character prices are published per million too ($15/1M is how
            // every TTS vendor quotes them), so this is a text unit by scale
            // even though it is not a token.
            | Unit::InputCharacter => Scale::PerMillion,
            Unit::ImageOutput | Unit::AudioSecond | Unit::VideoSecond | Unit::WebSearchRequest => Scale::PerUnit,
        }
    }

    /// Whether the unit is a token count — what a [`Modifier`] multiplies
    /// (a provider's "all token pricing categories": input, output, cache
    /// writes and reads). Per-unit charges (a search, an image, a second) and
    /// characters are priced as published, whatever the conditions.
    pub const fn is_token(self) -> bool {
        matches!(
            self,
            Unit::InputToken
                | Unit::OutputToken
                | Unit::CacheWriteToken
                | Unit::CacheWrite1hToken
                | Unit::CacheReadToken
                | Unit::AudioInputToken
                | Unit::AudioOutputToken
        )
    }

    /// The count this unit is reported inside, if any.
    ///
    /// Providers fold sub-counts INTO their headline counts: `prompt_tokens`
    /// already contains the cached tokens and the audio tokens. Billing both
    /// the parent and the child charges the same tokens twice, so the fold
    /// subtracts every child from its parent before pricing either.
    pub const fn partition(self) -> Option<Partition> {
        match self {
            // Cache reads are ~0.1x input and writes ~1.25x across providers.
            // Charging an unpriced cache read at the full input rate over-bills
            // cached traffic tenfold, and most catalog entries omit cache prices.
            Unit::CacheWriteToken => Some(Partition {
                parent: Unit::InputToken,
                fallback_multiplier: 1.25,
            }),
            // A 1-hour write is 2x input on Anthropic, the one provider that
            // reports it.
            Unit::CacheWrite1hToken => Some(Partition {
                parent: Unit::InputToken,
                fallback_multiplier: 2.0,
            }),
            Unit::CacheReadToken => Some(Partition {
                parent: Unit::InputToken,
                fallback_multiplier: 0.1,
            }),
            // Audio tokens are ordinary tokens unless the provider prices them
            // apart, so an absent audio rate must charge the parent's rate —
            // not zero, which subtracting the partition would otherwise produce.
            Unit::AudioInputToken => Some(Partition {
                parent: Unit::InputToken,
                fallback_multiplier: 1.0,
            }),
            Unit::AudioOutputToken => Some(Partition {
                parent: Unit::OutputToken,
                fallback_multiplier: 1.0,
            }),
            _ => None,
        }
    }
}

impl Serialize for Unit {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.wire())
    }
}

impl<'de> Deserialize<'de> for Unit {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let key = String::deserialize(d)?;
        Unit::from_wire(&key)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown pricing unit {key}")))
    }
}

/// A condition a provider reports it served a request under that multiplies
/// its token prices — a premium on the same tokens, not a unit of its own.
///
/// A closed vocabulary, measured like a [`Unit`] (from the provider's own
/// answer, never from what the request asked for: a request may ask for fast
/// mode and be served at standard speed) and priced like one (a per-model
/// multiplier in [`Rates::modifiers`], data from the seed). Multipliers stack
/// with each other and with the cache prices, as the provider states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, utoipa::ToSchema)]
#[schema(as = PriceModifier, rename_all = "snake_case")]
pub enum Modifier {
    /// Served in fast mode (Anthropic `usage.speed: "fast"`).
    SpeedFast,
    /// Served on US-only infrastructure (Anthropic `usage.inference_geo: "us"`).
    InferenceGeoUs,
}

impl Modifier {
    /// Every modifier, in declaration order.
    pub const ALL: [Modifier; 2] = [Modifier::SpeedFast, Modifier::InferenceGeoUs];

    /// Stable key used by the seed, the database and the API. Never rename one.
    pub const fn wire(self) -> &'static str {
        match self {
            Modifier::SpeedFast => "speed_fast",
            Modifier::InferenceGeoUs => "inference_geo_us",
        }
    }

    /// Parse a wire key; an unrecognised one is `None` (dropped by a reader).
    pub fn from_wire(key: &str) -> Option<Modifier> {
        Modifier::ALL.into_iter().find(|m| m.wire() == key)
    }
}

impl Serialize for Modifier {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.wire())
    }
}

impl<'de> Deserialize<'de> for Modifier {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let key = String::deserialize(d)?;
        Modifier::from_wire(&key).ok_or_else(|| serde::de::Error::custom(format!("unknown price modifier {key}")))
    }
}

/// A price threshold: above `above` units of the tiering basis, `rate` applies.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Tier {
    /// Basis count this tier takes effect strictly above.
    pub above: u64,
    /// Rate for the whole request once the basis exceeds `above`.
    pub rate: f64,
}

/// What one unit costs, in the rate map's currency and the unit's natural scale.
///
/// Tiering is the only case that needs more than a scalar, and it is a step
/// table rather than an expression: keeping it declarative is what lets a price
/// change ship as a seed refresh instead of a release.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(untagged)]
pub enum Rate {
    /// One price, whatever the request size.
    Flat(f64),
    /// A base price plus thresholds on the request's prompt size.
    Tiered {
        /// Price below the first threshold.
        rate: f64,
        /// Thresholds, applied by the highest one the basis exceeds.
        tiers: Vec<Tier>,
    },
}

impl Rate {
    /// The applicable price for a request whose tiering basis is `basis`.
    ///
    /// `basis` is the request's raw [`Unit::InputToken`] count — tiering in the
    /// wild is on prompt size (a long-context surcharge), and the raw count is
    /// what the provider compares against, before any partition subtraction.
    pub fn resolve(&self, basis: u64) -> f64 {
        match self {
            Rate::Flat(r) => *r,
            Rate::Tiered { rate, tiers } => tiers
                .iter()
                .filter(|t| basis > t.above)
                .max_by_key(|t| t.above)
                .map_or(*rate, |t| t.rate),
        }
    }
}

/// An ISO 4217 currency code.
///
/// Three ASCII letters, held inline so the type stays `Copy` and comparisons
/// are trivial. Not an enum: the set of currencies an operator may price in is
/// not ours to close.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Currency([u8; 3]);

impl Currency {
    /// The default quoting currency.
    pub const USD: Currency = Currency(*b"USD");

    /// Parse a three-letter code, uppercasing it. Anything else is rejected —
    /// a currency we cannot name is not one we may silently treat as dollars.
    pub fn parse(code: &str) -> Option<Currency> {
        let bytes = code.trim().as_bytes();
        if bytes.len() != 3 || !bytes.iter().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        let mut out = [0u8; 3];
        for (slot, b) in out.iter_mut().zip(bytes) {
            *slot = b.to_ascii_uppercase();
        }
        Some(Currency(out))
    }

    /// The code as a string.
    pub fn as_str(&self) -> &str {
        // Every byte is ASCII alphabetic by construction.
        std::str::from_utf8(&self.0).unwrap_or("USD")
    }
}

impl Default for Currency {
    fn default() -> Self {
        Currency::USD
    }
}

impl TryFrom<String> for Currency {
    type Error = String;

    fn try_from(code: String) -> Result<Self, Self::Error> {
        Currency::parse(&code).ok_or_else(|| format!("invalid currency code {code}"))
    }
}

impl std::fmt::Display for Currency {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Currency {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Currency {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let code = String::deserialize(d)?;
        Currency::parse(&code)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid currency code {code}")))
    }
}

/// What one request consumed, as the provider counted it, and the
/// conditions it reports it served the request under.
///
/// Counts are stored exactly as reported, which means a parent count still
/// contains its partitions; [`Rates::cost`] is what subtracts them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Units {
    counts: BTreeMap<Unit, u64>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    conditions: BTreeSet<Modifier>,
    /// Calls the provider billed within the request beside this one, each
    /// priced on its own (its own long-context step): not part of `counts`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    calls: Vec<Units>,
}

impl Units {
    /// An empty measurement.
    pub fn new() -> Self {
        Units { counts: BTreeMap::new(), conditions: BTreeSet::new(), calls: Vec::new() }
    }

    /// Builder: another call the provider billed within the request, priced
    /// on its own ([`Rates::cost`]).
    #[must_use]
    pub fn with_call(mut self, call: Units) -> Self {
        self.calls.push(call);
        self
    }

    /// Builder: the provider served the request under `modifier`.
    #[must_use]
    pub fn under(mut self, modifier: Modifier) -> Self {
        self.conditions.insert(modifier);
        self
    }

    /// The conditions the request was served under.
    pub fn conditions(&self) -> impl Iterator<Item = Modifier> + '_ {
        self.conditions.iter().copied()
    }

    /// Record `count` of `unit`, adding to anything already recorded. A zero
    /// count is dropped rather than stored, so an absent unit and a zeroed one
    /// stay the same thing.
    pub fn add(&mut self, unit: Unit, count: u64) {
        if count == 0 {
            return;
        }
        *self.counts.entry(unit).or_insert(0) += count;
    }

    /// Builder form of [`Units::add`].
    #[must_use]
    pub fn with(mut self, unit: Unit, count: u64) -> Self {
        self.add(unit, count);
        self
    }

    /// The count reported for `unit` across every call, or zero.
    pub fn get(&self, unit: Unit) -> u64 {
        self.counts.get(&unit).copied().unwrap_or(0) + self.calls.iter().map(|c| c.get(unit)).sum::<u64>()
    }

    /// Whether nothing was measured. A condition alone is no consumption.
    pub fn is_empty(&self) -> bool {
        self.counts.is_empty() && self.calls.iter().all(Units::is_empty)
    }

    /// Every measured unit and its count, in unit declaration order.
    /// The main call's counts (not its separate calls').
    pub fn iter(&self) -> impl Iterator<Item = (Unit, u64)> + '_ {
        self.counts.iter().map(|(u, n)| (*u, *n))
    }
}

/// Prices for one model, and the currency they are quoted in.
///
/// Deliberately has no `Default`: an empty rate map means *no price is known*,
/// while a request the client funded elsewhere is *known to be free*, and the
/// two must never be reachable by the same expression. Construct through
/// [`Rates::unknown`] or [`Rates::free`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Rates {
    /// Price per unit, in `currency`, at each unit's natural scale. Keys are
    /// pricing-unit wire names; an unrecognised one is dropped rather than
    /// rejected, so a rate map written by a newer build still loads.
    #[serde(default, deserialize_with = "deserialize_rate_map")]
    #[schema(value_type = std::collections::BTreeMap<String, Rate>)]
    pub units: BTreeMap<Unit, Rate>,
    /// Currency every rate above is quoted in. Travels inside the rate map so
    /// prices and their currency are inherited as one atom — a row can never
    /// take its numbers from the catalog and its currency from somewhere else.
    #[serde(default)]
    #[schema(value_type = String, example = "USD")]
    pub currency: Currency,
    /// The multiple of every token price (input, output, cache writes and
    /// reads) the provider charges a request served under each condition
    /// ([`Modifier`]: fast mode `speed_fast`, US-only inference
    /// `inference_geo_us`). A condition the request was served under with no
    /// multiplier here bills its tokens at the standard price, a floor,
    /// and names it (`Cost::unpriced_conditions`): the request is badged
    /// unpriced. Keys are modifier
    /// wire names; an unrecognised one is dropped.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty", deserialize_with = "deserialize_modifier_map")]
    #[schema(value_type = std::collections::BTreeMap<String, f64>)]
    pub modifiers: BTreeMap<Modifier, f64>,
    /// Every unit is free, deliberately: the client funded the call on its own
    /// provider account, or the gateway served the answer from its cache.
    /// Not persisted — it is a property of the request, not of the model.
    #[serde(skip)]
    pub zero_rated: bool,
}

/// Tolerate a rate map written by a newer admin: an entry naming a unit this
/// build does not know is dropped, exactly as an unknown profile kind is at
/// config fold-in, rather than failing the whole snapshot.
fn deserialize_rate_map<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<BTreeMap<Unit, Rate>, D::Error> {
    let raw = BTreeMap::<String, Rate>::deserialize(d)?;
    Ok(raw
        .into_iter()
        .filter_map(|(k, v)| Unit::from_wire(&k).map(|u| (u, v)))
        .collect())
}

/// Tolerate a modifier map written by a newer admin: an entry naming a
/// modifier this build does not know is dropped, as an unknown unit is.
fn deserialize_modifier_map<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<Modifier, f64>, D::Error> {
    let raw = BTreeMap::<String, f64>::deserialize(d)?;
    Ok(raw.into_iter().filter_map(|(k, v)| Modifier::from_wire(&k).map(|m| (m, v))).collect())
}

/// Per-unit decomposition of one charge, keyed by billing unit.
pub type BilledUnits = BTreeMap<Unit, BilledUnit>;

/// Read a stored breakdown, dropping any line naming a unit this build does not
/// know.
///
/// The tolerance matters here more than on a rate map: this decodes rows that
/// are already on disk. A newer release can write a unit an older one has never
/// heard of, and after an A/B rollback that older binary must still be able to
/// read its own audit trail — erroring would fail the whole query and take every
/// other row on the page with it.
pub fn deserialize_billed_units<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<BilledUnits, D::Error> {
    let raw = BTreeMap::<String, BilledUnit>::deserialize(d)?;
    Ok(raw
        .into_iter()
        .filter_map(|(k, v)| Unit::from_wire(&k).map(|u| (u, v)))
        .collect())
}

/// One line of a priced request: how much of a unit was charged, and for how
/// much.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct BilledUnit {
    /// Units charged — the count reported by the provider **less** anything
    /// that partitions out of it, since those are charged on their own line.
    pub count: u64,
    /// What that count cost, in the enclosing [`Cost`]'s currency.
    pub cost: f64,
}

/// The outcome of pricing one request.
#[derive(Debug, Clone, PartialEq)]
pub struct Cost {
    /// Total, in [`Cost::currency`]. Always equals the sum of [`Cost::lines`].
    pub amount: f64,
    /// Currency the total is expressed in.
    pub currency: Currency,
    /// Per-unit decomposition of the total.
    pub lines: BTreeMap<Unit, BilledUnit>,
    /// Units the request consumed that carried no price, directly or through a
    /// partition parent. Non-empty means the total is a floor, not a figure.
    pub unpriced: Vec<Unit>,
    /// Conditions the request was served under with no multiplier on file:
    /// its token lines are billed at the standard price, a floor of what the
    /// provider charged. Non-empty means the total is a floor, not a figure.
    pub unpriced_conditions: Vec<Modifier>,
}

impl Cost {
    /// Whether every unit the request consumed carried a price.
    pub fn is_known(&self) -> bool {
        self.unpriced.is_empty() && self.unpriced_conditions.is_empty()
    }

    /// Restate the cost in another currency using an operator-configured rate.
    /// `None` when the pair is not configured — a spend figure converted at a
    /// guessed rate is worse than one left in the currency it was quoted in.
    pub fn convert(&self, to: Currency, fx: &FxTable) -> Option<Cost> {
        let rate = fx.rate(self.currency, to)?;
        Some(Cost {
            amount: self.amount * rate,
            currency: to,
            lines: self
                .lines
                .iter()
                .map(|(u, l)| {
                    (
                        *u,
                        BilledUnit {
                            count: l.count,
                            cost: l.cost * rate,
                        },
                    )
                })
                .collect(),
            unpriced: self.unpriced.clone(),
            unpriced_conditions: self.unpriced_conditions.clone(),
        })
    }
}

impl Rates {
    /// No price is known for this model. A request against it is billed at a
    /// floor of zero and badged, so the traffic stays visible instead of being
    /// silently reported as free.
    pub fn unknown() -> Self {
        Rates {
            units: BTreeMap::new(),
            currency: Currency::USD,
            modifiers: BTreeMap::new(),
            zero_rated: false,
        }
    }

    /// Known to cost nothing: bring-your-own-key traffic, where the client's
    /// own provider account was charged, and cache hits, where no upstream call
    /// happened at all. Genuinely free, not unknown.
    pub fn free() -> Self {
        Rates {
            units: BTreeMap::new(),
            currency: Currency::USD,
            modifiers: BTreeMap::new(),
            zero_rated: true,
        }
    }

    /// Build from a wire map, keeping only units this build knows.
    pub fn from_units(units: BTreeMap<Unit, Rate>, currency: Currency) -> Self {
        Rates {
            units,
            currency,
            modifiers: BTreeMap::new(),
            zero_rated: false,
        }
    }

    /// Whether any price at all is on file.
    pub fn is_empty(&self) -> bool {
        self.units.is_empty()
    }

    /// The price for one unit at a given tiering basis, following the unit's
    /// partition fallback when it carries no rate of its own.
    fn rate_for(&self, unit: Unit, basis: u64) -> Option<f64> {
        if let Some(r) = self.units.get(&unit) {
            return Some(r.resolve(basis));
        }
        let p = unit.partition()?;
        let parent = self.units.get(&p.parent)?;
        Some(parent.resolve(basis) * p.fallback_multiplier)
    }

    /// Price a measured request and restate it in the tenant's accounting
    /// currency.
    pub fn bill(&self, units: &Units, accounting: Currency, fx: &FxTable) -> Billing {
        // A charge of nothing converts exactly into any currency, so traffic the
        // client funded elsewhere must not depend on the operator having
        // configured a rate between the ledger and whatever currency an empty
        // rate map happens to name. Without this, a tenant keeping its books in
        // euros — and therefore with no reason to configure a dollar pair — would
        // see every bring-your-own-key, cache-hit and inline-analyzed row badged
        // as unpriced: precisely the rows that are *known* to be free.
        if self.zero_rated {
            return Billing::zero(accounting);
        }
        let source = self.cost(units);
        let fx_rate = fx.rate(source.currency, accounting);
        Billing {
            accounting,
            accounted: fx_rate.map(|r| Cost {
                amount: source.amount * r,
                currency: accounting,
                lines: source
                    .lines
                    .iter()
                    .map(|(u, l)| {
                        (
                            *u,
                            BilledUnit {
                                count: l.count,
                                cost: l.cost * r,
                            },
                        )
                    })
                    .collect(),
                unpriced: source.unpriced.clone(),
                unpriced_conditions: source.unpriced_conditions.clone(),
            }),
            fx_rate: fx_rate.unwrap_or(1.0),
            source,
        }
    }

    /// Price a measured request.
    ///
    /// Partitions are subtracted from their parents first, because providers
    /// report a parent count inclusive of its children; pricing both charges
    /// the same tokens twice.
    pub fn cost(&self, units: &Units) -> Cost {
        if self.zero_rated {
            return Cost {
                amount: 0.0,
                currency: self.currency,
                lines: BTreeMap::new(),
                unpriced: Vec::new(),
                unpriced_conditions: Vec::new(),
            };
        }

        // Every call the request made is priced on its own, then summed: a
        // call's long-context step is decided by its own prompt.
        units.calls.iter().fold(self.call_cost(units), |mut total, call| {
            let cost = self.cost(call);
            total.amount += cost.amount;
            for (unit, line) in cost.lines {
                let at = total.lines.entry(unit).or_insert(BilledUnit { count: 0, cost: 0.0 });
                at.count += line.count;
                at.cost += line.cost;
            }
            for unit in cost.unpriced {
                if !total.unpriced.contains(&unit) {
                    total.unpriced.push(unit);
                }
            }
            for condition in cost.unpriced_conditions {
                if !total.unpriced_conditions.contains(&condition) {
                    total.unpriced_conditions.push(condition);
                }
            }
            total
        })
    }

    /// One call's price: [`Self::cost`] without the calls beside it.
    fn call_cost(&self, units: &Units) -> Cost {
        let own = |unit: Unit| units.counts.get(&unit).copied().unwrap_or(0);
        // Tiering is on the call's prompt size as the provider saw it, so
        // the basis is the raw count, before partitions are taken out.
        let basis = own(Unit::InputToken);
        // The multiple of every token price under the call's conditions. A
        // condition with no multiplier on file adds none: its tokens are
        // billed at the standard price — a floor, never nothing (a client can
        // state a condition, and a nothing would charge no budget) — and the
        // condition is named (`Cost::unpriced_conditions`).
        let mut unpriced_conditions = Vec::new();
        let token_multiplier: f64 = units
            .conditions()
            .map(|m| match self.modifiers.get(&m) {
                Some(factor) => *factor,
                None => {
                    unpriced_conditions.push(m);
                    1.0
                }
            })
            .product();

        let mut amount = 0.0;
        let mut lines = BTreeMap::new();
        let mut unpriced = Vec::new();
        for unit in Unit::ALL {
            let reported = own(unit);
            // A parent is charged only for what is left once its children are
            // removed; a child whose parent under-reports cannot go negative.
            let children: u64 = Unit::ALL
                .into_iter()
                .filter(|c| c.partition().is_some_and(|p| p.parent == unit))
                .map(own)
                .sum();
            let billable = reported.saturating_sub(children);
            if billable == 0 {
                continue;
            }
            let rate = match (self.rate_for(unit, basis), unit.is_token()) {
                (Some(rate), true) => Some(rate * token_multiplier),
                (rate, _) => rate,
            };
            match rate {
                Some(rate) => {
                    let cost = (billable as f64 / unit.scale().divisor()) * rate;
                    amount += cost;
                    lines.insert(
                        unit,
                        BilledUnit {
                            count: billable,
                            cost,
                        },
                    );
                }
                None => unpriced.push(unit),
            }
        }

        Cost {
            amount,
            currency: self.currency,
            lines,
            unpriced,
            unpriced_conditions,
        }
    }
}

/// One request's charge, stated both as the provider quotes it and as the
/// tenant's ledger records it.
#[derive(Debug, Clone, PartialEq)]
pub struct Billing {
    /// What the provider charges, in the currency it quotes.
    pub source: Cost,
    /// The currency the tenant keeps its books in. Always set, including when
    /// the charge could not be expressed in it — the ledger's unit does not
    /// depend on whether one particular row could be converted into it.
    pub accounting: Currency,
    /// The same charge in [`Self::accounting`]. `None` when the operator has
    /// configured no rate for the pair: a spend figure converted at a guessed
    /// rate is worse than one the ledger declines to state.
    pub accounted: Option<Cost>,
    /// Multiplier that took `source` to `accounted`. One when no conversion was
    /// needed, and one when none was available.
    pub fx_rate: f64,
}

impl Billing {
    /// Amount for the ledger, in the accounting currency. Zero when the charge
    /// cannot be stated there — the same treatment an unpriced model gets, and
    /// for the same reason: a number nobody can stand behind must not move a
    /// budget.
    pub fn amount(&self) -> f64 {
        self.accounted.as_ref().map_or(0.0, |c| c.amount)
    }

    /// Whether every consumed unit had a price AND that price could be stated
    /// in the accounting currency. False raises the unpriced badge.
    pub fn is_known(&self) -> bool {
        self.source.is_known() && self.accounted.is_some()
    }

    /// The per-unit decomposition to record on the audit row: the accounted
    /// lines, or none at all when the charge could not be stated in the ledger's
    /// currency. Never the source lines — they are denominated in a different
    /// currency, and filing them under the accounting one would misreport them.
    pub fn accounted_lines(&self) -> BTreeMap<Unit, BilledUnit> {
        self.accounted
            .as_ref()
            .map(|c| c.lines.clone())
            .unwrap_or_default()
    }

    /// The same charge reduced to nothing, keeping both currencies and the rate
    /// that relates them. Used where a request is refunded after pricing — the
    /// amount becomes zero, but which currencies were involved is still a true
    /// fact about the row, and restating them as the ledger's own would report a
    /// euro-priced model as dollar-priced.
    pub fn zeroed(&self) -> Self {
        let nothing = |c: Currency| Cost {
            amount: 0.0,
            currency: c,
            lines: BTreeMap::new(),
            unpriced: Vec::new(),
            unpriced_conditions: Vec::new(),
        };
        Billing {
            source: nothing(self.source.currency),
            accounting: self.accounting,
            accounted: self.accounted.as_ref().map(|c| nothing(c.currency)),
            fx_rate: self.fx_rate,
        }
    }

    /// A charge of nothing, in the accounting currency.
    pub fn zero(accounting: Currency) -> Self {
        let nothing = || Cost {
            amount: 0.0,
            currency: accounting,
            lines: BTreeMap::new(),
            unpriced: Vec::new(),
            unpriced_conditions: Vec::new(),
        };
        Billing {
            source: nothing(),
            accounting,
            accounted: Some(nothing()),
            fx_rate: 1.0,
        }
    }
}

/// Tenant-wide accounting settings: the currency the books are kept in, and the
/// table for converting a provider's quote into it.
///
/// One struct rather than two loose values because they are only ever meaningful
/// together — a conversion table without a target currency converts to nothing,
/// and a target currency without a table can only be honoured for models already
/// quoted in it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PricingSettings {
    /// Currency every budget cap, spend aggregate and audit total is expressed
    /// in.
    #[serde(default)]
    #[schema(value_type = String, example = "USD")]
    pub accounting_currency: Currency,
    /// Operator-maintained conversion rates, `{from: {to: multiplier}}`.
    #[serde(default)]
    #[schema(value_type = std::collections::BTreeMap<String, std::collections::BTreeMap<String, f64>>)]
    pub fx: FxTable,
}

/// Operator-maintained conversion rates between currencies.
///
/// Never a live feed: an air-gapped deployment is a supported shape, and a rate
/// that moves on its own would make last month's spend move with it. A pair
/// with no configured rate is left unconverted and badged rather than converted
/// at a guess.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FxTable(BTreeMap<String, BTreeMap<String, f64>>);

impl FxTable {
    /// Multiplier taking one unit of `from` to `to`, or `None` when the
    /// operator has not configured that pair.
    pub fn rate(&self, from: Currency, to: Currency) -> Option<f64> {
        if from == to {
            return Some(1.0);
        }
        let direct = self
            .0
            .get(from.as_str())
            .and_then(|m| m.get(to.as_str()))
            .copied();
        if let Some(r) = direct.filter(|r| r.is_finite() && *r > 0.0) {
            return Some(r);
        }
        // A single configured direction is enough: the inverse of a positive
        // finite rate is exact enough for money at this resolution, and making
        // an operator enter both halves invites the two disagreeing.
        self.0
            .get(to.as_str())
            .and_then(|m| m.get(from.as_str()))
            .copied()
            .filter(|r| r.is_finite() && *r > 0.0)
            .map(|r| 1.0 / r)
    }

    /// Convert an amount, or `None` when the pair is not configured.
    pub fn convert(&self, amount: f64, from: Currency, to: Currency) -> Option<f64> {
        self.rate(from, to).map(|r| amount * r)
    }

    /// Whether the operator has configured anything at all.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Build from an operator-supplied `{from: {to: rate}}` map, normalising the
    /// currency codes and dropping any pair that is not a usable rate. Returns
    /// the rejected entries so the caller can refuse the write rather than
    /// silently storing a table with holes in it.
    pub fn from_map(
        raw: &BTreeMap<String, BTreeMap<String, f64>>,
    ) -> (FxTable, Vec<String>) {
        let mut table: BTreeMap<String, BTreeMap<String, f64>> = BTreeMap::new();
        let mut rejected = Vec::new();
        for (from, targets) in raw {
            let Some(from_c) = Currency::parse(from) else {
                rejected.push(from.clone());
                continue;
            };
            for (to, rate) in targets {
                let Some(to_c) = Currency::parse(to) else {
                    rejected.push(to.clone());
                    continue;
                };
                if !rate.is_finite() || *rate <= 0.0 {
                    rejected.push(format!("{from_c}->{to_c}"));
                    continue;
                }
                table
                    .entry(from_c.as_str().to_string())
                    .or_default()
                    .insert(to_c.as_str().to_string(), *rate);
            }
        }
        (FxTable(table), rejected)
    }

    /// The configured pairs, for display.
    pub fn as_map(&self) -> &BTreeMap<String, BTreeMap<String, f64>> {
        &self.0
    }
}

#[cfg(test)]
mod tests;
