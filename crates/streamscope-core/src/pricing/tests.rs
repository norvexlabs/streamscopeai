use super::*;

/// The API's own list of keys, which the console's price editor is typed
/// by, is the list the gateway bills with.
#[test]
fn the_schema_names_every_key() {
    fn keys<T: utoipa::PartialSchema>() -> Vec<String> {
        let schema = serde_json::to_value(T::schema()).unwrap();
        schema["enum"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_owned()).collect()
    }
    assert_eq!(keys::<Unit>(), Unit::ALL.map(|u| u.wire().to_owned()));
    assert_eq!(keys::<Modifier>(), Modifier::ALL.map(|m| m.wire().to_owned()));
}

fn rates(pairs: &[(Unit, f64)]) -> Rates {
    Rates::from_units(
        pairs.iter().map(|(u, r)| (*u, Rate::Flat(*r))).collect(),
        Currency::USD,
    )
}

#[test]
fn every_partition_parent_exists_and_no_cycle() {
    for unit in Unit::ALL {
        let Some(p) = unit.partition() else { continue };
        assert!(
            Unit::ALL.contains(&p.parent),
            "{:?} partitions into a unit outside the vocabulary",
            unit
        );
        assert_ne!(p.parent, unit, "{unit:?} partitions into itself");
        // One level only: a parent that is itself partitioned would make
        // the single subtraction pass in `cost` wrong.
        assert!(
            p.parent.partition().is_none(),
            "{:?} partitions into {:?}, which is itself partitioned",
            unit,
            p.parent
        );
        assert!(
            p.fallback_multiplier.is_finite() && p.fallback_multiplier >= 0.0,
            "{unit:?} has a nonsensical fallback multiplier"
        );
    }
}

#[test]
fn wire_keys_are_unique_and_round_trip() {
    let mut seen = std::collections::HashSet::new();
    for unit in Unit::ALL {
        assert!(seen.insert(unit.wire()), "duplicate wire key {}", unit.wire());
        assert_eq!(Unit::from_wire(unit.wire()), Some(unit));
    }
    assert_eq!(Unit::from_wire("no_such_unit"), None);
}

#[test]
fn tokens_are_priced_per_million_and_others_per_unit() {
    let r = rates(&[(Unit::InputToken, 3.0), (Unit::ImageOutput, 0.04)]);
    let cost = r.cost(&Units::new().with(Unit::InputToken, 1_000_000));
    assert!((cost.amount - 3.0).abs() < 1e-9, "{}", cost.amount);

    let cost = r.cost(&Units::new().with(Unit::ImageOutput, 3));
    assert!((cost.amount - 0.12).abs() < 1e-9, "{}", cost.amount);
}

#[test]
fn a_partition_is_subtracted_from_its_parent() {
    // 1M prompt tokens of which 200k were cache writes and 300k cache reads:
    // only 500k are charged at the input rate.
    let r = rates(&[
        (Unit::InputToken, 10.0),
        (Unit::CacheWriteToken, 12.5),
        (Unit::CacheReadToken, 1.0),
    ]);
    let cost = r.cost(
        &Units::new()
            .with(Unit::InputToken, 1_000_000)
            .with(Unit::CacheWriteToken, 200_000)
            .with(Unit::CacheReadToken, 300_000),
    );
    let expected = 0.5 * 10.0 + 0.2 * 12.5 + 0.3 * 1.0;
    assert!((cost.amount - expected).abs() < 1e-9, "{}", cost.amount);
}

#[test]
fn billing_a_parent_and_its_child_separately_would_double_charge() {
    // The same measurement priced without the subtraction — what the fold
    // must not do.
    let r = rates(&[(Unit::InputToken, 10.0), (Unit::CacheReadToken, 1.0)]);
    let units = Units::new()
        .with(Unit::InputToken, 1_000_000)
        .with(Unit::CacheReadToken, 1_000_000);
    // Every prompt token was a cache read, so nothing is charged at the
    // input rate at all.
    let cost = r.cost(&units);
    assert!((cost.amount - 1.0).abs() < 1e-9, "{}", cost.amount);
}

#[test]
fn an_unpriced_partition_falls_back_to_a_multiple_of_its_parent() {
    let r = rates(&[(Unit::InputToken, 10.0)]);
    let cost = r.cost(
        &Units::new()
            .with(Unit::InputToken, 1_000_000)
            .with(Unit::CacheReadToken, 500_000),
    );
    // 500k at the input rate + 500k at 0.1x it.
    let expected = 0.5 * 10.0 + 0.5 * 1.0;
    assert!((cost.amount - expected).abs() < 1e-9, "{}", cost.amount);
    assert!(cost.is_known(), "a fallback price is still a price");
}

#[test]
fn unpriced_audio_tokens_cost_what_ordinary_tokens_cost() {
    // Subtracting the partition without a fallback would make audio tokens
    // free, which is worse than the pre-split behaviour.
    let r = rates(&[(Unit::InputToken, 10.0)]);
    let with_audio = r.cost(
        &Units::new()
            .with(Unit::InputToken, 1_000_000)
            .with(Unit::AudioInputToken, 400_000),
    );
    let without = r.cost(&Units::new().with(Unit::InputToken, 1_000_000));
    assert!(
        (with_audio.amount - without.amount).abs() < 1e-9,
        "{} vs {}",
        with_audio.amount,
        without.amount
    );
}

#[test]
fn a_separately_priced_audio_token_costs_its_own_rate() {
    let r = rates(&[(Unit::InputToken, 10.0), (Unit::AudioInputToken, 100.0)]);
    let cost = r.cost(
        &Units::new()
            .with(Unit::InputToken, 1_000_000)
            .with(Unit::AudioInputToken, 100_000),
    );
    let expected = 0.9 * 10.0 + 0.1 * 100.0;
    assert!((cost.amount - expected).abs() < 1e-9, "{}", cost.amount);
}

#[test]
fn a_consumed_unit_with_no_rate_is_reported_unpriced() {
    let r = rates(&[(Unit::InputToken, 10.0)]);
    let cost = r.cost(
        &Units::new()
            .with(Unit::InputToken, 1_000_000)
            .with(Unit::VideoSecond, 30),
    );
    assert_eq!(cost.unpriced, vec![Unit::VideoSecond]);
    assert!(!cost.is_known());
    // The priced part is still charged — the total is a floor, not a zero.
    assert!((cost.amount - 10.0).abs() < 1e-9, "{}", cost.amount);
}

#[test]
fn counts_must_reach_the_fold_inclusive_of_their_partitions() {
    // Anthropic's wire reports `input_tokens` as the NON-cached portion,
    // disjoint from the cache counts; the SSE parser normalises that to the
    // inclusive convention every other protocol uses. This is what that
    // normalisation is worth: hand the fold the raw exclusive number and the
    // subtraction removes the cache tokens a second time, silently
    // under-billing by the cache portion at the input rate.
    let r = rates(&[
        (Unit::InputToken, 3.0),
        (Unit::CacheWriteToken, 3.75),
        (Unit::CacheReadToken, 0.30),
    ]);
    let cached = |n| {
        Units::new()
            .with(Unit::InputToken, n)
            .with(Unit::CacheWriteToken, 100_000)
            .with(Unit::CacheReadToken, 50_000)
    };
    // Inclusive: 650k prompt tokens of which 150k were cache.
    let correct = r.cost(&cached(650_000));
    assert!((correct.amount - (1.5 + 0.375 + 0.015)).abs() < 1e-9);
    // Exclusive, as Anthropic sends it: 500k non-cached passed through raw.
    let underbilled = r.cost(&cached(500_000));
    let gap = correct.amount - underbilled.amount;
    assert!((gap - 0.45).abs() < 1e-9, "{gap}");
}

/// Anthropic bills a 1-hour cache write at 2x input and a 5-minute one at
/// 1.25x: each lifetime is its own unit, and a 1-hour write with no rate
/// of its own is priced at 2x input, never at the 5-minute rate.
#[test]
fn a_one_hour_cache_write_is_billed_apart_from_a_five_minute_one() {
    let usage = crate::api::domain::Usage {
        prompt_tokens: 650_000,
        cache_creation_tokens: Some(300_000),
        cache_creation_1h_tokens: Some(100_000),
        ..Default::default()
    };
    let units = usage.billed_units();
    assert_eq!(units.get(Unit::CacheWriteToken), 200_000);
    assert_eq!(units.get(Unit::CacheWrite1hToken), 100_000);

    let catalog = rates(&[(Unit::InputToken, 3.0), (Unit::CacheWriteToken, 3.75)]);
    // 350k input at $3, 200k 5-minute writes at $3.75, 100k 1-hour writes at 2 x $3.
    let cost = catalog.cost(&units);
    assert!((cost.amount - (1.05 + 0.75 + 0.6)).abs() < 1e-9, "{}", cost.amount);
    assert!(cost.unpriced.is_empty());
    // A listed 1-hour rate wins over the fallback.
    let listed = rates(&[(Unit::InputToken, 3.0), (Unit::CacheWriteToken, 3.75), (Unit::CacheWrite1hToken, 5.0)]);
    assert!((listed.cost(&units).amount - (1.05 + 0.75 + 0.5)).abs() < 1e-9);

    // A 1-hour count over the whole write count — which is what the
    // prompt count includes — is held to it.
    let over = crate::api::domain::Usage {
        cache_creation_tokens: Some(10),
        cache_creation_1h_tokens: Some(25),
        ..Default::default()
    };
    assert_eq!(over.billed_units().get(Unit::CacheWriteToken), 0);
    assert_eq!(over.billed_units().get(Unit::CacheWrite1hToken), 10);
}

#[test]
fn the_breakdown_sums_to_the_total() {
    let r = rates(&[
        (Unit::InputToken, 10.0),
        (Unit::OutputToken, 30.0),
        (Unit::CacheReadToken, 1.0),
        (Unit::ImageOutput, 0.04),
    ]);
    let cost = r.cost(
        &Units::new()
            .with(Unit::InputToken, 900_000)
            .with(Unit::CacheReadToken, 400_000)
            .with(Unit::OutputToken, 50_000)
            .with(Unit::ImageOutput, 2),
    );
    let summed: f64 = cost.lines.values().map(|l| l.cost).sum();
    assert!((summed - cost.amount).abs() < 1e-12, "{summed} vs {}", cost.amount);
    assert_eq!(cost.lines.len(), 4);
}

#[test]
fn a_billed_line_counts_what_was_charged_not_what_was_reported() {
    // 1M prompt tokens reported, 400k of them cache reads: the input line
    // must show the 600k it charged, not the 1M the provider reported, or
    // the breakdown contradicts the total.
    let r = rates(&[(Unit::InputToken, 10.0), (Unit::CacheReadToken, 1.0)]);
    let cost = r.cost(
        &Units::new()
            .with(Unit::InputToken, 1_000_000)
            .with(Unit::CacheReadToken, 400_000),
    );
    assert_eq!(cost.lines[&Unit::InputToken].count, 600_000);
    assert_eq!(cost.lines[&Unit::CacheReadToken].count, 400_000);
}

#[test]
fn an_unpriced_unit_leaves_no_line() {
    let r = rates(&[(Unit::InputToken, 10.0)]);
    let cost = r.cost(
        &Units::new()
            .with(Unit::InputToken, 1_000_000)
            .with(Unit::VideoSecond, 30),
    );
    assert!(!cost.lines.contains_key(&Unit::VideoSecond));
    let summed: f64 = cost.lines.values().map(|l| l.cost).sum();
    assert!((summed - cost.amount).abs() < 1e-12);
}

#[test]
fn converting_scales_every_line_with_the_total() {
    let fx: FxTable = serde_json::from_str(r#"{"EUR":{"USD":1.1}}"#).unwrap();
    let eur = Currency::parse("EUR").unwrap();
    let r = Rates::from_units(
        BTreeMap::from([
            (Unit::InputToken, Rate::Flat(10.0)),
            (Unit::OutputToken, Rate::Flat(30.0)),
        ]),
        eur,
    );
    let cost = r.cost(
        &Units::new()
            .with(Unit::InputToken, 1_000_000)
            .with(Unit::OutputToken, 1_000_000),
    );
    assert_eq!(cost.currency, eur);
    let usd = cost.convert(Currency::USD, &fx).unwrap();
    assert_eq!(usd.currency, Currency::USD);
    assert!((usd.amount - 44.0).abs() < 1e-9, "{}", usd.amount);
    let summed: f64 = usd.lines.values().map(|l| l.cost).sum();
    assert!((summed - usd.amount).abs() < 1e-12);
    assert_eq!(usd.lines[&Unit::InputToken].count, 1_000_000);
}

#[test]
fn converting_without_a_configured_rate_yields_nothing() {
    let r = Rates::from_units(
        BTreeMap::from([(Unit::InputToken, Rate::Flat(10.0))]),
        Currency::parse("SEK").unwrap(),
    );
    let cost = r.cost(&Units::new().with(Unit::InputToken, 1_000_000));
    assert!(cost.convert(Currency::USD, &FxTable::default()).is_none());
}

#[test]
fn billing_states_the_charge_in_both_currencies() {
    let fx: FxTable = serde_json::from_str(r#"{"EUR":{"USD":1.1}}"#).unwrap();
    let eur = Currency::parse("EUR").unwrap();
    let r = Rates::from_units(
        BTreeMap::from([(Unit::InputToken, Rate::Flat(10.0))]),
        eur,
    );
    let b = r.bill(
        &Units::new().with(Unit::InputToken, 1_000_000),
        Currency::USD,
        &fx,
    );
    assert_eq!(b.source.currency, eur);
    assert!((b.source.amount - 10.0).abs() < 1e-9);
    assert_eq!(b.fx_rate, 1.1);
    assert!((b.amount() - 11.0).abs() < 1e-9, "{}", b.amount());
    assert!(b.is_known());
}

#[test]
fn a_charge_the_ledger_cannot_state_moves_no_money() {
    // The provider quotes in a currency the operator has configured no rate
    // for. The row still records what the provider charges, but the ledger
    // declines to invent a figure — and the request must not be reported as
    // free, which would let an enforcing budget pass it through.
    let r = Rates::from_units(
        BTreeMap::from([(Unit::InputToken, Rate::Flat(10.0))]),
        Currency::parse("SEK").unwrap(),
    );
    let b = r.bill(
        &Units::new().with(Unit::InputToken, 1_000_000),
        Currency::USD,
        &FxTable::default(),
    );
    assert!((b.source.amount - 10.0).abs() < 1e-9);
    assert_eq!(b.accounted, None);
    assert_eq!(b.amount(), 0.0);
    assert!(!b.is_known(), "an unconvertible charge is not a known one");
    assert_eq!(b.fx_rate, 1.0);
    // The ledger's unit does not depend on this row converting into it.
    assert_eq!(b.accounting, Currency::USD);
    // The source lines are denominated in SEK; filing them under USD would
    // report ten kronor as ten dollars.
    assert!(b.accounted_lines().is_empty());
    assert!(!b.source.lines.is_empty());
}

#[test]
fn zeroing_a_charge_keeps_which_currencies_were_involved() {
    let fx: FxTable = serde_json::from_str(r#"{"EUR":{"USD":1.1}}"#).unwrap();
    let eur = Currency::parse("EUR").unwrap();
    let r = Rates::from_units(
        BTreeMap::from([(Unit::InputToken, Rate::Flat(10.0))]),
        eur,
    );
    let z = r
        .bill(
            &Units::new().with(Unit::InputToken, 1_000_000),
            Currency::USD,
            &fx,
        )
        .zeroed();
    assert_eq!(z.amount(), 0.0);
    assert_eq!(z.source.amount, 0.0);
    assert!(z.accounted_lines().is_empty());
    // Restating a euro-priced model as dollar-priced would misreport the row.
    assert_eq!(z.source.currency, eur);
    assert_eq!(z.accounting, Currency::USD);
    assert_eq!(z.fx_rate, 1.1);
}

#[test]
fn free_traffic_stays_known_under_a_ledger_in_another_currency() {
    // A tenant keeping its books in euros, pricing its models in euros, has
    // no reason to configure a dollar pair. Bring-your-own-key and cache-hit
    // traffic must still read as free rather than unpriced — the badge means
    // "budgets over this will not enforce", which would be a lie about the
    // one category of request that is certainly free.
    let eur = Currency::parse("EUR").unwrap();
    let b = Rates::free().bill(
        &Units::new()
            .with(Unit::InputToken, 1_000)
            .with(Unit::OutputToken, 500),
        eur,
        &FxTable::default(),
    );
    assert!(b.is_known(), "free traffic must never be reported unpriced");
    assert_eq!(b.amount(), 0.0);
    assert_eq!(b.accounting, eur);
    // Nothing was charged in any currency, so claiming the provider quoted
    // dollars would be inventing a fact about a call nobody billed.
    assert_eq!(b.source.currency, eur);
    assert_eq!(b.fx_rate, 1.0);
}

#[test]
fn billing_needs_no_conversion_when_the_currencies_agree() {
    let r = rates(&[(Unit::InputToken, 10.0)]);
    let b = r.bill(
        &Units::new().with(Unit::InputToken, 1_000_000),
        Currency::USD,
        &FxTable::default(),
    );
    assert_eq!(b.fx_rate, 1.0);
    assert!((b.amount() - 10.0).abs() < 1e-9);
    assert!(b.is_known());
}

#[test]
fn an_unpriced_unit_survives_the_conversion() {
    let fx: FxTable = serde_json::from_str(r#"{"EUR":{"USD":1.1}}"#).unwrap();
    let r = Rates::from_units(
        BTreeMap::from([(Unit::InputToken, Rate::Flat(10.0))]),
        Currency::parse("EUR").unwrap(),
    );
    let b = r.bill(
        &Units::new()
            .with(Unit::InputToken, 1_000_000)
            .with(Unit::VideoSecond, 5),
        Currency::USD,
        &fx,
    );
    assert_eq!(b.accounted.as_ref().unwrap().unpriced, vec![Unit::VideoSecond]);
    assert!(!b.is_known());
}

#[test]
fn an_unknown_rate_map_prices_nothing_and_says_so() {
    let cost = Rates::unknown().cost(&Units::new().with(Unit::InputToken, 1_000));
    assert_eq!(cost.amount, 0.0);
    assert_eq!(cost.unpriced, vec![Unit::InputToken]);
}

#[test]
fn free_is_priced_at_zero_not_unknown() {
    let cost = Rates::free().cost(&Units::new().with(Unit::InputToken, 1_000_000));
    assert_eq!(cost.amount, 0.0);
    assert!(
        cost.is_known(),
        "bring-your-own-key traffic is free, not unpriced"
    );
}

#[test]
fn a_zero_count_is_not_a_measurement() {
    let mut u = Units::new();
    u.add(Unit::InputToken, 0);
    assert!(u.is_empty());
    assert!(Rates::unknown().cost(&u).is_known());
}

#[test]
fn tiers_apply_above_their_threshold_only() {
    let tiered = Rate::Tiered {
        rate: 1.25,
        tiers: vec![
            Tier { above: 128_000, rate: 2.50 },
            Tier { above: 1_000_000, rate: 5.00 },
        ],
    };
    assert_eq!(tiered.resolve(0), 1.25);
    assert_eq!(tiered.resolve(128_000), 1.25, "the threshold itself is below");
    assert_eq!(tiered.resolve(128_001), 2.50);
    assert_eq!(tiered.resolve(999_999), 2.50);
    assert_eq!(tiered.resolve(1_000_001), 5.00);
}

#[test]
fn tiers_are_selected_by_the_raw_prompt_size() {
    // 200k prompt tokens of which 150k came from cache: the surcharge is on
    // what the provider had to hold in context, so the tier is chosen on the
    // full 200k even though only 50k is charged at the input rate.
    let r = Rates::from_units(
        BTreeMap::from([(
            Unit::InputToken,
            Rate::Tiered {
                rate: 1.0,
                tiers: vec![Tier { above: 128_000, rate: 2.0 }],
            },
        )]),
        Currency::USD,
    );
    let cost = r.cost(
        &Units::new()
            .with(Unit::InputToken, 200_000)
            .with(Unit::CacheReadToken, 150_000),
    );
    // 50k at 2.0 + 150k at 0.1x2.0.
    let expected = 0.05 * 2.0 + 0.15 * 0.2;
    assert!((cost.amount - expected).abs() < 1e-9, "{}", cost.amount);
}

#[test]
fn tiers_out_of_order_still_pick_the_highest_matching() {
    let tiered = Rate::Tiered {
        rate: 1.0,
        tiers: vec![
            Tier { above: 1_000_000, rate: 5.0 },
            Tier { above: 128_000, rate: 2.0 },
        ],
    };
    assert_eq!(tiered.resolve(2_000_000), 5.0);
}

#[test]
fn rates_round_trip_through_json() {
    let json = r#"{"currency":"EUR","units":{"input_token":0.2,"output_token":{"rate":0.6,"tiers":[{"above":128000,"rate":1.2}]}}}"#;
    let r: Rates = serde_json::from_str(json).unwrap();
    assert_eq!(r.currency, Currency::parse("EUR").unwrap());
    assert_eq!(r.units.get(&Unit::InputToken), Some(&Rate::Flat(0.2)));
    assert_eq!(
        r.units.get(&Unit::OutputToken).unwrap().resolve(200_000),
        1.2
    );
    let back = serde_json::to_string(&r).unwrap();
    let again: Rates = serde_json::from_str(&back).unwrap();
    assert_eq!(r, again);
}

#[test]
fn an_empty_rate_map_deserializes_as_unknown_in_dollars() {
    let r: Rates = serde_json::from_str("{}").unwrap();
    assert_eq!(r, Rates::unknown());
    assert!(!r.zero_rated, "an absent price is unknown, not free");
}

#[test]
fn a_unit_a_newer_admin_knows_is_dropped_not_fatal() {
    let json = r#"{"currency":"USD","units":{"input_token":1.0,"quantum_flux":9.0}}"#;
    let r: Rates = serde_json::from_str(json).unwrap();
    assert_eq!(r.units.len(), 1);
    assert_eq!(r.units.get(&Unit::InputToken), Some(&Rate::Flat(1.0)));
}

#[test]
fn currency_parsing_rejects_what_it_cannot_name() {
    assert_eq!(Currency::parse("eur").unwrap().as_str(), "EUR");
    assert_eq!(Currency::parse(" usd ").unwrap(), Currency::USD);
    assert!(Currency::parse("EURO").is_none());
    assert!(Currency::parse("US").is_none());
    assert!(Currency::parse("U5D").is_none());
    assert!(Currency::parse("").is_none());
}

#[test]
fn fx_converts_both_directions_from_one_configured_rate() {
    let fx: FxTable = serde_json::from_str(r#"{"EUR":{"USD":1.1}}"#).unwrap();
    let eur = Currency::parse("EUR").unwrap();
    assert_eq!(fx.convert(10.0, eur, Currency::USD), Some(11.0));
    let back = fx.convert(11.0, Currency::USD, eur).unwrap();
    assert!((back - 10.0).abs() < 1e-9, "{back}");
    assert_eq!(fx.convert(5.0, eur, eur), Some(5.0));
}

#[test]
fn an_unconfigured_pair_is_not_converted_at_a_guess() {
    let fx: FxTable = serde_json::from_str(r#"{"EUR":{"USD":1.1}}"#).unwrap();
    let gbp = Currency::parse("GBP").unwrap();
    assert_eq!(fx.convert(10.0, gbp, Currency::USD), None);
    assert_eq!(FxTable::default().convert(10.0, gbp, Currency::USD), None);
}

#[test]
fn a_nonsensical_fx_rate_is_refused() {
    let fx: FxTable = serde_json::from_str(r#"{"EUR":{"USD":0.0},"GBP":{"USD":-2.0}}"#).unwrap();
    assert_eq!(fx.convert(10.0, Currency::parse("EUR").unwrap(), Currency::USD), None);
    assert_eq!(fx.convert(10.0, Currency::parse("GBP").unwrap(), Currency::USD), None);
}

#[test]
fn a_stored_breakdown_survives_a_unit_a_rolled_back_build_cannot_name() {
    // Written by a newer release, read after an A/B rollback. Erroring here
    // would fail the whole audit query and take every other row with it.
    let json = r#"{"input_token":{"count":10,"cost":1.0},
                       "quantum_flux":{"count":3,"cost":9.0}}"#;
    let mut de = serde_json::Deserializer::from_str(json);
    let parsed = deserialize_billed_units(&mut de).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[&Unit::InputToken].count, 10);
}

#[test]
fn units_round_trip_through_json_by_wire_key() {
    let u = Units::new()
        .with(Unit::InputToken, 100)
        .with(Unit::CacheReadToken, 40);
    let json = serde_json::to_string(&u).unwrap();
    assert!(json.contains("\"input_token\":100"), "{json}");
    assert!(json.contains("\"cache_read_token\":40"), "{json}");
    assert_eq!(serde_json::from_str::<Units>(&json).unwrap(), u);
}

/// A condition the provider served the request under multiplies every
/// token price — input, output, cache writes and reads — and never a
/// per-unit charge (a web search); two conditions stack. A request with
/// no condition is billed at the standard prices (the control).
#[test]
fn a_price_modifier_multiplies_every_token_price_and_nothing_else() {
    let mut r = rates(&[
        (Unit::InputToken, 4.0),
        (Unit::OutputToken, 20.0),
        (Unit::CacheReadToken, 0.2),
        (Unit::WebSearchRequest, 0.01),
    ]);
    r.modifiers = [(Modifier::SpeedFast, 2.0), (Modifier::InferenceGeoUs, 1.1)].into_iter().collect();
    let measured = Units::new()
        .with(Unit::InputToken, 1_000_000)
        .with(Unit::CacheReadToken, 500_000)
        .with(Unit::CacheWrite1hToken, 100_000)
        .with(Unit::OutputToken, 100_000)
        .with(Unit::WebSearchRequest, 3);
    // Standard: 0.4×4 + 0.5×0.2 + 0.1×(4×2.0 fallback) + 0.1×20 + 3×0.01.
    let standard = 0.4 * 4.0 + 0.5 * 0.2 + 0.1 * 8.0 + 0.1 * 20.0;
    let searches = 3.0 * 0.01;
    let plain = r.cost(&measured);
    assert!((plain.amount - (standard + searches)).abs() < 1e-9, "{}", plain.amount);
    let fast = r.cost(&measured.clone().under(Modifier::SpeedFast));
    assert!((fast.amount - (standard * 2.0 + searches)).abs() < 1e-9, "{}", fast.amount);
    assert!((fast.lines[&Unit::WebSearchRequest].cost - searches).abs() < 1e-12);
    let both = r.cost(&measured.clone().under(Modifier::SpeedFast).under(Modifier::InferenceGeoUs));
    assert!((both.amount - (standard * 2.0 * 1.1 + searches)).abs() < 1e-9, "{}", both.amount);
    assert!(both.is_known());
}

/// A condition with no multiplier on file bills the standard token price —
/// a floor, never nothing (a client can state the condition, and nothing
/// would charge no budget) — and names the condition, so the request is
/// badged unpriced. A per-unit charge is billed as published.
#[test]
fn a_condition_with_no_multiplier_bills_the_standard_price_as_a_floor() {
    let r = rates(&[(Unit::InputToken, 4.0), (Unit::OutputToken, 20.0), (Unit::WebSearchRequest, 0.01)]);
    let measured = Units::new()
        .with(Unit::InputToken, 1_000)
        .with(Unit::OutputToken, 1_000)
        .with(Unit::WebSearchRequest, 2)
        .under(Modifier::InferenceGeoUs);
    let cost = r.cost(&measured);
    assert!((cost.amount - (0.004 + 0.02 + 0.02)).abs() < 1e-12, "{}", cost.amount);
    assert!(cost.unpriced.is_empty());
    assert_eq!(cost.unpriced_conditions, [Modifier::InferenceGeoUs]);
    assert!(!cost.is_known());
    // Control: unconditioned, the same rates price everything, known.
    assert!(r.cost(&Units::new().with(Unit::InputToken, 1_000)).is_known());
    // A condition alone is no consumption.
    assert!(Units::new().under(Modifier::SpeedFast).is_empty());
}

/// A rate map's multipliers travel by wire key; one a newer build wrote is
/// dropped, never refused.
#[test]
fn a_rate_maps_modifiers_round_trip_by_wire_key() {
    let json = serde_json::json!({"currency": "USD", "units": {"input_token": 4, "web_search_request": 0.01},
        "modifiers": {"speed_fast": 2.0, "inference_geo_us": 1.1, "priority_tier": 1.5}});
    let parsed: Rates = serde_json::from_value(json).unwrap();
    assert_eq!(parsed.modifiers, [(Modifier::SpeedFast, 2.0), (Modifier::InferenceGeoUs, 1.1)].into_iter().collect());
    assert_eq!(parsed.units.get(&Unit::WebSearchRequest), Some(&Rate::Flat(0.01)));
    let back = serde_json::to_value(&parsed).unwrap();
    assert_eq!(back["modifiers"], serde_json::json!({"speed_fast": 2.0, "inference_geo_us": 1.1}));
    // A map with none states none.
    let plain: Rates = serde_json::from_value(serde_json::json!({"currency": "USD", "units": {}})).unwrap();
    assert!(serde_json::to_value(&plain).unwrap().get("modifiers").is_none());
}

/// Each call a request made is priced on its own prompt: a compaction
/// call and the message call each below a 200K step bill at the base rate
/// though together they are above it; a call above it bills at the step,
/// and only that call. The lines still sum the calls.
#[test]
fn each_call_is_tiered_on_its_own_prompt() {
    let tiered = Rate::Tiered { rate: 1.0, tiers: vec![Tier { above: 200_000, rate: 2.0 }] };
    let r = Rates::from_units(BTreeMap::from([(Unit::InputToken, tiered)]), Currency::USD);
    let call = |prompt: u64| Units::new().with(Unit::InputToken, prompt);
    let both_under = call(150_000).with_call(call(180_000));
    let cost = r.cost(&both_under);
    assert!((cost.amount - 0.33).abs() < 1e-9, "{}", cost.amount);
    assert_eq!(cost.lines[&Unit::InputToken].count, 330_000);
    assert_eq!(both_under.get(Unit::InputToken), 330_000);
    // Boundary: at the step is under it, one past is above — that call alone.
    assert!((r.cost(&call(150_000).with_call(call(200_000))).amount - 0.35).abs() < 1e-9);
    let one_over = r.cost(&call(150_000).with_call(call(200_001)));
    assert!((one_over.amount - (0.15 + 0.400_002)).abs() < 1e-9, "{}", one_over.amount);
    // Control: one call of the same total is above the step.
    assert!((r.cost(&call(330_000)).amount - 0.66).abs() < 1e-9);
}
