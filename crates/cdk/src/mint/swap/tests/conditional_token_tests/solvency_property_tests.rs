//! A stateful property test of solvency on one in-memory mint
//! (NUT-CTF-split-merge "Issuance Invariant" and "Joint Rules", NUT-CTF-settle
//! "Liability accounting").
//!
//! The test is the mint's only user. It holds every unspent proof and draws
//! one operation from its holdings at each step. A model of the protocol text
//! decides whether the mint must accept the request. After each step the test
//! checks the mint's verdict, that a rejection changed nothing, the worth of
//! the holdings in every world, and the mint's books. The nested keysets are
//! created by registration with a `parent_collection_id`, as a client does.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::secp256k1::rand::rngs::StdRng;
use bitcoin::secp256k1::rand::seq::SliceRandom;
use bitcoin::secp256k1::rand::{Rng, SeedableRng};
use cdk_common::nuts::nut_ctf::settlement::CtfJointSettlementRequest;
use cdk_common::nuts::nut_ctf::{
    compute_nested_collection_id, compute_outcome_collection_id, from_hex,
    parse_outcome_collection, to_hex, CtfJointConvertRequest,
};
use cdk_common::nuts::{BlindSignature, BlindedMessage, PreMint, Proof, Proofs};
use cdk_common::{MintQuoteBolt11Request, MintQuoteBolt11Response, MintQuoteState, QuoteId};

use super::nested_creation_tests::{enum_request, nested, numeric_request, register};
use super::nested_tests::{bare_record, set_max_depth};
use super::*;

const LO_BOUND: i64 = 200;
const HI_BOUND: i64 = 1_200;
/// `HI_BOUND - LO_BOUND`: the denominator of the numeric payout ratios, and
/// of every worth below.
const DEN: u128 = 1_000;
/// The input fee of every keyset: `F = ceil(0.4 * proofs)`.
const FEE_PPK: u64 = 400;
const STEPS: usize = 300;
const SEEDS: u64 = 4;
/// The settlement limits: participants, inputs and outputs.
const LIMITS: [usize; 3] = [8, 128, 256];
/// The index of the numeric condition. The other two are enum conditions.
const NUMERIC: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Kind {
    #[default]
    Deposit,
    Swap,
    Convert,
    JointConvert,
    Settlement,
    JointSettlement,
    Attestation,
    RootRedemption,
    NestedRedemption,
}
use Kind::*;

const KINDS: [Kind; 9] = [
    Deposit,
    Swap,
    Convert,
    JointConvert,
    Settlement,
    JointSettlement,
    Attestation,
    RootRedemption,
    NestedRedemption,
];

// ---------------------------------------------------------------------------
// The model: the worth of a keyset in a world, and the verdict of the
// protocol text on each request, from a table of the fixture.
// ---------------------------------------------------------------------------

/// One atom of each condition: of A, of B, and `HI` (0) or `LO` (1) of N.
type World = [usize; 3];
/// A component of a collection: a condition and the atoms that it covers.
type Component = (usize, Vec<usize>);

fn all_worlds() -> Vec<World> {
    (0..12).map(|i| [i / 6, i / 2 % 3, i % 2]).collect()
}

/// `hi_payout_ratio` (atom 0) or `lo_payout_ratio` (atom 1) times `DEN` after
/// the result `value` (NUT-CTF-numeric "Payout Calculation").
fn ratio(atom: usize, value: i64) -> u128 {
    let hi = u128::try_from(value.clamp(LO_BOUND, HI_BOUND) - LO_BOUND).unwrap();
    [hi, DEN - hi][atom]
}

struct Condition {
    id: String,
    atoms: Vec<&'static str>,
    /// The recorded result: the index of an atom, or the numeric value.
    result: Option<i64>,
}

struct Keyset {
    /// Ordered by condition.
    components: Vec<Component>,
    /// The map keys: the collection string in a convert on one condition,
    /// and the `outcome_collection_id` in a joint convert.
    keys: [String; 2],
}

struct Model {
    conditions: Vec<Condition>,
    keysets: BTreeMap<Id, Keyset>,
    regular: Id,
    /// The `input_fee_ppk` that each keyset advertises.
    ppk: BTreeMap<Id, u64>,
}

/// A request, as the model reads it.
#[derive(Default)]
struct Request {
    kind: Kind,
    /// The listed conditions as the request gives them, or the condition of
    /// an attestation.
    listed: Vec<usize>,
    /// Inputs and outputs, each with its map key in a convert.
    inputs: Vec<(String, Proof)>,
    outputs: Vec<(String, PreMint)>,
    /// The number of inputs and of outputs of each settlement participant.
    parties: Vec<(usize, usize)>,
    /// The quote of a deposit: its ID, its amount, and whether it issued.
    quote: Option<(String, u64, bool)>,
    /// The result of an attestation: the index of an atom, or a value.
    result: i64,
}

/// The map key, keyset and amount of an input or an output.
type Entry<'a> = (&'a String, Id, u64);

impl Request {
    fn entries(&self) -> [Vec<Entry<'_>>; 2] {
        let inputs = self.inputs.iter();
        let inputs = inputs.map(|(key, p)| (key, p.keyset_id, p.amount.to_u64()));
        let outputs = self
            .outputs
            .iter()
            .map(|(key, p)| (key, p.blinded_message.keyset_id, p.amount.to_u64()));
        [inputs.collect(), outputs.collect()]
    }
}

fn sum(entries: &[Entry<'_>]) -> u64 {
    entries.iter().map(|(_, _, amount)| amount).sum()
}

impl Model {
    fn open(&self, c: usize) -> bool {
        self.conditions[c].result.is_none()
    }

    /// The worlds that agree with every recorded enum result.
    fn worlds(&self) -> Vec<World> {
        let result = |c: usize| self.conditions[c].result;
        let agrees = |w: &World| (0..NUMERIC).all(|c| result(c).is_none_or(|r| r == w[c] as i64));
        all_worlds().into_iter().filter(agrees).collect()
    }

    /// `pay(keyset, world)` times `DEN` (NUT-CTF-split-merge "Payout of a
    /// Nested Token"): 1 for the regular keyset, otherwise the product over
    /// the components. A component pays 1 when the world's atom of its
    /// condition is in its collection, otherwise 0, except that a numeric
    /// component pays its ratio after the result.
    fn pay(&self, keyset: &Id, world: &World) -> u128 {
        let Some(keyset) = self.keysets.get(keyset) else {
            return DEN;
        };
        let mut pay = DEN;
        for (c, atoms) in &keyset.components {
            let factor = match (*c, self.conditions[*c].result) {
                (NUMERIC, Some(value)) => ratio(atoms[0], value),
                _ => DEN * u128::from(atoms.contains(&world[*c])),
            };
            pay = pay * factor / DEN;
        }
        pay
    }

    /// Whether `keyset` covers the joint outcome of `world`: every component
    /// contains the world's atom of its condition ("Joint Outcomes").
    fn covers(&self, keyset: &Id, world: &World) -> bool {
        let contains = |(c, atoms): &Component| atoms.contains(&world[*c]);
        let keyset = self.keysets.get(keyset);
        keyset.is_none_or(|keyset| keyset.components.iter().all(contains))
    }

    /// `F = ceil(sum(input_fee_ppk) / 1000)` over the input proofs (NUT-02).
    fn fee<'a>(&self, proofs: impl IntoIterator<Item = &'a Proof>) -> u64 {
        let ppk = proofs.into_iter().map(|proof| self.ppk[&proof.keyset_id]);
        ppk.sum::<u64>().div_ceil(1_000)
    }

    /// The map key of `keyset`: `*`, a collection string or a collection ID.
    fn key(&self, keyset: &Id, joint: bool) -> String {
        let key = |k: &Keyset| k.keys[usize::from(joint || k.components.len() > 1)].clone();
        self.keysets.get(keyset).map_or("*".to_string(), key)
    }

    /// Whether the mint must accept `r`, which spends the held proofs that
    /// `unspent` accepts.
    fn verdict(&self, r: &Request, unspent: impl Fn(&Proof) -> bool) -> bool {
        let [inputs, outputs] = r.entries();
        let proofs = r.inputs.iter().map(|(_, proof)| proof);
        let secrets: BTreeSet<String> = proofs.clone().map(|p| p.secret.to_string()).collect();
        let valid = secrets.len() == inputs.len() && proofs.clone().all(unspent);
        let (total, out, fee) = (sum(&inputs), sum(&outputs), self.fee(proofs));
        let keysets = |entries: &[Entry<'_>]| -> BTreeSet<Id> {
            entries.iter().map(|(_, keyset, _)| *keyset).collect()
        };
        let one = |keysets: BTreeSet<Id>| keysets.first().copied().filter(|_| keysets.len() == 1);
        match r.kind {
            // NUT-04: a paid quote issues its amount once.
            Deposit => r.quote.as_ref().is_some_and(|q| !q.2 && out == q.1),
            // NUT-CTF "Attestation Handling": the first result stays.
            Attestation => {
                let recorded = self.conditions[r.listed[0]].result;
                recorded.is_none_or(|result| result == r.result)
            }
            // NUT-03 and NUT-CTF "Consequence for NUT-03": one keyset.
            Swap => {
                let keysets = &keysets(&inputs) | &keysets(&outputs);
                valid && keysets.len() == 1 && out > 0 && total == out + fee
            }
            // A winning enum root token is a swap at its face. Any other
            // payout is a ceiling for the outputs (NUT-CTF-numeric).
            RootRedemption | NestedRedemption => {
                let (input, output) = (one(keysets(&inputs)), one(keysets(&outputs)));
                let (Some(input), Some(output)) = (input, output) else {
                    return false;
                };
                let root = self.keysets.get(&input).map(|k| &k.components[..]);
                let face = matches!(root, Some([(c, _)]) if *c != NUMERIC);
                let paid = |(paid, _): (u64, bool)| {
                    paid > 0 && paid >= fee && (out == paid - fee || !face && out < paid - fee)
                };
                valid && self.payout(&input, &output, total).is_some_and(paid)
            }
            _ => valid && self.conversion(r, fee),
        }
    }

    /// A convert or a settlement: NUT-CTF-split-merge "Mint Behavior",
    /// "Coverage From Keyset Metadata" and "Joint Rules"; NUT-CTF-settle
    /// rules 8 and 10, the multi-party rules 1 and 2, and "Joint settlement".
    fn conversion(&self, r: &Request, fee: u64) -> bool {
        let joint = matches!(r.kind, JointConvert | JointSettlement);
        let settlement = matches!(r.kind, Settlement | JointSettlement);
        let (listed, parties, [inputs, outputs]) = (&r.listed, &r.parties, r.entries());
        let id = |c: &usize| &self.conditions[*c].id;
        let list = match joint {
            true => (2..=3).contains(&listed.len()) && listed.is_sorted_by_key(id),
            false => listed.len() == 1,
        };
        let distinct = listed.iter().collect::<BTreeSet<_>>().len() == listed.len();
        let open = listed.iter().all(|c| self.open(*c));
        let limits = [parties.len(), inputs.len(), outputs.len()];
        let empty = parties
            .iter()
            .any(|(inputs, outputs)| *inputs == 0 || *outputs == 0);
        let within = (0..3).all(|i| limits[i] <= LIMITS[i]);
        let parties = parties.len() >= 2 && !empty && within;
        let belongs = |(key, keyset, _): &Entry<'_>| match self.keysets.get(keyset) {
            None => *keyset == self.regular && (settlement || *key == "*"),
            Some(k) => {
                k.components.iter().all(|(c, _)| listed.contains(c))
                    && (joint || k.components.len() == 1)
                    && (settlement || **key == self.key(keyset, joint))
            }
        };
        let conserved = |world: &World| {
            let covered = |entries: &[Entry<'_>]| -> u64 {
                let covered = entries.iter().filter(|e| self.covers(&e.1, world));
                covered.map(|(_, _, amount)| amount).sum()
            };
            let (inputs, outputs) = (covered(&inputs), covered(&outputs));
            inputs >= fee && outputs == inputs - fee && (!settlement || outputs > 0)
        };
        list && distinct
            && open
            && (!settlement || parties)
            && !inputs.is_empty()
            && !outputs.is_empty()
            && inputs.iter().chain(&outputs).all(belongs)
            && fee > 0
            && all_worlds().iter().all(conserved)
    }

    /// The payout `P` of `amount` of `input` redeemed into `output`, and
    /// whether it rounds down: the output's components are some of the
    /// input's, at least one is removed, every removed one has a result, and
    /// `P = floor(amount * r)` for the product `r` of the removed ratios
    /// (NUT-CTF "Redemption Verification", NUT-CTF-numeric "Redemption",
    /// NUT-CTF-split-merge "Redemption of Nested Tokens"). A root keyset has
    /// one component, and the regular keyset none.
    fn payout(&self, input: &Id, output: &Id, amount: u64) -> Option<(u64, bool)> {
        let components = &self.keysets.get(input)?.components;
        let kept = self.keysets.get(output).map_or(&[][..], |k| &k.components);
        let subset = kept.iter().all(|c| components.contains(c));
        if kept.len() >= components.len() || !subset {
            return None;
        }
        let (mut numerator, mut denominator) = (u128::from(amount), 1);
        for (c, atoms) in components.iter().filter(|c| !kept.contains(c)) {
            let result = self.conditions[*c].result?;
            numerator *= match *c {
                NUMERIC => ratio(atoms[0], result),
                _ => DEN * u128::from(atoms.contains(&(result as usize))),
            };
            denominator *= DEN;
        }
        let paid = u64::try_from(numerator / denominator).ok()?;
        Some((paid, numerator % denominator != 0))
    }

    // -- The fixture table --------------------------------------------------

    fn collection(&self, (c, atoms): &Component) -> String {
        let names = atoms.iter().map(|a| self.conditions[*c].atoms[*a]);
        names.collect::<Vec<_>>().join("|")
    }

    /// A name for messages: the collections of the components, joined by `∧`.
    fn name(&self, keyset: &Id) -> String {
        let Some(keyset) = self.keysets.get(keyset) else {
            return "*".to_string();
        };
        let names = keyset.components.iter().map(|c| self.collection(c));
        names.collect::<Vec<_>>().join("∧")
    }

    /// Add `keyset` of `collection` of condition `c` under the components
    /// `parent`, with its keys computed by the protocol text.
    fn add(&mut self, keyset: Id, c: usize, collection: &str, parent: &[Component]) {
        let atoms = &self.conditions[c].atoms;
        let atom = |name: &String| atoms.iter().position(|a| a == name).unwrap();
        let atoms = parse_outcome_collection(collection);
        let mut components = parent.to_vec();
        components.push((c, atoms.iter().map(atom).collect()));
        components.sort();
        let mut ids = Vec::new();
        for component in &components {
            let condition = from_hex(&self.conditions[component.0].id).unwrap();
            let (condition, string) = (condition.try_into().unwrap(), self.collection(component));
            ids.push(compute_outcome_collection_id(&[0; 32], &condition, &string).unwrap());
        }
        let id = match ids[..] {
            [root] => root,
            _ => compute_nested_collection_id(&ids).unwrap(),
        };
        let keys = [collection.to_string(), to_hex(&id)];
        self.keysets.insert(keyset, Keyset { components, keys });
    }
}

/// Register the three conditions and, by registration with a
/// `parent_collection_id`, A under each collection of B and of N, B under
/// each collection of N, and N under each collection of A∧B. Every joint
/// outcome of every list of conditions then has a keyset.
async fn fixture(mint: &Mint) -> Model {
    set_max_depth(mint, 3).await;
    let mut b = enum_request(&["B0", "B1", "B2"], "solvency-b");
    b.outcome_collections = Some(["B0", "B1", "B2", "B0|B1"].map(String::from).to_vec());
    let mut n = numeric_request();
    (n.lo_bound, n.hi_bound) = (Some(LO_BOUND), Some(HI_BOUND));
    let requests = [enum_request(&["A0", "A1"], "solvency-a"), b, n];
    let atoms = [vec!["A0", "A1"], vec!["B0", "B1", "B2"], vec!["HI", "LO"]];
    let (conditions, keysets, ppk) = Default::default();
    let regular = get_regular_keyset_id(mint);
    let mut model = Model {
        conditions,
        keysets,
        regular,
        ppk,
    };
    for (c, (request, atoms)) in requests.iter().zip(atoms).enumerate() {
        let (id, keysets) = register(mint, request).await;
        let result = None;
        model.conditions.push(Condition { id, atoms, result });
        for (collection, keyset) in keysets {
            model.add(keyset, c, &collection, &[]);
        }
    }
    for (child, parents) in [(0, vec![1]), (0, vec![2]), (1, vec![2]), (2, vec![0, 1])] {
        let of = |k: &&Keyset| k.components.iter().map(|(c, _)| *c).eq(parents.clone());
        let parents = model.keysets.values().filter(of);
        let parents = parents.map(|k| (k.components.clone(), k.keys[1].clone()));
        for (components, parent) in parents.collect::<Vec<_>>() {
            let request = nested(&requests[child], &parent, None);
            for (collection, keyset) in register(mint, &request).await.1 {
                model.add(keyset, child, &collection, &components);
            }
        }
    }
    for id in [regular].into_iter().chain(model.keysets.keys().copied()) {
        let ppk = mint.get_keyset_info(&id).unwrap().input_fee_ppk;
        model.ppk.insert(id, ppk);
    }
    model
}

// ---------------------------------------------------------------------------
// The wallet: its holdings, the requests it draws, and the checks of a step.
// ---------------------------------------------------------------------------

struct Run {
    mint: Mint,
    model: Model,
    rng: StdRng,
    seed: u64,
    /// Unspent proofs that the test holds, by keyset.
    held: BTreeMap<Id, Proofs>,
    spent: Proofs,
    /// Paid quotes: ID, amount, and whether the quote issued.
    quotes: Vec<(String, u64, bool)>,
    /// The collateral deposited `D`, and what the mint keeps from accepted
    /// requests, by keyset: the input fees, and the part of a payout that a
    /// redemption did not claim.
    deposited: u64,
    kept: BTreeMap<Id, u64>,
    /// Accepted redemptions whose payout rounded down.
    rounded: u128,
    counts: BTreeMap<(Kind, bool), usize>,
    replays: usize,
}

fn amount(proofs: &[Proof]) -> u64 {
    proofs.iter().map(|proof| proof.amount.to_u64()).sum()
}

/// Random sizes of `count` parts of `total`, each positive.
fn sizes(rng: &mut StdRng, total: usize, count: usize) -> Vec<usize> {
    let cuts: Vec<usize> = (1..total).collect();
    let mut cuts: Vec<usize> = cuts.choose_multiple(rng, count - 1).copied().collect();
    cuts.sort_unstable();
    cuts.push(total);
    let mut start = 0;
    let size = |end| end - std::mem::replace(&mut start, end);
    cuts.into_iter().map(size).collect()
}

/// The entries of each map key, in order.
fn by_key<T, U>(entries: &[(String, T)], map: impl Fn(&T) -> U) -> HashMap<String, Vec<U>> {
    let mut by_key: HashMap<String, Vec<U>> = HashMap::new();
    for (key, entry) in entries {
        by_key.entry(key.clone()).or_default().push(map(entry));
    }
    by_key
}

async fn run(seed: u64) -> (BTreeMap<(Kind, bool), usize>, usize) {
    let db = Arc::new(cdk_sqlite::mint::memory::empty().await.unwrap());
    let units = [(CurrencyUnit::Sat, FEE_PPK)];
    let mint = build_test_mint_with_units(db, &[61; 32], &units).await;
    let mint = mint.unwrap();
    let model = fixture(&mint).await;
    let mut rng = StdRng::seed_from_u64(seed);
    let mut quotes = Vec::new();
    for _ in 0..8 {
        let amount = Amount::from(rng.gen_range(200..=2_000));
        let (unit, description, pubkey) = (CurrencyUnit::Sat, None, None);
        let request = MintQuoteBolt11Request {
            amount,
            unit,
            description,
            pubkey,
        };
        let quote = mint.get_mint_quote(request.into()).await.unwrap();
        let quote: MintQuoteBolt11Response<_> = quote.into();
        quotes.push((quote.quote, amount.to_u64(), false));
    }
    // The fake backend pays each quote after a delay.
    for (quote, _, _) in &quotes {
        let id = QuoteId::from_str(quote).unwrap();
        while mint.check_mint_quote(&id).await.unwrap().state() != Some(MintQuoteState::Paid) {
            sleep(Duration::from_millis(100)).await;
        }
    }
    let (held, spent, kept, counts) = Default::default();
    let (deposited, rounded, replays) = (0, 0, 0);
    let mut run = Run {
        mint,
        model,
        rng,
        seed,
        held,
        spent,
        quotes,
        deposited,
        kept,
        rounded,
        counts,
        replays,
    };
    for step in 0..STEPS {
        run.step(step).await;
    }
    (run.counts, run.replays)
}

impl Run {
    async fn step(&mut self, step: usize) {
        let kind = self.draw_kind(step);
        let mut request = match kind {
            Deposit => self.draw_deposit(),
            Swap => self.draw_swap(),
            Attestation => self.draw_attestation(),
            RootRedemption | NestedRedemption => self.draw_redemption(kind),
            _ => self.draw_conversion(kind),
        };
        // A replay: one input is a proof that an earlier request spent.
        let replay = !request.inputs.is_empty() && !self.spent.is_empty();
        let replay = replay && self.rng.gen_bool(0.08);
        if replay {
            let proof = self.spent.choose(&mut self.rng).unwrap().clone();
            let joint = matches!(request.kind, JointConvert | JointSettlement);
            let index = self.rng.gen_range(0..request.inputs.len());
            request.inputs[index] = (self.model.key(&proof.keyset_id, joint), proof);
        }
        let kind = request.kind;
        let summary = self.summary(&request);
        let context = format!("seed {}, step {step}: {summary}", self.seed);
        let expected = self.model.verdict(&request, |proof| self.holds(proof));
        let answer = self.execute(&request).await;
        let answered = answer.as_ref().map(Vec::len);
        let message = format!("{context}: the mint answered {answered:?}");
        assert_eq!(answer.is_ok(), expected, "{message}");
        match answer {
            Ok(signatures) => self.apply(&request, signatures),
            Err(_) => self.assert_unchanged(&request, &context).await,
        }
        *self.counts.entry((kind, expected)).or_default() += 1;
        self.replays += usize::from(replay);
        self.check_books(&context).await;
        self.check_solvency(&context);
    }

    fn holds(&self, proof: &Proof) -> bool {
        let held = self.held.get(&proof.keyset_id);
        held.is_some_and(|held| held.iter().any(|h| h.secret == proof.secret))
    }

    fn held_keysets(&self, keep: impl Fn(&Id) -> bool) -> Vec<Id> {
        let held = self.held.iter();
        let held = held.filter(|(id, proofs)| !proofs.is_empty() && keep(id));
        held.map(|(id, _)| *id).collect()
    }

    /// At least one and at most `max` held proofs of `keyset`.
    fn some(&mut self, keyset: &Id, max: usize) -> Proofs {
        let held = &self.held[keyset];
        let count = self.rng.gen_range(1..=held.len().min(max));
        let some = held.choose_multiple(&mut self.rng, count);
        some.cloned().collect()
    }

    fn all_keysets(&self) -> Vec<Id> {
        let mut keysets: Vec<Id> = self.model.keysets.keys().copied().collect();
        keysets.insert(0, self.model.regular);
        keysets
    }

    fn any_keyset(&mut self) -> Id {
        *self.all_keysets().choose(&mut self.rng).unwrap()
    }

    fn keyset_with(&self, components: &[Component]) -> Id {
        let mut keysets = self.model.keysets.iter();
        let found = keysets.find(|(_, k)| k.components == components);
        found.map_or(self.model.regular, |(id, _)| *id)
    }

    /// The request with map keys and fresh outputs.
    fn request(&mut self, kind: Kind, inputs: Proofs, amounts: Vec<(Id, u64)>) -> Request {
        let joint = matches!(kind, JointConvert | JointSettlement);
        let mut outputs = Vec::new();
        for (keyset, amount) in amounts {
            let key = self.model.key(&keyset, joint);
            let (_, premint) = create_premint(&self.mint, keyset, Amount::from(amount));
            outputs.extend(premint.secrets.into_iter().map(|p| (key.clone(), p)));
        }
        let key = |p: Proof| (self.model.key(&p.keyset_id, joint), p);
        let inputs = inputs.into_iter().map(key).collect();
        Request {
            kind,
            inputs,
            outputs,
            ..Default::default()
        }
    }

    fn draw_kind(&mut self, step: usize) -> Kind {
        if self.held.values().all(Vec::is_empty) {
            return Deposit;
        }
        let collateral = self.held.get(&self.model.regular).map(|p| amount(p));
        // Results start at 40% of the run, so that conversions come first, or
        // at 15% for an odd seed, which then has more steps after results.
        let start = [8, 3][usize::from(self.seed % 2 == 1)];
        let late = u32::from(step * 20 >= STEPS * start);
        let resolved = (0..3).any(|c| !self.model.open(c));
        let tokens = self.held_keysets(|id| self.model.keysets.contains_key(id));
        let redeem = [0, 1, 8][usize::from(!tokens.is_empty()) * (1 + usize::from(resolved))];
        let deposit = if collateral.unwrap_or(0) < 500 { 6 } else { 1 };
        // In the order of KINDS.
        let weights = [deposit, 6, 10, 12, 7, 9, 3 * late, redeem, redeem];
        let mut pick = self.rng.gen_range(0..weights.iter().sum::<u32>());
        for (kind, weight) in KINDS.into_iter().zip(weights) {
            if pick < weight {
                return kind;
            }
            pick -= weight;
        }
        unreachable!()
    }

    /// A paid quote, mostly an unused one, for its amount (half of the time)
    /// or one more or less.
    fn draw_deposit(&mut self) -> Request {
        let unused = (0..self.quotes.len()).filter(|i| !self.quotes[*i].2);
        let unused: Vec<usize> = unused.collect();
        let index = match unused.choose(&mut self.rng) {
            Some(index) if self.rng.gen_bool(0.9) => *index,
            _ => self.rng.gen_range(0..self.quotes.len()),
        };
        let quote = self.quotes[index].clone();
        let amount = [quote.1 + 1, quote.1 - 1, quote.1][self.rng.gen_range(0..4).min(2)];
        let regular = self.model.regular;
        let request = self.request(Deposit, Vec::new(), vec![(regular, amount)]);
        let quote = Some(quote);
        Request { quote, ..request }
    }

    fn draw_swap(&mut self) -> Request {
        let keyset = *self.held_keysets(|_| true).choose(&mut self.rng).unwrap();
        let inputs = self.some(&keyset, 4);
        let total = amount(&inputs);
        let mut output = (keyset, total.saturating_sub(self.model.fee(&inputs)).max(1));
        match self.rng.gen_range(0..6) {
            0 => output.1 += 1,
            1 if output.1 > 1 => output.1 -= 1,
            2 => output.0 = self.any_keyset(),
            3 => output.1 = self.rng.gen_range(1..=total),
            _ => {}
        }
        self.request(Swap, inputs, vec![output])
    }

    /// A result of a random condition: its recorded one or a new one.
    fn draw_attestation(&mut self) -> Request {
        let c = self.rng.gen_range(0..3);
        let condition = &self.model.conditions[c];
        let result = match condition.result {
            Some(recorded) if self.rng.gen_bool(0.5) => recorded,
            _ if c == NUMERIC => self.rng.gen_range(0..=HI_BOUND + 300),
            _ => self.rng.gen_range(0..condition.atoms.len()) as i64,
        };
        let (kind, listed) = (Attestation, vec![c]);
        Request {
            kind,
            listed,
            result,
            ..Default::default()
        }
    }

    /// Tokens of a held root or nested keyset, mostly one that pays, into the
    /// keyset of the components without a result, as a wallet redeems. Half
    /// of the requests then get one change: one unit more, a component
    /// without a result removed as well, another output keyset, or another
    /// amount.
    fn draw_redemption(&mut self, kind: Kind) -> Request {
        let (any, nested) = (self.rng.gen_bool(0.2), kind == NestedRedemption);
        let model = &self.model;
        let kept = |id: &Id| -> Vec<Component> {
            let components = model.keysets[id].components.iter();
            let open = components.filter(|(c, _)| model.open(*c));
            open.cloned().collect()
        };
        let depth = |id: &Id| {
            let keyset = model.keysets.get(id);
            keyset.is_some_and(|k| (k.components.len() > 1) == nested)
        };
        let pays = |id: &Id| {
            let payout = model.payout(id, &self.keyset_with(&kept(id)), 1 << 20);
            any || payout.is_some_and(|(paid, _)| paid > 0)
        };
        let paying = self.held_keysets(|id| depth(id) && pays(id));
        let conditional = self.held_keysets(|id| model.keysets.contains_key(id));
        let mut keysets = [paying, self.held_keysets(depth), conditional].into_iter();
        let keysets = keysets.find(|keysets| !keysets.is_empty()).unwrap();
        let input = *keysets.choose(&mut self.rng).unwrap();
        let mut kept = kept(&input);
        let inputs = self.some(&input, 4);
        // 0: without a component that has no result; 1: any output keyset;
        // 2: the input keyset; 3: one unit more; 4: any amount; 5: no change.
        let change = [5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 3, 3, 3, 3, 0, 0, 0, 1, 2, 4];
        let change = change[self.rng.gen_range(0..change.len())];
        if change == 0 && !kept.is_empty() {
            // Remove a component without a result.
            kept.remove(self.rng.gen_range(0..kept.len()));
        }
        let output = match change {
            1 => self.any_keyset(),
            2 => input,
            _ => self.keyset_with(&kept),
        };
        let (total, fee) = (amount(&inputs), self.model.fee(&inputs));
        let payout = self.model.payout(&input, &output, total);
        let claim = payout.map_or(0, |(paid, _)| paid).saturating_sub(fee);
        let amount = match change {
            3 => claim + 1,
            4 => self.rng.gen_range(1..=total),
            _ => claim.max(1),
        };
        let nested = self.model.keysets[&input].components.len() > 1;
        let kind = [RootRedemption, NestedRedemption][usize::from(nested)];
        self.request(kind, inputs, vec![(output, amount)])
    }

    /// A convert or settlement over one or more conditions. Half are built to
    /// balance and then, with probability one half, changed in one place.
    /// The other half are random. A settlement splits its inputs and outputs
    /// among participants.
    fn draw_conversion(&mut self, kind: Kind) -> Request {
        let joint = matches!(kind, JointConvert | JointSettlement);
        let settlement = matches!(kind, Settlement | JointSettlement);
        let open: Vec<usize> = (0..3).filter(|c| self.model.open(*c)).collect();
        let size = if joint { self.rng.gen_range(2..=3) } else { 1 };
        let use_open = open.len() >= size && self.rng.gen_bool(0.5);
        let pool = if use_open { open } else { vec![0, 1, 2] };
        let listed = pool.choose_multiple(&mut self.rng, size);
        let mut listed: Vec<usize> = listed.copied().collect();
        listed.sort_by_key(|c| &self.model.conditions[*c].id);
        let belongs = |k: &Keyset| {
            let listed = k.components.iter().all(|(c, _)| listed.contains(c));
            listed && (joint || k.components.len() == 1)
        };
        let all = self.all_keysets().into_iter();
        let eligible = all.filter(|id| self.model.keysets.get(id).is_none_or(belongs));
        let eligible: Vec<Id> = eligible.collect();
        let balanced = match self.rng.gen_bool(0.5) {
            true => self.balanced(&eligible, 1 + usize::from(settlement)),
            false => None,
        };
        let (mut inputs, outputs) = match balanced {
            Some((mut inputs, mut outputs)) => {
                if self.rng.gen_bool(0.5) {
                    self.change(&mut listed, &mut inputs, &mut outputs, &eligible);
                }
                (inputs, outputs)
            }
            None => self.random_conversion(),
        };
        if settlement {
            inputs.shuffle(&mut self.rng);
        }
        let mut request = self.request(kind, inputs, outputs);
        request.listed = listed;
        if settlement {
            let (inputs, outputs) = (request.inputs.len(), request.outputs.len());
            request.outputs.shuffle(&mut self.rng);
            let count = self.rng.gen_range(2..=3).min(inputs).min(outputs).max(1);
            let input_sizes = sizes(&mut self.rng, inputs, count);
            let output_sizes = sizes(&mut self.rng, outputs, count);
            request.parties = input_sizes.into_iter().zip(output_sizes).collect();
        }
        request
    }

    fn random_conversion(&mut self) -> (Proofs, Vec<(Id, u64)>) {
        let mut inputs = Proofs::new();
        let keysets = self.held_keysets(|_| true);
        let count = self.rng.gen_range(1..=2).min(keysets.len());
        let keysets = keysets.choose_multiple(&mut self.rng, count);
        for keyset in keysets.copied().collect::<Vec<_>>() {
            inputs.extend(self.some(&keyset, 3));
        }
        let total = amount(&inputs).max(1);
        let mut outputs = Vec::new();
        for _ in 0..self.rng.gen_range(1..=3) {
            outputs.push((self.any_keyset(), self.rng.gen_range(1..=total)));
        }
        (inputs, outputs)
    }

    /// Held tokens of `eligible` keysets, collateral until every world can
    /// pay the fee (mostly with value left), and outputs of `in(w) - F` on
    /// every world: some collateral, then keysets of `eligible` whose cover
    /// still needs value. `None` without enough collateral.
    fn balanced(&mut self, eligible: &[Id], min: usize) -> Option<(Proofs, Vec<(Id, u64)>)> {
        let regular = self.model.regular;
        let keysets = self.held_keysets(|id| *id != regular && eligible.contains(id));
        let count = self.rng.gen_range(0..=keysets.len().min(3));
        let mut inputs = Proofs::new();
        let keysets = keysets.choose_multiple(&mut self.rng, count);
        for keyset in keysets.copied().collect::<Vec<_>>() {
            inputs.extend(self.some(&keyset, 4));
        }
        let mut collateral = self.held.get(&regular).cloned().unwrap_or_default();
        collateral.shuffle(&mut self.rng);
        let margin = u64::from(self.rng.gen_bool(0.8));
        if margin == 0 {
            // Smallest first, so that the fee may take all of some world.
            collateral.sort_by_key(|p| std::cmp::Reverse(p.amount));
        }
        let (worlds, model) = (all_worlds(), &self.model);
        let value = |inputs: &Proofs, world: &World| {
            let covering = inputs.iter().filter(|p| model.covers(&p.keyset_id, world));
            covering.map(|proof| proof.amount.to_u64()).sum::<u64>()
        };
        let short = |inputs: &Proofs, w| value(inputs, w) < model.fee(inputs) + margin;
        while inputs.len() < min || worlds.iter().any(|w| short(&inputs, w)) {
            inputs.push(collateral.pop()?);
        }
        let fee = model.fee(&inputs);
        let mut rest: Vec<u64> = worlds.iter().map(|w| value(&inputs, w) - fee).collect();
        let least = *rest.iter().min()?;
        let mut outputs = Vec::new();
        let collateral =
            [self.rng.gen_range(0..=least), least][usize::from(self.rng.gen_bool(0.5))];
        if collateral > 0 {
            outputs.push((regular, collateral));
            rest.iter_mut().for_each(|r| *r -= collateral);
        }
        while rest.iter().any(|r| *r > 0) {
            let fits = |id: &&Id| {
                let needed = |(w, r): (&World, &u64)| *r > 0 || !model.covers(id, w);
                **id != regular && worlds.iter().zip(&rest).all(needed)
            };
            let candidates: Vec<Id> = eligible.iter().filter(fits).copied().collect();
            let keyset = *candidates.choose(&mut self.rng).unwrap();
            let covered = |w: &World| model.covers(&keyset, w);
            let room = worlds.iter().zip(&rest).filter(|(w, _)| covered(w));
            let room = room.map(|(_, r)| *r).min()?;
            let amount = [self.rng.gen_range(1..=room), room][usize::from(self.rng.gen_bool(0.7))];
            for (w, r) in worlds.iter().zip(rest.iter_mut()) {
                *r -= amount * u64::from(covered(w));
            }
            outputs.push((keyset, amount));
        }
        Some((inputs, outputs))
    }

    /// One change of a balanced request: an amount one more or less, an
    /// output moved to another keyset, an entry dropped, a keyset of a
    /// condition that is not listed, or a list out of order or with a repeat.
    fn change(
        &mut self,
        listed: &mut Vec<usize>,
        inputs: &mut Proofs,
        outputs: &mut Vec<(Id, u64)>,
        eligible: &[Id],
    ) {
        let output = self.rng.gen_range(0..outputs.len().max(1));
        let joint = listed.len() > 1;
        match self.rng.gen_range(0..5) {
            0 if !outputs.is_empty() => match outputs[output].1 == 1 || self.rng.gen() {
                true => outputs[output].1 += 1,
                false => outputs[output].1 -= 1,
            },
            1 if !outputs.is_empty() => outputs[output].0 = self.any_keyset(),
            2 if self.rng.gen_bool(0.5) && !inputs.is_empty() => {
                inputs.remove(self.rng.gen_range(0..inputs.len()));
            }
            2 if !outputs.is_empty() => {
                outputs.remove(output);
            }
            3 => {
                let all = self.all_keysets().into_iter();
                let foreign: Vec<Id> = all.filter(|id| !eligible.contains(id)).collect();
                if let Some(keyset) = foreign.choose(&mut self.rng) {
                    outputs.push((*keyset, self.rng.gen_range(1..=8)));
                }
            }
            _ if joint && self.rng.gen_bool(0.5) => listed.reverse(),
            _ if joint => {
                let repeated = *listed.choose(&mut self.rng).unwrap();
                listed.insert(self.rng.gen_range(0..=listed.len()), repeated);
            }
            _ => listed[0] = (listed[0] + self.rng.gen_range(1..3)) % 3,
        }
    }

    fn summary(&self, r: &Request) -> String {
        let [inputs, outputs] = r.entries();
        let name =
            |(_, keyset, amount): &Entry<'_>| format!("{}:{amount}", self.model.name(keyset));
        let inputs: Vec<String> = inputs.iter().map(name).collect();
        let outputs: Vec<String> = outputs.iter().map(name).collect();
        let (kind, listed, parties, quote) = (r.kind, &r.listed, &r.parties, &r.quote);
        format!(
            "{kind:?} of {listed:?}, inputs {inputs:?}, outputs {outputs:?}, \
             parties {parties:?}, quote {quote:?}, result {}",
            r.result
        )
    }

    /// Send `r` to the mint. Returns the signatures in the order of
    /// `r.outputs`.
    async fn execute(&self, r: &Request) -> Result<Vec<BlindSignature>, String> {
        let inputs: Proofs = r.inputs.iter().map(|(_, p)| p.clone()).collect();
        let outputs = r.outputs.iter().map(|(_, p)| p.blinded_message.clone());
        let outputs: Vec<BlindedMessage> = outputs.collect();
        let id = |c: &usize| self.model.conditions[*c].id.clone();
        let ids: Vec<String> = r.listed.iter().map(id).collect();
        let (mint, error) = (&self.mint, |e: Error| format!("{e:?}"));
        let response = match r.kind {
            Deposit => {
                let (quote, signature) = (r.quote.clone().unwrap().0, None);
                let request = cdk_common::MintRequest {
                    quote,
                    outputs,
                    signature,
                };
                let input = crate::mint::MintInput::Single(request.try_into().unwrap());
                mint.process_mint_request(input).await.map(|r| r.signatures)
            }
            Swap => {
                let request = SwapRequest::new(inputs, outputs);
                let response = mint.process_swap_request(request).await;
                response.map(|r| r.signatures)
            }
            RootRedemption | NestedRedemption => {
                let request = RedeemOutcomeRequest { inputs, outputs };
                let response = mint.process_redeem_outcome(request).await;
                response.map(|r| r.signatures)
            }
            Attestation => {
                let (c, oracle) = (r.listed[0], create_test_oracle());
                let outcome = self.model.conditions[c].atoms.get(r.result as usize);
                let witness = match c {
                    NUMERIC => create_numeric_oracle_witness(&oracle, r.result, 10, false, 5),
                    _ => create_oracle_witness(&oracle, outcome.unwrap()),
                };
                let recorded = mint.process_condition_attestation(&ids[0], witness);
                recorded.await.map(|_| Vec::new())
            }
            Convert | JointConvert => {
                let inputs = by_key(&r.inputs, Proof::clone);
                let outputs = by_key(&r.outputs, |p| p.blinded_message.clone());
                let response = match r.kind {
                    Convert => {
                        let (condition_id, parent_collection_id) = (ids[0].clone(), None);
                        let request = CtfConvertRequest {
                            condition_id,
                            parent_collection_id,
                            inputs,
                            outputs,
                        };
                        mint.process_ctf_convert(request).await
                    }
                    _ => {
                        let condition_ids = ids;
                        let request = CtfJointConvertRequest {
                            condition_ids,
                            inputs,
                            outputs,
                        };
                        mint.process_ctf_joint_convert(request).await
                    }
                };
                let mut signatures = response.map_err(error)?.signatures;
                let mut signed = Vec::new();
                for (key, _) in &r.outputs {
                    let batch = signatures.get_mut(key).filter(|batch| !batch.is_empty());
                    signed.push(batch.ok_or("a signature is missing")?.remove(0));
                }
                Ok(signed)
            }
            Settlement | JointSettlement => return self.settle(r, inputs, outputs, ids).await,
        };
        response.map_err(error)
    }

    async fn settle(
        &self,
        r: &Request,
        inputs: Proofs,
        outputs: Vec<BlindedMessage>,
        ids: Vec<String>,
    ) -> Result<Vec<BlindSignature>, String> {
        let (mut records, mut input, mut output) = (Vec::new(), 0, 0);
        for (input_count, output_count) in &r.parties {
            let proofs = inputs[input..input + input_count].to_vec();
            let messages = outputs[output..output + output_count].to_vec();
            records.push((bare_record(proofs, messages), output));
            (input, output) = (input + input_count, output + output_count);
        }
        // Participants in canonical order: by their first input.
        records.sort_by_key(|(record, _)| {
            let first = record.inputs.first();
            first.map(|p| (p.keyset_id.to_string(), p.secret.to_string()))
        });
        let participants = records.iter().map(|(record, _)| record.clone()).collect();
        let hash = |id: &String| CanonicalHash::parse(id, "condition_ids").unwrap();
        let hashes: Vec<CanonicalHash> = ids.iter().map(hash).collect();
        let [p, i, o] = LIMITS.map(|limit| limit as u64);
        let settings = NutCtfSettlementSettings::new(p, i, o, 1 << 20, 3_600, 32);
        let (settings, now, mint) = (settings.unwrap(), unix_time(), &self.mint);
        let error = |e: CtfSettlementError| format!("{e:?}");
        let response = match r.kind {
            Settlement => {
                let parent_collection_id = CanonicalHash::from_bytes([0; 32]);
                let (condition_id, coordinator_sig) = (hashes[0], None);
                let request = CtfSettlementRequest {
                    condition_id,
                    parent_collection_id,
                    participants,
                    coordinator_sig,
                };
                mint.process_ctf_settlement(&request, settings, now).await
            }
            _ => {
                let request = CtfJointSettlementRequest::new(hashes, participants, None);
                let request = request.map_err(|e| format!("{e:?}"))?;
                mint.process_ctf_joint_settlement(&request, settings, now)
                    .await
            }
        };
        let mut signatures = vec![None; outputs.len()];
        for ((_, start), batch) in records.iter().zip(response.map_err(error)?.signatures) {
            for (offset, signature) in batch.into_iter().enumerate() {
                signatures[start + offset] = Some(signature);
            }
        }
        let signatures = signatures.into_iter().collect::<Option<_>>();
        signatures.ok_or_else(|| "a signature is missing".to_string())
    }

    /// Spend the inputs, unblind the outputs, and record what the mint keeps.
    fn apply(&mut self, r: &Request, signatures: Vec<BlindSignature>) {
        assert_eq!(signatures.len(), r.outputs.len());
        let [inputs, outputs] = r.entries();
        let fee = self.model.fee(r.inputs.iter().map(|(_, p)| p));
        let (total, out) = (sum(&inputs), sum(&outputs));
        let (input, output) = (inputs.first().map(|e| e.1), outputs.first().map(|e| e.1));
        for (_, proof) in &r.inputs {
            let held = self.held.get_mut(&proof.keyset_id).unwrap();
            held.retain(|h| h.secret != proof.secret);
            self.spent.push(proof.clone());
        }
        for ((_, premint), signature) in r.outputs.iter().zip(signatures) {
            let keyset = premint.blinded_message.keyset_id;
            let signed = (signature.keyset_id, signature.amount);
            assert_eq!(signed, (keyset, premint.amount));
            let keys = self.mint.keyset_pubkeys(&keyset).unwrap();
            let (r, secret) = (premint.r.clone(), premint.secret.clone());
            let keys = &keys.keysets[0].keys;
            let proofs = construct_proofs(vec![signature], vec![r], vec![secret], keys);
            self.held.entry(keyset).or_default().extend(proofs.unwrap());
        }
        let (keyset, kept) = match r.kind {
            Deposit => {
                self.deposited += out;
                let quote = &r.quote.as_ref().unwrap().0;
                let quote = self.quotes.iter_mut().find(|q| q.0 == *quote);
                quote.unwrap().2 = true;
                return;
            }
            Attestation => {
                self.model.conditions[r.listed[0]].result = Some(r.result);
                return;
            }
            Swap => (input.unwrap(), fee),
            RootRedemption | NestedRedemption => {
                let (input, output) = (input.unwrap(), output.unwrap());
                let (paid, rounded) = self.model.payout(&input, &output, total).unwrap();
                self.rounded += u128::from(rounded);
                (output, paid - out)
            }
            _ => (self.model.regular, fee),
        };
        *self.kept.entry(keyset).or_default() += kept;
    }

    /// A rejected request spent nothing and signed nothing.
    async fn assert_unchanged(&self, r: &Request, context: &str) {
        let held = r.inputs.iter().map(|(_, p)| p.clone());
        let ys = held.filter(|p| self.holds(p)).collect::<Proofs>().ys();
        let blinded = |(_, p): &(String, PreMint)| p.blinded_message.blinded_secret;
        let (ys, outputs): (_, Vec<_>) = (ys.unwrap(), r.outputs.iter().map(blinded).collect());
        let store = self.mint.localstore();
        if !ys.is_empty() {
            let states = store.get_proofs_states(&ys).await.unwrap();
            let unspent = states.iter().all(Option::is_none);
            assert!(unspent, "{context}: an input changed: {states:?}");
        }
        if !outputs.is_empty() {
            let signed = store.get_blind_signatures(&outputs).await.unwrap();
            let unsigned = signed.iter().all(Option::is_none);
            assert!(unsigned, "{context}: an output is signed");
        }
    }

    /// Issued less redeemed in the mint's database equals the holdings, for
    /// every keyset. With unchanged holdings, a rejection changed no total.
    /// Keysets are compared by ID: two keysets can have the same name.
    async fn check_books(&self, context: &str) {
        let mut books = BTreeMap::new();
        for totals in self.mint.localstore().get_keyset_totals().await.unwrap() {
            let (issued, redeemed) = (totals.issued.to_u64(), totals.redeemed.to_u64());
            let outstanding = issued.checked_sub(redeemed).expect(context);
            if outstanding > 0 {
                books.insert(totals.keyset_id, outstanding);
            }
        }
        let held = self.held.iter().filter(|(_, proofs)| !proofs.is_empty());
        let held: BTreeMap<Id, u64> = held.map(|(id, proofs)| (*id, amount(proofs))).collect();
        let ids: BTreeSet<&Id> = books.keys().chain(held.keys()).collect();
        let differ = ids.into_iter().filter(|id| books.get(*id) != held.get(*id));
        let differ = differ.map(|id| {
            let (name, book, hold) = (self.model.name(id), books.get(id), held.get(id));
            format!("{name} ({id}): books {book:?}, held {hold:?}")
        });
        let differ: Vec<String> = differ.collect();
        let message = differ.join("; ");
        assert!(differ.is_empty(), "{context}: the books: {message}");
    }

    /// The holdings and what the mint kept are worth the deposits `D` in
    /// every world, so the holdings are worth `D - F`. After results, in every
    /// world that agrees with them, the worth may be less by the rounding of
    /// each redemption, which is below one unit (NUT-CTF-numeric
    /// "Conservation", NUT-CTF-split-merge "Joint Rules").
    fn check_solvency(&self, context: &str) {
        let (deposits, rounded) = (u128::from(self.deposited) * DEN, self.rounded);
        for world in self.model.worlds() {
            let worth =
                |keyset: &Id, amount: u64| u128::from(amount) * self.model.pay(keyset, &world);
            let held: u128 = self.held.iter().map(|(k, p)| worth(k, amount(p))).sum();
            let kept: u128 = self.kept.iter().map(|(k, a)| worth(k, *a)).sum();
            let loss = deposits.checked_sub(held + kept);
            let loss = loss.unwrap_or_else(|| panic!("{context}: worth above D in {world:?}"));
            let message = format!("{context}: {loss}/{DEN} lost in {world:?} over {rounded}");
            assert!(
                loss == 0 || loss < rounded * DEN,
                "{message} rounded redemptions"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn solvency_holds_over_random_operations() {
    let factor = std::env::var("CTF_PROPERTY_CASES").ok();
    // A factor below one counts as one.
    let factor = factor.and_then(|factor| factor.parse::<u64>().ok());
    let factor = factor.unwrap_or(1).max(1);
    let runs = (0..SEEDS * factor).map(|seed| tokio::spawn(run(seed)));
    // Wait for every seed before the first failure is reported: the end of
    // the test stops the other mints in the middle of a request.
    let mut results = Vec::new();
    for run in runs.collect::<Vec<_>>() {
        results.push(run.await);
    }
    let (mut counts, mut replays) = (BTreeMap::new(), 0);
    for result in results {
        let (run_counts, run_replays) = result.unwrap();
        for (key, count) in run_counts {
            *counts.entry(key).or_insert(0) += count;
        }
        replays += run_replays;
    }
    let count = |kind: Kind, accepted: bool| counts.get(&(kind, accepted)).copied().unwrap_or(0);
    let line = KINDS.map(|kind| format!("{kind:?} {}/{}", count(kind, true), count(kind, false)));
    println!("accepted/rejected: {}, replays {replays}", line.join(", "));
    for kind in KINDS {
        let covered = count(kind, true) > 0 && count(kind, false) > 0;
        assert!(covered, "{kind:?} was not both accepted and rejected");
    }
    assert!(replays > 0);
}
