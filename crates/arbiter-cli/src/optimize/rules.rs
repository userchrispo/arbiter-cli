//! Scaling models describe the named Roblox operation if the call is reached.
//! They do not predict elapsed time, payload size or event frequency.
use serde::Serialize;

#[derive(Serialize)]
pub(super) struct Rule {
    pub id: &'static str,
    #[serde(skip)]
    pub weight: u8,
    #[serde(skip)]
    pub loop_only: bool,
    pub explanation: &'static str,
    pub cost: &'static str,
    pub remediation: &'static str,
    pub benefit: &'static str,
    pub risk: &'static str,
    pub verify: &'static str,
}

pub(super) const STORE: Rule = Rule {
    id: "PERF-001", weight: 5, loop_only: false,
    explanation: "Frame callbacks can start overlapping DataStore writes while previous calls yield.",
    cost: "Each submitted write draws on a request budget. UpdateAsync also uses the read budget.",
    remediation: "Check rate guards. For replaceable state, consider a bounded dirty queue with retries, version checks and a final flush.",
    benefit: "Coalescing redundant writes can reduce throttling.",
    risk: "Delayed or reordered commits can lose progress. Keep transaction boundaries intact.",
    verify: "Use a test store to count requests and simulate throttling, disconnects and shutdown. Rejoin and compare exact saved state.",
};

pub(super) const CONNECT: Rule = Rule {
    id: "PERF-002", weight: 5, loop_only: false,
    explanation: "The callback discards a new listener handle. Active subscriptions can accumulate.",
    cost: "Each successful connection adds a callback until disconnected or its owner is destroyed.",
    remediation: "Check ownership and guards. Subscribe once per intended lifetime and disconnect at teardown.",
    benefit: "This can prevent duplicate handlers and retained references.",
    risk: "Changing a listener's lifetime can miss events or capture stale values.",
    verify: "Repeat spawn and teardown cycles. Count deliveries per event and inspect memory after cleanup.",
};

pub(super) const REMOTE: Rule = Rule {
    id: "PERF-003", weight: 4, loop_only: false,
    explanation: "A RemoteEvent-style send can repeat even when the state is unchanged.",
    cost: "Payload traffic depends on send frequency, serialized size and recipients. FireAllClients targets every connected client.",
    remediation: "Check for existing rate limits. Consider deltas only for replaceable state with an initial snapshot and resync.",
    benefit: "Skipping redundant state can reduce traffic.",
    risk: "Dropping discrete events, inputs or animation updates can break ordering and synchronization.",
    verify: "Count sends and inspect network stats at fixed player counts. Compare state and animation under latency and late joins.",
};

pub(super) const DESCENDANTS: Rule = Rule {
    id: "PERF-004", weight: 3, loop_only: false,
    explanation: "GetDescendants builds a new array for the entire subtree.",
    cost: "One result reference per descendant per traversal.",
    remediation: "If membership changes rarely, evaluate a maintained index with initial population, additions, removals and cleanup.",
    benefit: "An index can avoid rebuilding a list every frame.",
    risk: "Stale references, ordering or streaming changes can alter what players see.",
    verify: "Profile the callback and allocations. Compare membership, ordering requirements and visuals during reparenting and streaming.",
};

pub(super) const PHYSICS: Rule = Rule {
    id: "PERF-005", weight: 2, loop_only: true,
    explanation: "A loop in a frame callback can multiply spatial queries.",
    cost: "One query per reached call. The cost depends on the scene and query parameters.",
    remediation: "Profile repeated queries. Reuse only identical results while the world and filters are unchanged.",
    benefit: "This can remove duplicate collision work.",
    risk: "Stale results can change movement, hit detection or camera behavior.",
    verify: "Count queries and compare exact hits, distances and contact timing with moving targets on the same input trace.",
};

pub(super) const INSTANCE: Rule = Rule {
    id: "PERF-006", weight: 3, loop_only: false,
    explanation: "Creating instances on a frame path can cause allocation and cleanup spikes.",
    cost: "One new object per successful call. Lifetime and replication depend on parenting and cleanup.",
    remediation: "Check lifetime first. Consider reusing a stable object only if identity and all state can be preserved.",
    benefit: "Reuse can reduce allocation churn.",
    risk: "Shared state or lingering connections can change visuals, animations or input.",
    verify: "Repeat the action. Compare instance counts, allocation traces and frame captures at the same graphics settings.",
};

pub(super) const TASK: Rule = Rule {
    id: "PERF-007", weight: 2, loop_only: true,
    explanation: "Scheduling work in a frame loop can start more tasks before earlier work finishes.",
    cost: "One scheduling request per reached call, with overlap depending on yield behavior.",
    remediation: "Measure outstanding work. Consider a bounded queue for independent work without frame deadlines.",
    benefit: "Limiting overlap can reduce scheduler and memory pressure.",
    risk: "Queuing can change ordering, latency or animation timing.",
    verify: "Count outstanding tasks and compare completion order and frame timings during bursts and teardown.",
};

pub(super) const READ: Rule = Rule {
    id: "PERF-008", weight: 4, loop_only: false,
    explanation: "Frame polling can repeat cached reads or overlap requests for changing keys.",
    cost: "One lookup per reached call. GetAsync can hit a local cache, so calls and backend requests differ.",
    remediation: "Check freshness requirements. Consider reading owned session state instead, with explicit refresh and invalidation.",
    benefit: "This can reduce repeated lookups and request pressure.",
    risk: "Stale state can hide updates from another server. Preserve authoritative checks.",
    verify: "Compare calls, available read budget and results under key changes, concurrent writes, failures and rejoin.",
};
