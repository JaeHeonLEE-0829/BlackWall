//! Who answers on the two IPC lanes **while the service runs** (hardening wave 20).
//!
//! Wave 18 asked the kernel one question at start-up: is this name still mine
//! (`FILE_FLAG_FIRST_PIPE_INSTANCE`, KH-133)? That covers a machine where somebody took the
//! name before the service started, and it covers nothing afterwards. A service runs for
//! weeks; in that time the question can change its answer in three ways it never sees:
//!
//! 1. **the pool can stop holding the name** — every worker's `CreateNamedPipeW` failing (a
//!    handle exhaustion, a filter driver eating the create), so the name is free and somebody
//!    else may take it;
//! 2. **a name can have more than one server** — an instance created by another process is
//!    equally valid, and the kernel decides which one a connection lands on;
//! 3. **a lane can hold the name yet answer nothing** — every instance connected to a peer
//!    that never finishes, so a client that connects waits instead of being served.
//!
//! So this module asks the question a *client* asks, once a minute, from inside the service:
//! connect to each lane, learn which process answered (`GetNamedPipeServerProcessId`), send a
//! real status request, and decode a real reply. That one round trip answers all three:
//!
//! * no connection is possible and the name does not exist → [`Verdict::Vacant`] (nobody serves
//!   the lane: the tray can no longer see protection),
//! * the answering process is not this product → [`Verdict::Impostor`] (a stranger is in a
//!   position to answer the tray, which is the one thing a *protection* window must never do),
//! * the identity is ours but no reply arrives inside the budget → [`Verdict::Silent`].
//!
//! # Why the audit sends a request instead of just connecting
//!
//! A probe that connects and closes is indistinguishable, on the serving side, from a client
//! that broke off mid-frame: the worker logs `ipc_frame_rejected` (a warning) for every one of
//! them. A minute-by-minute audit that generated two warnings a minute would train the reader
//! to ignore the log. A status request is what the tray itself sends, so the audit is also an
//! end-to-end check of the whole path — accept, read a frame, dispatch, fit the reply, deliver
//! it — and the server side sees an ordinary client.
//!
//! # What a single sample cannot do
//!
//! `GetNamedPipeServerProcessId` names the process whose instance *accepted this connection*.
//! When a name has two servers, each sample lands on one of them — so [`SAMPLES`] connections
//! are taken and the worst answer wins: an impostor that wins one of three samples is
//! reported. An impostor that never wins a connection is not stealing anything yet, and a
//! sample that lands on our own instance says nothing about it. The start-up claim is the
//! census; this is the watch (KH-141).
//!
//! # What it leaves behind
//!
//! `ipc-lanes.json` beside the other state files: the last verdict per lane, how long it has
//! held, and when a stranger was last seen. `--doctor` runs in a different process, often days
//! later and often on a support bundle, so the record has to outlive the log tail (the same
//! rule as `allowlist_tamper.json`, KH-140).

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::logging::Logger;
use crate::pipe_probe::{self, LaneState, PipeHolder, Sample};

/// File name of the audit record, under the data directory.
pub const FILE: &str = "ipc-lanes.json";
/// How often the service audits both lanes, in seconds.
///
/// A minute is a compromise: often enough that a squatted name appears in the log while the
/// user is still near the machine, rare enough that a decade of running writes 5 MB of
/// record and connects 96 times a day.
pub const INTERVAL_S: u64 = 60;
/// How long after start-up the first audit runs.
///
/// The pool creates its instances on its own thread, so an audit at time zero can see the
/// name before the first worker armed it. Ten seconds is far longer than that race and short
/// enough that `--doctor` finds a fresh record soon after a start.
pub const FIRST_DELAY_S: u64 = 10;
/// Connections taken per lane per audit.
pub const SAMPLES: usize = 3;
/// Budget for one status reply, in milliseconds.
///
/// The service answers a status request from its own memory in single-digit milliseconds
/// (wave 14 measured 35 ms worst case under an adversarial flood). This budget is for the
/// pathological case — every worker busy with a peer — where the honest answer is "nobody
/// answered me", not a longer wait.
pub const REPLY_BUDGET_MS: u64 = 750;
/// Cycles a transient verdict must repeat before it is written to the log.
///
/// Two, because the states that are not a verdict about a person (`vacant`, `busy`,
/// `silent`, `unchecked`) can be true for one cycle during a start-up or a burst, and a log
/// line that costs the user nothing to ignore is a log line that hides the real one.
pub const CONFIRM_CYCLES: u32 = 2;
/// While a bad verdict persists, repeat it every this many cycles (one hour at [`INTERVAL_S`]).
pub const REPEAT_EVERY: u32 = 60;
/// How long `--doctor` remembers a stranger that is no longer there.
pub const SQUAT_MEMORY_MS: u64 = 24 * 60 * 60 * 1000;
/// Largest audit record a reader will load (a real one is under 2 KiB).
pub const MAX_AUDIT_BYTES: u64 = 256 * 1024;
/// How many impersonation events the record keeps.
///
/// The record used to hold one sighting per lane (`last_squat_*`), rewritten every minute. That
/// answers "is a stranger here now" and it answers "did one leave" for a day — but a lane that
/// is squatted on Monday, freed on Tuesday and squatted by a different program on Wednesday has
/// only the last of them on file, and the first is the one the user is asking about. Sixteen
/// events is a few kilobytes, enough for a lifetime of ordinary sightings, and small enough that
/// the record stays readable by a human and by `--doctor`.
pub const MAX_SQUAT_HISTORY: usize = 16;

/// One stranger that answered a lane, kept for the doctor and the support bundle.
///
/// An event is appended when a stranger is **newly** seen: the first cycle of an episode, or a
/// cycle whose answering program is not the one recorded last for that lane. A stranger that
/// keeps answering for an hour is one event with the same `at_ms`, not sixty — the history is
/// about the events, and the current state has its own fields ([`LaneRecord::last_squat_ms`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SquatEvent {
    /// `main` or `control`.
    pub lane: String,
    /// The answering process.
    pub pid: u32,
    /// Its image, as far as the OS named it.
    pub image: String,
    /// Whether its token was elevated, when that could be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elevated: Option<bool>,
    /// When it was seen, Unix epoch milliseconds.
    pub at_ms: u64,
    /// The sentence the audit built at the time (which samples answered).
    #[serde(default)]
    pub detail: String,
}

impl SquatEvent {
    /// One line for the log, `--doctor` and the one-shot report.
    pub fn summary(&self) -> String {
        format!(
            "{} lane answered by pid {} ({}) {}",
            self.lane, self.pid, self.image, self.at_ms
        )
    }
}

/// The verdict for one lane in one cycle.
///
/// Ordered from good to bad, because the worst sample decides the reading and the worst lane
/// decides the audit: `Ours` < `Busy` < `Unchecked` < `Silent` < `Unverified` < `Vacant` <
/// `Impostor`. `Unchecked` sits low on purpose — "I could not measure" must never outrank a
/// measured impostor, or a failed probe would hide the one finding that matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    /// This product answered every sample.
    Ours,
    /// Every instance was busy; the lane could not be entered at all.
    Busy,
    /// Nothing could be measured.
    Unchecked,
    /// A pipe holds the name but never answered the status request.
    Silent,
    /// A pipe answered, but the OS would not name the process behind it.
    Unverified,
    /// Nobody serves the name.
    Vacant,
    /// Another program answered at least one sample.
    Impostor,
}

impl Verdict {
    /// Stable word used in the log, the record and the doctor report.
    pub const fn name(self) -> &'static str {
        match self {
            Verdict::Ours => "ours",
            Verdict::Busy => "busy",
            Verdict::Unchecked => "unchecked",
            Verdict::Silent => "silent",
            Verdict::Unverified => "unverified",
            Verdict::Vacant => "vacant",
            Verdict::Impostor => "impostor",
        }
    }

    /// Reads a [`Verdict::name`] back (a hand-edited or older record).
    pub fn from_name(name: &str) -> Option<Self> {
        [
            Verdict::Ours,
            Verdict::Busy,
            Verdict::Unchecked,
            Verdict::Silent,
            Verdict::Unverified,
            Verdict::Vacant,
            Verdict::Impostor,
        ]
        .into_iter()
        .find(|verdict| verdict.name() == name)
    }

    /// `true` when the lane is served by this product and answered.
    pub const fn is_healthy(self) -> bool {
        matches!(self, Verdict::Ours)
    }

    /// `true` when a stranger is on the name.
    pub const fn is_impostor(self) -> bool {
        matches!(self, Verdict::Impostor)
    }

    /// `true` when the lane cannot show protection to a client at all.
    pub const fn is_unreachable(self) -> bool {
        matches!(self, Verdict::Vacant | Verdict::Silent)
    }
}

/// Aggregated answer of [`SAMPLES`] connections to one lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneReading {
    /// Worst verdict among the samples.
    pub verdict: Verdict,
    /// How many samples arrived with a complete status reply.
    pub served: usize,
    /// How many samples were taken.
    pub samples: usize,
    /// Who answered the worst sample (an impostor or a silent server).
    pub holder: Option<PipeHolder>,
    /// One sentence of evidence (`2 of 3 answered, worst: impostor`).
    pub detail: String,
}

/// Turns the samples of one lane into one reading.
///
/// Pure — `our_pid` and `our_image` are arguments — so the whole table (the impostor that
/// answered one of three, the service that went silent, the empty name, the busy lane) is
/// exercised on Linux.
pub fn reading(samples: &[Sample], our_pid: u32, our_image: Option<&Path>) -> LaneReading {
    let mut served = 0usize;
    let mut worst: Option<(Verdict, Option<PipeHolder>)> = None;

    for sample in samples {
        let (verdict, holder) = match sample {
            Sample::Answered(holder) => {
                served += 1;
                (
                    classify_holder(holder, our_pid, our_image),
                    Some(holder.clone()),
                )
            }
            // Silence does not change **who** is on the name. A stranger that holds an
            // instance and never speaks is still a stranger in a position to answer the tray
            // the moment it decides to — so the identity decides, and the silence only
            // downgrades a holder that turned out to be this product (or one nobody could
            // name) to `Silent`.
            Sample::Silent(holder) => {
                let identity = classify_holder(holder, our_pid, our_image);
                let verdict = if identity.is_impostor() {
                    Verdict::Impostor
                } else {
                    Verdict::Silent
                };
                (verdict, Some(holder.clone()))
            }
            Sample::Vacant => (Verdict::Vacant, None),
            Sample::Busy => (Verdict::Busy, None),
            Sample::Failed(_) => (Verdict::Unchecked, None),
        };
        // `Verdict` is ordered from good to bad, so "worst" is `max`.
        if worst
            .as_ref()
            .map(|(current, _)| verdict > *current)
            .unwrap_or(true)
        {
            worst = Some((verdict, holder));
        }
    }

    let (verdict, holder) = worst.unwrap_or((Verdict::Unchecked, None));
    let detail = describe(verdict, &served, samples.len(), &holder, samples);
    LaneReading {
        verdict,
        served,
        samples: samples.len(),
        holder,
        detail,
    }
}

fn classify_holder(holder: &PipeHolder, our_pid: u32, our_image: Option<&Path>) -> Verdict {
    match pipe_probe::classify(our_pid, our_image, holder) {
        LaneState::Ours | LaneState::Service => Verdict::Ours,
        LaneState::Impostor => Verdict::Impostor,
        // A holder nobody could name is not an accusation, but it is not a clean lane either:
        // it is exactly the state in which the tray's own identity check says
        // `server=unverified` and refuses the answer.
        LaneState::Unknown => Verdict::Unverified,
        LaneState::Clear => Verdict::Vacant,
    }
}

fn describe(
    verdict: Verdict,
    served: &usize,
    samples: usize,
    holder: &Option<PipeHolder>,
    raw: &[Sample],
) -> String {
    let who = holder
        .as_ref()
        .map(PipeHolder::describe)
        .unwrap_or_else(|| "nobody".to_string());
    match verdict {
        Verdict::Ours => format!("{served} of {samples} samples answered, served by {who}"),
        Verdict::Impostor => format!("{served} of {samples} samples answered; worst was {who}"),
        Verdict::Silent => format!("{served} of {samples} samples answered; {who} accepted but said nothing"),
        Verdict::Unverified => format!(
            "{served} of {samples} samples answered, but the OS would not name the process behind the pipe"
        ),
        Verdict::Vacant => "no instance of the name existed (nothing serves this lane)".to_string(),
        Verdict::Busy => {
            "every instance was connected to somebody else (the lane is saturated)".to_string()
        }
        Verdict::Unchecked => raw
            .iter()
            .find_map(|sample| match sample {
                Sample::Failed(detail) => Some(detail.clone()),
                _ => None,
            })
            .unwrap_or_else(|| "nothing could be measured".to_string()),
    }
}

/// What the log (and the one-shot CLI) should say about one cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// Another program answered on this lane: the one event that must be immediate.
    Squatted {
        /// Lane label.
        lane: &'static str,
        /// Who answered, when the OS could name it.
        holder: Option<PipeHolder>,
        /// Samples that were answered.
        served: usize,
        /// Samples taken.
        samples: usize,
        /// Consecutive cycles in this state.
        cycles: u32,
    },
    /// The name has no server: nothing can reach protection through this lane.
    Vacant {
        /// Lane label.
        lane: &'static str,
        /// Consecutive cycles.
        cycles: u32,
    },
    /// The lane accepted a connection but no status reply arrived.
    Silent {
        /// Lane label.
        lane: &'static str,
        /// Who accepted (when nameable).
        holder: Option<PipeHolder>,
        /// Samples that were answered.
        served: usize,
        /// Samples taken.
        samples: usize,
        /// Consecutive cycles.
        cycles: u32,
    },
    /// The lane answers, but nobody can say which process is behind it.
    Unverified {
        /// Lane label.
        lane: &'static str,
        /// Consecutive cycles.
        cycles: u32,
    },
    /// The lane could not be entered: every instance was connected.
    Busy {
        /// Lane label.
        lane: &'static str,
        /// Consecutive cycles.
        cycles: u32,
    },
    /// The probe could not run, and that lasted long enough to say so.
    Unchecked {
        /// Lane label.
        lane: &'static str,
        /// Why.
        detail: String,
        /// Consecutive cycles.
        cycles: u32,
    },
    /// A lane that was bad is served by this product again.
    Recovered {
        /// Lane label.
        lane: &'static str,
        /// How many cycles the bad verdict lasted.
        after_cycles: u32,
        /// What it was.
        was: Verdict,
    },
    /// The record itself could not be read and was moved aside before being replaced.
    ///
    /// Not a verdict about a lane: it is the answer to "why does the doctor see no history"
    /// when a record was damaged or too large. The bytes are kept under a `.corrupt-*` name.
    RecordPreserved {
        /// The record's path.
        path: String,
        /// Where the unreadable bytes went, when the rename worked.
        kept_at: Option<String>,
        /// Why it could not be read.
        reason: String,
    },
}

/// One lane's entry in [`AuditFile`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneRecord {
    /// `main` or `control`.
    pub lane: String,
    /// The pipe name.
    pub pipe: String,
    /// [`Verdict::name`] of the current verdict.
    pub verdict: String,
    /// Samples that were answered with a status reply.
    #[serde(default)]
    pub served: u32,
    /// Samples taken.
    #[serde(default)]
    pub samples: u32,
    /// Consecutive cycles this verdict has held.
    #[serde(default)]
    pub cycles: u32,
    /// When the current verdict was first seen, Unix epoch milliseconds.
    #[serde(default)]
    pub since_ms: u64,
    /// Answering pid of the worst sample (an impostor, or a silent server).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_pid: Option<u32>,
    /// Its image, when readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_image: Option<String>,
    /// Whether its token was elevated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_elevated: Option<bool>,
    /// When a stranger last answered this lane.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_squat_ms: Option<u64>,
    /// Its pid, at that time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_squat_pid: Option<u32>,
    /// Its image, at that time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_squat_image: Option<String>,
    /// One sentence of evidence from the last cycle.
    #[serde(default)]
    pub detail: String,
}

impl LaneRecord {
    /// The current verdict, when the word is one this build knows.
    pub fn verdict_word(&self) -> Option<Verdict> {
        Verdict::from_name(&self.verdict)
    }
}

/// The `ipc-lanes.json` document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFile {
    /// Format version.
    #[serde(default)]
    pub schema_version: u32,
    /// When the last cycle ran, Unix epoch milliseconds.
    #[serde(default)]
    pub updated_ms: u64,
    /// The interval the service audits at.
    #[serde(default)]
    pub interval_s: u64,
    /// Cycles run since the service started.
    #[serde(default)]
    pub cycles: u64,
    /// One entry per lane.
    #[serde(default)]
    pub lanes: Vec<LaneRecord>,
    /// The newest [`MAX_SQUAT_HISTORY`] impersonation events across both lanes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub squats: Vec<SquatEvent>,
}

impl AuditFile {
    /// The record for `lane`.
    pub fn lane(&self, lane: &str) -> Option<&LaneRecord> {
        self.lanes.iter().find(|record| record.lane == lane)
    }

    /// The worst verdict any lane carries.
    pub fn worst(&self) -> Option<Verdict> {
        self.lanes.iter().filter_map(LaneRecord::verdict_word).max()
    }
}

/// Where the audit record lives for a data directory.
pub fn path_in(data_dir: &Path) -> PathBuf {
    data_dir.join(FILE)
}

/// Reads the audit record, with the notes a damaged or oversized one produces.
///
/// A missing record is `None` and no note: a service that has not run for a minute yet has
/// nothing to say. A record that exists but cannot be read is a note, because "I could not
/// read the record" and "there is no record" are different answers (KH-140).
pub fn load(path: &Path) -> (Option<AuditFile>, Vec<String>) {
    if !path.exists() {
        return (None, Vec::new());
    }
    let artifact = match blackwall_core::robust::read_artifact_text_limited(path, MAX_AUDIT_BYTES) {
        Ok(artifact) => artifact,
        Err(err) => {
            return (
                None,
                vec![format!(
                    "{}: {}",
                    path.display(),
                    blackwall_core::robust::describe_io_error(&err)
                )],
            );
        }
    };
    let mut notes = artifact.notes;
    let parsed = blackwall_core::robust::parse_json(&artifact.text)
        .map_err(|problem| problem.describe())
        .and_then(|value| {
            serde_json::from_value::<AuditFile>(value).map_err(|err| err.to_string())
        });
    match parsed {
        Ok(file) => (Some(file), notes),
        Err(reason) => {
            notes.push(format!("{}: {reason}", path.display()));
            (None, notes)
        }
    }
}

/// Runs one audit cycle: measure both lanes, decide, write the record, return the notices.
///
/// The sampling is a parameter so the decision table can be tested without Windows, and so
/// `--ipc-lane-audit` and the service loop provably run the same code.
pub fn cycle(
    path: &Path,
    now_ms: u64,
    cycles: u64,
    sample: &dyn Fn(&'static str, &str) -> Vec<Sample>,
) -> (AuditFile, Vec<Notice>) {
    let (previous, notes) = load(path);
    let mut notices = Vec::new();
    // A record that could not be read is evidence about a machine that was being tampered with,
    // and this function is about to write over it (hardening wave 21). Move it aside first; a
    // failed rename does not stop the audit (the next cycle still needs a fresh record).
    if !notes.is_empty() {
        let kept = preserve_unreadable(path);
        notices.push(Notice::RecordPreserved {
            path: path.display().to_string(),
            kept_at: kept.as_ref().map(|target| target.display().to_string()),
            reason: notes.join("; "),
        });
    }
    let previous_cycles = previous.as_ref().map(|file| file.cycles).unwrap_or(0);
    let previous = previous.unwrap_or_default();
    // `cycles` counts the audits this record has seen, so it must never go backwards when two
    // writers take turns: the service writes its own counter and `--ipc-lane-audit` writes 1.
    // Measured on the runner before this line existed: the service logged its first cycle, the
    // one-shot rewrote the file with `cycles=1`, and `--doctor` then reported "1 cycle(s)" on a
    // record the service had written twice for (run 49195215430).
    let cycles = cycles.max(previous_cycles.saturating_add(1));
    let mut squats = previous.squats.clone();
    let mut file = AuditFile {
        schema_version: 1,
        updated_ms: now_ms,
        interval_s: INTERVAL_S,
        cycles,
        lanes: Vec::new(),
        squats: Vec::new(),
    };
    let our_pid = std::process::id();
    let our_image = pipe_probe::our_image();

    for (lane, name) in pipe_probe::lanes() {
        let samples = sample(lane, name);
        let reading = reading(&samples, our_pid, our_image.as_deref());
        let prior = previous.lane(lane);
        let (record, notice) = decide(prior, lane, name, &reading, now_ms);
        if let Some(notice) = notice {
            notices.push(notice);
        }
        note_squat(&mut squats, &record, prior, now_ms);
        file.lanes.push(record);
    }
    file.squats = squats;

    if let Ok(body) = serde_json::to_vec_pretty(&file) {
        if let Err(err) = blackwall_core::atomic::replace(path, &body) {
            notices.push(Notice::Unchecked {
                lane: "record",
                detail: format!("could not write {}: {err}", path.display()),
                cycles: cycles.min(u64::from(u32::MAX)) as u32,
            });
        }
    }
    (file, notices)
}

/// The pure decision: previous record + this reading → this record + what to say.
///
/// The rules, in order:
///
/// * the verdict is unchanged → the cycle count grows; a bad verdict is repeated every
///   [`REPEAT_EVERY`] cycles and confirmed once at [`CONFIRM_CYCLES`];
/// * the verdict changed → the count restarts; an **impostor** is reported at once (one
///   answered sample is proof, and every minute it stays unreported is a minute a stranger
///   could be answering the tray), a recovering lane says so, and every other verdict waits
///   for its second cycle;
/// * `last_squat_ms` and its ordering survive both branches, so `--doctor` can still see a
///   stranger that left.
pub fn decide(
    previous: Option<&LaneRecord>,
    lane: &'static str,
    pipe: &str,
    reading: &LaneReading,
    now_ms: u64,
) -> (LaneRecord, Option<Notice>) {
    let prior_verdict = previous.and_then(LaneRecord::verdict_word);
    let same = prior_verdict == Some(reading.verdict);
    let cycles = if same {
        previous.map(|record| record.cycles).unwrap_or(0) + 1
    } else {
        1
    };
    let since_ms = if same {
        previous.map(|record| record.since_ms).unwrap_or(now_ms)
    } else {
        now_ms
    };

    let mut record = LaneRecord {
        lane: lane.to_string(),
        pipe: pipe.to_string(),
        verdict: reading.verdict.name().to_string(),
        served: reading.served as u32,
        samples: reading.samples as u32,
        cycles,
        since_ms,
        holder_pid: reading.holder.as_ref().map(|holder| holder.pid),
        holder_image: reading.holder.as_ref().map(|holder| holder.image_label()),
        holder_elevated: reading.holder.as_ref().and_then(|holder| holder.elevated),
        last_squat_ms: previous.and_then(|record| record.last_squat_ms),
        last_squat_pid: previous.and_then(|record| record.last_squat_pid),
        last_squat_image: previous.and_then(|record| record.last_squat_image.clone()),
        detail: reading.detail.clone(),
    };

    if let Some(holder) = reading.holder.as_ref() {
        if reading.verdict.is_impostor() {
            record.last_squat_ms = Some(now_ms);
            record.last_squat_pid = Some(holder.pid);
            record.last_squat_image = Some(holder.image_label());
        }
    }

    let notice = if same {
        let confirmed = cycles == CONFIRM_CYCLES;
        let repeating = cycles % REPEAT_EVERY == 0;
        match reading.verdict {
            Verdict::Ours => None,
            Verdict::Impostor if confirmed || repeating => Some(Notice::Squatted {
                lane,
                holder: reading.holder.clone(),
                served: reading.served,
                samples: reading.samples,
                cycles,
            }),
            Verdict::Silent if confirmed || repeating => Some(Notice::Silent {
                lane,
                holder: reading.holder.clone(),
                served: reading.served,
                samples: reading.samples,
                cycles,
            }),
            Verdict::Vacant if confirmed || repeating => Some(Notice::Vacant { lane, cycles }),
            Verdict::Unverified if confirmed || repeating => {
                Some(Notice::Unverified { lane, cycles })
            }
            Verdict::Busy if confirmed || repeating => Some(Notice::Busy { lane, cycles }),
            Verdict::Unchecked if confirmed || repeating => Some(Notice::Unchecked {
                lane,
                detail: reading.detail.clone(),
                cycles,
            }),
            _ => None,
        }
    } else {
        match reading.verdict {
            // The one verdict that is proof on its own.
            Verdict::Impostor => Some(Notice::Squatted {
                lane,
                holder: reading.holder.clone(),
                served: reading.served,
                samples: reading.samples,
                cycles,
            }),
            // A lane that answers nothing at all is reported at once; one that answered some
            // samples waits one more cycle (a burst can cost one sample).
            Verdict::Silent if reading.served == 0 => Some(Notice::Silent {
                lane,
                holder: reading.holder.clone(),
                served: reading.served,
                samples: reading.samples,
                cycles,
            }),
            Verdict::Ours => prior_verdict
                .filter(|was| *was != Verdict::Ours)
                .map(|was| Notice::Recovered {
                    lane,
                    after_cycles: previous.map(|record| record.cycles).unwrap_or(0),
                    was,
                }),
            _ => None,
        }
    };

    (record, notice)
}

/// Appends this cycle's sighting to the history, when it is a sighting worth keeping.
///
/// Two rules, both about not drowning the record:
///
/// * a stranger that keeps answering for an hour is **one** event (same lane, same pid, same
///   image, still the same episode) — otherwise sixteen entries would hold sixteen minutes of
///   the same fact and the Monday sighting would fall off the end in twenty minutes;
/// * a different program on the same lane, or the same program after the lane was healthy in
///   between, is a new event: that is a second question for the user, not a longer first one.
fn note_squat(
    history: &mut Vec<SquatEvent>,
    record: &LaneRecord,
    prior: Option<&LaneRecord>,
    now_ms: u64,
) {
    if record.verdict_word() != Some(Verdict::Impostor) {
        return;
    }
    let (Some(pid), Some(image)) = (record.holder_pid, record.holder_image.clone()) else {
        return;
    };
    let was_impostor = prior.and_then(LaneRecord::verdict_word) == Some(Verdict::Impostor);
    let last_for_lane = history.iter().rev().find(|event| event.lane == record.lane);
    let same_holder = last_for_lane
        .map(|event| event.pid == pid && event.image == image)
        .unwrap_or(false);
    if was_impostor && same_holder {
        return;
    }
    history.push(SquatEvent {
        lane: record.lane.clone(),
        pid,
        image,
        elevated: record.holder_elevated,
        at_ms: now_ms,
        detail: record.detail.clone(),
    });
    if history.len() > MAX_SQUAT_HISTORY {
        let excess = history.len() - MAX_SQUAT_HISTORY;
        history.drain(..excess);
    }
}

/// Renames the audit record aside as `ipc-lanes.json.corrupt-<stamp>` (best effort).
///
/// The record is the only place a sighting survives the log tail, so an unreadable one is kept
/// rather than replaced silently — the same rule the tamper ledger follows (KH-143).
fn preserve_unreadable(path: &Path) -> Option<PathBuf> {
    if !path.exists() {
        return None;
    }
    let suffix = now_ms();
    for attempt in 0..8u32 {
        let name = format!(
            "{FILE}.corrupt-{suffix}{}",
            if attempt == 0 {
                String::new()
            } else {
                format!("-{attempt}")
            }
        );
        let target = path.with_file_name(name);
        if target.exists() {
            continue;
        }
        if std::fs::rename(path, &target).is_ok() {
            return Some(target);
        }
        break;
    }
    None
}

/// Samples one lane the way the service does: [`SAMPLES`] connections with a reply budget.
pub fn real_samples(lane: &'static str, name: &str) -> Vec<Sample> {
    let _ = lane;
    let budget = std::time::Duration::from_millis(REPLY_BUDGET_MS);
    (0..SAMPLES)
        .map(|_| pipe_probe::sample(name, budget))
        .collect()
}

/// Writes the notices to the service log with the words the doctor and the smoke assert.
pub fn log_notices(logger: &Logger, notices: &[Notice]) {
    for notice in notices {
        match notice {
            Notice::Squatted {
                lane,
                holder,
                served,
                samples,
                cycles,
            } => logger.warn(
                "ipc_pipe_squatted",
                &[
                    ("lane", lane.to_string()),
                    ("detected", "runtime".to_string()),
                    ("holder", "impostor".to_string()),
                    (
                        "holder_pid",
                        holder
                            .as_ref()
                            .map(|holder| holder.pid.to_string())
                            .unwrap_or_default(),
                    ),
                    (
                        "holder_image",
                        holder
                            .as_ref()
                            .map(PipeHolder::image_label)
                            .unwrap_or_default(),
                    ),
                    (
                        "holder_elevated",
                        match holder.as_ref().and_then(|holder| holder.elevated) {
                            Some(true) => "true".to_string(),
                            Some(false) => "false".to_string(),
                            None => "unknown".to_string(),
                        },
                    ),
                    ("served", format!("{served}/{samples}")),
                    ("cycles", cycles.to_string()),
                    (
                        "action",
                        "the tray refuses this lane's answers and falls back to the other one; \
                         protection itself does not use the pipe"
                            .to_string(),
                    ),
                ],
            ),
            Notice::Vacant { lane, cycles } => logger.warn(
                "ipc_lane_vacant",
                &[
                    ("lane", lane.to_string()),
                    ("cycles", cycles.to_string()),
                    (
                        "detail",
                        "no process serves this pipe name, so the tray cannot read protection \
                         or send a decision through it"
                            .to_string(),
                    ),
                ],
            ),
            Notice::Silent {
                lane,
                holder,
                served,
                samples,
                cycles,
            } => logger.warn(
                "ipc_lane_unresponsive",
                &[
                    ("lane", lane.to_string()),
                    ("cycles", cycles.to_string()),
                    ("served", format!("{served}/{samples}")),
                    (
                        "holder_pid",
                        holder
                            .as_ref()
                            .map(|holder| holder.pid.to_string())
                            .unwrap_or_default(),
                    ),
                    (
                        "detail",
                        format!(
                            "the lane accepted a connection but no status reply arrived within {} ms",
                            REPLY_BUDGET_MS
                        ),
                    ),
                ],
            ),
            Notice::Busy { lane, cycles } => logger.info(
                "ipc_lane_busy",
                &[
                    ("lane", lane.to_string()),
                    ("cycles", cycles.to_string()),
                    (
                        "detail",
                        "every instance was connected at the moment of the audit".to_string(),
                    ),
                ],
            ),
            Notice::Unverified { lane, cycles } => logger.warn(
                "ipc_lane_unverified",
                &[
                    ("lane", lane.to_string()),
                    ("cycles", cycles.to_string()),
                    (
                        "detail",
                        "the lane answers, but the process behind it could not be named — the \
                         tray treats such an answer as unverified"
                            .to_string(),
                    ),
                ],
            ),
            Notice::Unchecked {
                lane,
                detail,
                cycles,
            } => logger.warn(
                "ipc_lane_unchecked",
                &[
                    ("lane", lane.to_string()),
                    ("cycles", cycles.to_string()),
                    ("detail", detail.clone()),
                ],
            ),
            Notice::Recovered {
                lane,
                after_cycles,
                was,
            } => logger.info(
                "ipc_lane_recovered",
                &[
                    ("lane", lane.to_string()),
                    ("was", was.name().to_string()),
                    ("cycles", after_cycles.to_string()),
                    (
                        "detail",
                        "this product answers on the lane again".to_string(),
                    ),
                ],
            ),
            Notice::RecordPreserved {
                path,
                kept_at,
                reason,
            } => logger.warn(
                "ipc_lanes_record_preserved",
                &[
                    ("record", path.clone()),
                    ("kept_at", kept_at.clone().unwrap_or_else(|| "-".to_string())),
                    ("reason", reason.clone()),
                    (
                        "detail",
                        "the audit record could not be read, so the sightings it held are not in \
                         the new one; the file was kept for a post-mortem"
                            .to_string(),
                    ),
                ],
            ),
        }
    }
}

/// Milliseconds since the Unix epoch (the audit record's own clock).
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn holder(pid: u32, image: &str, elevated: Option<bool>) -> PipeHolder {
        PipeHolder {
            pid,
            image: Some(PathBuf::from(image)),
            elevated,
            detail: None,
        }
    }

    fn service(pid: u32) -> PipeHolder {
        holder(
            pid,
            r"C:\Program Files\BlackWall\blackwall-svc.exe",
            Some(true),
        )
    }

    fn stranger() -> PipeHolder {
        holder(5151, r"C:\Temp\grantadmin.exe", Some(false))
    }

    const OUR_IMAGE: &str = r"C:\Program Files\BlackWall\blackwall-svc.exe";

    fn reading_of(samples: &[Sample]) -> LaneReading {
        reading(samples, 4242, Some(Path::new(OUR_IMAGE)))
    }

    #[test]
    fn a_lane_that_answers_from_our_own_image_is_healthy() {
        let reading = reading_of(&[
            Sample::Answered(service(4242)),
            Sample::Answered(service(4242)),
            Sample::Answered(service(4242)),
        ]);
        assert_eq!(reading.verdict, Verdict::Ours);
        assert_eq!(reading.served, 3);
        assert!(reading.verdict.is_healthy());
        assert!(reading.detail.contains("3 of 3"));
    }

    #[test]
    fn one_stranger_among_three_samples_is_an_impostor() {
        // The name has two servers: the kernel decides which one a connection lands on, so a
        // single sample is a sample. The worst answer is the reading.
        let reading = reading_of(&[
            Sample::Answered(service(4242)),
            Sample::Answered(stranger()),
            Sample::Answered(service(4242)),
        ]);
        assert_eq!(reading.verdict, Verdict::Impostor);
        assert!(reading.verdict.is_impostor());
        assert_eq!(
            reading.holder.as_ref().map(|holder| holder.pid),
            Some(5151),
            "the reading keeps the stranger, not the accused"
        );
        assert!(reading.detail.contains("grantadmin.exe"));
    }

    #[test]
    fn a_server_that_accepts_and_says_nothing_is_silent_not_healthy() {
        let reading = reading_of(&[Sample::Silent(service(4242))]);
        assert_eq!(reading.verdict, Verdict::Silent);
        assert!(reading.verdict.is_unreachable());
        assert_eq!(reading.served, 0);
    }

    #[test]
    fn a_stranger_that_never_speaks_is_still_a_stranger() {
        // The identity is read from the connection, before anything is written: an impostor
        // that accepts and stays mute is exactly as able to answer the tray as one that talks,
        // so `silent` (which means "our lane stopped answering") would be the wrong answer.
        let reading = reading_of(&[Sample::Silent(stranger())]);
        assert_eq!(reading.verdict, Verdict::Impostor);
        assert_eq!(reading.served, 0);
        assert!(
            reading.detail.contains("grantadmin.exe"),
            "{}",
            reading.detail
        );
    }

    #[test]
    fn an_empty_name_is_vacant_and_a_full_lane_is_busy() {
        assert_eq!(reading_of(&[Sample::Vacant]).verdict, Verdict::Vacant);
        assert!(reading_of(&[Sample::Vacant]).verdict.is_unreachable());
        assert_eq!(reading_of(&[Sample::Busy]).verdict, Verdict::Busy);
        assert!(!reading_of(&[Sample::Busy]).verdict.is_unreachable());
    }

    #[test]
    fn an_unnameable_holder_is_not_an_accusation_but_not_a_clean_lane() {
        let reading = reading_of(&[Sample::Answered(PipeHolder::unknown(9))]);
        assert_eq!(reading.verdict, Verdict::Unverified);
        assert!(!reading.verdict.is_impostor());
        assert!(!reading.verdict.is_healthy());
    }

    #[test]
    fn a_probe_that_could_not_run_says_so_with_its_own_words() {
        let reading = reading_of(&[Sample::Failed("named pipes are a Windows feature".into())]);
        assert_eq!(reading.verdict, Verdict::Unchecked);
        assert!(
            reading.detail.contains("Windows feature"),
            "{}",
            reading.detail
        );
    }

    #[test]
    fn the_worst_sample_decides_the_reading() {
        // A busy lane that also carried one answer from a stranger is not merely busy.
        let reading = reading_of(&[
            Sample::Busy,
            Sample::Answered(stranger()),
            Sample::Answered(service(4242)),
        ]);
        assert_eq!(reading.verdict, Verdict::Impostor);
        assert_eq!(reading.served, 2);
    }

    #[test]
    fn an_impostor_is_reported_on_the_very_first_cycle() {
        let reading = reading_of(&[Sample::Answered(stranger())]);
        let (record, notice) = decide(
            None,
            "control",
            r"\\.\pipe\BlackWallIPCControl",
            &reading,
            1_000,
        );
        assert_eq!(record.verdict, "impostor");
        assert_eq!(record.cycles, 1);
        assert_eq!(record.last_squat_ms, Some(1_000));
        assert_eq!(record.last_squat_pid, Some(5151));
        match notice {
            Some(Notice::Squatted { lane, cycles, .. }) => {
                assert_eq!(lane, "control");
                assert_eq!(cycles, 1);
            }
            other => panic!("expected a squat notice on cycle 1, got {other:?}"),
        }
    }

    #[test]
    fn a_vacant_lane_waits_for_its_second_cycle() {
        let reading = reading_of(&[Sample::Vacant]);
        let (record, notice) = decide(None, "main", r"\\.\pipe\BlackWallIPC", &reading, 1_000);
        assert_eq!(record.verdict, "vacant");
        assert_eq!(notice, None, "one cycle is not a verdict about the machine");

        let (record, notice) = decide(
            Some(&record),
            "main",
            r"\\.\pipe\BlackWallIPC",
            &reading,
            61_000,
        );
        assert_eq!(record.cycles, 2);
        assert_eq!(
            record.since_ms, 1_000,
            "the verdict began in the first cycle"
        );
        assert_eq!(
            notice,
            Some(Notice::Vacant {
                lane: "main",
                cycles: 2
            })
        );
    }

    #[test]
    fn a_persistent_impostor_is_repeated_hourly_and_not_every_minute() {
        let reading = reading_of(&[Sample::Answered(stranger())]);
        let mut record = decide(None, "main", r"\\.\pipe\BlackWallIPC", &reading, 0).0;
        let mut reported = Vec::new();
        for cycle in 2..=REPEAT_EVERY {
            let now = u64::from(cycle) * INTERVAL_S * 1_000;
            let (next, notice) = decide(
                Some(&record),
                "main",
                r"\\.\pipe\BlackWallIPC",
                &reading,
                now,
            );
            record = next;
            if notice.is_some() {
                reported.push(cycle);
            }
        }
        assert_eq!(
            reported,
            vec![CONFIRM_CYCLES, REPEAT_EVERY],
            "confirmed once, then once an hour — never once a minute"
        );
        assert_eq!(record.cycles, REPEAT_EVERY);
        assert_eq!(
            record.last_squat_ms,
            Some(u64::from(REPEAT_EVERY) * INTERVAL_S * 1_000),
            "the newest sighting is what --doctor reports"
        );
    }

    #[test]
    fn a_recovered_lane_says_so_once_and_resets_its_count() {
        let bad = reading_of(&[Sample::Vacant]);
        let mut record = decide(None, "control", r"\\.\pipe\BlackWallIPCControl", &bad, 0).0;
        record = decide(
            Some(&record),
            "control",
            r"\\.\pipe\BlackWallIPCControl",
            &bad,
            60_000,
        )
        .0;

        let good = reading_of(&[Sample::Answered(service(4242))]);
        let (next, notice) = decide(
            Some(&record),
            "control",
            r"\\.\pipe\BlackWallIPCControl",
            &good,
            120_000,
        );
        assert_eq!(next.verdict, "ours");
        assert_eq!(next.cycles, 1);
        assert_eq!(next.since_ms, 120_000);
        assert_eq!(
            notice,
            Some(Notice::Recovered {
                lane: "control",
                after_cycles: 2,
                was: Verdict::Vacant
            })
        );
        // A healthy lane that stays healthy is quiet.
        let (_, notice) = decide(
            Some(&next),
            "control",
            r"\\.\pipe\BlackWallIPCControl",
            &good,
            180_000,
        );
        assert_eq!(notice, None);
    }

    #[test]
    fn a_lane_that_answered_nothing_is_reported_at_once_a_half_answered_one_waits() {
        let dead = reading_of(&[Sample::Silent(service(4242))]);
        let (_, notice) = decide(None, "main", r"\\.\pipe\BlackWallIPC", &dead, 0);
        match notice {
            Some(Notice::Silent { served: 0, .. }) => {}
            other => panic!("a lane that answered nothing is reported at once, got {other:?}"),
        }

        let half = reading_of(&[
            Sample::Answered(service(4242)),
            Sample::Silent(service(4242)),
            Sample::Answered(service(4242)),
        ]);
        assert_eq!(half.verdict, Verdict::Silent);
        let (record, notice) = decide(None, "main", r"\\.\pipe\BlackWallIPC", &half, 0);
        assert_eq!(
            notice, None,
            "a single unanswered sample is not yet a verdict"
        );
        let (_, notice) = decide(
            Some(&record),
            "main",
            r"\\.\pipe\BlackWallIPC",
            &half,
            60_000,
        );
        match notice {
            Some(Notice::Silent { served: 2, .. }) => {}
            other => panic!("the second half-answered cycle is reported, got {other:?}"),
        }
    }

    #[test]
    fn a_stranger_that_left_is_still_remembered_for_the_doctor() {
        let squatted = reading_of(&[Sample::Answered(stranger())]);
        let record = decide(None, "main", r"\\.\pipe\BlackWallIPC", &squatted, 10_000).0;
        let healthy = reading_of(&[Sample::Answered(service(4242))]);
        let (next, _) = decide(
            Some(&record),
            "main",
            r"\\.\pipe\BlackWallIPC",
            &healthy,
            70_000,
        );
        assert_eq!(next.verdict, "ours");
        assert_eq!(next.last_squat_ms, Some(10_000));
        assert_eq!(next.last_squat_pid, Some(5151));
        assert_eq!(
            next.last_squat_image.as_deref(),
            Some(r"C:\Temp\grantadmin.exe")
        );
    }

    #[test]
    fn the_verdict_words_round_trip_and_are_ordered() {
        for verdict in [
            Verdict::Ours,
            Verdict::Busy,
            Verdict::Unchecked,
            Verdict::Silent,
            Verdict::Unverified,
            Verdict::Vacant,
            Verdict::Impostor,
        ] {
            assert_eq!(Verdict::from_name(verdict.name()), Some(verdict));
        }
        assert_eq!(Verdict::from_name("healthy"), None);
        assert!(Verdict::Impostor > Verdict::Vacant);
        assert!(Verdict::Vacant > Verdict::Unverified);
        assert!(Verdict::Unverified > Verdict::Silent);
        assert!(Verdict::Silent > Verdict::Busy);
        assert!(Verdict::Busy > Verdict::Ours);
        assert!(
            Verdict::Unchecked < Verdict::Silent,
            "an unmeasured sample must never outrank a measured one"
        );
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_pipe_audit_{}_{}_{}",
            std::process::id(),
            name,
            now_ms()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn a_cycle_writes_the_record_and_the_next_cycle_reads_it_back() {
        let dir = temp_dir("cycle");
        let path = path_in(&dir);
        let healthy = |_: &'static str, _: &str| vec![Sample::Answered(service(99))];
        let (file, notices) = cycle(&path, 1_000, 1, &healthy);
        assert_eq!(file.lanes.len(), 2);
        assert!(notices.is_empty(), "a healthy cycle is quiet: {notices:?}");

        let (loaded, notes) = load(&path);
        let loaded = loaded.expect("the record was written");
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(loaded.cycles, 1);
        assert_eq!(loaded.interval_s, INTERVAL_S);
        assert_eq!(loaded.worst(), Some(Verdict::Ours));
        assert_eq!(loaded.lane("main").map(|record| record.served), Some(1));
        assert_eq!(loaded.lane("main").map(|record| record.samples), Some(1));

        // The second cycle has a stranger on the control lane; the record keeps the first
        // cycle's start time for `main` (unchanged) and reports the control lane at once.
        let mixed = |lane: &'static str, _: &str| {
            if lane == "control" {
                vec![Sample::Answered(stranger())]
            } else {
                vec![Sample::Answered(service(99))]
            }
        };
        let (file, notices) = cycle(&path, 61_000, 2, &mixed);
        assert!(notices.iter().any(|notice| matches!(
            notice,
            Notice::Squatted {
                lane: "control",
                ..
            }
        )));
        let main = file.lane("main").expect("main");
        assert_eq!(main.cycles, 2, "an unchanged verdict counts up");
        assert_eq!(main.since_ms, 1_000);
        let control = file.lane("control").expect("control");
        assert_eq!(control.last_squat_pid, Some(5151));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_cycle_count_never_goes_backwards_when_two_writers_take_turns() {
        // The service writes its own counter; `--ipc-lane-audit` writes 1. Before this rule the
        // one-shot reset the count and `--doctor` reported fewer cycles than the record had
        // seen (measured on the Windows runner, wave 20).
        let dir = temp_dir("cycles");
        let path = path_in(&dir);
        let healthy = |_: &'static str, _: &str| vec![Sample::Answered(service(99))];

        let (file, _) = cycle(&path, 1_000, 1, &healthy);
        assert_eq!(file.cycles, 1);
        let (file, _) = cycle(&path, 61_000, 2, &healthy);
        assert_eq!(file.cycles, 2);
        // The one-shot runs a real cycle, so it counts as one even though it passes `1`.
        let (file, _) = cycle(&path, 75_000, 1, &healthy);
        assert_eq!(file.cycles, 3);
        // The service's next cycle continues from there instead of dropping back to 3.
        let (file, _) = cycle(&path, 121_000, 4, &healthy);
        assert_eq!(file.cycles, 4);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_damaged_record_is_reported_and_replaced_without_losing_the_audit() {
        let dir = temp_dir("damaged");
        let path = path_in(&dir);
        std::fs::write(&path, b"{ not json").expect("write");
        let (loaded, notes) = load(&path);
        assert!(loaded.is_none());
        assert!(
            notes.iter().any(|note| note.contains("invalid JSON")),
            "{notes:?}"
        );

        let healthy = |_: &'static str, _: &str| vec![Sample::Answered(service(99))];
        let (file, notices) = cycle(&path, 5_000, 1, &healthy);
        assert_eq!(file.lanes.len(), 2);
        assert!(
            notices.iter().any(|notice| matches!(
                notice,
                Notice::RecordPreserved {
                    kept_at: Some(_),
                    ..
                }
            )),
            "the cycle says what it kept: {notices:?}"
        );
        let kept: Vec<PathBuf> = std::fs::read_dir(&dir)
            .expect("dir")
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|entry| {
                entry
                    .file_name()
                    .map(|name| name.to_string_lossy().contains(".corrupt-"))
                    .unwrap_or(false)
            })
            .collect();
        assert_eq!(kept.len(), 1, "the damaged record is kept: {kept:?}");
        assert_eq!(
            std::fs::read(&kept[0]).expect("read kept"),
            b"{ not json",
            "byte for byte"
        );
        let (loaded, notes) = load(&path);
        assert!(
            notes.is_empty(),
            "a fresh record replaced the damaged one: {notes:?}"
        );
        assert_eq!(loaded.expect("record").updated_ms, 5_000);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn one_stranger_is_one_event_however_many_minutes_it_answers() {
        let dir = temp_dir("history");
        let path = path_in(&dir);
        let squatted = |_: &'static str, _: &str| vec![Sample::Answered(stranger())];
        let (file, _) = cycle(&path, 10_000, 1, &squatted);
        assert_eq!(
            file.squats.len(),
            2,
            "both lanes are squatted by one program"
        );
        let first = &file.squats[0];
        assert_eq!(first.pid, 5151);
        assert_eq!(first.at_ms, 10_000);

        // The same stranger for an hour is still the same sighting: the record is about what
        // happened on this machine, not about how often we looked.
        for cycle_index in 2..=60u64 {
            let (file, _) = cycle(&path, 10_000 + cycle_index * 60_000, cycle_index, &squatted);
            assert_eq!(file.squats.len(), 2, "cycle {cycle_index}");
        }

        // A different program on the control lane is a new event, and so is the same program
        // coming back after the lane was ours again.
        let other = |lane: &'static str, _: &str| {
            if lane == "control" {
                vec![Sample::Answered(holder(
                    6060,
                    r"C:\Temp\other.exe",
                    Some(true),
                ))]
            } else {
                vec![Sample::Answered(stranger())]
            }
        };
        let (file, _) = cycle(&path, 4_000_000, 61, &other);
        assert_eq!(file.squats.len(), 3);
        assert_eq!(file.squats[2].pid, 6060);
        assert_eq!(file.squats[2].elevated, Some(true));

        let (file, _) = cycle(&path, 4_060_000, 62, &|_: &'static str, _: &str| {
            vec![Sample::Answered(stranger())]
        });
        assert_eq!(
            file.squats.len(),
            4,
            "a stranger that returns after the lane was healthy is a new sighting"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_history_keeps_the_newest_sixteen_sightings() {
        let dir = temp_dir("history-cap");
        let path = path_in(&dir);
        for index in 0..(MAX_SQUAT_HISTORY as u64 + 6) {
            let pid = 5_000 + index as u32;
            let squatted = move |_: &'static str, _: &str| {
                vec![Sample::Answered(holder(
                    pid,
                    &format!(r"C:\Temp\p{pid}.exe"),
                    None,
                ))]
            };
            let (file, _) = cycle(&path, 1_000 + index * 60_000, index + 1, &squatted);
            assert!(file.squats.len() <= MAX_SQUAT_HISTORY, "cycle {index}");
            if index + 1 > MAX_SQUAT_HISTORY as u64 {
                // Two events per cycle (both lanes), so the oldest go first and the newest
                // cycle's events are the last two.
                assert_eq!(file.squats.len(), MAX_SQUAT_HISTORY);
                assert_eq!(file.squats.last().expect("newest").pid, pid);
            }
        }
        let (loaded, notes) = load(&path);
        assert!(notes.is_empty(), "{notes:?}");
        let loaded = loaded.expect("record");
        assert_eq!(loaded.squats.len(), MAX_SQUAT_HISTORY);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_oversized_record_is_refused_before_it_is_read() {
        let dir = temp_dir("huge");
        let path = path_in(&dir);
        std::fs::write(&path, vec![b' '; (MAX_AUDIT_BYTES + 16) as usize]).expect("write");
        let (loaded, notes) = load(&path);
        assert!(loaded.is_none());
        assert!(
            notes
                .iter()
                .any(|note| note.contains("larger than the") || note.contains("grew to")),
            "{notes:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn off_windows_the_audit_says_it_could_not_measure() {
        let samples = real_samples("main", blackwall_core::ipc::PIPE_NAME);
        assert_eq!(samples.len(), SAMPLES);
        if !cfg!(windows) {
            for sample in &samples {
                match sample {
                    Sample::Failed(detail) => assert!(detail.contains("Windows feature")),
                    other => panic!("expected a failed sample off Windows, got {other:?}"),
                }
            }
        }
    }
}
