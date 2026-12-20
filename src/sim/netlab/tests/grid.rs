#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;

use anyhow::{Result, bail};
use std::time::Instant;

use mesh_netlab::{
    Checks, EXPECT_TIMEOUT, Kind, POLL_INTERVAL, PairOpts, Path, Plan, SETTLE_WINDOW,
};

#[ctor::ctor(unsafe)]
fn init() {
    mesh_netlab::init();
}

fn expected_pair(a: Kind, b: Kind) -> (Path, Path) {
    let is_easy_group = |k: Kind| {
        matches!(
            k,
            Kind::Public | Kind::Open | Kind::Easy | Kind::EasyAf | Kind::Cgnat | Kind::DoubleNat
        )
    };
    let is_hard = |k: Kind| matches!(k, Kind::Hard | Kind::CgnatHard);
    let reachable_by_hard = |k: Kind| matches!(k, Kind::Public | Kind::Open | Kind::EasyAf);

    if a == Kind::UdpBlocked && b == Kind::UdpBlocked {
        return (Path::RelayTcp, Path::RelayTcp);
    }
    if a == Kind::UdpBlocked {
        return (Path::RelayTcp, Path::Relay);
    }
    if b == Kind::UdpBlocked {
        return (Path::Relay, Path::RelayTcp);
    }
    if is_easy_group(a) && is_easy_group(b) {
        return (Path::Direct, Path::Direct);
    }
    if (is_hard(a) && reachable_by_hard(b)) || (is_hard(b) && reachable_by_hard(a)) {
        return (Path::Direct, Path::Direct);
    }
    (Path::Relay, Path::Relay)
}

#[derive(Debug, Clone)]
struct PairPaths {
    path_a: Path,
    path_b: Path,
    downgrades_a: usize,
    downgrades_b: usize,
    churn_a: usize,
    churn_b: usize,
    reconnects: usize,
    notes: Vec<String>,
}

impl PairPaths {
    fn cell(&self) -> String {
        let mut cell = format!("{} / {}", self.path_a, self.path_b);
        if self.downgrades_a > 0 || self.downgrades_b > 0 {
            let _ = write!(
                cell,
                " (downgrades {} / {})",
                self.downgrades_a, self.downgrades_b
            );
        }
        if self.churn_a > 0 || self.churn_b > 0 {
            let _ = write!(cell, " (churn {} / {})", self.churn_a, self.churn_b);
        }
        if self.reconnects > 0 {
            let _ = write!(cell, " (reconnects {})", self.reconnects);
        }
        for note in &self.notes {
            let _ = write!(cell, " ({note})");
        }
        cell
    }
}

async fn run_pair(a: Kind, b: Kind, record_mode: bool) -> Result<PairPaths> {
    let label = format!("grid_{}_{}", a.name(), b.name());
    let started = Instant::now();
    let pair = Plan::new(&label, a, b)
        .await?
        .connect(PairOpts::default())
        .await?;
    let (path_a, path_b) = if record_mode {
        let mut settled = pair.settle_both().await?;
        // In record mode, do not record Relay too early on a UDP-capable pair
        // while a late direct upgrade can still arrive within EXPECT_TIMEOUT.
        if a != Kind::UdpBlocked
            && b != Kind::UdpBlocked
            && (settled.0 == Path::Relay || settled.1 == Path::Relay)
        {
            let watch_until = started + EXPECT_TIMEOUT;
            while Instant::now() < watch_until {
                pair.a.check_health().await?;
                pair.b.check_health().await?;
                pair.world.relay.check_health().await?;
                if pair.a.current_path(pair.ip_b) == Some(Path::Direct)
                    || pair.b.current_path(pair.ip_a) == Some(Path::Direct)
                {
                    settled = pair.settle_both().await?;
                    break;
                }
                tokio::time::sleep(POLL_INTERVAL).await;
            }
        }
        settled
    } else {
        let (want_a, want_b) = expected_pair(a, b);
        pair.wait_both_stable(want_a, want_b).await?;
        (want_a, want_b)
    };
    let mut notes = Vec::new();
    let now = Instant::now();
    let mut flow = Checks::new();
    pair.check_flows(
        &mut flow,
        "settled",
        now - SETTLE_WINDOW,
        now,
        0.9,
        pair.gap_limit(),
    );
    if !flow.is_clean() {
        eprintln!(
            "grid ({}, {}) traffic: {:?}",
            a.name(),
            b.name(),
            flow.failures()
        );
        notes.push("traffic gap".to_string());
    }
    if a != Kind::UdpBlocked && pair.a.assert_no_tcp_relay().is_err() {
        notes.push("listener used tcp relay".to_string());
    }
    if b != Kind::UdpBlocked && pair.b.assert_no_tcp_relay().is_err() {
        notes.push("dialer used tcp relay".to_string());
    }
    if let Err(err) = pair.a.check_health().await {
        eprintln!("grid ({}, {}) listener: {err}", a.name(), b.name());
        notes.push("listener failed".to_string());
    }
    if let Err(err) = pair.b.check_health().await {
        eprintln!("grid ({}, {}) dialer: {err}", a.name(), b.name());
        notes.push("dialer failed".to_string());
    }
    let problems = pair.a.problems().len() + pair.b.problems().len();
    if problems > 0 {
        notes.push(format!("warn/error lines {problems}"));
    }
    if let Err(err) = pair.world.relay.check_health().await {
        eprintln!("grid ({}, {}) relay: {err}", a.name(), b.name());
        notes.push("relay failed".to_string());
    }
    Ok(PairPaths {
        path_a,
        path_b,
        downgrades_a: pair.a.downgrades(pair.ip_b).len(),
        downgrades_b: pair.b.downgrades(pair.ip_a).len(),
        churn_a: pair.a.churn(pair.ip_b),
        churn_b: pair.b.churn(pair.ip_a),
        reconnects: pair.a.connect_count().saturating_sub(1)
            + pair.b.connect_count().saturating_sub(1)
            + pair.a.closed().len()
            + pair.b.closed().len(),
        notes,
    })
}

fn grid_output_path() -> PathBuf {
    let base = match std::env::var_os("CARGO_TARGET_DIR") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("target"),
    };
    base.join("mesh-netlab").join("grid.md")
}

type PairOutcome = Result<PairPaths, String>;
type GridResults = HashMap<(Kind, Kind), PairOutcome>;

fn render_markdown(results: &GridResults) -> String {
    let mut md = String::new();
    md.push_str("Rows listen, columns dial. Each cell is listener path / dialer path.\n\n");
    md.push_str("| listens \\ dials |");
    for col in Kind::ALL {
        let _ = write!(md, " {} |", col.name());
    }
    md.push('\n');
    md.push_str("|---|");
    for _ in Kind::ALL {
        md.push_str("---|");
    }
    md.push('\n');
    for row in Kind::ALL {
        let _ = write!(md, "| {} |", row.name());
        for col in Kind::ALL {
            let cell = match results.get(&(row, col)) {
                Some(Ok(paths)) => paths.cell(),
                Some(Err(_)) => "error".to_string(),
                None => "-".to_string(),
            };
            let _ = write!(md, " {cell} |");
        }
        md.push('\n');
    }

    let mut errors = Vec::new();
    for a in Kind::ALL {
        for b in Kind::ALL {
            if let Some(Err(err)) = results.get(&(a, b)) {
                errors.push((a, b, err));
            }
        }
    }
    if !errors.is_empty() {
        md.push_str("\n## Errors\n\n");
        for (a, b, err) in errors {
            let first_line = err.lines().next().unwrap_or(err.as_str());
            let _ = writeln!(md, "- ({}, {}): {first_line}", a.name(), b.name());
        }
    }
    md
}

#[tokio::test(flavor = "current_thread")]
async fn nat_grid() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let record_mode = std::env::var("MESH_NETLAB_GRID").as_deref() == Ok("record");
    let mut results: GridResults = HashMap::new();
    let mut mismatches = Vec::new();

    for a in Kind::ALL {
        for b in Kind::ALL {
            let outcome = match run_pair(a, b, record_mode).await {
                Ok(paths) => {
                    eprintln!("grid ({}, {}) -> {}", a.name(), b.name(), paths.cell());
                    Ok(paths)
                }
                Err(err) => {
                    eprintln!("grid ({}, {}) -> error: {err}", a.name(), b.name());
                    Err(err.to_string())
                }
            };
            if !record_mode {
                match (&outcome, expected_pair(a, b)) {
                    (Err(err), _) => {
                        mismatches.push(format!("({}, {}): error: {err}", a.name(), b.name()));
                    }
                    (Ok(paths), (ea, eb)) => {
                        if (paths.path_a, paths.path_b) != (ea, eb) {
                            mismatches.push(format!(
                                "({}, {}): got {} / {}, expected {ea} / {eb}",
                                a.name(),
                                b.name(),
                                paths.path_a,
                                paths.path_b
                            ));
                        }
                        for note in &paths.notes {
                            mismatches.push(format!("({}, {}): {note}", a.name(), b.name()));
                        }
                        if paths.churn_a > 0 || paths.churn_b > 0 {
                            mismatches.push(format!(
                                "({}, {}): path changed within one tier with no network change ({} / {} times)",
                                a.name(),
                                b.name(),
                                paths.churn_a,
                                paths.churn_b
                            ));
                        }
                        if paths.reconnects > 0 {
                            mismatches.push(format!(
                                "({}, {}): session closed or re-established {} time(s) with no network change",
                                a.name(),
                                b.name(),
                                paths.reconnects
                            ));
                        }
                        if paths.downgrades_a > 0 || paths.downgrades_b > 0 {
                            mismatches.push(format!(
                                "({}, {}): path downgraded with no network change ({} / {} times)",
                                a.name(),
                                b.name(),
                                paths.downgrades_a,
                                paths.downgrades_b
                            ));
                        }
                    }
                }
            }
            results.insert((a, b), outcome);
        }
    }

    let md = render_markdown(&results);
    let out_path = grid_output_path();
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&out_path, &md)?;
    println!("\n{md}");
    println!("wrote {}", out_path.display());

    if !record_mode && !mismatches.is_empty() {
        let mut pairs: Vec<&str> = mismatches
            .iter()
            .filter_map(|line| line.split_once("): ").map(|(pair, _)| pair))
            .collect();
        pairs.dedup();
        bail!(
            "nat_grid: {} problem(s) in {} of {} pairs:\n{}",
            mismatches.len(),
            pairs.len(),
            Kind::ALL.len() * Kind::ALL.len(),
            mismatches.join("\n")
        );
    }
    Ok(())
}
