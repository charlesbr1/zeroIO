//! Régression §13.1 : garde-fou contre hang `mock_backend` (commit `58a6d8e8` flag).
//!
//! Symptôme historique : 5 processus `mock_backend` survivants ~23h à 98.8 % CPU ayant
//! pegué 5 cores. SIGTERM clearé instantanément (busy-loop ou spin sans vrai deadlock).
//! Les tests `--lib` passaient face-value mais le zombie leak indiquait un hang
//! latent dans une combinaison test × thread-count.
//!
//! Ce test spawne un sous-processus `cargo test -p zero-io --lib
//! mock_backend -- --test-threads=4`, attend la sortie sous budget borné
//! (`TIMEOUT_SECS`, single source of truth — évite la dérive doc↔const) via un
//! poll-loop `try_wait` + `kill` au dépassement, puis assert :
//!   1. Exit status success.
//!   2. Durée < budget.
//!   3. Stdout contient simultanément "test result: ok." et "passed; 0 failed"
//!      (libtest summary exact, rejette faux positifs tels que "115 passed" ou
//!      "test result: FAILED. 15 passed; 1 failed" — R7 IMP-D closure).
//!   4. Stdout contient "15 passed" — pin EXPECTED_PASSES drift-detection (R7
//!      IMP-C) détecte ajout/retrait silencieux de tests `mock_backend`.
//!
//! Isolation `CARGO_TARGET_DIR` distinct PID-suffixed — évite la contention du
//! lock `target/` du parent `cargo test` ET la collision cross-run sur CI
//! parallèle (R7 IMP-F closure). Chaque process instance a son propre target_dir.
//!
//! Conçu cross-platform §172a foundations (project guidelines §0.2.1) — `Child::kill` est
//! portable (Unix SIGKILL / Windows TerminateProcess). `Command::output()` n'est
//! pas utilisé car il ne permet pas de shutdown borné.

use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Budget total sous-processus — couvre compile cold-cache (target_dir isolé, full build
/// `charting-transport` + deps ~45-90 s VM aarch64) + run (<1 s warm) + teardown. 180 s
/// = 2× marge worst-case cold vs 0.2 s warm. Tout hang busy-loop (zombie historique à
/// 98.8 % CPU indéterminé) serait détecté largement sous ce seuil.
const TIMEOUT_SECS: u64 = 180;
/// Compte cible ; la sous-suite ne doit rien filter out silencieusement.
const EXPECTED_PASSES: &str = "15 passed";

/// Budget court dédié couverture kill-path (§13.1 E-8) — 2 s est déterministiquement
/// < sleep 60, donc le kill DOIT firer avant fin naturelle du child.
#[cfg(target_os = "linux")]
const KILL_PATH_BUDGET_SECS: u64 = 2;

/// Helper commun §13.1 : spawn `cmd`, poll `try_wait` à 100 ms jusqu'à budget, kill si
/// dépassé, puis `wait_with_output`. Retourne `(Output, Duration, was_killed)`.
///
/// Partagé entre `mock_backend_lib_tests_complete_without_hang` (exit success attendu)
/// et `killer_thread_kills_hanging_subprocess` (E-8 kill forcé attendu). DRY : élimine
/// la duplication du pattern spawn/poll/kill/wait entre les deux tests.
///
/// Contrat de poll : busy-poll est borné par `budget_secs` (`budget_secs × 10` itérations
/// de 100 ms). Au-delà, `Child::kill` est appelé puis `wait_with_output` draine pipes +
/// reap. Sleep 100 ms est un compromis responsivité (kill déclenche dans ~100 ms après
/// budget) vs overhead CPU (< 0.01 % à 10 Hz).
///
/// Pas de thread killer séparé : `try_wait` non-bloquant sur main thread suffit pour
/// la portabilité (aucun futex / condvar cross-thread) et évite la course que le thread
/// killer early-return voyait (bug découvert E-8 initial : main `take`-ait la mutex
/// avant que killer observe le child, killer exit au premier poll mutex=None).
fn run_with_kill_budget(mut cmd: Command, budget_secs: u64) -> (Output, Duration, bool) {
    let start = Instant::now();
    let mut child: Child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sous-processus — PATH ou binaire absent (WHY : test inerte)");

    let deadline = Duration::from_secs(budget_secs);
    let poll_interval = Duration::from_millis(100);
    let mut was_killed = false;

    // Poll `try_wait` jusqu'à exit naturel ou dépassement budget.
    loop {
        match child.try_wait() {
            Ok(Some(_status)) => break,
            Ok(None) => {
                if start.elapsed() >= deadline {
                    // Budget dépassé — kill le child. `kill` retourne Err si déjà exit
                    // (race try_wait ↔ exit naturel concurrent) — ignoré, la prochaine
                    // boucle try_wait observera Some(status) et sortira.
                    let _ = child.kill();
                    was_killed = true;
                    break;
                }
                thread::sleep(poll_interval);
            }
            Err(e) => panic!("try_wait erreur OS : {e} (child PID disparu ?)"),
        }
    }

    let output = child
        .wait_with_output()
        .expect("wait_with_output a échoué (WHY : child PID disparu, OS interaction dégradée)");
    let elapsed = start.elapsed();
    (output, elapsed, was_killed)
}

#[test]
fn mock_backend_lib_tests_complete_without_hang() {
    // PID-suffixé : isolation cross-run sur CI parallèle (plusieurs runners peuvent
    // invoquer simultanément ce test). `tempfile` hors workspace deps — pattern PID
    // trivial + déterministe (R7 IMP-F). Cleanup best-effort en fin de fonction.
    let target_dir =
        std::env::temp_dir().join(format!("zero-io-smoke-target-{}", std::process::id()));
    // Kill-path couvert par `killer_thread_kills_hanging_subprocess` ci-dessous —
    // sous-processus `sleep 60` avec budget 2 s, exerce la logique `Child::kill`
    // déterministiquement. DRY factorisé dans `run_with_kill_budget`.
    let mut cmd = Command::new(env!("CARGO"));
    cmd.args([
        "test",
        "-p",
        env!("CARGO_PKG_NAME"),
        "--lib",
        "mock_backend",
        "--",
        "--test-threads=4",
    ])
    .env("CARGO_BUILD_JOBS", "2")
    .env("CARGO_TARGET_DIR", &target_dir);

    let (output, elapsed, was_killed) = run_with_kill_budget(cmd, TIMEOUT_SECS);

    assert!(
        !was_killed,
        "mock_backend lib tests ont été tués par le killer (budget {TIMEOUT_SECS} s dépassé) → hang suspecté"
    );
    assert!(
        elapsed < Duration::from_secs(TIMEOUT_SECS),
        "mock_backend lib tests ont dépassé le budget {TIMEOUT_SECS} s : elapsed {elapsed:?} → hang suspecté"
    );
    assert!(
        output.status.success(),
        "mock_backend lib tests ont échoué (elapsed {:?}, exit {:?}) : stderr={}",
        elapsed,
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    // R7 IMP-D : rejette faux positifs du `contains("15 passed")` naïf ("115 passed",
    // "test result: FAILED. 15 passed; 1 failed"). Multi-substring AND sans regex-dep :
    // "test result: ok." + "passed; 0 failed" = signature libtest summary exacte.
    assert!(
        stdout.contains("test result: ok.") && stdout.contains("passed; 0 failed"),
        "mock_backend summary libtest non conforme (attendu 'test result: ok. ... passed; 0 failed') : stdout={stdout}"
    );
    // EXPECTED_PASSES pin : drift-detection (R7 IMP-C) — détecte ajout/retrait
    // silencieux de tests mock_backend. Rebaseline manuel si compte bougé.
    assert!(
        stdout.contains(EXPECTED_PASSES),
        "mock_backend n'a pas produit '{EXPECTED_PASSES}' : stdout={stdout}"
    );
    // ps-check inline non nécessaire : `wait_with_output` bloque jusqu'à EOF des pipes
    // stdout/stderr + reap du child PID. L'OS garantit la libération du slot process ;
    // tout sous-binaire test spawné par cargo est reapé par sa propre cargo-runner
    // avant que cargo lui-même exit. Si un zombie reste, il serait dans le target_dir
    // isolé (pas contamination des autres tests parent).

    // §13.1 E-7 : nettoyage best-effort du target_dir isolé pour éviter l'accumulation
    // disque inter-runs (~400 Mo de deps buildés par run cold-cache). Ignore errors —
    // test déjà passé, les garbage-collectors OS/tmp absorberaient tout résidu.
    std::fs::remove_dir_all(&target_dir).ok();
}

/// §13.1 E-8 : couverture kill-path via sous-processus `sleep 60` + budget 2 s.
///
/// Le kill DOIT firer déterministiquement avant fin naturelle du sleep (2 s ≪ 60 s).
/// Assertions :
/// 1. `was_killed == true` — budget dépassé, kill appelé.
/// 2. `output.status.success() == false` — killed = non-success (SIGKILL ≠ exit 0).
/// 3. `elapsed < 30 s` — borne supérieure large vs 60 s sleep complet ; si on atteint
///    30 s le kill-path a une logique défaillante.
///
/// Linux-only : dépend du binaire POSIX `sleep`. macOS coreutils + Windows n'ont pas
/// `/usr/bin/sleep` identique (Windows ~= `timeout` syntax différente). Cross-platform
/// §172a foundations (project guidelines §0.2.1) non-requis ici : le test exerce `Child::kill`
/// API portable via un driver Linux-only, pas la portabilité du kill lui-même.
#[test]
#[cfg(target_os = "linux")]
fn killer_thread_kills_hanging_subprocess() {
    let mut cmd = Command::new("sleep");
    cmd.arg("60");
    let (output, elapsed, was_killed) = run_with_kill_budget(cmd, KILL_PATH_BUDGET_SECS);

    assert!(
        was_killed,
        "sleep 60 aurait dû dépasser le budget {KILL_PATH_BUDGET_SECS} s — kill-path non exercé"
    );
    assert!(
        !output.status.success(),
        "sleep 60 n'a pas été tué malgré was_killed=true (exit {:?}, elapsed {:?})",
        output.status.code(),
        elapsed
    );
    assert!(
        elapsed < Duration::from_secs(30),
        "kill-path trop lent ({elapsed:?}) — logique défaillante vs 60 s sleep"
    );
}
