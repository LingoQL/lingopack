//! Reproducible local benchmark harness, statistics, and report comparison.
//! Results are recorded only from real subprocess executions.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use lingopack_core::{LingoPackError, Result, VERSION};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MachineInfo {
    pub model: String,
    pub cpu: String,
    pub cpu_count: usize,
    pub memory_bytes: Option<u64>,
    pub os: String,
    pub kernel: String,
    pub architecture: String,
    pub harness_version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RunSpec {
    pub tool: String,
    pub tool_version: String,
    pub fixture: String,
    pub category: String,
    pub mode: String,
    pub run: u32,
    pub program: String,
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// Directory whose size is reported as artifact size after the run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_path: Option<PathBuf>,
    /// Optional path for captured combined stdout/stderr.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_hit_rate: Option<f64>,
}

fn default_timeout() -> u64 {
    1800
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Sample {
    pub tool: String,
    pub tool_version: String,
    pub fixture: String,
    pub category: String,
    pub mode: String,
    pub run: u32,
    pub wall_ms: u64,
    pub max_rss_kb: Option<u64>,
    pub user_cpu_ms: Option<u64>,
    pub success: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub artifact_bytes: u64,
    pub cache_hit_rate: Option<f64>,
    pub log_path: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Summary {
    pub tool: String,
    pub fixture: String,
    pub category: String,
    pub mode: String,
    pub runs: usize,
    pub successes: usize,
    pub median_ms: f64,
    pub min_ms: u64,
    pub max_ms: u64,
    pub mean_ms: f64,
    pub stddev_ms: f64,
    pub median_rss_kb: Option<f64>,
    pub median_user_cpu_ms: Option<f64>,
    pub median_artifact_bytes: f64,
    pub median_cache_hit_rate: Option<f64>,
    pub success_rate: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BenchmarkReport {
    pub schema_version: u32,
    pub generated_at: String,
    pub machine: MachineInfo,
    pub environment_notes: Vec<String>,
    pub samples: Vec<Sample>,
    pub summaries: Vec<Summary>,
}

pub fn machine_info() -> MachineInfo {
    let model = command_trim("sysctl", &["-n", "hw.model"])
        .or_else(|| command_trim("uname", &["-m"]))
        .unwrap_or_else(|| "unknown".into());
    let cpu = command_trim("sysctl", &["-n", "machdep.cpu.brand_string"])
        .or_else(|| {
            command_trim(
                "sh",
                &["-c", "grep -m1 'model name' /proc/cpuinfo | cut -d: -f2"],
            )
        })
        .unwrap_or_else(|| "unknown".into());
    let memory_bytes = command_trim("sysctl", &["-n", "hw.memsize"])
        .and_then(|s| s.parse().ok())
        .or_else(|| {
            fs::read_to_string("/proc/meminfo").ok().and_then(|t| {
                t.lines()
                    .find(|l| l.starts_with("MemTotal:"))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|v| v.parse::<u64>().ok())
                    .map(|kb| kb * 1024)
            })
        });
    MachineInfo {
        model,
        cpu,
        cpu_count: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(0),
        memory_bytes,
        os: command_trim("uname", &["-s"]).unwrap_or_else(|| std::env::consts::OS.into()),
        kernel: command_trim("uname", &["-r"]).unwrap_or_else(|| "unknown".into()),
        architecture: std::env::consts::ARCH.into(),
        harness_version: VERSION.into(),
    }
}

fn command_trim(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn directory_size(path: &Path) -> u64 {
    if path.is_file() {
        return fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    }
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() && !ft.is_symlink() {
                stack.push(entry.path());
            } else if ft.is_file() {
                total += entry.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
    }
    total
}

fn parse_time_file(text: &str) -> (Option<u64>, Option<u64>) {
    // Linux `/usr/bin/time -v`: "Maximum resident set size (kbytes): N", "User time (seconds): S".
    // macOS `/usr/bin/time -l`: "N  maximum resident set size", "S  user".
    let mut rss = None;
    let mut user_ms = None;
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        let words: Vec<&str> = lower.split_whitespace().collect();
        if lower.contains("maximum resident set size") {
            if let Some(value) = words.iter().find_map(|w| {
                w.trim_matches(|c: char| !c.is_ascii_digit())
                    .parse::<u64>()
                    .ok()
            }) {
                rss = Some(if lower.contains("(kbytes)") {
                    value
                } else {
                    value / 1024
                });
            }
        }
        if lower.contains("user time")
            || lower.trim_end().ends_with(" user")
            || lower.contains("user time (seconds)")
        {
            for word in &words {
                if let Ok(seconds) = word.parse::<f64>() {
                    user_ms = Some((seconds * 1000.0).round() as u64);
                    break;
                }
            }
            if lower.contains("(seconds)") && user_ms.is_none() {
                if let Some(value) = lower
                    .split(':')
                    .next_back()
                    .and_then(|v| v.trim().parse::<f64>().ok())
                {
                    user_ms = Some((value * 1000.0).round() as u64);
                }
            }
        }
        if lower.trim_end().ends_with(" user") {
            if let Some(value) = words.first().and_then(|w| w.parse::<f64>().ok()) {
                user_ms = Some((value * 1000.0).round() as u64);
            }
        }
    }
    (rss, user_ms)
}

/// Execute one benchmark command and measure it. Output is written to the log
/// path when provided. `/usr/bin/time` supplies peak RSS and user CPU time.
pub fn execute_case(spec: &RunSpec, cwd: &Path) -> Sample {
    let started = Instant::now();
    let mut preexisting_log = None;
    let log_path = spec.log_path.clone().unwrap_or_else(|| {
        let path = std::env::temp_dir().join(format!("lingopack-bench-{}.log", uuid_like()));
        preexisting_log = Some(path.clone());
        path
    });
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let time_file = std::env::temp_dir().join(format!("lingopack-bench-time-{}.txt", uuid_like()));
    let time_program = Path::new("/usr/bin/time");
    let mut command = if time_program.is_file() {
        let mut c = Command::new(time_program);
        if cfg!(target_os = "macos") {
            c.arg("-l");
        } else {
            c.arg("-v");
        }
        c.arg("-o")
            .arg(&time_file)
            .arg(&spec.program)
            .args(&spec.args);
        c
    } else {
        let mut c = Command::new(&spec.program);
        c.args(&spec.args);
        c
    };
    command.current_dir(cwd).env_clear();
    // Keep a minimal host environment for tool discovery and user-level caches resolved by the harness.
    for key in ["PATH", "HOME", "USER", "TMPDIR", "LANG", "LC_ALL"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    for (key, value) in &spec.env {
        command.env(key, value);
    }
    let log = match fs::File::create(&log_path) {
        Ok(file) => file,
        Err(_) => {
            return Sample {
                tool: spec.tool.clone(),
                tool_version: spec.tool_version.clone(),
                fixture: spec.fixture.clone(),
                category: spec.category.clone(),
                mode: spec.mode.clone(),
                run: spec.run,
                wall_ms: started.elapsed().as_millis() as u64,
                max_rss_kb: None,
                user_cpu_ms: None,
                success: false,
                exit_code: None,
                timed_out: false,
                artifact_bytes: 0,
                cache_hit_rate: spec.cache_hit_rate,
                log_path: Some(log_path.to_string_lossy().to_string()),
            };
        }
    };
    let log_err = match log.try_clone() {
        Ok(file) => file,
        Err(_) => {
            return Sample {
                tool: spec.tool.clone(),
                tool_version: spec.tool_version.clone(),
                fixture: spec.fixture.clone(),
                category: spec.category.clone(),
                mode: spec.mode.clone(),
                run: spec.run,
                wall_ms: 0,
                max_rss_kb: None,
                user_cpu_ms: None,
                success: false,
                exit_code: None,
                timed_out: false,
                artifact_bytes: 0,
                cache_hit_rate: spec.cache_hit_rate,
                log_path: Some(log_path.to_string_lossy().to_string()),
            }
        }
    };
    command
        .stdout(std::process::Stdio::from(log))
        .stderr(std::process::Stdio::from(log_err));
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            let _ = fs::write(
                &log_path,
                format!("failed to spawn {}: {error}\n", spec.program),
            );
            return Sample {
                tool: spec.tool.clone(),
                tool_version: spec.tool_version.clone(),
                fixture: spec.fixture.clone(),
                category: spec.category.clone(),
                mode: spec.mode.clone(),
                run: spec.run,
                wall_ms: started.elapsed().as_millis() as u64,
                max_rss_kb: None,
                user_cpu_ms: None,
                success: false,
                exit_code: None,
                timed_out: false,
                artifact_bytes: 0,
                cache_hit_rate: spec.cache_hit_rate,
                log_path: Some(log_path.to_string_lossy().to_string()),
            };
        }
    };
    let deadline = started + std::time::Duration::from_secs(spec.timeout_secs.max(1));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(_) => break None,
        }
    };
    let wall_ms = started.elapsed().as_millis() as u64;
    let exit_code = status.and_then(|s| s.code());
    let (max_rss_kb, user_cpu_ms) = fs::read_to_string(&time_file)
        .map(|text| parse_time_file(&text))
        .unwrap_or((None, None));
    let _ = fs::remove_file(&time_file);
    let artifact_bytes = spec
        .artifact_path
        .as_ref()
        .map(|path| {
            let artifact_path = if path.is_absolute() {
                path.clone()
            } else {
                cwd.join(path)
            };
            directory_size(&artifact_path)
        })
        .unwrap_or(0);
    if let Some(path) = preexisting_log {
        let _ = fs::remove_file(path);
    }
    Sample {
        tool: spec.tool.clone(),
        tool_version: spec.tool_version.clone(),
        fixture: spec.fixture.clone(),
        category: spec.category.clone(),
        mode: spec.mode.clone(),
        run: spec.run,
        wall_ms,
        max_rss_kb,
        user_cpu_ms,
        success: exit_code == Some(0) && !timed_out,
        exit_code,
        timed_out,
        artifact_bytes,
        cache_hit_rate: spec.cache_hit_rate,
        log_path: Some(log_path.to_string_lossy().to_string()),
    }
}

fn uuid_like() -> String {
    format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    )
}

fn median(values: &mut [f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        (values[mid - 1] + values[mid]) / 2.0
    }
}

pub fn summarize(samples: &[Sample]) -> Vec<Summary> {
    let mut groups: BTreeMap<(String, String, String, String), Vec<&Sample>> = BTreeMap::new();
    for sample in samples {
        groups
            .entry((
                sample.tool.clone(),
                sample.fixture.clone(),
                sample.category.clone(),
                sample.mode.clone(),
            ))
            .or_default()
            .push(sample);
    }
    let mut out = Vec::new();
    for ((tool, fixture, category, mode), group) in groups {
        let successes: Vec<&Sample> = group.iter().copied().filter(|s| s.success).collect();
        let mut walls: Vec<f64> = successes.iter().map(|s| s.wall_ms as f64).collect();
        let successful = !successes.is_empty();
        let median_ms = if successful { median(&mut walls) } else { 0.0 };
        let mean_ms = if successful {
            walls.iter().sum::<f64>() / walls.len() as f64
        } else {
            0.0
        };
        let stddev_ms = if successful && walls.len() > 1 {
            (walls.iter().map(|v| (v - mean_ms).powi(2)).sum::<f64>() / (walls.len() as f64 - 1.0))
                .sqrt()
        } else {
            0.0
        };
        let mut rss: Vec<f64> = successes
            .iter()
            .filter_map(|s| s.max_rss_kb.map(|v| v as f64))
            .collect();
        let median_rss_kb = if rss.is_empty() {
            None
        } else {
            Some(median(&mut rss))
        };
        let mut cpu: Vec<f64> = successes
            .iter()
            .filter_map(|s| s.user_cpu_ms.map(|v| v as f64))
            .collect();
        let median_user_cpu_ms = if cpu.is_empty() {
            None
        } else {
            Some(median(&mut cpu))
        };
        let mut sizes: Vec<f64> = successes.iter().map(|s| s.artifact_bytes as f64).collect();
        let median_artifact_bytes = if sizes.is_empty() {
            0.0
        } else {
            median(&mut sizes)
        };
        let mut hit: Vec<f64> = successes.iter().filter_map(|s| s.cache_hit_rate).collect();
        let median_cache_hit_rate = if hit.is_empty() {
            None
        } else {
            Some(median(&mut hit))
        };
        out.push(Summary {
            tool,
            fixture,
            category,
            mode,
            runs: group.len(),
            successes: successes.len(),
            median_ms,
            min_ms: successes.iter().map(|s| s.wall_ms).min().unwrap_or(0),
            max_ms: successes.iter().map(|s| s.wall_ms).max().unwrap_or(0),
            mean_ms,
            stddev_ms,
            median_rss_kb,
            median_user_cpu_ms,
            median_artifact_bytes,
            median_cache_hit_rate,
            success_rate: successes.len() as f64 / group.len().max(1) as f64,
        });
    }
    out
}

pub fn report_from_samples(
    samples: Vec<Sample>,
    environment_notes: Vec<String>,
) -> BenchmarkReport {
    let summaries = summarize(&samples);
    BenchmarkReport {
        schema_version: 1,
        generated_at: chrono::Utc::now().to_rfc3339(),
        machine: machine_info(),
        environment_notes,
        samples,
        summaries,
    }
}

pub fn save_report(report: &BenchmarkReport, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, serde_json::to_vec_pretty(report)?)?;
    Ok(())
}

pub fn load_report(path: &Path) -> Result<BenchmarkReport> {
    let bytes = fs::read(path).map_err(|e| {
        LingoPackError::InvalidInput(format!(
            "cannot read benchmark report {}: {e}",
            path.display()
        ))
    })?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Compare median wall time of baseline vs candidate (candidate/baseline ratio;
/// lower is faster for candidate).
pub fn compare_medians(
    baseline: &BenchmarkReport,
    candidate: &BenchmarkReport,
) -> Vec<(String, String, String, f64, f64, f64)> {
    let mut out = Vec::new();
    for base in &baseline.summaries {
        if let Some(cand) = candidate
            .summaries
            .iter()
            .find(|c| c.fixture == base.fixture && c.mode == base.mode && c.tool == "lingopack")
        {
            if base.median_ms > 0.0 {
                out.push((
                    base.fixture.clone(),
                    base.mode.clone(),
                    base.tool.clone(),
                    base.median_ms,
                    cand.median_ms,
                    cand.median_ms / base.median_ms,
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statistics_are_computed_from_samples() {
        let sample = |ms: u64, rss: u64| Sample {
            tool: "t".into(),
            tool_version: "1".into(),
            fixture: "f".into(),
            category: "c".into(),
            mode: "cold".into(),
            run: 1,
            wall_ms: ms,
            max_rss_kb: Some(rss),
            user_cpu_ms: Some(10),
            success: true,
            exit_code: Some(0),
            timed_out: false,
            artifact_bytes: 100,
            cache_hit_rate: None,
            log_path: None,
        };
        let samples = vec![sample(100, 10), sample(300, 30), sample(200, 20)];
        let summaries = summarize(&samples);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].median_ms, 200.0);
        assert_eq!(summaries[0].min_ms, 100);
        assert_eq!(summaries[0].max_ms, 300);
        assert_eq!(summaries[0].median_rss_kb, Some(20.0));
        assert_eq!(summaries[0].success_rate, 1.0);
    }

    #[test]
    fn failing_samples_count_against_success_rate() {
        let mut failing = Sample {
            tool: "t".into(),
            tool_version: "1".into(),
            fixture: "f".into(),
            category: "c".into(),
            mode: "cold".into(),
            run: 2,
            wall_ms: 50,
            max_rss_kb: None,
            user_cpu_ms: None,
            success: false,
            exit_code: Some(1),
            timed_out: false,
            artifact_bytes: 0,
            cache_hit_rate: None,
            log_path: None,
        };
        let ok = Sample {
            success: true,
            wall_ms: 100,
            run: 1,
            exit_code: Some(0),
            ..failing.clone()
        };
        failing.success = false;
        let summaries = summarize(&[ok, failing]);
        assert_eq!(summaries[0].successes, 1);
        assert_eq!(summaries[0].success_rate, 0.5);
    }

    #[test]
    fn parses_linux_and_macos_time_formats() {
        let linux = "\tMaximum resident set size (kbytes): 12345\n\tUser time (seconds): 1.50\n";
        assert_eq!(parse_time_file(linux), (Some(12345), Some(1500)));
        let mac = "        1000000  maximum resident set size\n        0.42  user\n";
        assert_eq!(parse_time_file(mac), (Some(976), Some(420)));
    }
}
