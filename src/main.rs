use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use xray::capability::{self, Capabilities};
use xray::policy::{self, Policy};
use xray::{diff, parse, reach, report, sarif};

const MAX_SETTINGS_FILE: u64 = 1 << 20;

/// Report what a new version of a binary can do that the old one could not.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Compare two versions of an ELF binary or shared library.
    ///
    /// Exit status: 0 nothing fails, 1 something fails the policy or
    /// `--fail-on`, 2 the comparison could not run.
    Diff {
        old: PathBuf,
        new: PathBuf,
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
        /// List everything removed as build noise.
        #[arg(long)]
        verbose: bool,
        /// Use this capability file instead of the built-in one.
        #[arg(long)]
        capabilities: Option<PathBuf>,
        /// Refuse input files larger than this many MiB.
        #[arg(long, default_value_t = 512)]
        max_size: u64,
        /// Report build noise too, to measure what the filter removes.
        #[arg(long)]
        no_noise_filter: bool,
        /// Fail on anything this policy file does not cover.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Fail on new findings of these capabilities.
        #[arg(long, value_delimiter = ',')]
        fail_on: Vec<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
    /// `accept` lines for whatever fails, with reasons to fill in.
    Accept,
}

/// Read a regular file of at most `limit` bytes. Inputs are never executed.
fn read(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let name = report::printable(&path.display().to_string());
    let fail = |e: std::io::Error| format!("{name}: {e}");
    // Checked before opening: opening a FIFO would block.
    if !std::fs::metadata(path).map_err(fail)?.is_file() {
        return Err(format!("{name}: not a regular file"));
    }
    let mut data = Vec::new();
    std::fs::File::open(path)
        .map_err(fail)?
        .take(limit.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(fail)?;
    if data.len() as u64 > limit {
        return Err(format!("{name}: larger than the {limit} byte limit"));
    }
    Ok(data)
}

fn read_text(path: &Path) -> Result<String, String> {
    String::from_utf8(read(path, MAX_SETTINGS_FILE)?).map_err(|_| {
        format!(
            "{}: not UTF-8",
            report::printable(&path.display().to_string())
        )
    })
}

/// The output, and whether something in it fails the run.
fn run(cli: Cli) -> Result<(String, bool), String> {
    let Command::Diff {
        old,
        new,
        format,
        verbose,
        capabilities,
        max_size,
        policy,
        fail_on,
        no_noise_filter,
    } = cli.command;
    let table = match capabilities {
        Some(path) => read_text(&path)?,
        None => capability::DEFAULT.to_owned(),
    };
    let table = Capabilities::parse(&table)?;
    if let Some(unknown) = fail_on.iter().find(|name| !table.has(name)) {
        return Err(format!(
            "unknown capability: {}",
            report::printable(unknown)
        ));
    }
    let policy = policy
        .map(|path| Policy::parse(&read_text(&path)?, &table))
        .transpose()?;
    let limit = max_size.saturating_mul(1 << 20);
    let named = |path: &Path, e: parse::ParseError| {
        format!("{}: {e}", report::printable(&path.display().to_string()))
    };
    let old_data = read(&old, limit)?;
    let before = parse::parse(&old_data).map_err(|e| named(&old, e))?;
    let data = read(&new, limit)?;
    let after = parse::parse(&data).map_err(|e| named(&new, e))?;
    let mut result = diff::compare(&before, &after, &table, !no_noise_filter);
    diff::locate(&mut result, !no_noise_filter, |targets| {
        parse::trace(&data, targets)
    })
    .map_err(|e| named(&new, e))?;
    let wanted = reach::candidates(&before, &after, &table);
    if !wanted.is_empty() {
        let was = parse::reach(&old_data, &wanted, None).map_err(|e| named(&old, e))?;
        let now = parse::reach(&data, &wanted, Some(&was)).map_err(|e| named(&new, e))?;
        reach::apply(&mut result, &after, &table, &was, &now);
    }
    policy::apply(&mut result, policy.as_ref(), &fail_on);
    let output = match format {
        Format::Text => report::text(&result, verbose),
        Format::Json => report::json(&result, verbose) + "\n",
        Format::Accept => policy::suggest(&result),
        Format::Sarif => sarif::sarif(&result, &old.to_string_lossy(), &new.to_string_lossy()),
    };
    Ok((output, result.failures() > 0))
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok((output, failed)) => match std::io::stdout().write_all(output.as_bytes()) {
            Ok(()) => ExitCode::from(u8::from(failed)),
            // A reader such as `head` closing early does not change the result.
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                ExitCode::from(u8::from(failed))
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(2)
            }
        },
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}
