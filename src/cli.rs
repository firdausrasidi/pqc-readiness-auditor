//! Command-line interface and dispatch.

use crate::model::FileKind;
use crate::report;
use crate::rules;
use crate::scan::{self, ScanOptions};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "pqc-audit",
    version,
    about = "Read-only post-quantum readiness auditor for PHP, Rust, and TLS configuration"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan PHP and/or Rust source code (read-only)
    Scan {
        /// Directory or file to scan
        path: PathBuf,
        #[command(flatten)]
        common: Common,
        /// Language to scan
        #[arg(long, value_enum, default_value_t = Language::All)]
        language: Language,
        /// Also scan TLS configuration files under the scan root
        #[arg(long)]
        include_config: bool,
    },
    /// Audit TLS configuration files (read-only)
    Config {
        /// Directory or file to scan
        path: PathBuf,
        #[command(flatten)]
        common: Common,
    },
    /// List bundled detection rules
    Rules {
        #[command(subcommand)]
        command: RulesCommand,
    },
    /// Show scanner and rule catalogue versions
    Version,
}

#[derive(Subcommand)]
enum RulesCommand {
    /// Print the bundled rule catalogue
    List,
}

#[derive(Args)]
struct Common {
    /// Output format
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Write the report to this path instead of stdout
    #[arg(long)]
    output: Option<PathBuf>,
    /// Exclude paths matching this glob (repeatable)
    #[arg(long)]
    exclude: Vec<String>,
    /// Maximum file size to read, in bytes
    #[arg(long, default_value_t = 1_048_576)]
    max_file_size: u64,
    /// Accepted for compatibility; local scans never use the network
    #[arg(long)]
    no_network: bool,
    /// Suppress the text report on stdout
    #[arg(long)]
    quiet: bool,
    /// List every scanned file on stderr
    #[arg(long)]
    verbose: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum Language {
    Php,
    Rust,
    All,
}

impl Language {
    fn kinds(self) -> Vec<FileKind> {
        match self {
            Language::Php => vec![FileKind::Php],
            Language::Rust => vec![FileKind::Rust, FileKind::Cargo],
            Language::All => vec![FileKind::Php, FileKind::Rust, FileKind::Cargo],
        }
    }
}

pub fn run() -> Result<u8, String> {
    let cli = Cli::parse();
    match cli.command {
        Command::Version => {
            println!("{} {}", rules::TOOL_NAME, env!("CARGO_PKG_VERSION"));
            println!("rules {}", rules::RULES_VERSION);
            Ok(0)
        }
        Command::Rules {
            command: RulesCommand::List,
        } => {
            print!("{}", rules::catalogue_table()?);
            Ok(0)
        }
        Command::Scan {
            path,
            common,
            language,
            include_config,
        } => {
            let mut kinds = language.kinds();
            if include_config && !kinds.contains(&FileKind::Config) {
                kinds.push(FileKind::Config);
            }
            execute(path, common, kinds)
        }
        Command::Config { path, common } => execute(path, common, vec![FileKind::Config]),
    }
}

fn execute(path: PathBuf, common: Common, kinds: Vec<FileKind>) -> Result<u8, String> {
    let _ = common.no_network;
    let options = ScanOptions {
        root: path,
        kinds,
        excludes: common.exclude,
        max_file_size: common.max_file_size,
        verbose: common.verbose,
    };
    let report = scan::run(&options)?;
    let rendered = match common.format {
        Format::Text => report::render_text(&report),
        Format::Json => report::render_json(&report)?,
    };

    match &common.output {
        Some(path) => {
            std::fs::write(path, &rendered)
                .map_err(|e| format!("cannot write report to {}: {e}", path.display()))?;
            if !common.quiet {
                eprintln!("report written to {}", path.display());
            }
        }
        None if !(common.quiet && matches!(common.format, Format::Text)) => print!("{rendered}"),
        None => {}
    }

    Ok(report::exit_code(&report))
}
