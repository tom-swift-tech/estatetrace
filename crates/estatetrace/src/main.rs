mod api;
mod backup;
mod estate;
mod network;
mod profile;
mod scan;
mod scheduler;
mod state;
mod static_files;
mod theme;
mod xlsx;

use anyhow::Result;
use clap::{Parser, Subcommand};
use state::AppState;
use std::net::SocketAddr;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "estatetrace", about = "EstateTrace local Azure operations dashboard")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run the local web service (default).
    Serve {
        #[arg(long, default_value = "127.0.0.1:8787")]
        bind: String,
        #[arg(long)]
        open: bool,
        /// Serve from this profile directory instead of the per-user default (for trials and
        /// smoke tests that must not migrate the operator's real profile).
        #[arg(long)]
        profile: Option<std::path::PathBuf>,
    },
    /// Run a manual inventory scan using the shared collector.
    Scan,
    /// Scan the Azure tenant for publicly exposable resources and test resource-level ACLs.
    NetworkScan {
        /// Scan only explicitly tracked subscriptions instead of all accessible tenant subscriptions.
        #[arg(long)]
        tracked_only: bool,
        /// Include Visual Studio, Developer/DevTest, and Pay-As-You-Go subscriptions (excluded by default).
        #[arg(long)]
        include_dev_and_payg: bool,
    },
    /// Create a consistent backup archive.
    Backup {
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// Restore a backup into a profile directory (secrets must be reconnected).
    Restore {
        #[arg(long)]
        archive: std::path::PathBuf,
        #[arg(long)]
        profile: Option<std::path::PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("estatetrace=info".parse()?))
        .init();

    let cli = Cli::parse();
    match cli.command.unwrap_or(Commands::Serve {
        bind: "127.0.0.1:8787".into(),
        open: true,
        profile: None,
    }) {
        Commands::Serve {
            bind,
            open,
            profile,
        } => {
            let addr: SocketAddr = bind.parse()?;
            if !addr.ip().is_loopback() {
                anyhow::bail!(
                    "EstateTrace local MVP must bind to loopback only (127.0.0.1 or ::1); got {addr}"
                );
            }
            let mut state = match profile {
                Some(dir) => AppState::bootstrap_in(dir).await?,
                None => AppState::bootstrap().await?,
            };
            state.bind_port = Some(addr.port());
            scheduler::start(state.clone());
            let app = api::router(state.clone());
            tracing::info!("EstateTrace listening on http://{addr}");
            if open {
                let url = format!("http://{addr}/");
                let _ = open::that(&url);
            }
            let listener = tokio::net::TcpListener::bind(addr).await?;
            axum::serve(listener, app).await?;
        }
        Commands::Scan => {
            let state = AppState::bootstrap().await?;
            scan::run_scan(&state).await?;
        }
        Commands::NetworkScan {
            tracked_only,
            include_dev_and_payg,
        } => {
            let state = AppState::bootstrap().await?;
            let summary =
                network::run_network_exposure_scan(&state, !tracked_only, include_dev_and_payg)
                    .await?;
            println!(
                "network scan {} complete: {} subscriptions ({} VS/dev/PAYG excluded), {} resources ({} failing, {} passing, {} unknown)",
                summary.scan_id,
                summary.subscriptions_scanned,
                summary.subscriptions_excluded_dev_payg,
                summary.resources_scanned,
                summary.failing,
                summary.passing,
                summary.unknown
            );
        }
        Commands::Backup { out } => {
            let state = AppState::bootstrap().await?;
            let dest = out.unwrap_or_else(|| {
                state.profile.join(format!(
                    "backups/estatetrace-backup-{}.zip",
                    chrono::Utc::now().format("%Y%m%dT%H%M%SZ")
                ))
            });
            backup::create_backup_with_pool(&state.pool, &state.profile, &dest).await?;
            println!("backup written to {}", dest.display());
        }
        Commands::Restore { archive, profile } => {
            let dest = match profile {
                Some(p) => p,
                None => profile::profile_dir()?,
            };
            backup::restore_backup(&archive, &dest)?;
            println!(
                "restored into {}. Reconnect ServiceNow and chat credentials.",
                dest.display()
            );
        }
    }
    Ok(())
}

/// Minimal opener without extra crate dependency issues on Windows.
mod open {
    pub fn that(url: &str) -> std::io::Result<()> {
        #[cfg(windows)]
        {
            std::process::Command::new("cmd")
                .args(["/C", "start", "", url])
                .spawn()
                .map(|_| ())
        }
        #[cfg(not(windows))]
        {
            let _ = url;
            Ok(())
        }
    }
}
