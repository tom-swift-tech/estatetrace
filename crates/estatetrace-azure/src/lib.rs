//! Azure discovery and Resource Graph collection via Azure CLI.

mod collector;
mod discovery;
mod network;

pub use collector::*;
pub use discovery::*;
pub use network::*;

#[cfg(test)]
mod diff_tests;

use anyhow::{anyhow, Context, Result};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::process::Command;
use tracing::warn;

pub async fn az_json<T: DeserializeOwned>(args: &[&str]) -> Result<T> {
    let az_python = if cfg!(windows) {
        std::env::var_os("PATH").and_then(|p| locate_az_python(&p, |f| f.is_file()))
    } else {
        None
    };
    let mut command = match build_az_invocation(az_python.as_deref(), cfg!(windows), args)? {
        AzInvocation::Direct { program, args } => {
            let mut command = Command::new(program);
            command.args(args);
            command
        }
        #[cfg(windows)]
        AzInvocation::CmdExe { command_line } => {
            // tokio's Command has an inherent `raw_arg` on Windows (no CommandExt needed).
            let mut command = Command::new("cmd.exe");
            command.arg("/D").arg("/S").arg("/C");
            command.raw_arg(command_line);
            command
        }
        #[cfg(not(windows))]
        AzInvocation::CmdExe { .. } => return Err(anyhow!("cmd.exe invocation is Windows-only")),
    };

    let output = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .context("failed to spawn Azure CLI (is `az` on PATH?)")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!("az {} failed: {stderr}", args.join(" ")));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.trim().is_empty() {
        return Err(anyhow!("az {} returned empty stdout", args.join(" ")));
    }
    serde_json::from_str(&stdout).with_context(|| format!("parse az output for {}", args.join(" ")))
}

pub async fn az_json_value(args: &[&str]) -> Result<Value> {
    az_json(args).await
}

pub async fn az_rest(uri: &str, method: &str, body: Option<&Value>) -> Result<Value> {
    let mut args = vec![
        "rest".to_string(),
        "--method".into(),
        method.into(),
        "--uri".into(),
        uri.into(),
        "-o".into(),
        "json".into(),
    ];
    if let Some(b) = body {
        args.push("--body".into());
        args.push(b.to_string());
    }
    let str_args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    match az_json_value(&str_args).await {
        Ok(v) => Ok(v),
        Err(e) => {
            warn!("az rest failed: {e}");
            Err(e)
        }
    }
}

/// Access token for ARM via Azure CLI (used when calling Resource Graph directly).
pub async fn arm_access_token() -> Result<String> {
    #[derive(serde::Deserialize)]
    struct Tok {
        #[serde(rename = "accessToken")]
        access_token: String,
    }
    let t: Tok = az_json(&[
        "account",
        "get-access-token",
        "--resource",
        "https://management.azure.com/",
        "-o",
        "json",
    ])
    .await?;
    Ok(t.access_token)
}

/// How to start Azure CLI.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AzInvocation {
    /// `CreateProcess`/`exec` with an argv: every arg is passed byte-identical.
    Direct { program: PathBuf, args: Vec<String> },
    /// One cmd.exe command line (az.cmd fallback). Args are cmd-quoted.
    CmdExe { command_line: String },
}

/// Find az's bundled interpreter from `PATH`.
///
/// Layout assumption (Microsoft's documented Windows MSI install, unverified on
/// this machine because az is not installed here):
/// `...\Microsoft SDKs\Azure\CLI2\wbin\az.cmd` is the launcher on `PATH`, and the
/// bundled interpreter sits one level up at `...\CLI2\python.exe`; `az.cmd` itself
/// runs `python.exe -IBm azure.cli %*`. We reproduce that call directly so no
/// cmd.exe (and no `%` expansion) is involved. When the layout is not found
/// (pip/other installs) the caller falls back to cmd.exe.
pub(crate) fn locate_az_python(path_var: &OsStr, is_file: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    std::env::split_paths(path_var).find_map(|dir| {
        if !is_file(&dir.join("az.cmd")) {
            return None;
        }
        let python = dir.parent()?.join("python.exe");
        is_file(&python).then_some(python)
    })
}

/// Build the process invocation for `az <args>`.
///
/// - Bundled python found: `python.exe -IBm azure.cli <args>` via argv, args untouched.
/// - Windows without it: cmd.exe fallback. cmd.exe expands `%VAR%` inside quotes and
///   there is no way to escape `%` on a `/C` command line, so any arg containing
///   `%` is refused with an error rather than altered (never doubled to `%%`).
/// - Elsewhere: plain `az <args>`.
pub(crate) fn build_az_invocation(
    az_python: Option<&Path>,
    windows: bool,
    args: &[&str],
) -> Result<AzInvocation> {
    let owned = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    if let Some(python) = az_python {
        let mut full = vec!["-IBm".to_string(), "azure.cli".to_string()];
        full.extend(owned(args));
        return Ok(AzInvocation::Direct { program: python.to_path_buf(), args: full });
    }
    if windows {
        return Ok(AzInvocation::CmdExe { command_line: windows_cmd_command_line("az.cmd", args)? });
    }
    Ok(AzInvocation::Direct { program: PathBuf::from("az"), args: owned(args) })
}

/// One cmd.exe command line. Arguments are quoted with cmd rules: internal
/// `"` becomes `""`. An arg containing `%` is refused (see `build_az_invocation`).
/// The program stays unquoted when it is a plain token, so `cmd /S /C` does not
/// strip the first and last quote of the whole line.
pub(crate) fn windows_cmd_command_line(program: &str, args: &[&str]) -> Result<String> {
    if let Some(bad) = args.iter().find(|a| a.contains('%')) {
        return Err(anyhow!(
            "refusing to pass an argument containing '%' through cmd.exe (it would be expanded): {bad}"
        ));
    }
    let mut parts = Vec::with_capacity(1 + args.len());
    parts.push(if cmd_needs_quotes(program) {
        cmd_quote(program)
    } else {
        program.to_string()
    });
    for arg in args {
        parts.push(cmd_quote(arg));
    }
    Ok(parts.join(" "))
}

fn cmd_needs_quotes(arg: &str) -> bool {
    arg.is_empty()
        || arg.chars().any(|c| {
            matches!(
                c,
                ' ' | '\t' | '"' | '&' | '|' | '<' | '>' | '^' | '(' | ')' | '@'
            )
        })
}

fn cmd_quote(arg: &str) -> String {
    let mut out = String::from("\"");
    for c in arg.chars() {
        match c {
            '"' => out.push_str("\"\""),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// L10: no `.unwrap()`, `.expect(` or `panic!(` in non-test code of this crate.
#[cfg(test)]
mod no_panic_tests {
    fn non_test(src: &str, marker: &str) -> String {
        src.split(marker).next().unwrap_or(src).to_string()
    }

    #[test]
    fn l10_no_unwrap_expect_or_panic_in_non_test_code() {
        let sources = [
            ("collector.rs", non_test(include_str!("collector.rs"), "#[cfg(test)]")),
            ("discovery.rs", non_test(include_str!("discovery.rs"), "#[cfg(test)]")),
            ("network.rs", non_test(include_str!("network.rs"), "#[cfg(test)]")),
            ("lib.rs", non_test(include_str!("lib.rs"), "/// L10: no")),
        ];
        for (name, src) in sources {
            for banned in [".unwrap()", ".expect(", "panic!("] {
                assert!(!src.contains(banned), "{name} contains {banned}");
            }
        }
    }
}

#[cfg(test)]
mod cmd_quote_tests {
    use super::*;

    /// True when every `|` sits inside a cmd quoted region. A pipe outside quotes
    /// would be a pipeline, not an argument.
    fn cmd_pipes_are_quoted(line: &str) -> bool {
        let mut quoted = false;
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '"' {
                if quoted && chars.peek() == Some(&'"') {
                    chars.next();
                } else {
                    quoted = !quoted;
                }
            } else if c == '|' && !quoted {
                return false;
            }
        }
        !quoted && line.matches('"').count().is_multiple_of(2)
    }

    /// Split a command line produced by `cmd_quote`. `""` is an escaped quote.
    fn cmd_parse(line: &str) -> Vec<String> {
        let mut args = Vec::new();
        let mut cur = String::new();
        let mut chars = line.chars().peekable();
        let mut quoted = false;
        while let Some(c) = chars.next() {
            if quoted {
                if c == '"' {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        cur.push('"');
                    } else {
                        quoted = false;
                    }
                } else {
                    cur.push(c);
                }
            } else if c == '"' {
                quoted = true;
            } else if c == ' ' {
                if !cur.is_empty() {
                    args.push(std::mem::take(&mut cur));
                }
            } else {
                cur.push(c);
            }
        }
        if !cur.is_empty() {
            args.push(cur);
        }
        args
    }

    #[test]
    fn resource_graph_body_round_trips_with_pipes_inside_quotes() {
        let body = r#"{"subscriptions":["abc"],"query":"Resources | where subscriptionId =~ 'abc' | project id","options":{"$top":1000}}"#;
        let args = ["rest", "--method", "post", "--uri", "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2021-03-01", "--body", body, "-o", "json"];
        let line = windows_cmd_command_line("az.cmd", &args).unwrap();
        assert!(cmd_pipes_are_quoted(&line), "{line}");
        assert!(!line.starts_with('"'), "cmd /S would strip a leading quote");
        let parsed = cmd_parse(&line);
        assert_eq!(parsed[0], "az.cmd");
        assert_eq!(&parsed[1..], &args);
    }

    #[test]
    fn m14_cmd_fallback_refuses_percent_and_never_doubles_it() {
        let err = windows_cmd_command_line("az.cmd", &["--query", "%PATH%"]).unwrap_err();
        assert!(err.to_string().contains("%PATH%"), "{err}");
        let err = build_az_invocation(None, true, &["rest", "--body", "100%"]).unwrap_err();
        assert!(err.to_string().contains("'%'"), "{err}");
    }

    #[test]
    fn m14_python_route_passes_args_byte_identical() {
        let python = PathBuf::from(r"C:\Program Files\Microsoft SDKs\Azure\CLI2\python.exe");
        let body = r#"{"q":"a | b","p":"%PATH%"}"#;
        let inv = build_az_invocation(Some(&python), true, &["rest", "--body", body, "%PATH%"]).unwrap();
        assert_eq!(
            inv,
            AzInvocation::Direct {
                program: python,
                args: ["-IBm", "azure.cli", "rest", "--body", body, "%PATH%"]
                    .map(String::from)
                    .to_vec(),
            }
        );
    }

    #[test]
    fn m14_no_python_off_windows_runs_az_directly() {
        let inv = build_az_invocation(None, false, &["account", "list"]).unwrap();
        assert_eq!(
            inv,
            AzInvocation::Direct {
                program: PathBuf::from("az"),
                args: vec!["account".to_string(), "list".to_string()],
            }
        );
    }

    #[test]
    fn m14_locates_bundled_python_next_to_wbin() {
        let wbin = PathBuf::from(r"C:\Program Files\Microsoft SDKs\Azure\CLI2\wbin");
        let python = PathBuf::from(r"C:\Program Files\Microsoft SDKs\Azure\CLI2\python.exe");
        let other = PathBuf::from(r"C:\Windows");
        let path_var = std::env::join_paths([&other, &wbin]).unwrap();
        let files = [wbin.join("az.cmd"), python.clone()];
        assert_eq!(locate_az_python(&path_var, |p| files.iter().any(|f| f == p)), Some(python));
        // az.cmd without a python.exe beside it -> no python route.
        let only_cmd = [wbin.join("az.cmd")];
        assert_eq!(locate_az_python(&path_var, |p| only_cmd.iter().any(|f| f == p)), None);
    }

    #[test]
    fn quotes_are_cmd_literals() {
        let arg = r#"say "100" & more"#;
        let line = windows_cmd_command_line("az.cmd", &[arg]).unwrap();
        assert_eq!(cmd_parse(&line), vec!["az.cmd".to_string(), arg.to_string()]);
        assert!(line.contains("\"\""));
    }
}