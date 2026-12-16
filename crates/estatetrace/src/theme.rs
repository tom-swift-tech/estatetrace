use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThemeDoc {
    pub name: Option<String>,
    pub logo: Option<String>,
    pub header: Option<String>,
    pub sidebar: Option<String>,
    pub canvas: Option<String>,
    pub accent: Option<String>,
}

pub fn load_theme(path: &Path) -> Result<ThemeDoc> {
    let text = std::fs::read_to_string(path)?;
    Ok(serde_yaml::from_str(&text)?)
}

pub fn neutral_theme() -> ThemeDoc {
    ThemeDoc {
        name: Some("Neutral".into()),
        logo: None,
        header: Some("#1f2933".into()),
        sidebar: Some("#243b53".into()),
        canvas: Some("#f5f7fa".into()),
        accent: Some("#0b6e4f".into()),
    }
}

pub fn validate_theme(theme: &ThemeDoc) -> Result<()> {
    for (name, val) in [
        ("header", theme.header.as_deref()),
        ("sidebar", theme.sidebar.as_deref()),
        ("canvas", theme.canvas.as_deref()),
        ("accent", theme.accent.as_deref()),
    ] {
        if let Some(v) = val {
            if !is_safe_css_color(v) {
                anyhow::bail!("invalid CSS color for {name}: {v}");
            }
        }
    }
    Ok(())
}

pub fn is_safe_css_color(val: &str) -> bool {
    let s = val.trim();
    if let Some(hex) = s.strip_prefix('#') {
        return matches!(hex.len(), 3 | 4 | 6 | 8) && hex.chars().all(|c| c.is_ascii_hexdigit());
    }
    // Allow simple rgb()/rgba()/hsl()/hsla() with digits, spaces, commas, %, ., /
    let lower = s.to_ascii_lowercase();
    for prefix in ["rgb(", "rgba(", "hsl(", "hsla("] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            if let Some(inner) = rest.strip_suffix(')') {
                return !inner.is_empty()
                    && inner.chars().all(|c| {
                        c.is_ascii_digit() || matches!(c, ' ' | ',' | '.' | '%' | '/')
                    });
            }
        }
    }
    // Allow plain ASCII CSS color keywords (e.g. "navy", "slategray")
    !s.is_empty() && s.len() <= 32 && s.chars().all(|c| c.is_ascii_alphabetic())
}

fn safe_color<'a>(val: Option<&'a str>, default: &'a str) -> &'a str {
    match val {
        Some(v) if is_safe_css_color(v) => v.trim(),
        _ => default,
    }
}

pub fn theme_css(theme: &ThemeDoc) -> String {
    format!(
        ":root {{\n  --et-header: {};\n  --et-sidebar: {};\n  --et-canvas: {};\n  --et-accent: {};\n}}\n",
        safe_color(theme.header.as_deref(), "#1f2933"),
        safe_color(theme.sidebar.as_deref(), "#243b53"),
        safe_color(theme.canvas.as_deref(), "#f5f7fa"),
        safe_color(theme.accent.as_deref(), "#0b6e4f"),
    )
}

pub fn theme_preview_payload(theme: &ThemeDoc) -> Value {
    json!({
        "theme": theme,
        "css": theme_css(theme),
        "preview": {
            "table_row": "sample production change",
            "nav_selection": "Change inbox",
            "button": "Apply theme"
        },
        "compliance_colors_preserved": true
    })
}