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

/// The theme's CSS custom properties, each value validated by `is_safe_css_color` (unsafe or
/// missing values fall back to the neutral defaults). The UI applies these through CSSOM
/// (`style.setProperty`) because the CSP has no 'unsafe-inline' for a <style> element.
pub fn theme_vars(theme: &ThemeDoc) -> Vec<(&'static str, String)> {
    vec![
        ("--et-header", safe_color(theme.header.as_deref(), "#1f2933").to_string()),
        ("--et-sidebar", safe_color(theme.sidebar.as_deref(), "#243b53").to_string()),
        ("--et-canvas", safe_color(theme.canvas.as_deref(), "#f5f7fa").to_string()),
        ("--et-accent", safe_color(theme.accent.as_deref(), "#0b6e4f").to_string()),
    ]
}

pub fn theme_css(theme: &ThemeDoc) -> String {
    let body: String = theme_vars(theme)
        .iter()
        .map(|(k, v)| format!("  {k}: {v};\n"))
        .collect();
    format!(":root {{\n{body}}}\n")
}

pub fn theme_preview_payload(theme: &ThemeDoc) -> Value {
    json!({
        "theme": theme,
        "css": theme_css(theme),
        "vars": theme_vars(theme)
            .into_iter()
            .map(|(k, v)| (k.to_string(), Value::String(v)))
            .collect::<serde_json::Map<String, Value>>(),
        "preview": {
            "table_row": "sample production change",
            "nav_selection": "Change inbox",
            "button": "Apply theme"
        },
        "compliance_colors_preserved": true
    })
}
#[cfg(test)]
mod theme_vars_tests {
    use super::*;

    // CSP (no 'unsafe-inline') blocks a <style> element, so the UI applies the theme as CSS
    // custom properties through CSSOM. The payload must carry them, already validated.
    #[test]
    fn payload_carries_validated_css_vars() {
        let theme: ThemeDoc = serde_json::from_value(json!({
            "header": "#112233",
            "sidebar": "red; } body { display: none",
        }))
        .unwrap();
        let payload = theme_preview_payload(&theme);
        let vars = payload["vars"].as_object().expect("vars object");
        assert_eq!(vars["--et-header"], "#112233");
        assert_eq!(vars["--et-sidebar"], "#243b53", "unsafe value falls back to the default");
        assert_eq!(vars.len(), 4);
        assert!(vars.keys().all(|k| k.starts_with("--et-")));
    }
}
