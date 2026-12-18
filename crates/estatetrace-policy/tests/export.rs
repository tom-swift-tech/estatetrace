//! Bicep export correctness and escaping (review findings H2, H3, L11).

use estatetrace_policy::{
    builtin_resource_kinds, lint_pack, parse_pack_yaml, suggest_and_preview, ExportPreview,
    LintSeverity, PolicyPack,
};

/// One legacy-check control with the given check flow-map and remediation flow-map.
fn pack(check: &str, remediation: &str) -> PolicyPack {
    let yaml = format!(
        r#"
schema_version: 1
id: EXP
name: Export
revision: "1"
controls:
  - id: C-1
    source: {{ document: "Std", revision: "1", clause: "1.1" }}
    owner: Sec
    severity: high
    check: {check}
    azure_remediation: {remediation}
"#
    );
    parse_pack_yaml(&yaml).unwrap()
}

fn export(p: &PolicyPack) -> ExportPreview {
    suggest_and_preview(p, &p.controls[0].id, &[], &[], "/subscriptions/s1").unwrap()
}

#[test]
fn h2a_tag_exists_audit_uses_escaped_tag_field() {
    let p = pack("{ field: tags.Env, operator: exists }", "{ effect: audit }");
    let e = export(&p);
    assert!(e.supported, "{}", e.reason);
    assert!(
        e.bicep.contains(r"field: 'tags[\'Env\']'"),
        "bicep was:\n{}",
        e.bicep
    );
}

#[test]
fn h2b_unsupported_operators_export_unsupported() {
    for check in [
        "{ field: tags.Env, operator: not_equals, value: prod }",
        "{ field: tags.Env, operator: nonempty }",
        "{ field: tags.Env, operator: not_in, value: [a, b] }",
        "{ field: name, operator: matches, value: '^x' }",
    ] {
        let e = export(&pack(check, "{ effect: audit }"));
        assert!(!e.supported, "{check} should be unsupported");
        assert!(!e.reason.is_empty(), "{check} needs a reason");
    }
}

#[test]
fn h2b_supported_operators_stay_supported() {
    for check in [
        "{ field: tags.Env, operator: exists }",
        "{ field: location, operator: equals, value: westeurope }",
        "{ field: type, operator: in, value: [a, b] }",
    ] {
        let e = export(&pack(check, "{ effect: audit }"));
        assert!(e.supported, "{check}: {}", e.reason);
    }
}

#[test]
fn h2b_field_without_verified_alias_is_unsupported() {
    let e = export(&pack(
        "{ field: properties.minimumTlsVersion, operator: equals, value: TLS1_2 }",
        "{ effect: audit }",
    ));
    assert!(!e.supported);
    assert!(e.reason.contains("properties.minimumTlsVersion"), "{}", e.reason);
}

/// Every `${evil}` outside a comment must be escaped, no raw newline may land in a comment,
/// and every quoted resource name must be plain.
fn assert_escaped(bicep: &str) {
    assert!(!bicep.contains("\nINJECT"), "raw newline reached output:\n{bicep}");
    for line in bicep.lines() {
        let t = line.trim_start();
        if t.starts_with("//") {
            continue;
        }
        let mut from = 0;
        while let Some(i) = line[from..].find("${evil}") {
            let at = from + i;
            assert!(
                at > 0 && line.as_bytes()[at - 1] == b'\\',
                "unescaped interpolation in: {line}"
            );
            from = at + 1;
        }
        if let Some(rest) = t.strip_prefix("name: 'estatetrace-") {
            let end = rest.find('\'').unwrap();
            assert!(
                rest[..end]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
                "resource name not plain: {line}"
            );
        }
    }
}

const EVIL: &str = "X'${evil}\nINJECT";

#[test]
fn h3_hostile_strings_are_escaped_in_every_renderer() {
    let cases = [
        // audit: equals value, in list, tag name
        ("{ field: name, operator: equals, value: v }", "{ effect: audit }"),
        ("{ field: name, operator: in, value: [a, b] }", "{ effect: audit }"),
        ("{ field: tags.Env, operator: exists }", "{ effect: audit }"),
        // builtin and custom modify
        ("{ field: tags.Env, operator: exists }", "{ effect: modify, when: absent, inherit_from: resource_group }"),
        ("{ field: tags.Env, operator: exists }", "{ effect: modify, inherit_from: subscription }"),
    ];
    for (check, rem) in cases {
        let mut p = pack(check, rem);
        p.controls[0].id = EVIL.into();
        p.controls[0].source.clause = EVIL.into();
        let leaf_field = p.controls[0].check.as_ref().map(|c| c.leaves()[0].field.clone());
        if let Some(estatetrace_policy::Check::Leaf(l)) = p.controls[0].check.as_mut() {
            if leaf_field.as_deref().is_some_and(|f| f.starts_with("tags.")) {
                // Tag names may not hold quotes or newlines (lint), but `${` is legal.
                l.field = "tags.T${evil}".into();
            } else if let Some(v) = l.value.as_mut() {
                *v = if v.is_array() {
                    serde_json::json!([EVIL, EVIL])
                } else {
                    serde_json::json!(EVIL)
                };
            }
        }
        let e = suggest_and_preview(&p, EVIL, &[], &[], &format!("/subscriptions/{EVIL}")).unwrap();
        assert_escaped(&e.bicep);
    }
}

#[test]
fn h3_hostile_dine_target_type_is_escaped() {
    let yaml = r#"
schema_version: 1
id: DIAG
name: Diag
revision: "1"
controls:
  - id: LOG-SA
    source: { document: "Std", revision: "1", clause: "6.2" }
    owner: Sec
    severity: high
    targets:
      - resource_type: "Microsoft.Storage/storageAccounts"
        check: { field: properties.diagnosticsWorkspace, operator: nonempty }
    azure_remediation: { effect: deployIfNotExists }
"#;
    let mut p = parse_pack_yaml(yaml).unwrap();
    p.controls[0].id = EVIL.into();
    p.controls[0].targets[0].resource_type = Some(EVIL.into());
    let e = suggest_and_preview(&p, EVIL, &[], &[], "/subscriptions/s").unwrap();
    assert!(e.supported, "{}", e.reason);
    assert_escaped(&e.bicep);
}

#[test]
fn h3_lint_rejects_unsafe_control_ids_and_tag_names() {
    let base = pack("{ field: tags.Env, operator: exists }", "{ effect: audit }");
    let errors = |p: &PolicyPack| {
        lint_pack(p, builtin_resource_kinds())
            .into_iter()
            .filter(|i| i.severity == LintSeverity::Error)
            .count()
    };
    assert_eq!(errors(&base), 0);
    for bad in ["a b", "a'b", "a\nb", "a${b}", "", &"x".repeat(65)] {
        let mut p = base.clone();
        p.controls[0].id = bad.into();
        assert!(errors(&p) > 0, "id {bad:?} should be rejected");
    }
    for ok in ["FIN-014", "a.b_c-1", &"x".repeat(64)] {
        let mut p = base.clone();
        p.controls[0].id = ok.into();
        assert_eq!(errors(&p), 0, "id {ok:?} should be accepted");
    }
    for bad in ["tags.a'b", "tags.a\"b", "tags.a\nb", "tags.a\u{7}b"] {
        let mut p = base.clone();
        if let Some(estatetrace_policy::Check::Leaf(l)) = p.controls[0].check.as_mut() {
            l.field = bad.into();
        }
        assert!(errors(&p) > 0, "field {bad:?} should be rejected");
    }
}

#[test]
fn l11_dine_without_resource_type_target_is_unsupported() {
    let yaml = r#"
schema_version: 1
id: DIAG
name: Diag
revision: "1"
controls:
  - id: LOG-KIND
    source: { document: "Std", revision: "1", clause: "6.2" }
    owner: Sec
    severity: high
    targets:
      - resource_kind: storage_account
        check: { field: properties.diagnosticsWorkspace, operator: nonempty }
    azure_remediation: { effect: deployIfNotExists }
  - id: LOG-STAR
    source: { document: "Std", revision: "1", clause: "6.3" }
    owner: Sec
    severity: high
    check: { field: properties.diagnosticsWorkspace, operator: nonempty }
    azure_remediation: { effect: deployIfNotExists }
"#;
    let p = parse_pack_yaml(yaml).unwrap();
    for id in ["LOG-KIND", "LOG-STAR"] {
        let e = suggest_and_preview(&p, id, &[], &[], "/subscriptions/s1").unwrap();
        assert!(!e.supported, "{id}");
        assert!(!e.bicep.contains("Microsoft.KeyVault/vaults"), "{id}");
    }
}

#[test]
fn l11_modify_tag_honours_inherit_from_subscription() {
    let p = pack(
        "{ field: tags.Env, operator: exists }",
        "{ effect: modify, when: absent, inherit_from: subscription }",
    );
    let e = export(&p);
    assert!(e.supported, "{}", e.reason);
    assert_eq!(e.mapping["definition"], "custom");
    assert!(e.bicep.contains("subscription().tags"), "{}", e.bicep);
    assert!(!e.bicep.contains("resourceGroup().tags"), "{}", e.bicep);
}

#[test]
fn l11_modify_tag_resource_group_stays_resource_group() {
    let p = pack(
        "{ field: tags.Env, operator: exists }",
        "{ effect: modify, inherit_from: resource_group }",
    );
    let e = export(&p);
    assert!(e.supported, "{}", e.reason);
    assert_eq!(e.mapping["definition"], "builtin");
}

#[test]
fn l11_modify_tag_with_when_clause_is_unsupported() {
    let p = pack(
        "{ field: tags.Env, operator: exists }",
        "{ effect: modify, when: mismatch, inherit_from: resource_group }",
    );
    let e = export(&p);
    assert!(!e.supported);
    assert!(e.reason.contains("when"), "{}", e.reason);
    let q = pack(
        "{ field: tags.Env, operator: exists }",
        "{ effect: modify, inherit_from: management_group }",
    );
    assert!(!export(&q).supported);
}

/// Follow-up 1: an export that encodes only part of a control must be unsupported.
#[test]
fn partial_encoding_audit_modify_dine_are_unsupported() {
    let yaml = r#"
schema_version: 1
id: PART
name: Part
revision: "1"
controls:
  - id: MULTI-LEAF
    source: { document: "Std", revision: "1", clause: "1" }
    owner: Sec
    severity: high
    check: { all_of: [ { field: tags.Env, operator: exists }, { field: tags.Owner, operator: exists } ] }
    azure_remediation: { effect: audit }
  - id: MULTI-TARGET
    source: { document: "Std", revision: "1", clause: "2" }
    owner: Sec
    severity: high
    targets:
      - resource_type: "Microsoft.Storage/storageAccounts"
        check: { field: tags.Env, operator: exists }
      - resource_type: "Microsoft.KeyVault/vaults"
        check: { field: tags.Env, operator: exists }
    azure_remediation: { effect: audit }
  - id: FILTERED
    source: { document: "Std", revision: "1", clause: "3" }
    owner: Sec
    severity: high
    targets:
      - resource_type: "Microsoft.Storage/storageAccounts"
        filter: { field: location, operator: equals, value: westeurope }
        check: { field: tags.Env, operator: exists }
    azure_remediation: { effect: audit }
  - id: MODIFY-MULTI
    source: { document: "Std", revision: "1", clause: "4" }
    owner: Sec
    severity: high
    check: { all_of: [ { field: tags.Env, operator: exists }, { field: tags.Owner, operator: exists } ] }
    azure_remediation: { effect: modify, inherit_from: resource_group }
  - id: DINE-MULTI
    source: { document: "Std", revision: "1", clause: "5" }
    owner: Sec
    severity: high
    targets:
      - resource_type: "Microsoft.Storage/storageAccounts"
        check: { field: properties.diagnosticsWorkspace, operator: nonempty }
      - resource_type: "Microsoft.KeyVault/vaults"
        check: { field: properties.diagnosticsWorkspace, operator: nonempty }
    azure_remediation: { effect: deployIfNotExists }
"#;
    let p = parse_pack_yaml(yaml).unwrap();
    for id in ["MULTI-LEAF", "MULTI-TARGET", "FILTERED", "MODIFY-MULTI", "DINE-MULTI"] {
        let e = suggest_and_preview(&p, id, &[], &[], "/subscriptions/s1").unwrap();
        assert!(!e.supported, "{id} should be unsupported");
        assert!(!e.reason.is_empty(), "{id}");
        assert!(e.bicep.is_empty(), "{id}");
    }
}

/// Follow-up 2: every generated resource name (prefix + fragment + suffix) is at most 64
/// characters, and long ids that differ only at the end still get distinct names.
#[test]
fn full_generated_names_fit_64_chars_and_stay_distinct() {
    let long_a = format!("{}A", "x".repeat(63));
    let long_b = format!("{}B", "x".repeat(63));
    let dine_yaml = r#"
schema_version: 1
id: D
name: D
revision: "1"
controls:
  - id: LOG
    source: { document: "Std", revision: "1", clause: "1" }
    owner: Sec
    severity: high
    targets:
      - resource_type: "Microsoft.Storage/storageAccounts"
        check: { field: properties.diagnosticsWorkspace, operator: nonempty }
    azure_remediation: { effect: deployIfNotExists }
"#;
    let mut names: Vec<Vec<String>> = Vec::new();
    for id in [&long_a, &long_b] {
        let mut all = Vec::new();
        let mut packs = [
            pack("{ field: tags.Env, operator: exists }", "{ effect: audit }"),
            pack("{ field: tags.Env, operator: exists }", "{ effect: modify, inherit_from: subscription }"),
            pack("{ field: tags.Env, operator: exists }", "{ effect: modify, inherit_from: resource_group }"),
            parse_pack_yaml(dine_yaml).unwrap(),
        ];
        for p in packs.iter_mut() {
            p.controls[0].id = id.clone();
            let e = suggest_and_preview(p, id, &[], &[], "/subscriptions/s").unwrap();
            assert!(e.supported, "{}", e.reason);
            for line in e.bicep.lines() {
                if let Some(rest) = line.trim_start().strip_prefix("name: 'estatetrace-") {
                    let name = format!("estatetrace-{}", &rest[..rest.find('\'').unwrap()]);
                    assert!(name.len() <= 64, "{name} is {} chars", name.len());
                    all.push(name);
                }
            }
        }
        names.push(all);
    }
    assert!(!names[0].is_empty());
    assert!(names[0].iter().zip(&names[1]).all(|(a, b)| a != b), "names collide");
}

/// R5: Azure Policy evaluates a deployed string that starts with `[` as an ARM expression. The
/// export does not verify how Bicep emits such a value, so it is not exported as supported.
#[test]
fn r5_leading_bracket_value_is_not_exported() {
    for check in [
        "{ field: name, operator: equals, value: \"[field('x')]\" }",
        "{ field: type, operator: in, value: [\"[field('x')]\", b] }",
    ] {
        let e = export(&pack(check, "{ effect: audit }"));
        assert!(!e.supported, "{check} must not export");
        assert!(e.reason.contains("'['"), "{check}: {}", e.reason);
        assert!(e.bicep.is_empty(), "{check}: {}", e.bicep);
    }
    let e = export(&pack(
        "{ field: name, operator: equals, value: \"x[1]\" }",
        "{ effect: audit }",
    ));
    assert!(e.supported, "{}", e.reason);
    assert!(e.bicep.contains("notEquals: 'x[1]'"), "{}", e.bicep);
}

#[test]
fn r5_leading_bracket_dine_resource_type_is_not_exported() {
    let yaml = r#"
schema_version: 1
id: DIAG
name: Diag
revision: "1"
controls:
  - id: LOG-SA
    source: { document: "Std", revision: "1", clause: "6.2" }
    owner: Sec
    severity: high
    targets:
      - resource_type: "Microsoft.Storage/storageAccounts"
        check: { field: properties.diagnosticsWorkspace, operator: nonempty }
    azure_remediation: { effect: deployIfNotExists }
"#;
    let mut p = parse_pack_yaml(yaml).unwrap();
    p.controls[0].targets[0].resource_type = Some("[field('x')]".into());
    let e = suggest_and_preview(&p, "LOG-SA", &[], &[], "/subscriptions/s1").unwrap();
    assert!(!e.supported, "leading '[' resource_type must not export");
    assert!(e.bicep.is_empty(), "{}", e.bicep);
}

#[test]
fn r5_leading_bracket_tag_name_on_modify_is_not_exported() {
    let e = export(&pack(
        "{ field: \"tags.[x]\", operator: exists }",
        "{ effect: modify, inherit_from: resource_group }",
    ));
    assert!(!e.supported, "leading '[' tag name must not export");
    assert!(e.bicep.is_empty(), "{}", e.bicep);
}

/// R6: ids that differ only by case or `_` versus `-` must not share a resource name, while a
/// plain lowercase id keeps its exact name.
#[test]
fn r6_ids_differing_by_case_or_separator_get_distinct_names() {
    let ids = ["FIN_014", "FIN-014", "fin_014", "fin-014"];
    let mut assignment_names = Vec::new();
    for id in ids {
        let mut p = pack("{ field: tags.Env, operator: exists }", "{ effect: audit }");
        p.controls[0].id = id.into();
        let e = suggest_and_preview(&p, id, &[], &[], "/subscriptions/s1").unwrap();
        assert!(e.supported, "{id}: {}", e.reason);
        let names: Vec<&str> = e
            .bicep
            .lines()
            .filter_map(|l| l.trim_start().strip_prefix("name: '"))
            .map(|r| &r[..r.find('\'').unwrap()])
            .collect();
        assignment_names.push(names.last().unwrap().to_string());
    }
    for i in 0..ids.len() {
        for j in (i + 1)..ids.len() {
            assert_ne!(
                assignment_names[i], assignment_names[j],
                "{} and {} collide",
                ids[i], ids[j]
            );
        }
    }
    assert_eq!(assignment_names[3], "estatetrace-fin-014");
}

/// R7: a deny whose audit suggestion is also unsupported reports that audit reason, not a
/// suggestion that does not exist.
#[test]
fn r7_deny_passes_the_real_audit_reason_through() {
    let e = export(&pack(
        "{ field: name, operator: matches, value: '^x' }",
        "{ effect: deny }",
    ));
    assert!(!e.supported);
    assert!(e.reason.contains("matches"), "{}", e.reason);
    assert!(e.bicep.is_empty(), "{}", e.bicep);
}

#[test]
fn r7_deny_with_exportable_audit_keeps_the_audit_suggestion() {
    let e = export(&pack("{ field: tags.Env, operator: exists }", "{ effect: deny }"));
    assert!(!e.supported);
    assert!(e.bicep.contains("effect: 'audit'"), "{}", e.bicep);
}
