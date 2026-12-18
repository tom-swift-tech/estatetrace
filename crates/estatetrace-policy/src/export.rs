use crate::pack::{is_safe_tag_name, AzureRemediation, Control, Leaf, Operator, PolicyPack};
use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct ExportPreview {
    pub control_id: String,
    pub control_revision: String,
    pub effect: String,
    pub supported: bool,
    pub reason: String,
    pub required_inputs: Vec<String>,
    pub matching_count: usize,
    pub sample_resources: Vec<String>,
    pub overlap_warning: Option<String>,
    pub bicep: String,
    pub mapping: Value,
}

pub fn suggest_and_preview(
    pack: &PolicyPack,
    control_id: &str,
    matching_resources: &[(String, String)],
    existing_assignments: &[Value],
    target_scope: &str,
) -> Result<ExportPreview, String> {
    let control = pack
        .controls
        .iter()
        .find(|c| c.id == control_id)
        .ok_or_else(|| format!("control {control_id} not found"))?;

    if control.effective_not_evaluated().is_some() {
        return Ok(ExportPreview {
            control_id: control.id.clone(),
            control_revision: control.source.revision.clone(),
            effect: "manual".into(),
            supported: false,
            reason: "Control requires human evidence; export unavailable".into(),
            required_inputs: vec![],
            matching_count: matching_resources.len(),
            sample_resources: matching_resources.iter().take(5).map(|(_, n)| n.clone()).collect(),
            overlap_warning: None,
            bicep: String::new(),
            mapping: json!({}),
        });
    }

    let rem = control.azure_remediation.clone().unwrap_or(AzureRemediation {
        effect: "audit".into(),
        when: None,
        inherit_from: None,
    });

    let (effect, supported, reason, required_inputs, bicep, mapping) =
        build_export(control, &rem, pack, target_scope);

    let overlap_warning = if existing_assignments.is_empty() {
        None
    } else {
        Some(format!(
            "{} existing assignment(s) visible; review for overlap",
            existing_assignments.len()
        ))
    };

    Ok(ExportPreview {
        control_id: control.id.clone(),
        control_revision: control.source.revision.clone(),
        effect,
        supported,
        reason,
        required_inputs,
        matching_count: matching_resources.len(),
        sample_resources: matching_resources
            .iter()
            .take(5)
            .map(|(_, n)| n.clone())
            .collect(),
        overlap_warning,
        bicep,
        mapping,
    })
}

/// Well-known Azure built-in: "Inherit a tag from the resource group if missing" (Modify).
const BUILTIN_INHERIT_TAG_IF_MISSING: &str =
    "/providers/Microsoft.Authorization/policyDefinitions/ea3f2387-9b95-492a-a190-fcdc54f7b070";

/// Quote `s` as a Bicep string literal. Escapes `\`, `'`, `${` (interpolation), line breaks, tabs
/// and every other control character, so no pack- or request-sourced text can end the literal
/// or open an interpolation. Plain text comes out as `'text'`, as before.
fn bicep_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            // Only `${` opens an interpolation; the `{` is then emitted as ordinary text.
            '$' if chars.peek() == Some(&'{') => out.push_str("\\$"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || c == '\u{2028}' || c == '\u{2029}' => {
                out.push_str(&format!("\\u{{{:X}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// Make `s` safe to place after `//`: every line break or other control character becomes a
/// space, so a hostile value cannot start a new (uncommented) line.
fn bicep_comment(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || c == '\u{2028}' || c == '\u{2029}' {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// A deterministic resource-name fragment: lowercase `[a-z0-9-]` only, at most 41 characters.
/// Azure caps policy definition and assignment names at 64: the fixed `estatetrace-` prefix
/// (12) plus the longest suffix `-modify-tag` (11) leave 41 for the fragment, so every
/// generated name fits whatever the id.
/// An id that is already plain lowercase `[a-z0-9-]` and fits keeps its exact name. Any other
/// id gets a hash suffix of the original, whenever the mapping is lossy: a changed character
/// (`_` becomes `-`, an upper-case letter is folded) or a truncation. So `FIN_014`, `FIN-014`
/// and `fin_014` stay distinct, and `fin-014` keeps its plain name.
fn policy_resource_name(s: &str) -> String {
    const MAX: usize = 41;
    let mut lossy = false;
    let mapped: String = s
        .chars()
        .map(|c| match c {
            'a'..='z' | '0'..='9' | '-' => c,
            'A'..='Z' => {
                lossy = true;
                c.to_ascii_lowercase()
            }
            _ => {
                lossy = true;
                '-'
            }
        })
        .collect();
    if !lossy && mapped.len() <= MAX {
        return mapped;
    }
    // FNV-1a 32-bit: stable across runs and platforms, no dependency needed.
    let mut h: u32 = 0x811c_9dc5;
    for b in s.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    let suffix = format!("-{h:08x}");
    let keep: String = mapped.chars().take(MAX - suffix.len()).collect();
    format!("{keep}{suffix}")
}

/// Policy field expression for the fields whose alias is verified: `tags.*`, `type`,
/// `location`, `name` and `kind`. Anything else is not exported (H2).
fn verified_field_expr(field: &str) -> Option<String> {
    if let Some(tag) = field.strip_prefix("tags.") {
        // The tag lands inside an ARM expression string; a quote or control character
        // cannot be expressed there.
        return (!tag.is_empty() && is_safe_tag_name(tag)).then(|| format!("tags['{tag}']"));
    }
    matches!(field, "type" | "location" | "name" | "kind").then(|| field.to_string())
}

/// The control's one target and one leaf. An export renders a single condition, so a control
/// with several targets, several leaves (`all_of`) or a target filter would be encoded only in
/// part; those are not exportable rather than silently truncated.
fn single_check(control: &Control) -> Result<&Leaf, String> {
    let targets = control.effective_targets();
    let [target] = targets.as_slice() else {
        return Err("control has several targets; export encodes a single check".to_string());
    };
    if target.filter.is_some() {
        return Err("control has a target filter that the export cannot encode".to_string());
    }
    match target.check.leaves() {
        [leaf] => Ok(leaf),
        [] => Err("control has no check to export".to_string()),
        _ => Err("control has several checks (all_of); export encodes a single check".to_string()),
    }
}

/// Azure Policy evaluates a deployed string that starts with `[` as an ARM expression. How Bicep
/// emits such a pack value is not verified here, so the export refuses it rather than risk a
/// live expression.
fn is_expression_like(s: &str) -> bool {
    s.starts_with('[')
}

fn expression_reason(what: &str) -> String {
    format!("{what} starts with '[', which Azure Policy evaluates as an expression; not exportable")
}

/// The `if` condition for an audit export, or the reason it cannot be exported faithfully.
/// Only `in`, `equals` and `exists` map to a verified Azure Policy condition (H2).
fn audit_condition(control: &Control) -> Result<String, String> {
    let leaf = single_check(control)?;
    if !matches!(leaf.operator, Operator::In | Operator::Equals | Operator::Exists) {
        return Err(format!(
            "operator '{}' has no verified Azure Policy mapping; only in, equals and exists are exported",
            leaf.operator.as_str()
        ));
    }
    let field_expr = verified_field_expr(&leaf.field).ok_or_else(|| {
        format!(
            "field '{}' has no verified Azure Policy alias; only tags.*, type, location, name and kind are exported",
            leaf.field
        )
    })?;
    let field = bicep_str(&field_expr);
    match leaf.operator {
        Operator::In => {
            let items = leaf
                .value
                .as_ref()
                .and_then(|v| v.as_array())
                .and_then(|arr| arr.iter().map(|v| v.as_str()).collect::<Option<Vec<_>>>())
                .ok_or_else(|| "'in' needs a list of strings to export".to_string())?;
            if let Some(v) = items.iter().find(|v| is_expression_like(v)) {
                return Err(expression_reason(&format!("value '{v}'")));
            }
            let list = items.into_iter().map(bicep_str).collect::<Vec<_>>().join(", ");
            Ok(format!("field: {field}\n        notIn: [{list}]"))
        }
        Operator::Equals => {
            let val = leaf
                .value
                .as_ref()
                .and_then(|v| v.as_str())
                .ok_or_else(|| "'equals' needs a string value to export".to_string())?;
            if is_expression_like(val) {
                return Err(expression_reason(&format!("value '{val}'")));
            }
            Ok(format!("field: {field}\n        notEquals: {}", bicep_str(val)))
        }
        _ => Ok(format!("field: {field}\n        exists: false")),
    }
}

/// An export that cannot be produced faithfully: `supported: false`, a reason, no Bicep.
fn unsupported(
    effect: &str,
    reason: String,
    control: &Control,
    pack: &PolicyPack,
) -> (String, bool, String, Vec<String>, String, Value) {
    (
        effect.into(),
        false,
        reason,
        vec![],
        String::new(),
        json!({
            "control_id": control.id,
            "pack_id": pack.id,
            "pack_revision": pack.revision,
            "effect": effect,
        }),
    )
}

fn build_export(
    control: &Control,
    rem: &AzureRemediation,
    pack: &PolicyPack,
    target_scope: &str,
) -> (String, bool, String, Vec<String>, String, Value) {
    match rem.effect.as_str() {
        "modify"
            if control
                .primary_field()
                .is_some_and(|f| f.starts_with("tags.")) =>
        {
            if let Err(reason) = single_check(control) {
                return unsupported("modify", reason, control, pack);
            }
            let tag_name = control
                .primary_field()
                .unwrap_or_default()
                .trim_start_matches("tags.");
            let inherit = rem.inherit_from.clone().unwrap_or_else(|| "resource_group".into());
            // `parent_fn` is the policy function that supplies the tag value.
            let parent_fn = if inherit.eq_ignore_ascii_case("resource_group") {
                "resourceGroup()"
            } else if inherit.eq_ignore_ascii_case("subscription") {
                "subscription()"
            } else {
                return unsupported(
                    "modify",
                    format!("inherit_from '{inherit}' is not exportable; use resource_group or subscription"),
                    control,
                    pack,
                );
            };
            if let Some(when) = rem.when.as_deref() {
                // The export only ever fills a tag that is missing ('absent').
                if !when.eq_ignore_ascii_case("absent") {
                    return unsupported(
                        "modify",
                        format!("modify 'when: {when}' is not exportable; only 'absent' is supported"),
                        control,
                        pack,
                    );
                }
            }
            if is_expression_like(tag_name) {
                return unsupported(
                    "modify",
                    expression_reason(&format!("tag name '{tag_name}'")),
                    control,
                    pack,
                );
            }
            if !is_safe_tag_name(tag_name) || tag_name.is_empty() {
                return unsupported(
                    "modify",
                    "tag name holds characters that cannot be exported".into(),
                    control,
                    pack,
                );
            }
            // The Azure built-in exists for the resource group only; a subscription parent
            // needs a custom definition.
            let use_builtin = parent_fn == "resourceGroup()";
            let bicep = if use_builtin {
                render_builtin_inherit_tag_bicep(control, tag_name, target_scope)
            } else {
                render_modify_tag_bicep(control, tag_name, &inherit, parent_fn, target_scope)
            };
            let mapping = json!({
                "control_id": control.id,
                "pack_id": pack.id,
                "pack_revision": pack.revision,
                "definition": if use_builtin { "builtin" } else { "custom" },
                "builtin_definition_id": if use_builtin { Value::String(BUILTIN_INHERIT_TAG_IF_MISSING.into()) } else { Value::Null },
                "effect": "modify",
                "tag": tag_name,
                "inherit_from": inherit,
            });
            (
                "modify".into(),
                true,
                if use_builtin {
                    format!("Prefer Azure built-in 'Inherit a tag from the resource group if missing' for tag '{tag_name}'")
                } else {
                    format!("Modify missing tag '{tag_name}' when parent supplies value")
                },
                vec!["assignmentScope".into(), "managedIdentityLocation".into()],
                bicep,
                mapping,
            )
        }
        "deployIfNotExists" => {
            // No default target type: a kind-only or `*` target has no single resource type
            // to attach diagnostics to, so it is not exported.
            // The diagnostics definition names one resource type, so a multi-target control
            // (or one with a target filter) would be encoded only in part.
            let targets = control.effective_targets();
            if targets.len() > 1 || targets.iter().any(|t| t.filter.is_some()) {
                return unsupported(
                    "deployIfNotExists",
                    "deployIfNotExists export supports one unfiltered target".into(),
                    control,
                    pack,
                );
            }
            let target_type = targets
                .iter()
                .find_map(|t| t.resource_type.filter(|rt| *rt != "*"))
                .map(str::to_string);
            let Some(target_type) = target_type else {
                return unsupported(
                    "deployIfNotExists",
                    "deployIfNotExists export needs a target with a specific resource_type".into(),
                    control,
                    pack,
                );
            };
            if is_expression_like(&target_type) {
                return unsupported(
                    "deployIfNotExists",
                    expression_reason(&format!("resource_type '{target_type}'")),
                    control,
                    pack,
                );
            }
            let bicep = render_dine_diagnostics_bicep(control, &target_type, target_scope);
            let mapping = json!({
                "control_id": control.id,
                "pack_id": pack.id,
                "pack_revision": pack.revision,
                "definition": "custom",
                "effect": "deployIfNotExists",
            });
            (
                "deployIfNotExists".into(),
                true,
                "DeployIfNotExists for diagnostic settings; evaluation delay and managed identity required".into(),
                vec![
                    "workspaceId".into(),
                    "assignmentScope".into(),
                    "managedIdentityLocation".into(),
                ],
                bicep,
                mapping,
            )
        }
        "deny" => {
            let (reason, bicep) = match render_audit_bicep(control, target_scope) {
                Ok(bicep) => (
                    "Blocking deny requires explicit policy-owner approval; defaulting suggestion to audit".to_string(),
                    bicep,
                ),
                Err(audit_reason) => (
                    format!("Blocking deny requires explicit policy-owner approval; the audit suggestion is not exportable either: {audit_reason}"),
                    String::new(),
                ),
            };
            (
                "deny".into(),
                false,
                reason,
                vec![],
                bicep,
                json!({
                    "control_id": control.id,
                    "effect": "audit",
                    "requested_effect": "deny",
                }),
            )
        }
        _ => match render_audit_bicep(control, target_scope) {
            Ok(bicep) => (
                "audit".into(),
                true,
                "Audit / review when correct value is unknown or modification could disrupt service".into(),
                vec!["assignmentScope".into()],
                bicep,
                json!({
                    "control_id": control.id,
                    "pack_id": pack.id,
                    "pack_revision": pack.revision,
                    "effect": "audit",
                }),
            ),
            Err(reason) => unsupported("audit", reason, control, pack),
        },
    }
}

fn render_builtin_inherit_tag_bicep(control: &Control, tag_name: &str, scope: &str) -> String {
    let id_safe = policy_resource_name(&control.id);
    format!(
        r#"// EstateTrace export for control {id_c} (clause {clause_c})
// Scope: {scope_c}
// Definition: Azure built-in "Inherit a tag from the resource group if missing"
// Effect: modify — supplies missing tag from resource group
// Future creates/updates only. Trigger a remediation task separately for existing resources.
// To stop future corrections: delete or unassign this policy assignment.
// Restoring prior values requires a separate authorized change.

targetScope = 'subscription'

@description({description})
param tagName string = {tag_name}

@description('Location for the policy assignment managed identity')
param managedIdentityLocation string = deployment().location

// Least-privilege Tag Contributor role definition ID
var tagContributorRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4a9ae827-6dc8-4573-8ac7-8239d42aa03f')

resource assignment 'Microsoft.Authorization/policyAssignments@2022-06-01' = {{
  name: {assignment_name}
  properties: {{
    displayName: {display_name}
    policyDefinitionId: '{builtin_id}'
    parameters: {{
      tagName: {{
        value: tagName
      }}
    }}
  }}
  identity: {{
    type: 'SystemAssigned'
  }}
  location: managedIdentityLocation
}}

resource roleAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {{
  name: guid(subscription().id, assignment.id, tagContributorRoleId)
  properties: {{
    roleDefinitionId: tagContributorRoleId
    principalId: assignment.identity.principalId
    principalType: 'ServicePrincipal'
  }}
}}
"#,
        id_c = bicep_comment(&control.id),
        clause_c = bicep_comment(&control.source.clause),
        scope_c = bicep_comment(scope),
        description = bicep_str(&format!("Tag name required by control {}", control.id)),
        tag_name = bicep_str(tag_name),
        assignment_name = bicep_str(&format!("estatetrace-{id_safe}")),
        display_name = bicep_str(&format!("EstateTrace {} (built-in inherit tag)", control.id)),
        builtin_id = BUILTIN_INHERIT_TAG_IF_MISSING,
    )
}

fn render_modify_tag_bicep(
    control: &Control,
    tag_name: &str,
    inherit_from: &str,
    parent_fn: &str,
    scope: &str,
) -> String {
    let id_safe = policy_resource_name(&control.id);
    format!(
        r#"// EstateTrace export for control {id_c} (clause {clause_c})
// Scope: {scope_c}
// Effect: modify — supplies missing tag from {inherit_c}
// Future creates/updates only. Select a remediation task separately for existing resources.
// To stop future corrections: delete or unassign this policy assignment.
// Restoring prior values requires a separate authorized change.

targetScope = 'subscription'

@description({description})
param tagName string = {tag_name}

@description('Location for the policy assignment managed identity')
param managedIdentityLocation string = deployment().location

// Least-privilege Tag Contributor role definition ID
var tagContributorRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4a9ae827-6dc8-4573-8ac7-8239d42aa03f')

resource policyDef 'Microsoft.Authorization/policyDefinitions@2021-06-01' = {{
  name: {def_name}
  properties: {{
    displayName: {def_display}
    mode: 'Indexed'
    policyRule: {{
      if: {{
        allOf: [
          {{
            field: 'tags[\'${{tagName}}\']'
            exists: false
          }}
          {{
            value: '[{parent_fn}.tags[\'${{tagName}}\']]'
            notEquals: ''
          }}
        ]
      }}
      then: {{
        effect: 'modify'
        details: {{
          roleDefinitionIds: [
            '/providers/Microsoft.Authorization/roleDefinitions/4a9ae827-6dc8-4573-8ac7-8239d42aa03f'
          ]
          operations: [
            {{
              operation: 'add'
              field: 'tags[\'${{tagName}}\']'
              value: '[{parent_fn}.tags[\'${{tagName}}\']]'
            }}
          ]
        }}
      }}
    }}
  }}
}}

resource assignment 'Microsoft.Authorization/policyAssignments@2022-06-01' = {{
  name: {assignment_name}
  properties: {{
    displayName: {assignment_display}
    policyDefinitionId: policyDef.id
  }}
  identity: {{
    type: 'SystemAssigned'
  }}
  location: managedIdentityLocation
}}

resource roleAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {{
  name: guid(subscription().id, assignment.id, tagContributorRoleId)
  properties: {{
    roleDefinitionId: tagContributorRoleId
    principalId: assignment.identity.principalId
    principalType: 'ServicePrincipal'
  }}
}}
"#,
        id_c = bicep_comment(&control.id),
        clause_c = bicep_comment(&control.source.clause),
        scope_c = bicep_comment(scope),
        inherit_c = bicep_comment(inherit_from),
        description = bicep_str(&format!("Tag name required by control {}", control.id)),
        tag_name = bicep_str(tag_name),
        def_name = bicep_str(&format!("estatetrace-{id_safe}-modify-tag")),
        def_display = bicep_str(&format!("EstateTrace {} require tag", control.id)),
        assignment_name = bicep_str(&format!("estatetrace-{id_safe}")),
        assignment_display = bicep_str(&format!("EstateTrace {}", control.id)),
        parent_fn = parent_fn,
    )
}

fn render_dine_diagnostics_bicep(control: &Control, target_type: &str, scope: &str) -> String {
    let id_safe = policy_resource_name(&control.id);
    format!(
        r#"// EstateTrace export for control {id_c}
// Scope: {scope_c}
// Target resource type: {target_type_c}
// Effect: deployIfNotExists — diagnostic settings
// Show evaluation delay, identity, permissions and expected cost to operators.

targetScope = 'subscription'

@description('Log Analytics workspace resource ID')
param workspaceId string

@description('Location for the policy assignment managed identity')
param managedIdentityLocation string = deployment().location

var logAnalyticsContributorRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '92aaf0da-9dab-42b6-94a3-d43ce8d16293')

resource policyDef 'Microsoft.Authorization/policyDefinitions@2021-06-01' = {{
  name: {def_name}
  properties: {{
    displayName: {def_display}
    mode: 'Indexed'
    policyRule: {{
      if: {{
        field: 'type'
        equals: {target_type}
      }}
      then: {{
        effect: 'deployIfNotExists'
        details: {{
          type: 'Microsoft.Insights/diagnosticSettings'
          existenceCondition: {{
            allOf: [
              {{
                field: 'Microsoft.Insights/diagnosticSettings/workspaceId'
                equals: '[parameters(\'workspaceId\')]'
              }}
            ]
          }}
          roleDefinitionIds: [
            '/providers/Microsoft.Authorization/roleDefinitions/92aaf0da-9dab-42b6-94a3-d43ce8d16293'
          ]
          deployment: {{
            properties: {{
              mode: 'incremental'
              template: {{
                '$schema': 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#'
                contentVersion: '1.0.0.0'
                parameters: {{
                  resourceName: {{
                    type: 'string'
                  }}
                  workspaceId: {{
                    type: 'string'
                  }}
                }}
                resources: [
                  {{
                    type: {diag_type}
                    apiVersion: '2021-05-01-preview'
                    name: '[concat(parameters(\'resourceName\'), \'/Microsoft.Insights/setByPolicy\')]'
                    properties: {{
                      workspaceId: '[parameters(\'workspaceId\')]'
                      logs: [
                        {{
                          categoryGroup: 'audit'
                          enabled: true
                        }}
                      ]
                    }}
                  }}
                ]
              }}
              parameters: {{
                resourceName: {{
                  value: '[field(\'name\')]'
                }}
                workspaceId: {{
                  value: '[parameters(\'workspaceId\')]'
                }}
              }}
            }}
          }}
        }}
      }}
    }}
    parameters: {{
      workspaceId: {{
        type: 'String'
      }}
    }}
  }}
}}

resource assignment 'Microsoft.Authorization/policyAssignments@2022-06-01' = {{
  name: {assignment_name}
  properties: {{
    displayName: {assignment_display}
    policyDefinitionId: policyDef.id
    parameters: {{
      workspaceId: {{
        value: workspaceId
      }}
    }}
  }}
  identity: {{
    type: 'SystemAssigned'
  }}
  location: managedIdentityLocation
}}

resource roleAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {{
  name: guid(subscription().id, assignment.id, logAnalyticsContributorRoleId)
  properties: {{
    roleDefinitionId: logAnalyticsContributorRoleId
    principalId: assignment.identity.principalId
    principalType: 'ServicePrincipal'
  }}
}}
"#,
        id_c = bicep_comment(&control.id),
        scope_c = bicep_comment(scope),
        target_type_c = bicep_comment(target_type),
        def_name = bicep_str(&format!("estatetrace-{id_safe}-diag")),
        def_display = bicep_str(&format!("EstateTrace {} diagnostics", control.id)),
        target_type = bicep_str(target_type),
        diag_type = bicep_str(&format!("{target_type}/providers/diagnosticSettings")),
        assignment_name = bicep_str(&format!("estatetrace-{id_safe}")),
        assignment_display = bicep_str(&format!("EstateTrace {}", control.id)),
    )
}

/// Audit definition for the control's first check, or the reason it is not exportable.
fn render_audit_bicep(control: &Control, scope: &str) -> Result<String, String> {
    let condition = audit_condition(control)?;
    let id_safe = policy_resource_name(&control.id);
    Ok(format!(
        r#"// EstateTrace export for control {id_c} — audit
// Scope: {scope_c}

targetScope = 'subscription'

resource policyDef 'Microsoft.Authorization/policyDefinitions@2021-06-01' = {{
  name: {def_name}
  properties: {{
    displayName: {def_display}
    mode: 'Indexed'
    policyRule: {{
      if: {{
        {condition}
      }}
      then: {{
        effect: 'audit'
      }}
    }}
  }}
}}

resource assignment 'Microsoft.Authorization/policyAssignments@2022-06-01' = {{
  name: {assignment_name}
  properties: {{
    displayName: {assignment_display}
    policyDefinitionId: policyDef.id
  }}
}}
"#,
        id_c = bicep_comment(&control.id),
        scope_c = bicep_comment(scope),
        def_name = bicep_str(&format!("estatetrace-{id_safe}-audit")),
        def_display = bicep_str(&format!("EstateTrace {} audit", control.id)),
        assignment_name = bicep_str(&format!("estatetrace-{id_safe}")),
        assignment_display = bicep_str(&format!("EstateTrace {}", control.id)),
        condition = condition,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::{parse_pack_yaml, pilot_pack};

    #[test]
    fn exp01_prefers_builtin_for_rg_tag_inheritance() {
        let pack = pilot_pack();
        let preview = suggest_and_preview(&pack, "FIN-014", &[], &[], "/subscriptions/s1").unwrap();
        assert_eq!(preview.mapping["definition"], "builtin");
        assert!(preview.bicep.contains(BUILTIN_INHERIT_TAG_IF_MISSING));
        assert!(!preview.bicep.contains("Microsoft.Authorization/policyDefinitions@"));
    }

    #[test]
    fn exp02_dine_uses_applies_to_resource_type_and_flags_overlap() {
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
        let pack = parse_pack_yaml(yaml).unwrap();
        let existing = vec![json!({ "id": "existing-1", "control_id": "LOG-SA" })];
        let preview =
            suggest_and_preview(&pack, "LOG-SA", &[], &existing, "/subscriptions/s1").unwrap();
        assert!(preview.bicep.contains("Microsoft.Storage/storageAccounts"));
        assert!(!preview.bicep.contains("Microsoft.KeyVault/vaults"));
        assert!(preview.overlap_warning.is_some());
    }

    #[test]
    fn bicep_str_escapes_quote_interpolation_and_line_breaks() {
        assert_eq!(bicep_str("plain"), "'plain'");
        assert_eq!(bicep_str("a'b"), r"'a\'b'");
        assert_eq!(bicep_str("${x}"), r"'\${x}'");
        assert_eq!(bicep_str("$x {y}"), "'$x {y}'");
        assert_eq!(bicep_str("a\\b\n\r\t"), r"'a\\b\n\r\t'");
        assert_eq!(bicep_str("\u{7}"), r"'\u{7}'");
    }

    #[test]
    fn bicep_comment_strips_line_breaks() {
        let c = bicep_comment("a\nb\rc\u{2028}d");
        assert_eq!(c, "a b c d");
    }

    #[test]
    fn policy_resource_name_is_plain_deterministic_and_bounded() {
        assert_eq!(policy_resource_name("fin-014"), "fin-014");
        assert_ne!(policy_resource_name("FIN_014"), policy_resource_name("fin-014"));
        let a = policy_resource_name("A.B");
        assert_ne!(a, policy_resource_name("A-B"));
        assert_eq!(a, policy_resource_name("A.B"));
        let long = policy_resource_name(&"x".repeat(100));
        assert_eq!(long.len(), 41);
        // prefix + fragment + longest suffix stays within Azure's 64-character name limit
        assert!(format!("estatetrace-{long}-modify-tag").len() <= 64);
        assert!(long.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
    }
}