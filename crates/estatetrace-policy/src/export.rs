use crate::pack::{AzureRemediation, Control, Operator, PolicyPack};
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
            let tag_name = control
                .primary_field()
                .unwrap_or_default()
                .trim_start_matches("tags.");
            let inherit = rem.inherit_from.clone().unwrap_or_else(|| "resource_group".into());
            let use_builtin = inherit.eq_ignore_ascii_case("resource_group")
                && rem.when.as_deref().unwrap_or("absent").eq_ignore_ascii_case("absent");
            let bicep = if use_builtin {
                render_builtin_inherit_tag_bicep(control, tag_name, target_scope)
            } else {
                render_modify_tag_bicep(control, tag_name, &inherit, target_scope)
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
            let bicep = render_dine_diagnostics_bicep(control, target_scope);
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
        "deny" => (
            "deny".into(),
            false,
            "Blocking deny requires explicit policy-owner approval; defaulting suggestion to audit".into(),
            vec![],
            render_audit_bicep(control, target_scope),
            json!({
                "control_id": control.id,
                "effect": "audit",
                "requested_effect": "deny",
            }),
        ),
        _ => {
            let bicep = render_audit_bicep(control, target_scope);
            (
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
            )
        }
    }
}

fn render_builtin_inherit_tag_bicep(control: &Control, tag_name: &str, scope: &str) -> String {
    format!(
        r#"// EstateTrace export for control {id} (clause {clause})
// Scope: {scope}
// Definition: Azure built-in "Inherit a tag from the resource group if missing"
// Effect: modify — supplies missing tag from resource group
// Future creates/updates only. Trigger a remediation task separately for existing resources.
// To stop future corrections: delete or unassign this policy assignment.
// Restoring prior values requires a separate authorized change.

targetScope = 'subscription'

@description('Tag name required by control {id}')
param tagName string = '{tag_name}'

@description('Location for the policy assignment managed identity')
param managedIdentityLocation string = deployment().location

// Least-privilege Tag Contributor role definition ID
var tagContributorRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4a9ae827-6dc8-4573-8ac7-8239d42aa03f')

resource assignment 'Microsoft.Authorization/policyAssignments@2022-06-01' = {{
  name: 'estatetrace-{id_safe}'
  properties: {{
    displayName: 'EstateTrace {id} (built-in inherit tag)'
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
        id = control.id,
        id_safe = control.id.replace('_', "-").to_ascii_lowercase(),
        clause = control.source.clause,
        scope = scope,
        tag_name = tag_name,
        builtin_id = BUILTIN_INHERIT_TAG_IF_MISSING,
    )
}

fn render_modify_tag_bicep(control: &Control, tag_name: &str, inherit_from: &str, scope: &str) -> String {
    format!(
        r#"// EstateTrace export for control {id} (clause {clause})
// Scope: {scope}
// Effect: modify — supplies missing tag from {inherit}
// Future creates/updates only. Select a remediation task separately for existing resources.
// To stop future corrections: delete or unassign this policy assignment.
// Restoring prior values requires a separate authorized change.

targetScope = 'subscription'

@description('Tag name required by control {id}')
param tagName string = '{tag_name}'

@description('Location for the policy assignment managed identity')
param managedIdentityLocation string = deployment().location

// Least-privilege Tag Contributor role definition ID
var tagContributorRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4a9ae827-6dc8-4573-8ac7-8239d42aa03f')

resource policyDef 'Microsoft.Authorization/policyDefinitions@2021-06-01' = {{
  name: 'estatetrace-{id_safe}-modify-tag'
  properties: {{
    displayName: 'EstateTrace {id} require tag'
    mode: 'Indexed'
    policyRule: {{
      if: {{
        allOf: [
          {{
            field: 'tags[\'${{tagName}}\']'
            exists: false
          }}
          {{
            value: '[resourceGroup().tags[\'${{tagName}}\']]'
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
              value: '[resourceGroup().tags[\'${{tagName}}\']]'
            }}
          ]
        }}
      }}
    }}
  }}
}}

resource assignment 'Microsoft.Authorization/policyAssignments@2022-06-01' = {{
  name: 'estatetrace-{id_safe}'
  properties: {{
    displayName: 'EstateTrace {id}'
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
        id = control.id,
        id_safe = control.id.replace('_', "-").to_ascii_lowercase(),
        clause = control.source.clause,
        scope = scope,
        inherit = inherit_from,
        tag_name = tag_name,
    )
}

fn render_dine_diagnostics_bicep(control: &Control, scope: &str) -> String {
    let target_type = control
        .effective_targets()
        .iter()
        .find_map(|t| t.resource_type.filter(|rt| *rt != "*"))
        .unwrap_or("Microsoft.KeyVault/vaults")
        .to_string();
    format!(
        r#"// EstateTrace export for control {id}
// Scope: {scope}
// Target resource type: {target_type}
// Effect: deployIfNotExists — diagnostic settings
// Show evaluation delay, identity, permissions and expected cost to operators.

targetScope = 'subscription'

@description('Log Analytics workspace resource ID')
param workspaceId string

@description('Location for the policy assignment managed identity')
param managedIdentityLocation string = deployment().location

var logAnalyticsContributorRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '92aaf0da-9dab-42b6-94a3-d43ce8d16293')

resource policyDef 'Microsoft.Authorization/policyDefinitions@2021-06-01' = {{
  name: 'estatetrace-{id_safe}-diag'
  properties: {{
    displayName: 'EstateTrace {id} diagnostics'
    mode: 'Indexed'
    policyRule: {{
      if: {{
        field: 'type'
        equals: '{target_type}'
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
                    type: '{target_type}/providers/diagnosticSettings'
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
  name: 'estatetrace-{id_safe}'
  properties: {{
    displayName: 'EstateTrace {id}'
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
        id = control.id,
        id_safe = control.id.replace('_', "-").to_ascii_lowercase(),
        scope = scope,
        target_type = target_type,
    )
}

fn render_audit_bicep(control: &Control, scope: &str) -> String {
    let leaf = control
        .effective_targets()
        .first()
        .and_then(|t| t.check.leaves().first().cloned());
    let field = leaf.as_ref().map(|l| l.field.as_str()).unwrap_or_default();
    let field_expr = if let Some(tag) = field.strip_prefix("tags.") {
        format!("tags['{tag}']")
    } else {
        field.to_string()
    };
    let value = leaf.as_ref().and_then(|l| l.value.as_ref());
    let condition = match leaf.as_ref().map(|l| l.operator) {
        Some(Operator::In) => {
            let list = value
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str())
                        .map(|s| format!("'{s}'"))
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            format!("field: '{field_expr}'\n        notIn: [{list}]")
        }
        Some(Operator::Equals) => {
            let val = value.and_then(|v| v.as_str()).unwrap_or("");
            format!("field: '{field_expr}'\n        notEquals: '{val}'")
        }
        _ => format!("field: '{field_expr}'\n        exists: false"),
    };
    format!(
        r#"// EstateTrace export for control {id} — audit
// Scope: {scope}

targetScope = 'subscription'

resource policyDef 'Microsoft.Authorization/policyDefinitions@2021-06-01' = {{
  name: 'estatetrace-{id_safe}-audit'
  properties: {{
    displayName: 'EstateTrace {id} audit'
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
  name: 'estatetrace-{id_safe}'
  properties: {{
    displayName: 'EstateTrace {id}'
    policyDefinitionId: policyDef.id
  }}
}}
"#,
        id = control.id,
        id_safe = control.id.replace('_', "-").to_ascii_lowercase(),
        scope = scope,
        condition = condition,
    )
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
}