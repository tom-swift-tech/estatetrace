use crate::pack::Control;
use chrono::Utc;
use estatetrace_core::{
    classify_resource, ClassificationRule, EnvironmentClass, EvalOutcome, Evaluation, ResourceId,
    ResourceObservation, Severity,
};
use serde_json::Value;
use uuid::Uuid;

pub fn evaluate_control(control: &Control, obs: &ResourceObservation) -> Evaluation {
    evaluate_control_with_env(control, obs, None)
}

pub fn evaluate_control_with_env(
    control: &Control,
    obs: &ResourceObservation,
    environment: Option<&EnvironmentClass>,
) -> Evaluation {
    let resource_view = serde_json::json!({
        "tags": obs.tags,
        "properties": obs.properties,
        "location": obs.location,
        "type": obs.resource_type,
        "resourceGroup": obs.resource_group,
        "name": obs.name,
    });
    let outcome = if control.manual {
        if !applies(control, obs, environment) {
            EvalOutcome::Inapplicable
        } else {
            EvalOutcome::Unknown
        }
    } else if !applies(control, obs, environment) {
        EvalOutcome::Inapplicable
    } else {
        evaluate_control_on_value(control, &resource_view)
    };

    Evaluation {
        id: Uuid::new_v4().to_string(),
        observation_id: obs.id.clone(),
        resource_id: obs.resource_id.clone(),
        control_id: control.id.clone(),
        control_revision: control.source.revision.clone(),
        outcome,
        severity: Severity::parse(&control.severity).unwrap_or(Severity::Medium),
        evidence: serde_json::json!({
            "field": control.check.field,
            "operator": control.check.operator,
            "observed": field_value(&resource_view, &control.check.field),
            "manual": control.manual,
            "grace_period_hours": control.grace_period_hours,
            "environment": environment.map(|e| e.as_str()),
        }),
        evaluated_at: Utc::now(),
    }
}

pub fn evaluate_control_on_value(control: &Control, resource: &Value) -> EvalOutcome {
    if control.manual {
        return EvalOutcome::Unknown;
    }
    let lookup = field_lookup(resource, &control.check.field);
    match control.check.operator.as_str() {
        "exists" => match lookup {
            FieldLookup::UnreadableParent => EvalOutcome::Unknown,
            FieldLookup::MissingKey => EvalOutcome::Fail,
            FieldLookup::Found(Value::Null) => EvalOutcome::Fail,
            FieldLookup::Found(_) => EvalOutcome::Pass,
        },
        "nonempty" => match lookup {
            FieldLookup::UnreadableParent => EvalOutcome::Unknown,
            FieldLookup::MissingKey => EvalOutcome::Fail,
            FieldLookup::Found(Value::Null) => EvalOutcome::Fail,
            FieldLookup::Found(Value::String(s)) if s.trim().is_empty() => EvalOutcome::Fail,
            FieldLookup::Found(Value::String(_)) => EvalOutcome::Pass,
            FieldLookup::Found(Value::Array(a)) if a.is_empty() => EvalOutcome::Fail,
            FieldLookup::Found(_) => EvalOutcome::Pass,
        },
        "equals" => match (lookup.value(), control.check.value.as_ref()) {
            (None, _) => EvalOutcome::Unknown,
            (Some(obs), Some(expected)) => {
                if values_equal(obs, expected) {
                    EvalOutcome::Pass
                } else {
                    EvalOutcome::Fail
                }
            }
            _ => EvalOutcome::Unknown,
        },
        "not_equals" => match (lookup.value(), control.check.value.as_ref()) {
            (None, _) => EvalOutcome::Unknown,
            (Some(obs), Some(expected)) => {
                if values_equal(obs, expected) {
                    EvalOutcome::Fail
                } else {
                    EvalOutcome::Pass
                }
            }
            _ => EvalOutcome::Unknown,
        },
        "in" => match (lookup.value(), control.check.value.as_ref()) {
            (None, _) => EvalOutcome::Unknown,
            (Some(obs), Some(Value::Array(arr))) => {
                if arr.iter().any(|v| values_equal(obs, v)) {
                    EvalOutcome::Pass
                } else {
                    EvalOutcome::Fail
                }
            }
            _ => EvalOutcome::Unknown,
        },
        "not_in" => match (lookup.value(), control.check.value.as_ref()) {
            (None, _) => EvalOutcome::Unknown,
            (Some(obs), Some(Value::Array(arr))) => {
                if arr.iter().any(|v| values_equal(obs, v)) {
                    EvalOutcome::Fail
                } else {
                    EvalOutcome::Pass
                }
            }
            _ => EvalOutcome::Unknown,
        },
        _ => EvalOutcome::Unknown,
    }
}

fn applies(
    control: &Control,
    obs: &ResourceObservation,
    environment: Option<&EnvironmentClass>,
) -> bool {
    if let Some(req_env) = control
        .applies_to
        .get("environment")
        .and_then(|v| v.as_str())
    {
        if let Some(env) = environment {
            if !env.as_str().eq_ignore_ascii_case(req_env) {
                return false;
            }
        }
    }
    if let Some(rt) = control.applies_to.get("resource_type").and_then(|v| v.as_str()) {
        if !obs.resource_type.eq_ignore_ascii_case(rt) {
            return false;
        }
    }
    if let Some(types) = control.applies_to.get("resource_types").and_then(|v| v.as_array()) {
        let matched = types
            .iter()
            .filter_map(|v| v.as_str())
            .any(|t| obs.resource_type.eq_ignore_ascii_case(t));
        if !matched {
            return false;
        }
    }
    if let Some(cap) = control.applies_to.get("capability").and_then(|v| v.as_str()) {
        if cap == "supports_tags" {
            // Subscriptions and role assignments do not support ARM resource tags directly.
            let lower = obs.resource_type.to_ascii_lowercase();
            if lower.starts_with("microsoft.authorization/") {
                return false;
            }
        }
    }
    true
}

#[derive(Debug, Clone, Copy)]
enum FieldLookup<'a> {
    Found(&'a Value),
    /// Parent object exists and is readable, but the leaf key is absent (e.g. `tags: {}` for `tags.CostCenter`).
    MissingKey,
    /// A parent container along the path is missing or not an object (e.g. `{}` for `tags.CostCenter`).
    UnreadableParent,
}

impl<'a> FieldLookup<'a> {
    fn value(self) -> Option<&'a Value> {
        match self {
            FieldLookup::Found(v) => Some(v),
            _ => None,
        }
    }
}

fn field_lookup<'a>(resource: &'a Value, path: &str) -> FieldLookup<'a> {
    let parts: Vec<&str> = path.split('.').collect();
    let mut cur = resource;
    for (idx, part) in parts.iter().enumerate() {
        let is_last = idx + 1 == parts.len();
        match cur {
            Value::Object(map) => {
                let next = map.get(*part).or_else(|| {
                    map.iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(part))
                        .map(|(_, v)| v)
                });
                match next {
                    Some(v) => cur = v,
                    None => {
                        return if is_last {
                            FieldLookup::MissingKey
                        } else {
                            FieldLookup::UnreadableParent
                        };
                    }
                }
            }
            _ => return FieldLookup::UnreadableParent,
        }
    }
    FieldLookup::Found(cur)
}

pub fn field_value<'a>(resource: &'a Value, path: &str) -> Option<&'a Value> {
    field_lookup(resource, path).value()
}

fn values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::String(x), Value::String(y)) => x.eq_ignore_ascii_case(y),
        _ => a == b,
    }
}

pub fn evaluate_pack_on_resources(
    controls: &[Control],
    pack_revision: &str,
    resources: &[ResourceObservation],
) -> Vec<Evaluation> {
    evaluate_pack_on_resources_with_rules(controls, pack_revision, resources, &[])
}

pub fn evaluate_pack_on_resources_with_rules(
    controls: &[Control],
    pack_revision: &str,
    resources: &[ResourceObservation],
    classification_rules: &[ClassificationRule],
) -> Vec<Evaluation> {
    let mut out = Vec::new();
    for obs in resources {
        let env = if classification_rules.is_empty() {
            None
        } else {
            Some(classify_resource(obs, classification_rules).environment)
        };
        for control in controls {
            let mut ev = evaluate_control_with_env(control, obs, env.as_ref());
            // Ensure evaluation records the pack revision under review.
            ev.control_revision = pack_revision.to_string();
            // Keep clause revision in evidence as well.
            ev.evidence
                .as_object_mut()
                .map(|m| m.insert("clause_revision".into(), control.source.revision.clone().into()));
            let _ = ResourceId::new(obs.resource_id.as_str());
            out.push(ev);
        }
    }
    out
}