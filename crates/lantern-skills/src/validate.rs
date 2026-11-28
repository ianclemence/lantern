//! Validators for the artifacts the audit workflow produces.
//!
//! `validate-findings` checks `findings.json` against the embedded report
//! schema and the contract's semantic rules; `validate-ledger` checks a
//! coverage ledger's identity, ownership and state invariants. They are the
//! Rust face of the two validators that ship with the skill, so a run can
//! prove its own output before it reports.

use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};

/// Input size cap, matching the skill's validators.
pub const MAX_INPUT_BYTES: usize = 5 * 1024 * 1024;
/// Errors reported before the list is capped.
pub const MAX_ERRORS: usize = 100;
/// Maximum coverage units.
const MAX_UNITS: usize = 10_000;
/// Maximum entries in any one list.
const MAX_LIST_ITEMS: usize = 1_000;

const FINGERPRINT_PATTERN: &str = "^[A-Za-z0-9][A-Za-z0-9._:/@+-]*$";
const REPORT_SCHEMA: &str = include_str!("../assets/security-audit/report-schema.json");

fn is_ignorable(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00AD}' | '\u{061C}' | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E007F}')
}

fn has_visible_prose(s: &str) -> bool {
    s.chars().any(|c| !c.is_whitespace() && !is_ignorable(c))
}

fn is_visible_text(s: &Value) -> bool {
    let Some(s) = s.as_str() else { return false };
    !s.is_empty() && s.chars().count() <= 4096 && s.trim() == s && has_visible_prose(s)
}

fn is_visible_text_max(s: &Value, max: usize) -> bool {
    let Some(s) = s.as_str() else { return false };
    !s.is_empty() && s.chars().count() <= max && s.trim() == s && has_visible_prose(s)
}

fn is_fingerprint(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '@' | '+' | '-'))
}

fn has_forbidden_path_char(s: &str) -> bool {
    s.chars()
        .any(|c| matches!(c, '\u{2028}' | '\u{2029}') || is_ignorable(c))
}

fn is_windows_reserved(segment: &str) -> bool {
    let lower = segment.to_ascii_lowercase();
    let stem = lower.split('.').next().unwrap_or("");
    matches!(
        stem,
        "con" | "prn" | "aux" | "nul" | "clock$" | "conin$" | "conout$"
    ) || (stem.len() == 4
        && (stem.starts_with("com") || stem.starts_with("lpt"))
        && stem.as_bytes()[3].is_ascii_digit()
        && stem.as_bytes()[3] != b'0')
}

/// A repository-relative path that cannot escape its root or collide with a
/// Windows device name.
pub fn is_safe_relative_path(s: &str) -> bool {
    if s.is_empty() || has_forbidden_path_char(s) || s.trim() != s {
        return false;
    }
    if s.contains('\\') || s.contains(':') || s.starts_with('~') || s.starts_with('/') {
        return false;
    }
    s.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && !seg.ends_with(' ')
            && !seg.ends_with('.')
            && !is_windows_reserved(seg)
    })
}

fn is_safe_agent_id(v: &Value) -> bool {
    let Some(s) = v.as_str() else { return false };
    if s.len() > 64 || s.is_empty() {
        return false;
    }
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit() => {}
        _ => return false,
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-') {
        return false;
    }
    !matches!(s, "con" | "prn" | "aux" | "nul")
        && !(s.len() == 4
            && (s.starts_with("com") || s.starts_with("lpt"))
            && s.as_bytes()[3].is_ascii_digit()
            && s.as_bytes()[3] != b'0')
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn canonical_coverage_id(refs: &Value, errors: &mut Vec<String>, path: &str) -> Option<String> {
    let Some(obj) = refs.as_object() else {
        errors.push(format!("{path}.canonical_refs: expected object"));
        return None;
    };
    let mut fields = vec!["surface", "boundary", "subsystem", "attack_class"];
    let with_lifecycle = obj.contains_key("lifecycle");
    if with_lifecycle {
        fields.push("lifecycle");
    }
    for field in &fields {
        match obj.get(*field) {
            None => errors.push(format!(
                "{path}.canonical_refs: missing required field {field:?}"
            )),
            Some(v)
                if !is_visible_text_max(v, 1024)
                    || has_forbidden_path_char(v.as_str().unwrap_or("")) =>
            {
                errors.push(format!(
                    "{path}.canonical_refs.{field}: invalid canonical reference"
                ))
            }
            _ => {}
        }
    }
    if obj.keys().any(|k| !fields.contains(&k.as_str())) {
        errors.push(format!("{path}.canonical_refs: contains unexpected fields"));
    }
    if obj.values().any(|v| v.as_str().is_none()) {
        return None;
    }
    Some(
        fields
            .iter()
            .map(|f| percent_encode(obj[*f].as_str().unwrap_or("")))
            .collect::<Vec<_>>()
            .join("::"),
    )
}

// ---------------------------------------------------------------------------
// Generic JSON Schema subset
// ---------------------------------------------------------------------------

fn type_matches(v: &Value, t: &str) -> bool {
    match t {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "integer" => v.as_i64().is_some() || v.as_u64().is_some(),
        "number" => v.is_number(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        _ => false,
    }
}

fn value_equals(a: &Value, b: &Value) -> bool {
    a == b
}

fn schema_errors(value: &Value, schema: &Value, path: &str, errors: &mut Vec<String>) {
    if errors.len() >= MAX_ERRORS || !schema.is_object() {
        return;
    }
    let obj = schema.as_object().unwrap();

    if let Some(types) = obj.get("type") {
        let ok = match types {
            Value::String(t) => type_matches(value, t),
            Value::Array(ts) => ts
                .iter()
                .any(|t| t.as_str().is_some_and(|t| type_matches(value, t))),
            _ => true,
        };
        if !ok {
            errors.push(format!("{path}: wrong type (expected {types})"));
            return;
        }
    }
    if let Some(Value::String(c)) = obj.get("const") {
        if value.as_str() != Some(c.as_str()) {
            errors.push(format!("{path}: expected {c:?}, got {value}"));
        }
    }
    if let Some(Value::Array(values)) = obj.get("enum") {
        if !values.iter().any(|v| value_equals(v, value)) {
            errors.push(format!("{path}: value {value} is not one of {values:?}"));
        }
    }
    if let Some(min) = obj.get("minLength").and_then(Value::as_u64) {
        if value
            .as_str()
            .is_some_and(|s| (s.chars().count() as u64) < min)
        {
            errors.push(format!("{path}: shorter than {min} characters"));
        }
    }
    if obj.get("visibleContent") == Some(&Value::Bool(true)) && !is_visible_text(value) {
        errors.push(format!("{path}: must contain visible prose"));
    }
    if let Some(Value::String(pattern)) = obj.get("pattern") {
        if pattern == FINGERPRINT_PATTERN {
            if let Some(s) = value.as_str() {
                if !is_fingerprint(s) {
                    errors.push(format!("{path}: invalid fingerprint {s:?}"));
                }
            }
        }
    }
    if let Some(min) = obj.get("minimum").and_then(Value::as_i64) {
        if value.as_i64().is_some_and(|n| n < min) {
            errors.push(format!("{path}: below minimum {min}"));
        }
    }

    match value {
        Value::Array(items) => {
            if let Some(min) = obj.get("minItems").and_then(Value::as_u64) {
                if (items.len() as u64) < min {
                    errors.push(format!("{path}: needs at least {min} item(s)"));
                }
            }
            if obj.get("uniqueItems") == Some(&Value::Bool(true)) {
                let mut seen: HashSet<String> = HashSet::new();
                for item in items {
                    let key = serde_json::to_string(item).unwrap_or_default();
                    if !seen.insert(key) {
                        errors.push(format!("{path}: duplicate item"));
                    }
                }
            }
            if let Some(item_schema) = obj.get("items") {
                for (i, item) in items.iter().enumerate() {
                    schema_errors(item, item_schema, &format!("{path}[{i}]"), errors);
                }
            }
        }
        Value::Object(map) => {
            if let Some(Value::Array(required)) = obj.get("required") {
                for field in required.iter().filter_map(Value::as_str) {
                    if !map.contains_key(field) {
                        errors.push(format!("{path}: missing required field {field:?}"));
                    }
                }
            }
            if let Some(Value::Object(props)) = obj.get("properties") {
                for (key, prop_schema) in props {
                    if let Some(v) = map.get(key) {
                        schema_errors(v, prop_schema, &format!("{path}.{key}"), errors);
                    }
                }
            }
            if obj.get("additionalProperties") == Some(&Value::Bool(false)) {
                let allowed: HashSet<&str> = obj
                    .get("properties")
                    .and_then(Value::as_object)
                    .map(|p| p.keys().map(String::as_str).collect())
                    .unwrap_or_default();
                for key in map.keys() {
                    if !allowed.contains(key.as_str()) {
                        errors.push(format!("{path}: unexpected field {key:?}"));
                    }
                }
            }
        }
        _ => {}
    }

    if let Some(Value::Array(branches)) = obj.get("oneOf") {
        let mut passing = 0;
        for branch in branches {
            let mut local = Vec::new();
            schema_errors(value, branch, path, &mut local);
            if local.is_empty() {
                passing += 1;
            }
        }
        if passing != 1 {
            errors.push(format!(
                "{path}: must match exactly one verdict variant (matched {passing})"
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// findings.json
// ---------------------------------------------------------------------------

/// Validate `findings.json` text. `Ok(count)` on success, the error list on
/// failure.
pub fn validate_findings(text: &str) -> Result<usize, Vec<String>> {
    if text.len() > MAX_INPUT_BYTES {
        return Err(vec![format!("input exceeds {MAX_INPUT_BYTES} bytes")]);
    }
    let value: Value =
        serde_json::from_str(text).map_err(|e| vec![format!("invalid JSON: {e}")])?;
    let Some(findings) = value.as_array() else {
        return Err(vec!["$: expected a top-level array".into()]);
    };
    let schema: Value =
        serde_json::from_str(REPORT_SCHEMA).expect("the embedded report schema is valid JSON");
    let mut errors = Vec::new();
    schema_errors(&value, &schema, "$", &mut errors);
    if errors.is_empty() {
        semantic_findings(findings, &mut errors);
    }
    if errors.is_empty() {
        Ok(findings.len())
    } else {
        Err(errors)
    }
}

fn semantic_findings(findings: &[Value], errors: &mut Vec<String>) {
    let mut fingerprints: HashMap<&str, usize> = HashMap::new();
    let mut previous: Option<&str> = None;
    for (i, f) in findings.iter().enumerate() {
        if errors.len() >= MAX_ERRORS {
            return;
        }
        let Some(f) = f.as_object() else { continue };
        let base = format!("$[{i}]");
        if let Some(fp) = f.get("fingerprint").and_then(Value::as_str) {
            if let Some(prev) = fingerprints.get(fp) {
                errors.push(format!(
                    "{base}.fingerprint: duplicate of $[{prev}].fingerprint"
                ));
            } else {
                fingerprints.insert(fp, i);
            }
            if previous.is_some_and(|p| p > fp) {
                errors.push(format!(
                    "{base}.fingerprint: findings must be sorted lexicographically"
                ));
            }
            previous = Some(fp);
        }
        for field in ["trace", "evidence"] {
            if let Some(Value::Array(entries)) = f.get(field) {
                for (j, e) in entries.iter().enumerate() {
                    let Some(e) = e.as_object() else { continue };
                    if e.get("line")
                        .is_some_and(|l| l.as_i64().map(|n| n < 1).unwrap_or(true))
                    {
                        errors.push(format!(
                            "{base}.{field}[{j}].line: must be a positive integer"
                        ));
                    }
                    if let Some(file) = e.get("file").and_then(Value::as_str) {
                        if !is_safe_relative_path(file) {
                            errors.push(format!(
                                "{base}.{field}[{j}].file: must be a safe repository-relative source path"
                            ));
                        }
                    }
                }
            }
        }
        if let Some(changes) = f
            .get("remediation")
            .and_then(|r| r.get("code_changes"))
            .and_then(Value::as_array)
        {
            for (j, change) in changes.iter().enumerate() {
                if let Some(name) = change.get("file_name").and_then(Value::as_str) {
                    if !is_safe_relative_path(name) {
                        errors.push(format!(
                            "{base}.remediation.code_changes[{j}].file_name: must be a safe repository-relative source path"
                        ));
                    }
                }
            }
        }
        if let Some(Value::Array(trace)) = f.get("trace") {
            match trace.len() {
                0 => {}
                1 => {
                    let kind = trace[0].get("kind").and_then(Value::as_str);
                    if !matches!(kind, Some("entrypoint") | Some("sink")) {
                        errors.push(format!("{base}.trace[0].kind: a one-line trace must be \"entrypoint\" or \"sink\""));
                    }
                }
                n => {
                    if trace[0].get("kind").and_then(Value::as_str) != Some("entrypoint") {
                        errors.push(format!("{base}.trace[0].kind: must be \"entrypoint\""));
                    }
                    if trace[n - 1].get("kind").and_then(Value::as_str) != Some("sink") {
                        errors.push(format!("{base}.trace[{}].kind: must be \"sink\"", n - 1));
                    }
                    for (j, step) in trace.iter().enumerate().take(n - 1).skip(1) {
                        if step.get("kind").and_then(Value::as_str) != Some("propagation") {
                            errors.push(format!("{base}.trace[{j}].kind: must be \"propagation\""));
                        }
                    }
                }
            }
        }

        match f.get("verdict").and_then(Value::as_str) {
            Some("confirmed") => {
                for forbidden in [
                    "claimed_root_cause",
                    "blockers",
                    "validation_plan",
                    "reason",
                ] {
                    if f.contains_key(forbidden) {
                        errors.push(format!(
                            "{base}: confirmed finding must not contain {forbidden:?}"
                        ));
                    }
                }
                if !f
                    .get("execution")
                    .and_then(|e| e.get("observed_result"))
                    .is_some_and(is_visible_text)
                {
                    errors.push(format!(
                        "{base}: confirmed finding requires a visible execution observed_result"
                    ));
                }
                if !f
                    .get("remediation")
                    .and_then(|r| r.get("strategy"))
                    .is_some_and(is_visible_text)
                {
                    errors.push(format!(
                        "{base}: confirmed finding requires visible remediation"
                    ));
                }
                let rank = |s: Option<&Value>| match s.and_then(Value::as_str) {
                    Some("informational") => Some(0),
                    Some("low") => Some(1),
                    Some("medium") => Some(2),
                    Some("high") => Some(3),
                    Some("critical") => Some(4),
                    _ => None,
                };
                let severity = f.get("severity");
                let overall = rank(severity.and_then(|s| s.get("overall_severity")));
                let impact = rank(
                    severity
                        .and_then(|s| s.get("impact"))
                        .and_then(|i| i.get("score")),
                );
                if let (Some(overall), Some(impact)) = (overall, impact) {
                    if overall > impact {
                        errors.push(format!(
                            "{base}.severity.overall_severity: cannot exceed demonstrated impact"
                        ));
                    }
                }
            }
            Some("needs_validation") => {
                if f.contains_key("severity") {
                    errors.push(format!(
                        "{base}: needs_validation finding must not contain \"severity\""
                    ));
                }
                for forbidden in ["execution", "remediation", "reason", "root_cause"] {
                    if f.contains_key(forbidden) {
                        errors.push(format!(
                            "{base}: needs_validation finding must not contain {forbidden:?}"
                        ));
                    }
                }
                let plan = f.get("validation_plan");
                let local = plan
                    .and_then(|p| p.get("local"))
                    .is_some_and(is_visible_text);
                let deployment = plan
                    .and_then(|p| p.get("deployment"))
                    .is_some_and(is_visible_text);
                if !local && !deployment {
                    errors.push(format!(
                        "{base}.validation_plan: requires a visible local or deployment plan"
                    ));
                }
            }
            Some("rejected") => {
                for forbidden in [
                    "severity",
                    "execution",
                    "remediation",
                    "blockers",
                    "validation_plan",
                    "root_cause",
                ] {
                    if f.contains_key(forbidden) {
                        errors.push(format!(
                            "{base}: rejected finding must not contain {forbidden:?}"
                        ));
                    }
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// coverage-ledger.json
// ---------------------------------------------------------------------------

const REQUIRED_FIELDS: &[&str] = &[
    "coverage_id",
    "canonical_refs",
    "surface",
    "boundary",
    "subsystem",
    "attack_class",
    "starting_paths",
    "ordinary_attack_class_block",
    "selected_companion_blocks",
    "excluded_blocks",
    "prior_status",
    "attempts",
    "wave",
    "status",
    "agent_id",
    "reviewed_paths",
    "local_checks",
    "result_fingerprints",
    "unresolved",
];
const ATTEMPT_FIELDS: &[&str] = &[
    "wave",
    "status",
    "agent_id",
    "reviewed_paths",
    "local_checks",
    "result_fingerprints",
    "unresolved",
    "reassignment_reason",
];
const STATUSES: &[&str] = &[
    "planned",
    "not_applicable",
    "out_of_scope",
    "in_progress",
    "covered",
    "candidate",
    "blocked",
    "deferred",
];
const ATTEMPT_STATUSES: &[&str] = &["covered", "candidate", "blocked"];
const PRIOR_STATUSES: &[&str] = &[
    "new",
    "prior_confirmed_same_source",
    "prior_confirmed_changed_source",
    "prior_needs_validation",
    "prior_deferred",
    "prior_blocked",
    "prior_out_of_scope",
    "prior_covered_same_source",
    "prior_covered_changed_source",
    "prior_rejected_claim_changed",
    "none",
];

/// Validate a coverage ledger.
pub fn validate_ledger(text: &str) -> Result<usize, Vec<String>> {
    if text.len() > MAX_INPUT_BYTES {
        return Err(vec![format!("input exceeds {MAX_INPUT_BYTES} bytes")]);
    }
    let value: Value =
        serde_json::from_str(text).map_err(|e| vec![format!("invalid JSON: {e}")])?;
    let Some(units) = value.as_array() else {
        return Err(vec!["$: expected a top-level array".into()]);
    };
    if units.len() > MAX_UNITS {
        return Err(vec![format!("$: exceeds {MAX_UNITS} coverage units")]);
    }
    let mut errors = Vec::new();
    let mut ids: HashMap<String, (usize, Option<String>)> = HashMap::new();
    let mut semantics: HashMap<String, (String, usize)> = HashMap::new();
    let mut previous: Option<&str> = None;

    for (i, unit) in units.iter().enumerate() {
        if errors.len() >= MAX_ERRORS {
            break;
        }
        unit_errors(unit, i, &mut errors);
        let Some(u) = unit.as_object() else { continue };
        let Some(id) = u.get("coverage_id").and_then(Value::as_str) else {
            continue;
        };

        let key = if ["surface", "boundary", "subsystem", "attack_class"]
            .iter()
            .all(|f| is_visible_text(&u[*f]))
        {
            Some(format!(
                "[{:?},{:?},{:?},{:?},{:?}]",
                u.get("surface").and_then(Value::as_str),
                u.get("boundary").and_then(Value::as_str),
                u.get("subsystem").and_then(Value::as_str),
                u.get("attack_class").and_then(Value::as_str),
                u.get("lifecycle").and_then(Value::as_str),
            ))
        } else {
            None
        };

        if let Some((prev_i, prev_key)) = ids.get(id) {
            let qualifier = if key.is_some() && prev_key.is_some() && prev_key != &key {
                "canonical identity collision with different semantic fields"
            } else {
                "duplicate coverage ID"
            };
            errors.push(format!("$[{i}].coverage_id: {qualifier} at $[{prev_i}]"));
        } else {
            ids.insert(id.to_string(), (i, key.clone()));
        }
        if let Some(key) = &key {
            if let Some((prev_id, prev_i)) = semantics.get(key) {
                if prev_id != id {
                    errors.push(format!(
                        "$[{i}].canonical_refs: semantic tuple already uses coverage ID {prev_id:?} at $[{prev_i}]"
                    ));
                }
            } else {
                semantics.insert(key.clone(), (id.to_string(), i));
            }
        }
        if previous.is_some_and(|p| p > id) {
            errors.push(format!(
                "$[{i}].coverage_id: units must be sorted lexicographically"
            ));
        }
        previous = Some(id);
    }

    if errors.is_empty() {
        Ok(units.len())
    } else {
        Err(errors)
    }
}

fn string_array(
    value: Option<&Value>,
    location: &str,
    errors: &mut Vec<String>,
    allow_empty: bool,
    fingerprints: bool,
    paths: bool,
) {
    let Some(Value::Array(items)) = value else {
        errors.push(format!("{location}: expected array"));
        return;
    };
    if !allow_empty && items.is_empty() {
        errors.push(format!("{location}: must not be empty"));
    }
    if items.len() > MAX_LIST_ITEMS {
        errors.push(format!("{location}: exceeds {MAX_LIST_ITEMS} entries"));
    }
    let mut seen = HashSet::new();
    for (i, item) in items.iter().take(MAX_LIST_ITEMS).enumerate() {
        let loc = format!("{location}[{i}]");
        let Some(s) = item.as_str() else {
            errors.push(format!("{loc}: invalid text"));
            continue;
        };
        let valid = if paths {
            is_safe_relative_path(s)
        } else {
            is_visible_text(item)
        };
        if !valid {
            errors.push(format!(
                "{loc}: invalid {}",
                if paths {
                    "repository-relative path"
                } else {
                    "text"
                }
            ));
        }
        if fingerprints && !is_fingerprint(s) {
            errors.push(format!("{loc}: invalid fingerprint"));
        }
        if !seen.insert(s) {
            errors.push(format!("{loc}: duplicate entry"));
        }
    }
}

fn empty_array(
    unit: &serde_json::Map<String, Value>,
    field: &str,
    base: &str,
    errors: &mut Vec<String>,
) {
    if unit
        .get(field)
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
    {
        errors.push(format!("{base}.{field}: must stay empty for this status"));
    }
}

fn nonempty_array(
    unit: &serde_json::Map<String, Value>,
    field: &str,
    base: &str,
    errors: &mut Vec<String>,
) {
    if !unit
        .get(field)
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
    {
        errors.push(format!("{base}.{field}: requires entries for this status"));
    }
}

fn require_owner(unit: &serde_json::Map<String, Value>, base: &str, errors: &mut Vec<String>) {
    if !is_safe_agent_id(unit.get("agent_id").unwrap_or(&Value::Null)) {
        errors.push(format!(
            "{base}.agent_id: this status requires a canonical lowercase agent ID"
        ));
    }
}

fn state_invariants(unit: &serde_json::Map<String, Value>, base: &str, errors: &mut Vec<String>) {
    let empty_evidence = |errors: &mut Vec<String>| {
        empty_array(unit, "reviewed_paths", base, errors);
        empty_array(unit, "local_checks", base, errors);
    };
    if unit.get("status").and_then(Value::as_str) != Some("candidate") {
        empty_array(unit, "result_fingerprints", base, errors);
    }
    match unit.get("status").and_then(Value::as_str) {
        Some("planned") => {
            if unit.get("agent_id").is_some_and(|v| !v.is_null()) {
                errors.push(format!("{base}.agent_id: planned unit must be unassigned"));
            }
            empty_evidence(errors);
            empty_array(unit, "unresolved", base, errors);
        }
        Some(status @ ("not_applicable" | "out_of_scope" | "deferred")) => {
            let _ = status;
            if unit.get("agent_id").is_some_and(|v| !v.is_null()) {
                errors.push(format!(
                    "{base}.agent_id: a {status:?} unit must be unassigned"
                ));
            }
            empty_evidence(errors);
            nonempty_array(unit, "unresolved", base, errors);
        }
        Some("in_progress") => {
            require_owner(unit, base, errors);
            empty_evidence(errors);
            empty_array(unit, "unresolved", base, errors);
        }
        Some("blocked") => {
            require_owner(unit, base, errors);
            nonempty_array(unit, "reviewed_paths", base, errors);
            nonempty_array(unit, "local_checks", base, errors);
            nonempty_array(unit, "unresolved", base, errors);
        }
        Some("covered") => {
            require_owner(unit, base, errors);
            nonempty_array(unit, "reviewed_paths", base, errors);
            nonempty_array(unit, "local_checks", base, errors);
            empty_array(unit, "unresolved", base, errors);
        }
        Some("candidate") => {
            require_owner(unit, base, errors);
            nonempty_array(unit, "reviewed_paths", base, errors);
            nonempty_array(unit, "local_checks", base, errors);
            nonempty_array(unit, "result_fingerprints", base, errors);
        }
        _ => {}
    }
}

fn checks(value: Option<&Value>, location: &str, errors: &mut Vec<String>) {
    let Some(Value::Array(items)) = value else {
        errors.push(format!("{location}: expected array"));
        return;
    };
    if items.len() > MAX_LIST_ITEMS {
        errors.push(format!("{location}: exceeds {MAX_LIST_ITEMS} entries"));
    }
    for (i, check) in items.iter().take(MAX_LIST_ITEMS).enumerate() {
        let base = format!("{location}[{i}]");
        let Some(c) = check.as_object() else {
            errors.push(format!("{base}: expected object"));
            continue;
        };
        for field in [
            "agent_id",
            "reviewed_paths",
            "invariant",
            "method",
            "result",
            "artifact",
        ] {
            if !c.contains_key(field) {
                errors.push(format!("{base}: missing required field {field:?}"));
            }
        }
        if !is_safe_agent_id(c.get("agent_id").unwrap_or(&Value::Null)) {
            errors.push(format!(
                "{base}.agent_id: expected a canonical lowercase agent ID"
            ));
        }
        string_array(
            c.get("reviewed_paths"),
            &format!("{base}.reviewed_paths"),
            errors,
            false,
            false,
            true,
        );
        if !c.get("invariant").is_some_and(is_visible_text) {
            errors.push(format!("{base}.invariant: invalid text"));
        }
        let method = c.get("method").and_then(Value::as_str);
        if !matches!(method, Some("source") | Some("local")) {
            errors.push(format!("{base}.method: expected \"source\" or \"local\""));
        }
        if !c.get("result").is_some_and(is_visible_text) {
            errors.push(format!("{base}.result: invalid text"));
        }
        match method {
            Some("source") => {
                if c.get("artifact").is_some_and(|v| !v.is_null()) {
                    errors.push(format!("{base}.artifact: source-only check must use null"));
                }
            }
            Some("local") => {
                let agent = c.get("agent_id").and_then(Value::as_str).unwrap_or("");
                let artifact = c.get("artifact").and_then(Value::as_str).unwrap_or("");
                let prefix = format!("agents/{agent}/artifacts/");
                if !is_safe_agent_id(c.get("agent_id").unwrap_or(&Value::Null))
                    || !is_safe_relative_path(artifact)
                    || !artifact.starts_with(&prefix)
                    || artifact.len() <= prefix.len()
                {
                    errors.push(format!(
                        "{base}.artifact: local check requires an artifact owned by its agent"
                    ));
                }
            }
            _ => {
                if c.get("artifact").is_some_and(|v| {
                    !v.is_null() && !is_safe_relative_path(v.as_str().unwrap_or(""))
                }) {
                    errors.push(format!(
                        "{base}.artifact: expected null or a safe output-relative path"
                    ));
                }
            }
        }
    }
}

fn reviewed_path_ownership(
    unit: &serde_json::Map<String, Value>,
    base: &str,
    errors: &mut Vec<String>,
) {
    let Some(Value::Array(aggregate)) = unit.get("reviewed_paths") else {
        return;
    };
    let Some(Value::Array(checks)) = unit.get("local_checks") else {
        return;
    };
    let aggregate: HashSet<&str> = aggregate.iter().filter_map(Value::as_str).collect();
    let mut owned: BTreeSet<&str> = BTreeSet::new();
    for check in checks {
        if let Some(paths) = check.get("reviewed_paths").and_then(Value::as_array) {
            owned.extend(paths.iter().filter_map(Value::as_str));
        }
    }
    for path in &aggregate {
        if !owned.contains(path) {
            errors.push(format!(
                "{base}.reviewed_paths: {path:?} has no check owner"
            ));
        }
    }
    for path in &owned {
        if !aggregate.contains(path) {
            errors.push(format!(
                "{base}.local_checks: owned path {path:?} is absent from aggregate reviewed_paths"
            ));
        }
    }
}

fn attempts(unit: &serde_json::Map<String, Value>, base: &str, errors: &mut Vec<String>) {
    let Some(Value::Array(items)) = unit.get("attempts") else {
        errors.push(format!("{base}.attempts: expected array"));
        return;
    };
    if items.len() > MAX_LIST_ITEMS {
        errors.push(format!("{base}.attempts: exceeds {MAX_LIST_ITEMS} entries"));
    }
    let mut owners: HashSet<String> = HashSet::new();
    let mut artifacts: HashSet<String> = HashSet::new();
    let mut previous_wave = 0i64;
    for (i, item) in items.iter().take(MAX_LIST_ITEMS).enumerate() {
        let ab = format!("{base}.attempts[{i}]");
        let Some(a) = item.as_object() else {
            errors.push(format!("{ab}: expected object"));
            continue;
        };
        for field in ATTEMPT_FIELDS {
            if !a.contains_key(*field) {
                errors.push(format!("{ab}: missing required field {field:?}"));
            }
        }
        match a.get("wave").and_then(Value::as_i64) {
            Some(wave) if wave >= 1 => {
                if wave <= previous_wave {
                    errors.push(format!(
                        "{ab}.wave: archived attempt waves must be strictly increasing"
                    ));
                }
                if unit
                    .get("wave")
                    .and_then(Value::as_i64)
                    .is_some_and(|w| wave >= w)
                {
                    errors.push(format!(
                        "{ab}.wave: archived attempt wave must precede the current wave"
                    ));
                }
                previous_wave = wave;
            }
            _ => errors.push(format!("{ab}.wave: expected a positive integer")),
        }
        if !a
            .get("status")
            .and_then(Value::as_str)
            .is_some_and(|s| ATTEMPT_STATUSES.contains(&s))
        {
            errors.push(format!(
                "{ab}.status: expected \"covered\", \"candidate\", or \"blocked\""
            ));
        }
        let agent = a.get("agent_id").unwrap_or(&Value::Null);
        if !is_safe_agent_id(agent) {
            errors.push(format!(
                "{ab}.agent_id: archived attempt requires a canonical lowercase agent ID"
            ));
        } else if let Some(agent) = agent.as_str() {
            if !owners.insert(agent.to_string()) {
                errors.push(format!(
                    "{ab}.agent_id: assignment owner must be fresh for each attempt"
                ));
            }
        }
        string_array(
            a.get("reviewed_paths"),
            &format!("{ab}.reviewed_paths"),
            errors,
            true,
            false,
            true,
        );
        checks(a.get("local_checks"), &format!("{ab}.local_checks"), errors);
        reviewed_path_ownership(a, &ab, errors);
        string_array(
            a.get("result_fingerprints"),
            &format!("{ab}.result_fingerprints"),
            errors,
            true,
            true,
            false,
        );
        string_array(
            a.get("unresolved"),
            &format!("{ab}.unresolved"),
            errors,
            true,
            false,
            false,
        );
        if !a.get("reassignment_reason").is_some_and(is_visible_text) {
            errors.push(format!("{ab}.reassignment_reason: invalid text"));
        }
        state_invariants(a, &ab, errors);

        if let Some(Value::Array(checks)) = a.get("local_checks") {
            for (j, check) in checks.iter().enumerate() {
                if let Some(agent) = check.get("agent_id").and_then(Value::as_str) {
                    if owners.contains(agent)
                        && Some(agent) != a.get("agent_id").and_then(Value::as_str)
                    {
                        errors.push(format!("{ab}.local_checks[{j}].agent_id: prior owner evidence must stay in its earlier attempt"));
                    }
                }
                if let Some(artifact) = check.get("artifact").and_then(Value::as_str) {
                    if artifacts.contains(artifact) {
                        errors.push(format!("{ab}.local_checks[{j}].artifact: artifact from an earlier attempt cannot be reused"));
                    }
                    if check.get("method").and_then(Value::as_str) == Some("local") {
                        artifacts.insert(artifact.to_string());
                    }
                }
            }
        }
    }
    if let Some(agent) = unit.get("agent_id").and_then(Value::as_str) {
        if owners.contains(agent) {
            errors.push(format!(
                "{base}.agent_id: current assignment owner must be fresh after reassignment"
            ));
        }
    }
    if let Some(Value::Array(checks)) = unit.get("local_checks") {
        for (j, check) in checks.iter().enumerate() {
            if let Some(agent) = check.get("agent_id").and_then(Value::as_str) {
                if owners.contains(agent) {
                    errors.push(format!("{base}.local_checks[{j}].agent_id: prior owner evidence must stay in its archived attempt"));
                }
            }
            if let Some(artifact) = check.get("artifact").and_then(Value::as_str) {
                if artifacts.contains(artifact) {
                    errors.push(format!("{base}.local_checks[{j}].artifact: artifact from an archived attempt cannot be reused"));
                }
            }
        }
    }
}

fn excluded_blocks(value: Option<&Value>, location: &str, errors: &mut Vec<String>) {
    let Some(Value::Array(items)) = value else {
        errors.push(format!("{location}: expected array"));
        return;
    };
    if items.len() > MAX_LIST_ITEMS {
        errors.push(format!("{location}: exceeds {MAX_LIST_ITEMS} entries"));
    }
    let mut seen = HashSet::new();
    for (i, item) in items.iter().take(MAX_LIST_ITEMS).enumerate() {
        let base = format!("{location}[{i}]");
        let Some(entry) = item.as_object() else {
            errors.push(format!("{base}: expected object"));
            continue;
        };
        if !entry.get("block").is_some_and(is_visible_text) {
            errors.push(format!("{base}.block: invalid text"));
        }
        if !entry.get("reason").is_some_and(is_visible_text) {
            errors.push(format!("{base}.reason: invalid text"));
        }
        if let Some(block) = entry.get("block").and_then(Value::as_str) {
            if !seen.insert(block) {
                errors.push(format!("{base}.block: duplicate entry"));
            }
        }
    }
}

fn unit_errors(unit: &Value, index: usize, errors: &mut Vec<String>) {
    let base = format!("$[{index}]");
    let Some(u) = unit.as_object() else {
        errors.push(format!("{base}: expected object"));
        return;
    };
    for field in REQUIRED_FIELDS {
        if !u.contains_key(*field) {
            errors.push(format!("{base}: missing required field {field:?}"));
        }
    }
    for field in ["surface", "boundary", "subsystem", "attack_class"] {
        if !u.get(field).is_some_and(is_visible_text) {
            errors.push(format!("{base}.{field}: invalid text"));
        }
    }
    if u.contains_key("lifecycle") && !u.get("lifecycle").is_some_and(is_visible_text) {
        errors.push(format!("{base}.lifecycle: invalid text"));
    }

    let expected = u.get("canonical_refs").and_then(|refs| {
        let expected = canonical_coverage_id(refs, errors, &base);
        if u.contains_key("lifecycle") != refs.get("lifecycle").is_some() {
            errors.push(format!(
                "{base}: lifecycle and canonical_refs.lifecycle must appear together"
            ));
        }
        expected
    });
    match u.get("coverage_id") {
        Some(id) if is_visible_text_max(id, 65536) => {
            if let (Some(expected), Some(id)) = (&expected, id.as_str()) {
                if id != expected {
                    errors.push(format!(
                        "{base}.coverage_id: expected canonical ID {expected:?}"
                    ));
                }
            }
        }
        _ => errors.push(format!("{base}.coverage_id: invalid text")),
    }

    string_array(
        u.get("starting_paths"),
        &format!("{base}.starting_paths"),
        errors,
        false,
        false,
        true,
    );
    if u.get("ordinary_attack_class_block")
        .is_some_and(|v| !v.is_null() && !is_visible_text(v))
    {
        errors.push(format!(
            "{base}.ordinary_attack_class_block: expected null or non-empty text"
        ));
    }
    string_array(
        u.get("selected_companion_blocks"),
        &format!("{base}.selected_companion_blocks"),
        errors,
        true,
        false,
        false,
    );
    excluded_blocks(
        u.get("excluded_blocks"),
        &format!("{base}.excluded_blocks"),
        errors,
    );
    if let (Some(Value::Array(selected)), Some(Value::Array(excluded))) =
        (u.get("selected_companion_blocks"), u.get("excluded_blocks"))
    {
        let selected: HashSet<&str> = selected.iter().filter_map(Value::as_str).collect();
        for (i, entry) in excluded.iter().enumerate() {
            if entry
                .get("block")
                .and_then(Value::as_str)
                .is_some_and(|b| selected.contains(b))
            {
                errors.push(format!(
                    "{base}.excluded_blocks[{i}].block: block is also selected"
                ));
            }
        }
    }
    if !u
        .get("prior_status")
        .and_then(Value::as_str)
        .is_some_and(|s| PRIOR_STATUSES.contains(&s))
    {
        errors.push(format!("{base}.prior_status: invalid value"));
    }
    if !u
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|s| STATUSES.contains(&s))
    {
        errors.push(format!("{base}.status: invalid value"));
    }
    if !u
        .get("wave")
        .and_then(Value::as_i64)
        .is_some_and(|w| w >= 1)
    {
        errors.push(format!("{base}.wave: expected a positive integer"));
    }
    if u.get("agent_id")
        .is_some_and(|v| !v.is_null() && !is_safe_agent_id(v))
    {
        errors.push(format!("{base}.agent_id: expected null or a safe agent ID"));
    }

    attempts(u, &base, errors);
    string_array(
        u.get("reviewed_paths"),
        &format!("{base}.reviewed_paths"),
        errors,
        true,
        false,
        true,
    );
    checks(
        u.get("local_checks"),
        &format!("{base}.local_checks"),
        errors,
    );
    reviewed_path_ownership(u, &base, errors);
    string_array(
        u.get("result_fingerprints"),
        &format!("{base}.result_fingerprints"),
        errors,
        true,
        true,
        false,
    );
    string_array(
        u.get("unresolved"),
        &format!("{base}.unresolved"),
        errors,
        true,
        false,
        false,
    );
    state_invariants(u, &base, errors);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_minimal_confirmed_finding_passes() {
        let doc = serde_json::json!([{
            "verdict": "confirmed",
            "fingerprint": "api.auth.bypass",
            "title": "Authentication check can be skipped",
            "description": "The handler trusts a client header.",
            "root_cause": "Missing signature verification.",
            "intended_behavior": "Reject unsigned requests.",
            "trace": [
                {"kind": "entrypoint", "file": "src/api.rs", "line": 10, "scope": "request", "description": "header read"},
                {"kind": "sink", "file": "src/auth.rs", "line": 42, "scope": "decision", "description": "check skipped"}
            ],
            "evidence": [{"file": "src/api.rs", "line": 10, "description": "header read before verification"}],
            "conditions": [{"kind": "authorization_role", "description": "any authenticated tenant"}],
            "execution": {
                "attacker_perspective": "remote tenant",
                "payloads": ["x-tenant: other"],
                "instructions": ["send the header"],
                "observed_result": "Dummy tenant record returned."
            },
            "remediation": {"strategy": "Verify the signature before dispatch.", "code_changes": []},
            "severity": {
                "likelihood": {"score": "high", "reason": "trivial to send"},
                "impact": {"score": "high", "reason": "cross-tenant read"},
                "overall_severity": "high"
            },
            "confidence": {"score": "high", "reason": "reproduced locally"}
        }]);
        let count = validate_findings(&doc.to_string()).unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn severity_may_not_exceed_impact_and_needs_validation_has_no_severity() {
        let bad = serde_json::json!([{
            "verdict": "confirmed", "fingerprint": "a", "title": "t", "description": "d",
            "root_cause": "r", "intended_behavior": "i",
            "trace": [{"kind": "entrypoint", "file": "a.rs", "line": 1, "scope": "s", "description": "d"}],
            "evidence": [{"file": "a.rs", "line": 1, "description": "d"}],
            "conditions": [],
            "execution": {"attacker_perspective": "p", "payloads": ["x"], "instructions": ["i"], "observed_result": "x"},
            "remediation": {"strategy": "fix"},
            "severity": {"likelihood": {"score": "low", "reason": "r"},
                         "impact": {"score": "low", "reason": "r"},
                         "overall_severity": "critical"},
            "confidence": {"score": "low", "reason": "r"}
        }]);
        let errors = validate_findings(&bad.to_string()).unwrap_err();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("cannot exceed demonstrated impact")),
            "{errors:?}"
        );

        let nv = serde_json::json!([{
            "verdict": "needs_validation", "fingerprint": "b", "title": "t", "description": "d",
            "claimed_root_cause": "r", "trace": [{"kind": "sink", "file": "a.rs", "line": 1, "scope": "s", "description": "d"}],
            "evidence": [{"file": "a.rs", "line": 1, "description": "d"}],
            "validation_plan": {"local": "run the fixture"},
            "severity": {"overall_severity": "low"}
        }]);
        assert!(validate_findings(&nv.to_string()).is_err());
    }

    #[test]
    fn safe_paths_and_fingerprints_are_enforced() {
        assert!(is_safe_relative_path("src/api.rs"));
        for bad in [
            "/etc/passwd",
            "../x",
            "a\\b",
            "C:/x",
            "~/.ssh",
            "a//b",
            "con",
            "x.",
        ] {
            assert!(!is_safe_relative_path(bad), "{bad}");
        }
        assert!(is_fingerprint("api.auth/Login@v2+1-2"));
        assert!(!is_fingerprint("-nope"));
        assert!(!is_fingerprint("has space"));
    }

    fn unit() -> serde_json::Value {
        serde_json::json!({
            "coverage_id": "api::trust::auth::bypass",
            "canonical_refs": {"surface": "api", "boundary": "trust", "subsystem": "auth", "attack_class": "bypass"},
            "surface": "api", "boundary": "trust", "subsystem": "auth", "attack_class": "bypass",
            "starting_paths": ["src/api.rs"],
            "ordinary_attack_class_block": null,
            "selected_companion_blocks": [],
            "excluded_blocks": [],
            "prior_status": "new",
            "attempts": [],
            "wave": 1,
            "status": "planned",
            "agent_id": null,
            "reviewed_paths": [],
            "local_checks": [],
            "result_fingerprints": [],
            "unresolved": []
        })
    }

    #[test]
    fn a_planned_ledger_unit_passes_and_drift_is_caught() {
        let good = serde_json::json!([unit()]);
        assert_eq!(validate_ledger(&good.to_string()).unwrap(), 1);

        let mut drifted = unit();
        drifted["status"] = serde_json::json!("covered");
        let errors = validate_ledger(&serde_json::json!([drifted]).to_string()).unwrap_err();
        assert!(
            errors.iter().any(|e| e.contains("reviewed_paths")),
            "{errors:?}"
        );

        let mut wrong_id = unit();
        wrong_id["coverage_id"] = serde_json::json!("not-the-id");
        let errors = validate_ledger(&serde_json::json!([wrong_id]).to_string()).unwrap_err();
        assert!(
            errors.iter().any(|e| e.contains("expected canonical ID")),
            "{errors:?}"
        );
    }
}
