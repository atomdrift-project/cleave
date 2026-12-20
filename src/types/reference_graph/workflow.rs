//! Resolve literal JavaScript commands in credentialed GitHub Actions steps.
use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::{Value, json};

use super::resolve_relative_path;
use crate::types::FileAnalysis;

const INVOCATIONS: &str = "cleave.workflow.credentialed_script_invocations";

pub(crate) fn retain_workflow_invocations(
    file_type: &str,
    tree: &Value,
    values: &mut BTreeMap<String, Value>,
) {
    if !matches!(file_type, "github_actions" | "github-actions") {
        return;
    }
    values.remove(INVOCATIONS);
    let Some(jobs) = tree.get("jobs").and_then(Value::as_object) else {
        return;
    };
    let mut invocations = Vec::new();
    for job in jobs.values() {
        let Some(steps) = job.get("steps").and_then(Value::as_array) else {
            continue;
        };
        for step in steps {
            let Some(run) = step.get("run").and_then(Value::as_str) else {
                continue;
            };
            let directory = step
                .get("working-directory")
                .or_else(|| job.pointer("/defaults/run/working-directory"))
                .or_else(|| tree.pointer("/defaults/run/working-directory"));
            let directory = match directory {
                Some(value) => match value.as_str().filter(|s| literal_relative(s)) {
                    Some(directory) => directory,
                    None => continue,
                },
                None => ".",
            };
            let run = run.trim_start();
            let target = if let Some(name) = leading_package_script(run) {
                json!({"directory": directory, "package_script": name})
            } else if let Some(path) = leading_script(run) {
                json!({"directory": directory, "path": path})
            } else {
                continue;
            };
            if has_secret_env([step, job, tree]) {
                invocations.push(target);
            }
        }
    }
    if !invocations.is_empty() {
        values.insert(INVOCATIONS.to_owned(), Value::Array(invocations));
    }
}

pub(crate) fn credentialed_workflow_scripts(
    workflow: &FileAnalysis,
    package_scripts: &HashMap<(String, String), String>,
) -> Vec<String> {
    if !matches!(
        workflow.file_type.as_str(),
        "github_actions" | "github-actions"
    ) {
        return Vec::new();
    }
    let Some(invocations) = workflow.kv.get(INVOCATIONS).and_then(Value::as_array) else {
        return Vec::new();
    };
    // The workflow and exact target must share the same repository/archive.
    let root_anchor = if let Some((root, _)) = workflow.path.rsplit_once("/.github/workflows/") {
        format!("{root}/package.json")
    } else if let Some((root, _)) = workflow.path.rsplit_once("!!.github/workflows/") {
        format!("{root}!!package.json")
    } else {
        return Vec::new();
    };
    invocations
        .iter()
        .filter_map(|call| {
            let directory = call["directory"].as_str()?;
            let manifest =
                resolve_relative_path(&root_anchor, &format!("{directory}/package.json"))?;
            if let Some(name) = call["package_script"].as_str() {
                package_scripts.get(&(manifest, name.to_owned())).cloned()
            } else {
                resolve_relative_path(&manifest, call["path"].as_str()?)
            }
        })
        .collect()
}

fn has_secret_env(scopes: [&Value; 3]) -> bool {
    let mut seen = HashSet::new();
    for scope in scopes {
        if let Some(env) = scope.get("env").and_then(Value::as_object) {
            for (name, value) in env {
                if seen.insert(name.to_ascii_uppercase())
                    && value.as_str().is_some_and(references_secret)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn references_secret(value: &str) -> bool {
    value.split("${{").skip(1).any(|expression| {
        expression.split_once("}}").is_some_and(|(body, _)| {
            let body = body.trim();
            body == "github.token" || body.starts_with("secrets.") || body.starts_with("secrets[")
        })
    })
}

fn literal_relative(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.split('/').any(|component| component == "..")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/'))
}

fn leading_package_script(command: &str) -> Option<&str> {
    let mut words = command.lines().next()?.split_ascii_whitespace();
    match (words.next(), words.next()) {
        (Some("npm"), Some("run" | "run-script"))
        | (Some("pnpm" | "yarn" | "bun"), Some("run")) => {}
        _ => return None,
    }
    let script = words.next()?;
    (!script.starts_with('-')
        && script
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.')))
    .then_some(script)
}

fn leading_script(command: &str) -> Option<&str> {
    let line = command.lines().next()?;
    let (program, rest) = line.split_once([' ', '\t'])?;
    let rest = rest.trim_start();
    let rest = match program {
        "node" | "nodejs" | "bun" => rest,
        "deno" => rest.strip_prefix("run ")?.trim_start(),
        _ => return None,
    };
    let rest = rest
        .strip_prefix("-- ")
        .map(str::trim_start)
        .unwrap_or(rest);
    let is_boundary = |c: char| c.is_ascii_whitespace() || matches!(c, ';' | '&' | '|' | '<' | '>');
    let path = if let Some(quote @ ('\'' | '"')) = rest.chars().next() {
        let (path, tail) = rest[1..].split_once(quote)?;
        if tail.chars().next().is_some_and(|c| !is_boundary(c)) {
            return None;
        }
        path
    } else {
        rest.split(is_boundary).next()?
    };
    if !literal_relative(path) || path.starts_with('-') || (program == "bun" && !path.contains('/'))
    {
        return None;
    }
    let extension = path.rsplit_once('.')?.1;
    matches!(extension, "js" | "mjs" | "cjs" | "ts" | "mts" | "cts").then_some(path)
}
