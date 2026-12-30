use std::collections::{BTreeMap, BTreeSet, VecDeque};

use lingopack_core::{LingoPackError, Result};

use crate::plan::Stage;

fn stage_map(stages: &[Stage]) -> Result<BTreeMap<&str, &Stage>> {
    let mut map = BTreeMap::new();
    for stage in stages {
        if map.insert(stage.id.as_str(), stage).is_some() {
            return Err(LingoPackError::InvalidPlan(format!(
                "duplicate stage id '{}'",
                stage.id
            )));
        }
    }
    for stage in stages {
        for dep in &stage.depends_on {
            if !map.contains_key(dep.as_str()) {
                return Err(LingoPackError::InvalidPlan(format!(
                    "stage '{}' depends on unknown stage '{dep}'",
                    stage.id
                )));
            }
        }
    }
    Ok(map)
}

/// Return stages in a deterministic topological order (lexicographic among ready stages).
pub fn topological_order(stages: &[Stage]) -> Result<Vec<Stage>> {
    let map = stage_map(stages)?;
    let mut indegree: BTreeMap<&str, usize> = map.keys().map(|id| (*id, 0usize)).collect();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for stage in stages {
        for dep in &stage.depends_on {
            if dep == &stage.id {
                return Err(LingoPackError::InvalidPlan(format!(
                    "stage '{}' depends on itself",
                    stage.id
                )));
            }
            *indegree.get_mut(stage.id.as_str()).expect("stage exists") += 1;
            dependents
                .entry(dep.as_str())
                .or_default()
                .push(stage.id.as_str());
        }
        dependents.entry(stage.id.as_str()).or_default();
    }
    let mut ready: BTreeSet<&str> = indegree
        .iter()
        .filter(|(_, d)| **d == 0)
        .map(|(id, _)| *id)
        .collect();
    let mut out = Vec::with_capacity(stages.len());
    while let Some(id) = ready.iter().next().copied() {
        ready.remove(id);
        out.push(map[id].clone());
        for dependent in dependents.get(id).cloned().unwrap_or_default() {
            let entry = indegree.get_mut(dependent).expect("stage exists");
            *entry -= 1;
            if *entry == 0 {
                ready.insert(dependent);
            }
        }
    }
    if out.len() != stages.len() {
        let cyclic: Vec<&str> = indegree
            .iter()
            .filter(|(_, d)| **d > 0)
            .map(|(id, _)| *id)
            .collect();
        return Err(LingoPackError::InvalidPlan(format!(
            "build plan contains a dependency cycle involving: {}",
            cyclic.join(", ")
        )));
    }
    Ok(out)
}

/// Group stages into concurrent execution layers. Every stage in a layer depends
/// only on stages from earlier layers.
pub fn execution_layers(stages: &[Stage]) -> Result<Vec<Vec<String>>> {
    let map = stage_map(stages)?;
    let mut indegree: BTreeMap<&str, usize> = map.keys().map(|id| (*id, 0usize)).collect();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for stage in stages {
        for dep in &stage.depends_on {
            *indegree.get_mut(stage.id.as_str()).expect("stage exists") += 1;
            dependents
                .entry(dep.as_str())
                .or_default()
                .push(stage.id.as_str());
        }
    }
    let mut current: BTreeSet<&str> = indegree
        .iter()
        .filter(|(_, d)| **d == 0)
        .map(|(id, _)| *id)
        .collect();
    let mut layers = Vec::new();
    let mut visited = 0usize;
    while !current.is_empty() {
        layers.push(
            current
                .iter()
                .map(|id| (*id).to_string())
                .collect::<Vec<_>>(),
        );
        visited += current.len();
        let mut next = BTreeSet::new();
        for id in &current {
            for dependent in dependents.get(*id).cloned().unwrap_or_default() {
                let entry = indegree.get_mut(dependent).expect("stage exists");
                *entry -= 1;
                if *entry == 0 {
                    next.insert(dependent);
                }
            }
        }
        current = next;
    }
    if visited != stages.len() {
        return Err(LingoPackError::InvalidPlan(
            "build plan contains a dependency cycle".into(),
        ));
    }
    Ok(layers)
}

/// Longest remaining path (number of stages) from each stage to a sink.
/// The scheduler uses this to prefer critical-path work first.
pub fn critical_path_priorities(stages: &[Stage]) -> Result<BTreeMap<String, u32>> {
    let map = stage_map(stages)?;
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for stage in stages {
        for dep in &stage.depends_on {
            dependents
                .entry(dep.as_str())
                .or_default()
                .push(stage.id.as_str());
        }
    }
    let order = topological_order(stages)?;
    let mut priorities: BTreeMap<String, u32> = BTreeMap::new();
    for stage in order.iter().rev() {
        let child_max = dependents
            .get(stage.id.as_str())
            .into_iter()
            .flatten()
            .filter_map(|id| priorities.get(*id).copied())
            .max()
            .unwrap_or(0);
        priorities.insert(stage.id.clone(), child_max + 1);
    }
    let _ = map;
    Ok(priorities)
}

/// Return reverse-dependency closure that becomes unnecessary after a failed stage.
pub fn descendants_of(stages: &[Stage], failed: &str) -> BTreeSet<String> {
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for stage in stages {
        for dep in &stage.depends_on {
            dependents
                .entry(dep.as_str())
                .or_default()
                .push(stage.id.as_str());
        }
    }
    let mut out = BTreeSet::new();
    let mut queue: VecDeque<&str> = VecDeque::from([failed]);
    while let Some(id) = queue.pop_front() {
        for dep in dependents.get(id).into_iter().flatten() {
            if out.insert((*dep).to_string()) {
                queue.push_back(dep);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{CommandSpec, StageCacheSpec};
    use lingopack_core::model::{StageKind, StageNetwork};

    fn stage(id: &str, deps: &[&str]) -> Stage {
        Stage {
            id: id.into(),
            description: String::new(),
            kind: StageKind::Build,
            depends_on: deps.iter().map(|s| s.to_string()).collect(),
            working_directory: ".".into(),
            commands: vec![CommandSpec {
                argv: vec!["true".into()],
                shell: None,
                env: BTreeMap::new(),
            }],
            environment: BTreeMap::new(),
            inputs: vec![".".into()],
            outputs: Vec::new(),
            cache: StageCacheSpec {
                enabled: true,
                paths: Vec::new(),
                incremental_paths: Vec::new(),
                package_store: Default::default(),
            },
            network: StageNetwork::None,
            timeout_secs: 60,
        }
    }

    #[test]
    fn topological_and_layers_are_deterministic() {
        let stages = vec![
            stage("c", &["a", "b"]),
            stage("b", &[]),
            stage("a", &[]),
            stage("d", &["c"]),
        ];
        let order = topological_order(&stages).unwrap();
        assert_eq!(
            order.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(),
            vec!["a", "b", "c", "d"]
        );
        let layers = execution_layers(&stages).unwrap();
        assert_eq!(layers, vec![vec!["a", "b"], vec!["c"], vec!["d"]]);
        let priorities = critical_path_priorities(&stages).unwrap();
        assert_eq!(priorities["a"], 3);
        assert_eq!(priorities["d"], 1);
    }

    #[test]
    fn detects_cycles_and_descendants() {
        let stages = vec![stage("a", &["b"]), stage("b", &["a"])];
        assert!(topological_order(&stages).is_err());
        let stages = vec![
            stage("a", &[]),
            stage("b", &["a"]),
            stage("c", &["b"]),
            stage("d", &[]),
        ];
        let descendants = descendants_of(&stages, "a");
        assert!(
            descendants.contains("b") && descendants.contains("c") && !descendants.contains("d")
        );
    }
}
