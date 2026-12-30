use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use ldap3::adapters::PagedResults;
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

const LDAP_TIMEOUT: Duration = Duration::from_secs(10);
const PAGE_SIZE: i32 = 500;
const DEFAULT_MAX_OBJECTS: u64 = 5000;
const HARD_MAX_OBJECTS: u64 = 20000;
const MAX_PATH_DEPTH: usize = 12;
const MAX_PATHS_PER_TARGET: usize = 10;
const MAX_PATH_STARTERS: usize = 500;
const ALL_PATHS_MAX_DEPTH: usize = 6;
const MAX_ENUM_PATHS_PER_START: usize = 1000;
const RECENT_ACTIVITY_DAYS: i64 = 14;
const MAX_LOCAL_ADMIN_HOSTS: usize = 20;
const LOCAL_ADMIN_SPACING_MS: u64 = 300;
const LOCAL_ADMIN_TIMEOUT_SECS: u64 = 75;
const LOCAL_ADMIN_COMMAND: &str = "net localgroup Administrators";

const UAC_ACCOUNTDISABLE: u32 = 0x0000_0002;
const UAC_TRUSTED_FOR_DELEGATION: u32 = 0x0008_0000;
const UAC_DONT_REQ_PREAUTH: u32 = 0x0040_0000;

const PRIVILEGED_GROUPS: [&str; 10] = [
    "domain admins",
    "enterprise admins",
    "schema admins",
    "administrators",
    "account operators",
    "backup operators",
    "server operators",
    "group policy creator owners",
    "key admins",
    "enterprise key admins",
];

pub fn parse_uac(value: Option<&str>) -> u32 {
    value
        .and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(0)
}

pub fn uac_has(uac: u32, flag: u32) -> bool {
    uac & flag == flag
}

pub fn is_privileged_group_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    PRIVILEGED_GROUPS.iter().any(|g| *g == lower)
}

pub fn base_dn_from_domain(domain: &str) -> String {
    domain
        .trim()
        .trim_end_matches('.')
        .split('.')
        .filter(|l| !l.trim().is_empty())
        .map(|l| format!("DC={}", l.trim()))
        .collect::<Vec<_>>()
        .join(",")
}

pub fn cn_of_dn(dn: &str) -> String {
    dn.split(',')
        .next()
        .and_then(|rdn| rdn.split_once('='))
        .map(|(_, value)| value.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| dn.to_string())
}

fn filetime_to_unix_secs(bytes: &[u8]) -> Option<i64> {
    let raw: [u8; 8] = bytes.try_into().ok()?;
    let filetime = u64::from_le_bytes(raw);
    if filetime == 0 {
        return None;
    }
    Some((filetime / 10_000_000) as i64 - 11_644_473_600)
}

pub fn recently_active_users(users: &[SearchEntry], now_secs: i64, window_days: i64) -> Vec<String> {
    let window = window_days * 86_400;
    let mut active = Vec::new();
    for entry in users {
        let stamp = entry
            .bin_attrs
            .get("lastLogonTimestamp")
            .and_then(|v| v.first())
            .and_then(|b| filetime_to_unix_secs(b));
        if stamp.is_some_and(|s| now_secs - s <= window && now_secs >= s) {
            if let Some(name) = entry
                .attrs
                .get("sAMAccountName")
                .and_then(|v| v.first())
                .cloned()
            {
                active.push(name);
            }
        }
    }
    active.sort();
    active.dedup();
    active
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    User,
    Group,
    Computer,
    Domain,
    Trust,
}

impl NodeKind {
    fn tag(self) -> &'static str {
        match self {
            NodeKind::User => "user",
            NodeKind::Group => "group",
            NodeKind::Computer => "computer",
            NodeKind::Domain => "domain",
            NodeKind::Trust => "trust",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    MemberOf,
    Session,
    Trusted,
    AdminTo,
}

impl EdgeKind {
    fn tag(self) -> &'static str {
        match self {
            EdgeKind::MemberOf => "member_of",
            EdgeKind::Session => "session",
            EdgeKind::Trusted => "trusted",
            EdgeKind::AdminTo => "admin_to",
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Node {
    pub id: String,
    pub kind: NodeKind,
    pub name: String,
    pub enabled: bool,
    pub admin_count: bool,
    pub has_spn: bool,
    pub kerberoastable: bool,
    pub asrep_roastable: bool,
    pub unconstrained_delegation: bool,
    pub privileged: bool,
    pub os: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ChainNode {
    pub id: String,
    pub kind: NodeKind,
    pub name: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AttackPath {
    pub target: String,
    pub user: String,
    pub length: usize,
    pub cost: usize,
    pub chain: Vec<ChainNode>,
}

#[derive(Debug, Default)]
pub struct Graph {
    nodes: BTreeMap<String, Node>,
    adjacency: BTreeMap<String, Vec<(String, EdgeKind)>>,
    edges: usize,
}

impl Graph {
    pub fn insert_node(&mut self, node: Node) {
        self.adjacency.entry(node.id.clone()).or_default();
        self.nodes.insert(node.id.clone(), node);
    }

    pub fn ensure_node(&mut self, id: &str, kind: NodeKind, name: &str) {
        self.nodes.entry(id.to_string()).or_insert_with(|| Node {
            id: id.to_string(),
            kind,
            name: name.to_string(),
            enabled: true,
            admin_count: false,
            has_spn: false,
            kerberoastable: false,
            asrep_roastable: false,
            unconstrained_delegation: false,
            privileged: false,
            os: None,
        });
        self.adjacency.entry(id.to_string()).or_default();
    }

    pub fn add_edge(&mut self, from: &str, to: &str, kind: EdgeKind) {
        let neighbors = self.adjacency.entry(from.to_string()).or_default();
        if !neighbors.iter().any(|(t, k)| t == to && *k == kind) {
            neighbors.push((to.to_string(), kind));
            self.edges += 1;
        }
    }

    pub fn node(&self, id: &str) -> Option<&Node> {
        self.nodes.get(id)
    }

    pub fn edge_total(&self) -> usize {
        self.edges
    }

    pub fn nodes(&self) -> impl Iterator<Item = &Node> {
        self.nodes.values()
    }

    pub fn neighbors_of(&self, id: &str) -> &[(String, EdgeKind)] {
        self.adjacency.get(id).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn all_edges(&self) -> Vec<(String, String, EdgeKind)> {
        self.adjacency
            .iter()
            .flat_map(|(from, edges)| {
                edges
                    .iter()
                    .map(move |(to, kind)| (from.clone(), to.clone(), *kind))
            })
            .collect()
    }

    pub fn node_counts(&self) -> BTreeMap<&'static str, usize> {
        let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
        for node in self.nodes.values() {
            *counts.entry(node.kind.tag()).or_default() += 1;
        }
        counts
    }

    pub fn edge_counts(&self) -> BTreeMap<&'static str, usize> {
        let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
        for neighbors in self.adjacency.values() {
            for (_to, kind) in neighbors {
                *counts.entry(kind.tag()).or_default() += 1;
            }
        }
        counts
    }

    pub fn privileged_targets(&self) -> BTreeSet<String> {
        self.nodes
            .values()
            .filter(|n| n.kind == NodeKind::Group && n.privileged)
            .map(|n| n.id.clone())
            .collect()
    }

    fn enabled_users_sorted(&self) -> Vec<&Node> {
        let mut users: Vec<&Node> = self
            .nodes
            .values()
            .filter(|n| n.kind == NodeKind::User && n.enabled)
            .collect();
        users.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        users
    }

    pub fn shortest_path(
        &self,
        start: &str,
        targets: &BTreeSet<String>,
        max_depth: usize,
    ) -> Option<Vec<String>> {
        if !self.nodes.contains_key(start) {
            return None;
        }
        if targets.contains(start) {
            return Some(vec![start.to_string()]);
        }
        let mut depth: BTreeMap<String, usize> = BTreeMap::new();
        let mut parent: BTreeMap<String, String> = BTreeMap::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        depth.insert(start.to_string(), 0);
        queue.push_back(start.to_string());
        while let Some(current) = queue.pop_front() {
            let level = depth[&current];
            if level >= max_depth {
                continue;
            }
            if let Some(neighbors) = self.adjacency.get(&current) {
                for (next, _kind) in neighbors {
                    if depth.contains_key(next) {
                        continue;
                    }
                    depth.insert(next.clone(), level + 1);
                    parent.insert(next.clone(), current.clone());
                    if targets.contains(next) {
                        let mut path = vec![next.clone()];
                        let mut cursor = current.clone();
                        while cursor != start {
                            path.push(cursor.clone());
                            cursor = parent[&cursor].clone();
                        }
                        path.push(start.to_string());
                        path.reverse();
                        return Some(path);
                    }
                    queue.push_back(next.clone());
                }
            }
        }
        None
    }

    fn chain_node(&self, id: &str) -> ChainNode {
        match self.nodes.get(id) {
            Some(node) => ChainNode {
                id: node.id.clone(),
                kind: node.kind,
                name: node.name.clone(),
            },
            None => ChainNode {
                id: id.to_string(),
                kind: NodeKind::Group,
                name: cn_of_dn(id),
            },
        }
    }

    pub fn attack_paths(&self, max_depth: usize, per_target: usize) -> Vec<AttackPath> {
        let depth = max_depth.min(ALL_PATHS_MAX_DEPTH);
        let targets = self.privileged_targets();
        let mut out = Vec::new();
        for target in &targets {
            let target_name = self
                .node(target)
                .map(|n| n.name.clone())
                .unwrap_or_else(|| target.clone());
            let mut found: Vec<AttackPath> = Vec::new();
            for user in self.enabled_users_sorted().into_iter().take(MAX_PATH_STARTERS) {
                if user.id == *target {
                    continue;
                }
                let mut routes: Vec<(usize, usize, Vec<String>)> = Vec::new();
                let mut visited = BTreeSet::from([user.id.clone()]);
                let mut path = vec![user.id.clone()];
                self.enumerate_paths(
                    &user.id,
                    target,
                    depth,
                    &mut visited,
                    &mut path,
                    0,
                    0,
                    &mut routes,
                );
                for (hops, cost, chain) in routes {
                    found.push(AttackPath {
                        target: target_name.clone(),
                        user: user.name.clone(),
                        length: hops,
                        cost,
                        chain: chain.iter().map(|id| self.chain_node(id)).collect(),
                    });
                }
            }
            found.sort_by(|a, b| {
                a.cost
                    .cmp(&b.cost)
                    .then(a.length.cmp(&b.length))
                    .then(a.user.cmp(&b.user))
                    .then_with(|| {
                        let a_ids: Vec<&str> = a.chain.iter().map(|c| c.id.as_str()).collect();
                        let b_ids: Vec<&str> = b.chain.iter().map(|c| c.id.as_str()).collect();
                        a_ids.cmp(&b_ids)
                    })
            });
            found.truncate(per_target);
            out.extend(found);
        }
        out
    }

    fn enumerate_paths(
        &self,
        current: &str,
        target: &str,
        max_depth: usize,
        visited: &mut BTreeSet<String>,
        path: &mut Vec<String>,
        hops: usize,
        cost: usize,
        out: &mut Vec<(usize, usize, Vec<String>)>,
    ) {
        if out.len() >= MAX_ENUM_PATHS_PER_START {
            return;
        }
        if current == target {
            out.push((hops, hops + cost, path.clone()));
            return;
        }
        if hops >= max_depth {
            return;
        }
        let neighbors = self
            .adjacency
            .get(current)
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        for (next, _kind) in neighbors {
            if visited.contains(next) {
                continue;
            }
            let extra = match self.nodes.get(next) {
                Some(n) if n.privileged => 1,
                _ => 0,
            };
            visited.insert(next.clone());
            path.push(next.clone());
            self.enumerate_paths(
                next,
                target,
                max_depth,
                visited,
                path,
                hops + 1,
                cost + extra,
                out,
            );
            path.pop();
            visited.remove(next);
            if out.len() >= MAX_ENUM_PATHS_PER_START {
                return;
            }
        }
    }

    pub fn flagged_names(&self, pred: impl Fn(&Node) -> bool, cap: usize) -> Vec<String> {
        let mut names: Vec<String> = self
            .nodes
            .values()
            .filter(|n| pred(n))
            .map(|n| n.name.clone())
            .collect();
        names.sort();
        names.dedup();
        names.truncate(cap);
        names
    }
}

fn attr_first(entry: &SearchEntry, name: &str) -> Option<String> {
    entry
        .attrs
        .get(name)
        .and_then(|v| v.first())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn node_from_entry(entry: &SearchEntry, kind: NodeKind) -> Node {
    let uac = parse_uac(entry.attrs.get("userAccountControl").and_then(|v| v.first()).map(|s| s.as_str()));
    let has_spn = entry
        .attrs
        .get("servicePrincipalName")
        .is_some_and(|v| v.iter().any(|s| !s.trim().is_empty()));
    let admin_count = entry
        .attrs
        .get("adminCount")
        .is_some_and(|v| v.iter().any(|s| s.trim() == "1"));
    let enabled = !uac_has(uac, UAC_ACCOUNTDISABLE);
    let name = attr_first(entry, "sAMAccountName").unwrap_or_else(|| cn_of_dn(&entry.dn));
    let privileged = if kind == NodeKind::Group {
        admin_count || is_privileged_group_name(&name)
    } else {
        admin_count
    };
    Node {
        id: entry.dn.to_lowercase(),
        kind,
        name,
        enabled,
        admin_count,
        has_spn,
        kerberoastable: kind == NodeKind::User && has_spn && enabled,
        asrep_roastable: kind == NodeKind::User && enabled && uac_has(uac, UAC_DONT_REQ_PREAUTH),
        unconstrained_delegation: kind != NodeKind::Trust && enabled
            && uac_has(uac, UAC_TRUSTED_FOR_DELEGATION),
        privileged,
        os: attr_first(entry, "operatingSystem"),
    }
}

fn stub_kind_for_dn(dn: &str) -> NodeKind {
    let lower = dn.to_lowercase();
    if lower.contains("cn=computers") || lower.contains("ou=domain controllers") {
        NodeKind::Computer
    } else {
        NodeKind::User
    }
}

#[derive(Debug, Default)]
pub struct Collected {
    pub root_dn: String,
    pub users: Vec<SearchEntry>,
    pub groups: Vec<SearchEntry>,
    pub computers: Vec<SearchEntry>,
    pub trusts: Vec<SearchEntry>,
}

impl Collected {
    pub fn total(&self) -> usize {
        self.users.len() + self.groups.len() + self.computers.len() + self.trusts.len()
    }
}

pub fn build_graph(data: &Collected) -> Graph {
    let mut graph = Graph::default();
    let domain_id = data.root_dn.to_lowercase();
    graph.insert_node(Node {
        id: domain_id.clone(),
        kind: NodeKind::Domain,
        name: cn_of_dn(&data.root_dn),
        enabled: true,
        admin_count: false,
        has_spn: false,
        kerberoastable: false,
        asrep_roastable: false,
        unconstrained_delegation: false,
        privileged: false,
        os: None,
    });
    for entry in &data.users {
        let node = node_from_entry(entry, NodeKind::User);
        let uid = node.id.clone();
        graph.insert_node(node);
        for group_dn in entry.attrs.get("memberOf").map(|v| v.as_slice()).unwrap_or(&[]) {
            let gid = group_dn.to_lowercase();
            graph.ensure_node(&gid, NodeKind::Group, &cn_of_dn(group_dn));
            graph.add_edge(&uid, &gid, EdgeKind::MemberOf);
        }
    }
    for entry in &data.groups {
        let node = node_from_entry(entry, NodeKind::Group);
        let gid = node.id.clone();
        graph.insert_node(node);
        for member_dn in entry.attrs.get("member").map(|v| v.as_slice()).unwrap_or(&[]) {
            let mid = member_dn.to_lowercase();
            graph.ensure_node(&mid, stub_kind_for_dn(member_dn), &cn_of_dn(member_dn));
            graph.add_edge(&mid, &gid, EdgeKind::MemberOf);
        }
    }
    for entry in &data.computers {
        let node = node_from_entry(entry, NodeKind::Computer);
        let cid = node.id.clone();
        graph.insert_node(node);
        for group_dn in entry.attrs.get("memberOf").map(|v| v.as_slice()).unwrap_or(&[]) {
            let gid = group_dn.to_lowercase();
            graph.ensure_node(&gid, NodeKind::Group, &cn_of_dn(group_dn));
            graph.add_edge(&cid, &gid, EdgeKind::MemberOf);
        }
    }
    for entry in &data.trusts {
        let name = attr_first(entry, "flatName")
            .or_else(|| attr_first(entry, "name"))
            .unwrap_or_else(|| cn_of_dn(&entry.dn));
        let tid = format!("trust:{}", name.to_lowercase());
        graph.insert_node(Node {
            id: tid.clone(),
            kind: NodeKind::Trust,
            name: name.clone(),
            enabled: true,
            admin_count: false,
            has_spn: false,
            kerberoastable: false,
            asrep_roastable: false,
            unconstrained_delegation: false,
            privileged: false,
            os: None,
        });
        graph.add_edge(&domain_id, &tid, EdgeKind::Trusted);
    }
    graph
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    Enum,
    Paths,
    Kerberoastable,
    AsRep,
    Session,
    LocalAdmins,
    Laps,
    Gpo,
    ExportBloodhound,
}

impl Action {
    fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw {
            "enum" => Ok(Action::Enum),
            "paths" => Ok(Action::Paths),
            "kerberoastable" => Ok(Action::Kerberoastable),
            "asrep" => Ok(Action::AsRep),
            "session" => Ok(Action::Session),
            "local-admins" => Ok(Action::LocalAdmins),
            "laps" => Ok(Action::Laps),
            "gpo" => Ok(Action::Gpo),
            "export-bloodhound" => Ok(Action::ExportBloodhound),
            other => Err(anyhow::anyhow!(
                "unknown action `{other}`; expected enum|paths|kerberoastable|asrep|session|local-admins|laps|gpo|export-bloodhound"
            )),
        }
    }
}

async fn paged_search(
    ldap: &mut Ldap,
    base: &str,
    filter: &str,
    attrs: &[&str],
    budget: &mut usize,
) -> anyhow::Result<Vec<SearchEntry>> {
    if *budget == 0 {
        return Ok(Vec::new());
    }
    let mut stream = ldap
        .streaming_search_with(
            PagedResults::new(PAGE_SIZE),
            base,
            Scope::Subtree,
            filter,
            attrs,
        )
        .await
        .map_err(|e| anyhow::anyhow!("LDAP search failed: {e}"))?;
    let mut entries = Vec::new();
    while let Some(entry) = stream
        .next()
        .await
        .map_err(|e| anyhow::anyhow!("LDAP result stream failed: {e}"))?
    {
        entries.push(SearchEntry::construct(entry));
        if entries.len() >= *budget {
            break;
        }
    }
    let truncated = entries.len() >= *budget;
    let result = stream.finish().await;
    if !truncated {
        result
            .success()
            .map_err(|e| anyhow::anyhow!("LDAP search result: {e}"))?;
    }
    *budget -= entries.len();
    Ok(entries)
}

async fn root_dse_default_naming_context(ldap: &mut Ldap) -> anyhow::Result<String> {
    let (rs, _res) = ldap
        .search("", Scope::Base, "(objectClass=*)", &["defaultNamingContext"])
        .await
        .map_err(|e| anyhow::anyhow!("rootDSE query failed: {e}"))?
        .success()
        .map_err(|e| anyhow::anyhow!("rootDSE query failed: {e}"))?;
    let value = rs
        .into_iter()
        .next()
        .and_then(|re| {
            SearchEntry::construct(re)
                .attrs
                .get("defaultNamingContext")
                .and_then(|v| v.first().cloned())
        })
        .unwrap_or_default();
    Ok(value.trim().to_string())
}

async fn collect(
    ldap: &mut Ldap,
    root_dn: &str,
    max_objects: usize,
) -> anyhow::Result<Collected> {
    let mut budget = max_objects;
    let mut data = Collected {
        root_dn: root_dn.to_string(),
        ..Default::default()
    };
    data.users = paged_search(
        ldap,
        root_dn,
        "(&(objectCategory=person)(objectClass=user))",
        &[
            "sAMAccountName",
            "adminCount",
            "userAccountControl",
            "servicePrincipalName",
            "memberOf",
            "displayName",
        ],
        &mut budget,
    )
    .await?;
    data.groups = paged_search(
        ldap,
        root_dn,
        "(objectClass=group)",
        &[
            "sAMAccountName",
            "adminCount",
            "member",
            "memberOf",
            "description",
        ],
        &mut budget,
    )
    .await?;
    data.computers = paged_search(
        ldap,
        root_dn,
        "(objectCategory=computer)",
        &[
            "sAMAccountName",
            "operatingSystem",
            "operatingSystemVersion",
            "dNSHostName",
            "userAccountControl",
            "servicePrincipalName",
            "memberOf",
            "adminCount",
        ],
        &mut budget,
    )
    .await?;
    data.trusts = paged_search(
        ldap,
        root_dn,
        "(objectClass=trustedDomain)",
        &["flatName", "name", "trustDirection", "trustType", "trustAttributes"],
        &mut budget,
    )
    .await?;
    Ok(data)
}

fn trust_evidence(data: &Collected) -> Vec<serde_json::Value> {
    data.trusts
        .iter()
        .map(|entry| {
            json!({
                "name": attr_first(entry, "flatName")
                    .or_else(|| attr_first(entry, "name"))
                    .unwrap_or_else(|| cn_of_dn(&entry.dn)),
                "direction": attr_first(entry, "trustDirection"),
                "trust_type": attr_first(entry, "trustType"),
                "attributes": attr_first(entry, "trustAttributes"),
            })
        })
        .collect()
}

pub fn parse_localgroup_output(output: &str) -> Vec<String> {
    let mut members = Vec::new();
    let mut in_members = false;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.len() >= 5 && trimmed.chars().all(|c| c == '-') {
            if in_members {
                break;
            }
            in_members = true;
            continue;
        }
        if !in_members {
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with("The command") {
            break;
        }
        members.push(trimmed.to_string());
    }
    members
}

pub fn laps_report(entries: &[SearchEntry], reveal: bool) -> Vec<serde_json::Value> {
    entries
        .iter()
        .map(|e| {
            let v1 = attr_first(e, "ms-MCS-AdmPwd");
            let v2 = attr_first(e, "ms-LAPS-Password");
            let readable = v1.is_some() || v2.is_some();
            let version = if v1.is_some() {
                "laps_v1"
            } else if v2.is_some() {
                "laps_v2"
            } else {
                "unknown"
            };
            json!({
                "computer": attr_first(e, "sAMAccountName").map(|s| s.trim_end_matches('$').to_string()),
                "dns": attr_first(e, "dNSHostName"),
                "os": attr_first(e, "operatingSystem"),
                "laps_version": version,
                "readable": readable,
                "password": if reveal { v1.or(v2) } else { None },
            })
        })
        .collect()
}

async fn laps_search(
    ldap: &mut Ldap,
    root_dn: &str,
    max_objects: usize,
) -> anyhow::Result<Vec<SearchEntry>> {
    let mut budget = max_objects;
    paged_search(
        ldap,
        root_dn,
        "(&(objectCategory=computer)(|(ms-MCS-AdmPwd=*)(ms-LAPS-Password=*)))",
        &[
            "sAMAccountName",
            "dNSHostName",
            "operatingSystem",
            "ms-MCS-AdmPwd",
            "ms-LAPS-Password",
        ],
        &mut budget,
    )
    .await
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpoLink {
    pub dn: String,
    pub enabled: bool,
    pub enforced: bool,
}

pub fn parse_gplink(raw: &str) -> Vec<GpoLink> {
    let mut links = Vec::new();
    let mut rest = raw.trim();
    while let Some(start) = rest.find('[') {
        let Some(end) = rest[start..].find(']') else {
            break;
        };
        let item = &rest[start + 1..start + end];
        rest = &rest[start + end + 1..];
        let item = item.strip_prefix("LDAP://").unwrap_or(item);
        let Some((dn, flag)) = item.rsplit_once(';') else {
            links.push(GpoLink {
                dn: item.trim().to_string(),
                enabled: true,
                enforced: false,
            });
            continue;
        };
        let flag: u32 = flag.trim().parse().unwrap_or(0);
        links.push(GpoLink {
            dn: dn.trim().to_string(),
            enabled: flag & 1 == 0,
            enforced: flag & 2 != 0,
        });
    }
    links
}

pub fn build_gpo_map(gpos: &[SearchEntry], ous: &[SearchEntry]) -> serde_json::Value {
    let mut gpo_names: BTreeMap<String, String> = BTreeMap::new();
    for g in gpos {
        let name = attr_first(g, "displayName").unwrap_or_else(|| cn_of_dn(&g.dn));
        gpo_names.insert(g.dn.to_lowercase(), name);
    }
    let linked_by_dn: BTreeMap<String, Vec<GpoLink>> = ous
        .iter()
        .map(|ou| {
            (
                ou.dn.to_lowercase(),
                parse_gplink(&attr_first(ou, "gPLink").unwrap_or_default()),
            )
        })
        .collect();
    let mut ou_rows = Vec::new();
    for ou in ous {
        let dn_lower = ou.dn.to_lowercase();
        let mut chain: Vec<String> = Vec::new();
        let mut cursor = dn_lower.as_str();
        loop {
            chain.push(cursor.to_string());
            let Some((_head, tail)) = cursor.split_once(',') else {
                break;
            };
            cursor = tail;
        }
        let linked: Vec<serde_json::Value> = linked_by_dn
            .get(&dn_lower)
            .into_iter()
            .flatten()
            .map(|link| {
                let name = gpo_names
                    .get(&link.dn.to_lowercase())
                    .cloned()
                    .unwrap_or_else(|| cn_of_dn(&link.dn));
                json!({
                    "name": name,
                    "dn": link.dn,
                    "enabled": link.enabled,
                    "enforced": link.enforced,
                })
            })
            .collect();
        let mut applied: Vec<serde_json::Value> = Vec::new();
        for ancestor in chain.iter().rev() {
            for link in linked_by_dn.get(ancestor).into_iter().flatten() {
                let name = gpo_names
                    .get(&link.dn.to_lowercase())
                    .cloned()
                    .unwrap_or_else(|| cn_of_dn(&link.dn));
                applied.push(json!({
                    "name": name,
                    "dn": link.dn,
                    "source_ou": ancestor,
                    "enabled": link.enabled,
                    "enforced": link.enforced,
                }));
            }
        }
        ou_rows.push(json!({
            "ou": attr_first(ou, "name").unwrap_or_else(|| cn_of_dn(&ou.dn)),
            "dn": ou.dn,
            "linked": linked,
            "applied": applied,
        }));
    }
    let gpo_rows: Vec<serde_json::Value> = gpos
        .iter()
        .map(|g| {
            json!({
                "name": attr_first(g, "displayName").unwrap_or_else(|| cn_of_dn(&g.dn)),
                "dn": g.dn,
                "file_sys_path": attr_first(g, "gPCFileSysPath"),
            })
        })
        .collect();
    json!({"gpos": gpo_rows, "ous": ou_rows})
}

async fn gpo_search(
    ldap: &mut Ldap,
    root_dn: &str,
    max_objects: usize,
) -> anyhow::Result<(Vec<SearchEntry>, Vec<SearchEntry>)> {
    let mut budget = max_objects;
    let gpos = paged_search(
        ldap,
        root_dn,
        "(objectClass=groupPolicyContainer)",
        &["displayName", "gPCFileSysPath"],
        &mut budget,
    )
    .await?;
    let ous = paged_search(
        ldap,
        root_dn,
        "(objectClass=organizationalUnit)",
        &["name", "gPLink", "gPOptions"],
        &mut budget,
    )
    .await?;
    Ok((gpos, ous))
}

pub fn domain_from_dn(dn: &str) -> String {
    dn.split(',')
        .filter_map(|c| {
            let t = c.trim();
            if t.len() >= 3 && t[..3].eq_ignore_ascii_case("dc=") {
                let label = t[3..].trim();
                if label.is_empty() {
                    None
                } else {
                    Some(label.to_string())
                }
            } else {
                None
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

pub fn bloodhound_export(
    graph: &Graph,
    local_admins: &[(String, Vec<String>)],
) -> serde_json::Value {
    let edges = graph.all_edges();
    let name_to_id: BTreeMap<String, String> = graph
        .nodes()
        .map(|n| (n.name.to_lowercase(), n.id.clone()))
        .collect();
    let mut group_members: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (from, to, kind) in &edges {
        if *kind == EdgeKind::MemberOf {
            group_members.entry(to.clone()).or_default().push(from.clone());
        }
    }
    let mut admin_on: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (computer, members) in local_admins {
        for member in members {
            let bare = member
                .rsplit('\\')
                .next()
                .unwrap_or(member.as_str())
                .trim()
                .to_lowercase();
            let Some(id) = name_to_id.get(&bare) else {
                continue;
            };
            let mut stack = vec![id.clone()];
            let mut seen = BTreeSet::new();
            while let Some(cur) = stack.pop() {
                if !seen.insert(cur.clone()) {
                    continue;
                }
                match graph.node(&cur) {
                    Some(n) if n.kind == NodeKind::User && n.enabled => {
                        admin_on
                            .entry(n.name.clone())
                            .or_default()
                            .insert(computer.clone());
                    }
                    Some(n) if n.kind == NodeKind::Group => {
                        if let Some(ms) = group_members.get(&cur) {
                            stack.extend(ms.iter().cloned());
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    let mut users = Vec::new();
    let mut groups = Vec::new();
    let mut computers = Vec::new();
    let mut domains = Vec::new();
    for node in graph.nodes() {
        let domain = {
            let d = domain_from_dn(&node.id);
            if d.is_empty() {
                "unknown".to_string()
            } else {
                d
            }
        };
        let member_of: Vec<String> = graph
            .neighbors_of(&node.id)
            .iter()
            .filter(|(_, k)| *k == EdgeKind::MemberOf)
            .filter_map(|(to, _)| graph.node(to).map(|n| n.name.clone()))
            .collect();
        match node.kind {
            NodeKind::User => {
                let admin_to = admin_on
                    .get(&node.name)
                    .map(|s| s.iter().cloned().collect::<Vec<_>>())
                    .unwrap_or_default();
                users.push(json!({
                    "Properties": {
                        "name": node.name,
                        "domain": domain,
                        "enabled": node.enabled,
                        "admincount": node.admin_count,
                        "spn": node.has_spn,
                        "kerberoastable": node.kerberoastable,
                        "asrep_roastable": node.asrep_roastable,
                        "unconstrained_delegation": node.unconstrained_delegation,
                    },
                    "MemberOf": member_of,
                    "AdminTo": admin_to,
                    "Sessions": [],
                    "HasSIDHistory": [],
                }));
            }
            NodeKind::Group => {
                let members: BTreeSet<String> = edges
                    .iter()
                    .filter(|(_f, t, k)| *k == EdgeKind::MemberOf && t == &node.id)
                    .filter_map(|(f, _, _)| graph.node(f).map(|n| n.name.clone()))
                    .collect();
                groups.push(json!({
                    "Properties": {
                        "name": node.name,
                        "domain": domain,
                        "admincount": node.admin_count,
                        "privileged": node.privileged,
                    },
                    "Members": members.into_iter().collect::<Vec<_>>(),
                    "MemberOf": member_of,
                }));
            }
            NodeKind::Computer => {
                computers.push(json!({
                    "Properties": {
                        "name": node.name.trim_end_matches('$'),
                        "domain": domain,
                        "enabled": node.enabled,
                        "os": node.os,
                        "admincount": node.admin_count,
                    },
                    "MemberOf": member_of,
                    "Sessions": [],
                }));
            }
            NodeKind::Domain => {
                domains.push(json!({
                    "Properties": {"name": node.name, "domain": domain},
                }));
            }
            NodeKind::Trust => {}
        }
    }
    json!({
        "data": {
            "users": users,
            "groups": groups,
            "computers": computers,
            "domains": domains,
        },
        "meta": {
            "count": users.len() + groups.len() + computers.len() + domains.len(),
            "version": 3,
        },
    })
}

fn parse_local_admin_input(value: Option<&serde_json::Value>) -> Vec<(String, Vec<String>)> {
    let Some(items) = value.and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let computer = item.get("computer")?.as_str()?.trim().to_string();
            if computer.is_empty() {
                return None;
            }
            let members = item
                .get("members")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|m| {
                            m.as_str()
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                        })
                        .collect()
                })
                .unwrap_or_default();
            Some((computer, members))
        })
        .collect()
}

fn resolve_local_admin_hosts(
    data: &Collected,
    graph: &Graph,
    input: &serde_json::Value,
) -> anyhow::Result<Vec<String>> {
    if let Some(list) = input.get("computers").and_then(|v| v.as_array()) {
        let mut hosts: Vec<String> = list
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        hosts.sort();
        hosts.dedup();
        hosts.truncate(MAX_LOCAL_ADMIN_HOSTS);
        return Ok(hosts);
    }
    let mut dns_by_name: BTreeMap<String, String> = BTreeMap::new();
    for entry in &data.computers {
        let sam = attr_first(entry, "sAMAccountName").unwrap_or_else(|| cn_of_dn(&entry.dn));
        let bare = sam.trim_end_matches('$').to_lowercase();
        if let Some(dns) = attr_first(entry, "dNSHostName") {
            dns_by_name.insert(bare, dns);
        }
    }
    let mut hosts: Vec<String> = Vec::new();
    for node in graph.nodes() {
        if node.kind != NodeKind::Computer || !node.enabled {
            continue;
        }
        let bare = node.name.trim_end_matches('$').to_lowercase();
        hosts.push(
            dns_by_name
                .get(&bare)
                .cloned()
                .unwrap_or_else(|| node.name.trim_end_matches('$').to_string()),
        );
    }
    hosts.sort();
    hosts.dedup();
    hosts.truncate(MAX_LOCAL_ADMIN_HOSTS);
    Ok(hosts)
}

fn merge_admin_edges(graph: &mut Graph, host: &str, members: &[String]) -> usize {
    let host_id = format!("computer:{}", host.to_lowercase());
    if graph.node(&host_id).is_none() {
        graph.insert_node(Node {
            id: host_id.clone(),
            kind: NodeKind::Computer,
            name: host.to_string(),
            enabled: true,
            admin_count: false,
            has_spn: false,
            kerberoastable: false,
            asrep_roastable: false,
            unconstrained_delegation: false,
            privileged: false,
            os: None,
        });
    }
    let mut added = 0;
    for member in members {
        let bare = member
            .rsplit('\\')
            .next()
            .unwrap_or(member.as_str())
            .trim()
            .to_string();
        if bare.is_empty() || bare.ends_with('$') {
            continue;
        }
        let matches: Vec<String> = graph
            .nodes()
            .filter(|n| {
                (n.kind == NodeKind::User || n.kind == NodeKind::Group)
                    && n.name.eq_ignore_ascii_case(&bare)
            })
            .map(|n| n.id.clone())
            .collect();
        for uid in matches {
            let before = graph.edge_total();
            graph.add_edge(&uid, &host_id, EdgeKind::AdminTo);
            if graph.edge_total() > before {
                added += 1;
            }
        }
    }
    added
}

pub struct AdGraph;

impl Tool for AdGraph {
    fn name(&self) -> &'static str {
        "ad_graph"
    }

    fn description(&self) -> &'static str {
        "Active Directory attack-path analysis over LDAP against a Domain \
         Controller: enumerates users, groups, computers and domain trusts \
         (paged searches), builds a directed graph of memberOf/admin-to/trust \
         edges, flags Kerberoastable (SPN set, enabled), AS-REP roastable \
         (DONT_REQ_PREAUTH) and unconstrained-delegation accounts \
         (TRUSTED_FOR_DELEGATION), and enumerates ALL simple paths from \
         enabled users to privileged groups up to depth 6, cost-ranked \
         (hops + privileged-jumps), top 10 per target. Actions: enum, paths, \
         kerberoastable, asrep, session, local-admins (WinRM `net localgroup \
         Administrators` per host via lateral_exec transport, max 20 hosts), \
         laps (ms-MCS-AdmPwd / ms-LAPS-Password presence and readability, \
         values only with reveal:true), gpo (groupPolicyContainer + OU \
         gPLink -> OU-to-GPO map with inheritance), export-bloodhound \
         (BloodHound-style JSON artifact). Read-only authenticated recon: \
         no credential extraction, no writes."
    }

    fn requires_offensive(&self) -> bool {
        true
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "Domain Controller hostname or IP, must be in scope"},
                "port": {"type": "integer", "description": "LDAP port, default 389 (636 switches to LDAPS)"},
                "bind_user": {"type": "string", "description": "bind account, optional; anonymous bind when absent"},
                "bind_pass": {"type": "string", "description": "bind password, optional"},
                "domain": {"type": "string", "description": "DNS domain (e.g. corp.local); derived from rootDSE when absent"},
                "action": {"type": "string", "description": "enum | paths | kerberoastable | asrep | session | local-admins | laps | gpo | export-bloodhound, default enum"},
                "max_objects": {"type": "integer", "description": "cap on total enumerated objects, default 5000, hard maximum 20000"},
                "computers": {"type": "array", "items": {"type": "string"}, "description": "local-admins: hostnames to enumerate, default all graph computers (max 20)"},
                "authorization": {"type": "string", "description": "local-admins: engagement reference (e.g. 'ERO-2026-114, operator approval in-session')"},
                "winrm_user": {"type": "string", "description": "local-admins: account for WinRM, `DOMAIN\\\\user`"},
                "winrm_password": {"type": "string", "description": "local-admins: password for the WinRM account"},
                "winrm_nthash": {"type": "string", "description": "local-admins: NT hash (32 hex) for WinRM pass-the-hash"},
                "winrm_port": {"type": "integer", "description": "local-admins: WinRM port, default 5985"},
                "winrm_https": {"type": "boolean", "description": "local-admins: WinRM over TLS, default false"},
                "reveal": {"type": "boolean", "description": "laps: include readable password values, default false"},
                "local_admins": {"type": "array", "description": "export-bloodhound: [{computer, members: []}] rows from action=local-admins to derive AdminTo edges"}
            },
            "required": ["host"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let (host, _resolved) = ctx
                .scoped_target(&super::str_field(&input, "host")?)
                .await?;
            let port = super::opt_u64(&input, "port", 389).min(65_535) as u16;
            let domain = super::opt_str_field(&input, "domain");
            let bind_user = super::opt_str_field(&input, "bind_user");
            let bind_pass = super::opt_str_field(&input, "bind_pass");
            let action_raw =
                super::opt_str_field(&input, "action").unwrap_or_else(|| "enum".to_string());
            let action = Action::parse(&action_raw)?;
            let max_objects =
                super::opt_u64(&input, "max_objects", DEFAULT_MAX_OBJECTS).min(HARD_MAX_OBJECTS)
                    as usize;

            let scheme = if port == 636 { "ldaps" } else { "ldap" };
            let url = format!("{scheme}://{host}:{port}");
            let settings = LdapConnSettings::new().set_conn_timeout(LDAP_TIMEOUT);
            let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &url)
                .await
                .map_err(|e| anyhow::anyhow!("LDAP connect {url} failed: {e}"))?;
            ldap3::drive!(conn);

            let bound_as = match &bind_user {
                Some(user) => {
                    let who = if user.contains('@') || user.contains('\\') {
                        user.clone()
                    } else if let Some(d) = &domain {
                        format!("{user}@{d}")
                    } else {
                        user.clone()
                    };
                    ldap.simple_bind(&who, bind_pass.as_deref().unwrap_or(""))
                        .await
                        .map_err(|e| anyhow::anyhow!("LDAP bind failed: {e}"))?
                        .success()
                        .map_err(|e| anyhow::anyhow!("LDAP bind rejected for {who}: {e}"))?;
                    who
                }
                None => {
                    ldap.simple_bind("", "")
                        .await
                        .map_err(|e| anyhow::anyhow!("LDAP anonymous bind failed: {e}"))?
                        .success()
                        .map_err(|e| anyhow::anyhow!("LDAP anonymous bind rejected: {e}"))?;
                    "anonymous".to_string()
                }
            };

            let root_dn = match &domain {
                Some(d) => base_dn_from_domain(d),
                None => root_dse_default_naming_context(&mut ldap).await?,
            };
            anyhow::ensure!(
                !root_dn.is_empty(),
                "could not determine naming context; pass `domain`"
            );

            let data = collect(&mut ldap, &root_dn, max_objects).await?;
            let laps_entries = match action {
                Action::Laps => Some(laps_search(&mut ldap, &root_dn, max_objects).await?),
                _ => None,
            };
            let (gpo_entries, ou_entries) = match action {
                Action::Gpo => gpo_search(&mut ldap, &root_dn, max_objects).await?,
                _ => (Vec::new(), Vec::new()),
            };
            let _ = ldap.unbind().await;
            let truncated = data.total() >= max_objects;
            let graph = build_graph(&data);

            let traffic_id = ctx
                .capture_protocol(
                    "ad_graph",
                    &url,
                    &format!(
                        "root_dn={root_dn} users={} groups={} computers={} trusts={}",
                        data.users.len(),
                        data.groups.len(),
                        data.computers.len(),
                        data.trusts.len()
                    ),
                    &format!(
                        "nodes={} edges={}",
                        graph.node_counts().values().sum::<usize>(),
                        graph.edge_total()
                    ),
                )
                .ok()
                .flatten()
                .map(|id| json!(id))
                .unwrap_or(json!(null));

            let kerberoastable = graph.flagged_names(|n| n.kerberoastable, 500);
            let asrep = graph.flagged_names(|n| n.asrep_roastable, 500);
            let unconstrained = graph.flagged_names(|n| n.unconstrained_delegation, 500);
            let privileged_users = graph.flagged_names(
                |n| n.kind == NodeKind::User && n.enabled && n.privileged,
                500,
            );

            let node_counts = graph.node_counts();
            let edge_counts = graph.edge_counts();
            let evidence = json!({
                "objects_enumerated": data.total(),
                "users": data.users.len(),
                "groups": data.groups.len(),
                "computers": data.computers.len(),
                "trusts": data.trusts.len(),
                "kerberoastable": kerberoastable.len(),
                "asrep_roastable": asrep.len(),
                "unconstrained_delegation": unconstrained.len(),
                "max_objects": max_objects,
                "truncated": truncated,
            });

            let mut summary = format!(
                "AD {host}:{port} base {root_dn} as {bound_as}: {} objects, {} edges ({} users, {} groups, {} computers, {} trusts)",
                data.total(),
                graph.edge_total(),
                node_counts.get("user").copied().unwrap_or(0),
                node_counts.get("group").copied().unwrap_or(0),
                node_counts.get("computer").copied().unwrap_or(0),
                node_counts.get("trust").copied().unwrap_or(0),
            );

            let mut payload = json!({
                "host": host,
                "port": port,
                "url": url,
                "root_dn": root_dn,
                "bound_as": bound_as,
                "action": action_raw,
                "graph": {
                    "nodes": node_counts,
                    "edges": edge_counts,
                    "edge_total": graph.edge_total(),
                },
                "flags": {
                    "kerberoastable": kerberoastable,
                    "asrep_roastable": asrep,
                    "unconstrained_delegation": unconstrained,
                    "privileged_users": privileged_users,
                },
                "trusts": trust_evidence(&data),
                "evidence": evidence,
                "traffic_id": traffic_id,
            });

            match action {
                Action::Enum => {}
                Action::Paths => {
                    let paths = graph.attack_paths(MAX_PATH_DEPTH, MAX_PATHS_PER_TARGET);
                    summary = format!(
                        "{summary}; {} attack path(s) to privileged groups",
                        paths.len()
                    );
                    payload["paths"] = json!(paths);
                    payload["privileged_targets"] =
                        json!(graph
                            .privileged_targets()
                            .iter()
                            .filter_map(|id| graph.node(id).map(|n| n.name.clone()))
                            .collect::<Vec<_>>());
                }
                Action::Kerberoastable => {
                    summary = format!("{summary}; {} kerberoastable", kerberoastable.len());
                    payload["kerberoastable"] = json!(kerberoastable);
                }
                Action::AsRep => {
                    summary = format!("{summary}; {} AS-REP roastable", asrep.len());
                    payload["asrep_roastable"] = json!(asrep);
                }
                Action::Session => {
                    let now_secs = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    let active = recently_active_users(&data.users, now_secs, RECENT_ACTIVITY_DAYS);
                    summary = format!(
                        "{summary}; {} user(s) authenticated in the last {RECENT_ACTIVITY_DAYS} days (lastLogonTimestamp); session edges need RPC/SMB collection and are not derivable over LDAP",
                        active.len()
                    );
                    payload["active_users"] = json!(active);
                    payload["session_note"] = json!(
                        "Active Directory does not expose logon sessions over LDAP; \
                         session edges in the graph are populated only by RPC/SMB \
                         collection, so this action reports lastLogonTimestamp \
                         recency instead of user->computer session edges"
                    );
                }
                Action::LocalAdmins => {
                    let auth = super::str_field(&input, "authorization")?;
                    anyhow::ensure!(
                        auth.trim().len() >= 6,
                        "a real authorization reference is required for local admin \
                         enumeration (engagement id or operator approval)"
                    );
                    let winrm_user = super::str_field(&input, "winrm_user")?;
                    let winrm_password = super::opt_str_field(&input, "winrm_password");
                    let winrm_nthash = super::opt_str_field(&input, "winrm_nthash");
                    anyhow::ensure!(
                        winrm_password.is_some() != winrm_nthash.is_some(),
                        "provide exactly one of winrm_password or winrm_nthash"
                    );
                    let hosts = resolve_local_admin_hosts(&data, &graph, &input)?;
                    anyhow::ensure!(
                        !hosts.is_empty(),
                        "no computers to enumerate; pass `computers` or run action=enum first"
                    );
                    let winrm_input = json!({
                        "user": winrm_user,
                        "password": winrm_password,
                        "nthash": winrm_nthash,
                        "port": super::opt_u64(&input, "winrm_port", 5985),
                        "https": input.get("winrm_https").and_then(|v| v.as_bool()).unwrap_or(false),
                    });
                    let mut graph = graph;
                    let mut rows = Vec::new();
                    let mut admin_edges = 0usize;
                    for (idx, target_host) in hosts.iter().enumerate() {
                        if idx > 0 {
                            tokio::time::sleep(Duration::from_millis(LOCAL_ADMIN_SPACING_MS)).await;
                        }
                        let outcome = tokio::time::timeout(
                            Duration::from_secs(LOCAL_ADMIN_TIMEOUT_SECS),
                            super::lateral::winrm_exec(
                                ctx,
                                &winrm_input,
                                target_host,
                                LOCAL_ADMIN_COMMAND,
                            ),
                        )
                        .await;
                        match outcome {
                            Ok(Ok(res)) => {
                                let members = parse_localgroup_output(&res.stdout);
                                admin_edges += merge_admin_edges(&mut graph, target_host, &members);
                                rows.push(json!({
                                    "computer": target_host,
                                    "members": members,
                                    "exit_code": res.exit_code,
                                }));
                            }
                            Ok(Err(e)) => {
                                rows.push(json!({"computer": target_host, "members": [], "error": e.to_string()}));
                            }
                            Err(_) => {
                                rows.push(json!({
                                    "computer": target_host,
                                    "members": [],
                                    "error": format!("timed out after {LOCAL_ADMIN_TIMEOUT_SECS}s"),
                                }));
                            }
                        }
                    }
                    summary = format!(
                        "{summary}; local Administrators from {} host(s), {} admin-on edge(s)",
                        rows.len(),
                        admin_edges
                    );
                    payload["local_admins"] = json!(rows);
                    payload["graph"]["edges"] = json!(graph.edge_counts());
                    payload["graph"]["edge_total"] = json!(graph.edge_total());
                    payload["evidence"]["admin_edges_added"] = json!(admin_edges);
                }
                Action::Laps => {
                    let reveal = input
                        .get("reveal")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let rows = laps_report(laps_entries.as_deref().unwrap_or(&[]), reveal);
                    let readable = rows
                        .iter()
                        .filter(|r| r["readable"] == json!(true))
                        .count();
                    summary = format!(
                        "{summary}; {} computer(s) with LAPS, {} readable by bind{}",
                        rows.len(),
                        readable,
                        if reveal {
                            "; values included"
                        } else {
                            "; pass reveal:true for values"
                        }
                    );
                    payload["laps"] = json!(rows);
                    payload["laps_readable"] = json!(readable);
                    payload["laps_reveal"] = json!(reveal);
                }
                Action::Gpo => {
                    let map = build_gpo_map(&gpo_entries, &ou_entries);
                    let gpo_count = map["gpos"].as_array().map(|a| a.len()).unwrap_or(0);
                    let ou_count = map["ous"].as_array().map(|a| a.len()).unwrap_or(0);
                    summary = format!("{summary}; {gpo_count} GPO(s) across {ou_count} OU(s)");
                    payload["gpo"] = map;
                }
                Action::ExportBloodhound => {
                    let local_admins = parse_local_admin_input(input.get("local_admins"));
                    let doc = bloodhound_export(&graph, &local_admins);
                    let counts = json!({
                        "users": doc["data"]["users"].as_array().map(|a| a.len()).unwrap_or(0),
                        "groups": doc["data"]["groups"].as_array().map(|a| a.len()).unwrap_or(0),
                        "computers": doc["data"]["computers"].as_array().map(|a| a.len()).unwrap_or(0),
                        "domains": doc["data"]["domains"].as_array().map(|a| a.len()).unwrap_or(0),
                    });
                    let bytes = serde_json::to_vec_pretty(&doc)?;
                    let path = ctx.write_artifact("ad_graph_bloodhound.json", &bytes)?;
                    summary = format!(
                        "{summary}; BloodHound export ({} objects) written to {}",
                        counts["users"].as_u64().unwrap_or(0)
                            + counts["groups"].as_u64().unwrap_or(0)
                            + counts["computers"].as_u64().unwrap_or(0)
                            + counts["domains"].as_u64().unwrap_or(0),
                        path.display()
                    );
                    payload["bloodhound"] = json!({
                        "artifact": path.display().to_string(),
                        "counts": counts,
                    });
                }
            }

            Ok(ToolOutput::ok(summary, payload))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn entry(dn: &str, attrs: Vec<(&str, Vec<&str>)>) -> SearchEntry {
        SearchEntry {
            dn: dn.to_string(),
            attrs: attrs
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.into_iter().map(|s| s.to_string()).collect()))
                .collect::<HashMap<String, Vec<String>>>(),
            bin_attrs: HashMap::new(),
        }
    }

    fn add_bin(entry: &mut SearchEntry, key: &str, bytes: Vec<u8>) {
        entry.bin_attrs.insert(key.to_string(), vec![bytes]);
    }

    fn group(dn: &str, sam: &str, admin: bool, members: Vec<&str>) -> SearchEntry {
        let mut attrs = vec![("sAMAccountName", vec![sam])];
        if admin {
            attrs.push(("adminCount", vec!["1"]));
        }
        if !members.is_empty() {
            attrs.push(("member", members));
        }
        entry(dn, attrs)
    }

    #[test]
    fn uac_flag_unit_vectors() {
        assert_eq!(parse_uac(Some("512")), 0x0200);
        assert_eq!(parse_uac(Some("66048")), 0x1_0200);
        assert_eq!(parse_uac(Some("514")), 0x0202);
        assert_eq!(parse_uac(None), 0);
        assert_eq!(parse_uac(Some("not-a-number")), 0);
        assert!(uac_has(0x0200, 0x0200));
        assert!(uac_has(0x0040_0000, UAC_DONT_REQ_PREAUTH));
        assert!(uac_has(0x0008_0000, UAC_TRUSTED_FOR_DELEGATION));
        assert!(uac_has(0x0000_0002, UAC_ACCOUNTDISABLE));
        assert!(!uac_has(0x0200, UAC_ACCOUNTDISABLE));
        assert!(!uac_has(0x0200, UAC_DONT_REQ_PREAUTH));
        assert!(!uac_has(0x0040_0000, UAC_ACCOUNTDISABLE));
        assert!(is_privileged_group_name("Domain Admins"));
        assert!(is_privileged_group_name("ENTERPRISE ADMINS"));
        assert!(is_privileged_group_name("Administrators"));
        assert!(!is_privileged_group_name("IT Staff"));
        assert_eq!(
            base_dn_from_domain("corp.example.com"),
            "DC=corp,DC=example,DC=com"
        );
        assert_eq!(base_dn_from_domain("corp.local."), "DC=corp,DC=local");
        assert_eq!(cn_of_dn("CN=alice,OU=People,DC=corp,DC=local"), "alice");
    }

    #[test]
    fn classifies_synthetic_attribute_sets() {
        let alice = entry(
            "CN=alice,DC=corp,DC=local",
            vec![
                ("sAMAccountName", vec!["alice"]),
                ("userAccountControl", vec!["512"]),
                ("servicePrincipalName", vec!["HTTP/web.corp.local"]),
            ],
        );
        let node = node_from_entry(&alice, NodeKind::User);
        assert!(node.enabled);
        assert!(node.has_spn);
        assert!(node.kerberoastable);
        assert!(!node.asrep_roastable);
        assert!(!node.unconstrained_delegation);
        assert!(!node.privileged);

        let svc = entry(
            "CN=svc-sql,DC=corp,DC=local",
            vec![
                ("sAMAccountName", vec!["svc-sql"]),
                ("userAccountControl", vec!["66048"]),
                ("adminCount", vec!["1"]),
                ("servicePrincipalName", vec!["MSSQLSvc/sql.corp.local:1433"]),
            ],
        );
        let node = node_from_entry(&svc, NodeKind::User);
        assert!(node.kerberoastable);
        assert!(node.admin_count);
        assert!(node.privileged);

        let disabled = entry(
            "CN=old,DC=corp,DC=local",
            vec![
                ("sAMAccountName", vec!["old"]),
                ("userAccountControl", vec!["514"]),
                ("servicePrincipalName", vec!["HTTP/old.corp.local"]),
            ],
        );
        let node = node_from_entry(&disabled, NodeKind::User);
        assert!(!node.enabled);
        assert!(!node.kerberoastable);
        assert!(!node.asrep_roastable);

        let preauthless = entry(
            "CN=jane,DC=corp,DC=local",
            vec![
                ("sAMAccountName", vec!["jane"]),
                ("userAccountControl", vec!["4194560"]),
            ],
        );
        let node = node_from_entry(&preauthless, NodeKind::User);
        assert!(node.asrep_roastable);
        assert!(!node.kerberoastable);

        let delegated_box = entry(
            "CN=SQL01,OU=Domain Controllers,DC=corp,DC=local",
            vec![
                ("sAMAccountName", vec!["SQL01$"]),
                ("userAccountControl", vec!["532480"]),
                ("operatingSystem", vec!["Windows Server 2019"]),
            ],
        );
        let node = node_from_entry(&delegated_box, NodeKind::Computer);
        assert!(node.unconstrained_delegation);
        assert!(!node.kerberoastable);
        assert_eq!(node.os.as_deref(), Some("Windows Server 2019"));

        let da = group("CN=Domain Admins,DC=corp,DC=local", "Domain Admins", true, vec![]);
        let node = node_from_entry(&da, NodeKind::Group);
        assert!(node.privileged);
        let staff = group("CN=IT Staff,OU=Groups,DC=corp,DC=local", "IT Staff", false, vec![]);
        let node = node_from_entry(&staff, NodeKind::Group);
        assert!(!node.privileged);
    }

    fn synthetic_domain() -> Collected {
        let mut data = Collected {
            root_dn: "DC=corp,DC=local".to_string(),
            ..Default::default()
        };
        data.users = vec![
            entry(
                "CN=alice,DC=corp,DC=local",
                vec![
                    ("sAMAccountName", vec!["alice"]),
                    ("userAccountControl", vec!["512"]),
                    ("memberOf", vec!["CN=IT Staff,OU=Groups,DC=corp,DC=local"]),
                ],
            ),
            entry(
                "CN=bob,DC=corp,DC=local",
                vec![
                    ("sAMAccountName", vec!["bob"]),
                    ("userAccountControl", vec!["512"]),
                    (
                        "memberOf",
                        vec![
                            "CN=Domain Admins,DC=corp,DC=local",
                            "CN=IT Staff,OU=Groups,DC=corp,DC=local",
                        ],
                    ),
                ],
            ),
            entry(
                "CN=carol,DC=corp,DC=local",
                vec![
                    ("sAMAccountName", vec!["carol"]),
                    ("userAccountControl", vec!["514"]),
                ],
            ),
        ];
        data.groups = vec![
            group(
                "CN=Domain Admins,DC=corp,DC=local",
                "Domain Admins",
                true,
                vec!["CN=bob,DC=corp,DC=local"],
            ),
            group(
                "CN=IT Staff,OU=Groups,DC=corp,DC=local",
                "IT Staff",
                false,
                vec!["CN=alice,DC=corp,DC=local", "CN=bob,DC=corp,DC=local"],
            ),
            group(
                "CN=SQL Admins,OU=Groups,DC=corp,DC=local",
                "SQL Admins",
                true,
                vec!["CN=IT Staff,OU=Groups,DC=corp,DC=local"],
            ),
        ];
        data.computers = vec![entry(
            "CN=SQL01,OU=Domain Controllers,DC=corp,DC=local",
            vec![
                ("sAMAccountName", vec!["SQL01$"]),
                ("userAccountControl", vec!["532480"]),
            ],
        )];
        data.trusts = vec![entry(
            "CN=corp.local,CN=System,DC=corp,DC=local",
            vec![("flatName", vec!["PARTNER"]), ("trustDirection", vec!["2"])],
        )];
        data
    }

    #[test]
    fn builds_edges_from_member_and_member_of() {
        let graph = build_graph(&synthetic_domain());
        assert_eq!(graph.edge_total(), 5);
        let edge_counts = graph.edge_counts();
        assert_eq!(edge_counts.get("member_of"), Some(&4));
        assert_eq!(edge_counts.get("trusted"), Some(&1));
        let node_counts = graph.node_counts();
        assert_eq!(node_counts.get("user"), Some(&3));
        assert_eq!(node_counts.get("group"), Some(&3));
        assert_eq!(node_counts.get("computer"), Some(&1));
        assert_eq!(node_counts.get("domain"), Some(&1));
        assert_eq!(node_counts.get("trust"), Some(&1));
        assert!(graph.node("cn=alice,dc=corp,dc=local").is_some());
        assert_eq!(
            graph
                .node("cn=bob,dc=corp,dc=local")
                .map(|n| n.name.clone()),
            Some("bob".to_string())
        );
        assert_eq!(
            graph
                .node("trust:partner")
                .map(|n| n.name.clone()),
            Some("PARTNER".to_string())
        );
    }

    #[test]
    fn bfs_finds_shortest_path_to_privileged_groups() {
        let graph = build_graph(&synthetic_domain());
        let targets = graph.privileged_targets();
        assert_eq!(targets.len(), 2);
        assert!(targets.contains("cn=domain admins,dc=corp,dc=local"));
        assert!(targets.contains("cn=sql admins,ou=groups,dc=corp,dc=local"));

        let alice = "cn=alice,dc=corp,dc=local";
        let path = graph.shortest_path(alice, &targets, MAX_PATH_DEPTH).unwrap();
        assert_eq!(
            path,
            vec![
                alice.to_string(),
                "cn=it staff,ou=groups,dc=corp,dc=local".to_string(),
                "cn=sql admins,ou=groups,dc=corp,dc=local".to_string(),
            ]
        );

        let bob = "cn=bob,dc=corp,dc=local";
        let path = graph.shortest_path(bob, &targets, MAX_PATH_DEPTH).unwrap();
        assert_eq!(path.len(), 2);
        assert_eq!(path[1], "cn=domain admins,dc=corp,dc=local");

        let carol = "cn=carol,dc=corp,dc=local";
        assert!(graph.shortest_path(carol, &targets, MAX_PATH_DEPTH).is_none());
        assert!(graph
            .shortest_path("cn=ghost,dc=corp,dc=local", &targets, MAX_PATH_DEPTH)
            .is_none());

        let paths = graph.attack_paths(MAX_PATH_DEPTH, MAX_PATHS_PER_TARGET);
        let sql_paths: Vec<&AttackPath> = paths
            .iter()
            .filter(|p| p.target == "SQL Admins")
            .collect();
        assert_eq!(sql_paths.len(), 2);
        assert_eq!(sql_paths[0].user, "alice");
        assert_eq!(sql_paths[0].length, 2);
        assert_eq!(sql_paths[0].chain.len(), 3);
        assert_eq!(sql_paths[0].chain[0].kind, NodeKind::User);
        assert_eq!(sql_paths[0].chain[1].kind, NodeKind::Group);
        assert_eq!(sql_paths[1].user, "bob");
        assert_eq!(sql_paths[1].length, 2);
        let da_paths: Vec<&AttackPath> = paths
            .iter()
            .filter(|p| p.target == "Domain Admins")
            .collect();
        assert_eq!(da_paths.len(), 1);
        assert_eq!(da_paths[0].user, "bob");
        assert_eq!(da_paths[0].length, 1);
    }

    #[test]
    fn depth_cap_blocks_long_paths() {
        let depth = 10;
        let mut data = Collected {
            root_dn: "DC=corp,DC=local".to_string(),
            ..Default::default()
        };
        let mut groups = Vec::new();
        for i in 0..depth {
            let member_dn = if i == 0 {
                "CN=deep,OU=Groups,DC=corp,DC=local".to_string()
            } else {
                format!("CN=g{},OU=Groups,DC=corp,DC=local", i - 1)
            };
            groups.push(group(
                &format!("CN=g{i},OU=Groups,DC=corp,DC=local"),
                &format!("g{i}"),
                i == depth - 1,
                vec![&member_dn],
            ));
        }
        data.groups = groups;
        data.users = vec![entry(
            "CN=deep,OU=Groups,DC=corp,DC=local",
            vec![
                ("sAMAccountName", vec!["deep"]),
                ("userAccountControl", vec!["512"]),
                ("memberOf", vec!["CN=g0,OU=Groups,DC=corp,DC=local"]),
            ],
        )];
        let graph = build_graph(&data);
        let targets = graph.privileged_targets();
        assert_eq!(targets.len(), 1);
        assert!(graph
            .shortest_path("cn=deep,ou=groups,dc=corp,dc=local", &targets, depth - 2)
            .is_none());
        let path = graph
            .shortest_path("cn=deep,ou=groups,dc=corp,dc=local", &targets, depth + 1)
            .unwrap();
        assert_eq!(path.len(), depth + 1);
        assert_eq!(path.first().unwrap(), "cn=deep,ou=groups,dc=corp,dc=local");
        assert_eq!(path.last().unwrap(), "cn=g9,ou=groups,dc=corp,dc=local");
    }

    #[test]
    fn filetime_recency_window() {
        let now: i64 = 1_800_000_000;
        let recent = (now + 11_644_473_600) as u64 * 10_000_000;
        let stale = (now - 60 * 86_400 + 11_644_473_600) as u64 * 10_000_000;
        let mut fresh = entry(
            "CN=fresh,DC=corp,DC=local",
            vec![("sAMAccountName", vec!["fresh"])],
        );
        add_bin(&mut fresh, "lastLogonTimestamp", recent.to_le_bytes().to_vec());
        let mut dormant = entry(
            "CN=dormant,DC=corp,DC=local",
            vec![("sAMAccountName", vec!["dormant"])],
        );
        add_bin(&mut dormant, "lastLogonTimestamp", stale.to_le_bytes().to_vec());
        let users = vec![fresh, dormant];
        assert_eq!(recently_active_users(&users, now, RECENT_ACTIVITY_DAYS), vec!["fresh"]);
        assert_eq!(
            recently_active_users(&users, now, 90),
            vec!["dormant", "fresh"]
        );
        assert_eq!(recently_active_users(&users, now + 30 * 86_400, 14), Vec::<String>::new());
        assert!(filetime_to_unix_secs(&[0u8; 8]).is_none());
        assert!(filetime_to_unix_secs(&[1, 2, 3]).is_none());
    }

    #[test]
    fn max_objects_hard_cap_is_enforced() {
        assert_eq!(DEFAULT_MAX_OBJECTS, 5000);
        assert_eq!(HARD_MAX_OBJECTS, 20000);
        let requested =
            super::super::opt_u64(&json!({"max_objects": 999_999}), "max_objects", DEFAULT_MAX_OBJECTS);
        assert_eq!(requested.min(HARD_MAX_OBJECTS), HARD_MAX_OBJECTS);
        let fallback = super::super::opt_u64(&json!({}), "max_objects", DEFAULT_MAX_OBJECTS);
        assert_eq!(fallback, 5000);
    }

    #[test]
    fn action_parse_covers_all_and_rejects_unknown() {
        assert_eq!(Action::parse("enum").unwrap(), Action::Enum);
        assert_eq!(Action::parse("paths").unwrap(), Action::Paths);
        assert_eq!(Action::parse("kerberoastable").unwrap(), Action::Kerberoastable);
        assert_eq!(Action::parse("asrep").unwrap(), Action::AsRep);
        assert_eq!(Action::parse("session").unwrap(), Action::Session);
        assert_eq!(Action::parse("local-admins").unwrap(), Action::LocalAdmins);
        assert_eq!(Action::parse("laps").unwrap(), Action::Laps);
        assert_eq!(Action::parse("gpo").unwrap(), Action::Gpo);
        assert_eq!(
            Action::parse("export-bloodhound").unwrap(),
            Action::ExportBloodhound
        );
        assert!(Action::parse("roast").is_err());
    }

    fn plain_node(id: &str, kind: NodeKind, name: &str, privileged: bool) -> Node {
        Node {
            id: id.to_string(),
            kind,
            name: name.to_string(),
            enabled: true,
            admin_count: privileged,
            has_spn: false,
            kerberoastable: false,
            asrep_roastable: false,
            unconstrained_delegation: false,
            privileged,
            os: None,
        }
    }

    #[test]
    fn parses_net_localgroup_output() {
        let canned = "Alias name     Administrators\r\nComment        Built-in Administrators\r\n\r\nMembers\r\n\r\n-------------------------------------------------------------------------------\r\nAdministrator\r\nCORP\\Domain Admins\r\nCORP\\alice\r\nSQL01$\r\nThe command completed successfully.\r\n";
        assert_eq!(
            parse_localgroup_output(canned),
            vec![
                "Administrator".to_string(),
                "CORP\\Domain Admins".to_string(),
                "CORP\\alice".to_string(),
                "SQL01$".to_string(),
            ]
        );
        assert!(parse_localgroup_output("System error 5 has occurred.").is_empty());
        assert!(parse_localgroup_output("").is_empty());
    }

    #[test]
    fn laps_presence_and_reveal_gating() {
        let wks1 = entry(
            "CN=WKS1,OU=Workstations,DC=corp,DC=local",
            vec![
                ("sAMAccountName", vec!["WKS1$"]),
                ("dNSHostName", vec!["wks1.corp.local"]),
                ("operatingSystem", vec!["Windows 11"]),
                ("ms-MCS-AdmPwd", vec!["s3cretPass1"]),
            ],
        );
        let wks2 = entry(
            "CN=WKS2,OU=Workstations,DC=corp,DC=local",
            vec![
                ("sAMAccountName", vec!["WKS2$"]),
                ("dNSHostName", vec!["wks2.corp.local"]),
                ("ms-LAPS-Password", vec!["{\"p\":\"l4psPass2\"}"]),
            ],
        );
        let empty_value = entry(
            "CN=WKS3,OU=Workstations,DC=corp,DC=local",
            vec![
                ("sAMAccountName", vec!["WKS3$"]),
                ("ms-MCS-AdmPwd", vec![""]),
            ],
        );
        let entries = vec![wks1, wks2, empty_value];
        let hidden = laps_report(&entries, false);
        assert_eq!(hidden.len(), 3);
        assert!(hidden.iter().all(|r| r["password"].is_null()));
        assert_eq!(hidden[0]["readable"], true);
        assert_eq!(hidden[0]["laps_version"], "laps_v1");
        assert_eq!(hidden[0]["computer"], "WKS1");
        assert_eq!(hidden[1]["laps_version"], "laps_v2");
        assert_eq!(hidden[2]["readable"], false);
        assert_eq!(hidden[2]["laps_version"], "unknown");
        let revealed = laps_report(&entries, true);
        assert_eq!(revealed[0]["password"], "s3cretPass1");
        assert_eq!(revealed[1]["password"], "{\"p\":\"l4psPass2\"}");
        assert_eq!(revealed[2]["password"].is_null(), true);
    }

    #[test]
    fn gplink_parsing_and_ou_map() {
        let links = parse_gplink("[LDAP://CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=corp,DC=local;0][LDAP://CN={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=corp,DC=local;3]");
        assert_eq!(links.len(), 2);
        assert!(links[0].enabled && !links[0].enforced);
        assert!(!links[1].enabled && links[1].enforced);
        assert!(parse_gplink("not-a-gplink").is_empty());
        let gpos = vec![entry(
            "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=corp,DC=local",
            vec![
                ("displayName", vec!["Default Domain Policy"]),
                (
                    "gPCFileSysPath",
                    vec!["\\\\corp.local\\SysVol\\corp.local\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}"],
                ),
            ],
        )];
        let ous = vec![
            entry(
                "OU=Sales,OU=West,DC=corp,DC=local",
                vec![
                    ("name", vec!["Sales"]),
                    ("gPLink", vec!["[LDAP://CN={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=corp,DC=local;0]"]),
                ],
            ),
            entry(
                "OU=West,DC=corp,DC=local",
                vec![
                    ("name", vec!["West"]),
                    ("gPLink", vec!["[LDAP://CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=corp,DC=local;0]"]),
                ],
            ),
        ];
        let map = build_gpo_map(&gpos, &ous);
        let sales = map["ous"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["ou"] == "Sales")
            .unwrap();
        assert_eq!(sales["linked"].as_array().unwrap().len(), 1);
        let applied = sales["applied"].as_array().unwrap();
        assert_eq!(applied.len(), 2);
        assert_eq!(applied[0]["name"], "Default Domain Policy");
        assert_eq!(applied[0]["source_ou"], "ou=west,dc=corp,dc=local");
        assert_eq!(
            applied[1]["name"],
            "{6AC1786C-016F-11D2-945F-00C04FB984F9}"
        );
        assert_eq!(map["gpos"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn bloodhound_export_shape() {
        let graph = build_graph(&synthetic_domain());
        let doc = bloodhound_export(
            &graph,
            &[(
                "SQL01".to_string(),
                vec![
                    "CORP\\bob".to_string(),
                    "CORP\\IT Staff".to_string(),
                    "SQL01$".to_string(),
                    "GHOST\\nobody".to_string(),
                ],
            )],
        );
        let users = doc["data"]["users"].as_array().unwrap();
        assert_eq!(users.len(), 3);
        let bob = users
            .iter()
            .find(|u| u["Properties"]["name"] == "bob")
            .unwrap();
        assert_eq!(bob["Properties"]["domain"], "corp.local");
        assert_eq!(bob["Properties"]["enabled"], true);
        assert_eq!(bob["Properties"]["admincount"], false);
        assert_eq!(bob["Properties"]["spn"], false);
        let member_of = bob["MemberOf"].as_array().unwrap();
        assert!(member_of.contains(&json!("Domain Admins")));
        assert!(member_of.contains(&json!("IT Staff")));
        assert_eq!(bob["AdminTo"].as_array().unwrap(), &vec![json!("SQL01")]);
        assert!(bob["HasSIDHistory"].as_array().unwrap().is_empty());
        let alice = users
            .iter()
            .find(|u| u["Properties"]["name"] == "alice")
            .unwrap();
        assert_eq!(
            alice["AdminTo"].as_array().unwrap(),
            &vec![json!("SQL01")]
        );
        let carol = users
            .iter()
            .find(|u| u["Properties"]["name"] == "carol")
            .unwrap();
        assert_eq!(carol["AdminTo"].as_array().unwrap().len(), 0);
        assert!(carol["Sessions"].as_array().unwrap().is_empty());
        let groups = doc["data"]["groups"].as_array().unwrap();
        let da = groups
            .iter()
            .find(|g| g["Properties"]["name"] == "Domain Admins")
            .unwrap();
        assert_eq!(da["Members"].as_array().unwrap(), &vec![json!("bob")]);
        assert_eq!(da["Properties"]["admincount"], true);
        let computers = doc["data"]["computers"].as_array().unwrap();
        assert_eq!(computers.len(), 1);
        assert_eq!(computers[0]["Properties"]["name"], "SQL01");
        let domains = doc["data"]["domains"].as_array().unwrap();
        assert_eq!(domains.len(), 1);
        assert_eq!(domains[0]["Properties"]["domain"], "corp.local");
        assert_eq!(doc["meta"]["count"], 8);
        assert_eq!(doc["meta"]["version"], 3);
    }

    #[test]
    fn all_paths_enumerates_beyond_shortest_on_diamond() {
        let mut data = Collected {
            root_dn: "DC=corp,DC=local".to_string(),
            ..Default::default()
        };
        data.users = vec![entry(
            "CN=dave,DC=corp,DC=local",
            vec![
                ("sAMAccountName", vec!["dave"]),
                ("userAccountControl", vec!["512"]),
            ],
        )];
        data.groups = vec![
            group(
                "CN=Left,OU=Groups,DC=corp,DC=local",
                "Left",
                false,
                vec!["CN=dave,DC=corp,DC=local"],
            ),
            group(
                "CN=Right,OU=Groups,DC=corp,DC=local",
                "Right",
                false,
                vec!["CN=dave,DC=corp,DC=local"],
            ),
            group(
                "CN=Ops Admins,OU=Groups,DC=corp,DC=local",
                "Ops Admins",
                true,
                vec![
                    "CN=Left,OU=Groups,DC=corp,DC=local",
                    "CN=Right,OU=Groups,DC=corp,DC=local",
                ],
            ),
        ];
        let graph = build_graph(&data);
        let targets = graph.privileged_targets();
        let dave = "cn=dave,dc=corp,dc=local";
        let shortest = graph.shortest_path(dave, &targets, MAX_PATH_DEPTH).unwrap();
        assert_eq!(shortest.len(), 3);
        let paths = graph.attack_paths(MAX_PATH_DEPTH, MAX_PATHS_PER_TARGET);
        assert_eq!(paths.len(), 2);
        assert!(paths
            .iter()
            .all(|p| p.user == "dave" && p.length == 2 && p.cost == 3));
        assert_eq!(paths[0].chain[1].name, "Left");
        assert_eq!(paths[1].chain[1].name, "Right");
    }

    #[test]
    fn cost_ranking_prefers_paths_without_privileged_hops() {
        let mut graph = Graph::default();
        graph.insert_node(plain_node(
            "cn=eve,dc=corp,dc=local",
            NodeKind::User,
            "eve",
            false,
        ));
        graph.insert_node(plain_node(
            "cn=helpdesk,ou=groups,dc=corp,dc=local",
            NodeKind::Group,
            "Helpdesk",
            false,
        ));
        graph.insert_node(plain_node(
            "cn=domain admins,dc=corp,dc=local",
            NodeKind::Group,
            "Domain Admins",
            true,
        ));
        graph.insert_node(plain_node(
            "cn=sql admins,ou=groups,dc=corp,dc=local",
            NodeKind::Group,
            "SQL Admins",
            true,
        ));
        let eve = "cn=eve,dc=corp,dc=local";
        let helpdesk = "cn=helpdesk,ou=groups,dc=corp,dc=local";
        let da = "cn=domain admins,dc=corp,dc=local";
        let sql = "cn=sql admins,ou=groups,dc=corp,dc=local";
        graph.add_edge(eve, helpdesk, EdgeKind::MemberOf);
        graph.add_edge(eve, da, EdgeKind::MemberOf);
        graph.add_edge(helpdesk, sql, EdgeKind::MemberOf);
        graph.add_edge(da, sql, EdgeKind::MemberOf);
        let paths = graph.attack_paths(MAX_PATH_DEPTH, MAX_PATHS_PER_TARGET);
        let sql_paths: Vec<&AttackPath> = paths
            .iter()
            .filter(|p| p.target == "SQL Admins")
            .collect();
        assert_eq!(sql_paths.len(), 2);
        assert_eq!(sql_paths[0].chain[1].name, "Helpdesk");
        assert_eq!(sql_paths[0].cost, 3);
        assert_eq!(sql_paths[1].chain[1].name, "Domain Admins");
        assert_eq!(sql_paths[1].cost, 4);
        let da_paths: Vec<&AttackPath> = paths
            .iter()
            .filter(|p| p.target == "Domain Admins")
            .collect();
        assert_eq!(da_paths.len(), 1);
        assert_eq!(da_paths[0].cost, 2);
    }

    #[test]
    fn local_admin_hosts_resolution_and_edge_merge() {
        let data = synthetic_domain();
        let graph = build_graph(&data);
        let listed = resolve_local_admin_hosts(
            &data,
            &graph,
            &json!({"computers": ["wks9.corp.local", "wks9.corp.local", "db01"]}),
        )
        .unwrap();
        assert_eq!(listed, vec!["db01".to_string(), "wks9.corp.local".to_string()]);
        let derived = resolve_local_admin_hosts(&data, &graph, &json!({})).unwrap();
        assert_eq!(derived, vec!["SQL01".to_string()]);
        let mut graph = graph;
        let added = merge_admin_edges(
            &mut graph,
            "SQL01",
            &[
                "CORP\\bob".to_string(),
                "CORP\\alice".to_string(),
                "SQL01$".to_string(),
                "GHOST\\nobody".to_string(),
            ],
        );
        assert_eq!(added, 2);
        let edge_counts = graph.edge_counts();
        assert_eq!(edge_counts.get("admin_to"), Some(&2));
        let sql_id = "computer:sql01";
        let alice_edges = graph.neighbors_of("cn=alice,dc=corp,dc=local");
        assert!(alice_edges
            .iter()
            .any(|(to, k)| *k == EdgeKind::AdminTo && to == sql_id));
        let bob_edges = graph.neighbors_of("cn=bob,dc=corp,dc=local");
        assert!(bob_edges
            .iter()
            .any(|(to, k)| *k == EdgeKind::AdminTo && to == sql_id));
        let again = merge_admin_edges(&mut graph, "SQL01", &["CORP\\bob".to_string()]);
        assert_eq!(again, 0);
        assert_eq!(graph.edge_counts().get("admin_to"), Some(&2));
    }

    #[tokio::test]
    #[ignore]
    async fn enumerates_real_domain_controller() {
        let host = match std::env::var("LANTERN_AD_HOST") {
            Ok(h) if !h.is_empty() => h,
            _ => return,
        };
        let ctx = super::super::test_ctx_scoped(&format!("{host}, 10.0.0.0/8"));
        let tool = AdGraph;
        let out = tool
            .execute(
                json!({
                    "host": host,
                    "domain": std::env::var("LANTERN_AD_DOMAIN").unwrap_or_default(),
                    "bind_user": std::env::var("LANTERN_AD_BIND_USER").unwrap_or_default(),
                    "bind_pass": std::env::var("LANTERN_AD_BIND_PASS").unwrap_or_default(),
                    "action": "paths",
                    "max_objects": 2000
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(out.ok, "{}", out.summary);
        assert!(out.data.get("graph").is_some());
        assert!(out.data.get("paths").is_some());
    }
}
