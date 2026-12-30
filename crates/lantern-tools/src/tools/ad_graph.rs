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
const RECENT_ACTIVITY_DAYS: i64 = 14;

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
}

impl EdgeKind {
    fn tag(self) -> &'static str {
        match self {
            EdgeKind::MemberOf => "member_of",
            EdgeKind::Session => "session",
            EdgeKind::Trusted => "trusted",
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
        let targets = self.privileged_targets();
        let mut out = Vec::new();
        for target in &targets {
            let single: BTreeSet<String> = BTreeSet::from([target.clone()]);
            let mut found = Vec::new();
            for user in self.enabled_users_sorted().into_iter().take(MAX_PATH_STARTERS) {
                if let Some(path) = self.shortest_path(&user.id, &single, max_depth) {
                    found.push(AttackPath {
                        target: self
                            .node(target)
                            .map(|n| n.name.clone())
                            .unwrap_or_else(|| target.clone()),
                        user: user.name.clone(),
                        length: path.len().saturating_sub(1),
                        chain: path.iter().map(|id| self.chain_node(id)).collect(),
                    });
                }
            }
            found.sort_by(|a, b| a.length.cmp(&b.length).then(a.user.cmp(&b.user)));
            found.truncate(per_target);
            out.extend(found);
        }
        out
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
}

impl Action {
    fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw {
            "enum" => Ok(Action::Enum),
            "paths" => Ok(Action::Paths),
            "kerberoastable" => Ok(Action::Kerberoastable),
            "asrep" => Ok(Action::AsRep),
            "session" => Ok(Action::Session),
            other => Err(anyhow::anyhow!(
                "unknown action `{other}`; expected enum|paths|kerberoastable|asrep|session"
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

pub struct AdGraph;

impl Tool for AdGraph {
    fn name(&self) -> &'static str {
        "ad_graph"
    }

    fn description(&self) -> &'static str {
        "Active Directory attack-path analysis over LDAP against a Domain \
         Controller: enumerates users, groups, computers and domain trusts \
         (paged searches), builds a directed graph of memberOf/session/trust \
         edges, flags Kerberoastable (SPN set, enabled), AS-REP roastable \
         (DONT_REQ_PREAUTH) and unconstrained-delegation accounts \
         (TRUSTED_FOR_DELEGATION), and computes BFS shortest paths from \
         enabled users to privileged groups (adminCount or well-known \
         privileged group names). Read-only authenticated recon: no credential \
         extraction, no writes. Actions: enum, paths, kerberoastable, asrep, \
         session."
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
                "action": {"type": "string", "description": "enum | paths | kerberoastable | asrep | session, default enum"},
                "max_objects": {"type": "integer", "description": "cap on total enumerated objects, default 5000, hard maximum 20000"}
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
            let action = Action::parse(
                &super::opt_str_field(&input, "action").unwrap_or_else(|| "enum".to_string()),
            )?;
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
                "action": action,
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
        assert!(Action::parse("roast").is_err());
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
