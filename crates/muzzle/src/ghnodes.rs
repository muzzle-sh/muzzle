//! Which repository each GitHub node ID belongs to, asked of GitHub by muzzle itself through its
//! own proxy (GATE-GQL-006).

use std::collections::HashMap;

/// What a node is, as far as routine writes care.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    /// The node is a repository, or belongs to one: `owner/name`.
    Repo(String),
    /// A user, bot, organization or team: referenced, never written to.
    Actor,
    /// Anything else, or not found.
    Unknown,
}

/// The read-only query muzzle sends (GATE-GQL-006).
pub const QUERY: &str = "query($ids:[ID!]!){nodes(ids:$ids){__typename \
    ... on Repository{nameWithOwner} \
    ... on RepositoryNode{repository{nameWithOwner}} \
    ... on Label{repository{nameWithOwner}} \
    ... on Milestone{repository{nameWithOwner}} \
    ... on PullRequestReviewThread{repository{nameWithOwner}} \
    ... on Actor{login} ... on Team{slug}}}";

/// The request body for `ids`.
pub fn body(ids: &[String]) -> Vec<u8> {
    serde_json::json!({"query": QUERY, "variables": {"ids": ids}})
        .to_string()
        .into_bytes()
}

/// The owner of each ID from GitHub's answer; `None` if the answer isn't usable.
pub fn parse(answer: &[u8], ids: &[String]) -> Option<HashMap<String, Owner>> {
    let v: serde_json::Value = serde_json::from_slice(answer).ok()?;
    let nodes = v.get("data")?.get("nodes")?.as_array()?;
    if nodes.len() != ids.len() {
        return None;
    }
    let mut out = HashMap::new();
    for (id, n) in ids.iter().zip(nodes) {
        let repo = n
            .get("nameWithOwner")
            .or_else(|| n.get("repository").and_then(|r| r.get("nameWithOwner")))
            .and_then(|x| x.as_str());
        let owner = match repo {
            Some(r) => Owner::Repo(r.to_string()),
            None if n.get("login").is_some() || n.get("slug").is_some() => Owner::Actor,
            None => Owner::Unknown,
        };
        out.insert(id.clone(), owner);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // @spec GATE-GQL-006
    #[test]
    fn owners_from_an_answer() {
        let ids: Vec<String> = ["R_1", "I_2", "U_3", "X_4"].map(String::from).to_vec();
        let a = br#"{"data":{"nodes":[
            {"__typename":"Repository","nameWithOwner":"acme/app"},
            {"__typename":"Issue","repository":{"nameWithOwner":"acme/app"}},
            {"__typename":"User","login":"me"},
            null]}}"#;
        let m = parse(a, &ids).unwrap();
        assert_eq!(m["R_1"], Owner::Repo("acme/app".into()));
        assert_eq!(m["I_2"], Owner::Repo("acme/app".into()));
        assert_eq!(m["U_3"], Owner::Actor);
        assert_eq!(m["X_4"], Owner::Unknown);
        assert!(parse(br#"{"data":{"nodes":[]}}"#, &ids).is_none());
        assert!(parse(b"not json", &ids).is_none());
    }
}
