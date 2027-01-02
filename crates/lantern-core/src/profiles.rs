use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectedProfile {
    pub cloudflare: bool,
    pub cloudflare_challenge: bool,
    pub turnstile: bool,
    pub wordpress: bool,
    pub grpc_web: bool,
    pub cognito: bool,
    pub auth0: bool,
    pub oidc: bool,
    pub php: bool,
    pub apache: bool,
    pub nginx: bool,
    pub laravel: bool,
    pub nextjs: bool,
    pub drupal: bool,
    pub joomla: bool,
    pub graphql: bool,
    pub stripe: bool,
    pub aws: bool,
    pub google_cloud: bool,
}

impl DetectedProfile {
    pub fn names(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        let fields: [(&str, bool); 19] = [
            ("cloudflare", self.cloudflare),
            ("cloudflare_challenge", self.cloudflare_challenge),
            ("turnstile", self.turnstile),
            ("wordpress", self.wordpress),
            ("grpc_web", self.grpc_web),
            ("cognito", self.cognito),
            ("auth0", self.auth0),
            ("oidc", self.oidc),
            ("php", self.php),
            ("apache", self.apache),
            ("nginx", self.nginx),
            ("laravel", self.laravel),
            ("nextjs", self.nextjs),
            ("drupal", self.drupal),
            ("joomla", self.joomla),
            ("graphql", self.graphql),
            ("stripe", self.stripe),
            ("aws", self.aws),
            ("google_cloud", self.google_cloud),
        ];
        for (name, on) in fields {
            if on {
                out.push(name);
            }
        }
        out
    }
}

fn header_lookup<'a>(headers: Option<&'a Value>, name: &str) -> Option<&'a str> {
    let map = headers?.as_object()?;
    map.iter().find_map(|(k, v)| {
        if k.eq_ignore_ascii_case(name) {
            v.as_str()
        } else {
            None
        }
    })
}

fn haystack(headers: Option<&Value>, body: &str, url: &str) -> String {
    let h = headers
        .map(|v| v.to_string().to_ascii_lowercase())
        .unwrap_or_default();
    format!("{h} {} {}", body.to_ascii_lowercase(), url.to_ascii_lowercase())
}

pub fn detect_profiles(headers: Option<&Value>, body: &str, url: &str) -> DetectedProfile {
    let text = haystack(headers, body, url);
    let server = header_lookup(headers, "server")
        .unwrap_or("")
        .to_ascii_lowercase();
    let mut p = DetectedProfile::default();
    p.cloudflare = server.contains("cloudflare")
        || text.contains("cf-ray")
        || text.contains("cloudflare");
    p.cloudflare_challenge = text.contains("just a moment")
        || text.contains("challenge-platform")
        || text.contains("cf-chl")
        || text.contains("__cf_chl")
        || header_lookup(headers, "cf-mitigated")
            .map(|v| v.to_ascii_lowercase().contains("challenge"))
            .unwrap_or(false);
    p.turnstile = text.contains("turnstile") || text.contains("600010");
    p.wordpress = text.contains("wp-content")
        || text.contains("wp-includes")
        || text.contains("wp-json")
        || text.contains("wordpress");
    p.grpc_web = text.contains("application/grpc-web")
        || text.contains("grpc-status")
        || text.contains("grpc-message")
        || text.contains("grpc-web");
    p.cognito = text.contains("cognito-idp")
        || text.contains("cognito")
        || text.contains("amazoncognito");
    p.auth0 = text.contains("auth0")
        || text.contains(".auth0.com")
        || text.contains("auth0.com");
    p.oidc = text.contains("openid-configuration")
        || text.contains("authorization_endpoint")
        || text.contains("oidc")
        || text.contains("oauth2");
    p.php = text.contains("phpsessid")
        || text.contains("php/")
        || server.contains("php")
        || text.contains(".php");
    p.apache = server.contains("apache") || text.contains("apache/");
    p.nginx = server.contains("nginx") || text.contains("nginx/");
    p.laravel = text.contains("laravel") || text.contains("xsrf-token");
    p.nextjs = text.contains("__next_data__") || text.contains("_next/");
    p.drupal = text.contains("drupal");
    p.joomla = text.contains("joomla");
    p.graphql = text.contains("graphql");
    p.stripe = text.contains("stripe");
    p.aws = text.contains("amazonaws") || text.contains("cloudfront") || text.contains("aws");
    p.google_cloud = text.contains("googleusercontent")
        || text.contains("google cloud")
        || text.contains("storage.googleapis");
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_cloudflare_wordpress_and_grpc() {
        let headers = serde_json::json!({"server": "cloudflare", "cf-ray": "abc"});
        let body = "<html><title>Just a moment...</title><link href='/wp-content/x.css'></html>";
        let p = detect_profiles(Some(&headers), body, "https://example.com");
        assert!(p.cloudflare);
        assert!(p.cloudflare_challenge);
        assert!(p.wordpress);
        let p = detect_profiles(
            None,
            "grpc-status: 16\ngrpc-message: unauthorized",
            "https://api.example.com",
        );
        assert!(p.grpc_web);
        let p = detect_profiles(None, "https://x.auth0.com/.well-known/openid-configuration", "");
        assert!(p.auth0);
        assert!(p.oidc);
    }
}
