

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wire {

    OpenAi,
    
    Anthropic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provider {
    
    pub id: &'static str,
    
    pub name: &'static str,
    pub wire: Wire,
    pub base_url: &'static str,

    pub key_env: Option<&'static str>,

    pub default_model: &'static str,
    
    pub models: &'static [&'static str],

    pub dialect: &'static str,
}

pub const DEFAULT_PROVIDER: &str = "numes";

pub const PROVIDERS: &[Provider] = &[
    Provider {
        id: "numes",
        name: "Numes gateway",
        wire: Wire::OpenAi,
        base_url: "https://api.numes.ai/api/v1",
        key_env: Some("NUMES_API_KEY"),
        default_model: "deepseek/deepseek-v4.1-flash-1214-abliterated",
        models: &[
            "deepseek/deepseek-v4.1-flash-1214-abliterated",
            "dealignai/glm-5.3-flash-uncensored-fp8",
            "openai/gpt-6-luna",
        ],

        dialect: "no_reasoning",    },
    Provider {
        id: "deepseek",
        name: "DeepSeek",
        wire: Wire::OpenAi,
        base_url: "https://api.deepseek.com",
        key_env: Some("DEEPSEEK_API_KEY"),
        default_model: "deepseek-flash",
        models: &["deepseek-flash", "deepseek-chat", "deepseek-reasoner"],

        dialect: "deepseek",    },
    Provider {
        id: "openai",
        name: "OpenAI",
        wire: Wire::OpenAi,
        base_url: "https://api.openai.com/v1",
        key_env: Some("OPENAI_API_KEY"),
        default_model: "gpt-4o-mini",
        models: &["gpt-4o-mini", "gpt-4o", "gpt-4.1-mini", "gpt-4.1"],

        dialect: "openai",    },
    Provider {
        id: "anthropic",
        name: "Anthropic",
        wire: Wire::Anthropic,
        base_url: "https://api.anthropic.com",
        key_env: Some("ANTHROPIC_API_KEY"),
        default_model: "claude-sonnet-4-5",
        models: &[
            "claude-sonnet-4-5",
            "claude-haiku-4-5",
            "claude-3-5-haiku-latest",
        ],

        dialect: "openai",    },
    Provider {
        id: "gemini",
        name: "Gemini",
        wire: Wire::OpenAi,
        base_url: "https://generativelanguage.googleapis.com/v1beta/openai",
        key_env: Some("GEMINI_API_KEY"),
        default_model: "gemini-2.5-flash",
        models: &["gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.0-flash"],

        dialect: "openai",    },
    Provider {
        id: "openrouter",
        name: "OpenRouter",
        wire: Wire::OpenAi,
        base_url: "https://openrouter.ai/api/v1",
        key_env: Some("OPENROUTER_API_KEY"),
        default_model: "deepseek/deepseek-chat",
        models: &[
            "deepseek/deepseek-chat",
            "openai/gpt-4o-mini",
            "google/gemini-2.5-flash",
        ],

        dialect: "openrouter",    },
    Provider {
        id: "groq",
        name: "Groq",
        wire: Wire::OpenAi,
        base_url: "https://api.groq.com/openai/v1",
        key_env: Some("GROQ_API_KEY"),
        default_model: "llama-3.3-70b-versatile",
        models: &["llama-3.3-70b-versatile", "llama-3.1-8b-instant"],

        dialect: "openai",    },
    Provider {
        id: "mistral",
        name: "Mistral",
        wire: Wire::OpenAi,
        base_url: "https://api.mistral.ai/v1",
        key_env: Some("MISTRAL_API_KEY"),
        default_model: "mistral-small-latest",
        models: &[
            "mistral-small-latest",
            "mistral-large-latest",
            "open-mistral-nemo",
        ],

        dialect: "no_reasoning",    },
    Provider {
        id: "xai",
        name: "xAI",
        wire: Wire::OpenAi,
        base_url: "https://api.x.ai/v1",
        key_env: Some("XAI_API_KEY"),
        default_model: "grok-4",
        models: &["grok-4", "grok-3-mini"],

        dialect: "openai",    },
    Provider {
        id: "qwen",
        name: "Qwen (DashScope)",
        wire: Wire::OpenAi,
        base_url: "https://dashscope.aliyuncs.com/compatible-mode/v1",
        key_env: Some("DASHSCOPE_API_KEY"),
        default_model: "qwen3.8-max",
        models: &[
            "qwen3.8-max",
            "qwen3.7-plus",
            "qwen3.8-flash",
            "qwen3.5-omni-plus",
        ],

        dialect: "qwen",    },
    Provider {
        id: "moonshot",
        name: "Moonshot (Kimi)",
        wire: Wire::OpenAi,
        base_url: "https://api.moonshot.cn/v1",
        key_env: Some("MOONSHOT_API_KEY"),
        default_model: "kimi-k3",
        models: &["kimi-k3", "kimi-k2.7-code", "kimi-k2.6"],

        dialect: "thinking_toggle",    },
    Provider {
        id: "zhipu",
        name: "Zhipu (GLM)",
        wire: Wire::OpenAi,
        base_url: "https://open.bigmodel.cn/api/paas/v4",
        key_env: Some("ZHIPU_API_KEY"),
        default_model: "glm-5.3",
        models: &[
            "glm-5.3",
            "glm-5.3-flash",
            "glm-5.2",
            "glm-4.7",
            "glm-4.7-flash",
        ],

        dialect: "thinking_toggle",    },
    Provider {
        id: "nvidia",
        name: "NVIDIA NIM",
        wire: Wire::OpenAi,
        base_url: "https://integrate.api.nvidia.com/v1",
        key_env: Some("NVIDIA_API_KEY"),
        default_model: "deepseek-ai/deepseek-v4-flash",
        models: &[
            "deepseek-ai/deepseek-v4-flash",
            "meta/llama-3.3-70b-instruct",
            "qwen/qwq-32b",
        ],

        dialect: "openai",    },
    Provider {
        id: "shengsuanyun",
        name: "Shengsuanyun router",
        wire: Wire::OpenAi,
        base_url: "https://router.shengsuanyun.com/api/v1",
        key_env: Some("SHENGSUANYUN_API_KEY"),
        default_model: "",
        models: &[],

        dialect: "openai",    },
    Provider {
        id: "vllm",
        name: "vLLM (self-hosted)",
        wire: Wire::OpenAi,
        base_url: "",
        key_env: None,
        default_model: "",
        models: &[],

        dialect: "openai",    },
    Provider {
        id: "ollama",
        name: "Ollama (local)",
        wire: Wire::OpenAi,
        base_url: "http://127.0.0.1:11434/v1",
        key_env: None,
        default_model: "",
        models: &[],

        dialect: "openai",    },

    Provider {
        id: "custom",
        name: "Custom endpoint",
        wire: Wire::OpenAi,
        base_url: "",
        key_env: None,
        default_model: "",
        models: &[],

        dialect: "openai",    },
];

pub fn by_id(id: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.id == id)
}

pub fn default_provider() -> &'static Provider {
    by_id(DEFAULT_PROVIDER).expect("the default preset is in the table")
}

pub fn ids() -> Vec<&'static str> {
    PROVIDERS.iter().map(|p| p.id).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_preset_is_what_this_build_has_always_used() {
        let d = default_provider();
        assert_eq!(d.id, "numes");
        assert_eq!(d.base_url, "https://api.numes.ai/api/v1");
        assert_eq!(d.default_model, "deepseek/deepseek-v4.1-flash-1214-abliterated");
        assert_eq!(d.key_env, Some("NUMES_API_KEY"));
        assert_eq!(d.wire, Wire::OpenAi);
    }

    #[test]
    fn ids_are_unique_and_lookup_round_trips() {
        let mut seen = std::collections::HashSet::new();
        for p in PROVIDERS {
            assert!(seen.insert(p.id), "duplicate id: {}", p.id);
            assert!(!p.name.is_empty());
            assert_eq!(by_id(p.id), Some(p), "lookup failed for {}", p.id);
        }
        assert_eq!(by_id("nope"), None);
    }

    #[test]
    fn every_endpoint_is_absolute_or_deliberately_empty() {
        for p in PROVIDERS {
            assert!(
                p.base_url.is_empty()
                    || p.base_url.starts_with("http://")
                    || p.base_url.starts_with("https://"),
                "{}: bad base URL {}",
                p.id,
                p.base_url
            );
            assert!(
                p.base_url.is_empty() || !p.base_url.ends_with('/'),
                "{}: base URL must not end in a slash: {}",
                p.id,
                p.base_url
            );
        }
    }

    #[test]
    fn shortlists_make_sense() {
        for p in PROVIDERS {
            assert!(
                p.default_model.is_empty() || p.models.contains(&p.default_model),
                "{}: default model {} is not in its own shortlist",
                p.id,
                p.default_model
            );

            match p.key_env {
                Some(env) => assert!(
                    env.chars().all(|c| c.is_ascii_uppercase() || c == '_')
                        && env.ends_with("_API_KEY"),
                    "{}: odd key variable {env}",
                    p.id
                ),
                None => assert!(
                    matches!(p.id, "ollama" | "custom" | "vllm"),
                    "only the local and self-hosted presets are keyless"
                ),
            }
        }
    }
}
