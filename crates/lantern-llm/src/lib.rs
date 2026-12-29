

pub mod anthropic;
pub mod context;
pub mod embed;
pub mod fetch;
pub mod mock;
pub mod models;
pub mod openai_compat;
pub mod provider;
pub mod util;

pub use anthropic::Anthropic;
pub use context::ContextWindow;
pub use embed::{Embedder, OllamaEmbedder};
pub use mock::MockProvider;
pub use openai_compat::OpenAiCompat;
pub use provider::{BoxFuture, ChatProvider, ChatReply, Message, Role, ToolCall, ToolDef, Usage};
