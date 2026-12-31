//! The `host` functions a Module can call, and the generated bindings.

use findex_proto::v1::QueryRequest;
use prost::Message as _;

use crate::State;

/// Longest log message kept from a Module.
const MAX_LOG_CHARS: usize = 2048;

/// Bindings generated from `wit/module.wit`. Generated code doesn't follow our lint set.
#[allow(clippy::all, clippy::pedantic, missing_docs)]
pub(crate) mod bindings {
    wasmtime::component::bindgen!({
        world: "module",
        path: "../../wit",
        imports: { default: async },
        exports: { default: async },
    });
}

use bindings::findex::module::host::Host;
use bindings::findex::module::types::{Caller, LogLevel};

impl bindings::findex::module::types::Host for State {}

impl Host for State {
    async fn search(&mut self, caller: Caller, request: Vec<u8>) -> Result<Vec<u8>, String> {
        // Only handles this instance was given are valid: a Module can't pick a User.
        let user = *self
            .callers
            .get(&caller)
            .ok_or_else(|| "unknown caller".to_owned())?;
        let request = QueryRequest::decode(request.as_slice()).map_err(|e| e.to_string())?;
        // The search is CPU-bound: run it off the async workers.
        let core = std::sync::Arc::clone(&self.core);
        let search = tokio::task::spawn_blocking(move || core.search(user, &request));
        // The Module must be able to answer inside its own time budget. The search itself goes on
        // and leaves what it prepared for the next one.
        let reply = tokio::time::timeout(self.max_search, search)
            .await
            .map_err(|_| {
                "the search took too long; try again in a minute or narrow it down".to_owned()
            })?
            .map_err(|e| e.to_string())??;
        Ok(reply.encode_to_vec())
    }

    async fn sources(&mut self, caller: Caller) -> Result<Vec<u8>, String> {
        let user = *self
            .callers
            .get(&caller)
            .ok_or_else(|| "unknown caller".to_owned())?;
        let core = std::sync::Arc::clone(&self.core);
        let reply = tokio::task::spawn_blocking(move || core.sources(user))
            .await
            .map_err(|e| e.to_string())??;
        Ok(reply.encode_to_vec())
    }

    async fn login(&mut self, user: String, token: String) -> Option<Caller> {
        let core = std::sync::Arc::clone(&self.core);
        let id = tokio::task::spawn_blocking(move || core.login(&user, &token))
            .await
            .ok()??;
        Some(self.new_caller(id))
    }

    fn setting(&mut self, key: String) -> impl Future<Output = Option<String>> + Send {
        std::future::ready(self.settings.get(&key).cloned())
    }

    fn log(&mut self, level: LogLevel, message: String) -> impl Future<Output = ()> + Send {
        // Bounded and without control characters, so a Module can't flood or forge log lines.
        let message: String = message
            .chars()
            .take(MAX_LOG_CHARS)
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let module = &*self.module;
        match level {
            LogLevel::Error => tracing::error!(module, "{message}"),
            LogLevel::Warn => tracing::warn!(module, "{message}"),
            LogLevel::Info => tracing::info!(module, "{message}"),
            LogLevel::Debug => tracing::debug!(module, "{message}"),
        }
        std::future::ready(())
    }
}

impl wasmtime_wasi::WasiView for State {
    fn ctx(&mut self) -> wasmtime_wasi::WasiCtxView<'_> {
        wasmtime_wasi::WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}
