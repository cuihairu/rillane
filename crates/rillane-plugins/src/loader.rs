//! Loader (plugin-loader.md §2.1): process-wide engine singleton (same approach as D-10 —
//! one compiler/JIT shared by all plugins; each plugin has its own Store/Instance).

use std::{
    path::Path,
    sync::{Arc, LazyLock},
};

use anyhow::{Context, Result};
use rillane_core::FlowMiddleware;

use crate::{
    abi::{
        EXPORT_ALLOC, EXPORT_MEMORY, EXPORT_ON_FLOW, EXPORT_PLUGIN_NAME, EXPORT_WANTS_PAYLOAD,
        PLUGIN_NAME_CAP,
    },
    plugin::{WasmPluginMiddleware, WasmVm},
    PluginLoadOptions,
};

/// Process-level engine singleton (§1.1): the fuel budget is the isolation surface (§3);
/// the engine enables consume_fuel globally, reset per call via `set_fuel` (plugin.rs invoke).
///
/// Stores a `Result`: if engine initialization fails (platform without JIT support,
/// missing compiler feature, etc.) we do not panic (the original `LazyLock::expect`
/// would crash the whole process on the first plugin load); instead the load call
/// returns Err — plugins are an optional feature, failure should be observable and
/// degradable rather than kill the process.
static ENGINE: LazyLock<Result<wasmtime::Engine, String>> = LazyLock::new(|| {
    let mut cfg = wasmtime::Config::new();
    cfg.consume_fuel(true);
    wasmtime::Engine::new(&cfg).map_err(|e| format!("wasmtime engine initialization failed: {e}"))
});

fn engine() -> Result<&'static wasmtime::Engine> {
    ENGINE.as_ref().map_err(|e| anyhow::anyhow!(e.clone()))
}

/// Load a plugin from a file into a `FlowMiddleware` adapter (synchronous; JIT compilation
/// happens during this call, at build_middleware_chain assembly time, not at runtime).
pub fn load_plugin(path: &Path, opts: PluginLoadOptions) -> Result<Arc<dyn FlowMiddleware>> {
    Ok(load_plugin_with_stats(path, opts)?.0)
}

/// Load from a file and return both the erased and concrete handles (observation round:
/// the trait object goes into the chain, the concrete type is bypassed to the Runtime
/// stats surface — same instance, no second JIT).
pub fn load_plugin_with_stats(
    path: &Path,
    opts: PluginLoadOptions,
) -> Result<(Arc<dyn FlowMiddleware>, Arc<WasmPluginMiddleware>)> {
    let bytes =
        std::fs::read(path).with_context(|| format!("failed to read plugin file {path:?}"))?;
    let mw = load_plugin_from_bytes(&bytes, opts)
        .with_context(|| format!("failed to load plugin {path:?}"))?;
    let erased: Arc<dyn FlowMiddleware> = mw.clone();
    Ok((erased, mw))
}

/// Load from memory (§4.1: inline WAT in unit tests shares the ABI surface with production binaries).
/// Returns the concrete adapter type (stats/first-chunk declaration observable; load_plugin erases it to a trait object).
pub fn load_plugin_from_bytes(
    bytes: &[u8],
    opts: PluginLoadOptions,
) -> Result<Arc<WasmPluginMiddleware>> {
    let engine = engine().context("failed to get the wasmtime engine")?;
    // wasmtime 49 has its own Error type: map_err to bridge into anyhow, then attach context
    let module = wasmtime::Module::new(engine, bytes)
        .map_err(anyhow::Error::from)
        .context("wasm module compilation failed (bad magic or invalid wat)")?;
    let mut store = wasmtime::Store::new(engine, ());
    // Fuel pool for load-time probe calls (wants_payload/plugin_name): with a
    // consume_fuel engine the store starts at fuel=0 and any call is OutOfFuel —
    // release it here; the per-call budget reset semantics live in invoke
    // (plugin.rs §2.1), not at load time
    store
        .set_fuel(u64::MAX)
        .map_err(anyhow::Error::from)
        .context("failed to set the load-time fuel pool")?;
    // Zero-import surface (§0 vehicle ruling: pure computation, no WASI) — any import is rejected here
    let instance = wasmtime::Instance::new(&mut store, &module, &[])
        .map_err(anyhow::Error::from)
        .context("plugin instantiation failed (unmet import? plugins must be zero-import)")?;
    let memory = instance
        .get_memory(&mut store, EXPORT_MEMORY)
        .context("missing memory export (plugin-loader.md §1.2 ABI)")?;
    let alloc_fn = instance
        .get_typed_func::<u32, u32>(&mut store, EXPORT_ALLOC)
        .map_err(anyhow::Error::from)
        .context("missing alloc export (plugin-loader.md §1.2 ABI)")?;
    let on_flow_fn = instance
        .get_typed_func::<(u32, u32, u32, u32), i32>(&mut store, EXPORT_ON_FLOW)
        .map_err(anyhow::Error::from)
        .context("missing on_flow export (plugin-loader.md §1.2 ABI)")?;
    // wants_payload is optional (§1.2: absence counts as 0) — probe export existence first, then grab the typed handle
    let wants_payload = match instance.get_export(&mut store, EXPORT_WANTS_PAYLOAD) {
        Some(_) => {
            instance
                .get_typed_func::<(), u32>(&mut store, EXPORT_WANTS_PAYLOAD)
                .map_err(anyhow::Error::from)
                .context("wants_payload export signature must be () -> u32")?
                .call(&mut store, ())
                .map_err(anyhow::Error::from)
                .context("wants_payload call failed")?
                != 0
        }
        None => false,
    };
    let name_fn = instance
        .get_typed_func::<(), u32>(&mut store, EXPORT_PLUGIN_NAME)
        .map_err(anyhow::Error::from)
        .context("missing plugin_name export (plugin-loader.md §1.2 ABI)")?;
    let name_ptr = name_fn.call(&mut store, ())?;
    let name = read_cstr(&mut store, &memory, name_ptr).context("plugin_name read failed")?;
    // §7 R-name: loaded once, process lifetime — leak amount = plugin count x name length
    let name: &'static str = Box::leak(name.into_boxed_str());
    Ok(Arc::new(WasmPluginMiddleware::new(
        name,
        WasmVm {
            store,
            alloc_fn,
            on_flow_fn,
            memory,
        },
        opts,
        wants_payload,
    )))
}

/// Read a NUL-terminated UTF-8 string (capped at PLUGIN_NAME_CAP, guards against unbounded reads by rogue modules).
fn read_cstr(
    store: &mut wasmtime::Store<()>,
    memory: &wasmtime::Memory,
    ptr: u32,
) -> Result<String> {
    let mut buf = [0u8; PLUGIN_NAME_CAP];
    memory
        .read(store, ptr as usize, &mut buf)
        .map_err(anyhow::Error::from)
        .context("out of bounds (memory too small or invalid pointer)")?;
    let end = buf
        .iter()
        .position(|&b| b == 0)
        .context("plugin_name not NUL-terminated or longer than 256 bytes")?;
    String::from_utf8(buf[..end].to_vec()).context("plugin_name is not valid UTF-8")
}
