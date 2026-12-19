use std::marker::PhantomData;
#[cfg(feature = "disk-cache")]
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use parking_lot::Mutex;
#[cfg(feature = "disk-cache")]
use rama_utils::fs::{safe_canonicalize_in_sync, safe_create_dir_all_in_sync};
use wasmtime::Strategy;
use wasmtime::component::{Component, HasSelf, Linker};
#[cfg(feature = "disk-cache")]
use wasmtime::{Cache, CacheConfig};
use wasmtime::{
    Config, Engine as WasmEngine, Store, StoreLimits, StoreLimitsBuilder, Trap, WasmFeatures,
};

use super::{EngineConfig, GlobalEntry, NamespaceEntry};
use crate::JsBackend;
use crate::error::{JsError, JsErrorKind};
use crate::func::RawHostFn;
use crate::host::{
    ErasedHostObject, HostCallback, HostClass, HostMemberKind as RustHostMemberKind,
    HostResourceCell,
};
use crate::snapshot::JsSnapshotLimits;
use crate::value::{JsArray, JsObject, JsStr, JsValue};

pub(crate) mod bindings {
    wasmtime::component::bindgen!({
        path: "engine/starling/engine.wit",
        world: "engine",
    });
}

use bindings::rama::js_engine::host::{Failure, Host, Reply};
use bindings::rama::js_engine::types::{
    ErrorKind, HostFunction, HostMember, HostMemberKind, NamedValue, Outcome, RuntimeOptions,
    SnapshotLimits,
};

const COMPONENT: &[u8] = include_bytes!("../../engine/starling/rama-js-engine.wasm");
const EPOCH_INTERVAL: Duration = Duration::from_millis(10);
const SETUP_DEADLINE_TICKS: u64 = u64::MAX / 2;
const FUEL_BASE: u64 = 2_000_000;
const FUEL_PER_LOOP_ITERATION: u64 = 1_024;
const WASM_STACK_SIZE: usize = rama_utils::octets::mib(1);

struct SharedEngine {
    engine: WasmEngine,
    component: Component,
    component_limits: ComponentLimits,
    #[cfg(feature = "disk-cache")]
    cache_dir: Option<PathBuf>,
}

#[derive(Clone, Copy)]
struct ComponentLimits {
    memories: usize,
    tables: usize,
    table_elements: usize,
}

struct SharedEngineSlot {
    // Fuel checks are compiled into Wasm. Keep both modes lazy, sharing
    // the backend's initialization lock and disk-cache policy.
    metered: OnceLock<SharedEngine>,
    unmetered: OnceLock<SharedEngine>,
    init: Mutex<()>,
}

impl SharedEngineSlot {
    const fn new() -> Self {
        Self {
            metered: OnceLock::new(),
            unmetered: OnceLock::new(),
            init: Mutex::new(()),
        }
    }
}

fn shared_engine_slot(backend: JsBackend) -> &'static SharedEngineSlot {
    match backend {
        #[cfg(all(not(target_os = "ios"), feature = "cranelift"))]
        JsBackend::Cranelift => {
            static SLOT: SharedEngineSlot = SharedEngineSlot::new();
            &SLOT
        }
        #[cfg(not(target_os = "ios"))]
        JsBackend::Native => {
            static SLOT: SharedEngineSlot = SharedEngineSlot::new();
            &SLOT
        }
        #[cfg(any(target_os = "ios", feature = "interpreter"))]
        JsBackend::Interpreter => {
            static SLOT: SharedEngineSlot = SharedEngineSlot::new();
            &SLOT
        }
    }
}

fn shared_engine(backend: JsBackend, metered: bool) -> Result<&'static SharedEngine, JsError> {
    initialize_shared_engine(
        backend,
        metered,
        #[cfg(feature = "disk-cache")]
        None,
    )
}

#[cfg(feature = "disk-cache")]
fn shared_engine_with_disk_cache(
    backend: JsBackend,
    metered: bool,
    cache_root: &Path,
    cache_dir: &Path,
) -> Result<&'static SharedEngine, JsError> {
    let cache_dir = resolve_cache_dir(cache_root, cache_dir)?;
    let shared = initialize_shared_engine(backend, metered, Some(cache_dir.clone()))?;
    if shared.cache_dir.as_ref() != Some(&cache_dir) {
        return Err(cache_conflict());
    }
    Ok(shared)
}

#[cfg(feature = "disk-cache")]
fn cache_conflict() -> JsError {
    JsError::new(
        JsErrorKind::Setup,
        "the javascript engine was already initialized with a different disk-cache configuration",
    )
}

fn initialize_shared_engine(
    backend: JsBackend,
    metered: bool,
    #[cfg(feature = "disk-cache")] cache_dir: Option<PathBuf>,
) -> Result<&'static SharedEngine, JsError> {
    let slot = shared_engine_slot(backend);
    let engine = if metered {
        &slot.metered
    } else {
        &slot.unmetered
    };
    if let Some(shared) = engine.get() {
        return Ok(shared);
    }
    let _guard = slot.init.lock();
    if let Some(shared) = engine.get() {
        return Ok(shared);
    }
    // The first successful initialization pins the cache location (or
    // absence of one) across both modes, even on concurrent first use.
    #[cfg(feature = "disk-cache")]
    let cache_dir = match slot.metered.get().or_else(|| slot.unmetered.get()) {
        Some(shared) => {
            if cache_dir.is_some() && cache_dir != shared.cache_dir {
                return Err(cache_conflict());
            }
            shared.cache_dir.clone()
        }
        None => cache_dir,
    };
    let shared = build_shared_engine(
        backend,
        metered,
        #[cfg(feature = "disk-cache")]
        cache_dir,
    )?;
    engine.set(shared).map_err(|_shared| {
        JsError::new(
            JsErrorKind::Setup,
            "javascript engine was initialized concurrently",
        )
    })?;
    engine.get().ok_or_else(|| {
        JsError::new(
            JsErrorKind::Setup,
            "javascript engine initialization did not persist",
        )
    })
}

#[cfg(feature = "disk-cache")]
fn resolve_cache_dir(cache_root: &Path, cache_dir: &Path) -> Result<PathBuf, JsError> {
    if !cache_root.is_absolute() {
        return Err(JsError::new(
            JsErrorKind::Setup,
            format!(
                "javascript engine disk-cache root must be absolute: {}",
                cache_root.display()
            ),
        ));
    }
    let requested_cache_dir = cache_root.join(cache_dir);
    safe_create_dir_all_in_sync(cache_root, cache_dir).map_err(|err| {
        JsError::new(
            JsErrorKind::Setup,
            format!(
                "failed to create javascript engine disk-cache directory {}: {err}",
                requested_cache_dir.display(),
            ),
        )
    })?;
    safe_canonicalize_in_sync(cache_root, cache_dir).map_err(|err| {
        JsError::new(
            JsErrorKind::Setup,
            format!(
                "failed to canonicalize javascript engine disk-cache directory {}: {err}",
                requested_cache_dir.display(),
            ),
        )
    })
}

fn wasm_config(backend: JsBackend) -> Result<Config, JsError> {
    let mut config = Config::new();
    match backend {
        #[cfg(all(not(target_os = "ios"), feature = "cranelift"))]
        JsBackend::Cranelift => {
            config.strategy(Strategy::Cranelift);
        }
        #[cfg(not(target_os = "ios"))]
        JsBackend::Native => {
            config.strategy(Strategy::Winch);
        }
        #[cfg(any(target_os = "ios", feature = "interpreter"))]
        JsBackend::Interpreter => {
            // Select Pulley even when Cargo feature unification also enables Winch.
            config.strategy(Strategy::Cranelift);
            config
                .target(
                    match (
                        cfg!(target_pointer_width = "64"),
                        cfg!(target_endian = "little"),
                    ) {
                        (true, true) => "pulley64",
                        (true, false) => "pulley64be",
                        (false, true) => "pulley32",
                        (false, false) => "pulley32be",
                    },
                )
                .map_err(|err| setup_engine_error("failed to configure the target", &err))?;
        }
    }
    config
        .epoch_interruption(true)
        .max_wasm_stack(WASM_STACK_SIZE);
    configure_wasm_features(&mut config);
    Ok(config)
}

#[cfg(target_os = "macos")]
fn wasm_uses_executable_memory(backend: JsBackend) -> bool {
    match backend {
        JsBackend::Native => true,
        #[cfg(feature = "cranelift")]
        JsBackend::Cranelift => true,
        #[cfg(feature = "interpreter")]
        JsBackend::Interpreter => false,
    }
}

fn build_shared_engine(
    backend: JsBackend,
    metered: bool,
    #[cfg(feature = "disk-cache")] cache_dir: Option<PathBuf>,
) -> Result<SharedEngine, JsError> {
    #[cfg(target_os = "macos")]
    if wasm_uses_executable_memory(backend) {
        super::macos::require_executable_memory_entitlement()?;
    }

    let mut config = wasm_config(backend)?;
    config.consume_fuel(metered);

    #[cfg(feature = "disk-cache")]
    if let Some(cache_dir) = cache_dir.as_ref() {
        let mut cache_config = CacheConfig::new();
        cache_config.with_directory(cache_dir);
        let cache = Cache::new(cache_config)
            .map_err(|err| setup_engine_error("failed to configure the disk cache", &err))?;
        config.cache(Some(cache));
    }

    let engine = WasmEngine::new(&config)
        .map_err(|err| setup_engine_error("failed to create the engine", &err))?;
    let component = Component::from_binary(&engine, COMPONENT)
        .map_err(|err| setup_engine_error("failed to compile the engine component", &err))?;
    let component_limits = component_limits(&component)?;
    // A weak handle follows Wasmtime's ticker guidance and lets this thread
    // terminate if the process-global engine ever becomes independently owned.
    let ticker = engine.weak();
    std::thread::Builder::new()
        .name("rama-js-epoch".to_owned())
        .spawn(move || {
            loop {
                std::thread::sleep(EPOCH_INTERVAL);
                let Some(engine) = ticker.upgrade() else {
                    break;
                };
                engine.increment_epoch();
            }
        })
        .map_err(|err| setup_engine_error("failed to spawn the epoch timer", &err))?;
    Ok(SharedEngine {
        engine,
        component,
        component_limits,
        #[cfg(feature = "disk-cache")]
        cache_dir,
    })
}

fn configure_wasm_features(config: &mut Config) {
    // Keep the accepted Wasm proposal set no broader than the checked-in
    // component needs. Rebuilding it with new requirements must therefore fail
    // during compilation and receive an explicit review.
    config
        .wasm_features(WasmFeatures::all(), false)
        .wasm_features(required_wasm_features(), true);
}

fn required_wasm_features() -> WasmFeatures {
    WasmFeatures::SATURATING_FLOAT_TO_INT
        | WasmFeatures::SIGN_EXTENSION
        | WasmFeatures::BULK_MEMORY
        | WasmFeatures::FLOATS
        | WasmFeatures::COMPONENT_MODEL
}

fn component_limits(component: &Component) -> Result<ComponentLimits, JsError> {
    let resources = component.resources_required().ok_or_else(|| {
        JsError::new(
            JsErrorKind::Setup,
            "javascript engine component imports resources whose limits cannot be determined",
        )
    })?;
    if resources.num_memories != 1 {
        return Err(JsError::new(
            JsErrorKind::Setup,
            format!(
                "javascript engine component must use exactly one linear memory, found {}",
                resources.num_memories
            ),
        ));
    }
    let table_elements = match (resources.num_tables, resources.max_initial_table_size) {
        (0, None) => 0,
        (_, Some(size)) => usize::try_from(size).map_err(|err| {
            setup_engine_error("javascript engine table size does not fit usize", &err)
        })?,
        (_, None) => {
            return Err(JsError::new(
                JsErrorKind::Setup,
                "javascript engine component table size cannot be determined",
            ));
        }
    };
    Ok(ComponentLimits {
        memories: usize::try_from(resources.num_memories).map_err(|err| {
            setup_engine_error("javascript engine memory count does not fit usize", &err)
        })?,
        tables: usize::try_from(resources.num_tables).map_err(|err| {
            setup_engine_error("javascript engine table count does not fit usize", &err)
        })?,
        table_elements,
    })
}

enum CallbackEntry {
    Global {
        name: JsStr,
        function: RawHostFn,
    },
    HostObject {
        name: JsStr,
        class_id: u32,
        callback: HostCallback,
    },
}

struct HostObjectEntry {
    class_id: u32,
    resource: Arc<HostResourceCell>,
}

struct HostState {
    poisoned: bool,
    callbacks: Vec<CallbackEntry>,
    objects: Vec<HostObjectEntry>,
    classes: Vec<Arc<HostClass>>,
    limits: StoreLimits,
    snapshot_limits: JsSnapshotLimits,
}

impl bindings::rama::js_engine::types::Host for HostState {}

impl Host for HostState {
    fn invoke(&mut self, callback_id: u32, object_id: Option<u32>, arguments: Vec<u8>) -> Reply {
        // A panic in user code can unwind past Wasmtime without returning a
        // trap to Engine. The suspended adapter has live stack allocations.
        // Leave the store poisoned on unwind, even if the caller catches it.
        self.poisoned = true;
        let mut failed_host = None;
        let result = decode_arguments(&arguments, self.snapshot_limits).and_then(|arguments| {
            let callback = self
                .callbacks
                .get(callback_id as usize)
                .ok_or_else(|| JsError::new(JsErrorKind::Setup, "unknown host callback"))?;
            match callback {
                CallbackEntry::Global { name, function } => {
                    if object_id.is_some() {
                        return Err(JsError::new(
                            JsErrorKind::Setup,
                            "global host function received an object receiver",
                        ));
                    }
                    function
                        .call(arguments)
                        .inspect_err(|_| failed_host = Some(name))
                }
                CallbackEntry::HostObject {
                    name,
                    class_id,
                    callback,
                } => {
                    let object_id = object_id.ok_or_else(|| {
                        JsError::throw(format!("{name}: invalid host object receiver"))
                    })?;
                    let object = self.objects.get(object_id as usize).ok_or_else(|| {
                        JsError::throw(format!("{name}: invalid host object receiver"))
                    })?;
                    if object.class_id != *class_id {
                        return Err(JsError::throw(format!(
                            "{name}: incompatible host object receiver"
                        )));
                    }
                    object
                        .resource
                        .call(callback, arguments)
                        .inspect_err(|_| failed_host = Some(name))
                }
            }
        });

        // decode_arguments produces owned values. Wasmtime transferred the
        // incoming list to us, so its storage can now hold the outgoing list.
        let outcome = match result
            .and_then(|value| callback_reply(arguments, &value, self.snapshot_limits))
        {
            Ok(reply) => reply,
            Err(error) => Reply::Failed(callback_failure(error, failed_host)),
        };
        self.poisoned = false;
        outcome
    }
}

pub(crate) struct Engine {
    store: Store<HostState>,
    bindings: bindings::Engine,
    snapshot_limits: JsSnapshotLimits,
    fuel: Option<u64>,
    deadline_ticks: u64,
    arguments: Vec<u8>,
    not_send: PhantomData<Rc<()>>,
}

impl Engine {
    pub(crate) fn warm_up(backend: JsBackend, metered: bool) -> Result<(), JsError> {
        shared_engine(backend, metered).map(|_engine| ())
    }

    #[cfg(feature = "disk-cache")]
    pub(crate) fn warm_up_with_disk_cache(
        backend: JsBackend,
        metered: bool,
        cache_root: &Path,
        cache_dir: &Path,
    ) -> Result<(), JsError> {
        shared_engine_with_disk_cache(backend, metered, cache_root, cache_dir).map(|_engine| ())
    }

    pub(crate) fn new(config: EngineConfig) -> Result<Self, JsError> {
        let shared = shared_engine(config.backend, config.loop_iteration_limit.is_some())?;
        let options = runtime_options(config.strict, config.snapshot_limits)?;
        let state = HostState {
            poisoned: false,
            callbacks: Vec::new(),
            objects: Vec::new(),
            classes: Vec::new(),
            limits: StoreLimitsBuilder::new()
                .memory_size(config.memory_limit)
                .memories(shared.component_limits.memories)
                .tables(shared.component_limits.tables)
                .table_elements(shared.component_limits.table_elements)
                .trap_on_grow_failure(true)
                .build(),
            snapshot_limits: config.snapshot_limits,
        };
        let mut store = Store::try_new(&shared.engine, state)
            .map_err(|err| setup_engine_error("failed to create javascript engine store", &err))?;
        store.limiter(|state| &mut state.limits);
        store.epoch_deadline_trap();
        if config.loop_iteration_limit.is_some() {
            store
                .set_fuel(u64::MAX)
                .map_err(|err| setup_engine_error("failed to configure fuel", &err))?;
        }
        store.set_epoch_deadline(SETUP_DEADLINE_TICKS);

        let mut linker = Linker::new(&shared.engine);
        bindings::Engine::add_to_linker::<_, HasSelf<_>>(&mut linker, |state| state)
            .map_err(|err| setup_engine_error("failed to link javascript host functions", &err))?;
        let bindings = bindings::Engine::instantiate(&mut store, &shared.component, &linker)
            .map_err(|err| setup_engine_error("failed to instantiate javascript engine", &err))?;
        let configured = bindings
            .rama_js_engine_runtime()
            .call_configure(&mut store, options)
            .map_err(|err| setup_engine_error("failed to configure javascript engine", &err))?;
        outcome_unit(configured, config.snapshot_limits)
            .map_err(|err| setup_engine_error("failed to configure javascript engine", &err))?;

        let mut engine = Self {
            store,
            bindings,
            snapshot_limits: config.snapshot_limits,
            // The budgets are fixed at construction. Each operation still
            // resets any fuel budget and sets a fresh epoch deadline.
            fuel: config.loop_iteration_limit.map(|limit| {
                FUEL_BASE.saturating_add(limit.saturating_mul(FUEL_PER_LOOP_ITERATION))
            }),
            deadline_ticks: config
                .execution_time_limit
                .map_or(SETUP_DEADLINE_TICKS, |limit| {
                    let ticks = limit.as_nanos().div_ceil(EPOCH_INTERVAL.as_nanos());
                    u64::try_from(ticks).unwrap_or(u64::MAX / 2).max(1)
                }),
            arguments: Vec::new(),
            not_send: PhantomData,
        };
        for (name, entry) in config.globals {
            engine.register_global(&name, entry)?;
        }
        Ok(engine)
    }

    pub(crate) fn is_poisoned(&self) -> bool {
        self.store.data().poisoned
    }

    fn ensure_not_poisoned(&self) -> Result<(), JsError> {
        if self.is_poisoned() {
            return Err(JsError::new(
                JsErrorKind::Setup,
                "js runtime is poisoned: a previous operation trapped inside the wasm engine",
            ));
        }
        Ok(())
    }

    pub(crate) fn eval(&mut self, source: &str) -> Result<JsValue, JsError> {
        self.prepare_operation()?;
        let result = self
            .bindings
            .rama_js_engine_runtime()
            .call_evaluate(&mut self.store, source);
        self.finish_value(result)
    }

    pub(crate) fn exec(&mut self, source: &str) -> Result<(), JsError> {
        self.prepare_operation()?;
        let result = self
            .bindings
            .rama_js_engine_runtime()
            .call_exec(&mut self.store, source);
        self.finish_unit(result)
    }

    pub(crate) fn call(&mut self, name: &str, args: &[JsValue]) -> Result<JsValue, JsError> {
        let mut arguments = encode_arguments_for_guest(
            std::mem::take(&mut self.arguments),
            args,
            self.snapshot_limits,
        )?;
        self.prepare_operation()?;
        let result =
            self.bindings
                .rama_js_engine_runtime()
                .call_call(&mut self.store, name, &arguments);
        // Wasmtime has finished lowering the borrowed bytes. Reuse only
        // small allocations, never a high-water mark from an oversized call.
        if arguments.capacity() <= 4096 {
            arguments.clear();
            self.arguments = arguments;
        }
        self.finish_value(result)
    }

    pub(crate) fn has_global_fn(&mut self, name: &str) -> Result<bool, JsError> {
        self.prepare_operation()?;
        let result = self
            .bindings
            .rama_js_engine_runtime()
            .call_has_global_function(&mut self.store, name);
        result.map_err(|error| self.trap_error(&error))
    }

    pub(crate) fn set_host_global(
        &mut self,
        name: &JsStr,
        object: ErasedHostObject,
    ) -> Result<(), JsError> {
        self.ensure_not_poisoned()?;
        validate_host_class(name, &object.class)?;
        let callback_count = self.store.data().callbacks.len();
        let object_count = self.store.data().objects.len();
        let class_count = self.store.data().classes.len();
        let class_id = if let Some(index) = self
            .store
            .data()
            .classes
            .iter()
            .position(|class| Arc::ptr_eq(class, &object.class))
        {
            u32::try_from(index).map_err(|_error| too_many_host_entries())?
        } else {
            let id = u32::try_from(self.store.data().classes.len())
                .map_err(|_error| too_many_host_entries())?;
            self.store
                .data_mut()
                .classes
                .push(Arc::clone(&object.class));
            id
        };
        let object_id = u32::try_from(self.store.data().objects.len())
            .map_err(|_error| too_many_host_entries())?;
        self.store.data_mut().objects.push(HostObjectEntry {
            class_id,
            resource: object.resource,
        });

        let mut members = Vec::with_capacity(object.class.members.len());
        for member in &object.class.members {
            let callback_id = self.push_callback(CallbackEntry::HostObject {
                name: member.name.clone(),
                class_id,
                callback: member.callback.clone(),
            })?;
            members.push(HostMember {
                name: member.name.to_string(),
                callback_id,
                kind: match member.kind {
                    RustHostMemberKind::Method => HostMemberKind::Method,
                    RustHostMemberKind::Getter => HostMemberKind::Getter,
                    RustHostMemberKind::Setter => HostMemberKind::Setter,
                },
                arity: optional_u32(member.callback.arity())?,
            });
        }

        self.prepare_setup()?;
        let outcome = self
            .bindings
            .rama_js_engine_runtime()
            .call_define_host_object(&mut self.store, name, object_id, class_id, &members);
        let result = match outcome {
            Ok(outcome) => outcome_unit(outcome, self.snapshot_limits)
                .map_err(|err| setup_global_error(name, err.message())),
            Err(error) => Err(self.trap_error(&error)),
        };
        if result.is_err() {
            self.store.data_mut().callbacks.truncate(callback_count);
            self.store.data_mut().objects.truncate(object_count);
            self.store.data_mut().classes.truncate(class_count);
        }
        result
    }

    fn register_global(&mut self, name: &JsStr, entry: GlobalEntry) -> Result<(), JsError> {
        self.prepare_setup()?;
        let result = match entry {
            GlobalEntry::Value(value) => {
                let value = encode_value(&value, self.snapshot_limits)
                    .map_err(|err| setup_global_error(name, err.message()))?;
                self.bindings.rama_js_engine_runtime().call_define_global(
                    &mut self.store,
                    name,
                    &value,
                )
            }
            GlobalEntry::Fn(function) => {
                let specification = self.host_function(name, &function)?;
                self.bindings
                    .rama_js_engine_runtime()
                    .call_define_host_function(&mut self.store, &specification)
            }
            GlobalEntry::Namespace(entries) => {
                let mut values = Vec::new();
                let mut functions = Vec::new();
                for (property, entry) in entries {
                    match entry {
                        NamespaceEntry::Value(value) => values.push(NamedValue {
                            name: property.to_string(),
                            value: encode_value(&value, self.snapshot_limits)
                                .map_err(|err| setup_global_error(name, err.message()))?,
                        }),
                        NamespaceEntry::Fn(function) => {
                            functions.push(self.host_function(&property, &function)?);
                        }
                    }
                }
                self.bindings
                    .rama_js_engine_runtime()
                    .call_define_namespace(&mut self.store, name, &values, &functions)
            }
        }
        .map_err(|err| setup_engine_error("failed to register javascript global", &err))?;
        outcome_unit(result, self.snapshot_limits)
            .map_err(|err| setup_global_error(name, err.message()))
    }

    fn host_function(
        &mut self,
        name: &JsStr,
        function: &RawHostFn,
    ) -> Result<HostFunction, JsError> {
        let callback_id = self.push_callback(CallbackEntry::Global {
            name: name.clone(),
            function: function.clone(),
        })?;
        Ok(HostFunction {
            name: name.to_string(),
            callback_id,
            arity: optional_u32(function.arity())?,
            lenient_args: function.lenient_args(),
        })
    }

    fn push_callback(&mut self, callback: CallbackEntry) -> Result<u32, JsError> {
        let id = u32::try_from(self.store.data().callbacks.len())
            .map_err(|_error| too_many_host_entries())?;
        self.store.data_mut().callbacks.push(callback);
        Ok(id)
    }

    fn prepare_setup(&mut self) -> Result<(), JsError> {
        self.ensure_not_poisoned()?;
        if self.fuel.is_some() {
            self.store
                .set_fuel(u64::MAX)
                .map_err(|err| setup_engine_error("failed to configure fuel", &err))?;
        }
        self.store.set_epoch_deadline(SETUP_DEADLINE_TICKS);
        Ok(())
    }

    fn prepare_operation(&mut self) -> Result<(), JsError> {
        self.ensure_not_poisoned()?;
        if let Some(fuel) = self.fuel {
            self.store
                .set_fuel(fuel)
                .map_err(|err| setup_engine_error("failed to configure fuel", &err))?;
        }
        self.store.set_epoch_deadline(self.deadline_ticks);
        Ok(())
    }

    fn finish_value(&mut self, result: wasmtime::Result<Outcome>) -> Result<JsValue, JsError> {
        match result {
            Ok(outcome) => outcome_value(outcome, self.snapshot_limits),
            Err(error) => Err(self.trap_error(&error)),
        }
    }

    fn finish_unit(&mut self, result: wasmtime::Result<Outcome>) -> Result<(), JsError> {
        match result {
            Ok(outcome) => outcome_unit(outcome, self.snapshot_limits),
            Err(error) => Err(self.trap_error(&error)),
        }
    }

    fn trap_error(&mut self, error: &wasmtime::Error) -> JsError {
        self.store.data_mut().poisoned = true;
        if let Some(trap) = error.chain().find_map(|cause| cause.downcast_ref::<Trap>()) {
            return match trap {
                Trap::Interrupt => JsError::new(
                    JsErrorKind::LimitExceeded,
                    "javascript execution time limit exceeded",
                ),
                Trap::OutOfFuel => JsError::new(
                    JsErrorKind::LimitExceeded,
                    "javascript execution fuel limit exceeded",
                ),
                Trap::StackOverflow => JsError::new(
                    JsErrorKind::LimitExceeded,
                    "javascript engine wasm stack limit exceeded",
                ),
                Trap::MemoryOutOfBounds | Trap::AllocationTooLarge => JsError::new(
                    JsErrorKind::LimitExceeded,
                    "javascript engine memory limit exceeded",
                ),
                _ => JsError::new(
                    JsErrorKind::Setup,
                    "javascript engine trapped inside its wasm container",
                ),
            };
        }
        let text = format!("{error:#}");
        if text.contains("memory") || text.contains("grow") || text.contains("allocation") {
            JsError::new(
                JsErrorKind::LimitExceeded,
                "javascript engine memory limit exceeded",
            )
        } else {
            JsError::new(
                JsErrorKind::Setup,
                "javascript engine failed inside its wasm container",
            )
        }
    }
}

fn runtime_options(strict: bool, limits: JsSnapshotLimits) -> Result<RuntimeOptions, JsError> {
    Ok(RuntimeOptions {
        strict,
        snapshot_limits: SnapshotLimits {
            max_depth: limit_u32("snapshot depth", limits.max_depth())?,
            max_nodes: limit_u32("snapshot node count", limits.max_nodes())?,
            max_array_length: limit_u32("snapshot array length", limits.max_array_length())?,
            max_object_properties: limit_u32(
                "snapshot object property count",
                limits.max_object_properties(),
            )?,
            max_string_bytes: limit_u32("snapshot string bytes", limits.max_string_bytes())?,
        },
    })
}

fn limit_u32(name: &str, limit: usize) -> Result<u32, JsError> {
    u32::try_from(limit).map_err(|_error| {
        JsError::new(
            JsErrorKind::Setup,
            format!("{name} limit exceeds the wasm engine boundary maximum"),
        )
    })
}

fn optional_u32(value: Option<usize>) -> Result<Option<u32>, JsError> {
    value
        .map(|value| {
            u32::try_from(value).map_err(|_error| {
                JsError::new(
                    JsErrorKind::Setup,
                    "host function arity exceeds the wasm engine boundary maximum",
                )
            })
        })
        .transpose()
}

fn too_many_host_entries() -> JsError {
    JsError::new(
        JsErrorKind::Setup,
        "too many host entries for the wasm engine boundary",
    )
}

fn setup_engine_error(context: &str, error: &dyn std::fmt::Display) -> JsError {
    JsError::new(
        JsErrorKind::Setup,
        bounded_format(format_args!("{context}: {error}")),
    )
}

fn setup_global_error(name: &str, message: &str) -> JsError {
    JsError::new(
        JsErrorKind::Setup,
        bounded_format(format_args!(
            "failed to register global `{name}`: {message}"
        )),
    )
}

fn callback_reply(
    buffer: Vec<u8>,
    value: &JsValue,
    limits: JsSnapshotLimits,
) -> Result<Reply, JsError> {
    // A scalar at depth zero costs exactly one node and no string bytes.
    // The full encoder handles zero budgets and all variable-size values.
    if limits.max_nodes() != 0 {
        match value {
            JsValue::Undefined => return Ok(Reply::Undefined),
            JsValue::Null => return Ok(Reply::Null),
            JsValue::Bool(b) => return Ok(Reply::Boolean(*b)),
            JsValue::Number(n) => return Ok(Reply::Number(*n)),
            _ => {}
        }
    }
    encode_into(buffer, value, limits).map(Reply::Snapshot)
}

fn callback_failure(error: JsError, host: Option<&JsStr>) -> Failure {
    let kind = error_kind_to_wit(error.kind());
    // Prefix only errors returned by the host. Write directly into the
    // owned WIT string, without building an unbounded intermediate error.
    let message = if let Some(name) = host {
        let text = error.message();
        let size = name.len().saturating_add(2).saturating_add(text.len());
        if size <= MAX_ERROR_MESSAGE_BYTES {
            let mut out = String::with_capacity(size);
            out.push_str(name);
            out.push_str(": ");
            out.push_str(text);
            out
        } else {
            bounded_format(format_args!("{name}: {text}"))
        }
    } else if error.message().len() <= MAX_ERROR_MESSAGE_BYTES {
        error.into_message()
    } else {
        bounded_format(format_args!("{}", error.message()))
    };
    Failure { kind, message }
}

fn error_kind_to_wit(kind: JsErrorKind) -> ErrorKind {
    match kind {
        JsErrorKind::Parse => ErrorKind::Parse,
        JsErrorKind::Throw | JsErrorKind::Timeout => ErrorKind::Throw,
        JsErrorKind::LimitExceeded => ErrorKind::LimitExceeded,
        JsErrorKind::Conversion => ErrorKind::Conversion,
        JsErrorKind::NotFound => ErrorKind::NotFound,
        JsErrorKind::Setup => ErrorKind::Setup,
    }
}

fn error_kind_from_wit(kind: Option<ErrorKind>) -> JsErrorKind {
    match kind {
        Some(ErrorKind::Parse) => JsErrorKind::Parse,
        Some(ErrorKind::Throw) => JsErrorKind::Throw,
        Some(ErrorKind::LimitExceeded) => JsErrorKind::LimitExceeded,
        Some(ErrorKind::Conversion) => JsErrorKind::Conversion,
        Some(ErrorKind::NotFound) => JsErrorKind::NotFound,
        Some(ErrorKind::Setup) | None => JsErrorKind::Setup,
    }
}

fn outcome_unit(outcome: Outcome, limits: JsSnapshotLimits) -> Result<(), JsError> {
    if outcome.ok {
        Ok(())
    } else {
        Err(error_from_outcome(outcome, limits))
    }
}

fn outcome_value(outcome: Outcome, limits: JsSnapshotLimits) -> Result<JsValue, JsError> {
    if outcome.ok {
        decode_value(&outcome.payload, limits)
    } else {
        Err(error_from_outcome(outcome, limits))
    }
}

fn error_from_outcome(outcome: Outcome, limits: JsSnapshotLimits) -> JsError {
    let kind = error_kind_from_wit(outcome.kind);
    let mut error = JsError::new(kind, bounded_format(format_args!("{}", outcome.message)));
    if kind == JsErrorKind::Throw
        && let Some(thrown) = outcome.thrown
        && let Ok(value) = decode_value(&thrown, limits)
    {
        error = error.with_thrown(value);
    }
    error
}

fn validate_host_class(name: &JsStr, class: &HostClass) -> Result<(), JsError> {
    for (index, member) in class.members.iter().enumerate() {
        let has_conflict = class.members[..index]
            .iter()
            .filter(|previous| previous.name == member.name)
            .any(|previous| {
                !matches!(
                    (previous.kind, member.kind),
                    (RustHostMemberKind::Getter, RustHostMemberKind::Setter)
                        | (RustHostMemberKind::Setter, RustHostMemberKind::Getter)
                )
            });
        if has_conflict {
            return Err(setup_global_error(
                name,
                &format!("duplicate host object member `{}`", member.name),
            ));
        }
    }
    Ok(())
}

const MAX_ERROR_MESSAGE_BYTES: usize = rama_utils::octets::kib(4);

fn bounded_format(args: std::fmt::Arguments<'_>) -> String {
    use std::fmt::Write as _;

    struct BoundedWriter(String);

    impl std::fmt::Write for BoundedWriter {
        fn write_str(&mut self, value: &str) -> std::fmt::Result {
            let remaining = MAX_ERROR_MESSAGE_BYTES.saturating_sub(self.0.len());
            if remaining == 0 {
                return Err(std::fmt::Error);
            }
            if value.len() <= remaining {
                self.0.push_str(value);
                Ok(())
            } else {
                let mut cut = remaining;
                while !value.is_char_boundary(cut) {
                    cut -= 1;
                }
                self.0.push_str(&value[..cut]);
                Err(std::fmt::Error)
            }
        }
    }

    let mut writer = BoundedWriter(String::new());
    if writer.write_fmt(args).is_err() {
        writer.0.push_str("… (truncated)");
    }
    writer.0
}

struct Encoder {
    output: Vec<u8>,
    state: SnapshotState,
}

impl Encoder {
    fn value(&mut self, value: &JsValue, depth: usize, node_reserved: bool) -> Result<(), JsError> {
        if depth > self.state.limits.max_depth() {
            return Err(JsError::new(
                JsErrorKind::LimitExceeded,
                format!(
                    "value exceeds the maximum nesting depth of {}",
                    self.state.limits.max_depth()
                ),
            ));
        }
        if !node_reserved {
            self.state.reserve_nodes(1)?;
        }
        match value {
            JsValue::Undefined => self.output.push(0),
            JsValue::Null => self.output.push(1),
            JsValue::Bool(false) => self.output.push(2),
            JsValue::Bool(true) => self.output.push(3),
            JsValue::Number(value) => {
                self.output.push(4);
                self.output.extend_from_slice(&value.to_le_bytes());
            }
            JsValue::String(value) => {
                self.output.push(5);
                self.string(value)?;
            }
            JsValue::Array(values) => {
                let length = values.len();
                if length > self.state.limits.max_array_length() {
                    return Err(JsError::new(
                        JsErrorKind::LimitExceeded,
                        format!(
                            "js array length {length} exceeds the snapshot maximum of {}",
                            self.state.limits.max_array_length()
                        ),
                    ));
                }
                self.state.reserve_nodes(length)?;
                self.output.push(6);
                self.length(length)?;
                for value in values {
                    self.value(value, depth + 1, true)?;
                }
            }
            JsValue::Object(entries) => {
                let length = entries.len();
                if length > self.state.limits.max_object_properties() {
                    return Err(JsError::new(
                        JsErrorKind::LimitExceeded,
                        format!(
                            "js object property count {length} exceeds the snapshot maximum of {}",
                            self.state.limits.max_object_properties()
                        ),
                    ));
                }
                self.state.reserve_nodes(length)?;
                self.output.push(7);
                self.length(length)?;
                for (key, value) in entries {
                    self.string(key)?;
                    self.value(value, depth + 1, true)?;
                }
            }
        }
        Ok(())
    }

    fn length(&mut self, length: usize) -> Result<(), JsError> {
        let length = u32::try_from(length).map_err(|_error| {
            JsError::new(
                JsErrorKind::LimitExceeded,
                "value is too large for the wasm engine boundary",
            )
        })?;
        self.output.extend_from_slice(&length.to_le_bytes());
        Ok(())
    }

    fn string(&mut self, value: &str) -> Result<(), JsError> {
        self.state.reserve_string_bytes(value.len())?;
        self.length(value.len())?;
        self.output.extend_from_slice(value.as_bytes());
        Ok(())
    }
}

fn encode_value(value: &JsValue, limits: JsSnapshotLimits) -> Result<Vec<u8>, JsError> {
    encode_into(Vec::new(), value, limits)
}

fn encode_into(
    mut output: Vec<u8>,
    value: &JsValue,
    limits: JsSnapshotLimits,
) -> Result<Vec<u8>, JsError> {
    output.clear();
    let mut encoder = Encoder {
        output,
        state: SnapshotState::new(limits),
    };
    encoder.value(value, 0, false)?;
    Ok(encoder.output)
}

fn encode_arguments_for_guest(
    output: Vec<u8>,
    arguments: &[JsValue],
    limits: JsSnapshotLimits,
) -> Result<Vec<u8>, JsError> {
    let mut encoder = Encoder {
        output,
        state: SnapshotState::new(limits),
    };
    encoder.output.clear();
    let length = arguments.len();
    if length > limits.max_array_length() {
        return Err(JsError::new(
            JsErrorKind::LimitExceeded,
            format!(
                "js argument count {length} exceeds the snapshot maximum of {}",
                limits.max_array_length()
            ),
        ));
    }
    encoder.state.reserve_nodes(1)?;
    encoder.state.reserve_nodes(length)?;
    // Cover the header and typical short string/number arguments in one allocation.
    encoder.output.reserve(5 + length.min(8) * 32);
    encoder.output.push(6);
    encoder.length(length)?;
    for argument in arguments {
        encoder.value(argument, 0, true)?;
    }
    Ok(encoder.output)
}

struct Decoder<'a> {
    input: &'a [u8],
    offset: usize,
    state: SnapshotState,
}

impl<'a> Decoder<'a> {
    fn new(input: &'a [u8], limits: JsSnapshotLimits) -> Self {
        Self {
            input,
            offset: 0,
            state: SnapshotState::new(limits),
        }
    }

    fn value(&mut self, depth: usize, node_reserved: bool) -> Result<JsValue, JsError> {
        if depth > self.state.limits.max_depth() {
            return Err(JsError::new(
                JsErrorKind::LimitExceeded,
                format!(
                    "js value snapshot exceeds the maximum depth of {}",
                    self.state.limits.max_depth()
                ),
            ));
        }
        if !node_reserved {
            self.state.reserve_nodes(1)?;
        }
        Ok(match self.byte()? {
            0 => JsValue::Undefined,
            1 => JsValue::Null,
            2 => JsValue::Bool(false),
            3 => JsValue::Bool(true),
            4 => {
                let mut bytes = [0; 8];
                bytes.copy_from_slice(self.take(8)?);
                JsValue::Number(f64::from_le_bytes(bytes))
            }
            5 => JsValue::String(self.string()?.into()),
            6 => JsValue::Array(JsArray::from(self.array(depth)?)),
            7 => {
                let length = self.u32()? as usize;
                if length > self.state.limits.max_object_properties() {
                    return Err(JsError::new(
                        JsErrorKind::LimitExceeded,
                        format!(
                            "js object property count {length} exceeds the snapshot maximum of {}",
                            self.state.limits.max_object_properties()
                        ),
                    ));
                }
                self.state.reserve_nodes(length)?;
                // Every entry needs at least a key length and a value tag.
                if length > (self.input.len() - self.offset) / 5 {
                    return Err(JsError::conversion("truncated object from wasm engine"));
                }
                let mut entries = Vec::with_capacity(length);
                for _ in 0..length {
                    let key: JsStr = self.string()?.into();
                    let value = self.value(depth + 1, true)?;
                    entries.push((key, value));
                }
                JsValue::Object(JsObject::from(entries))
            }
            _ => return Err(JsError::conversion("unknown wasm engine value tag")),
        })
    }

    fn array(&mut self, depth: usize) -> Result<Vec<JsValue>, JsError> {
        let length = self.u32()? as usize;
        if length > self.state.limits.max_array_length() {
            return Err(JsError::new(
                JsErrorKind::LimitExceeded,
                format!(
                    "js array length {length} exceeds the snapshot maximum of {}",
                    self.state.limits.max_array_length()
                ),
            ));
        }
        self.state.reserve_nodes(length)?;
        if length > self.input.len() - self.offset {
            return Err(JsError::conversion("truncated array from wasm engine"));
        }
        let mut values = Vec::with_capacity(length);
        for _ in 0..length {
            values.push(self.value(depth + 1, true)?);
        }
        Ok(values)
    }

    fn finish(self) -> Result<(), JsError> {
        if self.offset != self.input.len() {
            return Err(JsError::conversion(
                "trailing bytes after value from wasm engine",
            ));
        }
        Ok(())
    }

    fn byte(&mut self) -> Result<u8, JsError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, JsError> {
        let mut bytes = [0; 4];
        bytes.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(bytes))
    }

    fn string(&mut self) -> Result<&'a str, JsError> {
        let length = self.u32()? as usize;
        self.state.reserve_string_bytes(length)?;
        std::str::from_utf8(self.take(length)?)
            .map_err(|_error| JsError::conversion("invalid utf-8 from wasm engine"))
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], JsError> {
        let end = self
            .offset
            .checked_add(length)
            .filter(|end| *end <= self.input.len())
            .ok_or_else(|| JsError::conversion("truncated value from wasm engine"))?;
        let bytes = &self.input[self.offset..end];
        self.offset = end;
        Ok(bytes)
    }
}

struct SnapshotState {
    limits: JsSnapshotLimits,
    nodes: usize,
    string_bytes: usize,
}

impl SnapshotState {
    fn new(limits: JsSnapshotLimits) -> Self {
        Self {
            limits,
            nodes: 0,
            string_bytes: 0,
        }
    }

    fn reserve_nodes(&mut self, count: usize) -> Result<(), JsError> {
        let nodes = self.nodes.checked_add(count).ok_or_else(|| {
            JsError::new(
                JsErrorKind::LimitExceeded,
                "js value snapshot node count overflowed",
            )
        })?;
        if nodes > self.limits.max_nodes() {
            return Err(JsError::new(
                JsErrorKind::LimitExceeded,
                format!(
                    "js value snapshot exceeds the maximum of {} nodes and edges",
                    self.limits.max_nodes()
                ),
            ));
        }
        self.nodes = nodes;
        Ok(())
    }

    fn reserve_string_bytes(&mut self, count: usize) -> Result<(), JsError> {
        let bytes = self.string_bytes.checked_add(count).ok_or_else(|| {
            JsError::new(
                JsErrorKind::LimitExceeded,
                "js value snapshot string byte count overflowed",
            )
        })?;
        if bytes > self.limits.max_string_bytes() {
            return Err(JsError::new(
                JsErrorKind::LimitExceeded,
                format!(
                    "js value snapshot exceeds the maximum of {} string bytes",
                    self.limits.max_string_bytes()
                ),
            ));
        }
        self.string_bytes = bytes;
        Ok(())
    }
}

fn decode_value(input: &[u8], limits: JsSnapshotLimits) -> Result<JsValue, JsError> {
    let mut decoder = Decoder::new(input, limits);
    let value = decoder.value(0, false)?;
    decoder.finish()?;
    Ok(value)
}

fn decode_arguments(input: &[u8], limits: JsSnapshotLimits) -> Result<Vec<JsValue>, JsError> {
    // A zero-argument call still spends the outer array node. No
    // element, depth or byte budget is consumed by an empty list.
    if input == [6, 0, 0, 0, 0] && limits.max_nodes() != 0 {
        return Ok(Vec::new());
    }
    // The host callback consumes its arguments. Avoid promoting the outer
    // vector to a shared JsArray only to clone every element back out.
    let mut decoder = Decoder::new(input, limits);
    decoder.state.reserve_nodes(1)?;
    if decoder.byte()? != 6 {
        return Err(JsError::conversion(
            "host function arguments are not an array",
        ));
    }
    let args = decoder.array(0)?;
    decoder.finish()?;
    Ok(args)
}

#[cfg(test)]
mod tests {
    use super::{COMPONENT, configure_wasm_features, required_wasm_features, shared_engine};
    use wasmtime::{Engine, Module, WasmFeatures, component::Component};

    #[cfg(any(target_os = "ios", feature = "interpreter"))]
    #[derive(Default)]
    struct DenyExecutableMemory(std::sync::atomic::AtomicUsize);

    #[cfg(any(target_os = "ios", feature = "interpreter"))]
    impl wasmtime::CustomCodeMemory for DenyExecutableMemory {
        fn required_alignment(&self) -> usize {
            // No mappings are ever published, so impose no extra alignment.
            1
        }

        fn publish_executable(&self, _: *const u8, _: usize) -> wasmtime::Result<()> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            wasmtime::error::bail!("executable memory forbidden by test")
        }

        fn unpublish_executable(&self, _: *const u8, _: usize) -> wasmtime::Result<()> {
            // Wasmtime also calls this when cleaning up a rejected publication.
            // Nothing became executable, so there is nothing to undo.
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }
    }

    #[test]
    #[cfg(any(target_os = "ios", feature = "interpreter"))]
    fn component_does_not_require_executable_memory() {
        let mut config = super::wasm_config(crate::JsBackend::Interpreter).unwrap();
        let memory = std::sync::Arc::new(DenyExecutableMemory::default());
        config.with_custom_code_memory(Some(memory.clone()));
        let engine = Engine::new(&config).unwrap();
        // Compile the actual embedded JS component, including its trampolines.
        // The publisher rejects every executable mapping rather than granting
        // permissions and merely checking which backend was selected.
        let component = Component::from_binary(&engine, COMPONENT).unwrap();
        let serialized = component.serialize().unwrap();
        // SAFETY: Wasmtime Component::deserialize accepts the unmodified
        // output of Component::serialize for a compatible engine. The
        // component above was compiled from our embedded bytes by this
        // very engine. The fresh Vec stays local and is borrowed immutably
        // for the call, with no external data or mutable aliases.
        let reloaded = unsafe { Component::deserialize(&engine, &serialized) }.unwrap();
        drop((component, reloaded, engine));
        assert_eq!(memory.0.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[test]
    #[cfg(all(
        feature = "interpreter",
        not(target_os = "ios"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn executable_memory_guard_rejects_native_code() {
        assert_eq!(crate::JsBackend::default(), crate::JsBackend::Native);
        let mut config = super::wasm_config(crate::JsBackend::default()).unwrap();
        config.with_custom_code_memory(Some(std::sync::Arc::new(DenyExecutableMemory::default())));
        let engine = Engine::new(&config).unwrap();
        let error = Component::from_binary(&engine, COMPONENT).unwrap_err();
        assert!(format!("{error:#}").contains("executable memory forbidden by test"));
    }

    // Independent of the guest encoder and of the wire constants in the adapter.
    // The same fixture crosses the actual wasm32 ABI in test-artifact.mjs.
    #[test]
    fn wire_contract_covers_all_tags_and_reused_buffers() {
        let limits = crate::JsSnapshotLimits::default();
        let data = [
            6, 7, 0, 0, 0, 0, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 128, 5, 6, 0, 0, 0, 0xc3, 0xa9,
            0xf0, 0x9f, 0x98, 0x80, 7, 1, 0, 0, 0, 1, 0, 0, 0, b'x', 3,
        ];
        let value = super::decode_value(&data, limits).unwrap();
        let args = super::decode_arguments(&data, limits).unwrap();
        assert_eq!(args.len(), 7);
        assert!(args[0].is_undefined() && args[1].is_null());
        assert_eq!(args[2].as_bool(), Some(false));
        assert_eq!(args[3].as_bool(), Some(true));
        assert_eq!(args[4].as_f64().unwrap().to_bits(), (-0.0_f64).to_bits());
        assert_eq!(args[5].as_str(), Some("é😀"));
        assert_eq!(
            super::encode_arguments_for_guest(vec![0xaa; 64], &args, limits).unwrap(),
            data
        );
        assert_eq!(super::encode_value(&value, limits).unwrap(), data);
        let input = vec![0xaa; 4096];
        let ptr = input.as_ptr();
        let output = super::encode_into(input, &value, limits).unwrap();
        assert_eq!(output.as_ptr(), ptr);
        assert_eq!(output, data);
        for end in 0..data.len() {
            super::decode_arguments(&data[..end], limits).unwrap_err();
            super::decode_value(&data[..end], limits).unwrap_err();
        }
        let mut extra = output;
        extra.push(0);
        super::decode_arguments(&extra, limits).unwrap_err();
        super::decode_value(&extra, limits).unwrap_err();
    }

    #[test]
    fn wire_contract_rejects_bad_tags_utf8_and_impossible_lengths() {
        let limits = crate::JsSnapshotLimits::default()
            .with_max_nodes(usize::MAX)
            .with_max_array_length(usize::MAX)
            .with_max_object_properties(usize::MAX);
        for bytes in [
            &[8][..],
            &[255],
            &[5, 1, 0, 0, 0, 0xff],
            &[7, 1, 0, 0, 0, 1, 0, 0, 0, 0xff, 0],
            &[6, 255, 255, 255, 255],
            &[7, 255, 255, 255, 255],
        ] {
            super::decode_value(bytes, limits).unwrap_err();
            super::decode_arguments(bytes, limits).unwrap_err();
        }
        super::decode_arguments(&[3], limits).unwrap_err();
    }

    #[test]
    fn callback_contract_keeps_scalar_limits_and_error_tags() {
        use super::{JsError, JsErrorKind as Kind, JsValue, Reply, callback_reply};
        let limits = crate::JsSnapshotLimits::default().with_max_nodes(1);
        for value in [
            JsValue::Undefined,
            JsValue::Null,
            JsValue::Bool(true),
            JsValue::Number(-0.0),
        ] {
            let error = callback_reply(Vec::new(), &value, limits.with_max_nodes(0)).unwrap_err();
            assert_eq!(error.kind(), Kind::LimitExceeded);
            assert!(!matches!(
                callback_reply(vec![0xaa; 32], &value, limits).unwrap(),
                Reply::Snapshot(_) | Reply::Failed(_)
            ));
        }
        let error = callback_reply(
            Vec::new(),
            &JsValue::from("é"),
            limits.with_max_string_bytes(1),
        )
        .unwrap_err();
        assert_eq!(error.kind(), Kind::LimitExceeded);
        super::decode_arguments(&[6, 0, 0, 0, 0], limits.with_max_nodes(0)).unwrap_err();
        for (kind, tag) in [
            (Kind::Parse, 0),
            (Kind::Throw, 1),
            (Kind::Timeout, 1),
            (Kind::LimitExceeded, 2),
            (Kind::Conversion, 3),
            (Kind::NotFound, 4),
            (Kind::Setup, 5),
        ] {
            for n in [0, 4092, 4093, 4096, 4097] {
                let message = "x".repeat(n) + "😀";
                let error = super::callback_failure(JsError::new(kind, message.clone()), None);
                assert_eq!(error.kind as u8, tag);
                let expected = if n <= 4092 {
                    message
                } else {
                    "x".repeat(n.min(4096)) + "… (truncated)"
                };
                assert_eq!(error.message, expected);
            }
        }
    }

    #[test]
    fn callback_contract_bounds_the_entire_prefixed_message() {
        for name in [
            "".to_owned(),
            "x".repeat(4094),
            "x".repeat(4095),
            "é".repeat(3000),
        ] {
            for text in ["", "abc", "😀"] {
                let expected = format!("{name}: {text}");
                let failure = super::callback_failure(
                    super::JsError::conversion(text),
                    Some(&super::JsStr::from(name.clone())),
                );
                let limit = super::MAX_ERROR_MESSAGE_BYTES;
                if expected.len() <= limit {
                    assert_eq!(failure.message, expected);
                } else {
                    let end = expected.floor_char_boundary(limit);
                    assert_eq!(
                        failure.message,
                        format!("{}… (truncated)", &expected[..end])
                    );
                }
            }
        }
    }

    #[test]
    fn compilation_contract_separates_fuel_modes_on_each_backend() {
        for backend in [
            crate::JsBackend::default(),
            #[cfg(all(feature = "cranelift", not(target_os = "ios")))]
            crate::JsBackend::Cranelift,
            #[cfg(all(feature = "interpreter", not(target_os = "ios")))]
            crate::JsBackend::Interpreter,
        ] {
            for metered in [false, true, false] {
                let shared = shared_engine(backend, metered).unwrap();
                let again = shared_engine(backend, metered).unwrap();
                assert!(std::ptr::eq(shared, again));
                let store = wasmtime::Store::try_new(&shared.engine, ()).unwrap();
                assert_eq!(store.get_fuel().is_ok(), metered);
            }
        }
    }

    #[test]
    fn embedded_component_resource_shape_is_stable() {
        let limits = shared_engine(crate::JsBackend::default(), true)
            .unwrap()
            .component_limits;
        assert_eq!(limits.memories, 1);
        assert_eq!(limits.tables, 2);
        // The interpreter handles prefixes without an extra native
        // substring trampoline. Verify this against the core Wasm table.
        assert_eq!(limits.table_elements, 7_315);
    }

    #[test]
    fn unused_wasm_proposals_are_rejected() {
        // A minimal core module exporting one mutable i32 global. Confirm the
        // fixture itself is valid before checking the restricted engine.
        let module = b"\0asm\x01\0\0\0\x06\x06\x01\x7f\x01\x41\0\x0b\x07\x05\x01\x01g\x03\0";
        let mut config = super::wasm_config(crate::JsBackend::default()).unwrap();
        config.wasm_features(WasmFeatures::MUTABLE_GLOBAL, true);
        let result = Module::from_binary(&Engine::new(&config).unwrap(), module);
        assert!(result.is_ok(), "fixture: {result:?}");

        configure_wasm_features(&mut config);
        let engine = Engine::new(&config).unwrap();
        Module::from_binary(&engine, module).unwrap_err();
    }

    #[test]
    fn every_enabled_wasm_proposal_is_required() {
        for (name, omitted) in [
            (
                "saturating float-to-int",
                WasmFeatures::SATURATING_FLOAT_TO_INT,
            ),
            ("sign extension", WasmFeatures::SIGN_EXTENSION),
            ("bulk memory", WasmFeatures::BULK_MEMORY),
            ("floats", WasmFeatures::FLOATS),
            ("component model", WasmFeatures::COMPONENT_MODEL),
        ] {
            let mut config = super::wasm_config(crate::JsBackend::default()).unwrap();
            config
                .wasm_features(WasmFeatures::all(), false)
                .wasm_features(required_wasm_features().difference(omitted), true);
            let engine = Engine::new(&config).unwrap();
            assert!(
                Component::from_binary(&engine, COMPONENT).is_err(),
                "embedded component does not require {name}",
            );
        }
    }

    #[test]
    fn wire_contract_applies_the_same_limits_to_arguments_and_return_values() {
        use super::{JsErrorKind, decode_arguments, decode_value};
        // [{a: [true, null]}] spends five nodes, including the argument list.
        let bytes = [
            6, 1, 0, 0, 0, 7, 1, 0, 0, 0, 1, 0, 0, 0, b'a', 6, 2, 0, 0, 0, 3, 1,
        ];
        let exact = crate::JsSnapshotLimits::default()
            .with_max_depth(3)
            .with_max_nodes(5)
            .with_max_array_length(2)
            .with_max_object_properties(1)
            .with_max_string_bytes(1);
        let args = decode_arguments(&bytes, exact).unwrap();
        assert_eq!(
            decode_value(&bytes, exact).unwrap(),
            super::JsValue::Array(args.into())
        );
        for limits in [
            exact.with_max_depth(2),
            exact.with_max_nodes(4),
            exact.with_max_array_length(0),
            exact.with_max_array_length(1),
            exact.with_max_object_properties(0),
            exact.with_max_string_bytes(0),
        ] {
            for error in [
                decode_arguments(&bytes, limits).unwrap_err(),
                decode_value(&bytes, limits).unwrap_err(),
            ] {
                assert_eq!(error.kind(), JsErrorKind::LimitExceeded, "{error}");
            }
        }
    }
}
