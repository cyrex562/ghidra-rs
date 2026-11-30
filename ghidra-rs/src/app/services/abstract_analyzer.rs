//! Port of `ghidra.app.services.AbstractAnalyzer`.
//!
//! Java's abstract class carries state (name, description, type, priority, default enablement,
//! one-time support, prototype flag) and default behaviour, and leaves `added` abstract. Per the
//! shape rules it is split:
//!
//! * [`AbstractAnalyzerBase`] holds the state, its getters and the `protected` setters;
//! * [`AbstractAnalyzer`] declares the abstract `added` and the overridable hooks (Java's
//!   non-`final` methods) with Java's defaults, reaching the state through
//!   [`AbstractAnalyzer::base`];
//! * every [`AbstractAnalyzer`] is an [`Analyzer`] by a blanket impl, so a concrete analyzer
//!   embeds an [`AbstractAnalyzerBase`], implements [`AbstractAnalyzer`], and is registered with
//!   the manager as a `Box<dyn Analyzer>`.
//!
//! Java's `final` methods (`getName`, `getAnalysisType`, `supportsOneTimeAnalysis`,
//! `getDescription`, `getPriority`, `isPrototype`) have no override point here: the blanket impl
//! answers them from the base.
//!
//! Because a concrete analyzer implements both traits, a direct `analyzer.added(..)` call with
//! both traits in scope is ambiguous; call through `dyn Analyzer` or name the trait.
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use crate::app::plugin::core::analysis::analysis_options_updater::AnalysisOptionsUpdater;
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer::Analyzer;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The state `AbstractAnalyzer` keeps for its subclass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbstractAnalyzerBase {
    name: String,
    analysis_type: AnalyzerType,
    description: Option<String>,
    default_enablement: bool,
    supports_one_time_analysis: bool,
    is_prototype: bool,
    priority: AnalysisPriority,
}

impl AbstractAnalyzerBase {
    /// Mirrors the constructor `AbstractAnalyzer(String, String, AnalyzerType)`: not enabled by
    /// default, no one-time support, not a prototype, at `LOW_PRIORITY`.
    pub fn new(name: impl Into<String>, description: impl Into<String>, analysis_type: AnalyzerType) -> Self {
        AbstractAnalyzerBase {
            name: name.into(),
            analysis_type,
            description: Some(description.into()),
            default_enablement: false,
            supports_one_time_analysis: false,
            is_prototype: false,
            priority: AnalysisPriority::low_priority(),
        }
    }

    /// Like [`new`](Self::new) for Java's `null` description, which answers "No Description".
    pub fn without_description(name: impl Into<String>, analysis_type: AnalyzerType) -> Self {
        let mut base = Self::new(name, String::new(), analysis_type);
        base.description = None;
        base
    }

    /// Mirrors `setPriority(AnalysisPriority)`.
    pub fn set_priority(&mut self, priority: AnalysisPriority) {
        self.priority = priority;
    }

    /// Mirrors `setDefaultEnablement(boolean)`.
    pub fn set_default_enablement(&mut self, enabled: bool) {
        self.default_enablement = enabled;
    }

    /// Mirrors `setSupportsOneTimeAnalysis(boolean)`; `setSupportsOneTimeAnalysis()` is
    /// `set_supports_one_time_analysis(true)`.
    pub fn set_supports_one_time_analysis(&mut self, supports: bool) {
        self.supports_one_time_analysis = supports;
    }

    /// Mirrors `setPrototype()`.
    pub fn set_prototype(&mut self) {
        self.is_prototype = true;
    }

    /// Mirrors `getName()`.
    pub fn get_name(&self) -> &str {
        &self.name
    }

    /// Mirrors `getAnalysisType()`.
    pub fn get_analysis_type(&self) -> AnalyzerType {
        self.analysis_type
    }

    /// Mirrors `getDescription()`: "No Description" when none was given.
    pub fn get_description(&self) -> &str {
        self.description.as_deref().unwrap_or("No Description")
    }

    /// Mirrors `getPriority()`.
    pub fn get_priority(&self) -> &AnalysisPriority {
        &self.priority
    }

    /// The default enablement set so far (what the non-overridden `getDefaultEnablement` answers).
    pub fn default_enablement(&self) -> bool {
        self.default_enablement
    }

    /// Mirrors `supportsOneTimeAnalysis()`.
    pub fn supports_one_time_analysis(&self) -> bool {
        self.supports_one_time_analysis
    }

    /// Mirrors `isPrototype()`.
    pub fn is_prototype(&self) -> bool {
        self.is_prototype
    }
}

/// What a concrete analyzer supplies on top of [`AbstractAnalyzerBase`]: the abstract `added`,
/// and the hooks Java lets a subclass override, defaulted as `AbstractAnalyzer` does.
pub trait AbstractAnalyzer {
    /// The embedded state.
    fn base(&self) -> &AbstractAnalyzerBase;

    /// The embedded state, mutably (for the `set_*` calls a subclass makes after construction).
    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase;

    /// Mirrors the abstract `Analyzer.added`.
    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException>;

    /// Mirrors `getDefaultEnablement(Program)`: the value set with `set_default_enablement`.
    fn get_default_enablement(&self, _program: &dyn Program) -> bool {
        self.base().default_enablement()
    }

    /// Mirrors `removed`: does nothing, `false`.
    fn removed(
        &mut self,
        _program: &mut dyn Program,
        _set: &dyn AddressSetView,
        _monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        Ok(false)
    }

    /// Mirrors `canAnalyze`: `true`.
    fn can_analyze(&self, _program: &dyn Program) -> bool {
        true
    }

    /// Mirrors `registerOptions`: does nothing.
    fn register_options(&self, _options: &mut dyn Options, _program: &dyn Program) {}

    /// The interface default `getOptionsUpdater`: none.
    fn get_options_updater(&self) -> Option<AnalysisOptionsUpdater> {
        None
    }

    /// Mirrors `optionsChanged`: does nothing.
    fn options_changed(&mut self, _options: &dyn Options, _program: &dyn Program) {}

    /// Mirrors `analysisEnded`: does nothing.
    fn analysis_ended(&mut self, _program: &dyn Program) {}

    /// Mirrors `analyzeLocation`: analyze one location, answering the addresses actually flowed
    /// to. The default flows nowhere (Java's `EMPTY_ADDRESS_SET`).
    fn analyze_location(
        &self,
        _program: &dyn Program,
        _start: &Address,
        _set: Option<&AddressSet>,
        _monitor: &dyn TaskMonitor,
    ) -> Result<AddressSet, CancelledException> {
        Ok(AddressSet::new())
    }

    /// Mirrors `runParallelAddressAnalysis`: run [`analyze_location`](Self::analyze_location) at
    /// each location, on up to `max_threads` threads (at least 1, at most the machine's
    /// parallelism), skipping a location an earlier result already covers; answers the union of
    /// the results.
    ///
    /// Java runs on the manager's shared analysis thread pool; here the workers are scoped
    /// threads of the call.
    ///
    /// # Errors
    /// [`CancelledException`] when the monitor is cancelled.
    fn run_parallel_address_analysis(
        &self,
        program: &dyn Program,
        locations: &HashSet<Address>,
        restricted_set: Option<&AddressSet>,
        max_threads: usize,
        monitor: &dyn TaskMonitor,
    ) -> Result<AddressSet, CancelledException>
    where
        Self: Sync,
    {
        monitor.check_cancelled()?;
        if locations.is_empty() {
            return Ok(AddressSet::new());
        }
        monitor.set_maximum(locations.len() as i64);
        let pool_max = std::thread::available_parallelism().map_or(1, |n| n.get());
        let threads = max_threads.clamp(1, pool_max).min(locations.len());
        let work: Vec<&Address> = locations.iter().collect();
        let next = AtomicUsize::new(0);
        let analyzed = Mutex::new(AddressSet::new());
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| loop {
                    let index = next.fetch_add(1, Ordering::SeqCst);
                    let Some(location) = work.get(index) else { return };
                    if monitor.is_cancelled() {
                        return;
                    }
                    if analyzed.lock().unwrap_or_else(|p| p.into_inner()).contains(location) {
                        monitor.increment_progress(1);
                        continue;
                    }
                    match self.analyze_location(program, location, restricted_set, monitor) {
                        Ok(result) => {
                            analyzed.lock().unwrap_or_else(|p| p.into_inner()).add_set(&result);
                            monitor.increment_progress(1);
                        }
                        Err(_) => return, // monitor was cancelled
                    }
                });
            }
        });
        monitor.check_cancelled()?;
        Ok(analyzed.into_inner().unwrap_or_else(|p| p.into_inner()))
    }
}

impl<T: AbstractAnalyzer> Analyzer for T {
    fn get_name(&self) -> String {
        self.base().get_name().to_string()
    }

    fn get_analysis_type(&self) -> AnalyzerType {
        self.base().get_analysis_type()
    }

    fn get_default_enablement(&self, program: &dyn Program) -> bool {
        AbstractAnalyzer::get_default_enablement(self, program)
    }

    fn supports_one_time_analysis(&self) -> bool {
        self.base().supports_one_time_analysis()
    }

    fn get_description(&self) -> String {
        self.base().get_description().to_string()
    }

    fn get_priority(&self) -> AnalysisPriority {
        self.base().get_priority().clone()
    }

    fn can_analyze(&self, program: &dyn Program) -> bool {
        AbstractAnalyzer::can_analyze(self, program)
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        AbstractAnalyzer::added(self, program, set, monitor, log)
    }

    fn removed(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        AbstractAnalyzer::removed(self, program, set, monitor, log)
    }

    fn register_options(&self, options: &mut dyn Options, program: &dyn Program) {
        AbstractAnalyzer::register_options(self, options, program)
    }

    fn get_options_updater(&self) -> Option<AnalysisOptionsUpdater> {
        AbstractAnalyzer::get_options_updater(self)
    }

    fn options_changed(&mut self, options: &dyn Options, program: &dyn Program) {
        AbstractAnalyzer::options_changed(self, options, program)
    }

    fn analysis_ended(&mut self, program: &dyn Program) {
        AbstractAnalyzer::analysis_ended(self, program)
    }

    fn is_prototype(&self) -> bool {
        self.base().is_prototype()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::address::{AddressSpace, AddressSpaceType};
    use crate::util::task::DummyMonitor;

    struct TestProgram;
    impl crate::framework::model::DomainObject for TestProgram {}
    impl Program for TestProgram {
        fn get_name(&self) -> String {
            "prog".to_string()
        }
        fn get_language_id(&self) -> String {
            "x86:LE:64:default".to_string()
        }
    }

    struct Minimal {
        base: AbstractAnalyzerBase,
    }

    impl AbstractAnalyzer for Minimal {
        fn base(&self) -> &AbstractAnalyzerBase {
            &self.base
        }
        fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
            &mut self.base
        }
        fn added(
            &mut self,
            _program: &mut dyn Program,
            _set: &dyn AddressSetView,
            _monitor: &dyn TaskMonitor,
            _log: &mut MessageLog,
        ) -> Result<bool, CancelledException> {
            Ok(true)
        }
    }

    fn addr(offset: i64) -> Address {
        Address::new(AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 0), offset)
    }

    #[test]
    fn constructor_defaults_match_java() {
        let a = Minimal { base: AbstractAnalyzerBase::new("A", "does A", AnalyzerType::DataAnalyzer) };
        let a: &dyn Analyzer = &a;
        let p = TestProgram;
        assert_eq!(a.get_name(), "A");
        assert_eq!(a.get_description(), "does A");
        assert_eq!(a.get_analysis_type(), AnalyzerType::DataAnalyzer);
        assert!(!a.get_default_enablement(&p));
        assert!(!a.supports_one_time_analysis());
        assert!(!a.is_prototype());
        assert!(a.can_analyze(&p));
        assert_eq!(a.get_priority(), AnalysisPriority::low_priority());
        assert!(a.get_options_updater().is_none());
    }

    #[test]
    fn setters_and_hook_defaults() {
        let mut a = Minimal { base: AbstractAnalyzerBase::without_description("B", AnalyzerType::ByteAnalyzer) };
        a.base_mut().set_priority(AnalysisPriority::code_analysis());
        a.base_mut().set_default_enablement(true);
        a.base_mut().set_supports_one_time_analysis(true);
        a.base_mut().set_prototype();
        let mut p = TestProgram;
        let mut log = MessageLog::new();
        let set = AddressSet::new();
        assert_eq!(Analyzer::get_description(&a), "No Description");
        assert_eq!(Analyzer::get_priority(&a), AnalysisPriority::code_analysis());
        assert!(Analyzer::get_default_enablement(&a, &p));
        assert!(Analyzer::supports_one_time_analysis(&a));
        assert!(Analyzer::is_prototype(&a));
        assert_eq!(Analyzer::removed(&mut a, &mut p, &set, &DummyMonitor, &mut log), Ok(false));
        assert_eq!(Analyzer::added(&mut a, &mut p, &set, &DummyMonitor, &mut log), Ok(true));
        assert_eq!(a.analyze_location(&p, &addr(0), None, &DummyMonitor), Ok(AddressSet::new()));
    }

    /// Flows to the location and the one after it, like a constant-propagation pass.
    struct Flows;
    impl AbstractAnalyzer for Flows {
        fn base(&self) -> &AbstractAnalyzerBase {
            static BASE: std::sync::OnceLock<AbstractAnalyzerBase> = std::sync::OnceLock::new();
            BASE.get_or_init(|| AbstractAnalyzerBase::new("Flows", "d", AnalyzerType::FunctionAnalyzer))
        }
        fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
            unreachable!("Flows is immutable")
        }
        fn added(
            &mut self,
            _program: &mut dyn Program,
            _set: &dyn AddressSetView,
            _monitor: &dyn TaskMonitor,
            _log: &mut MessageLog,
        ) -> Result<bool, CancelledException> {
            Ok(false)
        }
        fn analyze_location(
            &self,
            _program: &dyn Program,
            start: &Address,
            _set: Option<&AddressSet>,
            _monitor: &dyn TaskMonitor,
        ) -> Result<AddressSet, CancelledException> {
            let mut set = AddressSet::new();
            set.add_range(start, &addr(start.offset() as i64 + 1));
            Ok(set)
        }
    }

    #[test]
    fn parallel_analysis_unions_results_and_skips_covered_locations() {
        let locations: HashSet<Address> = [0x10, 0x11, 0x40].iter().map(|&o| addr(o)).collect();
        let p = TestProgram;
        let result = Flows.run_parallel_address_analysis(&p, &locations, None, 1, &DummyMonitor).unwrap();
        // 0x10 covers 0x10..=0x11 and 0x11 covers 0x11..=0x12 (or is skipped): 3 + 2 addresses.
        assert_eq!(result.num_addresses(), 5);
        assert!(result.contains(&addr(0x12)));
        assert!(result.contains(&addr(0x41)));
        let empty = HashSet::new();
        assert!(Flows.run_parallel_address_analysis(&p, &empty, None, 4, &DummyMonitor).unwrap().is_empty());
        let many = Flows.run_parallel_address_analysis(&p, &locations, None, 8, &DummyMonitor).unwrap();
        assert_eq!(many.num_addresses(), 5);
    }
}
