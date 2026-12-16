//! `quilt-auth`'s automatic selection for Python. The order of sources and
//! what happens when one fails are the crate's; `quiltx.auth.resolve` tries
//! the source the walk names and reports back. Python calls a source by the
//! name its `CredentialSource` already uses.

use std::fmt;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::{PyTraverseError, PyVisit};
use quilt_auth::{Class, Failure, Notice, Source, Step, Walk};

/// Each source and its Python name.
const NAMES: [(Source, &str); 6] = [
    (Source::Explicit, "flag"),
    (Source::Session, "session"),
    (Source::StoredKey, "keyring"),
    (Source::EnvKey, "env"),
    (Source::SignIn, "auth-flow"),
    (Source::Ambient, "ambient"),
];

fn name(source: Source) -> &'static str {
    NAMES
        .iter()
        .find(|(known, _)| *known == source)
        .map_or("", |(_, name)| name)
}

fn source(name: &str) -> PyResult<Source> {
    NAMES
        .iter()
        .find(|(_, known)| *known == name)
        .map(|(source, _)| *source)
        .ok_or_else(|| PyValueError::new_err(format!("unknown credential source: {name}")))
}

/// The automatic sources, in the order the crate tries them.
#[pyfunction]
pub(crate) fn auto_order() -> Vec<&'static str> {
    Source::AUTO.into_iter().map(name).collect()
}

/// A Python exception a source failed with. The exception itself is in
/// `PyWalk::raised`, at `index`.
struct Raised {
    class: Class,
    message: String,
    index: usize,
}

impl Failure for Raised {
    fn class(&self) -> Class {
        self.class
    }
}

impl fmt::Display for Raised {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

fn lines(notices: &[Notice], catalog: &str) -> Vec<String> {
    notices.iter().map(|n| n.for_catalog(catalog)).collect()
}

/// One command's choice of key on one catalog.
#[pyclass(name = "Walk", module = "quiltx._core")]
pub(crate) struct PyWalk {
    walk: Walk<Raised>,
    catalog: String,
    /// The exceptions the sources raised, kept so that the one reported is
    /// raised as it was. They are held here, not inside the walk, so that
    /// Python's garbage collector can see them: each one's traceback points
    /// at the frame that holds this walk.
    raised: Vec<Py<PyAny>>,
}

#[pymethods]
impl PyWalk {
    /// `offered` names the automatic sources the caller has; `explicit` says
    /// a key was given, which is then the only source.
    #[new]
    #[pyo3(signature = (catalog, offered, explicit=false))]
    fn new(catalog: String, offered: Vec<String>, explicit: bool) -> PyResult<Self> {
        let walk = if explicit {
            Walk::only(Source::Explicit)
        } else {
            let offered: Vec<Source> = offered
                .iter()
                .map(|name| source(name))
                .collect::<PyResult<_>>()?;
            Walk::auto(&offered)
        };
        Ok(Self {
            walk,
            catalog,
            raised: Vec::new(),
        })
    }

    /// `(source, notices, None)` to try `source` after printing `notices`,
    /// or `(None, notices, error)` when no source is left: `error` is the
    /// exception to raise, or `None` when no source held a key.
    fn step(&mut self, py: Python<'_>) -> (Option<&'static str>, Vec<String>, Option<Py<PyAny>>) {
        match self.walk.step() {
            Step::Try { source, notices } => {
                (Some(name(source)), lines(&notices, &self.catalog), None)
            }
            Step::Stop { error, notices } => (
                None,
                lines(&notices, &self.catalog),
                error
                    .and_then(|raised| self.raised.get(raised.index))
                    .map(|exception| exception.clone_ref(py)),
            ),
        }
    }

    /// The source being tried holds no key.
    fn absent(&mut self) {
        self.walk.absent();
    }

    /// The source being tried raised `exception`. Its `code`, where it has
    /// one, is the state `quilt-auth` names.
    fn failed(&mut self, exception: &Bound<'_, PyAny>) -> PyResult<()> {
        let code = exception
            .getattr("code")
            .and_then(|code| code.extract::<String>())
            .unwrap_or_default();
        let message = exception.str()?.to_string();
        self.raised.push(exception.clone().unbind());
        self.walk.failed(Raised {
            class: Class::for_code(&code),
            message,
            index: self.raised.len() - 1,
        });
        Ok(())
    }

    /// The source being tried gave the command's first credential. Returns
    /// the notices to print.
    fn used(&mut self) -> Vec<String> {
        lines(&self.walk.used(), &self.catalog)
    }

    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        self.raised.iter().try_for_each(|raised| visit.call(raised))
    }

    fn __clear__(&mut self) {
        self.raised.clear();
    }
}
