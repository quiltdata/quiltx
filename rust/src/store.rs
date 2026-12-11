//! `quilt-auth`'s API-key store and selection ladder for Python. The store is
//! where quiltx has always kept its keys: the directory is `QUILT_AUTH_DIR`,
//! else `platformdirs.user_data_path("quiltx")`, and keyring entries are under
//! the service `quiltx`.
//! Python injects the keyring backend: an object with `get`, `set` and
//! `delete`, or `None` where no keyring is available.

use std::path::PathBuf;
use std::sync::Arc;

use pyo3::prelude::*;
use pyo3::types::PyDict;
use quilt_auth::paths::{self, Inputs, Platform};
use quilt_auth::{
    AuthMode, Catalog, CatalogId, Error, Keyring, KeyringError, Secret, Selected, Store, StoredKey,
    Transport, select,
};

use crate::protocol::auth_err;

/// The Python keyring backend, called with the GIL held.
struct PyKeyring(Py<PyAny>);

impl PyKeyring {
    /// Run `call` on the backend; a Python exception becomes a `KeyringError`.
    fn with<T>(
        &self,
        call: impl FnOnce(&Bound<'_, PyAny>) -> PyResult<T>,
    ) -> Result<T, KeyringError> {
        Python::attach(|py| call(self.0.bind(py)).map_err(|e| KeyringError(e.to_string())))
    }
}

impl Keyring for PyKeyring {
    fn get(&self, service: &str, account: &str) -> Result<Option<String>, KeyringError> {
        self.with(|k| k.call_method1("get", (service, account))?.extract())
    }

    fn set(&self, service: &str, account: &str, secret: &str) -> Result<(), KeyringError> {
        self.with(|k| k.call_method1("set", (service, account, secret)).map(drop))
    }

    fn delete(&self, service: &str, account: &str) -> Result<(), KeyringError> {
        self.with(|k| k.call_method1("delete", (service, account)).map(drop))
    }
}

fn path_err(error: &paths::PathError) -> PyErr {
    auth_err(&Error::CredentialStore(error.0.clone()))
}

fn open(keyring: Option<Py<PyAny>>) -> PyResult<Store> {
    let keyring = keyring.map(|k| Arc::new(PyKeyring(k)) as Arc<dyn Keyring>);
    Ok(Store::new(store_dir()?, keyring))
}

/// The identity a key for `catalog` is stored under. No request is sent, so
/// a loopback `http://` URL is read as well as an `https://` one.
fn identity(catalog: &str) -> PyResult<CatalogId> {
    Catalog::parse(catalog, Transport::LoopbackHttp)
        .map(|c| c.id())
        .map_err(|e| auth_err(&e))
}

fn entry<'py>(py: Python<'py>, key: &StoredKey) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("api_key", key.api_key.expose())?;
    dict.set_item("name", key.name.as_deref())?;
    dict.set_item("expires_at", key.expires_at.as_deref())?;
    Ok(dict)
}

/// The store's directory.
#[pyfunction]
pub(crate) fn store_dir() -> PyResult<PathBuf> {
    paths::store_dir(Platform::current(), &Inputs::from_env()).map_err(|e| path_err(&e))
}

/// `platformdirs.user_data_path("quiltx")`, ignoring `QUILT_AUTH_DIR`.
#[pyfunction]
pub(crate) fn user_data_dir() -> PyResult<PathBuf> {
    paths::user_data_dir(Platform::current(), &Inputs::from_env()).map_err(|e| path_err(&e))
}

/// The key stored for `catalog`: `{api_key, name, expires_at}`, or `None`.
#[pyfunction]
#[pyo3(signature = (catalog, keyring=None))]
pub(crate) fn store_get<'py>(
    py: Python<'py>,
    catalog: &str,
    keyring: Option<Py<PyAny>>,
) -> PyResult<Option<Bound<'py, PyDict>>> {
    let id = identity(catalog)?;
    let store = open(keyring)?;
    match py.detach(|| store.get(&id)).map_err(|e| auth_err(&e))? {
        Some(key) => entry(py, &key).map(Some),
        None => Ok(None),
    }
}

/// Store `api_key` for `catalog`, replacing any key it had.
#[pyfunction]
#[pyo3(signature = (catalog, api_key, name=None, expires_at=None, keyring=None))]
pub(crate) fn store_save(
    py: Python<'_>,
    catalog: &str,
    api_key: &str,
    name: Option<String>,
    expires_at: Option<String>,
    keyring: Option<Py<PyAny>>,
) -> PyResult<()> {
    let id = identity(catalog)?;
    let store = open(keyring)?;
    let key = StoredKey {
        api_key: Secret::new(api_key),
        name,
        expires_at,
    };
    py.detach(|| store.save(&id, &key))
        .map_err(|e| auth_err(&e))
}

/// Remove the key stored for `catalog`, wherever it is.
#[pyfunction]
#[pyo3(signature = (catalog, keyring=None))]
pub(crate) fn store_remove(
    py: Python<'_>,
    catalog: &str,
    keyring: Option<Py<PyAny>>,
) -> PyResult<()> {
    let id = identity(catalog)?;
    let store = open(keyring)?;
    py.detach(|| store.remove(&id)).map_err(|e| auth_err(&e))
}

/// Every catalog with a stored key, sorted, without reading the keyring.
#[pyfunction]
pub(crate) fn store_catalogs(py: Python<'_>) -> PyResult<Vec<String>> {
    let store = open(None)?;
    let ids = py.detach(|| store.catalogs()).map_err(|e| auth_err(&e))?;
    Ok(ids.iter().map(|id| id.as_str().to_owned()).collect())
}

/// The key an operation on `catalog` uses: `explicit` when given, else the
/// stored key, else `None`. QuiltX keeps no interactive session record, so
/// the ladder's interactive step never applies.
#[pyfunction]
#[pyo3(signature = (catalog, explicit=None, skip_store=false, keyring=None))]
pub(crate) fn select_key<'py>(
    py: Python<'py>,
    catalog: &str,
    explicit: Option<&str>,
    skip_store: bool,
    keyring: Option<Py<PyAny>>,
) -> PyResult<Option<(&'static str, Bound<'py, PyDict>)>> {
    let id = identity(catalog)?;
    let store = open(keyring)?;
    let explicit = explicit.map(Secret::new);
    let selected = py
        .detach(|| {
            select(AuthMode::Auto, explicit.as_ref(), false, || {
                if skip_store { Ok(None) } else { store.get(&id) }
            })
        })
        .map_err(|e| auth_err(&e))?;
    Ok(match selected {
        Selected::Explicit(key) => Some(("explicit", entry(py, &StoredKey::new(key))?)),
        Selected::Stored(key) => Some(("stored", entry(py, &key)?)),
        Selected::Interactive | Selected::Nothing => None,
    })
}
