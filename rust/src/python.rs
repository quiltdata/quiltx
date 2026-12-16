//! The Python extension module `quiltx._core`. Built only with the `python`
//! feature (on by default).

use pyo3::prelude::*;

use crate::{protocol, store, walk};

/// Version of this Rust crate, from `Cargo.toml` (not the Python package version).
#[pyfunction]
fn core_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Return `pong:<message>`: a string crossing the FFI boundary both ways.
#[pyfunction]
fn ping(message: &str) -> String {
    format!("pong:{message}")
}

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(core_version, m)?)?;
    m.add_function(wrap_pyfunction!(ping, m)?)?;
    m.add_function(wrap_pyfunction!(protocol::catalog_identity, m)?)?;
    m.add_function(wrap_pyfunction!(protocol::discover_registry, m)?)?;
    m.add_function(wrap_pyfunction!(protocol::registry_origin, m)?)?;
    m.add_function(wrap_pyfunction!(protocol::sign_in, m)?)?;
    m.add_function(wrap_pyfunction!(protocol::redeem_code, m)?)?;
    m.add_function(wrap_pyfunction!(protocol::mint_api_key, m)?)?;
    m.add_class::<protocol::PyKeyContext>()?;
    m.add_function(wrap_pyfunction!(store::store_dir, m)?)?;
    m.add_function(wrap_pyfunction!(store::user_data_dir, m)?)?;
    m.add_function(wrap_pyfunction!(store::store_get, m)?)?;
    m.add_function(wrap_pyfunction!(store::store_save, m)?)?;
    m.add_function(wrap_pyfunction!(store::store_remove, m)?)?;
    m.add_function(wrap_pyfunction!(store::store_catalogs, m)?)?;
    m.add_function(wrap_pyfunction!(store::select_key, m)?)?;
    m.add_function(wrap_pyfunction!(walk::auto_order, m)?)?;
    m.add_class::<walk::PyWalk>()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_echoes_the_message() {
        assert_eq!(ping("x"), "pong:x");
        assert_eq!(ping(""), "pong:");
    }

    #[test]
    fn core_version_is_semver_shaped() {
        let parts: Vec<&str> = core_version().split('.').collect();
        assert_eq!(parts.len(), 3);
        assert!(parts.iter().all(|p| p.parse::<u32>().is_ok()));
    }
}
