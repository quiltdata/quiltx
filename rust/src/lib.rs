//! Rust core of quiltx, built into the Python package as `quiltx._core`.
//!
//! The authentication protocol and the API-key store come from the
//! `quilt-auth` crate, which Quilt's own clients share; this crate binds them
//! to Python. HTTP and the OS keyring stay in Python and are passed in:
//! `quiltx.auth.transport.execute` sends each request without following
//! redirects, and the `keyring` package is the keyring backend.
//! `quiltx/auth/_native.py` is the only importer.
//!
//! The `python` feature (on by default, and what the wheel build uses) holds
//! all of it; without it the crate is empty, with no PyO3 in the build.

#[cfg(feature = "python")]
mod protocol;

#[cfg(feature = "python")]
mod python;

#[cfg(feature = "python")]
mod store;

#[cfg(feature = "python")]
mod walk;
