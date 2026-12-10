//! `quilt-auth`'s registry protocol for Python: each request is built and its
//! answer parsed here, and sent by a Python executor
//! (`quiltx.auth.transport.execute`) that never follows redirects. The
//! executor returns `(status, final_url, body)`, or a string saying why no
//! answer came.

use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use quilt_auth::{
    Catalog, Error, KeyContext, Method, Outcome, RegistryEndpoint, Request, Response, Secret,
    Transport, Unreachable,
};
use url::Url;

fn transport(insecure: bool) -> Transport {
    if insecure {
        Transport::LoopbackHttp
    } else {
        Transport::HttpsOnly
    }
}

/// The `quiltx.auth.errors` exception for `error`.
pub(crate) fn auth_err(error: &Error) -> PyErr {
    Python::attach(|py| {
        let made = py
            .import("quiltx.auth.errors")
            .and_then(|m| m.getattr("from_code"))
            .and_then(|f| f.call1((error.code(), error.to_string())));
        match made {
            Ok(exc) => PyErr::from_value(exc),
            Err(err) => err,
        }
    })
}

fn send(execute: &Bound<'_, PyAny>, request: &Request) -> PyResult<Outcome> {
    let py = execute.py();
    let method = match request.method {
        Method::Get => "GET",
        Method::Post => "POST",
    };
    let headers: Vec<(&str, &str)> = request
        .headers
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    let body = request.body.as_deref().map(|b| PyBytes::new(py, b));
    let answer = execute.call1((method, request.url.as_str(), headers, body))?;
    if let Ok(detail) = answer.extract::<String>() {
        return Ok(Err(Unreachable::new(&detail)));
    }
    let status: u16 = answer.get_item(0)?.extract()?;
    let final_url: String = answer.get_item(1)?.extract()?;
    let body = answer.get_item(2)?.cast::<PyBytes>()?.as_bytes().to_vec();
    let final_url = Url::parse(&final_url).map_err(|_| {
        auth_err(&Error::InvalidRegistryResponse(
            "the executor reported a final URL that does not parse".into(),
        ))
    })?;
    Ok(Ok(Response {
        status,
        final_url,
        body,
    }))
}

fn endpoint(registry_url: &str, insecure: bool) -> PyResult<RegistryEndpoint> {
    RegistryEndpoint::parse(registry_url, transport(insecure)).map_err(|e| auth_err(&e))
}

/// The identity of the catalog `input` names, which its key is stored under.
/// `insecure` also admits `http://` to a literal loopback address;
/// `localhost` is refused either way.
#[pyfunction]
#[pyo3(signature = (input, insecure=false))]
pub(crate) fn catalog_identity(input: &str, insecure: bool) -> PyResult<String> {
    let catalog = Catalog::parse(input, transport(insecure)).map_err(|e| auth_err(&e))?;
    Ok(catalog.id().to_string())
}

/// The origin (scheme, host, port) of the registry at `registry_url`, which
/// must be one a key may be sent to.
#[pyfunction]
#[pyo3(signature = (registry_url, insecure=false))]
pub(crate) fn registry_origin(registry_url: &str, insecure: bool) -> PyResult<String> {
    Ok(endpoint(registry_url, insecure)?
        .url()
        .origin()
        .ascii_serialization())
}

/// The registry URL `<catalog>/config.json` names. Discovery is anonymous.
#[pyfunction]
#[pyo3(signature = (catalog, execute, insecure=false))]
pub(crate) fn discover_registry(
    catalog: &str,
    execute: &Bound<'_, PyAny>,
    insecure: bool,
) -> PyResult<String> {
    let catalog = Catalog::parse(catalog, transport(insecure)).map_err(|e| auth_err(&e))?;
    let outcome = send(execute, &catalog.config_request())?;
    let registry = catalog.parse_config(outcome).map_err(|e| auth_err(&e))?;
    Ok(registry.url().to_string())
}

/// An access token for `username` and `password`, from `/api/login`.
#[pyfunction]
#[pyo3(signature = (registry_url, username, password, execute, insecure=false))]
pub(crate) fn sign_in(
    registry_url: &str,
    username: &str,
    password: &str,
    execute: &Bound<'_, PyAny>,
    insecure: bool,
) -> PyResult<String> {
    let registry = endpoint(registry_url, insecure)?;
    let request = registry.login_request(username, &Secret::new(password));
    let token = registry
        .parse_login(send(execute, &request)?)
        .map_err(|e| auth_err(&e))?;
    Ok(token.expose().to_owned())
}

/// An access token for the code the registry's browser login page shows,
/// from `/api/token`. quilt-auth has no builder for this request yet; its
/// answer has the `/api/login` shape, so the crate's login parser reads it.
#[pyfunction]
#[pyo3(signature = (registry_url, code, execute, insecure=false))]
pub(crate) fn redeem_code(
    registry_url: &str,
    code: &str,
    execute: &Bound<'_, PyAny>,
    insecure: bool,
) -> PyResult<String> {
    let registry = endpoint(registry_url, insecure)?;
    let url = registry.join("api/token");
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("refresh_token", code)
        .finish();
    let request = Request {
        method: Method::Post,
        url,
        headers: vec![(
            "content-type",
            "application/x-www-form-urlencoded".to_owned(),
        )],
        body: Some(body.into_bytes()),
    };
    let token = registry
        .parse_login(send(execute, &request)?)
        .map_err(|e| auth_err(&e))?;
    Ok(token.expose().to_owned())
}

/// A new API key minted with an access token: `{secret, name, expires_at}`.
#[pyfunction]
#[pyo3(signature = (registry_url, access_token, name, expires_in_days, execute, insecure=false))]
pub(crate) fn mint_api_key<'py>(
    py: Python<'py>,
    registry_url: &str,
    access_token: &str,
    name: &str,
    expires_in_days: u16,
    execute: &Bound<'py, PyAny>,
    insecure: bool,
) -> PyResult<Bound<'py, PyDict>> {
    let registry = endpoint(registry_url, insecure)?;
    let request = registry
        .create_api_key_request(&Secret::new(access_token), name, expires_in_days)
        .map_err(|e| auth_err(&e))?;
    let created = registry
        .parse_create_api_key(send(execute, &request)?)
        .map_err(|e| auth_err(&e))?;
    let dict = PyDict::new(py);
    dict.set_item("secret", created.secret.expose())?;
    dict.set_item("name", created.name)?;
    dict.set_item("expires_at", created.expires_at)?;
    Ok(dict)
}

/// An API key bound to one registry. Its `repr` never shows the key.
#[pyclass(frozen, module = "quiltx._core", name = "KeyContext")]
pub(crate) struct PyKeyContext {
    inner: KeyContext,
}

#[pymethods]
impl PyKeyContext {
    #[new]
    #[pyo3(signature = (registry_url, api_key, insecure=false))]
    fn new(registry_url: &str, api_key: &str, insecure: bool) -> PyResult<Self> {
        let inner = KeyContext::new(endpoint(registry_url, insecure)?, &Secret::new(api_key))
            .map_err(|e| auth_err(&e))?;
        Ok(PyKeyContext { inner })
    }

    #[getter]
    fn registry_url(&self) -> String {
        self.inner.endpoint().url().to_string()
    }

    /// Fresh AWS credentials, as botocore's refreshable-credential metadata.
    fn vend<'py>(
        &self,
        py: Python<'py>,
        execute: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let outcome = send(execute, &self.inner.vend_request())?;
        let creds = self.inner.parse_vend(outcome).map_err(|e| auth_err(&e))?;
        let dict = PyDict::new(py);
        dict.set_item("access_key", creds.access_key_id.expose())?;
        dict.set_item("secret_key", creds.secret_access_key.expose())?;
        dict.set_item("token", creds.session_token.expose())?;
        dict.set_item("expiry_time", creds.expiration.to_string())?;
        Ok(dict)
    }

    /// Raises unless the registry accepts the key.
    fn validate(&self, execute: &Bound<'_, PyAny>) -> PyResult<()> {
        let outcome = send(execute, &self.inner.validate_request())?;
        self.inner.parse_validate(outcome).map_err(|e| auth_err(&e))
    }

    fn __repr__(&self) -> String {
        format!(
            "KeyContext(registry_url={:?}, api_key=<redacted>)",
            self.registry_url()
        )
    }
}
