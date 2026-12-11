"""Catalog identity, payload cache, and CloudFormation discovery helpers."""

from __future__ import annotations

import functools
import json
import os
import ssl
import sys
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Literal, Mapping, TypeVar, overload
from urllib.parse import urlparse

from platformdirs import user_data_path

from quiltx._version import __version__
from quiltx.identity import normalize_dns
from quiltx.utils import get_hostname

CatalogContextSource = Literal["flag", "env", "default", "global-config"]


@dataclass(frozen=True)
class CatalogContext:
    catalog_name: str
    catalog_url: str
    source: CatalogContextSource


@dataclass(frozen=True)
class AdminClients:
    buckets: Any
    policies: Any
    roles: Any
    sso_config: Any
    users: Any


@dataclass(frozen=True)
class Catalog(CatalogContext):
    # When False, ensure_auth() is a no-op (set by @catalog_command(auth=False) path).
    auth_required: bool = field(default=True)
    # Plain http to a literal loopback catalog (--insecure); never persisted.
    insecure: bool = field(default=False)
    _admin: AdminClients | None = field(default=None, init=False, repr=False)
    _registry_url: str | None = field(default=None, init=False, repr=False)
    # The resolved API key, and the same key bound to the registry.
    _resolved_key: str | None = field(default=None, init=False, repr=False)
    _key_context: Any = field(default=None, init=False, repr=False)
    _region: str | None = field(default=None, init=False, repr=False)
    # API-path API key passed via Catalog.from_dns(api_key=...).
    # Used as the first step of the API resolver ladder; never set on the CLI path.
    _api_key: str | None = field(default=None, init=False, repr=False)
    # quilt3 resolver token returned by bind_active_catalog; reset on __exit__.
    _bind_token: Any = field(default=None, init=False, repr=False)
    # True after a successful ensure_auth(); short-circuits redundant
    # lock/login work on every .admin access. Cleared by skip_keyring=True
    # so the Story 8 retry path always re-runs the resolver and login.
    _authenticated: bool = field(default=False, init=False, repr=False)

    def __enter__(self) -> "Catalog":
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        token = self._bind_token
        if token is not None:
            from quiltx.quilt3_facade import reset_active_catalog

            object.__setattr__(self, "_bind_token", None)
            reset_active_catalog(token)

    @property
    def region(self) -> str:
        if self._region is None:
            object.__setattr__(self, "_region", fetch_region(self))
        assert self._region is not None
        return self._region

    @property
    def admin(self) -> AdminClients:
        # ensure_auth() is a no-op if auth=False was set; when active it scopes
        # quilt3's registry resolver to this catalog before admin calls.
        self.ensure_auth()
        if self._admin is None:
            from quiltx.quilt3_facade import admin_modules

            clients = admin_modules()
            object.__setattr__(
                self,
                "_admin",
                AdminClients(
                    buckets=clients.buckets,
                    policies=clients.policies,
                    roles=clients.roles,
                    sso_config=clients.sso_config,
                    users=clients.users,
                ),
            )
        assert self._admin is not None
        return self._admin

    @property
    def payload(self) -> Mapping[str, Any] | None:
        return load_stack_payload(self.catalog_name)

    def aws_session(
        self, *, profile: str | None = None, region: str | None = None
    ) -> Any:
        """Return a plain boto3 session for AWS operations on this catalog.

        Per spec [06 §3.3]: never imports quilt3 and never reads
        Quilt-issued AWS credentials from credentials.json.
        """
        import boto3

        return boto3.Session(profile_name=profile, region_name=region or self._region)

    def cfn_client(self, region: str | None = None) -> Any:
        import boto3

        return boto3.client("cloudformation", region_name=region or self._region)

    @property
    def registry_url(self) -> str:
        """The registry this catalog's ``config.json`` names, discovered once."""
        if self._registry_url is None:
            from quiltx.auth.registry import resolve_registry_url

            object.__setattr__(
                self,
                "_registry_url",
                resolve_registry_url(self.catalog_url, insecure=self.insecure),
            )
        assert self._registry_url is not None
        return self._registry_url

    def key_context(
        self,
        args: Any = None,
        *,
        skip_keyring: bool = False,
        first: Callable[[Any], object] | None = None,
    ) -> Any:
        """This catalog's API key, bound to its registry, for credential vending.

        The key comes from ``resolve_cli`` when *args* (the parsed CLI
        namespace) is given, else ``resolve_api``. ``skip_keyring`` is set by
        the retry envelope after an auth failure so the resolver re-prompts
        instead of replaying the bad stored key ([06 §5 step 3]).

        *first* acquires the operation's first credential with a candidate's
        context, by default checking that the registry accepts the key; a
        candidate it fails on is skipped in auto mode.
        """
        if self._key_context is not None and not skip_keyring:
            return self._key_context

        from quiltx.auth import CredentialError, _native, resolve_api, resolve_cli

        acquire_first = first or _native.validate
        context: Any = None

        def acquire(api_key: str) -> None:
            nonlocal context
            candidate = _native.KeyContext(
                self.registry_url, api_key, insecure=self.insecure
            )
            acquire_first(candidate)
            context = candidate

        try:
            if args is not None:
                resolved = resolve_cli(
                    self, args, skip_keyring=skip_keyring, acquire=acquire
                )
            else:
                resolved = resolve_api(
                    self,
                    api_key=self._api_key,
                    skip_keyring=skip_keyring,
                    acquire=acquire,
                )
        except CredentialError as exc:
            raise ValueError(str(exc)) from exc

        object.__setattr__(self, "_resolved_key", resolved.api_key)
        object.__setattr__(self, "_key_context", context)
        return context

    def ensure_auth(self, args: Any = None, *, skip_keyring: bool = False) -> None:
        """Bind quilt3's in-process session to this catalog, for admin calls.

        Per spec [05 §5] / [06 §3.1]: resolve the key (``key_context``), then
        bind the registry through quilt3's supported context API (no
        config.yml write) and the key explicitly to that registry.
        """
        if not self.auth_required:
            return

        # Idempotency guard: avoid redundant resolver and login calls on
        # repeated .admin accesses (e.g.
        # acl.fetch_current_state hits .admin five times). The retry path
        # passes skip_keyring=True, which we treat as a forced re-auth.
        if self._authenticated and not skip_keyring:
            return

        from quiltx.quilt3_facade import bind_active_catalog, login_with_api_key

        self.key_context(args, skip_keyring=skip_keyring)
        assert self._resolved_key is not None
        if self._bind_token is None:
            token = bind_active_catalog(self.registry_url)
            object.__setattr__(self, "_bind_token", token)
        login_with_api_key(self._resolved_key, self.registry_url)
        object.__setattr__(self, "_authenticated", True)

    @classmethod
    def from_dns(
        cls,
        dns: str,
        *,
        source: CatalogContextSource,
        auth_required: bool = True,
        api_key: str | None = None,
        insecure: bool = False,
    ) -> "Catalog":
        """Build a Catalog from a bare DNS name.

        ``api_key`` is the Story 5 API-path credential; it feeds step 1 of
        the API resolver ladder and is used lazily on the first
        ``ensure_auth()`` call.

        ``insecure=True`` allows plain http to a literal loopback catalog,
        such as ``127.0.0.1:3000``, for testing local catalog builds, and
        raises ValueError for any other catalog.
        """
        from quiltx.identity import build_catalog_url

        catalog = cls(
            catalog_name=dns,
            catalog_url=build_catalog_url(dns, insecure=insecure),
            source=source,
            auth_required=auth_required,
            insecure=insecure,
        )
        if api_key is not None:
            object.__setattr__(catalog, "_api_key", api_key)
        return catalog


T = TypeVar("T")


def is_auth_error(exc: BaseException) -> bool:
    """Return True if *exc* is the quilt3 sentinel for an auth-rejected call.

    Used to decide whether to bubble up to ``catalog_command``'s re-prompt
    loop (Story 8 per-catalog re-auth) versus rendering an inline error.

    Matches:
    - ``Exception("Authentication failed")`` from ``quilt3.session.login``
      on a rejected key (bare Exception, so we match on ``str(exc)``).
    - ``GraphQLClientHttpError`` with status 401 — registry rejected the key.
    - GraphQL ``{"errors":[{"message":"Unauthorized"}]}`` payloads, which
      surface as ``GraphQLClientGraphQLMultiError`` whose stringification is
      the joined error messages.
    """
    try:
        from quilt3._graphql_client.exceptions import GraphQLClientHttpError
    except ImportError:
        GraphQLClientHttpError = ()

    if (
        isinstance(exc, GraphQLClientHttpError)
        and getattr(exc, "status_code", None) == 401
    ):
        return True

    # GraphQLClientGraphQLMultiError carries arbitrary message lists ("Bucket
    # not found", "Validation error", etc.) — only the literal "Unauthorized"
    # payload should drive re-auth. Match on str() because the multi-error
    # joins constituent messages with newlines/whitespace and exposes them
    # via __str__.
    msg = str(exc).strip()
    if msg == "Unauthorized":
        return True
    if "Authentication failed" in msg:
        return True
    return False


def _verbose_active(parsed_args: Any) -> bool:
    """Return True when verbose output is requested."""
    if os.environ.get("QUILTX_VERBOSE"):
        return True
    return bool(getattr(parsed_args, "verbose", False))


def _probe_auth_source(catalog: "Catalog", parsed_args: Any) -> str:
    """Return a short label describing the credential source.

    Pure inspection — never prompts, never writes to keyring, never sends a
    request, so an env key is reported before its binding is checked.
    """
    from quiltx.auth import resolve
    from quiltx.auth import store as creds_module
    from quiltx.auth.resolve import API_KEY_ENV, REGISTRY_URL_ENV

    if getattr(parsed_args, "api_key", None):
        return "flag"
    # An env key counts only with a registry binding; whether it names this
    # catalog's registry is not checked, as that needs a network call.
    unbound = bool(os.environ.get(API_KEY_ENV)) and not (
        os.environ.get(REGISTRY_URL_ENV, "").strip()
    )
    available = {
        "auth-flow": not resolve._no_prompt_active(parsed_args)
        and resolve._stdin_is_tty(),
        "env": bool(os.environ.get(API_KEY_ENV)) and not unbound,
        "keyring": creds_module.has_credentials(catalog.catalog_name),
    }
    label = next((name for name in resolve.AUTO_ORDER if available[name]), "none")
    if unbound:
        label += f" ({API_KEY_ENV} ignored: {REGISTRY_URL_ENV} not set)"
    return label


def _print_verbose_preflight(
    catalog: "Catalog",
    parsed_args: Any,
    auth: bool,
    bootstrap: bool = False,
) -> None:
    """Print the four-line verbose preflight block to stderr."""
    if auth:
        auth_label = _probe_auth_source(catalog, parsed_args)
    elif bootstrap:
        auth_label = "none-needed (bootstrap)"
    else:
        auth_label = "aws-default-chain"

    lines = [
        f"catalog:  {catalog.catalog_name}",
        f"source:   {catalog.source}",
        f"auth:     {auth_label}",
    ]

    # Only print region if it was already resolved (avoid triggering the HTTP fetch).
    region_cached = catalog._region
    if region_cached is not None:
        lines.append(f"region:   {region_cached}")

    for line in lines:
        print(line, file=sys.stderr)


@overload
def catalog_command(func: Callable[..., T]) -> Callable[..., T]: ...


@overload
def catalog_command(
    *, auth: bool = True, bootstrap: bool = False
) -> Callable[[Callable[..., T]], Callable[..., T]]: ...


def catalog_command(
    func: Callable[..., T] | None = None,
    *,
    auth: bool = True,
    bootstrap: bool = False,
) -> Callable[..., T] | Callable[[Callable[..., T]], Callable[..., T]]:
    """Resolve and inject a Catalog into a parsed CLI command handler.

    ``bootstrap=True`` is meaningful only when ``auth=False``. It changes the
    verbose preflight's auth label from ``aws-default-chain`` to
    ``none-needed (bootstrap)`` for commands like ``quiltx catalog stack``
    that establish state rather than consume it.
    """

    def decorate(wrapped: Callable[..., T]) -> Callable[..., T]:
        @functools.wraps(wrapped)
        def wrapper(*args: Any, **kwargs: Any) -> T:
            parsed_args = args[0] if args else kwargs.get("args")
            catalog_arg = getattr(parsed_args, "catalog", None)
            insecure = bool(getattr(parsed_args, "insecure", False))
            catalog = resolve_catalog_context(
                catalog_arg, auth_required=auth, insecure=insecure
            )

            if _verbose_active(parsed_args):
                _print_verbose_preflight(catalog, parsed_args, auth, bootstrap)

            def invoke() -> T:
                if auth:
                    catalog.ensure_auth(parsed_args)
                return wrapped(catalog, *args, **kwargs)

            if not auth:
                return invoke()

            try:
                return invoke()
            except Exception as exc:
                if not is_auth_error(exc):
                    raise
                print(
                    f"Session expired for {catalog.catalog_name}. Re-authenticating...",
                    file=sys.stderr,
                )
                # Per-catalog retry: re-run ensure_auth, skipping the keyring
                # entry that just failed so the resolver falls through to
                # prompt / env / flag (spec 06 §5 step 3).
                catalog.ensure_auth(parsed_args, skip_keyring=True)
                return wrapped(catalog, *args, **kwargs)

        return wrapper

    if func is not None:
        return decorate(func)
    return decorate


def extract_catalog_name(config: Mapping[str, Any]) -> str:
    catalog_name = config.get("catalog")
    if catalog_name:
        return str(catalog_name)

    navigator_url = config.get("navigator_url")
    if not navigator_url:
        raise ValueError("navigator_url not set in Quilt config")

    parsed = urlparse(str(navigator_url))
    if not parsed.hostname:
        raise ValueError(f"Invalid navigator_url: {navigator_url}")

    return parsed.hostname


def _lookup_default_dns() -> str | None:
    """Return the default catalog DNS name, or None if unconfigured.

    Resolution order:
    1. quiltx userconfig (default_catalog key).
    2. Bootstrap: if userconfig is empty and quilt3.config() has a catalog,
       copy that DNS into userconfig once and return it.
    """
    from quiltx import userconfig
    from quiltx.quilt3_facade import current_global_config

    dns = userconfig.get_default_catalog()
    if dns is not None:
        return dns

    # Bootstrap: read quilt3.config() once and persist it.
    config = current_global_config()
    if not config:
        return None
    try:
        dns = extract_catalog_name(config)
    except ValueError:
        return None
    userconfig.set_default_catalog(dns)
    return dns


def resolve_catalog_context(
    catalog: str | None = None,
    *,
    auth_required: bool = True,
    insecure: bool = False,
) -> Catalog:
    """Resolve the target catalog identity.

    Resolution ladder:
    1. ``catalog`` argument (from --catalog flag)
    2. QUILTX_CATALOG env var
    3. quiltx default catalog (userconfig, with quilt3.config() bootstrap)
    4. Error

    ``insecure=True`` selects plain http for a literal loopback catalog.
    """
    if catalog:
        return Catalog.from_dns(
            normalize_dns(catalog, insecure=insecure),
            source="flag",
            auth_required=auth_required,
            insecure=insecure,
        )

    env_catalog = os.environ.get("QUILTX_CATALOG")
    if env_catalog:
        return Catalog.from_dns(
            normalize_dns(env_catalog, insecure=insecure),
            source="env",
            auth_required=auth_required,
            insecure=insecure,
        )

    dns = _lookup_default_dns()
    if dns is None:
        raise ValueError(
            "No catalog specified and no default configured. "
            "Pass --catalog or run `quiltx catalog default <dns>`."
        )
    if insecure:
        dns = normalize_dns(dns, insecure=True)

    return Catalog.from_dns(
        dns, source="default", auth_required=auth_required, insecure=insecure
    )


def fetch_region(
    ctx: CatalogContext, catalog_config: Mapping[str, Any] | None = None
) -> str:
    """Fetch the AWS region for a resolved catalog context."""
    if catalog_config is None:
        catalog_config = fetch_catalog_config(ctx.catalog_url)
    if ctx.source == "flag":
        region = catalog_config.get("region")
        if not region:
            raise ValueError(
                f"No region found in catalog config for {ctx.catalog_name}"
            )
        return str(region)

    from quiltx.quilt3_facade import current_global_config

    return resolve_region(current_global_config() or {}, catalog_config)


def _default_ssl_context() -> ssl.SSLContext | None:
    """Build an SSL context honoring SSL_CERT_FILE/REQUESTS_CA_BUNDLE if set."""
    ca_bundle = os.environ.get("SSL_CERT_FILE") or os.environ.get("REQUESTS_CA_BUNDLE")
    if ca_bundle and os.path.isfile(ca_bundle):
        return ssl.create_default_context(cafile=ca_bundle)
    return None


def fetch_catalog_config(
    catalog_url: str, opener: Callable[..., Any] = urllib.request.urlopen
) -> Mapping[str, Any]:
    config_url = catalog_url.rstrip("/") + "/config.json"
    context = _default_ssl_context()
    kwargs = {"context": context} if context is not None else {}
    with opener(config_url, **kwargs) as response:
        return json.load(response)


def resolve_region(config: Mapping[str, Any], catalog_config: Mapping[str, Any]) -> str:
    region = catalog_config.get("region") or config.get("region")
    if not region:
        raise ValueError("No region found in catalog config or local config")
    return str(region)


def stack_outputs(stack: Mapping[str, Any]) -> Iterable[Mapping[str, Any]]:
    return stack.get("Outputs") or []


def stack_parameters(stack: Mapping[str, Any]) -> Iterable[Mapping[str, Any]]:
    return stack.get("Parameters") or []


def find_matching_stack(
    catalog: Catalog,
    region: str | None = None,
    cfn_client: Any = None,
) -> Mapping[str, Any]:
    """Find the CloudFormation stack backing a catalog.

    Args:
        catalog: Catalog whose CFN stack we're looking up
        region: AWS region (defaults to fetching from catalog config if not provided)
        cfn_client: Optional CloudFormation client (creates one if not provided)

    Returns:
        CFN stack information dictionary

    Raises:
        ValueError: If no matching stack is found
    """
    # Auto-detect region from catalog config if not provided
    if region is None and cfn_client is None:
        try:
            catalog_config = fetch_catalog_config(catalog.catalog_url)
            region = catalog_config.get("region")
            if not region:
                raise ValueError(
                    f"No region found in catalog config for {catalog.catalog_url}. "
                    "Please provide region parameter explicitly."
                )
        except Exception as exc:
            raise ValueError(
                f"Could not auto-detect region for {catalog.catalog_url}: {exc}. "
                "Please provide region parameter explicitly."
            ) from exc

    # Create CloudFormation client if not provided
    if cfn_client is None:
        cfn_client = catalog.cfn_client(region)

    expected_host = catalog.catalog_name
    paginator = cfn_client.get_paginator("describe_stacks")

    output_host_matches = []

    for page in paginator.paginate():
        for stack_info in page.get("Stacks", []):
            for output in stack_outputs(stack_info):
                output_key = str(output.get("OutputKey", "")).lower()
                output_value = output.get("OutputValue")
                if not output_value:
                    continue
                if output_key == "quiltwebhost":
                    if get_hostname(str(output_value)) == expected_host:
                        output_host_matches.append(stack_info)

    if output_host_matches:
        return output_host_matches[0]

    raise ValueError(f"No stack found with QuiltWebHost matching {catalog.catalog_url}")


def list_log_group_resources(
    catalog: Catalog,
    stack_name: str,
    region: str | None = None,
    cfn_client: Any = None,
) -> list[dict[str, str]]:
    """List CloudWatch log groups in a CloudFormation stack.

    Args:
        catalog: Catalog whose AWS session is used to query CloudFormation
        stack_name: CloudFormation stack name
        region: AWS region (required if cfn_client not provided)
        cfn_client: Optional CloudFormation client (creates one if not provided)

    Returns:
        List of log group resource dictionaries
    """
    if cfn_client is None:
        if region is None:
            raise ValueError("Either region or cfn_client must be provided")
        cfn_client = catalog.cfn_client(region)

    paginator = cfn_client.get_paginator("list_stack_resources")
    log_groups = []

    for page in paginator.paginate(StackName=stack_name):
        for resource in page.get("StackResourceSummaries", []):
            if resource.get("ResourceType") != "AWS::Logs::LogGroup":
                continue
            log_groups.append(
                {
                    "logical_id": resource.get("LogicalResourceId", ""),
                    "log_group_name": resource.get("PhysicalResourceId", ""),
                }
            )

    return log_groups


def list_ecs_resources(
    catalog: Catalog,
    stack_name: str,
    region: str | None = None,
    cfn_client: Any = None,
) -> list[dict[str, str]]:
    """List ECS resources in a CloudFormation stack.

    Args:
        catalog: Catalog whose AWS session is used to query CloudFormation
        stack_name: CloudFormation stack name
        region: AWS region (required if cfn_client not provided)
        cfn_client: Optional CloudFormation client (creates one if not provided)

    Returns:
        List of ECS resource dictionaries
    """
    if cfn_client is None:
        if region is None:
            raise ValueError("Either region or cfn_client must be provided")
        cfn_client = catalog.cfn_client(region)

    paginator = cfn_client.get_paginator("list_stack_resources")
    ecs_resources: list[dict[str, str]] = []

    ecs_types = {
        "AWS::ECS::Cluster",
        "AWS::ECS::Service",
        "AWS::ECS::TaskDefinition",
    }

    for page in paginator.paginate(StackName=stack_name):
        for resource in page.get("StackResourceSummaries", []):
            resource_type = resource.get("ResourceType")
            if resource_type not in ecs_types:
                continue
            ecs_resources.append(
                {
                    "logical_id": resource.get("LogicalResourceId", ""),
                    "physical_id": resource.get("PhysicalResourceId", ""),
                    "resource_type": resource_type or "",
                }
            )

    return ecs_resources


def stack_account_id(stack: Mapping[str, Any]) -> str | None:
    stack_id = stack.get("StackId")
    if not stack_id:
        return None
    parts = str(stack_id).split(":")
    if len(parts) >= 5:
        return parts[4]
    return None


def _stack_payload_path(catalog_name: str) -> Path:
    # An identity may carry a port or IPv6 brackets, which Windows refuses in
    # a path; a plain host maps to itself.
    folder = catalog_name.replace(":", "_").replace("[", "").replace("]", "")
    return user_data_path("quiltx") / folder / "stack.json"


def build_stack_payload(
    catalog_name: str,
    catalog_url: str,
    region: str,
    stack: Mapping[str, Any],
    log_groups: list[dict[str, str]],
    ecs_resources: list[dict[str, str]] | None = None,
    catalog_config: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "catalog_name": catalog_name,
        "catalog_url": catalog_url,
        "web_url": catalog_url,
        "region": region,
        "account_id": stack_account_id(stack),
        "stack_name": stack.get("StackName"),
        "stack_id": stack.get("StackId"),
        "outputs": stack.get("Outputs") or [],
        "parameters": stack.get("Parameters") or [],
        "log_groups": log_groups,
        "ecs_resources": ecs_resources or [],
        "catalog_config": catalog_config or {},
        "quiltx_version": __version__,
    }


def write_stack_payload(catalog_name: str, payload: Mapping[str, Any]) -> Path:
    """Write stack payload for a catalog."""
    output_path = _stack_payload_path(catalog_name)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(dict(payload), indent=2, sort_keys=True))
    return output_path


def load_stack_payload(catalog_name: str) -> Mapping[str, Any] | None:
    """Load stack payload for a catalog."""
    output_path = _stack_payload_path(catalog_name)
    if not output_path.exists():
        return None
    return json.loads(output_path.read_text())


def require_stack_payload(catalog_name: str) -> Mapping[str, Any]:
    """Load stack payload for a catalog, or raise if it is missing."""
    output_path = _stack_payload_path(catalog_name)
    payload = load_stack_payload(catalog_name)
    if payload is None:
        raise FileNotFoundError(f"Missing stack payload at {output_path}")
    return payload


def require_region(payload: Mapping[str, Any]) -> str:
    """Return the AWS region from a stack payload, or raise a precise error."""
    region = payload.get("region")
    if not isinstance(region, str) or not region:
        raise ValueError("Stack payload is missing region")
    return region


def require_stack_name(payload: Mapping[str, Any]) -> str:
    """Return the CloudFormation stack name from a stack payload."""
    stack_name = payload.get("stack_name")
    if not isinstance(stack_name, str) or not stack_name:
        raise ValueError("Stack payload is missing stack_name")
    return stack_name


def _normalized_ecs_resources(
    payload: Mapping[str, Any] | None,
) -> list[dict[str, str]]:
    if not payload:
        return []
    entries = payload.get("ecs_resources", [])
    if not isinstance(entries, list):
        return []

    resources: list[dict[str, str]] = []
    for item in entries:
        if not isinstance(item, dict):
            continue
        resources.append(
            {
                "logical_id": str(item.get("logical_id") or ""),
                "physical_id": str(item.get("physical_id") or ""),
                "resource_type": str(item.get("resource_type") or ""),
            }
        )
    return resources


def ecs_clusters(payload: Mapping[str, Any] | None) -> list[dict[str, str]]:
    """Return normalized ECS cluster resources from a stack payload."""
    return [
        resource
        for resource in _normalized_ecs_resources(payload)
        if resource["resource_type"] == "AWS::ECS::Cluster"
    ]


def ecs_services(payload: Mapping[str, Any] | None) -> list[dict[str, str]]:
    """Return normalized ECS service resources from a stack payload."""
    return [
        resource
        for resource in _normalized_ecs_resources(payload)
        if resource["resource_type"] == "AWS::ECS::Service"
    ]


def default_ecs_cluster(payload: Mapping[str, Any] | None) -> str | None:
    """Return the best cluster choice from payload resources."""
    clusters = ecs_clusters(payload)
    if len(clusters) == 1:
        return clusters[0]["physical_id"] or None

    stack_name = None
    if payload is not None:
        value = payload.get("stack_name")
        if isinstance(value, str):
            stack_name = value
    if stack_name:
        for cluster in clusters:
            if cluster["physical_id"] == stack_name:
                return cluster["physical_id"]
    return None


def require_ecs_cluster(payload: Mapping[str, Any]) -> str:
    """Return the default ECS cluster, or raise with remediation guidance."""
    cluster = default_ecs_cluster(payload)
    if cluster:
        return cluster
    raise ValueError(
        "Could not determine ECS cluster from stack payload. "
        "Run 'quiltx catalog stack <dns>' to refresh the cache."
    )


def registry_service(payload: Mapping[str, Any]) -> str | None:
    """Return the registry ECS service physical id, if one can be inferred."""
    services = ecs_services(payload)
    for service in services:
        if service["logical_id"] == "RegistryService":
            return service["physical_id"] or None
    for service in services:
        if "registry" in service["logical_id"].lower():
            return service["physical_id"] or None
    return None


def require_registry_service(payload: Mapping[str, Any]) -> str:
    """Return the registry ECS service physical id, or raise."""
    service = registry_service(payload)
    if service:
        return service
    raise ValueError(
        "Could not find RegistryService in stack payload. "
        "Run 'quiltx catalog stack <dns>' to refresh the cache."
    )


def log_groups(payload: Mapping[str, Any]) -> dict[str, str]:
    """Return log groups keyed by logical id."""
    entries = payload.get("log_groups", [])
    if not isinstance(entries, list):
        return {}
    result: dict[str, str] = {}
    for item in entries:
        if not isinstance(item, dict):
            continue
        logical_id = item.get("logical_id")
        log_group_name = item.get("log_group_name")
        if isinstance(logical_id, str) and isinstance(log_group_name, str):
            if logical_id and log_group_name:
                result[logical_id] = log_group_name
    return result


def discover_stack_payload(catalog: Catalog) -> Mapping[str, Any]:
    """Discover and return the CloudFormation payload for a catalog."""
    catalog_config = fetch_catalog_config(catalog.catalog_url)
    region = fetch_region(catalog, catalog_config)

    stack_info = find_matching_stack(catalog, region=region)
    stack_name = str(stack_info["StackName"])
    log_groups = list_log_group_resources(catalog, stack_name, region=region)
    ecs_resources = list_ecs_resources(catalog, stack_name, region=region)
    payload = build_stack_payload(
        catalog.catalog_name,
        catalog.catalog_url,
        region,
        stack_info,
        log_groups,
        ecs_resources,
        catalog_config,
    )
    return payload


def lightweight_stack_payload(
    catalog: Catalog,
    *,
    catalog_config: Mapping[str, Any] | None = None,
    region: str | None = None,
) -> Mapping[str, Any]:
    """Build an in-memory payload for commands that can proceed without CFN.

    This path still uses the ambient AWS credential chain to identify the
    control account, but it does not require a matching CloudFormation stack.
    """
    if catalog_config is None:
        catalog_config = fetch_catalog_config(catalog.catalog_url)
    resolved_region = region or fetch_region(catalog, catalog_config)
    session = catalog.aws_session(region=resolved_region)
    try:
        account_id = session.client("sts").get_caller_identity()["Account"]
    except Exception as exc:
        raise RuntimeError(
            f"AWS credentials unavailable for {catalog.catalog_name}: {exc}. "
            "Configure AWS credentials (e.g. AWS_PROFILE, ~/.aws/credentials) "
            f"or run `quiltx catalog stack --catalog {catalog.catalog_name}` first."
        ) from exc

    return {
        "catalog_name": catalog.catalog_name,
        "catalog_url": catalog.catalog_url,
        "web_url": catalog.catalog_url,
        "region": resolved_region,
        "account_id": account_id,
        "stack_name": None,
        "stack_id": None,
        "outputs": [],
        "parameters": [],
        "log_groups": [],
        "ecs_resources": [],
        "catalog_config": dict(catalog_config),
        "quiltx_version": __version__,
    }


def ensure_stack_payload(
    catalog: Catalog,
    *,
    refresh: bool = False,
    allow_lightweight: bool = False,
    announce: Callable[[str], None] | None = None,
    warn: Callable[[str], None] | None = None,
) -> Mapping[str, Any]:
    """Return cached stack payload, discovering and caching it when needed."""
    if not refresh:
        payload = load_stack_payload(catalog.catalog_name)
        if payload is not None:
            return payload

    if announce is not None:
        announce(f"Discovering stack for {catalog.catalog_name}...")
    try:
        payload = discover_stack_payload(catalog)
    except Exception as exc:
        if not allow_lightweight:
            raise
        if warn is not None:
            warn(
                f"CloudFormation discovery unavailable ({exc}); "
                "using Quilt session identity for account/region."
            )
        return lightweight_stack_payload(catalog)
    write_stack_payload(catalog.catalog_name, payload)
    return payload


def aws_client(
    service_name: str,
    payload: Mapping[str, Any] | None = None,
    *,
    region: str | None = None,
) -> Any:
    """Construct a boto3 client using explicit or payload region."""
    import boto3

    resolved_region = region
    if resolved_region is None:
        if payload is None:
            raise ValueError("AWS client construction requires region or stack payload")
        resolved_region = require_region(payload)
    return boto3.client(service_name, region_name=resolved_region)


def format_stack_header(
    dns: str,
    payload: Mapping[str, Any] | None = None,
) -> str:
    """Format a one-line header identifying a stack and its DNS name."""
    if payload:
        stack_name = payload.get("stack_name") or "?"
        region = payload.get("region") or "?"
        account = payload.get("account_id") or "?"
        return f"Stack: {stack_name}@{region}.{account} ({dns})"
    return f"Stack: ({dns})"


def current_stack_header(ctx: "Catalog") -> str | None:
    """Return a header line for a resolved catalog context."""
    try:
        payload = ctx.payload
    except Exception:
        return None
    return format_stack_header(ctx.catalog_name, payload)


def ensure_min_version(payload: Mapping[str, Any] | None, min_version: str) -> bool:
    """Check if payload was created by a version >= min_version.

    Returns True if payload has required version or higher.
    Returns False if payload is None, missing quiltx_version, or has lower version.

    Tools should check this and prompt user to run 'quiltx catalog stack <dns>' if False.

    Example:
        payload = load_stack_payload(catalog_name)
        if not ensure_min_version(payload, "0.1.3"):
            print("Stack data outdated. Run 'quiltx catalog stack <dns>' to refresh.")
            return 1
    """
    if not payload:
        return False
    payload_version = payload.get("quiltx_version")
    if not payload_version:
        return False  # Old payload without version field

    # Simple version comparison (works for semantic versions like "0.1.3")
    def parse_version(v: str) -> tuple[int, ...]:
        return tuple(int(x) for x in str(v).split("."))

    try:
        return parse_version(payload_version) >= parse_version(min_version)
    except (ValueError, AttributeError):
        return False
