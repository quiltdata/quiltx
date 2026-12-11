"""Tests for bucket helpers and the bucket tool."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import re
import sys
from dataclasses import dataclass, replace
from types import ModuleType, SimpleNamespace
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError
from botocore.stub import Stubber

from quiltx import bucket as bucket_lib
from quiltx.auth import _native, errors
from quiltx.bucket import AddBucketResult, add_bucket
from quiltx.tools import bucket as bucket_tool

from tests.conftest import make_fake_catalog


def _client(service_name: str, region_name: str = "us-east-1"):
    return boto3.client(
        service_name,
        region_name=region_name,
        aws_access_key_id="test",
        aws_secret_access_key="test",
        aws_session_token="test",
    )


def _install_stack_context(monkeypatch, catalog_name: str = "demo") -> None:
    cat = make_fake_catalog(catalog_name)
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "resolve_catalog_context",
        lambda _catalog=None, **kw: cat,
    )


def test_build_quilt_policy_statement() -> None:
    statement = bucket_lib.build_quilt_policy_statement("demo-bucket", "123456789012")
    assert statement["Sid"] == "QuiltCrossAccountAccess"
    assert statement["Principal"] == {"AWS": "arn:aws:iam::123456789012:root"}
    assert statement["Resource"] == [
        "arn:aws:s3:::demo-bucket",
        "arn:aws:s3:::demo-bucket/*",
    ]
    assert statement["Action"] == bucket_lib.QUILT_POLICY_ACTIONS
    assert len(statement["Action"]) == 17


def test_merge_bucket_policy_no_existing() -> None:
    statement = bucket_lib.build_quilt_policy_statement("bucket", "123456789012")
    policy = bucket_lib.merge_bucket_policy(None, statement)
    assert policy == {
        "Version": "2012-10-17",
        "Statement": [statement],
    }


def test_merge_bucket_policy_appends() -> None:
    existing = {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "Existing", "Effect": "Allow"}],
    }
    statement = bucket_lib.build_quilt_policy_statement("bucket", "123456789012")
    policy = bucket_lib.merge_bucket_policy(existing, statement)
    assert policy["Statement"] == [
        {"Sid": "Existing", "Effect": "Allow"},
        statement,
    ]


def test_merge_bucket_policy_refuses_to_flip_a_deny_statement() -> None:
    """Accumulating onto Deny would invert a lockdown into a grant."""
    existing = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "QuiltCrossAccountAccess",
                "Effect": "Deny",
            }
        ],
    }
    statement = bucket_lib.build_quilt_policy_statement("bucket", "123456789012")
    with pytest.raises(bucket_lib.PolicyConflictError, match="not 'Allow'"):
        bucket_lib.merge_bucket_policy(existing, statement)


def test_merge_bucket_policy_repairs_a_statement_with_no_effect() -> None:
    """A statement without an Effect is not a grant, so rewriting it is safe."""
    existing = {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "QuiltCrossAccountAccess"}],
    }
    statement = bucket_lib.build_quilt_policy_statement("bucket", "123456789012")
    policy = bucket_lib.merge_bucket_policy(existing, statement)
    assert policy["Statement"] == [statement]


def test_merge_bucket_policy_replaces_unrelated_duplicate_sid() -> None:
    """Only the Quilt principal statements accumulate; other Sids are replaced."""
    existing = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "Other",
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
            }
        ],
    }
    statement = {
        "Sid": "Other",
        "Effect": "Allow",
        "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
    }
    policy = bucket_lib.merge_bucket_policy(existing, statement)
    assert policy["Statement"] == [statement]


def test_merge_bucket_policy_accumulates_quilt_principals() -> None:
    """Preparing for a second stack keeps the first stack's grant (issue #102)."""
    staging = "arn:aws:iam::712023778557:root"
    open_bio = "arn:aws:iam::867344438354:root"
    existing = bucket_lib.merge_bucket_policy(
        {
            "Version": "2012-10-17",
            "Statement": [{"Sid": "Existing", "Effect": "Allow"}],
        },
        bucket_lib.build_quilt_policy_statement(
            "protology", "712023778557", principals=[staging]
        ),
    )

    policy = bucket_lib.merge_bucket_policy(
        existing,
        bucket_lib.build_quilt_policy_statement(
            "protology", "867344438354", principals=[open_bio]
        ),
    )

    assert policy["Statement"][0] == {"Sid": "Existing", "Effect": "Allow"}
    quilt_statement = policy["Statement"][1]
    assert quilt_statement["Sid"] == "QuiltCrossAccountAccess"
    assert quilt_statement["Principal"] == {"AWS": [staging, open_bio]}
    assert quilt_statement["Action"] == bucket_lib.QUILT_POLICY_ACTIONS


def test_merge_bucket_policy_accumulation_is_idempotent() -> None:
    """Re-running the same grant rewrites nothing, so plans converge."""
    principals = [
        "arn:aws:iam::712023778557:root",
        "arn:aws:iam::867344438354:root",
    ]
    statement = bucket_lib.build_quilt_policy_statement(
        "protology", "712023778557", principals=principals
    )
    first = bucket_lib.merge_bucket_policy(None, statement)

    second = bucket_lib.merge_bucket_policy(first, statement)
    third = bucket_lib.merge_bucket_policy(
        second,
        bucket_lib.build_quilt_policy_statement(
            "protology", "712023778557", principals=[principals[0]]
        ),
    )

    assert second == first
    assert third == first


def test_merge_bucket_policy_accumulates_onto_string_principal() -> None:
    """AWS renders a lone principal as a bare string; both shapes must merge."""
    existing = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "QuiltCrossAccountAccess",
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::712023778557:root"},
                "Action": list(bucket_lib.QUILT_POLICY_ACTIONS),
                "Resource": ["arn:aws:s3:::bucket", "arn:aws:s3:::bucket/*"],
            }
        ],
    }
    policy = bucket_lib.merge_bucket_policy(
        existing,
        bucket_lib.build_quilt_policy_statement(
            "bucket",
            "867344438354",
            principals=["arn:aws:iam::867344438354:role/quilt-registry"],
        ),
    )
    assert policy["Statement"][0]["Principal"] == {
        "AWS": [
            "arn:aws:iam::712023778557:root",
            "arn:aws:iam::867344438354:role/quilt-registry",
        ]
    }


@pytest.mark.parametrize(
    "statement, expected",
    [
        (None, ()),
        ({}, ()),
        ({"Sid": "X"}, ()),
        ({"Principal": {"Service": "s3.amazonaws.com"}}, ()),
        ({"Principal": {"AWS": "arn:a"}}, ("arn:a",)),
        ({"Principal": {"AWS": ["arn:a", "arn:b"]}}, ("arn:a", "arn:b")),
        ({"Principal": "*"}, ("*",)),
    ],
)
def test_statement_principals_normalizes_shapes(statement, expected) -> None:
    assert bucket_lib.statement_principals(statement) == expected


def test_build_sns_topic_policy_accumulates_subscribe_principals() -> None:
    """The subscribe statement accumulates; the publish marker is replaced."""
    topic_arn = "arn:aws:sns:us-east-2:573011045968:quilt-protology-notifications"
    staging = "arn:aws:iam::712023778557:root"
    open_bio = "arn:aws:iam::867344438354:root"
    first = bucket_lib.build_sns_topic_policy(
        None, "protology", topic_arn, "573011045968", [staging]
    )

    second = bucket_lib.build_sns_topic_policy(
        first, "protology", topic_arn, "573011045968", [open_bio]
    )

    assert [statement["Sid"] for statement in second["Statement"]] == [
        "__default_statement_ID",
        "QuiltBucketNotifications",
        "QuiltCrossAccountSNSAccess",
    ]
    assert second["Statement"][2]["Principal"] == {"AWS": [staging, open_bio]}
    assert second["Statement"][1] == first["Statement"][1]
    assert (
        bucket_lib.build_sns_topic_policy(
            second, "protology", topic_arn, "573011045968", [staging, open_bio]
        )
        == second
    )


def test_get_bucket_policy_empty() -> None:
    client = _client("s3")
    stubber = Stubber(client)
    stubber.add_client_error(
        "get_bucket_policy",
        service_error_code="NoSuchBucketPolicy",
        service_message="No bucket policy",
        expected_params={"Bucket": "bucket"},
    )
    stubber.activate()

    assert bucket_lib.get_bucket_policy("bucket", s3_client=client) is None

    stubber.deactivate()


def test_get_bucket_policy_existing() -> None:
    client = _client("s3")
    stubber = Stubber(client)
    policy = {"Version": "2012-10-17", "Statement": [{"Sid": "Existing"}]}
    stubber.add_response(
        "get_bucket_policy",
        {"Policy": json.dumps(policy)},
        {"Bucket": "bucket"},
    )
    stubber.activate()

    assert bucket_lib.get_bucket_policy("bucket", s3_client=client) == policy

    stubber.deactivate()


def test_apply_bucket_policy() -> None:
    client = _client("s3")
    stubber = Stubber(client)
    policy = {"Version": "2012-10-17", "Statement": []}
    stubber.add_response(
        "put_bucket_policy",
        {},
        {"Bucket": "bucket", "Policy": json.dumps(policy)},
    )
    stubber.activate()

    bucket_lib.apply_bucket_policy("bucket", policy, s3_client=client)

    stubber.deactivate()


def test_get_bucket_notification_sns_exists() -> None:
    client = _client("s3")
    stubber = Stubber(client)
    stubber.add_response(
        "get_bucket_notification_configuration",
        {
            "TopicConfigurations": [
                {
                    "Id": "existing",
                    "TopicArn": "arn:aws:sns:us-east-1:123456789012:topic",
                    "Events": ["s3:ObjectCreated:*"],
                }
            ]
        },
        {"Bucket": "bucket"},
    )
    stubber.activate()

    assert (
        bucket_lib.get_bucket_notification_sns("bucket", s3_client=client)
        == "arn:aws:sns:us-east-1:123456789012:topic"
    )

    stubber.deactivate()


def test_get_bucket_notification_sns_none() -> None:
    client = _client("s3")
    stubber = Stubber(client)
    stubber.add_response(
        "get_bucket_notification_configuration",
        {"QueueConfigurations": []},
        {"Bucket": "bucket"},
    )
    stubber.activate()

    assert bucket_lib.get_bucket_notification_sns("bucket", s3_client=client) is None

    stubber.deactivate()


def test_ensure_sns_topic_creates() -> None:
    client = _client("sns")
    stubber = Stubber(client)
    stubber.add_response(
        "create_topic",
        {"TopicArn": "arn:aws:sns:us-east-1:123456789012:quilt-bucket-notifications"},
        {"Name": "quilt-bucket-notifications"},
    )
    stubber.activate()

    assert (
        bucket_lib.ensure_sns_topic("bucket", "us-east-1", sns_client=client)
        == "arn:aws:sns:us-east-1:123456789012:quilt-bucket-notifications"
    )

    stubber.deactivate()


def test_ensure_sns_topic_fails_hard() -> None:
    client = _client("sns")
    stubber = Stubber(client)
    stubber.add_client_error(
        "create_topic",
        service_error_code="AuthorizationError",
        service_message="denied",
        expected_params={"Name": "quilt-bucket-notifications"},
    )
    stubber.activate()

    try:
        bucket_lib.ensure_sns_topic("bucket", "us-east-1", sns_client=client)
    except Exception as exc:
        assert "CreateTopic" in str(exc)
    else:
        raise AssertionError("expected create_topic failure")
    finally:
        stubber.deactivate()


def test_sns_topic_name_normalizes_dotted_bucket_with_collision_hash() -> None:
    dotted_bucket = "example.data.bucket"
    first = bucket_lib._sns_topic_name(dotted_bucket)
    digest = hashlib.sha256(dotted_bucket.encode()).hexdigest()[:12]
    adversarial = bucket_lib._sns_topic_name(f"example-data-bucket-{digest}")

    assert "." not in first
    assert first.startswith("quilt-x_example-data-bucket-")
    assert first.endswith("-notifications")
    assert len(first) <= 256
    assert first != adversarial


def test_build_sns_topic_policy_preserves_owner_access() -> None:
    topic_arn = "arn:aws:sns:us-east-1:111122223333:topic"

    policy = bucket_lib.build_sns_topic_policy(
        None,
        "bucket",
        topic_arn,
        "111122223333",
        ["arn:aws:iam::123456789012:root"],
    )

    owner_statement = policy["Statement"][0]
    assert owner_statement["Sid"] == "__default_statement_ID"
    assert owner_statement["Action"] == [
        "SNS:GetTopicAttributes",
        "SNS:SetTopicAttributes",
        "SNS:AddPermission",
        "SNS:RemovePermission",
        "SNS:DeleteTopic",
        "SNS:Subscribe",
        "SNS:ListSubscriptionsByTopic",
        "SNS:Publish",
    ]
    assert owner_statement["Condition"] == {
        "StringEquals": {"AWS:SourceOwner": "111122223333"}
    }
    assert [statement["Sid"] for statement in policy["Statement"]] == [
        "__default_statement_ID",
        "QuiltBucketNotifications",
        "QuiltCrossAccountSNSAccess",
    ]


def test_configure_sns_topic_policy_creates_or_merges() -> None:
    client = _client("sns")
    stubber = Stubber(client)
    topic_arn = "arn:aws:sns:us-east-1:123456789012:topic"
    existing_policy = {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "Existing", "Effect": "Allow"}],
    }
    expected_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Existing", "Effect": "Allow"},
            {
                "Sid": "QuiltBucketNotifications",
                "Effect": "Allow",
                "Principal": {"Service": "s3.amazonaws.com"},
                "Action": "sns:Publish",
                "Resource": topic_arn,
                "Condition": {
                    "ArnEquals": {"aws:SourceArn": "arn:aws:s3:::bucket"},
                    "StringEquals": {"aws:SourceAccount": "123456789012"},
                },
            },
            {
                "Sid": "QuiltCrossAccountSNSAccess",
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::123456789012:role/quilt-registry"},
                "Action": [
                    "sns:GetTopicAttributes",
                    "sns:Subscribe",
                ],
                "Resource": topic_arn,
            },
        ],
    }
    stubber.add_response(
        "get_topic_attributes",
        {"Attributes": {"Policy": json.dumps(existing_policy)}},
        {"TopicArn": topic_arn},
    )
    stubber.add_response(
        "set_topic_attributes",
        {},
        {
            "TopicArn": topic_arn,
            "AttributeName": "Policy",
            "AttributeValue": json.dumps(expected_policy),
        },
    )
    stubber.activate()

    bucket_lib.configure_sns_topic_policy(
        "bucket",
        topic_arn,
        "123456789012",
        "arn:aws:iam::123456789012:role/quilt-registry",
        sns_client=client,
    )

    stubber.deactivate()


def test_configure_notifications_merges() -> None:
    client = _client("s3")
    stubber = Stubber(client)
    existing = {
        "LambdaFunctionConfigurations": [
            {
                "Id": "lambda",
                "LambdaFunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:f",
                "Events": ["s3:ReducedRedundancyLostObject"],
            }
        ],
        "QueueConfigurations": [
            {
                "Id": "queue",
                "QueueArn": "arn:aws:sqs:us-east-1:123456789012:q",
                "Events": ["s3:ObjectRestore:Completed"],
            }
        ],
    }
    topic_arn = "arn:aws:sns:us-east-1:123456789012:topic"
    expected = bucket_lib.build_bucket_notification_configuration(existing, topic_arn)
    stubber.add_response(
        "get_bucket_notification_configuration",
        existing,
        {"Bucket": "bucket"},
    )
    stubber.add_response(
        "put_bucket_notification_configuration",
        {},
        {"Bucket": "bucket", "NotificationConfiguration": expected},
    )
    stubber.activate()

    bucket_lib.configure_bucket_notifications("bucket", topic_arn, s3_client=client)

    stubber.deactivate()


def test_build_prepare_notifications_preserves_compatible_destinations() -> None:
    existing = {
        "TopicConfigurations": [
            {
                "Id": "archive-topic",
                "TopicArn": "arn:aws:sns:us-east-1:111122223333:archive",
                "Events": ["s3:ObjectRestore:Completed"],
            }
        ],
        "QueueConfigurations": [
            {
                "Id": "archive-queue",
                "QueueArn": "arn:aws:sqs:us-east-1:111122223333:archive",
                "Events": ["s3:ObjectRestore:Delete"],
            }
        ],
        "LambdaFunctionConfigurations": [
            {
                "Id": "archive-lambda",
                "LambdaFunctionArn": (
                    "arn:aws:lambda:us-east-1:111122223333:function:archive"
                ),
                "Events": ["s3:ReducedRedundancyLostObject"],
            }
        ],
        "EventBridgeConfiguration": {},
    }
    topic_arn = "arn:aws:sns:us-east-1:111122223333:quilt-bucket-notifications"

    result = bucket_lib.build_bucket_notification_configuration(existing, topic_arn)

    assert result["TopicConfigurations"][:-1] == existing["TopicConfigurations"]
    assert result["TopicConfigurations"][-1] == {
        "Id": "QuiltBucketNotifications",
        "TopicArn": topic_arn,
        "Events": ["s3:ObjectCreated:*", "s3:ObjectRemoved:*"],
    }
    assert result["QueueConfigurations"] == existing["QueueConfigurations"]
    assert (
        result["LambdaFunctionConfigurations"]
        == existing["LambdaFunctionConfigurations"]
    )
    assert result["EventBridgeConfiguration"] == {}


@pytest.mark.parametrize(
    ("key", "arn_key", "arn"),
    [
        (
            "TopicConfigurations",
            "TopicArn",
            "arn:aws:sns:us-east-1:111122223333:other",
        ),
        (
            "QueueConfigurations",
            "QueueArn",
            "arn:aws:sqs:us-east-1:111122223333:queue",
        ),
        (
            "LambdaFunctionConfigurations",
            "LambdaFunctionArn",
            "arn:aws:lambda:us-east-1:111122223333:function:handler",
        ),
    ],
)
def test_build_prepare_notifications_rejects_object_event_overlap(
    key: str, arn_key: str, arn: str
) -> None:
    existing = {
        key: [
            {
                "Id": "existing",
                arn_key: arn,
                "Events": ["s3:ObjectCreated:Put"],
                "Filter": {
                    "Key": {"FilterRules": [{"Name": "prefix", "Value": "uploads/"}]}
                },
            }
        ]
    }

    with pytest.raises(bucket_lib.NotificationConflictError) as exc_info:
        bucket_lib.build_bucket_notification_configuration(
            existing,
            "arn:aws:sns:us-east-1:111122223333:quilt-bucket-notifications",
        )

    message = str(exc_info.value)
    assert "overlaps" in message
    assert "remove or narrow" in message
    assert "uploads/" in message


def test_prepare_plan_rejects_unrelated_object_topic_instead_of_adopting() -> None:
    s3_client = _client("s3", region_name="us-west-2")
    s3_stubber = Stubber(s3_client)
    s3_stubber.add_client_error(
        "get_bucket_policy",
        service_error_code="NoSuchBucketPolicy",
        expected_params={"Bucket": "bucket"},
    )
    s3_stubber.add_response(
        "get_bucket_notification_configuration",
        {
            "TopicConfigurations": [
                {
                    "Id": "audit",
                    "TopicArn": "arn:aws:sns:us-west-2:111122223333:audit",
                    "Events": ["s3:ObjectCreated:Put"],
                }
            ]
        },
        {"Bucket": "bucket"},
    )
    s3_stubber.activate()

    sns_client = _client("sns", region_name="us-west-2")
    sns_stubber = Stubber(sns_client)
    sns_stubber.activate()

    with pytest.raises(bucket_lib.NotificationConflictError, match="audit"):
        bucket_lib.build_bucket_preparation_plan(
            "bucket",
            "us-west-2",
            "111122223333",
            control_account_id="123456789012",
            s3_client=s3_client,
            sns_client=sns_client,
        )

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


def test_prepare_plan_rejects_unverified_quilt_notification_topic() -> None:
    unverified_topic = "arn:aws:sns:us-west-2:111122223333:unrelated"
    s3_client = _client("s3", region_name="us-west-2")
    s3_stubber = Stubber(s3_client)
    s3_stubber.add_client_error(
        "get_bucket_policy",
        service_error_code="NoSuchBucketPolicy",
        expected_params={"Bucket": "bucket"},
    )
    s3_stubber.add_response(
        "get_bucket_notification_configuration",
        {
            "TopicConfigurations": [
                {
                    "Id": "QuiltBucketNotifications",
                    "TopicArn": unverified_topic,
                    "Events": ["s3:ObjectCreated:*", "s3:ObjectRemoved:*"],
                }
            ]
        },
        {"Bucket": "bucket"},
    )
    s3_stubber.activate()
    sns_client = _client("sns", region_name="us-west-2")
    sns_stubber = Stubber(sns_client)
    sns_stubber.activate()

    with pytest.raises(bucket_lib.NotificationConflictError, match="unverified topic"):
        bucket_lib.build_bucket_preparation_plan(
            "bucket",
            "us-west-2",
            "111122223333",
            control_account_id="123456789012",
            s3_client=s3_client,
            sns_client=sns_client,
        )

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


# The registry names topics after the bucket with dots replaced by underscores.
_REGISTRY_TOPIC = (
    "arn:aws:sns:us-east-1:111122223333:"
    "my_bucket-QuiltNotifications-0b31b694-dbc3-4256-8d7a-6661960ac1fc"
)


def _registry_topic_policy(topic_arn: str = _REGISTRY_TOPIC) -> dict[str, Any]:
    # What the registry's subscribe_to_bucket_notifications writes on create.
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowBucketToPushNotificationEffect",
                "Effect": "Allow",
                "Principal": {"Service": "s3.amazonaws.com"},
                "Action": "sns:Publish",
                "Resource": topic_arn,
                "Condition": {"ArnLike": {"aws:SourceArn": "arn:aws:s3:*:*:my.bucket"}},
            }
        ],
    }


def _registry_notifications(
    config_id: str, topic_arn: str = _REGISTRY_TOPIC, **extra: Any
) -> dict[str, Any]:
    return {
        "TopicConfigurations": [
            {
                "Id": config_id,
                "TopicArn": topic_arn,
                "Events": ["s3:ObjectCreated:*", "s3:ObjectRemoved:*"],
                **extra,
            }
        ]
    }


@pytest.mark.parametrize(
    "config_id",
    [
        # A topic the registry created itself gets a random configuration id ...
        "ZDVkYThjNzQtY2E4OS00NmQ2LTllZjktYTdkNDZmOTQyMTJj",
        # ... and one an earlier tool wired may carry quiltx's own id.
        "QuiltBucketNotifications",
    ],
)
def test_prepare_adopts_registry_topic_and_leaves_notifications_alone(
    config_id: str,
) -> None:
    bucket = "my.bucket"
    region = "us-east-1"
    owning_account = "111122223333"
    principal = "arn:aws:iam::123456789012:root"
    other_stack = "arn:aws:iam::444455556666:role/QuiltDataAccessRole"
    bucket_policy_0 = {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "PublicRead", "Effect": "Allow"}],
    }
    # The topic already grants a first stack; the second must accumulate.
    sns_policy_0 = _registry_topic_policy()
    sns_policy_0["Statement"].append(
        {
            "Sid": bucket_lib.SNS_SUBSCRIBE_POLICY_SID,
            "Effect": "Allow",
            "Principal": {"AWS": other_stack},
            "Action": ["sns:GetTopicAttributes", "sns:Subscribe"],
            "Resource": _REGISTRY_TOPIC,
        }
    )
    notifications = _registry_notifications(config_id)

    s3_client = _client("s3", region_name=region)
    s3_stubber = Stubber(s3_client)
    sns_client = _client("sns", region_name=region)
    sns_stubber = Stubber(sns_client)

    def queue_baseline() -> None:
        s3_stubber.add_response(
            "get_bucket_policy",
            {"Policy": json.dumps(bucket_policy_0)},
            {"Bucket": bucket},
        )
        s3_stubber.add_response(
            "get_bucket_notification_configuration", notifications, {"Bucket": bucket}
        )
        sns_stubber.add_response(
            "get_topic_attributes",
            {"Attributes": {"Policy": json.dumps(sns_policy_0)}},
            {"TopicArn": _REGISTRY_TOPIC},
        )

    queue_baseline()  # plan
    queue_baseline()  # apply: baseline recheck before the first write
    s3_stubber.activate()
    sns_stubber.activate()

    plan = bucket_lib.build_bucket_preparation_plan(
        bucket,
        region,
        owning_account,
        principals=[principal],
        s3_client=s3_client,
        sns_client=sns_client,
    )

    assert plan.sns_topic_arn == _REGISTRY_TOPIC
    assert plan.topic_exists is True
    assert plan.notification_configuration_changed is False
    assert plan.notification_configuration == notifications
    assert plan.sns_policy["Statement"][0] == sns_policy_0["Statement"][0]
    # Only the subscribe grant is added; the bucket-marker publish statement
    # belongs to topics quiltx created.
    assert (
        bucket_lib._find_policy_statement(
            plan.sns_policy, bucket_lib.SNS_PUBLISH_POLICY_SID
        )
        is None
    )
    subscribe = bucket_lib._find_policy_statement(
        plan.sns_policy, bucket_lib.SNS_SUBSCRIBE_POLICY_SID
    )
    assert subscribe is not None
    assert sorted(subscribe["Principal"]["AWS"]) == sorted([other_stack, principal])
    grant = bucket_lib._find_policy_statement(
        plan.bucket_policy, bucket_lib.QUILT_POLICY_SID
    )
    assert grant is not None
    assert grant["Principal"] == {"AWS": principal}
    assert bucket_lib._find_policy_statement(plan.bucket_policy, "PublicRead")

    # Apply writes both grants and never the notification configuration.
    sns_stubber.add_response(
        "get_topic_attributes",
        {"Attributes": {"Policy": json.dumps(sns_policy_0)}},
        {"TopicArn": _REGISTRY_TOPIC},
    )
    sns_stubber.add_response(
        "set_topic_attributes",
        {},
        {
            "TopicArn": _REGISTRY_TOPIC,
            "AttributeName": "Policy",
            "AttributeValue": json.dumps(plan.sns_policy),
        },
    )
    s3_stubber.add_response(
        "get_bucket_policy", {"Policy": json.dumps(bucket_policy_0)}, {"Bucket": bucket}
    )
    s3_stubber.add_response(
        "put_bucket_policy",
        {},
        {"Bucket": bucket, "Policy": json.dumps(plan.bucket_policy)},
    )
    bucket_lib.apply_bucket_preparation(
        plan, s3_client=s3_client, sns_client=sns_client
    )

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


def test_prepare_registry_topic_ignores_unrelated_destinations_it_never_writes() -> (
    None
):
    """An unrelated SQS notification neither blocks adoption nor needs a client.

    ``add_bucket`` applies without an SQS or Lambda client, and a plan that
    leaves notifications untouched has no reason to validate their destinations.
    """
    bucket = "my.bucket"
    region = "us-east-1"
    notifications = _registry_notifications("r")
    notifications["QueueConfigurations"] = [
        {
            "Id": "restores",
            "QueueArn": "arn:aws:sqs:us-east-1:111122223333:deleted-queue",
            "Events": ["s3:ObjectRestore:Completed"],
        }
    ]

    s3_client = _client("s3", region_name=region)
    s3_stubber = Stubber(s3_client)
    sns_client = _client("sns", region_name=region)
    sns_stubber = Stubber(sns_client)
    for _ in range(2):  # plan, then the apply baseline recheck
        s3_stubber.add_client_error(
            "get_bucket_policy",
            service_error_code="NoSuchBucketPolicy",
            expected_params={"Bucket": bucket},
        )
        s3_stubber.add_response(
            "get_bucket_notification_configuration", notifications, {"Bucket": bucket}
        )
        sns_stubber.add_response(
            "get_topic_attributes",
            {"Attributes": {"Policy": json.dumps(_registry_topic_policy())}},
            {"TopicArn": _REGISTRY_TOPIC},
        )
    s3_stubber.activate()
    sns_stubber.activate()

    plan = bucket_lib.build_bucket_preparation_plan(
        bucket,
        region,
        "111122223333",
        control_account_id="123456789012",
        s3_client=s3_client,
        sns_client=sns_client,
    )
    assert plan.sns_topic_arn == _REGISTRY_TOPIC
    assert plan.notification_configuration_changed is False

    sns_stubber.add_response(
        "get_topic_attributes",
        {"Attributes": {"Policy": json.dumps(_registry_topic_policy())}},
        {"TopicArn": _REGISTRY_TOPIC},
    )
    sns_stubber.add_response(
        "set_topic_attributes",
        {},
        {
            "TopicArn": _REGISTRY_TOPIC,
            "AttributeName": "Policy",
            "AttributeValue": json.dumps(plan.sns_policy),
        },
    )
    s3_stubber.add_client_error(
        "get_bucket_policy",
        service_error_code="NoSuchBucketPolicy",
        expected_params={"Bucket": bucket},
    )
    s3_stubber.add_response(
        "put_bucket_policy",
        {},
        {"Bucket": bucket, "Policy": json.dumps(plan.bucket_policy)},
    )
    # No sqs_client: validating the queue would raise ValueError.
    bucket_lib.apply_bucket_preparation(
        plan, s3_client=s3_client, sns_client=sns_client
    )

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


@pytest.mark.parametrize(
    ("notifications", "match"),
    [
        pytest.param(
            _registry_notifications("r", Filter={"Key": {"FilterRules": []}}),
            "overlaps",
            id="filtered",
        ),
        pytest.param(
            _registry_notifications(
                "r",
                topic_arn=_REGISTRY_TOPIC.replace("111122223333", "999988887777"),
            ),
            "overlaps",
            id="other-account",
        ),
        pytest.param(
            {
                **_registry_notifications("r"),
                "QueueConfigurations": [
                    {
                        "Id": "audit",
                        "QueueArn": "arn:aws:sqs:us-east-1:111122223333:audit",
                        "Events": ["s3:ObjectRemoved:*"],
                    }
                ],
            },
            "overlaps",
            id="second-destination",
        ),
    ],
)
def test_prepare_refuses_registry_topic_when_not_unambiguous(
    notifications: dict[str, Any], match: str
) -> None:
    s3_client = _client("s3", region_name="us-east-1")
    s3_stubber = Stubber(s3_client)
    s3_stubber.add_client_error(
        "get_bucket_policy",
        service_error_code="NoSuchBucketPolicy",
        expected_params={"Bucket": "my.bucket"},
    )
    s3_stubber.add_response(
        "get_bucket_notification_configuration",
        notifications,
        {"Bucket": "my.bucket"},
    )
    s3_stubber.activate()
    sns_client = _client("sns", region_name="us-east-1")
    sns_stubber = Stubber(sns_client)
    sns_stubber.activate()

    with pytest.raises(bucket_lib.NotificationConflictError, match=match):
        bucket_lib.build_bucket_preparation_plan(
            "my.bucket",
            "us-east-1",
            "111122223333",
            control_account_id="123456789012",
            s3_client=s3_client,
            sns_client=sns_client,
        )

    s3_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


def test_prepare_refuses_missing_registry_topic() -> None:
    s3_client = _client("s3", region_name="us-east-1")
    s3_stubber = Stubber(s3_client)
    s3_stubber.add_client_error(
        "get_bucket_policy",
        service_error_code="NoSuchBucketPolicy",
        expected_params={"Bucket": "my.bucket"},
    )
    s3_stubber.add_response(
        "get_bucket_notification_configuration",
        _registry_notifications("r"),
        {"Bucket": "my.bucket"},
    )
    s3_stubber.activate()
    sns_client = _client("sns", region_name="us-east-1")
    sns_stubber = Stubber(sns_client)
    sns_stubber.add_client_error(
        "get_topic_attributes",
        service_error_code="NotFound",
        expected_params={"TopicArn": _REGISTRY_TOPIC},
    )
    sns_stubber.activate()

    with pytest.raises(bucket_lib.NotificationConflictError, match="missing SNS topic"):
        bucket_lib.build_bucket_preparation_plan(
            "my.bucket",
            "us-east-1",
            "111122223333",
            control_account_id="123456789012",
            s3_client=s3_client,
            sns_client=sns_client,
        )

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


def test_prepare_plan_rejects_stale_quilt_topic_before_writes() -> None:
    stale_topic = "arn:aws:sns:us-west-2:111122223333:quilt-bucket-notifications"
    s3_client = _client("s3", region_name="us-west-2")
    s3_stubber = Stubber(s3_client)
    s3_stubber.add_client_error(
        "get_bucket_policy",
        service_error_code="NoSuchBucketPolicy",
        expected_params={"Bucket": "bucket"},
    )
    s3_stubber.add_response(
        "get_bucket_notification_configuration",
        {
            "TopicConfigurations": [
                {
                    "Id": "QuiltBucketNotifications",
                    "TopicArn": stale_topic,
                    "Events": ["s3:ObjectCreated:*", "s3:ObjectRemoved:*"],
                }
            ]
        },
        {"Bucket": "bucket"},
    )
    s3_stubber.activate()

    sns_client = _client("sns", region_name="us-west-2")
    sns_stubber = Stubber(sns_client)
    sns_stubber.add_client_error(
        "get_topic_attributes",
        service_error_code="NotFound",
        expected_params={"TopicArn": stale_topic},
    )
    sns_stubber.activate()

    with pytest.raises(bucket_lib.NotificationConflictError, match="missing SNS topic"):
        bucket_lib.build_bucket_preparation_plan(
            "bucket",
            "us-west-2",
            "111122223333",
            control_account_id="123456789012",
            s3_client=s3_client,
            sns_client=sns_client,
        )

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


def test_prepare_plan_rejects_stale_preserved_topic_before_writes() -> None:
    archive_topic = "arn:aws:sns:us-west-2:111122223333:archive"
    planned_topic = "arn:aws:sns:us-west-2:111122223333:quilt-bucket-notifications"
    s3_client = _client("s3", region_name="us-west-2")
    s3_stubber = Stubber(s3_client)
    s3_stubber.add_client_error(
        "get_bucket_policy",
        service_error_code="NoSuchBucketPolicy",
        expected_params={"Bucket": "bucket"},
    )
    s3_stubber.add_response(
        "get_bucket_notification_configuration",
        {
            "TopicConfigurations": [
                {
                    "Id": "archive",
                    "TopicArn": archive_topic,
                    "Events": ["s3:ObjectRestore:Completed"],
                }
            ]
        },
        {"Bucket": "bucket"},
    )
    s3_stubber.activate()

    sns_client = _client("sns", region_name="us-west-2")
    sns_stubber = Stubber(sns_client)
    sns_stubber.add_client_error(
        "get_topic_attributes",
        service_error_code="NotFound",
        expected_params={"TopicArn": planned_topic},
    )
    sns_stubber.add_client_error(
        "get_topic_attributes",
        service_error_code="NotFound",
        expected_params={"TopicArn": archive_topic},
    )
    sns_stubber.activate()

    with pytest.raises(bucket_lib.NotificationConflictError, match="archive"):
        bucket_lib.build_bucket_preparation_plan(
            "bucket",
            "us-west-2",
            "111122223333",
            control_account_id="123456789012",
            s3_client=s3_client,
            sns_client=sns_client,
        )

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


def test_bucket_preparation_is_idempotent_across_new_and_existing_topic() -> None:
    bucket = "bucket"
    region = "us-west-2"
    owning_account = "111122223333"
    control_account = "123456789012"
    principal = f"arn:aws:iam::{control_account}:root"
    topic_arn = f"arn:aws:sns:{region}:{owning_account}:quilt-bucket-notifications"
    existing_bucket_policy = {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "Existing", "Effect": "Allow"}],
    }
    final_bucket_policy = bucket_lib.merge_bucket_policy(
        existing_bucket_policy,
        bucket_lib.build_quilt_policy_statement(
            bucket, control_account, principals=[principal]
        ),
    )
    final_sns_policy = bucket_lib.build_sns_topic_policy(
        None, bucket, topic_arn, owning_account, [principal]
    )
    final_notifications = bucket_lib.build_bucket_notification_configuration(
        {"EventBridgeConfiguration": {}}, topic_arn
    )

    s3_client = _client("s3", region_name=region)
    s3_stubber = Stubber(s3_client)
    s3_stubber.add_response(
        "get_bucket_policy",
        {"Policy": json.dumps(existing_bucket_policy)},
        {"Bucket": bucket},
    )
    s3_stubber.add_response(
        "get_bucket_notification_configuration",
        {"EventBridgeConfiguration": {}},
        {"Bucket": bucket},
    )
    # Revalidation immediately before the first apply.
    s3_stubber.add_response(
        "get_bucket_policy",
        {"Policy": json.dumps(existing_bucket_policy)},
        {"Bucket": bucket},
    )
    s3_stubber.add_response(
        "get_bucket_notification_configuration",
        {"EventBridgeConfiguration": {}},
        {"Bucket": bucket},
    )
    # Recheck immediately before each write.
    s3_stubber.add_response(
        "get_bucket_policy",
        {"Policy": json.dumps(existing_bucket_policy)},
        {"Bucket": bucket},
    )
    s3_stubber.add_response(
        "put_bucket_policy",
        {},
        {"Bucket": bucket, "Policy": json.dumps(final_bucket_policy)},
    )
    s3_stubber.add_response(
        "get_bucket_notification_configuration",
        {"EventBridgeConfiguration": {}},
        {"Bucket": bucket},
    )
    s3_stubber.add_response(
        "put_bucket_notification_configuration",
        {},
        {"Bucket": bucket, "NotificationConfiguration": final_notifications},
    )
    s3_stubber.add_response(
        "get_bucket_policy",
        {"Policy": json.dumps(final_bucket_policy)},
        {"Bucket": bucket},
    )
    s3_stubber.add_response(
        "get_bucket_notification_configuration",
        final_notifications,
        {"Bucket": bucket},
    )
    # Revalidation before the converged no-op apply.
    s3_stubber.add_response(
        "get_bucket_policy",
        {"Policy": json.dumps(final_bucket_policy)},
        {"Bucket": bucket},
    )
    s3_stubber.add_response(
        "get_bucket_notification_configuration",
        final_notifications,
        {"Bucket": bucket},
    )
    s3_stubber.activate()

    sns_client = _client("sns", region_name=region)
    sns_stubber = Stubber(sns_client)
    sns_stubber.add_client_error(
        "get_topic_attributes",
        service_error_code="NotFound",
        service_message="topic does not exist",
        expected_params={"TopicArn": topic_arn},
    )
    # Revalidation confirms the planned topic is still absent.
    sns_stubber.add_client_error(
        "get_topic_attributes",
        service_error_code="NotFound",
        service_message="topic does not exist",
        expected_params={"TopicArn": topic_arn},
    )
    sns_stubber.add_response(
        "create_topic",
        {"TopicArn": topic_arn},
        {"Name": "quilt-bucket-notifications"},
    )
    # Recheck the just-created topic still carries only the default owner policy.
    sns_stubber.add_response(
        "get_topic_attributes",
        {
            "Attributes": {
                "Policy": json.dumps(
                    bucket_lib._build_default_sns_owner_policy(
                        topic_arn, owning_account
                    )
                )
            }
        },
        {"TopicArn": topic_arn},
    )
    sns_stubber.add_response(
        "set_topic_attributes",
        {},
        {
            "TopicArn": topic_arn,
            "AttributeName": "Policy",
            "AttributeValue": json.dumps(final_sns_policy),
        },
    )
    sns_stubber.add_response(
        "get_topic_attributes",
        {"Attributes": {"Policy": json.dumps(final_sns_policy)}},
        {"TopicArn": topic_arn},
    )
    # Revalidation before the converged no-op apply.
    sns_stubber.add_response(
        "get_topic_attributes",
        {"Attributes": {"Policy": json.dumps(final_sns_policy)}},
        {"TopicArn": topic_arn},
    )
    sns_stubber.activate()

    first = bucket_lib.build_bucket_preparation_plan(
        bucket,
        region,
        owning_account,
        control_account_id=control_account,
        s3_client=s3_client,
        sns_client=sns_client,
    )
    assert first.topic_exists is False
    bucket_lib.apply_bucket_preparation(
        first, s3_client=s3_client, sns_client=sns_client
    )

    second = bucket_lib.build_bucket_preparation_plan(
        bucket,
        region,
        owning_account,
        control_account_id=control_account,
        s3_client=s3_client,
        sns_client=sns_client,
    )
    assert second.topic_exists is True
    assert second.bucket_policy_changed is False
    assert second.sns_policy_changed is False
    assert second.notification_configuration_changed is False
    assert second.bucket_policy == first.bucket_policy
    assert second.sns_policy == first.sns_policy
    assert second.notification_configuration == first.notification_configuration
    bucket_lib.apply_bucket_preparation(
        second, s3_client=s3_client, sns_client=sns_client
    )

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


def test_bucket_preparation_rejects_drift_before_any_write() -> None:
    bucket = "bucket"
    region = "us-west-2"
    topic_arn = "arn:aws:sns:us-west-2:111122223333:quilt-bucket-notifications"
    baseline_policy = {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "Existing", "Effect": "Allow"}],
    }
    changed_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Existing", "Effect": "Allow"},
            {"Sid": "ConcurrentWriter", "Effect": "Deny"},
        ],
    }

    s3_client = _client("s3", region_name=region)
    s3_stubber = Stubber(s3_client)
    s3_stubber.add_response(
        "get_bucket_policy",
        {"Policy": json.dumps(baseline_policy)},
        {"Bucket": bucket},
    )
    s3_stubber.add_response(
        "get_bucket_notification_configuration", {}, {"Bucket": bucket}
    )
    s3_stubber.add_response(
        "get_bucket_policy",
        {"Policy": json.dumps(changed_policy)},
        {"Bucket": bucket},
    )
    s3_stubber.add_response(
        "get_bucket_notification_configuration", {}, {"Bucket": bucket}
    )
    s3_stubber.activate()

    sns_client = _client("sns", region_name=region)
    sns_stubber = Stubber(sns_client)
    for _ in range(2):
        sns_stubber.add_client_error(
            "get_topic_attributes",
            service_error_code="NotFound",
            expected_params={"TopicArn": topic_arn},
        )
    sns_stubber.activate()

    plan = bucket_lib.build_bucket_preparation_plan(
        bucket,
        region,
        "111122223333",
        control_account_id="123456789012",
        s3_client=s3_client,
        sns_client=sns_client,
    )
    with pytest.raises(bucket_lib.PreparationDriftError, match="bucket policy"):
        bucket_lib.apply_bucket_preparation(
            plan, s3_client=s3_client, sns_client=sns_client
        )

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


@dataclass
class FakeBucket:
    name: str
    title: str
    sns_notification_arn: str | None = None
    prefixes: list[str] | None = None


class FakeSession:
    def __init__(
        self, s3_client, sns_client, sts_client, sqs_client=None, lambda_client=None
    ) -> None:
        self._s3_client = s3_client
        self._sns_client = sns_client
        self._sts_client = sts_client
        self._sqs_client = sqs_client
        self._lambda_client = lambda_client
        self.profile_name = None

    def client(self, service_name: str, region_name: str | None = None):
        if service_name == "s3":
            return self._s3_client
        if service_name == "sns":
            assert region_name == "us-west-2"
            return self._sns_client
        if service_name == "sqs":
            assert region_name == "us-west-2"
            return self._sqs_client if self._sqs_client is not None else object()
        if service_name == "lambda":
            assert region_name == "us-west-2"
            return self._lambda_client if self._lambda_client is not None else object()
        if service_name == "sts":
            return self._sts_client
        raise AssertionError(f"unexpected service: {service_name}")


def _fake_bucket_preparation_plan() -> bucket_lib.BucketPreparationPlan:
    return bucket_lib.BucketPreparationPlan(
        bucket="bucket",
        region="us-west-2",
        owning_account="111122223333",
        principals=("arn:aws:iam::123456789012:root",),
        sns_topic_arn=("arn:aws:sns:us-west-2:111122223333:quilt-bucket-notifications"),
        bucket_policy={"Version": "2012-10-17", "Statement": [{"Sid": "bucket"}]},
        sns_policy={"Version": "2012-10-17", "Statement": [{"Sid": "sns"}]},
        notification_configuration={"TopicConfigurations": [{"Id": "notification"}]},
        original_bucket_policy=None,
        original_sns_policy=None,
        original_notification_configuration={},
        topic_exists=False,
        bucket_policy_changed=True,
        sns_policy_changed=True,
        notification_configuration_changed=True,
        bucket_principals_before=("arn:aws:iam::867344438354:root",),
        bucket_principals_after=(
            "arn:aws:iam::867344438354:root",
            "arn:aws:iam::123456789012:root",
        ),
        sns_principals_before=("arn:aws:iam::867344438354:root",),
        sns_principals_after=(
            "arn:aws:iam::867344438354:root",
            "arn:aws:iam::123456789012:root",
        ),
    )


def _install_prepare_fakes(monkeypatch, plan: bucket_lib.BucketPreparationPlan) -> None:
    session = SimpleNamespace(client=lambda service_name, region_name=None: object())
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "resolve_bucket_session",
        lambda *args, **kwargs: (session, object(), "us-west-2", None),
    )
    monkeypatch.setattr(
        bucket_tool, "_get_session_account_id", lambda _session: "111122223333"
    )
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "build_bucket_preparation_plan",
        lambda *args, **kwargs: plan,
    )
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "resolve_catalog_context",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("prepare must not resolve or authenticate a catalog")
        ),
    )


def test_prepare_dry_run_prints_exact_documents_without_writes(
    monkeypatch, capsys
) -> None:
    plan = _fake_bucket_preparation_plan()
    _install_prepare_fakes(monkeypatch, plan)
    documents: list[dict[str, Any]] = []
    monkeypatch.setattr(
        bucket_tool,
        "_print_json",
        lambda _console, document: documents.append(dict(document)),
    )
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "apply_bucket_preparation",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("dry-run must not write AWS state")
        ),
    )

    result = bucket_tool.main(
        ["prepare", "bucket", "--control-account-id", "123456789012", "--dry-run"]
    )

    assert result == 0
    output = capsys.readouterr().out
    assert "Final bucket policy:" in output
    assert "Final SNS topic policy:" in output
    assert "Final bucket notification configuration:" in output
    assert documents == [
        plan.bucket_policy,
        plan.sns_policy,
        plan.notification_configuration,
    ]


def test_prepare_json_is_minimal_and_uses_no_catalog(monkeypatch, capsys) -> None:
    plan = _fake_bucket_preparation_plan()
    _install_prepare_fakes(monkeypatch, plan)
    applied: list[bucket_lib.BucketPreparationPlan] = []
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "apply_bucket_preparation",
        lambda candidate, **kwargs: applied.append(candidate),
    )

    result = bucket_tool.main(
        ["prepare", "bucket", "--control-account-id", "123456789012", "--json", "--yes"]
    )

    assert result == 0
    assert json.loads(capsys.readouterr().out) == {
        "bucket": "bucket",
        "region": "us-west-2",
        "owning_account": "111122223333",
        "principals": ["arn:aws:iam::123456789012:root"],
        # The requested principal plus the one accumulation kept, so the
        # operator's record states who can actually reach the bucket.
        "effective_principals": [
            "arn:aws:iam::123456789012:root",
            "arn:aws:iam::867344438354:root",
        ],
        "sns_topic_arn": (
            "arn:aws:sns:us-west-2:111122223333:quilt-bucket-notifications"
        ),
    }
    assert applied == [plan]


def test_prepare_json_profile_failure_keeps_stdout_clean(monkeypatch, capsys) -> None:
    seen: dict[str, Any] = {}

    def fail_resolve(*args, **kwargs):
        seen.update(kwargs)
        print("profile cannot access bucket", file=kwargs["output"])
        return None, None, "", "requested"

    monkeypatch.setattr(bucket_tool.bucket_lib, "resolve_bucket_session", fail_resolve)
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "resolve_catalog_context",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("prepare must not resolve a catalog")
        ),
    )

    result = bucket_tool.main(
        [
            "prepare",
            "bucket",
            "--profile",
            "requested",
            "--control-account-id",
            "123456789012",
            "--json",
            "--yes",
        ]
    )

    captured = capsys.readouterr()
    assert result == 1
    assert captured.out == ""
    assert "profile cannot access bucket" in captured.err
    assert seen["no_prompt"] is True
    assert seen["output"] is sys.stderr


def test_prepare_json_default_profile_fallback_keeps_json_stdout(
    monkeypatch, capsys
) -> None:
    from botocore.exceptions import ClientError

    plan = _fake_bucket_preparation_plan()

    class FakeS3:
        def __init__(self, profile: str) -> None:
            self.profile = profile

        def get_bucket_location(self, Bucket: str) -> dict[str, Any]:
            if self.profile == "prod":
                return {"LocationConstraint": "us-west-2"}
            raise ClientError(
                {"Error": {"Code": "AccessDenied", "Message": "denied"}},
                "GetBucketLocation",
            )

    class FallbackSession:
        available_profiles = ["prod"]

        def __init__(self, profile_name: str | None = None) -> None:
            self.profile_name = profile_name or ""

        def client(self, service: str, region_name: str | None = None):
            if service == "s3":
                return FakeS3(self.profile_name)
            if service in {"sns", "sqs", "lambda"}:
                assert region_name == "us-west-2"
                return object()
            raise AssertionError(f"unexpected service {service}")

    monkeypatch.setattr(bucket_tool.boto3, "Session", FallbackSession)
    monkeypatch.setattr(
        bucket_tool, "_get_session_account_id", lambda _session: "111122223333"
    )
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "build_bucket_preparation_plan",
        lambda *args, **kwargs: plan,
    )
    monkeypatch.setattr(
        bucket_tool.bucket_lib, "apply_bucket_preparation", lambda *args, **kwargs: None
    )
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "resolve_catalog_context",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("prepare must not resolve a catalog")
        ),
    )

    result = bucket_tool.main(
        [
            "prepare",
            "bucket",
            "--control-account-id",
            "123456789012",
            "--json",
            "--yes",
        ]
    )

    captured = capsys.readouterr()
    assert result == 0
    assert json.loads(captured.out) == plan.handoff()
    assert "Retrying with profile prod." in captured.err


def test_prepare_requires_control_account_principal_or_catalog(capsys) -> None:
    assert bucket_tool.main(["prepare", "bucket"]) == 1
    assert (
        "provide --control-account-id, --principal, or --catalog"
        in capsys.readouterr().err
    )


def _install_prepare_catalog_fakes(
    monkeypatch,
    plan: bucket_lib.BucketPreparationPlan,
    *,
    payload: dict[str, Any] | None,
    allow_auth: bool,
) -> tuple[list[str], list[str], list[str]]:
    """Wire prepare fakes plus a fake catalog; return (plan ids, auths, resolved)."""
    _install_prepare_fakes(monkeypatch, plan)
    control_ids: list[str] = []
    auth_calls: list[str] = []
    resolved: list[str] = []

    def build_plan(*args, **kwargs):
        control_ids.append(kwargs["control_account_id"])
        return plan

    monkeypatch.setattr(
        bucket_tool.bucket_lib, "build_bucket_preparation_plan", build_plan
    )

    def key_context(*args, **kwargs):
        if not allow_auth:
            raise AssertionError("cached stack metadata must not authenticate")
        auth_calls.append(kwargs.get("first"))
        return "the catalog's key context"

    catalog = SimpleNamespace(
        catalog_name="open.quiltdata.com", key_context=key_context
    )

    def resolve_catalog_context(catalog_arg, **kwargs):
        resolved.append(catalog_arg)
        return catalog

    monkeypatch.setattr(
        bucket_tool.stack_lib, "resolve_catalog_context", resolve_catalog_context
    )
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "load_stack_payload",
        lambda catalog_name: payload,
    )
    return control_ids, auth_calls, resolved


def test_prepare_catalog_uses_cached_stack_metadata(monkeypatch, capsys) -> None:
    plan = _fake_bucket_preparation_plan()
    control_ids, _auth_calls, resolved = _install_prepare_catalog_fakes(
        monkeypatch,
        plan,
        payload={"account_id": "123456789012"},
        allow_auth=False,
    )
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "apply_bucket_preparation",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("dry-run must not write AWS state")
        ),
    )

    result = bucket_tool.main(
        ["prepare", "bucket", "--catalog", "open.quiltdata.com", "--dry-run"]
    )

    assert result == 0
    assert resolved == ["open.quiltdata.com"]
    assert control_ids == ["123456789012"]
    assert (
        "Control account 123456789012 from cached stack metadata"
        in capsys.readouterr().err
    )


def test_prepare_catalog_falls_back_to_catalog_credentials(monkeypatch, capsys) -> None:
    plan = _fake_bucket_preparation_plan()
    control_ids, auth_calls, _resolved = _install_prepare_catalog_fakes(
        monkeypatch, plan, payload=None, allow_auth=True
    )

    def sts_account_id(context) -> str:
        assert context == "the catalog's key context"
        return "123456789012"

    monkeypatch.setattr("quiltx.auth.session.catalog_sts_account_id", sts_account_id)
    applied: list[bucket_lib.BucketPreparationPlan] = []
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "apply_bucket_preparation",
        lambda candidate, **kwargs: applied.append(candidate),
    )

    result = bucket_tool.main(
        ["prepare", "bucket", "--catalog", "open.quiltdata.com", "--json", "--yes"]
    )

    captured = capsys.readouterr()
    assert result == 0
    # The vend is the first credential, so a source it fails on is skipped.
    assert auth_calls == [_native.vend]
    assert control_ids == ["123456789012"]
    assert applied == [plan]
    assert json.loads(captured.out) == plan.handoff()
    assert (
        "Control account 123456789012 from registry-issued credentials for "
        "open.quiltdata.com" in captured.err
    )


def test_prepare_catalog_fails_when_the_registry_vends_nothing(
    monkeypatch, capsys
) -> None:
    """Issue #91: never fall back to the local AWS profile's account ID."""
    plan = _fake_bucket_preparation_plan()
    _control_ids, auth_calls, _resolved = _install_prepare_catalog_fakes(
        monkeypatch, plan, payload=None, allow_auth=True
    )

    def refuse(context) -> str:
        raise errors.ApiKeyRejected("the registry rejected the API key")

    monkeypatch.setattr("quiltx.auth.session.catalog_sts_account_id", refuse)
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "apply_bucket_preparation",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("must not write AWS state without a control account")
        ),
    )

    result = bucket_tool.main(
        ["prepare", "bucket", "--catalog", "open.quiltdata.com", "--json", "--yes"]
    )

    captured = capsys.readouterr()
    assert result == 1
    assert auth_calls == [_native.vend]
    assert "the registry rejected the API key" in captured.err
    assert "--control-account-id" in captured.err
    assert "Control account" not in captured.err


def test_prepare_catalog_hints_when_discovery_fails(monkeypatch, capsys) -> None:
    plan = _fake_bucket_preparation_plan()
    _install_prepare_catalog_fakes(monkeypatch, plan, payload=None, allow_auth=True)

    def no_registry(*args, **kwargs):
        raise errors.InvalidRegistryEndpoint("config.json names no registry")

    catalog = SimpleNamespace(
        catalog_name="open.quiltdata.com", key_context=no_registry
    )
    monkeypatch.setattr(
        bucket_tool.stack_lib, "resolve_catalog_context", lambda *a, **k: catalog
    )

    result = bucket_tool.main(
        ["prepare", "bucket", "--catalog", "open.quiltdata.com", "--json", "--yes"]
    )

    captured = capsys.readouterr()
    assert result == 1
    assert "config.json names no registry" in captured.err
    assert "--control-account-id" in captured.err


class FakeQuiltBucket:
    def __init__(self, uri: str) -> None:
        self.uri = uri

    def ls(self):
        return iter(["file.txt"])

    def search(self, query, limit=10):
        return [{"_source": {"key": "file.txt"}}]


def _fake_bucket_config(name: str) -> dict[str, Any]:
    """A BucketConfig payload covering every BucketUpdateInput field."""
    config: dict[str, Any] = {
        field: None for field in bucket_lib.BUCKET_UPDATE_INPUT_FIELDS
    }
    config.update(
        {
            "name": name,
            "lastIndexed": None,
            "title": name,
            "browsable": True,
            "relevanceScore": 0,
            "prefixes": [],
        }
    )
    return config


def _install_fake_graphql(
    monkeypatch,
    *,
    typename: str = "BucketUpdateSuccess",
    message: str | None = None,
    registered: bool = True,
    calls: list[tuple[str, dict[str, Any]]] | None = None,
    error: BaseException | None = None,
):
    """Stub the admin GraphQL transport used by the live-access probe."""

    def fake_graphql(query: str, variables):
        if calls is not None:
            calls.append((query, dict(variables)))
        if error is not None:
            raise error
        if "quiltxBucketConfig" in query:
            if not registered:
                return {"bucketConfig": None}
            return {"bucketConfig": _fake_bucket_config(str(variables["name"]))}
        payload: dict[str, Any] = {"__typename": typename}
        if message is not None:
            payload["message"] = message
        return {"bucketUpdate": payload}

    monkeypatch.setattr(bucket_lib, "_admin_graphql", fake_graphql)
    return fake_graphql


def _stub_verification(monkeypatch, result: int = 0) -> list[str]:
    """Record post-add verification calls instead of running them."""
    calls: list[str] = []

    def fake_verify(stack, bucket, **kwargs):
        calls.append(bucket)
        return result

    monkeypatch.setattr(
        bucket_tool, "_verify_bucket_registration_and_access", fake_verify
    )
    return calls


def _install_fake_quilt3(
    monkeypatch, *, get_result=None, listed=None, add_calls=None, graphql=True
):
    if graphql:
        _install_fake_graphql(monkeypatch)
    bucket_list = list(listed or [])
    if get_result is not None and listed is None:
        bucket_list.append(get_result)

    admin_buckets = SimpleNamespace()
    admin_buckets.get = lambda name: get_result
    admin_buckets.list = lambda: list(bucket_list)

    def add(**kwargs):
        if add_calls is not None:
            add_calls.append(kwargs)
        bucket = FakeBucket(
            kwargs["name"], kwargs["title"], kwargs.get("sns_notification_arn"), []
        )
        bucket_list.append(bucket)
        return bucket

    admin_buckets.add = add

    admin_module = ModuleType("quilt3.admin")
    admin_module.buckets = admin_buckets
    admin_module.policies = SimpleNamespace()
    admin_module.roles = SimpleNamespace()
    admin_module.sso_config = SimpleNamespace()
    admin_module.users = SimpleNamespace()
    quilt3_module = ModuleType("quilt3")
    quilt3_module.admin = admin_module
    quilt3_module.Bucket = FakeQuiltBucket
    monkeypatch.setitem(sys.modules, "quilt3", quilt3_module)
    monkeypatch.setitem(sys.modules, "quilt3.admin", admin_module)


def test_add_dry_run(monkeypatch, capsys) -> None:
    s3_client = _client("s3", region_name="us-west-2")
    s3_stubber = Stubber(s3_client)
    s3_stubber.add_response(
        "get_bucket_location",
        {"LocationConstraint": "us-west-2"},
        {"Bucket": "bucket"},
    )
    s3_stubber.add_response(
        "get_bucket_policy",
        {"Policy": json.dumps({"Version": "2012-10-17", "Statement": []})},
        {"Bucket": "bucket"},
    )
    s3_stubber.add_response(
        "get_bucket_notification_configuration",
        {"TopicConfigurations": []},
        {"Bucket": "bucket"},
    )
    s3_stubber.activate()

    sns_client = _client("sns", region_name="us-west-2")
    sns_stubber = Stubber(sns_client)
    sns_stubber.add_client_error(
        "get_topic_attributes",
        service_error_code="NotFound",
        expected_params={
            "TopicArn": (
                "arn:aws:sns:us-west-2:111122223333:quilt-bucket-notifications"
            )
        },
    )
    sns_stubber.activate()

    sts_client = _client("sts", region_name="us-west-2")
    sts_stubber = Stubber(sts_client)
    sts_stubber.add_response(
        "get_caller_identity",
        {
            "Account": "111122223333",
            "Arn": "arn:aws:iam::111122223333:user/test",
            "UserId": "test",
        },
        {},
    )
    sts_stubber.activate()

    session = FakeSession(s3_client, sns_client, sts_client)
    monkeypatch.setattr(bucket_tool.boto3, "Session", lambda profile_name=None: session)
    _install_stack_context(monkeypatch)
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "load_stack_payload",
        lambda catalog_name: {
            "account_id": "123456789012",
            "stack_name": "quilt-demo-stack",
            "region": "us-east-1",
            "outputs": [
                {
                    "OutputKey": "RegistryRoleARN",
                    "OutputValue": "arn:aws:iam::123456789012:role/quilt-registry",
                }
            ],
        },
    )
    _install_fake_quilt3(monkeypatch, get_result=None, add_calls=[])

    assert bucket_tool.main(["add", "bucket", "--dry-run"]) == 0
    captured = capsys.readouterr()
    assert "Bucket add dry-run" in captured.out
    assert "Resource" in captured.out
    assert "Account" in captured.out
    assert "Region" in captured.out
    assert "Source" in captured.out
    assert "demo" in captured.out
    assert "cached stack.json" in captured.out
    assert "s3://bucket" in captured.out
    assert "quilt-demo-stack" in captured.out
    assert "arn:aws:iam::123456789012:root" in captured.out
    assert "account root (default)" in captured.out
    assert "123456789012" in captured.out
    assert "111122223333" in captured.out
    assert "us-west-2" in captured.out
    assert "AWS profile <default>" in captured.out
    assert "create SNS topic" in captured.out
    assert "Final bucket policy:" in captured.out
    assert (
        "arn:aws:sns:us-west-2:111122223333:quilt-bucket-notifications" in captured.out
    )
    assert "Final SNS topic policy:" in captured.out
    assert "Final bucket notification configuration:" in captured.out

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    sts_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()
    sts_stubber.deactivate()


@pytest.mark.parametrize(
    ("extra_args", "expected_result"),
    [(["--dry-run"], 0), ([], 1)],
    ids=["dry-run", "declined"],
)
def test_add_force_does_not_remove_before_execution(
    monkeypatch, extra_args, expected_result
) -> None:
    calls: list[tuple[str, str]] = []
    buckets = SimpleNamespace(
        get=lambda name: FakeBucket(name, "Existing Title"),
        remove=lambda name: calls.append(("remove", name)),
        add=lambda **kwargs: calls.append(("add", kwargs["name"])),
    )
    stack = make_fake_catalog(
        "demo",
        payload={"account_id": "123456789012", "region": "us-east-1"},
        buckets=buckets,
    )
    session = SimpleNamespace(client=lambda service, region_name=None: object())
    plan = _fake_bucket_preparation_plan()

    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "resolve_catalog_context",
        lambda _catalog=None, **kwargs: stack,
    )
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "load_stack_payload",
        lambda catalog_name: {"account_id": "123456789012", "region": "us-east-1"},
    )
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "resolve_bucket_session",
        lambda *args, **kwargs: (session, object(), plan.region, None),
    )
    monkeypatch.setattr(
        bucket_tool, "_get_session_account_id", lambda _session: plan.owning_account
    )
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "build_bucket_preparation_plan",
        lambda *args, **kwargs: plan,
    )
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "apply_bucket_preparation",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("dry-run or declined confirmation must not apply")
        ),
    )
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")

    result = bucket_tool.main(["add", "bucket", "--force", "--no-test", *extra_args])

    assert result == expected_result
    assert calls == []


def test_add_already_registered_reapplies_plumbing(monkeypatch, capsys) -> None:
    """Already-registered bucket: reapply S3 policy / SNS / principals, but
    skip the catalog ``admin.buckets.add`` GraphQL call.

    The whole point of ``bucket add`` is to set up access. The catalog row
    existing doesn't mean the bucket policy / SNS / cross-account grants are
    in place, so we always (idempotently) apply those — only the GraphQL
    registration is skipped when already present.
    """
    s3_client, s3_stubber = _stub_s3_for_full_add()
    sns_client, sns_stubber, topic_arn = _stub_sns_for_existing_topic()
    sts_client, sts_stubber = _stub_sts_caller_identity()

    add_calls: list[dict[str, str]] = []
    _install_fake_quilt3(
        monkeypatch,
        get_result=FakeBucket("bucket", "Existing Title"),
        add_calls=add_calls,
    )
    monkeypatch.setattr(
        bucket_tool.boto3,
        "Session",
        lambda profile_name=None: FakeSession(s3_client, sns_client, sts_client),
    )
    _install_stack_context(monkeypatch)
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "load_stack_payload",
        lambda catalog_name: {
            "account_id": "123456789012",
            "outputs": [
                {
                    "OutputKey": "RegistryRoleARN",
                    "OutputValue": "arn:aws:iam::123456789012:role/quilt-registry",
                }
            ],
        },
    )
    monkeypatch.setattr(
        bucket_tool,
        "_verify_bucket_registration_and_access",
        lambda *args, **kwargs: 0,
    )

    assert bucket_tool.main(["add", "bucket", "--yes"]) == 0
    captured = capsys.readouterr()
    assert "already registered" in captured.out
    assert "reapplying access plumbing" in captured.out
    assert add_calls == []

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    sts_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()
    sts_stubber.deactivate()


def test_add_already_registered_skips_post_test_when_no_test_flag(monkeypatch) -> None:
    s3_client, s3_stubber = _stub_s3_for_full_add()
    sns_client, sns_stubber, topic_arn = _stub_sns_for_existing_topic()
    sts_client, sts_stubber = _stub_sts_caller_identity()

    _install_fake_quilt3(
        monkeypatch,
        get_result=FakeBucket("bucket", "Existing Title"),
        add_calls=[],
    )
    monkeypatch.setattr(
        bucket_tool.boto3,
        "Session",
        lambda profile_name=None: FakeSession(s3_client, sns_client, sts_client),
    )
    _install_stack_context(monkeypatch)
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "load_stack_payload",
        lambda catalog_name: {
            "account_id": "123456789012",
            "outputs": [
                {
                    "OutputKey": "RegistryRoleARN",
                    "OutputValue": "arn:aws:iam::123456789012:role/quilt-registry",
                }
            ],
        },
    )
    monkeypatch.setattr(
        bucket_tool,
        "_verify_bucket_registration_and_access",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("should not run")),
    )

    assert bucket_tool.main(["add", "bucket", "--yes", "--no-test"]) == 0

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    sts_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()
    sts_stubber.deactivate()


def test_add_no_preflight_registers_without_boto3(monkeypatch, capsys) -> None:
    add_calls: list[tuple[str, str | None]] = []
    verify_calls: list[str] = []
    _install_fake_quilt3(monkeypatch, get_result=None, add_calls=[])
    _install_stack_context(monkeypatch)
    monkeypatch.setattr(
        bucket_tool.boto3,
        "Session",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("boto3 should not be used")
        ),
    )

    def fake_verify(stack, bucket, **kwargs):
        verify_calls.append(bucket)
        return 0

    monkeypatch.setattr(
        bucket_tool, "_verify_bucket_registration_and_access", fake_verify
    )

    def fake_add_without_preflight(stack, bucket, *, title=None):
        add_calls.append((bucket, title))
        return AddBucketResult(bucket, title or bucket, "", False)

    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "add_bucket_without_preflight",
        fake_add_without_preflight,
    )

    assert bucket_tool.main(["add", "bucket", "--yes", "--no-preflight"]) == 0
    captured = capsys.readouterr()
    assert "via GraphQL only" in captured.out
    assert "local AWS preflight/setup skipped" in captured.out
    assert add_calls == [("bucket", "bucket")]
    # Issue #92: the cross-account path verifies, it does not just suggest it.
    assert verify_calls == ["bucket"]


def test_add_no_preflight_env_var(monkeypatch) -> None:
    add_calls: list[str] = []
    _install_fake_quilt3(monkeypatch, get_result=None, add_calls=[])
    _install_stack_context(monkeypatch)
    _stub_verification(monkeypatch)
    monkeypatch.setenv("QUILTX_NO_PREFLIGHT", "1")
    monkeypatch.setattr(
        bucket_tool.boto3,
        "Session",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("boto3 should not be used")
        ),
    )

    def fake_add_without_preflight(stack, bucket, *, title=None):
        add_calls.append(bucket)
        return AddBucketResult(bucket, title or bucket, "", False)

    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "add_bucket_without_preflight",
        fake_add_without_preflight,
    )

    assert bucket_tool.main(["add", "bucket", "--yes"]) == 0
    assert add_calls == ["bucket"]


def test_add_no_preflight_no_prompt_does_not_require_yes(monkeypatch) -> None:
    _install_fake_quilt3(monkeypatch, get_result=None, add_calls=[])
    _install_stack_context(monkeypatch)
    _stub_verification(monkeypatch)
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "add_bucket_without_preflight",
        lambda stack, bucket, *, title=None: AddBucketResult(
            bucket, title or bucket, "", False
        ),
    )

    assert bucket_tool.main(["add", "bucket", "--no-preflight", "--no-prompt"]) == 0


def test_add_no_preflight_force_removes_then_adds(monkeypatch) -> None:
    calls: list[tuple[str, str]] = []
    _install_stack_context(monkeypatch)
    _stub_verification(monkeypatch)

    buckets = SimpleNamespace()
    buckets.get = lambda name: FakeBucket(name, "Existing")
    buckets.remove = lambda name: calls.append(("remove", name))
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "resolve_catalog_context",
        lambda _catalog=None, **kw: make_fake_catalog("demo", buckets=buckets),
    )

    def fake_add_without_preflight(stack, bucket, *, title=None):
        calls.append(("add", bucket))
        return AddBucketResult(bucket, title or bucket, "", False)

    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "add_bucket_without_preflight",
        fake_add_without_preflight,
    )

    assert (
        bucket_tool.main(["add", "bucket", "--yes", "--no-preflight", "--force"]) == 0
    )
    assert calls == [("remove", "bucket"), ("add", "bucket")]


@pytest.mark.parametrize(
    ("typename", "message", "expected"),
    [
        (
            "BucketDoesNotExist",
            "",
            "The stack cannot access this bucket",
        ),
        (
            "InsufficientPermissions",
            "missing s3:ListBucket",
            "missing s3:ListBucket",
        ),
        ("NotificationConfigurationError", "", "NotificationConfigurationError"),
        ("NotificationTopicNotFound", "", "NotificationTopicNotFound"),
        ("SnsInvalid", "", "SnsInvalid"),
        ("SubscriptionInvalid", "", "SubscriptionInvalid"),
        (
            "BucketFileExtensionsToIndexInvalid",
            "",
            "BucketFileExtensionsToIndexInvalid",
        ),
        (
            "BucketIndexContentBytesInvalid",
            "",
            "BucketIndexContentBytesInvalid",
        ),
    ],
)
def test_bucket_add_union_error_messages(typename, message, expected) -> None:
    result = SimpleNamespace(typename__=typename, message=message)

    assert expected in bucket_lib._bucket_add_error_message(result, typename)


def _stub_s3_for_full_add():
    """S3 stubs for planning, revalidation, and applying a registered bucket."""
    s3_client = _client("s3", region_name="us-west-2")
    s3_stubber = Stubber(s3_client)
    topic_arn = "arn:aws:sns:us-west-2:111122223333:quilt-bucket-notifications"
    bucket_policy = {"Version": "2012-10-17", "Statement": []}
    notifications = {
        "TopicConfigurations": [
            {
                "Id": "QuiltBucketNotifications",
                "TopicArn": topic_arn,
                "Events": ["s3:ObjectCreated:*", "s3:ObjectRemoved:*"],
            }
        ]
    }
    final_policy = bucket_lib.merge_bucket_policy(
        bucket_policy,
        bucket_lib.build_quilt_policy_statement("bucket", "123456789012"),
    )
    s3_stubber.add_response(
        "get_bucket_location",
        {"LocationConstraint": "us-west-2"},
        {"Bucket": "bucket"},
    )
    for _ in range(2):
        s3_stubber.add_response(
            "get_bucket_policy",
            {"Policy": json.dumps(bucket_policy)},
            {"Bucket": "bucket"},
        )
        s3_stubber.add_response(
            "get_bucket_notification_configuration",
            notifications,
            {"Bucket": "bucket"},
        )
    # Recheck immediately before the bucket-policy write.
    s3_stubber.add_response(
        "get_bucket_policy",
        {"Policy": json.dumps(bucket_policy)},
        {"Bucket": "bucket"},
    )
    s3_stubber.add_response(
        "put_bucket_policy",
        {},
        {"Bucket": "bucket", "Policy": json.dumps(final_policy)},
    )
    s3_stubber.activate()
    return s3_client, s3_stubber


def _stub_sns_for_existing_topic():
    sns_client = _client("sns", region_name="us-west-2")
    sns_stubber = Stubber(sns_client)
    topic_arn = "arn:aws:sns:us-west-2:111122223333:quilt-bucket-notifications"
    final_policy = bucket_lib.build_sns_topic_policy(
        None,
        "bucket",
        topic_arn,
        "111122223333",
        ["arn:aws:iam::123456789012:root"],
    )
    for _ in range(3):
        sns_stubber.add_response(
            "get_topic_attributes",
            {"Attributes": {}},
            {"TopicArn": topic_arn},
        )
    sns_stubber.add_response(
        "set_topic_attributes",
        {},
        {
            "TopicArn": topic_arn,
            "AttributeName": "Policy",
            "AttributeValue": json.dumps(final_policy),
        },
    )
    sns_stubber.activate()
    return sns_client, sns_stubber, topic_arn


def _stub_sts_caller_identity():
    sts_client = _client("sts")
    sts_stubber = Stubber(sts_client)
    sts_stubber.add_response(
        "get_caller_identity",
        {
            "Account": "111122223333",
            "Arn": "arn:aws:iam::111122223333:user/test",
            "UserId": "test",
        },
        {},
    )
    sts_stubber.activate()
    return sts_client, sts_stubber


def test_add_no_config(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "resolve_catalog_context",
        lambda _catalog=None, **kw: (_ for _ in ()).throw(
            ValueError("No Quilt catalog configured")
        ),
    )

    assert bucket_tool.main(["add", "bucket", "--dry-run"]) == 1
    captured = capsys.readouterr()
    assert "No Quilt catalog configured" in captured.err


def test_add_no_stack_cache_auto_discovers(monkeypatch, capsys) -> None:
    """When no cached stack payload exists, _ensure_stack_payload auto-discovers."""
    call_count = {"n": 0}

    def _load_stack_payload(catalog_name):
        call_count["n"] += 1
        if call_count["n"] <= 1:
            return None  # first call: no cache
        return {
            "account_id": "123456789012",
            "stack_name": "quilt",
            "region": "us-east-1",
            "outputs": [],
        }

    _install_stack_context(monkeypatch)
    monkeypatch.setattr(
        bucket_tool.stack_lib, "load_stack_payload", _load_stack_payload
    )
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "fetch_catalog_config",
        lambda url: {"region": "us-east-1"},
    )
    monkeypatch.setattr(
        bucket_tool.stack_lib, "fetch_region", lambda ctx, cc: "us-east-1"
    )
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "find_matching_stack",
        lambda stack, region: {
            "StackName": "quilt",
            "StackId": "arn:aws:cloudformation:us-east-1:123456789012:stack/quilt/abc",
        },
    )
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "list_log_group_resources",
        lambda stack, name, region: [],
    )
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "list_ecs_resources",
        lambda stack, name, region: [],
    )
    monkeypatch.setattr(
        bucket_tool.stack_lib, "write_stack_payload", lambda *a, **kw: None
    )

    # Should fail later (no S3 stub), but NOT with the missing-payload guidance.
    assert bucket_tool.main(["add", "bucket", "--dry-run"]) == 1
    captured = capsys.readouterr()
    assert "quiltx catalog stack" not in captured.err
    assert "Discovering stack" in captured.out


def test_add_rejects_unrelated_existing_sns(monkeypatch, capsys) -> None:
    s3_client = _client("s3", region_name="us-west-2")
    s3_stubber = Stubber(s3_client)
    s3_stubber.add_response(
        "get_bucket_location",
        {"LocationConstraint": "us-west-2"},
        {"Bucket": "bucket"},
    )
    s3_stubber.add_response(
        "get_bucket_policy",
        {"Policy": json.dumps({"Version": "2012-10-17", "Statement": []})},
        {"Bucket": "bucket"},
    )
    s3_stubber.add_response(
        "get_bucket_notification_configuration",
        {
            "TopicConfigurations": [
                {
                    "Id": "existing",
                    "TopicArn": "arn:aws:sns:us-west-2:111122223333:existing",
                    "Events": ["s3:ObjectCreated:*"],
                }
            ]
        },
        {"Bucket": "bucket"},
    )
    s3_stubber.activate()

    sns_client = _client("sns", region_name="us-west-2")
    sns_stubber = Stubber(sns_client)
    sns_stubber.activate()

    sts_client = _client("sts")
    sts_stubber = Stubber(sts_client)
    sts_stubber.add_response(
        "get_caller_identity",
        {
            "Account": "111122223333",
            "Arn": "arn:aws:iam::111122223333:user/test",
            "UserId": "test",
        },
        {},
    )
    sts_stubber.activate()

    add_calls: list[dict[str, str]] = []
    _install_fake_quilt3(monkeypatch, add_calls=add_calls)
    monkeypatch.setattr(
        bucket_tool.boto3,
        "Session",
        lambda profile_name=None: FakeSession(s3_client, sns_client, sts_client),
    )
    _install_stack_context(monkeypatch)
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "load_stack_payload",
        lambda catalog_name: {
            "account_id": "123456789012",
            "outputs": [
                {
                    "OutputKey": "RegistryRoleARN",
                    "OutputValue": "arn:aws:iam::123456789012:role/quilt-registry",
                }
            ],
        },
    )

    assert bucket_tool.main(["add", "bucket", "--title", "Demo Bucket", "--yes"]) == 1
    assert "overlaps Quilt's unfiltered" in capsys.readouterr().err
    assert add_calls == []

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    sts_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()
    sts_stubber.deactivate()


def test_add_creates_sns(monkeypatch) -> None:
    topic_arn = "arn:aws:sns:us-west-2:111122223333:quilt-bucket-notifications"
    bucket_policy = {"Version": "2012-10-17", "Statement": []}
    final_bucket_policy = bucket_lib.merge_bucket_policy(
        bucket_policy,
        bucket_lib.build_quilt_policy_statement("bucket", "123456789012"),
    )
    final_notifications = bucket_lib.build_bucket_notification_configuration(
        {}, topic_arn
    )
    final_sns_policy = bucket_lib.build_sns_topic_policy(
        None,
        "bucket",
        topic_arn,
        "111122223333",
        ["arn:aws:iam::123456789012:root"],
    )

    s3_client = _client("s3", region_name="us-west-2")
    s3_stubber = Stubber(s3_client)
    s3_stubber.add_response(
        "get_bucket_location",
        {"LocationConstraint": "us-west-2"},
        {"Bucket": "bucket"},
    )
    for _ in range(2):
        s3_stubber.add_response(
            "get_bucket_policy",
            {"Policy": json.dumps(bucket_policy)},
            {"Bucket": "bucket"},
        )
        s3_stubber.add_response(
            "get_bucket_notification_configuration", {}, {"Bucket": "bucket"}
        )
    # Recheck immediately before each write.
    s3_stubber.add_response(
        "get_bucket_policy",
        {"Policy": json.dumps(bucket_policy)},
        {"Bucket": "bucket"},
    )
    s3_stubber.add_response(
        "put_bucket_policy",
        {},
        {"Bucket": "bucket", "Policy": json.dumps(final_bucket_policy)},
    )
    s3_stubber.add_response(
        "get_bucket_notification_configuration", {}, {"Bucket": "bucket"}
    )
    s3_stubber.add_response(
        "put_bucket_notification_configuration",
        {},
        {"Bucket": "bucket", "NotificationConfiguration": final_notifications},
    )
    s3_stubber.activate()

    sns_client = _client("sns", region_name="us-west-2")
    sns_stubber = Stubber(sns_client)
    for _ in range(2):
        sns_stubber.add_client_error(
            "get_topic_attributes",
            service_error_code="NotFound",
            expected_params={"TopicArn": topic_arn},
        )
    sns_stubber.add_response(
        "create_topic",
        {"TopicArn": topic_arn},
        {"Name": "quilt-bucket-notifications"},
    )
    # Recheck the just-created topic still carries only the default owner policy.
    sns_stubber.add_response(
        "get_topic_attributes",
        {
            "Attributes": {
                "Policy": json.dumps(
                    bucket_lib._build_default_sns_owner_policy(
                        topic_arn, "111122223333"
                    )
                )
            }
        },
        {"TopicArn": topic_arn},
    )
    sns_stubber.add_response(
        "set_topic_attributes",
        {},
        {
            "TopicArn": topic_arn,
            "AttributeName": "Policy",
            "AttributeValue": json.dumps(final_sns_policy),
        },
    )
    sns_stubber.activate()

    sts_client = _client("sts")
    sts_stubber = Stubber(sts_client)
    sts_stubber.add_response(
        "get_caller_identity",
        {
            "Account": "111122223333",
            "Arn": "arn:aws:iam::111122223333:user/test",
            "UserId": "test",
        },
        {},
    )
    sts_stubber.activate()

    add_calls: list[dict[str, str]] = []
    _install_fake_quilt3(monkeypatch, add_calls=add_calls)
    monkeypatch.setattr(
        bucket_tool.boto3,
        "Session",
        lambda profile_name=None: FakeSession(s3_client, sns_client, sts_client),
    )
    _install_stack_context(monkeypatch)
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "load_stack_payload",
        lambda catalog_name: {
            "account_id": "123456789012",
            "outputs": [
                {
                    "OutputKey": "RegistryRoleARN",
                    "OutputValue": "arn:aws:iam::123456789012:role/quilt-registry",
                }
            ],
        },
    )

    assert bucket_tool.main(["add", "bucket", "--yes"]) == 0
    assert add_calls == [
        {
            "name": "bucket",
            "title": "bucket",
            "sns_notification_arn": topic_arn,
        }
    ]

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    sts_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()
    sts_stubber.deactivate()


def test_list(monkeypatch, capsys) -> None:
    _install_stack_context(monkeypatch)
    _install_fake_quilt3(
        monkeypatch,
        listed=[
            FakeBucket(
                "bucket-a",
                "Bucket A",
                "arn:aws:sns:us-east-1:123:topic",
                ["prefix/a", "prefix/b"],
            )
        ],
    )

    assert bucket_tool.main(["list"]) == 0
    captured = capsys.readouterr()
    assert "bucket-a" in captured.out
    assert "Bucket A" in captured.out


def test_test_checks_registration_and_read_access(monkeypatch, capsys) -> None:
    _install_stack_context(monkeypatch)
    _install_fake_quilt3(
        monkeypatch,
        listed=[FakeBucket("bucket-a", "Bucket A")],
    )

    assert bucket_tool.main(["test", "bucket-a"]) == 0
    captured = capsys.readouterr()
    assert "OK: bucket-a is registered in Quilt as Bucket A" in captured.out
    assert "OK: catalog stack has live access" in captured.out
    assert "OK: search index is populated" in captured.out


def test_test_fails_when_bucket_not_registered(monkeypatch, capsys) -> None:
    _install_stack_context(monkeypatch)
    _install_fake_quilt3(monkeypatch, listed=[FakeBucket("other", "Other")])
    monkeypatch.setattr(bucket_tool, "_control_context", lambda stack: (None, None))

    assert bucket_tool.main(["test", "bucket-a"]) == 1
    captured = capsys.readouterr()
    assert "bucket-a is not registered in Quilt" in captured.err
    assert "--pre-registration" in captured.err


# ------------------------------------------------------------------------
# Live access verification (issue #87) and where it is wired (issue #92)
# ------------------------------------------------------------------------


def _install_index_probe(monkeypatch, *, results: int | None, error: str | None = None):
    monkeypatch.setattr(
        bucket_tool,
        "_probe_search_index",
        lambda bucket_name, **kwargs: (results, error),
    )


def test_probe_bucket_access_resubmits_the_current_config_unchanged(
    monkeypatch,
) -> None:
    """The live probe must not rewrite configuration while re-validating."""
    calls: list[tuple[str, dict[str, Any]]] = []
    _install_fake_graphql(monkeypatch, calls=calls)

    probe = bucket_lib.probe_bucket_access(make_fake_catalog(), "bucket-a")

    assert probe.ok
    assert probe.capability == "bucket metadata, listing, and object read"
    query, variables = calls[-1]
    assert "bucketUpdate" in query
    expected = _fake_bucket_config("bucket-a")
    assert variables["input"] == {
        field: expected[field] for field in bucket_lib.BUCKET_UPDATE_INPUT_FIELDS
    }


@pytest.mark.parametrize(
    ("typename", "message", "capability"),
    [
        (
            "InsufficientPermissions",
            "s3:ListBucket denied for arn:aws:iam::123456789012:role/registry",
            "S3 read access (ListBucket / GetObject)",
        ),
        (
            "NotificationConfigurationError",
            None,
            "bucket notification configuration",
        ),
        ("NotificationTopicNotFound", None, "SNS notification topic"),
    ],
)
def test_probe_bucket_access_reports_the_failed_capability(
    monkeypatch, typename, message, capability
) -> None:
    _install_fake_graphql(monkeypatch, typename=typename, message=message)

    probe = bucket_lib.probe_bucket_access(make_fake_catalog(), "bucket-a")

    assert probe.failed
    assert probe.capability == capability
    assert typename in probe.detail
    if message:
        assert message in probe.detail


def test_probe_bucket_access_unavailable_when_catalog_cannot_answer(
    monkeypatch,
) -> None:
    _install_fake_graphql(monkeypatch, error=RuntimeError("Cannot query field"))

    probe = bucket_lib.probe_bucket_access(make_fake_catalog(), "bucket-a")

    assert probe.unavailable
    assert "Cannot query field" in probe.detail


def test_probe_bucket_access_reports_unregistered_bucket(monkeypatch) -> None:
    _install_fake_graphql(monkeypatch, registered=False)

    probe = bucket_lib.probe_bucket_access(make_fake_catalog(), "bucket-a")

    assert probe.failed
    assert probe.capability == "catalog registration"


def test_test_passes_for_empty_bucket_with_no_index_entries(
    monkeypatch, capsys
) -> None:
    """Issue #87: a valid empty bucket passes; an empty index is not a failure."""
    _install_stack_context(monkeypatch)
    _install_fake_quilt3(monkeypatch, listed=[FakeBucket("bucket-a", "Bucket A")])
    _install_index_probe(
        monkeypatch, results=None, error="search index returned 0 results after ~60s"
    )

    assert bucket_tool.main(["test", "bucket-a"]) == 0
    captured = capsys.readouterr()
    assert "OK: catalog stack has live access" in captured.out
    assert "WARNING: search index has no entries" in captured.err
    assert "--require-index" in captured.err


def test_test_require_index_treats_empty_index_as_failure(monkeypatch, capsys) -> None:
    _install_stack_context(monkeypatch)
    _install_fake_quilt3(monkeypatch, listed=[FakeBucket("bucket-a", "Bucket A")])
    _install_index_probe(monkeypatch, results=None, error="0 results")
    monkeypatch.setattr(
        bucket_tool, "_control_context", lambda stack: ("123456789012", None)
    )

    assert bucket_tool.main(["test", "bucket-a", "--require-index"]) == 1
    captured = capsys.readouterr()
    assert "failed at search index probe" in captured.err
    assert "failed capability: notification/index wiring" in captured.err


def test_test_fails_on_revoked_access_despite_stale_index(monkeypatch, capsys) -> None:
    """Issue #87: a stale index entry must not mask revoked live access."""
    _install_stack_context(monkeypatch)
    _install_fake_quilt3(monkeypatch, listed=[FakeBucket("bucket-a", "Bucket A")])
    _install_fake_graphql(
        monkeypatch,
        typename="InsufficientPermissions",
        message="s3:ListBucket denied",
    )
    _install_index_probe(monkeypatch, results=5)
    monkeypatch.setattr(
        bucket_tool,
        "_control_context",
        lambda stack: ("123456789012", "arn:aws:iam::123456789012:role/quilt-registry"),
    )

    assert bucket_tool.main(["test", "bucket-a"]) == 1
    captured = capsys.readouterr()
    assert "failed at live access probe" in captured.err
    assert "failed capability: S3 read access" in captured.err
    assert "s3:ListBucket denied" in captured.err
    # Issue #92: the lines that identify a wrong-account grant are populated.
    assert "Quilt control account: 123456789012" in captured.err
    assert "arn:aws:iam::123456789012:role/quilt-registry" in captured.err
    assert "OK: search index" not in captured.out


def test_test_falls_back_to_index_when_probe_unavailable(monkeypatch, capsys) -> None:
    _install_stack_context(monkeypatch)
    _install_fake_quilt3(monkeypatch, listed=[FakeBucket("bucket-a", "Bucket A")])
    _install_fake_graphql(monkeypatch, error=RuntimeError("unknown field bucketUpdate"))
    _install_index_probe(monkeypatch, results=1)

    assert bucket_tool.main(["test", "bucket-a"]) == 0
    captured = capsys.readouterr()
    assert "SKIPPED: live access probe unavailable" in captured.out
    assert "OK: search index is populated" in captured.out


def test_test_unavailable_probe_keeps_index_failure_fatal(monkeypatch, capsys) -> None:
    _install_stack_context(monkeypatch)
    _install_fake_quilt3(monkeypatch, listed=[FakeBucket("bucket-a", "Bucket A")])
    _install_fake_graphql(monkeypatch, error=RuntimeError("unknown field bucketUpdate"))
    _install_index_probe(monkeypatch, results=None, error="0 results")
    monkeypatch.setattr(bucket_tool, "_control_context", lambda stack: (None, None))

    assert bucket_tool.main(["test", "bucket-a"]) == 1
    assert "failed at search index probe" in capsys.readouterr().err


def test_test_live_probe_can_be_disabled_by_env(monkeypatch, capsys) -> None:
    _install_stack_context(monkeypatch)
    _install_fake_quilt3(monkeypatch, listed=[FakeBucket("bucket-a", "Bucket A")])
    _install_fake_graphql(
        monkeypatch,
        error=AssertionError("QUILTX_NO_LIVE_PROBE must skip the mutation"),
    )
    _install_index_probe(monkeypatch, results=1)
    monkeypatch.setenv("QUILTX_NO_LIVE_PROBE", "1")

    assert bucket_tool.main(["test", "bucket-a"]) == 0
    assert "QUILTX_NO_LIVE_PROBE" in capsys.readouterr().out


def test_probe_search_index_retries_before_giving_up(monkeypatch) -> None:
    """Issue #87: indexing delay is retried, then reported as a delay."""
    attempts: list[int] = []

    class _SlowBucket:
        def search(self, _query, limit=10):
            attempts.append(1)
            return [] if len(attempts) < 3 else [{"_source": {}}]

    monkeypatch.setattr("quiltx.quilt3_facade.make_bucket", lambda _uri: _SlowBucket())
    monkeypatch.setattr("time.sleep", lambda _seconds: None)

    assert bucket_tool._probe_search_index("bucket-a", delay=0) == (1, None)
    assert len(attempts) == 3


def test_probe_search_index_reports_indexing_delay(monkeypatch) -> None:
    class _EmptyBucket:
        def search(self, _query, limit=10):
            return []

    monkeypatch.setattr("quiltx.quilt3_facade.make_bucket", lambda _uri: _EmptyBucket())

    count, error = bucket_tool._probe_search_index("bucket-a", attempts=2, delay=0)
    assert count is None
    assert error is not None and "0 results" in error


def test_add_no_preflight_verification_failure_exits_nonzero(
    monkeypatch, capsys
) -> None:
    """Issue #92: --no-preflight cannot return 0 for an unreadable bucket."""
    _install_stack_context(monkeypatch)
    _install_fake_quilt3(
        monkeypatch,
        get_result=None,
        listed=[FakeBucket("bucket-a", "Bucket A")],
        add_calls=[],
    )
    _install_fake_graphql(
        monkeypatch, typename="InsufficientPermissions", message="s3:GetObject denied"
    )
    _install_index_probe(monkeypatch, results=1)
    monkeypatch.setattr(
        bucket_tool, "_control_context", lambda stack: ("123456789012", None)
    )
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "add_bucket_without_preflight",
        lambda stack, bucket, *, title=None: AddBucketResult(
            bucket, title or bucket, "", False
        ),
    )

    assert bucket_tool.main(["add", "bucket-a", "--no-preflight"]) == 1
    captured = capsys.readouterr()
    assert "Registered bucket bucket-a" in captured.out
    assert "failed at live access probe" in captured.err


def test_add_no_preflight_no_test_skips_verification(monkeypatch, capsys) -> None:
    _install_stack_context(monkeypatch)
    _install_fake_quilt3(monkeypatch, get_result=None, add_calls=[])
    monkeypatch.setattr(
        bucket_tool,
        "_verify_bucket_registration_and_access",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("--no-test must skip verification")
        ),
    )
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "add_bucket_without_preflight",
        lambda stack, bucket, *, title=None: AddBucketResult(
            bucket, title or bucket, "", False
        ),
    )

    assert bucket_tool.main(["add", "bucket-a", "--no-preflight", "--no-test"]) == 0
    assert "quiltx bucket test bucket-a" in capsys.readouterr().out


def test_add_no_preflight_verifies_already_registered_bucket(monkeypatch) -> None:
    """An existing catalog row does not prove the stack can read the bucket."""
    _install_stack_context(monkeypatch)
    _install_fake_quilt3(
        monkeypatch, get_result=FakeBucket("bucket-a", "Bucket A"), add_calls=[]
    )
    verify_calls = _stub_verification(monkeypatch)
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "add_bucket_without_preflight",
        lambda stack, bucket, *, title=None: (_ for _ in ()).throw(
            AssertionError("registered bucket must not be re-added")
        ),
    )

    assert bucket_tool.main(["add", "bucket-a", "--no-preflight"]) == 0
    assert verify_calls == ["bucket-a"]


def test_build_parser_uses_bucket_prog() -> None:
    parser = bucket_tool.build_parser()
    assert parser.prog == "quiltx bucket"
    help_text = parser.format_help()
    assert "actions:" in help_text
    assert "ACTION" in help_text
    assert "{add,list,test}" not in help_text
    with contextlib.suppress(SystemExit):
        parser.parse_args(["add", "--help"])


def test_confirm_bucket_add_renders_existing_topic_context(monkeypatch, capsys) -> None:
    monkeypatch.setattr("builtins.input", lambda _prompt: "y")
    plan = replace(_fake_bucket_preparation_plan(), topic_exists=True)

    assert bucket_tool._confirm_bucket_add(
        "demo",
        "https://demo.example.com",
        "quilt-demo-stack",
        "123456789012",
        ["arn:aws:iam::123456789012:role/quilt-registry"],
        "--principal",
        "us-east-1",
        "open",
        plan,
    )

    captured = capsys.readouterr()
    assert "Bucket add confirmation" in captured.out
    assert "arn:aws:iam::123456789012:role/quilt-registry" in captured.out
    assert "--principal" in captured.out
    assert "s3://bucket" in captured.out
    assert "reuse quiltx SNS topic" in captured.out
    assert "quilt-bucket-notifications" in captured.out
    assert "AWS profile open" in captured.out


def test_confirm_bucket_add_renders_planned_topic_creation(monkeypatch, capsys) -> None:
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")
    plan = _fake_bucket_preparation_plan()

    assert not bucket_tool._confirm_bucket_add(
        "demo",
        "https://demo.example.com",
        None,
        "123456789012",
        list(plan.principals),
        "account root (default)",
        "us-east-1",
        None,
        plan,
    )

    output = capsys.readouterr().out
    assert "create SNS topic" in output
    assert plan.sns_topic_arn in output
    assert "reuse existing SNS topic" not in output


def test_sns_topic_source_labels_known_topic_names() -> None:
    assert (
        bucket_tool._sns_topic_source(
            "bucket",
            "arn:aws:sns:us-east-1:123456789012:quilt-bucket-notifications",
        )
        == "reuse quiltx SNS topic"
    )
    assert (
        bucket_tool._sns_topic_source(
            "bucket",
            "arn:aws:sns:us-east-1:123456789012:bucket-QuiltNotifications-abc",
        )
        == "reuse Quilt SNS topic"
    )
    assert (
        bucket_tool._sns_topic_source(
            "bucket",
            "arn:aws:sns:us-east-1:123456789012:custom-topic",
        )
        == "reuse existing SNS topic"
    )


# -- Tests for high-level add_bucket() API --


def _stub_stack_and_config(monkeypatch, *, payload=None):
    """Build a stack fixture for add_bucket tests."""
    return bucket_tool.stack_lib.Catalog(
        catalog_name="demo",
        catalog_url="https://demo.example.com",
        source="global-config",
        auth_required=False,
    )


def _default_stack_payload() -> dict[str, object]:
    return {
        "account_id": "123456789012",
        "outputs": [
            {
                "OutputKey": "RegistryRoleARN",
                "OutputValue": "arn:aws:iam::123456789012:role/quilt-registry",
            }
        ],
    }


def _stack_for_add_bucket(
    monkeypatch, *, payload: dict[str, object] | None = None
) -> Any:
    stack = _stub_stack_and_config(monkeypatch)
    monkeypatch.setattr(
        type(stack),
        "payload",
        property(
            lambda _stack: _default_stack_payload() if payload is None else payload
        ),
    )
    return stack


def _install_add_bucket_preparation_fakes(
    monkeypatch, plan: bucket_lib.BucketPreparationPlan
) -> list[bucket_lib.BucketPreparationPlan]:
    s3_client = object()
    sns_client = object()
    sts_client = SimpleNamespace(
        get_caller_identity=lambda: {"Account": plan.owning_account}
    )
    session = FakeSession(s3_client, sns_client, sts_client)
    applied: list[bucket_lib.BucketPreparationPlan] = []

    monkeypatch.setattr(boto3, "Session", lambda profile_name=None: session)
    monkeypatch.setattr(
        bucket_lib, "get_bucket_region", lambda bucket, *, s3_client: plan.region
    )
    monkeypatch.setattr(
        bucket_lib,
        "build_bucket_preparation_plan",
        lambda *args, **kwargs: plan,
    )
    monkeypatch.setattr(
        bucket_lib,
        "apply_bucket_preparation",
        lambda candidate, **kwargs: applied.append(candidate),
    )
    return applied


def test_add_bucket_already_registered_still_prepares(monkeypatch) -> None:
    plan = _fake_bucket_preparation_plan()
    applied = _install_add_bucket_preparation_fakes(monkeypatch, plan)
    stack = _stack_for_add_bucket(monkeypatch)
    add_calls: list[dict[str, str]] = []
    _install_fake_quilt3(
        monkeypatch,
        get_result=FakeBucket("bucket", "My Bucket"),
        add_calls=add_calls,
    )

    result = add_bucket(stack, "bucket")

    assert result == AddBucketResult(
        bucket="bucket",
        title="My Bucket",
        sns_topic_arn=plan.sns_topic_arn,
        already_registered=True,
    )
    assert applied == [plan]
    assert add_calls == []


def test_add_bucket_creates_new(monkeypatch) -> None:
    topic_arn = "arn:aws:sns:us-west-2:111122223333:quilt-bucket-notifications"
    bucket_policy = {"Version": "2012-10-17", "Statement": []}
    final_bucket_policy = bucket_lib.merge_bucket_policy(
        bucket_policy,
        bucket_lib.build_quilt_policy_statement("bucket", "123456789012"),
    )
    final_notifications = bucket_lib.build_bucket_notification_configuration(
        {}, topic_arn
    )
    final_sns_policy = bucket_lib.build_sns_topic_policy(
        None,
        "bucket",
        topic_arn,
        "111122223333",
        ["arn:aws:iam::123456789012:root"],
    )

    s3_client = _client("s3", region_name="us-west-2")
    s3_stubber = Stubber(s3_client)
    s3_stubber.add_response(
        "get_bucket_location",
        {"LocationConstraint": "us-west-2"},
        {"Bucket": "bucket"},
    )
    for _ in range(2):
        s3_stubber.add_response(
            "get_bucket_policy",
            {"Policy": json.dumps(bucket_policy)},
            {"Bucket": "bucket"},
        )
        s3_stubber.add_response(
            "get_bucket_notification_configuration", {}, {"Bucket": "bucket"}
        )
    # Recheck immediately before each write.
    s3_stubber.add_response(
        "get_bucket_policy",
        {"Policy": json.dumps(bucket_policy)},
        {"Bucket": "bucket"},
    )
    s3_stubber.add_response(
        "put_bucket_policy",
        {},
        {"Bucket": "bucket", "Policy": json.dumps(final_bucket_policy)},
    )
    s3_stubber.add_response(
        "get_bucket_notification_configuration", {}, {"Bucket": "bucket"}
    )
    s3_stubber.add_response(
        "put_bucket_notification_configuration",
        {},
        {"Bucket": "bucket", "NotificationConfiguration": final_notifications},
    )
    s3_stubber.activate()

    sns_client = _client("sns", region_name="us-west-2")
    sns_stubber = Stubber(sns_client)
    for _ in range(2):
        sns_stubber.add_client_error(
            "get_topic_attributes",
            service_error_code="NotFound",
            expected_params={"TopicArn": topic_arn},
        )
    sns_stubber.add_response(
        "create_topic",
        {"TopicArn": topic_arn},
        {"Name": "quilt-bucket-notifications"},
    )
    # Recheck the just-created topic still carries only the default owner policy.
    sns_stubber.add_response(
        "get_topic_attributes",
        {
            "Attributes": {
                "Policy": json.dumps(
                    bucket_lib._build_default_sns_owner_policy(
                        topic_arn, "111122223333"
                    )
                )
            }
        },
        {"TopicArn": topic_arn},
    )
    sns_stubber.add_response(
        "set_topic_attributes",
        {},
        {
            "TopicArn": topic_arn,
            "AttributeName": "Policy",
            "AttributeValue": json.dumps(final_sns_policy),
        },
    )
    sns_stubber.activate()

    sts_client = _client("sts")
    sts_stubber = Stubber(sts_client)
    sts_stubber.add_response(
        "get_caller_identity",
        {
            "Account": "111122223333",
            "Arn": "arn:aws:iam::111122223333:user/test",
            "UserId": "test",
        },
        {},
    )
    sts_stubber.activate()

    add_calls: list[dict[str, str]] = []
    _install_fake_quilt3(monkeypatch, add_calls=add_calls)
    stack = _stack_for_add_bucket(monkeypatch)

    session = FakeSession(s3_client, sns_client, sts_client)
    import boto3 as _boto3

    monkeypatch.setattr(_boto3, "Session", lambda profile_name=None: session)

    result = add_bucket(stack, "bucket", title="Demo Bucket")
    assert result == AddBucketResult(
        bucket="bucket",
        title="Demo Bucket",
        sns_topic_arn=topic_arn,
        already_registered=False,
    )
    assert add_calls == [
        {
            "name": "bucket",
            "title": "Demo Bucket",
            "sns_notification_arn": topic_arn,
        }
    ]

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    sts_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()
    sts_stubber.deactivate()


def test_add_bucket_no_stack_payload(monkeypatch) -> None:
    stack = _stack_for_add_bucket(monkeypatch, payload={})
    _install_fake_quilt3(monkeypatch)

    try:
        add_bucket(stack, "bucket")
    except ValueError as exc:
        assert "stack" in str(exc).lower()
    else:
        raise AssertionError("expected ValueError")


def test_add_bucket_defaults_title_to_bucket_name(monkeypatch) -> None:
    plan = replace(_fake_bucket_preparation_plan(), bucket="my-data")
    applied = _install_add_bucket_preparation_fakes(monkeypatch, plan)
    stack = _stack_for_add_bucket(monkeypatch)
    add_calls: list[dict[str, str]] = []
    _install_fake_quilt3(monkeypatch, add_calls=add_calls)

    result = add_bucket(stack, "my-data")

    assert result.title == "my-data"
    assert result.already_registered is False
    assert applied == [plan]
    assert add_calls == [
        {
            "name": "my-data",
            "title": "my-data",
            "sns_notification_arn": plan.sns_topic_arn,
        }
    ]


# -- Tests for --principal --


def test_build_quilt_policy_statement_with_single_principal() -> None:
    role_arn = "arn:aws:iam::123456789012:role/quilt-lambda"
    statement = bucket_lib.build_quilt_policy_statement(
        "demo-bucket", "123456789012", principals=[role_arn]
    )
    assert statement["Principal"] == {"AWS": role_arn}


def test_build_quilt_policy_statement_with_multiple_principals() -> None:
    arns = [
        "arn:aws:iam::123456789012:role/quilt-lambda",
        "arn:aws:iam::123456789012:role/quilt-indexer",
    ]
    statement = bucket_lib.build_quilt_policy_statement(
        "demo-bucket", "123456789012", principals=arns
    )
    assert statement["Principal"] == {"AWS": arns}


def test_build_quilt_policy_statement_without_principals_uses_root() -> None:
    statement = bucket_lib.build_quilt_policy_statement("demo-bucket", "123456789012")
    assert statement["Principal"] == {"AWS": "arn:aws:iam::123456789012:root"}


def test_resolve_principals_arg_bare_flag_requests_guidance() -> None:
    principals, show_guidance = bucket_tool._resolve_principals_arg([""])
    assert principals == []
    assert show_guidance is True


def test_resolve_principals_arg_splits_comma_separated() -> None:
    principals, show_guidance = bucket_tool._resolve_principals_arg(
        ["arn:aws:iam::1:role/A,arn:aws:iam::1:role/B", "arn:aws:iam::1:role/C"]
    )
    assert principals == [
        "arn:aws:iam::1:role/A",
        "arn:aws:iam::1:role/B",
        "arn:aws:iam::1:role/C",
    ]
    assert show_guidance is False


def test_cmd_add_principal_bare_flag_prints_guidance(monkeypatch, capsys) -> None:
    cat = make_fake_catalog("nightly.quilttest.com")
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "resolve_catalog_context",
        lambda _catalog=None, **kw: cat,
    )
    assert bucket_tool.main(["add", "bucket", "--principal"]) == 0
    captured = capsys.readouterr()
    assert "--principal" in captured.out
    assert "control account root" in captured.out
    assert "docs.quilt.bio" in captured.out


def test_cmd_add_principal_rejects_non_arn(monkeypatch, capsys) -> None:
    cat = make_fake_catalog("nightly.quilttest.com")
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "resolve_catalog_context",
        lambda _catalog=None, **kw: cat,
    )
    assert bucket_tool.main(["add", "bucket", "--principal", "not-an-arn"]) == 1
    captured = capsys.readouterr()
    assert "must be an IAM role ARN" in captured.err


def test_cmd_add_no_prompt_without_yes_exits_early(monkeypatch, capsys) -> None:
    """--no-prompt without --yes prints an error and returns 1 before any AWS calls."""
    cat = make_fake_catalog("nightly.quilttest.com")
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "resolve_catalog_context",
        lambda _catalog=None, **kw: cat,
    )
    result = bucket_tool.main(["add", "bucket", "--no-prompt"])
    assert result == 1
    err = capsys.readouterr().err
    assert "--no-prompt" in err
    assert "--yes" in err


def test_cmd_add_no_prompt_with_dry_run_requires_yes(monkeypatch, capsys) -> None:
    """--no-prompt guard checks --yes regardless of --dry-run."""
    cat = make_fake_catalog("nightly.quilttest.com")
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "resolve_catalog_context",
        lambda _catalog=None, **kw: cat,
    )
    result = bucket_tool.main(["add", "bucket", "--no-prompt", "--dry-run"])
    assert result == 1
    assert "--yes" in capsys.readouterr().err


def test_cmd_profile_lists_profiles(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        bucket_tool.boto3,
        "Session",
        lambda *a, **kw: SimpleNamespace(available_profiles=["sales", "open", "prod"]),
    )
    assert bucket_tool.main(["profile"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out == ["sales", "open", "prod"]


def test_cmd_profile_no_profiles(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        bucket_tool.boto3,
        "Session",
        lambda *a, **kw: SimpleNamespace(available_profiles=[]),
    )
    assert bucket_tool.main(["profile"]) == 1
    assert "No AWS profiles" in capsys.readouterr().err


def test_cmd_profile_finds_profile_for_bucket(monkeypatch, capsys) -> None:
    from botocore.exceptions import ClientError

    calls: list[str] = []

    class FakeS3:
        def __init__(self, profile: str) -> None:
            self.profile = profile

        def get_bucket_location(self, Bucket: str) -> dict:
            calls.append(self.profile)
            if self.profile == "prod":
                return {"LocationConstraint": None}
            raise ClientError(
                {"Error": {"Code": "AccessDenied", "Message": "denied"}},
                "GetBucketLocation",
            )

    class FakeSession:
        def __init__(self, profile_name: str | None = None) -> None:
            self.profile_name = profile_name

        available_profiles = ["sales", "open", "prod"]

        def client(self, service: str):
            return FakeS3(self.profile_name or "")

    monkeypatch.setattr(bucket_tool.boto3, "Session", FakeSession)
    assert bucket_tool.main(["profile", "quilt-example"]) == 0
    assert capsys.readouterr().out.strip() == "prod"
    assert calls == ["sales", "open", "prod"]


class _CrossRegionS3:
    """S3 double where GetBucketLocation only answers in the bucket's region."""

    denied = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "Access Denied"}},
        "GetBucketLocation",
    )

    def __init__(self, region: str, bucket_region: str = "us-west-2") -> None:
        self.meta = SimpleNamespace(region_name=region)
        self.bucket_region = bucket_region
        self.location_calls = 0
        self.head_calls = 0

    def get_bucket_location(self, Bucket: str) -> dict[str, Any]:
        self.location_calls += 1
        if self.meta.region_name != self.bucket_region:
            raise self.denied
        return {"LocationConstraint": self.bucket_region}

    def head_bucket(self, Bucket: str) -> dict[str, Any]:
        self.head_calls += 1
        return {"BucketRegion": self.bucket_region}


class _CrossRegionSession:
    """Session double handing out region-pinned :class:`_CrossRegionS3` clients."""

    available_profiles = ["default"]

    def __init__(self, profile_name: str | None = None) -> None:
        self.profile_name = profile_name or "default"
        self.clients: list[_CrossRegionS3] = []

    def client(self, service: str, region_name: str | None = None) -> _CrossRegionS3:
        assert service == "s3"
        created = _CrossRegionS3(region_name or "us-east-1")
        self.clients.append(created)
        return created


def test_open_bucket_client_retries_in_the_buckets_region() -> None:
    """Issue #91: an out-of-region bucket is not mistaken for an unreadable one."""
    session = _CrossRegionSession()

    s3_client, region = bucket_lib.open_bucket_client("quilt-example", session)

    assert region == "us-west-2"
    assert s3_client.meta.region_name == "us-west-2"
    assert [client.meta.region_name for client in session.clients] == [
        "us-east-1",
        "us-west-2",
    ]


def test_open_bucket_client_accepts_head_only_access() -> None:
    """HeadBucket in the right region proves access even if GetBucketLocation fails."""

    class HeadOnlyS3(_CrossRegionS3):
        def get_bucket_location(self, Bucket: str) -> dict[str, Any]:
            self.location_calls += 1
            raise self.denied

    class HeadOnlySession(_CrossRegionSession):
        def client(self, service: str, region_name: str | None = None) -> HeadOnlyS3:
            created = HeadOnlyS3(region_name or "us-east-1")
            self.clients.append(created)
            return created

    s3_client, region = bucket_lib.open_bucket_client(
        "quilt-example", HeadOnlySession()
    )

    assert region == "us-west-2"
    assert s3_client.meta.region_name == "us-west-2"


def test_open_bucket_client_raises_on_same_region_denial() -> None:
    """A denial in the bucket's own region stays a denial."""

    class DeniedS3(_CrossRegionS3):
        def get_bucket_location(self, Bucket: str) -> dict[str, Any]:
            self.location_calls += 1
            raise self.denied

    class DeniedSession(_CrossRegionSession):
        def client(self, service: str, region_name: str | None = None) -> DeniedS3:
            created = DeniedS3(region_name or "us-west-2")
            self.clients.append(created)
            return created

    session = DeniedSession()
    with pytest.raises(ClientError):
        bucket_lib.open_bucket_client("quilt-example", session)
    assert len(session.clients) == 1


def test_resolve_bucket_session_keeps_out_of_region_profile(monkeypatch) -> None:
    """The first profile is kept when only the probe region was wrong."""
    monkeypatch.setattr(boto3, "Session", _CrossRegionSession)

    session, s3_client, region, profile = bucket_lib.resolve_bucket_session(
        "quilt-example", "default", assume_yes=False
    )

    assert profile == "default"
    assert region == "us-west-2"
    assert s3_client.meta.region_name == "us-west-2"
    assert isinstance(session, _CrossRegionSession)


def test_head_bucket_region_reads_error_header() -> None:
    class RedirectS3:
        def head_bucket(self, Bucket: str) -> dict[str, Any]:
            raise ClientError(
                {
                    "Error": {"Code": "301", "Message": "Moved Permanently"},
                    "ResponseMetadata": {
                        "HTTPHeaders": {"x-amz-bucket-region": "eu-central-1"}
                    },
                },
                "HeadBucket",
            )

    assert bucket_lib.head_bucket_region(RedirectS3(), "b") == "eu-central-1"


def test_head_bucket_region_is_none_without_a_hint() -> None:
    class OpaqueS3:
        def head_bucket(self, Bucket: str) -> dict[str, Any]:
            raise ClientError(
                {"Error": {"Code": "403", "Message": "Forbidden"}}, "HeadBucket"
            )

    assert bucket_lib.head_bucket_region(OpaqueS3(), "b") is None
    assert bucket_lib.head_bucket_region(object(), "b") is None


def test_resolve_bucket_session_switches_on_access_denied(monkeypatch, capsys) -> None:
    from botocore.exceptions import ClientError

    class FakeS3:
        def __init__(self, profile: str) -> None:
            self.profile = profile

        def get_bucket_location(self, Bucket: str) -> dict:
            if self.profile == "prod":
                return {"LocationConstraint": None}
            raise ClientError(
                {"Error": {"Code": "AccessDenied", "Message": "denied"}},
                "GetBucketLocation",
            )

    class FakeSession:
        available_profiles = ["sales", "prod"]

        def __init__(self, profile_name: str | None = None) -> None:
            self.profile_name = profile_name or ""

        def client(self, service: str, region_name: str | None = None):
            return FakeS3(self.profile_name)

    monkeypatch.setattr(bucket_tool.boto3, "Session", FakeSession)

    session, s3_client, region, profile = bucket_lib.resolve_bucket_session(
        "quilt-example", "sales", assume_yes=True
    )
    assert profile == "prod"
    assert region == "us-east-1"
    assert isinstance(session, FakeSession)
    assert session.profile_name == "prod"
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Retrying with profile prod." in captured.err


def test_resolve_bucket_session_aborts_when_user_declines(monkeypatch, capsys) -> None:
    from botocore.exceptions import ClientError

    class FakeS3:
        def __init__(self, profile: str) -> None:
            self.profile = profile

        def get_bucket_location(self, Bucket: str) -> dict:
            if self.profile == "prod":
                return {"LocationConstraint": None}
            raise ClientError(
                {"Error": {"Code": "AccessDenied", "Message": "denied"}},
                "GetBucketLocation",
            )

    class FakeSession:
        available_profiles = ["sales", "prod"]

        def __init__(self, profile_name: str | None = None) -> None:
            self.profile_name = profile_name or ""

        def client(self, service: str, region_name: str | None = None):
            return FakeS3(self.profile_name)

    monkeypatch.setattr(bucket_tool.boto3, "Session", FakeSession)
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")

    session, _s3, _region, profile = bucket_lib.resolve_bucket_session(
        "quilt-example", "sales", assume_yes=False
    )
    assert session is None
    assert profile == "sales"


def test_cmd_profile_no_matching_profile(monkeypatch, capsys) -> None:
    from botocore.exceptions import ClientError

    class FakeS3:
        def get_bucket_location(self, Bucket: str) -> dict:
            raise ClientError(
                {"Error": {"Code": "AccessDenied", "Message": "denied"}},
                "GetBucketLocation",
            )

    class FakeSession:
        def __init__(self, profile_name: str | None = None) -> None:
            pass

        available_profiles = ["sales", "open"]

        def client(self, service: str):
            return FakeS3()

    monkeypatch.setattr(bucket_tool.boto3, "Session", FakeSession)
    assert bucket_tool.main(["profile", "nope"]) == 1
    assert "No configured profile" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# `quiltx bucket reindex` tests
# ---------------------------------------------------------------------------


def test_parse_s3_uri_full() -> None:
    assert bucket_tool.parse_s3_uri("s3://my-bucket/some/prefix/") == (
        "my-bucket",
        "some/prefix/",
    )


def test_parse_s3_uri_bucket_only() -> None:
    # No trailing slash => empty prefix.
    assert bucket_tool.parse_s3_uri("s3://my-bucket") == ("my-bucket", "")


def test_parse_s3_uri_bucket_root_with_slash() -> None:
    assert bucket_tool.parse_s3_uri("s3://my-bucket/") == ("my-bucket", "")


def test_parse_s3_uri_bucket_with_key() -> None:
    assert bucket_tool.parse_s3_uri("s3://my-bucket/x") == ("my-bucket", "x")


def test_parse_s3_uri_rejects_non_s3() -> None:
    import pytest

    with pytest.raises(ValueError):
        bucket_tool.parse_s3_uri("https://example.com/foo")


def test_parse_s3_uri_rejects_empty_bucket() -> None:
    import pytest

    with pytest.raises(ValueError):
        bucket_tool.parse_s3_uri("s3://")
    with pytest.raises(ValueError):
        bucket_tool.parse_s3_uri("s3:///foo")


def test_reindex_arg_parser_defaults() -> None:
    parser = bucket_tool.build_parser()
    args = parser.parse_args(["reindex", "s3://b/p/"])
    assert args.action == "reindex"
    assert args.s3_uri == "s3://b/p/"
    assert args.dry_run is False
    assert args.sample == 10


def test_reindex_arg_parser_flags() -> None:
    parser = bucket_tool.build_parser()
    args = parser.parse_args(["reindex", "s3://b/p/", "--dry-run", "--sample", "3"])
    assert args.dry_run is True
    assert args.sample == 3


def test_bucket_subcommands_accept_catalog_and_api_key() -> None:
    """Story 2 headless ladder: every auth-required bucket subcommand
    must accept --catalog and --api-key."""
    parser = bucket_tool.build_parser()
    cases: list[tuple[str, list[str]]] = [
        ("add", ["my-bucket"]),
        ("remove", ["my-bucket"]),
        ("list", []),
        ("test", ["my-bucket"]),
        ("reindex", ["s3://my-bucket/"]),
    ]
    for action, extra in cases:
        args = parser.parse_args(
            [action, "--catalog", "customer-acme", "--api-key", "qk_test", *extra]
        )
        assert args.catalog == "customer-acme", action
        assert args.api_key == "qk_test", action


def test_bucket_profile_does_not_accept_api_key() -> None:
    """`bucket profile` is AWS-side only — Quilt auth flags do not apply."""
    import pytest

    parser = bucket_tool.build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["profile", "--api-key", "qk_test"])
    with pytest.raises(SystemExit):
        parser.parse_args(["profile", "--catalog", "x"])


def test_reindex_dry_run_lists_keys(monkeypatch, capsys) -> None:
    """Dry-run lists keys via list_object_versions and does NOT POST."""

    s3_client = _client("s3", region_name="us-west-2")
    s3_stubber = Stubber(s3_client)
    s3_stubber.add_response(
        "get_bucket_location",
        {"LocationConstraint": "us-west-2"},
        {"Bucket": "b"},
    )
    s3_stubber.add_response(
        "list_object_versions",
        {
            "Versions": [
                {"Key": "p/one", "VersionId": "v1"},
                {"Key": "p/two", "VersionId": "v2"},
            ],
            "DeleteMarkers": [
                {"Key": "p/three", "VersionId": "v3"},
            ],
            "IsTruncated": False,
        },
        {"Bucket": "b", "Prefix": "p/"},
    )
    s3_stubber.activate()

    sns_client = _client("sns", region_name="us-west-2")
    sts_client = _client("sts", region_name="us-west-2")
    session = FakeSession(s3_client, sns_client, sts_client)
    monkeypatch.setattr(bucket_tool.boto3, "Session", lambda profile_name=None: session)

    # Make sure we never reach the registry POST.
    def _boom(*_args, **_kwargs):
        raise AssertionError("dry-run must not import quilt3.session")

    fake_quilt3_session = ModuleType("quilt3.session")
    fake_quilt3_session.get_registry_url = _boom  # type: ignore[attr-defined]
    fake_quilt3_session.get_session = _boom  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "quilt3.session", fake_quilt3_session)

    rc = bucket_tool.main(["reindex", "s3://b/p/", "--dry-run"])
    assert rc == 0

    out = capsys.readouterr().out
    assert "Dry-run" in out
    assert "Object versions found: 3" in out
    assert "p/one" in out
    assert "p/three" in out
    assert "delete-marker" in out


def test_reindex_post_sends_prefix(monkeypatch, capsys) -> None:
    """Non-dry-run posts {"prefix": ...} to /api/admin/reindex/<bucket>."""

    _install_stack_context(monkeypatch)
    captured: dict[str, object] = {}

    class FakeResponse:
        status_code = 200
        ok = True
        text = "{}"

        def json(self):
            return {}

    class FakeHttpSession:
        def post(self, url, json=None, **_kwargs):
            captured["url"] = url
            captured["json"] = json
            return FakeResponse()

    fake_session_module = ModuleType("quilt3.session")
    fake_session_module.get_registry_url = lambda: "https://registry.example.com"  # type: ignore[attr-defined]
    fake_session_module.get_session = lambda: FakeHttpSession()  # type: ignore[attr-defined]

    fake_quilt3 = ModuleType("quilt3")
    fake_quilt3.session = fake_session_module  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "quilt3", fake_quilt3)
    monkeypatch.setitem(sys.modules, "quilt3.session", fake_session_module)

    rc = bucket_tool.main(["reindex", "s3://b/some/prefix/"])
    assert rc == 0

    assert captured["url"] == "https://registry.example.com/api/admin/reindex/b"
    assert captured["json"] == {"prefix": "some/prefix/"}

    out = capsys.readouterr().out
    assert "Enqueued reindex for s3://b/some/prefix/" in out


def test_reindex_post_normalizes_registry_url_trailing_slash(monkeypatch) -> None:
    _install_stack_context(monkeypatch)
    captured: dict[str, object] = {}

    class FakeResponse:
        status_code = 200
        ok = True
        text = "{}"

    class FakeHttpSession:
        def post(self, url, json=None, **_kwargs):
            captured["url"] = url
            captured["json"] = json
            return FakeResponse()

    fake_session_module = ModuleType("quilt3.session")
    fake_session_module.get_registry_url = lambda: "https://registry.example.com/"  # type: ignore[attr-defined]
    fake_session_module.get_session = lambda: FakeHttpSession()  # type: ignore[attr-defined]

    fake_quilt3 = ModuleType("quilt3")
    fake_quilt3.session = fake_session_module  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "quilt3", fake_quilt3)
    monkeypatch.setitem(sys.modules, "quilt3.session", fake_session_module)

    rc = bucket_tool.main(["reindex", "s3://b/p/"])
    assert rc == 0
    assert captured["url"] == "https://registry.example.com/api/admin/reindex/b"
    assert captured["json"] == {"prefix": "p/"}


def test_reindex_post_no_prefix_omits_field(monkeypatch) -> None:
    """``s3://bucket/`` should POST an empty body (whole-bucket reindex)."""
    _install_stack_context(monkeypatch)
    captured: dict[str, object] = {}

    class FakeResponse:
        status_code = 200
        ok = True
        text = "{}"

    class FakeHttpSession:
        def post(self, url, json=None, **_kwargs):
            captured["json"] = json
            return FakeResponse()

    fake_session_module = ModuleType("quilt3.session")
    fake_session_module.get_registry_url = lambda: "https://registry.example.com"  # type: ignore[attr-defined]
    fake_session_module.get_session = lambda: FakeHttpSession()  # type: ignore[attr-defined]
    fake_quilt3 = ModuleType("quilt3")
    fake_quilt3.session = fake_session_module  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "quilt3", fake_quilt3)
    monkeypatch.setitem(sys.modules, "quilt3.session", fake_session_module)

    rc = bucket_tool.main(["reindex", "s3://b/"])
    assert rc == 0
    assert captured["json"] == {}


def test_reindex_post_409_returns_error(monkeypatch, capsys) -> None:
    _install_stack_context(monkeypatch)

    class FakeResponse:
        status_code = 409
        ok = False
        text = "Indexing already in progress."

    class FakeHttpSession:
        def post(self, *_args, **_kwargs):
            return FakeResponse()

    fake_session_module = ModuleType("quilt3.session")
    fake_session_module.get_registry_url = lambda: "https://registry.example.com"  # type: ignore[attr-defined]
    fake_session_module.get_session = lambda: FakeHttpSession()  # type: ignore[attr-defined]
    fake_quilt3 = ModuleType("quilt3")
    fake_quilt3.session = fake_session_module  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "quilt3", fake_quilt3)
    monkeypatch.setitem(sys.modules, "quilt3.session", fake_session_module)

    rc = bucket_tool.main(["reindex", "s3://b/p/"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "already in progress" in err


def test_reindex_post_404_returns_error(monkeypatch, capsys) -> None:
    _install_stack_context(monkeypatch)

    class FakeResponse:
        status_code = 404
        ok = False
        text = "Bucket not found"

    class FakeHttpSession:
        def post(self, *_args, **_kwargs):
            return FakeResponse()

    fake_session_module = ModuleType("quilt3.session")
    fake_session_module.get_registry_url = lambda: "https://registry.example.com"  # type: ignore[attr-defined]
    fake_session_module.get_session = lambda: FakeHttpSession()  # type: ignore[attr-defined]
    fake_quilt3 = ModuleType("quilt3")
    fake_quilt3.session = fake_session_module  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "quilt3", fake_quilt3)
    monkeypatch.setitem(sys.modules, "quilt3.session", fake_session_module)

    rc = bucket_tool.main(["reindex", "s3://b/p/"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "not registered in this catalog" in err


def test_reindex_rejects_non_s3_uri(capsys) -> None:
    rc = bucket_tool.main(["reindex", "https://nope.example.com/x"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "s3://" in err


def test_add_no_preflight_bucket_add_error_exits_nonzero(monkeypatch, capsys) -> None:
    _install_fake_quilt3(monkeypatch, get_result=None, add_calls=[])
    _install_stack_context(monkeypatch)

    def boom(stack, bucket, *, title=None):
        raise bucket_lib.BucketAddError("BucketDoesNotExist: cannot reach bucket")

    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "add_bucket_without_preflight",
        boom,
    )

    rc = bucket_tool.main(["add", "bucket", "--no-preflight"])

    assert rc == 1
    captured = capsys.readouterr()
    assert "BucketDoesNotExist" in captured.err
    assert captured.err.startswith("Error: ")
    assert "BucketDoesNotExist" not in captured.out


def test_add_no_preflight_does_not_prompt_without_yes(monkeypatch) -> None:
    """Spec 7-no-preflight §144: --no-preflight should not need or trigger prompts."""
    _install_fake_quilt3(monkeypatch, get_result=None, add_calls=[])
    _install_stack_context(monkeypatch)
    _stub_verification(monkeypatch)
    monkeypatch.setattr(
        "builtins.input",
        lambda _prompt="": (_ for _ in ()).throw(
            AssertionError("--no-preflight must not prompt")
        ),
    )
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "add_bucket_without_preflight",
        lambda stack, bucket, *, title=None: AddBucketResult(
            bucket, title or bucket, "", False
        ),
    )

    assert bucket_tool.main(["add", "bucket", "--no-preflight"]) == 0


# ------------------------------------------------------------------------
# Pre-registration grant checks (issue #92)
# ------------------------------------------------------------------------


TOPIC_ARN = "arn:aws:sns:us-east-1:111122223333:quilt-bucket-a-notifications"


def _grant_sns_policy(*actions: str, principal: str = "arn:aws:iam::123456789012:root"):
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "QuiltCrossAccountSNSAccess",
                "Effect": "Allow",
                "Principal": {"AWS": principal},
                "Action": list(actions),
                "Resource": TOPIC_ARN,
            }
        ],
    }


class _GrantS3:
    """S3 double covering the calls the pre-registration grant probe makes."""

    def __init__(self, *, location_error=None, list_error=None, topic_arn=TOPIC_ARN):
        self._location_error = location_error
        self._list_error = list_error
        self._topic_arn = topic_arn
        self.meta = SimpleNamespace(region_name="us-east-1")

    def get_bucket_location(self, Bucket):
        if self._location_error:
            raise self._location_error
        return {"LocationConstraint": None}

    def head_bucket(self, Bucket):
        if self._location_error:
            raise self._location_error
        return {}

    def list_objects_v2(self, Bucket, MaxKeys=1):
        if self._list_error:
            raise self._list_error
        return {"KeyCount": 0}

    def get_bucket_notification_configuration(self, Bucket):
        if not self._topic_arn:
            return {}
        return {
            "TopicConfigurations": [
                {
                    "Id": bucket_lib.SNS_TOPIC_CONFIG_ID,
                    "TopicArn": self._topic_arn,
                    "Events": ["s3:ObjectCreated:*", "s3:ObjectRemoved:*"],
                }
            ]
        }


class _GrantSns:
    def __init__(self, policy=None, error=None):
        self._policy = policy
        self._error = error

    def get_topic_attributes(self, TopicArn):
        if self._error:
            raise self._error
        return {"Attributes": {"Policy": json.dumps(self._policy)}}


class _GrantSession:
    def __init__(self, *, account="123456789012", s3=None, sns=None):
        self._account = account
        self._s3 = s3 if s3 is not None else _GrantS3()
        self._sns = (
            sns
            if sns is not None
            else _GrantSns(_grant_sns_policy("sns:GetTopicAttributes", "sns:Subscribe"))
        )

    def client(self, service, region_name=None):
        if service == "sts":
            return SimpleNamespace(
                get_caller_identity=lambda: {
                    "Account": self._account,
                    "Arn": f"arn:aws:iam::{self._account}:role/operator",
                }
            )
        if service == "s3":
            return self._s3
        if service == "sns":
            return self._sns
        raise AssertionError(f"unexpected client {service}")


def _checks(report) -> dict[str, bool]:
    return {check.name: check.ok for check in report.checks}


def test_probe_bucket_grant_passes_for_usable_grant() -> None:
    report = bucket_lib.probe_bucket_grant(
        "bucket-a",
        session=_GrantSession(),
        expected_account_id="123456789012",
    )

    assert report.ok
    assert report.principal == "arn:aws:iam::123456789012:role/operator"
    assert report.account_id == "123456789012"
    assert report.region == "us-east-1"
    assert all(_checks(report).values())


def test_probe_bucket_grant_flags_wrong_control_account() -> None:
    """A grant issued to the wrong account is detectable at handoff time."""
    report = bucket_lib.probe_bucket_grant(
        "bucket-a",
        session=_GrantSession(account="999988887777"),
        expected_account_id="123456789012",
    )

    assert not report.ok
    assert _checks(report)["control account match"] is False
    detail = next(
        check.detail for check in report.checks if check.name == "control account match"
    )
    assert "999988887777" in detail
    assert "123456789012" in detail


def test_probe_bucket_grant_reports_unreachable_bucket() -> None:
    denied = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "Access Denied"}},
        "GetBucketLocation",
    )
    report = bucket_lib.probe_bucket_grant(
        "bucket-a",
        session=_GrantSession(s3=_GrantS3(location_error=denied)),
    )

    assert not report.ok
    checks = _checks(report)
    assert checks["bucket reachable (s3:GetBucketLocation)"] is False
    # Later S3 checks are skipped once the bucket cannot be opened at all.
    assert "list bucket (s3:ListBucket)" not in checks


def test_probe_bucket_grant_flags_missing_subscribe_permission() -> None:
    report = bucket_lib.probe_bucket_grant(
        "bucket-a",
        session=_GrantSession(sns=_GrantSns(_grant_sns_policy("sns:Publish"))),
        expected_account_id="123456789012",
    )

    assert not report.ok
    assert _checks(report)["SNS topic policy grants subscribe"] is False


def test_probe_bucket_grant_flags_missing_notification_topic() -> None:
    report = bucket_lib.probe_bucket_grant(
        "bucket-a",
        session=_GrantSession(s3=_GrantS3(topic_arn=None)),
    )

    assert not report.ok
    assert _checks(report)["read notifications (s3:GetBucketNotification)"] is False


def _evaluate(policy, *, principal="arn:aws:iam::123456789012:role/operator"):
    return bucket_lib.evaluate_sns_policy(
        policy,
        ("sns:Subscribe",),
        principal=principal,
        account_id="123456789012",
        topic_arn=TOPIC_ARN,
    )


def test_evaluate_sns_policy_matches_assumed_role_sessions() -> None:
    policy = _grant_sns_policy(
        "sns:Subscribe",
        principal="arn:aws:iam::123456789012:role/operator",
    )
    evaluation = _evaluate(
        policy, principal="arn:aws:sts::123456789012:assumed-role/operator/session"
    )
    assert evaluation.granted == {"sns:Subscribe"}
    assert evaluation.missing(("sns:Subscribe",)) == []


def test_evaluate_sns_policy_ignores_other_principals() -> None:
    policy = _grant_sns_policy(
        "sns:Subscribe", principal="arn:aws:iam::999988887777:root"
    )
    assert _evaluate(policy).granted == frozenset()


def test_evaluate_sns_policy_honors_explicit_deny() -> None:
    policy = _grant_sns_policy("sns:Subscribe")
    policy["Statement"].append(
        {
            "Sid": "BlockSubscribe",
            "Effect": "Deny",
            "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
            "Action": "sns:Subscribe",
            "Resource": TOPIC_ARN,
        }
    )
    evaluation = _evaluate(policy)
    assert evaluation.granted == frozenset()
    assert evaluation.denied == {"sns:Subscribe"}
    assert evaluation.missing(("sns:Subscribe",)) == ["sns:Subscribe"]


def test_evaluate_sns_policy_honors_oddly_spelled_deny() -> None:
    """A Deny must never be skipped for spelling: that would over-report access."""
    policy = _grant_sns_policy("sns:Subscribe")
    policy["Statement"].append(
        {
            "Effect": "deny",
            "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
            "Action": "sns:Subscribe",
            "Resource": TOPIC_ARN,
        }
    )
    evaluation = _evaluate(policy)
    assert evaluation.granted == frozenset()
    assert evaluation.denied == {"sns:Subscribe"}


@pytest.mark.parametrize(
    "principal",
    [
        "arn:aws:sts::123456789012:assumed-role",
        "arn:aws:sts::123456789012:assumed-role/",
        "arn:aws:sts::123456789012:federated-user/someone",
        "not-an-arn",
    ],
)
def test_normalized_principal_leaves_unparseable_arns_alone(principal) -> None:
    assert bucket_lib._normalized_principal(principal) == principal


def test_normalized_principal_maps_assumed_role_to_role_arn() -> None:
    assert (
        bucket_lib._normalized_principal(
            "arn:aws:sts::123456789012:assumed-role/operator/session-name"
        )
        == "arn:aws:iam::123456789012:role/operator"
    )


def test_control_context_uses_supplied_values_without_rediscovery(monkeypatch) -> None:
    """A caller that already loaded the stack payload is not made to reload it."""
    monkeypatch.setattr(
        bucket_tool,
        "_control_context",
        lambda stack: (_ for _ in ()).throw(
            AssertionError("supplied context must not trigger stack discovery")
        ),
    )
    context = bucket_tool._ControlContext(
        make_fake_catalog(), "123456789012", principal=None
    )
    assert context.resolve() == ("123456789012", None)


def test_control_context_derives_when_nothing_is_supplied(monkeypatch) -> None:
    calls: list[str] = []

    def fake_context(stack):
        calls.append("resolved")
        return "123456789012", "arn:aws:iam::123456789012:role/quilt-registry"

    monkeypatch.setattr(bucket_tool, "_control_context", fake_context)
    context = bucket_tool._ControlContext(make_fake_catalog())

    assert context.resolve() == (
        "123456789012",
        "arn:aws:iam::123456789012:role/quilt-registry",
    )
    assert context.resolve()[0] == "123456789012"
    assert calls == ["resolved"]


def test_evaluate_sns_policy_does_not_assume_conditional_allows() -> None:
    """The canonical owner statement allows Subscribe only to the topic owner."""
    policy = bucket_lib._build_default_sns_owner_policy(TOPIC_ARN, "111122223333")
    evaluation = _evaluate(policy)
    assert evaluation.granted == frozenset()
    assert evaluation.conditional == {"sns:Subscribe"}


def test_probe_bucket_grant_flags_denied_subscribe(capsys) -> None:
    policy = _grant_sns_policy("sns:GetTopicAttributes", "sns:Subscribe")
    policy["Statement"].append(
        {
            "Sid": "BlockSubscribe",
            "Effect": "Deny",
            "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
            "Action": "sns:Subscribe",
            "Resource": TOPIC_ARN,
        }
    )
    report = bucket_lib.probe_bucket_grant(
        "bucket-a",
        session=_GrantSession(sns=_GrantSns(policy)),
        expected_account_id="123456789012",
    )

    assert not report.ok
    detail = next(
        check.detail
        for check in report.checks
        if check.name == "SNS topic policy grants subscribe"
    )
    assert "explicitly denied: sns:Subscribe" in detail


def test_test_pre_registration_passes_before_registration(monkeypatch, capsys) -> None:
    """Issue #92: an unregistered bucket is an expected state in this mode."""
    _install_stack_context(monkeypatch)
    _install_fake_quilt3(monkeypatch, get_result=None)
    monkeypatch.setattr(
        bucket_tool, "_control_context", lambda stack: ("123456789012", None)
    )
    monkeypatch.setattr(
        bucket_tool.boto3, "Session", lambda profile_name=None: _GrantSession()
    )

    assert bucket_tool.main(["test", "bucket-a", "--pre-registration"]) == 0
    captured = capsys.readouterr()
    assert "Pre-registration grant check for s3://bucket-a" in captured.out
    assert "registered in Quilt: no (expected with --pre-registration)" in captured.out
    assert "arn:aws:iam::123456789012:role/operator" in captured.out
    assert "quiltx bucket add bucket-a --no-preflight" in captured.out


def test_test_pre_registration_reports_failed_checks(monkeypatch, capsys) -> None:
    _install_stack_context(monkeypatch)
    _install_fake_quilt3(monkeypatch, get_result=None)
    monkeypatch.setattr(
        bucket_tool, "_control_context", lambda stack: ("123456789012", None)
    )
    monkeypatch.setattr(
        bucket_tool.boto3,
        "Session",
        lambda profile_name=None: _GrantSession(account="999988887777"),
    )

    assert bucket_tool.main(["test", "bucket-a", "--pre-registration"]) == 1
    captured = capsys.readouterr()
    assert "FAILED: control account match" in captured.out
    assert "probing principal: arn:aws:iam::999988887777:role/operator" in captured.err
    assert "Quilt control account: 123456789012" in captured.err


# --- Accumulating grants and revocation (issue #102) ------------------------


def _quilt_bucket_policy(bucket: str, principals: list[str]) -> dict[str, Any]:
    return bucket_lib.merge_bucket_policy(
        {
            "Version": "2012-10-17",
            "Statement": [{"Sid": "Existing", "Effect": "Allow"}],
        },
        bucket_lib.build_quilt_policy_statement(bucket, "", principals=principals),
    )


def _stub_prepare_reads(
    s3_stubber: Stubber,
    sns_stubber: Stubber,
    *,
    bucket: str,
    topic_arn: str,
    bucket_policy: dict[str, Any],
    sns_policy: dict[str, Any] | None,
) -> None:
    """Queue the three reads a preparation plan performs, in call order."""
    s3_stubber.add_response(
        "get_bucket_policy",
        {"Policy": json.dumps(bucket_policy)},
        {"Bucket": bucket},
    )
    s3_stubber.add_response(
        "get_bucket_notification_configuration", {}, {"Bucket": bucket}
    )
    if sns_policy is None:
        sns_stubber.add_client_error(
            "get_topic_attributes",
            service_error_code="NotFound",
            expected_params={"TopicArn": topic_arn},
        )
    else:
        sns_stubber.add_response(
            "get_topic_attributes",
            {"Attributes": {"Policy": json.dumps(sns_policy)}},
            {"TopicArn": topic_arn},
        )


def test_preparation_plan_accumulates_second_stack_and_reports_delta() -> None:
    """The issue's real case: preparing for Open must not evict quilt-staging."""
    bucket = "protology"
    region = "us-east-2"
    owning_account = "573011045968"
    staging = "arn:aws:iam::712023778557:root"
    open_bio = "arn:aws:iam::867344438354:root"
    topic_arn = f"arn:aws:sns:{region}:{owning_account}:quilt-protology-notifications"
    staging_bucket_policy = _quilt_bucket_policy(bucket, [staging])
    staging_sns_policy = bucket_lib.build_sns_topic_policy(
        None, bucket, topic_arn, owning_account, [staging]
    )

    s3_client = _client("s3", region_name=region)
    s3_stubber = Stubber(s3_client)
    sns_client = _client("sns", region_name=region)
    sns_stubber = Stubber(sns_client)
    _stub_prepare_reads(
        s3_stubber,
        sns_stubber,
        bucket=bucket,
        topic_arn=topic_arn,
        bucket_policy=staging_bucket_policy,
        sns_policy=staging_sns_policy,
    )
    s3_stubber.activate()
    sns_stubber.activate()

    plan = bucket_lib.build_bucket_preparation_plan(
        bucket,
        region,
        owning_account,
        control_account_id="867344438354",
        s3_client=s3_client,
        sns_client=sns_client,
    )

    quilt_statement = bucket_lib._find_policy_statement(
        plan.bucket_policy, bucket_lib.QUILT_POLICY_SID
    )
    assert quilt_statement is not None
    assert quilt_statement["Principal"] == {"AWS": [staging, open_bio]}
    subscribe_statement = bucket_lib._find_policy_statement(
        plan.sns_policy, bucket_lib.SNS_SUBSCRIBE_POLICY_SID
    )
    assert subscribe_statement is not None
    assert subscribe_statement["Principal"] == {"AWS": [staging, open_bio]}
    assert plan.principals == (open_bio,)
    assert plan.principals_before == (staging,)
    assert plan.principals_added == (open_bio,)
    assert plan.principals_removed == ()
    assert plan.principals_after == tuple(sorted([staging, open_bio]))
    assert plan.bucket_policy_changed is True
    assert plan.sns_policy_changed is True

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


def test_preparation_plan_is_noop_when_principal_already_granted() -> None:
    bucket = "protology"
    region = "us-east-2"
    owning_account = "573011045968"
    staging = "arn:aws:iam::712023778557:root"
    open_bio = "arn:aws:iam::867344438354:root"
    topic_arn = f"arn:aws:sns:{region}:{owning_account}:quilt-protology-notifications"
    shared_bucket_policy = _quilt_bucket_policy(bucket, [staging, open_bio])
    shared_sns_policy = bucket_lib.build_sns_topic_policy(
        None, bucket, topic_arn, owning_account, [staging, open_bio]
    )

    s3_client = _client("s3", region_name=region)
    s3_stubber = Stubber(s3_client)
    sns_client = _client("sns", region_name=region)
    sns_stubber = Stubber(sns_client)
    _stub_prepare_reads(
        s3_stubber,
        sns_stubber,
        bucket=bucket,
        topic_arn=topic_arn,
        bucket_policy=shared_bucket_policy,
        sns_policy=shared_sns_policy,
    )
    s3_stubber.activate()
    sns_stubber.activate()

    plan = bucket_lib.build_bucket_preparation_plan(
        bucket,
        region,
        owning_account,
        control_account_id="867344438354",
        s3_client=s3_client,
        sns_client=sns_client,
    )

    assert plan.bucket_policy_changed is False
    assert plan.sns_policy_changed is False
    assert plan.principals_added == ()
    assert plan.principals_removed == ()

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


def _revocation_stubbers(
    *,
    bucket: str,
    region: str,
    topic_arn: str,
    bucket_policy: dict[str, Any] | None,
    sns_policy: dict[str, Any] | None,
) -> tuple[Any, Stubber, Any, Stubber]:
    s3_client = _client("s3", region_name=region)
    s3_stubber = Stubber(s3_client)
    if bucket_policy is None:
        s3_stubber.add_client_error(
            "get_bucket_policy",
            service_error_code="NoSuchBucketPolicy",
            expected_params={"Bucket": bucket},
        )
    else:
        s3_stubber.add_response(
            "get_bucket_policy",
            {"Policy": json.dumps(bucket_policy)},
            {"Bucket": bucket},
        )
    sns_client = _client("sns", region_name=region)
    sns_stubber = Stubber(sns_client)
    if sns_policy is None:
        sns_stubber.add_client_error(
            "get_topic_attributes",
            service_error_code="NotFound",
            expected_params={"TopicArn": topic_arn},
        )
    else:
        sns_stubber.add_response(
            "get_topic_attributes",
            {"Attributes": {"Policy": json.dumps(sns_policy)}},
            {"TopicArn": topic_arn},
        )
    return s3_client, s3_stubber, sns_client, sns_stubber


def test_revocation_removes_one_principal_and_keeps_the_other() -> None:
    bucket = "protology"
    region = "us-east-2"
    owning_account = "573011045968"
    staging = "arn:aws:iam::712023778557:root"
    open_bio = "arn:aws:iam::867344438354:root"
    topic_arn = f"arn:aws:sns:{region}:{owning_account}:quilt-protology-notifications"
    shared_bucket_policy = _quilt_bucket_policy(bucket, [staging, open_bio])
    shared_sns_policy = bucket_lib.build_sns_topic_policy(
        None, bucket, topic_arn, owning_account, [staging, open_bio]
    )
    s3_client, s3_stubber, sns_client, sns_stubber = _revocation_stubbers(
        bucket=bucket,
        region=region,
        topic_arn=topic_arn,
        bucket_policy=shared_bucket_policy,
        sns_policy=shared_sns_policy,
    )
    s3_stubber.activate()
    sns_stubber.activate()

    plan = bucket_lib.build_bucket_revocation_plan(
        bucket,
        region,
        owning_account,
        control_account_id="712023778557",
        s3_client=s3_client,
        sns_client=sns_client,
    )

    assert plan.changed is True
    assert plan.remove_bucket_policy is False
    assert plan.principals_removed == (staging,)
    assert plan.principals_after == (open_bio,)
    assert plan.principals_not_present == ()
    quilt_statement = bucket_lib._find_policy_statement(
        plan.bucket_policy, bucket_lib.QUILT_POLICY_SID
    )
    assert quilt_statement is not None
    assert quilt_statement["Principal"] == {"AWS": open_bio}
    assert bucket_lib._find_policy_statement(plan.bucket_policy, "Existing") is not None
    subscribe_statement = bucket_lib._find_policy_statement(
        plan.sns_policy, bucket_lib.SNS_SUBSCRIBE_POLICY_SID
    )
    assert subscribe_statement is not None
    assert subscribe_statement["Principal"] == {"AWS": open_bio}
    # Notifications and the publish marker are untouched: other stacks use them.
    assert (
        bucket_lib._find_policy_statement(
            plan.sns_policy, bucket_lib.SNS_PUBLISH_POLICY_SID
        )
        == shared_sns_policy["Statement"][1]
    )

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


def test_revocation_applies_writes_after_rechecking_baselines() -> None:
    bucket = "protology"
    region = "us-east-2"
    owning_account = "573011045968"
    staging = "arn:aws:iam::712023778557:root"
    open_bio = "arn:aws:iam::867344438354:root"
    topic_arn = f"arn:aws:sns:{region}:{owning_account}:quilt-protology-notifications"
    shared_bucket_policy = _quilt_bucket_policy(bucket, [staging, open_bio])
    shared_sns_policy = bucket_lib.build_sns_topic_policy(
        None, bucket, topic_arn, owning_account, [staging, open_bio]
    )
    s3_client, s3_stubber, sns_client, sns_stubber = _revocation_stubbers(
        bucket=bucket,
        region=region,
        topic_arn=topic_arn,
        bucket_policy=shared_bucket_policy,
        sns_policy=shared_sns_policy,
    )
    s3_stubber.activate()
    sns_stubber.activate()

    plan = bucket_lib.build_bucket_revocation_plan(
        bucket,
        region,
        owning_account,
        control_account_id="712023778557",
        s3_client=s3_client,
        sns_client=sns_client,
    )

    # Both baselines are revalidated before the first write, then each write
    # rechecks its own resource immediately beforehand.
    s3_stubber.add_response(
        "get_bucket_policy",
        {"Policy": json.dumps(shared_bucket_policy)},
        {"Bucket": bucket},
    )
    sns_stubber.add_response(
        "get_topic_attributes",
        {"Attributes": {"Policy": json.dumps(shared_sns_policy)}},
        {"TopicArn": topic_arn},
    )
    sns_stubber.add_response(
        "get_topic_attributes",
        {"Attributes": {"Policy": json.dumps(shared_sns_policy)}},
        {"TopicArn": topic_arn},
    )
    sns_stubber.add_response(
        "set_topic_attributes",
        {},
        {
            "TopicArn": topic_arn,
            "AttributeName": "Policy",
            "AttributeValue": json.dumps(plan.sns_policy),
        },
    )
    s3_stubber.add_response(
        "get_bucket_policy",
        {"Policy": json.dumps(shared_bucket_policy)},
        {"Bucket": bucket},
    )
    s3_stubber.add_response(
        "put_bucket_policy",
        {},
        {"Bucket": bucket, "Policy": json.dumps(plan.bucket_policy)},
    )

    bucket_lib.apply_bucket_revocation(plan, s3_client=s3_client, sns_client=sns_client)

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


def test_revocation_rejects_drift_before_writing() -> None:
    bucket = "protology"
    region = "us-east-2"
    owning_account = "573011045968"
    staging = "arn:aws:iam::712023778557:root"
    open_bio = "arn:aws:iam::867344438354:root"
    topic_arn = f"arn:aws:sns:{region}:{owning_account}:quilt-protology-notifications"
    shared_bucket_policy = _quilt_bucket_policy(bucket, [staging, open_bio])
    s3_client, s3_stubber, sns_client, sns_stubber = _revocation_stubbers(
        bucket=bucket,
        region=region,
        topic_arn=topic_arn,
        bucket_policy=shared_bucket_policy,
        sns_policy=None,
    )
    # A concurrent writer changed the bucket policy after planning.
    s3_stubber.add_response(
        "get_bucket_policy",
        {"Policy": json.dumps(_quilt_bucket_policy(bucket, [staging]))},
        {"Bucket": bucket},
    )
    sns_stubber.add_client_error(
        "get_topic_attributes",
        service_error_code="NotFound",
        expected_params={"TopicArn": topic_arn},
    )
    s3_stubber.activate()
    sns_stubber.activate()

    plan = bucket_lib.build_bucket_revocation_plan(
        bucket,
        region,
        owning_account,
        control_account_id="712023778557",
        s3_client=s3_client,
        sns_client=sns_client,
    )
    with pytest.raises(bucket_lib.PreparationDriftError, match="bucket policy"):
        bucket_lib.apply_bucket_revocation(
            plan, s3_client=s3_client, sns_client=sns_client
        )

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


def test_revocation_deletes_bucket_policy_when_nothing_would_remain() -> None:
    """An empty Statement list is invalid, so the policy is deleted instead."""
    bucket = "protology"
    region = "us-east-2"
    owning_account = "573011045968"
    staging = "arn:aws:iam::712023778557:root"
    topic_arn = f"arn:aws:sns:{region}:{owning_account}:quilt-protology-notifications"
    quilt_only_policy = bucket_lib.merge_bucket_policy(
        None,
        bucket_lib.build_quilt_policy_statement(bucket, "", principals=[staging]),
    )
    s3_client, s3_stubber, sns_client, sns_stubber = _revocation_stubbers(
        bucket=bucket,
        region=region,
        topic_arn=topic_arn,
        bucket_policy=quilt_only_policy,
        sns_policy=None,
    )
    # Upfront baseline check, then the recheck immediately before the delete.
    for _ in range(2):
        s3_stubber.add_response(
            "get_bucket_policy",
            {"Policy": json.dumps(quilt_only_policy)},
            {"Bucket": bucket},
        )
    sns_stubber.add_client_error(
        "get_topic_attributes",
        service_error_code="NotFound",
        expected_params={"TopicArn": topic_arn},
    )
    s3_stubber.add_response("delete_bucket_policy", {}, {"Bucket": bucket})
    s3_stubber.activate()
    sns_stubber.activate()

    plan = bucket_lib.build_bucket_revocation_plan(
        bucket,
        region,
        owning_account,
        principals=[staging],
        s3_client=s3_client,
        sns_client=sns_client,
    )
    assert plan.remove_bucket_policy is True
    assert plan.bucket_policy_changed is True
    assert plan.bucket_policy is None
    bucket_lib.apply_bucket_revocation(plan, s3_client=s3_client, sns_client=sns_client)

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


def test_revocation_is_a_noop_for_an_ungranted_principal() -> None:
    bucket = "protology"
    region = "us-east-2"
    owning_account = "573011045968"
    staging = "arn:aws:iam::712023778557:root"
    topic_arn = f"arn:aws:sns:{region}:{owning_account}:quilt-protology-notifications"
    staging_policy = _quilt_bucket_policy(bucket, [staging])
    s3_client, s3_stubber, sns_client, sns_stubber = _revocation_stubbers(
        bucket=bucket,
        region=region,
        topic_arn=topic_arn,
        bucket_policy=staging_policy,
        sns_policy=None,
    )
    s3_stubber.activate()
    sns_stubber.activate()

    plan = bucket_lib.build_bucket_revocation_plan(
        bucket,
        region,
        owning_account,
        control_account_id="867344438354",
        s3_client=s3_client,
        sns_client=sns_client,
    )

    assert plan.changed is False
    assert plan.principals_removed == ()
    assert plan.principals_not_present == ("arn:aws:iam::867344438354:root",)
    assert plan.principals_after == (staging,)
    # No writes are attempted, so no further stub responses are consumed.
    bucket_lib.apply_bucket_revocation(plan, s3_client=s3_client, sns_client=sns_client)

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


def _fake_bucket_revocation_plan(
    *,
    changed: bool = True,
    remove_bucket_policy: bool = False,
) -> bucket_lib.BucketRevocationPlan:
    staging = "arn:aws:iam::712023778557:root"
    open_bio = "arn:aws:iam::867344438354:root"
    return bucket_lib.BucketRevocationPlan(
        bucket="bucket",
        region="us-west-2",
        owning_account="111122223333",
        requested_principals=(staging,),
        sns_topic_arn="arn:aws:sns:us-west-2:111122223333:quilt-bucket-notifications",
        bucket_policy={"Version": "2012-10-17", "Statement": [{"Sid": "bucket"}]},
        sns_policy={"Version": "2012-10-17", "Statement": [{"Sid": "sns"}]},
        original_bucket_policy={"Version": "2012-10-17", "Statement": []},
        original_sns_policy={"Version": "2012-10-17", "Statement": []},
        topic_exists=True,
        bucket_policy_changed=changed,
        sns_policy_changed=changed,
        remove_bucket_policy=remove_bucket_policy,
        bucket_principals_before=(staging, open_bio) if changed else (open_bio,),
        bucket_principals_after=(open_bio,),
        sns_principals_before=(staging, open_bio) if changed else (open_bio,),
        sns_principals_after=(open_bio,),
    )


def _install_revoke_fakes(
    monkeypatch, plan: bucket_lib.BucketRevocationPlan
) -> list[bucket_lib.BucketRevocationPlan]:
    session = SimpleNamespace(client=lambda service_name, region_name=None: object())
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "resolve_bucket_session",
        lambda *args, **kwargs: (session, object(), "us-west-2", None),
    )
    monkeypatch.setattr(
        bucket_tool, "_get_session_account_id", lambda _session: "111122223333"
    )
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "build_bucket_revocation_plan",
        lambda *args, **kwargs: plan,
    )
    applied: list[bucket_lib.BucketRevocationPlan] = []
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "apply_bucket_revocation",
        lambda candidate, **kwargs: applied.append(candidate),
    )
    monkeypatch.setattr(
        bucket_tool.stack_lib,
        "resolve_catalog_context",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("revoke must not resolve or authenticate a catalog")
        ),
    )
    return applied


def test_revoke_dry_run_reports_removals_without_writes(monkeypatch, capsys) -> None:
    plan = _fake_bucket_revocation_plan()
    applied = _install_revoke_fakes(monkeypatch, plan)
    monkeypatch.setattr(bucket_tool, "_print_json", lambda _console, _document: None)

    result = bucket_tool.main(
        ["revoke", "bucket", "--control-account-id", "712023778557", "--dry-run"]
    )

    assert result == 0
    assert applied == []
    output = capsys.readouterr().out
    assert "Bucket revoke dry-run" in output
    assert "Principals removed: arn:aws:iam::712023778557:root" in output
    assert "Principals remaining: arn:aws:iam::867344438354:root" in output


def test_revoke_json_summary_reports_removed_and_remaining(monkeypatch, capsys) -> None:
    plan = _fake_bucket_revocation_plan()
    applied = _install_revoke_fakes(monkeypatch, plan)

    result = bucket_tool.main(
        [
            "revoke",
            "bucket",
            "--principal",
            "arn:aws:iam::712023778557:root",
            "--json",
            "--yes",
        ]
    )

    assert result == 0
    assert applied == [plan]
    assert json.loads(capsys.readouterr().out) == {
        "bucket": "bucket",
        "region": "us-west-2",
        "owning_account": "111122223333",
        "principals_removed": ["arn:aws:iam::712023778557:root"],
        "principals_remaining": ["arn:aws:iam::867344438354:root"],
        "sns_topic_arn": (
            "arn:aws:sns:us-west-2:111122223333:quilt-bucket-notifications"
        ),
    }


def test_revoke_noop_plan_applies_nothing(monkeypatch, capsys) -> None:
    plan = _fake_bucket_revocation_plan(changed=False)
    applied = _install_revoke_fakes(monkeypatch, plan)

    result = bucket_tool.main(
        ["revoke", "bucket", "--control-account-id", "712023778557", "--yes"]
    )

    assert result == 0
    assert applied == []
    output = capsys.readouterr().out
    assert "No Quilt grants to revoke on s3://bucket." in output
    assert "Requested but not granted (no change)" in output


def test_revoke_requires_control_account_or_principal(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "resolve_bucket_session",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("revoke must validate inputs before touching AWS")
        ),
    )

    assert bucket_tool.main(["revoke", "bucket"]) == 1
    assert "--control-account-id" in capsys.readouterr().err


def test_revoke_rejects_non_arn_principal(capsys) -> None:
    assert bucket_tool.main(["revoke", "bucket", "--principal", "not-an-arn"]) == 1
    assert "must be an IAM role ARN" in capsys.readouterr().err


def test_revoke_json_requires_yes(capsys) -> None:
    assert (
        bucket_tool.main(
            ["revoke", "bucket", "--control-account-id", "712023778557", "--json"]
        )
        == 1
    )
    assert "--json requires --yes" in capsys.readouterr().err


def test_prepare_dry_run_reports_principal_delta(monkeypatch, capsys) -> None:
    plan = _fake_bucket_preparation_plan()
    _install_prepare_fakes(monkeypatch, plan)
    monkeypatch.setattr(bucket_tool, "_print_json", lambda _console, _document: None)

    result = bucket_tool.main(
        ["prepare", "bucket", "--control-account-id", "123456789012", "--dry-run"]
    )

    assert result == 0
    output = capsys.readouterr().out
    assert "Principals already granted: arn:aws:iam::867344438354:root" in output
    assert "Principals added: arn:aws:iam::123456789012:root" in output
    assert "Principals removed: (none)" in output
    assert (
        "Effective principals: arn:aws:iam::123456789012:root, "
        "arn:aws:iam::867344438354:root" in output
    )


def test_prepare_accepts_account_root_principal(monkeypatch, capsys) -> None:
    """A shared bucket must be able to name each stack's control account root."""
    plan = _fake_bucket_preparation_plan()
    seen: dict[str, Any] = {}
    _install_prepare_fakes(monkeypatch, plan)

    def _record_plan(*_args: Any, **kwargs: Any) -> bucket_lib.BucketPreparationPlan:
        seen["kwargs"] = kwargs
        return plan

    monkeypatch.setattr(
        bucket_tool.bucket_lib, "build_bucket_preparation_plan", _record_plan
    )
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "apply_bucket_preparation",
        lambda *args, **kwargs: None,
    )

    result = bucket_tool.main(
        [
            "prepare",
            "bucket",
            "--principal",
            "arn:aws:iam::712023778557:root",
            "--json",
            "--yes",
        ]
    )

    assert result == 0
    assert seen["kwargs"]["principals"] == ["arn:aws:iam::712023778557:root"]
    assert "Error" not in capsys.readouterr().err


def test_revocation_refuses_to_start_when_sns_policy_drifted() -> None:
    """Neither policy is written once either baseline has moved."""
    bucket = "protology"
    region = "us-east-2"
    owning_account = "573011045968"
    staging = "arn:aws:iam::712023778557:root"
    open_bio = "arn:aws:iam::867344438354:root"
    topic_arn = f"arn:aws:sns:{region}:{owning_account}:quilt-protology-notifications"
    shared_bucket_policy = _quilt_bucket_policy(bucket, [staging, open_bio])
    shared_sns_policy = bucket_lib.build_sns_topic_policy(
        None, bucket, topic_arn, owning_account, [staging, open_bio]
    )
    s3_client, s3_stubber, sns_client, sns_stubber = _revocation_stubbers(
        bucket=bucket,
        region=region,
        topic_arn=topic_arn,
        bucket_policy=shared_bucket_policy,
        sns_policy=shared_sns_policy,
    )
    s3_stubber.add_response(
        "get_bucket_policy",
        {"Policy": json.dumps(shared_bucket_policy)},
        {"Bucket": bucket},
    )
    # A concurrent writer touched only the topic policy after planning.
    sns_stubber.add_response(
        "get_topic_attributes",
        {
            "Attributes": {
                "Policy": json.dumps(
                    bucket_lib.build_sns_topic_policy(
                        None, bucket, topic_arn, owning_account, [staging]
                    )
                )
            }
        },
        {"TopicArn": topic_arn},
    )
    s3_stubber.activate()
    sns_stubber.activate()

    plan = bucket_lib.build_bucket_revocation_plan(
        bucket,
        region,
        owning_account,
        control_account_id="712023778557",
        s3_client=s3_client,
        sns_client=sns_client,
    )
    with pytest.raises(bucket_lib.PreparationDriftError, match="SNS topic policy"):
        bucket_lib.apply_bucket_revocation(
            plan, s3_client=s3_client, sns_client=sns_client
        )

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


@pytest.mark.parametrize(
    "principal",
    [
        "not-an-arn",
        "arn:aws:iam::abc:root",
        "arn:aws:iam::1234:root",
        "arn:aws:iam::712023778557",
        "arn:aws:iam::712023778557:group/admins",
        "arn:aws:iam::712023778557:role/",
        "arn:aws:s3:::bucket",
    ],
)
def test_prepare_rejects_malformed_principals(principal, capsys) -> None:
    assert bucket_tool.main(["prepare", "bucket", "--principal", principal]) == 1
    assert (
        "must be an IAM role ARN, user ARN, or account root" in capsys.readouterr().err
    )


@pytest.mark.parametrize(
    "principal",
    [
        "arn:aws:iam::712023778557:root",
        "arn:aws:iam::712023778557:role/quilt-registry",
        "arn:aws:iam::712023778557:role/path/to/QuiltRole",
    ],
)
def test_principal_arn_validator_accepts_roles_and_roots(principal) -> None:
    assert bucket_tool._principal_arn_error([principal]) is None


def test_shared_bucket_lifecycle_prepare_prepare_revoke() -> None:
    """The issue's full lifecycle, with writes: prepare A, prepare B, revoke A.

    Walks the real AWS call sequence so the accumulate/revoke contract is
    verified end to end rather than only at the planning layer.
    """
    bucket = "protology"
    region = "us-east-2"
    owning_account = "573011045968"
    staging = "arn:aws:iam::712023778557:root"
    open_bio = "arn:aws:iam::867344438354:root"
    topic_arn = f"arn:aws:sns:{region}:{owning_account}:quilt-protology-notifications"
    unrelated = {
        "Sid": "DataScienceTeam",
        "Effect": "Allow",
        "Principal": {"AWS": "arn:aws:iam::999988887777:role/analyst"},
        "Action": ["s3:GetObject"],
        "Resource": ["arn:aws:s3:::protology/*"],
    }
    policy_0 = {"Version": "2012-10-17", "Statement": [unrelated]}
    policy_1 = bucket_lib.merge_bucket_policy(
        policy_0,
        bucket_lib.build_quilt_policy_statement(bucket, "", principals=[staging]),
    )
    policy_2 = bucket_lib.merge_bucket_policy(
        policy_1,
        bucket_lib.build_quilt_policy_statement(bucket, "", principals=[open_bio]),
    )
    sns_1 = bucket_lib.build_sns_topic_policy(
        None, bucket, topic_arn, owning_account, [staging]
    )
    sns_2 = bucket_lib.build_sns_topic_policy(
        sns_1, bucket, topic_arn, owning_account, [open_bio]
    )
    notifications = bucket_lib.build_bucket_notification_configuration({}, topic_arn)

    s3_client = _client("s3", region_name=region)
    s3_stubber = Stubber(s3_client)
    sns_client = _client("sns", region_name=region)
    sns_stubber = Stubber(sns_client)

    def queue_policy(policy: dict[str, Any]) -> None:
        s3_stubber.add_response(
            "get_bucket_policy", {"Policy": json.dumps(policy)}, {"Bucket": bucket}
        )

    def queue_notifications(config: dict[str, Any]) -> None:
        s3_stubber.add_response(
            "get_bucket_notification_configuration", config, {"Bucket": bucket}
        )

    def queue_topic_policy(policy: dict[str, Any]) -> None:
        sns_stubber.add_response(
            "get_topic_attributes",
            {"Attributes": {"Policy": json.dumps(policy)}},
            {"TopicArn": topic_arn},
        )

    def queue_topic_missing() -> None:
        sns_stubber.add_client_error(
            "get_topic_attributes",
            service_error_code="NotFound",
            expected_params={"TopicArn": topic_arn},
        )

    # Step 1: prepare for quilt-staging on a bucket with no topic yet.
    queue_policy(policy_0)
    queue_notifications({})
    queue_topic_missing()
    queue_policy(policy_0)
    queue_notifications({})
    queue_topic_missing()
    sns_stubber.add_response(
        "create_topic",
        {"TopicArn": topic_arn},
        {"Name": "quilt-protology-notifications"},
    )
    queue_topic_policy(
        bucket_lib._build_default_sns_owner_policy(topic_arn, owning_account)
    )
    sns_stubber.add_response(
        "set_topic_attributes",
        {},
        {
            "TopicArn": topic_arn,
            "AttributeName": "Policy",
            "AttributeValue": json.dumps(sns_1),
        },
    )
    queue_policy(policy_0)
    s3_stubber.add_response(
        "put_bucket_policy", {}, {"Bucket": bucket, "Policy": json.dumps(policy_1)}
    )
    queue_notifications({})
    s3_stubber.add_response(
        "put_bucket_notification_configuration",
        {},
        {"Bucket": bucket, "NotificationConfiguration": notifications},
    )

    # Step 2: prepare for open-quilt-bio; only the two policies change.
    queue_policy(policy_1)
    queue_notifications(notifications)
    queue_topic_policy(sns_1)
    queue_policy(policy_1)
    queue_notifications(notifications)
    queue_topic_policy(sns_1)
    queue_topic_policy(sns_1)
    sns_stubber.add_response(
        "set_topic_attributes",
        {},
        {
            "TopicArn": topic_arn,
            "AttributeName": "Policy",
            "AttributeValue": json.dumps(sns_2),
        },
    )
    queue_policy(policy_1)
    s3_stubber.add_response(
        "put_bucket_policy", {}, {"Bucket": bucket, "Policy": json.dumps(policy_2)}
    )

    s3_stubber.activate()
    sns_stubber.activate()

    first = bucket_lib.build_bucket_preparation_plan(
        bucket,
        region,
        owning_account,
        control_account_id="712023778557",
        s3_client=s3_client,
        sns_client=sns_client,
    )
    assert first.principals_before == ()
    assert first.principals_added == (staging,)
    bucket_lib.apply_bucket_preparation(
        first, s3_client=s3_client, sns_client=sns_client
    )

    second = bucket_lib.build_bucket_preparation_plan(
        bucket,
        region,
        owning_account,
        control_account_id="867344438354",
        s3_client=s3_client,
        sns_client=sns_client,
    )
    assert second.principals_before == (staging,)
    assert second.principals_added == (open_bio,)
    assert second.principals_removed == ()
    assert second.notification_configuration_changed is False
    bucket_lib.apply_bucket_preparation(
        second, s3_client=s3_client, sns_client=sns_client
    )
    assert second.bucket_policy == policy_2
    assert second.sns_policy == sns_2

    # Step 3: revoke quilt-staging; open-quilt-bio keeps working.
    queue_policy(policy_2)
    queue_topic_policy(sns_2)
    revocation = bucket_lib.build_bucket_revocation_plan(
        bucket,
        region,
        owning_account,
        control_account_id="712023778557",
        s3_client=s3_client,
        sns_client=sns_client,
    )
    assert revocation.principals_removed == (staging,)
    assert revocation.principals_after == (open_bio,)
    assert revocation.remove_bucket_policy is False

    queue_policy(policy_2)
    queue_topic_policy(sns_2)
    queue_topic_policy(sns_2)
    sns_stubber.add_response(
        "set_topic_attributes",
        {},
        {
            "TopicArn": topic_arn,
            "AttributeName": "Policy",
            "AttributeValue": json.dumps(revocation.sns_policy),
        },
    )
    queue_policy(policy_2)
    s3_stubber.add_response(
        "put_bucket_policy",
        {},
        {"Bucket": bucket, "Policy": json.dumps(revocation.bucket_policy)},
    )
    bucket_lib.apply_bucket_revocation(
        revocation, s3_client=s3_client, sns_client=sns_client
    )

    final_quilt = bucket_lib._find_policy_statement(
        revocation.bucket_policy, bucket_lib.QUILT_POLICY_SID
    )
    assert final_quilt is not None
    assert final_quilt["Principal"] == {"AWS": open_bio}
    assert (
        bucket_lib._find_policy_statement(revocation.bucket_policy, "DataScienceTeam")
        == unrelated
    )
    final_subscribe = bucket_lib._find_policy_statement(
        revocation.sns_policy, bucket_lib.SNS_SUBSCRIBE_POLICY_SID
    )
    assert final_subscribe is not None
    assert final_subscribe["Principal"] == {"AWS": open_bio}
    assert (
        bucket_lib._find_policy_statement(
            revocation.sns_policy, bucket_lib.SNS_PUBLISH_POLICY_SID
        )
        == sns_2["Statement"][1]
    )

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


def test_repeated_principal_is_normalized_on_first_insert() -> None:
    """A duplicated --principal must not cost a second, cosmetic write."""
    statement = bucket_lib.build_quilt_policy_statement(
        "bucket", "", principals=["arn:aws:iam::712023778557:root"] * 2
    )
    assert statement["Principal"] == {"AWS": "arn:aws:iam::712023778557:root"}

    first = bucket_lib.merge_bucket_policy(None, statement)
    assert bucket_lib.merge_bucket_policy(first, statement) == first


def test_repeated_principal_is_normalized_in_sns_subscribe_statement() -> None:
    topic_arn = "arn:aws:sns:us-east-2:573011045968:quilt-protology-notifications"
    duplicated = ["arn:aws:iam::712023778557:root"] * 2
    policy = bucket_lib.build_sns_topic_policy(
        None, "protology", topic_arn, "573011045968", duplicated
    )
    subscribe = bucket_lib._find_policy_statement(
        policy, bucket_lib.SNS_SUBSCRIBE_POLICY_SID
    )
    assert subscribe is not None
    assert subscribe["Principal"] == {"AWS": "arn:aws:iam::712023778557:root"}
    assert (
        bucket_lib.build_sns_topic_policy(
            policy, "protology", topic_arn, "573011045968", duplicated
        )
        == policy
    )


def test_resolve_principal_list_dedupes_requested_principals() -> None:
    assert bucket_lib.resolve_principal_list(
        None,
        [
            "arn:aws:iam::712023778557:root",
            "arn:aws:iam::867344438354:root",
            "arn:aws:iam::712023778557:root",
        ],
    ) == (
        "arn:aws:iam::712023778557:root",
        "arn:aws:iam::867344438354:root",
    )


def test_revocation_refuses_to_rewrite_a_topic_without_the_bucket_marker() -> None:
    """A same-named topic quiltx did not prepare must not be rewritten."""
    bucket = "protology"
    region = "us-east-2"
    owning_account = "573011045968"
    staging = "arn:aws:iam::712023778557:root"
    topic_arn = f"arn:aws:sns:{region}:{owning_account}:quilt-protology-notifications"
    # Someone else's topic that happens to carry the Quilt subscribe Sid but not
    # the bucket-specific publish marker.
    foreign_sns_policy = {
        "Version": "2008-10-17",
        "Statement": [
            bucket_lib._build_sns_topic_subscribe_policy_statement(topic_arn, [staging])
        ],
    }
    s3_client, s3_stubber, sns_client, sns_stubber = _revocation_stubbers(
        bucket=bucket,
        region=region,
        topic_arn=topic_arn,
        bucket_policy=_quilt_bucket_policy(bucket, [staging]),
        sns_policy=foreign_sns_policy,
    )
    s3_stubber.activate()
    sns_stubber.activate()

    with pytest.raises(bucket_lib.NotificationConflictError, match="ownership marker"):
        bucket_lib.build_bucket_revocation_plan(
            bucket,
            region,
            owning_account,
            control_account_id="712023778557",
            s3_client=s3_client,
            sns_client=sns_client,
        )

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


def test_revocation_ignores_an_unmarked_topic_it_would_not_touch() -> None:
    """An unrelated same-named topic must not block withdrawing the S3 grant."""
    bucket = "protology"
    region = "us-east-2"
    owning_account = "573011045968"
    staging = "arn:aws:iam::712023778557:root"
    topic_arn = f"arn:aws:sns:{region}:{owning_account}:quilt-protology-notifications"
    unrelated_sns_policy = {
        "Version": "2008-10-17",
        "Statement": [{"Sid": "SomeoneElse", "Effect": "Allow"}],
    }
    s3_client, s3_stubber, sns_client, sns_stubber = _revocation_stubbers(
        bucket=bucket,
        region=region,
        topic_arn=topic_arn,
        bucket_policy=_quilt_bucket_policy(bucket, [staging]),
        sns_policy=unrelated_sns_policy,
    )
    s3_stubber.activate()
    sns_stubber.activate()

    plan = bucket_lib.build_bucket_revocation_plan(
        bucket,
        region,
        owning_account,
        control_account_id="712023778557",
        s3_client=s3_client,
        sns_client=sns_client,
    )

    assert plan.sns_policy is None
    assert plan.sns_policy_changed is False
    assert plan.bucket_policy_changed is True
    assert plan.principals_removed == (staging,)

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


@pytest.mark.parametrize(
    "account_id",
    ["1234567890", "1234567890123", "abcdefghijkl", "\u0661" * 12, "12345678901a"],
)
def test_control_account_id_must_be_twelve_ascii_digits(account_id) -> None:
    assert bucket_tool._control_account_id_error(account_id) is not None


@pytest.mark.parametrize(
    "principal",
    [
        "arn:aws:iam::123456789012:role/bad role",
        "arn:aws:iam::123456789012:role//nested",
        "arn:aws:iam::123456789012:role/" + "x" * 65,
        "arn:aws:iam::\u0661\u0661\u0661\u0661\u0661\u0661\u0661\u0661\u0661\u0661"
        "\u0661\u0661:root",
    ],
)
def test_principal_arn_validator_rejects_malformed_arns(principal) -> None:
    assert bucket_tool._principal_arn_error([principal]) is not None


@pytest.mark.parametrize(
    "principal",
    [
        "arn:aws:iam::123456789012:root",
        "arn:aws:iam::123456789012:role/quilt-registry",
        "arn:aws:iam::123456789012:role/service-role/QuiltRole",
        "arn:aws:iam::123456789012:role/Quilt_Role+1=a,b.c@d-e",
    ],
)
def test_principal_arn_validator_accepts_valid_iam_grammar(principal) -> None:
    assert bucket_tool._principal_arn_error([principal]) is None


def test_preparation_plan_reports_kept_principals_when_narrowing() -> None:
    """Naming a narrower set does not withdraw the wider grant; say so."""
    bucket = "protology"
    region = "us-east-2"
    owning_account = "573011045968"
    root = "arn:aws:iam::712023778557:root"
    role = "arn:aws:iam::712023778557:role/QuiltRegistry"
    topic_arn = f"arn:aws:sns:{region}:{owning_account}:quilt-protology-notifications"
    s3_client = _client("s3", region_name=region)
    s3_stubber = Stubber(s3_client)
    sns_client = _client("sns", region_name=region)
    sns_stubber = Stubber(sns_client)
    _stub_prepare_reads(
        s3_stubber,
        sns_stubber,
        bucket=bucket,
        topic_arn=topic_arn,
        bucket_policy=_quilt_bucket_policy(bucket, [root]),
        sns_policy=bucket_lib.build_sns_topic_policy(
            None, bucket, topic_arn, owning_account, [root]
        ),
    )
    s3_stubber.activate()
    sns_stubber.activate()

    plan = bucket_lib.build_bucket_preparation_plan(
        bucket,
        region,
        owning_account,
        principals=[role],
        s3_client=s3_client,
        sns_client=sns_client,
    )

    assert plan.principals_added == (role,)
    assert plan.principals_removed == ()
    # The root grant survives, so the narrowing did not take effect.
    assert plan.principals_kept == (root,)
    assert plan.principals_after == tuple(sorted([root, role]))

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


def test_prepare_dry_run_warns_that_narrowing_kept_the_wider_grant(
    monkeypatch, capsys
) -> None:
    plan = _fake_bucket_preparation_plan()
    _install_prepare_fakes(monkeypatch, plan)
    monkeypatch.setattr(bucket_tool, "_print_json", lambda _console, _document: None)

    result = bucket_tool.main(
        ["prepare", "bucket", "--control-account-id", "123456789012", "--dry-run"]
    )

    assert result == 0
    output = capsys.readouterr().out
    assert "Kept:" in output
    assert "arn:aws:iam::867344438354:root" in output
    assert "quiltx bucket revoke bucket --principal" in output


def test_preparation_plan_reports_nothing_kept_when_request_covers_everything() -> None:
    """Re-preparing the full principal set must not emit a spurious Kept line."""
    bucket = "protology"
    region = "us-east-2"
    owning_account = "573011045968"
    staging = "arn:aws:iam::712023778557:root"
    open_bio = "arn:aws:iam::867344438354:root"
    topic_arn = f"arn:aws:sns:{region}:{owning_account}:quilt-protology-notifications"
    s3_client = _client("s3", region_name=region)
    s3_stubber = Stubber(s3_client)
    sns_client = _client("sns", region_name=region)
    sns_stubber = Stubber(sns_client)
    _stub_prepare_reads(
        s3_stubber,
        sns_stubber,
        bucket=bucket,
        topic_arn=topic_arn,
        bucket_policy=_quilt_bucket_policy(bucket, [staging, open_bio]),
        sns_policy=bucket_lib.build_sns_topic_policy(
            None, bucket, topic_arn, owning_account, [staging, open_bio]
        ),
    )
    s3_stubber.activate()
    sns_stubber.activate()

    plan = bucket_lib.build_bucket_preparation_plan(
        bucket,
        region,
        owning_account,
        principals=[staging, open_bio],
        s3_client=s3_client,
        sns_client=sns_client,
    )

    assert plan.principals_kept == ()
    assert plan.bucket_policy_changed is False

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


def test_revocation_never_reports_a_removal_it_will_not_write() -> None:
    """Reported principals come from the planned documents, not from intent."""
    bucket = "protology"
    region = "us-east-2"
    owning_account = "573011045968"
    staging = "arn:aws:iam::712023778557:root"
    topic_arn = f"arn:aws:sns:{region}:{owning_account}:quilt-protology-notifications"
    # Topic policy carrying the marker but no subscribe statement at all, so the
    # SNS half of the revoke is a no-op while the S3 half proceeds.
    marker_only = {
        "Version": "2008-10-17",
        "Statement": [
            bucket_lib._build_sns_topic_publish_policy_statement(
                bucket, topic_arn, owning_account
            )
        ],
    }
    s3_client, s3_stubber, sns_client, sns_stubber = _revocation_stubbers(
        bucket=bucket,
        region=region,
        topic_arn=topic_arn,
        bucket_policy=_quilt_bucket_policy(bucket, [staging]),
        sns_policy=marker_only,
    )
    s3_stubber.activate()
    sns_stubber.activate()

    plan = bucket_lib.build_bucket_revocation_plan(
        bucket,
        region,
        owning_account,
        control_account_id="712023778557",
        s3_client=s3_client,
        sns_client=sns_client,
    )

    assert plan.sns_policy_changed is False
    assert plan.sns_principals_after == plan.sns_principals_before
    # The S3 grant is genuinely withdrawn, so the removal is real.
    assert plan.principals_removed == (staging,)
    assert plan.handoff()["principals_removed"] == [staging]

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


def test_revocation_writes_the_data_grant_before_notifications(monkeypatch) -> None:
    """An interrupted revoke must fail closed: S3 access goes first."""
    bucket = "protology"
    region = "us-east-2"
    owning_account = "573011045968"
    staging = "arn:aws:iam::712023778557:root"
    open_bio = "arn:aws:iam::867344438354:root"
    topic_arn = f"arn:aws:sns:{region}:{owning_account}:quilt-protology-notifications"
    shared_bucket_policy = _quilt_bucket_policy(bucket, [staging, open_bio])
    shared_sns_policy = bucket_lib.build_sns_topic_policy(
        None, bucket, topic_arn, owning_account, [staging, open_bio]
    )
    s3_client, s3_stubber, sns_client, sns_stubber = _revocation_stubbers(
        bucket=bucket,
        region=region,
        topic_arn=topic_arn,
        bucket_policy=shared_bucket_policy,
        sns_policy=shared_sns_policy,
    )
    s3_stubber.activate()
    sns_stubber.activate()
    plan = bucket_lib.build_bucket_revocation_plan(
        bucket,
        region,
        owning_account,
        control_account_id="712023778557",
        s3_client=s3_client,
        sns_client=sns_client,
    )

    calls: list[str] = []

    def record(name: str, result: Any = None):
        def _hook(*_args: Any, **_kwargs: Any):
            calls.append(name)
            return result

        return _hook

    s3_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.assert_no_pending_responses()
    sns_stubber.deactivate()
    monkeypatch.setattr(
        bucket_lib, "_assert_bucket_revocation_is_current", record("assert")
    )
    monkeypatch.setattr(
        bucket_lib,
        "get_bucket_policy",
        record("get_bucket_policy", shared_bucket_policy),
    )
    monkeypatch.setattr(bucket_lib, "apply_bucket_policy", record("put_bucket_policy"))
    monkeypatch.setattr(
        bucket_lib,
        "_sns_policy_if_topic_exists",
        record("get_topic_policy", (True, shared_sns_policy)),
    )
    monkeypatch.setattr(
        bucket_lib, "apply_sns_topic_policy", record("set_topic_policy")
    )

    bucket_lib.apply_bucket_revocation(plan, s3_client=object(), sns_client=object())

    assert calls == [
        "assert",
        "get_bucket_policy",
        "put_bucket_policy",
        "get_topic_policy",
        "set_topic_policy",
    ]
    assert calls.index("put_bucket_policy") < calls.index("set_topic_policy")


def test_add_still_accepts_iam_user_principals() -> None:
    """Sharing the validator with prepare must not break `add`'s accepted input."""
    assert (
        bucket_tool._principal_arn_error(["arn:aws:iam::123456789012:user/svc"]) is None
    )
    assert (
        bucket_tool._principal_arn_error(["arn:aws:iam::123456789012:user/team/svc"])
        is None
    )
    # Groups are not valid resource-policy principals, so they stay rejected.
    assert (
        bucket_tool._principal_arn_error(["arn:aws:iam::123456789012:group/admins"])
        is not None
    )


def _quilt_statement_shaped(**overrides: Any) -> dict[str, Any]:
    statement = {
        "Sid": bucket_lib.QUILT_POLICY_SID,
        "Effect": "Allow",
        "Principal": {"AWS": "arn:aws:iam::712023778557:root"},
        "Action": list(bucket_lib.QUILT_POLICY_ACTIONS),
        "Resource": ["arn:aws:s3:::protology", "arn:aws:s3:::protology/*"],
    }
    statement.update(overrides)
    return statement


def test_accumulation_refuses_a_wildcard_principal() -> None:
    """A `*` grant must not be carried into Quilt's read/write statement."""
    existing = {
        "Version": "2012-10-17",
        "Statement": [_quilt_statement_shaped(Principal={"AWS": "*"})],
    }
    with pytest.raises(bucket_lib.PolicyConflictError, match="wildcard principal"):
        bucket_lib.merge_bucket_policy(
            existing,
            bucket_lib.build_quilt_policy_statement("protology", "867344438354"),
        )


def test_accumulation_refuses_a_wildcard_among_several_principals() -> None:
    existing = {
        "Version": "2012-10-17",
        "Statement": [
            _quilt_statement_shaped(
                Principal={"AWS": ["arn:aws:iam::712023778557:root", "*"]}
            )
        ],
    }
    with pytest.raises(bucket_lib.PolicyConflictError, match=r"wildcard principal \*"):
        bucket_lib.merge_bucket_policy(
            existing,
            bucket_lib.build_quilt_policy_statement("protology", "867344438354"),
        )


def test_accumulation_refuses_a_deny_lockdown_with_a_wildcard() -> None:
    """The dangerous case: Deny * would become Allow * on Quilt's actions."""
    existing = {
        "Version": "2012-10-17",
        "Statement": [_quilt_statement_shaped(Effect="Deny", Principal={"AWS": "*"})],
    }
    with pytest.raises(bucket_lib.PolicyConflictError, match="not 'Allow'"):
        bucket_lib.merge_bucket_policy(
            existing,
            bucket_lib.build_quilt_policy_statement("protology", "867344438354"),
        )


def test_accumulation_refuses_a_wildcard_on_the_sns_subscribe_statement() -> None:
    topic_arn = "arn:aws:sns:us-east-2:573011045968:quilt-protology-notifications"
    existing = {
        "Version": "2008-10-17",
        "Statement": [
            bucket_lib._build_sns_topic_publish_policy_statement(
                "protology", topic_arn, "573011045968"
            ),
            {
                "Sid": bucket_lib.SNS_SUBSCRIBE_POLICY_SID,
                "Effect": "Allow",
                "Principal": {"AWS": "*"},
                "Action": ["sns:GetTopicAttributes", "sns:Subscribe"],
                "Resource": topic_arn,
            },
        ],
    }
    with pytest.raises(bucket_lib.PolicyConflictError, match="wildcard principal"):
        bucket_lib.build_sns_topic_policy(
            existing,
            "protology",
            topic_arn,
            "573011045968",
            ["arn:aws:iam::867344438354:root"],
        )


def test_sns_owner_statement_wildcard_is_not_treated_as_accumulable() -> None:
    """SNS's own `__default_statement_ID` legitimately uses `*`; leave it alone."""
    topic_arn = "arn:aws:sns:us-east-2:573011045968:quilt-protology-notifications"
    policy = bucket_lib.build_sns_topic_policy(
        None, "protology", topic_arn, "573011045968", ["arn:aws:iam::867344438354:root"]
    )
    owner = policy["Statement"][0]
    assert owner["Sid"] == "__default_statement_ID"
    assert owner["Principal"] == {"AWS": "*"}
    # Re-running must still converge rather than trip the wildcard guard.
    assert (
        bucket_lib.build_sns_topic_policy(
            policy,
            "protology",
            topic_arn,
            "573011045968",
            ["arn:aws:iam::867344438354:root"],
        )
        == policy
    )


def test_prepare_reports_a_policy_conflict_and_writes_nothing(
    monkeypatch, capsys
) -> None:
    """The guard surfaces as a clean CLI error before any AWS write."""
    _install_prepare_fakes(monkeypatch, _fake_bucket_preparation_plan())
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "build_bucket_preparation_plan",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            bucket_lib.PolicyConflictError(
                "existing statement 'QuiltCrossAccountAccess' grants wildcard "
                "principal *; accumulating would preserve public access"
            )
        ),
    )
    monkeypatch.setattr(
        bucket_tool.bucket_lib,
        "apply_bucket_preparation",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("must not write after a policy conflict")
        ),
    )

    result = bucket_tool.main(
        ["prepare", "bucket", "--control-account-id", "123456789012", "--yes"]
    )

    assert result == 1
    assert "PolicyConflictError" in capsys.readouterr().err


def test_preparation_plan_rejects_a_wildcard_bucket_policy_before_writing() -> None:
    """End to end through the planner: the read happens, the plan does not."""
    bucket = "protology"
    region = "us-east-2"
    owning_account = "573011045968"
    topic_arn = f"arn:aws:sns:{region}:{owning_account}:quilt-protology-notifications"
    s3_client = _client("s3", region_name=region)
    s3_stubber = Stubber(s3_client)
    s3_stubber.add_response(
        "get_bucket_policy",
        {
            "Policy": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [_quilt_statement_shaped(Principal={"AWS": "*"})],
                }
            )
        },
        {"Bucket": bucket},
    )
    sns_client = _client("sns", region_name=region)
    sns_stubber = Stubber(sns_client)
    s3_stubber.activate()
    sns_stubber.activate()

    with pytest.raises(bucket_lib.PolicyConflictError, match="wildcard principal"):
        bucket_lib.build_bucket_preparation_plan(
            bucket,
            region,
            owning_account,
            control_account_id="867344438354",
            s3_client=s3_client,
            sns_client=sns_client,
        )

    s3_stubber.assert_no_pending_responses()
    sns_stubber.assert_no_pending_responses()
    s3_stubber.deactivate()
    sns_stubber.deactivate()


def test_principal_guidance_examples_pass_the_validator() -> None:
    """Every ARN the guidance prints must be copy-pasteable."""
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        bucket_tool._print_principal_guidance()
    text = buffer.getvalue()

    arns = re.findall(r"arn:aws:iam::[^\s\\]+", text)
    assert arns, "guidance should show at least one example ARN"
    for arn in arns:
        # Neutralize <PLACEHOLDER> tokens so the literal parts -- above all the
        # account ID -- are what actually gets validated.
        candidate = arn.replace("<CONTROL-ACCOUNT-ID>", "123456789012")
        candidate = re.sub(r"<[^>]*>", "Placeholder", candidate)
        assert bucket_tool._principal_arn_error([candidate]) is None, arn
