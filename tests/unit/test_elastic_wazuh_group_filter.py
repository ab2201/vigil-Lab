"""Wazuh rule groups left out of Elastic (Wazuh indexer) ingestion."""

from unittest.mock import AsyncMock, MagicMock

import pytest

from core.integrations.elastic import ingestion
from core.integrations.elastic.ingestion import excluded_rule_groups_from_config


@pytest.mark.parametrize(
    "value, expected",
    [
        (None, ["sca"]),
        ("", ["sca"]),
        ("sca", ["sca"]),
        (" sca , rootcheck ,sca", ["sca", "rootcheck"]),
        (["sca", "syscheck"], ["sca", "syscheck"]),
        ("none", []),
        ("-", []),
    ],
)
def test_excluded_rule_groups_from_config(value, expected):
    assert excluded_rule_groups_from_config({"exclude_rule_groups": value}) == expected


def _ingestion(config):
    svc = MagicMock()
    svc.kibana_url = None
    svc.index_pattern = "wazuh-alerts-4.x-*"
    svc.search = AsyncMock(return_value={"hits": {"hits": []}})
    obj = ingestion.ElasticIngestion.__new__(ingestion.ElasticIngestion)
    obj.config = config
    obj.min_rule_level = ingestion.min_rule_level_from_config(config)
    obj.excluded_rule_groups = excluded_rule_groups_from_config(config)
    obj._elastic_service = svc
    return obj, svc


async def test_index_query_excludes_sca_by_default():
    obj, svc = _ingestion({})
    await obj.fetch_alerts()
    query = svc.search.await_args.kwargs["query"]
    assert query["bool"]["must_not"] == [{"terms": {"rule.groups": ["sca"]}}]
    assert {"range": {"rule.level": {"gte": 7}}} in query["bool"]["filter"]


async def test_index_query_has_no_exclusion_when_disabled():
    obj, svc = _ingestion({"exclude_rule_groups": "none"})
    await obj.fetch_alerts()
    assert "must_not" not in svc.search.await_args.kwargs["query"]["bool"]
