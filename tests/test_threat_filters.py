"""Validation of Threats API filters and paging arguments."""

import pytest

from sentinelone_mcp.core.threats.filters import (
    ALL_FILTERS,
    FilterError,
    build_filters,
    build_paging,
    validate_id,
)


class TestBuildFilters:
    def test_none_and_empty(self):
        assert build_filters(None) == {}
        assert build_filters({"query": None}) == {}

    def test_list_is_joined_with_commas(self):
        assert build_filters({"analystVerdicts": ["true_positive", "suspicious"]}) == {
            "analystVerdicts": "true_positive,suspicious"
        }

    @pytest.mark.parametrize("given", ["confidencelevels", "CONFIDENCELEVELS", "confidenceLevels"])
    def test_any_casing_is_sent_with_the_apis_own_spelling(self, given):
        # The API matches names case-sensitively: lowercase gets "Unknown field".
        assert build_filters({given: "malicious"}) == {"confidenceLevels": "malicious"}

    def test_every_sent_name_is_canonical(self):
        sent = build_filters(
            {name.lower(): "x" for name in ("incidentStatuses", "computerName__contains")}
        )
        assert set(sent) == {"incidentStatuses", "computerName__contains"}

    def test_bool(self):
        assert build_filters({"failedActions": True, "noteExists": False}) == {
            "failedActions": "true",
            "noteExists": "false",
        }

    @pytest.mark.parametrize("value", ["true", 1, "yes"])
    def test_bool_rejects_non_bool(self, value):
        with pytest.raises(FilterError, match="true or false"):
            build_filters({"failedActions": value})

    def test_time_accepts_iso_and_rejects_garbage(self):
        stamp = "2018-02-27T04:49:26.257525Z"
        assert build_filters({"createdAt__gte": stamp}) == {"createdAt__gte": stamp}
        with pytest.raises(FilterError, match="ISO 8601"):
            build_filters({"createdAt__gte": "yesterday"})

    def test_ids_must_be_numeric(self):
        assert build_filters({"ids": ["225494730938493804", 225494730938493915]}) == {
            "ids": "225494730938493804,225494730938493915"
        }
        with pytest.raises(FilterError, match="numeric"):
            build_filters({"siteIds": "1,../../x"})

    def test_agent_tags_json(self):
        assert build_filters({"agentTagsData": {"k": ["v"]}}) == {"agentTagsData": '{"k":["v"]}'}
        with pytest.raises(FilterError):
            build_filters({"agentTagsData": {"k": "v"}})

    @pytest.mark.parametrize("value", ["", "  ", [], [""], [True], {"a": 1}])
    def test_multi_rejects_empty_or_wrong_type(self, value):
        with pytest.raises(FilterError):
            build_filters({"engines": value})

    def test_unknown_filter_is_rejected(self):
        with pytest.raises(FilterError, match="Unknown filter 'severity'"):
            build_filters({"severity": "high"})

    def test_paging_names_are_not_filters(self):
        for name in ("limit", "skip", "cursor", "sortBy", "sortOrder", "countOnly"):
            assert name not in ALL_FILTERS


class TestBuildPaging:
    def test_defaults(self):
        assert build_paging(25) == {"limit": 25}

    def test_all_arguments(self):
        assert build_paging(10, 5, " abc ", "id", "asc") == {
            "limit": 10,
            "skip": 5,
            "cursor": "abc",
            "sortBy": "id",
            "sortOrder": "asc",
        }

    @pytest.mark.parametrize("limit", [0, 1001, -1, True])
    def test_limit_range(self, limit):
        with pytest.raises(FilterError, match="limit"):
            build_paging(limit)

    @pytest.mark.parametrize("skip", [-1, 1001])
    def test_skip_range(self, skip):
        with pytest.raises(FilterError, match="skip"):
            build_paging(10, skip)

    def test_blank_cursor(self):
        with pytest.raises(FilterError, match="cursor"):
            build_paging(10, cursor="  ")

    @pytest.mark.parametrize("value", ["id; drop", "a b", "1"])
    def test_sort_values_are_restricted(self, value):
        with pytest.raises(FilterError, match="sortBy"):
            build_paging(10, sort_by=value)


class TestValidateId:
    def test_accepts_digits(self):
        assert validate_id(" 123 ") == "123"

    @pytest.mark.parametrize("value", ["", "abc", "12/../3", "1 2", "-1"])
    def test_rejects_non_numeric(self, value):
        with pytest.raises(FilterError):
            validate_id(value)
