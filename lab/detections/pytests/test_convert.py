import re
import xml.etree.ElementTree as ET

import pytest
import yaml

from vigil_detect import convert
from vigil_detect.rules import Detection


def det(detection, name="t_rule", status="experimental", level="high", rule_id=100500, logsource=None):
    doc = {
        "title": "Test rule",
        "id": "00000000-0000-0000-0000-000000000000",
        "status": status,
        "logsource": logsource or {"product": "windows", "category": "process_creation"},
        "detection": detection,
        "level": level,
        "tags": ["attack.execution", "attack.t1059.001"],
        "wazuh_rule_id": rule_id,
    }
    return Detection(name=name, path=None, text=yaml.safe_dump(doc), doc=doc)


def rules_of(xml):
    root = ET.fromstring(xml.split("-->", 2)[-1])
    return root.findall("rule")


def test_values_or_and_fields_and():
    d = det(
        {"sel": {"Image|endswith": ["\\a.exe", "\\b.exe"], "CommandLine|contains": "x"}, "condition": "sel"}
    )
    (rule,) = rules_of(convert.to_wazuh(d))
    fields = {f.get("name"): f.text for f in rule.findall("field")}
    assert fields["win.eventdata.image"] == r"(?i)(?:\\\\a\.exe$|\\\\b\.exe$)"
    assert fields["win.eventdata.commandLine"] == "(?i)x"
    assert rule.findtext("if_group") == "sysmon_event1"


def test_or_of_selections_becomes_sibling_rules_with_consecutive_ids():
    d = det({"a": {"Image|endswith": "\\a.exe"}, "b": {"OriginalFileName": "a.exe"}, "condition": "a or b"})
    found = rules_of(convert.to_wazuh(d))
    assert [r.get("id") for r in found] == ["100500", "100501"]


def test_not_becomes_negate_and_de_morgan_expands():
    d = det(
        {
            "sel": {"Image|endswith": "\\a.exe"},
            "f": {"CommandLine|contains": "safe", "User": "x"},
            "condition": "sel and not f",
        }
    )
    found = rules_of(convert.to_wazuh(d))
    # not (c and u) = (not c) or (not u): two rules, each with one negated field
    assert len(found) == 2
    for r in found:
        negated = [f for f in r.findall("field") if f.get("negate") == "yes"]
        assert len(negated) == 1


def test_wildcards_anchors_and_re():
    d = det({"sel": {"CommandLine": "a*b?c", "Image|re": "^C:\\\\x$"}, "condition": "sel"})
    (rule,) = rules_of(convert.to_wazuh(d))
    fields = {f.get("name"): f.text for f in rule.findall("field")}
    assert fields["win.eventdata.commandLine"] == r"(?i)^a.*b(?:\\\\|\\\"|[^\\\n])c$"
    assert fields["win.eventdata.image"] == r"^C:\\\\x$"  # |re is case-sensitive, as in Sigma


def test_xml_special_characters_never_reach_the_xml():
    d = det({"sel": {"CommandLine|contains": "a<b>&c"}, "condition": "sel"})
    xml = convert.to_wazuh(d)
    assert "\\x3cb\\x3e\\x26c" in xml
    assert re.search(r"a<b", xml) is None


def test_all_modifier_makes_one_field_per_value():
    d = det({"sel": {"CommandLine|contains|all": ["a", "b"]}, "condition": "sel"})
    (rule,) = rules_of(convert.to_wazuh(d))
    assert len(rule.findall("field")) == 2


def test_event_id_is_a_system_field():
    d = det(
        {"sel": {"EventID": 4104, "ScriptBlockText|contains": "x"}, "condition": "sel"},
        logsource={"product": "windows", "category": "ps_script"},
    )
    (rule,) = rules_of(convert.to_wazuh(d))
    names = {f.get("name") for f in rule.findall("field")}
    assert names == {"win.system.eventID", "win.eventdata.scriptBlockText"}
    assert rule.findtext("if_sid") == "91801"


def test_shadow_and_live_levels():
    sel = {"sel": {"Image|endswith": "\\a.exe"}, "condition": "sel"}
    assert rules_of(convert.to_wazuh(det(sel)))[0].get("level") == "3"
    assert rules_of(convert.to_wazuh(det(sel, status="stable", level="high")))[0].get("level") == "12"


@pytest.mark.parametrize(
    "detection,why",
    [
        ({"sel": ["powershell"], "condition": "sel"}, "keyword"),
        ({"sel": {"CommandLine|windash|contains": "-enc"}, "condition": "sel"}, "windash"),
        ({"sel": {"CommandLine": None}, "condition": "sel"}, "null"),
        ({"sel": {"Image": "a"}, "condition": "sel | count() > 5"}, "aggregation"),
        ({"sel": {"Image": "a"}, "condition": "not sel"}, "only negations"),
    ],
)
def test_unsupported_is_refused_with_a_reason(detection, why):
    with pytest.raises(convert.Unsupported, match=why):
        convert.to_wazuh(det(detection))


def test_unknown_logsource_is_refused():
    with pytest.raises(convert.Unsupported, match="logsources.yml"):
        convert.to_wazuh(
            det(
                {"sel": {"Image": "a"}, "condition": "sel"}, logsource={"product": "linux", "service": "auth"}
            )
        )


def test_rule_id_must_be_in_range():
    with pytest.raises(convert.Unsupported, match="multiple of 10"):
        convert.to_wazuh(det({"sel": {"Image": "a"}, "condition": "sel"}, rule_id=100505))


def test_committed_starter_rules_are_up_to_date():
    from vigil_detect import rules

    for d in rules.load_all():
        assert d.xml_path.read_text() == convert.to_wazuh(d), d.name
