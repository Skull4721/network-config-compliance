from __future__ import annotations

import pytest

from netcompliance.parser import ConfigParseError, expand_interface_range, parse_config

from .conftest import cfg


def test_hierarchy_and_separators() -> None:
    parsed = parse_config(
        cfg(
            """
            Building configuration...

            Current configuration : 1234 bytes
            !
            hostname r1
            !
            router bgp 65000
             neighbor 192.0.2.1 remote-as 65001
             !
             address-family ipv4
              neighbor 192.0.2.1 activate
             exit-address-family
            !
            end
            """
        )
    )
    assert parsed.global_lines() == ["hostname r1", "router bgp 65000"]
    bgp = parsed.find(r"^router bgp")[0]
    # IOS prints exit-address-family at the same depth as address-family.
    assert bgp.child_texts() == ["neighbor 192.0.2.1 remote-as 65001", "address-family ipv4", "exit-address-family"]
    af = bgp.children[1]
    assert af.child_texts() == ["neighbor 192.0.2.1 activate"]
    assert "neighbor 192.0.2.1 activate" in bgp.descendant_texts()
    assert parsed.hostname() == "r1"


def test_indented_bang_closes_nothing_and_is_ignored() -> None:
    parsed = parse_config("vrf definition X\n !\n address-family ipv4\n exit-address-family\n!\n")
    (vrf,) = parsed.blocks
    assert vrf.child_texts() == ["address-family ipv4", "exit-address-family"]


def test_banner_caret_c_multiline_with_bang_and_fake_commands() -> None:
    parsed = parse_config(
        cfg(
            """
            banner motd ^C
            Authorized access only!
            ! not a comment
            interface GigabitEthernet9/9/9
             shutdown
            ^C
            hostname r1
            """
        )
    )
    banner, host = parsed.blocks
    assert banner.text == "banner motd"
    assert "interface GigabitEthernet9/9/9" in banner.banner_text
    assert "! not a comment" in banner.banner_text
    assert banner.children == []
    assert host.text == "hostname r1"
    assert parsed.find(r"^interface") == []


def test_banner_single_line_with_custom_delimiter() -> None:
    parsed = parse_config("banner login #Authorized only#\nhostname r1\n")
    assert parsed.blocks[0].banner_text == "Authorized only"
    assert parsed.blocks[1].text == "hostname r1"


def test_banner_text_on_opening_and_closing_lines() -> None:
    parsed = parse_config("banner exec %Line one\nLine two%\n")
    assert parsed.blocks[0].banner_text == "Line one\nLine two"


def test_banner_with_real_etx_character() -> None:
    parsed = parse_config("banner motd \x03\nhello\n\x03\nhostname r1\n")
    assert parsed.blocks[0].banner_text == "hello"
    assert parsed.hostname() == "r1"


def test_unterminated_banner_raises() -> None:
    with pytest.raises(ConfigParseError, match="unterminated banner"):
        parse_config("banner motd ^C\nno end in sight\n")


def test_banner_without_delimiter_raises() -> None:
    with pytest.raises(ConfigParseError, match="without delimiter"):
        parse_config("banner motd\n")


def test_banner_renders_back_to_ios() -> None:
    parsed = parse_config("banner login ^C\nHi\n^C\n")
    assert parsed.render() == "banner login ^C\nHi\n^C\n"


def test_interface_range_is_expanded_with_children_copied() -> None:
    parsed = parse_config(
        cfg(
            """
            interface range GigabitEthernet1/0/1 - 3 , GigabitEthernet1/0/10
             switchport mode access
             shutdown
            !
            hostname sw1
            """
        )
    )
    names = [b.text for b in parsed.find(r"^interface ")]
    assert names == [
        "interface GigabitEthernet1/0/1",
        "interface GigabitEthernet1/0/2",
        "interface GigabitEthernet1/0/3",
        "interface GigabitEthernet1/0/10",
    ]
    assert all(b.child_texts() == ["switchport mode access", "shutdown"] for b in parsed.find(r"^interface "))
    assert parsed.hostname() == "sw1"


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("Gi1/0/1 - 2", ["Gi1/0/1", "Gi1/0/2"]),
        ("Gi1/0/1-2,Gi1/0/5", ["Gi1/0/1", "Gi1/0/2", "Gi1/0/5"]),
        ("Gi1/0/1 - 2, 1/0/7", ["Gi1/0/1", "Gi1/0/2", "Gi1/0/7"]),
        ("FastEthernet0/1", ["FastEthernet0/1"]),
        ("Vlan10 - 11", ["Vlan10", "Vlan11"]),
    ],
)
def test_expand_interface_range(spec: str, expected: list[str]) -> None:
    assert expand_interface_range(spec) == expected


@pytest.mark.parametrize("spec", ["Gi1/0/5 - 2", "", " , ", "1/0/1", "Gi1/0/x"])
def test_bad_interface_ranges(spec: str) -> None:
    with pytest.raises(ConfigParseError):
        expand_interface_range(spec)


def test_description_with_special_characters_is_kept_verbatim() -> None:
    desc = 'description [user] "Reception" & lobby <kiosk> #2/3 ! 100% ^C'
    parsed = parse_config(f"interface Gi1/0/2\n {desc}\n switchport mode access\n")
    assert parsed.blocks[0].child_texts()[0] == desc


def test_directives_are_collected_from_comments() -> None:
    parsed = parse_config(
        "! ncc-waive: NCC-SNMP-003 legacy NMS\n! ncc-device-type: router\n! plain comment\nhostname x\n"
    )
    assert parsed.directives == {"waive": ["NCC-SNMP-003 legacy NMS"], "device-type": ["router"]}


def test_crlf_and_tabs() -> None:
    parsed = parse_config("interface Gi0/1\r\n\tdescription uplink\r\n\tno shutdown\r\nhostname r\r\n")
    assert parsed.blocks[0].child_texts() == ["description uplink", "no shutdown"]
    assert parsed.hostname() == "r"


def test_empty_config() -> None:
    parsed = parse_config("")
    assert parsed.blocks == []
    assert parsed.hostname() is None


def test_render_round_trip_is_stable() -> None:
    text = "hostname r1\ninterface Gi0/1\n description x\n ip address 10.0.0.1 255.255.255.0\n"
    assert parse_config(parse_config(text).render()).render() == parse_config(text).render()


def test_find_children() -> None:
    parsed = parse_config("line vty 0 4\n login local\n transport input ssh\n")
    assert [b.text for b in parsed.blocks[0].find_children(r"^transport")] == ["transport input ssh"]
