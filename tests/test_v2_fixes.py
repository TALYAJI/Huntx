"""Regression tests for the HUNTX 2.0.0 changes found by the real-world evaluation."""
import struct

from huntx.engines.android.dex_xref import (
    RE_NETWORK_RELATIVE_PATH,
    _has_network_call,
    _single_string,
    find_renamed_retrofit_verbs,
)
from huntx.engines.api.endpoints import (
    correlate_relative_with_traffic,
    extract_endpoints_from_network_paths,
    extract_endpoints_from_strings,
    extract_endpoints_from_urls,
    match_xref,
    noise_reason,
)
from huntx.engines.api.normalizer import normalize_endpoint


def _uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _dex(strings, types, insns):
    """Minimal DEX: one class with one method whose code is ``insns`` (list of 16-bit units)."""
    head = 0x70
    sid_off = head
    tid_off = sid_off + 4 * len(strings)
    cls_off = tid_off + 4 * len(types)
    data_off = cls_off + 32
    data = bytearray()
    str_offs = []
    for s in strings:
        str_offs.append(data_off + len(data))
        data += _uleb(len(s)) + s.encode() + b"\x00"
    while len(data) % 4:
        data += b"\x00"
    code_off = data_off + len(data)
    data += struct.pack("<HHHHII", 2, 0, 0, 0, 0, len(insns)) + b"".join(struct.pack("<H", u) for u in insns)
    class_data_off = data_off + len(data)
    data += _uleb(0) + _uleb(0) + _uleb(1) + _uleb(0) + _uleb(0) + _uleb(1) + _uleb(code_off)
    hdr = bytearray(head)
    hdr[0:8] = b"dex\n035\x00"
    struct.pack_into("<II", hdr, 0x38, len(strings), sid_off)
    struct.pack_into("<II", hdr, 0x40, len(types), tid_off)
    struct.pack_into("<II", hdr, 0x60, 1, cls_off)
    body = b"".join(struct.pack("<I", o) for o in str_offs)
    body += b"".join(struct.pack("<I", strings.index(t)) for t in types)
    body += struct.pack("<IIIIIIII", 0, 1, 0, 0, 0, 0, class_data_off, 0)
    return bytes(hdr) + body + bytes(data)


def _parser_insns(pairs):
    """instance-of v0, v1, type@t ; const-string v0, string@s ; ... ; return-void"""
    out = []
    for t_idx, s_idx in pairs:
        out += [0x1020, t_idx, 0x001A, s_idx]
    return out + [0x000E]


def test_renamed_retrofit_verbs_are_recovered_from_the_parser():
    strings = ["La/a;", "La/b;", "La/c;", "DELETE", "GET", "POST", "LParser;"]
    types = ["LParser;", "La/a;", "La/b;", "La/c;"]
    dex = _dex(strings, types, _parser_insns([(1, 3), (2, 4), (3, 5)]))
    assert find_renamed_retrofit_verbs(dex) == {"La/a;": "DELETE", "La/b;": "GET", "La/c;": "POST"}


def test_fewer_than_three_verbs_is_not_taken_for_the_parser():
    strings = ["La/a;", "La/b;", "DELETE", "GET", "POST", "LParser;"]
    types = ["LParser;", "La/a;", "La/b;"]
    dex = _dex(strings, types, _parser_insns([(1, 2), (2, 3)]))
    assert find_renamed_retrofit_verbs(dex) == {}


def test_renamed_value_element_is_read_as_the_path():
    assert _single_string({"value": "api/v1/a"}) == "api/v1/a"
    assert _single_string({"a": "feeds/{id}"}) == "feeds/{id}"
    assert _single_string({"a": "x", "b": "y"}) == ""


def test_relative_path_next_to_http_call_becomes_a_candidate():
    assert RE_NETWORK_RELATIVE_PATH.fullmatch("/login")
    assert RE_NETWORK_RELATIVE_PATH.fullmatch("/feeds/{feedId}/read")
    assert not RE_NETWORK_RELATIVE_PATH.fullmatch("/")
    assert _has_network_call(["Lorg/apache/http/client/methods/HttpPost;-><init>"])
    assert not _has_network_call(["Ljava/lang/StringBuilder;->append"])
    eps = extract_endpoints_from_network_paths([
        {"network_paths": ["/login"], "inferred_http_method": "POST", "class_name": "a.DoLogin", "method_name": "post"}
    ])
    assert eps[0]["path"] == "/login" and eps[0]["method"] == "POST" and eps[0]["method_confidence"] == "inferred"


def test_userinfo_is_not_taken_for_the_host():
    ep = extract_endpoints_from_urls(["https://adm1n:passw0rd@dev.victim.com/api"])[0]
    assert ep["domain"] == "dev.victim.com" and ep["embedded_credentials"] is True
    ep = extract_endpoints_from_strings(["see https://u:p@example.org/v1/x"])[0]
    assert ep["domain"] == "example.org"


def test_ordinary_words_are_not_prefixed_ids():
    assert normalize_endpoint({"path": "/api/user/change-password"})["normalized_path"] == "/api/user/change-password"
    assert normalize_endpoint({"path": "/admin/domain_blocks"})["normalized_path"] == "/admin/domain_blocks"
    assert normalize_endpoint({"path": "/orders/ord_abc12345"})["normalized_path"] == "/orders/{ord_id}"


def test_library_identifiers_are_marked_as_noise():
    assert noise_reason("/auth/drive.file", "www.googleapis.com") == "oauth_scope"
    assert noise_reason("/ViewAction", "schema.org") == "vocabulary_term"
    assert noise_reason("/", "localhost") == "placeholder"
    assert noise_reason("/user/repo/issues", "github.com") == "web_link"
    assert noise_reason("/youtubei/v1/player", "www.youtube.com") == ""
    assert noise_reason("/api/v1/statuses", "mastodon.social") == ""


def test_static_relative_route_merges_with_observed_request():
    static = {"domain": "", "path": "/api/user/login", "method": "", "discovery_sources": ["classes.dex:relative_path"],
              "source_class": "a.BankLogin", "source_method": "onClick", "evidence": "/api/user/login"}
    seen = {"domain": "10.0.2.2", "path": "/api/user/login", "method": "POST",
            "discovery_sources": ["traffic:app.har"], "source_class": "", "evidence": "POST http://10.0.2.2/api/user/login"}
    out = correlate_relative_with_traffic([static, seen])
    assert len(out) == 1
    assert out[0]["method"] == "POST" and out[0]["source_class"] == "a.BankLogin"
    assert set(out[0]["discovery_sources"]) == {"traffic:app.har", "classes.dex:relative_path"}


def test_unmatched_static_route_is_kept():
    static = {"domain": "", "path": "/api/x", "method": "", "discovery_sources": ["classes.dex:relative_path"]}
    seen = {"domain": "h", "path": "/api/y", "method": "GET", "discovery_sources": ["traffic:t"]}
    assert len(correlate_relative_with_traffic([static, seen])) == 2


def test_observed_request_is_linked_to_a_relative_constant():
    xr = {"class_name": "a.DoLogin"}
    assert match_xref({"domain": "10.0.2.2", "path": "/login"}, [("/login", xr)]) is xr
    assert match_xref({"domain": "10.0.2.2", "path": "/"}, [("/", xr)]) is None


def test_file_system_roots_are_judged_by_whole_segment():
    from huntx.engines.android.dex_xref import _is_fs_path
    assert _is_fs_path("/dev/null") and _is_fs_path("/data/local/tmp")
    assert not _is_fs_path("/devlogin") and not _is_fs_path("/database/sync")


def test_renamed_path_annotation_is_resolved_from_placeholders():
    from huntx.engines.android.dex_xref import MethodXRef, _resolve_renamed_params
    xs = [MethodXRef("I", f"m{i}", "d", strings=[f"api/v1/s/{{id}}/x{i}"], retrofit=True,
                     params=[{"name": "id", "type": "named", "annotation": "La/s;"},
                             {"name": "max_id", "type": "named", "annotation": "La/t;"}]) for i in range(3)]
    _resolve_renamed_params(xs)
    assert [p["type"] for p in xs[0].params] == ["path", "named"]
