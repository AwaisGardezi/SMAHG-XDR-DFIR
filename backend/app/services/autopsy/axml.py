"""Android binary XML (AXML) reader and writer.

An APK's ``AndroidManifest.xml`` is not text. It is a chunked binary document
with a string pool, a resource map and typed attribute values. Reading it with
a text parser yields nothing useful, which is why most quick APK scripts simply
miss every permission and exported component.

This module implements the subset the manifest format actually uses:

* string pools in UTF-8 and UTF-16, including the two-byte length form;
* resource-map and namespace chunks (skipped safely);
* start/end element chunks and all value types a manifest can carry;
* a plain-XML fallback for malformed or deliberately de-binarised samples.

It also contains a small writer, used by the calibration specimen. The writer
emits a real binary document rather than a text file with an XML extension, so
the self-test exercises the same parser path as a production APK.
"""
from __future__ import annotations

import io
import struct
import xml.etree.ElementTree as ET

RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_RESOURCE_MAP_TYPE = 0x0180
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104

TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

_NO_INDEX = 0xFFFFFFFF


class AXMLParseError(ValueError):
    """The bytes are not a parseable binary XML document."""


def is_axml(data: bytes) -> bool:
    return (
        len(data) >= 8
        and data[:2] == b"\x03\x00"
        and struct.unpack_from("<H", data, 2)[0] >= 8
    )


# --------------------------------------------------------------------------- #
# reader
# --------------------------------------------------------------------------- #
def _u16(data: bytes, offset: int) -> int:
    if offset + 2 > len(data):
        raise AXMLParseError("truncated u16")
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    if offset + 4 > len(data):
        raise AXMLParseError("truncated u32")
    return struct.unpack_from("<I", data, offset)[0]


def _read_len8(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise AXMLParseError("truncated utf-8 length")
    first = data[offset]
    offset += 1
    if first & 0x80:
        if offset >= len(data):
            raise AXMLParseError("truncated utf-8 length")
        return ((first & 0x7F) << 8) | data[offset], offset + 1
    return first, offset


def _read_len16(data: bytes, offset: int) -> tuple[int, int]:
    first = _u16(data, offset)
    offset += 2
    if first & 0x8000:
        second = _u16(data, offset)
        return ((first & 0x7FFF) << 16) | second, offset + 2
    return first, offset


def _parse_string_pool(data: bytes, start: int, size: int, header_size: int) -> list[str]:
    if start + 28 > len(data):
        raise AXMLParseError("string pool header out of bounds")
    string_count = _u32(data, start + 8)
    style_count = _u32(data, start + 12)
    flags = _u32(data, start + 16)
    strings_start = _u32(data, start + 20)
    utf8 = bool(flags & 0x100)
    offsets_start = start + header_size
    data_start = start + strings_start
    if string_count > 200_000 or style_count > 200_000:
        raise AXMLParseError("implausible string pool size")
    if offsets_start + string_count * 4 > len(data):
        raise AXMLParseError("string offset table out of bounds")

    strings: list[str] = []
    for index in range(string_count):
        try:
            offset = data_start + _u32(data, offsets_start + index * 4)
            if utf8:
                _utf16_len, offset = _read_len8(data, offset)
                byte_len, offset = _read_len8(data, offset)
                raw = data[offset : offset + byte_len]
                strings.append(raw.decode("utf-8", "replace"))
            else:
                char_len, offset = _read_len16(data, offset)
                raw = data[offset : offset + char_len * 2]
                strings.append(raw.decode("utf-16le", "replace"))
        except (AXMLParseError, UnicodeDecodeError, struct.error):
            strings.append("")
    return strings


def _typed_value(strings: list[str], data_type: int, value: int) -> object:
    if data_type == TYPE_STRING:
        return strings[value] if value < len(strings) else ""
    if data_type == TYPE_INT_BOOLEAN:
        return bool(value)
    if data_type in (TYPE_INT_DEC, TYPE_INT_HEX):
        return struct.unpack("<i", struct.pack("<I", value & 0xFFFFFFFF))[0]
    if data_type == TYPE_FLOAT:
        return struct.unpack("<f", struct.pack("<I", value & 0xFFFFFFFF))[0]
    if data_type == TYPE_REFERENCE:
        return f"@0x{value:08x}"
    if data_type == TYPE_ATTRIBUTE:
        return f"?0x{value:08x}"
    if data_type in (TYPE_DIMENSION, TYPE_FRACTION):
        return f"0x{value:08x}"
    return value


def _strip_ns(value: str) -> str:
    return value.rsplit(":", 1)[-1] if ":" in value else value


def _parse_binary(data: bytes) -> dict:
    if len(data) < 8:
        raise AXMLParseError("document shorter than the chunk header")
    doc_type, doc_header, doc_size = struct.unpack_from("<HHI", data, 0)
    if doc_type != RES_XML_TYPE:
        raise AXMLParseError(f"not an XML chunk (type 0x{doc_type:04x})")
    if doc_size < 8 or doc_size > len(data) + 4:
        raise AXMLParseError("document chunk size is invalid")

    strings: list[str] = []
    namespace_stack: list[str] = []
    stack: list[str] = []
    manifest: dict = {
        "package": "",
        "version_code": None,
        "version_name": "",
        "install_location": "",
        "compile_sdk": None,
        "compile_sdk_codename": "",
        "permissions": [],
        "declared_permissions": [],
        "uses_sdk": {},
        "uses_features": [],
        "queries": {"packages": [], "intents": []},
        "application": {},
        "components": [],
        "namespaces": [],
        "parse_warnings": [],
        "attributes": {},
    }
    component_stack: list[dict] = []
    filter_stack: list[dict] = []
    current_meta_target: dict | None = None
    offset = doc_header if 8 <= doc_header <= doc_size else 8
    iterations = 0
    while offset + 8 <= min(len(data), doc_size):
        iterations += 1
        if iterations > 50_000:
            manifest["parse_warnings"].append("chunk iteration limit reached")
            break
        chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, offset)
        if chunk_size < 8 or offset + chunk_size > len(data) + 4:
            manifest["parse_warnings"].append(
                f"invalid chunk 0x{chunk_type:04x} size {chunk_size} at {offset}"
            )
            break
        try:
            if chunk_type == RES_STRING_POOL_TYPE and not strings:
                strings = _parse_string_pool(data, offset, chunk_size, header_size)
            elif chunk_type == RES_XML_START_NAMESPACE_TYPE and chunk_size >= 24:
                prefix = strings[_u32(data, offset + 16)] if _u32(data, offset + 16) < len(strings) else ""
                uri = strings[_u32(data, offset + 20)] if _u32(data, offset + 20) < len(strings) else ""
                namespace_stack.append(uri)
                manifest["namespaces"].append({"prefix": prefix, "uri": uri})
            elif chunk_type == RES_XML_END_NAMESPACE_TYPE:
                if namespace_stack:
                    namespace_stack.pop()
            elif chunk_type == RES_XML_START_ELEMENT_TYPE and chunk_size >= 36:
                name_idx = _u32(data, offset + 20)
                name = _strip_ns(strings[name_idx]) if name_idx < len(strings) else ""
                attr_start = _u16(data, offset + 24)
                attr_size = _u16(data, offset + 26)
                attr_count = _u16(data, offset + 28)
                if attr_size < 20:
                    attr_size = 20
                attrs: dict[str, object] = {}
                raw_attrs: list[dict] = []
                for i in range(min(attr_count, 500)):
                    base = offset + 16 + attr_start + i * attr_size
                    if base + 20 > len(data):
                        break
                    ns_idx = _u32(data, base)
                    attr_name_idx = _u32(data, base + 4)
                    raw_idx = _u32(data, base + 8)
                    data_type = data[base + 15]
                    value = _u32(data, base + 16)
                    attr_name = _strip_ns(strings[attr_name_idx]) if attr_name_idx < len(strings) else ""
                    raw_value = strings[raw_idx] if raw_idx != _NO_INDEX and raw_idx < len(strings) else None
                    typed = _typed_value(strings, data_type, value)
                    final = raw_value if raw_value is not None else typed
                    attrs[attr_name] = final
                    raw_attrs.append(
                        {
                            "name": attr_name,
                            "namespace": strings[ns_idx] if ns_idx != _NO_INDEX and ns_idx < len(strings) else "",
                            "value": final,
                            "type": data_type,
                        }
                    )
                manifest["attributes"] = attrs if name == "manifest" else manifest["attributes"]
                _handle_element(manifest, name, attrs, stack, component_stack, filter_stack, raw_attrs)
                if name == "meta-data":
                    target = component_stack[-1] if component_stack else manifest["application"]
                    current_meta_target = target
                stack.append(name)
            elif chunk_type == RES_XML_END_ELEMENT_TYPE and chunk_size >= 24:
                name_idx = _u32(data, offset + 20)
                name = _strip_ns(strings[name_idx]) if name_idx < len(strings) else ""
                _handle_end(name, stack, component_stack, filter_stack)
                if name == "meta-data":
                    current_meta_target = None
            elif chunk_type == RES_XML_CDATA_TYPE:
                pass
        except (AXMLParseError, struct.error, IndexError) as exc:
            manifest["parse_warnings"].append(f"chunk parse: {exc}")
        offset += chunk_size

    if not strings:
        raise AXMLParseError("no string pool found")
    if not manifest["package"] and not manifest["components"]:
        manifest["parse_warnings"].append("manifest declared no package and no components")
    return manifest


def _handle_element(
    manifest: dict,
    name: str,
    attrs: dict,
    stack: list[str],
    component_stack: list[dict],
    filter_stack: list[dict],
    raw_attrs: list[dict],
) -> None:
    if name == "manifest":
        manifest["package"] = str(attrs.get("package") or "")
        manifest["version_code"] = attrs.get("versionCode")
        manifest["version_name"] = str(attrs.get("versionName") or "")
        manifest["install_location"] = str(attrs.get("installLocation") or "")
        manifest["compile_sdk"] = attrs.get("compileSdkVersion")
        manifest["compile_sdk_codename"] = str(attrs.get("compileSdkVersionCodename") or "")
    elif name in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
        permission = str(attrs.get("name") or "").strip()
        if permission and permission not in manifest["permissions"]:
            manifest["permissions"].append(permission)
    elif name == "permission":
        declared = str(attrs.get("name") or "").strip()
        if declared:
            manifest["declared_permissions"].append(
                {
                    "name": declared,
                    "protection_level": str(attrs.get("protectionLevel") or ""),
                }
            )
    elif name == "uses-sdk":
        manifest["uses_sdk"] = {
            "min_sdk": attrs.get("minSdkVersion"),
            "target_sdk": attrs.get("targetSdkVersion"),
            "max_sdk": attrs.get("maxSdkVersion"),
        }
    elif name == "uses-feature":
        feature = str(attrs.get("name") or attrs.get("glEsVersion") or "").strip()
        if feature:
            manifest["uses_features"].append(
                {"name": feature, "required": attrs.get("required", True)}
            )
    elif name == "queries":
        pass
    elif name == "package" and "queries" in stack:
        package = str(attrs.get("name") or "").strip()
        if package and package not in manifest["queries"]["packages"]:
            manifest["queries"]["packages"].append(package)
    elif name == "application":
        app = {
            "label": str(attrs.get("label") or ""),
            "debuggable": attrs.get("debuggable"),
            "allow_backup": attrs.get("allowBackup"),
            "uses_cleartext_traffic": attrs.get("usesCleartextTraffic"),
            "network_security_config": str(attrs.get("networkSecurityConfig") or ""),
            "test_only": attrs.get("testOnly"),
            "extract_native_libs": attrs.get("extractNativeLibs"),
            "request_legacy_external_storage": attrs.get("requestLegacyExternalStorage"),
            "app_component_factory": str(attrs.get("appComponentFactory") or ""),
            "theme": str(attrs.get("theme") or ""),
            "icon": str(attrs.get("icon") or ""),
            "meta_data": [],
            "attributes": attrs,
        }
        manifest["application"] = app
    elif name in ("activity", "activity-alias", "service", "receiver", "provider"):
        component = {
            "type": name,
            "name": str(attrs.get("name") or ""),
            "exported": attrs.get("exported"),
            "permission": str(attrs.get("permission") or ""),
            "authorities": str(attrs.get("authorities") or ""),
            "process": str(attrs.get("process") or ""),
            "launch_mode": str(attrs.get("launchMode") or ""),
            "direct_boot_aware": attrs.get("directBootAware"),
            "grant_uri_permissions": attrs.get("grantUriPermissions"),
            "intent_filters": [],
            "meta_data": [],
            "attributes": attrs,
        }
        manifest["components"].append(component)
        component_stack.append(component)
    elif name == "intent-filter" and component_stack:
        intent_filter = {
            "actions": [],
            "categories": [],
            "data": [],
            "priority": attrs.get("priority"),
            "auto_verify": attrs.get("autoVerify"),
        }
        component_stack[-1]["intent_filters"].append(intent_filter)
        filter_stack.append(intent_filter)
    elif name == "action" and filter_stack:
        action = str(attrs.get("name") or "")
        if action and action not in filter_stack[-1]["actions"]:
            filter_stack[-1]["actions"].append(action)
    elif name == "category" and filter_stack:
        category = str(attrs.get("name") or "")
        if category and category not in filter_stack[-1]["categories"]:
            filter_stack[-1]["categories"].append(category)
    elif name == "data" and filter_stack:
        filter_stack[-1]["data"].append(
            {
                key: str(attrs.get(key) or "")
                for key in ("scheme", "host", "port", "path", "pathPrefix", "pathPattern", "mimeType")
                if attrs.get(key) is not None
            }
        )
    elif name == "meta-data":
        entry = {
            "name": str(attrs.get("name") or ""),
            "value": attrs.get("value"),
            "resource": str(attrs.get("resource") or ""),
        }
        if component_stack:
            component_stack[-1]["meta_data"].append(entry)
        else:
            manifest["application"].setdefault("meta_data", []).append(entry)
    elif name == "intent" and "queries" in stack:
        manifest["queries"]["intents"].append(
            {
                "action": str(attrs.get("action") or ""),
                "data": {k: str(attrs.get(k) or "") for k in ("scheme", "host", "mimeType") if attrs.get(k)},
            }
        )


def _handle_end(
    name: str,
    stack: list[str],
    component_stack: list[dict],
    filter_stack: list[dict],
) -> None:
    if name in ("activity", "activity-alias", "service", "receiver", "provider") and component_stack:
        component_stack.pop()
    if name == "intent-filter" and filter_stack:
        filter_stack.pop()
    if stack and stack[-1] == name:
        stack.pop()
    elif name in stack:
        # A malformed document may omit an end chunk. Unwinding to the named
        # element is better than silently keeping the wrong parent.
        while stack and stack.pop() != name:
            pass


# --------------------------------------------------------------------------- #
# plain-XML fallback
# --------------------------------------------------------------------------- #
def _parse_plain(data: bytes) -> dict:
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise AXMLParseError(f"not binary XML and not well-formed XML: {exc}") from exc

    def local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]

    def attrs_of(element) -> dict:
        out = {}
        for key, value in element.attrib.items():
            out[key.rsplit("}", 1)[-1]] = value
        return out

    manifest = {
        "package": str(root.attrib.get("package") or ""),
        "version_code": _coerce_int(attrs_of(root).get("versionCode")),
        "version_name": str(attrs_of(root).get("versionName") or ""),
        "install_location": str(attrs_of(root).get("installLocation") or ""),
        "compile_sdk": _coerce_int(attrs_of(root).get("compileSdkVersion")),
        "compile_sdk_codename": str(attrs_of(root).get("compileSdkVersionCodename") or ""),
        "permissions": [],
        "declared_permissions": [],
        "uses_sdk": {},
        "uses_features": [],
        "queries": {"packages": [], "intents": []},
        "application": {},
        "components": [],
        "namespaces": [],
        "parse_warnings": ["plain-text XML manifest (not AXML)"],
        "attributes": attrs_of(root),
    }
    for element in root.iter():
        tag = local(element.tag)
        attrs = attrs_of(element)
        if tag.startswith("uses-permission"):
            permission = str(attrs.get("name") or "").strip()
            if permission and permission not in manifest["permissions"]:
                manifest["permissions"].append(permission)
        elif tag == "permission":
            name = str(attrs.get("name") or "").strip()
            if name:
                manifest["declared_permissions"].append(
                    {"name": name, "protection_level": str(attrs.get("protectionLevel") or "")}
                )
        elif tag == "uses-sdk":
            manifest["uses_sdk"] = {
                "min_sdk": _coerce_int(attrs.get("minSdkVersion")),
                "target_sdk": _coerce_int(attrs.get("targetSdkVersion")),
                "max_sdk": _coerce_int(attrs.get("maxSdkVersion")),
            }
        elif tag == "uses-feature":
            feature = str(attrs.get("name") or "").strip()
            if feature:
                manifest["uses_features"].append(
                    {"name": feature, "required": _coerce_bool(attrs.get("required", True))}
                )
        elif tag == "application":
            manifest["application"] = {
                "label": str(attrs.get("label") or ""),
                "debuggable": _coerce_bool(attrs.get("debuggable")),
                "allow_backup": _coerce_bool(attrs.get("allowBackup")),
                "uses_cleartext_traffic": _coerce_bool(attrs.get("usesCleartextTraffic")),
                "network_security_config": str(attrs.get("networkSecurityConfig") or ""),
                "test_only": _coerce_bool(attrs.get("testOnly")),
                "extract_native_libs": _coerce_bool(attrs.get("extractNativeLibs")),
                "request_legacy_external_storage": _coerce_bool(
                    attrs.get("requestLegacyExternalStorage")
                ),
                "app_component_factory": str(attrs.get("appComponentFactory") or ""),
                "theme": str(attrs.get("theme") or ""),
                "icon": str(attrs.get("icon") or ""),
                "meta_data": [],
                "attributes": attrs,
            }
        elif tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            component = {
                "type": tag,
                "name": str(attrs.get("name") or ""),
                "exported": _coerce_bool(attrs.get("exported")),
                "permission": str(attrs.get("permission") or ""),
                "authorities": str(attrs.get("authorities") or ""),
                "process": str(attrs.get("process") or ""),
                "launch_mode": str(attrs.get("launchMode") or ""),
                "direct_boot_aware": _coerce_bool(attrs.get("directBootAware")),
                "grant_uri_permissions": _coerce_bool(attrs.get("grantUriPermissions")),
                "intent_filters": [],
                "meta_data": [],
                "attributes": attrs,
            }
            for child in element:
                child_tag = local(child.tag)
                if child_tag == "intent-filter":
                    intent_filter = {
                        "actions": [],
                        "categories": [],
                        "data": [],
                        "priority": attrs_of(child).get("priority"),
                        "auto_verify": _coerce_bool(attrs_of(child).get("autoVerify")),
                    }
                    for grandchild in child:
                        gtag = local(grandchild.tag)
                        gattrs = attrs_of(grandchild)
                        if gtag == "action":
                            action = str(gattrs.get("name") or "")
                            if action and action not in intent_filter["actions"]:
                                intent_filter["actions"].append(action)
                        elif gtag == "category":
                            category = str(gattrs.get("name") or "")
                            if category and category not in intent_filter["categories"]:
                                intent_filter["categories"].append(category)
                        elif gtag == "data":
                            intent_filter["data"].append(
                                {
                                    key: str(gattrs.get(key) or "")
                                    for key in ("scheme", "host", "port", "path", "pathPrefix", "pathPattern", "mimeType")
                                    if gattrs.get(key)
                                }
                            )
                    component["intent_filters"].append(intent_filter)
                elif child_tag == "meta-data":
                    component["meta_data"].append(
                        {
                            "name": str(attrs_of(child).get("name") or ""),
                            "value": attrs_of(child).get("value"),
                            "resource": str(attrs_of(child).get("resource") or ""),
                        }
                    )
            manifest["components"].append(component)
    return manifest


def _coerce_bool(value: object) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("true", "1"):
        return True
    if text in ("false", "0"):
        return False
    return None


def _coerce_int(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip(), 0)
    except (TypeError, ValueError):
        return None


def parse(data: bytes) -> dict:
    """Parse an AndroidManifest.xml, binary or plain.

    Raises :class:`AXMLParseError` only when neither representation parses; the
    caller records that as an explicit finding rather than treating a broken
    manifest as an empty one.
    """
    if is_axml(data):
        return _parse_binary(data)
    return _parse_plain(data)


# --------------------------------------------------------------------------- #
# writer (calibration specimen only)
# --------------------------------------------------------------------------- #
class _Pool:
    def __init__(self) -> None:
        self.strings: list[str] = []
        self.index: dict[str, int] = {}

    def add(self, value: str) -> int:
        value = str(value)
        if value in self.index:
            return self.index[value]
        self.index[value] = len(self.strings)
        self.strings.append(value)
        return self.index[value]

    def chunk(self) -> bytes:
        count = len(self.strings)
        offsets: list[int] = []
        blob = bytearray()
        for value in self.strings:
            encoded = value.encode("utf-8")
            utf16_len = len(value)
            if utf16_len > 0x7F or len(encoded) > 0x7F:
                raise ValueError("specimen string too long for the simple pool writer")
            offsets.append(len(blob))
            blob.append(utf16_len)
            blob.append(len(encoded))
            blob.extend(encoded)
            blob.append(0)
        while len(blob) % 4:
            blob.append(0)
        header_size = 28
        offsets_start = header_size
        strings_start = offsets_start + count * 4
        size = strings_start + len(blob)
        header = struct.pack(
            "<HHIIIIII",
            RES_STRING_POOL_TYPE,
            header_size,
            size,
            count,
            0,
            0x100,  # UTF-8
            strings_start,
            0,
        )
        return header + b"".join(struct.pack("<I", off) for off in offsets) + bytes(blob)


def _chunk(chunk_type: int, header_size: int, payload: bytes) -> bytes:
    return struct.pack("<HHI", chunk_type, header_size, 8 + len(payload)) + payload


def _start_element(pool: _Pool, name: str, attrs: dict[str, object]) -> bytes:
    attr_rows = bytearray()
    for attr_name, value in attrs.items():
        name_idx = pool.add(attr_name)
        if isinstance(value, bool):
            raw = _NO_INDEX
            data_type = TYPE_INT_BOOLEAN
            data = 1 if value else 0
        elif isinstance(value, int):
            raw = _NO_INDEX
            data_type = TYPE_INT_DEC
            data = value & 0xFFFFFFFF
        else:
            text = str(value)
            raw = pool.add(text)
            data_type = TYPE_STRING
            data = raw
        attr_rows.extend(
            struct.pack(
                "<IIIHBBI",
                _NO_INDEX,  # namespace
                name_idx,
                raw,
                8,
                0,
                data_type,
                data,
            )
        )
    payload = bytearray()
    payload.extend(struct.pack("<II", 1, _NO_INDEX))  # line, comment
    payload.extend(
        struct.pack(
            "<IIHHHHHH",
            _NO_INDEX,  # namespace
            pool.add(name),
            20,  # attributeStart
            20,  # attributeSize
            len(attrs),
            0,
            0,
            0,
        )
    )
    payload.extend(attr_rows)
    return _chunk(RES_XML_START_ELEMENT_TYPE, 16, bytes(payload))


def _end_element(pool: _Pool, name: str) -> bytes:
    payload = struct.pack("<IIII", 1, _NO_INDEX, _NO_INDEX, pool.add(name))
    return _chunk(RES_XML_END_ELEMENT_TYPE, 16, payload)


def build(elements: list[dict]) -> bytes:
    """Serialise a tiny element tree to a real AXML document.

    ``elements`` is a flat pre-order list: ``{"name": str, "attrs": dict,
    "end": bool}``. A writer rather than a general-purpose tree API is enough for
    the fixed calibration manifest and keeps the surface small.
    """
    pool = _Pool()
    for element in elements:
        pool.add(element["name"])
        for key, value in (element.get("attrs") or {}).items():
            pool.add(key)
            if not isinstance(value, (bool, int)):
                pool.add(str(value))
    pool.add("android")
    pool.add("http://schemas.android.com/apk/res/android")

    body = bytearray()
    body.extend(pool.chunk())
    body.extend(struct.pack("<HHI", RES_XML_RESOURCE_MAP_TYPE, 8, 8))
    body.extend(
        _chunk(
            RES_XML_START_NAMESPACE_TYPE,
            16,
            struct.pack("<IIII", 1, _NO_INDEX, pool.index["android"], pool.index["http://schemas.android.com/apk/res/android"]),
        )
    )
    for element in elements:
        if element.get("end"):
            body.extend(_end_element(pool, element["name"]))
        else:
            body.extend(_start_element(pool, element["name"], element.get("attrs") or {}))
    body.extend(
        _chunk(
            RES_XML_END_NAMESPACE_TYPE,
            16,
            struct.pack("<IIII", 1, _NO_INDEX, pool.index["android"], pool.index["http://schemas.android.com/apk/res/android"]),
        )
    )
    return struct.pack("<HHI", RES_XML_TYPE, 8, 8 + len(body)) + bytes(body)
