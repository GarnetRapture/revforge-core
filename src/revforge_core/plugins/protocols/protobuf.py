"""Protocol Buffers wire format inspector plugin."""

from __future__ import annotations

from typing import Any, Dict, List, Set, Tuple

from revforge_core.binary.image import Artifact
from revforge_core.core.capabilities import AnalysisContext, Capability, PluginResult, PluginStatus

WIRE_VARINT = 0
WIRE_FIXED64 = 1
WIRE_LENGTH_DELIMITED = 2
WIRE_FIXED32 = 5


def decode_varint(data: bytes, offset: int) -> Tuple[int, int]:
    """Decode a variable-length integer (varint). Returns (value, new_offset)."""
    result = 0
    shift = 0
    while offset < len(data):
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, offset
        shift += 7
        if shift > 64:
            raise ValueError("Varint overflow")
    raise ValueError("Truncated varint")


class ProtobufPlugin:
    """Inspects raw Protocol Buffers wire format bytes."""

    plugin_id = "revforge.protocols.protobuf"
    version = "1.0.0"

    def probe(self, artifact: Artifact, header: bytes) -> bool:
        if artifact.path.suffix in (".pb", ".pbuf", ".proto"):
            return True
        # Probe heuristic: try decoding first 3 fields
        try:
            fields, _ = self.decode_fields(header[:64], max_fields=3)
            return len(fields) >= 2
        except Exception:
            return False

    def capabilities(self) -> Set[Capability]:
        return {Capability.STRINGS_EXTRACTED}

    def requires(self) -> Set[Capability]:
        return {Capability.FILE_IDENTIFIED}

    def decode_fields(self, data: bytes, max_fields: int = 100) -> Tuple[List[Dict[str, Any]], int]:
        fields: List[Dict[str, Any]] = []
        offset = 0
        while offset < len(data) and len(fields) < max_fields:
            try:
                tag, offset = decode_varint(data, offset)
            except Exception:
                break

            field_number = tag >> 3
            wire_type = tag & 0x7

            if field_number == 0:
                break

            if wire_type == WIRE_VARINT:
                val, offset = decode_varint(data, offset)
                fields.append({"field": field_number, "type": "varint", "value": val})
            elif wire_type == WIRE_FIXED64:
                offset += 8
                fields.append({"field": field_number, "type": "fixed64"})
            elif wire_type == WIRE_LENGTH_DELIMITED:
                length, offset = decode_varint(data, offset)
                val_bytes = data[offset : offset + length]
                offset += length
                text = None
                try:
                    text = val_bytes.decode("utf-8")
                except Exception:
                    pass
                fields.append({"field": field_number, "type": "length_delimited", "length": length, "text": text})
            elif wire_type == WIRE_FIXED32:
                offset += 4
                fields.append({"field": field_number, "type": "fixed32"})
            else:
                break

        return fields, offset

    def analyze(self, context: AnalysisContext) -> PluginResult:
        data = context.artifact.path.read_bytes()
        fields, _ = self.decode_fields(data)

        context.metadata["protobuf"] = {
            "decoded_fields_count": len(fields),
            "fields": fields[:20],
        }

        return PluginResult(
            plugin_id=self.plugin_id,
            status=PluginStatus.SUCCESS,
            provided_capabilities=self.capabilities(),
            message=f"Protobuf message inspected: {len(fields)} fields decoded",
        )
