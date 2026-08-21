"""Protocol inspection plugins (Protobuf, HAR)."""

from revforge_core.plugins.protocols.har import HarPlugin
from revforge_core.plugins.protocols.protobuf import ProtobufPlugin

__all__ = ["HarPlugin", "ProtobufPlugin"]
