import lief
from typing import Optional, Dict, Tuple


class MemoryMapper:
    """
    Handles loading of binary files into a virtual address space using LIEF.
    """

    def __init__(self, filepath: str):
        self.filepath = filepath
        self.binary: Optional[lief.Binary] = lief.parse(self.filepath)
        if self.binary is None:
            raise ValueError(f"Failed to parse binary: {filepath}")
            
    def get_binary_info(self) -> Dict[str, str]:
        """
        Retrieves basic architectural metadata.
        """
        info = {
            "Format": str(self.binary.format),
            "Entry Point": hex(self.binary.entrypoint)
        }
        if isinstance(self.binary, lief.PE.Binary):
            info["Architecture"] = str(self.binary.header.machine)
            info["Subsystem"] = str(self.binary.optional_header.subsystem)
        return info

    def read_memory(self, vaddr: int, size: int) -> bytes:
        """
        Reads raw bytes from the virtual address space.
        """
        try:
            data = self.binary.get_content_from_virtual_address(vaddr, size)
            return bytes(data)
        except Exception:
            return b""
            
    def get_sections(self) -> Dict[str, Tuple[int, int]]:
        """
        Returns a mapping of section names to (virtual_address, size) tuples.
        """
        sections = {}
        for section in self.binary.sections:
            if section.virtual_size > 0:
                sections[section.name] = (section.virtual_address, section.virtual_size)
        return sections
