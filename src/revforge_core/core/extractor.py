import string
from typing import Dict, List
from revforge_core.core.mapper import MemoryMapper


class StringExtractor:
    """
    Extracts printable strings from binary data sections.
    """

    def __init__(self, mapper: MemoryMapper):
        self.mapper = mapper
        self.strings: Dict[int, str] = {}

    def extract(self) -> None:
        """
        Scans data sections for ASCII strings.
        """
        sections = self.mapper.get_sections()
        data_sections = {name: data for name, data in sections.items() if name in [".data", ".rdata", ".rodata"]}

        for sec_name, (vaddr, size) in data_sections.items():
            raw_data = self.mapper.read_memory(vaddr, size)
            self._scan_ascii(raw_data, vaddr)

    def _scan_ascii(self, data: bytes, base_addr: int, min_len: int = 5) -> None:
        """
        Finds consecutive printable ASCII characters.
        """
        current_str = []
        start_offset = 0
        
        printable = set(string.printable.encode('ascii'))
        
        for i, byte in enumerate(data):
            if byte in printable and byte != 0x00 and byte != 0x0a and byte != 0x0d:
                if not current_str:
                    start_offset = i
                current_str.append(chr(byte))
            else:
                if len(current_str) >= min_len:
                    self.strings[base_addr + start_offset] = "".join(current_str)
                current_str = []
                
        if len(current_str) >= min_len:
            self.strings[base_addr + start_offset] = "".join(current_str)
