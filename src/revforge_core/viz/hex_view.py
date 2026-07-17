from textual.widgets import Static
from revforge_core.core.mapper import MemoryMapper


class HexView(Static):
    """
    Virtual scrolling hex viewer component.
    """
    
    def __init__(self, mapper: MemoryMapper, **kwargs):
        super().__init__(**kwargs)
        self.mapper = mapper
        
    def load_section(self, section_name: str) -> None:
        """
        Loads and formats a chunk of the section as hex dump.
        """
        sections = self.mapper.get_sections()
        if section_name not in sections:
            self.update(f"Section {section_name} not found.")
            return
            
        vaddr, size = sections[section_name]
        
        display_size = min(size, 4096)
        raw_data = self.mapper.read_memory(vaddr, display_size)
        
        lines = []
        for i in range(0, len(raw_data), 16):
            chunk = raw_data[i:i+16]
            addr_str = f"{vaddr + i:08X}"
            
            hex_parts = []
            for b in chunk:
                hex_parts.append(f"{b:02X}")
            
            hex_str = " ".join(hex_parts).ljust(48)
            
            ascii_str = ""
            for b in chunk:
                if 32 <= b <= 126:
                    ascii_str += chr(b)
                else:
                    ascii_str += "."
                    
            lines.append(f"{addr_str}  {hex_str}  |{ascii_str}|")
            
        header = f"--- {section_name} ({hex(vaddr)} - {hex(vaddr+size)}) showing first {display_size} bytes ---\n\n"
        self.update(header + "\n".join(lines))
