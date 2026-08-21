# RevForge Analysis Report: `tests\fixtures\pe_x86_64\sample.exe`

## 1. Binary Metadata

- **Artifact ID**: `artifact:184103673460cd520230e4e4cf7513bbcb4d5a8258d85e20d1c459c837d6ee02`
- **SHA-256**: `184103673460cd520230e4e4cf7513bbcb4d5a8258d85e20d1c459c837d6ee02`
- **File Size**: `59,005 bytes`
- **Format**: `PE`
- **Architecture**: `x86 (64-bit, little-endian)`
- **Instruction Set**: `x86-64`
- **Entry Point**: `0x14000105f`
- **Image Base**: `0x140000000`

## 2. Analysis Statistics

| Entity Category | Count |
| :--- | :--- |
| Sections | 17 (1 executable) |
| Functions Recovered | 58 |
| Basic Blocks | 506 |
| Instructions Disassembled | 2,451 |
| Strings Extracted | 271 |
| Typed Cross-References | 648 |
| Imported Symbols | 45 |
| Exported Symbols | 0 |

## 3. Sections Overview

| Name | VA | Raw Size | Virt Size | Permissions | Entropy |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `.text` | `0x140001000` | `9,216` | `9,152` | `R-X` | `5.60` |
| `.data` | `0x140004000` | `512` | `192` | `RW-` | `1.36` |
| `.rdata` | `0x140005000` | `2,048` | `1,704` | `R--` | `4.50` |
| `/4` | `0x140006000` | `512` | `4` | `RW-` | `0.00` |
| `.pdata` | `0x140007000` | `1,024` | `612` | `R--` | `4.04` |
| `.xdata` | `0x140008000` | `1,024` | `628` | `R--` | `3.68` |
| `.bss` | `0x140009000` | `0` | `448` | `RW-` | `0.00` |
| `.idata` | `0x14000A000` | `2,560` | `2,284` | `R--` | `4.03` |
| `.tls` | `0x14000B000` | `512` | `16` | `RW-` | `0.00` |
| `.reloc` | `0x14000C000` | `512` | `96` | `R--` | `3.96` |
| `/14` | `0x14000D000` | `512` | `80` | `R--` | `1.10` |
| `/29` | `0x14000E000` | `4,608` | `4,516` | `R--` | `5.23` |
| `/41` | `0x140010000` | `512` | `181` | `R--` | `4.58` |
| `/55` | `0x140011000` | `512` | `164` | `R--` | `3.27` |
| `/67` | `0x140012000` | `512` | `72` | `R--` | `3.31` |
| `/80` | `0x140013000` | `512` | `126` | `R--` | `4.86` |
| `/91` | `0x140014000` | `512` | `378` | `R--` | `4.60` |

## 4. Recovered Functions (Top 20)

| Function Name | Entry VA | Size (Bytes) | Basic Blocks | Confidence |
| :--- | :--- | :--- | :--- | :--- |
| `__section_alignment__` | `0x140001000` | `23` | `1` | `confirmed` |
| `sub_105F` | `0x14000105F` | `47` | `1` | `confirmed` |
| `sub_108E` | `0x14000108E` | `862` | `36` | `confirmed` |
| `sub_3280` | `0x140003280` | `7,558` | `42` | `confirmed` |
| `_crt_atexit` | `0x140002290` | `164` | `4` | `confirmed` |
| `sub_2BA0` | `0x140002BA0` | `9` | `1` | `confirmed` |
| `sub_23AA` | `0x1400023AA` | `42` | `1` | `confirmed` |
| `sub_31B0` | `0x1400031B0` | `121` | `4` | `confirmed` |
| `sub_3240` | `0x140003240` | `373` | `44` | `confirmed` |
| `sub_1847` | `0x140001847` | `40` | `3` | `confirmed` |
| `sub_3160` | `0x140003160` | `16` | `1` | `confirmed` |
| `sub_13EC` | `0x1400013EC` | `260` | `15` | `confirmed` |
| `sub_3170` | `0x140003170` | `106` | `2` | `confirmed` |
| `sub_1771` | `0x140001771` | `29` | `1` | `confirmed` |
| `sub_1870` | `0x140001870` | `11` | `1` | `confirmed` |
| `sub_14F0` | `0x1400014F0` | `319` | `9` | `confirmed` |
| `sub_3060` | `0x140003060` | `50` | `3` | `confirmed` |
| `sub_1F12` | `0x140001F12` | `894` | `53` | `confirmed` |
| `sub_2DDB` | `0x140002DDB` | `80` | `4` | `confirmed` |
| `sub_1DF3` | `0x140001DF3` | `216` | `7` | `confirmed` |

## 5. Extracted Strings Sample

| Address | Encoding | Text |
| :--- | :--- | :--- |
| `0x1400012BF` | `utf-8` | `L$ E` |
| `0x14000142D` | `utf-8` | `f=MZt` |
| `0x140001442` | `utf-8` | `@<Hc` |
| `0x140001678` | `utf-8` | `l$0H` |
| `0x140001998` | `utf-8` | `)E H` |
| `0x140001A7F` | `utf-8` | `t$ I` |
| `0x140001A9F` | `utf-8` | `(E H` |
| `0x140001AB8` | `utf-8` | `l$0H` |
| `0x1400022E7` | `utf-8` | `D$ H` |
| `0x140002428` | `utf-8` | ` =CCG u` |
| `0x140002661` | `utf-8` | ` =CCG u` |
| `0x140002BCB` | `utf-8` | `f=MZt` |
| `0x140002BDD` | `utf-8` | `@<Hc` |
| `0x140002C41` | `utf-8` | `@<Hc` |
| `0x140002D14` | `utf-8` | `@<Hc` |
| `0x140002E0A` | `utf-8` | `@<Hc` |
| `0x140002E5E` | `utf-8` | `@<Hc` |
| `0x140002FB1` | `utf-8` | `@<Hc` |
| `0x140003060` | `utf-8` | `QPH=` |
| `0x1400030CA` | `utf-8` | `L$ A` |
| `0x1400030F8` | `utf-8` | `l$@H` |
| `0x140003129` | `utf-8` | `\$ A` |
| `0x140005000` | `utf-8` | `libgcc_s_dw2-1.dll` |
| `0x140005013` | `utf-8` | `__register_frame_info` |
| `0x140005029` | `utf-8` | `__deregister_frame_info` |

---
*Generated automatically by RevForge Core.*