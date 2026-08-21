# RevForge Core 전면 재구축 작업 지시서

대상 저장소:

`https://github.com/GarnetRapture/revforge-core`

## 0. 최종 목표

현재 저장소를 단순한 PE/x86 디스어셈블러 프로토타입에서 다음과 같은 **AI 전용 범용 리버싱 엔지니어링 CLI 플랫폼**으로 전환한다.

> 임의의 파일을 입력받아 포맷과 아키텍처를 판별하고, 적합한 분석 플러그인을 선택하며, 정적 분석 결과·메타데이터·문자열·함수·참조 관계·외부 로그를 공통 IR과 증거 그래프로 정규화하여 AI가 검색·추론·검증할 수 있게 하는 범용 분석 시스템.

특정 게임, Unity 특정 실행 파일에 종속된 코드를 작성하지 않는다.

Unity, IL2CPP, APK 분석은 범용 플러그인 중 하나일 뿐이며 핵심 코어와 분리해야 한다.

---

# 1. 현재 저장소에 대한 확정된 문제

먼저 현재 소스를 전체 확인하고 아래 문제들이 실제로 존재하는지 파일과 라인 기준으로 검증한 뒤 수정한다.

현재 확인된 핵심 문제:

1. `pyproject.toml`의 `dependencies`가 비어 있으나 실제 코드는 다음 패키지를 import한다.
   - `typer`
   - `lief`
   - `capstone`
   - `textual`

2. 분석 아키텍처가 사실상 x86으로 하드코딩되어 있다.

3. PE가 아닐 경우 아키텍처 정보가 제대로 구성되지 않는다.

4. ARM, ARM64, ELF, Mach-O를 x86 또는 x86-32로 잘못 디스어셈블할 가능성이 있다.

5. 실행 섹션을 권한이 아니라 `.text`, `.code` 같은 이름으로 판별한다.

6. 함수 탐지가 직접 `call immediate` 대상 수집에 불과하다.

7. 기본 블록, CFG, 함수 경계, fall-through, 조건 분기 구조가 없다.

8. XREF가 직접 jump/call 주소만 지원한다.

9. 문자열 추출이 일부 데이터 섹션의 ASCII 문자열로 제한된다.

10. 문자열 XREF, 전역 데이터 XREF, import XREF, relocation XREF가 없다.

11. `orchestrator.py`가 비어 있거나 실질적으로 동작하지 않는다.

12. `README.md`, `ARCHITECTURE.md`, `IR_SCHEMA.md`, `PIPELINE.md`가 비어 있거나 구현과 연결되지 않는다.

13. CLI가 분석 결과를 JSON, JSONL, SQLite 등으로 저장하지 않는다.

14. 테스트, fixture, 회귀 검증, CI가 없다.

15. 예외를 빈 바이트나 빈 결과로 바꾸어 실제 분석 실패를 숨긴다.

16. 코드에 사용되지 않는 import와 미완성 흔적이 존재한다.

17. “Enterprise”, “V4”, “IDA-like” 같은 명칭이 실제 구현 수준과 일치하지 않는다.

문제를 확인하지 않고 단순히 파일을 추가하거나 클래스 이름만 변경하지 않는다.

---

# 2. 절대 원칙

다음 원칙을 전체 작업에 적용한다.

## 2.1 증거 우선

- 추정으로 기능 구현 완료를 선언하지 않는다.
- 모든 분석 결과에는 파일, 오프셋, VA/RVA, 원본 바이트 등 근거를 남긴다.
- 확정 사실과 휴리스틱 추론을 분리한다.
- 분석 실패를 빈 결과로 숨기지 않는다.
- 지원하지 않는 포맷이나 아키텍처는 명시적으로 오류를 반환한다.

## 2.2 범용성

다음 요소를 핵심 코드에 하드코딩하지 않는다.

- 특정 게임명
- 특정 실행 파일명
- 특정 섹션 이름
- 특정 Unity 버전
- 특정 서버 프로토콜
- 특정 주소
- 특정 클래스명
- 특정 디렉터리 구조

포맷별 처리는 플러그인 또는 어댑터 계층에 격리한다.

## 2.3 완성도

금지:

- `TODO`
- `pass`
- 빈 문서
- 가짜 분석 결과
- 모킹으로만 통과하는 핵심 테스트
- 예외 무시
- 임시 하드코딩
- 미사용 코드 방치
- 기능 없이 명칭만 “Enterprise”로 변경
- 테스트 없이 완료 선언

## 2.4 기존 코드 보존

작동하는 코드를 이유 없이 전부 폐기하지 않는다.

현재의 LIEF, Capstone, Typer, Textual 기반 코드는 적절한 인터페이스 뒤로 이동시켜 재사용한다.

---

# 3. 목표 아키텍처

아래 계층을 명확하게 분리한다.

```text
CLI / TUI / API
        ↓
Analysis Orchestrator
        ↓
Plugin Registry + Capability Resolver
        ↓
Format Parsers / Architecture Backends / Extractors
        ↓
Canonical IR
        ↓
Evidence Graph + Analysis Database
        ↓
Query / Diff / Verify / Export
```

권장 패키지 구조:

```text
src/revforge_core/
├── cli/
│   ├── app.py
│   ├── commands/
│   │   ├── scan.py
│   │   ├── identify.py
│   │   ├── analyze.py
│   │   ├── inspect.py
│   │   ├── query.py
│   │   ├── xrefs.py
│   │   ├── diff.py
│   │   ├── verify.py
│   │   └── export.py
│   └── output.py
├── core/
│   ├── orchestrator.py
│   ├── workspace.py
│   ├── registry.py
│   ├── capabilities.py
│   ├── errors.py
│   ├── evidence.py
│   ├── confidence.py
│   └── config.py
├── ir/
│   ├── models.py
│   ├── identifiers.py
│   ├── references.py
│   ├── serialization.py
│   └── schema.py
├── binary/
│   ├── image.py
│   ├── address.py
│   ├── architecture.py
│   ├── section.py
│   ├── loader.py
│   ├── disassembler.py
│   ├── functions.py
│   ├── cfg.py
│   └── xrefs.py
├── plugins/
│   ├── base.py
│   ├── registry.py
│   ├── native/
│   │   ├── pe.py
│   │   ├── elf.py
│   │   └── macho.py
│   ├── android/
│   │   ├── apk.py
│   │   └── dex.py
│   ├── managed/
│   │   ├── dotnet.py
│   │   └── java.py
│   ├── engines/
│   │   ├── unity.py
│   │   └── il2cpp.py
│   ├── protocols/
│   │   ├── protobuf.py
│   │   └── har.py
│   └── data/
│       ├── sqlite.py
│       └── archives.py
├── extractors/
│   ├── strings.py
│   ├── symbols.py
│   ├── imports.py
│   ├── exports.py
│   ├── relocations.py
│   └── resources.py
├── storage/
│   ├── sqlite_store.py
│   ├── jsonl_store.py
│   └── migrations.py
├── query/
│   ├── engine.py
│   ├── selectors.py
│   └── graph.py
├── diff/
│   ├── binary_diff.py
│   └── ir_diff.py
├── verify/
│   ├── validators.py
│   └── consistency.py
├── viz/
│   ├── tui_app.py
│   ├── disasm_view.py
│   ├── hex_view.py
│   ├── function_view.py
│   └── graph_view.py
└── reporting/
    ├── markdown.py
    └── summary.py
```

실제 필요에 따라 조정할 수 있으나 코어·IR·플러그인·저장소·표시 계층의 책임은 섞지 않는다.

---

# 4. 순차 구현 단계

아래 순서를 지킨다. 후속 단계를 위해 이전 단계의 계약을 임시로 우회하지 않는다.

## 1단계: 프로젝트 설치 및 기본 품질 복구

수행:

- `pyproject.toml`의 실제 런타임 의존성을 정확히 선언한다.
- 개발 의존성을 별도 그룹으로 구성한다.
- `uv sync`로 깨끗한 환경에서 설치되게 한다.
- Python 3.14를 기준으로 한다.
- Ruff, mypy 또는 pyright, pytest 설정을 추가한다.
- 모든 빈 파일과 미사용 import를 정리한다.
- CLI의 기본 `--help`가 정상 동작하게 한다.
- 버전 정보는 단일 위치에서 관리한다.

필수 검증:

```bash
uv sync
uv run revforge --help
uv run pytest
uv run ruff check .
```

완료 조건:

- 새 환경에서 수동 패키지 설치 없이 실행 가능
- import 오류 없음
- 테스트 프레임워크 정상 실행

---

## 2단계: 파일 식별과 아키텍처 모델

`ArchitectureDescriptor`를 구현한다.

필드 예시:

```text
family
bits
endianness
machine
subtype
instruction_set
capstone_arch
capstone_mode
confidence
source
```

최소 지원:

- x86 32비트
- x86-64
- ARM
- ARM64/AArch64

파일 포맷 최소 지원:

- PE
- ELF
- Mach-O

지원하지 않는 아키텍처는 x86으로 대체하지 않는다.

반드시 `UnsupportedArchitectureError`를 발생시킨다.

CLI:

```bash
revforge identify FILE
revforge identify FILE --json
```

출력에는 최소 다음이 포함되어야 한다.

- 파일 해시
- 파일 크기
- 포맷
- 아키텍처
- 비트 수
- 엔디언
- 엔트리 포인트
- 이미지 베이스
- 파서
- 감지 근거

완료 조건:

- PE x86-64 fixture
- ELF x86-64 fixture
- ELF ARM64 fixture
- Mach-O fixture

각 파일이 올바른 Capstone 설정으로 연결되는 테스트가 존재해야 한다.

---

## 3단계: 주소 공간과 메모리 매핑 정상화

다음 주소를 명확히 구분한다.

- file offset
- RVA
- VA
- image-relative address
- section-relative offset
- runtime VA

`Address` 또는 `AddressRef` 모델을 만든다.

모든 섹션에는 다음 정보를 유지한다.

- 이름
- 파일 오프셋
- RVA
- VA
- raw size
- virtual size
- read/write/execute 권한
- alignment
- segment
- 원본 포맷

실행 섹션은 이름이 아니라 권한으로 판별한다.

`read_memory()`에서 모든 예외를 빈 바이트로 바꾸지 않는다.

구체적 오류 타입을 사용한다.

완료 조건:

- 주소 변환 왕복 테스트
- 잘못된 주소 접근 테스트
- 섹션 범위 초과 테스트
- malformed binary 테스트

---

## 4단계: 공통 IR 구현

최소 엔터티:

- `AnalysisRun`
- `Artifact`
- `BinaryImage`
- `Section`
- `Segment`
- `Symbol`
- `Import`
- `Export`
- `Function`
- `BasicBlock`
- `Instruction`
- `DataObject`
- `StringEntity`
- `Reference`
- `Evidence`
- `Claim`

각 엔터티에는 안정적인 ID를 부여한다.

예시:

```text
artifact:<sha256>
section:<artifact-id>:<rva>
function:<artifact-id>:<rva>
instruction:<artifact-id>:<rva>
string:<artifact-id>:<rva>
```

모든 IR 객체는 다음을 지원해야 한다.

- JSON 직렬화
- JSONL 저장
- SQLite 저장
- 스키마 버전
- 원본 파일과 위치 역추적
- 분석기 버전 기록

신뢰도 등급:

```text
confirmed
correlated
candidate
hypothesis
```

`docs/IR_SCHEMA.md`를 실제 구현과 일치하게 작성한다.

---

## 5단계: 디스어셈블러 재구성

현재 선형 스윕만 사용하는 구조를 다음 두 방식으로 분리한다.

1. 재귀 하강 기반 분석
2. 선택적 선형 스윕 보조

함수 시드:

- entry point
- exports
- symbols
- direct call targets
- import thunks
- unwind/exception metadata
- constructor/destructor 목록
- relocation 정보
- 사용자 지정 주소

기본 블록 종료 조건:

- unconditional jump
- conditional jump
- return
- indirect branch
- trap
- function boundary
- architecture-specific terminator

각 edge 타입을 구분한다.

```text
CALL
RETURN
JUMP
BRANCH_TRUE
BRANCH_FALSE
FALLTHROUGH
TAIL_CALL
INDIRECT
UNKNOWN
```

코드와 인라인 데이터가 혼합될 수 있다는 사실을 고려한다.

완료 조건:

- 함수 단위 명령어 목록
- 기본 블록
- 함수 CFG
- 호출 그래프
- 도달 불가능 코드 구분
- 직접 호출과 간접 호출 구분

---

## 6단계: XREF 시스템 구현

다음 참조 타입을 지원한다.

```text
CALL
JUMP
READ
WRITE
ADDRESS_OF
STRING_REF
IMPORT_REF
EXPORT_REF
RELOCATION_REF
VTABLE_REF
FUNCTION_POINTER
RESOURCE_REF
UNKNOWN
```

x86/x86-64:

- immediate branch
- RIP-relative addressing
- direct memory operand
- import thunk
- IAT/GOT/PLT 연계

ARM/ARM64:

- `B`, `BL`, `BR`, `BLR`
- `ADR`, `ADRP`
- `LDR` literal
- 주소 구성 명령 조합
- PC-relative 참조

모든 참조는 양방향으로 질의 가능해야 한다.

CLI:

```bash
revforge xrefs WORKSPACE --from ENTITY_ID
revforge xrefs WORKSPACE --to ENTITY_ID
revforge xrefs WORKSPACE --address 0x1234
```

---

## 7단계: 문자열 추출기 정상화

최소 지원:

- ASCII
- UTF-8
- UTF-16 LE
- UTF-16 BE
- 선택적 UTF-32
- 길이 접두 문자열
- NUL 종료 문자열

전체 로드 가능한 섹션을 대상으로 하되 실행 섹션 포함 여부를 옵션화한다.

각 문자열에 기록:

- 인코딩
- 원본 바이트
- 텍스트
- 파일 오프셋
- RVA
- VA
- 길이
- 섹션
- XREF
- 추출 근거
- 신뢰도

부분 문자열과 중복 문자열 처리 규칙을 명시한다.

CLI:

```bash
revforge strings WORKSPACE
revforge strings WORKSPACE --contains "https://"
revforge strings WORKSPACE --encoding utf-16le
```

---

## 8단계: 오케스트레이터와 플러그인 시스템

`AnalysisOrchestrator`를 실제 핵심으로 구현한다.

역할:

1. 입력 탐색
2. 포맷 식별
3. 가능한 플러그인 조회
4. capability 의존성 계산
5. 분석 단계 실행
6. 결과 캐싱
7. 오류 수집
8. IR 저장
9. 검증 실행
10. 보고서 생성

플러그인 인터페이스 예시:

```python
class AnalysisPlugin(Protocol):
    plugin_id: str
    version: str

    def probe(self, artifact: Artifact) -> ProbeResult: ...
    def capabilities(self) -> set[Capability]: ...
    def requires(self) -> set[Capability]: ...
    def analyze(self, context: AnalysisContext) -> AnalysisResult: ...
```

플러그인 우선순위와 선택 근거를 기록한다.

한 플러그인의 실패가 전체 결과를 조용히 비우지 않게 한다.

실패 상태:

```text
success
partial
unsupported
failed
skipped
```

---

## 9단계: 워크스페이스와 저장소

분석 결과를 다음 구조로 저장한다.

```text
workspace/
├── manifest.json
├── analysis.sqlite3
├── artifacts.jsonl
├── functions.jsonl
├── basic_blocks.jsonl
├── instructions.jsonl
├── strings.jsonl
├── references.jsonl
├── evidence.jsonl
├── errors.jsonl
├── raw/
└── reports/
```

SQLite는 단순 캐시가 아니라 질의 가능한 정규화 저장소로 구성한다.

필수 테이블:

- analysis_runs
- artifacts
- sections
- symbols
- functions
- basic_blocks
- instructions
- strings
- references
- evidence
- claims
- plugin_runs
- analysis_errors

스키마 마이그레이션을 지원한다.

---

## 10단계: CLI 완성

다음 명령을 구현한다.

```bash
revforge scan TARGET
revforge identify TARGET
revforge analyze TARGET --out WORKSPACE
revforge inspect WORKSPACE ENTITY
revforge query WORKSPACE QUERY
revforge strings WORKSPACE
revforge functions WORKSPACE
revforge xrefs WORKSPACE
revforge diff OLD NEW
revforge verify WORKSPACE
revforge export WORKSPACE --format jsonl
revforge tui WORKSPACE
```

`analyze` 명령은 콘솔에 개수만 출력하고 종료하면 안 된다.

최소 출력:

- 생성된 워크스페이스
- 실행된 플러그인
- 성공·실패 단계
- 분석 엔터티 수
- 검증 경고
- 보고서 위치

사람용 텍스트와 AI용 JSON 출력을 분리한다.

공통 옵션:

```text
--json
--quiet
--verbose
--strict
--fail-on-partial
--log-level
```

---

## 11단계: Query와 AI 사용성

AI가 전체 덤프를 읽지 않고 필요한 관계만 질의할 수 있어야 한다.

최소 질의:

- 주소로 엔터티 찾기
- 함수 상세
- 호출자·피호출자
- 문자열 사용 함수
- import 사용 함수
- 특정 전역 주소 읽기·쓰기
- 함수에서 참조하는 문자열
- 두 엔터티 사이의 경로
- 신뢰도별 결과 필터
- 근거 포함 출력

예시:

```bash
revforge query workspace \
  'functions referencing string contains "https://"'

revforge query workspace \
  'path from function:... to import:send'

revforge inspect workspace function:<id> --with-evidence
```

출력은 안정적인 JSON 계약을 제공해야 한다.

---

## 12단계: Diff와 검증

두 파일 또는 두 워크스페이스 사이의 차이를 분석한다.

최소 비교:

- 파일 해시
- 섹션
- imports/exports
- 함수 추가·삭제
- 함수 크기 변경
- CFG 변경
- 문자열 변경
- XREF 변경

주소만으로 함수 동일성을 판단하지 않는다.

사용 가능한 특징:

- 정규화 명령어
- CFG 형태
- 호출 대상
- 문자열 참조
- import 참조
- 함수 크기
- 바이트 해시

검증기는 최소 다음을 확인한다.

- 참조 대상 존재 여부
- 함수와 기본 블록 소속 일관성
- 명령어 주소 중복
- 섹션 범위
- 주소 변환
- 직렬화 왕복
- 플러그인 결과 스키마
- 분석 오류 누락 여부

---

## 13단계: TUI 정리

TUI는 코어 분석을 직접 수행하는 별도 분석기가 아니다.

워크스페이스와 IR을 표시하는 클라이언트로 만든다.

최소 화면:

- 바이너리 정보
- 섹션
- 함수 목록
- 함수 디스어셈블리
- 기본 블록
- XREF
- 문자열
- Hex view
- 분석 오류
- 증거 상세

CPU 작업은 UI 이벤트 루프를 차단하지 않게 한다.

Textual worker 사용 방식을 공식 API에 맞게 수정한다.

---

## 14단계: 확장 플러그인

네이티브 코어가 안정화된 이후 아래 플러그인을 순차적으로 추가한다.

### Android

- APK 구조
- AndroidManifest
- DEX 목록
- native library 목록
- ABI
- assets
- certificate metadata

### DEX/Java

- 클래스
- 메서드
- 문자열
- 호출 관계
- native method 연결 후보

### .NET

- assembly
- namespace
- type
- method
- field
- metadata token
- IL call graph

### Unity

- Unity 버전 후보
- AssetBundle
- Addressables catalog
- Mono assembly
- IL2CPP 파일 세트 감지

### IL2CPP

- `libil2cpp`
- `global-metadata`
- 클래스·메서드·필드 IR
- native RVA 매핑
- registration 구조 후보
- Unity 전용 엔터티를 공통 IR에 연결

### 데이터·프로토콜

- SQLite
- HAR
- Protobuf wire inspection
- ZIP 및 일반 아카이브

각 플러그인은 선택적 dependency 그룹으로 격리한다.

---

# 5. 테스트 전략

## 단위 테스트

- 아키텍처 감지
- 주소 변환
- 섹션 권한
- 문자열 인코딩
- 명령어 분기 분류
- IR 직렬화
- SQLite 저장
- XREF 양방향 일관성

## 통합 테스트

최소 fixture:

- PE x86
- PE x86-64
- ELF x86-64
- ELF ARM64
- Mach-O
- 손상된 실행 파일
- 지원하지 않는 포맷
- 작은 APK
- 작은 SQLite DB

fixture는 저장소에서 직접 빌드할 수 있는 최소 C/C++ 소스로 생성하는 방식을 우선한다.

## 회귀 테스트

다음 결함이 재발하지 않아야 한다.

- ARM64를 x86으로 해석
- 섹션 이름으로 실행 여부 판단
- 직접 call 대상만 함수로 처리
- 읽기 실패를 빈 바이트로 숨김
- 의존성 누락
- 빈 워크스페이스를 성공으로 처리

---

# 6. 문서

다음 문서를 실제 구현과 함께 작성한다.

## README.md

포함:

- 프로젝트 목적
- 현재 지원 범위
- 설치
- 빠른 시작
- CLI 예시
- 워크스페이스 구조
- 제한 사항
- 라이선스와 책임 있는 사용

## docs/ARCHITECTURE.md

- 계층 구조
- 데이터 흐름
- 플러그인 구조
- 코어와 UI 분리
- 저장소 구조
- 오류 처리

## docs/IR_SCHEMA.md

- 모든 엔터티
- 식별자 규칙
- 주소 모델
- 참조 타입
- 증거 모델
- 신뢰도

## docs/PIPELINE.md

```text
scan
→ identify
→ select plugins
→ map
→ disassemble
→ recover functions
→ build CFG
→ extract
→ correlate
→ verify
→ persist
→ report
```

각 단계의 입력과 출력을 명시한다.

---

# 7. 커밋 순서

한 번에 거대한 커밋 하나로 처리하지 않는다.

권장 커밋:

1. `build: declare dependencies and quality tooling`
2. `core: add format and architecture descriptors`
3. `core: normalize address spaces and binary mapping`
4. `ir: implement canonical analysis model`
5. `analysis: add architecture-aware disassembly`
6. `analysis: recover functions and control-flow graph`
7. `analysis: implement typed cross references`
8. `extract: expand string and symbol extraction`
9. `core: implement plugin registry and orchestrator`
10. `storage: persist workspaces to sqlite and jsonl`
11. `cli: add analysis query and export commands`
12. `verify: add consistency and regression validation`
13. `tui: render persisted analysis workspaces`
14. `docs: document architecture pipeline and IR`

각 커밋은 독립적으로 테스트를 통과해야 한다.

---

# 8. 작업 보고 형식

각 단계가 끝날 때 다음 형식으로 보고한다.

```text
## 단계
구현한 범위

## 변경 파일
실제 파일 목록

## 핵심 구현
클래스·함수·데이터 흐름

## 검증
실행한 명령
테스트 결과
fixture별 결과

## 남은 제한
현재 지원하지 않는 항목

## 다음 단계
다음 구현 범위
```

“완료했습니다”만 말하지 않는다.

반드시 실제 코드와 테스트 근거를 제시한다.

---

# 9. 최종 완료 기준

다음 명령이 깨끗한 환경에서 모두 성공해야 한다.

```bash
uv sync
uv run ruff check .
uv run pytest
uv run revforge identify tests/fixtures/elf_x86_64/sample
uv run revforge identify tests/fixtures/elf_arm64/sample
uv run revforge analyze tests/fixtures/pe_x86_64/sample.exe --out .revforge/sample
uv run revforge verify .revforge/sample
uv run revforge query .revforge/sample "functions"
uv run revforge export .revforge/sample --format jsonl
```

최종적으로 다음 조건을 만족해야 한다.

- 특정 게임에 종속되지 않음
- PE, ELF, Mach-O의 포맷·아키텍처를 올바르게 판별
- x86, x86-64, ARM, ARM64를 잘못된 백엔드로 처리하지 않음
- 함수, 기본 블록, CFG, XREF를 공통 IR로 저장
- 문자열·imports·exports·relocations를 상호 연결
- JSONL과 SQLite 워크스페이스 생성
- AI가 CLI로 필요한 엔터티와 증거만 질의 가능
- 실패와 미지원 상태를 성공으로 위장하지 않음
- 테스트와 문서가 실제 구현과 일치
- 확장 플러그인을 코어 수정 없이 추가 가능

---

# 10. 즉시 시작할 작업

지금 바로 다음 순서로 수행한다.

1. 저장소 전체 파일과 최신 커밋을 읽는다.
2. 현재 구현과 이 지시서의 요구사항 사이의 차이를 파일·라인 단위로 작성한다.
3. `pyproject.toml`과 설치 문제부터 수정한다.
4. 아키텍처·주소 모델을 구현한다.
5. IR과 워크스페이스 계약을 먼저 확정한다.
6. 기존 Mapper, Analyzer, Extractor를 새 인터페이스에 맞게 이관한다.
7. 각 단계마다 테스트를 작성한다.
8. 구현되지 않은 기능을 구현된 것처럼 문서에 적지 않는다.
9. 전체 작업을 순차 커밋한다.
10. 최종적으로 실제 fixture 분석 결과를 근거로 범용성을 검증한다.

추가 확인을 반복하며 시간을 소모하지 말고, 현재 저장소에서 확인 가능한 사실을 기준으로 바로 수정에 착수한다.
