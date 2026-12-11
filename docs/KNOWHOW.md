# BlackWall 개발 노하우 지식베이스 (`KNOWHOW.md`)

이 문서는 **BlackWall (블랙월)**을 개발·디버깅·검증하면서 얻은 엔지니어링 노하우, Windows OS API 함정, 크레이트 호환성 해결책, 성능 최적화 팁을 축적하는 살아있는 지식베이스입니다.

---

## 1. 노하우 활용 및 기록 규칙 (Retrieve-Before-Act & Capture-on-Discovery)

1. **작업 전 선조회 (Retrieve-Before-Act)**
   - 새로운 모듈에 착수하거나, 빌드/테스트/Windows API 오류가 발생했거나, 한도 초기화 대기 후 작업을 재개할 때는 **반드시 아래 색인표와 태그를 먼저 검색**하여 기존 해결책을 확인하십시오.
2. **해결 시 즉시 기록 (Capture-on-Discovery)**
   - 새로운 기술적 함정, 비자명한 API 동작, 크레이트/링커 오류, 성능 병목 개선, VM 테스트 팁을 발견·해결했다면 **해당 기능 커밋 전에 반드시 이 문서에 신규 엔트리(`KH-XXX`)를 추가**하고 상단 색인표를 갱신하십시오.
3. **표준 태그 체계**
   - `#windows-api` `#rust` `#performance` `#security` `#wfp` `#etw` `#ui` `#updater` `#vm-test` `#kernel` `#tooling`

---

## 2. 빠른 색인 (Index)

| ID | 제목 | 관련 영역 | 태그 | 작성일 |
| :--- | :--- | :--- | :--- | :--- |
| [KH-001](#kh-001-abusech-auth-key-필수화-및-2-tier-동기화) | Abuse.ch Auth-Key 필수화 및 2-Tier 동기화 | `blackwall-intel` | `#updater`, `#security` | 2026-12-11 |
| [KH-002](#kh-002-readdirectorychangesw-pid-미반환-한계와-단계별-역추적) | ReadDirectoryChangesW PID 미반환 한계와 단계별 역추적 | `blackwall-svc` | `#windows-api`, `#etw` | 2026-12-11 |
| [KH-003](#kh-003-상시-ram-25mb-미만-유지를-위한-on-demand-ui와-12kb-샘플링) | 상시 RAM 25MB 미만 유지를 위한 On-Demand UI와 12KB 샘플링 | `blackwall-core`, `blackwall-tray` | `#performance`, `#ui` | 2026-12-11 |
| [KH-004](#kh-004-windows-powershell-51-자동화-스크립트-주의사항) | Windows PowerShell 5.1 자동화 스크립트 주의사항 | `scripts/vm-test` | `#tooling`, `#vm-test` | 2026-12-11 |
| [KH-005](#kh-005-linux-에이전트rust-미설치-환경에서-windows-타깃-rust-프로젝트-검증-전략) | Linux 에이전트(Rust 미설치) 환경에서 Windows 타깃 Rust 프로젝트 검증 전략 | `scripts/setup-linux-dev.sh`, `.github/workflows` | `#tooling`, `#rust`, `#vm-test` | 2026-12-11 |
| [KH-006](#kh-006-c-링커가-없는-linux-컨테이너에서-zig-cc로-rust-링커-대체) | C 링커가 없는 Linux 컨테이너에서 `zig cc`로 Rust 링커 대체 | `Cargo.toml`, 로컬 빌드 | `#tooling`, `#rust` | 2026-12-11 |
| [KH-007](#kh-007-aes-키-스케줄-일관성-스캔-설계와-덤프-청크-스캔) | AES 키 스케줄 일관성 스캔 설계와 덤프 청크 스캔 | `crates/blackwall-core/src/key_scanner.rs` | `#security`, `#performance` | 2026-12-11 |
| [KH-008](#kh-008-named-pipe-json-프레임스키마-하위-호환-설계) | Named Pipe JSON 프레임/스키마 하위 호환 설계 | `crates/blackwall-core/src/ipc.rs` | `#windows-api`, `#rust` | 2026-12-11 |

---

## 3. 신규 노하우 기록 템플릿 (복사용)

```markdown
### [KH-XXX] 간결한 제목
- **작성일**: YYYY-MM-DD
- **관련 크레이트/파일**: `crates/...`
- **태그**: `#tag1` `#tag2`
- **상황 / 증상**: 어떤 작업 중 어떤 오류나 병목이 발생했는지
- **원인**: 근본 원인 (API 스펙, 권한, 스레드, 메모리 등)
- **검증된 해결책**: 실제로 통과한 코드 패턴, 설정, 명령어
- **재발 방지 주의사항**: 다음 작업 시 반드시 지킬 점
```

---

## 4. 축적된 노하우 목록

### [KH-001] Abuse.ch Auth-Key 필수화 및 2-Tier 동기화
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-intel/src/abusech.rs`
- **태그**: `#updater` `#security`
- **상황 / 증상**: `MalwareBazaar` 및 `ThreatFox` 커뮤니티 API 호출 시 인증 헤더가 없으면 요청이 거부되며, 설치 직후 키가 없는 일반 사용자는 업데이트가 실패할 수 있음.
- **원인**: 2025년 이후 abuse.ch 커뮤니티 API는 무료 계정 기반 `Auth-Key` 헤더를 필수로 요구하며, ThreatFox는 6개월 경과 IOC를 자동 만료시킴.
- **검증된 해결책**:
  - **Tier 1 (무키 기본)**: GitHub Releases 기반 공개 IOC 스냅샷 및 YARA-Forge 번들을 `If-None-Match` (ETag) 조건부 요청으로 동기화.
  - **Tier 2 (선택 `Auth-Key`)**: 사용자가 입력한 `Auth-Key`를 Windows DPAPI(`CryptProtectData`)로 암호화 보관하고 실시간 API 대조 활성화.
- **재발 방지 주의사항**: 저장소나 설정 예제에 실제 `Auth-Key`를 절대 하드코딩·커밋하지 말고 `.gitignore`의 `*auth_key*` 패턴을 유지한다.

### [KH-002] ReadDirectoryChangesW PID 미반환 한계와 단계별 역추적
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-svc/src/watcher.rs`
- **태그**: `#windows-api` `#etw`
- **상황 / 증상**: Phase 1에서 `ReadDirectoryChangesW`만으로 파일 변경 이벤트를 수신하면 파일명과 액션 타입만 전달되고 변경을 일으킨 프로세스의 `PID`가 포함되지 않음.
- **원인**: Win32 디렉터리 변경 통지 API는 커널 미니필터(`FltMgr`)나 ETW(`Kernel-File`)와 달리 요청자 프로세스 컨텍스트를 반환하지 않는 설계임.
- **검증된 해결책**:
  - Phase 1: 카나리 파일 변조/대량 쓰기 직후 `GetProcessIoCounters` I/O 델타 및 열린 파일 핸들/RestartManager 상관분석으로 주체 PID를 역추적.
  - Phase 2: `ferrisetw`를 통해 `Microsoft-Windows-Kernel-File` ETW 이벤트의 커널 제공 `ProcessId`를 직접 매핑.
  - Phase 3: `blackwall_flt.sys`의 `FltGetRequestorProcessId`로 프리-라이트 시점에 100% 확정 PID 획득.
- **재발 방지 주의사항**: Phase 1 역추적 단계에서는 오탐 동결을 막기 위해 카나리 변조 외 신호는 PID 확신도가 낮을 때 섣불리 동결하지 않고 가중치/핸들 검증을 교차 확인한다.

### [KH-003] 상시 RAM 25MB 미만 유지를 위한 On-Demand UI와 12KB 샘플링
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-core/src/entropy.rs`, `crates/blackwall-tray/src/main.rs`
- **태그**: `#performance` `#ui`
- **상황 / 증상**: 대시보드 창을 상시 생성해 숨겨두거나(WebView2/GUI 컨텍스트 유지), 대용량 파일 전체를 읽어 엔트로피를 계산하면 리소스 예산(RAM `< 25MB`, CPU `< 0.5%`)을 즉시 초과함.
- **원인**: GUI 렌더링 백엔드와 OS 파일 캐시·전체 버퍼 할당이 유휴 상태에서도 수십~수백 MB를 점유하기 때문.
- **검증된 해결책**:
  - 트레이(`blackwall-tray`)는 평소 Win32 메시지 루프 + `tray-icon` 핸들만 유지하고, 대시보드 창은 사용자가 클릭할 때만 생성·닫으면 즉시 `Drop`.
  - 엔트로피 계산은 파일 크기와 무관하게 **앞 4KB + 중간 4KB + 끝 4KB(최대 12KB)** 샘플링만 수행.
- **재발 방지 주의사항**: 향후 기능 구현 후 실검증 시 반드시 60초 유휴 상태 Working Set(`blackwall-svc` + `blackwall-tray` 합산)을 측정해 25MB 초과 여부를 확인한다.

### [KH-004] Windows PowerShell 5.1 자동화 스크립트 주의사항
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `scripts/vm-test/run-e2e.ps1`
- **태그**: `#tooling` `#vm-test`
- **상황 / 증상**: Windows 기본 내장 PowerShell 5.1 환경에서 bash 스타일의 `&&`, `||` 체이닝이나 POSIX 유틸(`head`, `grep`, `rm -rf`)을 쓰면 구문 오류가 발생하며, `>` 리다이렉션 시 UTF-16LE 인코딩이 섞일 수 있음.
- **원인**: PowerShell 5.1은 `&&` 연산자를 지원하지 않으며(PowerShell 7+ 전용), 기본 출력 인코딩이 UTF-8이 아님.
- **검증된 해결책**:
  - 명령어 체이닝은 `;`를 사용하고 네이티브 명령 직후 `if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }`를 명시.
  - 파일 쓰기는 `-Encoding utf8` 또는 에이전트 파일 도구를 사용.
- **재발 방지 주의사항**: 모든 CI/로컬/VM 테스트 스크립트는 PowerShell 5.1 호환 문법 기준으로 작성하고 실제 실행으로 검증한다.

### [KH-005] Linux 에이전트(Rust 미설치) 환경에서 Windows 타깃 Rust 프로젝트 검증 전략
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `scripts/setup-linux-dev.sh`, `.github/workflows/windows-ci.yml`, `.gitattributes`
- **태그**: `#tooling` `#rust` `#vm-test`
- **상황 / 증상**: Linux 기반 AI 코딩 에이전트에 Rust 툴체인이 사전 설치되어 있지 않거나 Windows 전용 API(`windows-rs`) 때문에 로컬 빌드/UI 캡처 검증이 막힐 수 있음.
- **원인**: Windows API 바이너리 링킹·실행은 Windows 환경이 필요하며, 제한된 Linux 컨테이너에서는 `sudo`나 로컬 Rust 설치 자체가 제한될 수 있음.
- **검증된 해결책**:
  1. `bash scripts/setup-linux-dev.sh`로 비권한 사용자 홈(`$HOME/.cargo`) 설치 및 `x86_64-pc-windows-msvc` 타깃 크로스 타입체크(`cargo check --target x86_64-pc-windows-msvc`, 링커 없이 API 시그니처 검증)를 우선 시도한다.
  2. 로컬 설치 불가 시 `.github/workflows/windows-ci.yml` (`ubuntu-latest` + `windows-latest`)에 푸시해 `gh run watch`로 원격 MSVC 빌드·Clippy·전체 테스트·스모크 검증을 수행한다.
  3. Windows 전용 API는 `trait` + `#[cfg(windows)]` / Mock으로 분리해 `blackwall-core`가 Linux에서도 `cargo test`를 통과하도록 유지한다.
- **재발 방지 주의사항**: `.gitattributes`로 `*.sh`는 반드시 `LF` 줄바꿈을 강제하고, Linux에서 실행 불가한 Win32 UI 캡처는 개발을 멈추는 대신 `[PENDING_WINDOWS_UI_CAPTURE]`로 표시하고 CI 결과를 보고한다.


### [KH-006] C 링커가 없는 Linux 컨테이너에서 `zig cc`로 Rust 링커 대체
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `Cargo.toml`, `crates/blackwall-core` (로컬 Tier 1 검증 환경)
- **태그**: `#tooling` `#rust`
- **상황 / 증상**: `bash scripts/setup-linux-dev.sh`가 exit 0(rustc 1.100.1, `x86_64-pc-windows-msvc` 타깃 추가 성공)으로 끝났는데도 `cargo build`/`cargo test`가 `linker 'cc' not found`로 실패. `rust-lld`를 `-C linker`로 지정하면 `unable to find library -lgcc_s / -lc`로 실패했고, 링커가 필요 없는 줄 알았던 `cargo check --target x86_64-pc-windows-msvc`도 `proc-macro2`, `serde_derive` 등 호스트 빌드 스크립트 링크 단계에서 실패했다.
- **원인**: 컨테이너에 gcc/clang/ld와 glibc 개발 파일(`crt1.o`, `libc.so`)이 없음. `x86_64-unknown-linux-gnu` 타깃은 시스템 glibc 개발 파일을 요구하고, musl 타깃은 self-contained이지만 **호스트용 빌드 스크립트·proc-macro는 항상 host gnu 타깃으로 링크**되기 때문에 musl 전환만으로는 해결되지 않는다.
- **검증된 해결책**:
  1. zig 공식 tarball(`zig-x86_64-linux-0.17.1.tar.xz`, 약 57MB)을 리포지토리 밖(`/workspace/.toolchain`)에 내려받아 압축 해제하고, `zig cc "$@"`를 실행하는 wrapper 스크립트를 만든다.
  2. 전역 `RUSTFLAGS="-C linker=..."` 대신 **호스트 타깃에만** 링커를 지정한다:
     `export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=/workspace/.toolchain/bin/zigcc`
     이러면 `cargo test -p blackwall-core`가 링크·실행까지 통과하고, 같은 환경에서 `cargo check`/`cargo clippy --target x86_64-pc-windows-msvc`도 호스트 빌드 스크립트만 링크하므로 정상 통과한다.
  3. `ZIG_GLOBAL_CACHE_DIR`를 쓰기 가능한 경로(예: `/workspace/.toolchain/zig-cache`)로 지정해 권한 문제를 피한다.
- **재발 방지 주의사항**: 이 우회 설정은 **에이전트 로컬 환경 전용**이므로 `.cargo/config.toml`이나 `Cargo.toml`의 `[target.*] linker`로 커밋하지 않는다(CI 러너에는 정상 `cc`/MSVC가 있음). 전역 `RUSTFLAGS`로 링커를 바꾸면 msvc 타깃 check까지 오염되므로 반드시 타깃별 env를 쓴다.

### [KH-007] AES 키 스케줄 일관성 스캔 설계와 덤프 청크 스캔
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-core/src/key_scanner.rs`
- **태그**: `#security` `#performance`
- **상황 / 증상**: 동결된 프로세스 RAM에서 AES 키를 찾을 때 "16/32바이트 고엔트로피 영역"만으로는 오탐이 많고, 바이트 오프셋마다 240바이트 라운드 키 관계를 전수 검사하면 수 MB 덤프에서도 비용이 커진다. 또한 키 스케줄이 청크 경계에 걸치면 놓친다.
- **원인**: AES 확장 키는 `W[i] = W[i-Nk] ⊕ SubWord(RotWord(W[i-1])) ⊕ Rcon`(Nk=4/6/8, i%Nk==4인 AES-256은 SubWord만) 관계를 만족하는 매우 구조적인 배열이라 전체 검사는 강력하지만, 매 오프셋에서 전수 검사하면 낭비가 크다.
- **검증된 해결책**:
  - **사전 필터**: 오프셋마다 첫 번째 파생 워드 `W[Nk]` 관계(4바이트)만 먼저 확인해 후보를 1/2^32로 줄이고, 통과한 후보만 전체 라운드 키를 검증한다.
  - **variant 우선순위**: AES-256(240B) → AES-192(208B) → AES-128(176B) 순으로 검사하고 오프셋당 1개만 보고한다(같은 위치에서 짧은 variant가 우연히 성립하는 것 방지).
  - **청크 스캔**: 1 MiB 청크 + 255바이트(최장 스케줄−1) 오버랩, `base_offset` 누적, 이미 보고한 절대 오프셋 이하 중복은 버린다.
  - **테스트 벡터**: FIPS-197 A.1~A.3 확장 결과(176/208/240B 전체)를 사용하고, 키 `000102…` + 평문 `00112233…`의 암호문(`69c4e0d8…`, `dda97ca4…`, `8ea2b7ca…`)으로 확장 로직을 교차 검증했다.
- **재발 방지 주의사항**: 스캔 결과는 "키일 확률이 매우 높은 후보"이며 100% 확정은 아니다. `key_candidates.json`에는 오프셋·variant·원시 키 hex를 함께 남기고, 사용자 복구 안내 시 단정 표현을 피한다.

### [KH-008] Named Pipe JSON 프레임/스키마 하위 호환 설계
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-core/src/ipc.rs`
- **태그**: `#windows-api` `#rust`
- **상황 / 증상**: `\\.\pipe\BlackWallIPC`로 서비스↔트레이가 주고받는 메시지에 구조체(Alert/Status)와 단위 variant(HostUnisolate)가 섞여 있고, 서비스와 트레이 버전이 어긋날 수 있다. serde의 internally tagged enum(`#[serde(tag="type")]`)에 문자열로 직렬화되는 unit variant를 넣으면 직렬화 단계에서 실패한다.
- **원인**: internally tagged 표현은 payload가 map/struct여야 하므로 unit variant·newtype(String)과 호환되지 않는다. 또한 필드 추가/누락 시 구버전 파서가 깨진다.
- **검증된 해결책**:
  - 엔벨로프는 **adjacently tagged** `#[serde(tag = "type", content = "payload", rename_all = "snake_case")]`로 두어 `{"type":"alert","payload":{…}}` / `{"type":"user_action","payload":{"action":"host_unisolate"}}` 형태를 만든다. `UserAction`은 별도로 `#[serde(tag="action")]`를 쓴다.
  - 선택 필드는 `#[serde(default, skip_serializing_if = "Option::is_none")]`, 신규 필드는 `#[serde(default)]`(+ 필요 시 `default = "함수"`)로 추가해 구버전과 상호 호환한다.
  - 프레임은 4바이트 리틀엔디언 길이 프리픽스 + UTF-8 JSON, 최대 1 MiB. 스트림 리더는 부분 프레임을 `Ok(None)`으로 돌려받아 계속 읽고, 초과 길이는 즉시 오류로 끊는다.
- **재발 방지 주의사항**: 메시지 스키마를 바꿀 때는 반드시 `PROTOCOL_VERSION`을 올리고, serde 왕복·미지 action 거부·부분 프레임 테스트를 함께 갱신한다.
