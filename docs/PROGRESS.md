# BlackWall 개발 진행 현황 및 체크포인트 (`PROGRESS.md`)

이 문서는 **피클(Pickle)**이 세션을 넘어 끊김 없이 지속 개발을 수행하고, **일일/주간 한도 95% 도달 시 안전하게 대기·재개**하며, **기능별 검증·커밋 및 UI 보고 이력**을 누적 관리하기 위한 단일 기준(Single Source of Truth) 상태 파일입니다.

---

## 1. 현재 개발 상태 요약

| 항목 | 현재 값 |
| :--- | :--- |
| **현재 Phase** | Phase 1 진행 중 — Milestone 1(`blackwall-core`) + **Milestone 2(`blackwall-svc`·`blackwall-sim`·Windows 스모크 CI) 완료** |
| **에이전트 상태** | `ACTIVE` (가능한 상태: `ACTIVE` / `WAITING_QUOTA_RESET` / `BLOCKED`) |
| **마지막 완료 커밋** | `bb11dca` `fix(wfp): filters also need a display name` (기능 커밋 `1a5c7bd` → `ee2fbf8` → `ab0b952` → `bb11dca`) |
| **현재 진행 중 작업** | 없음 (작업 트리 `CLEAN`) |
| **다음 예정 작업** | Phase 1 Milestone 3 — `blackwall-tray`(트레이 아이콘 + Named Pipe 클라이언트 + 오탐 재개 실행 경로) 및 Phase 1 잔여 DoD(유휴 RAM `< 25MB` 실측, 관리자 토큰 검증) |
| **마지막 업데이트 (KST)** | `2026-12-11 15:16 KST` |

### Milestone 1 완료 요약 (`crates/blackwall-core`)

| 모듈 | 구현 내용 | 단위 테스트 |
| :--- | :--- | :---: |
| `entropy.rs` | Head/Mid/Tail 4 KiB × 3(최대 12 KiB) 샘플링 Shannon Entropy, 파일 seek 기반 샘플러, ΔH 헬퍼 | 9 |
| `scorer.rs` | 10초 슬라이딩 윈도우 링 버퍼(VecDeque, 프로세스당 64개 상한), TDD 3.1.B 가중치 7종, PID/프로세스 그룹 합산, 임계치(≥100 Critical / 60~99 Suspicious), 만료 감쇠·정리 | 12 |
| `ipc.rs` | `\\.\pipe\BlackWallIPC` JSON 스키마(`AlertEvent`, `StatusSnapshot`, `UserAction` 4종), 4바이트 LE 길이 프리픽스 프레임, 1 MiB 상한, serde 왕복/거부 테스트 | 11 |
| `canary.rs` | `!00_bw_canary_01.docx` / `zzz_bw_canary_03.pdf` 등 4종 명명 규칙, 확장자 변조(`.locked`)까지 매칭, 문서 매직 바이트 포함 저엔트로피(≈3.5~4.5 bits/byte) 생성기 | 12 |
| `key_scanner.rs` | AES-128(176B)/192(208B)/256(240B) 라운드 키 확장 관계 전수 검사, FIPS-197 벡터 일치, 4바이트 사전 필터 + 청크(1 MiB, 255B 오버랩) 덤프 스캔 | 14 |
| `traits.rs` | `ProcessControl` / `NetworkIsolator` / `FsWatcher` 트레이트, `OsError`, `DumpReport`, Mock 구현 + 호출 순서 `CallLog` | 6 |
| `pipeline.rs` | 탐지 → (트리) Suspend → WFP 격리 → `fast_rw_dump.bin` 순서 보장, `TerminateProcess` 미사용, 오탐 재개 경로 | 5 |

> 총 **71개 단위 테스트**(Linux 로컬 Tier 1 전부 통과), `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo check --workspace --target x86_64-pc-windows-msvc` 모두 통과.

### Milestone 2 완료 요약 (`crates/blackwall-svc`, `crates/blackwall-sim`, `scripts/ci-smoke-windows.ps1`)

| 모듈 | 구현 내용 | 단위 테스트 |
| :--- | :--- | :---: |
| `svc/runtime.rs` | 이벤트 → Fast-Path 필터 → 스코어러 → `DefenderPipeline`(동결·격리·덤프) → 유물 작성, 종료 시 동결 프로세스 재개 | 9 |
| `svc/watcher.rs` | `ReadDirectoryChangesW`(overlapped 없이 블로킹 전용 스레드) + `FILE_NOTIFY_INFORMATION` 바이트 오프셋 파싱 + **PID 상관 3단계**(Restart Manager → I/O 카운터 델타 → 최근 프로세스) + 2초 버스트 캐시 + **카나리 무결성 500ms 폴링** | 0(플랫폼 코드, E2E로 검증) |
| `svc/freezer.rs` | `CreateToolhelp32Snapshot` 트리 탐색, `ntdll!NtSuspendProcess`/`NtResumeProcess`, 0/4/자기 자신/`C:\Windows` 이미지 보호, `TerminateProcess`는 사용자 결정 전용 | 5 |
| `svc/dumper.rs` | `VirtualQueryEx(MEM_COMMIT\|MEM_PRIVATE\|PAGE_READWRITE\|WRITECOPY)` + 64 KiB `ReadProcessMemory` 청크 → `fast_rw_dump.bin`(상한 `--max-dump-mb`) | 2 |
| `svc/artifacts.rs` | `incident.json` + `key_candidates.json`(코어 키 스캐너, 후보 32개 상한), `DumpReport`/`ResponseStep` 요약, 원자적 파일 쓰기 | 4 |
| `svc/wfp.rs` | 동적 WFP 세션(`FWPM_SESSION_FLAG_DYNAMIC`), PID 아웃바운드 차단(`ALE_AUTH_CONNECT_V4/V6` + `ALE_APP_ID`), 호스트 격리(연결+수신 4개 레이어), 필터 ID 추적·해제 | 1 |
| `svc/whitelist.rs` | `WinVerifyTrust` Authenticode(성공 코드만 Signed), SHA-256 `(PID, 경로)` 캐시, Fast-Path 필터 구현 | 5 |
| `svc/pipe_server.rs` | `\\.\pipe\BlackWallIPC` SDDL ACL(`SY`/`BA`/`IU`), 프레임 파싱, 상태 스냅샷 응답, 사용자 액션 기록 | 3 |
| `svc/service.rs` | `windows-service` SCM 엔트리, Stop/Shutdown 제어 핸들러, 정지 시 동결 프로세스 재개 | 2 |
| `svc/cli.rs`·`config.rs`·`logging.rs`·`canary_deploy.rs`·`main.rs` | `--console`/`--watch-dir`/`--quarantine-dir`/`--max-seconds`/`--log-file` 파싱, 경로 검증, 구조화 로그(`t=..s level=.. msg=..`), 카나리 4종 배치(멱등) | 21 |
| `sim/guard.rs` | `--target-dir` 필수 + 루트/시스템/사용자 문서 경로 차단 + `BlackWallSandbox` 토큰 또는 `.blackwall_sandbox` 마커 요구(대소문자 무시, `..`/UNC/디바이스 경로 거부) | 10 |
| `sim/scenario.rs` | 결정적 AES-256 키 스케줄을 4 KiB 힙 버퍼에 상주(`black_box`), 카나리 truncate→12 KiB 덮어쓰기, `.locked` 생성·`.enc` 리네임, 핸들 유지, 로컬 소켓 probe, 동결 대기 스핀 | 11 |
| `scripts/ci-smoke-windows.ps1` | PowerShell 5.1: svc 기동→ready 대기→카나리 확인→sim 실행→동결 판정(CPU 델타 0 + 서비스 로그 + incident)→`fast_rw_dump.bin`/`incident.json`/`key_candidates.json` 검증(키 hex 일치, `isolate:<pid>:ok`)→정리→`ci-artifacts/` 요약 | - |

> 총 **142개 단위 테스트**(Linux: core 71 + svc 50 + sim 21). Windows 네이티브 실행에서는 `service.rs` 테스트 2개가 더해져 **144개**가 된다. Windows 전용 코드는 `#[cfg(windows)]`로 격리하고, 동일 로직을 Mock으로 Linux에서 검증한다.

---

## 2. 한도(Quota) 안전 대기 체크포인트

> 일일 또는 주간 한도 **95% 이상 사용 또는 다음 작업 시 초과가 예상되는 경우**, 피클은 새 작업을 멈추고 아래 표를 최신화한 뒤 커밋·푸시하고 다음 초기화 시각까지 대기합니다. 초기화 직후 이 표를 읽어 중단 지점부터 즉시 재시작합니다.

| 체크포인트 필드 | 기록 값 |
| :--- | :--- |
| **체크포인트 상태** | 대기 아님 (`NONE`) |
| **중단 시각 (KST)** | `-` |
| **도달 한도 유형** | `-` (`Daily` / `Weekly` / `Both`) |
| **추정 사용률 (%)** | `-` |
| **다음 초기화 예정 시각 (KST)** | `-` |
| **안전 커밋 해시 (`main`)** | `bb11dca` (Tier 1·Tier 2 모두 통과한 코드 상태) |
| **작업 트리 청결 여부** | `CLEAN` |
| **재개 시 첫 번째 실행 지시** | `1) AGENTS.md, docs/PROGRESS.md, docs/KNOWHOW.md 읽기 -> 2) Tier 1(cargo fmt/test/clippy, msvc check) 재실행 -> 3) Milestone 3(blackwall-tray 트레이 UI + Named Pipe 클라이언트 + 오탐 재개 실행 경로) 착수` |

---

## 3. 누적 커밋 및 UI·실검증 보고 아카이브

> 기능 구현 → 코드검증 → 실검증 완료 시마다 아래 형식으로 최상단에 최신 커밋 보고를 누적 기록하십시오. UI 스크린샷은 반드시 `docs/reports/screenshots/YYYYMMDD_<slug>.png`에 저장·커밋한 뒤 상대 경로로 첨부합니다.

### [2026-12-11 15:16 KST] `bb11dca` — Phase 1 Milestone 2: `blackwall-svc` · `blackwall-sim` · Windows 스모크 CI

- **Phase / 마일스톤**: Phase 1 - Milestone 2 (Session 0 서비스 골격 + 카나리 감시/PID 상관 + 동결·덤프·WFP·IPC + 무해 시뮬레이터 + PowerShell 스모크 자동화)
- **주요 변경점**:
  - `crates/blackwall-svc`: `main.rs`(`--console`/`--service`), `service.rs`(SCM 엔트리·Stop 핸들러), `runtime.rs`(이벤트→스코어→대응→유물), `watcher.rs`(`ReadDirectoryChangesW` + PID 상관 3단계 + 카나리 무결성 폴링), `freezer.rs`(`NtSuspendProcess`/`NtResumeProcess` + Toolhelp 트리), `dumper.rs`(`MEM_PRIVATE|PAGE_READWRITE` 덤프), `artifacts.rs`(`incident.json`·`key_candidates.json`), `wfp.rs`(동적 세션 PID 아웃바운드 차단·호스트 격리), `whitelist.rs`(`WinVerifyTrust`+SHA-256 캐시), `pipe_server.rs`(SDDL Named Pipe), `cli.rs`/`config.rs`/`logging.rs`/`canary_deploy.rs`
  - `crates/blackwall-sim`: `guard.rs`(`--target-dir` 필수·시스템/사용자 경로 거부·`BlackWallSandbox` 토큰/마커 요구), `scenario.rs`(결정적 AES-256 키 스케줄 힙 상주, 카나리 덮어쓰기·`.locked` 생성·`.enc` 리네임, 핸들 유지, 소켓 probe, 동결 대기 스핀)
  - `scripts/ci-smoke-windows.ps1`: 서비스 기동 → ready/카나리 확인 → 시뮬레이터 실행 → 동결 판정 → 유물·키 복원 검증 → 정리 → `ci-artifacts/` 요약(PowerShell 5.1 호환)
  - `Cargo.toml`: `windows` 0.58(WFP·WinTrust·Pipes·ToolHelp·Debug), `windows-service` 0.7, `sha2` 워크스페이스 의존성 추가
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS (Windows 전용 코드 포함)
  - `cargo test --workspace`: PASS (Linux core 71 + sim 21 + svc 50 = **142 passed, 0 failed**; Windows 네이티브는 svc 52로 **144 passed**)
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
- **실검증 결과 (Tier 2, `windows-latest` 네이티브)** — Run `48726191753` (`bb11dca`):

  | 스모크 어서션 | 실측값 |
  | :--- | :--- |
  | 서비스 ready / 워처 armed / 카나리 4종 배치 | PASS (`watch=true suspend=true wfp=true dump=true signature=true`) |
  | 시뮬레이터 실행 → 동결 관측 | PASS (시뮬레이터 기동 후 **552 ms**, 이는 프로세스 기동·폴링 주기 포함 wall clock) |
  | `NtSuspendProcess` 응답(동결→격리→덤프) 소요 | **18 ms** (`incident.latency_ms`, 목표 `< 150 ms`) |
  | 동결(종료 아님) | PASS — 프로세스 생존, 1.5초 CPU 델타 **0 s**, 스레드 4/4 `Wait+Suspended` |
  | `TerminateProcess` 미사용 | PASS — `incident.terminated = false` |
  | `fast_rw_dump.bin` | PASS — **282,624 bytes**, 9개 `MEM_PRIVATE|PAGE_READWRITE` 영역, 11 ms |
  | `incident.json` | PASS — pid 일치, score 100(critical), frozen true, `errors=[]` |
  | `key_candidates.json` | PASS — 후보 1건, offset `211829`, `AES-256`(240B), `key_hex` = 시뮬레이터가 심은 키와 **정확히 일치** |
  | WFP 아웃바운드 차단 | PASS — `response_step: isolate:3768:ok` |
  | PID 귀속 방법 | `restart_manager` (첫 이벤트 `correlate_ms=25`, 버스트 캐시로 이후 `0`) |
  | 정리 | 샌드박스·격리 폴더·프로세스 모두 정리, `ci-artifacts/` 요약 업로드 |
  - `linux-cross-check`: PASS (`fmt`, msvc cross-check, `cargo test -p blackwall-core` 71 passed) 27s / `windows-build-and-test`: PASS 1m39s (fmt, clippy `-D warnings`, `cargo test --workspace`, `cargo build --release`, 스모크)
  - **CI 반복 이력(수정 근거)**: `48724544314`(감지 실패 — `FILE_NOTIFY_INFORMATION` 값 복사로 파일명 깨짐) → `48725372057`(동결·덤프·키 복원 PASS, WFP `0x80320023` 노출) → `48725802683`(서브레이어 이름 수정 후 필터에서 동일 오류) → `48726191753`(전부 PASS)
- **UI / 실행 화면 캡처**: 트레이 UI는 Milestone 3이므로 `[PENDING_WINDOWS_UI_CAPTURE]`. 대신 **Windows CI Run URL**(https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48726191753)과 스모크 로그 요약 표를 증빙으로 첨부.
- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목**:
  1. `sc.exe create BlackWall ...` 실제 서비스 등록·재부팅 후 무인 기동, 서비스 DACL 강화(일반 사용자 STOP 차단)
  2. 호스트 전체 긴급 격리의 루프백/DHCP 예외 필터(Phase 1은 전면 차단 — KH-010 한계)
  3. 유휴 60초 `blackwall-svc` Working Set `< 18MB`/합산 `< 25MB` 실측
  4. UAC 승격 토큰 검증 후 `FalsePositiveResume`/`Terminate` 실행(현재는 파이프 서버가 액션을 기록만 함)
- **신규 등록 노하우**: `KH-009`(PID 상관 3단계·버스트 캐시), `KH-010`(WFP 동적 세션 필터 함정), `KH-011`(`FILE_NOTIFY_INFORMATION` 파싱·열린 파일 알림 지연·무결성 폴링), `KH-012`(PS 5.1 Suspended 입증), `KH-013`(덤프에서 시뮬레이터 키 100% 회복 패턴)

#### CI 검증 이력 (Tier 2 · `.github/workflows/windows-ci.yml`, Milestone 2)

| 커밋 | Run URL | `linux-cross-check` | `windows-build-and-test` | 비고 |
| :--- | :--- | :---: | :---: | :--- |
| `1a5c7bd` | https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48724544314 | PASS | FAIL | 스모크만 실패: `FILE_NOTIFY_INFORMATION` 값 복사로 경로가 깨져 `not_a_canary` (KH-011) |
| `ee2fbf8` | https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48725372057 | PASS | PASS | 동결·덤프·키 복원 확인, 로그에서 WFP `0x80320023` 발견 (KH-010) |
| `ab0b952` | https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48725802683 | PASS | FAIL | 서브레이어 이름 지정 후 필터에서 `FWP_E_NULL_DISPLAY_NAME` 재발 → 스모크가 `isolate:..:fail` 검출 |
| `bb11dca` | https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48726191753 | PASS | PASS | 전 항목 PASS (`suspend`/`isolate`/`dump`, 키 hex 일치, CPU 델타 0) |

### [2026-12-11 14:35 KST] `1a8854e` — Phase 1 Milestone 1: Cargo Workspace + `blackwall-core` 코어 구현

- **Phase / 마일스톤**: Phase 1 - MVP 코어(엔트로피·스코어러·IPC·카나리·키 스캐너·OS 추상화·대응 파이프라인)
- **주요 변경점**:
  - `Cargo.toml`: `[workspace] resolver = "2"`, `members = ["crates/*"]`, 공용 `serde`/`serde_json` 의존성, 릴리스 프로파일(`opt-level="z"`, LTO, panic=abort, strip)
  - `crates/blackwall-core/src/entropy.rs`: 4 KiB Head/Mid/Tail 3청크(≤12 KiB) 샘플링 Shannon Entropy, `sample_entropy_file` seek 기반(대용량 파일 전체 읽기 금지), 저엔트로피 텍스트 vs 고엔트로피 랜덤 검증
  - `scorer.rs`: 10초 슬라이딩 윈도우 링 버퍼(VecDeque, 프로세스당 64 이벤트 상한), CanaryModify +100 / WatchdogKillAttempt +90 / RecoveryDisableCmd +80 / ThreatIntelOrYaraMatch +100 / C2NetworkAttempt +75 / MassModifyOrExtChange +50 / EntropySpike +45, ≥100 Critical · 60~99 Suspicious, PID별·프로세스 그룹 합산, 만료 감쇠 및 `purge_expired`
  - `ipc.rs`: `AlertEvent`/`StatusSnapshot`/`UserAction`(Terminate, FalsePositiveResume, HostIsolate, HostUnisolate) serde 스키마, `{"type":..,"payload":..}` 엔벨로프, 4바이트 LE 길이 프리픽스 프레임 + 1 MiB 상한, 부분 프레임 `Ok(None)` 처리
  - `canary.rs`: `!00_bw_canary_01.docx`, `!00_bw_canary_02.xlsx`, `zzz_bw_canary_03.pdf`, `zzz_bw_canary_04.txt` 명명/파서, `.locked` 등 확장자 변조 이름까지 매칭, ZIP/PDF 매직 바이트 + 저엔트로피 결정적 생성기(4~16 KiB)
  - `key_scanner.rs`: AES-128/192/256 키 확장(FIPS-197 A.1~A.3와 176/208/240바이트 전체 일치), 라운드 키 관계 전수 검사로 위양성 억제, 4바이트 사전 필터 스캔, 1 MiB 청크 + 255바이트 오버랩 덤프 스캔(`key_candidates.json` 연계)
  - `traits.rs`: `ProcessControl`(suspend/resume/terminate/dump), `NetworkIsolator`(block/isolate), `FsWatcher` 트레이트 + `MockProcessControl`/`MockNetworkIsolator`/`MockFsWatcher` + 순서 검증용 `CallLog`
  - `pipeline.rs`: Critical 알림 시 프로세스 트리 Suspend → WFP 격리 → `fast_rw_dump.bin` 순서 실행, `TerminateProcess` 호출 경로 없음, Suspend 실패 시 덤프 생략·네트워크 격리는 유지, 오탐 재개(`Resume`+`UnblockProcess`) 경로
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `bash scripts/setup-linux-dev.sh`: 성공(rustc 1.100.1, `x86_64-pc-windows-msvc` 타깃 포함). 단, 컨테이너에 C 링커가 없어 `zig cc`를 링커로 대체(KH-006)
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --target x86_64-pc-windows-msvc -- -D warnings`: PASS
  - `cargo test -p blackwall-core`: PASS (71 passed, 0 failed)
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
- **실검증 결과 (Tier 2)**: `.github/workflows/windows-ci.yml` Run `48721298060` — `linux-cross-check` PASS(71 passed), `windows-build-and-test` PASS(71 passed, `clippy -D warnings`·`cargo build --release` 포함)
- **UI / 실행 화면 캡처**: 해당 없음(코어 라이브러리 단계) — 트레이 UI는 Milestone 2에서 `[PENDING_WINDOWS_UI_CAPTURE]`
- **신규 등록 노하우**: `KH-006` (C 링커 없는 Linux 컨테이너에서 `zig cc` 링커 대체), `KH-007` (AES 키 스케줄 스캔 설계), `KH-008` (IPC JSON 프레임 스키마 설계)

#### CI 검증 이력 (Tier 2 · `.github/workflows/windows-ci.yml`)

| 커밋 | Run URL | `linux-cross-check` | `windows-build-and-test` | 비고 |
| :--- | :--- | :---: | :---: | :--- |
| `84e079f` | https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48721298060 | PASS (71 tests) | PASS (71 tests, clippy/release 포함) | `linux-cross-check` 05:31:23–05:31:58Z(약 35s), `windows-build-and-test` 05:31:23–05:32:27Z(약 64s). 스모크 스크립트 미존재로 skip |

---

### 보고 기록 템플릿 (복사하여 누적)

```markdown
### [YYYY-MM-DD HH:MM KST] `<commit_hash>` — `<기능/모듈 제목>`
- **Phase / 마일스톤**: Phase X - 세부 항목
- **주요 변경점**:
  - `crates/...`: 무엇을 구현/수정했는지 1~3줄 요약
- **코드 검증 결과**:
  - `cargo fmt --check`: PASS
  - `cargo clippy --workspace -- -D warnings`: PASS
  - `cargo test --workspace`: PASS (N passed, 0 failed)
- **실검증 결과**:
  - 실행 시나리오 및 측정값 (예: 동결 지연 `XXms`, 유휴 RAM `XX.X MB`, 시뮬레이터 상태 `Suspended`)
- **UI / 실행 화면 캡처**:
  - ![UI 캡처 설명](./reports/screenshots/YYYYMMDD_<slug>.png)
- **신규 등록 노하우**: `KH-XXX` (없으면 `없음`)
```
