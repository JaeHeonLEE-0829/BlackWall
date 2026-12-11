# BlackWall 개발 진행 현황 및 체크포인트 (`PROGRESS.md`)

이 문서는 **피클(Pickle)**이 세션을 넘어 끊김 없이 지속 개발을 수행하고, **일일/주간 한도 95% 도달 시 안전하게 대기·재개**하며, **기능별 검증·커밋 및 UI 보고 이력**을 누적 관리하기 위한 단일 기준(Single Source of Truth) 상태 파일입니다.

---

## 1. 현재 개발 상태 요약

| 항목 | 현재 값 |
| :--- | :--- |
| **현재 Phase** | Phase 1 진행 중 — Milestone 1(`blackwall-core` 코어 + Windows CI) 완료 |
| **에이전트 상태** | `ACTIVE` (가능한 상태: `ACTIVE` / `WAITING_QUOTA_RESET` / `BLOCKED`) |
| **마지막 완료 커밋** | `84e079f` `docs(progress): record Milestone 1 completion and add KH-006..008 know-how` (기능 커밋 `1a8854e`) |
| **현재 진행 중 작업** | 없음 (작업 트리 `CLEAN` 확인 후 다음 착수) |
| **다음 예정 작업** | `blackwall-svc` (Session 0 서비스 골격, `watcher.rs` 카나리 감시, `freezer.rs`, `pipe_server.rs`) + `blackwall-sim`(`--target-dir` 가드) 및 `scripts/ci-smoke-windows.ps1` 스모크 스크립트 작성 → windows-ci.yml Tier 2 재검증 |
| **마지막 업데이트 (KST)** | `2026-12-11 14:35 KST` |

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
| **안전 커밋 해시 (`main`)** | `1a8854e` |
| **작업 트리 청결 여부** | `CLEAN` |
| **재개 시 첫 번째 실행 지시** | `1) AGENTS.md, docs/PROGRESS.md, docs/KNOWHOW.md 읽기 -> 2) Tier 1 로컬 검증(cargo fmt/test/clippy, msvc check) 재실행 -> 3) blackwall-svc 골격 + blackwall-sim + ci-smoke-windows.ps1 착수` |

---

## 3. 누적 커밋 및 UI·실검증 보고 아카이브

> 기능 구현 → 코드검증 → 실검증 완료 시마다 아래 형식으로 최상단에 최신 커밋 보고를 누적 기록하십시오. UI 스크린샷은 반드시 `docs/reports/screenshots/YYYYMMDD_<slug>.png`에 저장·커밋한 뒤 상대 경로로 첨부합니다.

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
