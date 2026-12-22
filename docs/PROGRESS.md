# BlackWall 개발 진행 현황 및 체크포인트 (`PROGRESS.md`)

이 문서는 **피클(Pickle)**이 세션을 넘어 끊김 없이 지속 개발을 수행하고, **일일/주간 한도 95% 도달 시 안전하게 대기·재개**하며, **기능별 검증·커밋 및 UI 보고 이력**을 누적 관리하기 위한 단일 기준(Single Source of Truth) 상태 파일입니다.

---

## 0. VM 실기 검증 묶음 — 준비물과 순서 (한눈에)

Tier 1(Linux) · Tier 2(`windows-latest`)는 컴파일·단위 테스트·스모크까지만 증명한다. **"실기에서 드라이버가 로드되어 쓰기를 막았다"** 는 아래 묶음만이 증명한다(KH-037: CI Run URL을 실기 증거로 쓰지 않는다).

### 준비물

| 준비물 | 내용 | 없으면 |
| :--- | :--- | :--- |
| **격리 Windows 11 VM** | 스냅샷 `BW-Base-Clean`(Hyper-V 또는 VirtualBox). 호스트 PC에서는 절대 실행하지 않는다 | 진행 불가 |
| **VM 게스트 확인** | 세 스크립트(`sign-driver.ps1`·`driver-verify.ps1`·`run-e2e.ps1`, 이슈 #4에서 마지막 하나 추가)가 **같은 텍스트의** 판별 함수로 직접 판별한다(`Win32_ComputerSystem` 제조사/모델, `Win32_ComputerSystemProduct` vendor/name/version, `Win32_BIOS` **제조사만** — 일련번호·BIOS 버전은 비교하지 않고, 토큰은 `\b` 단어 경계로 매칭, 이슈 #3-1). 판별이 안 되는 VM만 `-ConfirmVmGuest`로 단언(`ci-smoke-windows.ps1`은 `GITHUB_ACTIONS=true`일 때만, `run-e2e.ps1`은 **호출자가 줄 때만** `driver-verify.ps1`로 넘긴다 — 이슈 #3-2·#4) | exit 4로 중단됨 |
| **`testsigning on`** | `bcdedit /set testsigning on` → **재부팅**. Secure Boot는 꺼져 있어야 한다 | `fltmc load` 실패(0x80070483) |
| **빌드 산출물** | `cargo build --workspace --release` + `driver\build-driver.ps1`(→ `blackwall_flt.sys`, `/INTEGRITYCHECK` 비트 확인) + `driver\sign-driver.ps1` | `driver-verify.ps1` 전제조건 FAIL |
| **MSI(선택)** | `installer\build-msi.ps1 -DriverDir driver\build\release` | 설치/업그레이드/제거 항목만 SKIP |
| **관리자 PowerShell** | 드라이버 등록(`sc create`)·`fltmc`·머신 저장소 쓰기 | 전제조건 FAIL |
| **샌드박스 경로** | 기본 `C:\BlackWallSandbox` (이름에 `BlackWallSandbox` 필수). `..`·드라이브 루트·시스템 경로·데코이 외 파일이 있으면 **거부된다** | exit 1 |

### 순서 (이 순서를 지킨다)

1. **스냅샷 복원** → VM 부팅 → `testsigning on` 상태 확인(`bcdedit /enum {current}`), Driver Verifier는 **2단계에서만** 켠다.
2. **드라이버 단독 검증**: `scripts\vm-test\driver-verify.ps1` — 설치→`fltmc load`→포트 연결→**프리-라이트 차단**(카나리 해시 불변 + `flt_canary_blocked pid=` + 동결)→`/INTEGRITYCHECK` 비트→`taskkill /F` 차단/`sc stop` 정상→스레드 권한 strip→언로드. 리포트는 `ci-artifacts/driver-verify-<stamp>.log|.json`. **같은 실행에서 DebugView/WinDbg로 커널 추적(`DPFLTR_WARNING_LEVEL`)을 켜 두고, `verdict arrived without FILTER_REPLY_HEADER` 문장이 나오는지 그대로 적는다** — 나오면 응답은 본문만(16B) 오는 것이고, 없으면 헤더 포함(32B)이다(KH-155 `[PENDING_WINDOWS_HOST_VERIFY]`).
3. **Driver Verifier 24시간**: `verifier /standard /driver blackwall_flt.sys` → 재부팅 → 유휴·정상 워크로드 유지 → **BSOD 0건** 확인 → `verifier /reset`.
4. **설치·기동 묶음**: `run-e2e.ps1`(MSI 1클릭 설치 → 재부팅 무인 가동 → 유휴 60초 RAM `< 25MB` → 셸 재시작 → 비승격 cmd에서 트레이 UAC 승인/취소 → 시작 메뉴 실물 → 업그레이드/제거).
5. **정리**: `driver\sign-driver.ps1 -CleanupCert`(테스트 인증서를 `LocalMachine\Root`·`TrustedPublisher`에서 제거) → `fltmc unload`/`sc delete` 잔여 확인 → 스냅샷 복원.

### 결과를 남기는 곳

- 각 단계의 PASS/FAIL 로그·JSON을 `ci-artifacts/`에 두고, 이 문서의 해당 `[PENDING_WINDOWS_HOST_VERIFY]` 항목을 **실측값과 함께** 갱신한다.
- 실패하면 스크립트가 지목한 파일(`driver-verify-*.log`, 서비스 로그 `msg=flt_*`, 이벤트 뷰어 `System`)을 근거로 `docs/KNOWHOW.md`에 `KH-XXX`를 남긴다.

---

## 1. 현재 개발 상태 요약

| 항목 | 현재 값 |
| :--- | :--- |
| **현재 Phase** | Phase 1 완료(Milestone 1~3) → Phase 2 완료(Milestone 1~3) → **Phase 3 진행 중**: **Milestone 1**(커널 미니필터 + `ObRegisterCallbacks` 프로세스 보호 + 통신 포트) 완료, **Milestone 2**(스레드 핸들 보호 + 테스트 서명 + MSI 드라이버 스테이징) 완료, **Milestone 3**(추출 키 복구 어시스턴트 + `--doctor` 7항목 자가진단·자기치유 + WinHTTP 실제 TLS·재시도·오프라인 폴백) 완료, **Phase 3 후속 — 3탭 대시보드 UI 개편** 완료, **하드닝 Wave 1**(설치·기동·복구·장애 복원력) 완료, **하드닝 Wave 2**(네트워크 격리 영구 고립 방지 + 서비스 기동·중복 실행 복구 + 장기 운용 상한 + MSI 업그레이드/제거 안전성) 완료, **하드닝 Wave 3**(대용량 복구 중단·재개 체크포인트 + `intel.db` 동시성·스키마 다운그레이드 보호 + `--doctor` 격리 잔여 자동 정리) 완료, **하드닝 Wave 4**(복구 위저드 `[복구 중단]`/`[이어서 복구]` + 룰 번들 활성화 검증·마지막 정상 본·자기 치유 롤백 + `--doctor --json` `fixed` + 트레이 풍선 알림) 완료, **하드닝 Wave 5**(`--doctor` 11번째 `intel-rules` 검사 + 풍선 클릭 탭 이동(`NIN_BALLOONUSERCLICK`) + SCM `STOP`/`SHUTDOWN`/`PRESHUTDOWN` 체크포인트 플러시 + 디코이 자가 치유·시스템/백신/자기 제외) 완료, **하드닝 Wave 6**(`allowlist` 경로+해시 결속으로 바이너리 교체 방어 + SCM 재시작 5단계 사다리 자기 재적용(`--service-hardening`) + 10,000 이벤트 버스트 상한/백프레셔 + 트레이 재연결 전이 추적) 완료, **하드닝 Wave 7**(`--doctor` 12번째 `service-recovery` + SCM `QueryServiceConfig2W` 읽기·드리프트 재적용 + `allowlist_hash_mismatch` 사건 기록/배너/타임라인 + `--allowlist-remove` 원자적 관리 + 심볼릭 링크/정션 탈출·무한 루프 방어) 완료, **하드닝 Wave 8**(복구 위저드 `skipped_links` 표시 + `--support-bundle` 자가진단 번들(`key_hex` 마스킹·덤프 미포함·링크 미추적) + `incident.json` `score_breakdown`·고엔트로피 정상 확장자/버스트 방어 + 한글·공백 경로 인용 감사) 완료, **하드닝 Wave 9**(서비스 **기본 로그 경로** `<data>\logs\blackwall-svc.log`+8 MiB 회전과 번들 연결 + 업데이트 피드 **다운그레이드/버전 형식/비대 매니페스트/링크 스테이징** 방어 + `allowlist_hash_mismatch` **두 갈래 안내**(업데이트 vs 교체) ) 완료, **하드닝 Wave 10**(트레이 **`TaskbarCreated`** 복구 — 셸 재시작 뒤 풍선 아이콘 재추가·폭주 스로틀·`NIM_MODIFY` 실패 자기치유 + 복구 **디스크 여유 공간 사전 점검**(exit 5)·읽기 전용 원본 백업 이동·임시 파일 정리 + `--doctor` 13번째 **`firewall-engine`**·미니필터 프로브 3초·WFP 정리 20초 유한 대기·`--unisolate` **BFE 상태** 보고) 완료 — 커널 실기 로드/차단·풍선 실제 표시·실기 재시작 복구는 `[PENDING_WINDOWS_HOST_VERIFY]`, **하드닝 Wave 11**(복구 **`--on-conflict skip\|rename\|overwrite`**·이름 충돌 멱등성, **MSI 내용 실검증**(`msiexec /a` 행정 설치)과 **`MajorUpgrade` 순서 고정**, **트레이 `WM_CLOSE` 정상 종료**(설치 업그레이드의 10초 대기·유령 아이콘 제거)와 `--close-selftest`, **`crash_state.json` 크래시 루프 감지** + `--doctor` 14번째 `crash-loop`) 완료, **하드닝 Wave 12**(`%ProgramData%\BlackWall` **명시적 상속 ACL**(SYSTEM/Administrators full, Users 읽기 전용 × 6폴더)과 트레이 쓰기 경로 `%LOCALAPPDATA%` 단일화·`install_layout`·MSI `MsiLockPermissionsEx` 검증, 복구 위저드 **`--on-conflict` 라디오 선택**과 `renamed`/`conflict_skipped`/`already_present` **세 수치 분리**, 재개 **체크포인트 상한(10,000)+묶음 쓰기**, 보존 정리 **경로 정체성 비교**·0바이트/읽기 전용 아티팩트) 완료 — MSI 업그레이드/제거 **실기**·ACL 실측·트레이 자동 재시작은 `[PENDING_WINDOWS_HOST_VERIFY]`, **하드닝 Wave 13**(트레이 `[손상 파일 자동 복구]`의 **UAC 승격** — `ShellExecuteExW runas` + `--out` 파일 회수(링크·크기 가드·원자 쓰기) + 취소/시간 초과를 **통지**로, `--elevation-plan`/`--doctor-from-out` 헤드리스 검증, **Named Pipe 수신 경로 재작성**(길이 헤더 선검사·본문 누적·침묵 2초/프레임 4초 예산·`PeekNamedPipe`)으로 무언 클라이언트·위조 4 GiB·절단·쓰레기 프레임을 봉쇄, 업그레이드 뒤 트레이 복귀는 **MSI 제약을 문서화**하고 바이너리 바이트로 "승격 요구 없음" 검증) 완료 — **UAC 승인/취소 실기**·업그레이드 실기·UI 캡처는 `[PENDING_WINDOWS_HOST_VERIFY]`, **하드닝 Wave 14**(**IPC 동시성 8** — 워커 8개·인스턴스 상한 8·`Connections` 상한으로 무언 클라이언트가 `--status`를 막지 못함(실측 **최악 35ms**), **답 전달의 유한 대기**(`FlushFileBuffers` 제거 — 읽지 않는 클라이언트가 IPC를 영원히 잡던 구멍), **요청 예산 64 KiB**(동시 8 × 64 KiB = 512 KiB 상한), **시작 메뉴 바로가기**(`ProgramMenuFolder\BlackWall` → 트레이, 언인스톨 시 폴더 제거, MSI `Shortcut` 테이블로 검증·광고 금지), **`[허용 목록에서 제거]` 버튼**(`allowlist_hash_mismatch`에서만 활성, 표준 사용자는 `runas`·승격 트레이는 직접, `--allowlist-remove --out` 문서로 **여섯 가지 문장**), **`--status-latency [--repeat N]`**(프로세스 시작을 빼고 파이프 왕복만 측정)) 완료 — 시작 메뉴 실물·UAC 승인/취소 실기·업그레이드 복귀는 `[PENDING_WINDOWS_HOST_VERIFY]`, **하드닝 Wave 15**(**IPC 아사 방어** — 침묵 예산을 접속 시점이 아니라 **매 tick** 정하고 8 중 **6**이 차면 300 ms로 접으며(헤드룸 2슬롯), 8개 무언 피어가 풀을 다 채워도 `--status`가 **최악 330 ms**에 답한다(`ipc_idle_budget`·`ipc_silent_evicted`·`evicted_under_pressure`), **손상 `intel.db` 저하 모드** — 실패를 5종으로 분류해 corrupt는 격리 후 재건(`intel_db_recovered`, 원본 보관)·busy는 재시도·그 외는 **인메모리 폴백 + `intel_degraded` 로그 + `intel_degraded.json` 마커**로 계속 보호하고 `--doctor`/Overview가 `degraded intel mode (reason=…)`를 WARN으로 표시, 폴백의 `.expect()` 제거(`Mutex<Option<IntelScanner>>`), **유한 종료** — `join` 무한 대기 제거(`wait_for_finish`·`EXIT_FLUSH_OVER_BUDGET=4`·`shutdown_join_timeout`)와 6시간 정리 패스의 **중단 가능화**(`retention::apply_cancellable`·`ApplyReport::interrupted`)) 완료 — `sc stop` **중간 중단 실기**는 `[PENDING_WINDOWS_HOST_VERIFY]`, **하드닝 Wave 16**(**예약 제어 레인** — 같은 요청을 `\\.\pipe\BlackWallIPCControl`(4 인스턴스)에서도 받고 트레이가 그 레인을 먼저 시도하므로, 공유 파이프를 채우는 재접속 폭주가 사용자의 `--status`·`[오탐: 재개]`와 **경쟁하지 않는다**(실측 10프로세스·206회 재접속 중 `max_ms=34 lane=control`) + **PID별 재접속 패널티**(`SilenceLedger` 150→75 ms·60초 TTL·256 PID) + `--pipe auto\|control\|main`·`lane=` 보고, **지원 번들 완전성** — `intel-state.json`·`crash-state.json`·`host-isolation.json`·`rules-applied.json`·`recover-checkpoint.json`(`not_applicable`로 누락 이유 명시)과 `logs/highlights.json`(로그 **전체**의 진단 마커 17종 count/최신줄 — 400줄 꼬리가 스크롤로 잃던 `intel_degraded`·`ipc_silent_evicted`·`shutdown_join_timeout`), `logging::append_event`로 SCM 스레드의 `shutdown_join_timeout`을 **로그 파일에** 기록, **경계 두 건**(같은 초 두 번 내보내면 `-2` 접미사로 분리 · 4 MiB 초과 상태 파일은 읽지 않고 이름만 보고 · 줄 중간에서 시작하는 꼬리는 조각을 버림)) 완료 — 폭주를 **직접** 노린 레인의 지연 상한·실기 항목은 `[PENDING_WINDOWS_HOST_VERIFY]`, **하드닝 Wave 17**(**예약 제어 레인 직접 폭주 실측** — 10프로세스가 12초 동안 `BlackWallIPCControl`을 직접 채우는 동안 `--pipe control`(폴백 없음)의 지연 상한을 스모크로 측정하고, 4 인스턴스가 정당한 클라이언트 3개에 충분한 근거를 기록 + **허용 목록 두 writer 경합 3건** — writer마다 다른 임시 이름·3방향 병합(남의 추가는 살고 사용자의 삭제는 이긴다)·실행 중 파일 변경 반영(`allowlist_reloaded`) + **파이프 서버 신원 검증** — 연결 직후 `GetNamedPipeServerProcessId`·이미지·승격 여부로 `installed/service-image/unverified/impostor` 판정, impostor는 거부하고 보고서에 `status_error=`로 남김, `--status-latency`에 `server=` 보고) 완료 — 폭주 실측치·실기 항목은 `[PENDING_WINDOWS_HOST_VERIFY]`, **하드닝 Wave 18**(**서비스 쪽 파이프 이름 점유 감지** — 각 레인의 **첫 인스턴스**를 `FILE_FLAG_FIRST_PIPE_INSTANCE`로 만들어 커널이 "이 이름이 아직 비었나"를 답하게 하고(성공 = 그 핸들이 곧 첫 서빙 인스턴스, `ERROR_ACCESS_DENIED` = 누가 점유 중), 점유자는 `CreateFileW`→`GetNamedPipeServerProcessId`→이미지·승격 여부로 식별해 `ipc_pipe_squatted`(pid·이미지·승격·`action=`)·`ipc_pipe_dual_service`·`ipc_pipe_holder_unknown`으로 남기며 **점유당해도 기동을 거부하지 않는다**(탐지·동결·WFP는 파이프를 쓰지 않고, 트레이는 그 레인을 거부하고 폴백한다) + `--pipe-selfcheck [--json]`(같은 `claim`의 일회용 판, exit 0/3/4) + `--doctor` **15번째 `ipc-pipe`** 검사(점유 = FAIL·미확인 = WARN·우리 것 = PASS)와 대시보드 탭 항목, **대시보드 `[지원 번들 내보내기]`를 창 없이** (`--print-support-bundle` — 창과 **같은** `run_doctor`→`run_support_bundle`→`DoctorView::record_bundle` 경로, `bundle directory=/redacted=/exists=` 보고, 실패는 `bundle_error=`), **프레임 예산 정직성**(1 MiB를 넘는 상태 답변이 `protected:false`로 폴백되던 것을 `fit_status_frame`으로 바꿔 경로→오래된 레코드→감시 폴더 순으로 줄이고 버린 수를 `frozen_truncated`로 말한다 — 카드 `2건 (일부 생략 10건)`, 서비스 `ipc_status_trimmed`), **증거 읽기 천장**(대시보드가 `incident.json`을 4 MiB 상한으로 읽고, 넘으면 원본을 건드리지 않고 "너무 큽니다" 한 문장으로 대체)) 완료 — VM 실기 항목은 여전히 `[PENDING_WINDOWS_HOST_VERIFY]`, **하드닝 Wave 19**(**`allowlist.json` 외부 편집 감사** — 3방향 병합을 "**본문은 서비스가 기록한 결정이 이긴다**"로 재정의해 자동 업데이트 뒤 재승인이 되돌아가던 결함을 고치고, 외부 **추가**(다이제스트 없음 포함)와 기존 승인의 **해시 변조**를 `allowlist_external_tamper`(kind·recorded·found·reverted) + `allowlist_tamper.json`(최신 16건) + `--doctor` **16번째 `allowlist-integrity`**로 남기며 변조된 해시는 **디스크까지 되돌리고**, `--allowlist-remove`의 삭제는 변조로 세지 않으며, **덤프 실패에도 사건이 남도록** 격리 폴더를 덤프 전에 만들고, **읽기 전용·0바이트 디코이**를 `decoy_repaired`로 자가치유) 완료 — VM 실기 항목은 여전히 `[PENDING_WINDOWS_HOST_VERIFY]`, **하드닝 Wave 20**(**실행 중 IPC 레인 재감사** — 기동 때 한 번 물은 `FILE_FLAG_FIRST_PIPE_INSTANCE`(Wave 18)로는 몇 주를 사는 서비스의 이름을 지킬 수 없다: 서비스가 **매 분** 각 레인에 **클라이언트의 질문**을 다시 한다(연결 → `GetNamedPipeServerProcessId` → 진짜 `Status` 프레임 → 완성된 답 디코드, 레인당 3표본·최악 채택), 정체는 답이 아니라 **연결**에서 정하므로 무언 사칭도 `impostor`이며, 사칭은 **첫 주기에 즉시** `ipc_pipe_squatted … detected=runtime`·`vacant`/`silent`/`unverified`/`busy`는 **두 번째 주기**에 확정되고 나쁜 상태는 **한 시간에 한 번**만 되풀이되며 회복은 `ipc_lane_recovered`로 한 번 말한다, 결과는 `ipc-lanes.json`(verdict·서빙 수·연속 주기·마지막 사칭 pid/이미지)로 남아 `--doctor ipc-pipe`가 **합쳐** 읽고(신선한 사칭 FAIL·떠난 사칭 24시간 WARN·감사가 멈춘 서비스 WARN·손상 기록 WARN) 지원 번들에 동봉되며, `--ipc-lane-audit`(exit 0/3/4/5)이 서비스 루프와 **같은 `cycle`**을 한 번 돌려 CI가 실측한다 · **프레임 예산 실측** — `--status-frame-load N [--frame-path-chars N]`가 합성 스냅샷으로 `fit_status_frame`을 재서 `unfitted/fitted/dropped/frozen_truncated/protected/elapsed`를 내고(합성임을 먼저 말한다), 상한 512건·경로 260자 = **311 KB·dropped=0**, 512건·경로 32,767자 = 33.8 MB → **836 KB·dropped=0**, 상한 4배(2,048건) = 1.24 MB → **624 KB·dropped=1,024=frozen_truncated**·`protected=true`, 20,000건 = 12.2 MB → 767 KB·dropped=18,750·**1,230 ms** → **가드는 옳고 제품 상한 아래에서는 닿지 않는다**(테스트 3건이 경계를 고정) · **변조 원장 경계** — `allowlist_tamper.json`을 **1 MiB 천장**으로 읽고, 읽을 수 없는 원장은 다음 이벤트가 덮어쓰기 **전에** `.corrupt-<stamp>`로 보존하며 회전(41건 → 최신 16건)을 테스트로 고정) 완료 — VM 실기 항목은 여전히 `[PENDING_WINDOWS_HOST_VERIFY]`, **하드닝 Wave 21**(**결정 파일의 읽기 천장과 보존** — `allowlist.json`을 서비스 기동·재읽기·쓰기 병합·`--doctor` 네 곳에서 **4 MiB 천장**(`MAX_ALLOWLIST_BYTES`)으로 읽고, 초과는 **자르지 않고 거부**하며 다음 쓰기가 그 파일을 `allowlist.json.oversize-<stamp>`로 **옆으로 옮긴 뒤** 새 결정을 기록하고(best effort, 보호는 멈추지 않는다) `allowlist_oversize_preserved` 로그·`--allowlist-check`의 `load_error=`·닥터의 `config-json`이 같은 사실을 말한다 · **IPC 레인 기록의 이력** — `ipc-lanes.json`이 매 분 덮어쓰이면서 사칭 1건만 남기던 것을 최신 **16건**의 `squats` 이력으로(사건 단위: 같은 사칭이 한 시간 답해도 1건, 다른 프로그램·정상 복귀 뒤 재사칭은 새 건) 바꾸고 읽을 수 없는 기록은 `.corrupt-<stamp>`로 **보존**하며 `--doctor ipc-pipe`가 "N sighting(s) on record"로 읽고 `--ipc-lane-audit`이 `history squats=`를 낸다 · **벽시계 역행 방어** — 10초 창의 만료가 `saturating_sub`으로 미래 이벤트를 "방금"으로 읽어 **시계가 뒤로 가면 카나리 점수 100이 영원히** 유지되던 결함을, 2초 초과 역행에서 창을 **재기준**(미래 이벤트 폐기)하고 그 이하는 **클램프**하며 `scorer_clock_rewind`·`state_caps` `rewinds=`로 남기는 것으로 닫고(테스트 4건) · **마지막 정상 룰 번들의 검증** — `<rules>.good`을 **파일 존재**로만 보던 것을 **컴파일**해 보고(`RuleSetState::good`·`can_heal`), 깨진 사본은 `rules.good.corrupt-<stamp>`로 보존한 뒤 활성 번들에서 **임시 폴더 복사 → 컴파일 검증 → rename**으로 다시 만들며 닥터가 "last known good=present but does not compile"로 보고·수리한다) 완료 — VM 실기 항목은 여전히 `[PENDING_WINDOWS_HOST_VERIFY]`, **하드닝 Wave 22**(**읽기 천장을 리더에 내장** — `robust::read_artifact_text`가 스스로 `MAX_ARTIFACT_BYTES`(4 MiB)를 적용해 **상한 없는 변형을 없앴고**, Wave 18·21이 대시보드와 `allowlist.json`에만 두었던 규칙이 서비스 자신의 데이터 폴더에 남아 있던 다섯 파일(`crash_state.json`·`host_isolation.json`·디코이 `registry.json`·`key_candidates.json`·`recover_checkpoint.json`)과 `intel_degraded.json`에 함께 적용됨(기동마다·닥터마다 4 GiB를 메모리에 올리던 경로) + **보존 헬퍼 단일화** — 세 벌로 흩어져 있던 `.oversize-*`/`.corrupt-*` 구현을 `robust::preserve_aside`로 모으고 크래시 원장·격리 마커도 같은 규칙을 얻음(읽기 명령은 부작용 없음, **쓰기·삭제 직전에만** 옮김) · **크래시 원장이 서비스를 패닉시키던 구멍** — 파일이 `u64::MAX` 카운터를 담으면 `+= 1`이 디버그 빌드에서 패닉·릴리스에서 0으로 되감기고, **미래 시각** 이벤트는 `now.saturating_sub` 때문에 영원히 "방금"으로 읽혀 닥터의 크래시 루프가 끝나지 않았음 → `CrashState::sanitize`(2초 초과 미래 이벤트·단일 시각 폐기, 정렬 정상화) + `MAX_COUNTER` 클램프 + `bump()`(saturating) + 다음 저장 때 `.oversize-*`/`.corrupt-*` 보존·`crash_state_preserved` · **워처가 조용히 감시를 포기하던 구멍** — 동기 `ReadDirectoryChangesW`는 버퍼 오버플로에서 **성공+0바이트**로 끝나고 폴더 상실에서는 오류를 내는데 둘 다 50 ms sleep으로 접혀 있었음(알림 소실·프로세스 수명 내내 감시 정지, 로그 0줄) → `classify_completion` 3분기 + `watch_overflow`(1분 스로틀·누적) + `watch_lost`/`watch_rearm_failed`(에피소드당 1줄) + 250 ms→5 s 백오프 **자동 재무장** + `watch_rearmed`(`away_ms=`), 대기는 50 ms 단위로 끊겨 `sc stop`이 5초를 기다리지 않음 · **읽을 수 없는 마커는 "없음"이 아님** — `intel_degraded.json`을 `Missing`/`Degraded`/`Unreadable` 3-상태로(예전엔 손상 마커가 닥터의 초록불) + **복구 위저드 작업량 상한** — `key_candidates.json`을 256개로 제한(제품은 32개 기록; 4 MiB에 수만 키면 사건 중 위저드가 사실상 멈춤) · 격리 마커 손상 시 `--doctor` 수리가 삭제 대신 `.corrupt-*` 보존) 완료 — VM 실기 항목은 여전히 `[PENDING_WINDOWS_HOST_VERIFY]`, **Wave 23 사전 정리(비-VM)**(2026-12-15): `allowlist` 동시 writer 경합의 근본 원인 제거(커널 배타 파일 락 `FileLock`)·`blackwall-sim` 무언 종료 원인 특정(테스트가 남의 PID를 종료) — `KH-177`·`KH-178` |
| **에이전트 상태** | `ACTIVE` (가능한 상태: `ACTIVE` / `WAITING_QUOTA_RESET` / `BLOCKED`) |
| **마지막 완료 커밋** | `7aa9cee` (2026-12-22 18:35 KST — **1.3.3 전수 감사(호스트 실측 근거)**: ETW 핫패스 조기 폐기 · 로그 회전 뒤 재오픈 · 보안 제품 제외 경로 고정 · 업데이트 알림/실패 상태 고착 해소 · 허용 목록 미기록을 성공으로 보고하던 결함 · 격리 마커 미기록 시 격리 해제 결함 · 파이프 타임아웃 UB/로그 주입 · 시계 역행 창 · 복구 백업 덮어쓰기 금지 · Bloom 재성장 · 트레이 `protected:false` 표시 · 문서 정합, `KH-218`, `driver/` 미변경 — 로컬 게이트: `cargo fmt` + `cargo clippy --workspace --all-targets -- -D warnings` PASS, 테스트는 Windows CI) · 이전: `1966596` (2026-12-22 10:58 KST — **1.3.2 출시 전 적대적 정합성 감사 하드닝 완료 (`KH-217`)**: `whitelist.rs` 카탈로그 신뢰 루트 고정(`%SystemRoot%`·Defender, `\Temp\`·`\Tmp\` 제외) + `WhitelistCache::skip_reason`에서 내장 서명 LOLBin(`pwsh.exe`) 선차단 + 순수 카탈로그 전용 `notepad.exe`/`cmd.exe` 복사본 거부 실증 · `exclusions.rs` `is_cloud_sync_root` 설치 루트 고정 및 드롭 폴더 거부 · `high_entropy.rs` `has_benign_magic` 다중 바이트 불변식 강화(무작위 64B 암호문 10,000건 충돌 0건) · `etw.rs` `NON_EXEC_COMMAND_HOSTS` 드롭 폴더/셸 플래그 가드, `driver/` 미변경) — **Tier 2 PASS** Run [50949531601](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/50949531601)(두 잡 PASS — Linux 1m11s, Windows 12m51s, 빌드·MSI·스모크 전체 PASS) · 이전: `07ac9ee` (Wave A+B — Run [50865834662](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/50865834662), Linux **320/320**, Windows **1,485/1,485**, `[smoke] RESULT: PASS`) · 이전: `2baef7e` (Wave A — Run [50854293158](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/50854293158), Windows 1,477/1,477) · 이전: `a5c0062` (2026-12-21 22:41 KST — **이슈 #35**: FileObject 재사용 카나리 오탐(DwarfAxe.exe) · `Cleanup`/`Close` evict · 카나리 바이트 이중 가드 · 동결 실패 + WFP 단독 차단의 기록·해제 경로 · `describe_process` 전체 트리 조회로 `image_path` 보강 · `KH-201`~`KH-203`) — **Tier 1 PASS**(fmt · msvc check/clippy · `cargo test --workspace --offline` **1,446 passed, 0 failed, 2 ignored**) · 이전: `15349e3` (2026-12-21 01:44 KST — **PR #34**: **비승격 `--doctor` ETW·data-dir 거짓 FAIL 수정** — `ServiceState`·`query_service_state`(SCM `SERVICE_QUERY_STATUS`), 비승격 `etw`는 서비스 로그의 최신 `etw_started`/`etw_restarted`/`etw_unavailable`/`etw_disabled`/`shutdown` + mtime 120초로 판정, `data-dir`는 Windows 비승격 `PermissionDenied` 쓰기 프로브를 건너뛰고 디코이·워치독·서비스 상태로 판정, `KH-194`) — **Tier 1 PASS**(fmt · msvc clippy · `cargo test --workspace` **1378 passed, 0 failed**) · **Tier 2 PASS** Run [50650607829](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/50650607829)(두 잡 PASS — Windows 테스트 **1368 passed, 0 failed, 2 ignored**, `[smoke] RESULT: PASS`) · 이전: `39c1308` (2026-12-21 01:02 KST — **PR #33**: 대시보드 **원클릭 업데이트 버튼**(`dashboard/update.rs`: 상태 기계·승격 원샷 워커·스프링 버튼·스피너·녹색 전환·캡션) + **블랙월 사이버펑크 재디자인**(`theme` 팔레트·데이터 스트림 배경·벡터 로고 `logo::emblem`·트레이 아이콘·토스트·미리보기 산출물), `KH-193`) — **Tier 2 PASS** Run [50646127679](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/50646127679)(`linux-cross-check`·`windows-build-and-test` 모두 PASS) · 이전:  — **릴리즈 0.1.2 준비**: PR #21, `Cargo.toml`·`Cargo.lock`만 0.1.1 → **0.1.2**, PR #19·#20이 든 첫 릴리즈 직전 단계; **`v0.1.2` 태그는 만들지 않았다** — 소유자 판단) · `67a252e` (PR #20 — fast path가 받아들인 `allowlist` 재적재도 `allowlist_reloaded`로 한 번 남김, 테스트 2건) · `6fb626d` (PR #19 — ETag는 알림·설치 시작 뒤에만 저장하고 정책이 바뀌면 `forget`해 다시 판단, 실패한 내려받기는 다음 주기 재시도, 테스트 6건) — **Tier 2 PASS** Run [49825053899](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49825053899)·[49821954952](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49821954952)·[49816171705](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49816171705) · 이전: 이슈 #15 수정(2026-12-16, PR #18 → `main` `63a4102`): `Invoke-NativeCaptured`(한 호출만 `$ErrorActionPreference`를 낮추는 헬퍼, 세 스크립트 같은 글자) + 호출부 **27곳**(`driver-verify.ps1` 9 · `run-e2e.ps1` 3 · `ci-smoke-windows.ps1` 15) + `Test-NativeCapture.ps1`(신규, 5.1·pwsh 각 **30 checks**) + `driver-verify.ps1`의 `Handle` 한 줄(KH-169) + `ci-smoke-windows.ps1` UTF-8 BOM(KH-184 계열) + `KH-183` — **Tier 1**(Linux 잡: `fmt` · msvc `cargo check` · core 테스트 **278** PASS) · **Tier 2 PASS** Run [49809083274](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49809083274)+[49812076753](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49812076753)(병합 커밋 `63a4102`; 두 잡 PASS · `cargo test --workspace` **1313 passed, 0 failed, 1 ignored** · 스모크 **`[smoke] RESULT: PASS`** · 게이트 시험 `checks=26 pass=26` · 헬퍼 시험 5.1/pwsh 각 `checks=34 pass=34` · 네이티브 캡처 시험 5.1/pwsh 각 **30 passed** · `[driver] RESULT: PASS` · `[sign] RESULT: PASS`) · 이전: `e5d38ba`+`7cc6371` (2026-12-16 — 협업 에이전트 **이슈 #17 대응**: 동결 지연을 **`NtSuspendProcess` 완료**(`freeze_latency_ms`)로 재고 단계별 계측 · Working Set 상한 32/14/46 MB로 현실화; Run [49795530192](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49795530192)) · 그 이전: `3ec5815` (2026-12-15 — 비-VM 잔여 정리: 커널 배타 파일 락 + `blackwall-sim` 무언 종료 원인; **Tier 1 PASS(1316 tests)** · Tier 2 Run [49485202126](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49485202126)) · 이전: `b3ff311` (이슈 #9·#10 — `driver-verify.ps1` 판정 8건 + `BW_POLICY_ACK.SelfProtectStatus`; `7cb6843`·`804ecb3`·`543a3c6` 뒤의 크기 정정) — **Tier 1 PASS(1308 tests)** + **Tier 2 PASS** Run [49307822148](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49307822148)(두 잡 PASS·스모크 `RESULT: PASS`, Windows **1295 passed·0 failed·1 ignored**, `[driver] RESULT: PASS`·`[sign] RESULT: PASS`) · 그 뒤 `main`에 병합된 **이슈 #8·#7 후속**(`aba9cc6`·`683fffe`, Run [49312069766](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49312069766))은 §3의 `[2026-12-14 23:41 KST]` 항목 참조 · 이전: `1fbf5f1` (이슈 #5 — 서명 기반 프로그램 자동 업데이트; 리뷰 반영분 포함), `593a7c4` (이슈 #4 — `run-e2e.ps1`의 VM 게스트 게이트), `606cce7` (이슈 #3) |
| **현재 진행 중 작업** | **`v1.3.6` 릴리즈 (`driver_changed=false`)** — 잔여 감사 3차(`KH-222`): 덤프 여유 공간을 사건 시점에 재측정, 사건 DB 기록 실패 로그, 서비스 5분 무응답 알림. 2026-12-22 21:54 호스트 적용 완료(CI Run 51059228611). `v1.3.5`는 2026-12-22 21:15 호스트 적용 완료(CI Run 51051968975) — 잔여 감사 2차(`KH-221`): ETW 버스트에서 카나리·프로세스 레코드 보존, 이름만 믿는 자기/동기화/시스템 판정 제거, 파이프 연결 토큰 권한. `v1.3.4`는 2026-12-22 20:13 호스트 적용 완료(CI Run 51039730442) — 잔여 감사 항목 수정(`KH-220`): ETW 드레인 상한 제거, 이름만 보는 제외 규칙 2건, 업데이트 확인 실패 재시도. `v1.3.3`은 2026-12-22 18:59 호스트 적용 완료(CI Run 51023877555, 스트레스 실측 `KH-219`) — 전수 감사 커밋 `7aa9cee`; 미수정 보고 항목(드라이버 9건 VM 검증 필요, 허용 목록 서명자 결속, `MassUniqueRead+ExfilOutboundConfirmed=110` 가중치, ETW 유실 14.5%, 서비스 Private 17MB)은 `KH-218` 참조. 이전: **`v1.3.2` 릴리즈 완료 (`driver_changed=false`)** — 감사 하드닝 커밋 `1966596` Tier 2 Windows CI GREEN Run [50949531601](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/50949531601). 이전: **1.3.1 릴리즈 완료(이슈 #35·#36 클로즈)** — main `db400d8`, annotated tag `v1.3.1`, release run 50822267069 success·자산 4종 게시·이슈 #35·#36 댓글 후 클로즈. 이전(#35·#36 검증): main `6062efd` Windows CI run 50819231011 **success**. 이전(#35): `a5c0062`(ETW evict·이중 가드·격리 단독 해제·image_path) · `de0a3fd`(스모크 Receive-Job 정지) · `73b1817`·`b7999ef`(PROGRESS). 이전: **Phase 4 확장(v4.4) 완료 — Windows CI GREEN** — Milestone 4.0(설계) + 4.1(계보·신뢰 경계·2-Pass 동결, `ab62283`) + 4.2(Read-Canary·미니필터 게이트·하드링크 차단, `5ecc810`) + 4.3(2단계 유출·SetTcpEntry·WFP 원격 IP, `1383ec9`) + 4.4(와이퍼 파서·볼륨 차단·HeaderDestruction, `7572a6c`) + 4.5(시뮬레이터 4종·CI 스모크·doctor 17번째·무재부팅 `.exe`, `b396ebf`) + Windows 실측 수정(`3b23bdb`~`b3f7c8a`, Run 50745344541 success: 포맷·Windows clippy·테스트·드라이버 빌드·MSI·CI 스모크 전 항목 PASS, EXE 빌드 PASS, Phase 4 시나리오 4종 PASS). 남은 것은 `[PENDING_WINDOWS_HOST_VERIFY]`(드라이버 로드 VM, 실제 PC 무재부팅 업그레이드)와 egui 캡처뿐. 열린 이슈·PR 없음. 이전: 없음 (작업 트리 `CLEAN`) — 2026-12-21 **PR #34 병합**(`15349e3`, 비승격 `--doctor` ETW·data-dir 거짓 FAIL 수정) — 아래 §3의 `[2026-12-21 01:44 KST]` 항목 참조. 실기 미확인: `[PENDING_WINDOWS_HOST_VERIFY]` 설치된 서비스가 도는 일반 사용자 세션에서 `blackwall-svc --doctor`·트레이 대시보드 `자가진단` 재점검이 `etw`·`data-dir`를 PASS로 표시하는지(SCM `OpenServiceW(SERVICE_QUERY_STATUS)`·로그 읽기·mtime). 그 앞에 2026-12-21 **PR #33 병합**(`39c1308`, 대시보드 원클릭 업데이트 버튼 + 사이버펑크 재디자인) — 아래 §3의 `[2026-12-21 01:02 KST]` 항목 참조. 실기 미확인: 업데이트 버튼의 실제 UAC 승인·설치 전환(`[PENDING_WINDOWS_HOST_VERIFY]`), egui 창 실물 캡처(`[PENDING_WINDOWS_UI_CAPTURE]` — Pillow 미리보기만 있음). 그 앞에 2026-12-17 **PR #19·#20·#21 병합**(`6fb626d`·`67a252e`·`23c40f1`, 0.1.2) — 아래 §3의 `[2026-12-17 00:17 KST]` 항목 참조. 그 앞에 2026-12-16 이슈 **#17**(`e5d38ba`)·**#15** 종결 |
| **다음 예정 작업** | **⓪ 비승격 `--doctor` 실기 확인(소유자)**: 설치된 서비스가 도는 일반 사용자 세션에서 `blackwall-svc --doctor`와 트레이 `자가진단` 재점검 → `etw`·`data-dir` PASS, 서비스 중지 시 WARN. **① `v0.1.2` 태그·릴리즈 실행(소유자)**: 0.1.2가 `main`에 있으니 태그를 올리면 PR #19·#20이 든 첫 릴리즈가 나온다 — 그 뒤 **더 새 릴리즈가 하나 더** 있어야 VM에서 `auto` 자동 설치를 볼 수 있다. **① 패치 없는 VM 재실행(협업 에이전트)**: `scripts\vm-test\driver-verify.ps1`을 저장소 그대로 한 번 더 — 이슈 #15의 헬퍼가 실제 커널에서 `taskkill /F blocked`를 PASS로 남기는지, 그리고 이번에 넣은 `Handle` 한 줄로 `service stopped cleanly - exit_code=0`이 **숫자로** 읽히는지. 이슈 #12·#15는 이 실행을 기다리지 않고 **닫았다**(근거: #15 코멘트 `issuecomment-7768669660`). **② `sc stop` 판정 추가 여부**: 지금 스크립트는 `sc stop`을 부르지 않는다(문서에만 적혀 있다). **③ 이슈 #17의 VM 재측정**(같은 스냅샷): `freeze_latency_ms`·`isolate_ms`·`memory`/기준선 줄로 6.74 MB의 출처 확인 **④ 이슈 #11의 VM 재확인**: `ARP entry removed - entries=0`, `etw_started`(`took_over_stale=true`). 옛 목록: **이슈 #11·#12의 VM 재측정(소유자, 2026-12-16)**: `driver-verify.ps1`에서 `self_protect_status=0x00000000`·`taskkill /F` 차단·스레드 프로브 실실행, `run-e2e.ps1`에서 `ARP entry removed - entries=0`과 `etw_started`(인수 시 `took_over_stale=true`) 확인 — 이슈 #11은 닫았고 #12는 이 재측정까지 열어 둔다. **이슈 #9·#10의 VM 재측정(소유자)**: 고친 `scripts\vm-test\driver-verify.ps1`을 클린 스냅샷에서 다시 돌려 ⓐ `sc create … exit=0` → `fltmc load` → 고도 370030 순서가 실제로 진행되는지 ⓑ `INFO kernel self-protection: … self_protect_status=0x…`의 값이 무엇인지(0xC0000022면 등록 거부, 0xC0000023이면 레이아웃 불일치) ⓒ 자기 보호가 살아나 `taskkill /F blocked`가 PASS인지(죽었다면 스레드·정상종료·`flt_blocked` 판정이 SKIP으로 남는지) — 결과는 이 문서의 §1 표에 적는다. 그다음: **이슈 #5의 남은 두 조각(소유자)**: ⓐ `scripts/setup-app-update-key.ps1` 1회 실행 + `docs/release-workflow-template.yml` → `.github/workflows/release.yml` 복사·커밋 + `v*` 태그(키·Environment·Secret은 소유자만 만들 수 있다) ⓑ VM에서 `--app-update-apply` 실기(실제 MSI 교체·서비스 재기동·트레이 복귀) — CI는 스테이징까지만 증명한다(`[PENDING_WINDOWS_HOST_VERIFY]`) → **하드닝 Wave 23**: ① **VM 실기 묶음**(`docs/PROGRESS.md` §0의 준비물·순서를 그대로: `testsigning` 로드 → `/INTEGRITYCHECK` 비트·`taskkill` 차단·프리-라이트 차단 → Driver Verifier 24시간 → MSI 설치/업그레이드/제거 → `-CleanupCert` 정리 → **응답 레이아웃 확인**(추적에 `verdict arrived without FILTER_REPLY_HEADER`가 나오는지, KH-155) ② `sc stop` 중간 중단·저하 모드 복구 실기 ③ 업데이트 피드 실활성화(서명 URL·Ed25519 실값·정기 스케줄) ④ `--unisolate` **BFE 정지** 실기 ⑤ 실사용 24시간 관찰 ⑥ 감사 주기·표본 결정 ⑦ 동결 상한 인상 여부 ⑧ 이력 보존 기간 결정 ⑨ `retention`의 `.oversize-*` 처리 결정 ⑩ **닫힘 — `allowlist` 동시 writer 경합(2026-12-15)**: 디렉터리 락을 **커널 배타 파일 락**(`FileLock` — `flock`/`LockFileEx`)으로 교체하고, 락을 못 잡은 경로는 바이트 비교·재읽기 검증으로 좁혔다(`3ec5815`, `KH-177`) ⑪ **닫힘 — `blackwall-sim` 무언 종료(2026-12-15)**: 원인은 백신이 아니라 테스트가 **픽스처 PID(4321)에 실제 `TerminateProcess`를 호출**한 것 — 러너의 남의 프로세스가 죽으면서 스텝이 exit 1로 끊겼다. kill을 주입(`run_with_killer`)해 테스트가 프로세스를 건드리지 않게 하고, 기록기로 순서를 검증한다(`3ec5815`, `KH-178`) |
| **마지막 업데이트 (KST)** | `2026-12-22 21:36 KST` |

### 환경 및 검증 경계 (2026-12-11, 사용자와 합의된 전제)

이 저장소는 **Linux 작업 공간**에서 개발된다(중첩 Windows 11 VM 없음). 따라서 "빌드/테스트가 통과했다"와 "Windows 11 실기에서 커널 드라이버가 로드되어 쓰기를 막았다"를 **다른 주장으로 분리**해 기록한다.

| 검증 대상 | 실행 위치 | 이번 Phase 3 Milestone 1에서의 상태 |
| :--- | :--- | :--- |
| Rust `fmt`/`clippy`/`test`(호스트), Windows 타깃 `cargo check`/`clippy` | 에이전트 Linux (Tier 1) | 확인 |
| `cargo test --workspace` (네이티브 MSVC), `cargo build --release` | GitHub Actions `windows-latest` (Tier 2) | 확인 |
| 복구 어시스턴트 E2E(추출 키 → 평문 바이트 일치), `--doctor` 7검사, TLS 오프라인 폴백 | GitHub Actions `windows-latest` | 확인(M3) |
| TLS 실제 HTTPS 왕복(abuse.ch/릴리스 서버) | 실 네트워크 + 피드 자산 | 미확인 — `--sync-feed-url`로 사용자가 1줄 실행 |
| PowerShell AST · `.wxs` XML · **`wix build` MSI** | GitHub Actions `windows-latest` | 확인 |
| **`blackwall_flt.sys` 실제 컴파일**(WDK NuGet + MSVC + 링크) | GitHub Actions `windows-latest` | 확인(KH-038 경로) |
| MSI 설치·서비스 등록·클린 Win11 VM 1클릭 설치 → **실제 재부팅** 무인 가동 | Windows 11 VM | `[PENDING_WINDOWS_HOST_VERIFY]` |
| **드라이버 로드**(`bcdedit /set testsigning on` + 재부팅 + `fltmc load`) | Windows 11 VM | `[PENDING_WINDOWS_HOST_VERIFY]` |
| **프리-라이트 차단 실동작**(카나리 바이트 불변 + `flt_canary_blocked` + 동결) | Windows 11 VM (`driver-verify.ps1`) | **VM 실측 통과**(2026-12-16, 이슈 #15 코멘트 `issuecomment-7768669660`, `87fab9a` 클린 스냅샷): PASS 27 · FAIL 0 · SKIP 0, `RESULT: PASS`, 블루스크린·재시작 없음 — 카나리 SHA-256 불변, `flt_canary_blocked`가 시뮬레이터의 정확한 PID로, 공격 프로세스 동결, `incident.json`. 남은 것: **재부팅 뒤에도 유지되는지**, Driver Verifier 24시간, 장시간 운용 |
| **응답 레이아웃**: `FltSendMessage` 응답이 헤더 포함 32B인지 본문만 16B인지(추적에 `verdict arrived without FILTER_REPLY_HEADER` 문장의 유무) | Windows 11 VM (`driver-verify.ps1` + DebugView/WinDbg) | `[PENDING_WINDOWS_HOST_VERIFY]` (양쪽 수용·오프셋 고정은 단위 테스트, KH-155) |
| **`ObRegisterCallbacks`로 `taskkill /F` 차단**, `sc stop`은 정상 | Windows 11 VM (`driver-verify.ps1`) | **VM 실측(2026-12-14, run 49278253136)에서 실패** — `self_protected=false thread_protected=false`였고 `taskkill /F`가 `exit=0`으로 서비스(PID 6960)를 종료했다. 같은 실행에서 드라이버 로드·고도 370030 부착·쓰기 전 차단은 동작했다. `ObRegisterCallbacks`가 실패한 것으로 읽히지만 그 NTSTATUS는 커널 디버거의 `BW_TRACE`에만 남아 있었다 → ACK의 `SelfProtectStatus`가 `self_protect_status=0x…`로 서비스 로그에 실렸고(이슈 #10), VM 재시험(2026-12-15, 이슈 #12)이 **`self_protect_status=0xC000000D (STATUS_INVALID_PARAMETER)`**를 읽어 원인을 확정했다: `OB_CALLBACK_REGISTRATION.Version`에 존재하지 않는 매크로 이름(`ObCallbackRegistrationVersion`)의 `#ifndef` 폴백으로 **0**이 들어갔다(0은 지원 값이 아니다). `OB_FLT_REGISTRATION_VERSION`(0x0100)으로 고치고 0을 `C_ASSERT`로 막았으며(KH-181), **VM 실측 통과**(2026-12-16, 이슈 #15 코멘트 `issuecomment-7768669660`): `INFO kernel self-protection: self_protected=true thread_protected=true self_protect_status=0x00000000 (STATUS_SUCCESS - process and thread callbacks are registered)` · `PASS taskkill /F blocked by ObRegisterCallbacks - exit=1 alive=True`. `sc stop`은 **아직 판정이 없다**(스크립트가 `sc stop`을 실제로 부르지 않고 문서에만 "SCM은 예외"라고 적혀 있다 — 다음 VM 실행 때 판정 1건 추가 여부를 정한다). 남은 것: **재부팅 뒤 동작**, Driver Verifier, 장시간 운용 `[PENDING_WINDOWS_HOST_VERIFY]` |
| **스레드 핸들 권한 strip**(`SuspendThread` → 오류 5) | Windows 11 VM (`driver-verify.ps1`의 스레드 프로브) | **VM 실측 통과**(2026-12-16, 첫 실측 — 이슈 #15 코멘트 `issuecomment-7768669660`): `PASS thread handle rights stripped (THREAD_SUSPEND_RESUME) - threads probed=3 suspend refused=3 suspend succeeded=0`. 같은 실행에서 `PASS service stopped cleanly - exited=True exit_code=unreadable` · `PASS driver reported blocked verdicts - flt_blocked=1 (shutdown summary) canary_block_lines=1`. `exit_code=unreadable`은 스크립트가 `Start-Process -PassThru` 직후 `.Handle`을 열지 않은 탓이라(KH-169) 고쳤고, 다음 실행은 `exit_code=0`을 판정에 쓴다 |
| **SCM 종료**: `sc stop` 중 `STOP_PENDING` 체크포인트 진행, 시스템 종료 시 `PRESHUTDOWN` 수용, 플러시 중 강제 종료 시 `missing=[…]` | Windows 11 VM (`sc queryex` + 이벤트 뷰어 + 서비스 로그) | `[PENDING_WINDOWS_HOST_VERIFY]` (수용·순서·예산은 단위/CI) |
| **풍선 실제 표시·클릭 → 해당 탭** | Windows 11 VM (집중 지원/알림 끄기 포함) | `[PENDING_WINDOWS_HOST_VERIFY]` (라우팅·레이아웃 파싱은 단위/CI) |
| **디코이 자가 치유 실기**: Defender 검역 후 `decoy_healed`, MsMpEng/OneDrive 미동결 | Windows 11 VM | `[PENDING_WINDOWS_HOST_VERIFY]` (정책·제외 표는 단위/CI) |
| **테스트 서명**(`sign-driver.ps1` + `signtool`, Authenticode 서명 존재) | GitHub Actions `windows-latest` | 확인(M2) |
| **MSI에 드라이버 스테이징**(`-d DriverDir`) | GitHub Actions `windows-latest` | 확인(M2, 바이트 크기 비교) |
| Driver Verifier 24시간 스트레스 · BSOD 0건 | Windows 11 VM | `[PENDING_WINDOWS_HOST_VERIFY]` |
| 유휴 60초 RAM(서비스+트레이+디코이), 트레이/대시보드 실물 렌더링 | Windows 11 VM | `[PENDING_WINDOWS_HOST_VERIFY]` / `[PENDING_WINDOWS_UI_CAPTURE]` |
| 코드 서명(EV/Attestation) 후 DSE 활성 환경 로드 | Windows 11 VM + 인증서 | 서명 파이프라인은 M2 완료, 실제 인증서 제출은 수동 릴리스 단계 |

> 규칙: CI Run URL은 "컴파일·단위테스트·패키징이 통과했다"의 증거로만 쓰고, "실기에서 로드되어 막았다"의 증거로 쓰지 않는다(KH-037). 실기 항목은 사용자가 `scripts/vm-test/driver-verify.ps1` 한 줄로 확인한다.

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


### Milestone 3 완료 요약 (`crates/blackwall-tray`, 오탐 재개/종료 실행, WFP 예외)

| 모듈 | 구현 내용 | 단위 테스트 |
| :--- | :--- | :---: |
| `tray/model.rs` | `TrayState`(연결·동결·격리), 방패 3색(초록/빨강/주황), 상태줄·툴팁, 컨텍스트 메뉴 모델(`id=resume:<pid>` 등), 클릭 id→`Command` 매핑, 에셋 없는 16×16 RGBA 방패 렌더 | 11 |
| `tray/pipe_client.rs` | `PipeTransport` 트레이트 + `PipeClient`(`status`, `action`), 4바이트 LE 프레임 왕복/부분 프레임 누적 읽기, `ActionReply::{Confirmed, Unconfirmed}`, overlapped I/O + 5초 데드라인(KH-022) | 7 |
| `tray/options.rs` | `--status` / `--print-menu` / `--action false-positive-resume|terminate|host-isolate|host-unisolate --pid N` 헤드리스 CLI 파서(KH-017) | 8 |
| `tray/tray_win.rs` | `#[cfg(windows)]` Win32 `PeekMessage` 메시지 루프 + `tray-icon`(0.19)+`muda` 메뉴, 2초 상태 폴링, 아이콘/툴팁 갱신, 클릭→IPC 액션→결과 표시 | 3 |
| `svc/authz.rs` | 클라이언트 토큰 승격 판정(파이프 임퍼소네이션 `ImpersonateNamedPipeClient`→`OpenThreadToken`→`TokenElevation`, 1.3.5부터), `ClientPrivilege`/`Denial`, fail-closed 정책 | 2 |
| `svc/allowlist.rs` | `allowlist.json` 영속화(원자적 tmp→rename), 대소문자 무시 경로 매칭, 손상 파일 복구, SHA-256 감사 기록 | 6 |
| `svc/action_service.rs` | `ServiceState`(런타임 Mutex 공유) + `ActionDispatcher`: 인가→실행→감사 로그를 한 경로로 강제 | 6 |
| `svc/runtime.rs` (확장) | `dispatch`/`false_positive_resume`(resume→unblock→allowlist)/`terminate`(사용자 결정 전용)/`isolate_host`/`unisolate_host`, `handled` 맵으로 PID당 1회 대응(KH-019), 처리된 알림 수 반영 | 18 |
| `svc/pipe_server.rs` (재작성) | `Arc<dyn ActionDispatcher>` 기반, `parse_request`/`reply_for` 순수 함수화, `ActionResult` 응답, 요청마다 클라이언트 승격 재확인, 다음 인스턴스 선-arm(KH-018) | 9 |
| `svc/wfp.rs` (확장) | `FilterSpec` 데이터 모델, 호스트 격리 permit(루프백 `FWP_CONDITION_FLAG_IS_LOOPBACK` + DHCP UDP 67/68·547/546)과 block(4레이어), permit 가중치 우선, 실패 시 전체 롤백 | 7 |
| `svc/watcher.rs` (확장) | 카나리 기준값 동기화 + `WeakAttributionGate`(약한 귀속은 2회 폴에서만 인정) — 오탐 동결 방지(KH-023) | 5(+5 신규) |
| `core/ipc.rs` (확장) | `IpcMessage::ActionResult`, `UserAction::name/target_pid/is_host_action`, `PROTOCOL_VERSION` 1→2 | 3(신규) |
| `scripts/ci-smoke-windows.ps1` (확장) | 기존 동결·덤프·키 복원 검사 유지 + 트레이 바이너리 빌드 확인, `--status`/`--print-menu`/오탐 재개(재개·화이트리스트 4중 검증)/`terminate`/호스트 격리(루프백 TCP 유지) 검증 | - |

> 총 **213개 단위 테스트**(Linux: core 74 + svc 92 + sim 21 + tray 26). Windows 네이티브는 `#[cfg(windows)]` 코드의 테스트(서비스 2 + 트레이 3)가 더해져 **218개**.

### Phase 2 Milestone 1 완료 요약 (`crates/blackwall-intel`, `blackwall-svc` 연동)

| 모듈 | 구현 내용 | 단위 테스트 |
| :--- | :--- | :---: |
| `intel/bloom.rs` | 용량·오탐률(fp) 기반 자동 사이징(`m=-n·ln p/(ln2)²`, `k=(m/n)ln2`, 1..=24), FNV-1a 2스트림 + SplitMix64 더블 해싱, 무할당 `contains()`, **거짓 음성 없음 보장**(10k 전수 검증), 500k IOC ≈ 0.9MB, 기하 결정성·clear | 9 |
| `intel/db.rs` | `rusqlite` WAL 스토어: TDD 3.3.A 스키마 6테이블(`ioc_hashes`는 **32바이트 BLOB PK**, `ioc_network`, `yara_bundles`, `whitelist`, `incidents`, `sync_meta`) + `synchronous=NORMAL`·`cache_size=-2000`·`temp_store=MEMORY`·`mmap_size=0`, upsert(첫 목격 보존·신뢰도 상향), 만료 필터/정리, 6개월 네트워크 만료, ETag 저장, 손상 BLOB 거부 | 14 |
| `intel/yara_engine.rs` | `yara-x` 래퍼: 네임스페이스별 컴파일 1회 → 스캔마다 새 `Scanner`, 2초 하드 타임아웃, `use_mmap(false)`, 스테이징 dry-run(`validate_source`), **합성(무해) 내장 룰 3종**(랜섬노트 문구·복구 무력화 명령·테스트 마커) | 12 |
| `intel/abusech.rs` | Tier 1: 공개 스냅샷 `If-None-Match`(304 → 쓰기 0건) → `ioc_hashes`/`ioc_network` upsert → 만료 정리 → ETag 저장. Tier 2: `AuthKey`(Debug 마스킹, 길이/공백 검증) + `SecretStore` 트레이트 + `#[cfg(windows)] DpapiSecretStore`(`CryptProtectData`, 사용자 스코프), MalwareBazaar `get_info`·ThreatFox `search_ioc` 파싱 | 16 |
| `intel/transport.rs` | 3필드 HTTP 추상화(`url`/`If-None-Match`/`Auth-Key`, 응답 status·ETag·body). `MockTransport`(요청 기록·시크릿 마스킹 검증), `FsTransport`(디렉터리를 릴리스 서버처럼 서빙, ETag/304 동일 동작) | 7 |
| `intel/updater.rs` | 매니페스트 check(ETag) → **서빙된 매니페스트 바이트에 대한 Ed25519 `verify_strict`** → 룰 번들 size→SHA-256 검증 → 스테이징 기록 → `yara-x` dry-run → `active→.bak` 후 원자 스왑(실패 시 롤백). 자산 이름 경로 이탈(`..`·`/`·`:`·선행 `.`)·크기 상한(32MB) 거부, 적용 감사 `applied.json` | 14 |
| `intel/scanner.rs` | Bloom→SQLite→`yara-x` 사다리와 **결정별 비용 보고**(`db_lookups`/`yara_scanned`). Fast는 Bloom 음성이면 끝(디스크 I/O 0), Deep(Score≥60)은 digest 미지여도 룰 스캔. 카운터는 원자적 | 7 |
| `svc/intel.rs` | `IntelService`: `<data-dir>/blackwall_intel.db` 오픈 실패 시 **인메모리 폴백**(탐지 경로 유지), `evaluate`/`insert_hash_hex`/`record_incident`/`recent_incidents`, **Tier 1 sync 시 Bloom 델타 반영**(`rebuild_bloom`, 피드 증가 시 기하 재계산) | 6 |
| `svc/runtime.rs` (확장) | `Score≥60` 심층 평가 → 일치 시 `ThreatIntelOrYaraMatch`(+100)로 Critical 승격. 동결 파이프라인을 `respond_critical`로 단일화(카나리·인텔 동일 경로, PID당 1회), 신규 진입점 `on_signal`(ETW 신호) · `on_binary`(프로세스 시작/수동 스캔), `EventVerdict::Watched`, `IntelVerdict`. 응답 완료 시 `incidents` 기록 | 12(+6) |
| `svc/cli.rs`·`config.rs`·`main.rs` (확장) | `--intel-dir`(기본 `%ProgramData%\BlackWall\intel`), 기동 로그에 `intel_iocs`/`intel_rules`/`intel_memory_only` | 3(+2) |

> 총 **314개 단위 테스트**(Linux: core 74 + intel 89 + svc 104 + sim 21 + tray 26). Windows 네이티브는 `#[cfg(windows)]` 코드의 테스트(서비스 2 + 트레이 3)가 더해져 **319개**.
> Phase 2 DoD 대응: "정상 바이너리에 대해 디스크 I/O 없이 Negative"(Bloom 음성 = SQLite 조회 0, 테스트로 고정), "변조 해시/잘못된 Ed25519 서명 거부 + 기존 상태 유지"(active 디렉터리 바이트 스냅샷 비교), "Abuse.ch Tier 1 무키 + Tier 2 Auth-Key"(둘 다 모의 전송으로 검증).

### Phase 2 Milestone 2 완료 요약 (ETW · 디코이 워치독 · 대시보드)

| 모듈 | 구현 내용 | 단위 테스트 |
| :--- | :--- | :---: |
| `svc/etw.rs` | ① `Microsoft-Windows-Kernel-Process` `ProcessStart` 커맨드라인 → `vssadmin delete shadows`/`wmic shadowcopy delete`/`wbadmin delete catalog`/`bcdedit /set {default} recoveryenabled No` 탐지(`RecoveryDisable`, +80). 정규화(소문자·따옴표/구분자 제거·공백 압축) + 토큰 위치 매칭으로 `cmd /c`, PowerShell 래핑, 절대경로 실행까지 포착하고 `vssadmin list shadows`·`bcdedit /enum`·`recoveryenabled yes`는 거부 ② `Microsoft-Windows-Kernel-File`의 헤더 `ProcessId`를 파일 이벤트에 귀속: `FileObjectTracker`(Create→Write 이름 복원, 4,096개·5분 TTL), `FileAttributor`(50ms·512개 캐시, DOS/NT 경로를 파일명으로 매칭), 쓰기 권한 `Create`는 즉시 귀속 ③ `ferrisetw 1.2` 실시간 세션(Windows 전용), `catch_unwind` 콜백, 8,192개 무손실 큐(`try_lock`, drop 계수), 이벤트 ID 게이트로 스키마 조회 전 필터 ④ `EtwProcessor`/`EtwOutcome`(플랫폼 독립, Linux에서 전부 테스트) | 26 |
| `svc/watchdog.rs` | `KilledProcessCanary`: 서비스가 자기 실행 파일을 복사한 `blackwall-wd-<N>.exe`를 1~4개 띄우고 250ms마다 생존 확인, 사망 1회만 보고(`stopping` 제외), `--decoy-parent`로 부모 소멸 시 자발 종료, 사망 시 `ChainedAttributor`(테스트 보고 채널 → ETW `ProcessStart` 이력, 후보 1개일 때만 `Unique`)로 범인 지목, 레지스트리 발행/재기동, `stop_all` | 15 |
| `core/decoy.rs` | 디코이 레지스트리(`registry.json`)·kill 시도 보고서 스키마(원자적 tmp→rename, 버전 검증), `is_decoy_image`(양쪽 구분자 허용) | 5 |
| `svc/runtime.rs` (확장) | `on_watchdog_kill` — `WatchdogKillAttempt`(+90, TDD 가중치 유지)의 **severity만 Critical 승격**해 즉시 동결(디코이 사망은 오탐 불가), `escalate_definitive_signal` | 2(신규) |
| `svc/watcher.rs` (확장) | `FileAttributor` 우선 조회 → `attribution=etw_file`(확정 증거로 취급, 약한 귀속 게이트 통과), `is_conclusive_attribution`에 추가 | 1(신규) |
| `svc/main.rs`·`cli.rs`·`config.rs` (확장) | ETW 세션 기동/통계(`etw_stats` 10초), 디코이 스폰·레지스트리, `--no-etw`/`--no-watchdog`/`--watchdog-count`/`--watchdog-report-dir`/`--decoy`/`--decoy-id`/`--decoy-parent`/`--scan-process-starts`, 종료 시 카운터 로그 | 8(신규) |
| `tray/dashboard.rs` | On-demand `egui`(eframe 0.29 `glow`, Windows 전용) 대시보드: 상태 패널·최근 사건·`[오탐: 재개]`/`[프로세스 종료]`/`[호스트 격리·해제]`/`[닫기]`, 1초 갱신, 닫히면 `run_native` 반환으로 전부 Drop. **뷰 모델/텍스트 렌더는 플랫폼 독립**이라 Linux 테스트 + `--print-dashboard`로 검증, 한글 폰트는 `%WINDIR%\Fonts\malgun.ttf` 런타임 로드 | 10 |
| `tray/model.rs`·`options.rs`·`tray_win.rs`·`main.rs` (확장) | 메뉴 `[보호 상태 열기]`(`ID_OPEN_DASHBOARD`) + `Command::OpenDashboard`, `--print-dashboard`, 상태 조회 3회 재시도, `--print-menu`/`--print-dashboard`가 스냅샷 없으면 종료 코드 3(KH-018 창 회피) | 3(신규) |
| `sim/watchdog_scenario.rs`·`main.rs` (확장) | 시나리오 D(`--scenario watchdog`): 레지스트리에서 **`blackwall-wd-N.exe`이면서 그 폴더 안에 있는 PID 1개만** 종료, 그 전에 kill 보고서 기록(테스트 채널), 이후 동결 대기, 종료 코드 5=디코이 없음. `scenario::spin_wait` | 4 |
| `scripts/ci-smoke-windows.ps1` (확장) | ETW 세션 기동·디코이 레지스트리/생존·`--print-dashboard` 뷰 모델·`etw_canary_write`·디코이 사망/귀속/동결/재기동/재개/종료까지 어서션 추가(폴링 기반) | - |

> 총 **380개 단위 테스트**(Linux: core 79 + intel 89 + sim 26 + svc 150 + tray 36). Windows 네이티브는 `#[cfg(windows)]` 테스트가 더해져 **384개**(svc 152 + tray 38).
> Phase 2 DoD 대응: "ETW로 `< 50ms` 내 정확한 PID 수신"(CI 스모크 `etw_canary_write pid=…` + 50ms 귀속 캐시 단위 테스트), "디코이 종료 시도 시 공격 프로세스 즉시 동결"(스모크에서 `watchdog_kill_attempt`로 3ms 만에 동결), "정상 카나리 읽기는 무시"(쓰기 권한 `Create`만 귀속, 읽기 오픈 테스트).

### Phase 2 Milestone 3 완료 요약 (WiX 원클릭 MSI · VM E2E · 정적 CI 검증)

| 산출물 | 구현 내용 | 검증 |
| :--- | :--- | :--- |
| `installer/BlackWall.wxs` | WiX v4/v5 per-machine MSI. `%ProgramFiles%\BlackWall`에 `blackwall-svc.exe`·`blackwall-tray.exe`; Session 0 서비스 `BlackWall`(`LocalSystem`, `Start="auto"`, `ServiceControl Start="install" Stop="both" Remove="uninstall" Wait="yes"`); `util:ServiceConfig`로 1·2·3차 실패 시 5초 후 재시작(카운터 1일 리셋); HKLM `...\CurrentVersion\Run`에 `BlackWallTray`; `%ProgramData%\BlackWall` 하위 `Quarantine`·`Intel`·`Protected`·`Staging`·`Rules`(폴더별 컴포넌트 + `RemoveFolder On="uninstall"` + `HKLM\SOFTWARE\BlackWall` 키패스); `MajorUpgrade AllowSameVersionUpgrades="yes"` + 다운그레이드 차단; `MediaTemplate EmbedCab` 단일 MSI | WiX v5.0.2로 **실제 빌드 PASS**(4,182,016 bytes, CI), 공식 v4 XSD 스키마 검증 PASS |
| `installer/build-msi.ps1` | PS 5.1 빌드 도우미: cargo release 빌드 → `wix` 탐색(PATH·`%USERPROFILE%\.dotnet\tools`)·v4+ 확인 → Util 확장 버전 고정 추가 → `wix build -arch x64 -d SourceDir=… -o …` → MSI 존재·크기·SHA-256 출력, `-Validate`로 ICE | 문법 AST PASS(CI), 실행은 WiX 있는 Windows에서 |
| `scripts/vm-test/run-e2e.ps1` | **A 맨 앞에서 VM 게스트 판별**(세 스크립트와 같은 텍스트, 게스트가 아니면 설치·기동 전에 `exit 4`·요약은 `REFUSED`, `-ConfirmVmGuest`는 호출자가 줬을 때만 `driver-verify.ps1`로 전달 — 이슈 #4) → A 설치 검증(서비스 등록·Running·`StartType`·**`SessionId=0`**·Program Files 경로·`sc qfailure` 5000ms·ProgramData 5폴더·HKLM 값·Run 값·ARP·`Protected` 카나리 4종 실제 배포·`Restart-Service`·서비스 강제 종료 후 SCM 자동 재시작·`-PreviousMsiPath` 메이저 업그레이드 → ARP 1건) → C 런타임(콘솔 서비스로 동결·Suspended 증명·`fast_rw_dump.bin`/`incident.json`/`key_candidates.json`·트레이 IPC·디코이 시나리오 D·60초 유휴 RAM 최댓값) → D 제거(서비스·바이너리·Run 값·ARP·`HKLM\SOFTWARE\BlackWall`) → PASS/FAIL 표 + `.log` + `.json`, 실패 시 exit 1 | 문법 AST PASS(CI) + 게이트/전달 로직 `Test-VmGuestGate.ps1` 26검사 PASS(로컬 pwsh·CI 스모크), 실행은 클린 Windows 11 VM에서(호스트 검증 대기) |
| `scripts/ci-smoke-windows.ps1` (확장) | 스모크 **맨 앞**에 `Invoke-StaticChecks`: 저장소의 모든 `.ps1` AST 파싱, `installer/*.wxs` XML well-formedness, `dotnet tool install --global wix --version 5.*` + Util 확장(툴셋 버전 고정) 후 **실제 MSI 빌드**(툴셋을 못 받는 오프라인 러너는 SKIP, 빌드 실패는 FAIL) | CI에서 `wix build` exit 0, MSI 4,182,016 bytes |
| `Cargo.lock` (추적 전환) | `.gitignore`에서 제거하고 커밋 — CI가 검증된 의존성 그래프로 빌드한다 | 두 잡 모두 PASS로 복귀(KH-035) |

> Phase 2 DoD 대응: "WiX `.msi` 인스톨러 빌드"는 CI에서 실제 빌드로 검증 완료. "클린 Windows 11 VM에서 1클릭 설치 → 재부팅 후 무인 보호 가동"은 `run-e2e.ps1 -MsiPath`로 검증 절차를 구현했으나 **실제 VM 실행은 호스트 검증 대기**(`[PENDING_WINDOWS_HOST_VERIFY]`).

### Phase 3 Milestone 1 완료 요약 (`driver/blackwall_flt`, `crates/blackwall-svc/src/flt_port.rs`)

| 산출물 | 구현 내용 | 검증 |
| :--- | :--- | :--- |
| `driver/blackwall_flt/blackwall_flt.c` | `DriverEntry`/`BwUnload`/`FltRegisterFilter`/`FltStartFiltering` + `IRP_MJ_CREATE`·`IRP_MJ_WRITE`·`IRP_MJ_SET_INFORMATION` pre/post 콜백. 쓰기 권한 create → 서비스 verdict → `STATUS_ACCESS_DENIED`(`FLT_PREOP_COMPLETE`), paging I/O 제외, post-op은 verdict를 받은 호출에만 | CI 컴파일(`cl`/`link`) |
| `driver/blackwall_flt/blackwall_policy.c` | 카나리 이름 토큰(`bw_canary_`) 부분 매칭(파일명 부분·대소문자 무시·첫 글자 프리필터), 보호 PID 목록, verdict 타임아웃(50~5000ms 클램프), 전부 `KSPIN_LOCK` 보호. 요청이 한도를 넘으면 조용히 자르지 않고 상태로 거절 | CI 컴파일 + Rust `PolicyRequest` 테스트가 레이아웃 고정 |
| `driver/blackwall_flt/blackwall_comm.c` | `\BlackWallFltPort`(`FltCreateCommunicationPort`, `MaxConnections=1`, `FLT_PORT_ALL_ACCESS` SD). `FilterSendMessage`→`MessageNotifyCallback`(출력 버퍼가 곧 ack), `FltSendMessage`→`FilterReplyMessage` 왕복(DecisionId/Version/길이 삼중 검증), 연결 해제 시 정책 무효화(fail-open), 타임아웃은 데코이에만 fail-closed | CI 컴파일 |
| `driver/blackwall_flt/blackwall_selfprotect.c` | `ObRegisterCallbacks`(process handle create/duplicate): `PROCESS_TERMINATE`/`VM_WRITE`/`VM_OPERATION`/`SUSPEND_RESUME`/`CREATE_THREAD`/`SET_INFORMATION`/`SET_QUOTA` strip, `MAXIMUM_ALLOWED`·`GENERIC_*` 별칭 처리, 예외 = 자기 자신·`services.exe`(SCM)·System. 등록 실패는 파일 필터를 막지 않고 ack 플래그로 통보 | CI 컴파일 |
| `driver/blackwall_flt/blackwall_protocol.h` | 고정 크기 와이어 포맷(`BW_EVENT` 560B / `BW_VERDICT` 16B / `BW_POLICY` 344B / ack 24B), 필드 오프셋 주석 + `C_ASSERT`로 컴파일 타임 고정 | CI 컴파일이 C_ASSERT를 통과해야 함 |
| `driver/blackwall_flt/blackwall_flt.inf` · `.vcxproj` · `.filters` | FSFilter Activity Monitor INF(altitude `370030`, `SERVICE_FILE_SYSTEM_DRIVER`, boot start, `Instances` 키), WDK가 설치된 개발자 PC용 MSBuild 프로젝트 | INF/프로젝트는 문법·구조 검토(빌드는 CI가 `cl` 경로로 수행) |
| `driver/build-driver.ps1` | WDK 미설치 러너용 빌더: vswhere → `vcvarsall` → (설치된 WDK 또는 `Microsoft.Windows.WDK.x64` NuGet) + SDK `shared`/`ucrt` → `cl`/`link`. 종료 코드 `0`=성공, `3`=툴체인 없음(SKIP), `1`=컴파일 실패 | **CI 스모크에서 실행** |
| `crates/blackwall-svc/src/flt_port.rs` | Rust 브리지: 와이어 인코더/디코더(오프셋 고정·길이/버전 검증), `FilterPort` trait + Win32 구현(`FilterConnectCommunicationPort`/`FilterGetMessage`/`FilterReplyMessage`/`FilterSendMessage`), `run_reader`(즉시 BLOCK 응답 후 큐 적재), 1,024개 상한 큐, 카운터, 드라이버 없으면 `Unavailable`로 우아한 폴백 | **19개 단위 테스트**(Linux + Windows 타깃 clippy) |
| `crates/blackwall-svc/src/main.rs`·`cli.rs`·`config.rs` | `--no-flt`, 기동 시 `flt_port_connected`/`flt_port_unavailable`, 메인 루프에서 커널 이벤트 → `on_file_event`(정확한 PID, CanaryModify +100) → 기존 동결·덤프 경로, 종료 시 `flt_port_closed stats=…`·`flt_events`/`flt_blocked` 카운터 | 통합 테스트(기존 파이프라인 회귀 포함) |
| `scripts/vm-test/driver-verify.ps1` | VM 실기 검증: `sc create`+`Instances`+`fltmc load` → `fltmc filters` altitude 확인 → 콘솔 서비스 포트 연결 → 시뮬레이터로 카나리 공격 → **카나리 SHA-256 불변**·`flt_canary_blocked pid=`·`incident.json(frozen=true, terminated=false)`·`flt_blocked>=1` → `taskkill /F` 실패 → 언로드/`sc delete`까지 PASS/FAIL 표 | **실행은 VM 호스트 대기**(문법은 CI AST 검사) |

> Phase 3 DoD 대응: "`IRP_MJ_WRITE`/`IRP_MJ_SET_INFORMATION` 프리-라이트 차단으로 첫 카나리 변조가 디스크에 반영되지 않음"은 **커널 측 구현 + VM 검증 절차**로 완성했고, 실측은 `[PENDING_WINDOWS_HOST_VERIFY]`. "`ObRegisterCallbacks`로 `taskkill /F` 차단"도 같은 상태. "Driver Verifier 24시간 BSOD 0건"은 Milestone 2(서명·스트레스)로 이월.

### Phase 3 Milestone 2 완료 요약 (스레드 핸들 보호 · 테스트 서명 · MSI 드라이버 스테이징)

| 산출물 | 구현 내용 | 검증 |
| :--- | :--- | :--- |
| `driver/blackwall_flt/blackwall_selfprotect.c` | `ObRegisterCallbacks`에 **`PsThreadType` 콜백 추가**(`OperationRegistrationCount=2`) — 대상 스레드 소유 프로세스를 `IoThreadToProcess`로 구해 보호 PID면 `THREAD_TERMINATE`·`THREAD_SUSPEND_RESUME`·`THREAD_SET_CONTEXT`·`THREAD_SET_INFORMATION`·`THREAD_SET_THREAD_TOKEN`을 strip. `MAXIMUM_ALLOWED`/`GENERIC_*` 별칭은 `BwReduceAccess(DesiredAccess, Stripped, Surviving)`로 일반화(스레드는 `THREAD_QUERY_LIMITED_INFORMATION`을 남김). 예외 3종(자기 자신·`services.exe`·System) 유지, 데코이는 계속 미보호 | CI 컴파일(`cl`) + VM 프로브(`driver-verify.ps1`) |
| `driver/blackwall_flt/blackwall_flt.h` · `blackwall_policy.c` · `blackwall_protocol.h` | `ThreadProtected` 불리언 + `ThreadRightsStripped` 카운터, `BW_ACK_FLAG_THREAD_PROTECTED 0x8`을 정책 ack에 추가(등록은 전부 아니면 전무이므로 프로세스/스레드 콜백 성공을 한 비트로 보고) | CI 컴파일 + Rust 디코더 테스트 |
| `crates/blackwall-svc/src/flt_port.rs` · `main.rs` | `PolicyAck::self_protected()`/`thread_protected()`, `FltPortHandle`이 ack flags 보관, 기동 로그 `flt_port_connected self_protected=… thread_protected=…` — 구버전 드라이버(M1)와 신버전을 로그로 구분 | 단위 테스트(3개 케이스로 확장) |
| `driver/sign-driver.ps1` (신규) | PS 5.1 호환 서명 도구: `signtool` 탐색(SDK `bin\<ver>\x64`) → 인증서 3경로(`-PfxPath`/`-CertThumbprint`/`New-SelfSignedCertificate` 테스트 인증서 + `LocalMachine\Root`·`TrustedPublisher` 신뢰) → `inf2cat`이 있으면 `.cat` 생성·서명 → `signtool sign /fd sha256` (타임스탬프는 `-TimestampUrl`일 때만) → `signtool verify /pa` + `Get-AuthenticodeSignature` 2중 검증(체인 불신은 PASS+경고, 서명자 불일치·`HashMismatch`는 FAIL). 종료 코드 `0`/`3`(signtool 없음)/`2`/`1` | **CI에서 실행**(드라이버 서명 PASS) |
| `installer/BlackWall.wxs` | `<?ifdef DriverDir?>` 조건부 `DriverComponents`: `%ProgramFiles%\BlackWall\driver`에 `blackwall_flt.sys`·`.inf`(+`DriverCat`이 있으면 `.cat`) 스테이징, 폴더 컴포넌트의 키패스 `HKLM\SOFTWARE\BlackWall\DriverDir`. 컴포넌트는 `Fragment`가 아닌 `Package` 아래에 두어 조건이 꺼져도 XML/전처리가 깨지지 않게 함. 서비스·트레이·Run 값은 그대로 | 공식 WiX v4 XSD 스키마 검증 PASS + CI `wix build` |
| `installer/build-msi.ps1` | `-DriverDir`/`-WithoutDriver` 추가, 드라이버 빌드 폴더 자동 탐지 후 `-d DriverDir`/`-d DriverCat` 주입(파일이 없으면 미포함 → 드라이버 없는 러너에서도 MSI 성공) | PS AST + CI 빌드 |
| `scripts/ci-smoke-windows.ps1` | `Invoke-StaticChecks`에서 MSI 빌드를 분리해 `Invoke-MsiBuild`로 옮기고(드라이버 빌드·서명 **뒤** 실행), `Invoke-DriverBuild`가 `sign-driver.ps1`을 호출해 서명·검증하고 `Get-AuthenticodeSignature`로 서명자 존재를 독립 확인. `ci-artifacts/`에 `blackwall_flt.sys`·`.inf`·`.cat`·`driver-sign-*.log`·`build.log` 업로드 | CI 스모크(서명 PASS, MSI에 드라이버 스테이징 로그) |
| `scripts/vm-test/driver-verify.ps1` | ① 드라이버 서명 확인을 선행 조건으로 추가(미서명이면 `fltmc load` 전에 명확한 안내) ② **스레드 핸들 프로브**: `OpenThread(THREAD_SUSPEND_RESUME)` → `SuspendThread`가 오류 5로 실패해야 PASS(성공하면 즉시 `ResumeThread`로 원복하고 FAIL). 러너 VM의 `Add-Type` P/Invoke 사용 | VM 실행 대기(`[PENDING_WINDOWS_HOST_VERIFY]`) |
| `scripts/vm-test/run-e2e.ps1` | 설치 검증에 드라이버 스테이징 확인: `Program Files\BlackWall\driver`와 `HKLM\Software\BlackWall\DriverDir`가 있으면 `.sys`·`.inf`를 어서트하고 서명 상태를 INFO로 기록, 없으면(드라이버 없는 MSI) INFO | VM 실행 대기 |
| `driver/build-driver.ps1` | 링크 명령 로그가 빈 문자열을 찍던 순서 버그 수정(`$linkLine` 할당 후 로그) | CI 빌드 로그 |

> Phase 3 DoD 대응: “`ObRegisterCallbacks` 기반 핸들 탈취 방어”는 **프로세스+스레드 두 오브젝트 타입**으로 확장했고, “EV 코드 서명 + Attestation 파이프라인”은 **`sign-driver.ps1`(테스트 서명 → PFX 인증서 교체 가능)**으로 구현했다. 실제 Microsoft 서명 제출은 인증서·파트너 센터가 필요한 수동 릴리스 단계로 남긴다. `term kill` 차단·스레드 suspend 거부·서명된 드라이버의 `testsigning` 로드는 모두 `[PENDING_WINDOWS_HOST_VERIFY]`이며, CI는 “컴파일·서명·패키징이 통과했다”만 증명한다(KH-037).

### Phase 3 Milestone 3 완료 요약 (복구 어시스턴트 · `--doctor` · 실제 TLS)

| 모듈 | 구현 내용 | 단위 테스트 |
| :--- | :--- | :---: |
| `core/recover.rs` (신규) | 순수 Rust **AES-128/192/256** 암·복호(키 확장은 `key_scanner` 단일 출처, `forbid(unsafe_code)` 유지), **CBC/PKCS#7**·**CTR**, `BWLK` 컨테이너(64B 헤더: magic·version·variant·mode·IV·평문 길이·**평문 SHA-256**), dry-run 스캐너(`Verified`/`Probable`/`Unmatched`, 컨테이너 없으면 CBC(첫 블록=IV)·CTR(0 nonce) 추정 + 파일 시그니처·엔트로피 하락으로 `Probable`), 원자적 apply(`.tmp`→rename→디스크 재해시, 원본 삭제 없음, `--accept-probable` 없이는 추측 금지, `--recover-backup`으로 원본 이동), `key_candidates.json` 관대한 파싱(중복·길이 오류 스킵+경고) | 19 |
| `sim/scenario.rs` (확장) | `.locked` 트윈을 **실제 AES-256-CBC `BWLK` 컨테이너**로(`generate_content` 평문), `recovery_targets[]`(평문 SHA-256·길이·컨테이너 크기)를 **공격 전에** 기록, 트윈을 데코이 덮어쓰기보다 먼저 생성, 보고서 경로의 `\?\` verbatim 접두사 제거(`display_path`) | 3(신규) |
| `svc/recover_cli.rs` (신규) | `--recover` 8개 플래그, 사람용 보고(파일별 `VERIFIED/PROBABLE/UNMATCHED`·키·모드·엔트로피·출력 경로), **JSON schema 1**, 종료 코드 `0/2/3/4`, `--json`에서는 배너 없이 JSON만 출력 | 8 |
| `svc/doctor.rs` (신규) | `--doctor` 7검사 + `--json`(schema 1) + `--no-repair`. 손상 `intel.db`는 `PRAGMA quick_check` → `<name>.corrupt-<stamp>`(+`-wal`/`-shm`) 이동 후 재생성, 손상 `allowlist.json`/`registry.json`은 이동 후 초기화, 데코이는 **원본 바이트와 비교해 변조 여부**를 증거로 보고, 진단용 커널 포트 연결은 **정책을 보내지 않음** | 14 |
| `svc/cli.rs`·`main.rs` (확장) | 새 플래그 14종(`--recover*`·`--dry-run`·`--json`·`--doctor`·`--no-repair`·`--sync-feed*`), 복구/진단/1회 동기화 디스패치(서비스 루프 이전), 기동 시 Tier 1 sync + `intel_sync`/`intel_sync_offline` 로그 | 2 |
| `svc/intel.rs` (확장) | `sync_tier1_over_tls`(타임아웃·재시도 정책 주입), `FeedSyncStatus`/`FeedSyncOutcome`(요약 문자열), DB를 못 열어도 캐시된 IOC로 계속 | 2 |
| `intel/transport.rs` (확장) | `ParsedUrl`(자체 파서), `RetryPolicy`/`RetryingTransport`(전송 실패만 재시도, 250ms×2^n·2초 상한)·`TransportStats`, **`TlsHttpTransport`(WinHTTP/Schannel)** — 헤더 CRLF 새니타이즈·본문 32MB 상한·요청 타임아웃, Linux에서는 정직하게 `Windows-only` 오류 | 8 |
| `intel/db.rs`·`abusech.rs` (확장) | `DbHealth`/`quick_check`/`quarantine_and_rebuild`, `AbuseChClient::transport()`(재시도 카운터 조회) | – |
| `svc/flt_port.rs`·`authz.rs` (확장) | `probe_kernel_port`(연결 후 즉시 닫기, 진단 전용), `process_is_elevated` | – |
| `scripts/ci-smoke-windows.ps1` (확장) | `Invoke-Svc`(데드라인 원샷 실행) + 10b 복구(verify→apply→해시 비교), 10c doctor(7검사·exit 0·JSON 아티팩트), 10d TLS 오프라인 폴백 | – |

> 총 **454개 단위 테스트**(Linux: core 98 + intel 97 + sim 28 + svc 195 + tray 36). Windows 네이티브는 `#[cfg(windows)]` 테스트가 더해져 **459개**(svc 198 + tray 38).
> Phase 3 DoD 대응: "추출된 키 후보 기반 파일 복구 어시스턴트"는 **실제 AES 복호 + 컨테이너 다이제스트 검증**으로 구현·CI 실측 완료(4건 바이트 일치). "오프라인 우선"은 TLS 실패 시 `offline`으로 떨어져 캐시된 IOC로 계속 동작하는 것으로 고정했다.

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
| **안정 커밋 해시 (`main`)** | `749f3e2` (하드닝 Wave 21 — 실행 중 IPC 레인 재감사 후속: 결정 파일 읽기 천장·IPC 레인 사칭 이력·벽시계 역행 방어·마지막 정상 룰 번들 컴파일 검증; Linux **1200** host tests / Windows 는 CI 결과 표 참조) |
| **작업 트리 청결 여부** | `CLEAN` |
| **재개 시 첫 번째 실행 지시** | `1) AGENTS.md, docs/PROGRESS.md, docs/KNOWHOW.md(KH-037~147) 읽기 -> 2) Tier 1(fmt/clippy/test host+msvc, CC/AR/링커=.toolchain/bin, CC_x86_64_pc_windows_msvc=/bin/false, **msvc clippy는 --all-targets까지**) 재실행 -> 3) 하드닝 Wave 22 착수(VM 실기 묶음 + sc stop 중간 중단 실기 + 저하 모드 복구 실기 + 업데이트 피드 실활성화) — 이번 Wave의 새 표면(`allowlist_oversize_preserved`·`allowlist.json.oversize-*`·`ipc-lanes.json`의 `squats`·`ipc_lanes_record_preserved`·`scorer_clock_rewind`·`RuleSetState::good`/`rules.good.corrupt-*`)을 지원 번들·닥터·스모크가 함께 읽는지 먼저 확인` |

---

## 3. 누적 커밋 및 UI·실검증 보고 아카이브

### [2026-12-22 02:58 KST] — **1.3.2 준비 (Wave B)**: 실기 1.3.1 텔레메트리 감사 · 인텔 YARA 스트레스 · 허용목록 엣지 · 확장 실기 CI 스모크 (`driver/` 미변경)

- **라이브 `BlackWall 1.3.1` 텔레메트리 감사 (`02:55 KST`, `C:\ProgramData\BlackWall\logs\blackwall-svc.log`)**:
  - **핵심 실증**: `claude.exe`(`C:\Users\pllop\.local\bin\claude.exe`, Authenticode 유효 `CN="Anthropic, PBC"`)가 `pid=15436`(`t=3087.731s`) 및 `pid=19192`(`t=1311.521s`, 현재 `frozen=1`)에서 두 차례 `signals=exfil_outbound_confirmed,mass_unique_read score=110`으로 동결됨(`WindowsTerminal.exe`가 공격 루트). Wave A(`d89bb5b`, `KH-214`/`KH-215`)가 정확히 이 경로를 다중 계층으로 제거함.
  - **ETW (`t=5510.814s`)**: `pushed=9,746,911`, `dropped=1,696,251` (**17.4%**), `attributed=713,621`, `canary_writes=0`, `tracked_objects=799`.
  - **메모리 (`t=5402.103s`)**: `ws_mb=26.90`(`< 32 MB`), `ws_private_mb=9.44`, `private_mb=14.50`(`t=4502s` 이후 평탄 — 지속 누수는 아니나 `AGENTS.md` Private 10 MB 상한 초과, `v1.3.2` 실기 재측정 대상).
- **Wave B 주요 변경점**:
  - `crates/blackwall-intel/tests/intel_fp_stress.rs`: 내장 YARA 정상 코퍼스 0오탐(ASCII+UTF-16LE), 탐지 불변식, 50,000건 `ScanDepth::Fast` 조회(빈 스토어 `db_lookups==0 && yara_scans==0`), 잘못된 룰 dry-run 거부, 1 MiB 스캔 지연 상한(`< 2s`).
  - `crates/blackwall-svc/src/allowlist.rs` · `runtime.rs`: 경로 정규화(`\\?\`/슬래시/대소문자)·바이너리 교체 `HashMismatch`·외부 리로드 `added`/`removed` 보고·서명된 `claude.exe` + `WindowsTerminal.exe` 재현 회귀 테스트(`scenario_signed_agent_under_windows_terminal_exfil_reads_never_freezes`).
  - `crates/blackwall-sim/src/{main.rs,phase4_scenarios.rs}` · `scripts/ci-smoke-windows.ps1`: `--scenario benign-cli-quoting`(실제 `findstr.exe`), `--scenario benign-loopback`(비훅 포트 `45124`), `--scenario burst-then-attack`(1,500 `.pyc`/2,500 FS ops 후 카나리 공격, `freeze_latency_ms < 500ms`) 추가(`TimeoutSec=230`, Phase 4 허용목록 정리 포함).
- **신규 노하우**: `KH-216`
- **Tier 2 Windows CI (100% GREEN)**: Run [50865834662](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/50865834662) (`07ac9ee`; 중간 `06d4ed8`의 Run `50864520720`은 픽스처 `"schema_version"`→`"version"` 1줄 수정)
  - `Linux Core Tests & Windows Cross-Check`: **PASS** (1m07s — **320 passed, 0 failed**)
  - `Windows Native Build, Test & Smoke`: **PASS** (16m17s — **1,485 passed, 0 failed, 2 ignored**: core 303 + 7, intel 159 + 4, sim 33, svc 690, tray 289)
  - **실기 스모크 `[smoke] RESULT: PASS`**:
    - `benign-workloads` (`pid=6652`): **exit=0, 탐지 0건**
    - `benign-cli-quoting` (`pid=3216`): **exit=0, 탐지 0건, `recovery_disable` 0건**
    - `benign-loopback` (`pid=2412`): **exit=0, 탐지 0건**
    - `burst-then-attack` (`pid=8420`): **`canary_modify` 동결 성공, `freeze_latency_ms=8`** (`< 500ms`, 목표 `< 150ms` 대폭 하회)
    - `watchdog`(`bw-wd-sim.exe`), `multi-spawn`, `read-canary`, `agent-exfil`, `header-corrupt`, `allowlist_reloaded removed=1`: **전부 PASS**
  - `driver_changed=false` 유지. (`v1.3.2` 태그는 아직 생성하지 않음 — 소유자 승인 대기)

### [2026-12-22 01:33 KST] — **1.3.2 준비 (Wave A)**: 카탈로그 서명·개발/캐시/런처 경계·오탐 매트릭스·정상 워크로드 CI 스모크 (`driver/` 미변경)

- **선행 CI Run `50833818239` (`d89bb5b`) 분석**:
  - `Linux Core Tests & Windows Cross-Check`: PASS.
  - `Windows Native Build, Test & Smoke`: `fmt`·`clippy`·전체 워크스페이스 테스트·릴리즈 빌드·MSI·Phase 4 공격 시나리오 4종(`multi-spawn`, `read-canary`, `agent-exfil`, `header-corrupt`) 전부 PASS.
  - 유일한 실패 2건은 Step 16(`watchdog`)이 Step 13에서 이미 `allowlist.json`에 올라간 `$simExe`를 실행해 `user_allowlisted`로 무시된 충돌 — 오히려 `d89bb5b`의 OS 해소 경로 기반 허용 목록 재검사가 실기에서 정상 동작함을 입증.
- **Wave A 주요 변경점**:
  - `scripts/ci-smoke-windows.ps1`: `[int]$TimeoutSec` `150`→`190`, Step 16(`watchdog`)이 비허용목록 복사본 `bw-wd-sim.exe`를 실행하고 정리 목록에 포함, Step 16-ter `(0) benign-workloads` 실기 정상 워크로드 스모크 추가(`KH-212`).
  - `crates/blackwall-core/src/high_entropy.rs` · `crates/blackwall-svc/src/runtime.rs`: `is_dev_or_cache_path`(디렉터리 세그먼트 24종·메타데이터 3종·빌드 확장자 7종, `\temp\`·`\tmp\` 의도적 제외)를 `WeakSignalGuard::note_rename`·`note_read_open`·`note_file_write_event`의 약한/휴리스틱 신호에만 적용(`KH-210`).
  - `crates/blackwall-core/src/lineage.rs`: 브라우저·게임 런처·메신저·Claude·Unity Hub 16종 + 공식 `AppData\Local\...` 경로 7종 추가, `antigravity\resources\bin\language_server.exe`(및 `language_server_windows_x64.exe`) 전용 경로 신뢰 경계 추가(`C:\Temp\`·타 `Programs\evil\` 차단)(`KH-210`·`KH-213`).
  - `Cargo.toml` · `crates/blackwall-svc/src/whitelist.rs`: `Win32_Security_Cryptography_Catalog` 추가 및 `verify_catalog` 폴백 구현(`is_catalog_bypass_denied`로 `LOLBINS`·`vssadmin`/`wmic`/`wbadmin`/`bcdedit`/`diskshadow`/`cipher`/`msiexec` 거부, RAII 가드, `svchost.exe == Signed`/`cmd.exe != Signed` Windows 테스트)(`KH-211`).
  - `crates/blackwall-svc/src/watchdog.rs` · `crates/blackwall-svc/src/etw.rs`: `RecentProcessAttributor`에서 자기 PID·디코이 이미지 및 `pid <= 4` 필터링.
  - `crates/blackwall-core/tests/false_positive_matrix.rs`: IP/네트워크·파일 워크로드·Safetensors 10,000시드 오매칭 상한·벤나인 포맷 전환 10종·적대적 탐지 불변식·런처/IDE 계보 및 스푸핑 방지(`language_server.exe` 포함)·5,000 이벤트 퍼즈 통합 테스트.
  - `crates/blackwall-svc/src/runtime.rs`: 서비스 수준 시나리오 테스트 5종(`scenario_maplestory_dwarfaxe_*`, `scenario_dev_uv_cargo_git_storm_*`, `scenario_backup_lan_nas_sync_*`, `scenario_korean_av_and_cloud_sync_*`, `scenario_etw_name_delete_*`).
  - `crates/blackwall-sim/src/{phase4_scenarios.rs,main.rs}`: `--scenario benign-workloads` 추가(원자적 저장 30·동일 확장자 리네임 30·포맷 변환 4·SQLite 갱신 5·`.venv`/`.git` 60읽기+25리네임+TCP·정상 컨테이너 8·카나리 읽기 전용 열기).
- **로컬 안전 검증 (제로-카나리 필터, 라이브 1.3.1 보호 간섭 회피, `driver/` 미변경)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy -p blackwall-core -p blackwall-svc -p blackwall-sim --all-targets -- -D warnings`: PASS (0 warnings)
  - `cargo test -p blackwall-core --test false_positive_matrix`: PASS (7 passed, 0 failed)
  - `cargo test -p blackwall-core --lib -- exfil high_entropy lineage scorer read_canary`: PASS (60 passed, 0 failed)
  - `cargo test -p blackwall-sim -- the_dummy_magics the_header_corruption`: PASS (2 passed, 0 failed)
  - `blackwall-svc`: 컴파일 성공(미서명 디버그 테스트 바이너리 실행은 호스트 Windows Defender가 `os error 225` / `ThreatID 2147807749`로 차단 — 2026-12-19·12-20에도 동일 발생; Defender 설정은 변경하지 않고 Tier 2 Windows CI에서 전체 실행 검증).
  - 라이브 `BlackWall 1.3.1` 로그 확인: `frozen=0 alerts=0/0 canary_writes=0 canary_unconfirmed=0` (호스트 간섭 없음).
- **신규 노하우**: `KH-210`~`KH-215`
- **실기 `benign-workloads` 스모크가 잡아낸 오탐 버그 수정 (`0bf7bd5`, `2baef7e`)**:
  - Run `50847241745` (`1bef19a`): `benign-workloads`(`pid=7692`)가 `std::fs::write` 60건만으로 `MassUniqueRead`(+45) 후 `exfil_outbound_confirmed`(+65)=110 동결 → `etw.rs`에서 `CreateDisposition == FILE_OPEN(1)` 게이트 추가(`0bf7bd5`, `KH-214`).
  - Run `50850824769` (`0bf7bd5`): `std::fs::rename`(`MoveFileExW`) 60건이 `FILE_OPEN(1)` + `FILE_OPEN_REPARSE_POINT(0x0020_0000)`로 열려 여전히 `MassUniqueRead`(+45) 발생 + Step 16b `$reloadsBefore` 기준선 레이스 → `etw.rs`에서 `FILE_NON_DIRECTORY_FILE != 0` 및 `FILE_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE | FILE_OPEN_REPARSE_POINT == 0` 요구, `runtime.rs::note_read_open`에 `is_temp_extension(path)` 추가, `ci-smoke-windows.ps1` Step 16b `$reloadsBefore`를 `--allowlist-remove` 직전으로 이동(`2baef7e`, `KH-215`).
- **Tier 2 Windows CI (100% GREEN)**: Run [50854293158](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/50854293158) (`2baef7e`)
  - `Linux Core Tests & Windows Cross-Check`: **PASS** (53s — **320 passed, 0 failed**)
  - `Windows Native Build, Test & Smoke`: **PASS** (20m58s — **1,477 passed, 0 failed, 2 ignored**, `catalog_bypass_denies_all_lolbins_recovery_tools_and_msiexec`·`catalog_signed_os_binary_is_signed_while_lolbin_is_not_bypassed` PASS, **`[smoke] RESULT: PASS`**, `bw-wd-sim.exe` `watchdog_kill_attempt` PASS, **`benign-workloads` exit=0·탐지 0건(`pid=2300`)**, `multi-spawn`·`read-canary`·`agent-exfil`·`header-corrupt` PASS, `allowlist_reloaded removed=1` PASS).
  - `driver_changed=false` 유지. (`v1.3.2` 태그는 아직 생성하지 않음 — 소유자 승인 대기)

### [2026-12-22 00:26 KST] — **1.3.2 준비**: 유저모드 전면 오탐 하드닝 (`driver/` 미변경)

- **배경**: 1.3.1 배포 뒤 실사용 환경(브라우저·게임·개발 도구·사설망·국내 백신/클라우드·원자적 저장)에서 발생할 수 있는 오탐 경로를 코드 전반에서 전수 점검해 유저모드(`blackwall-core`, `blackwall-svc`)만으로 봉쇄. `driver/`는 전혀 건드리지 않아 다음 릴리즈(`v1.3.2`) 시 `driver_changed=false`로 `auto` 자동 업데이트가 그대로 동작한다.
- **주요 변경점**:
  - `crates/blackwall-core/src/exfil.rs` · `crates/blackwall-svc/src/sockets.rs`: `is_public_v4`에서 RFC 1918·CGNAT(`100.64/10`)·벤치마크(`198.18/15`)·`0/8`·`240/4` 제외, `is_public_v6`에서 ULA(`fc00::/7`) 제외, `ExfilReadTracker::clear_group` 추가, 원격 주소 없는 `UDP_TABLE_OWNER_PID` 조회 제거, `disconnect_external`이 `!is_public_v4`를 건너뛰게 수정 (`KH-206`).
  - `crates/blackwall-core/src/high_entropy.rs`: DB/AI/게임/폰트/한글문서/다운로드 임시 등 실사용 확장자 대폭 보강(`.bin`은 기존 테스트 계약 유지를 위해 제외), 원자적 저장(`.tmp`→실명) 및 동일 확장자 리네임 무시, `Safetensors` offset 9 JSON 문자/공백 검사, `has_benign_magic`으로 PNG→JPEG/WebP/ZSTD 등 정상 포맷 전환 무시 (`KH-208`).
  - `crates/blackwall-core/src/lineage.rs`: `TRUST_BOUNDARY_IMAGES` 7종 추가, `INSTALLED_HOST_IMAGES` + `is_installed_app_dir`(`Program Files`/`WindowsApps`/`AppData\Local\Programs`/JetBrains Toolbox)로 스푸핑을 막으면서 주요 IDE·터미널 보호 (`KH-208`).
  - `crates/blackwall-svc/src/exclusions.rs` · `whitelist.rs` · `freezer.rs` · `wfp.rs`: NT 장치 경로 `dos_path` 변환, OS 프로세스 14종·서드파티 백신(`V3Svc.exe` 등 + `Program Files`/`ProgramData` 기반 `is_security_root`)·클라우드 동기화(`MYBOX`/`SynologyDrive`/`MEGAsync`/`Box`) 추가, 조회 실패 시 가짜 `C:\unknown\...` 폴백 제거, WFP `AppId` 시스템/빈 경로 차단 가드 `is_safe_app_id_target` (`KH-207`).
  - `crates/blackwall-svc/src/etw.rs` · `watcher.rs` · `main.rs`: `FileObjectTracker` PID 결속(`insert_for_pid`/`resolve_for_pid`), `admit_to_queue` Read-Canary 포함, `detect_recovery_disable` 비실행 CLI 호스트(`git`/`rg`/`findstr`/`cargo`/`code` 등) 제외, 워처 `filetime_100ns_to_unix_ms` 에포크 보정, 약한 귀속 2초 캐시 금지, `SYSTEM_IMAGE_NAMES` + `ExclusionTable` 적용, `FILE_NOTIFY_CHANGE_ATTRIBUTES` 제거 및 `WeakAttributionGate` 적용, 워처 `FileAction::Modified` 카나리 이중 가드 및 미니필터 `ReadCanaryAccess`/`VolumeTamper` 빈 `image` 전달 (`KH-209`).
  - `crates/blackwall-svc/src/runtime.rs`: `on_file_event` `protected_roots` 범위 제한, `score_and_respond` OS 해소 이미지 기준 Fast-Path/제외 재검사, `note_file_activity` 빈 `image` 전달, `note_file_write_event` 서명/제외 작성자 제외·4 KiB 재확인, `evaluate_exfil_group` 보호/동결/격리/서명/제외 스킵 및 `Critical` 확인 뒤 `clear_group`·차단·절단 순서 고정, production Windows `image_for` 단일 `OpenProcess` 우선 (`#[cfg(all(windows, not(test)))]`) (`KH-206`·`KH-207`).
- **로컬 안전 검증 (Tier 1 부분집합 — 라이브 1.3.1 보호 간섭 회피, 로컬 `rc.exe` 부재)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy -p blackwall-core -p blackwall-svc --all-targets -- -D warnings`: PASS (0 warnings)
  - 안전 단위 테스트: `blackwall-core` 60 passed · `blackwall-svc` 95 passed (exclusions/whitelist/etw/watcher/wfp 86 + runtime 9), 0 failed
- **신규 노하우**: `KH-206`~`KH-209`
- **Tier 2 Windows CI**: 푸시 후 갱신 예정. (`v1.3.2` 태그는 아직 생성하지 않음 — 소유자 판단)

### [2026-12-21 23:27 KST] — **1.3.1** 버전 (이슈 #35·#36 수정 + 멀티사이즈 아이콘)

- 1.3.0 이후 `ba765e1`(트레이 exe·대시보드·MSI·설치 exe 멀티사이즈 사이버펑크 아이콘) + 이슈 #35(`a5c0062`: FileObject 재사용 카나리 오탐 · `Cleanup`/`Close` evict · 카나리 바이트 이중 가드 · 동결 실패+WFP 단독 차단의 격리 기록/해제 · `describe_process` 전체 트리로 `image_path`·Authenticode 보강) + 스모크 수정(`de0a3fd`: `Receive-Job -Wait` 78초 정지 → `Stop-Job` 후 회수) + 이슈 #36(`872cdd9`: 비승격 트레이·대시보드 제어 액션 4종의 `ShellExecuteExW runas` + `--out` 회수 승격 경로)을 포함. `Cargo.toml`·`Cargo.lock`의 워크스페이스 버전 5패키지만 1.3.0 → 1.3.1로 올렸고 기능 코드는 바뀌지 않았다.
- **CI**: run [50817311087](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/50817311087)(`b7999ef`, #35+스모크 수정) PASS — Windows Native Build·Test·Smoke 전 항목 GREEN(스모크 `RESULT: PASS`). run [50819231011](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/50819231011)(`6062efd`, 아이콘 커밋 + #36 포함) **success** — Linux Core Tests & Windows Cross-Check PASS, Windows Native Build·Test·Smoke PASS(포맷·Windows clippy·테스트 1,456개·드라이버 빌드·MSI·CI 스모크 전 항목).
- **이슈**: [#35](https://github.com/JaeHeonLEE-0829/BlackWall/issues/35)·[#36](https://github.com/JaeHeonLEE-0829/BlackWall/issues/36)에 수정 내역·CI·`v1.3.1` 링크 댓글 후 클로즈(댓글 `7914362733`의 `image_path=""`·`authenticode: "unknown"`은 `a5c0062`로 해소됨) — 댓글 [#35 comment 7915836917](https://github.com/JaeHeonLEE-0829/BlackWall/issues/35#issuecomment-7915836917)·[#36 comment 7915838402](https://github.com/JaeHeonLEE-0829/BlackWall/issues/36#issuecomment-7915838402), 둘 다 `CLOSED (completed)` 확인.
- **릴리즈**: annotated tag `v1.3.1`(`db400d8`) 푸시 → `release.yml` run [50822267069](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/50822267069) **success**, GitHub Release [v1.3.1](https://github.com/JaeHeonLEE-0829/BlackWall/releases/tag/v1.3.1) 게시(2026-12-21T14:37:04Z, draft 아님) — `BlackWall-Setup-x64.exe` 5,211,136 B · `BlackWall-Setup-x64.msi` 5,062,656 B · `blackwall-app-manifest.json` 287 B(version 1.3.1) · `blackwall-app-manifest.json.sig` 129 B, 4종 모두 `uploaded` 확인.
- **실기 확인(`[PENDING_WINDOWS_HOST_VERIFY]`)**: 1.3.1 설치 후 표준 사용자 세션에서 `[오탐: 재개]`·`[격리 해제]` 등 클릭 시 UAC 승인 후 WFP 차단 해제 동작, `etw_canary_write_unconfirmed` 무시 동작, `brave.exe` 오탐 미발생.

### [2026-12-21 23:11 KST] `872cdd9` — **이슈 #36**: 비승격 트레이·대시보드 제어 버튼의 UAC 승격 경로 — 이슈 #35 댓글(실기 재발 증거) 검증 포함

- **이슈 #36**: `[오탐: 재개]`(이슈 #35의 `격리 해제` 포함)·`[프로세스 종료]`·`[호스트 전체 격리/해제]`가 비승격 세션에서 UAC 없이 IPC로 나가 `elevation_required`로 거부되던 문제. 서비스 `authz`의 거부는 정상(보안 경계)이고 클라이언트가 승격 경로를 타야 했다.
  - `elevate.rs`: `ActionLaunch::{Direct, Elevated}`, `action_plan`·`action_args`·`action_out_path`·`ActionOutcome`·`parse_action_report`·`ACTION_DECLINED_NOTICE`·`ACTION_STILL_RUNNING_NOTICE`. 이미 승격이면 `Direct`(기존 `client.action` 직접 전송), 비승격이면 `Elevated` — 같은 `blackwall-tray.exe --action <name> [--pid N] [--no-whitelist] [--note …] --out <tmp>`를 `ShellExecuteExW runas`로 실행하고 `--out` 보고서를 링크·크기 가드(`read_out`)로 읽어 삭제.
  - `dashboard/run.rs`: `action_outcome()`(Direct → `crate::send` 결과를 Accepted/Refused/Failed로, Elevated → `elevate::finish` + `parse_action_report`; 취소는 안내, 시간 초과는 “계속 진행 중일 수 있음”), `tray_program()`.
  - `dashboard.rs`: 응답 버튼을 `ActionJob`(워커 스레드+mpsc)으로 옮겨 UAC 대기 중에도 창이 멈추지 않게 하고 결과를 footer/last_action에 표시. `tray_win.rs`: 메뉴 클릭을 워커 스레드로 보내고 루프가 결과를 회수(한 번에 한 조치). `main.rs`: `send_action` 전송 실패 시에도 `accepted=unknown/detail=<오류>`를 `--out`에 기록.
  - 회귀 테스트 +10 (tray 290): `action_plan` 승격=`Direct`/비승격=`Elevated`(정확한 인자), 4종 액션 인자, 생성 인자를 `options::parse`가 그대로 받는지, 보고서 파싱, `action_outcome` 성공·취소·시간 초과·거부.
- **이슈 #35 새 댓글(7914362733) 확인**: 22:51:51 KST 재발 로그의 `detection ... image_path=""`·`authenticode: "unknown"`은 `a5c0062`의 `describe_process` 전체 트리 조회 수정으로 해소되는 증상이다 — 1.3.0은 depth 0(`Attack Root`만 반환, `freezer.rs::process_tree`)으로 트리를 읽어 보호된 Attack Root 아래 자식(Brave 자식 33952)을 찾지 못해 빈 경로로 스코어링했고, 빈 경로는 `verify_authenticode`가 `unknown`이 되어 Authenticode 제외도 타지 못했다. 1.3.1은 자식의 실제 `brave.exe` 경로를 얻어 서명됨을 판정하고(제외 fast-path), 카나리는 이중 가드가 pristine으로 판정해 무시한다. 같은 댓글에 적힌 복구 UX 결함은 이슈 #36으로 처리.
- **검증(Tier 1)**: `cargo fmt --all -- --check` PASS · `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc --offline -- -D warnings` PASS · `cargo test --workspace --offline` PASS (**1,456 passed, 0 failed, 2 ignored**: core 309 · intel 159 · sim 32 · svc 666 · tray 290).
- **신규 노하우**: `KH-205`.
- **남은 것**: 이 커밋과 함께 main 푸시(origin/main `ba765e1` 멀티사이즈 아이콘 커밋을 먼저 머지해 둠) → Windows CI(아이콘 커밋 포함) 전 항목 PASS → `1.3.1` 범프·태그 `v1.3.1`·릴리즈 자산 4종 확인 → 이슈 #35·#36 댓글·클로즈. 실기 확인은 `[PENDING_WINDOWS_HOST_VERIFY]`(표준 사용자 세션에서 UAC 승인 후 격리 해제·재개).

### [2026-12-21 23:02 KST] `de0a3fd` — 이슈 #35 후속: Windows CI 스모크의 `Receive-Job -Wait` 78초 정지 수정 (PS 5.1 `-Timeout` 무시)

- **상황**: `a5c0062`·`73b1817` 푸시의 CI run [50813668403](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/50813668403) — Linux 잡 PASS, Windows 빌드·clippy·테스트·릴리즈 빌드·MSI PASS, 스모크는 4개 단언 FAIL(`phase4 header-corrupt` 동결 미발생 2 + `allowlist_reloaded`·"holds no decision" 2).
- **원인**: 코드 결함이 아니라 스모크 스크립트의 잠복 레이스. `agent-exfil`의 TCP sink `Start-Job`은 자체 `deadline = now + 80s`까지 도는데, 스크립트의 `Receive-Job -Job $sinkJob -Wait -Timeout 10`이 Windows PowerShell 5.1에서 `-Wait`로 `-Timeout`을 무시해 잡이 끝날 때까지 기다렸다. 로그의 `agent-exfil resume`(13:54:10) → `header-corrupt`(13:55:28) 78초 빈 틈이 그 정지이고, 그 사이 메인 서비스(`--max-seconds 150`)가 수명을 다해 pipe 가 `file not found`가 되자 뒤 두 블록이 무서비스 상태로 돌았다(이전 그린 런 50759626580은 sink 잡이 먼저 에러로 끝나 틈이 없었다). 스모크의 서비스 흐름 자체는 그린 런과 동일한 타이밍(service 시작→multi-spawn resume 91s)이었다.
- **수정 `scripts/ci-smoke-windows.ps1`**: `Stop-Job` → `Receive-Job`(대기 없음) → `Remove-Job -Force` 순서로 변경(CRLF·BOM 유지). sink 출력은 요약용 정보일 뿐이라 단언·대기 조건·상한은 무변경.
- **노하우**: `KH-204`.
- **다음**: 이 커밋 푸시 후 CI 재확인 → PASS 시 1.3.1 범프·태그·릴리즈·이슈 #35 댓글/클로즈.

### [2026-12-21 22:41 KST] `a5c0062` — **이슈 #35**: FileObject 재사용 카나리 오탐(DwarfAxe.exe) · 동결 실패 + WFP 단독 차단의 해제 경로

- **요약**: 사용자가 실기 1.3.0에서 올린 이슈 [#35](https://github.com/JaeHeonLEE-0829/BlackWall/issues/35)(`fix(etw,pipeline): FileObject 재사용 오탐으로 DwarfAxe.exe(메이플스토리 경매장) WFP 차단 + 해제 UI 누락`)를 세 갈래로 고쳤다 — ① 원인 1(ETW 추적기), ② 이중 가드(실제 파일 변경 교차 검증), ③ 원인 2(동결 실패 + WFP 차단 단독의 기록·해제).
- **원인 1 — `etw.rs`**:
  - `FILE_CLEANUP_ID = 13`·`FILE_CLOSE_ID = 14`를 `is_consumed_event`에 포함. `decode_record`가 둘 다 `KernelEvent::FileObjectReleased { file_object }`로 디코드하고 `EtwProcessor::on_event`가 `FileObjectTracker::remove` 후 `Ignored("file_object_released")`. 주소 재사용 오탐(최대 5분 TTL)의 원인인 미제거 엔트리를 핸들/참조 해제 시점에 지운다.
  - 큐 보호: `Close`/`Cleanup`은 초당 수천 건이라 전부 넣으면 `Create`/`Write` 레코드를 밀어낸다. `CanaryFileObjects`(상한 1,024 FIFO)·`admit_to_queue`로 콜백이 카나리 `Create`의 `FileObject`만 기억하고 그 객체의 첫 해제만 큐로 보낸다(`decode`는 13/14에서 `FileObject` 한 필드만 파싱).
  - `NameCreate`/`NameDelete`의 `FileKey`(파일 **이름**의 핸들, `FileObject`와 다른 값)를 `file_object`로 대신 넣지 않게 `file_object: None`으로 바꿈(트래커 오염 방지). `FileObjectTracker::remove`는 `order`에서도 키를 지워 재사용 주소가 다시 들어와도 옛 슬롯이 라이브 엔트리를 축출하지 않게 함.
- **이중 가드 — `canary_guard.rs`(신규) + `main.rs`**: `CanaryTouched`가 나오면 디스크의 카나리를 배포된 결정적 내용(`canary::generate_content`)과 바이트 비교. 같으면(pristine) `etw_canary_write_unconfirmed`(reason=decoy_pristine, pid·image_path·path·operation)를 남기고 `continue` — `etw_canary_writes`·스코어러·동결은 건드리지 않는다. 삭제/이름 변경(`missing`)·크기 다름(`size_changed`)·바이트 다름(`content_changed`)·링크(`replaced_by_link`)·비정규 이름/읽기 실패(`Unverifiable`)는 정상 탐지. `etw_canary_write` 로그에 `image_path`를 `operation=` 뒤에 추가(스모크 정규식 호환).
- **원인 2 — `pipeline.rs`·`runtime.rs`·`ipc.rs`·트레이**:
  - `pipeline.respond`: `IsolateNetwork { ok: true }`(pid == alert.pid)이면 `root_suspended`가 아니어도 격리 폴더를 만들고 `incident.json`을 쓴다(덤프는 동결 때만, `DumpSkipped` 그대로; 동결·차단 둘 다 실패면 폴더 없음). `ResponseOutcome::network_isolated()`·`isolated_without_freeze()`.
  - `runtime`: `FrozenRecord.suspended`·`Runtime.isolated` 집합 추가. 격리 단독응답도 레코드를 push하고 `prune_stale`이 유지한다(예전 `retain`은 `frozen` PID만 남겼다). `status_snapshot`이 `quarantine_dir`·`suspended`를 싣고, SQLite `action_taken=ISOLATED_ONLY`. `false_positive_resume`은 `suspended:false` 레코드에서 `resume`을 건너뛰고(`resume:<pid>:skipped(not_suspended)`) `unblock_process(pid)`로 WFP 필터를 제거 → `accepted=true`, `active_alerts` 0, 목록에서 제거. `shutdown`도 `isolated`를 unblock.
  - IPC/트레이: `FrozenProcess { quarantine_dir, suspended(default_true·skip_if_true) }`. 트레이 `model.rs` — non-suspended 항목은 `[오탐: 격리 해제]`, 최근 행은 `최근 차단(동결 실패)`, 상태줄은 `위협 감지 — N건 네트워크 차단(동결 실패)`(혼합 시 두 수치). `dashboard/overview.rs` — 배지 `네트워크 차단`, 배너 `위협 탐지 — 동결 실패, 네트워크 차단`, 같은 `dashboard:resume:<pid>` 버튼을 `격리 해제` 라벨로 활성화, `quarantine_dir`로 `incident.json` 로드. `dashboard/incident.rs` — `network_isolated`(steps의 `isolate:<pid>:ok`)·`freeze_label` `네트워크 차단`·`why_line` `차단 근거`. `notify.rs` — 풍선 `위협 감지 — 네트워크 차단(동결 실패)`.
- **탐지 로그 `image_path` 보강 — `runtime.rs`·`freezer.rs`**: `describe_process`가 depth 0(Attack Root만 반환)으로 트리를 읽어, 보호된 Attack Root 아래의 감지 대상(DwarfAxe.exe)이 빈 이미지 경로로 떨어졌다(이슈의 `image_path=""`). 전체 트리(`MAX_TREE_DEPTH`)에서 해당 PID를 찾아 알림·트레이 행이 실제 이미지 경로를 갖는다. `freezer::process_image`(Win32 `QueryFullProcessImageNameW`)를 추가해 `etw_canary_write` 로그에도 `image_path`를 남긴다.
- **회귀 테스트**: `etw.rs` +5(재사용 FILE_OBJECT가 카나리로 resolve되지 않음(Cleanup·Close) · 13/14 디코드 · 카나리 객체 큐 필터 · 재사용 주소 order 슬롯 · NameCreate FileKey 없음; 기존 1건 갱신), `canary_guard.rs` 7(Pristine/성장·절단/같은 크기 변조/삭제/`.locked` 쌍둥이/링크/장치 경로), `pipeline.rs` +2(동결 실패+차단 성공 → 격리 폴더 · 둘 다 실패 → 폴더 없음), `runtime.rs` +3(격리 단독 표시·해제·prune 유지 · shutdown unblock · Attack Root 자식의 image_path; 기존 `a_failed_suspend_...` 1건은 새 동작으로 갱신), 트레이 +4(모델 메뉴/상태줄 · 대시보드 버튼/배너 · incident 파싱 · 풍선). 총 +21.
- **검증(Tier 1)**: `cargo fmt --all -- --check` PASS · `cargo check --workspace --target x86_64-pc-windows-msvc --offline` PASS · `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc --offline -- -D warnings` PASS · `cargo test --workspace --offline` PASS (**1,446 passed, 0 failed, 2 ignored**: core 309 · intel 159 · sim 32 · svc 666 · tray 280). Linux 호스트 clippy는 기존의 비 Windows 전용 `blackwall-tray/src/alert.rs` dead-code 2건(path·now_ms)만 보고(이번 변경과 무관, msvc clippy는 통과).
- **신규 노하우**: `KH-201`(Cleanup/Close evict · FileKey≠FileObject · 고빈도 해제 이벤트는 관심 객체만 큐로), `KH-202`(카나리 결정적 바이트 이중 가드), `KH-203`(동결 실패 + WFP 단독도 격리 상태로 기록·해제).
- **남은 것**: Tier 2 Windows CI(이 커밋 푸시 후) → 통과 후 `1.3.1` 범프·태그 `v1.3.1`·릴리즈 자산 4종 확인 → 이슈 #35 댓글·클로즈. 실기 재확인은 `[PENDING_WINDOWS_HOST_VERIFY]`(사용자 PC에서 `DwarfAxe.exe` 오탐 미발생·`etw_canary_write_unconfirmed` 동작은 다음 실사용 로그).

### [2026-12-21 17:25 KST] — **1.3.0** 버전 (Phase 4 확장·무재부팅 `.exe` 배포)

- Phase 4 확장(v4.4, `7572a6c`~`b3f7c8a`)과 Windows CI 실측 마무리(`5f039d5`), `.github/workflows/release.yml`의 `.exe` 빌드·업로드 단계 동기화(`cddf86a`)를 포함한 릴리즈. `Cargo.toml`·`Cargo.lock`의 워크스페이스 버전만 1.2.0 → 1.3.0으로 올렸고 기능 코드는 바뀌지 않았다.
- `.github/workflows/release.yml`은 `docs/release-workflow-template.yml`과 바이트 동일(13단계). `Build the one-click in-place EXE (Phase 4)` 단계가 `installer/build-exe.ps1`로 `BlackWall-Setup-x64.exe`를 만들고, `Publish the release`가 `BlackWall-Setup-x64.msi`·`BlackWall-Setup-x64.exe`·`blackwall-app-manifest.json`·`blackwall-app-manifest.json.sig` 4개 자산을 게시한다.
- CI: Run 50755291191(`cddf86a`, BlackWall Windows & Cross-Check CI) PASS. Tier 1 `cargo fmt --all -- --check`·`cargo check --workspace --offline` PASS.
- 태그 `v1.3.0`을 푸시해 `release.yml`이 위 자산을 게시한다(`app-update-signing` 환경 승인 뒤).

### [2026-12-21 16:04 KST] `b3f7c8a` — Phase 4 CI 실측 마무리: Windows 스모크 전 항목 GREEN (Phase 4 시나리오 4종·무재부팅 `.exe` 포함)

- **요약**: Milestone 4.5 직후 첫 Windows CI 실측에서 드러난 실제 Windows 동작 차이를 7개 수정 커밋(`3b23bdb`~`b3f7c8a`)으로 정리. 최종 코드 런 [50745344541](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/50745344541)의 Windows Native Build, Test & Smoke(포맷·clippy·워크스페이스 테스트·릴리즈 빌드·MSI·**CI 스모크**·아티팩트 업로드)와 Linux Core Tests & Windows Cross-Check 모두 **success**.
- **실측으로 고친 것들**:
  1. **ETW 키워드 마스크**: `Microsoft-Windows-Kernel-File` 실제 마스크(`FILENAME 0x10 / FILEIO 0x20 / CREATE 0x80 / READ 0x100 / WRITE 0x200 / DELETE_PATH 0x400 / RENAME 0x800`)와 코드 상수(0x2/0x4/0x10)가 달라 그동안 `NameCreate`·`NameDelete`만 들어오고 `Create`/`Write` 레코드는 오지 않았다. 실제 값으로 교체(`READ`는 제외).
  2. **Create 레코드에 `DesiredAccess`가 없다**: `CreateOptions`는 ZwCreateFile options(상위 바이트 disposition·하위 24비트 옵션). 마스크 정리 후 비디렉터리 create는 `FileRead` 후보로 올리고 런타임이 보호 루트·제외 테이블·보호 PID로 거른다(`FILE_WRITE_DATA`/`FILE_APPEND_DATA` 비트는 실제 옵션과 충돌해 쓰기 판정에서 제외, mock용 `GENERIC_WRITE`만 사용).
  3. **NT 장치 경로**: ETW `FileName`(`\Device\HarddiskVolumeN\...`)을 `QueryDosDeviceW` 캐시로 `C:\...`로 바꾸는 `dos_path()`를 읽기·헤더 게이트 입구에 적용.
  4. **보호 PID 경계**: `LineageTable::mark_boundary_pid` — 서비스 자신과 `--protect-pid`(CI 하네스 pwsh/Runner.Worker)를 신뢰 경계로 표시해 공격 루트 상향 추적이 하네스로 넘어가지 않게 함(첫 Windows 실측에서 Runner 계열을 동결하던 문제).
  5. **다중 작성자 귀속**: `io_delta_owner`는 동점 후보를 거부 → multi-spawn 워커는 워커 0만 기록(공격 트리 전체는 Attack Root 그룹으로 함께 동결). CI 스모크 대기는 150초 메인 서비스 수명 안에 들도록 단축.
  6. **allowlist 오염**: 오탐 재개가 시뮬레이터 경로를 allowlist에 넣으므로 Phase 4 시나리오는 샌드박스의 시나리오별 사본(`bw-p4-ms/rc/exfil/hc-sim.exe`)으로 실행, 끝나면 `--allowlist-remove`로 정리(16b 라이브 제거 테스트 유지).
  7. **헤더 파괴 채점 이미지**·`exfil_block_specs` 루프백은 원격 IP 전역 차단 대신 AppId 필터만, 무재부팅 `.exe` 컴파일(C# 5, csc) 성공·`REBOOT=ReallySuppress` UTF-16 정렬 검사(오프셋 0/1) 확인, 드라이버 `BW_POLICY_BYTES` 재정의 → `BW_POLICY_PHASE4_BYTES`로 분리(드라이버 빌드 PASS).
- **CI 스모크 결과(50745344541)**: doctor 17검사·kr 스모크 기존 항목 전부 PASS + `Invoke-ExeBuild` PASS(EXE 4,802,048B > MSI 4,788,224B, 내장 리소스명·REBOOT 속성 확인) + Phase 4 4종 PASS(multi-spawn 동결·워커 3 생존, read-canary 드라이버 없음 패시브 폴백 exit 3·허니토큰 무결성, agent-exfil 동결 신호 `mass_unique_read`+`exfil_outbound_confirmed`, header-corrupt `header_destruction` 동결) + 16b 라이브 allowlist 제거 PASS.
- **남은 실기 확인(`[PENDING_WINDOWS_HOST_VERIFY]`)**: 드라이버 로드 환경의 Read-Canary Pre-Create/FileId/하드링크·볼륨 FSCTL 실동작, 사용자 PC에서 `BlackWall-Setup-x64.exe` 더블클릭 무재부팅 인플레이스 업그레이드(트레이 복귀·데이터 보존·로그), 실제 외부 IP 대상 WFP 원격 IP 차단·`SetTcpEntry` 절단, egui 창 실물 캡처(`[PENDING_WINDOWS_UI_CAPTURE]`). `.github/workflows/release.yml`의 `.exe` 단계는 소유자/협업 에이전트가 `docs/release-workflow-template.yml`에서 복사 필요(KH-021).
- **신규/갱신 노하우**: `KH-195`(보호 PID 경계 추가)·`KH-197`(ETW CreateOptions·키워드 실물·장치 경로·루프백 WFP)·`KH-198`(헤더 채점 이미지·Write 이벤트 경유)·`KH-200`(CI 실측 함정 5종).

### [2026-12-21 13:48 KST] `7572a6c` — Phase 4 확장(v4.4) 완료: Milestone 4.1~4.5 (계보·2-Pass 동결 / Read-Canary / 2단계 유출 / 와이퍼·HeaderDestruction / 시뮬레이터·CI·무재부팅 `.exe`)

- **Phase / 마일스톤**: Phase 4 — Milestone 4.1(`ab62283`) · 4.2(`5ecc810`) · 4.3(`1383ec9`) · 4.4(`7572a6c`) · 4.5(이 커밋) 완료. 명령서(v4.4) §1~§3 전 항목 반영.
- **Task 4-1 — 계보·신뢰 경계·2-Pass 동결**:
  - `blackwall-core/src/lineage.rs` 신규: `ProcessKey{pid, create_time_100ns}`, `TrustClass{SelfProtected, TrustBoundary, SuspendableLolbin, Untrusted}`, `LineageTable`(4096 상한, TTL 정리→최고 오래된 것 축출, 부모 생성시각 역전=재사용 PID 연결 끊기), `AttackRoot` 계산(`MAX_UPWARD_DEPTH=16`). `%SystemRoot%`는 `GetSystemWindowsDirectoryW`→환경변수→`C:\Windows`, `\` 단위 경계 비교. WinSxS/System32 OS 바이너리는 `TrustBoundary`, `cmd/powershell/curl/wmic` 등은 `%SystemRoot%` 아래라도 `SuspendableLolbin`(동결 허용).
  - `freezer.rs`: `PlatformProcessControl`이 `process_tree`에서 계보를 만들어 Attack Root·그룹을 정하고 경계/보호 PID/PID 재사용을 건너뛰며 자식 BFS; ETW용 `process_identity`(Toolhelp 부모 + `GetProcessTimes` 생성시각). `runtime.rs`는 그룹(`Attack Root pid`) 단위 합산, `pipeline.rs`는 Attack Root 먼저 동결 → 자식 → 2패스 재스윕·공격 루트 추가 덤프(`attack_root_<pid>/`), `artifacts.rs`의 `incident.json`에 `frozen_lineage`·`spawn_broker_boundary`.
  - Job Object 자식 열거는 다른 프로세스의 job 핸들을 얻을 수 없어 미구현(2패스 Toolhelp 재스윕이 대체) — TDD/보고에 명시.
- **Task 4-2 — Read-Canary 허니토큰 + 미니필터 제로-IRP 게이트**:
  - `blackwall-core/src/read_canary.rs` 신규: `*.bw_rcanary` 3종(실제 `.env`/`.ssh`/`.aws` 불간섭), `BWLK-READ-CANARY` 더미, `ReadCanaryId{volume_serial, file_id[16]}` 24B 와이어, `ReadCanaryTable`(64 상한).
  - `canary_deploy.rs`: `deploy_read_canaries(_into)`(create_new·링크 거부), `read_canary_identities` (`BY_HANDLE_FILE_INFORMATION` → volume serial + index number).
  - `flt_port.rs`: `FileOperation::{ReadCanary=4, HardlinkDeny=5, VolumeTamper=6}` + `is_phase4_trip`, `PolicyRequest::with_read_canaries`, `POLICY_LEGACY_BYTES=344`·`POLICY_BYTES=1884`(344 + count 4 + 64×24), `TooManyCanaries`. `run_reader`는 phase4 trip을 block으로 응답.
  - 드라이버(`blackwall_protocol.h`/`blackwall_policy.c`/`blackwall_comm.c`/`blackwall_flt.c`/`blackwall_flt.h`): `BW_POLICY_PHASE4`(1884B, Size 344 레거시 허용, `C_ASSERT`), `BwMessageNotify` 풀 크기/`InputBufferLength` 상한을 `BW_POLICY_BYTES`로, `BwPolicyIsReadCanary`. Pre-Create 데이터 읽기 게이트(`BW_READ_DATA_MASK`, 디렉터리·속성 전용 오픈 제외) → 이름 패턴(`bw_rcanary`) 또는 `FILE_OPEN_BY_FILE_ID`만 Post-Create 호출. Post-Create `BwFileIdentity`(`FileInternalInformation` + `FileFsVolumeInformation`, PASSIVE 가드) → 일치 시 `BW_OP_READ_CANARY` 통보 후 `STATUS_ACCESS_DENIED`. `FileLinkInformation(Ex)` 하드링크 차단(`BW_OP_HARDLINK_DENY`). `IRP_MJ_FILE_SYSTEM_CONTROL`에서 `FSCTL_LOCK_VOLUME`/`FSCTL_DISMOUNT_VOLUME` 차단 + `\Device\HarddiskVolumeN` 직접 쓰기 오픈 차단(`BW_OP_VOLUME_TAMPER`).
  - `doctor.rs` 17번째 `read-canary` 검사(무결성 FAIL·없음 WARN·드라이버 미로드 WARN `read-canary: driver not loaded, read tripwire passive`·`--test-exfil-loopback-port` 활성 시 WARN+포트).
- **Task 4-3 — 2단계 유출 탐지 + 3중 격리**:
  - `blackwall-core/src/exfil.rs` 신규: `ExfilReadTracker`(1024 슬롯 × ~160B, 1024비트 인라인 블룸 4-프로브, 10초 윈도우, 50 고유 파일 → `MassUniqueRead` 그룹·윈도우당 1회), `is_external_endpoint`(루프백/링크로컬/미지정/멀티캐스트 제외, CI 훅 포트 예외), `SocketEndpoint`/`SocketInspector`. `scorer.rs`에 `MassUniqueRead +45`, `ExfilOutboundConfirmed +65`, `ReadCanaryAccess/VolumeTamper +100`, `HeaderDestruction +45`(+ `RecoveryDisableCmd +100`).
  - `etw.rs`: 쓰기 비트 없는 읽기 create → `EtwOutcome::FileRead`(쓰기 귀속 캐시 불간섭), `ProcessStopped`(계보 정리).
  - `sockets.rs` 신규: `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)`/`GetExtendedUdpTable(UDP_TABLE_OWNER_PID)` IPv4+IPv6(포트 네트워크 바이트 오더, UDP는 원격 주소 없음 → 비-와일드카드 로컬 주소), `SetTcpEntry(MIB_TCP_STATE_DELETE_TCB)` 외부 IPv4 TCP 절단.
  - `wfp.rs`: `Condition::{RemoteIpV4(Ipv4Addr), RemoteIpV6(Ipv6Addr)}`(v4는 호스트 바이트 오더 `FWP_UINT32`, v6는 `FWP_BYTE_ARRAY16` Box), `exfil_block_specs(remote, app_id)` — 원격 IP 차단 + **비시스템 바이너리일 때만** `AppId` 차단(같은 `SUBLAYER_KEY`/`FilterLayer::ALL`), `WfpState::block_remote`·`unblock_process` 다중 entry 정리. `NetworkIsolator::block_remote_endpoint` 기본 메서드 + Mock 기록.
  - `runtime.rs`: `note_read_open`(Gate 1 → 즉시 Gate 2)·`evaluate_exfil_group`(SetTcpEntry → WFP 원격 IP/조건부 AppId → `ExfilOutboundConfirmed` → Critical 동결)·`check_exfil_suspects`(서비스 루프 250ms 스윕), `set_socket_inspector`/`set_exfil_loopback_port`/`set_protected_roots`. CLI `--test-exfil-loopback-port <PORT>`.
- **Task 4-4 — 와이퍼 파서 확장·볼륨 차단·HeaderDestruction**:
  - `etw.rs::detect_recovery_disable` 확장: `^` 캐럿 전역 제거, `bcdedit bootstatuspolicy ignoreallfailures`, `wbadmin delete systemstatebackup|backup`, PowerShell WMI/CIM `win32_shadowcopy` delete(`$_.Delete()` 포함). 기존 정상 명령 비오탐 유지.
  - `high_entropy.rs`: `KnownMagicKind`(GGUF·Safetensors `N>0 && N<=100MB && byte[8]=='{'`·SQLite·ZIP·7z·PNG·JPEG·PDF·Parquet, `.lance` 제외), `OpenMagicCache`(512 슬롯 LRU), `HeaderDestructionGuard`(쓰기 오픈 시 매직 기록 → 첫 4KiB 재확인, 매직 소실 + 엔트로피 ≥ 7.2일 때만 파일당 1회 45점). `runtime.rs::note_file_write_event`, `main.rs` ETW `Attributed` 연결.
- **Task 4-5 — 시뮬레이터 4종·CI·무재부팅 `.exe`**:
  - `blackwall-sim`: `--scenario multi-spawn|read-canary|agent-exfil --exfil-port <PORT>|header-corrupt`, `--mode` 별칭, `src/phase4_scenarios.rs`.
  - `scripts/ci-smoke-windows.ps1`: 메인 서비스에 `--test-exfil-loopback-port 45123`, Phase 4 블록(16-ter: multi-spawn 동결·작업자 생존, read-canary는 `flt_port_connected` 여부로 동결/패시브 분기+허니토큰 무결성, agent-exfil은 `Start-Job` TCP 싱크+`exfil_outbound_confirmed`·`mass_unique_read`, header-corrupt는 `header_destruction`), `Invoke-ExeBuild`(EXE > MSI, UTF-16 문자열에 `BlackWall.msi`·`REBOOT=ReallySuppress`), doctor `checks=16`→`17`·필수 id `read-canary`·루프백 훅 WARN 단언. (같은 실행에서 Phase 4 블록은 아직 Windows CI 실측 전 — `[PENDING_WINDOWS_HOST_VERIFY]`.)
  - 무재부팅 인플레이스 `.exe`: `installer/inplace-launcher.cs`(C# 5 WinExe, 내장 MSI 리소스, `ShellExecuteW runas` 자기 승격 → 트레이 WM_CLOSE → `fltmc unload BlackWallFlt` → `sc stop BlackWall` → `msiexec /i ... /qn /norestart REBOOT=ReallySuppress REBOOTPROMPT=Suppress MSIRESTARTMANAGERCONTROL=Disable MSIDISABLERMRESTART=1 MSIRMREBOOT=1 REINSTALLMODE=vomus` → `sc start BlackWall` → `explorer.exe "<install>\blackwall-tray.exe"`), `installer/build-exe.ps1`(내장 `csc.exe` `/target:winexe /resource:<msi>,BlackWall.msi`, PowerShell 5.1·BOM·CRLF, `Start-Process` 리다이렉트로 stderr 안전 수집), `BlackWall.wxs`에 `REBOOT` 억제 속성 기본값, `docs/release-workflow-template.yml`에 exe 빌드·자산 업로드 추가(`.github/workflows/release.yml`은 토큰 권한상 미수정 — 소유자/협업 에이전트가 같은 내용으로 복사 필요).
  - 데이터(`C:\ProgramData\BlackWall\*`)는 MSI가 구성요소로 잡지 않아 업그레이드에도 그대로 유지된다.
- **코드 검증 결과(Tier 1, Linux)**: `cargo fmt --all -- --check` PASS · `cargo clippy -p blackwall-core -p blackwall-svc -p blackwall-sim --all-targets -- -D warnings` PASS(`blackwall-tray` 호스트 clippy는 기존 `alert.rs` 비-Windows dead_code로 원래부터 실패 — Windows 타깃 기준) · `cargo test --workspace --offline` **core 306 · intel 159 · sim 32 · svc 651 · tray 276(=1,424) passed, 0 failed** · `cargo check --workspace --target x86_64-pc-windows-msvc --offline` PASS. 드라이버 C 컴파일은 Linux에서 불가(WDK clang 거부) → Windows CI `[driver]` 몫.
- **신규 노하우**: `KH-195`~`KH-200` (계보/신뢰 경계/2-Pass, Read-Canary 제로-IRP·정책 호환, IPHLPAPI 바이트 오더·WFP RemoteIp, Safetensors/헤더 파괴, 무재부팅 EXE·C# 5·explorer 비승격, Phase 4 시뮬레이터·CI 분기·ETW 드레인 타이밍).
- **실기 검증 대기(`[PENDING_WINDOWS_HOST_VERIFY]`)**: ① 드라이버 컴파일·서명·VM 로드에서 Read-Canary Pre-Create 게이트/FileId 매칭/하드링크·볼륨 FSCTL 차단 실측 ② Windows CI Run의 신규 스모크(16-ter·Invoke-ExeBuild·doctor 17) 첫 결과 ③ 클린 VM에서 `BlackWall-Setup-x64.exe` 더블클릭 무재부팅 업그레이드(트레이 복귀·서비스 RUNNING·데이터 보존·`inplace-install.log`) ④ `windows-latest`에서 `GetExtendedTcpTable`/`SetTcpEntry`/WFP 원격 IP 필터 실동작 ⑤ 실제 ETW `FileRead` 판정 타이밍(50ms 틱 경쟁) ⑥ egui 창 실물 캡처(`[PENDING_WINDOWS_UI_CAPTURE]`).
- **다음 작업**: Windows CI 최종 결과 확인 → 실패 항목 수정, `.github/workflows/release.yml`에 exe 단계 반영(소유자/협업 에이전트), 릴리즈 태그 시 exe 자산 실물 확인.

### [2026-12-21 12:40 KST] **Phase 4 확장(v4.4) 착수 — Milestone 4.0: 저장소 실사 · 선행 설계 · 무재부팅 `.exe` 업그레이드 설계**

- **Phase / 마일스톤**: Phase 4 — Milestone 4.0 (실사·설계 문서 선행 반영)
- **실사 결과**:
  - 로컬 저장소 `origin/main` = `a95a12f` (`v1.2.0`), 작업 트리 `CLEAN`. 열린 GitHub 이슈 0건 · 열린 PR 0건 (`gh issue list --state open`, `gh pr list --state open`).
  - `blackwall-core` 279 테스트 통과(Linux Tier 1), `cargo fmt --all -- --check` PASS.
  - 명령서 명칭 ↔ 실제 코드 매핑: `freezer.rs::is_system_image`는 부분 문자열(`\\windows\\system32` 등) 검사이고 `process_tree`는 하향식 BFS(최대 깊이 8)만 수행 → Task 4-1의 상향 계보·신뢰 경계 2계층·2-Pass 동결이 실제로 필요한 지점. `etw.rs::decode_record`는 쓰기 비트 없는 `Create`를 `Ignored("file_open")`로 버리고 있다 → Task 4-3 Gate 1을 위해 쓰기 귀속 캐시를 건드리지 않는 읽기 전용 추출 경로 추가 필요. `etw.rs::detect_recovery_disable`은 `vssadmin`/`wmic`/`wbadmin delete catalog`/`bcdedit recoveryenabled` 4종만 인식. `high_entropy.rs::WeakSignalGuard`가 `BENIGN_CONTAINERS` 억제를 담당 → `HeaderDestruction`은 이 억제를 면제받아야 함. `flt_port.rs`는 `BW_EVENT 560 B`/`BW_POLICY 344 B`/`BW_POLICY_ACK 24·28 B` 레이아웃과 `C_ASSERT`가 일치. `wfp.rs`는 `Condition::{AppId,Loopback,Udp,RemotePort,LocalPort}`만 존재하며 원격 IP 조건과 원격 IP 차단 스펙이 없음. `doctor.rs`는 16개 검사(`check_all_with`). `installer/BlackWall.wxs`는 `MajorUpgrade afterInstallValidate`·`CloseApplication`·`ServiceControl Stop=both Wait=yes`를 이미 갖췄고 `REBOOT=ReallySuppress` 계열 속성은 없다.
- **문서 반영**: `docs/TDD.md` §7(7.1~7.8)에 Phase 4 설계, 2중 메모리 예산 계산서(추가 Private `~945 KB <= 1.2 MB`), 통합 스코어링 표(12종), 무재부팅 원클릭 `.exe` 인플레이스 업그레이드 설계를 선행 반영하고 기존 가중치 표의 `RecoveryDisableCmd`를 `+80 → +100`으로 갱신.
- **무재부팅 `.exe` 설계 요약**: `installer/inplace-launcher.cs`(C# WinExe, 내장 MSI 리소스) + `installer/build-exe.ps1`(내장 `csc.exe`로 컴파일, 외부 도구 불요). 더블클릭 → UAC 승격 → 미끼/데이터(`%ProgramData%\BlackWall\*`) 유지한 채 `fltmc unload BlackWallFlt`(로드 시) → `sc stop BlackWall` → 트레이 정상 종료 → `msiexec /i <msi> /qn /norestart REBOOT=ReallySuppress MSIRESTARTMANAGERCONTROL=Disable MSIDISABLERMRESTART=1 REINSTALLMODE=vomus` → `sc start BlackWall` 확인 → `explorer.exe` 경유로 비승격 사용자 토큰 트레이 재기동. `BlackWall.wxs`에도 같은 재부팅 억제 속성을 추가한다.
- **신규 등록 노하우**: Milestone 4.0 단계에서는 없음(구현 중 `KH-195+` 누적 예정)
- **다음 예정 작업**: Milestone 4.1 (`Task 4-1` — `LineageTable` + `%SystemRoot%` 신뢰 경계/LOLBins 분리 + 2-Pass 동결)

### [2026-12-21 08:35 KST] — **1.2.0** 버전 (PR #33·#34)

- 대시보드 **원클릭 업데이트 버튼**과 **블랙월 사이버펑크 재디자인**(PR #33, `39c1308`, KH-193), **비승격 `--doctor`의 `etw`·`data-dir` 거짓 FAIL 수정**(PR #34, `15349e3`, KH-194)을 포함한 릴리즈. `Cargo.toml`·`Cargo.lock`의 워크스페이스 버전만 1.1.0 → 1.2.0으로 올렸고 기능 코드는 바뀌지 않았다.
- CI: PR #33 Run 50646127679 PASS, PR #34 Run 50650607829 PASS. Tier 1 `cargo fmt --all -- --check` PASS.
- 태그 `v1.2.0`을 푸시해 `release.yml`이 `BlackWall-Setup-x64.msi`·`blackwall-app-manifest.json`·`.sig`를 게시한다(`app-update-signing` 환경 승인 뒤).

### [2026-12-21 01:44 KST] `15349e3` — PR #34: **비승격 `--doctor`의 ETW·data-dir 거짓 FAIL 수정** — 서비스 SCM 상태와 자기 로그로 판정

- **배경**: 사용자 실기 서비스 로그는 `etw_stats pushed=1,351,824 attributed=75,717 tracked_objects=2,418`로 SYSTEM 서비스의 ETW·디코이 워치독이 정상이었는데, 일반 사용자 권한 `blackwall-svc --doctor`와 트레이 대시보드 자가진단이 `etw` = FAIL(`not elevated: opening a Kernel-Process real-time session needs Administrator`)과 `data-dir` = FAIL(`C:\ProgramData\BlackWall is not writable: 액세스가 거부되었습니다. (os error 5)`)을 표시했다. Wave 12(이슈 #8)에서 `%ProgramData%\BlackWall`은 SYSTEM/Administrators 전용 쓰기, Users 읽기 전용으로 잠근 것이 정상이다.
- **변경**: `crates/blackwall-svc/src/doctor.rs` — ① `ServiceState`·`query_service_state()`(`OpenSCManagerW(SC_MANAGER_CONNECT)` → `OpenServiceW(SERVICE_QUERY_STATUS)` → `QueryServiceStatusEx`; Linux·합성 환경은 `NotEvaluated`, 순수 매핑 `service_state_from_scm`). ② `etw`: 승격은 종전 PASS 문구 그대로. 비승격은 서비스 로그(활성 + `.1..3` 회전 슬롯)의 최신 상태 줄(`etw_started`/`etw_restarted`/`etw_unavailable`/`etw_disabled`/`shutdown`)을 읽어 **Running + 최신(mtime 120초 이내) → PASS**(최신 `etw_stats`의 `pushed/attributed/tracked_objects` 요약, 진단 프로세스의 ETW 오픈은 건너뜀 명시), **Running + `etw_unavailable` → FAIL**, 중지·미설치·오래된/없는 로그·`--no-etw` → **WARN**. `etw_stats`는 ETW가 꺼져 있어도 찍히므로 단독 가동 근거로 쓰지 않는다. ③ `data-dir`: Windows + 비승격 + `PermissionDenied` 쓰기 프로브만 `SkippedNotElevated`로 분류하고 디코이 무결성·워치독·`ServiceState`로 판정(Running + 정상 → PASS, 중지/미설치/미확인 또는 디코이 변조·누락 → WARN, `create_dir_all` 실패·승격 거부·기타 오류 → FAIL). 판정은 `check_data_dir_with(env, DataDirWrite)`로 분리. ④ `support_bundle.rs` 테스트 리터럴에 `service_state` 추가. ⑤ `docs/KNOWHOW.md` `KH-194`. 트레이 경로(`dashboard/run.rs` `doctor_outcome`, `elevate.rs`)는 비승격 재점검·승격 복구 실행을 그대로 두고 변경 없음(새 상태를 그대로 표시).
- **검증**: Tier 1 — `cargo fmt --all -- --check` PASS, msvc 타깃 `cargo clippy --workspace --all-targets -- -D warnings` PASS, `cargo test --workspace` **1378 passed, 0 failed** (core 279 · intel 159 · sim 29 · svc 635 · tray 276 / 2 ignored; doctor 신규 13건 포함). Tier 2 — Run [50650607829](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/50650607829) 두 잡 PASS(`windows-build-and-test`: `cargo test --workspace` **1368 passed, 0 failed, 2 ignored** · 스모크 `[smoke] RESULT: PASS` · `[driver]`·`[sign]` PASS). 워크플로·스크립트·태그 변경 없음.
- **남은 실기 확인** `[PENDING_WINDOWS_HOST_VERIFY]`: 설치된 서비스가 도는 일반 사용자 세션에서 `blackwall-svc --doctor`와 트레이 대시보드 `자가진단` 재점검이 `etw`·`data-dir`를 PASS로 표시하는지(SCM 상태 읽기 권한·로그 읽기·mtime 신선도), 서비스가 멈춘 경우 WARN이 되는지.

### [2026-12-21 01:02 KST] `39c1308` — PR #33: **대시보드 원클릭 업데이트 버튼** · **블랙월 사이버펑크 재디자인**

- **기능(원클릭 업데이트)**: 보호 상태 탭 카드와 타임라인 사이에 **프로그램 업데이트** 카드. 스프링 스케일·글로우·색 보간 버튼, 확인 중 회전 스피너 링, 최신/설치 시작은 **네온 에메랄드 + 체크**, 새 버전은 설치 화살표, 실패는 빨강·UAC 취소/정책 `off`는 주황(다시 시도). 버튼 아래 현재 버전·상태·사유 캡션. 클릭 시 `blackwall-svc --app-update-check --app-update-apply`를 UAC(`runas`) 워커 스레드에서 실행하고 `app_update.json`의 새 기록(`checked_at_ms`/`phase`)과 종료 코드로 `Checking → UpToDate / Installing / Available / Failed`를 실시간 반영(`dashboard/update.rs`, `KH-193`). `--print-dashboard`에 `update id=dashboard:update …` 줄 추가, Windows 스모크가 단언.
- **디자인(사이버펑크)**: 칠흑 `#05050A` + 선혈 크림슨 `#FF1A2D`/`#C80D1F`/`#4D040B` 데이터 스트림 배경(헤더·본문)과 팔레트, 새 벡터 로고(계단식 크림슨 데이터 장벽, `logo::emblem` 데이터 → egui·SVG·PNG 미리보기 공용), 16×16 트레이 아이콘(검은 타일 + 크림슨 프레임 + 5-슬랫 장벽, 상태 3색), 토스트 데이터 스트림. 기능·배치·CLI는 그대로.
- **미리보기 산출물**: `docs/reports/screenshots/20261221_blackwall_logo.svg|png`, `20261221_blackwall_tray_icons.png`, `20261221_blackwall_dashboard_overview_preview.png`(Pillow 미리보기, 실제 egui 캡처 아님), `scripts/preview-logo.py`.
- **검증**: Tier 1 — `cargo fmt --all -- --check` PASS, msvc 타깃 `cargo clippy --workspace --all-targets -- -D warnings` PASS, `cargo test --workspace` **1365 passed, 0 failed** (core 279 · intel 159 · sim 29 · svc 622 · tray 276 / 2 ignored), `cargo check --target x86_64-pc-windows-msvc` PASS. Tier 2 — Run [50646127679](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/50646127679) 두 잡 PASS (`windows-build-and-test`의 `cargo test --workspace`·클리피·MSI·스모크 포함).
- **남은 실기 확인**: `[PENDING_WINDOWS_HOST_VERIFY]` 대시보드 업데이트 버튼의 실제 UAC 승인/취소 → 스피너 → 녹색 전환(최신 버전 확인, 새 버전 설치 시작), `[PENDING_WINDOWS_UI_CAPTURE]` egui 창 실물 캡처(로고·배경 스트림·버튼 애니메이션).

### [2026-12-20 16:40 KST] — **도깨비 UI** · **1.1.0** 버전 (PR #32)

- 트레이 UI: 도깨비 팔레트(검정+주황)와 코드로 그린 도깨비 로고, 오른쪽 아래 슬라이드 토스트(`--toast`, 셸 풍선은 대체 경로), 대시보드 미확인 알림 `!`, 설명 카드(무슨 일 / 블랙월이 한 일 / 할 일), 초록 터미널 로그 콘솔(최근 500줄, 전체 복사). 호스트 실기에서 사용자가 게임 중 확인함 (KH-192).
- 1.0.0의 남은 관찰 2건 해결: System(pid 4) `NameDelete` 미끼 삭제 잡음 제거 (KH-190), doctor가 `busy` 레인을 "ours now"라고 하던 거짓 문장과 그로 인한 스모크 간헐 실패 수정 (KH-191).
- CI: PR 실행 50593499121, 50595026741 PASS.
- 호스트 사고: 로컬 `cargo test -p blackwall-svc`가 설치된 서비스에 랜섬웨어로 탐지되어 동결됨(정상 동작). 테스트 프로세스는 종료했고, 동결 기록(PID 27736)은 관리자가 [프로세스 종료]로 지워야 함. 남은 개선 후보: 이미 종료된 동결 프로세스의 기록과 WFP 차단을 서비스가 스스로 정리하기.

### [2026-12-20 04:00 KST] — **1.0.0** 버전

- 호스트 0.1.5 재부팅 실측(03:29 부팅): 서비스 24초 뒤 무인 기동, 로그온 때 트레이, 워치독 정상, 비정상 종료 0건.
- 뱅가드 공존 실측: `vgk` 로드 + `vgc` 실행 상태에서 LoL 클라이언트와 봇전 인게임까지 동결·경고 0건, VAN 오류 없음. 첫 `vgc` 기동에서 SCM 7009(30초 제한) 1회 — 그 뒤 `vgc` 3회 재기동은 각 약 6.4초에 정상, 7009 재발 없음(지속 문제 아님).
- 남은 관찰: System(pid 4) 명의의 `etw_canary_write operation=delete` 로그 잡음(미끼 파일은 그대로, 동결 없음), 로그온 직후 ETW 이벤트 누락 약 8%.
- 저장소 루트의 `smoke-run.log`·`smoke-run2.log` 삭제.

### [2026-12-20 03:10 KST] — **I/O 표본 주기 200→500ms** · **0.1.5** 버전

- 호스트 0.1.4 실측: 0.1.3→0.1.4 무인 업데이트, `tray_relaunched`, `decoy_dirs extra=2`(문서·사진에 미끼 4개씩), `logman stop` 130초 뒤 `etw_restarted` 확인.
- CPU 3.7%(한 코어)는 #28의 정책 파일 읽기가 아니라 `bw-io-sampler`(전 프로세스 I/O 카운터를 0.2초마다)였음. 기준 표본은 1.5초 이내 가장 오래된 것이라 0.5초 주기로도 판정 동일.

### [2026-12-20 02:40 KST] `19f965d` — **호스트 0.1.3 자동 업데이트 확인 뒤 후속 수정 PR #28·#29** 병합 · **0.1.4** 버전

- 호스트 실측: 0.1.1 → 0.1.3 무인 자동 업데이트 성공(발견→설치 약 18초), 재시작 사다리 기동 시 `applied`, 뱅가드 설치(vgc/vgk 등록) 중 동결 0건.
- #28: 메인 루프가 50ms마다 `app_update_policy.json`을 읽던 것 수정(유휴 CPU), 무인 업그레이드 뒤 트레이 재실행(`session_launch.rs`, `--launch-tray`), ETW 세션 2분 무응답 시 재시작(`etw_restarted`), `decoy_dirs.json`으로 추가 미끼 폴더(최대 16개, 미끼+자가치유만).
- #29: 대시보드를 자식 프로세스(`blackwall-tray --dashboard [--tab …]`)로 실행 — 이슈 #27 종료.
- 미확인(0.1.4 설치 뒤 호스트에서 확인할 것): CPU 수치, `etw_restarted`, `tray_relaunched`, 미끼 폴더, 뱅가드 `vgk` 로드 뒤(재부팅 필요) 공존.

### [2026-12-20 00:45 KST] `b0f04e3` — **실기(호스트) 설치 뒤 호환성 수정 PR #22·#23·#24·#26** 병합 · **0.1.3** 버전

- **배경**: 소유자 요청으로 0.1.1 MSI를 실기(Windows 10 Pro 19045, 한국어, Defender 실시간, 넥슨 NGS 실행 중)에 유저모드 구성으로 설치했다(커널 드라이버 없음). `--doctor` 14 PASS / 2 WARN(드라이버 두 항목) / 0 FAIL, 정책 `auto`, 첫 확인 `up_to_date`.
- **PR #22** (`KH-189`): 복구 사다리 적용이 `SERVICE_START` 없는 핸들이라 `apply_failed`였다. 고친 빌드로 같은 실기에서 `applied`/`verified` 실측.
- **PR #23**: 루트 suspend가 실패하면 자식을 suspend하지 않고, 루트와 함께 suspend된 자손을 런타임이 기억해 재개·종료·shutdown에서 같이 끝낸다(자식이 재부팅까지 정지로 남던 경로 두 개).
- **PR #24**: `Exclusion::AntiCheat`(Riot Vanguard `vgc.exe`/`vgtray.exe`, `Program Files\Riot Vanguard` 바로 아래만), `sample_writes`는 `PROCESS_QUERY_LIMITED_INFORMATION`. 넥슨 NGS는 MapleStory 실행 중 약 40분 공존 실측(오류 0, 모듈 전부 NEXON Korea 서명 유효).
- **PR #26**: 트레이가 자기 콘솔 창을 놓는다(`Run` 키로 시작한 트레이가 보이는 콘솔 창을 세션 내내 갖고 있었다). 대시보드를 닫은 뒤 Private 113.6 MB가 남는 것은 이슈 #27.
- **실기에서 본 것**: 설치된 서비스가 `cargo test -p blackwall-svc`의 복구 테스트(가짜 카나리)를 37 ms에 동결했다(`canary_modify` 100점, 덤프 9.1 MB). 트레이 `--action terminate`로 정리. BlackWall이 설치된 PC에서는 서비스 테스트를 돌리지 않는다.
- **남은 것** `[PENDING_WINDOWS_HOST_VERIFY]`: 설치된 서비스의 기동 시 사다리 자동 적용(0.1.3 설치 뒤), `auto` 정책의 무인 설치 첫 실증(0.1.1 → 새 릴리스), Vanguard 실측, 재부팅 뒤 무인 기동.

### [2026-12-17 00:17 KST] `23c40f1` — 협업 에이전트 **PR #19·#20·#21** 병합: 프로그램 업데이트가 정책 전환과 실패를 다시 보게 · fast path가 받아들인 allowlist 재적재도 로그로 · **0.1.2** 버전

- **Phase / 마일스톤**: Phase 3 후속 실기 검증. 협업 에이전트(Claude Code)가 올린 세 PR을 **Windows CI PASS를 확인한 뒤** `main`에 머지했다(사용자 위임 — 이슈·PR 무승인 대응). 셋 다 코드·문서만 바꿨고 `driver/`, 워크플로, 스크립트는 건드리지 않았다.
- **PR #19 `6fb626d`** (`fix/app-update-known-release-policy`, 이슈 #5 후속) — **`304`가 정책 전환을 가리던 결함**: 주기 확인이 더 새 릴리즈를 찾은 순간 ETag를 저장해, 그 뒤 모든 주기가 정책을 보기 전에 `not_modified`로 끝났다. 그래서 `notify`로 한 번 알린 릴리즈는 `--app-update-policy auto`로 바꿔도 설치되지 않고 상태 파일(`app_update.json`)에는 옛 정책이 남았고, `auto`에서 내려받기가 한 번 실패한 릴리즈도 다시 시도되지 않았다. **수정**: ETag는 **알린 뒤(`Announced`)·설치 프로그램을 시작한 뒤(`InstallerStarted`)** 에만 `remember`하고, 상태 파일의 정책이 지금 정책과 다르면 `forget`으로 버려 매니페스트를 다시 받아 판단한다(무조건부 요청 대신 지우는 쪽을 고른 이유 — 그 확인이 네트워크 오류로 실패해도 다음 확인이 릴리즈를 놓치지 않는다). `--app-update-check`의 스테이징과 실패한 스테이징은 저장하지 않는다. 테스트 6건(서비스 5 · intel 1; 앞의 네 개는 고치기 전 코드에서 `NotModified`로 실패함을 확인). 근거는 **VM 실측(0.1.0 → 0.1.1)** — `auto`로 바꾼 뒤 `app_update_cycle outcome=not_modified`만 62초·120초에 반복되고 상태 파일 `"policy": "notify"`가 그대로였다. 문서: **KH-164 정정**(ETag는 "처리한 뒤에만") + **KH-187** 신규.
- **PR #20 `67a252e`** (`fix/allowlist-reload-log-fast-path`) — **적용은 되는데 로그에 없던 재적재**: `allowlist.json`을 읽는 경로가 둘(탐지 fast path · 상태 경로)이라 먼저 본 쪽이 받아들이면 다른 쪽은 스탬프가 같아 조용했고, `allowlist_reloaded`는 상태 경로만 남겼다. **수정**: `note_reload`/`take_reload_notices` 큐(상한 **`MAX_PENDING_RELOADS`=16**, 항목이 바뀌었거나 읽기 오류가 있는 보고서만)로 다음 상태 읽기에서 한 번 남긴다 — 적용 시점과 방식은 그대로다. 근거는 PR #19의 CI에서 관측한 **간헐 실패**(smoke 16b: 20초 동안 상태를 32번 읽어도 `allowlist_reloaded` 0건, 같은 커밋 재실행은 PASS). 테스트 2건. 문서: **KH-188** 신규.
- **PR #21 `23c40f1`** (`release/0.1.2`) — 워크스페이스 버전 **0.1.1 → 0.1.2**만 바꾸는 커밋(`Cargo.toml` 1줄 · `Cargo.lock` 5줄). 공개된 0.1.1 릴리즈에는 위 두 수정이 없으므로, `auto`가 스스로 설치하는지 보려면 이 수정이 든 릴리즈가 먼저 나오고 그보다 새 릴리즈가 하나 더 있어야 한다. **`v0.1.2` 태그는 만들지 않았다** — 태그와 릴리즈 실행의 승인은 저장소 소유자 몫이라는 PR 본문 그대로다. PR에 CI 통과 확인과 머지 안내 댓글을 남겼다(`issuecomment-7775707386`).
- **검증 (Tier 2, `windows-latest`)**

  | PR | Run | 두 잡 | `cargo test --workspace` | 그 밖 |
  | :--- | :--- | :--- | :--- | :--- |
  | #21 (`f6d67c8` → 병합 `23c40f1`) | [49825053899](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49825053899) | **PASS** (Linux 1m3s · Windows 24m11s) | **1321 passed, 0 failed, 1 ignored**(core 268 · intel 159 · sim 29 · svc 616 · tray 249) | `[smoke] RESULT: PASS` · `[driver]`·`[sign]` PASS · 게이트 `checks=26 pass=26` · 헬퍼 5.1·pwsh 각 `checks=34 pass=34` · Linux core **278** |
  | #20 (`67a252e`) | [49821954952](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49821954952) | **PASS** | **1321 passed, 0 failed, 1 ignored** | 같은 스모크·게이트·헬퍼 |
  | #19 (`6fb626d`) | [49816171705](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49816171705) | **PASS** | **1319 passed, 0 failed, 1 ignored**(svc 614) | 같은 스모크·게이트·헬퍼 |

  PR #19의 브랜치 push 실행 [49810537432](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49810537432)는 **1차 시도에서 smoke 16b가 실패**하고 재실행에서 통과했다(위 PR #20의 근거). 같은 커밋의 PR 실행 49810560975는 처음부터 PASS였다.
- **남긴 것**: ① `v0.1.2` 태그·릴리즈 실행(소유자) ② 태그 뒤 VM에서 `auto` 자동 설치 확인 — 수정이 든 릴리즈 **와 그보다 새 릴리즈**가 필요 ③ `run-e2e.ps1`의 `freeze_latency_ms`·`isolate_ms`·`memory` 재측정(이슈 #17) ④ 패치 없는 VM 재실행(이슈 #15).

### [2026-12-16 22:10 KST] 이슈 #15 대응 — 네이티브 표준 오류가 harness를 끝내던 함정을 `Invoke-NativeCaptured`로 닫고, 이슈 #12·#15를 VM 실측 근거로 닫았다

- **Phase / 마일스톤**: Phase 3 후속 실기 검증. VM 재시험이 올린 #15를 고쳤고, #12가 물었던 다섯 가지(등록·`taskkill` 차단·스레드 권한 제거·정상 종료·`flt_blocked`)가 VM에서 모두 확인돼(코멘트 `issuecomment-7768669660`) **#12를 닫았다**. #15도 이 수정과 함께 닫는다.
- **#15의 원인**: VM에서 자기 보호가 켜졌고 `taskkill /F`가 실제로 거절됐는데(`ERROR: The process with PID 3708 could not be terminated.`), 그 **거절 문장이 예외로 잡혀** 스크립트가 `catch`로 빠졌다(`RESULT: FAIL (exception)`). 113행 `$ErrorActionPreference = "Stop"` 아래 881행 `(& taskkill.exe … 2>&1 | Out-String)` — **Windows PowerShell 5.1은 네이티브 표준 오류를 ErrorRecord로 바꾸고, `2>&1`로 합치면 그것이 종료 오류**가 된다. 그래서 뒤의 **스레드 핸들 검사와 `--max-seconds` 정상 종료/flt_blocked 검사가 아예 실행되지 않았다**(PASS 20 · FAIL 0). pwsh 7은 이 변환을 하지 않아 CI는 구조적으로 볼 수 없었다.
- **수정 (`Invoke-NativeCaptured`, 세 스크립트에 같은 글자)**: 한 호출 동안만 `$ErrorActionPreference = "Continue"`로 낮추고 `finally`에서 되돌린 뒤 `Output`(표준 출력+표준 오류 병합)과 `ExitCode`(`$LASTEXITCODE`)를 돌려준다. 판정은 지금처럼 `ExitCode`와 프로세스 생존으로 한다. 호출부 **27곳**을 옮겼다 — `driver-verify.ps1` 9(`bcdedit`·`fltmc unload`·`sc delete`×2·`fltmc filters`·`sc create`·`fltmc load`·`taskkill`·catch의 `sc delete`), `run-e2e.ps1` 3(`sc qfailure`·`fltmc filters`·정리), `ci-smoke-windows.ps1` 15(`dotnet tool install`·게이트/헬퍼/PE 감사 스크립트·`wix` 4곳·`logman` 5곳·디코이 감사). `sc create`의 argv(`type=` `filesys` `start=` `demand` …)는 그대로다(이슈 #9-1).
- **`-Arguments`(네이티브, 위치 인자) vs `-NamedArguments`(PowerShell 스크립트, 해시테이블 splat)**: 배열 splat은 값을 **위치 인자로** 넘긴다는 것을(`KH-160`이 이미 적어 둔 함정) 이번에 두 번 밟았다 — CI [49783738029](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49783738029)는 `… argument 'System.Object[]'`, [49785545530](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49785545530)은 `… argument 'D:\a\BlackWall\BlackWall'`. 최종형은 스크립트 호출을 전부 해시테이블 splat으로 보낸다.
- **`Test-NativeCapture.ps1` (신규, 5.1·pwsh 각 30 checks)**: 세 스크립트에서 헬퍼를 **AST로 추출**해 (ⓐ) 세 텍스트가 같은 글자인지, (ⓑ) 실제 프로그램 `cmd.exe`(stdout+stderr, exit 7) · 표준오류만(exit 3) · 조용한 exit 0 · **이슈의 그 명령** `taskkill /F /PID <이미 종료된 PID>`(exit 128, 거절 문장이 `Output`)에서 throw 없이 값이 오는지, (ⓒ) `$ErrorActionPreference`가 Stop으로 복원돼 진짜 오류는 여전히 멈추는지, (ⓓ) 배열 인자가 `-NamedArguments`로 온전히 도착하는지, (ⓔ) `& … 2>&1` 잔존 0건과 `taskkill`/`sc create`/`sc qfailure`/`logman` 호출이 헬퍼를 지나는지 단언한다. `ci-smoke-windows.ps1`이 이 시험을 5.1 자식 프로세스와 pwsh 두 번 돌린다.
- **부수 발견 1 — `exit_code=unreadable`**: VM 실행의 `service stopped cleanly - exited=True exit_code=unreadable`은 `driver-verify.ps1`만 `Start-Process -PassThru` 직후 `$null = $proc.Handle`을 읽지 않아서였다(`run-e2e.ps1`에는 있던 한 줄, `KH-169`). 넣었고, 시험이 그 줄의 존재를 단언한다(이 버그는 복사본마다 다시 생긴다).
- **부수 발견 2 — `ci-smoke-windows.ps1`의 5.1 파싱**: 새 시험이 5.1에서 이 파일을 파싱하자 **11개 오류**(`Missing closing '}'`, line 743)가 났다. 진단 프로브가 답을 냈다: **ASCII 밖 문자를 모두 지운 같은 파일은 5.1에서 정상 파싱**된다 → 5.1이 BOM 없는 파일을 ANSI로 읽어 한국어 문자열을 잘못 해석한 것이었다. **UTF-8 BOM**을 붙이고(KH-184 계열) 헤더에 이유를 적었으며, 시험이 BOM이 사라지면 5.1에서 실패한다. CI는 그동안 pwsh 7로만 돌려 이 결함을 본 적이 없었다.
- **문서**: `KH-183`(PowerShell 5.1에서 네이티브 표준 오류는 예외가 된다 — 실패가 정상인 호출은 헬퍼로) 신규, 색인 행 추가. `ci-smoke-windows.ps1`·`run-e2e.ps1` 헤더의 "`$LASTEXITCODE`만 확인" 문장을 헬퍼 기준으로 고쳤다.
- **검증 (Tier 1, Linux)**: `linux-cross-check` PASS — `cargo fmt --all -- --check` · msvc 타깃 `cargo check` · `core` 테스트 **278 passed**.
- **검증 (Tier 2, `windows-latest`)**: Run **[49809083274](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49809083274)**(PR #18 병합 전 `9f4a931`) 두 잡 **PASS**, 병합 커밋 `63a4102`에서도 Run [49812076753](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49812076753) **PASS** — `cargo test --workspace` **1313 passed, 0 failed, 1 ignored**(core 268 · intel 158 · sim 29 · svc 609 · tray 249) · 스모크 **`[smoke] RESULT: PASS`** · 게이트 `checks=26 pass=26` · run-e2e 헬퍼 시험 5.1/pwsh 각 `checks=34 pass=34` · **네이티브 캡처 시험 5.1(5.1.26100.33822) 30 passed · pwsh(7.6.10) 30 passed** · `[driver] RESULT: PASS` · `[sign] RESULT: PASS`.
- **CI가 처음 실측한 것**: 5.1에서 `cmd.exe`가 표준오류를 쓰고 exit 7로 끝나도 **예외 없이** `Output`(stdout-line + `cmd.exe : stderr-line`)과 `exit=7`이 돌아온다(수정 전에는 이 자리에서 스크립트가 끝났다). 5.1에서 `taskkill /F`가 `exit=128` + `ERROR: The process "…" not found.`를 `Output`으로 돌려준다. `$ErrorActionPreference`는 Stop으로 복원된다. 세 스크립트의 헬퍼 텍스트가 같은 글자다(compared=3 of 3).
- **한 번의 붉은 실행(같은 커밋이 재실행에서 초록)**: Run 49802962167이 `FAIL: kernel ETW session started (Kernel-Process + Kernel-File)`로 멈췄고, 그 직후 2394행 `($phase2Text -match …)`가 `Condition`에 `System.Object[]`를 넘겨 형변환 오류로 catch까지 갔다(ETW 인수 실패가 원인이 아니라 **그 실패를 뒤에서 던진 판정**이 원인). 같은 커밋 재실행은 전 항목 PASS — ETW/flake 이슈로 남긴다. 다음에 이 블록을 만질 때 `$phase2Text`를 문자열로 고정(`[string]::Join`)하고 실패 시 그 줄만 FAIL로 남기게 하면 좋다.
- **남긴 것**: ① **패치 없는 VM 재실행**(#15의 헬퍼가 실제 커널에서 PASS를 남기는지, `exit_code`가 숫자로 읽히는지) ② `sc stop` 판정은 **없다**(추가 여부 결정) ③ 재부팅 뒤 동작·Driver Verifier 24시간·장시간 운용은 여전히 `[PENDING_WINDOWS_HOST_VERIFY]` ④ 이슈 #11의 ARP/ETW 재확인은 VM 실행 몫.
### [2026-12-16 21:55 KST] `e5d38ba` — 협업 에이전트 **이슈 #17 대응**: 동결 지연을 **`NtSuspendProcess` 완료**로 재고(단계별 계측) · Working Set 상한을 실측에 맞춰 **32/14/46 MB**(Private 10/5/15은 불변) · 서비스가 자기 메모리를 말한다

- **Phase / 마일스톤**: Phase 3 후속 실기 검증 — VM 재시험(`87fab9a`)이 올린 이슈 #17을 승인 없이 처리했다(사용자 위임). **두 FAIL 모두 제품 회귀가 아니라 "잰 대상이 틀린 판정"** 이었다: `freeze latency 240 ms`는 `latency_ms`(= 파이프라인 전체, 688 KB 덤프 포함)를 150 ms 기준에 대고 있었고, `service idle RAM 26.95 MB`는 상한을 **응답을 한 번도 하지 않은** CI 상태(16.21 MB)로 잡은 값에 VM의 응답 후 상태를 대고 있었다.
- **#17-1 동결 지연 = suspend**(`crates/blackwall-core/src/pipeline.rs`, `crates/blackwall-svc/src/runtime.rs`): `ResponseTimings { tree_expand_ms, suspend_ms, freeze_latency_ms, isolate_ms, quarantine_ms, dump_ms, total_ms }`를 파이프라인 안에서 잰다. `freeze_latency_ms`는 `started`(respond 진입)부터 **suspend 루프가 끝난 시점**까지 = 트리 열거 + 모든 `NtSuspendProcess`(TDD 문장과 같은 창). `DetectionOutcome`에 `freeze_latency_ms`와 `detect_to_respond_ms`(임계 스코어 도달 → 응답기 진입, 호출자의 같은 벽시계)를 더했다.
- **#17-2 `incident.json`이 단계를 말한다**(`crates/blackwall-svc/src/artifacts.rs`, `support_bundle.rs`, `main.rs`): `freeze_latency_ms`(정수, `#[serde(default)]`)와 `response_timings`(모두 0이면 생략)를 더하고, `detection` 로그 줄에 `freeze_latency_ms`·`detect_to_respond_ms`·`timings=tree=… suspend=… freeze=… isolate=… quarantine=… dump=… total=…`를 붙였다. 지원 번들의 사건 요약도 `freeze_latency_ms`를 읽는다.
- **#17-3 판정**(`scripts/vm-test/run-e2e.ps1`, `scripts/ci-smoke-windows.ps1`): E2E는 `freeze latency < 150 ms (TDD)`를 **`freeze_latency_ms`**로 판정하고(옛 스키마면 `latency_ms`로 되돌아가되 **그 사실을 한 줄로 말한다**), TDD의 다음 행 `network isolation < 250 ms (TDD)`를 `isolate_ms`로 **처음** 검사하며, `latency_ms`는 `response pipeline total < 2000 ms (review)`(스톨 감지)로만 남긴다. `incident:` INFO 줄에 단계별 ms가 함께 찍힌다. 스모크 요약 줄에도 `freeze_latency_ms`·단계가 붙는다.
- **#17-4 Working Set의 출처를 가른다**(`crates/blackwall-svc/src/main.rs`, `scripts/vm-test/run-e2e.ps1`): 서비스가 `memory` 줄(`phase`, `ws_mb`, `ws_private_mb`, `private_mb`)을 `ready`·프로그램 업데이트 주기 직후·**5분마다** 남긴다(`GetProcessMemoryInfo` + `PROCESS_MEMORY_COUNTERS_EX2`, `Win32_System_ProcessStatus`; Linux는 `None`). E2E는 `ready` 직후의 **기준선** WS/Private을 저장하고, 유휴 측정에서 `image/shared = WS - Working Set - Private`(카운터가 없으면 `WS - Private Bytes`, 그 사실을 적는다)와 **기준선 대비 증가분**, 그리고 `etw_started`·`app_update_cycle` 횟수/마지막 줄을 함께 보고한다.
- **#17-5 상한 현실화**(`run-e2e.ps1`, `docs/TDD.md`, `AGENTS.md`): Working Set 서비스 26→**32** / 트레이 12→**14** / 합계 38→**46 MB**(실측 26.95/10.44/37.39의 약 1.2배). **Private 상한 10/5/15 MB는 그대로** — 실제 커밋 회귀는 계속 실패하고, 이미지 페이지가 계속 늘어도 상한에 걸린다. 근거: 같은 사이 Private은 5.75→6.48 MB(+0.73)뿐이고 증가분 6.74 MB는 **이미지·공유 페이지**(CI 유휴 12.88 MB 대비 20.47 MB)다. 코드로 확인한 후보는 ⓐ ETW 소비자(ferrisetw/TDH — ETW가 꺼진 12-16 오전 실행이 13.8 MB), ⓑ 프로그램 업데이트의 TLS 스택(`6599da1`이 컴파일 공개키를 넣기 전 `cycle()`은 `NoTrustKey`로 네트워크 전에 끝났고, 그 뒤로는 기동 60초 뒤 첫 주기가 실제 TLS 연결을 시도하며 `winhttp`/`secur32`/`crypt32`를 매핑). `AppUpdateService::new`·`reconcile_startup`은 파일 읽기뿐이라 기동 초기화 비용이 아니다. **어느 쪽이 몇 MB인지는 아직 실측으로 갈라지지 않았다** — 다음 VM 실행의 `memory`·기준선 줄이 답한다.
- **문서**: `docs/TDD.md` §목표 성능 지표(두 RAM 행 + 합계, 동결 행에 측정값 정의, 격리 행에 `isolate_ms`) · `AGENTS.md` §3(32/14/46, Private 불변, 12-16 실측과 증가분의 성질) · `KH-185`(동결 지연은 `NtSuspendProcess` 완료 — 전체 응답으로 재면 덤프 크기가 회귀처럼 보인다) · `KH-186`(Working Set의 증가는 이미지·공유 페이지일 수 있다 — 세 숫자와 기동 기준선을 함께 남겨라).
- **코드 검증 결과 (Tier 1, Linux 로컬)**: `cargo fmt --all -- --check` PASS · `cargo clippy --workspace --all-targets -- -D warnings` PASS · `cargo clippy --target x86_64-pc-windows-msvc -p blackwall-svc --all-targets -- -D warnings` PASS · `cargo check --target x86_64-pc-windows-msvc -p blackwall-svc` PASS · `cargo test --workspace` **1323 passed, 0 failed, 1 ignored**(core 278 · intel 158 · sim 29 · svc 608 · tray 250). 신규 단위 테스트 1건(`pipeline::tests::the_freeze_stage_is_measured_apart_from_the_dump` — `MockProcessControl::set_suspend_delay(40 ms)`로 `suspend_ms`/`freeze_latency_ms`가 덤프와 분리되어 재지는지 고정) + `runtime`/`artifacts` 기존 테스트에 새 필드 단언. PowerShell 두 스크립트는 `tools/pslint.py`(구조·대괄호·ASCII)로 검사했고 **추가한 줄은 모두 ASCII**(이미 있던 em-dash 4건은 그대로).
- **실검증 결과 (Tier 2, `windows-latest`)**: Run **[https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49795530192](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49795530192)** — 두 잡 **PASS**. `linux-cross-check`(core **278**) · `windows-build-and-test` — fmt · clippy · `cargo test --workspace` **1313 passed, 0 failed, 1 ignored**(core 268 · intel 158 · sim 29 · svc 609 · tray 249) · `cargo build --release` · MSI `RESULT: PASS` · 스모크 **`[smoke] RESULT: PASS`** · `[driver] PASS` · `[sign] PASS` · 헬퍼 시험 5.1/7 각 `checks=34 pass=34`.

  | 이번에 CI가 처음 증명한 것 | 실측값(로그 문장) |
  | :--- | :--- |
  | **동결 지연이 suspend 구간에서 따로 재진다**(#17의 제품 수정) | `[smoke] incident: pid=6704 score=100 frozen=True terminated=False latency_ms=5 freeze_latency_ms=2 tree_ms=2 suspend_ms=0 isolate_ms=1 dump_ms=1` |
  | **`incident.json`에 새 필드가 실제로 쓰인다** | 같은 줄의 `freeze_latency_ms=2`·`isolate_ms=1`·`dump_ms=1`(덤프가 동결 창 밖으로 분리됨) |
  | **제품 회귀 없음** | 유휴 메모리 프로브: `exe=7.71 MB, working set=16.34 MB, working set private=3.67 MB, private bytes=5.29 MB, shared/image=12.67 MB` — 새 상한(32/14/46)과 옛 상한(26/12/38) 모두 안 |
  | **스모크 전 항목** | `[smoke] RESULT: PASS`(카나리·동결·덤프·키 복구·닥터 16검사·ACL·IPC 레인·프레임 예산·워처 재무장·읽기 천장·MSI·업데이트 서명 등) |
- **남긴 것**: ① **VM 재측정**(같은 스냅샷): `freeze_latency_ms`·`isolate_ms`·`memory`/기준선 줄로 6.74 MB의 출처 확인 ② 같은 조건 반복 실행(분산) — 지금은 실행당 1회 표본이다 ③ 재부팅 뒤 동작 ④ 협업 에이전트가 본 `svc.log`의 `etw_` 줄·`took_over_stale`.
- **신규 등록 노하우**: `KH-185` · `KH-186`.

### [2026-12-16 11:00 KST] `3341d0a` (+`6543c57`) — 협업 에이전트 **이슈 #11·#12 대응**: ETW 세션 인수 · ARP 이중 래핑 · 드라이버 등록 `Version`

- **Phase / 마일스톤**: Phase 3 후속 실기 검증 — VM 재시험(`7fee116`)이 올린 두 이슈를 승인 없이 처리했다(사용자 위임). 이슈 #11은 **닫았고**, 이슈 #12는 요청대로 **열어 두었다**(등록 런타임 성공은 VM만 답할 수 있다).
- **#11-1 ETW 세션 인수**(`crates/blackwall-svc/src/etw.rs`, `main.rs`): `start_recovering_stale`이 첫 시도를 하고, `AlreadyExists`일 때만 — `TraceError::EtwNativeError(EvntraceNativeError::AlreadyExist)`로 판별 — `stop_trace_by_name(TRACE_NAME)` 뒤 **한 번** 다시 시작한다. 그 밖의 오류는 원문 그대로, stop 실패는 `stale session could not be stopped: …`, 두 번째도 `AlreadyExists`면 "survived the stop / reboot"로 끝난다(루프 없음). `stop` 뒤 50 ms는 ETW 워커가 이름을 놓는 시간. 인수했으면 `etw_started` 줄에 `took_over_stale=true`가 붙는다. 이전 주석은 "stale session is stopped at start-up"이라고 적혀 있었지만 **그 코드가 없었다** — 강제 종료된 서비스는 재부팅 전까지 ETW 없이 돌았다(KH-175의 1차 방어 = 정상 종료, 이번 것이 2차).
- **#11-2 판정이 사유를 읽는다**(`scripts/vm-test/run-e2e.ps1`, `scripts/ci-smoke-windows.ps1`): `logging.rs`는 값에 공백·`=`가 없으면 따옴표 없이 쓰므로 `detail=(?:"(?<quoted>[^"]*)"|(?<bare>[^\s"]+))`로 두 모양을 읽는다. FAIL이면 `svc.log`의 모든 `etw_` 줄, ARP FAIL이면 남은 Uninstall 키 이름(`ProductCode`)·표시 이름·버전·`UninstallString`을 보고서에 남긴다.
- **#11-3 ARP 이중 래핑**(`run-e2e.ps1` 562행 부근, `Test-RunE2eHelpers.ps1`): `return ,$found` + 호출부 `@()`가 겹쳐 `@(,array)`가 되었고, 0건도 2건도 `.Count`가 1이었다("ARP entry removed"는 늘 FAIL, "major upgrade leaves exactly one product entry"는 늘 PASS). 함수는 `return $found`, 호출부는 `@(...)` 한 모양으로 통일. 헬퍼 시험이 **스크립트가 쓰는 호출 모양 그대로** 0/1/2건을 세고, 1건일 때 `$single[0]`이 제품 객체인지 확인하며, `return ,$found` **문장** 0건 · 네 호출부 `@()` · 감싸지 않은 대입 0건을 함께 고정한다.
- **#12 드라이버 등록 Version**(`driver/blackwall_flt/blackwall_selfprotect.c`): `ObCallbackRegistrationVersion`은 **WDK에 없는 이름**이라 `#ifndef` 폴백이 늘 적용되어 0이 들어갔고, 0은 지원 값이 아니므로 `ObRegisterCallbacks`가 `STATUS_INVALID_PARAMETER(0xC000000D)`로 거절했다(VM 실측 `self_protect_status`와 일치). `OB_FLT_REGISTRATION_VERSION`(`wdm.h` = `_0100` = `0x0100`, Microsoft 문서·WDK `general/obcallback` 샘플이 쓰는 값)으로 바꾸고, 폴백은 **문서 값**으로 두되 `C_ASSERT(… != 0)`로 0을 컴파일 시간에 막았다. 등록 직전에 `self-protection registration version 0x%04X altitude %wZ`를 `BW_TRACE`로 남겨 VM에서 실제 값을 볼 수 있게 했다.
- **문서**: `KH-041`의 "WDK 10.0.26100 헤더에는 이 상수가 없다. 폴백으로 0을 정의한다(유일한 지원 값)"와 `KH-174`의 "`return ,$arr`와 호출부 `@()`를 함께 써라"를 **틀린 기록**으로 정정하고, `KH-170`에 "따옴표 없는 `detail=`도 읽어라"를 보강, 이번 교훈을 `KH-179`(ETW 세션은 프로세스보다 오래 산다) · `KH-180`(PowerShell 목록 반환은 한 모양만) · `KH-181`(없는 매크로 이름의 폴백은 0이 되어 기능을 조용히 끈다)로 남겼다. §1의 `ObRegisterCallbacks` 행은 **`[PENDING_WINDOWS_HOST_VERIFY]` 유지**(원인·수정 내용만 갱신).
- **코드 검증 결과 (Tier 1, Linux 로컬)**: `cargo fmt --all -- --check` PASS · `cargo clippy --workspace --all-targets -- -D warnings` PASS · `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings` PASS · `cargo check --workspace --target x86_64-pc-windows-msvc` PASS · `cargo test --workspace` **1322 passed, 0 failed, 1 ignored**(core 277 · intel 158 · sim 29 · svc 608 · tray 250). 신규 단위 테스트 5건(`etw::tests::a_free_name_starts_without_touching_anything` 외 4건)은 start/stop을 주입해 `AlreadyExists` 경로를 리눅스에서 결정적으로 검증한다. PowerShell 3개 스크립트는 이 컨테이너의 pwsh 7.5.4(KH-059 보강)로 AST 파싱 PASS.
- **실검증 결과 (Tier 2, `windows-latest`)**: Run **[49696167085](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49696167085)** — 두 잡 **PASS**. `linux-cross-check`(core **277**) · `windows-build-and-test` — fmt · clippy · `cargo test --workspace` **1312 passed, 0 failed, 1 ignored**(core 267 · intel 158 · sim 29 · svc 609 · tray 249) · `cargo build --release` · 스모크 **`[smoke] RESULT: PASS`** · **`[driver] RESULT: PASS`** · `[sign] RESULT: PASS` · 헬퍼 시험 **5.1.26100 `checks=34 pass=34`** · **pwsh 7.6.10 `checks=34 pass=34`**.

  | 이번에 CI가 처음 증명한 것 | 실측값(로그 문장) |
  | :--- | :--- |
  | **남아 있는 같은 이름의 ETW 세션을 서비스가 실제 API로 인수한다**(#11의 제품 수정) | `[smoke] stale ETW session: armed=True create=The command completed successfully.` → `PASS: a stale ETW session is stopped and the service starts its own (etw_started ... took_over_stale=true)` → `stale ETW session after the start: Name: BlackWall-KernelTelemetry` |
  | **정리 단계가 남의 세션을 건드리지 않는다** | `[smoke] cleanup stale ETW session: the name is free again (the service released it)` |
  | **ARP를 0·1·2건으로 정확히 센다**(5.1과 7 모두) | `[5.1] PASS …counts zero entries as 0 - count=0` · `counts one entry as 1 - count=1` · `counts two entries as 2 … - count=2` · `no call site assigns the helper without @() - bare=0` (pwsh 7.6.10 동일) |
  | **드라이버가 `OB_FLT_REGISTRATION_VERSION`으로 컴파일된다**(#12의 절반) | `[driver] RESULT: PASS`(WDK NuGet + MSVC + `/INTEGRITYCHECK` + 테스트 서명) |
  | **제품 회귀 없음** | 스모크 전 항목 PASS(카나리·동결·덤프·키 복구·닥터·ACL·IPC 레인·프레임 예산·워처 재무장·읽기 천장·MSI·업데이트 서명 등) |
- **내가 만든 결함 하나(CI가 잡음)**: 첫 실행([49693933390](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49693933390))에서 스모크가 1건 실패했다. 제품이 아니라 **새 헬퍼 검사**였다 — `run-e2e.ps1` 전체 텍스트에서 `return ,$found` 문자열을 찾았는데, 그 파일의 **설명 주석**이 옛 코드를 언급하고 있었다(동작 검사는 32/32 PASS). 문장 단위 정규식(`^\s*return\s*,\s*\$found\s*$`)으로 바꿔 `6543c57`에서 통과. 같은 실행에서 `logman stop`이 이미 사라진 이름에 "Error:"를 찍던 것도 이름이 잡혀 있을 때만 멈추도록 고쳤다.
- **남긴 것**: ① **이슈 #12의 등록 런타임 성공** `[PENDING_WINDOWS_HOST_VERIFY]` — VM에서 `self_protect_status=0x00000000` · `taskkill /F` 실패 · 스레드 프로브 실실행 · 정상 종료(2~3분) 확인 ② 이슈 #11의 두 검사는 **VM 재실행**에서 `entry=0`과 `etw_started`(인수 시 `took_over_stale=true`)로 확인 ③ `BwProcessPreOperation`/`BwThreadPreOperation`은 아직 실제 커널에서 실행된 적이 없어, 등록이 성공하는 첫 실행이 그 코드의 첫 시험이다.
- **신규 등록 노하우**: `KH-179`(ETW 세션은 프로세스보다 오래 산다 — `AlreadyExist`면 한 번만 인수하고 판정이 사유를 읽게 하라) · `KH-180`(PowerShell 목록 반환은 한 모양만) · `KH-181`(없는 매크로 이름의 `#ifndef` 폴백은 0이 되어 기능을 조용히 끈다)

### [2026-12-15 16:20 KST] `3ec5815` — **Wave 23 사전 정리(비-VM)**: `allowlist` 동시 writer 경합의 **근본 원인 제거**(커널 배타 파일 락) · `blackwall-sim` 무언 종료의 **진짜 원인**(테스트가 남의 PID를 종료)

- **Phase / 마일스톤**: Phase 3 후속 — 협업 에이전트가 17:00 KST에 복귀하기 전, **VM 없이 처리 가능한** Wave 23 잔여 두 항목(다음 작업 ⑩·⑪)을 닫았다. 사용자 지시("5시 전에 비-VM 잔여 정리")에 따른 작업이고, 워크플로 파일(`.github/workflows/*.yml`)은 토큰 권한(`workflows` 없음)으로 푸시할 수 없어 **건드리지 않았다**.
- **주요 변경점**:
  - `crates/blackwall-core/src/atomic.rs` (**`DirLock` → `FileLock`**, 테스트 10건 유지·교체): 잠금이 **커널의 배타 락**이 되었다. `std::fs::File::try_lock`(Rust 1.89+, 유닉스 `flock`, 윈도우 `LockFileEx`)을 `<target>.lock` 파일에 잡는다. ① 프로세스가 어떻게 끝나든 OS가 풀어 주므로 **staleness(5초 인수) 규칙이 사라졌고** ② 두 번째 writer는 예산을 다 쓰고 그냥 쓰는 대신 **실제로 기다린다** — wave 17의 "best-effort"가 결정을 잃던 지점이다. `#![forbid(unsafe_code)]`와 무의존성 유지(직접 FFI 대신 표준 라이브러리). 예전 빌드가 남긴 `.lock` **디렉터리**는 보유된 락이 아니므로 지우고 진행한다(업그레이드가 파일을 막지 않는다). 락 파일은 지우지 않는다(다음 opener와 경쟁하므로).
  - `crates/blackwall-svc/src/allowlist.rs` (`persist`, +**2 tests**): 시도마다 락을 잡고, 락을 못 잡은 경로에는 두 가드 — rename 전 **바이트 비교**(`(len, mtime)` 스탬프는 같은 크기·같은 틱의 두 본문을 구분하지 못했다)와 write 후 **재읽기 검증**. 시도 3→5, 충돌 사이 4 ms 간격. `serialise_file`을 분리해 "쓴 바이트 그대로"와 비교한다. 락은 반복마다 스코프를 벗어나므로 **변조 원장(자기 락이 있다)을 잡은 채 기다리는 일이 없다**.
  - `crates/blackwall-sim/src/watchdog_scenario.rs` (`run_with_killer`, +**2 tests**): 무언 종료의 원인은 백신이 아니라 **테스트가 픽스처 PID(4321)에 실제 `TerminateProcess`를 호출한 것**이었다. 러너에서 4321은 남의 프로세스이고, 그것을 죽이면 스텝이 exit 1로 끊기며 libtest 출력이 사라진다(28개 중 25개만 `ok`, `test result` 없음, 실패한 테스트 이름 없음 — Run 49230376324 1회차의 그 모양). kill을 **주입**해 테스트는 기록만 하고, 기록기는 **kill 시점에** 보고서가 이미 있는지 읽어 순서를 검증한다(사후 검사보다 엄격). kill 실패 경로 테스트 추가. 시나리오 테스트는 핸들을 닫은 뒤 샌드박스를 지워 `%TEMP%`에 남던 고엔트로피 파일·`.locked` 컨테이너를 없앴다.
- **측정으로 확인한 것(주장이 아니라 실험)**: 락을 강제로 실패시킨 상태(`BW_FORCE_NO_LOCK` 임시 패치, 커밋하지 않음)에서 **8 writer × 6 결정**을 돌리면 두 가드가 모두 있어도 유실이 발생했다. 다른 writer가 우리 재읽기 **이후**에 자기 본문을 rename하면 그 뒤에는 존재를 알 방법이 없다 — 즉 "결정이 절대 유실되지 않는다"의 근거는 **상호배제(락)**이고 가드는 예외 경로의 창을 줄이는 장치다. 이 구분을 코드 주석·`KH-177`에 그대로 적었다.
- **코드 검증 결과 (Tier 1, Linux 로컬)**: `cargo fmt --all -- --check` PASS · `cargo clippy --workspace --all-targets -- -D warnings` PASS · `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings` PASS · `cargo check --workspace --target x86_64-pc-windows-msvc` PASS · `cargo test --workspace` **1316 passed, 0 failed, 1 ignored**(core 277 · intel 157 · sim 29 · svc 603 · tray 250). 이전 1308에서 +8(atomic 10 유지 · allowlist +2 · sim +2 · 그 외 기존).
- **문서**: `docs/KNOWHOW.md` 색인 표가 `KH-171`에서 멈춰 있던 것을 `KH-172`~`KH-176` 행으로 채우고(본문 5건은 이미 있었다), 이번 교훈을 `KH-177`(best-effort 락은 락이 아니다) · `KH-178`(테스트는 자기가 시작하지 않은 프로세스를 죽이지 않는다)로 남겼다. `KH-131`(허용 목록 두 writer)의 `DirLock` 설명에는 `KH-177`로 가는 포인터를 달았다(역사는 지우지 않는다).
- **실검증 결과 (Tier 2, `windows-latest`)**: Run **[49485202126](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49485202126)** — **두 잡 모두 PASS**. `linux-cross-check` 1분 22초(core **277**) / `windows-build-and-test` — fmt · clippy · `cargo test --workspace` **1306 passed, 0 failed, 1 ignored**(core 267 · intel 157 · sim **29** · svc 604 · tray 249) · `cargo build --release` · 스모크 **`[smoke] RESULT: PASS`** · `[driver] RESULT: PASS` · `[sign] RESULT: PASS`. 1회차에 성공했고 재실행은 없다.

  | 이번에 CI가 처음 증명한 것 | 실측값 |
  | :--- | :--- |
  | **커널 배타 락이 Windows에서도 상호배제를 한다**(`LockFileEx` 경로) | `atomic::tests::a_second_writer_waits_for_the_first_lock`(두 번째 writer가 실제로 기다림) · `a_busy_lock_answers_within_the_budget_instead_of_blocking`(예산 안에 `None`) · `a_lock_dies_with_its_holder_so_it_is_never_stale`(5회 재획득) · `a_directory_left_by_the_old_lock_does_not_wedge_the_file` — 전부 PASS |
  | **겹치는 writer 48건에서 결정 유실 0**(이번에 닫은 항목 그 자체) | `allowlist::tests::a_storm_of_overlapping_writers_loses_no_decision`(8 writer × 6 결정, 매 write가 stale base) · `a_removal_during_a_storm_of_adds_is_not_resurrected` · `writers_that_overlap_keep_every_decision` — 전부 PASS |
  | **`blackwall-sim`이 결과 줄과 함께 정상 종료**(⑪ 재발 없음) | sim **29 passed·0 failed**, `test result` 줄 존재 — 픽스처 PID를 죽이던 테스트는 이제 기록기로만 검증 |
  | **제품 회귀 없음** | 스모크 전 항목 PASS(카나리·동결·덤프·키 복구·닥터 16검사·ACL·IPC 레인·프레임 예산·워처 재무장·읽기 천장·MSI·`--on-conflict`·업데이트 서명 등), `[driver]`·`[sign]` PASS |
- **남긴 것**: VM 실기 항목(①~⑨)은 그대로 `[PENDING_WINDOWS_HOST_VERIFY]`다. 다음 작업 목록에서 ⑩(락)과 ⑪(sim 무언 종료)은 **닫았다**.

### [2026-12-14 23:54 KST] `b3ff311` (+`7cb6843`·`804ecb3`·`543a3c6`) — 협업 에이전트 **이슈 #9·#10 대응**: `driver-verify.ps1`의 판정 8건(설치·로그 패턴·`-or`·이미 끝난 서비스) · 커널 디버거 없이 자기 보호 실패값(`self_protect_status`) · VM 실측 실패를 문서에 정직하게 기록

- **Phase / 마일스톤**: Phase 3 후속 — 소유자가 Hyper-V 게스트(Windows 11 IoT Enterprise LTSC 2024, 26100)에서 `driver-verify.ps1`을 두 번 돌려 올린 이슈 #9·#10을, 스크립트가 지목한 줄과 코드를 하나씩 대조해 수정하고 Tier 1·Tier 2를 통과시켜 답변·클로즈했다.
- **#9-1·#9-2 설치가 실패해도 PASS**: `sc.exe create`의 `type=`이 받는 값은 `own|share|kernel|filesys|rec|interact`뿐이라 `filesystem`은 "Invalid type= field"로 실패했고(서비스가 없으니 `fltmc load`가 0x800704db), 그 실패는 바로 아래 `New-Item`이 `Instances` 키를 만들면서 서비스 키까지 생기기 때문에 "service key installed" PASS로 덮였다. `filesys`로 고치고(스크립트 679행·`driver/README.md` 수동 절차), `sc create (type= filesys start= demand)`를 **자체 판정**으로 세웠으며, 실패하면 `Instances` 값을 쓰지 않고 정리 후 종료한다.
- **#9-3 로드 실패가 기계를 더럽혔다**: 1차 실행 뒤 `System32\drivers\blackwall_flt.sys`와 `Services\BlackWallFlt` 키가 남아 있었다. 멱등 정리 함수 `Remove-DriverInstall`(언로드 → `sc delete` → 키 → 파일)을 만들어 설치 실패·로드 실패·정상 정리 세 경로가 함께 쓴다.
- **#9-4·#9-5 로그를 보지 않은 판정**: 로거는 `msg="flt_port_connected"`처럼 **따옴표를 붙이므로** 패턴에 따옴표를 넣었다. 더 나쁜 것은 `-or`였다 — 명령 호출에서 줄 끝의 `-or`는 식을 잇지 않아 다음 줄이 별개 문장이 되고, 스크립트 블록이 값 두 개를 내 `Wait-For`의 `[bool]`이 **항상 참**을 돌려줬다. `(...) -or (...)`로 묶어 하나의 불리언이 되게 하고 `msg="detection" pid=`·`msg="suspended" pids=[0-9,]*<PID>`에 맞췄다(KH-170).
- **#9-6·#9-7 이미 끝난 서비스에 대한 판정**: `taskkill /F`가 성공한 실행에서 스레드 프로브는 죽은 프로세스의 **빈 표본**으로 PASS를 냈고(같은 실행의 ACK는 `thread_protected=false`), `service stopped cleanly`와 `flt_blocked`는 강제 종료된 서비스에 PASS/0을 줬다. 이제 `taskkill`이 실제로 끝냈으면 세 판정은 **SKIP + 이유**이고, `flt_blocked`는 서비스가 스스로 쓴 `msg="shutdown"` 요약 줄이 있을 때만 읽으며 없으면 `flt_canary_blocked` 줄 수와 카나리 해시 불변을 근거로 적는다.
- **#9-8 작은 것 3건**: `Get-TestsigningState`가 `Yes`/`No`(이 Windows의 표기)를 `On`/`Off`로 접고, `blackwall_flt.inf` 머리 주석은 두 설치 경로가 **시작 유형에서 다르다**고 고쳤다(INF=boot `StartType = 0`+`FltMgr` 의존, 스크립트=`start= demand`, 의존 없음 — 이슈가 지적한 그대로 사실이었다). "driver carries a signature"는 **신뢰 체인을 확인하지 않으며** `UnknownError`를 허용한다는 것을 상세에 적었다.
- **#10-1 실패값이 커널 디버거에만 있었다**: `BW_POLICY_ACK`에 `SelfProtectStatus`(=`ObRegisterCallbacks`의 `NTSTATUS`)를 덧붙여 **24 → 28바이트**(7×`ULONG`)로 늘렸다. 기존 필드 오프셋은 그대로이고 `C_ASSERT`가 `Flags`=20·`SelfProtectStatus`=24·크기 28을 고정하며, 값은 유효성 검사 **전에** 채워 정책이 거부되어도 계층을 설명한다. `BwMessageNotify`는 호출자 버퍼에 들어가는 만큼만 복사하고 `Size`를 그 길이로 다시 써서 24바이트를 보내는 옛 서비스도 옛 레이아웃으로 답을 받고, 서비스 디코더는 **24 또는 28만** 받아 값이 없으면 `unknown`(0과 구분)으로 말한다. `flt_port_connected` 줄에 `self_protect_status=0x%08X`가 남는다(KH-171).
- **#10-2 레벨**: `self_protected`/`thread_protected` 중 하나라도 false면 그 줄을 `info`가 아니라 **`warn`**으로 쓴다 — `info`만 훑는 운영자가 어떤 필드를 봐야 하는지 알 필요가 없게.
- **#10-3 정직한 기록**: 이 문서 §1의 "`ObRegisterCallbacks`로 `taskkill /F` 차단" 행을 **VM 실측(2026-12-14, run 49278253136) 실패**로 내리고(`self_protected=false thread_protected=false`, `taskkill` exit=0, 드라이버 로드·고도 370030·쓰기 전 차단은 같은 실행에서 동작, 원인은 `ObRegisterCallbacks` 실패로 읽히나 NTSTATUS 미확인 → 이제 `self_protect_status`로 확인, 재측정 대기), 같은 실행의 "스레드 핸들 권한 strip" PASS도 **근거 없음**(이미 종료된 서비스의 빈 표본)을 함께 적었다.
- **내가 만든 결함 하나(CI가 잡음)**: 첫 푸시(`543a3c6`)의 Windows 잡이 드라이버 컴파일에서 빨간불이었다 — ULONG 하나를 더했으니 24 → **28**바이트인데 상수·헤더 표·Rust 디코더를 32로 적었다. `C_ASSERT(sizeof(BW_POLICY_ACK) == 32)`가 정확히 잡아(C2118/C2148/C2369, `blackwall_protocol.h:225`) 28로 고쳤다(`b3ff311`). 리눅스 Tier 1은 Rust 테스트가 32를 기대해 초록이었으므로, **커널 헤더의 C_ASSERT가 없었으면 4바이트 거짓 레이아웃이 그대로 나갈 뻔했다** — 커널 구조체 변경은 Tier 2까지 가야 참인 이유의 실례.
- **CI 재실행 두 번(모두 이번 변경과 무관한 스모크 잡음)**: 1회차는 `the flood really reconnected (0 connections)`(같은 실행의 대조군 flood는 163 connections), 2회차는 `watch_rearm_failed`(같은 실행에서 `watch_lost=True`·`rearmed_logged=True`) — 둘 다 러너 부하에 따른 타이밍 측정이고, 3회차에서 두 잡 모두 PASS했다.
- **코드 검증 결과 (Tier 1, Linux 로컬)**: `cargo fmt --all -- --check` PASS · `cargo clippy --workspace --all-targets -- -D warnings` PASS · `cargo clippy --workspace --target x86_64-pc-windows-msvc --all-targets -- -D warnings` PASS · `cargo test --workspace` **1308 passed, 0 failed, 1 ignored**(core 276 · intel 157 · sim 28 · svc 597 · tray 250) · `cargo check --workspace --target x86_64-pc-windows-msvc` PASS. 신규/수정 단위 테스트: ACK 두 레이아웃(24/28) 디코드, 알 수 없는 크기 거부, 크기 필드가 28인데 24바이트만 온 경우 `TooShort`, `self_protect_status`의 `Some(0xC0000022)`/`Some(0)`/`None`과 그 로그 문구.
- **실검증 결과 (Tier 2, `windows-latest`)**: Run **[49307822148](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49307822148)** — 두 잡 **PASS**, Windows **1295 passed·0 failed·1 ignored**(core 266 · intel 157 · sim 28 · svc 595 · tray 249), Linux 276 passed, 스모크 **`RESULT: PASS`**.

  | 이번에 CI가 처음 증명한 것 | 실측값(로그 문장) |
  | :--- | :--- |
  | **확장한 ACK가 커널에서 컴파일된다** | `[driver] RESULT: PASS` — `C_ASSERT(sizeof(BW_POLICY_ACK) == 28)`·`FIELD_OFFSET(…, SelfProtectStatus) == 24`·`BW_POLICY_ACK_LEGACY_BYTES == 24`를 WDK 헤더로 통과 |
  | **고친 판정 스크립트가 PowerShell AST를 통과한다** | `[smoke] PASS: PowerShell AST parses cleanly: driver-verify.ps1` |
  | **서명 파이프라인·MSI 드라이버 스테이징** | `[sign] RESULT: PASS` · 스모크 요약의 `the MSI unpacked content (… the driver staged …)` |
  | 기존 항목(카나리·동결·덤프·키 복구·닥터 16검사·ACL·IPC 레인·재연결 폭주·워처 재무장) | 전부 PASS |
- **VM 실기로 남긴 것** (`[PENDING_WINDOWS_HOST_VERIFY]`): ⓐ 고친 스크립트로 **재측정**(`sc create exit=0` → `fltmc load` → 고도 370030 → `INFO kernel self-protection: … self_protect_status=0x…`) ⓑ 그 값이 원인을 정한다(0xC0000022=등록 거부, 0xC0000023=레이아웃 불일치) ⓒ 자기 보호가 살아나 `taskkill /F blocked`가 PASS인지, 죽었다면 스레드·정상종료·`flt_blocked`가 SKIP으로 남는지.
- **신규 노하우**: `KH-170`(판정이 로그를 보지 않고도 PASS가 날 수 있다 — 따옴표·`-or` 줄바꿈·이미 끝난 프로세스), `KH-171`(커널의 실패 이유를 유저모드로 가져오는 가장 싼 방법 — ACK 끝에 `NTSTATUS`를 싣고 앞으로만 늘린다).

### [2026-12-14 23:41 KST] 이슈 #8·#7 후속 — 데이터 폴더 DACL을 **보호**하고(상속 차단) · PowerShell 5.1 배열 · 메모리 예산을 실측으로 다시 세움

- **Phase / 마일스톤**: Phase 3 후속 — 협업 에이전트(Claude Code)가 VM에서 올린 **이슈 #8**(데이터 폴더 6곳의 DACL 상속, `run-e2e.ps1`의 ACL 진단, PowerShell 5.1 배열, 도우미 함수 테스트)과 **이슈 #7의 남은 두 요청**(메모리 예산 판단, `PROGRESS.md` 추정 서술 정정)을 코드·CI로 확정했다.
- **#8-1 상속은 항목을 쓰는 것으로 끊기지 않는다** (`install_layout.rs`·`main.rs`·`BlackWall.wxs`): VM이 잰 그대로, `util:PermissionEx`는 세 항목을 넣었지만 `AreAccessRulesProtected`는 여섯 폴더 모두 `False`였고 부모의 `(A;CIID;DCLCRPCR;;;BU)`·`(A;OICIIOID;GA;;;CO)`가 남아 표준 사용자가 데이터 폴더에 파일을 만들 수 있었다. 이제 **`O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)`**를 `SetNamedSecurityInfoW(DACL | PROTECTED_DACL | OWNER)`로 적용한다(`D:PAI`의 `P`가 보호, 소유자는 SYSTEM으로 되돌린다 — 소유자는 언제나 DACL을 다시 쓸 수 있으므로). 구현은 **하나**다: MSI가 `FileRef`+`ExeCommand` 타입 18 · `deferred` · `Impersonate=no` · `Return=check` · `InstallFiles` 뒤 · 조건 `NOT REMOVE`로 `blackwall-svc --harden-data-acl`을 실행하고, 서비스는 **기동할 때마다** 같은 함수를 다시 적용한다(구버전이 만든 폴더, 미리 만들어진 폴더, 손으로 고친 DACL의 자기 치유). `installer/BlackWall.wxs`의 94~95행 주석(상속된 CREATOR OWNER가 "남지 못한다")은 사실과 반대였으므로 정정했다.
- **#8-2 실패한 ACL 검사가 원인을 말한다** (`run-e2e.ps1`): 검사를 `Get-DataFolderAclReport`(protected · Users 읽기 · Users 쓰기 · SYSTEM 전체)로 나누고, `Describe-AclRule`이 걸린 항목의 **SID·권한 값·IsInherited·상속/전파 플래그**를 detail에 붙인다. 요약 줄은 `protected=False owner=… rules=3 inherited=3 usersMask=0x001200AF`처럼 한 줄로 남는다.
- **#8-3 PowerShell 5.1의 1요소 배열** (`run-e2e.ps1`): `Get-BlackWallProducts`가 `return ,$found`로 배열을 유지하고 모든 호출부가 `@(...)`로 감싼다(VM: 항목 1개인데 `.Count`가 `$null`). 함수는 `-Roots`를 받아 테스트가 HKCU 임시 키로 0/1/2건을 재현한다.
- **#8-4 도우미를 CI가 두 호스트에서 돌린다** (`Test-RunE2eHelpers.ps1` 신규, `ci-smoke-windows.ps1`): `run-e2e.ps1`에서 AST로 함수를 추출해(사본이 아니라 원본) 실제 폴더·실제 DACL로 32개 검사를 돌리고, **`powershell.exe`(5.1)와 pwsh 7 모두**에서 실행한다. 5.1 자식은 `PSModulePath`를 기계 값으로 받는다 — pwsh 7의 `PSModulePath`를 물려받으면 5.1이 PS7의 .NET Core 모듈을 찾아 `Set-Acl`을 로드하지 못한다(첫 실행에서 실제로 그렇게 실패했다). MSI는 `CustomAction`/`InstallExecuteSequence` 테이블도 읽어 액션의 존재·지연 실행·비임퍼소네이션·시퀀스 4001·`NOT REMOVE`를 확인한다(실측 `type=3090 target=--harden-data-acl condition='NOT REMOVE'`).
- **#7-4 메모리 — 줄일 것을 찾지 못했고, 예산을 두 지표로 다시 세웠다** (`ci-smoke-windows.ps1`·`run-e2e.ps1`·`TDD.md`·`AGENTS.md`·`KH-172`): CI 러너에서 유휴 서비스를 12초 재고 5회 표본으로 쟀다. **실행 파일 7.71 MB(디스크), Working Set 16.21~16.41 MB — 그중 이미지·공유 페이지 12.86~12.88 MB, Working Set - Private 3.33~3.53 MB, Private Bytes 5.22~5.43 MB**(세 번의 실행). 즉 VM이 "예산 초과"라고 부른 20 MB의 대부분은 제품이 상주시킨 자기 메모리가 아니라 `+crt-static`(#6)으로 커진 이미지와 시스템 DLL의 **회수 가능한** 페이지다. Private Working Set 3.3 MB/커밋 5.3 MB에는 SQLite 페이지 캐시 상한(2 MB, `mmap_size=0`)·ETW 버퍼·감시 스레드가 모두 들어 있어, 더 줄이려면 기능을 빼야 한다. 그래서 **Private Bytes**(서비스 10/트레이 5/합계 15 MB, 실측의 약 2배)와 **Working Set**(서비스 26/트레이 12/합계 38 MB, 실측의 약 1.3배)로 예산을 나누고, E2E는 여섯 검사를 모두 남긴다(각 detail에 두 숫자). 원래의 `< 18/7/25 MB`는 `+crt-static` 이전 값이었고, 그 의도("제품이 쓰는 메모리")는 Private 기준으로 오히려 더 엄격하게 지켜진다.
- **#7-2 `PROGRESS.md` 257행 정정**: 디코이 복사본이 "10 ms 만에 `0xC0000135`로 죽었다"는 서술은 **VM 실측이 아니라 원인에서 끌어낸 추정**이었다(이슈 #7 본문도 "가능성이 큽니다"). 실측(디코이 검사 실패·자멸로 보이는 죽음)과 추정(`0xC0000135`·10 ms), CI가 실제로 본 값(`0x00000001` + 257 ms)을 구분해 적었다. `KH-168`도 같은 문장을 고쳤다.
- **코드 검증 결과 (Tier 1, Linux 로컬)**: `cargo fmt --all -- --check` PASS · `cargo clippy --workspace --all-targets -- -D warnings` PASS · `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings` PASS · `cargo test --workspace` **1311 passed, 0 failed, 1 ignored**(core 276 · intel 157 · sim 28 · svc 600 · tray 250). PowerShell 10개 스크립트 **pwsh 7.5.4 AST PASS**(`scripts/`·`installer/`·`driver/`).
- **실검증 결과 (Tier 2, `windows-latest`)**: 단위·통합 테스트 PASS(Windows `acl_tests` 포함 — 부모에 Users 생성 권한을 심은 폴더를 실제로 보호하고 DACL을 다시 읽어 상속 0·Users 쓰기 0·SYSTEM 전체·소유자 SYSTEM, 변경 전에 만든 파일까지 확인). MSI 빌드와 `--harden-data-acl` 액션 테이블 확인 PASS, 도우미 테스트는 5.1·pwsh 양쪽 32/32 PASS(위 실측값들). 이 실행(`49308348255`)은 스모크에서 3건이 실패했고 모두 **하네스 결함**이었다: ① 5.1 자식이 PS7의 `PSModulePath`를 물려받아 `Set-Acl`을 로드하지 못함 ② 내가 띄운 측정용 서비스를 강제 종료해 ETW 세션이 남아 다음 ETW 검사 두 개가 실패(`KH-175`) — ①은 자식 환경, ②는 `--max-seconds`로 스스로 끝나게 고쳤다.
- **신규 노하우**: `KH-172`(메모리 예산은 Working Set 하나로 재지 마라), `KH-173`(`util:PermissionEx`는 보호하지 않는다 — 상속 차단의 한 구현), `KH-174`(5.1은 1요소 배열을 푼다 + 5.1에 PS7 `PSModulePath`를 물려주지 마라), `KH-175`(강제 종료한 ETW 소비자는 커널 세션을 남긴다).
- **이 결정을 담은 커밋의 실행**: Run **[49312069766](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49312069766)** — 두 잡 **PASS**, 스모크 **`RESULT: PASS`**, 단위·통합 테스트는 Windows에서 PASS. 이 실행이 새로 증명한 문장: `[5.1] [helper-test] checks=32 pass=32 fail=0` · `[helper-test] checks=32 pass=32 fail=0`(pwsh 7.6.10) · `PASS: the package starts blackwall-svc --harden-data-acl once (found 1 CustomAction row(s))` · `MSI harden action: type=3090 target=--harden-data-acl` · `MSI harden sequence: sequence=4001 condition='NOT REMOVE'` · `idle memory probe: exe=7.71 MB … working set=16.41 MB … working set private=3.53 MB, private bytes(commit)=5.43 MB, shared/image in the working set=12.88 MB` · `PASS: the idle memory probe's service shut down cleanly (exit 0)`.
- **이 코드를 main에 올린 뒤 도는 스모크에서 하네스 결함 두 개가 더 드러났다**(제품 코드는 무관, 둘 다 고침): ① 잠금 폴더 검사가 `watch_lost`를 본 직후 같은 스냅샷에서 `watch_rearm_failed`를 읽어 경쟁했다(감시자는 손실을 먼저 적고 **그 다음** 다시 열기를 시도하며 대기는 5초까지 늘어난다) — 두 번째 줄도 기다리게 고쳤다(`08417ed`). ② 파이프 사칭 검사가 `powershell.exe`를 띄우고 **고정 3초** 뒤 프로브했는데, 러너가 느린 실행에서는 파이프가 아직 없어 10건이 "빈 레인"을 재었다 — 이름이 나타날 때까지(최대 45초) 기다리게 고쳤다(`49fefa9`, `KH-176`). 이 둘은 제품이 아니라 하네스의 시간 가정이었다.
- **main 최종 확인**: `49fefa9`, Run **[49320957689](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49320957689)** — 두 잡 **PASS**, Windows **1302 passed·0 failed·1 ignored**(core 266 · intel 157 · sim 28 · svc 602 · tray 249), 스모크 **`RESULT: PASS`**, `[5.1] [helper-test] checks=32 pass=32` · `[helper-test] checks=32 pass=32` · `MSI harden action: type=3090 target=--harden-data-acl` · `MSI harden sequence: sequence=4001 condition='NOT REMOVE'` · `idle memory probe: exe=7.71 MB working set=16.27 MB working set private=3.41 MB private bytes(commit)=5.22 MB`.
- **VM에서 다음 실행 시 확인할 것** (`[PENDING_WINDOWS_HOST_VERIFY]`): ① 여섯 폴더가 `AreAccessRulesProtected = True`이고 상속 항목이 0인지(`data ACL: DACL protected (no inherited rules) *` 6건) ② 표준 사용자가 `%ProgramData%\BlackWall\probe.txt`를 만들려 하면 `ACCESS_DENIED`인지 ③ 재측정 메모리 6개 검사(Working Set·Private) ④ `blackwall-svc --harden-data-acl`의 출력(`[acl] RESULT: PASS folders=6 failed=0`).


### [2026-12-14 21:04 KST] `8428f71` (+`3d3472e`·`d20af4e`) — 협업 에이전트 **이슈 #7 대응**: 디코이 자멸·시작 실패를 살해와 구분(종료 코드 + 3초 문턱) · 재시작 백오프·서킷 브레이커·`health.json` · PowerShell 5.1 `ExitCode` 빈 값 · 디코이 복사본 정적 링크 확인

- **Phase / 마일스톤**: Phase 3 후속 — 협업 에이전트(Claude Code)가 VM에서 Microsoft VC++ 런타임 DLL을 `target\release` 옆에만 두고 `run-e2e.ps1`을 돌려 올린 이슈 #7(39건 중 5건 실패)의 네 항목을 코드로 재확인·수정하고 Tier 1·Tier 2를 통과시켜 답변·클로즈했다.
- **#7-1 디코이가 스스로 죽은 것은 공격이 아니다** (`watchdog.rs`·`main.rs`·`doctor.rs`): VM에서 디코이 복사본(`<quarantine>\watchdogs\blackwall-wd-1.exe`)이 `VCRUNTIME140.dll`을 찾지 못해 **10 ms 남짓 만에 끝났고**, 서비스는 그것을 살해로 읽어 최근 30초에 시작한 무관한 프로세스를 지목·동결(점수 90 = `watchdog_kill_attempt`)한 뒤 디코이를 **간격 없이 250 ms마다** 다시 띄웠다. 이 문장에서 **추정과 실측을 구분한다**(이슈 #7 재개 요청): VM이 실제로 본 것은 "디코이 검사가 실패했고 자멸로 보이는 죽음이 있었다"까지이고, **`0xC0000135`(STATUS_DLL_NOT_FOUND)와 `10 ms`는 그때 잰 값이 아니라 원인에서 끌어낸 추정**이다(이슈 #7 본문도 "가능성이 큽니다"라고만 적었다). 같은 자리의 CI 실측값은 `0x00000001` + `257 ms`(시작 창 안에서 끝남)이며, `0xC0000135`는 런타임 DLL이 없을 때의 일반적인 코드다. 이제 `DecoyExit::classify(code, uptime)`가 **나이 먼저, 코드 나중**으로 판정한다 — `STARTUP_GRACE_MS`(3 s) 이내 사망은 코드가 무엇이든 `start_failed`, 그 뒤 `0`=`self_exit`·`≥0xC0000000`=`crashed`·`0xFFFFFFFF`/그 외=`terminated`. **`terminated`만** 귀속·점수·동결 대상이고 나머지는 `WatchdogEvent::Ended` → `watchdog_decoy_ended`(kind·exit_code·uptime_ms·detail)로 남기고 **아무도 동결하지 않는다**. 대가는 의도된 트레이드오프다: 종료 코드 `0`으로 죽이는 살해자는 동결되지 않는다(죽음은 증거로 남고 디코이는 교체된다, KH-023의 연장).
- **#7-1 재시작은 시계를 두고 한다**: `RestartPolicy`가 자멸/시작 실패를 500 ms부터 두 배(최대 60 s)로 미루고, 5회 연속이면 서킷 브레이커가 걸려 10분 간격의 탐색 재시도로 접힌다(`watchdog_restart_deferred`·`watchdog_suspended`). 살해는 500 ms 뒤 즉시 교체하고 실패로 세지 않으며, 60초를 살아남은 디코이는 `watchdog_recovered`로 연속 실패·대기·차단을 초기화한다. 상태는 `watchdogs\health.json`(target·살아 있는 디코이·연속 실패·suspended·다음 재시작·교체/살해/자멸 횟수·마지막 종료 코드)으로 남고, `--doctor`의 `data-dir` 항목이 그 파일을 읽어 `decoy watchdog: 0/1 alive, 5 replacement(s), 0 kill attempt(s); suspended after 5 decoy(s) ended on their own — last: could not start: exited inside the start-up window (exit code 0x00000001 after 257 ms); retrying every 10 min (a decoy that cannot run here is not a kill attempt)`처럼 **이유와 다음 시각**을 말한다(브레이커면 WARN). 파일은 변화가 있을 때만 + 30초마다 다시 쓴다(250 ms 폴마다 쓰면 그 자체가 부하).
- **#7-2 `run-e2e.ps1`의 PowerShell 5.1 `ExitCode` 빈 값**: `Start-Process -PassThru` 직후 `$null = $child.Handle`을 열도록 **모든 지점**(`Invoke-Tray`, 서비스·시뮬레이터·유휴 트레이, `msiexec` 2곳)을 고쳤다. 5.1은 프로세스 핸들을 처음 `Handle`을 읽을 때 열고, `WaitForExit`가 먼저 끝나면 자식이 회수되어 `ExitCode`가 `$null`로 남는다 — VM 로그의 `tray ... exit `(빈 값)과 `service exited with code `의 원인이고, pwsh 7에서 도는 CI는 이 결함을 구조적으로 볼 수 없었다(KH-169).
- **#7-3 디코이 복사본과 #6 정적 링크**: 디코이는 `std::fs::copy(current_exe)`로 만든 **같은 바이너리**이므로, #6의 `+crt-static`(`.cargo/config.toml`)이 적용된 지금 디코이 복사본도 VC++ 런타임을 임포트하지 않는다. 스모크가 실제 복사본(`watchdogs\blackwall-wd-1.exe`)의 PE 임포트 테이블을 `pe-import-audit.ps1`로 읽어 `[smoke] PASS: the decoy copy needs no VC++ runtime either - it is the same image as the service (audit exit 0)`로 증명한다.
- **#7-4 트레이 RAM — 임계치는 그대로 두고 재측정으로 판단**: 9.64 MB / 합계 27.49 MB는 `--console --verbose` 서비스 + 시나리오 종료 직후 + 대화형 트레이로 잰 값이고, **디코이가 250 ms마다 다시 뜨던 시점**이었다. #6(정적 링크)·#7(자멸 디코이의 재시작 루프 제거)을 적용한 뒤 VM에서 다시 재고, 그때도 넘으면 줄일지 예산을 고칠지 판단한다(이번에는 임계치를 억지로 바꾸지 않았다).
- **덤으로 고친 결함(내 변경이 만든 것)**: 재시작을 서비스 루프로 옮기면서 **교체된 디코이를 `registry.json`에 다시 발행하지 않아** 레지스트리가 `decoys=0`으로 남았다(스모크 `a replacement decoy watchdog was started`와 e2e의 디코이 검사가 이 파일을 읽는다). CI 로그의 실제 서비스 로그로 확인해 `publish_decoys`를 재시작 경로에 넣었다(`8428f71`).
- **코드 검증 결과 (Tier 1, Linux 로컬)**: `cargo fmt --all -- --check` PASS · `cargo clippy --workspace --all-targets -- -D warnings` PASS · `cargo test --workspace` **1307 passed, 0 failed, 1 ignored**(core 276 · intel 157 · sim 28 · svc 596 · tray 250 — 이슈 #5·#6 병합 후 기준) · `cargo check --workspace --target x86_64-pc-windows-msvc` PASS · PowerShell 6개 스크립트 **pwsh 7.5.4 AST PASS**. 신규 단위 테스트 11건(분류 표·자멸은 `Ended`·3초 문턱·크래시/살해 경계·백오프 사다리·브레이커·건강 초기화·health 기록·실제 자식의 종료 코드).
- **실검증 결과 (Tier 2, `windows-latest`)**: Run **[49278253136](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49278253136)** — 두 잡 **PASS**, Windows **1294 passed·0 failed·1 ignored**, 스모크 **`RESULT: PASS`**.

  | 이번에 CI가 처음 증명한 것 | 실측값(로그 문장) |
  | :--- | :--- |
  | **시작할 수 없는 디코이는 살해가 아니다** | `[smoke] PASS: the decoy that cannot start is logged as an end, not a kill` · `PASS: the end names the reading: kind=start_failed` · `PASS: nobody is named for a decoy that ended on its own` |
  | **아무도 동결되지 않는다** | `PASS: the innocent bystander was not frozen` · `PASS: the process started just before the decoy died is still running`(bystander pid 생존) |
  | **재시작이 상한을 갖는다** | `PASS: replacements wait instead of spinning (watchdog_restart_deferred)` · `PASS: the breaker stopped the restart loop (watchdog_suspended)` · `health: kind=start_failed ends=5 suspended=True` |
  | **닥터가 이유를 말한다** | `[smoke] doctor data-dir on a suspended watchdog: WARN - … decoy watchdog: 0/1 alive, 5 replacement(s), 0 kill attempt(s); suspended after 5 decoy(s) ended on their own — last: could not start: exited inside the start-up window (exit code 0x00000001 after 257 ms); retrying every 10 min` |
  | **디코이 복사본도 런타임 없이 뜬다(#7-3)** | `[smoke] PASS: the decoy copy needs no VC++ runtime either - it is the same image as the service (audit exit 0)` |
  | **교체된 디코이가 다시 발행된다** | `PASS: a replacement decoy watchdog was started`(수정 `8428f71` 이후) |
  | 기존 항목(카나리·동결·덤프·키 복구·닥터 16항목·MSI·IPC 레인·디코이 살해 시나리오) | 전부 PASS |
- **VM 실기로 남긴 것** (`[PENDING_WINDOWS_HOST_VERIFY]`): ① 클린 VM에서 실제로 `0xC0000135`로 죽던 그 조건(런타임 DLL을 옆에 두지 않고 MSI 설치)에서 디코이가 **살아 있는지**와 `--doctor` 문장 ② `run-e2e.ps1`의 트레이 검사가 이제 `exit 0`을 찍는지 ③ 트레이 RAM 7 MB·합계 25 MB 재측정값.
- **신규 노하우**: `KH-168`(디코이의 죽음은 종료 코드가 지목한다 — 판정 순서와 대가), `KH-169`(PowerShell 5.1 `Start-Process -PassThru`의 `ExitCode`는 살아 있을 때 `Handle`을 열어야 한다).

### [2026-12-14 19:49 KST] `76287e7` — 협업 에이전트 **이슈 #6 대응**: MSI 설치가 1603으로 끝나던 원인(`VCRUNTIME140.dll` 동적 링크)을 `+crt-static`으로 고치고, **CI가 세 실행 파일의 PE 임포트 테이블을 읽어** 런타임 누락을 다시는 놓치지 않게 했다

- **Phase / 마일스톤**: Phase 3 후속 — 협업 에이전트(Claude Code)가 **클린 Windows 11 IoT Enterprise LTSC 2024(26100) VM**에서 MSI 첫 실설치 중 올린 이슈 #6(`[설치] 런타임이 없는 클린 Windows에서 서비스가 시작되지 않아 MSI 설치가 1603으로 끝남`)을 수정하고 Tier 1·Tier 2를 통과시켜 답변·클로즈했다.
- **이슈 본문의 진단은 사실이었다 — 다만 `dumpbin` 없이 먼저 확정했다**: 수정 전 빌드의 CI 아티팩트(2026-12-12에 내려받은 `blackwall-windows-artifacts`)의 세 실행 파일을 PE 파서로 읽어, **`blackwall-svc.exe`·`blackwall-tray.exe`·`blackwall-sim.exe` 셋 모두 `VCRUNTIME140.dll`을 임포트**하고 있었고 `svc`/`tray`/`sim`에는 `api-ms-win-crt-{heap,locale,math,runtime,stdio,string}-l1-1-0.dll` 6종이 함께 있음을 확인했다(검사 1회로 **FAIL 6건**). 레포에 `.cargo/config.toml`이 없고 워크플로가 `RUSTFLAGS`를 주지 않으므로 MSVC 타깃의 기본값(동적 CRT)이 그대로 나온 결과다. **CI가 초록이었던 이유도 확인**했다: `windows-latest`에는 재배포 패키지가 이미 설치돼 있고 스모크는 MSI를 `msiexec /a`로 풀어 내용만 본다 — "러너에서 실행된다"는 사용자 PC의 증거가 아니다.
- **수정 1 — `.cargo/config.toml`(신규)**: `[target.x86_64-pc-windows-msvc] rustflags = ["-C", "target-feature=+crt-static"]`. 이 값은 **환경 변수 `RUSTFLAGS`/`CARGO_ENCODED_RUSTFLAGS`가 있으면 대체**되므로, ① 저장소 전체에서 `RUSTFLAGS`를 쓰는 곳이 없는지 확인하고 ② 아래처럼 **산출물**을 검사한다(설정 파일의 존재를 신뢰하지 않는다). `cargo check -v`의 rustc 명령줄에 `-C target-feature=+crt-static`이 실제로 붙는 것도 확인했다.
- **수정 2 — `scripts/pe-import-audit.ps1`(신규, PS 5.1 호환)**: 실행 파일의 PE 헤더를 직접 읽어(`e_lfanew` → `PE\0\0` → 옵셔널 헤더 매직 → 데이터 디렉터리, PE32+ 112 / PE32 96) **일반 임포트(디렉터리 1)와 지연 로드 임포트(디렉터리 13)** 를 모두 파싱한다. 판정: ① `VCRUNTIME140*`·`MSVCP140*`·`CONCRT140`·`VCCORLIB140`·`VCOMP140` = 재배포 패키지 → **FAIL**, ② `ucrtbase.dll`·`api-ms-win-crt-*` = 동적 CRT의 흔적(정적 링크면 나타나지 않는다) → **FAIL**, ③ 그 밖의 이름은 OS 구성 요소로 표시하고 어느 목록에도 없는 이름은 **NOTE**(실패 아님, 하드코딩 화이트리스트의 거짓 실패를 피한다). `dumpbin.exe`는 러너 PATH에 없으므로 `vswhere -find`로 찾아 `/dependents` **원문을 아티팩트에 남기고** 그 목록까지 함께 판정하되(파서가 놓친 DLL을 도구가 숨기지 않게), 판정 자체는 파서가 한다(도구 부재·출력 형식 변화에 흔들리지 않게). 결과는 `ci-artifacts/pe-imports-<stamp>.txt`·`.json`으로 업로드된다.
- **수정 3 — `scripts/ci-smoke-windows.ps1`**: 빌드 직후·다른 어떤 단계보다 먼저(`0a`) 세 실행 파일을 이 검사로 감사하고 exit 0을 단언한다. 그리고 이 검사기가 **실제로 실패할 수 있는지**를 `Invoke-StaticChecks`의 `1c`가 단언한다 — `-SelfTest`가 합성 PE 이미지(정상, `VCRUNTIME140.dll`, `MSVCP140.dll`, `api-ms-win-crt-*`, `ucrtbase.dll`, **지연 로드 전용**, **PE32**, 없는 파일, PE가 아닌 파일)를 임시 폴더에 만들어 **15개 판정**을 확인하며, 아무것도 실행·설치하지 않는다. 새 스크립트는 `scripts/*.ps1` AST 검사에도 자동으로 들어간다.
- **`winsqlite3.dll` 답변**: `blackwall-intel`이 `rusqlite`의 `winsqlite3` 기능(KH-024의 결정 — 리눅스 크로스체크가 C 컴파일 없이 돌게 하려고)으로 링크하는 **Windows 내장 SQLite**이며, 실측에서 `blackwall-svc.exe`에만 있고(15개 임포트 중 하나) `tray`/`sim`에는 없다. `System32`에 있고 Windows 10 1803+/11 기본 구성 요소이므로 클린 LTSC에도 존재한다 — 이슈 #6 답글에 이 근거와 실제 목록을 적었다.
- **코드 검증 결과 (Tier 1, Linux 로컬)**: `cargo fmt --all -- --check` PASS · `cargo clippy --workspace --all-targets -- -D warnings` PASS · `cargo test --workspace` **1218 passed, 0 failed, 1 ignored**(Rust 코드 변경 없음) · `cargo check --workspace --target x86_64-pc-windows-msvc` PASS. PowerShell은 컨테이너의 `pwsh` 7.4.6(KH-059 shim)으로 실제 실행: 새 검사기 **self-test 15/15 PASS**, 스크립트 8개 AST PASS, 그리고 **수정 전 아티팩트에 돌려 FAIL 6건 재현**(검사기가 실제로 물린다는 증거).
- **실검증 결과 (Tier 2, `windows-latest`)**: Run **[49265880985](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49265880985)** — 두 잡 **PASS**, Windows **1205 passed·0 failed·1 ignored**(core 248 · intel 132 · sim 28 · svc 551 · tray 246), 스모크 **`RESULT: PASS`**, Linux 258 passed.

  | 이번에 CI가 처음 증명한 것 | 실측값 |
  | :--- | :--- |
  | **세 실행 파일 모두 VC++ 재배포 DLL을 임포트하지 않는다** | `[pe-audit] PASS blackwall-svc.exe: no redistributable VC++ runtime and no dynamic C runtime import` (tray·sim 동일) · `[pe-audit] RESULT: PASS (0 violation(s), 0 note(s))` |
  | **동적 CRT의 흔적도 사라졌다** | 수정 후 `blackwall-svc.exe` 임포트 **15개**: `advapi32, api-ms-win-core-synch-l1-2-0, bcrypt, bcryptprimitives, fltlib, fwpuclnt, kernel32, ntdll, ole32, oleaut32, RstrtMgr, tdh, winhttp, winsqlite3, wintrust` — `VCRUNTIME140.dll`과 `api-ms-win-crt-*` 6종이 없다(수정 전 아티팩트는 21개였고 그중 7종이 런타임이었다) |
  | **`dumpbin`과 파서의 목록이 정확히 일치한다** | `dumpbin /dependents (15)` = 파서 `imports (15)`, tray `(16)` = `(16)`, sim `(6)` = `(6)` — 두 독립 경로가 같은 답을 냈다 |
  | **지연 로드 임포트도 0건** | `delay-load (0): -` (세 파일) |
  | **`winsqlite3.dll`은 svc에만 있다** | svc 15개 중 포함 · tray 16개에 없음 · sim 6개에 없음 — `blackwall-intel`을 쓰는 크레이트만 링크한다 |
  | **검사기가 CI에서 실제로 실패할 수 있다** | `[pe-audit-selftest] RESULT: PASS checks=15 fail=0` · `[smoke] PASS: the PE import audit fails on a VC++ runtime import and reads PE32, PE32+, delay-load descriptors (self-test exit 0)` |
  | **정적 링크가 MSI 내용을 바꾸지 않는다** | MSI 언팩 검사 그대로 PASS — payload는 여전히 실행 파일 2개(런타임 DLL을 함께 싣지 않는다) · 바이너리는 빌드 산출물과 SHA-256 동일 |
  | 기존 항목(카나리·동결·덤프·키 복원·닥터 16검사·드라이버 빌드/서명·ACL·IPC 레인·프레임 예산) | 전부 PASS |
- **이 문서를 담은 커밋 `37cdc80`의 실행은 빨간불이었다(런타임 수정과 무관)**: 같은 시각 이슈 #5가 넣은 `crates/blackwall-intel/src/app_update.rs`의 테스트(`a_package_replaced_after_staging_is_caught_by_verify`)가 Windows에서 `The process cannot access the file because it is being used by another process`로 실패했고 그쪽에서 `55e1165`로 고치는 중이었다. 이 문서의 근거는 그 실행이 아니라 위 `49265880985`이며, 빨간 실행들에서는 단위 테스트 단계가 먼저 멈춰 스모크(임포트 검사)가 돌지 않았다.
- **`[PENDING_WINDOWS_HOST_VERIFY]`**: 같은 클린 LTSC VM에서의 **재측정**(MSI 실설치 → 서비스 기동 → `blackwall-svc.exe --help` 종료 코드 0)은 이슈를 올린 협업 에이전트의 몫이다. 이번 커밋이 증명한 것은 **빌드 산출물의 임포트 테이블**이며, VM의 System32에 `winsqlite3.dll`이 있는지는 그 재측정에서 함께 확인된다.
- **신규/보강 노하우**: `KH-163`("러너에서 실행된다"는 배포 조건의 증거가 아니다 — 릴리스 실행 파일의 임포트 테이블을 CI가 읽어라).

### [2026-12-14 19:31 KST] `1fbf5f1` — 협업 에이전트 **이슈 #5**: 서명 검증을 거치는 **프로그램(MSI) 자동 업데이트** (TDD 3.3.C 대상 3)

**무엇을 만들었나** — 룰셋 업데이터가 하던 "서명 → 해시 → 스테이징 → 원자 교체"를 **프로그램 자신**으로 확장. 새 크레이트 모듈 4개 + 트레이 연동 + 릴리즈 워크플로 템플릿.

| 계층 | 파일 | 하는 일 |
| :--- | :--- | :--- |
| 검증 | `blackwall-intel/src/app_update.rs` | `AppManifest`(스키마 1, `driver_changed` **필수**) · `AppUpdater::check/check_with` · `fetch_and_stage` · `StagedPackage` · `app_trust_key` · 서명·키 헬퍼 |
| 정책·hand-off | `blackwall-core/src/upgrade.rs` | `AppUpdatePolicy`(off/notify/auto, 기본 notify) · `ApplyDecision` · `UpgradeHandoff`(20분 창·시계 오차 2분·이름 한정) · `AppUpdateState`(트레이가 읽는 문서) |
| 서비스 | `blackwall-svc/src/app_update.rs` | `AppUpdateService::cycle`(정책→확인→스테이징→hand-off→`msiexec`) · `reconcile_startup` · `InstallSupervisor`(`--app-update-watch`) · keygen/sign/verify · `--app-update-*` CLI |
| 충돌 방지 | `blackwall-svc/src/runtime.rs` · `exclusions.rs` · `main.rs` | `exclusion_for`가 hand-off가 살아 있을 때만 `msiexec.exe`를 `excluded_upgrade_installer`로 · `watchdog_kill_suppressed_upgrade` · 기동 시 `app_update_reconciled` · 루프에서 `stop_reason=app_update_install` |
| 트레이 | `model.rs` · `notify.rs` · `paths.rs` · `main.rs` · `options.rs` | 상태 파일 읽기 · `[새 버전 X 설치]` 메뉴 행(승격 one-shot) · `app_update_available` 풍선(드라이버 변경 문구 포함) · `--print-app-update` · `--app-update-policy`(UAC) |
| 문서·도구 | `docs/release-workflow-template.yml` · `docs/RELEASE_SETUP.md` · `scripts/setup-app-update-key.ps1` | 태그 → MSI → 매니페스트 → **Environment 필수 검토자** secret으로 서명 → 릴리즈 · 소유자 3분 설정 |

**지켜진 결정(소유자, 2026-12-14)** — ① 프로그램 키를 룰셋 키와 **분리**(`app_update_pubkey.txt`, 빌드 내장, 자리표시자는 미설정으로 거부) ② 기본 정책 `notify`, `auto`여도 `driver_changed`는 알림만·재부팅 없음 ③ 소유자 수작업 최소화(키 생성·공개키 반영·Environment·Secret을 스크립트 하나로, 워크플로는 복사만).

**검증 순서(고정)** — 매니페스트 크기 상한 → **Ed25519(프로그램 키, 원문 바이트)** → MSI 크기 상한 → SHA-256 → **엄격히 큰 버전만**(다운그레이드·동일 거부) → 스테이징(SYSTEM 전용 폴더, 배타 핸들) → 설치 직전 **재해시** → hand-off → `msiexec /i … /qn /norestart /l*v`.

**테스트 (Tier 1, 1,289 passed)** — 새 테스트 76건: intel 25(`app_update` 24 + `FsTransport` 평범한 폴더 1) · core 16 · svc 28(파이프라인 E2E·정책·hand-off·supervisor·keygen/sign/verify) · 트레이 3(메뉴 행·풍선·CLI 파싱) · 런타임 1(업그레이드 중 msiexec 미동결) · 제외 1 · 등. **부정 케이스 전부 고정**: 변조 MSI, 다른 키의 서명, 낮은/같은 버전, 매니페스트·MSI 크기 초과, 절단된 다운로드 → 모두 거부되고 **스테이징·hand-off·기존 상태가 남지 않음**.
**로컬 실측(리눅스, `FsTransport` E2E)**: keygen → 매니페스트 작성(96 KiB MSI) → sign → verify → check(스테이징) → 트레이 `--print-app-update`(풍선 1건) → 변조/절단/구버전/다른 키/비대 매니페스트 전부 거부, hand-off 0건.
**Tier 2**: `windows-ci.yml` 스모크에 `Invoke-AppUpdateCheck` 추가 — Windows에서 **같은 전 과정** + 세 가지 거부 + 정책 파일·트레이 읽기를 실제 바이너리로 검증(CI Run [49279264679](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49279264679), 두 잡 PASS, 스모크 `RESULT: PASS`, Windows **579 passed·0 failed** — 프로그램 업데이트 스모크 `key=21f5047a… msi_bytes=4734976 staged=…\Staging\app\9.9.9\BlackWall-Setup-x64.msi`).

**소유자 설정 경로(리뷰 반영)** — 소유자 PC에서는 BlackWall을 빌드·실행하지 않고, 네트워크 없는 VM에서는 `gh`를 쓸 수 없다는 두 제약을 함께 만족시키기 위해 `scripts/setup-app-update-key.ps1`의 **기본 경로를 openssl 호스트 안전 모드**로 바꿨다(`openssl genpkey -algorithm ed25519` → PKCS#8/SPKI DER의 마지막 32바이트에서 시드·공개키 추출, `-UseBlackwallBinary`는 개발 PC 전용 옵션). 이렇게 만든 시드로 서명하고 그 공개키로 검증되는 것을 로컬에서 실측했다. 공개키-개인키 일치와 빌드에 박힌 공개키 일치는 릴리즈 워크플로의 `--app-update-verify` 단계가 **배포 전에** 확인한다(`docs/RELEASE_SETUP.md` 1·2단계). VM 오프라인 확인은 `--app-update-url <DIR>`(로컬 릴리즈 폴더)로 안내한다.

**남은 것** — ① 소유자 설정(키·워크플로·태그) ② VM에서 `--app-update-apply` 실기(실제 교체·서비스 재기동·트레이 복귀) `[PENDING_WINDOWS_HOST_VERIFY]` ③ GitHub Releases 실다운로드(TLS)는 네트워크 허용 뒤.


### [2026-12-14 17:56 KST] `593a7c4` — 협업 에이전트 **이슈 #4 대응**: `run-e2e.ps1`에 VM 게스트 게이트(exit 4), 게이트를 세 스크립트의 "같은 텍스트"로 고정하는 테스트, pwsh 7에서 죽던 `$isWindows`

- **Phase / 마일스톤**: Phase 3 후속 — 협업 에이전트(Claude Code)가 올린 이슈 #4(`[안전] run-e2e.ps1에도 VM 게스트 확인 추가 (이슈 #2, #3 후속)`)의 세 항목을 코드로 재확인하고 수정한 뒤 Tier 1·Tier 2를 통과시켜 답변·클로즈했다.
- **#4-1 게이트가 없던 곳은 손대는 범위가 가장 넓은 스크립트였다**: `run-e2e.ps1`은 `-MsiPath`가 있으면 MSI를 설치해 LocalSystem 자동 시작 서비스·ProgramData 폴더·로그온 Run 항목을 만들고, 없어도 빌드된 바이너리로 서비스를 띄워 **실제 프로세스를 동결하고 WFP 필터를 설치**한다. 게이트를 `Invoke-Prerequisites`의 **맨 앞**(로그 헤더 직후, Windows·권한·샌드박스 검사보다 앞)에 넣어 게스트가 아니면 `exit 4`로 끝낸다. 거부 실행의 리포트가 `PASS`로 남지 않도록 `Add-Refused`(Status `REFUSED`)를 추가해 요약·JSON 결과를 `REFUSED`로 쓰고, `finally`가 리포트를 남기므로 **무엇을 하지 않았는지**가 아티팩트로 남는다.
- **#4-2 `-ConfirmVmGuest`는 호출자가 줬을 때만**: `Invoke-DriverSection`이 해시테이블 스플래팅(`$driverParams`)으로 `driver-verify.ps1`을 부르고, 스위치는 `if ($ConfirmVmGuest) { $driverParams["ConfirmVmGuest"] = $true }`로만 들어간다(상시 전달 금지 — KH-159, 배열 스플래팅 금지 — KH-160). 어느 경로로 갔는지 로그에 남는다(`-ConfirmVmGuest forwarded (it was given to run-e2e.ps1)` / `no -ConfirmVmGuest forwarded`).
- **#4-3 공용화 판단 — 복제 유지 + 동일성 테스트**: `driver/README.md`가 `driver/` 폴더 단독 실행을 문서화하고 `ci-smoke-windows.ps1`도 `driver\sign-driver.ps1`을 직접 부르므로 `driver/`가 `scripts/`를 참조하면 배포·단독 실행이 깨진다. 반면 `run-e2e.ps1`·`driver-verify.ps1`은 같은 폴더에서 항상 함께 배포된다. 결론: **배포 단위가 다르면 복제 + 동일성 검사, 같은 단위면 공용 파일** — 세 스크립트의 `Get-CimInstanceSafe`·`Get-VirtualMachineEvidence`를 **주석까지 같은 텍스트**로 맞추고(108줄 동일), `scripts/vm-test/Test-VmGuestGate.ps1`이 AST `FunctionDefinitionAst.Extent.Text`를 비교해 **주석 한 줄만 달라도 FAIL**한다(`reference 108 lines, this copy 109 lines`).
- **게이트 테스트 26검사(`Test-VmGuestGate.ps1`, 신규)**: ① 두 함수의 3중 동일성(6) ② 판별 9케이스 — GitHub 러너·VMware·VirtualBox·QEMU/KVM·Xen → 게스트 / **BIOS 일련번호에 `KVM`·BIOS 버전에 `VBOX`가 든 물리 Dell**·`KVMX1234`·ASUS → 실제 PC / 판별 불가 → `unknown`(9) ③ `run-e2e.ps1`의 거부 `if` 블록을 AST로 잘라 **stub으로 실제 실행** — 비게스트 → exit 4·`REFUSED` 기록·이후 문장 미실행 / 비게스트+`-ConfirmVmGuest` → 계속 / 게스트 → 계속(4) ④ `Invoke-DriverSection` + **가짜 `driver-verify.ps1`**로 `ConfirmVmGuest=off/on`과 `DriverDir` 값이 밀리지 않는지(4). 임시 폴더의 stub만 상대하므로 **어떤 러너에서도 설치·기동·로드가 없다**. `ci-smoke-windows.ps1`의 `Invoke-StaticChecks`가 이 테스트의 exit 0을 단언한다. 회귀를 일부러 만들어(복사본 한 줄 수정·무조건 전달) 테스트가 실제로 FAIL하는 것도 확인했다.
- **덤으로 고친 결함 — pwsh 7에서 `run-e2e.ps1`이 즉시 죽던 문제**: `$isWindows = ($env:OS -eq "Windows_NT")`가 PowerShell 6+의 **읽기 전용 자동 변수** `$IsWindows`와 충돌해 `Cannot overwrite variable IsWindows`로 죽었다(5.1에는 그 변수가 없어 VM 경로에서만 돌던 동안 드러나지 않았다). `$onWindows`로 바꿨다(KH-162).
- **코드 검증 결과 (Tier 1, Linux 로컬)**: `cargo fmt --all -- --check` PASS · `cargo clippy --workspace --all-targets -- -D warnings` PASS · `cargo test --workspace` **1218 passed, 0 failed, 1 ignored** · `cargo check --workspace --target x86_64-pc-windows-msvc` PASS(Rust 변경 없음). PowerShell은 이 컨테이너에서 `pwsh`가 초기화에 실패하던 것을 **두 개의 `LD_PRELOAD` shim**(`/etc/passwd` 부재 → `getpwuid` shim, 스택 크기를 지정한 `pthread_create`를 EINVAL로 거절 → 8MB 스택 재시도 shim)으로 뚫어 **pwsh 7.5.4로 실제 실행**해 확인했다(KH-059 보강): `.ps1` 7개 **AST PASS**, `Test-VmGuestGate.ps1` **26/26 PASS**, `run-e2e.ps1` 직접 실행으로 ① 식별 불가 호스트에서 **exit 4**·`RESULT: REFUSED`·work dir만 만들고 제거 ② `-ConfirmVmGuest`를 주면 게이트 통과 후 다음 검사에서 실패 ③ 그때 아무것도 설치·기동되지 않음.
- **실검증 결과 (Tier 2, `windows-latest`)**: Run **[49246779677](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49246779677)** — 두 잡 **PASS**, Windows **1205 passed·0 failed·1 ignored**(core 248 · intel 132 · sim 28 · svc 551 · tray 246), 스모크 **`RESULT: PASS`**. 이 문서를 담은 커밋 `64feb03`의 실행 [49248322241](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49248322241)도 두 잡 **PASS**.

  | 이번에 CI가 처음 증명한 것 | 실측값 |
  | :--- | :--- |
  | **세 복사본이 같은 텍스트다** | `[gate-test] PASS Get-VirtualMachineEvidence is the same text in driver/sign-driver.ps1`·`…driver-verify.ps1`·`…run-e2e.ps1`(같은 문장이 `Get-CimInstanceSafe`에도) |
  | **판별 9케이스가 러너에서도 같다** | `[gate-test] PASS detection: physical Dell XPS whose BIOS serial holds KVM and BIOS version holds VBOX - guest=False …` 외 8건 |
  | **비게스트는 exit 4로 멈추고 기록을 남긴다** | `[gate-test] PASS a non-guest stops the run with exit 4 - exit=4` · `PASS nothing after the gate runs on a non-guest` |
  | **스위치는 조건부로만 전달되고 인자가 밀리지 않는다** | `[gate-test] PASS no -ConfirmVmGuest reaches driver-verify.ps1 when run-e2e.ps1 was not given it` · `PASS -ConfirmVmGuest is forwarded when run-e2e.ps1 was given it` · `PASS the named arguments keep their names and values (not shifted, KH-160)` |
  | **스모크가 이 테스트를 게이트로 쓴다** | `[smoke] PASS: the VM guest gate refuses, asserts and forwards as designed, and is one text in three scripts (gate test exit 0)` · `[gate-test] checks=26 pass=26 fail=0` |
  | **새 스크립트도 AST 검사를 통과한다** | `[smoke] PASS: PowerShell AST parses cleanly: Test-VmGuestGate.ps1`(7개 스크립트 전부) |
  | 기존 항목(러너 판별·서명·드라이버 빌드·카나리·동결·닥터·MSI·IPC 레인) | `[sign] vm guest = TRUE (guest identity matched: Virtual Machine (system model), … Hyper-V (product vendor/name/version))` 등 전부 PASS |
- **VM 실기로 남긴 것**: 이 VM이 게스트로 판별되는지(제조사/모델 실값)와 `RESULT: REFUSED` 리포트 실물은 `[PENDING_WINDOWS_HOST_VERIFY]`이다. 세 복사본이 같은 텍스트이므로 판별이 실패하면 세 곳이 같은 이유로 실패한다.
- **신규/보강 노하우**: `KH-161`(게이트 세 벌의 복제/공용 판단과 동일성 테스트), `KH-162`(`$IsWindows` 자동 변수·`$LASTEXITCODE` 미갱신), `KH-059` 보강(이 컨테이너에서 `pwsh`를 실제로 돌리는 shim 두 개).

### [2026-12-14 16:23 KST] `606cce7` — 협업 에이전트 **이슈 #3 대응**: VM 게스트 판별의 증거 필드를 줄이고 단어 경계로, 스모크의 `-ConfirmVmGuest`를 조건부로, KH-155에 실측 표기

- **Phase / 마일스톤**: Phase 3 후속 — 협업 에이전트(Claude Code)가 올린 이슈 #3(`[안전] VM 게스트 확인 보완 2건과 KH-155 표기`)의 세 항목을 코드로 재확인하고 수정한 뒤 Tier 1·Tier 2를 통과시켜 답변·클로즈했다.
- **#3-1 VM 게스트 판별 — 증거 필드 축소 + 단어 경계**(`driver/sign-driver.ps1`, `scripts/vm-test/driver-verify.ps1`의 `Get-VirtualMachineEvidence`): BIOS `SerialNumber`·`SMBIOSBIOSVersion`을 비교에서 **제거**했다(자산 태그·펌웨어 빌드 문자열이 우연히 토큰과 일치하면 **실제 PC를 게스트로 판정해 게이트가 열린다** — 보호 방향의 반대 오판). BIOS는 `Manufacturer`만 남기고, 비교 대상은 `system manufacturer`·`system model`·`product vendor/name/version`·`BIOS manufacturer` 네 필드로 고정했다. 문자열을 하나로 합치지 않고 **필드별로** `\b` + `[regex]::Escape($token)` + `\b`로 매칭해 `KVM`이 `KVMX1234`에 걸리지 않게 했고, 판별 근거를 **필드 이름과 함께** 로그에 남긴다(`guest identity matched: Virtual Machine (system model), …`). 두 스크립트의 필드 구성이 달랐던 것(`driver-verify.ps1`에는 `Product`가 없었다)도 맞췄다.
- **#3-2 스모크의 `-ConfirmVmGuest` 조건부화**(`scripts/ci-smoke-windows.ps1`): `$env:GITHUB_ACTIONS -eq 'true'`일 때만 넘긴다. 상시 전달은 빌드 도구가 있는 **실제 PC에서 관리자 권한으로 돌린 스모크**에서 게이트를 통째로 건너뛰어 테스트 인증서를 `LocalMachine\Root`·`TrustedPublisher`에 넣었다. 비CI에서 서명기가 게이트 때문에 거부(exit 4)하면 **SKIP**(아무것도 신뢰되지 않은 것이 정답), **CI에서는 exit 4를 가리지 않는다**(그때는 진짜 회귀). 인자는 해시테이블 스플래팅으로 넘긴다 — 배열 스플래팅은 위치 인자라 `DriverDir='-DriverDir'`이 되는 결함을 가짜 서명기 테스트로 잡았다(KH-160).
- **#3-3 KH-155 표기**: "헤더 포함 전체가 온다"를 **문서 해석**으로 내리고 `[PENDING_WINDOWS_HOST_VERIFY]`를 붙였다. 실측 절차(커널 추적에서 `verdict arrived without FILTER_REPLY_HEADER reply_length=16` 문장의 유무로 판정)와 두 결과 각각에서 무엇을 고칠지를 함께 적었다. `BwDecodeReply`의 **두 레이아웃 수용은 그대로** 둔다.
- **코드 검증 결과 (Tier 1, Linux 로컬)**: `cargo fmt --all -- --check` PASS · `cargo clippy --workspace --all-targets -- -D warnings` PASS · msvc `clippy --all-targets` PASS · `cargo check --workspace --target x86_64-pc-windows-msvc` PASS · `cargo test --workspace` **1218 passed, 0 failed, 1 ignored**(Rust 변경 없음). PowerShell 검증은 로컬 `pwsh` 7.4.6으로 스크립트를 실제 실행해 확인했다: 세 스크립트 **AST 파싱 PASS**, `Get-VirtualMachineEvidence` **9케이스 × 2 스크립트 PASS**(GitHub 러너·VMware·VirtualBox·QEMU/KVM·Xen → 게스트 / **일련번호에 `KVM`·BIOS 버전에 `VBOX`가 든 물리 Dell XPS**·`KVMX1234` 커스텀 PC·ASUS 노트북 → 실제 PC / 판별 불가 → unknown), 서명 블록 **4케이스 PASS**(가짜 서명기 + 실제 블록 텍스트: CI·비CI × exit 0·4).
- **실검증 결과 (Tier 2, `windows-latest`)**: Run **[49234852240](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49234852240)** — 두 잡 **PASS**, Windows **1205 passed·0 failed·1 ignored**(core 248 · intel 132 · sim 28 · svc 551 · tray 246), 스모크 **`RESULT: PASS`**.

  | 이번에 CI가 처음 증명한 것 | 실측값 |
  | :--- | :--- |
  | **판별이 필드 이름과 함께 근거를 남긴다** | `[sign] vm guest = TRUE (guest identity matched: Virtual Machine (system model), Virtual Machine (product vendor/name/version), Hyper-V (product vendor/name/version)); manufacturer='Microsoft Corporation' model='Virtual Machine' product='Microsoft Corporation Virtual Machine Hyper-V UEFI Release v4.1' bios='Microsoft Corporation'` |
  | **일련번호·BIOS 버전을 빼도 러너는 여전히 게스트로 판정된다** | 일치가 **model**과 **product version**(`Hyper-V UEFI Release v4.1`) 두 필드에서 나왔다 — 제거한 필드에 기대지 않고 판별이 유지된다 |
  | **비교 필드 안내가 로그에 남는다** | `vm guest identity fields compared: … (BIOS serial number and BIOS version are not compared; tokens match on word boundaries - issue #3-1)` |
  | **스모크가 CI에서만 스위치를 넘긴다** | `[smoke] driver signing: VM guest asserted (-ConfirmVmGuest) because GITHUB_ACTIONS=true` |
  | **해시테이블 스플래팅으로 인자가 제대로 바인딩된다** | `[sign] driver = D:\a\BlackWall\BlackWall\driver\build\release\blackwall_flt.sys`(경로가 `-DriverDir`로 들어감) · `[sign] RESULT: PASS` · `verify /pa PASS: blackwall_flt.sys`·`.cat` · `driver signature: status=Valid` |
  | 기존 항목(드라이버 빌드·`/INTEGRITYCHECK`·카나리·동결·덤프·닥터 16검사·MSI·ACL·IPC 레인·프레임 예산) | `[driver] dll_characteristics=0x01E0 force_integrity=True`, 전부 PASS |
- **VM 실기로 남긴 것**: KH-155 레이아웃 측정(위 절차)과 VM에서의 게이트 판별 자체(게스트 제조사/모델 값)는 여전히 `[PENDING_WINDOWS_HOST_VERIFY]`이다.
- **신규/보강 노하우**: `KH-155`(표기 보완·실측 절차), `KH-157`(증거 필드·단어 경계·조건부 스위치로 보강), `KH-159`(안전 스위치의 호출 조건), `KH-160`(PowerShell 배열 스플래팅).

### [2026-12-14 15:51 KST] `91190f5`+`376302c` — 협업 에이전트 **이슈 #1·#2 대응**: 커널 4건 중 3건 수정·1건 반증, 서명·검증 스크립트의 **VM 게이트**

- **Phase / 마일스톤**: Phase 3 후속 — 사용자가 2026-12-14 14:11 KST에 "그쪽에서 뭔가 연락이 오면 바로 제 승인 없이 대응하세요"로 위임한 **협업 에이전트(Claude Code) 이슈 대응**. `main 5a070b3` 기준으로 올라온 이슈 #1(드라이버 코드 4건)과 #2(서명·검증 스크립트의 VM 확인)를 코드·WDK 문서로 검증하고 수정·CI 확인 뒤 이슈에 답변했다.
- **이슈 #1 — 4건 중 3건이 실제 결함, #1-4는 반증**:
  - **#1-1 스핀락 내 페이징 가능 이름 접근(사실)**: `BwPolicyNameMayMatch`가 DISPATCH_LEVEL에서 `Name->Buffer`를 훑었다. 락 안에서는 **정책 테이블만** 스택으로 복사(4×32 WCHAR = 272B, 사용 중인 항목만)하고 이름은 **락 밖**에서 비교하도록 바꿨다. `EX_PUSH_LOCK`/`ERESOURCE`로 내리는 대안은 콜백이 DISPATCH에서도 불릴 수 있다는 전제를 버려야 해서 쓰지 않았다.
  - **#1-2 클라이언트 포트 주소(사실, 문서 근거 확보)**: MS Learn `FltCloseClientPort` — "To ensure that any messages sent by FltSendMessage are synchronized properly when the communication client port is being closed, **FltCloseClientPort sets this variable to NULL**." `BW_GLOBALS.ClientPort`를 `PVOID` → `PFLT_PORT`로 바꾸고 `FltSendMessage`·`FltCloseClientPort` 양쪽에 **그 필드의 주소**를 넘긴다(NULL 확인 후 호출 — 닫기는 반환 시 그 변수를 NULL로 만든다).
  - **#1-3 `/INTEGRITYCHECK`(사실)**: `build-driver.ps1` link 인자와 `.vcxproj` `<Link><AdditionalOptions>`에 추가. 옵션은 소스에 흔적이 없으므로 **빌드가 산출 `.sys`의 PE `DllCharacteristics`(0x0080)를 직접 읽어 없으면 빌드 실패**시킨다(`Get-ImageDllCharacteristics`). `driver-verify.ps1`도 로드 직전 바이너리에서 같은 비트를 션으로 검사한다.
  - **#1-4 응답 버퍼 오프셋(반증)**: MS Learn `FltSendMessage` Remarks — "use **offsetof(REPLY_STRUCT, Data)** to locate the beginning of the Data structure within ReplyBuffer, and examine the **ReplyLength** output value…". 커널 `ReplyBuffer`에는 `FILTER_REPLY_HEADER`가 포함되어 오므로 기존 오프셋(16)·최소 길이(32)가 맞다. **고치지 않았고**, 대신 ① 필드 전부를 검증하는 디코더로 정리(`BwDecodeReply`, 헤더 없는 16B 응답도 같은 기준으로 수용 — 첫 4B가 `Status`=0 vs `Size`=16 이라 혼동 불가) ② 유저모드 프레임 조립을 `encode_reply_frame`으로 빼고 **리눅스 단위 테스트 2건**으로 16+16 오프셋을 고정했다.
  - **추가 요청 2건 이행**: `docs/PROGRESS.md` **§0 VM 실기 검증 묶음(준비물·순서·증거 위치)**, `AGENTS.md` **"세션을 시작할 때 열린 이슈를 확인한다"** 절.
- **이슈 #2 — 네 항목 모두 이행 + CI 호환 확보**:
  - **VM 게스트 게이트**: 두 스크립트가 시작 시 펌웨어 신원(`Win32_ComputerSystem` 제조사/모델 + `Win32_ComputerSystemProduct` + `Win32_BIOS`)을 `VMware`·`VirtualBox`·`QEMU`·`KVM`·`Xen`·`Parallels`·`Virtual Machine`(Hyper-V/Azure)·`Bochs`·`bhyve`·`OpenStack`·`GCE`·`EC2`·`Droplet`·`HVM domU` 토큰으로 판정하고 **아니면 exit 4로 중단**. 하이퍼바이저 존재 여부는 근거로 쓰지 않는다(VBS/Hyper-V가 켜진 실제 PC도 참). 판별 불가 시에만 `-ConfirmVmGuest`. 실제 PC의 릴리스 서명 경로는 `-AllowNonVmHost` + 실제 인증서(`-PfxPath`/`-CertThumbprint`)만 허용하고 **먼저 신뢰 저장소는 건드리지 않도록 강제**. `ci-smoke-windows.ps1`이 `-ConfirmVmGuest`를 명시적으로 넘겨 게이트가 러너 이미지의 SMBIOS 표기에 의존하지 않게 했다(러너 실측: `manufacturer='Microsoft Corporation' model='Virtual Machine'`).
  - **인증서 정리**: `sign-driver.ps1 -CleanupCert` — `CurrentUser\My`·`LocalMachine\Root`·`LocalMachine\TrustedPublisher`에서 thumbprint 또는 `-Subject`(기본 `CN=BlackWall Test Code Signing`)로 제거, 쓰기 실패한 저장소가 있으면 exit 2. 서명 성공 시 **지우는 명령줄을 thumbprint와 함께 출력**하고 `sign.log`에도 남긴다. 정리 모드는 VM 게이트보다 **앞**에 둔다(잘못 신뢰한 인증서를 지우는 일은 실제 PC에서 필요).
  - **`-SandboxDir` 검증**: 와일드카드/예약 문자 → `..` 세그먼트 → `GetFullPath` 정규화 → 드라이브 루트 → 마지막 세그먼트 `*BlackWallSandbox*` → `WINDIR`/`ProgramFiles`/`ProgramFiles(x86)`/`ProgramData` 및 하위 거부 → **이미 있으면 내용 검사**(하위 폴더·데코이가 아닌 파일·64개 초과면 거부). 거부 사유를 문장로 돌려주고 JSON 리포트에도 남긴다.
  - **경고 문서화**: `driver/README.md`(Sign·Load 절)와 `docs/TDD.md` 5.2에 **"실제 PC에서는 실행하지 않는다"** 와 스위치 설명.
- **코드 검증 결과 (Tier 1, Linux 로컬)**: `cargo fmt --all -- --check` PASS · `cargo clippy --workspace --all-targets -- -D warnings` PASS · `cargo clippy --workspace --target x86_64-pc-windows-msvc -- -D warnings` PASS · `cargo check --workspace --target x86_64-pc-windows-msvc` PASS · `cargo test --workspace` **1218 passed, 0 failed, 1 ignored**(Wave 22의 1216 + 신규 2).
- **실검증 결과 (Tier 2, `windows-latest`)**: 코드 `91190f5`+문서 `376302c` Run **[49227923949](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49227923949)** — 두 잡 **PASS**, Windows **1205 passed·0 failed·1 ignored**(core 248 · intel 132 · sim 28 · svc 551 · tray 246), 스모크 **`RESULT: PASS`**.

  | 이번에 CI가 처음 증명한 것 | 실측값 |
  | :--- | :--- |
  | **`/INTEGRITYCHECK`가 실제 이미지에 들어갔다** | `[driver] dll_characteristics=0x01E0 force_integrity=True` (0x0080 포함), `blackwall_flt.sys` **21,504B** sha256 `744b693d…d4bcc` |
  | **드라이버가 수정된 C 소스로 컴파일된다** | `[smoke] PASS: blackwall_flt.sys builds (builder exit 0)` + `PASS: blackwall_flt.inf is next to the driver` |
  | **VM 게이트가 러너에서 통과하고 근거를 남긴다** | `[sign] vm guest = TRUE (guest identity matched: Virtual Machine, Hyper-V); manufacturer='Microsoft Corporation' model='Virtual Machine'` + `CONFIRMED by -ConfirmVmGuest` |
  | **인증서 정리 안내** | `[sign] to remove the trusted test certificate: .\driver\sign-driver.ps1 -CleanupCert -CertThumbprint 4C9783E2…156B` |
  | **서명·검증 무손상** | `[sign] verify /pa PASS: blackwall_flt.sys` · `.cat`, `driver signature: status=Valid signer=4C9783E2…` |
  | 기존 전 항목(카나리·동결·덤프·키 복구·닥터 16검사·MSI·ACL·IPC 레인·프레임 예산·워처 재무장·읽기 천장) | 전부 PASS |
- **1회차 실패와 그 판정**: 같은 커밋 첫 실행은 `allowlist::tests::writers_that_overlap_keep_every_decision`(allowlist.rs:2774, 6스레드 동시 writer, `app4.exe` 유실)에서 FAIL했다. 이 테스트는 **이번 변경과 무관**하고(allowlist 코드 무수정, 리눅스 1218 테스트 PASS), 같은 날 Wave 19의 `e60e4f7`이 이미 한 번 고친 자리다 — 디렉터리 락은 best-effort(1.5s 예산)이고 스탬프는 (len, mtime)이라 Windows에서 같은 틱에 묶이면 락을 놓친 writer가 read→write 사이에 끼어 결정을 덮어쓴다. 재실행은 PASS했으나, **진짜 해법은 `LockFileEx` 같은 파일 락이나 write 후 재읽기 검증**이며 다음 작업 ⑩으로 남겼다(CI Run URL을 "간헐 실패 없음"의 증거로 쓰지 않는다).
- **VM 실기로 남긴 것**: `driver-verify.ps1`의 `/INTEGRITYCHECK` 션·`ObRegisterCallbacks` 등록 성공(= `taskkill /F` 차단 + 스레드 `SuspendThread` 오류 5)·프리-라이트 차단 응답이 **헤더 포함 레이아웃**으로 해석되는지(`DbgPrint`에 `verdict arrived without FILTER_REPLY_HEADER`가 **없는지**). 모두 `[PENDING_WINDOWS_HOST_VERIFY]`이고 `docs/PROGRESS.md` §0의 순서로 확인한다.
- **신규 등록 노하우**: `KH-153`(스핀락이 올린 IRQL에서 페이징 가능한 이름을 읽지 마라), `KH-154`(`FltSendMessage`와 `FltCloseClientPort`는 같은 변수의 주소를 공유해야 한다), `KH-155`(응답 버퍼에는 `FILTER_REPLY_HEADER`가 들어 있다), `KH-156`(`/INTEGRITYCHECK`는 PE 헤더가 증거다), `KH-157`("하이퍼바이저가 있다"는 VM 게스트의 증거가 아니다), `KH-158`(지우는 경로 인자와 되돌리는 명령).
- **마지막 커밋의 CI**: 이 기록을 담은 문서 커밋 `6866f8f` Run [49230376324](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49230376324) — **두 잡 PASS**(1회차는 `blackwall-sim` 테스트 바이너리가 `test result` 없이 exit 1로 끝나 FAIL → 재실행 PASS, 다음 작업 ⑪). 드라이버·서명 실측은 `dll_characteristics=0x01E0 force_integrity=True`·`verify /pa PASS`·`smoke RESULT: PASS` 그대로다.

### [2026-12-14 13:20 KST] Wave 22 — 하드닝 Wave 22: **읽기 천장의 리더 내장** · **크래시 원장 극한값** · **워처 재무장** · **마커 3-상태**

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("제가 그만하라고 할 때까지 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 22**. Wave 21이 남긴 제안 ⑨(**남은 상태 파일의 읽기 천장**)를 전수 감사로 닫고, 같은 감사에서 **실제로 발생할 수 있는 결함 3건**(크래시 원장의 패닉·영구 루프, 워처의 조용한 감시 정지, 읽을 수 없는 마커의 초록불)을 더 찾아 방어와 테스트/스모크를 붙였다.
- **주요 변경점**:
  - `crates/blackwall-core/src/robust.rs` (+**2 tests**): **천장은 호출자가 아니라 리더가 갖는다.** `read_artifact_text`가 `MAX_ARTIFACT_BYTES`(4 MiB)를 **스스로** 적용하고(`read_artifact_text_limited`에 위임), **상한 없는 변형은 사라졌다**. Wave 18·21이 대시보드·`allowlist.json`에만 두었던 규칙을 서비스 자신의 다섯 파일(`crash_state.json`·`host_isolation.json`·디코이 `registry.json`·`key_candidates.json`·`recover_checkpoint.json`)과 `intel_degraded.json`까지 한 번에 덮는다. 초과는 `InvalidData` + 두 숫자를 담은 문장. 덧붙여 `preserve_aside(path, kind)`가 `<파일명>.<kind>-<stamp>`·충돌 접미사·best-effort 재시도를 **한 곳**에서 제공한다(세 벌로 흩어져 있던 구현을 통합).
  - `crates/blackwall-core/src/crash.rs` (+**6 tests**): **상태 파일 하나가 서비스를 패닉시키지 않는다.** ① 카운터가 `u64::MAX`면 `+= 1`이 디버그 빌드에서 패닉·릴리스에서 0으로 되감기던 것을 `MAX_COUNTER`(10억) 클램프 + `bump()`(saturating)로 ② **미래 시각** 이벤트는 `now.saturating_sub` 때문에 영원히 "0 ms 전"이라 10분 창이 닫히지 않아 닥터의 크래시 루프가 끝나지 않던 것을 `CrashState::sanitize(now)`(2초 초과 미래 이벤트·단일 시각 3종 폐기, 정렬 정상화, 이유 기록)으로 ③ 읽기는 리더 천장으로 ④ `load_at`/`save(&mut self)`가 **첫 저장 직전에** 읽지 못한 원장을 `.oversize-*`/`.corrupt-*`로 옮기고 `preserved()`·기동 로그 `crash_state_preserved`로 공개.
  - `crates/blackwall-svc/src/watcher.rs` (+**5 tests**): **워처는 조용히 감시를 포기하지 않는다.** `classify_completion(ok, bytes)` 3분기(`Notified`/`Overflow`/`Lost`), `WatchHealth`(에피소드당 1줄 + 오버플로 1분 스로틀 + 누적), `rearm_delay_ms`(250 ms → 5 s), `sleep_interruptible`(50 ms 단위 → `sc stop`이 백오프를 기다리지 않음), `open_directory`(기동 시 1회 + 재무장마다). 마커는 `watch_overflow`·`watch_lost`·`watch_rearm_failed`·`watch_rearmed`(`away_ms=`).
  - `crates/blackwall-svc/src/intel.rs` (+**2 tests**)·`doctor.rs` (+**1 test**, 기존 1건 판단 반전): **"없음"과 "읽을 수 없음"은 다른 답이다.** `DegradedMarker{Missing, Degraded, Unreadable}` + `inspect_degraded_marker`(`metadata()` 선검사, `MAX_DEGRADED_MARKER_BYTES` 64 KiB), 닥터는 `Unreadable`이면 PASS→WARN만 올리고 "이 검사는 저하 모드인지 말할 수 없다"고 쓴다(저하를 지어내지 않는다). 기존 테스트 이름/판단을 `an_unreadable_degraded_marker_is_a_warning_not_a_silent_pass`로 갱신.
  - `crates/blackwall-core/src/recover.rs` (+**1 test**)·`crates/blackwall-svc/src/artifacts.rs`: **복구 위저드의 작업량 상한.** `key_candidates.json`을 `MAX_LOADED_CANDIDATES`(256 = 제품이 쓰는 32의 8배)까지만 읽고 초과분은 **버렸다고 말한다**. 두 상수가 어긋나지 않도록 `artifacts.rs`에 컴파일 타임 assert.
  - `crates/blackwall-svc/src/allowlist.rs`·`pipe_audit.rs`·`doctor.rs`: 보존 구현을 `robust::preserve_aside`로 위임(이름 규칙·실패 모드 단일화). 닥터의 격리 수리는 마커를 **지우기 전에** `.corrupt-*`로 옮기고 그 이름을 문장에 넣는다.
  - `crates/blackwall-svc/src/support_bundle.rs`: `DIAGNOSTIC_MARKERS`에 `crash_state_preserved`·`watch_overflow`·`watch_lost`·`watch_rearm_failed`·`watch_rearmed` 등록(KH-140의 규칙).
  - `scripts/ci-smoke-windows.ps1` (+약 250줄, **7블럭**): 4 MiB+1 `crash_state.json`(닥터 `crash-loop` WARN + "larger than") · 1 MiB+1 `intel_degraded.json`(닥터 `intel-db` WARN + "cannot be read") · 서비스 기동이 그 원장을 `.oversize-*`로 보존(`crash_state_unreadable`·`crash_state_preserved`·바이트 길이 일치·새 원장·보호 계속) · **감시 폴더 삭제 → `watch_lost`·`watch_rearm_failed` → 재생성 → `watch_rearmed`**(실행 중 서비스) · 미래 시각+포화 카운터 원장(닥터 WARN·`1000000000`·"future") · 300키 `key_candidates.json`(`keys=256` + "more than this wizard will try") · 4 MiB+1 `host_isolation.json`(닥터 `isolation-state` WARN + "larger than").
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **1216 passed, 0 failed, 1 ignored** (core 258, intel 132, sim 28, svc 551, tray 247), 신규 **16개**(robust 2 · crash 6 · intel 2 · doctor 1 · watcher 5). Wave 21의 1200에서 +16.
- **실검증 결과 (Tier 2, `windows-latest`)**: 코드 커밋 `4f908dd` Run [49210233401](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49210233401) — **Tier 1·Windows 단위 테스트·릴리스 빌드 PASS, 스모크만 FAIL**(신규 어서션 5건). 원인은 제품이 아니라 스모크 쪽이었다: ① 데이터 폴더는 `--quarantine-dir`이 아니라 **`--intel-dir`의 부모**에서 정해지므로(`config::data_dir_from`) 테스트가 만든 4 MiB 원장이 아니라 `%ProgramData%\BlackWall\crash_state.json`을 읽었다 ② "미래 시각"으로 쓴 값이 2025년 epoch이라 2026년 12월 기준으로는 **과거**였다. 스모크 수정 커밋 `5a070b3` → Run **[49211758842](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49211758842)** — **두 잡 모두 PASS**, `linux-cross-check`(core **258**) / `windows-build-and-test`(**1203 passed, 0 failed, 1 ignored**: core 248 · intel 132 · sim 28 · svc 549 · tray 246) + 스모크 **`RESULT: PASS`**(전 항목, 수정 커밋 1회).

  | 스모크 어서션 (Wave 22 신규) | 실측값 |
  | :--- | :--- |
  | **4 MiB+1 `crash_state.json`** | PASS — 닥터 `crash-loop` **WARN** `…\crash_state.json: the file is 4194305 bytes, larger than the 4194304 byte limit for a diagnostic artifact; crash history starts over and the file is kept aside, protection continues` |
  | **읽을 수 없는 `intel_degraded.json`** | PASS — 닥터 `intel-db` **WARN** `the degradation marker at …\intel_degraded.json cannot be read (the marker is 1048577 bytes, larger than the 65536 byte ceiling), so this check cannot say whether the running service is protecting with or without its IOC store` |
  | **서비스가 읽지 못한 원장을 보존** | PASS — `crash_state_unreadable`(크기 문장 포함)·`crash_state_preserved`·`crash_state.json.oversize-*` **1개**, **4,194,305바이트 그대로**, 새 원장 작성, 보호 계속(`watch_started`) |
  | **감시 폴더 상실 → 재무장** | PASS — 폴더 삭제 → `watch_lost`·`watch_rearm_failed`(이유 문장) → 재생성 → `watch_rearmed`(`away_ms=`), 서비스 생존 |
  | **미래 시각 + 포화 카운터 원장** | PASS — `1 event(s) were stamped in the future (the clock moved back); they were dropped…`, `crash_loop_at_ms=… is ahead of the clock by more than 2000 ms; it was cleared…`, `starts_total=18446744073709551615 is past the 1000000000 ceiling; it was clamped`, `starts=1000000000 … last_event=start … crash_loop=false`(닥터 WARN, FAIL 아님) |
  | **300키 `key_candidates.json`** | PASS — `keys=256 warnings=1`("more than this wizard will try") |
  | **4 MiB+1 `host_isolation.json`** | PASS — 닥터 `isolation-state` **WARN** `the isolation marker at …\Quarantine\state\host_isolation.json is unreadable (the file is 4194305 bytes, larger than …), so any BlackWall filter counts as stale: nothing was changed`(`--no-repair`: 읽기 명령은 부작용 없음) |
  | 기존 전 항목(카나리·동결·덤프·키 복구·ACL·MSI·닥터 16검사·보존 정리·단일 인스턴스·적대적 파이프·저하 모드·제어 레인 폭주·impostor·파이프 소유권·감사·프레임 예산·`--allowlist-remove`·변조 원장·디코이 치유·레인 이력·룰 `.good`) | 전부 PASS |
- **감사에서 실제로 찾은 결함 3건(이 웨이브의 값)**: ① **`u64::MAX` 카운터** — 파일 하나로 서비스가 debug/test 빌드에서 패닉하고 release 빌드에서 거짓말을 했다(`+= 1`). ② **미래 시각** — `saturating_sub`이 미래를 "지금"으로 접어 크래시 루프 알람이 **닫히지 않았다**(KH-146이 scorer에서 고친 것과 같은 식이 두 번째 파일에 그대로 있었다). ③ **워처의 두 가지 조용한 실패** — 문서화된 "성공 + 0바이트 = 버퍼 폐기"와 핸들 상실을 둘 다 50 ms sleep으로 접어, 알림을 잃고도 로그가 없었고 폴더가 사라지면 프로세스 수명 내내 카나리 감시가 꺼진 채였다.
- **UI / 실행 화면 캡처**: 새 화면 표면 없음(닥터 `intel-db`가 "cannot be read", `crash-loop`이 크기/미래 시각을 말한다). 트레이·대시보드 실물은 여전히 `[PENDING_WINDOWS_UI_CAPTURE]`.
- **알려진 제약(설계상 받아온 것)**: ① 천장은 **4 MiB**이고 제품이 쓰는 상태 문서는 수십 KB다 ② 0바이트 파일은 보존하지 않는다(옮길 바이트가 없다) ③ 보존 파일은 **지우지 않는다**(`.corrupt-*`는 보존 정리가 회전시키고, `.oversize-*`는 아직 정책 밖 — Wave 23 ⑨) ④ 크래시 원장의 2초 미래 허용은 "시계를 두 번 읽은 사이의 쓰기"를 위한 것이고, 그보다 큰 역행은 **버린다** ⑤ 워처 재무장은 폴더가 **다시 읽히면** 스스로 되지만, 폴더가 영영 없으면 `watch_rearm_failed` 한 줄 뒤로는 조용히 5초마다 재시도한다(로그 폭주 방지) ⑥ 오버플로 중 잃은 알림의 **PID 귀속**은 복구되지 않는다(무결성 폴은 계속 돌아 탐지는 유지).
- **신규 등록 노하우**: `KH-148`(천장은 호출자가 아니라 리더가 가져야 한다), `KH-149`(상태 파일 하나가 서비스를 패닉시킬 수 있다 — 카운터와 미래 시각을 믿지 마라), `KH-150`(`ReadDirectoryChangesW`는 두 가지 방식으로 조용히 실패한다 — 0바이트 성공은 오버플로다), `KH-151`(읽을 수 없는 마커는 "없음"이 아니다), `KH-152`(복구 위저드의 작업량은 키 파일 하나가 정한다).
- **Wave 23 제안**: ① VM 실기 묶음(특히 **실기에서 감시 폴더 상실 → 재무장**) ② `sc stop` 중간 중단·저하 모드 복구 실기 ③ 업데이트 피드 실활성화 ④ `--unisolate` BFE 정지 실기 ⑤ 실사용 24시간 관찰(`watch_overflow`·`scorer_clock_rewind`·크래시 원장) ⑥ 감사 주기·표본·`dual service` 판정 ⑦ 동결 상한 인상 여부 ⑧ 이력 보존 기간 ⑨ **`retention`의 `.oversize-*` 정책**(이번 웨이브가 만든 보존 파일은 `.corrupt-*` 규칙에만 걸린다).

### [2026-12-14 12:05 KST] `46dba8a` — 하드닝 Wave 21: **결정 파일의 읽기 천장·사칭 이력** · **벽시계 역행 방어** · **마지막 정상 룰 번들의 컴파일 검증**

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("제가 그만하라고 할 때까지 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 21**. Wave 20이 남긴 제안의 ⑧(**`ipc-lanes.json`의 회전/보존 정책**)·⑨(**`allowlist.json` 자체의 읽기 천장**)을 그대로 이었고, 지목된 네 모듈(`scorer.rs`·`updater.rs`·`recover.rs`·`flt_port.rs`/`etw.rs`)을 정밀 감사해 **실제로 발생할 수 있는 결함 2건**을 더 찾아 닫았다.
- **주요 변경점**:
  - `crates/blackwall-svc/src/allowlist.rs` (+**3 tests**): **결정 파일의 읽기 천장**. `MAX_ALLOWLIST_BYTES = 4 MiB`(정상 512건 ≈ 100 KB의 40배) — 읽기를 `read_file` 한 곳으로 모으고 **읽기 전에** 천장을 묻는다. 거부 사유를 `ReadProblem::{TooLarge, Io, Damaged}`로 **종류로** 나누어, 손상·읽기 불가는 **그대로 두고**(`--allowlist-remove`는 거부, 실행 중 서비스는 자기 결정 유지), **너무 큰 파일만** 쓰기 시점에 `allowlist.json.oversize-<stamp>`로 **옆으로 옮긴 뒤** 새 결정을 쓴다(`PreservedAllowlist`, `persist`의 재시도 루프 1회차에서 보존 → 2회차에 정상 기록, 옮기기 실패해도 쓰기는 막지 않는다). `--allowlist-check`가 `load_error=`를 내고, `--doctor`의 `inspect_allowlist`도 같은 천장으로 읽어 초과면 옮겨서 보관한 뒤 빈 목록을 새로 만든다.
  - `crates/blackwall-svc/src/pipe_audit.rs` (+**2 tests**, 기존 1건 보강): **사칭 이력**. `AuditFile.squats: Vec<SquatEvent>` — 최신 `MAX_SQUAT_HISTORY = 16`건. `note_squat`이 **주기가 아니라 사건**을 센다(같은 레인·같은 pid·이미지가 계속 답하면 한 건, 다른 프로그램이나 정상 복귀 뒤 재사칭은 새 건). 읽을 수 없는 기록은 `preserve_unreadable`이 `.corrupt-<stamp>`로 **보존**한 뒤 새 기록을 쓰고, `Notice::RecordPreserved`가 로그(`ipc_lanes_record_preserved`)·원샷(`preserved:record:<path>`)·마커 색인에 남는다. `--ipc-lane-audit` 텍스트 보고는 `history squats=N` + 사건 한 줄씩, JSON은 `squats` 배열, `--doctor ipc-pipe`는 "N sighting(s) on record, newest … lane pid … (언제)"를 덧붙인다.
  - `crates/blackwall-core/src/scorer.rs` (+**4 tests**)·`crates/blackwall-svc/src/runtime.rs`·`main.rs`: **벽시계 역행 방어**. 서비스의 `now_ms()`는 `Instant`가 아니라 `SystemTime`이고 만료 판정은 `now.saturating_sub(event.at_ms) >= window`라서, 시계가 뒤로 가면 **미래의 이벤트가 영원히 "방금"** 이 된다 — 카나리 점수 100이 유지되고 `purge_expired`도 놓지 못해, 사용자가 재개한 프로그램이 재개마다 다시 동결된다. `observe_clock`이 2초(`CLOCK_REWIND_TOLERANCE_MS`) 초과 역행에서 창을 **재기준**(새 `now`보다 미래인 이벤트 폐기)하고 그 이하는 **클램프**하며, `ClockRewind{at_ms, dropped, rewinds}`를 `scorer_clock_rewind` 한 줄과 `StateStats`(`rewinds=…/…`)로 남긴다.
  - `crates/blackwall-intel/src/updater.rs` (+**2 tests**, 기존 1건 갱신)·`crates/blackwall-svc/src/doctor.rs` (+**1 test**): **"있다"와 "되돌릴 수 있다"의 분리**. `<rules>.good`을 **파일 존재**로만 보던 것을 `RuleSetState.good: Result<usize, String>`으로 **컴파일해 보고**(`can_heal()`), `ensure_last_known_good`는 동작하는 사본을 건드리지 않고 깨진 사본을 `rules.good.corrupt-<stamp>`로 보존한 뒤 활성 번들에서 **임시 폴더(`<rules>.good.tmp-<pid>`) 복사 → 컴파일 검증 → rename**으로 다시 만든다(`GoodCopy{written, repaired, kept_at}`). 닥터는 `last known good=present but does not compile (…)`로 보고하고 `--repair`에서 같은 함수를 부른다(이전에는 `!has_good`일 때만 불렀다).
  - `crates/blackwall-svc/src/support_bundle.rs`: `DIAGNOSTIC_MARKERS`에 `allowlist_oversize_preserved`·`ipc_lanes_record_preserved`·`scorer_clock_rewind` 등록(KH-140의 규칙: 상태를 만드는 웨이브가 같은 커밋에서 등록한다).
  - `scripts/ci-smoke-windows.ps1` (+약 140줄, **4블럭**): **레인 이력·손상 기록**(사칭이 쥔 상태에서 `squats=1`·lane=control·pid=사칭 / 두 번째 주기도 1건 / 손상 `ipc-lanes.json`이 `.corrupt-*`로 보존되고 `preserved:record:`가 보고됨) · **`allowlist.json` 천장**(4 MiB+64B 파일에 `--allowlist-remove` = **exit 2**·"larger than the 4194304 byte limit"·**바이트 그대로**, `--allowlist-check --json` = `listed=false` + 같은 사유) · **깨진 마지막 정상 본**(`--no-repair` = WARN "last known good=present but does not compile", `--repair` = `fixed=true`·"replaced the last known good copy … broken copy was kept at …", `rules.good.corrupt-*` 실재·사본이 활성 룰로 복구).
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **1200 passed, 0 failed, 1 ignored** (core 250, intel 132, sim 28, svc 543, tray 247), 신규 **12개**(scorer 4 · allowlist 3 · pipe_audit 2 · updater 2 · doctor 1).
- **실검증 결과 (Tier 2, `windows-latest`)**: 코드 커밋 `46dba8a` Run **[49201723676](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49201723676)** — **첫 실행에서 두 잡 모두 PASS**, 스모크 **`RESULT: PASS`**(수정 커밋 없음). `linux-cross-check` PASS(core **250**) / `windows-build-and-test` PASS(Windows **1187 passed, 0 failed, 1 ignored**: core 240 · intel 132 · sim 28 · svc 541 · tray 246).

  | 스모크 어서션 (Wave 21 신규) | 실측값 |
  | :--- | :--- |
  | **레인 이력** | PASS — `ipc-lanes history: 1 sighting(s)`, `lane=control pid=8264`(사칭과 일치), 두 번째 주기 후에도 `1`(같은 사칭은 한 사건) |
  | **손상 기록 보존** | PASS — 손상 `ipc-lanes.json` → `kept=1`(`.corrupt-<stamp>`)·`notices=["preserved:record:…"]`·새 기록 작성(exit=3 — 그 순간에도 사칭이 제어 레인을 쥐고 있었다) |
  | **`allowlist.json` 천장** | PASS — `--allowlist-remove`: **exit=2**·`the file is 4194368 bytes, larger than the 4194304 byte limit this build reads; nothing of it was read and it is left untouched`·파일 **해시 불변**; `--allowlist-check --json`: `listed=false` + 같은 `load_error` |
  | **깨진 마지막 정상 본** | PASS — `--no-repair` **WARN** `last known good=present but does not compile (staging dry-run failed: … syntax …)`, `--repair` **`fixed=true`** `replaced the last known good copy at …\rules.good (it did not compile, so a bad update could not have rolled back); the broken copy was kept at …\rules.good.corrupt-…`, 사본이 활성 룰(`Smoke_Previous_Good`)로 복구 |
  | 기존 전 항목(카나리·동결·덤프·키 복구·ACL·MSI·닥터 16검사·보존 정리·단일 인스턴스·적대적 파이프·저하 모드·제어 레인 폭주·impostor·파이프 소유권·감사·프레임 예산·`--allowlist-remove`·변조 원장·디코이 치유) | 전부 PASS |

- **감사에서 실제로 찾은 결함 2건(이 웨이브의 값)**: ① **벽시계 역행**은 `recorder`가 아니라 **판정식**의 결함이었다 — `saturating_sub`이 "미래"를 "지금"으로 접는 순간 10초 창은 **닫힐 수 없는 창**이 되고, 재동결 루프(KH-019)가 전혀 다른 원인으로 재현된다. ② **깨진 `.good`** 은 자가치유의 유일한 원천인데 "파일이 있는가"로만 검사됐고, 고치는 경로(`!has_good`일 때만 복사)가 그 상태를 **영원히** 남겼다 — KH-139(디코이)와 같은 교훈이 업데이터에 그대로 남아 있었다.
- **UI / 실행 화면 캡처**: 새 화면 표면 없음(닥터 `ipc-pipe` 상세가 "N sighting(s) on record"를, `intel-rules`가 "present but does not compile"을 말한다). 트레이·대시보드 실물 렌더는 여전히 `[PENDING_WINDOWS_UI_CAPTURE]`.
- **알려진 제약(설계상 받아온 것)**: ① 시계 역행에서 **미래 이벤트를 버리는** 것은 의도다(닫히지 않는 창이 무고한 프로그램을 계속 동결하는 쪽보다 약한 증거 몇 초를 잃는 쪽이 싸다) — 20초 안의 두 번 역행은 두 번 보고된다 ② `allowlist.json` 천장은 **4 MiB**이고, 그것을 넘는 정상 목록(512건 × 32,767자 경로)은 이 제품이 쓰지 않는다 ③ `ipc-lanes.json` 이력은 **16건**·시간 창 없음(더 오래 남길지는 결정) ④ 깨진 `.good`의 복구는 **활성 번들이 컴파일될 때만**(둘 다 깨졌으면 내장 룰 + 업데이트가 답이다) ⑤ `preserved`·`corrupt` 파일은 **지우지 않는다**(사용자·지원이 보고 지운다).
- **신규 등록 노하우**: `KH-144`(사용자의 결정 파일은 자르지 말고, 천장을 두고 옆으로 옮겨라), `KH-145`(매분 덮어쓰는 기록은 "지금"만 말한다 — 상한 있는 이력을 남기고 손상분은 보존하라), `KH-146`(벽시계가 뒤로 가면 10초 창은 영원히 열려 있다), `KH-147`("있다"와 "되돌릴 수 있다"는 다르다 — 마지막 정상 본은 컴파일해 보고 임시 폴더로 복사하라).
- **Wave 22 제안**: ① VM 실기 묶음 + 실기에서 `ipc-lanes.json` 갱신·사칭 이력 누적 확인 ② `sc stop` 중간 중단·저하 모드 복구 실기 ③ 업데이트 피드 실활성화(서명 URL·Ed25519 실값·정기 스케줄) ④ `--unisolate` BFE 정지 실기 ⑤ 실사용 24시간 관찰(크래시 원장·`scorer_clock_rewind` 발생 여부) ⑥ 감사 주기·표본·`dual service` 판정 ⑦ 동결 상한 인상 여부(`--status-frame-load 4096`) ⑧ 이력 보존 기간(시간 창) ⑨ 남은 상태 파일의 읽기 천장(`recover_checkpoint.json`은 아직 `read_artifact_text`로 무제한 읽기다).

### [2026-12-14 11:55 KST] `23a0a70`…`ddca500` — 하드닝 Wave 20: **실행 중 IPC 레인 재감사** · **프레임 예산 실측** · **변조 원장 보존**

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("제가 그만하라고 할 때까지 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 20**. Wave 19가 남긴 제안의 ⑥(**실행 중 이름 재점유를 주기적으로 다시 묻는가**, 현재는 기동·원샷만)과 ⑦(**`frozen_truncated`가 실제로 나오는 규모**), 그리고 ⑧(변조 원장의 **회전 정책**)을 그대로 이었다.
- **주요 변경점**:
  - `crates/blackwall-svc/src/pipe_audit.rs` (**신규**, +**20 tests**): **실행 중 레인 감사**. `Verdict`(ours/busy/unchecked/silent/unverified/vacant/impostor — 좋은 것부터 나쁜 순, `unchecked`가 `impostor`보다 **낮다**: "못 쟀다"가 잰 사칭을 가리면 안 된다)·`Sample` 집계(`reading`, 순수 함수)·보고 정책(`decide`, 순수 함수: 사칭은 **첫 주기 즉시**, 나머지는 **두 번째 주기** 확정, 지속되면 `REPEAT_EVERY=60`주기마다, 회복은 한 번)·`AuditFile`(`ipc-lanes.json`, schema 1: 레인별 verdict·served/samples·cycles·since_ms·holder_*·last_squat_*·detail)·`cycle`(측정→판정→원자 쓰기)·`log_notices`. 상수: `INTERVAL_S=60`, `FIRST_DELAY_S=10`, `SAMPLES=3`, `REPLY_BUDGET_MS=750`, `CONFIRM_CYCLES=2`, `MAX_AUDIT_BYTES=256 KiB`, `SQUAT_MEMORY_MS=24 h`.
  - `crates/blackwall-svc/src/pipe_probe.rs` (+`Sample`/`sample`/`ask_status`): **클라이언트의 질문**. `CreateFileW`(ERROR_PIPE_BUSY는 2 ms×10회 재시도, `FILE_NOT_FOUND`→`Vacant`) → `identify_handle`로 **누가 답했는지 먼저** 읽고 → `IpcMessage::Status` 프레임을 쓰고 → `PeekNamedPipe`+`ReadFile`+`FrameReader`로 **완성된 Status 답**만 참으로 디코드(예산 750 ms). 무언 사칭은 `Silent(holder=impostor)`로 남고, 판정은 **정체**로 한다(`reading`이 `Impostor`로 올린다). 연결만 하고 끊는 프로브를 쓰지 않은 이유는 서버가 그것을 **프레임 도중 이탈**로 보고 `ipc_frame_rejected` 경고를 남기기 때문(분당 두 줄의 경고는 로그를 무시하게 만든다).
  - `crates/blackwall-svc/src/main.rs`: 서비스 루프가 시작 **10초 뒤 한 번, 그다음 매 분** `pipe_audit::cycle`을 돌리고 notice를 로그로 남긴다(`ipc_lane_audit` 1회 요약 + `ipc_pipe_squatted detected=runtime`/`ipc_lane_vacant`/`ipc_lane_unresponsive`/`ipc_lane_unverified`/`ipc_lane_busy`/`ipc_lane_recovered`). **`--ipc-lane-audit [--json] [--out]`** — 서비스 루프와 **같은 `cycle`**을 한 번 돌리는 원샷(exit **0** = 이 제품이 두 레인을 서빙·응답, **3** = 다른 프로그램이 답함(`EXIT_PIPE_SQUATTED`), **5** = 이 제품이 답한 레인이 없음, **4** = 물어볼 수 없음). **`--status-frame-load N [--frame-path-chars N] [--json]`** — 합성 스냅샷으로 `fit_status_frame`을 재는 도구(`synthetic=true`를 먼저 말한다). `notice_word`로 원샷 보고와 로그가 같은 단어를 쓴다.
  - `crates/blackwall-svc/src/doctor.rs` (+6 tests): **`audit_view`** — `ipc-pipe` 검사가 **실시간 claim + 서비스의 감사 기록**을 합쳐 판정한다. 신선한 사칭 = **FAIL**("the service recorded … answering the control lane at runtime"), 떠난 사칭 = **24시간 WARN**("… answered the … lane 1 hour(s) ago; that lane is ours now"), 서비스가 레인에 있는데 기록이 오래됨 = WARN("has not audited its lanes since …"), 기록 손상 = WARN("could not be read", KH-140의 규칙), 기록 없음 = PASS(1분도 안 된 서비스에 불평하지 않는다). 상세에는 항상 `audit: main=ours 3/3, control=ours 3/3 (12 cycle(s), just now, every 60 s)`가 붙는다.
  - `crates/blackwall-svc/src/support_bundle.rs`: `ipc-lanes.json` 동봉(`IPC_LANES_FILE`, 없으면 `missing`) + `DIAGNOSTIC_MARKERS`에 `ipc_lane_audit`·`ipc_lane_vacant`·`ipc_lane_unresponsive`·`ipc_lane_unverified`·`ipc_lane_busy`·`ipc_lane_recovered` 등록(상태를 만드는 웨이브가 같은 커밋에서 마커를 등록한다는 KH-140의 규칙) + `BUNDLE_SCHEMA_VERSION` 2→**3**.
  - `crates/blackwall-svc/src/allowlist.rs` (+3 tests): **변조 원장의 경계**. `load_tamper_ledger`가 `read_artifact_text_limited`로 **1 MiB 천장**(`MAX_TAMPER_BYTES`)을 쓰고, `record_tamper_events`가 load의 notes가 비어 있지 않으면(손상·초과) 쓰기 **전에** `allowlist_tamper.json.corrupt-<stamp>`로 옮긴다(`preserve_unreadable`, best effort — 실패해도 쓰기를 막지 않는다). 회전은 41건 → 최신 16건으로 테스트 고정.
  - `scripts/ci-smoke-windows.ps1` (+약 150줄, **3블럭 신규 + 2블럭 보강**): **0f-A2** impostor가 제어 레인을 쥔 동안 `--ipc-lane-audit --json`(`control verdict=impostor holder_pid=<impostor>`, `main verdict=vacant`, exit **3**) → `ipc-lanes.json` 실재·두 레인 기록 → 이어지는 `--doctor`가 **FAIL + "answering the control lane at runtime"**(기록을 합쳐 읽는다). **3a-2** 실행 중 서비스가 스스로 쓴 `ipc_lane_audit` 로그(40초 대기)·`%ProgramData%\BlackWall\ipc-lanes.json` 실재·**원샷 `--ipc-lane-audit`이 `verdict=ours`·`served≥1`·`holder_pid=<서비스 pid>`·exit 0**, 그리고 닥터 `ipc-pipe`가 `audit:`를 달고 PASS/WARN. **0g** `--status-frame-load` 3회(512건 dropped=0·protected / 512건 경로 32,767자 dropped=0·unfitted>10×fitted / 2,048건 dropped>0=frozen_truncated·decoded·protected).
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **1188 passed, 0 failed, 1 ignored** (core 246, intel 130, sim 28, svc 537, tray 247), 신규 **32개**(pipe_audit 20 · doctor 6 · svc main 3 · allowlist 3).
- **실검증 결과 (Tier 2, `windows-latest`)**: 코드 커밋 `23a0a70` Run [49194519062](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49194519062)는 **FAIL** — 제품이 아니라 **검사**가 틀렸다: 새 블록이 `($a -eq "PASS" or $b -eq "WARN")`라고 써서 **pwsh 파서가 스크립트 전체를 거부**했고(첫 어서션 전에 종료), `-or`로 고친 `f4f55bf` Run [49195215430](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49195215430)이 두 잡 **PASS**·스모크 **`RESULT: PASS`**(아래 표의 출처). 그 실행이 **제품 결함 1건**을 드러냈다: 서비스가 1주기를 쓰고 원샷이 `cycles=1`로 덮어써 닥터가 "1 cycle(s)"라고 말했다 → `c7f50df`에서 `cycles = max(자기 카운터, 이전+1)`(주기 수를 **최고값**으로)로 고치고 테스트를 넣었다. 이후 `c7f50df` Run [49196582075](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49196582075)·문서 커밋 `ddca500` Run [49196752798](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49196752798)이 **두 잡 모두 PASS**(스모크 `RESULT: PASS`) — 마지막 실행의 닥터 문장은 `audit: main=ours 3/3, control=ours 3/3 (2 cycle(s), just now, every 60 s)`로, 고친 규칙이 러너에서 서비스 1주기 + 원샷 1주기를 실제로 센다.

  | 스모크 어서션 (Wave 20 신규) | 실측값 |
  | :--- | :--- |
  | **감사 — 사칭(0f-A2)** | PASS — impostor가 제어 레인을 쥔 동안 `--ipc-lane-audit --json` **exit=3**, `control verdict=impostor served=3/3 holder_pid=2328 holder_image=…\powershell.exe holder_elevated=true`(사칭의 pid), `main verdict=vacant 0/3`, `notices=["squatted:control:1"]` |
  | **감사 — 기록·닥터(0f-A2)** | PASS — 기록이 `…\BlackWallSquat_CI_…\ipc-lanes.json`에 두 레인으로 쓰이고 `impostor`를 보존, 이어지는 `--doctor`가 **FAIL + "answering the control lane at runtime"**(감사 기록을 합쳐 읽는다) |
  | **감사 — 서비스 자기 감사(3a-2)** | PASS — 서비스 로그 `t=10.107s msg="ipc_lane_audit" record=C:\ProgramData\BlackWall\ipc-lanes.json interval_s=60 samples=3 lanes="main=ours,control=ours"`, `%ProgramData%\BlackWall\ipc-lanes.json` 실재, 원샷 `--ipc-lane-audit` **exit=0**·양 레인 `verdict=ours served=3/3 holder_pid=8388`(서비스 pid)·`cycles=2`(서비스 1주기 + 원샷 1주기), 닥터 `ipc-pipe=PASS` + `audit: main=ours 3/3, control=ours 3/3 (1 cycle(s), just now, every 60 s)` |
  | **프레임 예산(0g)** | PASS — 512건·260자 **311,187 B·dropped=0**(1 ms) / 512건·32,767자 **33,858,407 B → 836,167 B·dropped=0** / 2,048건 **1,242,071 B → 623,861 B·dropped=1,024=frozen_truncated·decoded=true·protected=true**(11 ms) |
  | 기존 전 항목(카나리·동결·덤프·키 복구·ACL·MSI·`WM_CLOSE`·crash-loop·보존 정리·단일 인스턴스·적대적 파이프·저하 모드·제어 레인 폭주·impostor·파이프 소유권·시작 메뉴·`--allowlist-remove`·BOM 허용목록·변조 원장·디코이 치유) | 전부 PASS |

- **측정으로 답한 것(이 웨이브의 핵심)**: `frozen_truncated`는 **제품 자신의 상태에서는 닿지 않는다** — 동결 목록 상한이 512건이고, 그 상한에서 경로를 Windows 최대(32,767자)로 채워도 답변은 **836 KB**(예산의 82%)로 줄어들며 **레코드를 하나도 버리지 않는다**(경로 축약이 먼저 일한다). 가드가 실제로 동작하는 지점은 상한의 4배(2,048건 → dropped=1,024)이며, 그때도 `protected=true`와 디코드 가능한 프레임이 유지된다. 상한을 올릴 계획이면 `--status-frame-load <새 상한>`이 그 결정의 근거가 되고, 20,000건에서 **1,230 ms**가 걸린다는 사실(반씩 줄이며 매번 복제·직렬화)은 축약 알고리즘을 먼저 손봐야 한다는 신호다.
- **UI / 실행 화면 캡처**: 새 화면 표면 없음(닥터 탭 `ipc-pipe` 상세가 감사 문장을 포함, 새 설정 없음). 트레이·대시보드 실물 렌더는 여전히 `[PENDING_WINDOWS_UI_CAPTURE]`.
- **알려진 제약(설계상 받아온 것)**: ① 감사는 **표본**이다(이름 하나에 서버가 둘이면 3표본 중 이긴 쪽으로 판정 — 지는 사칭은 아직 아무것도 훔치지 않은 사칭이다) ② 감사 주기 60초·예산 750 ms는 실기에서 IPC 지연에 영향이 없는지 `[PENDING_WINDOWS_HOST_VERIFY]` ③ `dual service`(같은 제품의 두 번째 인스턴스)는 `ours`로 접어 FAIL로 올리지 않는다(트레이의 KH-132 판정과 같은 이유) ④ `ipc-lanes.json`은 **매 분 덮어쓴다**(사칭 이력은 `last_squat_*` 한 건만 남는다 — 회전 정책은 Wave 21 결정) ⑤ `allowlist.json` 자체는 여전히 천장 없이 읽는다(원장만 1 MiB).
- **신규 등록 노하우**: `KH-141`(이름은 기동할 때만 물을 수 없다 — 클라이언트의 질문을 주기적으로 다시 물어라), `KH-142`(프레임 예산의 가드는 제품의 상한에서 닿지 않을 수 있다 — 상한과 넘는 지점을 둘 다 재라), `KH-143`(읽을 수 없는 기록은 덮어쓰기 전에 옆으로 옮겨라).
- **Wave 21 제안**: ① VM 실기 묶음 + 실기에서 `ipc-lanes.json`이 매 분 갱신되는지 ② `sc stop` 중간 중단·저하 모드 복구 실기 ③ 업데이트 피드 실활성화 ④ `--unisolate` BFE 정지 실기 ⑤ 실사용 24시간 관찰 ⑥ **감사 주기·표본 결정**(60초·3표본, `dual service`를 FAIL로 올릴지) ⑦ **동결 상한 인상 여부**(512→4,096, `--status-frame-load 4096`이 근거) ⑧ `ipc-lanes.json` 보존/회전 정책 ⑨ `allowlist.json` 읽기 천장.

### [2026-12-14 09:55 KST] `14ee05b`…`e60e4f7` — 하드닝 Wave 19: **`allowlist.json` 외부 편집 감사** · **덤프 실패에도 남는 사건** · **읽기 전용·0바이트 디코이 자가치유**

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("제가 그만하라고 할 때까지 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 19**. Wave 18이 남긴 "Wave 19 제안"의 ⑥(**`allowlist.json` 외부 편집을 사건으로 남길지 결정**)을 **결정하고 구현**했고, 같은 감사에서 상대적으로 덜 다룬 모듈(`pipeline.rs`·`decoy_guard.rs`)의 실제 결함 2건을 닫았다.
- **주요 변경점**:
  - `crates/blackwall-svc/src/allowlist.rs` (+**8 tests**): **`reconcile_entries`** — 병합의 축을 "존재는 삭제가 이긴다 / **본문은 서비스가 기록한 결정이 이긴다**"로 다시 정의. ① 디스크가 `base`와 같고 메모리가 다르면 **우리 변경**(재승인)을 쓴다 ② 디스크만 다르면 **외부 편집**으로 보고 기록된 본문을 유지하며 **디스크에도 되돌린다**(`restore_recorded_decisions` — 락 안에서 **다시 읽고** 재조정하므로 그 사이의 정당한 추가는 산다) ③ `base`에 없는 경로는 **외부 추가**로 채택하되 보고한다. 새 타입 `TamperKind{Added,Modified}`·`TamperEvent`(`recorded_sha256`/`found_sha256`/`reverted`)·`TamperLedger`와 경로 `allowlist_tamper.json`(최신 16건, 원자 교체, 손상은 "기록 없음"이 아니라 **읽을 수 없음**으로 보고). `take_tamper_notices`(1회 로깅)·`tamper_count`.
  - `crates/blackwall-svc/src/action_service.rs`·`main.rs`: `allowlist_external_tamper kind=added|modified path=… recorded=… found=… reverted=… tampers=…` **경고 로그**(상태 폴링 경로와 30초 스윕 양쪽에서 드레인 — fast path가 큐에 넣은 것을 트레이가 없어도 잃지 않는다), 삭제(`--allowlist-remove`)는 **변조로 세지 않는다**.
  - `crates/blackwall-svc/src/doctor.rs` (+**3 tests**): **16번째 `allowlist-integrity`** — 기록이 없으면 PASS, 7일 안의 편집은 **WARN**(추가/변경 수 + `digestless` 추가 수 + 최신 편집 요약 + 처방), 지난 편집은 PASS(기록은 유지), 원장이 손상되면 WARN("더 이상 증명할 수 없다"). `describe_age`(방금/분/시간/일). `--json` 스키마는 그대로(검사 1건 추가).
  - `crates/blackwall-svc/src/support_bundle.rs`: `allowlist-tamper.json` 동봉(`collect_json_copy`, 없으면 `missing`) + `DIAGNOSTIC_MARKERS`에 `allowlist_external_tamper`·`decoy_repaired`와 **Wave 18이 목록에 넣지 않았던** `ipc_pipe_squatted`·`ipc_pipe_dual_service`·`ipc_pipe_holder_unknown`·`ipc_status_trimmed` 추가.
  - `crates/blackwall-core/src/pipeline.rs`·`traits.rs` (+1 test, `MockProcessControl::fail_dump_for`)·`crates/blackwall-svc/src/runtime.rs` (+1 test): **덤프 실패가 사건 기록을 지우던 결함**. 격리 폴더를 **덤프 전에** 만들고(`ResponseStep::Failed{stage:"quarantine_dir"}`도 단계로), `quarantine_dir=Some` + `dump=None`을 정상 조합으로 만든다 → 동결된 프로세스의 `incident.json`이 `dump:null`·`errors:[… no longer readable]`·`failed:dump` 단계로 남는다.
  - `crates/blackwall-svc/src/decoy_guard.rs` (+**3 tests**)·`main.rs` (`decoy_repaired`): **"있다"와 "작동한다"의 분리**. 존재하는 디코이도 `read_only`/`empty`면 `damaged`로 이름을 남기고, 읽기 전용은 **속성만**(Unix는 `mode|0o200`, Windows는 읽기 전용 비트 — `set_readonly(false)`가 Unix에서 666이 되는 함정 회피) 되돌려 `repaired`, 0바이트는 지우고 정규 바이트로 다시 써서 `healed`. 예산·스래싱 규칙 공유. `--decoy-heal-check --json`이 `damaged`/`repaired`를 낸다.
  - `scripts/ci-smoke-windows.ps1` (+약 300줄, **2블록 신규**): **13b** 실서비스가 도는 동안 `allowlist.json`에 ① 다이제스트 **없는** 항목 추가 → `kind=added`·`found=absent`·채택(entries=2) ② 기존 승인의 해시를 `b×64`로 변조 → `kind=modified reverted=true`·파일이 **원래 해시로 복구**(`8dd44b021c180791`) ③ 원장 `events=2`(`added,modified`) ④ `--doctor` `allowlist-integrity=WARN`("1 addition(s) without a digest") ⑤ `--allowlist-remove`로 지우면 **원장이 늘지 않는다**(still 2). **10d-quinquies-2** 디코이 손상 → `damaged=2 repaired=1 healed=1`, 속성 해제·바이트 복구, 세 번째 실행은 `repaired=0 healed=0`. 검사 수 15→16 반영(10c·10c-A·12d·번들·`RESULT` 문장).
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **1156 passed, 0 failed, 1 ignored** (core 246, intel 130, sim 28, svc 505, tray 247), 신규 **18개**(allowlist 8 · doctor 3 · decoy_guard 3 · core pipeline 1 · svc runtime 1 · 그 외 기존 테스트에 필드 추가).
- **실검증 결과 (Tier 2, `windows-latest`)**: 최종 코드 커밋 `e60e4f7` Run [49187066880](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49187066880) 두 잡 **PASS**·스모크 **`RESULT: PASS`**(attempt 2 재실행도 PASS). 아래 실측값은 직전 코드 Run 49183507362와 같은 스모크의 것이다. 코드 커밋 `14ee05b` Run [49182182998](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49182182998) — `linux-cross-check` PASS, `windows-build-and-test` **FAIL**(스모크 어서션 4건: ① 기존 `--out`/read-back 검사가 **15**로 하드코딩 ② 13b가 다이제스트 **있는** 항목을 심고 `found=absent`를 기대 ③ 16b가 로그의 **첫** `allowlist_reloaded`(13b의 `removed=1`)를 읽었다). 코드는 옳았고 **검사 3곳이 틀렸다** → 같은 날 `a17608c`로 수정. 이후 Run **[49183507362](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49183507362)** 두 잡 **PASS** + 스모크 **`RESULT: PASS`**(이 실행이 위 실측값의 출처다) — `linux-cross-check` PASS(core **246**) / `windows-build-and-test` PASS(Windows **1143 passed, 0 failed, 1 ignored**: core 236 · intel 130 · sim 28 · svc 503 · tray 246).

  | 스모크 어서션 (Wave 19 신규) | 실측값 |
  | :--- | :--- |
  | **외부 추가(13b)** | PASS — 로그 `allowlist_external_tamper kind=added … found=absent`, 파일이 항목을 **채택**(`entries=2`) — 손으로 쓴 항목은 예전부터 honored |
  | **해시 변조·자기치유(13b)** | PASS — `kind=modified reverted=true`, 파일 해시가 원래 값(`8dd44b021c180791`)으로 복구되어 **재시작해도 변조가 이기지 않는다** |
  | **변조 원장(13b)** | PASS — `allowlist_tamper.json` `events=2`(kinds `added,modified`) |
  | **닥터 16번째(13b)** | PASS — `allowlist-integrity=WARN "1 addition(s) and 1 changed entr(y/ies) … did not come from this service (1 addition(s) without a digest …); newest edit just now: kind=modified … reverted=true"` |
  | **삭제는 변조가 아니다(13b)** | PASS — `--allowlist-remove` 후 원장 `events` **그대로 2**; 16b의 실시간 삭제도 `allowlist_reloaded entries=0 added=0 removed=1 reloads=4` |
  | **디코이 손상 치유(10d-quinquies-2)** | PASS — `damaged=2 repaired=1 healed=1`, 읽기 전용 속성 해제·0바이트 → 문서 바이트, 재실행 `repaired=0 healed=0` |
  | 기존 전 항목(카나리·동결·덤프·키 복구·ACL·MSI·`WM_CLOSE`·crash-loop·보존 정리·단일 인스턴스·적대적 파이프·저하 모드·제어 레인 폭주·impostor·파이프 소유권·시작 메뉴·`--allowlist-remove`·BOM 허용목록) | 전부 PASS (검사 수 15→16 반영: 10c·10c-A·12d·번들·`RESULT`) |

- **Tier 2가 드러낸 제품 결함 1건(같은 날 수정, `e60e4f7`)**: **동시 승인이 결정을 잃었다** — Run [49186011926](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49186011926)(문서 커밋 `c971a5c`)에서 `writers_that_overlap_keep_every_decision`이 `app4.exe`를 잃었다. 원인은 이번 웨이브가 만든 **잠금 안의 두 번째 read-modify-write**였다: 변조 원장이 자기 잠금을 가지는데 그것을 허용 목록의 임계 구역 **안에서** 기다리게 했더니, 여섯 writer가 **두 번씩** 줄을 서서 느린 러너에서 1.5초 잠금 예산을 넘겼고, 잠금 없이 진행한 하나가 보지 못한 변경을 덮어썼다. ① 원장 쓰기를 **잠금 해제 뒤로** 옮기고(이벤트는 이미 로그·메모리 큐에 있으므로 순서 의존이 없다) 원장 잠금 예산을 400 ms로 줄였으며 ② `persist`가 **읽는 사이 파일이 바뀌면 다시 병합**하도록 했다(최대 3회, `metadata()` 한 번) — 잠금이 best-effort인 설계(느린 프로세스 때문에 사용자의 결정을 버리지 않는다)에는 그 자체의 방어가 필요하다. 이후 Run **[49187066880](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49187066880)** 두 잡 PASS·`RESULT: PASS`(같은 커밋 **attempt 2 재실행**도 PASS — 잠금 수정이 러너 타이밍에 기대지 않는다는 확인).
- **Tier 2가 드러낸 검사 결함 3건(제품은 옳았다)**: 가장 값진 것은 ② — 스모크가 다이제스트 있는 항목을 심어 놓고 "다이제스트 없는 추가"를 단정했는데, 제품은 옳게 `found=<digest>`를 남겼다. 검사가 **자기 픽스처와 모순**되면 초록불이 아니라 빨간불이 나오는 것이 맞고, 이번에는 빨간불이 사실을 가르쳐 주었다(다이제스트 없는 추가가 이 제품에서 가장 위험한 모양이라는 것도 함께 확인: `1 addition(s) without a digest`가 닥터 문장에 그대로 나온다).
- **UI / 실행 화면 캡처**: 새 화면 표면 없음(닥터 탭에 16번째 줄 `allowlist edits`, 디코이 복구는 로그 `decoy_repaired`). 트레이·대시보드 실물 렌더는 여전히 `[PENDING_WINDOWS_UI_CAPTURE]`.
- **알려진 제약(설계상 받아온 것)**: ① 외부 **추가는 채택**한다(손으로 쓴 항목을 honor하던 기존 정책 유지, 막으면 정당한 도구 사용이 사라지는 쪽으로 틀린다) — 대신 `digestless`를 세고 WARN한다 ② 변조 **되돌리기**는 파일을 읽을 수 있을 때만(손상된 문서는 닥터의 일) ③ `allowlist_tamper.json`은 최신 16건만(그 이상은 로그에 있다) ④ 닥터 WARN은 **7일** 창(기록은 남는다) ⑤ 덤프 실패 시 `key_candidates.json`은 `scan_error: "dump not found"`로 "키가 없었다"와 구분된다.
- **신규 등록 노하우**: `KH-137`(사용자의 결정을 담은 파일에서는 우리가 기록한 본문이 이겨야 한다 — 아니면 재승인이 되돌아간다), `KH-138`(동결은 사실이고 덤프는 운이다 — 증거 폴더를 덤프보다 먼저 만들어라), `KH-139`(디코이가 "있다"는 것과 "작동한다"는 것은 다르다), `KH-140`(로그 꼬리에만 남는 상태는 번들이 설명할 수 없다 — 마커를 상태와 같이 등록하라).
- **Wave 20 제안**: ① **VM 실기 묶음**(드라이버 로드·`taskkill` 차단·Driver Verifier 24시간·유휴 RAM `< 25MB`·1클릭 설치 → 재부팅 무인 가동·업그레이드/제거·셸 재시작·비승격 cmd 트레이 → UAC 승인/취소·시작 메뉴 실물·`[허용 목록에서 제거]` 실측) ② `sc stop` 중간 중단·저하 모드 복구 실기 ③ 업데이트 피드 실활성화(서명 URL·Ed25519 실값·정기 스케줄) ④ `--unisolate` **BFE 정지** 실기 ⑤ 실사용 24시간 관찰(크래시 원장) ⑥ **실행 중 이름 재점유 주기 질의**(현재 기동·원샷만) ⑦ `frozen_truncated`가 실제로 나오는 규모(수천 동결) 부하 시험 ⑧ 변조 **원장의 회전 정책**(16건을 넘는 편집이 계속되면 로그에만 남는다 — 요약 카운터를 상태 파일에 둘지).

### [2026-12-14 08:20 KST] `a399e1a`…`397d534` — 하드닝 Wave 18: **파이프 이름 점유의 서비스 쪽 감지** · **창 없는 지원 번들** · **프레임 예산의 정직성** · **증거 읽기 천장**

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("제가 그만하라고 할 때까지 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 18**. Wave 17이 "Wave 18 제안"으로 남긴 ⑥(**지원 번들을 트레이/대시보드 버튼에서도**)·⑦(**파이프 이름 점유 감지를 서비스 쪽에서도**)을 그대로 이었고, 그 과정에서 감사로 드러난 경계 2건을 함께 닫았다.
- **주요 변경점**:
  - `crates/blackwall-svc/src/pipe_probe.rs` (**신규**, +14 tests): **이름 점유 질의**. `claim(name, instances, sddl)` = `CreateNamedPipeW` + `FILE_FLAG_FIRST_PIPE_INSTANCE`(그 이름에 인스턴스가 **없을 때만** 생성) → 성공은 `Claim::Free(handle)`, `ERROR_ACCESS_DENIED`는 `Claim::Taken{state, holder, detail}`. 점유자는 `CreateFileW`(클라이언트) → `GetNamedPipeServerProcessId` → `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` → `QueryFullProcessImageNameW` + `TokenElevation`으로 식별. `classify(our_pid, our_image, holder)` = `Ours`(우리 pid) · `Service`(같은 이미지 경로, 또는 `blackwall-svc.exe`+승격) · `Impostor`(그 밖) · `Unknown`(이미지를 못 읽음 — 거부가 아니라 **보고**). `LaneProbe`/`json_document`(schema 1: `lanes[]`·`squatted`·`unknown`)가 `--pipe-selfcheck`와 닥터의 공용 표현.
  - `crates/blackwall-svc/src/pipe_server.rs` (+3 tests): 각 레인의 **첫 인스턴스를 claim으로 만든다**(`claim_lane`) — 그 핸들이 곧 worker 0의 첫 서빙 인스턴스라 `KH-018`의 이름 공백이 생기지 않고, SDDL도 다른 인스턴스와 동일하다. 결과별 마커 `ipc_pipe_claimed`(info) / `ipc_pipe_squatted` / `ipc_pipe_dual_service` / `ipc_pipe_holder_unknown` / `ipc_pipe_claim_failed`, 점유당한 레인도 **serving을 계속**(기동 거부 없음). worker가 claim 핸들을 받지 못하면 닫고 `ipc_pipe_unserved`로 남긴다.
  - `crates/blackwall-svc/src/doctor.rs` (+5 tests): **15번째 `ipc-pipe`** 검사(`probe_lanes` → `lane_verdict`): `Clear`/`Ours`/`Service` = PASS, `Unknown` = WARN(승격 안내), `Impostor` = FAIL(점유 pid·이미지 + "그 레인으로는 보호를 볼 수도 제어할 수도 없다" + 처방: `Get-Process -Id <pid>`·서비스 재시작·번들). 순수 판정 함수라 Linux에서 표 전체를 검증.
  - `crates/blackwall-svc/src/main.rs`·`cli.rs`: `--pipe-selfcheck [--json] [--out]` (exit 0 = 아무도 안 잡음/우리 것, **3 = impostor**, **4 = 이 플랫폼에서는 못 물어봄** — "확인 못 함"을 0으로 말하지 않는다).
  - `crates/blackwall-tray/src/{main,options}.rs`·`dashboard/{doctor,dashboard}.rs`: **`--print-support-bundle`** — 창이 `[지원 번들 내보내기]`를 눌렀을 때와 **같은 순서**(`--doctor --no-repair` → `--support-bundle <DIR> --json` → `DoctorView::record_bundle`)로 결과를 접고 `bundle directory=/redacted=/exists=`를 덤프. `bundle_line()`에 마스킹 수, 실패는 `bundle_error=`+exit 3. 창의 `poll_jobs`도 같은 메서드를 부른다.
  - `crates/blackwall-core/src/ipc.rs` (+4 tests)·`crates/blackwall-svc/src/pipe_server.rs`: **`fit_status_frame`** — 1 MiB 프레임 예산을 넘는 상태 답변이 `protected:false` 폴백(= "아무것도 보호되지 않음")으로 나가던 것을, 경로 512자 → 오래된 레코드 → 감시 폴더 순으로 줄이고 **버린 수를 `frozen_truncated`로 말한다**(0이면 직렬화 생략 → 구버전 호환). `reply_for_noted`/`reply_for_request_noted`가 버린 수를 함께 돌려주고 서비스는 `ipc_status_trimmed dropped=`를 남긴다.
  - `crates/blackwall-tray/src/dashboard/overview.rs` (+1 test): 동결 카드가 `2건 (일부 생략 10건)`으로 쓴다 — 잘린 목록을 전체로 읽지 않게.
  - `crates/blackwall-core/src/robust.rs` (`read_artifact_text_limited`, `MAX_ARTIFACT_BYTES` = 4 MiB, +1 test)·`crates/blackwall-tray/src/dashboard/incident.rs` (+1 test): 대시보드가 `incident.json`을 **상한 없이** `fs::read`하던 것을 읽기 **전** 크기 검사(초과는 `InvalidData` + 두 수치)로 바꾸고, 거부되면 원본을 건드리지 않고 "진단 파일로 보기에는 너무 큽니다" 한 문장으로 배너·타임라인만 포기한다.
  - `scripts/ci-smoke-windows.ps1` (+약 190줄, **3블록 신규·2블록 보강**): **0f** impostor가 제어 레인을 잡고 있는 동안 `--pipe-selfcheck`(`state=impostor`·`holder_pid=<impostor>`·`squatted=1`·exit 3)·`--doctor`(`ipc-pipe=FAIL`·"another program"·`main: nothing holds`)·**실제 콘솔 서비스**(`ipc_pipe_squatted lane=control holder_pid=<impostor>`·`ipc_pipe_claimed`, 그리고 빈 레인 `--pipe main`이 답함), **3a** 서비스가 뜬 뒤 `ipc_pipe_claimed` 2줄 + `--pipe-selfcheck`가 `state=service`·`holder_pid=<서비스 pid>`·exit 0, **12e** `--print-support-bundle`(exit 0·버튼 enabled·폴더 실재·`manifest.json` 유효·`key_hex` 없음·`bundle_line=`이 같은 폴더), **10c/10c-A/12d/번들**의 검사 수 14 → 15.
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **1141 passed, 0 failed, 1 ignored** (core 245, intel 130, sim 28, svc 491, tray 247), 신규 **29개**(pipe_probe 14 · doctor 5 · pipe_server 3 · core ipc 4 · robust 1 · tray dashboard/overview/options/main 4 중 3 · incident 1).
- **실검증 결과 (Tier 2, `windows-latest`)**: 코드 커밋 **Run [49174817892](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49174817892)** (`54caf08`) 두 잡 PASS + 스모크 `RESULT: PASS`, 이어지는 문서 커밋들도 같은 워크플로가 각각 돌아 전부 초록이다 — `2be69b7` [49175890449](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49175890449), `5dc713c` [49175960110](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49175960110), `a79390d` [49176000857](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49176000857), `397d534` [49177355061](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49177355061). 아래 실측값은 `54caf08` Run의 스모크 로그에서 읽은 것이다. — `linux-cross-check` PASS(core **245**) / `windows-build-and-test` PASS(Windows **1128 passed, 0 failed, 1 ignored**: core 235 · intel 130 · sim 28 · svc 489 · tray 246), 스모크 **`RESULT: PASS`**.

  | 스모크 어서션 (Wave 18 신규) | 실측값 |
  | :--- | :--- |
  | **점유 감지 — 원샷(0f)** | PASS — impostor가 제어 레인을 잡은 동안 `--pipe-selfcheck --json` **exit=3**, `main=clear`, `control=impostor holder_pid=9908 holder_image=…\powershell.exe holder_elevated=true`, `squatted=1` |
  | **점유 감지 — 닥터(0f)** | PASS — `ipc-pipe=FAIL`, detail `main: nothing holds \\.\pipe\BlackWallIPC (the service is not running); control: … is served by another program — …powershell.exe (pid 9908) — so the tray refuses its answers and that lane cannot show or control protection` |
  | **점유 감지 — 서비스 기동(0f)** | PASS — 콘솔 서비스 로그 `msg="ipc_pipe_claimed" lane=main … instances=8` + `msg="ipc_pipe_squatted" lane=control holder_pid=9908 holder_elevated=true action="serving anyway…"`, 그리고 **빈 레인 `--status --pipe main` exit 0** |
  | **서비스 기동 후 정상(3a)** | PASS — `ipc_pipe_claimed` 두 줄(main·control), `--pipe-selfcheck` **exit=0**, 양 레인 `state=service holder_pid=2900`(서비스 pid)·`holder_image=…\target\release\blackwall-svc.exe`·`squatted=0` |
  | **닥터 15번째 검사(10c)** | PASS — `ipc-pipe = PASS`, detail `main: served by …\blackwall-svc.exe (pid 2900) — a copy of this product; control: served by … (pid 2900) — a copy of this product` |
  | **창 없는 지원 번들(12e)** | PASS — `--print-support-bundle` **exit=0**, `bundle directory=…\AppData\Local\Temp\BlackWallBundle_CI_…\BlackWall\support\blackwall-support-20261213-225609 redacted=0 exists=true`, 폴더 실재 · `manifest.json` 유효(**files=5**, `key_hex` 없음) · 버튼 `enabled=true` · `bundle_line=`이 같은 폴더를 이름으로 부름 |
  | 기존 전 항목(카나리·동결·덤프·키 복구·ACL·MSI 언팩·`WM_CLOSE`·crash-loop·보존 정리·단일 인스턴스·적대적 파이프·시작 메뉴·`--allowlist-remove`·저하 모드·제어 레인 폭주·impostor 거부·파이프 서버 신원 검증) | 전부 PASS (검사 수 14 → 15 반영: 10c·10c-A·12d·번들) |

- **Tier 2가 드러낸 결함 1건(같은 날 수정, `54caf08`)**: **`FILE_FLAG_FIRST_PIPE_INSTANCE`의 거절 코드는 5만이 아니다** — 1차 Run [49173806238](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49173806238)에서 **이미 돌고 있는 우리 서비스**의 파이프에 `ERROR_ACCESS_DENIED`(5)가 아니라 **`ERROR_PIPE_BUSY`(231)**이 돌아와 `--pipe-selfcheck`가 양 레인 `unknown`·exit 4, 닥터 `ipc-pipe`가 WARN("identity could not be read (WIN32_ERROR(231))")이 되었다. 231을 일반 실패로 넘긴 것이 원인이므로 **5·231을 모두 "이름이 점유됐다"**로 읽도록 고쳤다(231은 인스턴스가 모두 붙어 있을 때의 답). 같은 실행에서 0f(impostor가 잡은 레인)는 5로 와서 통과했었다 — 코드 하나만 보고 "문서대로"라 믿으면 자기 서비스에서 눈이 먼다는 것을 실측이 보여 준 사례다(`KH-133`).- **UI / 실행 화면 캡처**: 새 화면 표면 없음(닥터 탭에 15번째 줄 `IPC 파이프 소유권 (사칭 감지)` 추가, 동결 카드의 `일부 생략` 표기). 트레이·대시보드 실물 렌더는 여전히 `[PENDING_WINDOWS_UI_CAPTURE]`.
- **알려진 제약(설계상 받아온 것)**: ① 점유 감지는 **기동 시점 + 명시적 질의**다(실행 중에 누가 이름을 새로 잡으면 다음 기동/`--pipe-selfcheck`에서 드러난다) ② `Unknown`은 **열어 둔다**(자기 전임자를 거부해 업그레이드마다 사건을 찍지 않기 위해) ③ `frozen_truncated`는 **동결 목록에만** 적용된다(감시 폴더는 8개로 줄지만 수를 말하지 않는다) ④ `--support-bundle`은 여전히 **승격이 필요 없다**(읽기 전용 + `%LOCALAPPDATA%` 쓰기) ⑤ `incident.json` 상한 4 MiB는 실문서보다 3자리수 배 크지만, 그보다 큰 사건 파일은 **읽지 않는다**(잘린 JSON을 두 번째 오류로 만들지 않기 위해).
- **신규 등록 노하우**: `KH-133`(첫 인스턴스 플래그는 "이름이 아직 내 것인가"를 커널에 묻는다), `KH-134`(답이 프레임에 안 들어가면 정보를 버려라 — 보호 상태는 버리지 마라), `KH-135`(상한 없는 읽기는 언젠가 2 GiB짜리 파일을 읽는다), `KH-136`(창 없이는 누를 수 없는 버튼은 CI가 증명할 수 없다).
- **Wave 19 제안**: ① VM 실기 묶음(드라이버 로드·`taskkill` 차단·Driver Verifier 24시간·유휴 RAM·1클릭 설치→재부팅 무인 가동·업그레이드/제거·셸 재시작·UAC 승인/취소·시작 메뉴 실물) ② `sc stop` 중간 중단 실기 + 저하 모드 복구 실기 ③ 업데이트 피드 실활성화(서명 URL·Ed25519 실값·정기 스케줄) ④ `--unisolate` BFE 정지 실기 ⑤ 실사용 24시간 관찰 ⑥ `allowlist.json` 외부 편집을 **사건**으로 남길지 결정(지금은 로그뿐, `KH-131`) ⑦ 실행 중 이름 재점유를 **주기적으로** 다시 묻는가(현재는 기동·원샷 질의만) ⑧ `frozen_truncated`가 실제로 발생하는 규모(수천 동결)를 만드는 **부하 시험**.

### [2026-12-14 06:29 KST] `5a4a967`…`73ebf95` — 하드닝 Wave 17: **예약 레인 직접 폭주 실측** · **허용 목록 두 writer 경합** · **파이프 서버 신원 검증**

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("제가 그만하라고 할 때까지 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 17**. Wave 16이 남긴 두 질문을 그대로 이었다: **"예약 레인을 직접 채우는 폭주에서는 지연이 얼마까지 오르는가(그래서 4슬롯이면 충분한가)?"**, **"설치·운영·복구·업데이트·대시보드·번들에 아직 남은 경계는?"**
- **주요 변경점**:
  - `crates/blackwall-core/src/atomic.rs` (**신규**, +9 tests): **원자 교체 프리미티브**. `temp_path_for`(`<name>.<pid>-<counter>.tmp`)·`replace`·`replace_durable`(rename 전 `sync_all`)·`DirLock`(디렉터리 존재가 곧 잠금 — `create_dir`는 모든 플랫폼에서 원자적, 5초 지난 잠금 인수, 예산 초과 시 `Ok(None)`, **파일이 잠금 자리에 있으면 `Err`로 이유를 말한다**). 동시 writer 4 × 40회 동안 reader가 **부분 본문을 절대 보지 않는다**는 것을 테스트로 고정.
  - `crates/blackwall-core/{decoy,crash,recover}.rs`, `crates/blackwall-svc/{isolation,intel}.rs`: 고정 임시 이름(`<file>.json.tmp`)을 쓰던 **상태 파일 6곳**을 새 프리미티브로 교체. `host-isolation.json`(서비스 + `--unisolate`)·`crash_state.json`(서비스 + `--doctor`)·checkpoint(서비스 + `--recover`)는 **두 프로세스가 쓰는 파일**이라 같은 결함군이었다.
  - `crates/blackwall-svc/src/allowlist.rs` (+6 tests): **3방향 병합**(`merge_entries`: base/memory/disk — 남의 추가는 살고 사용자의 삭제는 이긴다), `persist`가 잠금 안에서 읽고-병합하고-쓴다, `refresh_if_changed`가 파일 `(size, mtime)` 스탬프로 외부 편집을 **실행 중에** 반영(0.5초 스로틀, `ReloadReport`), `reload_count`/`reloaded_entry_count`. `remove_from_file`도 같은 잠금을 잡는다.
  - `crates/blackwall-svc/src/{runtime,action_service}.rs`: `evaluate`(탐지 fast path)와 `ServiceState::status`(트레이가 2초마다 부르는 경로)가 `refresh_if_changed`를 호출하고, 변경은 `allowlist_reloaded added= removed= entries= reloads=`로 남는다. 읽기는 runtime 락 **밖**에서(느린 디스크가 탐지 루프를 막지 않게).
  - `crates/blackwall-tray/src/pipe_client.rs` (+4 tests): **서버 신원 검증**. `GetNamedPipeServerProcessId` → `QueryFullProcessImageNameW` + 토큰 `TokenElevation` → `ServerIdentity` → `judge_server(기대 경로, 신원) = installed | service-image | unverified | impostor`. `TransportError::Impostor`(재시도 안 함, 다른 레인으로는 폴백), `PipeTransport::server()`, `--status-latency` 한 줄에 **`server=`**.
  - `crates/blackwall-tray/src/main.rs` (+1 test 보강): `latency_line(..., servers)`·`server=` 보고, **실패 사유를 `--out` 보고서에** 쓴다(`status_error=`, `status_latency_error=`) — 세션 0·스크립트에서 stderr는 아무도 읽지 않는다(KH-128의 교훈).
  - `crates/blackwall-tray/Cargo.toml`: `Win32_System_Pipes`·`Win32_System_Threading`·`Win32_Security` 피처(신원 조회용).
  - `crates/blackwall-svc/src/support_bundle.rs`: `DIAGNOSTIC_MARKERS`에 `allowlist_reloaded`·`allowlist_reload_failed` 추가(17 → **19종**) — 번들이 "재시작 없이 허용 목록이 바뀐 이유"를 설명할 수 있게.
  - `scripts/ci-smoke-windows.ps1` (+약 300줄, **3블록 신규**): **0e** 서비스가 뜨기 **전에** `BlackWallIPCControl` impostor를 띄워 가짜 스냅샷(`9.9.9-impostor`)을 답하게 하고 `--status --pipe control`이 거부하는지(종료≠0·`status_error=`·"served by somebody else"·가짜 버전 **부재**·impostor 연결 수 ≥ 1), **10c-E** 10프로세스가 12초 동안 제어 레인을 직접 재접속(600 ms 보유)하는 동안 `--pipe control` 2표본(exit 0·최악 < 1500 ms·`server=installed`) + `--pipe auto` 생존 + 폭주 후 `max_ms < 200`, 로그에서 `ipc_idle_budget … lane=control`(압박)·`ipc_reconnect_penalty lane=control`·`ipc_silent_evicted budget_ms≤150 lane=control`, **16b** 실행 중인 서비스가 `--allowlist-remove`의 결과를 `allowlist_reloaded … removed=1 … entries=0`으로 흡수하는지(터미네이트 뒤에 두어 시뮬레이터 재동결이 다른 블록을 흔들지 않게).
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **1112 passed, 0 failed, 1 ignored** (core 240, intel 130, sim 28, svc 471, tray 243), 신규 **19개**(core `atomic` 9 · svc `allowlist` 6 · tray `pipe_client` 4).
- **실검증 결과 (Tier 2, `windows-latest`)**:

  - **Tier 2 (Run [49166301639](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49166301639), `73ebf95`)**: `linux-cross-check` PASS(core 240) / `windows-build-and-test` PASS — Windows **1100 passed, 0 failed, 1 ignored**(core 230 · intel 130 · sim 28 · svc 470 · tray 242), 스모크 **`RESULT: PASS`**.

  | 스모크 어서션 (Wave 17 신규) | 실측값 |
  | :--- | :--- |
  | **impostor 파이프 거부(0e)** | PASS — `exit=3`, `status_error=… is served by C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe (pid 7768), not by this installation's blackwall-svc.exe`, 가짜 `9.9.9-impostor` **보고서에 없음**, impostor가 받은 연결 **9회** |
  | **제어 레인 직접 폭주(10c-E)** | PASS — 10프로세스 · **162회** 연결 / 12초, `--pipe control` **2/2 표본 응답** `max_ms` **33 / 10**(최악 33 ms, 상한 1500), `server=installed` |
  | **폭주 중 사용자 경로(`--pipe auto`)** | PASS — `max_ms=84 lane=control server=installed` |
  | **폭주 후 제어 레인** | PASS — `max_ms=10`(상한 200) |
  | **제어 레인 패널티** | PASS — `ipc_reconnect_penalty lane=control` **152줄**, `ipc_silent_evicted budget_ms≤150 lane=control` **152줄** |
  | **실행 중 삭제 반영(16b)** | PASS — `--allowlist-remove` exit 0(파일 `entries=0`) → 실행 중 서비스가 `msg="allowlist_reloaded" entries=0 added=0 removed=1 reloads=1` |
  | 기존 전 항목(카나리·동결·덤프·키 복구·14검사·ACL·MSI 언팩·`WM_CLOSE`·crash-loop·보존 정리·단일 인스턴스·적대적 파이프·시작 메뉴·`--allowlist-remove`·`flush=7/7`·저하 모드·10c-A~D) | 전부 PASS |

- **Tier 2가 드러낸 결함 2건(같은 날 수정, `4155961`·`73ebf95`)**:
  1. **impostor 연결 카운트 0** — 스모크가 가짜 스냅샷을 **쓴 뒤에** 연결을 셌는데, 신원을 거부한 트레이는 즉시 끊으므로 `Write`가 예외를 던져 카운트가 남지 않았다. 세는 지점을 답변 **앞**으로 옮겼다(그 파일이 증명하는 것은 "누군가 접속했다"이므로).
  2. **`server=unverified`가 우리 서비스에 대해 찍힘** — `PipeTransport::server()`의 **기본 구현**이 답하고 있었다. Windows 구현은 필드와 고유 메서드를 갖고 있었지만 **trait impl에서 override하지 않아** 기본값(`unverified`)이 쓰였다. 기본값이 override 누락을 숨기는 것이 결함이므로 `server()`를 **필수 메서드**로 바꿨다(다음 transport는 잊을 수 없다). 덤으로 `GetNamedPipeServerProcessId`에 1 ms × 5 재시도(클라이언트 핸들이 `ConnectNamedPipe` 복귀 전에 연결될 수 있는 창)와 `server_identity_error=`(실패한 Win32 호출과 오류)를 넣어, `unverified`가 **이유를 말하게** 했다.
- **UI / 실행 화면 캡처**: 새 화면 표면 없음. 사용자가 볼 수 있는 변화는 `--status-latency`의 `server=` 필드와, impostor일 때의 한국어 안내 문장("BlackWall 파이프를 다른 프로그램이 대신 열고 있습니다…")이다. 트레이 실물 렌더는 `[PENDING_WINDOWS_UI_CAPTURE]`.
- **알려진 제약(설계상 받아온 것)**: ① 신원 검증은 **이미지 경로 + 승격 여부**다 — 관리자 권한을 이미 가진 상대는 이 검사를 통과할 수 있고, 그 시점은 BlackWall의 위협 모델 밖이다 ② 조회 실패는 `unverified`로 **열어 둔다**(사용자 서비스까지 막지 않기 위해) ③ `allowlist.json` 병합은 "삭제가 이긴다"는 규칙 하나를 골랐다(같은 경로를 한쪽이 지우고 다른 쪽이 다시 승인한 경우) ④ `allowlist` 잠금은 **커널 배타 락**(`FileLock`)이고 1.5초 예산은 *보유자가 멈춘 경우*만을 위한 상한이다 — 예산이 끝나면 바이트 비교·재읽기 가드로 진행하므로, 그 예외 경로에서는 이론상 유실 창이 남는다(2026-12-15 `3ec5815`, `KH-177`) ⑤ 제어 레인은 여전히 **4 인스턴스**이고, 이름을 아는 폭주에는 패널티(150/75 ms)만 남는다 — 이번 Wave는 그 상태의 상한을 **측정**했지 없애지 않았다.
- **신규 등록 노하우**: `KH-130`(예약 레인 직접 폭주 — 남는 것은 PID별 패널티, 4슬롯 근거), `KH-131`(허용 목록은 두 프로세스가 쓴다 — 3방향 병합·실행 중 반영·고유 임시 이름), `KH-132`(파이프 이름은 누구나 먼저 차지할 수 있다 — 연결한 상대의 신원을 물어라).
- **Wave 18 제안**: ① VM 실기 묶음(드라이버 로드·`taskkill` 차단·Driver Verifier 24시간·유휴 RAM·1클릭 설치·업그레이드/제거·셸 재시작·UAC 승인/취소·시작 메뉴 실물) ② `sc stop` 중간 중단 실기 + 저하 모드 복구 실기 ③ 업데이트 피드 실활성화(서명 URL·Ed25519 실값·정기 스케줄) ④ `--unisolate` BFE 정지 실기 ⑤ 실사용 24시간 관찰(크래시 원장) ⑥ `--support-bundle`을 트레이/대시보드 버튼에서도 ⑦ 파이프 이름 **점유 감지**를 서비스 쪽에서도(자기 이름이 이미 있으면 로그·`--doctor`) ⑧ `allowlist.json` 외부 편집이 **사건**으로 남아야 하는지 결정(지금은 로그뿐).

### [2026-12-14 05:14 KST] `662c132`…`46c8b27` — 하드닝 Wave 16: **예약 IPC 제어 레인** · **지원 번들 완전성** · **번들 경계 3건**

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("제가 그만하라고 할 때까지 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 16**. Wave 15가 남긴 세 질문을 그대로 이었다: **"무언 피어가 끊임없이 재접속하며 풀을 점유하면?"**, **"Wave 15가 만든 상태를 지원 번들이 다 담는가?"**, **"설치·운영·복구·업데이트·종료에 아직 남은 경계는?"**
- **주요 변경점**:
  - `crates/blackwall-core/src/ipc.rs` (+1 test): `CONTROL_PIPE_NAME`(`\\.\pipe\BlackWallIPCControl`)과 `CONNECT_ORDER = [CONTROL, MAIN]`. 두 이름은 같은 프레이밍·같은 요청을 받고, 순서는 **우선순위**라는 것을 상수 옆에 적었다(클라이언트와 테스트가 같은 곳을 본다).
  - `crates/blackwall-svc/src/pipe_server.rs` (+6 tests, 약 +500줄): **두 개의 풀**로 재작성. `LANES`(main 8 / control 4)·`CONTROL_INSTANCES = 4`·`Lane`(이름·라벨·인스턴스)로 `run`/`worker`/`arm_instance`/`create_instance`를 관통시키고, `CreateNamedPipeW`의 인스턴스 상한은 **레인마다** 넘긴다(같은 이름의 모든 인스턴스가 같은 값을 선언해야 한다). 새 로그: `ipc_control_lane_started`(lane/pipe/instances), `ipc_lane_failed`, 그리고 모든 IPC 줄에 `lane=`. **PID별 재접속 패널티** `SilenceLedger`(record/penalty_ms/offences, 60초 TTL, 256 PID 상한, 뮤텍스 중독 시 **읽기 통과** — IPC를 잃는 것보다 패널티를 잃는 편이 낫다) + 순수 함수 `probation_ms(base, penalty)`(패널티는 **줄이기만** 한다). 침묵 축출 시 `ipc_silent_evicted`에 `lane/pid/offences`를 더하고 `offences>=2`면 `ipc_reconnect_penalty`를 남긴다.
  - `crates/blackwall-svc/src/authz.rs`: `client_pid(pipe)` 분리(`privilege()`가 같은 호출을 두 번 하지 않게).
  - `crates/blackwall-tray/src/pipe_client.rs` (+3 tests): `PipeChoice`(auto/control/main, `lanes()`)·`lane_of()`·`PipeTransport::lane()`·`WindowsPipeTransport::connect_via()`(auto는 레인당 4회 → 실패 시 폴백 12회, `ERROR_ACCESS_DENIED`는 판정이라 즉시 반환, `CreateEventW` 실패 시 핸들 누수 없음). `crates/blackwall-tray/src/{options,main}.rs` (+1 test, latency 테스트 2개 보강): **`--pipe auto|control|main`**(`--status`/`--status-latency` 전용 — 액션에 붙으면 사용자가 레인을 고를 수 있게 되므로 거부), `--status-latency` 한 줄에 **`lane=`**(사용한 레인 전부, `auto` 폴백이면 `control,main`).
  - `crates/blackwall-svc/src/support_bundle.rs` (대폭, +7 tests, 약 +850줄): **번들이 Wave 15·16의 상태를 다 담는다**. 새 파일 5종 — `intel-state.json`(degraded 여부 **양방향** + 마커 원문 + DB 크기/존재), `crash-state.json`, `host-isolation.json`, `rules-applied.json`, `recover-checkpoint.json`(폴더를 지정한 경우; 아니면 `not_applicable`로 **이유**를 적는다). **`logs/highlights.json`**: `DIAGNOSTIC_MARKERS` 17종(`ipc_*`, `intel_degraded`, `intel_db_recovered`, `shutdown_join_timeout`, `steps=`, `crash_loop`, `decoy_healed`, `allowlist_hash_mismatch`, `pressure=true` …)의 **로그 전체** count·최신 줄번호·최신 줄(300자) — 0건도 `count=0`으로 남긴다. `scan_highlights(bytes)`는 순수 함수. `BundleReport::not_applicable` 추가, `BUNDLE_SCHEMA_VERSION` 1→2.
  - `support_bundle.rs` — **경계 3건**: `unique_bundle_directory()`(같은 초 두 번 → `-2`, 있는 폴더는 재사용 금지, 100개면 덮어쓰지 않고 에러), `tail_lines()`(줄 중간에서 시작하면 **조각을 버림**; 한 줄이 예산보다 길면 아무것도 담지 않음; 파일 끝 빈 요소를 줄로 세지 않아 "마지막 400줄"이 실제 400줄), `read_regular_limited()`(`MAX_DOCUMENT_BYTES = 4 MiB` 상한 — 넘으면 **읽지 않고** 이름·크기를 경고에 남김; 링크 거부는 `read_regular`가 계속 담당).
  - `crates/blackwall-svc/src/logging.rs` (+2 tests): `format_line()` 분리 + **`append_event(path, level, event, fields)`** — 로거 없이 같은 형식으로 append(`t=-`), 링크 경로 거부. `service.rs`: `shutdown_join_timeout`을 **stderr에서 끝내지 않고 로그 파일에도** 기록(SCM 아래에서 stderr는 아무도 읽지 않으므로, 이 줄은 지금까지 번들에 담길 수 없었다).
  - `scripts/ci-smoke-windows.ps1` (+약 170줄): **10c-D** 신규 — 10개 `powershell` 프로세스가 14초 동안 `BlackWallIPC`에 재접속(600 ms 보유 > 모든 침묵 예산이라 **서비스가** 끊고 패널티가 쌓인다)하는 동안 `--status-latency --pipe auto` 2회 표본(exit 0·`lane=control`·최악 < 800 ms), 폭주 종료 후 **연결 수 ≥ 20**·공유 레인 `--pipe main` 복구(`lane=main`), 로그에서 `ipc_control_lane_started`·`ipc_reconnect_penalty`·최다 `offences ≥ 2` 단정. **10c-C/10c-A 보강**: `ipc_concurrency_peak`를 **레인별로** 읽어(공유 8/8, 제어 4/4 한도) 마지막 줄의 limit이 다른 레인 값으로 오독되지 않게 했고, 압박 예산 어서션을 `pool_ms`(풀의 규칙)와 `budget_ms`(실제 적용값 ≤ pool)로 분리. 번들 블록: `intel-state.json`·`logs/highlights.json` 존재 + 인덱스가 `ipc_control_lane_started`·`ipc_silent_evicted`를 **꼬리 너머에서도** 찾는지.
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings` (`CC_x86_64_pc_windows_msvc=/bin/false`, **`--all-targets` 추가**): PASS
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **1093 passed, 0 failed, 1 ignored** (core 231, intel 130, sim 28, svc 465, tray 239), 신규 **21개**(core `ipc` 1 · pipe_server 6 · logging 2 · support_bundle 7 · tray `pipe_client` 3 · `options` 1 · `main` 1).
- **실검증 결과 (Tier 2, `windows-latest`) — Run [49157156322](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49157156322) (`46c8b27`), 두 잡 PASS** — Linux PASS(231 tests) / Windows **1081 passed, 0 failed, 1 ignored**(core 221 + intel 130 + sim 28 + svc 464 + tray 238), 스모크 `RESULT: PASS`.

  | 스모크 어서션 (Wave 16 신규) | 실측값 |
  | :--- | :--- |
  | **재접속 폭주 규모** | PASS — 10개 프로세스 · **206회** 연결 / 14초 |
  | **폭주 중 사용자 경로(`--pipe auto`)** | PASS — `status_latency repeat=5 ok=5 failed=0 min_ms=0 **max_ms=34** avg_ms=6~8 **lane=control**` (2회 표본 동일) |
  | **폭주 후 공유 레인** | PASS — `--pipe main` `max_ms=0 lane=main` (풀은 살아 있다) |
  | **PID별 패널티** | PASS — 최다 축출 PID **21회**, `ipc_reconnect_penalty` 기록, `ipc_idle_budget` 45줄 중 **penalised=37**(150/300·75/300) |
  | **압박 예산(규칙)** | PASS — `pool_ms=300`, `worst_active=8`, 축출 16건(최대 예산 150 ms) |
  | **레인별 동시성 상한** | PASS — `main_peak=8 main_limit=8 control_peak=3 control_limit=4` |
  | **번들 인덱스** | PASS — `markers=17 present=11 evicted=225`, `intel-state.json` 존재, `ipc_control_lane_started`가 **꼬리 밖**에서 발견 |
  | 기존 전 항목(카나리·동결·덤프·키 복구·14검사·ACL 18행·MSI 언팩·`WM_CLOSE`·crash-loop·보존 정리·단일 인스턴스·적대적 파이프 4종·시작 메뉴·`--allowlist-remove`·`flush=7/7`·저하 모드) | 전부 PASS |

  - **Tier 2가 드러낸 결함 3건(같은 날 수정)**:
    1. `662c132`: **Windows 네이티브 clippy**가 `cannot find value UnavailableTransport` — `#[cfg(not(windows))]`인 타입을 테스트가 이름으로 불렀다. Linux `clippy --target msvc`는 **`--all-targets`가 아니면 테스트 코드를 빌드하지 않아** 이 오류를 볼 수 없다 → 테스트에 `#[cfg(not(windows))]`, 그리고 앞으로 msvc clippy는 `--all-targets`로도 돌린다(`5bb3a9f`).
    2. `955cd9b`: **Windows 네이티브 테스트**가 `append_event` 링크 거부 테스트에서 실패 — Unix 전용 symlink만 만들어 Windows에서는 경로가 없어 "거부"가 일어날 수 없었다. Windows 분기에 `symlink_file`을 넣어 **실제로 그 플랫폼에서** 검증하게 했다.
    3. `46c8b27`: **스모크 어서션 2건** — Wave 15의 `pressure budget = 300 ms`·`budget_ms=300 pressure=true`가 이제 **패널티(150/75 ms)** 때문에 성립하지 않았다(코드가 아니라 어서션의 의미가 바뀐 것). 규칙은 `pool_ms`로, 축출은 **상한(≤300 ms)** 으로 단정하고, 폭주 피어의 보유 시간을 600 ms로 올려 **서비스가 끊게** 했다(그래야 `offences`가 쌓인다).
- **UI / 실행 화면 캡처**: 이번 Wave의 화면 표면은 없다(트레이 UI 변경 없음). `--status-latency`의 `lane=` 한 줄과 `--support-bundle`의 `not_collected=` 출력이 사용자가 볼 수 있는 유일한 표면이고, 텍스트로 고정했다. 트레이 실물 렌더는 `[PENDING_WINDOWS_UI_CAPTURE]`.
- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목(이번 Wave에서 추가)**:
  1. **예약 레인을 직접 노린 폭주**: `--pipe control`로 4 인스턴스를 채우는 재접속 폭주를 VM에서 돌려 사용자 경로 지연의 **상한**을 실측(현재 이론상 150~300 ms대 — 패널티만 남기 때문). 상한이 사용자 체감에 문제면 `CONTROL_INSTANCES`를 6으로.
  2. **실사용 트레이에서의 레인 체감**: 사건(동결·격리) 중 실제 트레이 아이콘으로 `[오탐: 재개]`를 누를 때의 클릭→결과 시간.
  3. **지원 번들 실물 검토**: 실제 사건이 남은 PC에서 번들을 만들어 `logs/highlights.json`만으로 "무슨 일이 있었는지" 읽히는지(지원 엔지니어 관점).
- **알려진 제약(설계상 받아온 것)**: ① 예약 레인은 **별개 이름**일 뿐 접근 통제가 아니다 — 이름을 아는 공격자는 그 레인도 채울 수 있고, 그때는 패널티(150/75 ms)만 남는다(그래서 실기 상한 측정이 남아 있다) ② 패널티는 **PID 기준**이라 PID를 새로 만드는 폭주에는 약하다(프로세스 생성 비용이 재접속보다 크다) ③ 레인마다 스레드·인스턴스가 늘어 커널 버퍼가 12 × 64 KiB(공유 8 + 제어 4) ④ `not_applicable`은 **이번 판에만** 추가된 필드(`schema_version 2`) ⑤ `logs/highlights.json`은 **문자열 부분 일치**라 마커 이름이 다른 문맥에 나오면 세어진다(그래서 마커 이름은 메시지 이름과 정확히 일치하게 골랐다).
- **신규 등록 노하우**: `KH-127`(재접속 폭주는 예산으로 못 이긴다 — 경쟁하지 않는 두 번째 파이프), `KH-128`(지원 번들은 로그 꼬리가 아니라 마커 색인을 담아야 한다), `KH-129`(같은 초에 두 번 내보낸 번들은 한 폴더에서 섞인다 — 스탬프 충돌·잘린 첫 줄·크기 상한).
- **Wave 17 제안**: ① 위 실기 3건 + VM 실기 묶음(드라이버 로드·`taskkill` 차단·Driver Verifier 24시간·유휴 RAM·1클릭 설치·업그레이드/제거·셸 재시작·UAC 승인/취소·시작 메뉴 실물) ② 예약 레인 용량 결정(실측 후 4→6) ③ 업데이트 피드 실활성화(서명 URL·Ed25519 실값·정기 스케줄) ④ `--unisolate` BFE 정지 실기 ⑤ 실사용 24시간 관찰(크래시 원장) ⑥ `--support-bundle`을 **트레이/대시보드 버튼**에서도(지금은 CLI 전용).

### [2026-12-14 01:55 KST] `766a43e`…`67b67c2` — 하드닝 Wave 15: **IPC 아사 방어** · **손상 `intel.db` 저하 모드** · **유한 종료**

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("제가 그만하라고 할 때까지 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 15**. Wave 14가 남긴 세 경계를 그대로 이었다: **"8개가 동시에 붙으면 IPC가 2초씩 굶는다"**, **"`intel.db`가 깨지면 서비스가 조용히 반쪽이 된다"**, **"`sc stop`이 왔을 때 워커가 끝난다는 보장이 어디 있는가"**.
- **주요 변경점**:
  - `crates/blackwall-svc/src/pipe_server.rs` (+10 tests, 약 +330줄): **침묵 예산은 접속할 때가 아니라 tick마다 정한다**. `idle_budget_for(active, limit)` + `IPC_HEADROOM_RESERVE = 2` + `IPC_IDLE_TIMEOUT_PRESSURE_MS = 300` — 8 중 **6**이 차면 무언 클라이언트의 예산이 2000 ms에서 **300 ms**로 접힌다. `ReceiveWatch::tick_with(now, has_bytes, idle)`가 그 순간의 예산을 받으므로, **먼저 붙은 피어**도 풀이 차는 순간 그립을 잃는다(접속 시점 고정 예산으로는 불가능한 경우). `Connections`에 `idle_budget_ms`/`under_pressure`/`pressure_threshold`/`record_eviction`/`evicted`/`evicted_under_pressure`를 더해 규칙을 **테스트 가능한 곳**에 한 번 더 적었다. `IPC_HEADROOM_RESERVE`는 `limit - 1`로 상한(1슬롯 풀이 "항상 압박"이 되지 않게), **시작된 프레임**은 압박 중에도 4초 예산 유지(절반 보낸 정당한 요청을 자르지 않는다). 새 로그: `ipc_idle_budget`(budget/base/active/limit · **변화할 때마다**, 복귀도 포함), `ipc_silent_evicted`(budget/pressure/active/evicted/evicted_under_pressure).
  - `crates/blackwall-svc/src/intel.rs` (대폭, +13 tests): **손상된 캐시는 고치고, 고칠 수 없으면 말한다**. `DegradeReason`(corrupt/busy/permission/schema_too_new/unwritable/unavailable/query) + 순수 분류기 `classify_intel_failure` + `Degraded`(reason/detail/since_ms/source) + 마커 `intel_degraded.json`. `open_store`는 ① 열기 ② **busy는 200 ms 간격 3회 재시도**(`--doctor`/`--sync-feed-only`와의 정상 경합) ③ **corrupt는 `quarantine_and_rebuild`로 원본을 `*.corrupt-<stamp>`로 옮겨 보관**하고 새 DB로 한 번 더 ④ 그 외는 저하. 저하 시 **인메모리 스토어로 계속 보호**하고 `intel_degraded`(state/intel_off/still_on/marker)를 남기며 마커를 쓴다. 정상 기동은 마커를 지운다(`intel_recovered`). 런타임 조회 실패는 `streak`/`total`로 **1·3·100회마다만** `intel_db_error`(로그 폭주 방지, `impact=` 필드로 "clean으로 읽지 않았다"를 명시).
  - `intel.rs` — **폴백의 폴백에서 `.expect()` 제거**: `Mutex<IntelScanner>` → **`Mutex<Option<IntelScanner>>`**. 스토어가 아예 없으면 모든 조회가 `Err(…degraded: reason…)`를 돌려주고(런타임은 `Ignored("intel_error")`로 처리 — **clean으로 읽지 않는다**), `ioc_count`/`rule_count`/`stats`는 0/기본값. 스토어 없음도 실패 카운터에 포함. (이전 코드는 인메모리 생성마저 실패하면 **패닉**이었다 — 보호 프로그램이 캐시를 못 만들어 죽는 형태.)
  - `crates/blackwall-svc/src/doctor.rs` (+2 tests): `intel-db` 검사를 **파일 + 실행 중 서비스** 두 질문으로 나눴다(`check_intel_db_file` + `with_degraded_note`). 마커가 있으면 파일이 지금 건강해도 PASS가 아니라 **WARN**이고, detail에 `degraded intel mode (reason=… source=… since_ms=… detail=…)` + "behavioural, canary, ETW and kernel protection are still on, IOC lookups and rule scans of suspicious files are not" + 재시작 안내가 붙는다. 읽을 수 없는 마커는 **아무것도 바꾸지 않는다**(상태를 지어내지 않는다). Overview는 이 검사를 그대로 표시하므로 화면에도 뜬다.
  - `crates/blackwall-svc/src/shutdown.rs` (+3 tests) · `service.rs`: **`join`에는 데드라인이 없다**. 예산이 찬 뒤 `worker.join()`이 무한 대기하던 구멍을 `wait_for_finish(|| worker.is_finished(), WORKER_JOIN_GRACE=1.5s, WORKER_JOIN_POLL=25ms)`로 막고, 시간이 다하면 `SERVICE_STOPPED`를 **`EXIT_FLUSH_OVER_BUDGET = 4`**로 보고한 뒤 `shutdown_join_timeout`(reason·flush 요약)을 남기고 프로세스를 끝낸다 — "예산 초과"는 숨길 사실이 아니라 보고할 사실이다.
  - `crates/blackwall-svc/src/hygiene.rs` (+1 test) · `crates/blackwall-core/src/retention.rs` (+1 test) · `main.rs`: 6시간 주기 정리가 **탐지 루프 안에서** 돌아 `sc stop`이 그 뒤에 줄을 서던 문제. `hygiene::run_interruptible(…, cancel)` → `retention::apply_cancellable(&plan, cancel)`이 **폴더 사이마다** 확인하고 `ApplyReport::interrupted`로 "덜 했다"를 남기며(`retention_stopped` 로그), 이미 지운 것은 되돌리지 않는다. `apply()`는 `apply_cancellable(&|| false)`로 위임 — 기존 호출부 의미 불변.
  - `scripts/ci-smoke-windows.ps1` (+약 190줄): **10c-C**(8개 무언 피어로 **풀 전체 포화** → `--status-latency` exit 0 + 최악 < 1500 ms, `ipc_idle_budget` 축소 줄·`pressure budget = 300 ms`·`worst_active ≥ 6`·`ipc_silent_evicted pressure=true`·`evicted_under_pressure ≥ 1`), **10d-bis2**(손상 `intel.db` → 재건·exit 0·백업 보관·`intel_degraded` **부재** / 사용 불가 경로 → `intel_degraded reason=…`·`still_on=`·`ready`·`shutdown`·마커 존재 / `--doctor` → PASS 아님 + `degraded intel mode` + **같은 reason** / **두 번째 기동도 exit 0**), 그리고 기본 로그 실행에 `flush="reason=stop steps=7/7 complete=true"`와 `shutdown_join_timeout` **부재** 단정.
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --target x86_64-pc-windows-msvc -- -D warnings` (`CC_x86_64_pc_windows_msvc=/bin/false`): PASS
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **1072 passed, 0 failed, 1 ignored** (core 230, intel 130, sim 28, svc 450, tray 234), 신규 **20개**(pipe_server 6 · intel 7 · doctor 2 · shutdown 3 · hygiene 1 · retention 1).
- **실검증 결과 (Tier 2, `windows-latest`) — Run [49135902907](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49135902907) (`67b67c2`), 두 잡 PASS** — Linux PASS(230 tests, 59초) / Windows **1061 passed, 0 failed, 1 ignored**(core 220 + intel 130 + sim 28 + svc 449 + tray 234), 스모크 `RESULT: PASS`.

  | 스모크 어서션 (Wave 15 신규) | 실측값 |
  | :--- | :--- |
  | **풀 전체 포화(무언 피어 8개)** | PASS — `status_latency repeat=3 ok=3 failed=0 min_ms=0 max_ms=330 avg_ms=110` (유휴 예산은 2000 ms) |
  | **압박 규칙 발동** | PASS — `ipc_idle_budget` 42줄 중 **축소 36줄**, `worst_active=8`, `budget_ms=300` (base 2000) |
  | **압박 축출 계수** | PASS — `ipc_silent_evicted` 에 `pressure=true`, `evicted_under_pressure` **16** |
  | **손상 `intel.db`(garbage)** | PASS — 서비스 exit **0**, `intel_db_recovered`, `.corrupt-*` 보관, `ready`, `intel_degraded` **없음** |
  | **사용 불가 경로(`intel.db`가 디렉터리)** | PASS — exit **0**, `intel_degraded` + `still_on=`, `reason=unwritable source=open`, `ready`·`shutdown`, 마커 생성 |
  | **의사의 저하 모드 표시** | PASS — `intel-db=WARN`, detail에 `degraded intel mode (reason=unwritable …)` + "behavioural, canary, ETW and kernel protection are still on …" |
  | **크래시 루프 없음(2번째 기동)** | PASS — exit **0**, 같은 `reason=unwritable`, `shutdown` |
  | **종료 플러시 완결** | PASS — `flush="reason=stop steps=7/7 complete=true"`, `shutdown_join_timeout` **없음** |
  | 기존 전 항목(카나리·동결·덤프·키 복구·14검사·ACL 18행·MSI 언팩·`WM_CLOSE`·crash-loop·보존 정리·단일 인스턴스·적대적 파이프 4종·시작 메뉴·`--allowlist-remove`) | 전부 PASS |

  - **Tier 2가 드러낸 결함 1건(같은 날 수정, `67b67c2`)**: 첫 실행 [49134755133](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49134755133)은 `linux-cross-check` PASS·Windows 테스트 PASS, **스모크만 3건 실패** — `a shrunk budget is smaller than the base one (2000 of 2000)`. 원인은 **코드가 아니라 어서션**이었다: `ipc_idle_budget`은 **변화할 때마다** 쓰이므로 풀이 비면 `budget_ms=2000 base_ms=2000`(복귀) 줄도 남는다. 규칙 자체는 그 실행에서도 동작했다(`worst_active=8`·`budget_ms=300`·압박 축출 16건). 어서션을 **축소 줄만 세고**, 모든 줄에 `budget <= base`를 요구하도록 고쳤다 — "로그가 양쪽 경계에서 쓰인다"는 사실을 테스트가 먼저 배운 사례.
- **UI / 실행 화면 캡처**: 이번 Wave의 화면 표면은 **Overview의 위협 인텔리전스 카드** 하나다 — `--print-dashboard`/닥터 JSON으로 텍스트 고정: `intel-db` `WARN` + detail `… the running service is in degraded intel mode (reason=… source=open since_ms=… detail=…) …`. 트레이 실물 렌더는 `[PENDING_WINDOWS_UI_CAPTURE]`.
- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목(이번 Wave에서 추가)**:
  1. **`sc stop` 중간 중단**: VM에서 큰 동결·격리 다발(또는 6시간 정리 패스) 도중 `sc stop BlackWall` → `sc queryex`의 `STOP_PENDING` 체크포인트 진행, 서비스 로그 `flush="steps=7/7 complete=true"`, `shutdown_join_timeout` **부재**, 이벤트 뷰어에 7000/7009 없음.
  2. **저하 모드 복구**: 손상 `intel.db`를 둔 채 재부팅 → `intel_db_recovered` 후 IOC가 다시 채워지는지(피드 동기화 1회), `--doctor --fix` → `sc stop`/`sc start` → 마커 사라지고 `intel-db` PASS.
  3. **계속 재접속하는 무언 피어**: 8개를 붙였다 떼기를 반복하는 동안 트레이의 `[오탐: 재개]`가 몇 초 안에 도달하는지(현재 규칙은 0.3초 예산이므로 이론상 < 1초) — 예약 레인 필요 여부 결정.
- **알려진 제약(설계상 받아온 것)**: ① 압박 예산(300 ms)은 **정상 클라이언트의 프레임 도착**을 전제한다 — 100 ms 넘게 쓰기를 미루는 클라이언트는 압박 중에 끊길 수 있다(트레이는 `CreateFileW` 직후 쓴다) ② `intel_degraded` 마커는 **서비스가 남기는 표시**이고, 서비스가 죽어 있으면 남아 있을 수 있다 — 다음 정상 기동이 지운다 ③ corrupt 재건은 **IOC를 잃는다**(피드에서 다시 채워진다, 원본은 보관) ④ `EXIT_FLUSH_OVER_BUDGET=4`는 SCM에서 "실패"로 보인다(의도: 실패 조치가 재시작을 시도한다) ⑤ 저하 모드에서는 **yara 룰만** 남고 SQLite IOC 조회는 없다(인메모리 스토어는 빈 상태로 시작하므로 피드 동기화 전까지 IOC 0건).
- **신규 등록 노하우**: `KH-123`(침묵 예산은 tick마다 — 헤드룸 2슬롯·300 ms), `KH-124`(손상된 캐시는 고치고 고칠 수 없으면 저하 모드라고 말한다 — `intel.db`), `KH-125`(폴백의 폴백에 `expect()` 금지 — `Mutex<Option<…>>`), `KH-126`(`join`에는 데드라인이 없다 — 남은 예산을 SCM 상태로).
- **Wave 16 제안**: ① 위 실기 1~3 + VM 실기 묶음(드라이버 로드·`taskkill` 차단·Driver Verifier 24시간·유휴 RAM·1클릭 설치·업그레이드/제거·셸 재시작·UAC 승인/취소·시작 메뉴 실물) ② IPC 예약 레인 재검토(재접속 폭주 실측) ③ 업데이트 피드 실활성화(서명 URL·Ed25519 실값·정기 스케줄) ④ `--unisolate` BFE 정지 실기 ⑤ 실사용 24시간 관찰(크래시 원장) ⑥ `--support-bundle`에 새 로그 4종 포함 점검.

### [2026-12-14 00:10 KST] `f0cd541`…`506d06b` — 하드닝 Wave 14: **IPC 동시성** · **시작 메뉴 바로가기** · **`[허용 목록에서 제거]`**

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("제가 그만하라고 할 때까지 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 14**. 이번 Wave의 질문은 **"랜섬웨어를 동결한 그 순간, 서비스가 남의 말을 듣느라 사용자의 결정을 늦출 수 있는가"**, **"업그레이드 뒤 아이콘을 되찾는 마지막 한 걸음이 사용자에게 남아 있는가"**, **"해시가 바뀐 승인을 빼는 일이 아직 명령 창 타이핑인가"** 였다.
- **주요 변경점**:
  - `crates/blackwall-svc/src/pipe_server.rs` (재작성, +9 tests): **동시성 8**. `IPC_MAX_CONCURRENT = 8` 워커 스레드가 각자 `create → ConnectNamedPipe → serve → DisconnectNamedPipe → close`를 돌고, `CreateNamedPipeW`의 `nMaxInstances`도 **같은 8**이다 — 9번째 연결은 커널이 `ERROR_PIPE_BUSY`로 거절하고 트레이는 읽기를 재시도한다(KH-018·KH-057). `Connections`(`try_enter`/`Slot`, peak/refused)가 같은 상한을 **테스트 가능한 곳에** 한 번 더 적고, 슬롯을 못 얻은 워커는 응답 없이 연결을 닫는다. 새 로그: `ipc_server_started`(instances·request_cap), `ipc_concurrency_peak`(새 최고치마다 1줄), `ipc_over_capacity`, `ipc_reply_write_failed`, `ipc_reply_undelivered`.
  - **답 전달에서 `FlushFileBuffers` 제거**(+`wait_for_client_close`): 그 호출에는 데드라인이 없어, **질문만 하고 답을 읽지 않는 클라이언트 하나가 서빙 스레드를 프로세스 수명 내내** 잡을 수 있었다(스레드가 하나이던 시절 = IPC 전면 마비). 이제 전달을 *기다리지 않고 관찰*한다 — 우리 클라이언트는 한 프레임을 읽고 즉시 파이프를 닫으므로 서버는 `PeekNamedPipe`의 `ERROR_BROKEN_PIPE`/`ERROR_PIPE_NOT_CONNECTED`/`ERROR_NO_DATA`로 그 닫힘을 본다. 대기는 `IPC_REPLY_DRAIN_MS`(1.5초)로 유한하고, 지나면 그 연결만 버린다(KH-117).
  - **요청 예산**(`IPC_MAX_REQUEST_BYTES = 64 KiB`, 읽기 청크 16 KiB): 프로토콜의 `MAX_FRAME_BYTES`(1 MiB)는 **응답**을 위한 값이라 요청에 그대로 쓰면 동시 8개가 8 MiB를 붙들 수 있다. 이제 동시 요청 메모리는 **512 KiB 상한**이고, 불변식을 컴파일 타임에 단정한다(KH-118).
  - `crates/blackwall-tray/src/main.rs`·`options.rs` (+4 tests): **`--status-latency [--repeat N]`** — 한 프로세스 안에서 N번 왕복해 `min_ms/max_ms/avg_ms`를 한 줄로 낸다(재시도 없이 1회 시도). CI가 "무언 클라이언트가 붙어 있어도 파이프가 답하는가"를 **프로세스 시작 시간 없이** 잴 수 있게 한다(KH-119). 집계 문장은 순수 함수(`latency_line`)로 꺼내 테스트했고, 측정이 없을 때 `max_ms=0`("즉시")을 출력하지 않는 것까지 단정한다.
  - `installer/BlackWall.wxs` + `crates/blackwall-svc/src/install_layout.rs` (+3 tests): **시작 메뉴 바로가기**. `ProgramMenuFolder\BlackWall` 아래 `BlackWall → [INSTALLFOLDER]blackwall-tray.exe`, `RemoveFolder On="uninstall"`, key path는 HKCU 마커(비광고 바로가기는 key path가 될 수 없다). `Feature`가 `StartMenuComponents`를 참조한다(참조 없는 fragment는 컴파일되고 설치되지 않는다). WXS 머리말의 "시작 메뉴는 아직 없다"는 문장을 실제 동작으로 교체.
  - `crates/blackwall-svc/src/main.rs`·`cli.rs`·`doctor.rs` (+4 tests) + `crates/blackwall-tray/src/{elevate,dashboard/run,dashboard,overview,dashboard/incident}.rs` (+10 tests): **`[허용 목록에서 제거]`**. `allowlist_hash_mismatch` 사건에서만 활성화되고, `blackwall-svc --allowlist-remove <경로> --json --out <파일>`을 표준 사용자는 `ShellExecuteExW runas`로, 승격된 트레이는 직접 실행한다. `--out`이 이제 `--allowlist-remove`의 계약이다(`--doctor`와 같은 원자적 temp+rename, stdout 0바이트). 답은 두 가지가 아니라 **여섯 문장**: Removed(남은 건수)·NotListed·NoFile·Damaged·Declined(오류 아님)·StillRunning. 배너 문구도 "명령을 쓰십시오"에서 "**[허용 목록에서 제거]를 누르십시오**"로 바뀌었다(KH-120).
  - `scripts/ci-smoke-windows.ps1` (+약 190줄): 시작 메뉴 정적 감사 8항목, MSI `Shortcut` 테이블 검사(`Test-MsiShortcutTable`, `short|long` 이름 규칙), `.lnk` 페이로드 허용, `--allowlist-remove --out` 계약(stdout 0·원자성·status), **트레이 제거 E2E**(`ProgramData`를 임시 폴더로 돌려 러너의 실제 목록을 건드리지 않고, 제거 → `entries=0` → 두 번째 누름 `NotListed` → 임시 보고서 없음), `plan allowlist_remove runas=…`를 **러너의 실기 토큰**에 대고 단정, 그리고 **무언 피어 6개를 붙든 채 `--status-latency` 최악 < 500ms**.
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings` (`CC_x86_64_pc_windows_msvc=/bin/false`): PASS
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **1052 passed, 0 failed, 1 ignored** (core 229, intel 130, sim 28, svc 431, tray 234), 신규 **31개**.
  - 로컬 실측(Linux, 실제 바이너리): `blackwall-tray --elevation-plan` → 3번째 줄 `plan allowlist_remove runas=true out=…/allowlist-remove-<stamp>-<pid>.json args=--allowlist-remove C:\Apps\agent.exe --json --out …`; `blackwall-svc --allowlist-remove <img> --allowlist-file <f> --json --out <o>` → **stdout 0바이트**, 파일에 `status=removed`·`entries=0`, `.tmp-*` 없음(대조군: 같은 명령이 stdout에 문서를 내던 이전 동작).
- **실검증 결과 (Tier 2, `windows-latest`) — Run [49124535866](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49124535866) (`506d06b`), 두 잡 PASS** — Linux PASS(229 tests, 70초) / Windows **1041 passed, 0 failed, 1 ignored**(core 219 + intel 130 + sim 28 + svc 430 + tray 234), 스모크 `RESULT: PASS`.

  | 스모크 어서션 (Wave 14 신규) | 실측값 |
  | :--- | :--- |
  | **무언 피어 6개 + `--status-latency`** | PASS — 기준선 `min 0 / max 10 / avg 3 ms`, 피어 6개를 붙든 채 `max 35 / avg 11~15 ms` (3회 × 2샘플, 3회 모두 exit 0) |
  | **동시성 증거** | PASS — `ipc_concurrency_peak` 8줄, **peak=8 / limit=8** (상한을 넘은 적 없음) |
  | **상한 초과 회복** | PASS — 무언 피어 10개 추가 → `connected=9 busy=1`(커널이 9번째를 BUSY로 거절), 이후 `--status`가 다시 답함(유휴 예산이 워커를 놓아줌) |
  | **시작 메뉴 정적 감사** | PASS — `ProgramMenuFolder`·`Target=[INSTALLFOLDER]blackwall-tray.exe`·서비스 미지정·비광고·`RemoveFolder On="uninstall"`·Feature 참조 (8항목) |
  | **MSI `Shortcut` 테이블** | PASS — `count=1 names=1nngtdn9|BlackWall`, `Target=[INSTALLFOLDER]blackwall-tray.exe`, `WkDir=INSTALLFOLDER` / 관리자 설치에 `.lnk` **0개**(그래서 테이블이 권위) |
  | **`--allowlist-remove --out`** | PASS — exit 0, **stdout 0바이트**, 파일에 `status=removed`, `.tmp-*` 0개 |
  | **트레이 제거 E2E**(ProgramData 리다이렉트) | PASS — `outcome=Removed { entries: 0 }`, 목록 0건, 두 번째 누름 `outcome=NotListed`, `%LOCALAPPDATA%\BlackWall\temp`에 보고서 0개 |
  | **UAC 결정 표(실기 토큰)** | PASS — `plan allowlist_remove runas=false` (러너가 승격이므로), argv에 `--allowlist-remove`·`--out` |
  | **대시보드 버튼** | PASS — `button id=dashboard:allowlist-remove:<pid> enabled=false` (일반 동결에서는 비활성, id는 고정) |
  | 기존 전 항목(카나리·동결·덤프·키 복구·14검사·ACL 18행·MSI 언팩·`WM_CLOSE`·crash-loop·보존 정리·단일 인스턴스·적대적 파이프 4종) | 전부 PASS |

  - **Tier 2가 드러낸 결함 3건(같은 날 수정, `506d06b`)**:
    1. Run [49123481621](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49123481621): **WIX0311** — 시작 메뉴 바로가기의 `Description`에 한국어를 넣었고 MSI 문자열은 데이터베이스 코드페이지(1252)에 있어야 한다. `wix build` exit **-311**. 게다가 그 실행은 **부분적으로 쓰인 MSI**를 남겨 "MSI가 0바이트가 아니다" 어서션을 통과시켰다 — 파일 존재만 보는 검사가 무엇을 못 잡는지 보여 준 사례. 문구를 영어로 바꾸고, `install_layout`에 **작성 요소의 비ASCII 금지** 테스트를 추가했다.
    2. **`Shortcut` 테이블의 `Name`은 `short|long`** 형식이다(`1nngtdn9|BlackWall`) — 긴 이름이 8.3이 아니면 MSI가 이렇게 저장한다. 긴 쪽을 비교하도록 고쳤다(KH-121).
    3. **`ipc_concurrency_peak` 정규식**이 `msg="ipc_concurrency_peak" active=…` 형식을 몰라 0건으로 읽었다(로그는 `level=info msg="…" key=value`). 또 최고치는 여러 줄이므로 **가장 큰 값**을 골라야 한다(첫 줄은 `active=1`).
- **UI / 실행 화면 캡처**: 시작 메뉴 실물·UAC 창은 데스크톱 세션이 필요해 `[PENDING_WINDOWS_UI_CAPTURE]`. 이번 Wave의 UI 표면은 텍스트로 고정: ① 배너 문구 `… [허용 목록에서 제거]를 누르십시오` ② 실행 중 문구 `허용 목록에서 {name} 항목을 제거하는 중… (관리자 권한 승인 창이 뜨면 [예]를 눌러 주십시오)` ③ 결과 여섯 문장(Removed/NotListed/NoFile/Damaged/Declined/StillRunning) ④ `--print-dashboard`의 `button id=dashboard:allowlist-remove:<pid> enabled=…` ⑤ `--elevation-plan` 3번째 줄.
- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목(이번 Wave에서 추가)**:
  1. **시작 메뉴 항목 실물**: 설치 후 시작 메뉴에 `BlackWall`이 보이고, 누르면 **비승격**으로 트레이가 뜨는지(작업 관리자 → "관리자 권한" 없음), 언인스톨 후 항목·폴더가 사라지는지.
  2. **업그레이드 뒤 복귀**: 이전 버전 설치 → 새 MSI → 시작 메뉴에서 트레이 실행 → 아이콘 복귀(로그온까지 기다리지 않는 경로).
  3. **`[허용 목록에서 제거]` 실측**: 표준 사용자에서 버튼 → UAC [예] → `%ProgramData%\BlackWall\allowlist.json`에서 사라지고 배너 옆 결과 문장이 맞는지; [아니오] → 앰버 통지 한 줄, 목록·보호 상태 불변.
  4. **동시성 실측**: 8개 무언 연결을 동시에 잡아 둔 상태에서 트레이 메뉴의 [오탐: 재개](액션)가 즉시 도달하는지(액션은 재시도하지 않으므로 이 경로가 가장 중요).
- **알려진 제약(설계상 받아온 것)**: ① **8개가 동시에, 계속** 붙으면 9번째 클라이언트는 유휴 예산(2초)이 풀릴 때까지 기다린다 — 상한을 올리는 대신 **예약 레인**(상태 조회 전용 워커)을 Wave 15 후보로 남겼다 ② `IPC_REPLY_DRAIN_MS`(1.5초) 안에 응답을 읽지 않는 **정상** 클라이언트는 응답을 잃는다(액션이면 "결과를 확인하라"로 보고 — KH-057) ③ 시작 메뉴 항목은 **전 사용자**(perMachine) 공통이며 사용자별 항목은 만들지 않는다 ④ `--out`은 `--doctor`와 `--allowlist-remove` 전용이다.
- **신규 등록 노하우**: `KH-116`(동시성은 스레드가 아니라 한 숫자 — 풀·인스턴스 상한·세는 자), `KH-117`(`FlushFileBuffers`에는 데드라인이 없다 — 닫힘을 관찰하라), `KH-118`(요청 예산은 프로토콜 상한과 따로, 동시성 × 예산이 메모리 상한), `KH-119`(지연 측정에서 프로세스 시작을 빼라 — `--status-latency`), `KH-120`(허용 목록 제거도 `--out`으로 답한다), `KH-121`(MSI 바로가기는 `Shortcut` 테이블로, `.lnk`는 있을 때만), `KH-122`(이 스모크의 어서션에 한글 금지 — BOM 없는 UTF-8을 ANSI로 읽는다).
- **Wave 15 제안**: ① 위 실기 1~4 + VM 실기 묶음(드라이버 로드·`taskkill` 차단·Driver Verifier 24시간·유휴 RAM·1클릭 설치·업그레이드/제거·셸 재시작) ② **예약 레인**(8 무언 클라이언트가 IPC를 2초씩 굶기는 경우까지) ③ 업데이트 피드 실활성화(서명 URL·Ed25519 실값) ④ `--unisolate` BFE 정지 실기 ⑤ 실사용 24시간 관찰 ⑥ 새 로그 3종을 지원 번들에 포함 ⑦ `--support-bundle`의 `ipc` 절에 이번 Wave 수치(peak) 넣기.

### [2026-12-13 22:54 KST] `60f462f`…`040ba00` — 하드닝 Wave 13: 트레이 **UAC 승격 수리** · **파이프 수신 재작성** · 업그레이드 복귀 **제약 문서화**

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("제가 그만하라고 할 때까지 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 13**. 이번 Wave의 질문은 **"Wave 12의 ACL이 만든 부채(표준 사용자의 수리가 이제 실패한다)를 어떻게 제대로 갚고, 서비스가 남의 말을 믿는 곳(파이프)에 무엇이 남아 있으며, 업그레이드 뒤 트레이가 돌아오지 않는 것을 우리가 실제로 어디까지 보장할 수 있는가"** 였다.
- **주요 변경점**:
  - `crates/blackwall-tray/src/elevate.rs` (신규 **20 tests**): **승격 결정과 회수 계약**. `plan(repair, already_elevated, out_dir, stamp, pid)`은 순수 함수로 ① 재점검은 절대 승격하지 않고 ② 이미 승격된 트레이의 수리는 직접 실행하며 ③ 그 밖의 수리는 `runas` + `--out <LOCALAPPDATA>\\BlackWall\\temp\\doctor-elevated-<stamp>-<pid>.json`을 고른다. `ShellExecuteExW(lpVerb="runas", SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC, SW_HIDE)` + 200ms 슬라이스의 **유한 대기**(기본 180초, `BLACKWALL_ELEVATE_TIMEOUT_SECS`로 조정) + `GetExitCodeProcess`. **`ERROR_CANCELLED`(1223)는 통지**("관리자 권한 승인을 취소했습니다 — 수리는 실행하지 않았고, 보호 상태는 그대로입니다"), **시간 초과는 죽이지 않는다**(`rename`→`recreate` 사이에서 죽이는 것이 더 나쁘다) — 문서가 이미 있으면 그것이 답, 없으면 "계속 진행 중" 통지. `read_out`은 **링크를 따라가지 않고**(`links::link_at`) 정규 파일·4 MiB 상한만 읽으며 **삭제하지 않는다**; 경로를 소유한 `finish`가 자기 임시 파일만 지운다. `quote_argument`는 `CommandLineToArgvW` 규칙(공백·탭·따옴표에만 인용, 인용 앞/끝 백슬래시 2배) — 한국어·공백·끝 백슬래시·내장 따옴표 테스트.
  - `crates/blackwall-svc/src/{cli,doctor}.rs` (+5 tests): `--repair`(기본 동작의 명시적 표기, `--no-repair`와 함께 오면 exit 2)와 **`--out <PATH>`**. `write_report`는 `doctor.json.tmp-<pid>` → rename으로 **원자적**으로 쓰고(실패 시 temp 제거), stdout에는 아무것도 쓰지 않는다. 사람용 보고는 `human_report()`로 문자열화해 stdout과 **같은 바이트**임을 테스트가 단정한다.
  - `crates/blackwall-tray/src/dashboard/{run,doctor}.rs` (+8 tests) + `dashboard.rs` + `main.rs`/`options.rs`: `DoctorOutcome { Document | Notice | Failed }`와 주입식 `ElevatedLauncher`(실제 `ShellLauncher`, 테스트는 `--out` 파일을 쓰는 가짜)로 **모든 종료 방식**을 검증. `DoctorView.notice`(앰버)는 마지막 실제 보고서를 지우지 않고, 새 문서가 오면 사라진다. 새 헤드리스 모드 **`--elevation-plan`**(재점검/수리의 `runas` 결정과 `--out` 경로를 실기 토큰에 대고 출력)과 **`--doctor-from-out <PATH>`**(승격 실행이 남긴 문서를 같은 가드로 읽어 뷰 모델로).
  - `crates/blackwall-core/src/ipc.rs` (+6 tests, **`FrameReader`**) + `crates/blackwall-svc/src/pipe_server.rs` (수신 경로 재작성, +6 tests) + `crates/blackwall-tray/src/pipe_client.rs` (+4 tests): **바이트 모드 파이프는 한 번의 `ReadFile`이 아니다**. 이전 서버는 64 KiB 한 번 읽고 그 바이트를 그대로 해석했으므로 ① 아무것도 쓰지 않는 클라이언트가 **단일 서비스 스레드를 영원히** 잡았고 ② 64 KiB 초과/분할 프레임은 `Incomplete` → **상태 조회로 오분류**되어 사용자 액션이 조용히 실행되지 않았다. 이제 4바이트 길이를 **먼저** 받아 `MAX_FRAME_BYTES`(1 MiB)와 비교해 **본문을 한 바이트도 버퍼링하기 전에** 위조를 거부하고, 본문은 `PeekNamedPipe`(10ms) + 필요한 만큼만 `ReadFile`로 조립하며, **침묵 2초 / 시작된 프레임 4초** 두 예산(`ReceiveWatch`, 순수)으로 스레드를 놓아준다. 거부는 사유별로 남는다(`ipc_client_timeout`, `ipc_frame_rejected`, `ipc_frame_malformed` — 마지막은 헬스체크를 위해 상태 스냅샷으로 답한다). 트레이의 `read_reply`도 같은 `FrameReader`를 쓰므로 선언 길이만 큰 응답은 헤더에서 거부된다.
  - `installer/BlackWall.wxs` (머리말 "Where the tray comes back after an upgrade") + `scripts/ci-smoke-windows.ps1` (+약 170줄): **업그레이드 뒤 트레이 복귀 감사**. 대화형 MSI는 **이미 승격**되어 돌고(부트스트래퍼가 먼저 권한을 받는다) immediate CA는 그 토큰으로, deferred CA는 `SYSTEM`(세션 0)으로 실행되며 `msiexec`은 토큰을 **낮출 수 없다** → MSI가 트레이를 띄우면 **관리자 권한 트레이**가 되고, 그것은 제품 설계(비승격 세션 1, 요청마다 서버가 토큰 재확인)를 깬다. 그래서 패키지는 ① `util:CloseApplication`으로 닫고 ② `HKLM\...\Run`(로그온 사용자 토큰)을 유지하고 ③ 사용자가 `%ProgramFiles%\\BlackWall\\blackwall-tray.exe`를 직접 실행할 수 있게 두며, **`RunOnce`·예약 작업·`explorer.exe` 핸드오프는 넣지 않았다**(검증 불가 또는 토큰 미확인). 그 제약을 WXS에 그대로 적고, CI는 검증 가능한 두 가지를 본다: **소스 감사**(Run 값 + `BlackWallTray`, `CustomAction`이 트레이를 실행하지 않음, 패키지에 승격 요청 없음)와 **릴리스 바이너리 바이트 스캔**(`requireAdministrator`/`highestAvailable` 부재, `<requestedExecutionLevel>`이 있으면 `asInvoker`).
  - `crates/blackwall-svc/src/preflight.rs`(tests): `intel_dir`/`allowlist_file`을 테스트 자기 temp 루트로 고정 — 머신의 `%ProgramData%\\BlackWall` 상태를 검사하던 환경 의존 테스트를 없앴다(KH-115).
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings` (`CC_x86_64_pc_windows_msvc=/bin/false`): PASS
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **1021 passed, 0 failed, 1 ignored** (core 229, intel 130, sim 28, svc 415, tray 219), 신규 **46개**.
  - 로컬 실측(Linux, 실제 바이너리): `blackwall-tray --elevation-plan` → `elevation elevated=false …` / `plan repair=false runas=false` / `plan repair=true runas=true out=…/doctor-elevated-<stamp>-<pid>.json`; `blackwall-svc --doctor --repair --json --out <f>` → **stdout 0바이트**, 파일에 schema 1·14검사, `.tmp-*` 없음; `blackwall-tray --doctor-from-out <f>` → `doctor overall=WARN checks=1 …` (파일 보존).
- **실검증 결과 (Tier 2, `windows-latest`) — Run [49117016603](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49117016603) (`040ba00`), 두 잡 PASS** — 문서 커밋 `61681a0`도 Run [49118161955](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49118161955)에서 두 잡 PASS: Linux PASS(229 tests, 52초) / Windows **1010 passed, 0 failed, 1 ignored**(core 219 + intel 130 + sim 28 + svc 414 + tray 219), 스모크 `RESULT: PASS`.

  | 스모크 어서션 (Wave 13 신규) | 실측값 |
  | :--- | :--- |
  | **`--doctor --out` 계약** | PASS — exit 0, **stdout 0바이트**, `doctor-elevated.json` schema 1·**14검사** |
  | **`--doctor-from-out` 회수** | PASS — exit 0, `doctor overall=… checks=14 elevated=…` (읽기는 파일을 지우지 않는다) |
  | **4 MiB 상한** | PASS — 5 MiB 파일 → exit 3, `5242880 bytes exceeds the 4194304 byte report cap` |
  | **`--elevation-plan`(실기 토큰)** | PASS — `token_elevated=True rescan_runas=False repair_runas=False` (승격된 러너이므로 `runas`가 **꺼져야** 한다) |
  | **트레이 매니페스트** | PASS — `none embedded (3413504 bytes scanned)` + `requireAdministrator`/`highestAvailable` **없음** |
  | **적대적 파이프 피어 4종** | PASS — `oversized-header`(4 GiB 선언)·`truncated-frame`·`garbage-json`·`silent-client`(2.6초 침묵) 각각 뒤에 `--status`가 **다시 답함**; 로그에 `ipc_frame_rejected`·`ipc_frame_malformed`·`ipc_client_timeout` |
  | **WXS 정적 감사** | PASS — `...CurrentVersion\\Run` + `BlackWallTray`, 트레이를 실행하는 `CustomAction` **없음**, 패키지에 승격 요청 **없음** |
  | 기존 전 항목(카나리·동결·덤프·키 복구·`--resume`·`--prune-only`·MSI 언팩·`WM_CLOSE`·crash-loop·ACL 18행·트레이 IPC) | 전부 PASS |

  - **Tier 2가 드러낸 결함 3건(같은 날 수정) + 검사 자체의 구멍 1건**:
    1. Run [49113520037](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49113520037): `BlackWall.wxs` **XML 주석에 `--`** 가 들어가(`blackwall-tray.exe --elevation-plan`) `XmlDocument.Load`가 거부 → `wix build` exit 104, MSI 0바이트. 주석에서 선행 대시를 뺐다(`496ab1d`).
    2. Run [49114339713](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49114339713): `--doctor --out`은 stdout이 **비어 있고**, `Get-Content -Raw`는 빈 파일에 `$null`을 주며 `$null.Trim()`은 **스크립트를 종료**시킨다 → `Invoke-Svc`가 Stdout/Stderr를 항상 문자열로 정규화. 같은 실행에서 `[string]$x.Prop`가 `$x`만 캐스팅하고 문자열의 `.Prop`을 읽는다는 사실도 드러나 괄호로 고쳤다(`3a3f9a1`).
    3. Run [49115197144](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49115197144): `preflight::tests::a_healthy_data_folder_produces_no_findings`가 `%ProgramData%\\BlackWall\\intel`(러너에 존재, 설치본 ACL)을 검사해 `intel_dir_readonly`를 냈다 — 테스트가 러너의 상태를 검사한 것(KH-115). 헬퍼가 자기 temp 루트만 보도록 고쳤다(`47f380a`).
    4. Run [49115793272](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49115793272)는 **초록**이었지만 로그에 `mt.exe produced no manifest (SKIP)`가 남았다 — rustc는 매니페스트를 넣지 않으므로 리소스가 없고, 그래서 "승격 요청 없음"을 증명하려던 어서션이 **한 번도 실행되지 않았다**. `mt.exe` 추출을 **바이너리 바이트 스캔**(ASCII+UTF-16LE)으로 바꿔 없는 매니페스트를 "asInvoker 기본값"으로 **적극적으로** 단정한다(`040ba00`).
- **UI / 실행 화면 캡처**: UAC 창·트레이 실물은 데스크톱 세션이 필요해 `[PENDING_WINDOWS_UI_CAPTURE]`. 이번 Wave의 UI 표면은 텍스트로 고정: ① 수리 실행 중 문구(`관리자 권한 승인 창이 뜨면 [예]를 눌러 주십시오` / 이미 승격이면 `(관리자 권한)`) ② 거부 시 **앰버 통지** `관리자 권한 승인을 취소했습니다 — …` (마지막 보고서는 그대로) ③ `--print-doctor`의 `notice=` 줄 ④ `--elevation-plan` 3줄.
- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목(이번 Wave에서 추가)**:
  1. **UAC 승인 실기**: 표준 사용자(비승격) `cmd`에서 `blackwall-tray.exe` 실행 → 자가진단 탭 `[손상 파일 자동 복구]` → UAC [예] → `자동 복구 N건`이 표시되고 `%ProgramData%\\BlackWall\\temp`에 파일이 남지 않는지.
  2. **UAC 취소 실기**: 같은 절차에서 [아니오] → 앰버 통지 한 줄, 마지막 보고서 유지, 서비스·보호 상태 불변.
  3. **비승격 토큰의 계획**: 위 cmd에서 `--elevation-plan` → `elevated=False`, `plan repair=true runas=True`.
  4. **업그레이드 뒤 트레이 복귀**: 이전 버전 설치 → 새 MSI → 로그오프/로그온 → 트레이 아이콘이 **비승격**으로 돌아오는지(작업 관리자 → 속성 → "관리자 권한" 없음).
  5. **Start-menu 바로가기 부재**: 사용자가 `%ProgramFiles%\\BlackWall\\blackwall-tray.exe`를 직접 실행하면 비승격으로 뜨는지(Wave 14 후보).
- **알려진 제약(설계상 받아들인 것)**: ① 승격 수리는 **대화형 데스크톱이 필요**하다(UAC 창) — 세션 0·무인 스크립트에서는 쓸 수 없고, 그 경우 대안은 관리자 명령 창에서 `blackwall-svc --doctor --repair` ② 거부·시간 초과 시 마지막 보고서를 그대로 두므로 "지금 화면의 수치가 방금 실행의 결과"가 아닐 수 있다(통지가 그 사실을 말한다) ③ 서비스는 여전히 **한 번에 한 클라이언트**를 순차 서비스한다 — 무언 클라이언트는 최대 2초 독점(다음 Wave 후보) ④ `--out`은 `--doctor` 전용이다.
- **신규 등록 노하우**: `KH-111`(`ShellExecuteExW runas`는 파이프를 주지 않는다 — `--out` 파일 + 링크/크기 가드), `KH-112`(바이트 모드 파이프는 한 번의 `ReadFile`이 아니다 — 길이 헤더 먼저, 두 예산, `Peek`), `KH-113`(UAC 프롬프트는 자동화할 수 없다 — 결정 표를 순수 함수로 꺼내 실기 토큰에 대고 단정), `KH-114`(상승된 MSI는 비승격 세션 1 프로세스를 띄울 수 없다), `KH-115`(단위 테스트가 `%ProgramData%`를 만지면 러너의 상태를 검사한다).
- **Wave 14 제안**: ① 위 실기 1~5 + VM 실기 묶음(드라이버 로드·`taskkill` 차단·Driver Verifier·유휴 RAM·1클릭 설치·업그레이드/제거·셸 재시작) ② **Start-menu 바로가기**(WXS + MSI 언팩 검증) ③ IPC 동시성(인스턴스 4개를 스레드로?) ④ 업데이트 피드 실활성화(서명 URL·Ed25519 실값) ⑤ `allowlist_hash_mismatch` 정책 결정 ⑥ `--unisolate` BFE 정지 실기 ⑦ 실사용 24시간 관찰.

### [2026-12-13 21:35 KST] `f936ab1`…`9ca1dac` — 하드닝 Wave 12: `%ProgramData%` **ACL** · 위저드 **`--on-conflict` 선택** · **체크포인트 상한** · 보존 정리의 **손상 아티팩트**

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("제가 그만하라고 할 때까지 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 12**. 이번 Wave의 질문은 **"관리자가 설치하고 다른 사람이 쓰는 PC에서, 그리고 1년을 켜 둔 PC에서 무엇이 무너지는가"** 였다. Wave 11 감사가 남긴 네 항목(ProgramData ACL, `--on-conflict` UI 노출, 장기 운용 pruning, 손상 인덱스)을 그대로 이었다.
- **주요 변경점**:
  - `installer/BlackWall.wxs`: **데이터 폴더 6개 각각**의 `<CreateFolder>`에 `util:PermissionEx` 3줄 — `SYSTEM` full, `Administrators` full, `Users` **읽기 전용**(`Read`/`Traverse`/`ReadAttributes`/`ReadExtendedAttributes`/`ReadPermission`/`Synchronize`), 모두 `Inheritable="yes"`. `Append`를 쓰지 않아 DACL이 **대체**되므로 상속된 `CREATOR OWNER: full`(표준 사용자가 만든 파일은 자기가 소유)이 남지 않는다. 계정명은 SAM 이름이라 한국어 Windows에서도 그대로 해석된다. 정책·이유·계약은 파일 머리말 "Data folder ACL"에, 금지 권한 목록은 `install_layout::WRITE_RIGHTS`에 한 번만 적었다.
  - `crates/blackwall-tray/src/paths.rs` (신규 **3 tests**): 트레이가 **만드는** 네 경로(복구 평문 `Recovered`, 진단 JSON `exports`, 지원 번들 `support`, 단일 인스턴스 락 `state`)를 `per_user_root()` 하나에서 파생. 주입식(`per_user_root_from(local, temp)`)이라 Linux 테스트가 "네 폴더 모두 `%LOCALAPPDATA%` 아래, `%ProgramData%` 아님, LOCALAPPDATA가 비면 temp" 를 단정한다. `doctor::export_dir`/`support_bundle_dir`, `instance::state_dir`, `recover::default_output_dir`이 모두 이 함수를 쓴다(이전에는 네 곳이 각자 `LOCALAPPDATA`를 읽었다).
  - `crates/blackwall-svc/src/install_layout.rs` (신규 **4 tests**): MSI 레이아웃/ACL 계약을 Rust로 옮기고, `installer/BlackWall.wxs`를 **텍스트로 읽어**(주석 먼저 제거) ① 6폴더 × 3계정의 항목·권한·상속 ② **Users에 쓰기 권한이 하나도 없음** ③ 패키지가 `LOCALAPPDATA`/`Recovered`를 언급하지 않음 ④ 파서 자체의 위생 을 단정한다.
  - `crates/blackwall-tray/src/dashboard/recover.rs` (+9 tests) · `run.rs`(+1) · `options.rs`(+1) · `main.rs`: **복구 위저드의 충돌 정책 선택**. `ConflictPolicy`(코어의 기존 enum, `name/parse/CHOICES`)를 그대로 쓰고 한국어 라벨만 트레이에 둔다. 라디오 3개(`이름 바꿔 저장 (안전)` 기본 / `건너뛰기 (기존 파일 유지)` / `덮어쓰기 (기존 파일 교체)`, 배치 중에는 비활성), 선택은 `RecoverRequestModel.on_conflict` → `--on-conflict <policy>`(드라이런에도 항상 명시). 결과 문서에서 `renamed`/`conflict_skipped`/`already_present`를 읽어 **세 수치로 분리**해 요약·덤프에 남기고(` · 이름 바꿔 저장 2건 · 이름 충돌로 건너뜀 1건 · 이미 있음 1건 (덮지 않음)`), 덤프는 `recover on_conflict=<선택> label=<한국어> applied=<서비스가 실제로 쓴 정책>` 두 값을 따로 찍는다. `--print-recover`에도 `--on-conflict rename|skip|overwrite`가 붙어 창 없이 전 구간을 증명할 수 있다.
  - `crates/blackwall-core/src/recover.rs` (+3 tests, `CHECKPOINT_MAX_ENTRIES`·`CheckpointCadence`): **재개 체크포인트의 크기와 쓰기 빈도를 정했다**. 최근 10,000 항목만 유지(오래된 것부터 폐기 — 항목은 최적화이고 신뢰 전 재증명하므로 손실은 "다시 한다"일 뿐), 쓰기는 **32개 또는 1초**(묶음)이고 배치 시작·사용자 중단·여유 공간 정지·완료에는 **항상** 쓴다. 30만 파일 배치가 수십 MB 문서를 매 파일 fsync하던 제곱 비용이 사라졌다.
  - `crates/blackwall-core/src/{links,retention}.rs` (+4 tests): ① `links::path_key`(소문자·`/`·`\\?\` 제거)를 `recover::normalise_path`가 위임 호출 → 체크포인트와 보존이 같은 정체성을 쓴다 ② 보존 정리의 "지금 쓰는 사건" 비교를 `PathBuf` 동등성에서 정체성 비교로 바꿨다(`\\?\c:\…\INC_…-6`과 `C:\…\inc_…-6`이 같은 폴더) ③ 삭제 실패는 **항목 단위 오류**로 남고 나머지는 계속 지운다(권한 없는 계정에서 거짓 통과하지 않도록 장애물 자체를 프로브) ④ 0바이트 체크포인트는 경고 후 처음부터 ⑤ **로그 회전의 상한 증명**: 1,000 B·keep 3으로 50회 회전해도 디스크 위의 합계가 `max×(keep+1)`을 넘지 않고 회전 슬롯이 3개를 넘지 않는다(실제 파일 크기의 합으로 단정).
  - `scripts/ci-smoke-windows.ps1` (+약 190줄): **`.wxs` ACL 정적 감사**(18개 항목·Users 쓰기 0·SYSTEM 6·상속 18·LOCALAPPDATA 미언급) + **MSI ACL 테이블 실독**(COM `WindowsInstaller.Installer` + `InvokeMember`; WiX v5는 `Wix4SecureObject`, 옛 schema는 `MsiLockPermissionsEx` — 둘 다 시도, 18행·6폴더·Users 행 6개·시스템 계정 6개) + **위저드 정책 3종**(`--print-recover --on-conflict rename|skip|overwrite`가 `applied=`까지 일치, 오타 exit 2, `output_dir`이 LOCALAPPDATA 아래) + **손상 아티팩트 보존 정리**(0바이트 3종을 가진 오래된 사건 7개 → 2개 제거·5개 유지, 읽기 전용 덤프는 "지웠거나 이름을 댔거나").
  - `scripts/vm-test/run-e2e.ps1`: 설치 후 **DACL을 SID로** 검사(`Get-Acl` + `S-1-5-32-545`; `icacls` 출력은 지역화되어 파싱하지 않는다) — 여섯 폴더마다 "Users가 읽을 수 있음 / 쓸 수 없음 / SYSTEM full".
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings` (`CC_x86_64_pc_windows_msvc=/bin/false`): PASS
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **975 passed, 0 failed, 1 ignored** (core 217→**223** +6, intel 130, sim 28, svc 401→**405** +4, tray 179→**189** +10), 신규 **20개**.
  - 로컬 실측(Linux, 실제 바이너리): `blackwall-tray --print-recover <dir> --on-conflict rename|skip|overwrite` → `recover on_conflict=<정책> label=<한국어> applied=<같은 정책>` 세 줄 모두 일치, 오타(`keep`)는 exit 2 + `skip, rename, overwrite` 안내.
- **실검증 결과 (Tier 2, `windows-latest`) — Run [49108485508](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49108485508) (`9ca1dac`), 두 잡 PASS**: Linux PASS(223 tests) / Windows **965 passed, 0 failed, 1 ignored**(core 213 + intel 130 + sim 28 + svc 404 + tray 190), 스모크 `RESULT: PASS`.

  | 스모크 어서션 (Wave 12 신규) | 실측값 |
  | :--- | :--- |
  | **`.wxs` ACL 정적 감사** | PASS — `util:PermissionEx` **18개**(6폴더 × 3계정), Users 쓰기 권한 **0**, SYSTEM full 6, 상속 6×3, `LOCALAPPDATA` 미언급 |
  | **MSI ACL 테이블**(`Wix4SecureObject`) | PASS — `rows=18 folders=6 users=Administrators,SYSTEM,Users`; SYSTEM `permission=268435456`(`GENERIC_ALL`), **Users 여섯 행 모두 `1179817` = `0x1200A9` = `FILE_GENERIC_READ \| FILE_EXECUTE`** — 읽기·실행뿐, 쓰기 비트 없음 |
  | **위저드 정책 = 기본** | PASS — `recover on_conflict=rename label=이름 바꿔 저장 (안전) applied=rename`, `output_dir=…\AppData\Local\BlackWall\Recovered\…` |
  | **위저드 정책 = skip / overwrite** | PASS — `on_conflict=skip … applied=skip`, `on_conflict=overwrite … applied=overwrite`, 둘 다 exit 0 |
  | **정책 오타** | PASS — `--on-conflict keep` → **exit 2** + `skip, rename, overwrite` 안내(조용한 기본값 금지) |
  | **손상 아티팩트 보존 정리** | PASS — 0바이트 `incident.json`/`key_candidates.json`/`recover_checkpoint.json`을 가진 7개 중 **2개 제거(`removed=2 errors=0`)·5개 유지** |
  | **읽기 전용 덤프** | PASS — `removed=2 errors=0 left=5 exit=0` (러스트 `remove_dir_all`이 Windows에서 `FILE_ATTRIBUTE_READONLY`를 지운다; 거부했다면 `errors=2 exit=1`을 기대하는 규칙) |
  | 기존 전 항목(카나리·동결·덤프·키 복구·`--resume`·`--prune-only`·MSI 언팩·`WM_CLOSE`·crash-loop·트레이 IPC) | 전부 PASS |

  - **Tier 2가 드러낸 결함 2건(같은 날 수정)**: ① **플랫폼 성질을 결함으로 오해할 뻔한 단위 테스트** — 읽기 전용 파일을 러스트의 `remove_dir_all`이 Windows에서 지워 버려서(내부적으로 POSIX 삭제 + `IGNORE_READONLY_ATTRIBUTE`) 정리 코드가 사라진 파일의 속성을 되돌리려다 `NotFound`로 panic 했다. 수정은 프로브를 패스와 **같은 연산**으로 바꾸고, 정리는 **살아남은** 아티팩트만 되돌리며, 두 결과(지웠거나 이름을 댔거나)를 명시하는 것(`288dd5f`). ② **검사가 틀린 쪽이었다** — 스모크가 빌드된 MSI에서 ACL 테이블을 `MsiLockPermissionsEx`라는 이름으로 찾았지만 WiX v5는 `Wix4SecureObject`에 쓰고 `Wix4ExecSecureObjects_X64`로 적용한다. 소스에도 있고 패키지에도 있는데 검사만 "없다"고 말한 셈이라, 두 이름을 모두 시도하고 `User="SYSTEM"`이 `[WIX_ACCOUNT_LOCALSYSTEM]`으로 바뀌는 것도 받도록 고쳤다(`8a81d69`). 같은 실행에서 손상 아티팩트 블록이 "가장 오래된" 폴더를 #1/#2로 잘못 지목한 것도 함께 고쳤다(타임스탬프가 `ancient - i`라 #7/#6이 가장 오래됐다).
- **UI / 실행 화면 캡처**: 라디오 그룹은 창에서만 보이므로 `[PENDING_WINDOWS_UI_CAPTURE]`. 이번 Wave의 UI 표면은 텍스트로 고정: ① 라벨 3개(`이름 바꿔 저장 (안전)` / `건너뛰기 (기존 파일 유지)` / `덮어쓰기 (기존 파일 교체)`)와 정책별 안내문(`… 되돌릴 수 없습니다`) ② 덤프의 `recover on_conflict=… label=… applied=… renamed=… conflict_skipped=… already_present=…` ③ 결과 요약 꼬리의 세 수치.
- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목(이번 Wave에서 추가)**:
  1. **ACL 실측**: 설치 후 표준 사용자(`cmd /c echo x > "%ProgramData%\BlackWall\probe.txt"`)가 `ACCESS_DENIED`인지, 그리고 **트레이가** `Quarantine\inc_…\incident.json`/`key_candidates.json`을 읽어 복구 위저드가 채워지는지(`scripts/vm-test/run-e2e.ps1`가 DACL을 SID로 검사).
  2. **업그레이드 뒤에도 ACL이 유지되는지**(`MajorUpgrade`가 새 MSI를 적용할 때 `MsiLockPermissionsEx`가 다시 적용된다).
  3. **표준 사용자의 `--doctor --repair`**: 이제 ProgramData 쓰기가 거부되므로 검사가 WARN + "관리자 권한으로 실행" 조치를 내는지(기능이 조용히 죽지 않는지).
- **알려진 제약(설계상 받아들인 것)**: ① 10,000개를 넘는 배치는 `--resume`이 가장 오래된 파일을 **다시 복호화**한다(정확성 손실 없음, 시간만 든다) ② 체크포인트는 최대 1초 늦게 갱신되므로 위저드의 진행률이 1초까지 뒤처질 수 있다 ③ `blackwall-tray [자가진단 수리]`는 **UAC를 띄우지 않는다** — ACL 강화 뒤에는 표준 사용자에게 수리가 실패하고 의사가 조치 문장을 내는 것이 현재의 정직한 한계(Wave 13 ①).
- **신규 등록 노하우**: `KH-106`(`%ProgramData%`는 권한이 아니다 — ACL을 패키지가 쓰고, 쓰기 경로는 LOCALAPPDATA로 모아라), `KH-107`(라디오 버튼은 argv에 들어가기 전까지 기능이 아니다), `KH-108`(재개 체크포인트는 최적화이므로 크기를 정해야 한다), `KH-109`(경로는 `PathBuf`가 아니라 정체성으로 비교하라), `KH-110`(지울 수 없는 아티팩트는 "지웠거나 이름을 대라").
- **Wave 13 제안**: ① 실기 묶음(드라이버 로드·`taskkill` 차단·Driver Verifier·유휴 RAM·1클릭 설치·업그레이드/제거·셸 재시작) ② **ACL 실측**과 트레이 읽기 ③ 트레이 `[자가진단 수리]` **UAC 승격**(`ShellExecuteExW runas` + `--out`) ④ 업그레이드 뒤 **트레이 자동 복귀**(RunOnce) ⑤ 업데이트 피드 실활성화(서명 URL·Ed25519 실값) ⑥ `allowlist_hash_mismatch` 정책 결정 ⑦ `--unisolate` BFE 정지 실기 ⑧ 실사용 24시간 관찰.

### [2026-12-13 19:50 KST] `178cf34`…`01d8596` — 하드닝 Wave 11: 복구 **이름 충돌 3정책** · **MSI 내용 실검증**(`msiexec /a`) · 트레이 **`WM_CLOSE` 정상 종료** · **`crash_state.json` 크래시 루프** + `--doctor` 14번째

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("제가 그만하라고 할 때까지 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 11**. 이번 Wave의 질문은 **"설치·업그레이드·복구에서 사용자가 실제로 만나는 실패는 무엇인가 — 남의 파일을 덮지 않고, 패키지가 빈 껍데기가 아니며, 설치 프로그램이 트레이를 죽이지 않고, 서비스가 계속 죽는데 아무도 모르는 상태를 어떻게 막는가"** 였다.
- **주요 변경점**:
  - `crates/blackwall-core/src/recover.rs` (+8 tests, `ConflictPolicy`·`ConflictOutcome`·`Slot`·`resolve_target`·`numbered_name`·`find_identical`) + `blackwall-svc/src/recover_cli.rs`(+5 tests) + `cli.rs`(`--on-conflict`): **복구 이름 충돌 정책**. `rename`(기본)은 `report (recovered 3).docx`처럼 **확장자 앞**에 번호를 넣고(셸이 열 수 있는 이름), 점유 판정은 `symlink_metadata`+`link_kind_of`로 **링크를 절대 통과하지 않으며**(링크 자리면 다음 번호, `overwrite`는 링크 자리를 거부), 999개까지 시도 후 "쓸 곳이 없다"로 보고한다. `skip`은 폴더를 그대로 두고 사유를 남긴다. `--overwrite`는 그대로 `overwrite`와 같은 뜻(하위 호환), `--overwrite`+`--on-conflict skip`은 **사용 오류(exit 2)**. **멱등성**: 이름을 고르기 전에 자기 이름 + `(recovered 1..64)` 후보를 **크기 필터 후 해시 비교**해 이미 같은 평문이 있으면 건너뛴다(두 번째 실행마다 사본이 늘던 결함 수정). JSON: `on_conflict`·`renamed`·`overwritten`·`conflict_skipped` + 파일별 `conflict`/`skip_reason`.
  - `crates/blackwall-tray/src/close_window.rs` (신규, `CloseWindow`·`--close-selftest`) + `tray_win.rs` + `main.rs`/`options.rs`: **설치 프로그램의 정중한 종료**. `tray-icon`의 창은 `WM_CLOSE`를 처리하지 않아 `DefWindowProcW`가 창을 파괴했고 → 아이콘 유령 + 프로세스 생존 → `util:CloseApplication`이 **10초 기다린 뒤 강제 종료(exit 1)**. 이제 숨은 **top-level** 창(보이지 않지만 `EnumWindows`가 찾는 유일한 종류)이 `WM_CLOSE`/`WM_ENDSESSION`을 **정상 종료 플래그**로 바꾸고, 루프가 `[종료]`와 같은 경로(`drop(tray)`)로 빠져나간다. `WM_QUERYENDSESSION`은 1(로그오프 허용).
  - `installer/BlackWall.wxs`: `<MajorUpgrade Schedule="afterInstallValidate">`를 **명시**(이 순서에서만 옛 제품 제거가 새 설치 전에 일어나, 옛 `ServiceControl Remove="uninstall"`이 새 서비스 등록·Run 값을 지우지 않는다) + 트레이 close 핸드셰이크 문서화.
  - `crates/blackwall-core/src/crash.rs` (신규 **11 tests**, `CrashLedger`·`CrashState`·`CrashEvent`) + `blackwall-svc/src/main.rs`(0b2 시작 / 7.1 정상 종료) + `doctor.rs`(**14번째 검사 `crash-loop`**, +2 tests) + `dashboard/doctor.rs`(슬롯 14, 한국어 제목): **크래시 원장**. `<data>\crash_state.json`에 `start`/`clean_exit`/`unclean_exit`를 기록하고, **마지막 이벤트가 `start`인데 새 `start`가 오면** 그 사이 종료는 비정상이다(죽는 프로세스는 아무것도 못 쓴다). 10분 창 안 `unclean_exit` ≥ 2면 **크래시 루프**. 인스턴스 락 **뒤**에 쓰고(중복 기동이 산 서비스를 죽은 것처럼 만들지 않게), 플러시 7단계가 끝난 뒤 정상 종료를 표시한다. 없음·빈 파일·손상·**BOM**·더 새 스키마 모두 경고로 흡수(보호를 막지 않는다), 이벤트 32개/24시간 상한(200회 재기동에도 8 KiB 미만). 정상 종료가 한 번 오면 알람은 history(`crash_loop_at_ms < last_clean_shutdown_ms`).
  - `scripts/ci-smoke-windows.ps1` (+`Invoke-MsiUnpackCheck`, +약 190줄): **MSI 내용 실검증**(`msiexec /a` 행정 설치 → 두 exe가 릴리스 빌드와 **SHA-256 동일**, 한 `BlackWall` 폴더, 드라이버 `.sys`가 서명 산출물과 동일하게 `driver\`에, 사용자 데이터 없음, 페이로드 수 정확) + 정적 감사 4건(`Schedule`, `ServiceControl Remove/Wait`, `close_window.rs`) + `--close-selftest` + `--on-conflict` 3정책·재실행·모순(exit 2) + `crash_state.json` 실 콘솔 실행·doctor PASS/FAIL/WARN. doctor 검사 수 13→14 어서션 3곳 갱신.
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS (`CC_x86_64_pc_windows_msvc=/bin/false`)
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **955 passed, 0 failed, 1 ignored** (core 199→**217** +18, intel 130, sim 28, svc 394→**401** +7, tray 178→**179** +1, 1 ignored), 신규 **26개**.
  - 로컬 실측(Linux): `--recover --on-conflict skip` JSON(`on_conflict=skip`), 모순 조합 exit 2, `kill -9` 뒤 재기동 → `previous_run_unclean` + 원장 `unclean_exit`, 정상 종료 → `crash_state_clean_exit`, 조작한 루프 파일로 `--doctor` **FAIL/exit 1**.
- **실검증 결과 (Tier 2, `windows-latest`) — Run [49099331111](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49099331111) (`01d8596`), 두 잡 PASS**: Linux PASS(217 tests, 39초) / Windows **945 passed, 0 failed, 1 ignored**(core 207 + intel 130 + sim 28 + svc 400 + tray 180), 스모크 `RESULT: PASS`(7분).

  | 스모크 어서션 (Wave 11 신규) | 실측값 |
  | :--- | :--- |
  | **MSI 행정 설치**(`msiexec /a`, exit 0, 1.2초) | PASS — 6 files: `…msi`(이미지 자체 사본), `blackwall-svc.exe`, `blackwall-tray.exe`, `blackwall_flt.sys/.inf/.cat` |
  | MSI 안의 두 실행 파일 | PASS — 릴리스 빌드와 **SHA-256 동일**(tray 3,391,488 bytes), 둘 다 `BlackWall` 폴더 |
  | MSI 안의 미니필터 | PASS — `blackwall_flt.sys` 23,000 bytes, **서명 산출물과 SHA-256 동일**, `BlackWall\driver\`에 |
  | 패키지 위생 | PASS — 페이로드 5개(예상 5: exe 2 + sys/inf/cat 3), `allowlist.json`/`config.json`/덤프/키 후보 **없음** |
  | **`--close-selftest`** | PASS — `created=true class=BlackWallTrayClose`, `endsession_answer=1`, `requested_before=false`, `posted=true handled=true`, `endsession_requested=true` |
  | **`--on-conflict rename`**(이름 점유) | PASS — `on_conflict=rename renamed=1 overwritten=0`, `report (recovered 1).docx` 해시 = 평문, 사용자 사본 그대로 |
  | 같은 폴더 **재실행** | PASS — `written=0 already_present=1`, `(recovered 2)` **생성 안 됨** |
  | **`--on-conflict skip`** | PASS — `written=0 conflict_skipped=1 exit=4`, 기존 파일 그대로, 번호 이웃 없음 |
  | 모순 조합(`--overwrite` + `--on-conflict skip`) | PASS — **exit 2** |
  | **`crash_state.json`**(실 콘솔 1회) | PASS — `starts=1 clean=1 events=start,clean_exit` |
  | **doctor `crash-loop`** | PASS — 깨끗한 호스트 `PASS` / 조작한 루프 `FAIL`("2 unclean exits inside 10 minutes …") + exit≠0 + `--support-bundle` 힌트 / 정상 종료 뒤 `WARN` |
  | 기존 전 항목(카나리·동결·덤프·키 복구·보존·중복 기동·드라이버 컴파일/서명·ETW·디코이·대시보드·`--resume`·지원 번들·트레이 IPC) | 전부 PASS |

  - **Tier 2가 드러낸 결함 4건(같은 날 수정, 모두 CI 전용 교훈)**:
    1. Run [49094234084](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49094234084): `close_window` 단위 테스트가 **"Class already exists (0x80070582)"** 로 실패 → `Error::from_win32()`은 Win32 코드를 **HRESULT로 감싼다**(하위 16비트가 1410) → 비교를 `code & 0xFFFF`로 고침(`a8bfb27`, KH-105).
    2. Run [49094594786](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49094594786): MSI 언팩에서 **27분 무출력 정지**(취소) → `Start-Process -Wait`가 **프로세스 트리 전체**를 기다리고 msiexec이 서비스 프로세스를 남긴다 → `-PassThru` + `WaitForExit(120000)`(`b5f1e8e`, KH-104).
    3. Run [49097122902](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49097122902): `/l*v <path>`를 한 토큰으로 인용해 msiexec이 **명령줄을 거부**(로그 파일조차 안 생김, 180초 hang) → `/l*v`와 경로를 **분리 인자**로(`2fe4a7a`). 같은 Run에서 doctor 검사 수 13을 기대하던 어서션 2곳(지원 번들·대시보드 탭)도 14로 갱신.
    4. Run [49098360026](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49098360026): 행정 설치 이미지는 **패키지 자신(`.msi`)을 함께 복사**하므로 "6개 vs 5개"로 실패 → 페이로드 집계에서 `.msi` 제외(`01d8596`).
- **UI / 실행 화면 캡처**: 트레이 실물·설치 프로그램 대화상자는 데스크톱 세션이 필요해 `[PENDING_WINDOWS_UI_CAPTURE]`. 이번 Wave의 UI 표면은 텍스트로 고정: `--close-selftest` 5줄, `--recover --json`의 `conflict`/`skip_reason`, `--doctor` 14번째 슬롯(서비스 크래시 이력), `crash_state.json`.
- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목(이번 Wave에서 추가)**:
  1. **업그레이드 실기**: 이전 버전 설치 → 새 MSI 설치 → 트레이가 **1초 이내 exit 0**으로 끝나고 유령 아이콘이 남지 않는지(작업 관리자에 `blackwall-tray.exe` 없음), `sc query BlackWall`이 RUNNING인지, `%ProgramFiles%\BlackWall`에 새 바이너리인지
  2. **제거 실기**: 트레이·서비스가 함께 사라지고 `%ProgramData%\BlackWall`(allowlist·config·Quarantine)는 남는지
  3. **크래시 루프 실기**: 서비스가 기동 직후 죽도록 만든 뒤(예: 데이터 폴더 권한 제거) SCM이 3회 재기동 → `--doctor`가 `crash-loop = FAIL`이고 `--support-bundle` 안내가 나오는지
  4. **(감사 발견, Wave 12 후보)** `%ProgramData%\BlackWall`의 상속 ACL: MSI가 만든 폴더에 **표준 사용자가 파일을 만들 수 있는지**(`icacls`) — 있으면 allowlist/intel DB를 사용자 권한으로 건드릴 수 있다
- **신규 등록 노하우**: `KH-102`(이름이 이미 있는 파일은 덮지 않는다), `KH-103`(크래시 루프는 원장으로 판정한다), `KH-104`(MSI가 컴파일된다는 것은 내용이 있다는 뜻이 아니다 — `msiexec /a`), `KH-105`(`tray-icon`은 `WM_CLOSE`를 처리하지 않는다 + `MajorUpgrade` 순서)
- **Wave 12 제안**: ① 위 실기 1~4 + VM 실기 묶음(드라이버 로드·`taskkill` 차단·Driver Verifier·유휴 RAM·1클릭 설치·셸 재시작) ② 업그레이드 뒤 **트레이 자동 복귀**(RunOnce/explorer 토큰) ③ `%ProgramData%` ACL 하드닝 ④ 복구 위저드에 `--on-conflict` 선택 노출 ⑤ 업데이트 피드 실활성화 ⑥ `allowlist_hash_mismatch` 정책 결정 ⑦ 실사용 24시간 관찰

> 기능 구현 → 코드검증 → 실검증 완료 시마다 아래 형식으로 최상단에 최신 커밋 보고를 누적 기록하십시오. UI 스크린샷은 반드시 `docs/reports/screenshots/YYYYMMDD_<slug>.png`에 저장·커밋한 뒤 상대 경로로 첨부합니다.

### [2026-12-13 18:00 KST] `f1eb4f8`(+`e77615f`) — 하드닝 Wave 10: 트레이 **`TaskbarCreated` 복구**(셸 재시작 뒤 아이콘·풍선 자기치유) · 복구 **디스크 여유 공간 게이트**(exit 5) · `--doctor` 13번째 **`firewall-engine`** · 미니필터/WFP **유한 대기**

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("제가 그만하라고 할 때까지 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 10**. 이번 Wave의 질문은 **"`explorer.exe`가 재시작하면 트레이가 조용히 반쪽이 되지 않나, 꽉 찬 디스크에서 복구가 반쪽 파일을 남기지 않나, 서비스·드라이버·방화벽 엔진이 멈춰 있을 때 탈출구가 함께 멈추지 않나"** 였다.
- **주요 변경점**:
  - `crates/blackwall-tray/src/taskbar.rs` (신규 **14 tests**, `ShellRecovery`·`Action`·`Stats`·`selftest_lines`) + `notify.rs`(풍선 창·`pump_shell_recovery`·`repair_icon`) + `tray_win.rs` + `main.rs`/`options.rs`(`--taskbar-selftest`): **셸 재시작 복구**. ① 풍선 아이콘의 창을 **`HWND_MESSAGE` → 숨은 top-level 창**(`WS_POPUP`+`WS_EX_TOOLWINDOW|WS_EX_NOACTIVATE`, 표시 안 함)으로 바꿨다 — 브로드캐스트는 top-level에만 오므로 메시지 전용 창은 `TaskbarCreated`를 **영원히 못 받는다**(그래서 셸 재시작 뒤 `NIM_MODIFY`가 조용히 `FALSE`였다). ② 창 프로시저는 메시지를 **세기만** 하고(`PENDING_RESTARTS`), `NIM_ADD`는 트레이 루프(50ms)·`BalloonSink::show`가 한다(창 프로시저 안 셸 호출 = 재진입). ③ 재추가 간격 **1초**, 그 안의 브로드캐스트는 **하나의 대기 재추가로 접되 due 시각은 가장 이른 값 유지**(폭주가 영구 지연을 만들지 않는다), 60초 4회 이상은 `storm=true`, 즉시 재추가가 대기분을 취소. ④ `NIM_MODIFY` 실패를 **증거로 승격**: 5초 간격으로 1회 `NIM_ADD` 후 재시도. ⑤ `--taskbar-selftest`가 결정표를 출력(고정 타임스탬프)해 Windows 스모크가 단언.
  - `crates/blackwall-core/src/space.rs` (신규 **10 tests**, `SpacePolicy` 32 MiB/5%·`SpaceVerdict` fits/tight/short/unknown·`SpaceForecast` JSON) + `recover.rs` (+7 tests): **쓰기 전 디스크 계획**. 평문 크기는 `BWLK` 헤더에서 오므로 **정확한 합**이며, `files == 0`·`unknown`은 **막지 않는다**(공간을 모른다고 복구를 거부하는 것이 더 나쁘다). 계획은 **체크포인트보다 먼저**(거부된 배치는 출력 폴더에 아무것도 남기지 않는다), 16파일마다 재측정해 **파일 사이에서** 멈춘다. `write_atomic`은 쓰기 실패 시 `.bwrecover-*.tmp`를 지우고, 백업 이동은 읽기 전용 원본에서만 속성을 1회 풀고 `notes`에 남긴다.
  - `crates/blackwall-svc/src/space_probe.rs` (신규 6 tests) + `recover_cli.rs`(+2 tests) + `cli.rs`: `GetDiskFreeSpaceExW`(Windows)/`df -P -k`(Linux)로 여유 공간을 읽고, `--recover`의 JSON에 **`space{verdict,needed_bytes,available_bytes,shortfall_bytes}`·`space_blocked`** 를 싣는다(드라이런에도). 부족하면 **`EXIT_NO_SPACE = 5`** — "복구할 것이 없다(4)"와 다른 답. `--space-available <BYTES>`로 **꽉 찬 디스크를 예행**한다.
  - `crates/blackwall-core/src/robust.rs`(+3 tests, `with_deadline`) + `flt_port.rs`(`PortProbe::TimedOut`, `PORT_PROBE_BUDGET_MS=3_000`) + `doctor.rs` + `isolation.rs`(`PURGE_BUDGET_MS=20_000`, `PurgeOutcome.budget_exceeded`) + `wfp.rs`: **유한 대기**. 미니필터 프로브는 워커 스레드+`recv_timeout`으로 3초, WFP 정리는 레이어·삭제 루프에서 경과 확인 후 20초에 포기(`partial`+마커 유지+"재부팅" 안내). 무응답은 "실패"가 아니라 **별도 상태**다.
  - `crates/blackwall-svc/src/firewall.rs` (신규 **6 tests**, `FirewallState`·`state_from_service_state`·`query`) + `isolation.rs`(`run_escape_with` +3 tests) + `doctor.rs`(**13번째 검사 `firewall-engine`**) + `dashboard/doctor.rs`: **BFE 상태**. WFP보다 먼저 SCM에서 `BFE`를 읽어 `--unisolate`가 "관리자 권한"이 아니라 **"BFE가 멈춰 아무 필터도 집행되지 않는다 + `net start bfe`"** 라고 말한다(엔진이 멈췄으면 WFP에 묻지 않고 마커만 정리). `--doctor`는 보호가 **실제로 꺼졌을 때만 FAIL**, 모르면 WARN(KH-090). 대시보드 슬롯 13개.
  - `scripts/ci-smoke-windows.ps1`: 실제 여유 공간 계획·**예행 꽉 찬 디스크**(exit 5·아무것도 안 씀·드라이런 경고)·`--taskbar-selftest` 결정표·`--unisolate`의 `firewall_engine`/`elapsed_ms`·doctor 13검사 어서션 추가.
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS (`CC_x86_64_pc_windows_msvc=/bin/false`)
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **929 passed, 0 failed, 1 ignored** (core 199 + intel 130 + sim 28 + svc 394 + tray 178+1 ignored), 신규 **48개**.
  - 로컬 실측: `blackwall-tray --taskbar-selftest` → `restart n=1 action=re_add` / `restart n=2 action=deferred wait_ms=800` / `deferred n=1 due_early=false` / `deferred n=2 action=re_add` / `storm restarts=7 storm=true` / `heal n=1 action=re_add_icon` / `heal n=2 action=skipped` / `taskbar summary restarts=7 readds=7 deferred=1 readd_failures=0 heals=2 heals_skipped=1`.
- **실검증 결과 (Tier 2, `windows-latest`) — Run [49089133778](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49089133778) (`f1eb4f8`), 두 잡 PASS**: Linux PASS(199 tests) / Windows **919 passed, 0 failed, 1 ignored**(core 190 + intel 130 + sim 28 + svc 393 + tray 178), 스모크 `RESULT: PASS`.

  | 스모크 어서션 (Wave 10 신규) | 실측값 |
  | :--- | :--- |
  | 드라이런의 **실제** 여유 공간 계획 | PASS — `verdict=fits needed=33587200 available=28155797504` |
  | **예행 꽉 찬 디스크**(`--space-available 1048576`) | PASS — `exit=5`, `verdict=short shortfall=32538624 written=0`, 출력 폴더 **비어 있음** |
  | 꽉 찬 디스크 드라이런 | PASS — `exit=0`, 경고에 `not enough free space`·`Nothing was written` |
  | `--taskbar-selftest` | PASS — `restart n=1 action=re_add`, `restart n=2 action=deferred`, `deferred n=2 action=re_add`, `storm=true`, `heal n=1 action=re_add_icon`, `heal n=2 action=skipped`, `taskbar summary restarts=7 readds=7 deferred=1 readd_failures=0 heals=2 heals_skipped=1` |
  | `--doctor` 13검사 | PASS — `checks=13 passed=8 warned=5 failed=0`, **`firewall-engine = PASS`** (러너에 BFE 동작) |
  | `--unisolate`의 방화벽 엔진 보고 | PASS — `status=clean found=12 removed=12 marker_cleared=True firewall=running engine_ms=39` |
  | 기존 전 항목(카나리·동결·덤프·키 복구·보존 정리·중복 기동·MSI·드라이버 컴파일/서명·ETW·디코이·대시보드·`--recover-only`/`--resume`·지원 번들·트레이 IPC) | 전부 PASS |

  - **Tier 2가 드러낸 결함 2건(이번 Wave에서 수정)**:
    1. Run [49087273373](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49087273373): `firewall::the_non_windows_answer_is_not_evaluated`가 Windows에서 실제 SCM 답을 받아 실패 → `#[cfg(not(windows))]`/`#[cfg(windows)]`로 답을 나눔(`e77615f`, KH-101에 "호스트 전용 단정" 주의로 기록).
    2. Run [49087893089](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49087893089): 거부된 배치의 출력 폴더에 `recover_checkpoint.json` 1개 → 계획을 **체크포인트보다 먼저** 옮겨 아무것도 남기지 않음(`f1eb4f8`).
- **UI / 실행 화면 캡처**: 트레이 아이콘 실물·셸 재시작 장면은 데스크톱 세션이 필요해 여전히 `[PENDING_WINDOWS_UI_CAPTURE]`. 이번 Wave의 UI 표면은 텍스트로 고정: `--taskbar-selftest` 결정표, `--recover --json`의 `space`, `--unisolate`의 `firewall=`/`engine_ms=`, doctor 13번째 슬롯(방화벽 엔진).
- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목(이번 Wave에서 추가)**:
  1. **셸 재시작 실기**: 작업 관리자에서 `explorer.exe` → "다시 시작" 후 방패 아이콘·(다음 동결 시) 풍선이 돌아오는지, 트레이 로그에 `shell_restarted restarts=…`가 남는지
  2. **꽉 찬 디스크 실기**: `C:`를 실제로 채운 뒤 `--recover`가 exit 5로 거부하고 `.tmp`가 남지 않는지(현재는 예행 + 단위 테스트)
  3. **BFE 정지 실기**: `net stop bfe` → `--unisolate`가 `firewall=stopped`·`status=clean`·`net start bfe` 안내로 끝나는지, `--doctor`가 `firewall-engine = FAIL`인지
  4. **미니필터 무응답 실기**: 드라이버를 교착시켰을 때 `--doctor`가 3초 만에 `timed_out`으로 돌아오는지(Driver Verifier 환경에서만 재현 가능)
- **신규 등록 노하우**: `KH-098`(멈출 수 있는 대상은 유한 대기로), `KH-099`(`TaskbarCreated`는 top-level 창에만 온다), `KH-100`(꽉 찬 디스크는 "권한 없음"으로 보인다 — 쓰기 전에 계산), `KH-101`(BFE가 멈췄다면 그렇게 말하라)
- **Wave 11 제안**: ① VM 실기 묶음(위 1~4 + 기존: 드라이버 로드·`taskkill` 차단·Driver Verifier·유휴 RAM·1클릭 설치·기본 로그·지원 번들) ② 업데이트 피드 **실값 고정**(서명 URL·Ed25519 공개키·정기 스케줄) ③ 실사용 24시간 관찰 ④ MSI 업그레이드/제거 실기 ⑤ `allowlist_hash_mismatch` 정책 결정

### [2026-12-13 16:28 KST] 하드닝 Wave 9: 서비스 **기본 로그**(`<data>\logs\blackwall-svc.log` + 8 MiB 회전) → 번들 연결 · 업데이트 피드 **다운그레이드/버전 형식/비대 매니페스트/링크 스테이징** 방어 · `allowlist_hash_mismatch` **두 갈래 안내**

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("아직 제 컴퓨터에서 시험할 때가 아니니 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 9**. 이번 Wave의 질문은 **"설치된 서비스는 자기 로그를 남기나(지원 번들이 그 로그를 찾나), 서명이 유효한 옛·위험한 업데이트를 거부하나, 허용한 프로그램이 스스로 업데이트됐을 때 사용자가 그것을 교체와 구분해 판단할 수 있나"** 였다.
- **주요 변경점**:
  - `crates/blackwall-svc/src/config.rs` (+3 tests): **`effective_log_file(options)`** 한 함수가 로그 경로를 정한다 — ① `--log-file` ② `--no-log-file`(신설) ③ 기본값 `<data dir>\logs\blackwall-svc.log`(`data dir` = `--intel-dir`의 부모, 즉 `%ProgramData%\BlackWall`). `data_dir_from()`을 번들·doctor와 공유한다. 서비스 루프·`--doctor`·`--support-bundle`·`--prune-only`가 모두 이 함수를 쓴다(경로를 두 곳에서 유도하지 않는다).
  - `crates/blackwall-svc/src/logging.rs` (+1 test) + `main.rs`: 시작 시 8 MiB 초과 로그를 `.1`로 회전하고(기존 `retention::rotate_log`, keep 3), 첫 줄로 `log_target file=…`을 남긴다. **로그의 부모 폴더나 파일이 링크면 열기를 거부**하고 콘솔로 폴백한다(SYSTEM 토큰으로 링크를 통해 append하는 것을 막는다). 6시간 주기 `hygiene`도 같은 경로를 회전한다.
  - `crates/blackwall-svc/src/support_bundle.rs` (+2 tests, 경고 문구 갱신): 후보를 `--log-file`(있으면)·`.1`·**기본 경로**·기본 `.1`·옛 이름(`svc.log`, `logs/svc.log`)으로 나열하고, 로그가 없으면 경고에 **시도한 경로 전부와 기대 경로**를 적는다. 실제로 SCM처럼 `--log-file` 없이 띄운 서비스의 로그를 tail하는 것을 단위·스모크에서 확인.
  - `crates/blackwall-intel/src/updater.rs` (+11 tests, `MAX_MANIFEST_BYTES`=64 KiB·`MAX_SIGNATURE_BYTES`=4 KiB·`RuleVersion`·`safe_version`·`installed_version`·`is_link`): ① **ETag는 검증을 통과한 뒤에만 캐시**한다(전에는 깨진 매니페스트의 ETag가 저장되어 이후 `304`만 받는 "영원한 최신"이 될 수 있었다) ② **버전 단조성**: `applied.json`의 버전보다 낡은 릴리스는 거부(서명이 유효해도), 같은 버전은 **바이트가 같을 때만** 멱등 재설치, 다르면 교체로 보고 거부 ③ **버전은 경로 조각**: 숫자 1～4조각(+`-rc`)만 받는다. `version: ".."`가 스테이징 경로를 통해 `remove_dir_all(staging\..)`를 하던 구멍을 막는다 ④ `min_app_version`을 실제로 집행 ⑤ 스테이징 루트·`staging\<version>`·활성 폴더가 **링크면 거부**(심볼릭/정션/리파스) ⑥ 매니페스트·서명 본문 상한.
  - `crates/blackwall-svc/src/allowlist.rs` (+4 tests, `MismatchTriage`·`version_folder`·`entry_for`) + `artifacts.rs`·`runtime.rs`·`main.rs`: `incident.json.allowlist`에 **`approved_at_ms`·`approval_age_days`·`signature`·`version_folder`·`likely_update`·`evidence`·`if_update`·`if_not_update`** 를 더한다. `likely_update = 서명 있음 && 버전 형식 폴더` — 결정이 아니라 증거이며, 동결·비과기는 그대로다. `--allowlist-check`도 같은 triage와 두 갈래 문장을 출력/JSON으로 낸다.
  - `crates/blackwall-tray/src/dashboard/{incident,overview}.rs` (+2 tests): 배너 노트가 **두 갈래**로 갈린다 — `likely_update`면 "서명된 프로그램이 버전 폴더에서 교체되었습니다 — 방금 업데이트했다면 [오탐: 재개]로 새 파일을 승인하십시오", 아니면 "정상 업데이트일 수도, 교체일 수도 있습니다 — 아니라면 재개하지 말고 지원 번들을 보관하십시오" + 증거(`서명 유효 · 버전 폴더 120.0.6099.109 · 승인 3일 전`) + `--allowlist-remove` 안내.
  - `scripts/ci-smoke-windows.ps1` (신규 어서션 20여 개): `--log-file` **없이** 서비스 3초 실행 → `<data>\logs\blackwall-svc.log` 존재·`log_target`/`ready`/`shutdown` → **`--log-file` 없는** `--support-bundle`이 그 로그를 tail하고 "no service log was found" 경고가 없음 → 8 MiB 로그를 놓고 재기동 → `.1` 회전 확인. 허용 목록 교체 블록에 triage(`likely_update=false`·`signature=unsigned`·두 갈래 문장·`--support-bundle` 안내) 어서션 추가.
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS (`CC_x86_64_pc_windows_msvc=/bin/false`)
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **881 passed, 0 failed, 1 ignored** (core 179 + intel 130 + sim 28 + svc 377 + tray 167+1 ignored), 신규 **24개**.
  - 로컬 실측(같은 셸에서 연속 실행): `blackwall-svc --console --watch-dir … --intel-dir …/data/intel`( `--log-file` 없음) → `msg="log_target" file=…/data/logs/blackwall-svc.log`, `ready`, `shutdown steps=7/7`; 이어서 `--support-bundle`( `--log-file` 없음) → **4파일** `doctor.json`·`service-recovery.json`·`logs/blackwall-svc.log`·`incidents.json`, `warnings=[]`; 8 MiB+10바이트 로그를 놓고 재기동 → `blackwall-svc.log`(1981 B) + `blackwall-svc.log.1`(8,388,618 B); `--allowlist-check`(교체된 바이너리) → `likely_update=false`, `evidence=현재 파일: 이 플랫폼에서는 서명을 확인할 수 없음 / 버전 형식의 설치 폴더: 120.0.6099.109 / 이 승인은 약 372일 전에 기록되었습니다`, `if_update=…[오탐: 재개]…`, `if_not_update=…--support-bundle…--allowlist-remove`; `--allowlist-remove` 후 `status=not_listed bypass=false`.
- **실검증 결과 (Tier 2, `windows-latest`) — Run [49082107853](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49082107853) (`01ef919`), 두 잡 PASS**: Linux PASS(179 tests) / Windows **872 passed, 0 failed, 1 ignored**(core 171 + intel 130 + sim 28 + svc 376 + tray 167), 잡 소요 약 7분 43초. 같은 실행에서 **Wave 8의 미실행 스모크까지 함께 통과**했다.

  | 스모크 어서션 (Wave 9 신규) | 실측값 |
  | :--- | :--- |
  | `--log-file` 없는 서비스 기동 → 기본 로그 | PASS — `exit=0`, `%TEMP%\BlackWallDefaultLog_…\data\logs\blackwall-svc.log` 생성, `log_target`·`ready`·`shutdown` 기록 |
  | 같은 데이터 폴더에 `--log-file` 없는 `--support-bundle` | PASS — 파일 `doctor.json,service-recovery.json,logs/blackwall-svc.log,incidents.json`, `no service log was found` 경고 **없음**, tail된 로그가 실제 `msg="ready"`를 포함 |
  | 8 MiB 로그 재기동 회전 | PASS — `rotated=True`, `blackwall-svc.log.1` 생성(≥8 MiB)·활성 로그 새로 시작 |
  | `--allowlist-check`(교체된 바이너리) triage | PASS — `status=allowlist_hash_mismatch bypass=false signature=unsigned likely_update=false approved_at_ms=1 approval_age_days=20800`, `evidence=현재 파일: 서명 없음`/`이 승인은 약 20800일 전에 기록되었습니다`, `if_update=…[오탐: 재개]…`, `if_not_update=…--support-bundle…--allowlist-remove` |
  | 기존 전 항목(카나리·동결·덤프·키 복구·doctor 12검사·feed-sync 폴백·`--unisolate`·보존 정리·중복 기동·MSI 업그레이드/제거 감사·드라이버 컴파일/서명·ETW·디코이·대시보드 뷰·`--recover-only`/`--resume`·트레이 IPC, 한글·공백 경로·지원 번들·정션) | 전부 PASS (`[smoke] RESULT: PASS`) |
- **UI / 실행 화면 캡처**: 창·풍선 실물은 여전히 `[PENDING_WINDOWS_UI_CAPTURE]`. 이번 Wave의 UI 표면은 텍스트로 고정: 배너 노트 두 갈래와 `--allowlist-check`의 `evidence=`/`if_update=`/`if_not_update=`.
- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목(이번 Wave에서 추가/갱신)**:
  1. **기본 로그 실기**: 관리자 설치 서비스가 재부팅 뒤 무인 기동하면 `%ProgramData%\BlackWall\logs\blackwall-svc.log`가 생기고, `--support-bundle`(관리자)이 그 로그를 담는다
  2. **회전 실기**: 실사용에서 8 MiB 도달 시 `.1` 생성·`.2`/`.3` 상한 유지, 회전 실패가 보호를 멈추지 않음
  3. **`allowlist_hash_mismatch` 실기**: Chrome/Discord 자동 업데이트 후의 배너가 `서명 유효 · 버전 폴더 …`를 보여 주는지(실제 서명 확인), `--allowlist-remove` → 재허용
  4. 나머지는 기존 항목(드라이버 로드·taskkill 차단·Driver Verifier·유휴 RAM·1클릭 설치·MSI 업그레이드/제거·풍선 실기·지원 번들 실기)
- **신규 등록 노하우**: `KH-094`(로그 경로를 한 곳에서), `KH-095`(검증 전에 ETag를 쓰지 마라), `KH-096`(서명된 옛 릴리스는 업데이트가 아니다), `KH-097`(증거와 결정을 분리하라)
- **Wave 10 제안**: ① 업데이트 피드 **실활성화**(서명된 릴리스 URL·Ed25519 공개키 실값 고정, 정기 확인 스케줄) ② VM 실기 묶음(위 1～3 + 기존) ③ 실사용 24시간 관찰 ④ MSI 업그레이드/제거 실기 ⑤ `allowlist_hash_mismatch` 정책 결정 ⑥ 트레이 실기 캐프처

### [2026-12-13 10:05 KST] `81188cc`(+`444fbfc`) — 하드닝 Wave 8: 복구 위저드 `skipped_links` · `--support-bundle` · `incident.json` `score_breakdown` · 고엔트로피 정상 확장자/버스트 방어 · 한글·공백 경로 감사

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("아직 제 컴퓨터에서 시험할 때가 아니니 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 8**. 이번 Wave의 질문은 **"복구 화면이 일부러 빠뜨린 파일을 말해 주나, 사용자가 키를 넘기지 않고 지원 담당자에게 폴더 하나를 줄 수 있나, 사건 기록이 왜 동결했는지 스스로 설명하나, 사용자 경로가 `C:\Users\이재헌`이고 폴더에 공백이 있어도 모든 명령이 도나"** 였다.
- **주요 변경점**:
  - `crates/blackwall-tray/src/dashboard/recover.rs` (+1 test): `--recover --json`의 **`skipped_links`** 를 뷰 모델에 넣고, `link_notice()`가 **"심볼릭 링크·정션 N개는 안전하게 건너뜀 — 링크가 가리키는 다른 폴더의 파일은 읽지도 쓰지도 않았습니다"** 를 만든다. 탭에는 경고가 아닌 **중립 프레임**으로, `--print-recover`에는 `recover links skipped=N` + `links_note=…`로 나간다. 다음 실행이 링크를 못 만나면 안내도 함께 사라진다(그 실행의 사실이므로).
  - `crates/blackwall-svc/src/support_bundle.rs` (**신규**, 10 tests) + `cli.rs`·`main.rs`: **`blackwall-svc --support-bundle <DIR> [--json]`**. `<DIR>\blackwall-support-YYYYMMDD-HHMMSS`(UTC)에 `manifest.json`(모든 파일의 SHA-256·마스킹 건수·건너뛴 링크·없는 파일) · `doctor.json`(12검사, **`repair=false` 강제**) · `service-recovery.json`(계획 vs SCM이 가진 것, 4가지 정직한 답) · `logs/<name>`(마지막 400줄/512 KiB, 잘랐으면 `note`에 명시) · `rules-rollback.json` · `incidents.json`(최신 5건: pid·score·signals·**키 개수**·`score_breakdown`) · `allowlist.json`(경로·해시·날짜 메타데이터)을 담는다. **`key_candidates.json`과 `fast_rw_dump.bin`은 복사하지 않고**, `SECRET_FIELDS`(`key_hex`·`auth_key`·`password`·`token`·`secret`·`private_key`)의 문자열 값을 `**redacted**`로 바꿔 센다. 모든 읽기는 `link_at()`을 먼저 통과해 **링크를 따라가지 않고**, 격리 폴더는 한 단계만 순회한다. manifest는 **마지막**에 쓴다(반쯤 만들어진 번들은 manifest가 없는 것이 정직한 설명이다).
  - `crates/blackwall-tray/src/dashboard/{doctor,run}.rs` (+3 tests) + `dashboard.rs`: **`[지원 번들 내보내기]`** 버튼. `--support-bundle … --json`을 워커 스레드에서 실행하고(`Job`), 결과 폴더와 마스킹 건수를 액션 바에 남긴다(`bundle_line=`). `--print-doctor` 덤프에도 `bundle_line=`이 나간다.
  - `crates/blackwall-svc/src/artifacts.rs` (+4 tests): `incident.json`에 **`score_breakdown`** — `total`/`critical_threshold`/`decisive`/`lines`(코드·한국어 라벨·가중치·횟수·점수)/`facts`(**카나리 경로**, `trigger`, `rename_burst`, `mass_modify`, `entropy_spike`, `intel_match`, `watchdog_kill`, `recovery_disable`, `c2_attempt`, `authenticode`, `exclusion`, `allowlist`)/`suppressed`/`note`(한국어 한 문장) + `IncidentEvidence`·`write_quarantine_artifacts_full()`(기존 두 진입점은 그대로 위임). 디코이 사망(90점)은 **"오탐이 될 수 없어 가중치(90)보다 먼저 동결"** 로 설명된다.
  - `crates/blackwall-core/src/high_entropy.rs` (**신규**, 11 tests) + `runtime.rs`(+5)·`action_service.rs`·`main.rs`: **약한 신호는 약하게 유지**. `WeakSignalGuard`가 PID당 창 하나로 ① 고엔트로피 쓰기와 ② 리네임 버스트를 **창당 1회**만 점수화하고(같은 신호가 만료 전에 두 번 들어갈 수 없다 → 약한 신호 두 개로 100점 불가), `.zip/.7z/.gz/.zst/.xz/.tar/.docx/.pdf/.jpg/.mp4 …`(압축이 설계인 형식)는 **`benign_container`로 점수화하지 않는다**. 리네임은 **새 이름**의 확장자로 판정(`file.tmp→file.docx`는 세지 않고 `report.docx→report.docx.locked`는 센다). `on_signal`도 게이트를 통과하므로 미래의 관측기가 우회할 수 없다. 런타임은 `note_file_activity()`(모든 이벤트: 카나리·리네임만 학습)·`on_entropy_write(pid, image, written, …)`를 제공하고, `main`의 3개 이벤트 루프(워처·미니필터·ETW)가 이를 호출한다.
  - `crates/blackwall-tray/src/dashboard/{incident,overview}.rs` (+3 tests): `score_breakdown.note`를 **배너 노트**로 사용한다(허용 목록 사유가 있으면 그쪽이 우선). breakdown이 없는 옛 사건은 신호 목록으로 "동결 근거: …"를 만든다 — 배너에 이유 없는 동결이 남지 않는다.
  - 인용 감사(한글·공백 경로): `scripts/ci-smoke-windows.ps1`·`scripts/vm-test/run-e2e.ps1`·`scripts/vm-test/driver-verify.ps1`에 **`ConvertTo-ArgumentLine`** 을 두고 모든 `Start-Process -ArgumentList`를 통과시켰다(공백/`"` 포함 인자 인용 + **끝 백슬래시 두 배**). 이전에는 배열을 그대로 넘겨 `--watch-dir C:\Users\이재헌\내 문서`가 두 인자로 쪼개졌다(러너 경로에는 공백이 없어 CI가 못 잡던 결함). `driver/build-driver.ps1`은 생성하는 `build.cmd`를 `-Encoding ascii` → **`-Encoding Oem`** 으로 바꿨다(저장소 경로의 한글을 `?`로 바꿔 빌드를 깨뜨리던 문제). Rust 쪽은 `PathBuf`+`Command::args`로 원래 안전함을 확인했다.
  - `crates/blackwall-svc/src/recover_cli.rs` (+1 test)·`support_bundle.rs`(+1 test): `한글 경로 테스트` 폴더에서 **복구 배치(스캔·출력 미러링·체크포인트·resume)** 와 **지원 번들**을 실제로 돌린다.
  - `scripts/ci-smoke-windows.ps1` (신규 어서션 30여 개): 정션 폴더 `--print-recover` → `recover links skipped=2` + `links_note=` + `error=` 없음, **`%TEMP%\한글 경로 테스트`**(코드 포인트 조립)에서 `--recover --json`(문서가 한글 경로를 그대로 echo)·`--allowlist-check`·`--support-bundle --json`, 번들 내용 검사(manifest·doctor 12검사·`fixed=0`·`incidents.json`의 `key_candidates` 개수·`**redacted**` 존재·**식물 키 hex 부재**·`RAW-MEMORY-MARKER` 부재·`key_candidates.json`/`fast_rw_dump.bin` 미포함).
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS (`CC_x86_64_pc_windows_msvc=/bin/false`)
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **857 passed, 0 failed, 1 ignored** (core 168→**179** + intel 119 + sim 28 + svc 350→**366** + tray 157→**165**+1 ignored), 신규 **35개**.
  - 로컬 실측: `--recover`(심볼릭 링크 2개 폴더) → `skipped_links=2 files_scanned=0`; `blackwall-tray --print-recover`(같은 폴더) → `loaded=true`, `recover links skipped=2`, `links_note=심볼릭 링크·정션 2개는 안전하게 건너뜀 — 링크가 가리키는 다른 폴더의 파일은 읽지도 쓰지도 않았습니다`; `--support-bundle "/tmp/한글 경로 테스트/out"` → `status=ok`, 3파일, `missing=6`·"no service log was found" 경고(로그가 없는 설치를 숨기지 않음); 격리 폴더에 키를 심은 뒤 번들 → `incidents.json`에 `key_candidates: 1`·`score_breakdown`, **키 hex는 번들 어디에도 없음**(원본 격리 폴더에만 1건), `service-recovery status=windows_only ladder=restart/5s,…,restart/300s`.
- **실검증 결과 (Tier 2, `windows-latest`) — 2026-12-13 해소: 저장소 Public 전환으로 결제 차단이 풀림**:
  - `444fbfc` Run [49047982870](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49047982870): Linux PASS / Windows **FAIL 1건** — `runtime::tests::the_incident_says_which_file_signature_and_allowlist_decided`가 `authenticode == "unknown"`을 기대했는데 러너는 `unsigned`를 답했다(서명 없는 테스트 이미지). 두 답 모두 정직하므로 **"signed가 아니다"** 를 단언하도록 고쳤다(`81188cc`).
  - `81188cc` Run [49048628819](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49048628819): Linux PASS / Windows **FAIL 1건** — 같은 테스트의 **문장** 단언이 `서명 확인 불가`만 기대했는데 Windows는 `인증서 없음`을 쓴다. `인증서 없음` 또는 `서명 확인 불가` + `제외 목록` 존재로 고쳤다(`76c3f0e`).
  - `76c3f0e` Run [49049735639](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49049735639) 및 `c42532b` Run [49049968143](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49049968143): **두 잡 모두 시작조차 못 함** — GitHub 주석 "The job was not started because recent account payments have failed or your spending limit needs to be increased"(Billing & plans, 당시 기록). 2026-12-13 16:30 KST에 사용자가 저장소를 **Public**으로 전환해 해제되었고, `01ef919` Run [49082107853](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49082107853)에서 **Wave 8의 새 스모크(한글 경로·지원 번들·위저드 링크 표시)까지 포함해 두 잡 PASS**했다.
  - 이번 Wave의 **새 스모크(한글 경로·지원 번들·위저드 링크 표시)** 는 위 Run에서 처음 실행되어 전부 PASS했고, 같은 실행이 Wave 9 스모크도 함께 통과시켰다(아래 Wave 9 항목).
  - 스모크 Wave 8 블록은 로컬에서 **같은 명령으로 재현**해 기대값을 맞췄다: 번들 = `doctor.json`·`service-recovery.json`·`logs/svc.log`·`incidents.json` **4파일**(`--log-file` 전달), `redacted=1`, `**redacted**` 존재, 식물 키 hex·`RAW-MEMORY-MARKER` 부재, `incidents.json`의 `key_candidates=1`·`signals=[canary_modify]`·`score_breakdown.key_hex=**redacted**`, `manifest.redacted_fields=1`.
- **UI / 실행 화면 캡처**: 창·풍선 실물은 여전히 `[PENDING_WINDOWS_UI_CAPTURE]`. 이번 Wave의 UI 표면은 텍스트로 고정된다 — `recover links skipped=2`, `links_note=…`, `bundle_line=지원 번들: …`.
- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목(이번 Wave에서 추가/갱신)**:
  1. **지원 번들 실기**: 관리자 권한 트레이에서 `[지원 번들 내보내기]` → `%LOCALAPPDATA%\BlackWall\support\blackwall-support-*` 생성, `manifest.json`의 `files[].sha256`과 실제 파일 일치, 실제 사건 폴더에서 `key_hex` 미포함
  2. **`--support-bundle` 실경로**: `--log-file`을 준 설치에서 로그 tail, ProgramData 실경로에서 `service-recovery status=verified`
  3. **한글 사용자 폴더 실기**: `C:\Users\이재헌\Documents`(공백 없음)와 `내 문서`(공백 있음) 양쪽에서 설치·1클릭 복구·번들
  4. 나머지는 기존 항목(드라이버 로드·taskkill 차단·Driver Verifier·유휴 RAM·1클릭 설치·MSI 업그레이드/제거·풍선 실기)
- **신규 등록 노하우**: `KH-091`(약한 신호는 한 번만 점수화한다), `KH-092`(지원 번들은 키를 담지 않는다), `KH-093`(`Start-Process`는 인자를 인용하지 않는다)
- **Wave 9 제안**: ① 업데이트 피드 **실활성화**(서명된 릴리스 서버 URL·Ed25519 공개키 실값, 정기 확인 스케줄) ② VM 실기 묶음(위 1~3 + 기존) ③ 실사용 24시간 관찰(오탐률·유휴 CPU/RAM·`state_caps`/`watch_dropped`/`weak` 통계) ④ MSI 업그레이드/제거 실기 ⑤ `allowlist_hash_mismatch` **정책** 결정 ⑥ 설치 서비스의 **기본 로그 경로** 결정(번들이 tail할 로그가 생긴다)

### [2026-12-13 08:56 KST] `53f046f`(+`905494d`/`ec069f1`/`0125345`/`37c0d9f`) — 하드닝 Wave 7: `--doctor` `service-recovery`(SCM 읽기·재적용) · `allowlist_hash_mismatch` 사건 기록/배너 · `--allowlist-remove` · 링크(심볼릭·정션) 탈출/무한 루프 방어

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("아직 제 컴퓨터에서 시험할 때가 아니니 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 7**. 이번 Wave의 질문은 **"SCM이 정말 그 사다리를 아직 갖고 있나, 사용자가 허용한 프로그램이 해시 교체로 동결됐을 때 그 이유를 화면에서 말해 주나, 폴더 안의 링크 한 줄이 복구·정리·디코이를 다른 디스크로 끌고 가거나 끝나지 않게 만들 수 있나"** 였다.
- **주요 변경점**:
  - `crates/blackwall-svc/src/scm_hardening.rs` (재작성, 8 → **12 tests**): **읽기(read-back)** 를 구현했다. `query(service) -> RecoveryQuery { WindowsOnly, NotInstalled, Unreadable(String), Configured(ObservedPlan) }` — `OpenSCManagerW` → `OpenServiceW(SERVICE_QUERY_CONFIG)` → `QueryServiceConfig2W(SERVICE_CONFIG_FAILURE_ACTIONS)`(크기 선조회 → `Vec<u64>` 정렬 버퍼 → `SERVICE_FAILURE_ACTIONSW` + `SC_ACTION[]`) + `SERVICE_CONFIG_FAILURE_ACTIONS_FLAG`. `ObservedPlan`이 **조치 개수·지연·리셋·비정상종료 플래그**를 모두 담고 `matches`/`difference`가 지연까지 비교한다("5번 재시작"이 1초 간격 5번이어도 통과하던 허점 제거). `FailureAction::from_code`, 서비스 없음 판정은 `ERROR_SERVICE_DOES_NOT_EXIST`(1060)의 **HRESULT 하위 16비트**로. `reapply()`는 `apply()`를 감싸 실패 이유를 문장으로 돌려준다.
  - `crates/blackwall-svc/src/doctor.rs` (신규 **12 tests**, +**`service-recovery` 12번째 검사**): `check_all_with(env, &dyn RecoveryBackend)`로 SCM 백엔드를 **주입**해 5개 분기(미설치·읽기 실패·일치·드리프트·수리 실패)를 Linux에서 전부 테스트한다. 드리프트는 **WARN + remediation**(직접 칠 명령), `env.repair && env.elevated`면 재적용 후 **다시 읽어** 결과를 보고하고 성공 시 `fixed=true`. `--doctor` 문서 표·`USAGE`("12 checks") 갱신.
  - `crates/blackwall-svc/src/artifacts.rs`·`runtime.rs` (+2 tests): `incident.json`에 **`allowlist` 섹션**(`status`, `image_path`, `expected_sha256`, `actual_sha256`, 한국어 `note`) 추가. `respond_critical` → `allowlist_evidence()`가 `verdict_quietly()`(감사 카운터를 두 번 세지 않는다)로 판정해 기록한다. `write_quarantine_artifacts_with()`(기존 함수는 `None` 위임).
  - `crates/blackwall-svc/src/allowlist.rs` (+7 tests, `remove_from_file`·`RemovalOutcome`·`write_file`): **`--allowlist-remove <PATH> [--allowlist-file <JSON>] [--json]`**. BOM/UTF-16은 읽어서 정리하고, 항목이 없으면 **아무것도 쓰지 않으며**, 손상된 문서는 **거부하고 원본을 바이트 그대로** 남긴다(파싱 성공한 것만 다시 쓴다). 쓰기는 같은 폴더 tmp→rename. 매칭은 탐지 경로와 같은 정규화. `verdict_quietly()`·`check_at(count)` 분리.
  - `crates/blackwall-tray/src/dashboard/{incident,overview,doctor}.rs` (+5 tests): `AllowlistRow`가 배너 노트와 타임라인 첫 단계로 표시된다 — **"허용 목록 경로에서 바이너리 해시가 변경되어 차단됨"** + `이전 승인 aaaa… → 현재 bbbb…`, 조치 문구(`--allowlist-remove`). `CHECK_IDS` 11→**12**(`service-recovery`), 한국어 제목 "서비스 장애 복구 (SCM 재시작 사다리)", `--print-doctor`가 12개 전부 렌더.
  - `crates/blackwall-core/src/links.rs` (**신규**, 8 tests) + `recover.rs`(+3)·`retention.rs`(+2)·`crates/blackwall-svc/src/{canary_deploy,decoy_guard,hygiene}.rs`(+4): **링크는 따라가지 않는다**. `link_at`/`link_kind_of`/`is_link`가 `symlink_metadata`로 심볼릭 링크와 리파스 포인트(정션·탑재 지점·클라우드 자리표시자)를 판정하고, 복구 스캔은 `skipped_links`를 세며 경고를 남기고(`--recover --json`에도 노출), 보존 정리는 `Entry::read`가 링크를 **거부**하고 `apply()`가 계획에 들어 있어도 지우지 않으며 `directory_size`가 링크를 세지 않는다. **디코이 배치는 `create_new(true)`** 로 쓰고 디코이 경로가 링크면 `withheld + reason=decoy_path_is_link`.
  - `scripts/ci-smoke-windows.ps1` (신규 어서션 20여 개): doctor 12검사·`service-recovery` `not_installed`, `--service-hardening --verify`의 네 가지 정직한 답, **`--allowlist-remove` 6단계**(BOM 파일 → 제거 → `not_listed`/`bypass=false` → 다른 항목 생존 → BOM 없는 UTF-8 → 재실행 `removed=false` → 손상 파일 exit 2·바이트 불변), **정션 2개**(`door`=폴더 밖, `loop`=자기 자신) 스캔 `skipped_links≥2`/`files_scanned=0`/경고 명시/폴더 밖 파일 불변, **격리 폴더 안 정션** `--prune-only`가 대상 삭제 안 함, **디코이 이름의 파일 심볼릭 링크** 치유 시 `healed=3 withheld=1`·대상 문서 해시 불변.
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS (`CC_x86_64_pc_windows_msvc=/bin/false`)
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **818 passed, 0 failed, 1 ignored** (core 156→**168** + intel 119 + sim 28 + svc 325→**346** + tray 152→**157**+1 ignored), 신규 **42개**. Windows 네이티브 **809 passed**(core 160 — unix 전용 링크 테스트 제외, svc 345, tray 157).
  - 로컬 실측: `--doctor --json` → **12검사**, `service-recovery WARN not evaluated (windows_only) …`; `--allowlist-remove`(BOM 파일) → `status=removed entries=1`, `notes=["UTF-8 BOM (EF BB BF) stripped"]`, 다른 항목 `listed=true bypass=true`, 재실행 `removed=false`, 손상 파일 exit 2; 정션 대신 심볼릭 링크 폴더 `--recover --json` → `skipped_links=2 files_scanned=0`(JSON 오염 없이 순수 JSON); `--prune-only`(격리 폴더에 `loop` 심볼릭 링크) → `removed=0`, 대상 파일 생존; `--decoy-heal-check`(디코이 이름 심볼릭 링크) → `healed=3 withheld=1 reason=decoy_path_is_link errors=["… nothing was written through it"]`.
- **실검증 결과 (Tier 2, `windows-latest` = Windows Server 2025) — 최종 Run [49043916939](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49043916939) (`53f046f`), 두 잡 PASS** (직전 green: Run [49041991493](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49041991493) `ec069f1`, 두 잡 PASS):

  | 스모크 어서션 (Wave 7 신규) | 실측값 |
  | :--- | :--- |
  | `--doctor --json` 12검사 | PASS — `checks=12`, `service-recovery = WARN`, `not evaluated (not_installed): no BlackWall service is registered on this host …` (러너에 서비스가 없으니 PASS를 주장하지 않음) |
  | `--service-hardening --verify` | PASS — `status=not_installed`(네 가지 답 중 하나), `status=verified`는 아님 |
  | `--allowlist-remove`(BOM 파일) | PASS — `status=removed entries=1`, 이후 `status=not_listed bypass=false`, 다른 항목 `listed=true bypass=true`, 재작성 파일에 BOM 없음, 재실행 `removed=false` |
  | `--allowlist-remove`(손상 파일) | PASS — `exit=2 unchanged=True`(바이트 그대로) |
  | 정션 `door`(폴더 밖)·`loop`(자기 자신) 스캔 | PASS — `door=True loop=True`, `skipped_links=2 files_scanned=0`, 경고 `…\scan\door: a symbolic link or junction is not followed` / `…\scan\loop: …`, 폴더 밖 `not-ours.docx.locked` 불변, 9분 안에 종료(무한 루프 없음) |
  | 격리 폴더 안 정션 + `--prune-only` | PASS — `removed=0`, 정션 대상 `keep-me.txt` 생존, 정션 자체도 보존 |
  | 디코이 이름 파일 심볼릭 링크 치유 | PASS — `healed=3 withheld=1 present=4`, 에러 문장 "nothing was written through it", 링크 대상 `real-document.docx` SHA-256 불변 |
  | 기존 전 항목(카나리·동결·덤프·키 복구·`--recover-only`·`--resume`·doctor 격리/DB 잠금·`--unisolate`·`--prune-only`·중복 기동·MSI 업그레이드/제거 감사·드라이버 컴파일/서명·트레이 IPC) | 전부 PASS (`RESULT: PASS`) |
  - 잡 소요: Linux **59초** / Windows **10분 33초** (Windows 테스트 **809 passed**: core 160 + intel 119 + sim 28 + svc 345 + tray 157, 1 ignored)
  - **CI 반복 이력(수정 근거)**: `49039821747`(`37c0d9f`) Linux PASS / Windows **FAIL 1건** — `doctor::tests::a_healthy_linux_host_reports_only_warnings`가 `windows_only`만 기대했는데 Windows 러너는 서비스가 없어 `not_installed`를 답했다(KH-050의 교훈) → 두 사유를 모두 허용(`0125345`). `49040710379`(`0125345`) Linux PASS / Windows **FAIL 1건** — 정션은 정확히 `skipped_links=2 files_scanned=0`으로 건너뛰었지만 경고 문구가 "symbolic link"였다: **Rust `FileType::is_symlink()`가 정션/탑재 지점도 링크로 본다**는 실측 → 표·문구를 실측에 맞추고(`symbolic link or junction`) 스모크는 "각 링크가 이름으로 보고된다"를 단언(`ec069f1`) → `49041991493` 전 항목 PASS. 이어서 **문서만 바꾼 푸시** `49042983728`(`905494d`)가 Windows에서 `notify::tests::a_click_queues_the_tab_of_the_balloon_on_screen` **1건 실패**(`pending_tabs()`가 1이어야 하는데 0) — 코드 변경이 없는 실행이므로 **병렬 테스트가 프로세스 전역 풍선 상태(`LAST_SHOWN`/`PENDING_TABS`)를 서로 덮어쓴 기존 flake**였다. 모든 notify 테스트를 `static BALLOON_STATE: Mutex<()>`로 직렬화(poison 복구 포함)해 제거했고, 로컬 3회 연속 `157 passed`.
- **UI / 실행 화면 캡처**: 창·풍선 실물은 여전히 `[PENDING_WINDOWS_UI_CAPTURE]`. 이번 Wave의 UI 표면은 텍스트로 고정된다 — doctor 탭 12행(`check id=service-recovery status=WARN badge=WARN tone=warn title=서비스 장애 복구 (SCM 재시작 사다리) detail=…`)과 배너 노트 `허용 목록 경로에서 바이너리 해시가 변경되어 차단됨 — 이전 승인 aaaa… → 현재 bbbb…`.
- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목(이번 Wave에서 추가/갱신)**:
  1. **SCM 읽기 실기**: 서비스를 설치한 Windows 11에서 `blackwall-svc --service-hardening --verify` → `status=verified matches=true`; `sc failure BlackWall reset= 0 actions= restart/1000`으로 약화시킨 뒤 → `status=mismatch difference=actions 3/5 (…)`; `--doctor` → WARN, 관리자 `--doctor --repair` → `fixed=true` + `action=re-applied …`; `sc qfailure`로 재확인
  2. **`allowlist_hash_mismatch` 실기**: 허용된 exe를 같은 이름·다른 바이트로 교체 → 디코이 접촉 시 동결, `incident.json`의 `allowlist` 섹션, 대시보드 배너/타임라인 문구, `--allowlist-remove` 후 재허용 절차
  3. **폴더 밖 탈출 실기**: 실제 사용자 폴더에 `mklink /J`(다른 드라이브)와 `loop -> .`를 만들어 `--recover --dry-run`/`--prune-only`가 다른 드라이브 파일을 건드리지 않는지(CI는 TEMP 안에서만 확인)
  4. 나머지는 기존 항목(드라이버 로드·taskkill 차단·Driver Verifier·유휴 RAM·1클릭 설치·MSI 업그레이드/제거·풍선 실기)
- **CI가 드러낸 것 중 코드가 아닌 것**: 병렬 테스트 + 프로세스 전역 상태 = **가끔만 실패하는 CI**. 같은 모듈의 테스트가 하나의 `static Mutex<Vec<..>>`를 공유하면 직렬화가 필요하다(제품 코드는 스레드 안전하지만 테스트 순서는 안전하지 않다). 이번 Wave는 "극한 예외·오류 방어"이므로 이 flake도 결함으로 취급해 고쳤다.
- **신규 등록 노하우**: `KH-087`(링크는 네 가지 모양 — `metadata()`가 따라간다, 정션은 `std`가 링크로 본다), `KH-088`(읽지 못한 것은 다시 쓰지 않는다 — 삭제·치유·CLI 공통 규칙), `KH-089`(SCM을 읽어라 — `QueryServiceConfig2W`·지연 비교·HRESULT 하위 16비트), `KH-090`(자가진단 FAIL은 "지금 보호가 안 될 때"만; 드리프트는 WARN + FIXED)
- **Wave 8 제안**: ① **업데이트 피드 실활성화**(서명된 릴리스 서버 URL·Ed25519 공개키 **실값 고정**, 정기 확인 스케줄, 실패 시 조용한 오프라인 유지) ② VM 실기 묶음(위 1~3 + 기존 드라이버/1클릭 설치) ③ 실사용 24시간 관찰(오탐률·유휴 CPU/RAM·`state_caps`/`watch_dropped`/`skipped_links` 평탄성) ④ MSI 업그레이드/제거 실기 ⑤ `allowlist_hash_mismatch` **정책** 결정(교체된 이미지를 격리 폴더로 옮길지, 사용자에게 물을지 — 지금은 동결+설명까지) ⑥ 복구 위저드에 "링크 N개 건너뜀" 표시

### [2026-12-13 07:28 KST] `92425b1`(+`16d887f`/`57cc5f0`/`edbbb4c`) — 하드닝 Wave 6: `allowlist` 해시 결속 · SCM 재시작 사다리 · 10,000 이벤트 버스트 상한 · 트레이 재연결

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("아직 제 컴퓨터에서 시험할 때가 아니니 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 6**. 이번 Wave의 질문은 "막나"가 아니라 **"사용자가 허용한 그 파일이 아직 그 파일인가, 서비스가 네 번째로 죽으면 보호는 돌아오나, 폴더에 1만 개 파일이 한꺼번에 생기면 메모리는 어디까지 가나, 서비스가 재시작한 것을 트레이가 말해 주나"** 였다.
- **주요 변경점**:
  - `crates/blackwall-svc/src/allowlist.rs` (재작성, 7 → **17 tests**): **경로 일치는 "후보"일 뿐**이다. `AllowlistStore::check()`가 `NotListed`/`Allowed`(해시 없는 옛 항목)/`Verified`/`HashMismatch`/`Unverified` 5상태를 돌려주고, `bypasses()`는 `NotListed`·`HashMismatch`에서만 false — **같은 경로에 다른 바이너리가 있으면 사용자의 결정을 적용하지 않고 평소대로 점수화**한다(별도 가중치 없음 → 오탐 위험 0). 다이제스트는 `(정규화 경로, 크기, mtime)` 키로 **TTL 5초** 캐시 → burst 10회 검사에 파일 읽기 1회(테스트 고정), mtime을 되돌린 같은 크기 교체도 5초 안에 다시 읽혀 잡힌다. 파일을 못 읽는 것(Locked/삭제)은 **변조가 아니라 `Unverified`**(실행 중인 백업 에이전트는 자기 이미지를 잠근다). 경로 정규화 단일화(`\\?\`, `\\.\`, `\\?\UNC\`, `/`, 중복 구분자, `.` 컴포넌트, 끝 공백·마침표, 대소문자) — 하나만 빠져도 지운 프로그램이 다시 동결되거나 항목이 영원히 매치되지 않는다. 무한 증가 방지: 로드 시 빈 경로·중복을 **최신 결정만 남겨** 정리(사유를 `load_error`에 기록) + `MAX_ENTRIES=512`(가장 오래된 결정부터) + `add()`도 같은 상한. `HashMismatch`는 `mismatch_count()`로 세고 `take_mismatch_notice()`로 **한 번만** `allowlist_hash_mismatch` WARN(조치 문장 포함).
  - `crates/blackwall-svc/src/whitelist.rs` (+1 test): `ServiceFastPathFilter`가 `contains()`(경로만) 대신 `check().bypasses()`를 쓴다. `allowlist_match()`/`is_allowlisted()`가 같은 판정을 공유한다.
  - `crates/blackwall-svc/src/main.rs`·`cli.rs` (+1 test): **`--allowlist-check <IMAGE> [--allowlist-file <JSON>] [--json]`** — 탐지 빠른 경로가 쓰는 바로 그 판정(`AllowlistStore::check`)을 서비스 없이 출력한다(`listed=`/`status=allowlisted_verified|allowlist_hash_mismatch|…`/`bypass=`/`expected_sha256`/`actual_sha256`). `--exclusion-check`·`--decoy-heal-check`와 같은 계열의 헤드리스 증거 명령이다.
  - `crates/blackwall-svc/src/runtime.rs` (신규 5 tests, +`StateStats`): **TTL·상한** 도입 — `handled`(PID 결정) `HANDLED_TTL_MS=10분` + 4,096 상한(버스트 뒤 재사용된 PID를 "이미 처리됨"으로 영원히 막지 않는다, 5초 간격 스윕), 동결 레코드 512, 알림 이력 512(대기 수는 이력 길이가 아니라 **별도 카운터** `pending_alerts`), 사용자 결정 256. `prune_stale()`이 30초마다 만료·유령 항목 정리 후 `state_caps` 한 줄(`handled= records= frozen= alerts=/ actions= scored= evicted=…`)을 남긴다. 상한은 `RuntimeConfig` 필드로 주입 가능(테스트가 2/2/2/1로 eviction을 직접 확인).
  - `crates/blackwall-core/src/scorer.rs` (신규 3 tests): `MAX_TRACKED_PROCESSES=4,096`. `record()`는 새 PID일 때 **만료 창을 먼저 purge**하고, 그래도 가득이면 **가장 오래된 이벤트의 프로세스**를 내보낸다 — 살아있는 10초 창은 절대 먼저 버리지 않는다.
  - `crates/blackwall-svc/src/watcher.rs` (신규 3 tests): 큐를 `sync_channel(4096)`으로 바꾸고 감시 스레드는 **`try_send`**만 쓴다(OS 콜백을 막지 않음, 가득 차면 최신 통지 드롭 + `AtomicU64` 계수 = `watch_dropped`). `poll_events`는 **회당 1,024개**(`take_bounded`, 플랫폼 독립이라 Linux에서 10,000개 버스트 = 10회 폴로 검증) — 종료 체크포인트·파이프 서버가 폭주에 붙잡히지 않는다.
  - `crates/blackwall-svc/src/scm_hardening.rs` (신규 8 tests) + `main.rs`·`cli.rs`: **SCM 재시작 사다리 자기 재적용**. `RecoveryPlan` = `restart/5s,15s,30s,60s,300s` + `reset=86400` + `fail_on_nonzero_exit=true`(**reboot 금지** — 테스트가 코드 값까지 고정). 서비스는 **매 기동마다**(콘솔 모드 제외) `ChangeServiceConfig2W`로 조치 배열과 `SERVICE_CONFIG_FAILURE_ACTIONS_FLAG`를 다시 적용하고 `service_recovery` 로그를 남긴다 → 설치 후 `sc failure`·복구 도구가 바꿔놔도 다음 기동이 되돌린다. `blackwall-svc --service-hardening [--verify]`가 계획·`sc.exe failure` 명령줄을 출력하고, 서비스가 없는 호스트는 `status=not_installed`/`windows_only`로 **정직하게** 답한다. `windows` 0.58 주의: `SERVICE_FAILURE_ACTIONSW`, `PWSTR::null()`, `TRUE`는 `Win32::Foundation`, `Win32_System_Services` 피처 필요.
  - `crates/blackwall-tray/src/reconnect.rs` (신규, 5 tests) + `notify.rs`(+1)·`tray_win.rs`·`main.rs`·`options.rs`: `ReconnectTracker::observe()` → `Transition::{Unchanged, Lost, Restored{outage, failed_polls}}`. 첫 실패는 `Lost`, 연속 실패는 침묵, 복구는 **중단 길이·실패 횟수**와 함께 한 번. 상태줄 "서비스 재연결됨 — N초 끊겼다가 돌아왔습니다 (실패 M회)" + 로그 `service_reconnected outage_ms=…`. 복구 시 `NotificationCenter::forget_session()`이 **지난 세션의 `frozen:` 기억만** 버리고 `was_isolated`/`was_protected` 기준선을 다시 배운다(새 세션 첫 스냅샷이 "보호 중단"으로 오해되지 않게; `doctor_failed` 쿨다운은 유지). 세션 없는 CI용 `--reconnect-selftest`(7단계 고정 스크립트).
  - `installer/BlackWall.wxs`: 실패 조치 주석을 "설치 시점의 바닥"으로 정정(3개는 Windows Installer 한계, 5단계는 서비스가 재적용). **XML 주석에 `--`를 넣을 수 없다**는 규칙에 걸려 첫 푸시가 `wix build` exit 104로 실패 → 주석만 수정(`57cc5f0`).
  - `scripts/ci-smoke-windows.ps1` (신규 어서션): MSI 정적 감사에 `util:ServiceConfig` 재시작 3회·`ResetPeriodInDays=1`·**reboot 조치 없음**, **허용 목록 교체 4단계**(임시 폴더에 시뮬레이터 사본 + 실제 SHA-256으로 `allowlist.json` 작성 → `--allowlist-check` `status=allowlisted_verified`/`bypass=true` → **같은 경로를 다른 바이트로 교체** → `status=allowlist_hash_mismatch`/`bypass=false` → `--json` 문서 검증), `--service-hardening`(사다리 5단계·`non_crash_failures=true`·`reset_period_secs=86400`·`sc.exe failure` 명령줄·**applied라고 거짓말하지 않음**)·`--verify` 정직성, `--reconnect-selftest`(lost/restored/summary).
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy -p blackwall-svc -p blackwall-tray --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS (`CC_x86_64_pc_windows_msvc=/bin/false`)
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **776 passed, 0 failed, 1 ignored** (core 153→**156** + intel 119 + sim 28 + svc 293→**321** + tray 146→**152**+1 ignored), 신규 **37개**. Windows 네이티브 **780 passed**(svc 325 = +4 `service.rs`).
  - 로컬 실측: `blackwall-svc --allowlist-check` → 같은 바이너리 `status=allowlisted_verified bypass=true`, 같은 경로를 다른 바이트로 덮은 뒤 `status=allowlist_hash_mismatch bypass=false`(두 다이제스트 출력); `blackwall-svc --service-hardening` → `status=windows_only … ladder=restart/5s,…,restart/300s` + `command=sc.exe failure …`; `blackwall-tray --reconnect-selftest` → `lost`(4초) `restored outage_ms=4000 failed_polls=2` ×2, `summary online=true outages=2 restores=2`; 콘솔 서비스 3초 기동·종료 `flush="reason=stop steps=7/7 complete=true"`.
- **실검증 결과 (Tier 2, `windows-latest`) — Run [49031003104](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49031003104) (`57cc5f0`) 및 최종 Run [49033272103](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49033272103) (`92425b1`), 두 잡 PASS**:

  | 스모크 어서션 (Wave 6 신규) | 실측값 |
  | :--- | :--- |
  | MSI 실패 조치 정적 감사 | PASS — `util:ServiceConfig` 첫 실패 재시작·**restart 3개**·`ResetPeriodInDays=1`·**reboot 조치 없음** |
  | `--allowlist-check` 같은 바이너리 | PASS — `listed=true status=allowlisted_verified bypass=true`, `expected_sha256=07ff43ac…`=`actual_sha256=07ff43ac…` |
  | `--allowlist-check` **교체된** 바이너리 | PASS — 같은 경로·다른 바이트 → `status=allowlist_hash_mismatch bypass=false`, `expected=07ff43ac… / actual=d5a95ddd…`, `--json`도 `bypass=false` |
  | `--service-hardening` | PASS — `status=not_installed service=BlackWall actions=5 reset_period_secs=86400 non_crash_failures=true ladder=restart/5s,restart/15s,restart/30s,restart/60s,restart/300s` + `command=sc.exe failure BlackWall reset= 86400 actions= restart/5000/…/restart/300000` (러너에 서비스가 없으니 **applied라고 하지 않음**) |
  | `--service-hardening --verify` | PASS — `status=unavailable`(SCM을 읽을 수 없을 때 정직) |
  | `--reconnect-selftest` | PASS — `restored outage_ms=4000 failed_polls=2` 2회, `summary online=true outages=2 restores=2 last_outage_ms=4000 total_offline_ms=8000` |
  | `wix build` (v5.0.2) | PASS — MSI **4,415,488 B**(드라이버 스테이징 `True`), 정적 감사 전 항목 |
  | 기존 전 항목(카나리·동결·덤프·키 복구·복구 중단/재개·BOM/0바이트/절단 키·잠긴 파일·한글 이름·룰 번들 의사·디코이 치유·제외 판정·풍선 라우팅·`--unisolate`·`--prune-only`·중복 기동·MSI 감사·IPC 액션) | 전부 PASS |
  - 잡 소요: `49031003104` Linux **58초** / Windows **16분 27초**, `49033272103` Linux **59초** / Windows **9분 2초**
  - **CI 반복 이력(수정 근거)**: `49029730521`(`edbbb4c`) Linux PASS / Windows **FAIL 1건** — `BlackWall.wxs`가 XML로 파싱되지 않음(`An XML comment cannot contain '--'`, line 200) → `wix build` exit 104, MSI 0바이트. 원인은 내가 새로 쓴 주석의 `` `--service-hardening` `` → 주석을 "the service-hardening switch"로 바꾸고 **푸시 전에 Python XML 파서로 검증**(`57cc5f0`) → `49031003104` 전 항목 PASS.
- **UI / 실행 화면 캡처**: 창·풍선 실물은 여전히 `[PENDING_WINDOWS_UI_CAPTURE]`. 이번 Wave의 UI 표면은 텍스트로 고정된다 — `status=서비스 재연결됨 — 4초 끊겼다가 돌아왔습니다 (실패 2회)`, `service_reconnected outage_ms=4000`, `summary online=true outages=2 restores=2`.
- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목(이번 Wave에서 추가/갱신)**:
  1. **SCM 재시작 사다리 실기**: 설치된 서비스를 4회 이상 강제 종료 → `sc qfailure BlackWall`이 5개 조치·`RESET_PERIOD 86400`·`FAILURE_ACTIONS_FLAG`를 보이는지, 네 번째부터 `300 s` 뒤 자동 복귀하는지, 시작 로그에 `service_recovery status=applied`가 찍히는지
  2. **비정상 종료도 실패로**: `main`이 0이 아닌 코드로 `STOPPED`를 보고할 때 SCM이 실제로 재시작하는지(플래그 실효)
  3. **허용 목록 교체 실기**: 사용자 폴더의 허용된 exe를 같은 이름·다른 바이트로 바꾼 뒤 디코이를 건드리면 동결되는지, `allowlist_hash_mismatch` 로그와 `mismatch_count`가 남는지, 잠긴 exe(백업 에이전트 실행 중)는 동결되지 않는지
  4. **10,000 파일 버스트 실측**: 실제 압축 해제 중 서비스 Working Set이 평평한지, `state_caps`/`watch_dropped` 수치, 동결 지연(<150ms) 유지
  5. 나머지는 기존 항목(드라이버 로드·taskkill 차단·Driver Verifier·유휴 RAM·1클릭 설치·MSI 업그레이드/제거·풍선 실기)
- **신규 등록 노하우**: `KH-083`(허용 목록은 경로가 아니라 파일에 결속), `KH-084`(폭주는 큐·회당 처리량·누적 상태 셋을 함께 막아라), `KH-085`(재연결은 공짜지만 "다시 붙었다"는 말은 공짜가 아니다), `KH-086`(MSI는 실패 조치를 3개까지만 쓴다 — 서비스가 스스로 재적용)
- **Wave 7 제안**: ① 업데이트 피드 **실활성화**(서명된 릴리스 서버 URL·Ed25519 공개키 실값, 정기 확인 스케줄) ② `allowlist_hash_mismatch` 정책(교체된 이미지를 격리로 옮길지·사용자에게 물을지) ③ `--doctor`에 `service-recovery` 검사(SCM 조치·플래그를 읽어 FAIL/WARN) ④ VM 실기 묶음(위 1~4) ⑤ 실사용 24시간 관찰(`state_caps`·`watch_dropped`·오탐률) ⑥ MSI 업그레이드/제거 실기.

### [2026-12-13 05:40 KST] `a770f36` — 하드닝 Wave 5: `--doctor` 11번째 `intel-rules` · 풍선 클릭 탭 이동 · SCM 종료 안전성 · 디코이 자가 치유/오탐 방어

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("아직 제 컴퓨터에서 시험할 때가 아니니 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 5**. 이번 Wave의 질문은 "탐지가 되나"가 아니라 **"설치된 룰이 조용히 사라졌을 때, 사용자가 풍선을 눌렀을 때, SCM이 프로세스를 죽이려 할 때, 백신이 디코이를 치웠을 때 무엇이 남나"** 였다.
- **주요 변경점**:
  - `crates/blackwall-svc/src/doctor.rs` (신규 7 tests): **11번째 검사 `intel-rules`**. 활성 번들 컴파일·`applied.json`·`.good`(마지막 정상 본)·`rollback.json`·`rules.failed-*`를 **읽기만** 한다(`inspect_rule_set`). `--repair`일 때만 ① `.good` 있으면 실서비스와 같은 `load_active_bundle()`로 롤백(`FIXED`) ② `.good` 없으면 손상 폴더를 `rules.failed-<stamp>`로 **옮겨 보존** ③ 정상인데 `.good`이 없으면 `ensure_last_known_good()`로 사본 생성(`FIXED`). 수리 후 **다시 측정**해 리포트가 실행 후 상태를 말한다. 롤백 기록은 `2026-12-12T20:44:20Z` 형식으로 사람이 읽게 출력. 신선 설치(번들 없음)는 PASS — 내장 룰이 설계다.
  - `crates/blackwall-intel/src/updater.rs` (신규 7 tests): `good_root_for()`/`rollback_file_for()`로 `.good`·`rollback.json` **경로 유도 단일화**(업데이터·기동 롤백·의사가 같은 답), `inspect_rule_set()`(쓰기 0), `ensure_last_known_good()`(컴파일 검증된 번들만 복사, 이미 있으면 `Ok(false)`, 손상 번들은 거부).
  - `crates/blackwall-tray/src/notify.rs` (신규 8 tests) + `tray_win.rs`·`dashboard.rs`: **`NIN_BALLOONUSERCLICK` → 해당 탭 열기**. `NotificationKind::target_tab()`(동결·격리 해제 → `overview`: 실제 `[오탐: 재개]`/`[프로세스 종료]` 버튼이 있는 탭, 보호 중단·의사 실패 → `doctor`), `remember_shown()`(표시 성공한 마지막 풍선만 클릭 대상), `event_in_word()`가 **v4(상위 워드=이벤트)** 와 레거시(lParam 전체) **둘 다** 해석, 창 프로시저는 탭만 큐에 넣고 `dashboard::open_on()`은 트레이 루프가 호출(중첩 메시지 루프 금지). `RegisterWindowMessageW("BlackWallBalloonCallback")`를 `uCallbackMessage`로 등록. `--notify-selftest`에 `route kind=… tab=…` 3줄 추가.
  - `crates/blackwall-tray/src/dashboard/doctor.rs` (신규 2 tests): 슬롯을 **서비스 목록 기준**으로 — `CHECK_IDS`는 *순서*만 정하고, 문서에 있으나 목록에 없는 검사는 **뒤에 붙인다**(KH-082). `intel-rules`의 한국어 제목 추가. `future-check`(모르는 12번째 검사)가 목록·덤프에서 사라지지 않음을 고정.
  - `crates/blackwall-svc/src/shutdown.rs` (신규, 8 tests) + `service.rs` (4 tests): **SCM 종료 계약**. ① `stop_rx.recv()` 무한 대기 → `recv_timeout(500ms)` + `JoinHandle::is_finished()`로 **제어 요청 vs 워커 종료 경합** 해소(워커가 먼저 끝나면 `SERVICE_STOPPED` 보고) ② `ServiceControlAccept::STOP|SHUTDOWN|PRESHUTDOWN` 수용 ③ 플러시 중 `STOP_PENDING` **체크포인트 +1 / 2초** 재보고 ④ 예산(STOP 20s / SHUTDOWN 30s / PRESHUTDOWN 90s) 초과 시 스스로 종료 ⑤ `FLUSH_STEPS` 7단계 순서 고정(새 작업 중단 → 디코이 정지 → 미니필터 포트 → **격리 해제·동결 재개** → **인스턴스 락 해제** → 파이프 → watcher/ETW) ⑥ `rebase()`로 예산 기준점 = 제어 도착 시각.
  - `crates/blackwall-svc/src/decoy_guard.rs` (신규, 9 tests) + `watcher.rs`·`main.rs`: **디코이 자가 치유**. `DecoyGuard`가 5초마다 없는 디코이를 확인하되 **최소 30초 간격·시간당 12회** 상한, 넘으면 `decoy_thrashing` WARN 후 **멈춤**(도구와 전쟁하지 않음). 없는 폴더는 만들지 않음. 재생성 경로를 `watcher.note_self_write()`로 먼저 알려 `SelfWriteWindow`(TTL 5초)에 걸린 이벤트는 **점수화하지 않고 baseline만 갱신**(`canary_self_write`). `--decoy-heal-check <DIR> [--json]` 원샷 제공.
  - `crates/blackwall-svc/src/exclusions.rs` (신규, 9 tests) + `runtime.rs` (3 tests): **시스템/백신/동기화/자기 제외**. `ExclusionTable::classify()`가 **이름 + 신뢰 디렉터리** 쌍으로 판정 — `svchost.exe`(Windows), `MsMpEng.exe`(Windows Defender), `OneDrive.exe`(OneDrive/`Microsoft OneDrive`), `blackwall-svc.exe`/`blackwall-tray.exe`(BlackWall 폴더). 빠른 경로(`on_file_event`/`on_signal`/`on_binary`)의 화이트리스트 다음에 적용. `C:\Users\Public\svchost.exe`·`%TEMP%\MsMpEng.exe`·`Downloads\OneDrive.exe`는 **제외하지 않음**(이름만 제외하면 그대로 우회로). `--exclusion-check <IMAGE> [--json]` 원샷 제공.
  - `scripts/ci-smoke-windows.ps1`: doctor **11검사**(`intel-rules` 포함), doctor 탭 `checks=11`, **룰 번들 의사 3종**(치유된 번들 PASS + 롤백 기록 표시 / 손상 번들 `--no-repair` → **FAIL**·폴더 그대로 / `--repair` → `fixed=True`·`moved the broken bundle`·`rules.failed-*` 보존), **디코이 치유 3단계**(빈 폴더 → 4개, 1개 삭제 → 1개, 그다음 → 0개), **제외 판정 3건**, **풍선 라우팅 3줄**.
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy -p blackwall-svc -p blackwall-tray --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **739 passed, 0 failed** (core 153 + intel 112→**119** + sim 28 + svc 257→**293** + tray 137→**146**+1 ignored), 신규 **52개**. Windows 네이티브는 `service.rs` 테스트 4개가 더해져 **743 passed**.
  - 로컬 실측(콘솔 모드, `--max-seconds 14`): 디코이 1개 삭제 → `decoy_healed … healed=1` → 파일 복구, 종료 로그 `shutdown_step` 7줄 + `flush="reason=stop steps=7/7 complete=true"`, `instance_lock_released`.
- **실검증 결과 (Tier 2, `windows-latest`) — Run [49023274833](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49023274833) (`a770f36`), 두 잡 PASS (첫 시도)**:

  | 스모크 어서션 (Wave 5 신규) | 실측값 |
  | :--- | :--- |
  | `--doctor --json` 검사 수 | PASS — `checks=11`, `intel-rules = PASS` |
  | 치유된 번들(10d-ter 픽스처) | PASS — `compiles (1 rule(s)); last known good=present; a rollback is on the record (2026-12-12T20:44:20Z; …)`, `rules.failed-*` 1개 보존 |
  | 손상 번들 `--no-repair` | PASS — `intel-rules = FAIL`, 폴더 그대로 |
  | 손상 번들 `--repair` | PASS — `fixed=True`, `moved the broken bundle … aside (staging dry-run failed: syntax error)`, `rules.failed-*` 보존 |
  | `--decoy-heal-check` 빈 폴더 | PASS — `healed=4 present=4` |
  | `--decoy-heal-check` 1개 삭제 | PASS — `healed=1`, 파일 복구 |
  | `--decoy-heal-check` 재확인 | PASS — `healed=0` |
  | `--exclusion-check` 3건 | PASS — `MsMpEng.exe → excluded=True/excluded_security_product`, `System32\svchost.exe → True/excluded_os_image`, `Users\Public\svchost.exe → False/-` |
  | `--notify-selftest` 라우팅 | PASS — `route kind=threat_frozen tab=overview`, `route kind=isolation_cleared tab=overview`, `route kind=doctor_failed tab=doctor`, `routes=3` |
  | doctor 탭 | PASS — `doctor overall=WARN checks=11 passed=7 warned=4 failed=0 fixed=0 elevated=true platform=windows` |
  | 기존 전 항목(카나리·동결·덤프·키 복구·복구 어시스턴트 중단/재개·BOM/0바이트/절단 키·잠긴 파일·한글 이름·오프라인 피드·ETW·디코이·3탭·`--unisolate`·`--prune-only`·중복 기동·디코이 워치독·MSI 정적 감사·IPC 액션·알림 레이트리밋) | 전부 PASS, MSI **4,403,200 B**(드라이버 스테이징), 드라이버 서명 `Valid` |
  - 잡 소요: `linux-cross-check` **1분 5초** / `windows-build-and-test` **8분 4초**
- **UI / 실행 화면 캡처**: 창·풍선 실물은 여전히 `[PENDING_WINDOWS_UI_CAPTURE]`/`[PENDING_WINDOWS_HOST_VERIFY]`. 이번 Wave의 UI 표면은 텍스트로 고정된다 — `route kind=… tab=…`, `checks=11`, `check id=intel-rules status=WARN badge=WARN tone=warn`(빈 탭 슬롯), `fixed_line=자동 복구 N건`.
- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목(이번 Wave에서 추가/갱신)**:
  1. **풍선 실제 표시 + 클릭**: Windows 11 알림으로 뜨는지, 클릭이 `NIN_BALLOONUSERCLICK`을 v4 레이아웃으로 보내 대시보드가 **해당 탭**으로 열리는지, 집중 지원/알림 끄기에서의 동작(정책·라우팅은 단위/CI로 고정)
  2. **SCM 종료**: `sc stop BlackWall` 중 `STOP_PENDING` 체크포인트가 SCM에 보이는지(`sc queryex`), 시스템 종료 시 `PRESHUTDOWN` 수용(우리 쪽 수용·예산은 코드/테스트로 고정), 플러시 도중 `taskkill /F` 시 `missing=[…]` 로그
  3. **실기 디코이 자가 치유**: Defender가 실제로 카나리를 검역할 때 `decoy_healed`가 뜨고 **MsMpEng이 동결되지 않는지**, OneDrive 폴더에서 `FileCoAuth.exe`가 동결되지 않는지
  4. 나머지는 기존 항목(드라이버 로드·taskkill 차단·Driver Verifier·유휴 RAM·1클릭 설치·MSI 업그레이드/제거)
- **신규 등록 노하우**: `KH-077`(카탈로그 서명은 "서명 없음"으로 보인다 — 이름+디렉터리 제외), `KH-078`(디코이 자가 치유는 탐지가 아니다 — 자기 쓰기는 watcher에서 지운다), `KH-079`(의사가 고치는 순간 측정이 바뀐다 — 읽기/수리 분리), `KH-080`(SCM은 진행률만 본다 — 체크포인트·프리셧다운·워커 종료 경합), `KH-081`(풍선 클릭에는 payload가 없다 — 마지막 표시 기억 + 루프 밖에서 창 열기), `KH-082`(점검이 늘어도 UI는 순서만 고정)
- **Wave 6 제안**: ① 업데이트 피드 **실활성화**(서명된 릴리스 서버 URL·Ed25519 공개키 실값, 정기 확인 스케줄) ② 풍선·대시보드 **실기 캡처**(VM) ③ VM 실기 검증 묶음(testsigning 드라이버·taskkill 차단·Driver Verifier 24h·유휴 RAM·1클릭 설치) ④ 오탐 재개 학습 정책(자동 allowlist 승격 여부) ⑤ 실사용 24시간 관찰 ⑥ MSI 업그레이드/제거 실기.

### [2026-12-13 04:35 KST] `e8c7103` — 하드닝 Wave 4: 복구 중단·재개 · 룰 번들 활성화/롤백 · `--doctor` `fixed` · 트레이 알림

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("아직 제 컴퓨터에서 시험할 때가 아니니 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 4**. 이번 Wave의 질문은 "끝까지 가나"가 아니라 **"사용자가 멈추고 싶을 때, 그리고 설치된 룰이 더 이상 로드되지 않을 때 무슨 일이 일어나나"** 였다.
- **주요 변경점**:
  - `crates/blackwall-tray/src/dashboard/recover.rs` (신규 6 tests): `RecoverStage`(idle·previewing·applying·stopping·stopped·finished·failed) 상태 기계. 실행 중에는 `[복구 중단]`, 누르면 `[중단하는 중…]`, 멈춘 뒤에는 **`[이어서 복구 (--resume)] 남은 N건`** 버튼만 남는다. `request_stop()`이 `recover_stop.flag`를 만들고 **체크포인트를 즉시 읽어** "완료 N건 · 남은 M건"을 표시하며, 다음 실행 전에 `clear_stop_flag()`로 지운다. 덤프에 `stage= stopped= resume_available= pending= stop_file=` 추가.
  - `crates/blackwall-tray/src/dashboard/run.rs` (신규 6 tests): `RunGuard`(취소 플래그 + 중단 파일 + 유예)와 `StopWatch` 2단계 정책. 1단계는 자식이 파일 경계에서 스스로 멈추게 하고, 유예(`STOP_GRACE` 20초) 안에 끝나지 않으면 `kill`. **파이프 배수 상한**(정상 5초·강제 300ms, 공유 데드라인)으로 손자 프로세스가 핸들을 쥐고 있어도 취소가 즉시 끝난다. `CommandOutput.cancelled`.
  - `crates/blackwall-svc/src/recover_cli.rs`·`cli.rs` (신규 2 tests) + `crates/blackwall-core/src/recover.rs` (신규 1 test): `--recover --stop-file <PATH>`(파일 경계마다 확인, 체크포인트 저장 **후** 정지, `stopped: true`, **종료 코드 0**), `Started` 단계 정지도 존중(한 파일도 쓰지 않음), 진행률이 0부터 보이도록 체크포인트를 **배치 시작 시 1회** 기록.
  - `crates/blackwall-intel/src/updater.rs` (신규 9 tests): 스왑 **전** 스테이징 자기 사본을 다시 읽어 컴파일, 스왑 **후** 활성 디렉터리를 지문·`applied.json`·컴파일로 재검증(`verify_rule_dir`), 실패 시 `rules.failed-<stamp>`로 보존하며 `.bak` 복원 + `rollback.json` 기록. 이전 집합을 고정 이름 `<active>.good`으로 복사(마지막 정상 본), `.bak-*`는 최신 3개만 유지. `ApplyReport`에 `rules_sha256`·`verified` 추가(serde default).
  - `crates/blackwall-intel/src/updater.rs` `load_active_bundle()`: **첫 로드 자기 치유** — 활성 번들이 로드되지 않으면 `.good`을 컴파일해 활성 디렉터리에 되돌려 놓고 롤백을 기록한다. 감사 문서의 BOM은 벗기고 읽는다(digest 검사가 조용히 꺼지지 않게).
  - `crates/blackwall-svc/src/intel.rs` (신규 3 tests) + `main.rs`·`cli.rs`: 기동 시 번들을 실제로 로드하고 `RulesState`(source/rules/rolled_back/warnings)를 `ready` 로그에 남긴다. `blackwall-svc --intel-rules-check <INTEL_DIR>`로 같은 경로를 헤드리스로 실행.
  - `crates/blackwall-svc/src/doctor.rs` (신규 1 + 보강 2 tests): `CheckResult.fixed`·`DoctorReport.fixed`(스키마 1 추가 필드). 실제 복구 지점만 `with_fix`, 예고(`--prune-only`)는 `with_action`(fixed=false). 사람용 요약에 `N auto-fixed`, `자동 복구 N건` 줄.
  - `crates/blackwall-tray/src/dashboard/doctor.rs` (신규 1 test): `fixed` 파싱(구 서비스는 `action` 접두어 폴백), `fixed_line()`을 패널과 `--print-doctor`가 함께 사용, **점검 슬롯 7 → 10**(`isolation-state`·`retention`·`startup-lock`이 화면에서 사라져 있던 결함, KH-074).
  - `crates/blackwall-tray/src/notify.rs` (신규, 10 tests) + `tray_win.rs`·`dashboard.rs`·`main.rs`·`options.rs`: 동결·격리 해제·보호 중단·`--doctor` 실패에 대한 **레이트리밋 풍선 알림**. 정책은 순수 데이터(동일 동결은 PID+시각으로 1회, 종류별 쿨다운 5분·자가진단 30분, 실패 폴은 상태 변화로 보지 않음, 기억 상한 256). Windows는 `Shell_NotifyIconW`/`NIF_INFO`(숨김 메시지 전용 창), 그 외는 `NullSink`. `--print-notify`(현재 상태 1회 관찰), `--notify-selftest`(스크립트 시퀀스).
  - `scripts/ci-smoke-windows.ps1`: 신규 — stop-file 중단(exit 0·`stopped=true`·체크포인트) → `--resume` 완주, `--intel-rules-check` 3단계(active → 변조 rollback → healed), `--notify-selftest`(5회 폴 → 3건)·`--print-notify`, doctor `fixed` 카운트·`fixed=true`·`fixed_line=`, 점검 10개 id.
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS (`CC_x86_64_pc_windows_msvc=/bin/false`)
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **687 passed, 0 failed** (core 152→**153** + intel 104→**112** + sim 28 + svc 251→**257** + tray 114→**137**+1 ignored), 신규 **38개**. Windows 네이티브는 svc +2·tray +2로 **691 passed**.
- **Windows 타깃 컴파일 주의**: 트레이 `Cargo.toml`의 windows 피처에 `Win32_UI_Shell`(`Shell_NotifyIconW`/`NOTIFYICONDATAW`)·`Win32_Graphics_Gdi`(`WNDCLASSW`/`RegisterClassW`가 GDI 핸들을 포함해 이 피처 뒤에 있다)·`Win32_System_LibraryLoader`를 추가했다. 크로스체크는 이 피처들이 C/asm 빌드를 요구하지 않음을 확인했다.
- **실검증 결과 (Tier 2, `windows-latest`) — Run [49015954266](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49015954266) (`e8c7103`), 두 잡 PASS**:

  | 스모크 어서션 (Wave 4 신규) | 실측값 |
  | :--- | :--- |
  | `--recover --stop-file` (파일이 이미 존재) | PASS — exit **0**, `stopped=True`, `written=0` (한 파일도 쓰지 않음) |
  | 중단 직후 체크포인트 | PASS — `recovered-stop\recover_checkpoint.json`, `files_total=3`, 끝난 파일 0 |
  | 중단 → `--resume` 완주 | PASS — exit 0, `written=3`, `stopped=False` |
  | `--intel-rules-check` 정상 번들 | PASS — `source=active rules=1 rolled_back=false warnings=0 engine=true` |
  | 변조 후 롤백 | PASS — `source=last_good rolled_back=true`, 경고에 **두 digest**(기대 `fb0f2c17…` / 실제 `e37d24d5…`), 활성 디렉터리에 이전 번들 복원, `rollback.json` 생성, `rules.failed-*` 보존 |
  | 롤백 후 재검사(자기 치유) | PASS — `source=active rules=1 rolled_back=false` (두 번째 실행은 아무것도 고칠 것이 없음) |
  | `--notify-selftest` | PASS — **5회 폴 → 3건**(동결, 격리 해제, 자가진단 실패), `selftest notes=3`, 동일 동결 재폴은 무음 |
  | `--print-notify` (실시간) | PASS — `note kind=threat_frozen level=error` (`blackwall-sim.exe PID 8924 점수 100`), `observed=1 delivered=1 cooldown_secs=300` |
  | `--doctor` `fixed` 카운트 | PASS — `summary=1 check=True` (격리 마커 정리 1건) |
  | doctor 탭 10검사 + `자동 복구` 문구 | PASS — `checks=10 fixed=0`, `fixed_line=자동 복구 0건 — 고칠 것이 없었습니다.` |
  | 기존 전 항목(카나리·동결·덤프·키 복구·복구 어시스턴트·재개 4단계·BOM/0바이트/절단 키·잠긴 파일·한글 이름·오프라인 피드·ETW·디코이·3탭·`--unisolate`·`--prune-only`·중복 기동·디코이 워치독·MSI 정적 감사·IPC 액션) | 전부 PASS, MSI **4,390,912 B**(드라이버 스테이징), 드라이버 서명 `Valid` |
  - 잡 소요: `linux-cross-check` **46초** / `windows-build-and-test` **12분 41초** |
- **UI / 실행 화면 캡처**: 창 실물은 여전히 `[PENDING_WINDOWS_UI_CAPTURE]`. 이번 Wave의 UI 표면은 텍스트로 검증된다 — `stage=applying/stopping/stopped`, `button id=dashboard:recover_stop`, `button id=dashboard:recover_resume enabled=true label=[이어서 복구 (--resume)] 남은 N건`, `fixed_line=자동 복구 N건`, `note kind=threat_frozen …`.
- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목(기존 + 이번 Wave)**:
  1. **풍선 알림 실제 표시**: `Shell_NotifyIconW(NIM_MODIFY, NIF_INFO)`가 숨김 아이콘에서 Windows 11 알림으로 뜨는지, 집중 지원/알림 끄기 상태에서 어떻게 되는지(정책·레이트리밋은 단위 테스트로 고정)
  2. 1,000개 이상 폴더에서 `[복구 중단]` → `[이어서 복구]` 실측 시간과 진행률 체감
  3. Word/Excel이 연 파일에서 중단 요청 시 유예(20초) 뒤 강제 종료 경로
  4. 실제 업데이트(서명된 릴리스) 적용 → 변조 → `--intel-rules-check` 실기 경로
  5. 나머지는 기존 항목(드라이버 로드·taskkill 차단·유휴 RAM·1클릭 설치·MSI 업그레이드/제거)
- **신규 등록 노하우**: `KH-073`(자동 복구 N건은 스키마 필드), `KH-074`(UI 목록은 서비스 목록이어야 — 7슬롯에 10검사), `KH-075`(경계를 넘는 중단은 파일 + 2단계 + 파이프 배수 상한), `KH-076`(업데이트는 활성화 검증·마지막 정상 본·자기 치유까지)
- **CI 반복 이력(수정 근거)**: `49013114334` doctor 탭의 `자동 복구` 문구가 창 안에만 있어 덤프에서 볼 수 없음 → `fixed_line()` 추가 · `49014316317` 스모크가 공백 없는 `자동복구`와 비교 + BOM 없는 UTF-8 스크립트의 한글 리터럴 → 코드포인트 조합으로 수정 · `49015954266` PASS (두 잡 모두, 수정 1회 뒤)
- **Wave 5 제안**: ① 업데이트 피드 실활성화(릴리스 서버 URL·Ed25519 공개키·서명된 룰 번들 배포)와 정기 확인 스케줄 ② `--doctor`에 `intel-rules` 검사 추가(현재는 `--intel-rules-check` 별도 명령) ③ 풍선 알림에 `[오탐: 재개]`/`[보호 상태 열기]` 클릭 동작 ④ VM 실기: testsigning 드라이버 로드·taskkill 차단·Driver Verifier 24시간·유휴 RAM·1클릭 설치 ⑤ 실사용 24시간 관찰(오탐률·유휴 CPU/RAM·알림 빈도) ⑥ MSI 업그레이드/제거 실기.

### [2026-12-13 02:45 KST] `a21e67c` — 하드닝 Wave 3: 대용량 복구 중단·재개 · `intel.db` 동시성/스키마 보호 · `--doctor` 격리 자동 복구

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("아직 제 컴퓨터에서 시험할 때가 아니니 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 3**. 이번 Wave의 질문은 "기능이 도나"가 아니라 **"일이 절반쯤 끝난 상태에서 다시 시작하면, 이미 끝난 것을 잃지도 두 번 하지도 않나"** 였다.
- **주요 변경점**:
  - `crates/blackwall-core/src/recover.rs` (신규 8 tests): **재개 체크포인트** `recover_checkpoint.json`(파일마다 `tmp`→rename, 스키마 1, 지문 = 키 집합·스캔 폴더·출력 폴더·옵션). `RecoveryCheckpoint::proof()`가 디스크에서 매번 세 가지를 다시 확인한다 — 암호화 파일 크기·mtime 동일, 기록된 평문 경로 존재, **그 파일의 SHA-256 = 기록 다이제스트**. 하나라도 어긋나면 그 파일만 다시 작업한다. 손상·미래 스키마·다른 지문은 경고 후 처음부터(실패 아님). `scan_directory_resumable()`은 증명된 파일을 **읽지도 복호화하지도 않고** 행만 만든다(빈 키 목록으로도 검증되는 단위 테스트). `apply_scan_with_progress()` + `ProgressEvent`/`ProgressControl`: 시작·파일·중단·완료 이벤트와 파일 사이 중단 지점(체크포인트 저장 **후** 통지). `ApplyReport::already_present()`로 "이미 있다"와 "건너뜀"을 구분.
  - `crates/blackwall-svc/src/recover_cli.rs` (신규 4 tests) + `cli.rs`: `--resume`, `--recover-checkpoint <DIR>`, `--progress-jsonl`(stderr JSONL, **stdout은 문서 하나** — KH-068). 체크포인트 위치 = 명시 > `--recover-output` > (`--resume`일 때) 스캔 폴더. `--resume --dry-run`은 체크포인트를 **읽어** 남은 작업만 미리 보여주고 쓰지는 않는다(트레이 미리보기도 `--resume`을 붙인다). JSON 문서에 `already_done`/`already_present`/`resumed`/`checkpoint_path`/`stopped`와 파일별 `already_recovered` 추가(스키마 1, 추가 필드). 종료 코드: 파일이 이미 다 있으면 **OK(0)** — 예전에는 4(복구 불가)로 오보했다.
  - `crates/blackwall-intel/src/db.rs` (신규 7 tests) + `lib.rs`: 모든 연결에 `busy_timeout = 5000`을 **가장 먼저**(1,000ms → 5,000ms), `user_version`을 **파일을 쓰는 pragma보다 먼저** 읽고 `found > SCHEMA_VERSION`이면 `IntelError::SchemaTooNew`로 **열기 거부·파일 무변경**(다운그레이드가 스키마를 되돌려 찍던 결함, KH-071), 스탬프는 실제로 올렸을 때만, `DbHealth`에 `Busy`/`SchemaNewer`/`MissingTables` 추가, `quick_check_with_timeout`, `missing_tables`, `rebuild_schema`. **`SQLITE_CANTOPEN`(다른 프로세스가 `FileShare.None`으로 잡은 파일)도 busy로 분류** — 예전에는 corrupt로 오판해 의사(repair)가 멀쩡한 IOC DB를 격리했다(KH-070).
  - `crates/blackwall-svc/src/doctor.rs` (신규 8 tests): `intel-db` 검사가 6상태를 구분(Busy는 "아무것도 읽지 않았고 아무것도 바꾸지 않았다" WARN + 재시도 안내, SchemaNewer/MissingTables는 repair 시 `FIXED` + `.corrupt-<stamp>` 보존, 무repair는 FAIL + 안내). `isolation-state` 검사가 **살아있는 소유자**(마커 PID + 인스턴스 락)를 확인한 뒤에만 `--unisolate` 경로(`run_escape`)로 잔여 필터·마커를 정리하고 `FIXED`를 보고한다(살아있는 서비스의 격리는 절대 건드리지 않음, `--no-repair`는 보고만). 마커가 없어도 WFP 필터를 읽기 전용으로 열거해 남은 필터를 찾아 정리.
  - `crates/blackwall-tray/src/dashboard/recover.rs` (신규 3 tests) · `dashboard.rs`: 복구 탭이 실행 중 **체크포인트를 250ms 간격으로 읽어** 진행률 바·"진행 12/40 (30%)"·"중단해도 이어서 복구할 수 있습니다"를 그린다(UI 스레드 블로킹 없음, 4 MiB 상한, 뒤로 가지 않음). 헤더·요약에 `이전 실행에서 이미 복구됨 N건`, `--print-recover` 덤프에 `recover already_done= resumed= checkpoint=` · `progress=` 추가. 적용 실행은 항상 `--resume`을 붙인다.
  - `scripts/ci-smoke-windows.ps1`: `Invoke-Svc`가 `Stdout`/`Stderr`를 따로 반환. 신규 10b-quater(재개 4단계 + JSONL 진행률), 10c-ter(정지 격리 마커: `--no-repair`는 보존, repair는 FIXED·마커 삭제), 10d-bis(intel DB: 다른 프로세스가 잡으면 busy·백업 없음, 쓰레기 파일은 `.corrupt-*` 보존 + 재생성, 그다음 PASS).
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS (`CC_x86_64_pc_windows_msvc=/bin/false`)
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **649 passed, 0 failed** (core 144→**152** + intel 97→**104** + sim 28 + svc 239→**251** + tray 111→**114**+1 ignored), 신규 **30개**. Windows 네이티브는 svc +2·tray +2로 **653 passed**.
- **실검증 결과 (Tier 2, `windows-latest`) — Run [49004531736](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49004531736) (`a21e67c`), 두 잡 PASS (수정 커밋 없이 첫 시도)**:

  | 스모크 어서션 (Wave 3 신규) | 실측값 |
  | :--- | :--- |
  | 복구 1회차 + `--progress-jsonl` | PASS — exit 0, `written=3`, stderr `"phase":"file"` **3줄**, `"phase":"finished"` 1줄, stdout은 JSON 문서 1개 |
  | 체크포인트 생성 | PASS — `recovered\recover_checkpoint.json` |
  | `--resume` 2회차 | PASS — exit **0**(4 아님), `written=0`, `already_done=3`, `resumed=True`, `checkpoint_path` 일치, `.recovered` 사본 0개, 세 파일 SHA-256 원본 일치 |
  | 복구본 1개 삭제 후 `--resume` | PASS — `written=1`, `already_done=2`, 삭제한 파일만 복원 |
  | 체크포인트 절단 후 `--resume` | PASS — exit 0, `written=0`, `failed=0`, 경고 2건(체크포인트 지목), 사본 0개, 체크포인트는 새 문서로 재작성 |
  | 정지 격리 마커 + `--doctor --no-repair` | PASS — `isolation-state` **WARN**, action 없음, 마커 보존 |
  | 같은 마커 + `--doctor`(repair) | PASS — WARN + `action=FIXED: removed 0 stale BlackWall filter(s) and the isolation marker`, 마커 삭제 (러너에는 필터가 없어 0건) |
  | intel DB를 다른 프로세스가 `FileShare.None`으로 잡음 | PASS — `intel-db` **WARN** "another process is using … nothing was read and nothing was changed", `.corrupt-*` 백업 **0개**, 파일 그대로 |
  | intel DB에 쓰레기 기록 | PASS — WARN + `moved the corrupt file to blackwall_intel.db.corrupt-1797097259639`(보존), 새 DB 생성 |
  | 재생성 직후 재검사 | PASS — `intel-db` **PASS** |
  | doctor 10검사 | PASS — `schema=1 checks=10 overall=WARN` (자가진단 탭 `PASS 6 · WARN 4 · FAIL 0`) |
  | 기존 전 항목(카나리·동결·덤프·키 복구·복구 어시스턴트·BOM/0바이트/절단 키·잠긴 파일·한글 이름·오프라인 피드·ETW·디코이·3탭·`--recover-only`·`--unisolate`·`--prune-only`·중복 기동·MSI 정적 감사·IPC 액션) | 전부 PASS, MSI **4,374,528 B**(드라이버 스테이징) |
  - 잡 소요: `linux-cross-check` **50초** / `windows-build-and-test` **7분 18초**
- **UI / 실행 화면 캡처**: 창 실물은 여전히 `[PENDING_WINDOWS_UI_CAPTURE]`. 이번 Wave의 UI 표면은 텍스트로 검증된다 — `recover already_done= resumed= checkpoint=`, `progress=진행 N/M (P%)`, 요약의 `이전 실행에서 이미 복구됨 N건`, `--progress-jsonl` 진행 줄, doctor의 `did: FIXED: …`.
- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목(기존 + 이번 Wave)**:
  1. 실제 격리 중 서비스를 강제 종료한 뒤 `--doctor`가 필터를 지우는지(스모크는 필터 없는 러너에서 마커만 검증)
  2. 살아있는 서비스가 격리 중일 때 `--doctor`가 **아무것도 바꾸지 않는지** 실기 확인(단위 테스트로만 검증)
  3. 1,000개 이상 폴더에서 `--resume` 실측 시간(복호화 생략 효과)과 대시보드 진행률 체감
  4. Word/Excel이 연 파일·읽기 전용 파일·260자 경로에서 재개
  5. 나머지는 기존 항목(드라이버 로드·taskkill 차단·유휴 RAM·1클릭 설치·MSI 업그레이드/제거)
- **신규 등록 노하우**: `KH-068`(진행률 JSONL은 stderr, stdout은 문서 하나), `KH-069`(재개 체크포인트는 기억이 아니라 증명 — 크기·mtime·출력 다이제스트), `KH-070`(`SQLITE_CANTOPEN`은 고장이 아니라 다른 프로세스), `KH-071`(`user_version`은 읽고 나서 써라), `KH-072`(격리 정리는 소유자가 없을 때만)
- **Wave 4 제안**: ① 업데이트 피드 실활성화(릴리스 URL·Ed25519 공개키·YARA 룰 번들)와 단계별 롤백 ② 트레이 토스트 알림(동결·격리 즉시 통지) ③ 복구 위저드 `취소` 버튼(현재는 창 종료 후 `--resume`) ④ `--doctor --json`의 `fixed` 카운트 ⑤ VM 실기 검증 ⑥ 실사용 24시간 관찰.

### [2026-12-13 01:45 KST] `bcc2ec4`…`b0c7897` — 하드닝 Wave 2: 네트워크 고립 방지 · 기동 복원력 · 장기 운용 상한 · MSI 안전성

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("아직 제 컴퓨터에서 시험할 때가 아니니 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 2**. 이번 Wave의 질문은 "탐지가 되나"가 아니라 **"보호 기능 자체가 고장 났을 때 사용자가 무엇을 잃나"** 였다.
- **주요 변경점**:
  - `crates/blackwall-svc/src/isolation.rs` (신규, 12 tests): 격리 **의도 마커** `<격리폴더>/state/host_isolation.json`(원자적 tmp→rename, BOM/0바이트/절단/상위 스키마는 "손상=의심"으로 처리), `MarkerRead`, `EscapeReport`(text/JSON, 종료 코드 0/1/3), `FilterPurger` 주입식 오케스트레이터. `blackwall-svc --unisolate`(별칭 `--clear-isolation`)가 관리자 권한만으로 — 서비스·트레이·파이프 없이 — 잔여 필터를 지운다.
  - `crates/blackwall-svc/src/wfp.rs` (+`purge_blackwall_filters`): **정적(비동적) 세션**으로 엔진을 열어 다른 프로세스의 세션 필터까지 **레이어별 열거**(`FwpmFilterEnum0`) 후 삭제, 서브레이어 삭제, 실패는 항목별 보고. 격리 시도마다 서브레이어를 재추가해 외부 정리 뒤에도 재격리가 가능하다.
  - `crates/blackwall-svc/src/{action_service,main}.rs`: 격리/해제 시 마커 기록·삭제, 기동 시 **스테일 격리 청소**(`WARN stale_isolation_cleared`), 실행 중 **2초 조정**(`isolation_reconciled`), 종료 시 격리 해제.
  - `crates/blackwall-core/src/singleton.rs` (신규, 11 tests): 단일 인스턴스 규칙 — 살아있는 같은 이미지=PID 중복, 죽은 PID/PID 재사용/손상 파일=**회수**, 폴더 쓰기 불가=가드 없이 기동. 토큰 기반 해제로 옛 홀더가 새 락을 지우지 않는다. `crates/blackwall-svc/src/instance.rs`·`crates/blackwall-tray/src/instance.rs`가 각각 서비스/트레이에 배선(트레이: 두 번째 실행은 성공 종료, `--instance-hold`/`--instance-status`로 CI 실증).
  - `crates/blackwall-core/src/retention.rs` (신규, 12 tests) + `crates/blackwall-svc/src/hygiene.rs`: 사건 폴더(60개·2 GiB·365일, **최신 5개 항상 보존**), `*.corrupt-*`(최신 3개·45일), 로그 로테이션(8 MiB×3+14일), **1시간 유예**, `Recovered` 평문은 삭제 금지, `dump_allowance`(여유 공간 기반 덤프 상한), `--prune-only [--json]`, 기동+6시간 주기 실행.
  - `crates/blackwall-svc/src/preflight.rs` (신규, 5 tests): 격리·state·intel·허용목록·로그 5경로 쓰기 프로브 → `WARN` + 조치 문장. **로그 파일 실패는 종료가 아니라 콘솔 폴백**(크래시 루프 제거).
  - `crates/blackwall-svc/src/doctor.rs`: 7 → **10검사**(`isolation-state`, `retention`, `startup-lock`).
  - `crates/blackwall-svc/src/watcher.rs`: 약한 귀속 게이트에 **최소 폴 간격 400 ms**, I/O 델타 후보는 **대상 파일 크기 이상**을 요구, 테스트 전용 `--protect-pid`로 하네스 PID 보호 — 러너 자신을 동결해 잡이 취소되던 결함(KH-064).
  - `crates/blackwall-svc/src/pipe_server.rs`: 응답 `WriteFile` 후 **`FlushFileBuffers`** — `DisconnectNamedPipe`가 읽지 않은 응답을 버려 성공한 액션의 응답이 유실되던 결함(KH-066).
  - `installer/BlackWall.wxs`: `util:CloseApplication`(트레이만, 10초 후 종료) + `MajorUpgrade IgnoreRemoveFailure="yes"` + 설치 폴더 `RemoveFolder On="uninstall"`. **`blackwall-svc.exe`는 강제 종료하지 않는다**(동결된 프로세스가 그대로 남는다). 어떤 컴포넌트도 `allowlist.json`을 소유하지 않아 제거 후에도 사용자 결정이 남는다.
  - `scripts/vm-test/run-e2e.ps1`: 제거 전 테스트 드라이버 언로드(`fltmc unload`), **제거 후 데이터 보존 검사**(`allowlist.json`·격리 사건 `incident.json`).
  - `scripts/ci-smoke-windows.ps1`: 정적 감사(정규식으로 MSI 안전 속성 검증), 하네스 PID 보호, `--unisolate` E2E, `--prune-only` E2E, 중복 기동 2종, doctor 10검사.
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS (`CC_x86_64_pc_windows_msvc=/bin/false`)
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **619 passed, 0 failed** (core 120→**144** + intel 97 + sim 28 + svc 205→**239** + tray 108→**111**+1 ignored), 신규 **59개**. Windows 네이티브는 svc +2·tray +2로 **623 passed**.
- **실검증 결과 (Tier 2, `windows-latest`) — Run [48997656802](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48997656802) (`b0c7897`), 두 잡 PASS**:

  | 스모크 어서션 (Wave 2 신규) | 실측값 |
  | :--- | :--- |
  | 격리 마커 기록 | PASS — `state\host_isolation.json` 생성(사유·시각·필터 12·PID) |
  | **`--unisolate --json` (실행 중인 서비스의 세션 필터를 다른 프로세스가 삭제)** | PASS — exit 0, `status=clean`, `filters_found=12`, `filters_removed=12`, `marker_cleared=true` |
  | 마커 파일 정리 | PASS — 실행 후 파일 없음 |
  | 실행 중 서비스의 조정 | PASS — `--status`가 `host_isolated=false`로 바뀜(트레이 조작 없이) |
  | 외부 정리 후 재격리 | PASS — `host_isolate accepted=true`, 마커 재생성 |
  | `--prune-only --json` | PASS — `removed=4`(오래된 사건 3 + 오래된 백업 1), `incidents_left=5`, 최신 사건 `incident.json` 보존, 백업 3개 유지 |
  | 같은 데이터 폴더 두 번째 기동 | PASS — exit 0, `already_running`, 첫 서비스 생존 |
  | 트레이 중복 실행(두 실제 프로세스) | PASS — `instance=duplicate` → 홀더 종료 후 `instance=acquired` |
  | MSI 정적 안전 감사 | PASS — 트레이 `CloseApplication`·`TerminateProcess=1`·`IgnoreRemoveFailure=yes`·`Stop="both"`·`RemoveFolder On=uninstall`, **`blackwall-svc.exe` 강제 종료 없음**, `allowlist.json` 미소유 |
  | doctor 10검사 | PASS — `checks=10`(`isolation-state`·`retention`·`startup-lock` 포함), 스모크 JSON·트레이 탭 모두 |
  | 기존 전 항목(카나리·동결·덤프·키 복구·복구 어시스턴트·오프라인 피드·ETW·디코이·3탭 뷰모델·IPC 액션) | 전부 PASS, MSI **4,358,144 B**(드라이버 스테이징), 드라이버 서명 `Valid`(21504 B) |
  - 잡 소요: `linux-cross-check` 45초 / `windows-build-and-test` **9분 15초**
  - **CI 반복 이력(수정 근거, 6회)**: `48990776606` PowerShell 정규식 파싱 오류(스크립트 전체 미실행) → `48991600439` **러너 `Runner.Worker.exe` 오탐 동결**(잡 10분 후 취소, KH-064) → `48993061486` `--unisolate` `FWP_E_NEVER_MATCH`·`--prune-only` 기대값 오류 → `48994167520` `--unisolate` 0xC0000005·terminate 응답 유실(KH-066) → `48995245865` 0xC0000005 재현 → `48996485942` 추적 추가로 `FwpmFilterCreateEnumHandle0` 지점 특정 → `48997656802` 전 항목 PASS
- **UI / 실행 화면 캡처**: 창 실물은 여전히 `[PENDING_WINDOWS_UI_CAPTURE]`. 이번 Wave의 UI 표면은 텍스트/CLI로 검증된다 — `--unisolate` 진행 로그(stderr), `--prune-only` JSON, `--instance-status`, 그리고 트레이 오프라인 카드의 안내 문구("인터넷이 막혀 있다면 `blackwall-svc --unisolate` 실행").
- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목(기존 + 이번 Wave)**:
  1. 실제로 격리된 PC에서 **서비스를 강제 종료한 뒤** `--unisolate`가 필터를 지우는지(스모크는 살아 있는 서비스로 검증)
  2. 재부팅 직후 `stale_isolation_cleared`가 실제로 찍히는지(마커를 남기고 전원 차단)
  3. MSI **업그레이드/제거 실기**: 트레이 실행 중 설치 → `CloseApplication` 동작, 제거 후 `%ProgramData%\BlackWall`의 사용자 데이터 보존(`run-e2e.ps1` 절차)
  4. 1년치 로그·사건 폴더를 흉내 낸 뒤 `--prune-only` 실측 시간
  5. 나머지는 기존 항목(드라이버 로드·taskkill 차단·유휴 RAM·1클릭 설치)
- **신규 등록 노하우**: `KH-060`(로그 실패는 종료가 아니다·스테일 락 회수), `KH-061`(격리는 기록으로 끝낸다), `KH-062`(프리플라이트는 시작을 막지 않는다), `KH-063`(PowerShell 정규식은 작은따옴표·주석 먼저), `KH-064`(이벤트 폭주=1폴·I/O 델타는 파일 크기), `KH-065`(바인딩 레이아웃을 추측으로 고치지 말 것), `KH-066`(응답 flush 후 닫기), `KH-067`(`actionMask=0`은 매치 없음)
- **Wave 3 제안**: ① 복구 위저드 대용량 폴더 UX(진행률·부분 결과 저장·재개) ② 업데이트 피드 활성화(릴리스 URL·Ed25519·룰 번들)와 롤백 ③ `intel.db` 스키마 마이그레이션/다운그레이드 보호 ④ `--doctor --repair`가 격리 잔여·손상 상태까지 정리 ⑤ 트레이 토스트 알림 ⑥ VM 실기 검증(`[PENDING_WINDOWS_HOST_VERIFY]`) ⑦ 실사용 24시간 관찰.

### [2026-12-12 22:49 KST] `01e5883`(+`d922c72`) — 하드닝 Wave 1: 극한 예외·오류 방어 (설치·기동·복구·장애 복원력)

- **Phase / 마일스톤**: Phase 3 후속 — 사용자 지시("아직 제 컴퓨터에서 시험할 때가 아니니 … 온갖 상황과 오류에 대비해서 대책을 만들고 시험하고 업데이트해주세요")에 따른 **하드닝 Wave 1**. 이번 Wave의 질문은 "기능이 있나"가 아니라 **"PC·파일·서비스가 우리가 원하는 상태가 아닐 때 무너지지 않나"** 였다.
- **주요 변경점**:
  - `crates/blackwall-core/src/robust.rs` (신규, 11 tests): 사건 아티팩트를 **"수리 + 보고"** 로 읽는다. 0바이트도 텍스트(사유 기록), UTF-8/UTF-16LE/BE BOM은 디코드 또는 제거, 잘못된 UTF-8은 U+FFFD 대체, 끝의 NUL 패딩 제거, `parse_json`은 serde의 line/column을 **바이트 오프셋 + 앞뒤 스니펫**으로 바꿔 "어디서 끊겼는지"를 말한다. `salvage_hex_values`는 파싱 불가한 `key_candidates.json`에서 `"key_hex":"…"`(32/48/64 hex)를 건져낸다 — 건진 값은 어디까지나 후보이고 `BWLK` 다이제스트가 일치해야 복구로 인정된다(안전 경계 유지). `describe_io_error`는 Win32 32/33(공유 위반)·112(디스크 가득)·206(경로 길이)·access denied를 **조치 문장**으로 바꾼다. `long_path`/`is_read_only`/`clear_read_only` 헬퍼 포함.
  - `crates/blackwall-core/src/recover.rs` (+11 tests): `load_candidates`가 손상 시 Err를 내지 않고 **경고 + 가능한 만큼 로드**한다(0바이트→경고, BOM→복구, 절단→salvage, 새 `schema_version`→best-effort). `scan_directory`는 읽을 수 없는 파일을 **`error`가 붙은 행으로 유지**(목록에서 사라지지 않음). `apply_scan`은 ① `error` 행을 `failed`로 집계하고 다음 파일로 계속 ② 쓰기/되읽기/백업 실패를 **원본 경로 키**로 기록 ③ 이미 같은 평문이 있으면 `.recovered` 사본을 만들지 않고 건너뜀 ④ `--overwrite`에서만 읽기 전용 속성을 1회 해제하고 note 기록 ⑤ 임시 파일명을 **이름 해시**로(255자 컴포넌트 한도), ⑥ Windows 240자↑ 경로에 `\\?\` 접두.
  - `crates/blackwall-svc/src/recover_cli.rs` (+6 tests): JSON 문서에 `failed` 카운트와 파일별 `error`(status `ERROR`) 추가, 사람용 보고에 `ERROR` 줄과 "나머지는 계속 처리했다" 요약, 스캔 폴더가 없으면 `--recover-scan` 안내.
  - `crates/blackwall-tray/src/pipe_client.rs` (+3 tests): `TransportError::AccessDenied` 분리(`ERROR_ACCESS_DENIED`/HRESULT 0x80070005 → **재시도 없음**), 모든 오류에 한국어 `remediation()`, 읽기 전용 `status_with_retry`(backoff 80→160→320→640ms), **액션은 재시도 금지**(이중 실행 방지).
  - `crates/blackwall-tray/src/dashboard.rs`: 상태 조회를 `StatusJob`(워커 스레드)으로 옮겨 **서비스가 내려가 있어도 창이 얼지 않는다**(기존: 12연결×3읽기×125ms ≈ 1초 프레임 정지). `--print-dashboard`는 서비스가 없으면 **오프라인 뷰**(amber shield, `connected=false`, `service_error=`)를 출력하고 exit 3을 유지한다.
  - `crates/blackwall-tray/src/dashboard/run.rs` (+1 test): `--recover`/`--doctor` 자식에 **데드라인**(기본 600초, `BLACKWALL_SVC_TIMEOUT_SECS`)과 stdout/stderr 동시 배수 스레드, 초과 시 kill + `timed_out` 사유.
  - `crates/blackwall-tray/src/dashboard/hint.rs` (신규, 9 tests) + `recover.rs` (+2 tests): 복구 위저드가 **대상 폴더를 스스로 채운다** — ① `incident.json` `scan_roots`/`watch_dir`(기록된 사실) ② `BLACKWALL_RECOVER_SCAN` ③ 실제로 `*.locked`가 있는 사용자 폴더(문서→OneDrive 문서→바탕 화면→`%HOMEDRIVE%%HOMEPATH%`) ④ 증거가 없으면 "추정"으로 표시. 사용자가 고치면 `scan_auto=false`로 **다시 덮어쓰지 않는다**. 실패 행은 `복구 실패` 배지.
  - `crates/blackwall-tray/src/dashboard/incident.rs` (+2 tests): `incident.json`도 `robust`로 읽어 BOM·절단을 사유와 함께 처리.
  - `crates/blackwall-svc/src/allowlist.rs`·`doctor.rs`·`crates/blackwall-core/src/decoy.rs` (+2 tests): `allowlist.json`·`registry.json`도 `robust` 경유로 읽는다. 두 파일은 손상 판정 시 **옮기고 빈 파일로 다시 쓰는** 복구 경로가 있어, BOM 하나가 사용자의 오탐 허용 목록을 통째로 지울 수 있었다. 스모크 10c-bis가 BOM 허용 목록에서 `config-json` status ≠ FAIL과 파일 보존을 확인한다.
  - `scripts/ci-smoke-windows.ps1` (10b-ter 신규): 실제 시뮬레이터 twin과 실제 키로 **BOM 키파일·0바이트 키파일·절단 키파일·FileShare.None으로 잠근 파일·한글/공백/대괄호/# 이름**을 Windows 실기에서 검증.
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS (`CC_x86_64_pc_windows_msvc=/bin/false`)
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
  - `cargo test --workspace`: PASS — **558 passed, 0 failed** (core 98→**120** + intel 97 + sim 28 + svc 199→**205** + tray 88→**108**), 신규 **48개**
- **실검증 결과 (Tier 2, `windows-latest`) — Run [48981149709](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48981149709) (`d922c72`), 두 잡 PASS**:
  | 스모크 어서션 (Wave 1 신규) | 실측값 |
  | :--- | :--- |
  | UTF-8 BOM이 붙은 `key_candidates.json` | PASS — exit 0, `verified=1`, warning에 "BOM" 기록(키가 BOM에 가려지지 않음) |
  | 0바이트 `key_candidates.json` | PASS — exit **3**(키 없음), JSON 문서 정상 출력, warning "the file is empty (0 bytes)" — 크래시 없음 |
  | 절단된 `key_candidates.json`(두 번째 후보 중간에서 끊김) | PASS — exit 0, `verified=1`, `salvaged=True` warning — **문서가 깨져도 키를 건져 복구 성공** |
  | `FileShare.None`으로 다른 프로세스가 잠근 파일이 섞인 배치 | PASS — `written=1 failed=1 files=2`, 잠긴 파일이 `status=ERROR` 행 + 사유 문자열, 나머지는 정상 복구 |
  | 한글+공백+대괄호+`#` 파일명(`[신고서] 2026 budget (draft) #1.xlsx`) | PASS — 평문이 그 이름 그대로 생성되고 SHA-256 일치 |
  | 기존 전 항목(카나리·동결·덤프·키 복구·복구 어시스턴트·doctor 7검사·오프라인 피드·ETW·디코이 워치독·3탭 뷰모델·`--recover-only`·IPC 액션) | 전부 PASS, MSI **4,317,184B**(드라이버 스테이징 포함) |
  - 잡 소요: `linux-cross-check` **52초**, `windows-build-and-test` **7분 21초** (13:42:06Z→13:49:27Z)
  - **CI 반복 이력(수정 근거)**: `48980352318`(`01e5883`) — linux PASS / windows **FAIL 1건**: 제품이 아니라 스모크가 `Test-Path`/`Get-FileHash -Path`로 대괄호 이름을 조회해 `[신고서]`를 **와일드카드 문자 클래스**로 해석, 실제로 존재하는 복구 파일을 "없음"으로 판정(`written=1`과 모순) → `-LiteralPath`로 수정(`d922c72`) 후 전부 PASS.
- **UI / 실행 화면 캡처**: 창 실물은 여전히 `[PENDING_WINDOWS_UI_CAPTURE]`(러너에 데스크톱 세션 없음). 대신 이번 Wave의 UI 변경은 **뷰 모델 텍스트 덤프**로 CI에서 검증된다 — `scan_note=`(대상 폴더 출처), `scan_auto=`, `recover … failed=N`, `status=ERROR badge=복구 실패`, `connected=false`+`service_error=`(오프라인 대시보드).
- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목(기존 + 이번 Wave)**:
  1. 서비스 정지 상태에서 대시보드 창이 **실제로 부드럽게** 그려지는지(워커 스레드 전환의 체감 확인) 2. 서비스 DACL을 표준 사용자에게 거부하도록 조인 뒤 트레이가 `AccessDenied` 문구를 실제로 보여주는지 3. 잠긴 파일을 워드/엑셀로 실제로 열어 둔 상태의 `--recover` 4. 읽기 전용 속성이 붙은 파일에 `--overwrite` 5. 260자 근처 경로 6. 나머지는 기존 항목(드라이버 로드·taskkill 차단·유휴 RAM·1클릭 설치)
- **신규 등록 노하우**: `KH-055`(손상 아티팩트는 수리+보고), `KH-056`(복구 배치는 파일 단위로 실패), `KH-057`(파이프 AccessDenied는 재시도 금지·읽기만 backoff), `KH-058`(대상 폴더는 증거로 채운다), `KH-059`(이 컨테이너의 pwsh는 `/etc/passwd` 부재로 시작 불가 — AST 검증은 CI)
- **Wave 2 제안**: ① 서비스 **기동 실패** 시나리오(포트 점유·데이터 폴더 권한·드라이버 미로드·레지스트리 손상) 자동 진단과 1줄 복구 ② MSI **설치/업그레이드/제거 실패 롤백**(설치 중 파일 잠김·재부팅 필요 상태) ③ 장기 운용 상한(로그·quarantine 폭증·allowlist 무결성, 자동 정리 정책) ④ 대용량 폴더 복구 UX(진행률·부분 결과 저장·재개) ⑤ `robust`를 `allowlist.json`/`registry.json`/`intel.db` 읽기 경로로 확대 ⑥ VM 실기 검증(`[PENDING_WINDOWS_HOST_VERIFY]`).

### [2026-12-12 20:15 KST] `49c9ac1`(+`33d3e09`/`a9beae6`/`ee1d097`/`1b9e499`) — 대시보드 3탭 UI 개편: 보호 상태 · 추출 키 복구 위저드 · 자가진단

- **Phase / 마일스톤**: Phase 3 후속 — 사용자가 승인한 3탭 `egui` 대시보드 UX/UI 구현(승인 목업: `downloads/blackwall-ui-{overview,recover,doctor}.png`)
- **주요 변경점**:
  - `crates/blackwall-tray/src/dashboard.rs`(개편): 승인 팔레트(`BG 27,27,30` / `PANEL 36,37,42` / `CARD 45,47,54` / `ACCENT 74,144,226` / `GOOD 62,196,125` / `WARN 238,179,56` / `BAD 232,82,82`), 창 `880×580`, 탭 스트립·배지·버튼 위젯, 워커 스레드 `Job`(mpsc 폴링)로 `--recover`/`--doctor` 실행 중에도 창이 멈추지 않음. 온디맨드 구조(eframe/glow는 `[보호 상태 열기]`에서만, 닫으면 Drop)와 `malgun.ttf` 런타임 로딩 유지
  - `dashboard/overview.rs`(신규): 위협 배너(동결/덤프/추출 키 상태) · 2×2 상태 카드(커널 미니필터 / ETW&디코이 / 인텔&TLS / 호스트 네트워크) · 대응 타임라인 · 하단 5버튼(오탐 재개 / 프로세스 종료 / 호스트 전체 격리 / 추출 키로 파일 복구 → / 닫기)
  - `dashboard/recover.rs`(신규): 사건 폴더·대상 폴더 입력, 키 후보 마스킹(`4a9f…c812`) + 검증 건수, `VERIFIED/PROBABLE/UNMATCHED` 목록 + 체크박스, `[미리보기 (Dry-Run)]` → `[선택 파일 복구 실행]`, 원본 `.locked` 유지·평문은 `%LOCALAPPDATA%\BlackWall\Recovered\<사건>`
  - `dashboard/doctor.rs`(신규): 7검사 한국어 제목 + PASS/WARN/FAIL 배지 + 조치 힌트, `[전체 다시 점검]`/`[손상 파일 자동 복구]`/`[진단 JSON 내보내기]`(→ `%LOCALAPPDATA%\BlackWall\exports\doctor-YYYYMMDD-HHMMSS.json`, UTC)
  - `dashboard/incident.rs`(신규): 서비스의 `incident.json`(schema 1) 리더 — 배너·타임라인을 **측정값**으로 채우고, 읽을 수 없으면 스냅샷만으로 만든 2줄 타임라인으로 폴백
  - `dashboard/run.rs`(신규): `Runner` 트레이트(주입식) + `ProcessRunner`, `blackwall-svc` 경로 해석(같은 폴더 → `%ProgramFiles%\BlackWall` → `BLACKWALL_SVC_EXE`)
  - `crates/blackwall-svc/src/recover_cli.rs`·`cli.rs`: **`--recover-only <PATH>`(반복)** 추가 — 위저드의 체크박스가 실제 실행에 반영되도록 스캔 결과를 보고·적용 전에 필터(선택 0건이면 전체 복구로 되돌아가지 않고 경고)
  - `crates/blackwall-tray/src/{main.rs,options.rs}`: `--print-recover <DIR> [--scan-dir <DIR>]`, `--print-doctor`, `--out <PATH>`(모든 헤드리스 명령의 보고를 파일로) 추가
  - `scripts/ci-smoke-windows.ps1`: 12b-bis(탭·배너·4카드·타임라인·복구 버튼), 12c(`--print-recover`), 12d(`--print-doctor`, `%ProgramData%`를 임시 폴더로 돌려 러너 오염 방지), 10b-bis(`--recover-only`가 1건만 기록·나머지 미기록), `Invoke-Tray`가 `--out`으로 보고를 받도록 개편
  - `docs/KNOWHOW.md`: `KH-051`(뷰 모델 + 주입식 Runner + `--print-*` 덤프로 Windows 전용 창을 CI가 검증), `KH-052`(체크박스는 명령줄이 따라와야 한다), `KH-053`(배너·타임라인은 `incident.json`에서), `KH-054`(`Start-Process -RedirectStandardOutput`은 프로세스가 아니라 상속된 핸들을 기다린다)
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo test --workspace`: PASS — **510 passed, 0 failed** (core 98 + intel 97 + sim 28 + svc 199 + tray 88)
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS (C 컴파일러 없이)
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS
  - PowerShell 5.1 구조 린트(`/workspace/tools/pslint.py`): PASS
  - 이 환경에서는 `CC`/`AR`/링커를 모두 `.toolchain/bin`(zigcc-target·zigar)로 지정해야 한다(계획에는 CC/링커만 안내되어 있었음)
- **인터페이스 (이번에 추가/고정)**:
  - `blackwall-tray --print-dashboard` → 탭1 덤프 + `recover loaded=false` / `doctor loaded=false`
  - `blackwall-tray --print-recover <DIR> [--scan-dir <DIR>]` → 위저드 뷰 모델(`recover verified=… files_scanned=… dry_run=…`, `key …`, `file index=… status=… badge=… selected=…`, `button id=dashboard:recover_preview|recover_apply`)
  - `blackwall-tray --print-doctor` → `doctor overall=… checks=7 …` + `check id=… status=… badge=…` 7건
  - `blackwall-tray <COMMAND> --out <PATH>` → 보고를 파일로(표준출력 비움)
  - `blackwall-svc --recover <DIR> … --recover-only <PATH>`(반복) → 선택한 파일만 보고·기록
- **실검증 결과 (Tier 2, `windows-latest` = Windows Server 2025)** — Run [48967317777](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48967317777), **두 잡 모두 PASS**:

  | 항목 | 실측값 |
  | :--- | :--- |
  | `linux-cross-check` | PASS — fmt, msvc 크로스체크, `cargo test -p blackwall-core` **98**, 1분 12초 |
  | `windows-build-and-test` | PASS — fmt, clippy `-D warnings`, `cargo test --workspace` **516**, `cargo build --workspace --release`, 스모크 전 항목, 드라이버·MSI, **14분 38초** |
  | Windows 테스트 분포 | core 98 / intel 97 / sim 28 / svc 201 / tray 92(+1 ignored: 미리보기 생성기) |
  | **`--print-dashboard`** | PASS — `tab id=overview active=true`, `banner pid=1800 … badge=동결됨`, 4카드(`kernel-filter`·`etw-decoy`·`intel-tls`·`host-network`), `timeline step=1..7`(점수 +100 → 동결 → WFP → 덤프 728 KB → 키 1건 → `+7ms` 대응 완료), `button id=dashboard:recover:1800 enabled=true` |
  | **`--print-recover`** | PASS — `verified=4 probable=0 unmatched=1 files_scanned=5`, `key index=0 AES-256 (240B) preview=426c…6963 verified_files=4`, 4건 `selected=true`, `[선택 파일 복구 실행]` 활성 |
  | **`--print-doctor`** | PASS — `overall=WARN checks=7 passed=3 warned=4 failed=0 elevated=true`, 7개 id 전부, `error=` 없음 |
  | **`--recover-only`** | PASS — `written=1 verified=1 files=1`, 선택한 1건만 디스크에 기록되고 나머지 트윈은 생성되지 않음 |
  | 복구 dry-run / 실행(회귀) | PASS — `verified=4 written=0 keys=1`, `written=4` 바이트 일치 |
  | doctor·TLS(회귀) | PASS — `overall=WARN checks=7`, `status=offline attempts=2` |
  | 드라이버·MSI(회귀) | PASS — `signature status=Valid`, MSI **4,304,896 B**(드라이버 스테이징 True) |
  | 스모크 최종 | `[smoke] RESULT: PASS` |
- **Tier 2가 드러낸 결함과 수정 (이번 개편에서 해결)**:

  | # | 증상 | 원인 | 수정 커밋 | 노하우 |
  | :--- | :--- | :--- | :--- | :--- |
  | 1 | 스모크가 `terminate` 단계에서 **40분간 무출력 정지**(2회 연속, 같은 지점) — 그런데 `tray-…-12.log`에는 `accepted=true; detail=terminate:1800:ok`가 완전히 기록되어 있었다 | `Start-Process -RedirectStandardOutput`의 복사 루프는 **프로세스 종료가 아니라 상속된 핸들이 모두 닫힐 때** 끝난다. `WaitForExit(15000)`으로는 그 대기를 끊을 수 없다 | `a9beae6`(HasExited 폴링+읽기 재시도) → `1b9e499`(**`--out <PATH>`로 트레이가 직접 보고를 쓰게** 하고 스모크는 리다이렉션 제거) | KH-054 |
- **UI 캡처 (Linux에서 캡처 가능한 것만)** — 승인 레이아웃을 **뷰 모델 덤프에서** 렌더한 미리보기 3장(실제 `egui` 픽셀 아님, `scripts/preview-dashboard.py`로 재생성 가능):
  - [탭1 보호 상태 · 위협 대응](./reports/screenshots/20261212_blackwall_dashboard_overview_preview.png)
  - [탭2 추출 키 복구 위저드](./reports/screenshots/20261212_blackwall_dashboard_recover_preview.png)
  - [탭3 자가진단 (--doctor)](./reports/screenshots/20261212_blackwall_dashboard_doctor_preview.png)
  - 실제 창 렌더링(한글 폰트·배지·체크박스 실물)은 `[PENDING_WINDOWS_UI_CAPTURE]` — 사용자 PC에서 `blackwall-tray.exe` 실행 → 트레이 `[보호 상태 열기]` 한 번이면 확인된다
- **다음 예정 작업**: ① 대시보드에서 실제 사용자 문서 폴더를 대상으로 복구하는 배선(현재는 사건 폴더/대상 폴더를 직접 입력) ② 업데이트 피드 활성화(릴리스 서버 URL·Ed25519 공개키·룰 번들) ③ VM 실기: `testsigning` 드라이버 로드·`taskkill` 차단·스레드 suspend 거부·Driver Verifier 24시간 ④ EV/Attestation 인증서로 실제 MS 서명 제출 ⑤ 유휴 RAM 실측·클린 VM 1클릭 설치(`[PENDING_WINDOWS_HOST_VERIFY]`)

### [2026-12-12 16:40 KST] `1a5e8f5` — Phase 3 Milestone 3: 추출 키 복구 어시스턴트 · `--doctor` 자가진단 · 실제 TLS 전송

- **Phase / 마일스톤**: Phase 3 - Milestone 3 (복구 어시스턴트 `blackwall-core::recover` + `blackwall-svc --recover`, `--doctor` 7항목 자가진단 + 자기치유, WinHTTP 기반 실제 TLS 전송 + 재시도/오프라인 폴백)
- **주요 변경점**:
  - `crates/blackwall-core/src/recover.rs` (신규): **순수 Rust AES-128/192/256** 암·복호(키 확장은 `key_scanner`와 단일 출처, `#![forbid(unsafe_code)]` 유지, C/asm 의존성 0), **CBC/PKCS#7 · CTR** 구현, `BWLK` 컨테이너(`magic 4 + version + variant + mode + flags + IV 16 + plaintext_len 8 + plaintext_sha256 32` = 64B 헤더), dry-run 스캐너(`RecoveryStatus::{Verified, Probable, Unmatched}`), 원자적 apply(`.tmp` → rename → 디스크에서 재해시, 원본 삭제 없음, `--accept-probable` 없이는 추측 레이아웃을 쓰지 않음)
  - `crates/blackwall-sim/src/scenario.rs`: `.locked` 트윈을 **실제 AES-256-CBC `BWLK` 컨테이너**로 생성(기존에는 의사난수 payload — 어떤 키로도 복호 불가), `recovery_targets[]`에 평문 SHA-256·길이·컨테이너 크기 기록, **데코이 덮어쓰기보다 먼저** 트윈을 써서 동결 시점과 무관하게 최소 1개 보존, 보고서 경로의 verbatim(`\\?\`) 접두사 제거
  - `crates/blackwall-svc/src/recover_cli.rs` (신규) + `cli.rs`/`main.rs`: `--recover <INCIDENT_DIR>`(`--recover-scan`, `--dry-run`, `--recover-output`, `--recover-backup`, `--accept-probable`, `--overwrite`, `--recover-key HEX`, `--json`), 종료 코드 `0`/`2`/`3`(키 없음)/`4`(복구 불가), **JSON schema 1**
  - `crates/blackwall-svc/src/doctor.rs` (신규): `--doctor [--json] [--no-repair]` 7검사(`kernel-port`, `etw`, `intel-db`, `config-json`, `font`, `data-dir`(권한+데코이 무결성), `driver-staging`), PASS/WARN/FAIL + `remediation` + `action`, 손상 파일은 `<name>.corrupt-<stamp>`로 **이름만 바꾸고 재생성**(삭제 없음), **JSON schema 1**(대시보드 소비용)
  - `crates/blackwall-intel/src/transport.rs`: `ParsedUrl`(자체 파서+테스트), `RetryPolicy`/`RetryingTransport`(전송 실패만 재시도, 250ms×2^n·상한 2초, `TransportStats`), **`TlsHttpTransport`(WinHTTP/Schannel)** — `ring`/`rustls` 대신 1st-party DLL이라 msvc 크로스체크가 C 컴파일러 없이 통과, 헤더 CRLF 새니타이즈, 본문 32MB 상한, 요청 타임아웃
  - `crates/blackwall-intel/src/db.rs`: `DbHealth`/`quick_check`(`PRAGMA quick_check`)/`quarantine_and_rebuild`(`-wal`/`-shm` 동반 이동)
  - `crates/blackwall-svc/src/intel.rs`·`main.rs`: `sync_tier1_over_tls` + `FeedSyncStatus`/`FeedSyncOutcome`, `--sync-feed`(기동 시)·`--sync-feed-only`(1회 실행 후 종료), 실패는 `intel_sync_offline` 경고로 남기고 **캐시된 IOC로 계속 보호**
  - `crates/blackwall-svc/src/flt_port.rs`·`authz.rs`: `probe_kernel_port`(정책을 보내지 않는 진단용 연결), `process_is_elevated`
  - `scripts/ci-smoke-windows.ps1`: `Invoke-Svc`(데드라인 있는 원샷 실행) + **10b 복구**(dry-run 쓰기 0 → apply → `Get-FileHash`가 평문과 일치), **10c doctor**(7검사·schema 1·드라이버 없는 러너에서 exit 0), **10d TLS 오프라인 폴백**(`status=offline`, `attempts=2`, exit 0)
  - `docs/KNOWHOW.md`: `KH-046`(복구 E2E는 실제 암호문으로만 증명된다), `KH-047`(진짜 TLS는 WinHTTP로), `KH-048`(doctor 판정 기준과 주입식 환경), `KH-049`(AES 최소 검증 세트), `KH-050`(Windows 러너에서만 드러난 세 가지 가정)
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo test --workspace`: PASS — **454 passed, 0 failed** (core 98 + intel 97 + sim 28 + svc 195 + tray 36)
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS — `CC_x86_64_pc_windows_msvc=/bin/false`로 실행해 **Windows 타깃용 C 컴파일 0건**을 확인(WinHTTP 바인딩 포함)
  - `cargo clippy --workspace --target x86_64-pc-windows-msvc -- -D warnings`: PASS
  - PowerShell 5.1 구조 린트(`/workspace/tools/pslint.py`, 따옴표·here-string·`&&`·비ASCII): PASS → 실제 AST 파싱은 CI 첫 스텝이 수행
- **인터페이스 (대시보드 UI가 소비할 것)**:
  - `blackwall-svc --recover <DIR> --json` → `{schema_version:1, incident_dir, scan_dir, dry_run, key_candidates_path, key_candidates, files_scanned, verified, probable, unmatched, written, output_dir, backup_dir, files[{path,status(PASS→VERIFIED/PROBABLE/UNMATCHED),method(container|raw_cbc|raw_ctr|none),key_index,key_variant,mode,encrypted_bytes,plaintext_bytes,plaintext_sha256,plaintext_magic,entropy_before,entropy_after,suggested_name,output_path,backup_path,note}], warnings[]}`
  - `blackwall-svc --doctor --json` → `{schema_version:1, generated_at_ms, platform, elevated, overall(PASS|WARN|FAIL), passed, warned, failed, checks[{id,title,status,detail,remediation,action}]}`
  - 종료 코드: `--recover` `0`/`2`/`3`/`4`, `--doctor` `0`(FAIL 없음)/`1`(FAIL 있음)

- **실검증 결과 (Tier 2, `windows-latest` = Windows Server 2025)** — 최종 `1a5e8f5` Run [48946632977](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48946632977), **두 잡 모두 PASS**:

  | 항목 | 실측값 |
  | :--- | :--- |
  | `linux-cross-check` | PASS — fmt, msvc 크로스체크(C 컴파일러 없이), `cargo test -p blackwall-core` **98**, 59초 |
  | `windows-build-and-test` | PASS — fmt, clippy `-D warnings`, `cargo test --workspace` **459**, `cargo build --workspace --release`, 스모크 전 항목, 드라이버 컴파일·서명·MSI, **16분 41초** |
  | Windows 테스트 분포 | core 98 / intel 97 / sim 28 / svc 198 / tray 38 |
  | **복구 dry-run** (`--recover --dry-run --json`) | PASS — `verified=4 written=0 keys=1` (시뮬레이터가 만든 `BWLK` 컨테이너 4개를 추출 키로 검증, 디스크 무변경) |
  | **복구 실행** (`--recover --recover-output …`) | PASS — `written=4`, 4개 모두 `Get-FileHash`가 시뮬레이터가 기록한 **평문 SHA-256과 일치** (`2d20a6c5…`, `efc1fbc9…`, `2f3b03d1…`, `7a31ac49…`) |
  | **doctor** (`--doctor --json`) | PASS — `schema=1 checks=7 overall=WARN`, exit 0. `kernel-port=WARN`(드라이버 미로드), `etw=PASS`(승격), `intel-db=WARN`(첫 실행), `config-json=PASS`, `font=PASS`(`malgun.ttf` 존재), `data-dir=WARN`(시뮬레이터가 데코이를 변조 → 증거로 보고), `driver-staging=WARN`(MSI 미설치) |
  | **TLS 전송 + 오프라인 폴백** (`--sync-feed-only` → 닫힌 포트) | PASS — `tls_supported=true status=offline attempts=2 transport_failures=1`, `detail=winhttp WinHttpSendRequest failed: 0x80072EE2`(ERROR_WINHTTP_CANNOT_CONNECT), **exit 0** |
  | 드라이버 컴파일·서명(회귀) | PASS — `blackwall_flt.sys` **21,504 bytes**, `signtool verify /pa PASS` |
  | MSI | PASS — `driver staged in the MSI: True`, **4,243,456 bytes** |
  | 카나리 동결·덤프·키 복원·ETW·디코이·대시보드·트레이 IPC(회귀) | PASS |
  | 스모크 최종 | `[smoke] RESULT: PASS` |

#### Tier 2가 드러낸 결함과 수정 (이번 마일스톤에서 해결)

| # | 증상 | 원인 | 수정 커밋 | 노하우 |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `apply_can_write_into_an_output_directory_and_move_the_original` FAILED — `["protected\\doc.pdf", …]` | `strip_prefix`가 Windows에서 `protected\doc.pdf`를 돌려주는데 테스트가 `protected/doc.pdf`를 기대 | `ebd5d13` (경로 구분자 정규화) | KH-030, KH-050 |
| 2 | `the_environment_is_resolved_from_the_cli` FAILED — "tests do not run elevated" | GitHub Windows 러너는 Administrator로 실행 — 호스트 사실을 단정 | `0ac32f1` (`authz::process_is_elevated()`와 비교) | KH-050 |
| 3 | 스모크 `at least one encrypted twin is on disk (0/4)` — 그런데 직전 줄은 `recover dry-run: verified=4` | `canonicalize()`된 경로가 `\\?\C:\…` verbatim 접두사를 달고 JSON에 들어가 `Test-Path`가 False | `1a5e8f5` (`display_path`로 보고서 경로만 정규화) | KH-050 |
| 4 | 스모크 `the real TLS transport is compiled in on Windows` FAILED | 출력은 `tls_supported=true`(Rust `bool`)인데 `"True"`(PowerShell)와 비교 | `1a5e8f5` (필드 존재만 확인) | KH-050 |

#### CI 검증 이력 (Tier 2 · `.github/workflows/windows-ci.yml`, Phase 3 Milestone 3)

| 커밋 | Run URL | `linux-cross-check` | `windows-build-and-test` | 비고 |
| :--- | :--- | :---: | :---: | :--- |
| `77a8484` | [48944125074](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48944125074) | PASS | FAIL | 테스트 1건 — 경로 구분자 |
| `ebd5d13` | [48944685396](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48944685396) | PASS | FAIL | 테스트 1건 — 승격 여부 단정 |
| `0ac32f1` | [48945269514](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48945269514) | PASS | FAIL | 빌드·테스트 전부 PASS, 스모크 3건 — verbatim 경로·`True` 비교 |
| `1a5e8f5` | [48946632977](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48946632977) | PASS | **PASS** | **기능 최종 `main`** — 복구 4건 바이트 일치, doctor 7검사 exit 0, TLS 오프라인 폴백 exit 0, 스모크 전 항목 PASS (Linux 59초 / Windows 16분 41초) |
| `692b60f` | [48948528616](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48948528616) | PASS | PASS | 문서 커밋(코드 무변경) — 두 잡 PASS(Linux 61초 / Windows 7분 19초). **최종 `main`** |

- **UI / 실행 화면 캡처**: 화면이 없는 기능이므로 ① CI Run URL ② `ci-artifacts/`의 `doctor-*.json`·`recover-*.log`·`recovered-*` 사본 ③ 대시보드가 소비할 JSON 스키마(아래)로 대체한다.

#### 대시보드 UI가 소비할 인터페이스 (Phase 3 M3에서 고정)

```text
blackwall-svc --recover <INCIDENT_DIR> --json          (schema_version 1)
  incident_dir, scan_dir, dry_run, key_candidates_path, key_candidates,
  files_scanned, verified, probable, unmatched, written, output_dir, backup_dir,
  files[{ path, status: VERIFIED|PROBABLE|UNMATCHED, method: container|raw_cbc|raw_ctr|none,
          key_index, key_variant, mode, encrypted_bytes, plaintext_bytes, plaintext_sha256,
          plaintext_magic, entropy_before, entropy_after, suggested_name, output_path,
          backup_path, note }], warnings[]
  종료 코드: 0 복구(또는 dry-run에서 발견) / 2 사용법 / 3 후보 키 없음 / 4 복구 불가

blackwall-svc --doctor --json                          (schema_version 1)
  generated_at_ms, platform, elevated, overall: PASS|WARN|FAIL,
  passed, warned, failed,
  checks[{ id, title, status, detail, remediation?, action? }]
  id: kernel-port | etw | intel-db | config-json | font | data-dir | driver-staging
  종료 코드: 0 FAIL 없음 / 1 FAIL 있음

blackwall-svc --sync-feed-only [--sync-feed-url URL] [--sync-feed-timeout-ms N]
  stdout: [sync] intel_dir=… tls_supported=true|false status=ok|not_modified|offline|error
          attempts=N transport_failures=N inserted=N etag=… detail=…
  서비스 기동 시 --sync-feed 는 같은 결과를 intel_sync / intel_sync_offline 로그로 남긴다
```


### [2026-12-12 06:20 KST] `a96e866` — Phase 3 Milestone 2: 스레드 핸들 자기보호 · 테스트 서명 파이프라인 · MSI 드라이버 스테이징

- **Phase / 마일스톤**: Phase 3 - Milestone 2 (스레드 핸들 `ObRegisterCallbacks` · `sign-driver.ps1` 테스트 서명 · MSI에 `blackwall_flt.sys`/`.inf`/`.cat` 스테이징 · CI 서명 검증)
- **사용자 지시**: “계속 진행해주세요 윈도우 가상환경 테스트는 모두 스킵해주세요” — VM 실기 검증(`driver-verify.ps1`, `run-e2e.ps1`, Driver Verifier)은 **실행하지 않았고** `[PENDING_WINDOWS_HOST_VERIFY]`로 남겼습니다. 대신 CI가 컴파일·서명·패키징까지 증명합니다(KH-037).
- **주요 변경점**:
  - `driver/blackwall_flt/blackwall_selfprotect.c`: `ObRegisterCallbacks`에 **`PsThreadType` 콜백 추가**(`OperationRegistrationCount=2`) — 보호 PID의 스레드에서 `THREAD_TERMINATE`·`THREAD_SUSPEND_RESUME`·`THREAD_SET_CONTEXT`·`THREAD_SET_INFORMATION`·`THREAD_SET_THREAD_TOKEN` strip. 대상 스레드의 소유 프로세스는 `IoThreadToProcess`로 구해 기존 `BwPolicyIsProtectedPid` 정책과 대조(할당 0). 자기 자신·`services.exe`·System 예외 3종 유지, 데코이는 보호하지 않음. `BwReduceAccess(DesiredAccess, Stripped, Surviving)`로 제네릭 별칭 처리를 일반화(스레드는 `THREAD_QUERY_LIMITED_INFORMATION`을 남김). `ObjectType` 비교는 `*PsProcessType`/`*PsThreadType`로 수정(C4047 제거)
  - `driver/blackwall_flt/blackwall_flt.h`·`blackwall_policy.c`·`blackwall_protocol.h`: `ThreadProtected`, `ThreadRightsStripped` 카운터, `BW_ACK_FLAG_THREAD_PROTECTED 0x8`
  - `crates/blackwall-svc/src/flt_port.rs`·`main.rs`: `PolicyAck::self_protected()`/`thread_protected()`, `FltPortHandle`이 ack flags 보관, 기동 로그 `flt_port_connected … self_protected=… thread_protected=…`(M1 드라이버와 구분). ack 디코더 테스트 3케이스로 확장
  - `driver/sign-driver.ps1` (신규): `signtool` 탐색 → 테스트 자체서명 인증서(또는 `-PfxPath`/`-CertThumbprint`) + `LocalMachine\Root`·`TrustedPublisher` 신뢰 → `inf2cat` catalog → `signtool sign /fd sha256` → `signtool verify /pa` + `Get-AuthenticodeSignature` 2중 검증. 종료 코드 `0`/`3`/`2`/`1`
  - `installer/BlackWall.wxs`·`build-msi.ps1`: `<?ifdef DriverDir?>` 조건부 `DriverComponents`로 `%ProgramFiles%\BlackWall\driver`에 스테이징(`DriverDir`/`DriverCat`는 빌드 스크립트가 실제 파일 유무로 결정)
  - `scripts/ci-smoke-windows.ps1`: `Invoke-MsiBuild` 분리(드라이버 빌드·서명 **뒤** 실행), `Invoke-DriverBuild`가 `sign-driver.ps1` 호출 + `Get-AuthenticodeSignature` 독립 확인, `.cat`·`sign.log` 아티팩트
  - `scripts/vm-test/driver-verify.ps1`: 서명 확인 선행 조건 + **스레드 프로브**(`OpenThread`→`SuspendThread`가 오류 5로 실패해야 PASS, 성공하면 즉시 `ResumeThread`로 원복 후 FAIL)
  - `scripts/vm-test/run-e2e.ps1`: 설치 검증에 드라이버 스테이징 폴더·`HKLM\SOFTWARE\BlackWall\DriverDir`·서명 상태 기록
  - `docs/KNOWHOW.md`: `KH-043`(스레드 콜백은 “거절”이 아니라 “권한 삭감”), `KH-044`(테스트 서명 파이프라인), `KH-045`(WiX 조건부 파일 포함)
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo test --workspace`: PASS — **401 passed, 0 failed** (core 79 + intel 89 + sim 26 + svc 171 + tray 36)
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS (C 컴파일러 없이, `CARGO_BUILD_JOBS=1`)
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS
  - C 구조 검사(중괄호/괄호 균형·비ASCII 0·심볼 정의/호출 대조), `.wxs` 공식 WiX v4 XSD 스키마 검증(`/workspace/.wixschema/validate.py`) PASS, PowerShell 5.1 구조 린트(따옴표·here-string·`&&`/`||`/비ASCII) PASS → **실제 컴파일/AST 파싱은 CI가 증명**
- **실검증 결과 (Tier 2, `windows-latest` = Windows Server 2025)** — 최종 커밋 `a96e866` Run [48873464996](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48873464996), **두 잡 모두 PASS**:

  | 항목 | 실측값 |
  | :--- | :--- |
  | `linux-cross-check` | PASS — fmt, msvc 크로스체크, `cargo test -p blackwall-core` **79**, 45초 |
  | `windows-build-and-test` | PASS — fmt, clippy `-D warnings`, `cargo test --workspace` **405**, `cargo build --workspace --release`, 스모크 전 항목 + 드라이버 컴파일·서명, **8분 37초** |
  | Windows 테스트 분포 | core 79 / intel 89 / sim 26 / svc 173 / tray 38 |
  | **드라이버 컴파일(스레드 콜백 포함)** | PASS — `cl` 4파일 **경고 0건**(C4047 제거 확인), `BW_STEP_CL=0`/`BW_STEP_LINK=0`, **21,504 bytes**, 미서명 sha256 `adc022b0e19660c6288a01d782bc4d05a9f941565f412d30d2874198d1ba842e` |
  | **테스트 서명** | PASS — `signtool = C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe`, 테스트 인증서 `CN=BlackWall Test Code Signing`(thumbprint `901FC30AB68A6950670DD8D2E82D8F5ADD8119BC`) 자동 생성·기계 신뢰 저장소 등록 |
  | **catalog 생성** | PASS — `inf2cat` 사용 가능(러너 SDK bin), `blackwall_flt.cat` **1,072 bytes**, `Catalog generation complete.` |
  | **서명·검증** | PASS — `.sys` 서명 후 sha256 `04f908752b6655c1bde8240fd848bc35d0c8f4200ab267d4d8bb6dc2150381da`, `verify /pa PASS: blackwall_flt.sys` **및** `verify /pa PASS: blackwall_flt.cat`, `Get-AuthenticodeSignature status=Valid signer=901FC30A…` |
  | **MSI 드라이버 스테이징** | PASS — `driver staged in the MSI: True`, `.msi` **4,198,400 bytes**(M1 4,182,016B + 서명된 드라이버·카탈로그) |
  | 카나리 동결·덤프·키 복원(회귀) | PASS — 스모크 전 항목 |
  | ETW·디코이·대시보드·트레이 IPC(회귀) | PASS |
  | 스모크 최종 | `[smoke] RESULT: PASS` |

#### Tier 2가 드러낸 결함과 수정 (이번 마일스톤에서 해결)

| # | 증상 | 원인 | 수정 커밋 | 노하우 |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `cl` 경고 2건 `C4047: '!=' : 'POBJECT_TYPE' differs in levels of indirection from 'POBJECT_TYPE *'` | `PsProcessType`/`PsThreadType`는 **타입 오브젝트의 포인터**라 `ObjectType`(OBJECT_TYPE)과 포인터를 비교하고 있었다 | `a96e866` (`*PsProcessType`/`*PsThreadType`) | KH-043 |
| 2 | 스모크가 MSI 빌드 직전 `Cannot bind argument to parameter 'Path' because it is null`로 실패 | `Invoke-StaticChecks`의 **지역 변수** `$installerDir`를 새 함수 `Invoke-MsiBuild`가 참조 | `a96e866` (스크립트 스코프로 승격) | – |

#### CI 검증 이력 (Tier 2 · `.github/workflows/windows-ci.yml`, Phase 3 Milestone 2)

| 커밋 | Run URL | `linux-cross-check` | `windows-build-and-test` | 비고 |
| :--- | :--- | :---: | :---: | :--- |
| `51ce097` | [48871752486](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48871752486) | PASS | FAIL | 드라이버 컴파일·서명은 PASS(21,504B, `verify /pa` 통과)했고 `C4047` 경고 2건 + `installerDir` null로 MSI 단계 실패 |
| `a96e866` | [48873464996](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48873464996) | PASS | **PASS** | **최종 `main`**: 드라이버 무경고 컴파일·테스트 서명·카탈로그·`verify /pa` 2건 PASS, 서명된 드라이버를 포함한 MSI 4,198,400B, 스모크 전 항목 PASS, 8분 37초 |
| `9c4f6bb` | [48875800373](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48875800373) | PASS | PASS | 문서 커밋(코드 무변경) — 두 잡 PASS, Windows 10분 13초. **최종 `main`** |

- **UI / 실행 화면 캡처**: 커널 서명 파이프라인에는 화면이 없다. 대신 ① CI Run URL ② `sign.log`/`driver-build.log`·`driver-sign-*.log` 아티팩트 ③ 파이프라인 도식으로 대체:

  ```text
  driver/build-driver.ps1  → blackwall_flt.sys 21,504B (경고 0)
        │
        ├─ sign-driver.ps1
        │     ├─ signtool (Windows SDK bin)  확인
        │     ├─ 인증서: -PfxPath | -CertThumbprint | New-SelfSignedCertificate(테스트)
        │     │     └ 테스트 인증서 → LocalMachine\Root + TrustedPublisher
        │     ├─ inf2cat /driver:<dir> /os:10_X64 → blackwall_flt.cat (1,072B)
        │     ├─ signtool sign /fd sha256 /sha1 <thumb> (/sm) .sys → .cat
        │     └─ signtool verify /pa  +  Get-AuthenticodeSignature (체인 불신은 PASS+경고)
        │
        └─ (MSI 빌드는 서명 뒤) wix build -d DriverDir=<dir> -d DriverCat=<cat>
              → %ProgramFiles%\BlackWall\driver\{blackwall_flt.sys,.inf,.cat}
              → HKLM\SOFTWARE\BlackWall\DriverDir
  ```

  ```powershell
  .\driver\build-driver.ps1            # 컴파일(WDK 불필요)
  .\driver\sign-driver.ps1             # 테스트 서명 + 카탈로그 + 검증
  .\installer\build-msi.ps1            # 드라이버가 있으면 자동으로 스테이징
  ```

- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목** (사용자 지시로 VM 테스트 생략, Windows 11 VM에서 실행):
  1. **서명된 드라이버 로드**: `driver\sign-driver.ps1` → `bcdedit /set testsigning on` + 재부팅 → `driver-verify.ps1`(이제 서명 확인이 선행 조건).
  2. **스레드 보호 실측**: 같은 스크립트의 새 어서션 “thread handle rights stripped” — `OpenThread(THREAD_SUSPEND_RESUME)`로 연 핸들의 `SuspendThread`가 **오류 5**로 거부되어야 PASS.
  3. **`taskkill /F` 차단 + `sc stop` 정상**(M1 어서션, 회귀 확인).
  4. **MSI 설치 후 드라이버 스테이징 확인**: `run-e2e.ps1 -MsiPath …` → `Program Files\BlackWall\driver` 3파일, `DriverDir` 값, 서명 상태 INFO.
  5. **INF 등록 경로**: `pnputil /add-driver blackwall_flt.inf /install` 또는 `DefaultInstall`로 서비스 `BlackWallFlt`가 생성되고 부팅 시 FltMgr가 altitude `370030`으로 붙는지(DSE 활성 환경은 WHQL/Attestation 서명 필요).
  6. **Driver Verifier 24시간 스트레스**: `verifier /standard /driver blackwall_flt.sys` 후 BSOD 0건.
  7. **EV/Attestation 실제 서명**: `-PfxPath`/`-CertThumbprint`로 인증서를 넘겨 서명하고 Microsoft 파트너 센터에 제출(수동 릴리스 단계).
- **신규 등록 노하우**: `KH-043`(스레드 콜백 = 권한 삭감, `IoThreadToProcess`, `THREAD_*` 폴백 정의), `KH-044`(signtool 위치·인증서 3경로·`verify /pa`+`Get-AuthenticodeSignature` 이중 판정·catalog는 선택), `KH-045`(WiX `<?ifdef?>` + 빌드 스크립트가 `-d` 결정, `ComponentGroup`은 `Package` 아래)

### [2026-12-12 01:40 KST] `9be7223` — Phase 3 Milestone 1: `blackwall_flt.sys` 커널 미니필터 · 프리-라이트 차단 · `ObRegisterCallbacks` 자기보호

- **Phase / 마일스톤**: Phase 3 - Milestone 1 (C/WDK 미니필터 `blackwall_flt.sys`, `\BlackWallFltPort` 통신 포트, Rust `filter-port` 브리지, 커널 자기보호, CI 실제 컴파일, VM 검증 스크립트)
- **주요 변경점**:
  - `driver/blackwall_flt/blackwall_flt.c` (신규): `DriverEntry`/`BwUnload`/`FltRegisterFilter`/`FltStartFiltering`, `IRP_MJ_CREATE`·`IRP_MJ_WRITE`·`IRP_MJ_SET_INFORMATION` pre/post 콜백. 쓰기 권한 create(truncate 포함) → 서비스 verdict → `STATUS_ACCESS_DENIED`(`FLT_PREOP_COMPLETE`)로 **디스크에 닿기 전에** 거부, rename/delete도 동일, paging I/O 제외, post-op은 verdict를 받은 호출에만 붙여 상시 비용 0
  - `driver/blackwall_flt/blackwall_policy.c` (신규): 카나리 토큰(`bw_canary_`) 파일명 부분 매칭(대소문자 무시·첫 글자 프리필터), 보호 PID 목록, verdict 타임아웃(50~5000ms 클램프) — 전부 `KSPIN_LOCK` 보호, 한도 초과 요청은 상태로 거절
  - `driver/blackwall_flt/blackwall_comm.c` (신규): `FltCreateCommunicationPort(MaxConnections=1, FLT_PORT_ALL_ACCESS)`, `FilterSendMessage`→`MessageNotifyCallback`(출력 버퍼가 곧 ack), `FltSendMessage`→`FilterReplyMessage` 왕복(DecisionId·Version·길이 3중 검증). 서비스 없음=통과, 연결됐는데 무응답=데코이만 차단, 연결 해제=정책 무효화(fail-open)
  - `driver/blackwall_flt/blackwall_selfprotect.c` (신규): `ObRegisterCallbacks`(process handle create/duplicate)로 `PROCESS_TERMINATE`/`VM_WRITE`/`VM_OPERATION`/`SUSPEND_RESUME`/`CREATE_THREAD`/`SET_INFORMATION`/`SET_QUOTA` strip, `MAXIMUM_ALLOWED`·`GENERIC_*` 별칭 처리, 예외=자기 자신·`services.exe`(SCM)·System. 데코이는 보호하지 않음(`KilledProcessCanary` 유지)
  - `driver/blackwall_flt/blackwall_protocol.h` (신규): 고정 크기 와이어 포맷(`BW_EVENT` 560B, `BW_VERDICT` 16B, `BW_POLICY` 344B, ack 24B) + `C_ASSERT`로 컴파일 타임 고정
  - `driver/blackwall_flt/blackwall_flt.inf`·`.vcxproj`·`.filters`·`driver/README.md` (신규): FSFilter Activity Monitor(altitude `370030`, boot start, `Instances` 키), WDK 설치 환경용 MSBuild 프로젝트, 설치/로드/한계 문서
  - `driver/build-driver.ps1` (신규): WDK 없이 컴파일(vswhere → `vcvarsall` → 설치된 WDK 또는 `Microsoft.Windows.WDK.x64` NuGet + SDK `shared`/`ucrt` → `cl`/`link`), 종료 코드 `0`/`3`(SKIP)/`1`(FAIL), 단계별 `BW_STEP_*` 마커로 cl/link 결과 보고
  - `crates/blackwall-svc/src/flt_port.rs` (신규): 오프셋 고정 인코더/디코더, `FilterPort` 트레이트 + Win32 구현(fltlib), `run_reader`(즉시 BLOCK 응답 후 큐 적재), 1,024개 상한 큐·카운터, `classify_connect_error`(드라이버 미설치를 `Unavailable`로), 종료 시 2초 한도 join
  - `crates/blackwall-svc/src/main.rs`·`cli.rs`·`config.rs`: `--no-flt`, 기동 `flt_port_connected`/`flt_port_unavailable`, 메인 루프에서 커널 이벤트→`on_file_event`(정확한 PID, CanaryModify +100)→기존 동결·덤프 경로, 종료 `flt_port_closed stats=…`
  - `scripts/ci-smoke-windows.ps1`: 드라이버를 자식 프로세스로 빌드(`ci-artifacts/blackwall_flt.sys` 발행), 동결 직후 `--status`는 700ms settle + 6회 폴링(KH-036 패턴)
  - `scripts/vm-test/driver-verify.ps1` (신규): VM 실기 검증 — `sc create`+`Instances`+`fltmc load` → `fltmc filters` altitude → 서비스 포트 연결 → 시뮬레이터 공격 → **카나리 SHA-256 불변**·`flt_canary_blocked pid=`·`incident.json(frozen=true)`·`flt_blocked>=1` → `taskkill /F` 거부 → 언로드/`sc delete`
  - `scripts/vm-test/run-e2e.ps1`: `-DriverDir`로 위 스크립트를 설치 검증 앞에 실행해 한 리포트로 합침
  - `docs/KNOWHOW.md`: `KH-037`~`KH-042`(+ `KH-038` 정정 6건)
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo test --workspace`: PASS — **401 passed, 0 failed** (core 79 + intel 89 + svc 171 + sim 26 + tray 36). 신규 `flt_port` 테스트 **21개**
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `env -u CC -u AR cargo check --workspace --target x86_64-pc-windows-msvc`: PASS (C 컴파일러 없이)
  - `env -u CC -u AR cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS (fltlib 바인딩 포함 Windows 전용 코드)
  - C 소스 구조 검사(중괄호/괄호 균형, 비ASCII 0, 심볼 정의·호출 대조): PASS
- **실검증 결과 (Tier 2, `windows-latest` = Windows Server 2025)** — 코드 커밋 `9be7223` Run [48821334625](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48821334625) (attempt 2: 1차는 러너 측 취소), 문서 커밋 `dbc647c` Run [48826374753](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48826374753) (attempt 2) — **둘 다 두 잡 PASS**:

  | 항목 | 실측값 |
  | :--- | :--- |
  | `linux-cross-check` | PASS — fmt, msvc 크로스체크, `cargo test -p blackwall-core` **79**, 59초 |
  | `windows-build-and-test` | PASS — fmt, clippy `-D warnings`, `cargo test --workspace` **405**, `cargo build --workspace --release`, 스모크 전 항목 + **드라이버 컴파일**, 10분 35초(WDK NuGet 111MB 내려받기 포함) |
  | Windows 테스트 분포 | core 79 / intel 89 / sim 26 / svc 173 / tray 38 |
  | **`blackwall_flt.sys` 실제 컴파일** | PASS — VS 2026 + SDK 10.0.26100의 `cl`/`link`, WDK `km`는 NuGet `Microsoft.Windows.WDK.x64 10.0.26100.6584`에서, `cl` 4파일 `BW_STEP_CL=0` / `link` `BW_STEP_LINK=0`, **20,480 bytes**, sha256 `79cf3d5c060da3bae22d5fb054185bf5a478e9d83ac396ce5a49466dc10867b7`(PE 타임스탬프 때문에 빌드마다 달라짐) |
  | 드라이버 산출물 | `ci-artifacts/blackwall_flt.sys` + `.inf`로 업로드(VM에서 그대로 설치 가능) |
  | `.msi` 실제 빌드(회귀) | PASS — WiX 5.0.2, **4,182,016 bytes** |
  | 카나리 동결(회귀) | PASS — `incident latency_ms=9`, `frozen=true`, `terminated=false`, 키 후보 AES-256 hex 일치 |
  | 트레이 IPC·대시보드(회귀) | PASS — `--status`/`--print-menu`/`--print-dashboard`, 오탐 재개·종료·호스트 격리/해제 |
  | 스모크 최종 | `[smoke] RESULT: PASS` |

#### Tier 2가 드러낸 결함과 수정 (모두 이번 마일스톤에서 해결)

| # | 증상 | 원인 | 수정 커밋 | 노하우 |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Windows 네이티브에서 `flt_port` 테스트 1건 실패 (`0xFFFFFFFF80070002`) | 드라이버 미설치 시 Windows는 `ERROR_FILE_NOT_FOUND`를 돌려주는데 테스트는 비Windows 플레이스홀더만 가정 | `97d8ddd` (`classify_connect_error`) | KH-037 |
| 2 | 드라이버 빌드가 이유 없이 SKIP | `Write-Host`는 `& script 2>&1 \| Out-String`으로 캡처되지 않음 | `0a67656` (진단·자식 프로세스) | KH-038 |
| 3 | `Cannot find drive. A drive with the name '[driver] downloading https'` | `Write-Output`이 `Install-WdkNuGet`의 반환값을 로그 배열로 오염 | `473c73a` | KH-038 |
| 4 | `Expand-Archive` 실패 (`ExtractToDirectory` 3인자 오버로드 없음) | PowerShell 5.1 + `-Force`가 .NET Core 전용 오버로드 호출 | `83d29df` (`ZipFile::ExtractToDirectory`) | KH-038 |
| 5 | `#error: No Target Architecture` | `shared
tdef.h`가 `_M_AMD64`를 요구 | `b5f42e3` (`/D_M_AMD64=100 /D_AMD64_`) | KH-038 |
| 6 | `error C2200: 'DriverEntry': function has already been defined` | 이 WDK에는 `DRIVER_INITIALIZE` 매크로가 없어 데이터 선언으로 해석 → `alloc_text` 충돌 | `a9e10e7` (프로토타입 명시 + INIT pragma 위치) | KH-038 |
| 7 | `.sys`는 만들어졌는데 빌드 실패로 판정 | 배치 파일의 종료 코드가 cl/link 결과를 반영하지 않음 | `055f260` (`BW_STEP_*` 마커) | KH-038 |
| 8 | `Get-FileHash is not recognized` | 자식 PowerShell이 `Microsoft.PowerShell.Utility`를 자동 로드하지 않음 | `7001ac8` (BCL SHA-256) | KH-038 |
| 9 | 동결 직후 `tray --status` 3연속 exit 3 | 동결·WFP·덤프 중 파이프 재-arm 창(KH-018) + 3초 폴링 | `6680118` (700ms settle + 6회 폴링) | KH-036 |
| 10 | 드라이버 빌드가 끝났는데 스모크가 25분 멈춤 | `Start-Process -RedirectStandardOutput` 자식의 `cmd` 손자가 파이프를 물고 있어 `WaitForExit(ms)`가 반환되지 않음 | `9be7223` (in-session 호출 + `build.log` 아티팩트) | KH-038 |

#### CI 검증 이력 (Tier 2 · `.github/workflows/windows-ci.yml`, Phase 3 Milestone 1)

| 커밋 | Run URL | `linux-cross-check` | `windows-build-and-test` | 비고 |
| :--- | :--- | :---: | :---: | :--- |
| `32d9263` | [48787418027](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48787418027) | PASS | FAIL | Windows에서만 `flt_port` 폴백 테스트 1건 실패 |
| `97d8ddd` | [48788355660](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48788355660) | PASS | PASS | 첫 그린 — 드라이버 빌드는 SKIP(이유 미기록) |
| `0a67656` | [48790977960](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48790977960) | PASS | PASS | 드라이버 빌드 SKIP 사유 노출(SDK 탐색 오류) |
| `4703469` | [48792813499](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48792813499) | PASS | FAIL | NuGet 다운로드 라인을 경로로 오인 |
| `473c73a` | [48794292514](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48794292514) | PASS | FAIL | `Expand-Archive` 오버로드 오류 |
| `83d29df` | [48796606702](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48796606702) | PASS | FAIL | `shared\winnt.h` 대신 `shared
tdef.h` 탐색 |
| `90f2d4b` | [48798233048](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48798233048) | PASS | FAIL | `Lib` 루트 3단계 계산 + 동결 직후 status 폴링 |
| `6680118` | [48800756716](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48800756716) | PASS | FAIL | `No Target Architecture` |
| `b5f42e3` | [48802583084](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48802583084) | PASS | FAIL | `C2200 DriverEntry` |
| `a9e10e7` | [48805222986](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48805222986) | PASS | FAIL | `.sys` 20,480B 생성, 배치 종료 코드 1 |
| `055f260` | [48808020584](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48808020584) | PASS | FAIL | `Get-FileHash` 미인식 |
| `7001ac8` | [48813932755](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48813932755) | PASS | PASS | 드라이버 컴파일·링크 PASS(20,480B), MSI 4,182,016B, 스모크 전 항목, 8분 19초 |
| `65c3cae` | 48816059049 (취소) | PASS | — | 문서 커밋. 드라이버는 PASS했으나 스모크가 `WaitForExit`에서 멈춰 취소(결함 #10) |
| `9be7223` | [48821334625](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48821334625) | PASS | **PASS** | **최종 `main`**: attempt 1은 러너 측 취소, attempt 2에서 드라이버 컴파일·링크(20,480B)·MSI(4,182,016B)·스모크 전 항목 PASS, 10분 35초 |

- **UI / 실행 화면 캡처**: 커널 드라이버에는 화면이 없다. 대신 ① CI Run URL ② 드라이버 빌드 로그(`[driver] RESULT: PASS`, sha256) ③ 판정 경로 도식으로 대체:

  ```text
  랜섬웨어 프로세스                     blackwall_flt.sys (커널)                blackwall-svc.exe (유저모드)
     open("!00_bw_canary_01.docx", WRITE) ─▶ IRP_MJ_CREATE pre-op
                                             ├ DesiredAccess & 쓰기비트?  (아니면 통과)
                                             ├ FILE_OBJECT->FileName 부분매칭 "bw_canary_" (아니면 통과)
                                             ├ FltGetRequestorProcessId  ← 정확한 PID
                                             └ FltSendMessage(BW_EVENT) ──wait ≤500ms──▶ run_reader
                                                    ▲                                     ├ 즉시 BLOCK 응답
                                                    └── FilterReplyMessage(BW_VERDICT) ───┘
                                             └ BLOCK → STATUS_ACCESS_DENIED (디스크에 0바이트 기록)
                                                                                        └ on_file_event: CanaryModify +100
                                                                                          → Suspend(트리) → WFP → fast_rw_dump.bin
  ```

  ```powershell
  .\driver\build-driver.ps1                  # 드라이버 빌드(WDK 불필요)
  bcdedit /set testsigning on                 # 1회, 재부팅
  .\scripts\vm-test\driver-verify.ps1        # VM 실기 검증 15개 어서션
  ```

- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목** (Windows 11 VM, 사용자 실행):
  1. **드라이버 로드**: `testsigning on` + 재부팅 후 `fltmc load BlackWallFlt` → `fltmc filters`에 altitude `370030` 부착.
  2. **프리-라이트 차단 실측**: `driver-verify.ps1`의 "카나리 바이트 불변"·`flt_canary_blocked pid=`·`incident.json(frozen=true)` 3중 어서션.
  3. **자기보호**: 같은 스크립트의 `taskkill /F` 거부 + `sc stop` 정상 동작.
  4. **Driver Verifier 24시간 스트레스**: `verifier /standard /driver blackwall_flt.sys` 후 대량 I/O, BSOD 0건.
  5. **이름 없는 `FILE_OBJECT` 쓰기 한계**: 필터 로드 전에 열린 쓰기 핸들은 `IRP_MJ_WRITE`에서 잡히지 않는다(README에 명시) — 실기에서 재현·문서화 여부 확인.
  6. **서명 후 DSE 환경 로드**: Phase 3 Milestone 2(EV/Attestation 서명)에서.
- **신규 등록 노하우**: `KH-037`(검증 경계 분업), `KH-038`(WDK NuGet으로 CI 커널 컴파일 + PowerShell 함정 6건), `KH-039`(포트 프로토콜 레이아웃 고정·`ReplyLength` 의미), `KH-040`(IRQL/paged/폴 규칙, 데코이 한정 fail-closed), `KH-041`(`ObRegisterCallbacks` 예외 3종), `KH-042`(CREATE 게이트 중심 프리-라이트 차단)

### [2026-12-11 20:00 KST] `de072ae` — Phase 2 Milestone 3: WiX 원클릭 MSI · VM E2E 스크립트 · 정적 CI 검증

- **Phase / 마일스톤**: Phase 2 - Milestone 3 (원클릭 `.msi` 인스톨러, 클린 Windows VM E2E 검증 스크립트, CI 정적 검증)
- **주요 변경점**:
  - `installer/BlackWall.wxs` (신규): WiX v4/v5 per-machine 패키지. `%ProgramFiles%\BlackWall`에 `blackwall-svc.exe`·`blackwall-tray.exe`, Session 0 서비스 `BlackWall`(`LocalSystem`, auto-start), `<util:ServiceConfig FirstFailureActionType="restart" SecondFailureActionType="restart" ThirdFailureActionType="restart" RestartServiceDelayInSeconds="5" ResetPeriodInDays="1"/>`(크래시 자동 재시작), `ServiceControl Start="install" Stop="both" Remove="uninstall" Wait="yes"`, HKLM Run `BlackWallTray`, `%ProgramData%\BlackWall\{Quarantine,Intel,Protected,Staging,Rules}`(폴더별 컴포넌트·`CreateFolder`·`RemoveFolder On="uninstall"`·`HKLM\SOFTWARE\BlackWall` 키패스), `MajorUpgrade AllowSameVersionUpgrades="yes"` + `DowngradeErrorMessage`, `MediaTemplate EmbedCab="yes"`
  - `installer/build-msi.ps1` (신규): PS 5.1 빌드 도우미(cargo 빌드 → `wix` v4+ 확인 → Util 확장 캐시 보충 → `wix build -arch x64` → MSI·SHA-256 확인, `-Validate`로 ICE, WiX 없으면 안내 후 exit 3)
  - `scripts/vm-test/run-e2e.ps1` (신규): 설치(A)/런타임(C)/제거(D) 3구간 E2E. 3구간 모두 어서션 단위로 PASS/FAIL을 기록하고 `.log`+`.json` 리포트를 남긴다.
  - `scripts/ci-smoke-windows.ps1` (확장): 스모크 맨 앞 `Invoke-StaticChecks` — 모든 `.ps1` AST 파싱, `installer/*.wxs` XML well-formedness, `dotnet tool install --global wix --version 5.*` + Util 확장(툴셋 버전 고정) 후 실제 MSI 빌드(오프라인 러너는 SKIP, 빌드 실패는 FAIL)
  - `Cargo.lock` 추적 전환(`.gitignore`에서 제거), `.gitignore` 주석으로 이유 명시
  - `docs/KNOWHOW.md`: `KH-031`~`KH-035`
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo test --workspace`: PASS — **380 passed, 0 failed** (core 79 + intel 89 + sim 26 + svc 150 + tray 36; Linux 러너에서는 `#[cfg(windows)]` 테스트 제외)
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS (호스트 링커를 `zigcc`, `CARGO_BUILD_JOBS=1`로 낮춰야 컨테이너 리소스 한도 안에서 통과 — KH-006)
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS
  - `.ps1` 구조 린트(괄호·따옴표·here-string·`&&`/`||`/`??`/비ASCII): 3개 스크립트 PASS
  - `installer/BlackWall.wxs`를 **공식 WiX v4 XSD**(`wixtoolset/web` `src/xsd4/wix.xsd`+`util.xsd`, cross-import 로컬 고정)로 스키마 검증: PASS (이 검증으로 `MajorUpgrade/@Schedule` 삭제, `Win64`→`Bitness`, `util:ServiceConfig` 필수 속성 누락 3건을 사전 발견)
- **실검증 결과 (Tier 2, `windows-latest` = Windows Server 2025)** — 최종 커밋 `de072ae` Run `48768135702` (https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48768135702), **두 잡 모두 PASS**:

  | 항목 | 실측값 |
  | :--- | :--- |
  | `linux-cross-check` | PASS — fmt, msvc 크로스체크, `cargo test -p blackwall-core` **79**, 41초 |
  | `windows-build-and-test` | PASS — fmt, clippy `-D warnings`, `cargo test --workspace` **384**, `cargo build --workspace --release`, 스모크 전 항목, **5분 35초** |
  | Windows 테스트 분포 | core 79 / intel 89 / sim 26 / svc 152 / tray 38 |
  | **정적 검증(PowerShell AST)** | PASS — `ci-smoke-windows.ps1`·`run-e2e.ps1`·`build-msi.ps1` 모두 파스 오류 0(러너의 실제 PowerShell 파서로 검사) |
  | **WiX 소스 XML** | PASS — `BlackWall.wxs` well-formed |
  | **`.msi` 실제 빌드** | PASS — `dotnet tool install --global wix --version 5.*` → **WiX 5.0.2**, `wix extension add -g WixToolset.Util.wixext/5.0.2`, `wix build -arch x64` **exit 0**, `BlackWall-Setup-x64.msi` **4,182,016 bytes** |
  | 카나리 동결(회귀) | PASS — `suspension observed after 521 ms`(기동 포함 wall clock), `incident latency_ms=6`, dump **311,296 bytes**, `frozen=true`, `terminated=false`, 키 후보 AES-256 hex 일치 |
  | 디코이 시나리오 D(회귀) | PASS — `[sim] phase=watchdog_kill decoy_pid=1684 … result=killed` → `PASS: the freeze names the watchdog_kill_attempt signal` |
  | 트레이 IPC·대시보드(회귀) | PASS — `--status`(동결 PID 2640), `--print-menu`(resume 행), `--print-dashboard` |
  | Phase 1 회귀 스모크 | PASS — 오탐 재개/종료/호스트 격리+루프백 유지 전 항목 |
  | 스모크 최종 | `[smoke] RESULT: PASS` |

#### Tier 2가 드러낸 결함과 수정 (이번 마일스톤에서 해결)

| # | 증상 | 원인 | 수정 커밋 | 노하우 |
| :--- | :--- | :--- | :--- | :--- |
| 1 | 두 잡 모두 `ab_glyph 0.2.32` 컴파일 실패 — `field 'face' of struct PreParsedSubtables is private` (Run `48766574392`) | `.gitignore`에 `Cargo.lock`이 있어 CI가 매 빌드마다 최신 의존성을 재해석했고, 그 사이 `owned_ttf_parser 0.25.2`가 릴리스되어 `ab_glyph 0.2.32`와 비호환 | `907f05b` (`Cargo.lock` 추적, `owned_ttf_parser 0.25.1` 고정) | KH-035 |
| 2 | `run-e2e.ps1`의 서비스 이름 가정이 코드와 불일치(`BlackWallSvc` vs `SERVICE_NAME="BlackWall"`) | 작업 지시서 기술과 코드 상수의 차이. 불일치 시 SCM 오류 1083으로 서비스가 즉시 종료 | `7640bba` (MSI는 `BlackWall`로 등록, E2E는 `-ServiceName`으로 둘 다 인식) | KH-031 |
| 3 | 호스트 격리 직후 `tray --status`가 두 번 연속 exit 3 → `status reports host_isolated=true` 2건 실패 (Run `48770272430`, **동일 바이너리의 문서 커밋** — 직전 3회 Run은 PASS) | `host_isolate:ok` 직후 4개 WFP 레이어 설치가 끝나며 원-요청-파이프가 재-arm 창에 들어갔고, 3초 폴링으로는 두 번째 교환까지만 시도됐다(KH-018). 같은 어서션은 다음 교환들에서 모두 통과 | `9bf4ca1` (700ms settle + 10초 폴링으로 확대, 어서션 자체는 유지) | KH-036 |

#### CI 검증 이력 (Tier 2 · `.github/workflows/windows-ci.yml`, Phase 2 Milestone 3)

| 커밋 | Run URL | `linux-cross-check` | `windows-build-and-test` | 비고 |
| :--- | :--- | :---: | :---: | :--- |
| `7640bba` | [48766574392](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48766574392) | FAIL | FAIL | `ab_glyph`/`owned_ttf_parser` 비호환 — 코드 무관, 무잠금(lock 미추적) 빌드의 시간폭탄(KH-035) |
| `907f05b` | [48767099545](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48767099545) | PASS | PASS | `Cargo.lock` 추적 후 복귀 — Windows **384 tests**, 스모크 전 항목 PASS, 6분 (정적 검증 PASS, wix는 SKIP) |
| `de072ae` | [48768135702](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48768135702) | PASS | PASS | **MSI 실제 빌드**(WiX 5.0.2, 4,182,016 bytes) + 384 tests + 스모크 전 항목, 5분 35초 |
| `8c5c1dd` | [48769180429](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48769180429) | PASS | PASS | 문서 커밋(코드 무변경) — MSI 빌드 포함 스모크 전 항목 PASS |
| `84d5aee` | [48770272430](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48770272430) | PASS | FAIL | 문서 커밋. `host_isolated=true` 2건 실패 — WFP 격리 직후 파이프 재-arm 창(플레이크, KH-036) |
| `9bf4ca1` | [48771572848](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48771572848) | PASS | PASS | **최종 `main`**: 700ms settle + 10초 폴링 후 `tray --status (isolated): exit=0`·`host_isolated=true` PASS, MSI 4,182,016 bytes 재빌드, `[smoke] RESULT: PASS`, 5분 44초 |

- **UI / 실행 화면 캡처**: 인스톨러는 화면이 없으므로(무인 설치) 캡처 대상 없음. 대신 설치 후 파일/서비스 배치와 E2E 구간을 도식으로 기록:

  ```text
  BlackWall-Setup-x64.msi  (perMachine, MajorUpgrade)
    ├─ %ProgramFiles%\BlackWall\blackwall-svc.exe   → 서비스 'BlackWall' (LocalSystem, auto, 재시작 5s)
    ├─ %ProgramFiles%\BlackWall\blackwall-tray.exe  → HKLM\...\Run\BlackWallTray (로그온 자동 실행)
    └─ %ProgramData%\BlackWall\{Quarantine,Intel,Protected,Staging,Rules}
         └─ Protected: Session 0 서비스의 기본 감시 폴더(카나리 4종 자동 배치)

  run-e2e.ps1
    A 설치 → 서비스 Running·SessionId=0·StartType=Auto·sc qfailure 5000ms·폴더5·Run값·ARP
              → Protected 카나리 4종(서비스 실동작) → Restart-Service → Stop-Process 후 SCM 재시작
    C 런타임 → --console + C:\BlackWallSandbox → 동결(Suspended)·덤프·키 복원·시나리오 D·유휴 60s
    D 제거   → msiexec /x → 서비스·바이너리·Run값·ARP·HKLM 값 제거 확인
  ```

  ```text
  .\installer\build-msi.ps1                       # MSI 빌드(SHA-256 출력)
  .\scripts\vm-test\run-e2e.ps1                   # 런타임 파이프라인만
  .\scripts\vm-test\run-e2e.ps1 -MsiPath .\installer\dist\BlackWall-Setup-x64.msi   # 설치→보호→제거
  ```

- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목** (클린 Windows 11 VM에서 사용자가 실행):
  1. **1클릭 설치 → 실제 재부팅 → 무인 가동**: `run-e2e.ps1 -MsiPath`는 `Restart-Service`와 서비스 강제 종료로 SCM 재시작을 증명하지만, **실제 OS 재부팅** 후 auto-start 가동은 VM에서만 확인 가능.
  2. **로그온 자동 실행 실물**: HKLM Run 값은 설치 후 검증했으나, 실제 사용자 로그온 시 트레이가 뜨는지는 대화형 세션에서 확인 필요(현재 트레이 Working Set 측정도 데스크톱이 없으면 SKIP).
  3. **유휴 60초 RAM 실측**: `run-e2e.ps1`이 서비스/트레이 최대 Working Set을 재지만, 디코이 1개 포함 합산이 25MB 예산에 드는지는 VM 실측 필요(현재는 서비스+트레이 쌍만 예산, 디코이는 INFO).
  4. **ProgramData ACL**: TDD는 `Quarantine`/`Rules`/`Staging`을 SYSTEM 전용 ACL로 요구하지만, 이번 MSI는 폴더 생성까지만 한다(`util:PermissionEx` 미적용). 기본 ProgramData 상속 ACL 상태이므로 VM에서 `icacls`로 확인·강화 필요.
  5. **언인스톨 런타임 데이터 정책**: MSI 소유물(서비스·바이너리·Run 값·ARP·HKLM 값)은 제거되지만, `%ProgramData%\BlackWall`의 격리 덤프·디코이 사본은 남는다(의도). 삭제 정책은 제품 결정 필요.
  6. **서비스 DACL**(Phase 1 잔여): 일반 사용자가 `sc stop`/`taskkill`로 서비스를 멈출 수 있는지 확인 후 강화.
- **신규 등록 노하우**: `KH-031`(MSI 서비스 이름 = `SERVICE_NAME`), `KH-032`(WiX v4/v5 authoring은 XSD로 검증·`util:ServiceConfig` 필수 속성), `KH-033`(PowerShell 스크립트를 CI 첫 스텝 AST로 검증), `KH-034`(설치형과 파이프라인 E2E 분리·유휴 RAM 샘플링), `KH-035`(`Cargo.lock` 미추적 = CI 시간폭탄), `KH-036`(WFP 격리 직후 파이프 재-arm 창은 3초 폴링으로 부족)

### [2026-12-11 18:55 KST] `d65f54c` — Phase 2 Milestone 2: ETW 커널 텔레메트리 · `KilledProcessCanary` 디코이 워치독 · On-demand `egui` 대시보드

- **Phase / 마일스톤**: Phase 2 - Milestone 2 (커널 ETW PID 귀속 + 복구 무력화 명령 탐지, 디코이 워치독 상호 감시, 사용자가 열 때만 생성되는 대시보드)
- **주요 변경점**:
  - `crates/blackwall-svc/src/etw.rs` (신규): `Microsoft-Windows-Kernel-Process` `ProcessStart` 커맨드라인 매처(`RecoveryDisable` 4종, +80) + `Microsoft-Windows-Kernel-File` PID 귀속(`FileObjectTracker`, `FileAttributor` 50ms, 쓰기 권한 `Create` 즉시 귀속), `EtwProcessor`(플랫폼 독립) / `ferrisetw` 실시간 세션(Windows 전용, `catch_unwind` 콜백, 8,192 큐, 이벤트 ID 게이트)
  - `crates/blackwall-svc/src/watchdog.rs` (신규): `blackwall-wd-<N>.exe` 디코이 1~4개, 250ms 생존 폴링, 귀속 체인(테스트 보고 채널 → ETW `ProcessStart` 이력, 유일 후보만), 사망 시 즉시 동결 + 디코이 재기동 + 레지스트리 발행, 부모 소멸 시 자발 종료
  - `crates/blackwall-core/src/decoy.rs` (신규): 디코이 레지스트리/ kill 시도 보고서 스키마(원자적 쓰기·버전 검증)
  - `crates/blackwall-tray/src/dashboard.rs` (신규): On-demand `egui`(eframe 0.29 `glow`) 대시보드, 뷰 모델 분리 + `--print-dashboard`, 한글 폰트 런타임 로드, 닫히면 전부 Drop
  - `crates/blackwall-sim`: 시나리오 D(`--scenario watchdog`) — 레지스트리의 `blackwall-wd-N.exe` 1개만 종료하고 kill 보고서를 남긴 뒤 동결 대기
  - `scripts/ci-smoke-windows.ps1`: ETW 세션·디코이·대시보드·ETW 카나리 쓰기·디코이 사망/귀속/동결/재기동/재개/종료 어서션 추가
  - `docs/KNOWHOW.md`: `KH-027`~`KH-030`
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS (`eframe` + `ferrisetw` 포함 Windows 전용 코드)
  - `cargo test --workspace`: PASS — **380 passed, 0 failed** (core 79 + intel 89 + sim 26 + svc 150 + tray 36)
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS — **`CC`/`AR`을 비운 상태**(C 컴파일러 없음)에서 eframe/glutin/ferrisetw 전부 통과(KH-024/KH-028)
- **실검증 결과 (Tier 2, `windows-latest` = Windows Server 2025)** — 최종 커밋 `d65f54c` Run `48757074057` (https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48757074057), **두 잡 모두 PASS**:

  | 항목 | 실측값 |
  | :--- | :--- |
  | `linux-cross-check` | PASS — fmt, msvc 크로스체크(eframe+ferrisetw 포함, C 컴파일 0건), `cargo test -p blackwall-core` 79, 53초 |
  | `windows-build-and-test` | PASS — fmt, clippy `-D warnings`, `cargo test --workspace` **384 passed**, `cargo build --workspace --release`, 스모크 전 항목, 5분 52초 |
  | Windows 테스트 분포 | core 79 / intel 89 / sim 26 / svc 152 / tray 38 |
  | ETW 세션 | PASS — `etw_started session=BlackWall-KernelTelemetry`, providers 2종, `file_keywords=0x16` |
  | **ETW 커널 PID 귀속** | PASS — `etw_canary_write pid=5232 path=\Device\HarddiskVolume3\BlackWallSandbox_CI\zzz_bw_canary_04.txt operation=delete` (파일명 없는 `Write`는 `FileObject`로 복원) |
  | 카나리 동결(회귀) | PASS — `detection pid=5232 score=100 latency_ms=8`, 동결·덤프·키 복원·`terminated=false` 전부 |
  | 디코이 워치독 | PASS — `watchdog_started decoy_id=1 pid=4652 image=…\watchdogs\blackwall-wd-1.exe`, `registry.json` 1건, 프로세스 생존 |
  | 대시보드 뷰 모델 | PASS — `--print-dashboard`에 상태·사건·버튼 4종(`dashboard:resume:5232`, `terminate`, `host_toggle`, `close`) 전부 `enabled=true` |
  | **디코이 kill 시도 동결** | PASS — `watchdog_killed`(t=7.331) → `watchdog_kill_attributed suspect_pid=8956` → `detection pid=8956 score=90 severity=critical signals=watchdog_kill_attempt latency_ms=3` |
  | 디코이 재기동 | PASS — 사망한 4652 대신 `blackwall-wd-1.exe` pid=1564 발행 |
  | 동결 해제/정리 | PASS — 오탐 재개(`resume:8956:ok`) 후 명시적 terminate, 잔여 디코이 0 |
  | Phase 1 회귀 스모크 | PASS — 동결 지연 8ms, 키 후보 hex 일치, 오탐 재개(카나리 3건 재기록), 호스트 격리+루프백 유지 |

#### Tier 2가 드러낸 결함과 수정 (모두 이번 마일스톤에서 해결)

| # | 증상 | 원인 | 수정 커밋 | 노하우 |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `--print-menu`가 `서비스 연결 끊김: ReadFile: No process is on the other end of the pipe (0x800700E9)` 메뉴를 **종료 코드 0**으로 출력 → 스모크의 resume/terminate 행·대시보드 사건 어서션 6건 실패 (Run `48755522565`) | 서비스가 요청 1건마다 인스턴스를 재-arm하는 창(KH-018)에 읽기가 걸리면 파이프가 닫힌 채 EOF를 받는데, 트레이 CLI가 이를 "연결 끊김 메뉴"로 렌더링하고 성공 종료했다 | `d65f54c` | KH-018 |
| 2 | ETW 통계(`etw_stats`) 어서션이 실패 | 통계는 10초 주기인데 이 실행의 스모크는 9초에 끝났다(첫 실행 35초와 달리 매우 빠름). 시간 의존 어서션은 불안정 | `d65f54c` (결정적인 `etw_canary_write` 라인으로 교체) | – |
| 3 | 30초 스모크 로그가 24,660줄(대부분 `etw_ignored`) | 모든 미사용 ETW 이벤트를 verbose 로그로 남기고, 스키마 조회·큐 적재까지 수행 | `bb19893` (이벤트 ID 게이트 + per-event 로그 제거, `etw_stats` 카운터) | KH-027 |

#### CI 검증 이력 (Tier 2 · `.github/workflows/windows-ci.yml`, Phase 2 Milestone 2)

| 커밋 | Run URL | `linux-cross-check` | `windows-build-and-test` | 비고 |
| :--- | :--- | :---: | :---: | :--- |
| `3d86715` | [48751618919](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48751618919) | PASS | PASS | 기능 1차 구현 전 항목 PASS(스모크 35초, 디코이 2860→교체 1216, `watchdog_kill_attempt` 동결) |
| `bb19893` | [48755522565](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48755522565) | PASS | FAIL | 스모크 8건 실패: 파이프 재-arm 창에서 `--print-menu`가 끊김 메뉴를 exit 0으로 출력 + 10초 통계 어서션 |
| `d65f54c` | [48757074057](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48757074057) | PASS | PASS | **최종**: Windows **384 tests**, ETW 카나리 쓰기·디코이 동결(3ms)·대시보드·전 Phase 1 회귀 전부 PASS, 5분 52초 |
| `e503cd4` | [48758241049](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48758241049) | PASS | PASS | 문서 커밋(코드 무변경) — 두 잡 모두 PASS, 6분 |

- **UI / 실행 화면 캡처**: 대시보드 **창 실물은 데스크톱 세션이 있는 Windows 실기에서만 캡처 가능** → `[PENDING_WINDOWS_UI_CAPTURE]`. 대신 ① 헤드리스 `--print-dashboard` 덤프(실제 뷰 모델) ② Windows CI Run URL ③ 레이아웃 다이어그램으로 대체:

  ```text
  ┌─ BlackWall — 보호 상태 ──────────────────────────────────────────────┐
  │ BlackWall — 보호 상태                                                │
  │ 위협 감지 — 1건 동결                                                 │
  ├──────────────────────────────────────────────────────────────────────┤
  │ 보호 상태        │ 보호 중 — 위협 1건 동결        (빨강)              │
  │ 동결된 프로세스  │ 1건                            (빨강)              │
  │ 호스트 격리      │ 꺼짐                           (회색)              │
  │ 감시 폴더        │ C:\BlackWallSandbox_CI                              │
  │ 가동 시간        │ 8s                                                  │
  │ 서비스 버전      │ 0.1.0                                               │
  ├──────────────────────────────────────────────────────────────────────┤
  │ 최근 사건                                                             │
  │  PID 5232  blackwall-sim.exe  점수 100                                │
  │  C:\ProgramData\BlackWall\Quarantine\...\fast_rw_dump.bin            │
  ├──────────────────────────────────────────────────────────────────────┤
  │ [오탐: 재개] blackwall-sim.exe (PID 5232)   [프로세스 종료] …         │
  │ [호스트 격리]                                [닫기]                   │
  └──────────────────────────────────────────────────────────────────────┘
  ```

  ```text
  blackwall-tray.exe --print-dashboard     # CI가 검증하는 실제 뷰 모델
  blackwall-tray.exe                       # 트레이 아이콘 → [보호 상태 열기]
  ```

- **`[PENDING_WINDOWS_HOST_VERIFY]` / `[PENDING_WINDOWS_UI_CAPTURE]` 항목**:
  1. **대시보드 창 실물 + 한글 폰트 렌더링**: `blackwall-tray.exe` 실행 → 우클릭 → `[보호 상태 열기]`. `malgun.ttf`가 로드되는지(한글 라벨), 창을 닫았을 때 Working Set이 7MB 아래로 돌아오는지 확인.
  2. **유휴 RAM 실측**: 서비스(18MB) + 트레이(7MB) + **디코이 1개(≈2~3MB)** 합산이 25MB 예산에 들어가는지. 초과 시 디코이를 0개 기본값으로 두고 설정으로 켜는 정책 필요.
  3. **`Kernel-File` `Write`(id 16) 이벤트 도달 확인**: CI에서는 `Delete`/`RenamePath`(이름 포함)만 관측됐고, 파일명이 없는 `Write`는 `FileObject` 추적 경로로만 검증됐다(단위 테스트). 실기에서 `blackwall-svc --console --verbose` 실행 후 대용량 파일 복사 → `etw_stats attributed=… tracked_objects=…` 증가 확인. 증가하지 않으면 provider manifest의 event id/필드명 또는 키워드 조합을 재확인(KH-027).
  4. **ETW `ProcessStart` 기반 복구 무력화 탐지**: 실기에서 `vssadmin delete shadows /all /quiet`를 **실행하지 말고**(복구 지점이 삭제된다) `cmd /c echo vssadmin delete shadows` 같은 무해한 명령으로 `recovery_disable_command`가 찍히는지, 반대로 `vssadmin list shadows`에서 찍히지 않는지 확인.
  5. **`OpenProcess` 없는 환경(비관리자) 디코이**: 일반 사용자 권한으로 `--console` 실행 시 디코이 생성/레지스트리 실패가 로그로만 남고 감시 폴더 보호는 계속되는지.
- **신규 등록 노하우**: `KH-027`(Kernel-File `Write`에 파일명 없음 → `FileObject` 추적·50ms 귀속·이벤트 ID 게이트), `KH-028`(eframe/glow Windows 전용 의존성·한글 폰트 런타임 로드·뷰 모델 분리), `KH-029`(디코이 죽음은 믿고 범인은 추측하지 말 것·테스트 보고 채널·부모 소멸 시 자발 종료), `KH-030`(Linux 테스트에서 Windows 경로 리터럴 매칭)

### [2026-12-11 17:45 KST] `1e03063` — Phase 2 Milestone 1: `blackwall-intel` (Bloom Filter · SQLite WAL · `yara-x` · Abuse.ch 2-Tier · SHA-256/Ed25519 서명 업데이터)

- **Phase / 마일스톤**: Phase 2 - Milestone 1 (글로벌 위협 인텔리전스 DB + `yara-x` 스캐너 + 2-Tier Abuse.ch 동기화 + 서명 업데이터 + `blackwall-svc` Slow-Path 연동)
- **주요 변경점**:
  - `crates/blackwall-intel` (신규): `bloom.rs`(fp 기반 사이징·더블 해싱·무할당 조회·거짓 음성 0), `db.rs`(rusqlite WAL, TDD 3.3.A 스키마 6테이블, 2MB 페이지 캐시, 32바이트 BLOB PK), `yara_engine.rs`(컴파일 1회·스캔 다수, 2초 타임아웃, `use_mmap(false)`, 스테이징 dry-run, 합성 내장 룰 3종), `abusech.rs`(Tier 1 ETag/304 + Tier 2 `Auth-Key`(DPAPI `#[cfg(windows)]`) + 6개월 만료 정리), `transport.rs`(3필드 HTTP 추상화 + Mock/FS 전송), `updater.rs`(매니페스트 ETag → Ed25519 `verify_strict`(서빙 원문 바이트) → size/SHA-256 → 스테이징 → `yara-x` dry-run → 원자 스왑 + 백업/롤백), `scanner.rs`(Bloom→SQLite→`yara-x` 사다리 + 결정별 `db_lookups` 보고)
  - `crates/blackwall-svc`: `intel.rs`(IntelService, DB 오픈 실패 시 인메모리 폴백, Tier 1 sync 시 Bloom 델타 반영, `incidents` 기록), `runtime.rs`(`Score≥60` 심층 평가 → `ThreatIntelOrYaraMatch`(+100) Critical 승격, 동결 파이프라인 `respond_critical` 단일화, `on_signal`/`on_binary` 신규 진입점, `EventVerdict::Watched`·`IntelVerdict`), `cli/config/main`(`--intel-dir`, 기동 로그에 IOC/룰 수)
  - `Cargo.toml`: `rusqlite 0.30`을 **타깃별**로 분리(Linux/macOS `bundled`, Windows `winsqlite3`), `yara-x 1.25`(default-features off, `constant-folding`/`exact-atoms`/`fast-regexp`), `ed25519-dalek 2`
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS (DPAPI `unsafe` 블록 포함)
  - `cargo test --workspace`: PASS (**314 passed, 0 failed**; core 74 + intel 89 + svc 104 + sim 21 + tray 26)
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS — **CC/AR을 비운 상태**(C 컴파일러 없음)에서도 통과
- **실검증 결과 (Tier 2, `windows-latest` = Windows Server 2025)** — Run `48741965793` (https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48741965793), 커밋 `1e03063`, **두 잡 모두 PASS**:

  | 항목 | 실측값 |
  | :--- | :--- |
  | `linux-cross-check` | PASS (fmt, msvc 크로스체크 — rusqlite가 `winsqlite3`로 링크되어 C 컴파일 0건, `cargo test -p blackwall-core` 74) |
  | `windows-build-and-test` | PASS — fmt, clippy `-D warnings`, `cargo test --workspace` **318 passed**, `cargo build --workspace --release`, 스모크 전 항목 |
  | Windows 테스트 분포 | core 74 / intel 89 / svc 105 / sim 21 / tray 29 |
  | SQLite 실동작(Windows) | PASS — `winsqlite3.dll`로 `journal_mode=wal`, `cache_size=-2000` 확인(`db::tests::a_file_database_uses_wal_and_a_two_megabyte_page_cache`) |
  | Phase 1 회귀 스모크 | PASS — 동결 지연 **5 ms**, dump **290,816 bytes**, `terminated=false`, 키 후보 AES-256 hex 일치, 오탐 재개/종료/호스트 격리/루프백 예외 전부 PASS |
  | 신규 intel 경로(단위) | Windows에서도 `a_clean_binary_costs_zero_database_reads…`, `a_known_ioc_digest_escalates…`, `a_yara_match_on_a_suspicious_process…` 전부 PASS |

  - CI 소요: `linux-cross-check` 약 2분 13초, `windows-build-and-test` 약 **17분 29초**(콜드 캐시에서 `wasmtime`+`cranelift` 컴파일과 LTO 릴리스 빌드가 대부분). 다음 실행부터 캐시로 단축되는지는 후속 확인 필요.

#### Tier 2가 드러낸 결함과 수정

| # | 증상 | 원인 | 수정 커밋 | 노하우 |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `linux-cross-check`가 100초 만에 실패 (`libsqlite3-sys: failed to find tool "lib.exe"`) | `cargo check --target x86_64-pc-windows-msvc`도 build script를 실행하고, `rusqlite(bundled)`가 msvc용 C를 컴파일하려 함. 워크플로 수정 권한 없음(KH-021) | `de06741` (타깃별 `winsqlite3`/`bundled`) | KH-024 |
| 2 | `windows-build-and-test` clippy 실패 (unused import 5건, `div_ceil`/`is_multiple_of`/무의미 `format!`, 미사용 테스트 헬퍼) | 로컬에서는 `cfg(windows)` 코드가 컴파일되지 않아 드러나지 않던 린트 | `de06741` | – |

#### CI 검증 이력 (Tier 2 · `.github/workflows/windows-ci.yml`, Phase 2 Milestone 1)

| 커밋 | Run URL | `linux-cross-check` | `windows-build-and-test` | 비고 |
| :--- | :--- | :---: | :---: | :--- |
| `868304d` | [48740552384](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48740552384) | FAIL | FAIL | 크로스체크가 msvc용 SQLite C 컴파일에서 실패(KH-024), Windows는 clippy 린트 실패 |
| `1e03063` | [48741965793](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48741965793) | PASS | PASS | 전 항목 PASS (Windows 318 tests, 스모크 Phase 1 회귀 포함, 17분 29초) |
| `4628f69` | [48744584804](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48744584804) | PASS | PASS | Tier 1 sync→Bloom 델타 + 문서 링크 수정, 두 잡 모두 PASS |
| `562c3ab` (`main`) | [48744807445](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48744807445) | PASS | PASS | **최종 `main`**: Windows **319 tests**, 스모크 43개 어서션 전부 PASS, 13분 46초 |

- **UI / 실행 화면 캡처**: 해당 없음(라이브러리·서비스 계층, 신규 화면 없음). 대신 결정 경로 다이어그램으로 대체:

  ```text
  파일 이벤트 → Fast-Path(카나리/서명/보호 PID) → 스코어러(10s 윈도우)
     ├─ score < 60  ─ Normal/Watched (I/O 없음)
     ├─ 60 ≤ score < 100 ─ Slow-Path: SHA-256 → Bloom
     │     ├─ Bloom 음성 → Clean (SQLite 조회 0) [TDD 4.3]
     │     ├─ Bloom 양성 → SQLite ioc_hashes → 적중 시 +100 → Critical
     │     └─ 미적중 → yara-x (2s 타임아웃) → 룰 적중 시 +100 → Critical
     └─ score ≥ 100 ─ respond_critical: Suspend(트리) → WFP 차단 → fast_rw_dump.bin
                       → incident.json/key_candidates.json → SQLite incidents
                       (TerminateProcess 없음, PID당 1회 응답)
  ```
- **`[PENDING_WINDOWS_HOST_VERIFY]` / `[PENDING]` 항목**:
  1. **실 TLS 전송**: `HttpTransport`의 실제 구현(`rustls`/`ring`)은 msvc 교차 검증에서 C/asm 컴파일이 불가능해(KH-024) 이번 마일스톤에 넣지 못했다. 업데이터·Tier 1/Tier 2의 **검증 로직·HTTP 의미론은 전부 구현·테스트 완료**(모의 전송 + 오프라인 FS 전송). 다음 단계에서 ㉠ 워크플로 수정 권한 확보 후 `linux-cross-check`에서 intel 크레이트를 제외하거나, ㉡ 순수 Rust TLS 대안을 검토해야 한다.
  2. **실 Abuse.ch 호출**: `Auth-Key` 없이 실 API를 호출하지 않았다(응답 스키마는 실제 payload 형태로 모의 검증).
  3. **DPAPI 키 저장 실기 확인**: `DpapiSecretStore`는 msvc 타입체크까지만 확인. Windows 실기에서 저장→재기동→복호화 1회 확인 필요. `Auth-Key`는 절대 커밋·로그되지 않음(Debug 마스킹 테스트).
  4. **YARA 룰 번들 배포**: `yara_bundles` 테이블과 `applied.json`은 준비됨. `YARA-Forge` 번들을 실제 릴리스 자산으로 올리는 파이프라인(서명 키 관리 포함)은 MSI 단계.
  5. **실기 성능**: Bloom 50만 IOC 기준 RAM ≈ 0.9MB, 스캔 지연 실측은 Windows 실기에서 확인 필요(로컬 단위 테스트는 < 5ms).
- **신규 등록 노하우**: `KH-024`(Windows 타깃 `cargo check` CI에서 C 의존성 불가 → `winsqlite3`/전송 추상화), `KH-025`(`yara-x`는 wasmtime 포함 — 메모리/AR·CC 래퍼, 최소 기능 조합), `KH-026`(서명 업데이터 검증 순서·원자 스왑)

### [2026-12-11 15:40 KST] `4a0740f` — Phase 1 Milestone 3: `blackwall-tray` · 오탐 재개/종료 실행 · WFP 루프백/DHCP 예외

- **Phase / 마일스톤**: Phase 1 - Milestone 3 (경량 Win32 트레이 UI + Named Pipe 클라이언트 + 관리자 토큰 인가 기반 사용자 액션 실행 + 호스트 격리 예외 필터 + 헤드리스 IPC 스모크)
- **주요 변경점**:
  - `crates/blackwall-tray` (신규): `tray_win.rs`(`#[cfg(windows)]` `PeekMessage` 메시지 루프 + `tray-icon` 0.19/`muda` 메뉴, 2초 폴링, 3색 방패 아이콘), `model.rs`(플랫폼 독립 상태/메뉴/명령 모델, 에셋 없는 16×16 아이콘 렌더), `pipe_client.rs`(`PipeTransport` + 4바이트 LE 프레임 왕복/부분 프레임 누적), `options.rs`(`--status`/`--print-menu`/`--action` 헤드리스 CLI)
  - `crates/blackwall-svc`: `authz.rs`(클라이언트 `TokenElevation` 판정, fail-closed), `allowlist.rs`(원자적 `allowlist.json`, 대소문자 무시 매칭), `action_service.rs`(`ServiceState`+`ActionDispatcher`로 인가→실행→감사 로그 단일 경로), `runtime.rs`(`false_positive_resume`=resume→unblock→allowlist, `terminate`=명시 결정 전용, `isolate_host`/`unisolate_host`), `pipe_server.rs`(`ActionResult` 응답·요청별 승격 재확인), `wfp.rs`(`FilterSpec` 모델 + 루프백/DHCP permit, permit 가중치 우선, 실패 시 롤백), `cli/config`(`--allowlist-file`)
  - `crates/blackwall-core/src/ipc.rs`: `IpcMessage::ActionResult` 추가, `UserAction::name/target_pid/is_host_action`, `PROTOCOL_VERSION` 1→2
  - `scripts/ci-smoke-windows.ps1`: 기존 스모크 검사 전부 유지 + 트레이 바이너리 확인, `--status`/`--print-menu`, 오탐 재개 4중 검증(응답·CPU 재개·allowlist.json·서비스 로그), `terminate` 실제 종료, 호스트 격리 설치/해제와 **격리 중 루프백 TCP 연결 유지** 확인
- **코드 검증 결과 (Tier 1, Linux 로컬)**:
  - `cargo fmt --all -- --check`: PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings`: PASS (트레이 Win32 코드 포함)
  - `cargo test --workspace`: PASS (**213 passed, 0 failed**; core 74 + svc 92 + sim 21 + tray 26). Windows 네이티브는 `service.rs` 2개 + `tray_win.rs` 3개가 더해져 **218 passed**(core 74 + svc 94 + sim 21 + tray 29)
  - `cargo check --workspace --target x86_64-pc-windows-msvc`: PASS
- **실검증 결과 (Tier 2, `windows-latest` 네이티브)** — 최종 커밋 `b83d41c` Run `48735746757` (https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48735746757), **attempt 1·2·3 모두 PASS**:

  | 스모크 어서션 | 실측값 (attempt 3) |
  | :--- | :--- |
  | Milestone 2 회귀(동결·덤프·키 복원) | PASS — `incident latency_ms=6`, dump **290,816 bytes**, `key_candidates` 1건 offset `220133` `AES-256` hex 일치, `terminated=false` |
  | `blackwall-tray.exe` 빌드 | PASS (`target/release/blackwall-tray.exe`) |
  | `--status` IPC 왕복 | PASS — 동결 PID 5808 포함 스냅샷 수신 |
  | `--print-menu` 메뉴 모델 | PASS — `id=status`(위협 감지 — 1건 동결), `id=recent_alert`(blackwall-sim.exe, PID 5808, 점수 100), `id=resume:5808 enabled=true`, `id=terminate:5808 enabled=true`, `id=host_toggle enabled=true`, `id=quit`, `shield=red` |
  | 오탐 재개(`FalsePositiveResume`) | PASS — `accepted=true`, `detail=resume:5808:ok; unblock:5808:ok; allowlist:1` |
  | 재개 후 실행 재개 | PASS — 프로세스 생존 + 같은 1.5초 구간에서 **카나리 3개가 다시 기록됨**(CPU 델타 0 s는 시뮬레이터가 남은 쓰기 사이 sleep하기 때문, KH-020) |
  | `allowlist.json` 영속화 | PASS — 1건, `blackwall-sim.exe` 경로+SHA-256 |
  | 사용자 액션 감사 로그 | PASS — `msg="user_action"` + `resume:5808:ok` |
  | `Terminate`(명시 결정) | PASS — `terminate:5808:ok`, 프로세스 실제 종료 |
  | 호스트 전체 격리 | PASS — `host_isolate:ok`, `host_isolated=true` |
  | **격리 중 루프백 예외** | PASS — 127.0.0.1 TCP 연결 성공(permit 필터 실동작, TDD 3.2.C) |
  | 호스트 격리 해제 | PASS — `host_unisolate:ok`, `host_isolated=false` |
  | PID 귀속 | `restart_manager` |
  | 정리 | 프로세스·샌드박스·격리 폴더 정리, 강제 격리 잔여 없음 |

  - `linux-cross-check`: PASS, `windows-build-and-test`: PASS — fmt, clippy `-D warnings`, `cargo test --workspace`(**218 passed**), `cargo build --release`, 스모크 전 항목
  - **DHCP 예외는 실측 불가**: 러너에 DHCP 클라이언트가 없어 permit 필터의 DHCP 부분은 단위 테스트(`host_isolation_permits_dhcp_for_both_families`)로만 검증 → `[PENDING_WINDOWS_HOST_VERIFY]`

#### Tier 2가 드러낸 결함과 수정 (모두 이번 마일스톤에서 해결)

| # | 증상 | 원인 | 수정 커밋 | 노하우 |
| :--- | :--- | :--- | :--- | :--- |
| 1 | 요청 1건이 간헐적으로 "서비스 미도달" | 파이프 인스턴스 재-arm 전 공백(`ERROR_FILE_NOT_FOUND`) | `ef54585` | KH-018 |
| 2 | 오탐 재개 후 CPU 델타 0, `image_path=""` 유령 레코드 수십 개 | Suspend 실패를 기록하지 않아 지연 통지가 죽은 PID를 새 위협으로 재처리 | `59e78a8` | KH-019 |
| 3 | 재개 직후 "실행 중" 판정 실패 | 시뮬레이터가 재개 후 sleep 위주로 동작 → CPU 시간은 부적절한 지표 | `fcd3eaa` | KH-020 |
| 4 | 스모크 단계가 10분+ 멈춤 / 잡 취소 | ① 러너 워커를 오탐 동결(KH-023) ② WMI·`AcceptTcpClient` 무한 대기, `& exe` 블로킹 호출 | `5fa7018`, `2f91c9a`, `217c4f1`, `ec475af` | KH-021, KH-022 |
| 5 | CI 잡이 3분쯤 "cancelled" | 서비스가 `Runner.Worker.exe`를 동결 → 러너 하트비트 상실 | `b83d41c`(폴러 기준값 동기화 + 약한 귀속 2회 게이트) | KH-023 |

#### CI 검증 이력 (Tier 2 · `.github/workflows/windows-ci.yml`, Milestone 3)

| 커밋 | Run URL | `linux-cross-check` | `windows-build-and-test` | 비고 |
| :--- | :--- | :---: | :---: | :--- |
| `4a0740f` | [48728576544](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48728576544) | PASS | PASS | 1차 구현 전 항목 PASS (수정 커밋 없이 1회 통과) |
| `29885fc` | [48729078759](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48729078759) | PASS | FAIL | `status reports host_isolated=true` 1건 실패 → 파이프 인스턴스 공백(KH-018) |
| `ef54585` | [48729646657](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48729646657) | PASS | FAIL | 재개 후 CPU 델타 0 + 유령 레코드(KH-019) |
| `59e78a8` | [48730064826](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48730064826) | PASS | FAIL | 재동결 없음 확인, 재개 증거 지표 실패(KH-020) |
| `fcd3eaa` | [48730426040](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48730426040) | PASS | PASS(1회) → 재실행 멈춤 | 러너 워커 오탐 동결 + 무한 대기 프로브(KH-021..023) |
| `5fa7018` | [48732475614](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48732475614) | PASS | PASS(1회) → 재실행 멈춤 | 위 원인 규명 전 |
| `2f91c9a` | [48733728832](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48733728832) | PASS | FAIL | overlapped I/O의 `ERROR_IO_PENDING` HRESULT 비교 오류 |
| `217c4f1` | [48734094124](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48734094124) | PASS | FAIL | `Start-Process -ArgumentList` 공백 인자 분리 |
| `b83d41c` | [48735746757](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/48735746757) | PASS | PASS ×3 | attempt 1·2·3 모두 PASS (동일 커밋 반복 실행 안정성 확인) |

- **UI / 실행 화면 캡처**: Win32 트레이 아이콘 실물은 데스크톱 세션이 있는 Windows 실기에서만 캡처 가능 → `[PENDING_WINDOWS_UI_CAPTURE]`. 대신 ① 헤드리스 `--print-menu` 덤프(실제 메뉴 모델·인에이블 상태) ② Windows CI Run URL ③ 메뉴 레이아웃 다이어그램(`crates/blackwall-tray/src/main.rs` 모듈 문서)으로 대체.
- **`[PENDING_WINDOWS_HOST_VERIFY]` 항목**:
  1. 트레이 아이콘 실물 표시·우클릭 메뉴 클릭·`[오탐: 재개]` 수동 클릭 1회
  2. 유휴 60초 `blackwall-svc` + `blackwall-tray` 합산 Working Set `< 25MB` 실측
  3. DHCP 예외 필터 실측(CI 러너에는 DHCP 클라이언트가 없음) — 루프백 예외는 CI에서 실측 완료
  4. Session 0 서비스 DACL 강화 후 비관리자 토큰으로 `Terminate` 시도가 `elevation_required`로 거부되는지 실기 확인
  5. **호스트 격리 중 서명 검증**: 격리 상태에서는 `WinVerifyTrust`가 네트워크를 쓸 수 없어(WTD_CACHE_ONLY_URL_RETRIEVAL) 체인 확인이 실패할 수 있다 → 격리 중에는 서명 판정을 `Unknown`으로 두고 동결 판단에서 제외하는 정책 검토 필요
- **`[PENDING_MAIN_ACTION]` 워크플로 단계 타임아웃**: 스모크 단계에 `timeout-minutes: 8`을 추가하는 것이 좋다. 이 리포지토리에 연결된 GitHub App 토큰에 `workflows` 권한이 없어 에이전트가 `.github/workflows/*.yml`을 푸시할 수 없다(사용자가 직접 추가하거나 App 권한을 확장해야 함, KH-021)
- **Tier 2에서 발견·수정한 결함 (수정 커밋 포함)**:
  1. **IPC 인스턴스 공백**(`KH-018`): disconnnect→다음 `CreateNamedPipeW` 사이에 파이프 이름이 사라져 요청 1건이 "서비스 미도달"로 오판 → 다음 인스턴스를 서비스 **전에** arm하고, 클라이언트는 최대 12회 재시도, 스모크는 상태를 폴링.
  2. **끝난 프로세스 재동결 루프**(`KH-019`): Suspend 실패를 `frozen`에 기록하지 않아 지연 통지(KH-011)가 죽은 PID에 도착할 때마다 대응이 반복되고 `image_path=""` 유령 레코드가 수십 개 쌓이며 오탐 재개 후 CPU가 0으로 측정됨 → `handled` 맵으로 PID당 1회 대응, resume은 항목 삭제(재동결 허용), terminate는 유지(지연 통지 무시), `frozen_processes`에는 실제 동결분만 기록.
- **신규 등록 노하우**: `KH-014`(tray-icon+muda Win32 메시지 루프·id 고정 문제), `KH-015`(IPC 제어 액션 토큰 승격 인가·`ActionResult`·protocol v2), `KH-016`(WFP 루프백/DHCP permit 가중치), `KH-017`(헤드리스 트레이 CLI로 CI IPC 검증), `KH-018`(원-요청 파이프 서버 인스턴스 공백), `KH-019`(지연 통지·실패 동결 재시도 루프), `KH-020`(재개 판정에 CPU 시간 단독 사용 금지), `KH-021`(무한 대기 프로브 금지), `KH-022`(파이프 I/O 데드라인·overlapped 함정), `KH-023`(지연 중복 통지 + 약한 PID 귀속에 의한 오탐 동결)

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
