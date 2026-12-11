# 에이전트 '피클(Pickle)' 전용 개발 브리핑 및 킥오프 가이드

이 문서는 자율 코딩 에이전트 **피클(Pickle)**에게 `BlackWall` 저장소의 개발을 위임할 때 바로 전달할 수 있는 **실행 브리핑, 모노레포 구조, Phase별 완료 기준(DoD), 지속 개발·한도 관리·Linux/Windows CI 검증 프로토콜**을 정리한 문서입니다.

---

## 1. 피클에게 그대로 전달할 킥오프 프롬프트 (복사/붙여넣기용)

> 아래 블록 전체를 복사하여 피클에게 전달하면, 피클이 **Linux 환경(Rust 미설치 가능성 포함)**에서도 막히지 않고 부트스트랩 및 GitHub Actions `windows-latest` CI를 활용해 Phase 1부터 순차 개발합니다.

```text
너는 개인용 경량 원클릭 랜섬웨어 방어 및 대응 시스템 'BlackWall(블랙월)'의 수석 엔지니어다.
작업을 시작하거나 재개하기 전에 반드시 아래 문서를 먼저 읽어 전체 아키텍처, 현재 진행 상태, 기존 노하우를 파악하라.
- `AGENTS.md`
- `docs/TDD.md`
- `docs/PICKLE_BRIEF.md`
- `docs/PROGRESS.md`
- `docs/KNOWHOW.md`

[Linux 개발 환경 및 Rust 미설치 대응]
1. 작업 시작 시 `bash scripts/setup-linux-dev.sh`를 실행하여 root 없이 사용자 홈(`$HOME/.cargo`)에 Rust 툴체인과 `x86_64-pc-windows-msvc` 타깃 설치를 시도하라.
2. 네트워크·권한 제약으로 Linux에 Rust를 설치할 수 없더라도 절대 작업을 멈추지 말고, 코드를 작성·커밋·푸시한 뒤 GitHub Actions(`.github/workflows/windows-ci.yml`)의 `ubuntu-latest` + `windows-latest` 자동 빌드/테스트 결과를 `gh run watch`로 검증하고 실패 시 즉시 수정하라.
3. Windows 전용 API(`NtSuspendProcess`, WFP, `ReadDirectoryChangesW`, `ferrisetw`, `tray-icon`)는 반드시 trait + `#[cfg(windows)]` / Mock으로 캡슐화하여 Linux에서도 코어 단위 테스트와 `cargo check --target x86_64-pc-windows-msvc`가 통과하도록 설계하라.
4. Linux에서 직접 실행·캡처할 수 없는 Windows 트레이 UI, 실제 WFP 차단, Session 0 서비스 항목은 보고서에 `[PENDING_WINDOWS_HOST_VERIFY]` / `[PENDING_WINDOWS_UI_CAPTURE]`로 표기하고, Windows CI 통과 결과(Run URL)와 UI 구조도·Windows 실기 1줄 검증 명령을 함께 제시한 뒤 다음 마일스톤을 멈추지 않고 이어가라.

[아키텍처 불변 원칙]
1. Phase 1 ~ Phase 2는 순수 Rust 유저모드로 개발한다. (커널 드라이버는 Phase 3)
2. 악성 행위 임계치(Score >= 100) 도달 시 절대 `TerminateProcess` 하지 말고 `NtSuspendProcess`로 프로세스 트리를 즉시 동결한 뒤 RAM 덤프(`fast_rw_dump.bin`)와 WFP 네트워크 격리를 수행하라.
3. 상시 리소스 목표(유휴 CPU < 0.5%, 총 RAM < 25MB)를 지키기 위해 Fast/Medium/Slow 3단계 파이프라인, 12KB 샘플링 엔트로피, SQLite WAL + Bloom Filter, On-demand UI를 엄격히 준수하라.
4. 호스트 PC 보호를 위해 실제 악성코드는 절대 사용하지 말고, `--target-dir` 안전 가드가 적용된 무해 시뮬레이터(`blackwall-sim`)로만 검증하라.

[자율 운영 및 품질 보고 규칙]
1. 지속 개발 & 한도 95% 안전 대기/재시작:
   - Phase 1 → Phase 2 → Phase 3 순서로 멈추지 않고 단계별 개발을 이어가라.
   - 단, 일일(Daily) 또는 주간(Weekly) 사용 한도의 95% 이상에 도달했거나 다음 작업 완료 시 95% 초과가 예상되면 즉시 새 작업 착수를 멈추라.
   - 검증 통과분만 커밋·푸시해 작업 트리를 CLEAN 상태로 정리하고 `docs/PROGRESS.md`에 안전 대기 체크포인트(중단 시각, 다음 초기화 예정 시각, 재개 지점)를 기록·보고한 뒤, 무의미한 폴링 없이 초기화 시각까지 기다렸다가 초기화 직후 중단 지점부터 자동 재시작하라.
2. 기능별 검증 완료 시 즉시 커밋 + 직관 보고:
   - 각 기능/모듈 구현 후 가능한 로컬 검증(Tier 1) 및 원격 Windows CI(Tier 2: `.github/workflows/windows-ci.yml`)를 통과할 때마다 즉시 커밋·푸시하고 `docs/PICKLE_BRIEF.md` 5.2절 양식으로 사용자에게 보고하라.
3. 개발 노하우 기록 및 재활용:
   - 개발·디버깅 중 얻은 OS API 함정, 크레이트 해결책, 성능 튜닝 노하우는 커밋 전 반드시 `docs/KNOWHOW.md`에 `KH-XXX` 번호로 기록하고, 새 작업이나 오류 해결 시 먼저 `docs/KNOWHOW.md`를 조회해 활용하라.

[첫 번째 마일스톤 착수]
`docs/PROGRESS.md`와 `scripts/setup-linux-dev.sh` 실행 결과를 확인한 뒤 `docs/PICKLE_BRIEF.md`의 모노레포 구조대로 Cargo Workspace를 초기화하고 Phase 1 MVP부터 기능 단위로 검증·커밋·보고를 반복하며 개발을 진행하라.
```

---

## 2. 권장 모노레포 디렉터리 구조

피클이 Cargo Workspace를 초기화할 때 아래 크레이트 경계를 유지하면 플랫폼 독립 로직(`blackwall-core`)과 Windows 전용 OS 통합(`blackwall-svc`, `blackwall-tray`)이 깔끔하게 분리됩니다.

```text
BlackWall/
├── .gitattributes                    # *.sh/*.yml/*.rs/*.md LF 강제, *.ps1 CRLF 강제
├── .github/
│   └── workflows/
│       └── windows-ci.yml            # ubuntu 크로스체크 + windows-latest 네이티브 빌드/테스트/스모크 CI
├── AGENTS.md                         # AI 에이전트 공통 작업 규칙 및 3-Tier 검증/한도 원칙
├── README.md                         # 프로젝트 개요 및 운영 원칙
├── Cargo.toml                        # [workspace] resolver = "2", members = ["crates/*"]
├── docs/
│   ├── TDD.md                        # 상세 기획서 및 기술 설계서
│   ├── PICKLE_BRIEF.md               # 에이전트 '피클' 전용 개발 브리핑
│   ├── PROGRESS.md                   # 실시간 진행 상태, 한도 체크포인트, 커밋 보고 아카이브
│   ├── KNOWHOW.md                    # 누적 엔지니어링 노하우 지식베이스 (KH-XXX)
│   └── reports/
│       └── screenshots/              # 커밋별 UI/실검증 스크린샷 PNG 저장소
│
├── crates/
│   ├── blackwall-core/               # OS 비종속 코어 (Linux/Windows 크로스 플랫폼 단위 테스트 가능)
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── entropy.rs            # 3-청크(Head/Mid/Tail) 샘플링 Shannon Entropy
│   │       ├── scorer.rs             # 10초 슬라이딩 윈도우 링 버퍼 & 가중치 스코어러
│   │       ├── ipc.rs                # Named Pipe JSON/MsgPack 메시지 스키마
│   │       ├── canary.rs             # 카나리 파일 명명 규칙/헤더 생성기 & 경로 매처
│   │       ├── key_scanner.rs        # AES-128/192/256 키 스케줄 일관성 검사기
│   │       └── traits.rs             # ProcessControl, NetworkIsolator, FsWatcher 추상화 트레이트
│   │
│   ├── blackwall-intel/              # 위협 인텔리전스 DB & 서명 업데이터
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── bloom.rs              # 인메모리 Bloom Filter
│   │       ├── db.rs                 # SQLite WAL 스키마 및 CRUD
│   │       ├── yara_engine.rs        # Phase 2: yara-x 룰 컴파일/스캔 래퍼
│   │       ├── abusech.rs            # Phase 2: MalwareBazaar/ThreatFox 2-Tier 동기화
│   │       └── updater.rs            # Phase 2: GitHub Releases ETag + SHA256 + Ed25519
│   │
│   ├── blackwall-svc/                # Windows Session 0 방어 서비스 데몬
│   │   └── src/
│   │       ├── main.rs               # windows-service 엔트리포인트 + CLI --console 개발모드
│   │       ├── watcher.rs            # ReadDirectoryChangesW / USN + Phase 2 ferrisetw
│   │       ├── watchdog.rs           # Phase 2: KilledProcessCanary 디코이 상호 감시
│   │       ├── whitelist.rs          # WinVerifyTrust Authenticode + SHA256 PID 캐시
│   │       ├── freezer.rs            # NtSuspendProcess / NtResumeProcess & 트리 탐색
│   │       ├── dumper.rs             # VirtualQueryEx(MEM_PRIVATE|RW) + MiniDumpWriteDump
│   │       ├── wfp.rs                # WFP PID 아웃바운드 차단 & 호스트 전체 긴급 격리
│   │       └── pipe_server.rs        # \\.\pipe\BlackWallIPC (SDDL ACL 적용)
│   │
│   ├── blackwall-tray/               # Session 1+ 경량 트레이 UI
│   │   └── src/
│   │       ├── main.rs               # tray-icon + Win32 메시지 루프 (평시 < 7MB)
│   │       ├── pipe_client.rs        # Named Pipe 비동기/이벤트 클라이언트
│   │       └── dashboard.rs          # Phase 2: On-demand egui 창 (닫히면 Drop)
│   │
│   └── blackwall-sim/                # 무해 랜섬웨어 행위 시뮬레이터 (테스트 전용)
│       └── src/
│           └── main.rs               # --target-dir 가드 + 카나리/엔트로피/키 버퍼/워치독 시나리오
│
├── driver/
│   └── blackwall_flt/                # Phase 3: C/WDK FltMgr 미니필터 (.inf, .c, .h)
├── installer/
│   └── BlackWall.wxs                 # Phase 2: WiX v4/v5 원클릭 MSI 정의
└── scripts/
    ├── setup-linux-dev.sh            # Linux 에이전트용 무권한 Rust + Windows 타깃 부트스트랩
    ├── ci-smoke-windows.ps1          # GitHub Actions windows-latest 무해 시뮬레이터 스모크 검증
    └── vm-test/
        └── run-e2e.ps1               # Phase 1~3 VM 스냅샷 자동화 검증 스크립트
```

---

## 3. Phase별 완료 기준 (Definition of Done)

### Phase 1: MVP 완료 기준
- [ ] `.github/workflows/windows-ci.yml` (`ubuntu-latest` + `windows-latest`)에서 `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo build --workspace --release` 모두 통과
- [ ] `blackwall-core` 단위 테스트(`cargo test -p blackwall-core`) 전부 통과 (Linux/Windows 공통):
  - 샘플링 엔트로피 계산 정확도(저엔트로피 텍스트 vs 랜덤 고엔트로피 바이트)
  - 가중치 스코어러 10초 슬라이딩 윈도우 누적·감쇠 및 `Score >= 100` 트리거 검증
  - AES 키 스케줄 스캐너가 실제 확장된 AES-128/256 키 배열을 정확히 탐지하는지 검증
  - Trait 기반 Mock 파이프라인(탐지 → 동결 호출 → 격리 호출 → 덤프 호출 순서 검증)
- [ ] Windows CI 스모크(`scripts/ci-smoke-windows.ps1`) 또는 Windows 실기 검증에서:
  - `blackwall-svc --console` 기동 시 테스트 폴더에 카나리 파일(`!00_bw_canary_*`, `zzz_bw_canary_*`) 자동 배치
  - `blackwall-sim --target-dir C:\BlackWallSandbox` 실행 시 **Suspended 상태**로 동결됨 (`TerminateProcess` 미사용)
  - 격리 디렉터리에 `fast_rw_dump.bin`, `incident.json`, `key_candidates.json` 생성됨
  - WFP 필터에 의해 `blackwall-sim`의 로컬 테스트 소켓 아웃바운드 연결이 차단됨
- [ ] `blackwall-tray`에서 동결 알림 수신 후 **"오탐: 재개"** 클릭 시 WFP 차단 해제 + `NtResumeProcess` 복구 동작 확인 (Linux 에이전트 개발 시 `[PENDING_WINDOWS_HOST_VERIFY]` 표기 후 Windows 실기 핸드오프)
- [ ] 유휴 상태 60초 기준 `blackwall-svc` + `blackwall-tray` 합산 Working Set `< 25MB` 달성

### Phase 2: 인텔리전스 · ETW · 원클릭 인스톨러 완료 기준
- [ ] `ferrisetw`를 통해 파일 I/O 및 `vssadmin delete shadows`류 프로세스 생성 시 정확한 PID를 `< 50ms` 내 수신
- [ ] `KilledProcessCanary` 방식의 디코이 워치독 종료 시도 시 공격 프로세스 즉시 동결
- [ ] `yara-x` 스캐너 통합 및 SQLite + Bloom Filter가 정상 바이너리에 대해 디스크 I/O 없이 `Negative` 처리
- [ ] Abuse.ch Tier 1(무키 공개 스냅샷) + Tier 2(DPAPI 암호화된 Auth-Key 실시간 대조) 동작 검증
- [ ] 변조된 해시 또는 잘못된 Ed25519 서명을 가진 테스트 업데이트 패키지를 업데이터가 거부하고 기존 버전을 롤백 없이 유지함을 검증 (Linux 단위 테스트 가능)
- [ ] WiX `.msi` 인스톨러 빌드 및 클린 Windows 11 VM에서 1클릭 설치 → 재부팅 후 무인 보호 가동 검증

### Phase 3: 커널 미니필터 & 복구 고도화 완료 기준
- [ ] `blackwall_flt.sys` (C/WDK) 빌드 및 VM(`testsigning on` + `Driver Verifier`) 로드 성공
- [ ] `IRP_MJ_WRITE` / `IRP_MJ_SET_INFORMATION` 프리-라이트 차단으로 `blackwall-sim`의 첫 카나리 변조 쓰기 자체가 디스크에 반영되지 않고 차단됨 확인
- [ ] `ObRegisterCallbacks`로 비권한 프로세스의 `blackwall-svc` 강제 종료(`taskkill /F`) 차단 확인
- [ ] Driver Verifier 활성 상태에서 대량 I/O 스트레스 테스트 중 BSOD 0건 확인

---

## 4. 구현 시 핵심 주의사항 (피클 체크리스트)

1. **`blackwall-sim` 안전 가드레일 필수 구현**:
   - `--target-dir` 미지정 시 즉시 종료.
   - 경로가 `C:\Windows`, `C:\Program Files`, `%USERPROFILE%\Desktop`, `%USERPROFILE%\Documents` 등 실제 시스템/사용자 경로이거나 루트 드라이브(`C:\`)인 경우 실행을 거부하고 오직 전용 샌드박스 폴더(예: 이름에 `BlackWallSandbox` 포함 또는 빈 테스트 폴더 마커 파일 존재)에서만 동작하도록 강제하라.
2. **가상 키(Dummy Key) 테스트 패턴**:
   - `blackwall-sim`의 시나리오 C는 실제 파일에 피해를 주지 않으면서, 메모리 상에 고정된 테스트용 AES-256 확장 키 스케줄 버퍼를 할당해 둔 뒤 샌드박스 더미 파일을 변조한다. 이를 통해 `dumper.rs` + `key_scanner.rs`가 동결된 프로세스 RAM에서 해당 테스트 키를 정확히 복원하는지 100% 재현 가능하게 검증할 수 있다.
3. **IPC 권한 및 관리자 경계**:
   - `\\.\pipe\BlackWallIPC`는 일반 사용자가 상태를 조회(Read-only)할 수는 있되, 보호 일시 중지·화이트리스트 영구 등록·동결 해제는 관리자 권한 토큰 검증을 거치도록 설계하라.

---

## 5. 피클 자율 운영 프로토콜

### 5.1 일일/주간 한도 95% 안전 대기 및 재시작 절차
피클은 장기 무인 개발 중 한도 고갈로 중간 상태가 깨지는 것을 막기 위해 **95% 소프트 캡 + 5% 안전 버퍼** 원칙을 지킵니다.

1. **진입 조건 (Trigger)**:
   - 현재 일일(Daily) 또는 주간(Weekly) 토큰/요청 한도의 **95% 이상을 이미 사용**했거나,
   - 다음 기능 단위(구현 + 검증 + 커밋)를 진행할 경우 **95%를 넘길 것으로 예상**될 때.
2. **안전 정리 절차 (잔여 5% 버퍼 내 완료)**:
   - **새 작업 착수 금지**: 미완성 작업이 있다면 컴파일 가능한 안전 상태로 정리하거나 임시 변경을 롤백(stash/discard)한다.
   - **최종 커밋 & 푸시**: 이미 검증을 통과한 작업분과 `docs/KNOWHOW.md`, `docs/PROGRESS.md`를 `main`에 커밋·푸시해 `working tree clean`을 만든다.
   - **체크포인트 기록**: `docs/PROGRESS.md`의 한도 체크포인트 표에 `WAITING_QUOTA_RESET`, `중단 시각 (KST)`, `도달 한도 유형`, `추정 사용률`, `다음 초기화 예정 시각 (KST)`, `재개 시 첫 번째 실행 지시`를 기록한다.
   - **대기 보고**: 사용자에게 현재까지 완료된 커밋, 다음 초기화 예정 시각, 재개 예정 작업을 5줄 이내로 보고한다.
3. **대기 및 자동 재시작**:
   - 초기화 시각까지 **반복 폴링이나 불필요한 툴 호출을 하지 않고** 안전하게 대기한다.
   - 초기화 직후 첫 턴에서 `AGENTS.md`, `docs/PROGRESS.md`, `docs/KNOWHOW.md`를 순서대로 읽고 `에이전트 상태`를 `ACTIVE`로 복귀시킨 뒤 체크포인트의 다음 작업부터 바로 이어서 진행한다.

### 5.2 기능별 검증 · 커밋 게이트 및 사용자 직관 보고 템플릿
하나의 기능 단위가 완료될 때마다 **Tier 1(Linux 로컬, 가능 시) + Tier 2(GitHub Actions `windows-latest` CI)**를 통과한 뒤 커밋·푸시하고 아래 템플릿으로 보고합니다.

> **UI/화면 증빙 규칙**:
> - Linux에서 렌더링·캡처 가능한 화면(`egui` 프리뷰, CLI 시뮬레이션 결과)은 `docs/reports/screenshots/YYYYMMDD_<slug>.png`에 저장·커밋해 임베드합니다.
> - Win32 트레이 등 Windows 실기 전용 화면은 `[PENDING_WINDOWS_UI_CAPTURE]`로 표시하고, Windows CI Run 링크 + 상태/레이아웃 목업(ASCII/Mermaid) + Windows 실기 1줄 검증 명령을 대신 포함합니다.

```markdown
## [BlackWall 진행 보고] <기능명> (`<short_commit_hash>`)

### UI / 실행 화면 (또는 CI · 레이아웃 증빙)
- 상태: `CAPTURED` 또는 `[PENDING_WINDOWS_UI_CAPTURE]`
- (캡처 시) `![<화면 설명>](docs/reports/screenshots/YYYYMMDD_<slug>.png)`
- (CI 링크) GitHub Actions Run: `<https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/...>`

### 핵심 변경점
- **추가/수정 모듈**: `crates/<name>/src/<file>.rs` — 핵심 역할 1줄 설명
- **동작 요약**: 사용자 관점에서 무엇이 가능해졌는지 1~2줄 설명

### 검증 결과 요약 (3-Tier)
| 검증 Tier | 실행 항목 | 상태 | 핵심 수치 / 비고 |
| :--- | :--- | :---: | :--- |
| **Tier 1 (Linux 로컬)** | `cargo fmt --check` / `cargo test -p blackwall-core` / `cargo check --target x86_64-pc-windows-msvc` | PASS / SKIPPED(Rust 미설치) | 사유 또는 통과 수 |
| **Tier 2 (Windows CI)** | `.github/workflows/windows-ci.yml` (`clippy`, `cargo test --workspace`, `release`, `smoke`) | PASS | Run ID & 소요시간 |
| **Tier 3 (Windows 실기)** | 트레이 UI 실물 / 실제 WFP / Working Set RAM 실측 | PASS / `[PENDING_WINDOWS_HOST_VERIFY]` | 사용자 확인 명령: `...` |

### 축적된 노하우 & 다음 계획
- **신규 노하우 (`docs/KNOWHOW.md`)**: `KH-XXX` (요약) / 없으면 `신규 항목 없음`
- **다음 예정 작업**: `<다음 기능명>` (현재 예상 한도 여유: Daily `XX%` / Weekly `XX%`)
```

### 5.3 노하우 축적 · 조회 루프 (`docs/KNOWHOW.md`)
```text
[작업/에러 발생] ──▶ docs/KNOWHOW.md 색인/태그 먼저 검색
                          │
        ┌─────────────────┴─────────────────┐
        ▼ (해결책 있음)                      ▼ (신규 문제)
   즉시 재활용하여 구현                 디버깅·실검증으로 해결책 확정
                                            │
                                            ▼
                               커밋 전 docs/KNOWHOW.md에 KH-XXX 추가
```

### 5.4 Linux 에이전트 환경 대응 및 3-Tier 검증 전략
피클이 **Linux 머신(Rust 미설치 가능)**에서 개발할 때 막히지 않도록 아래 3가지 시나리오를 표준으로 채택합니다.

| 시나리오 | 조건 | 피클의 행동 지침 |
| :--- | :--- | :--- |
| **시나리오 A: Linux + Rust 설치 성공** | `bash scripts/setup-linux-dev.sh`가 `$HOME/.cargo` 설치 및 `x86_64-pc-windows-msvc` 타깃 추가에 성공 | 1) 로컬에서 `cargo fmt`, `cargo test -p blackwall-core`, `cargo check --target x86_64-pc-windows-msvc`를 즉시 돌려 빠르게 디버깅<br>2) 기능 완료 시 커밋·푸시 후 Tier 2(`windows-ci.yml`)로 Windows MSVC 빌드·테스트·스모크 최종 검증 |
| **시나리오 B: Linux + Rust 설치 불가** | 오프라인/방화벽/컨테이너 권한 제한으로 `rustup` 설치 실패 (`exit 2`) | 1) **중단하지 않고** OS 추상화 규칙에 따라 Rust 코드 작성<br>2) 커밋·푸시 후 `gh run watch`로 `.github/workflows/windows-ci.yml`(`ubuntu-latest` + `windows-latest`) 실행<br>3) 실패 시 `gh run view --log-failed`를 읽어 수정 커밋 반복 (원격 컴파일러/테스트 서버 활용) |
| **시나리오 C: Windows 실기 검증 필요 항목** | Win32 트레이 아이콘 캡처, 실제 UAC/Session 0 서비스, Host RAM/CPU 실측 | `[PENDING_WINDOWS_HOST_VERIFY]` / `[PENDING_WINDOWS_UI_CAPTURE]`로 `docs/PROGRESS.md`에 기록하고 CI 아티팩트(`.exe`) + 확인용 PowerShell 명령을 보고한 뒤 다음 Phase/모듈 개발을 이어감 |
