# BlackWall (블랙월)

**개인용 경량 원클릭 랜섬웨어 방어 및 즉각 대응 시스템**

BlackWall은 상용 보안 솔루션의 무거운 상시 점유율 없이 개인 PC에서 백그라운드로 조용히 동작하며, 랜섬웨어 행위 감지 즉시 프로세스를 **강제 종료(Terminate)하지 않고 일시 정지(Suspend)** 하여 RAM 상의 암호화 키를 보존·추출하고 네트워크를 격리하는 경량 엔드포인트 방어 시스템입니다.

---

## 핵심 비전

1. **원클릭 설치 및 무인 운영**
   - 단일 MSI 인스톨러 실행만으로 Windows 서비스 등록, 카나리 미끼 배치, 트레이 자동 실행, 위협 DB 초기화를 완료하고 재부팅 후에도 무인 운영됩니다.
2. **초경량 리소스 최적화**
   - Rust 코어 엔진과 3단계 이벤트 필터링(Fast/Medium/Slow Path), 인메모리 Bloom Filter를 결합하여 유휴 CPU 0.5% 미만, 총 상시 RAM(서비스 + 트레이 합산) Private Bytes 15MB 미만 · Working Set 46MB 미만을 목표로 설계되었습니다.
3. **선제적 방어 + 즉각적 사후 대응**
   - 카나리 파일·대량 I/O·엔트로피 급증·디코이 프로세스 종료(`KilledProcessCanary` 패턴)를 실시간 가중치 스코어링으로 포착해 `NtSuspendProcess`로 즉시 동결하고, WFP 네트워크 격리 및 메모리 덤프/키 후보 추출을 수행합니다.

---

## 주요 문서

- **[상세 기획서 및 기술 설계서 (TDD)](./docs/TDD.md)** — 전체 아키텍처, 기술 스택, 모듈별 상세 설계, 성능 최적화 전략, Phase 1~3 로드맵, VM 자동화 테스트 파이프라인 및 기술적 허들 대응 방안
- **[에이전트 '피클(Pickle)' 개발 브리핑 및 킥오프 프롬프트](./docs/PICKLE_BRIEF.md)** — 피클에게 바로 전달할 수 있는 복붙용 프롬프트, 권장 모노레포 구조, Phase별 완료 기준(DoD), 자율 운영 프로토콜
- **[개발 진행 현황 및 한도 체크포인트](./docs/PROGRESS.md)** — 현재 Phase 상태, 한도 95% 안전 대기/재개 체크포인트, 커밋별 UI·실검증 보고 아카이브
- **[개발 노하우 지식베이스](./docs/KNOWHOW.md)** — 구현·디버깅·성능 튜닝·Windows API 함정 해결 노하우 (`KH-XXX`)
- **[에이전트 공통 작업 규칙](./AGENTS.md)** — 본 저장소에서 작업하는 모든 AI 코딩 에이전트가 준수해야 하는 아키텍처 불변 원칙과 안전 가드레일
- **[문제 해결 안내](./docs/TROUBLESHOOTING.md)** — 화면에서 마주치는 상황별 확인 방법과 진단 명령
- **[프로그램 자동 업데이트 설정 안내](./docs/RELEASE_SETUP.md)** — 서명 키·릴리즈 워크플로·업데이트 정책(`off`/`notify`/`auto`)

---

## 명령줄 도구 (Phase 3)

서비스 바이너리 하나가 방어·복구·진단을 모두 담당합니다.

```powershell
# 추출 키로 파일 복구 (사전 확인 → 실행)
blackwall-svc --recover "C:\ProgramData\BlackWall\Quarantine\<incident>" --dry-run
blackwall-svc --recover "…\<incident>" --recover-scan "C:\Users\me\Documents" `
               --recover-output "C:\Recovered" --recover-backup "C:\Recovered\encrypted"

# 중단된 복구를 이어서 (끝난 파일은 다시 읽지 않습니다) + 진행률을 기계가 읽는 JSON 줄로
blackwall-svc --recover "…\<incident>" --recover-output "C:\Recovered" --resume --progress-jsonl --json

# 자가진단 17항목 (PASS/WARN/FAIL + 조치 힌트, 기계 판독 JSON, 자기치유가 기본 · --no-repair로 끔)
blackwall-svc --doctor
blackwall-svc --doctor --json

# 허용 목록에서 항목 하나만 안전하게 제거 (원자적 쓰기 · BOM/UTF-16 읽기 · 손상 파일은 거부)
blackwall-svc --allowlist-remove "C:\Tools\agent.exe" --json

# 위협 인텔리전스 1회 동기화 (실제 TLS = WinHTTP/Schannel, 실패하면 조용히 오프라인)
blackwall-svc --sync-feed-only
```

- 복구는 **검증된 파일만** 씁니다: `BWLK` 컨테이너의 평문 SHA-256이 일치해야 하고, 컨테이너 헤더가 없는 파일은 파일 시그니처·엔트로피로 추정만 하므로 `--accept-probable` 없이는 쓰지 않습니다. 원본(`.locked`/`.enc`)은 삭제되지 않습니다.
- `--doctor`는 없는 선택 요소(커널 드라이버·폰트·드라이버 스테이징)를 `FAIL`이 아니라 `WARN`으로 보고합니다. 손상된 DB·설정 파일만 `<이름>.corrupt-<시각>`으로 옮기고 새로 만듭니다(`--no-repair`로 끔). 다른 프로세스가 잡고 있는 `intel.db`는 **손상이 아니라 `busy`** 로 보고하고 아무것도 옮기지 않으며, 새 버전이 만든 스키마(`user_version`이 더 높음)는 옛 빌드가 되돌려 쓰지 않고 열기를 거부합니다. 이전 실행이 남긴 **격리 마커·잔여 필터**는 살아있는 서비스가 소유하지 않았을 때만 정리하고 `FIXED`로 보고합니다.
- 복구는 중단·재개가 안전합니다: 출력 폴더의 `recover_checkpoint.json`이 파일마다 갱신되고, `--resume`은 그 기록을 그대로 믿지 않고 **암호화 파일 크기·mtime과 기록된 평문의 SHA-256을 다시 확인**한 뒤 끝난 파일만 건너뜁니다. 체크포인트가 깨져 있으면 경고만 하고 처음부터 하며, 사본을 만들지 않습니다.
- 피드 동기화는 `--sync-feed-url`로 미러·오프라인 번들을 가리킬 수 있고, 서비스 기동 시에는 `--sync-feed`가 같은 일을 합니다.
- `--doctor`의 `service-recovery` 검사는 SCM의 재시작 사다리를 **읽어서** 비교합니다(`QueryServiceConfig2W`). `sc failure`나 그룹 정책이 사다리를 약화시킨 상태는 `WARN`, 권한이 있는 `--repair` 실행에서 다시 적용되면 `FIXED`입니다.
- 허용 목록에 있는 경로의 **바이너리 해시가 바뀌면** 그 결정은 적용되지 않고 평소대로 동결되며, 사건 기록(`incident.json`)·대시보드 배너·타임라인에 "허용 목록 경로에서 바이너리 해시가 변경되어 차단됨"으로 남습니다.
- 복구·보존·디코이 배치는 폴더 안의 **심볼릭 링크와 정션(리파스 포인트)을 따라가지 않습니다**(`skipped_links`로 보고). 폴더 밖으로 나가는 순회와 무한 루프를 함께 막습니다.

---

## 자율 에이전트 개발 운영 원칙

1. **지속 개발 & 한도 95% 안전 대기/재시작**: 일일 또는 주간 한도 95% 도달·초과 예상 시 검증 통과분을 커밋하고 `docs/PROGRESS.md`에 체크포인트를 기록한 뒤, 다음 초기화 시각까지 안전하게 대기했다가 초기화 직후 중단 지점부터 자동 재시작합니다.
2. **Linux 에이전트 + Windows CI 3-Tier 검증**: Linux 개발 에이전트가 Rust가 없거나 Windows 실행이 불가해도 막히지 않도록 `scripts/setup-linux-dev.sh`(무권한 Rust + Windows 크로스체크) 및 `.github/workflows/windows-ci.yml`(`windows-latest` 자동 빌드/테스트/스모크 CI)를 1급 검증 게이트로 활용합니다.
3. **기능별 검증 후 커밋 + 직관 보고**: 모든 기능은 Tier 1/2 검증을 통과할 때마다 즉시 커밋·푸시하며, UI/실행 화면 캡처(`docs/reports/screenshots/`) 또는 `[PENDING_WINDOWS_UI_CAPTURE]` 증빙(CI Run + 레이아웃)과 변경점을 보고합니다.
4. **노하우 축적 및 선조회**: 개발 중 얻은 기술 노하우는 `docs/KNOWHOW.md`에 기록하고, 새 작업·디버깅 시 먼저 조회해 재활용합니다.

---

## 목표 리포지토리 구조

```text
BlackWall/
├── .gitattributes            # *.sh/*.yml/*.rs/*.md LF 강제, *.ps1 CRLF 강제
├── .github/
│   └── workflows/
│       ├── windows-ci.yml    # ubuntu 크로스체크 + windows-latest 네이티브 빌드/테스트/스모크 CI
│       └── release.yml       # v* 태그 릴리즈: 빌드 → 매니페스트 → Ed25519 서명 → 업로드
├── AGENTS.md                 # AI 에이전트 공통 작업 지침
├── README.md                 # 프로젝트 개요
├── Cargo.toml                # Rust Workspace 매니페스트
├── docs/
│   ├── TDD.md                # 상세 기획서 및 기술 설계서
│   ├── PICKLE_BRIEF.md       # 에이전트 '피클' 전용 개발 브리핑
│   ├── PROGRESS.md           # 진행 현황, 한도 체크포인트, 커밋 보고 아카이브
│   ├── KNOWHOW.md            # 엔지니어링 노하우 지식베이스 (KH-XXX)
│   ├── TROUBLESHOOTING.md    # 사용자용 문제 해결 안내
│   ├── RELEASE_SETUP.md      # 프로그램 자동 업데이트 소유자 설정 안내
│   └── reports/
│       └── screenshots/      # 기능별 UI 및 실검증 스크린샷 저장소
├── crates/
│   ├── blackwall-core/       # 공용 타입, IPC 프로토콜, 가중치 스코어러, 엔트로피/화이트리스트
│   ├── blackwall-svc/        # Windows Session 0 방어 서비스 (감시/동결/덤프/WFP)
│   ├── blackwall-tray/       # 경량 System Tray UI & On-demand 대시보드
│   ├── blackwall-intel/      # SQLite WAL, Bloom Filter, Abuse.ch 2-Tier & GitHub 업데이터
│   └── blackwall-sim/        # 격리 테스트용 무해 랜섬웨어 행위 시뮬레이터
├── driver/
│   └── blackwall_flt/        # Phase 3: C/WDK FltMgr 커널 미니필터 드라이버
├── installer/                # WiX Toolset v4/v5 원클릭 MSI 인스톨러 정의
└── scripts/
    ├── setup-linux-dev.sh    # Linux 에이전트용 무권한 Rust + Windows 타깃 부트스트랩
    ├── ci-smoke-windows.ps1  # Windows CI 무해 시뮬레이터 스모크 검증
    └── vm-test/              # Hyper-V / VirtualBox 스냅샷 기반 자동화 E2E 검증 스크립트
```

---

## 안전 및 테스트 경고

> **주의:** 실제 랜섬웨어 샘플 바이너리를 호스트 개발 PC에서 절대 다운로드하거나 실행하지 마십시오.  
> 모든 탐지, 동결, 메모리 덤프 및 네트워크 격리 테스트는 반드시 격리된 전용 테스트 디렉터리를 대상으로 동작하는 무해 시뮬레이터(`blackwall-sim`)와 스냅샷 복원 기능이 있는 격리된 VM(가상머신) 환경에서만 수행해야 합니다.
