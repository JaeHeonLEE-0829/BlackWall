# BlackWall (블랙월) 상세 기획서 및 기술 설계서 (TDD)

- **프로젝트명**: BlackWall (블랙월)
- **문서 성격**: 실무 구현용 상세 기획서 & 기술 설계서 (Technical Design Document)
- **대상 플랫폼**: Windows 10 / Windows 11 (x64, 향후 ARM64 확장 고려)
- **문서 버전**: `v1.0-draft`
- **작성 목적**: 자율 코딩 에이전트 **피클(Pickle)** 및 개발팀이 즉시 리포지토리 스캐폴딩부터 Phase 1~3 구현, VM 자동화 검증까지 일관된 기준으로 수행할 수 있도록 기술적 사양과 의사결정 근거를 명세한다.

---

## 0. 프로젝트 핵심 비전 및 비기능 요구사항 (NFR)

### 핵심 비전
1. **원클릭 설치 및 무인 운영**: 단일 `.msi` 인스톨러 실행만으로 Windows 서비스 등록, 카나리 미끼 파일 배치, 트레이 UI 자동 실행, 로컬 위협 DB 초기화를 완료하고 재부팅 후 사용자 개입 없이 자가 업데이트하며 동작한다.
2. **초경량 리소스 최적화**: 상시 백그라운드 대기 시 CPU·메모리 점유율을 극단적으로 낮춰 게이밍·개발·저사양 노트북 환경에서도 체감 성능 저하가 없도록 한다.
3. **선제적 방어 + 즉각적 사후 대응**: 악성 행위 감지 시 프로세스를 즉시 강제 종료(`TerminateProcess`)하지 않고 **일시 정지(`NtSuspendProcess`)** 하여 RAM 상의 암호화 키 유실을 방지하고, 메모리 덤프(및 키 후보 추출)와 네트워크 격리(WFP)를 동시에 수행한다.

### 목표 성능 지표 (KPI / NFR)

| 항목 | 목표 수치 | 측정 조건 및 비고 |
| :--- | :--- | :--- |
| **유휴 CPU 점유율 (Idle)** | `< 0.5%` | 일반 웹 브라우징/문서 작업 중 서비스 + 트레이 합산 |
| **부하 시 CPU 점유율 (Burst)** | `< 5.0%` | 대량 파일 컴파일/압축 해제 시 화이트리스트 + Fast-Path 동작 |
| **서비스 상시 RAM (`blackwall-svc`)** | Private Bytes `< 10 MB`, Working Set `< 32 MB` | Working Set은 공유 이미지 페이지를 포함한다. 실측(VM `--console` 유휴: Working Set 20.21 MB / Private 5.31 MB(12-14), 26.95 MB / 6.48 MB(12-16, ETW 세션 활성 + 덤프 688 KB 뒤), CI 러너 유휴: 16.21 MB 중 이미지·공유 12.88 MB, Private Working Set 3.33 MB, Private Bytes 5.30 MB, 실행 파일 7.71 MB). **제품이 커밋한 몫(Private)은 10 MB 그대로**이고, Working Set 상한만 ETW 소비자·TLS 스택이 매핑한 이미지 페이지 몫(20.47 MB, CI 12.88 MB)을 담도록 32 MB로 올렸다(이슈 #7 요청 4·#17, `KH-172`·`KH-186`) |
| **트레이 UI 상시 RAM (`blackwall-tray`)** | Private Bytes `< 5 MB`, Working Set `< 14 MB` | 대시보드 창 닫힘 상태(아이콘 + 메시지 루프만 유지). VM 실측 9.29 MB / 1.33 MB(12-14), 10.44 MB / 1.76 MB(12-16) |
| **총 상시 RAM 합계** | Private Bytes `< 15 MB`, Working Set `< 46 MB` | 서비스 + 트레이 합산 상한. 원래의 `< 25 MB` 의도는 Private 기준으로 지켜지고(실측 6.6~8.3 MB), Working Set 상한은 `+crt-static`(이슈 #6)으로 늘어난 이미지 페이지와 ETW·TLS가 매핑한 시스템 DLL 몫을 담는다(이슈 #17, `KH-186`) |
| **탐지 → 프로세스 동결 지연** | `< 150 ms` | 카나리 변조 또는 임계 스코어 도달 시점 ~ `NtSuspendProcess` 완료. **측정값은 `incident.json`의 `freeze_latency_ms`**(= `response_timings.freeze_latency_ms`, 프로세스 트리 열거 + 모든 suspend). `latency_ms`는 격리·덤프까지 감싼 전체 응답으로, 150 ms 판정에 쓰지 않고 검토용으로 계속 기록한다(이슈 #17, `KH-185`) |
| **네트워크 격리 지연** | `< 250 ms` | 동결 직후 WFP PID 아웃바운드 차단 필터 적용 완료. 측정값은 `response_timings.isolate_ms`(VM E2E가 검사한다) |
| **부팅 후 보호 개시 시간** | `< 3 sec` | Windows Session 0 서비스 시작 → 감시 루프 활성 완료 |

---

## 1. 시스템 전체 아키텍처 다이어그램

BlackWall은 **권한 분리(Session 0 서비스 ↔ Session 1+ 트레이 UI)**, **3단계 이벤트 필터링 파이프라인**, **단계적 커널 확장(Phase 1~2 유저모드 → Phase 3 커널 미니필터)** 구조를 따른다.

### 1.1 전체 컴포넌트 아키텍처

```mermaid
flowchart TB
    subgraph Ext["External Threat & Open-Source Feeds"]
        MB["MalwareBazaar API (abuse.ch)"]
        TF["ThreatFox API (abuse.ch)"]
        GH["GitHub Releases (YARA-Forge / Decoders / BlackWall)"]
    end

    subgraph UserSession["User Space - Session 1+ (Logged-on User)"]
        TRAY["blackwall-tray.exe (System Tray & On-Demand UI)"]
    end

    subgraph ServiceSession["User Space - Session 0 (LocalSystem Service: blackwall-svc.exe)"]
        IPC["Named Pipe Server (\\.\pipe\BlackWallIPC, SDDL Restricted)"]

        subgraph Watch["1. Watch & Telemetry Engine"]
            CANARY["Canary File Watcher (ReadDirectoryChangesW / USN)"]
            DECOY["Decoy Watchdog (KilledProcessCanary Pattern)"]
            ETW["ETW Consumer (ferrisetw: Process / File / Net)"]
        end

        subgraph Analyze["2. Behavior Analysis & Scoring Engine"]
            FAST["Fast-Path Filter (Whitelist / Signed / Noise Drop)"]
            SCORE["Weighted Behavioral Scorer (10s Sliding Window)"]
            ENT["Sampled Entropy Calculator (Head/Mid/Tail Chunks)"]
            YARA["YARA-X Rule Scanner (Background Slow-Path)"]
        end

        subgraph Respond["3. Freeze, Dump & Containment Engine"]
            FREEZE["Process Tree Freezer (NtSuspendProcess)"]
            DUMP["Memory Dumper & Key Artifact Scanner"]
            WFP["WFP Network Isolator (PID / Host Block)"]
            QUAR["Quarantine Vault (%ProgramData%\BlackWall\Quarantine)"]
        end

        subgraph Intel["4. Threat Intel & Signed Auto-Updater"]
            BLOOM["In-Memory Bloom Filter (O(1) Hash Pre-check)"]
            SQLITE["SQLite WAL DB (IOC Hash / C2 IP / Incidents)"]
            UPD["Signed Updater (ETag + SHA-256 + Ed25519 + Dry-Run)"]
        end
    end

    subgraph KernelSpace["Kernel Space (Phase 3 Expansion)"]
        FLT["blackwall_flt.sys (FltMgr Minifilter: Pre-Write / Pre-SetInfo)"]
        SELF["ObRegisterCallbacks (Service & Process Self-Defense)"]
    end

    MB -->|"Tier 2: Auth-Key HTTPS"| UPD
    TF -->|"Tier 2: Auth-Key HTTPS"| UPD
    GH -->|"Tier 1: ETag Conditional HTTPS"| UPD
    UPD -->|"Atomic Swap & Dry-Run"| SQLITE
    SQLITE -->|"Startup / Delta Sync"| BLOOM

    TRAY <-->|"JSON/MsgPack over Named Pipe"| IPC
    IPC <--> SCORE
    IPC <--> FREEZE
    IPC <--> WFP
    IPC <--> UPD

    CANARY --> FAST
    DECOY -->|"Watchdog Killed Signal"| SCORE
    ETW --> FAST
    FLT -.->|"FltMgr Comm Port (\\BlackWallFltPort)"| FAST
    SELF -.->|"Protect Service Handle"| ServiceSession

    FAST -->|"Suspicious Event"| SCORE
    FAST -->|"First-Seen Binary"| BLOOM
    BLOOM -->|"Maybe Hit"| SQLITE
    SCORE -->|"Score >= 60: Slow Inspect"| ENT
    SCORE -->|"Score >= 60: Binary Scan"| YARA
    ENT --> SCORE
    YARA --> SCORE

    SCORE -->|"Score >= 100 (Critical)"| FREEZE
    FREEZE -->|"1. Suspend Tree"| WFP
    WFP -->|"2. Block Outbound"| DUMP
    DUMP -->|"3. Save Dump & Key Candidates"| QUAR
    FREEZE -->|"Alert Push"| IPC
```

### 1.2 탐지 → 동결 → 덤프 → 격리 시퀀스

```mermaid
sequenceDiagram
    autonumber
    participant Proc as "Suspect Process (PID X)"
    participant Watch as "Watch Engine (Canary / ETW / Minifilter)"
    participant Score as "Weighted Scorer & Fast-Path"
    participant Resp as "Responder (Freeze / WFP / Dump)"
    participant Tray as "blackwall-tray.exe (User Alert)"

    Proc->>Watch: "!00_bw_canary_01.docx 변조 또는 대량 고엔트로피 쓰기"
    Watch->>Score: "FileWrite / Rename 이벤트 전달 (PID X)"
    Score->>Score: "화이트리스트 미해당 확인 -> 가중치 합산 (Score >= 100)"
    Score->>Resp: "CRITICAL_TRIGGER(PID X, reason, evidence)"
    par "병렬 즉시 방어 (< 150ms 목표)"
        Resp->>Proc: "NtSuspendProcess(PID X 및 자식 프로세스 트리)"
        Resp->>Resp: "WFP 필터 추가: PID X 아웃바운드 전체 차단"
    end
    Resp->>Resp: "MEM_PRIVATE + PAGE_READWRITE 힙/스택 우선 덤프 생성"
    Resp->>Tray: "Named Pipe 알림 푸시 (동결 상태 & 위협 근거)"
    par "백그라운드 오프라인 분석"
        Resp->>Resp: "AES 키 스케줄 / 고엔트로피 키 후보 스캔 -> key_candidates.json"
        Resp->>Resp: "필요 시 MiniDumpWithFullMemory 보조 기록"
    end
    Tray-->>Resp: "사용자 선택: [프로세스 종료] / [오탐: 재개+화이트리스트] / [전체 호스트 격리]"
```

---

## 2. 권장 기술 스택 및 선정 이유

### 2.1 핵심 기술 스택 매트릭스

| 계층 | 선정 기술 / 크레이트 | 선정 이유 및 대안 비교 |
| :--- | :--- | :--- |
| **코어 서비스 & 엔진** | **Rust (Stable, Edition 2021/2024)** | C/C++ 수준의 네이티브 성능과 정밀한 메모리 제어력을 제공하면서도 컴파일 타임 소유권 검증으로 UAF/버퍼 오버플로 등 보안 에이전트 자체의 치명적 취약점을 원천 차단한다. GC(가비지 컬렉터)가 없어 C#(.NET)/Go 대비 상시 메모리 점유율을 10~18MB 수준으로 유지하기 유리하다. |
| **Windows API 바인딩** | **`windows` (`windows-rs`), `windows-service`** | Microsoft 공식 유지보수 Rust 바인딩으로 `ReadDirectoryChangesW`, `OpenProcess`, `VirtualQueryEx`, `ReadProcessMemory`, `MiniDumpWriteDump`, `WinVerifyTrust`, WFP(`FwpmEngineOpen0`), `ntdll!NtSuspendProcess`를 안전하게 래핑할 수 있다. |
| **ETW 텔레메트리** | **`ferrisetw` (또는 경량 `StartTraceW` 래퍼)** | Phase 2에서 프로세스 생성/종료(`Microsoft-Windows-Kernel-Process`), 파일(`Kernel-File`), 네트워크(`Kernel-Network`) 이벤트를 커널 드라이버 없이 저오버헤드로 수신한다. |
| **YARA 시그니처 엔진** | **`yara-x` (VirusTotal 공식 Rust 구현)** | 기존 C 기반 `libyara`의 메모리 안전성 이슈와 빌드 복잡성(LLVM/C 툴체인)을 제거하고, 멀티스레드 환경에서 안전한 룰 컴파일·스캔 및 우수한 성능을 제공한다. |
| **로컬 위협 DB** | **SQLite (`rusqlite`, `bundled` + WAL) + Bloom Filter** | 별도 DB 데몬 없이 단일 파일로 동작하며, `WAL` 모드와 작은 페이지 캐시(`2MB`)로 읽기/쓰기 경합과 RAM 사용량을 최소화한다. 인메모리 Bloom Filter를 앞에 두어 정상 파일 해시 조회 시 디스크 I/O를 0건으로 줄인다. |
| **네트워크 & 암호화** | **`reqwest` (`rustls-tls`), `sha2`, `ed25519-dalek`** | OpenSSL 네이티브 DLL 의존성을 제거해 단일 바이너리 배포를 단순화하며, 업데이트 패키지 무결성과 Ed25519 서명을 순수 Rust로 검증한다. |
| **트레이 UI & 대시보드** | **`tray-icon` + Win32 메뉴 / On-demand `egui` (`eframe`)** | 상시 실행 프로세스는 트레이 아이콘 + 메시지 루프만 유지(`~4~7MB` RAM). 사용자가 '상태 보기'를 클릭할 때만 대시보드 창을 지연 생성하고 닫으면 즉시 GPU/렌더링 메모리를 해제한다. (Electron/상시 WebView2는 유휴 RAM 100MB+ 점유로 제외) |
| **커널 미니필터 (Phase 3)** | **C (WDK + `FltMgr` Minifilter)** | Windows 커널 미니필터(`FltRegisterFilter`, `IRP_MJ_WRITE`)는 Microsoft 공식 WDK/C 환경이 가장 안정적이며 WHQL/Attestation 서명 파이프라인과 호환된다. `canary-driver` 패턴을 차용하되 커널 로직을 최소화한다. |
| **원클릭 인스톨러** | **WiX Toolset v4/v5 (`.msi`)** | Windows 표준 설치 규격으로, 서비스 등록(`ServiceInstall`), 크래시 자동 재시작 복구, 트레이 로그온 실행, 클린 제거/업그레이드를 단일 `.msi` 클릭으로 처리한다. |
| **위협 인텔리전스 소스** | **Abuse.ch (`MalwareBazaar`, `ThreatFox`), YARA-Forge** | 무료 커뮤니티 위협 DB와 검증된 오픈소스 YARA 룰셋을 결합한다. (2025+ Abuse.ch `Auth-Key` 정책 반영은 3.3절 참조) |

---

## 3. 핵심 모듈별 상세 설계

### 3.1 감시 엔진 & 가중치 행위 스코어링 (Watch Engine)

참고 오픈소스 메커니즘을 BlackWall의 유저모드/하이브리드 구조에 맞게 통합한다.

| 참고 메커니즘 | 차용하는 핵심 아이디어 | BlackWall 적용 모듈 |
| :--- | :--- | :--- |
| **`canary-driver`** | 사용자 데이터 디렉터리에 미끼 파일을 배치하고 수정/삭제/이름변경 시도 즉시 포착 | `Canary Watcher` + Phase 3 `blackwall_flt.sys` Pre-Write 차단 |
| **`KilledProcessCanary`** | 다수의 워치독/디코이 서비스가 서로 생존을 감시하여 선행 킬(Kill) 행위 즉시 탐지 | `Decoy Watchdog` (`blackwall-wd-*.exe` 경량 슬립 워치독 또는 Named Event 감시) |
| **`kestrel-edr`** | Rust 기반 경량 엔드포인트 텔레메트리(ETW) + 로컬 룰셋 평가 파이프라인 | `ETW Consumer` + `yara-x` + `Weighted Scorer` |
| **`RansomGuard`** | 단일 이벤트 오탐을 줄이는 가중치 행위 스코어링 + 프로세스 동결 + 메모리 키 추출 | `Weighted Behavioral Scorer` + `Process Freezer` + `Key Artifact Scanner` |

#### A. 카나리(미끼) 파일 배치 전략
- **배치 위치**:
  - 주요 사용자 경로: `%USERPROFILE%\Desktop`, `Documents`, `Pictures`, `Downloads`, 보조 고정 드라이브(`D:\`, `E:\` 등) 루트 하위 숨김/보호 테스트 폴더가 아닌 일반 탐색 가능 폴더.
  - 각 폴더에 알파벳 오름차순 최상단(`!00_bw_canary_01.docx`, `!00_bw_canary_02.xlsx`)과 최하단(`zzz_bw_canary_03.pdf`, `zzz_bw_canary_04.txt`) 파일을 배치한다. 대부분의 랜섬웨어가 디렉터리를 순회하며 알파벳 순(또는 역순)으로 암호화할 때 가장 먼저 미끼를 건드리도록 유도하기 위함이다.
- **미끼 파일 내용**:
  - 실제 정상 문서 매직 바이트(ZIP/OOXML 헤더, PDF `%PDF-1.4` 헤더 등)를 포함한 **저엔트로피($H \approx 3.0 \sim 4.5$)** 더미 데이터(4KB~16KB)로 구성하여 엔트로피 변화량($\Delta H$) 계산이 명확히 드러나도록 한다.
  - 파일 속성은 `FILE_ATTRIBUTE_HIDDEN`을 과도하게 쓰지 않되(일부 랜섬웨어가 숨김 파일 스킵), 탐색기 UX 방해를 줄이기 위해 폴더당 2~3개로 제한하고 메타데이터 DB에 절대경로와 기준 SHA-256 해시를 등록한다.
- **정상 OS/클라우드 동기화 필터링**:
  - `SearchIndexer.exe`, `OneDrive.exe`, `Dropbox.exe`, `MsMpEng.exe` 등 서명된 시스템/동기화 프로세스의 **읽기(`FILE_READ_DATA`)** 이벤트는 Fast-Path에서 즉시 무시한다. 카나리 파일은 **쓰기·덮어쓰기·이름변경·삭제**가 일어날 때만 점수를 부여한다.

#### B. 가중치 행위 스코어링 모델 (Weighted Behavioral Scorer)
- 각 PID별로 **10초 슬라이딩 윈도우(링 버퍼)**를 유지하며, 부모-자식 프로세스 그룹(Process Group) 단위로 점수를 합산한다(멀티프로세스 분산 암호화 우회 방지).
- **임계치 정책**:
  - `Score >= 100`: **CRITICAL** — 즉시 `NtSuspendProcess` 동결 + WFP 격리 + 메모리 덤프 실행.
  - `60 <= Score < 100`: **SUSPICIOUS** — 해당 프로세스 바이너리 SHA-256 DB 조회 및 `yara-x` 정밀 스캔 트리거, 집중 감시 모드 전환.
  - `Score < 60`: **NORMAL / NOISE** — 윈도우 만료 시 자동 감쇠(Decay).

| 탐지 시그널 (Signal) | 세부 조건 | 가중치 | 참고 출처/근거 |
| :--- | :--- | :---: | :--- |
| **카나리 파일 변조** | 등록된 카나리 파일에 대한 Write / Rename / Delete (`!00_bw_canary_*` 등) | **+100** | `canary-driver` |
| **디코이 워치독 종료 시도** | BlackWall 워치독 프로세스/서비스에 대한 `Terminate` / `OpenProcess(PROCESS_TERMINATE)` 시도 | **+90** | `KilledProcessCanary` |
| **백업/복구 무력화 명령** | `vssadmin delete shadows`, `wmic shadowcopy delete`, `wbadmin delete catalog`, `bcdedit /set {default} recoveryenabled No` 커맨드라인 탐지 (Phase 4에서 `bcdedit bootstatuspolicy ignoreallfailures`, `wbadmin delete systemstatebackup`, PowerShell WMI/CIM `Win32_ShadowCopy` 삭제 추가) | **+100** *(v4.4에서 80 → 100 상향: 비신뢰 트리의 첫 복구 무력화 명령에서 즉시 동결, 정상 `list`/`enum`/`recoveryenabled Yes` 비오탐 유지)* | ETW ProcessStart / `RansomGuard` |
| **로컬 위협 DB / YARA 일치** | 실행 바이너리 SHA-256이 `ioc_hashes`에 일치 또는 `yara-x` 랜섬웨어 룰 매칭 | **+100** | `kestrel-edr` / MalwareBazaar |
| **C2 IP/도메인 통신 시도** | 프로세스 아웃바운드 목적지가 `ioc_network` C2 목록과 일치 | **+75** | ThreatFox / ETW Network |
| **대량 파일 변조/확장자 변경** | 5초 내 서로 다른 15개 이상 파일 Write + 확장자 일괄 변경(`.locked`, `.enc` 등 신규 확장자 생성) | **+50** | `RansomGuard` |
| **샘플링 엔트로피 급증** | 수정 후 파일 엔트로피 $H \ge 7.2$ 이고 이전/확장자 기준 대비 $\Delta H \ge 1.5$ (`.zip`, `.7z`, `.png`, `.mp4`, `.jpg` 등 기압축 포맷 제외) | **+45** | Shannon Entropy |

#### C. 프로세스 역추적 & 화이트리스트 엔진
- `ReadDirectoryChangesW`는 파일 변경 이벤트만 제공하며 변경 주체 PID를 직접 반환하지 않는다.
  - **Phase 1 해결책**: 변경 직후 핸들/열린 파일 매핑(`NtQuerySystemInformation(SystemHandleInformation)` 또는 `RestartManager` / 최근 생성 프로세스 I/O 카운터 `GetProcessIoCounters` 델타 상관분석) + 카나리 파일 전용 배타적 감시 핸들로 주체 PID를 역추적한다.
  - **Phase 2 해결책**: `ferrisetw`를 통해 `Microsoft-Windows-Kernel-File` ETW 프로바이더의 `FileIoWrite` / `FileIoRename` 이벤트에서 **OS 커널이 제공하는 정확한 `ProcessId`**를 직접 수신해 지연 없는 매핑을 달성한다.
  - **Phase 3 해결책**: `blackwall_flt.sys`의 `FltGetRequestorProcessId`로 프리-라이트 시점에 100% 정확한 PID를 동기 획득한다.
- **화이트리스트 캐싱**: `WinVerifyTrust` Authenticode 서명 검증 결과와 경로·해시를 `(PID, StartTime)` 키로 인메모리 해시셋에 캐싱하여 반복 검증 비용을 없앤다.

---

### 3.2 동결 / 메모리 덤프 / 네트워크 격리 모듈 (Responder & Forensic Engine)

#### A. 프로세스 트리 동결 (`Process Freezer`)
- `Score >= 100` 도달 시 `TerminateProcess`를 **절대 호출하지 않고** 다음 순서로 동결한다.
  1. `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)`으로 대상 PID와 동일 세션/트리 내 자식·형제 의심 프로세스 목록을 확보한다.
  2. 각 대상 PID에 `OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid)` 핸들을 획득한다.
  3. `ntdll.dll`의 `NtSuspendProcess(handle)`을 호출하여 모든 스레드의 스케줄링을 커널 레벨에서 즉시 정지한다.
  4. 동결 시각(`Timestamp`)과 정지 성공 여부를 메모리에 즉시 기록하고 다음 단계(WFP 차단 → 메모리 덤프)로 넘긴다.

#### B. 메모리 덤프 & 키 후보 추출 (`Memory Dumper & Key Artifact Scanner`)
- **격리 저장소**: `%ProgramData%\BlackWall\Quarantine\<YYYYMMDD_HHMMSS>_<PID>\`
  - 디렉터리 생성 시 Windows ACL을 `SYSTEM` 및 `Administrators`만 읽기/쓰기 가능하도록 제한한다.
- **2단계 고속 덤프 전략 (지연 최소화 & 디스크 폭증 방지)**:
  1. **1단계 경량 힙/스택 덤프 (`fast_rw_dump.bin`, 목표 < 500ms)**:
     - `VirtualQueryEx`로 프로세스 가상 주소 공간을 순회하며 `State == MEM_COMMIT`, `Type == MEM_PRIVATE`, `Protect == PAGE_READWRITE` 영역(실제 동적 할당된 힙·스택·암호화 버퍼)만 선별해 `ReadProcessMemory`로 빠르게 수집한다. 대용량 정적 DLL/매핑 파일은 제외하여 덤프 크기를 수 MB~수십 MB 수준으로 억제한다.
  2. **2단계 풀 미니덤프 (`full_memory.dmp`, 선택/설정 옵션)**:
     - 사용자가 설정에서 '포렌식 풀 덤프'를 활성화했거나 1단계 추출 실패 시, `DbgHelp.dll`의 `MiniDumpWriteDump`를 `MiniDumpWithFullMemory | MiniDumpWithHandleData` 플래그로 백그라운드 스레드에서 실행한다.
- **암호화 키 후보 추출기 (Key Artifact Scanner)**:
  - 동결된 프로세스의 덤프 파일(`fast_rw_dump.bin`)을 백그라운드 저우선순위 스레드에서 스캔한다.
  - **AES 키 스케줄 탐지(Key Schedule Consistency Check)**: 연속된 176바이트(AES-128), 208바이트(AES-192), 240바이트(AES-256) 메모리 블록에 대해 AES 라운드 키 확장 관계($W[i] = W[i-N_k] \oplus \text{SubWord}(\dots)$)가 성립하는지 검사한다. (일치 시 매우 높은 확률로 활성 AES 확장 키)
  - **고엔트로피 키 후보 & 메타데이터 저장**: 16/32바이트 정렬 고엔트로피 영역과 `BCryptGenerateSymmetricKey` / `CryptImportKey` 주변 컨텍스트 오프셋을 `key_candidates.json`에 저장하고, 사건 보고서 `incident.json`(PID, 이미지 경로, 커맨드라인, SHA-256, 탐지 시그널 목록, 영향 파일 추정치)을 함께 기록한다.

#### C. WFP 네트워크 격리 (`WFP Network Isolator`)
- Windows Filtering Platform (`FwpmEngineOpen0`, `FwpmFilterAdd0`)을 사용해 **동적 세션 필터(또는 영속 서브레이어)**를 적용한다.
- **모드 1 — 프로세스 단위 격리 (자동 기본 동작)**:
  - 동결된 PID의 실행 파일 AppId(`FwpmGetAppIdFromFileName0`)를 대상으로 `FWPM_LAYER_ALE_AUTH_CONNECT_V4` / `_V6` 아웃바운드 연결을 `FWP_ACTION_BLOCK`으로 즉시 차단한다. (이미 동결되었더라도 잔여 소켓/관련 바이너리 재실행 시 C2 키 유출 및 횡적 이동 차단)
- **모드 2 — 호스트 전체 긴급 격리 (트레이 원클릭 또는 다중 침해 시)**:
  - 루프백(`127.0.0.1`, `::1`), DHCP, BlackWall 자체 업데이트/알림 예외(필요 시)를 제외한 모든 인바운드/아웃바운드 트래픽을 차단하는 고우선순위 WFP 블록 필터를 활성화한다. 트레이 UI에서 원클릭으로 해제할 수 있다.

---

### 3.3 글로벌 위협 인텔리전스 DB 및 오픈소스 모듈 자동 업데이터

#### A. SQLite 로컬 경량 DB 스키마 (`blackwall_intel.db`)

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA cache_size = -2000;      -- 약 2MB 페이지 캐시 상한
PRAGMA temp_store = MEMORY;

CREATE TABLE IF NOT EXISTS ioc_hashes (
    sha256       BLOB PRIMARY KEY,       -- 32바이트 바이너리 저장 (문자열 대비 50% 공간 절약)
    family       TEXT NOT NULL,          -- 예: LockBit, BlackCat, GenericRansom
    source       TEXT NOT NULL,          -- malwarebazaar | feed_snapshot | local
    confidence   INTEGER NOT NULL DEFAULT 90,
    first_seen   INTEGER NOT NULL,       -- Unix epoch
    expires_at   INTEGER                 -- NULL이면 영구
);

CREATE TABLE IF NOT EXISTS ioc_network (
    indicator    TEXT NOT NULL,          -- IPv4/IPv6 또는 도메인
    ioc_type     TEXT NOT NULL,          -- ip_port | domain | url_host
    family       TEXT NOT NULL,
    source       TEXT NOT NULL,          -- threatfox | feed_snapshot
    confidence   INTEGER NOT NULL DEFAULT 80,
    last_seen    INTEGER NOT NULL,
    PRIMARY KEY (indicator, ioc_type)
);

CREATE TABLE IF NOT EXISTS yara_bundles (
    bundle_name  TEXT PRIMARY KEY,       -- 예: yara-forge-core
    version      TEXT NOT NULL,
    sha256       TEXT NOT NULL,
    file_path    TEXT NOT NULL,
    updated_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS whitelist (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    match_type   TEXT NOT NULL,          -- sha256 | path | publisher
    match_value  TEXT NOT NULL UNIQUE,
    note         TEXT,
    created_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    pid          INTEGER NOT NULL,
    image_path   TEXT NOT NULL,
    sha256       TEXT,
    score        INTEGER NOT NULL,
    action_taken TEXT NOT NULL,          -- FROZEN_DUMPED_ISOLATED | RESUMED | TERMINATED
    quarantine_dir TEXT NOT NULL,
    created_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_meta (
    feed_key     TEXT PRIMARY KEY,
    etag         TEXT,
    last_sync_at INTEGER NOT NULL,
    status       TEXT NOT NULL
);
```

#### B. Abuse.ch (`MalwareBazaar` / `ThreatFox`) 2-Tier 동기화 설계
2025년 이후 `MalwareBazaar` 및 `ThreatFox` 커뮤니티 API는 모든 요청 헤더에 무료 발급 `Auth-Key`(`https://auth.abuse.ch/`에서 생성) 첨부를 요구하며, ThreatFox는 동적 클라우드 자산 오탐 방지를 위해 6개월이 지난 IOC를 자동 만료시킨다. 또한 MalwareBazaar의 샘플 다운로드는 IP당 일 2,000건으로 제한된다(BlackWall은 메타데이터/해시만 사용하므로 다운로드 제한 영향 없음). 이를 반영해 2단계 동기화 전략을 사용한다.

1. **Tier 1 — Zero-Config 기본 자동 동기화 (사용자 설정 불필요)**:
   - 설치 직후 내장된 초기 IOC 스냅샷 + GitHub Releases로 배포되는 공개 Threat Intel 번들(YARA-Forge Core 룰셋, 최근 90일 랜섬웨어 SHA-256/C2 압축 스냅샷)을 `If-None-Match` (ETag) 조건부 HTTPS 요청으로 주기적(6시간마다) 동기화한다.
2. **Tier 2 — 선택적 `Auth-Key` 실시간 API 연동 (고급 보호)**:
   - 사용자가 트레이 설정에서 본인의 무료 `abuse.ch` `Auth-Key`를 입력하면 Windows DPAPI(`CryptProtectData`)로 로컬 암호화 저장한다.
   - 이후 의심 프로세스(`Score >= 60` 또는 미서명 신규 실행 파일) 발견 시 `MalwareBazaar` (`query=get_info`, `hash=<sha256>`)와 `ThreatFox` (`query=search_ioc`)에 비동기 실시간 대조를 수행하고, 주기적으로 최근 증분 IOC를 로컬 SQLite에 반영한다. (6개월 경과분은 `expires_at` 기준 자동 정리)

#### C. 오픈소스 의존성 & 모듈 자동 업데이터
- **업데이트 대상**:
  1. YARA 룰셋 (`YARA-Forge` / `Neo23x0/signature-base` 기반 번들)
  2. 오픈소스 랜섬웨어 복구/키 추출 보조 모듈 (예: 검증된 GitHub Releases 릴리스 아티팩트)
  3. BlackWall 자체 패치 바이너리(선택/자동 정책)
- **안전한 5단계 업데이트 파이프라인**:
  1. **Check**: GitHub Releases API(`/repos/{owner}/{repo}/releases/latest`) 호출 시 `ETag` 헤더 전송 (`304 Not Modified`면 트래픽 0 처리).
  2. **Fetch**: `reqwest` (`rustls-tls`)로 에셋과 `.sha256` + `.sig` (Ed25519 서명) 다운로드.
  3. **Verify**: SHA-256 해시 일치 및 내장된 신뢰 공개키로 Ed25519 서명 검증 (실패 시 즉시 폐기 및 감사 로그 기록).
  4. **Stage & Dry-Run**: `%ProgramData%\BlackWall\Staging\`에서 YARA 룰셋을 `yara-x` 컴파일러로 사전 컴파일 테스트하여 문법/호환성 오류 여부 검증.
  5. **Atomic Swap & Rollback**: 기존 활성 디렉터리를 `.bak`으로 이동 후 스테이징 폴더를 활성 경로로 원자적 교체. 서비스/스캐너 리로드 실패 시 자동으로 `.bak`으로 롤백.

---

### 3.4 원클릭 인스톨러, Windows 서비스 & 트레이 UI

#### A. Session 0 서비스 ↔ 트레이 UI 분리 구조
- **`blackwall-svc.exe` (Session 0, `LocalSystem`)**:
  - `windows-service` 크레이트로 Windows SCM(Service Control Manager)에 등록(`SERVICE_AUTO_START`).
  - SC 복구 정책(`sc failure`): 1차/2차/이후 실패 시 5초 내 자동 재시작.
  - 서비스 DACL을 강화해 일반 사용자 프로세스가 서비스를 `STOP`하거나 `PAUSE`하지 못하도록 제한.
- **Named Pipe IPC (`\\.\pipe\BlackWallIPC`)**:
  - SDDL(Security Descriptor Definition Language)을 적용해 `LocalSystem`, `Administrators`, 현재 로그인한 대화형 사용자(`IU`)만 연결 가능하도록 제한.
  - 제어 명령(긴급 격리 해제, 동결 프로세스 재개, 화이트리스트 추가, 일시 중지)은 연결 클라이언트가 관리자 권한(Elevated Token)이거나 UAC 승격을 거친 경우에만 서비스가 수락한다.
- **`blackwall-tray.exe` (Session 1+, 사용자 로그온 자동 실행)**:
  - **상태 아이콘 3종**:
    - 초록(Shield Green): 정상 보호 중
    - 주황(Amber): DB/룰 업데이트 중 또는 주의 알림(`Score 60~99` 감시 중)
    - 빨강(Alert Red): 위협 탐지 — 프로세스 동결 및 격리 실행됨
  - **우클릭 컨텍스트 메뉴**:
    - `보호 상태 열기 (대시보드)` — On-demand 경량 UI 창 생성
    - `긴급 네트워크 격리 [ON/OFF]` — 원클릭 호스트 전체 WFP 차단 토글
    - `동결된 프로세스 관리 (N건)` — `덤프 폴더 열기` / `프로세스 완전 종료` / `오탐: 재개 및 화이트리스트 등록`
    - `위협 DB 지금 업데이트`
    - `설정 (Abuse.ch Auth-Key, 감시 폴더, 풀 덤프 옵션)`
    - `보호 일시 중지 (15분, 관리자 권한 필요)`

#### B. 원클릭 인스톨러 (`WiX Toolset v4/v5`)
- 단일 `BlackWall-Setup-x64.msi` 실행 시 무인 또는 1클릭으로 다음을 수행한다:
  1. `Program Files\BlackWall\`에 `blackwall-svc.exe`, `blackwall-tray.exe`, 초기 번들 DB/YARA 복사
  2. `%ProgramData%\BlackWall\`에 `Quarantine`, `Rules`, `Staging` 폴더 및 SYSTEM 전용 ACL 생성
  3. `blackwall-svc` Windows Service 설치 및 즉시 시작 (`Start="install"`)
  4. 트레이 자동 실행 레지스트리(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`) 등록 및 설치 완료 직후 트레이 실행
  5. 최초 실행 시 사용자 주요 폴더에 카나리 파일 자동 배치

---

## 4. 메모리 / CPU 최적화 전략

BlackWall의 핵심 차별점은 **상시 대기 시 존재감이 없는 초경량성**이다. 이를 위해 다음 4가지 최적화 기법을 코드 레벨에서 강제한다.

### 4.1 3단계 이벤트 필터링 파이프라인 (Fast / Medium / Slow Path)

1. **Fast-Path (`< 5 µs`, O(1), 힙 할당 최소화)**
   - 감시 이벤트가 유입되면 가장 먼저 **읽기 전용 이벤트**, **시스템 디렉터리(`C:\Windows\System32`, `WinSxS` 등) 노이즈**, **인메모리 캐시에 등록된 서명 화이트리스트 PID**를 락 없는(또는 `RwLock` 읽기/원자적 해시셋) 조회로 즉시 폐기한다. 전체 파일시스템 이벤트의 95% 이상이 여기서 걸러진다.
2. **Medium-Path (`< 50 µs`, 고정 메모리 링 버퍼)**
   - Fast-Path를 통과한 쓰기/리네임/삭제 이벤트만 PID별 고정 크기 링 버퍼(예: 최근 32개 이벤트 슬롯)에 기록한다.
   - 카나리 파일 경로 매칭은 사전 계산된 소문자 UTF-16/UTF-8 `FxHashSet` O(1) 조회로 처리한다.
3. **Slow-Path (전용 백그라운드 워커 풀, `THREAD_PRIORITY_BELOW_NORMAL`)**
   - `Score >= 60` 이상으로 승격된 의심 대상에 대해서만 **디스크 I/O가 수반되는 작업**(엔트로피 계산, SHA-256 해싱, YARA-X 스캔, `WinVerifyTrust`)을 수행한다.
   - CPU 코어가 과부하되지 않도록 워커 스레드 수를 `min(2, num_cpus / 2)`로 제한하고 동시 스캔 큐에 상한(Bounded Channel, 예: 256)을 둔다.

### 4.2 샘플링 기반 Shannon Entropy 계산
- 1GB 동영상/디스크 이미지가 쓰일 때마다 전체 파일을 읽어 엔트로피를 계산하면 디스크 I/O와 CPU가 폭증한다.
- **최적화 방식**:
  - 파일 크기에 관계없이 **최대 3개 청크(파일 앞 4KB, 중간 4KB, 끝 4KB — 총 최대 12KB)**만 읽어 256-bin 바이트 히스토그램으로 Shannon Entropy $H = -\sum p_i \log_2 p_i$ 를 계산한다.
  - 이미 고엔트로피인 압축/미디어 확장자(`.zip`, `.7z`, `.rar`, `.gz`, `.png`, `.jpg`, `.mp4`, `.mkv`, `.docx`, `.xlsx`)는 단순 생성/복사 시 스킵하고, **기존 저엔트로피 파일 덮어쓰기 또는 확장자 변경 시에만** 엔트로피 델타($\Delta H$)를 평가한다.

### 4.3 인메모리 Bloom Filter + SQLite WAL 튜닝
- 프로세스가 새 바이너리를 실행할 때마다 10만~50만 건의 해시 DB를 SQLite로 조회하면 디스크 읽기가 발생한다.
- 서비스 기동 시 `ioc_hashes` 전체를 메모리 효율적인 **Bloom Filter(오탐률 0.1% 기준 50만 건당 약 0.9MB RAM)**에 적재한다.
- 정상 프로그램 해시의 99.9%는 Bloom Filter에서 `Negative`로 즉시 판별되어 **SQLite 디스크/캐시 조회 자체가 발생하지 않는다.** `Positive`인 0.1%에 대해서만 SQLite `PRIMARY KEY (BLOB)` 인덱스 조회로 확정 판별한다.
- SQLite 자체는 `PRAGMA cache_size = -2000` (2MB 상한), `PRAGMA mmap_size = 0`으로 OS 페이지 캐시 비대화를 방지한다.

### 4.4 트레이 UI 지연 로딩 (On-Demand UI)
- `blackwall-tray.exe`는 평소 Win32 메시지 루프와 트레이 아이콘(`Shell_NotifyIconW`)만 유지해 Working Set을 **4~7MB**로 유지한다.
- 사용자가 대시보드 창을 열 때만 `egui` 창을 생성하고, 창을 닫으면 `Drop`하여 그래픽 컨텍스트 및 폰트 아틀라스 메모리를 즉시 OS에 반환한다.

---

## 5. 단계별 개발 로드맵 (Phase 1 MVP ~ Phase 3 고도화) & VM 테스트

### 5.1 단계별 개발 로드맵

| 단계 | 목표 및 핵심 마일스톤 | 산출물 / 검증 기준 |
| :--- | :--- | :--- |
| **Phase 1: MVP (유저모드 코어 & 안전 테스트 하네스)** | - Cargo Workspace 구축 (`core`, `svc`, `tray`, `intel`, `sim`)<br>- Windows Service + Named Pipe IPC + 최소 트레이 UI<br>- 카나리 파일 자동 배치 및 `ReadDirectoryChangesW` 감시<br>- 샘플링 엔트로피 + 가중치 스코어러 + Authenticode 화이트리스트<br>- `NtSuspendProcess` 동결 + `fast_rw_dump.bin` 덤프 + WFP PID 차단<br>- 로컬 SQLite DB + Bloom Filter + 무해 시뮬레이터(`blackwall-sim`) | - `cargo test` 단위 테스트 전체 통과<br>- VM에서 `blackwall-sim` 실행 시 `< 150ms` 내 동결, 덤프 파일(`incident.json`, `fast_rw_dump.bin`) 생성, WFP 아웃바운드 차단 확인<br>- 유휴 RAM 측정 확인(현재 상한: Private Bytes `< 15MB`, Working Set `< 46MB` — 목표 성능 지표 표) |
| **Phase 2: 위협 인텔리전스, ETW & 원클릭 배포** | - `ferrisetw` 기반 실시간 프로세스/파일/네트워크 ETW 통합 (100% 정확한 PID 매핑 및 `vssadmin` 등 커맨드라인 실시간 차단)<br>- `KilledProcessCanary` 디코이 워치독 프로세스 상호 감시 추가<br>- `yara-x` 룰 스캐너 통합<br>- Abuse.ch 2-Tier 동기화(Tier 1 공개 스냅샷 + Tier 2 DPAPI Auth-Key) & GitHub Releases ETag+Ed25519 자동 업데이터<br>- AES 키 스케줄 휴리스틱 스캐너 (`key_candidates.json`)<br>- WiX Toolset v4/v5 원클릭 `.msi` 인스톨러 + On-demand `egui` 대시보드 | - ETW 부하 테스트(대량 파일 복사/컴파일 중 CPU `< 5%`, 오탐 0건)<br>- 손상된/변조된 업데이트 패키지 자동 거부 및 롤백 테스트 통과<br>- 클린 Windows VM에서 `.msi` 1클릭 설치 → 재부팅 후 무인 보호 자동 가동 검증 |
| **Phase 3: 커널 미니필터 & 복구 고도화** | - C/WDK 기반 `blackwall_flt.sys` 파일시스템 미니필터 (`IRP_MJ_WRITE`, `IRP_MJ_SET_INFORMATION` 프리-라이트 동기 보류/차단)<br>- 커널-유저모드 통신 포트(`\\BlackWallFltPort`) 연결<br>- `ObRegisterCallbacks` 기반 서비스/워치독 핸들 탈취 및 강제 종료 방어<br>- 추출된 키 후보 기반 파일 복구 어시스턴트(오픈소스 복호화 도구 연동)<br>- EV 코드 서명 + Microsoft Attestation Signing(WHQL) CI/CD 파이프라인 | - Driver Verifier 활성화 상태에서 Stress Test 24시간 BSOD 0건<br>- 첫 번째 파일 쓰기 전 프리-라이트 단계에서 악성 쓰기 원천 차단(피해 파일 0~1개 수준)<br>- 서명된 드라이버 일반 Windows 11(DSE 활성) 정상 로드 확인 |

### 5.2 VM 기반 자동화 테스트 파이프라인

실제 메인 PC의 파일 손상, 서비스 충돌, 커널 BSOD를 원천 차단하기 위해 모든 통합·부하·커널 테스트는 **스냅샷 복원이 가능한 격리 VM(Hyper-V 또는 VirtualBox)**에서 자동화 스크립트(`scripts/vm-test/`)로 실행한다.

> ⚠️ **실제 PC에서는 실행하지 않는다.** `driver/sign-driver.ps1`은 테스트 인증서를 `LocalMachine\Root`·`TrustedPublisher`에 신뢰시키고(요청 시 `-CleanupCert`로 제거), `scripts/vm-test/driver-verify.ps1`은 드라이버를 `System32\drivers`에 복사한 뒤 `fltmc load`로 **이 PC에 실제로 올린다**. 두 스크립트는 시작할 때 펌웨어가 알려 주는 게스트 신원(`Win32_ComputerSystem` 제조사/모델, SMBIOS 제품명, BIOS)을 확인하고 VM 게스트가 아니면 **exit 4로 즉시 중단**한다(하이퍼바이저 존재 여부는 근거로 쓰지 않는다 — VBS/Hyper-V가 켜진 실제 PC도 참이 되기 때문이다). VM의 SMBIOS가 특이해 판별이 안 되면 `-ConfirmVmGuest`로 명시적으로 단언하고, 실제 빌드 PC에서 EV 인증서로 **릴리스 서명**만 할 때는 `-AllowNonVmHost` + `-PfxPath`/`-CertThumbprint` 조합을 쓴다(이때 머신 신뢰 저장소는 건드리지 않는다).

```text
[Host Build PC]
  1. cargo build --release (및 Phase 3 WDK .sys 빌드)
  2. scripts/vm-test/run-e2e.ps1 실행
         │
         ▼
[Isolated Windows 11 Test VM]
  3. Clean Snapshot ("BW-Base-Clean") 으로 즉시 복원
     (Phase 3 커널 테스트 시: testsigning on + Driver Verifier 활성 스냅샷 사용)
  4. 빌드된 MSI/바이너리 VM 내 전송 및 원클릭 무인 설치
  5. 유휴 상태 60초 측정 (CPU %, Working Set MB 로깅)
  6. 정상 워크로드 시뮬레이션 (7-Zip 압축, 대량 빌드 파일 생성) -> 오탐 0건 확인
  7. 무해 시뮬레이터(blackwall-sim) 실행 (격리 폴더 C:\BlackWallSandbox\ 에 한함):
     - 시나리오 A: 카나리 파일 변조
     - 시나리오 B: 고속 고엔트로피 더미 파일 생성 + 확장자 일괄 변경
     - 시나리오 C: 모의 키 버퍼를 RAM에 상주시킨 채 암호화 루프 실행 -> 키 추출 검증
     - 시나리오 D: 워치독 종료 시도 (KilledProcessCanary 검증)
  8. 검증 어설션 수집:
     - blackwall-sim 프로세스 상태 == Suspended?
     - 탐지~동결 지연 <= 150ms?
     - Quarantine 폴더 내 fast_rw_dump.bin, incident.json, key_candidates.json 생성?
     - WFP 필터로 시뮬레이터의 로컬 테스트 서버 접속 차단됨?
  9. 테스트 리포트(JSON/Markdown) 호스트로 회수 후 Clean Snapshot 복원
```

---

## 6. 예상되는 기술적 허들 및 대응 방안

### 6.1 Windows DSE (Driver Signature Enforcement) 및 BSOD 리스크
- **허들**: Windows 10/11은 커널 드라이버(`*.sys`) 로드 시 EV 코드 서명 및 Microsoft Attestation Signing(WHQL)을 강제한다. 개인/초기 개발 단계에서 서명 비용과 드라이버 버그로 인한 BSOD 위험이 매우 크다.
- **대응 방안**:
  1. **Phase 1~2 유저모드 우선 전략**: `ReadDirectoryChangesW` + `ferrisetw` + `NtSuspendProcess` + WFP 조합만으로 서명 장벽과 BSOD 리스크 없이 핵심 방어·동결·덤프 기능을 100% 완성하고 배포한다.
  2. **Phase 3 격리 개발 및 최소 커널 원칙**: 커널 드라이버(`blackwall_flt.sys`)에는 파일 I/O 가로채기 및 유저모드 응답 대기 로직만 두고 복잡한 파싱/스코어링/DB 조회는 전부 유저모드 서비스에 둔다. 유저모드 응답 타임아웃(예: 500ms) 시 데드락 방지를 위한 안전 폴백(Safe Fallback / Watchdog)을 강제한다.
  3. **검증 및 정식 서명**: 개발 중에는 VM 내 `bcdedit /set testsigning on` + `Driver Verifier` 환경에서만 테스트하며, 정식 릴리스 시 Microsoft Partner Center 하드웨어 대시보드를 통한 Attestation Signing을 적용한다.

### 6.2 오탐 (False Positives) — 압축·개발·동기화 도구 차단 위험
- **허들**: 7-Zip/WinRAR, 컴파일러(`rustc`, `cl.exe`, `node`), 게임 패처, OneDrive/Google Drive 등은 짧은 시간에 대량의 고엔트로피 파일을 쓰거나 이름을 바꾼다.
- **대응 방안**:
  1. **카나리 파일 비접근성 원칙**: 정상 사용자 도구는 `!00_bw_canary_*` 파일을 수정하지 않는다. 카나리 변조(+100)와 일반 대량 I/O(+50)의 점수를 명확히 분리한다.
  2. **Authenticode + 신뢰 경로 화이트리스트**: Microsoft, Valve, JetBrains, 주요 아카이버 등 유효한 디지털 서명이 검증된 프로세스는 가중치 감산 또는 예외 처리한다.
  3. **즉각 복구 UX**: 오탐으로 프로세스가 동결되더라도 프로세스가 죽지 않았으므로(Suspended), 사용자가 트레이에서 **"오탐 — 프로세스 재개 및 화이트리스트 등록"**을 클릭하면 WFP 차단 해제 + `NtResumeProcess`로 작업 손실 없이 즉시 복원된다.

### 6.3 유저모드 감시의 Race Condition (극초반 파일 일부 암호화)
- **허들**: 유저모드 감시(`ReadDirectoryChangesW` / ETW)는 커널이 이미 쓰기를 허용한 직후(Post-operation) 통지를 받기 때문에, 동결까지 수십 ms 사이에 파일 몇 개가 먼저 손상될 수 있다.
- **대응 방안**:
  1. 알파벳 최상단/최하단 카나리 배치를 통해 디렉터리 순회 시작 직후 카나리가 가장 먼저 밟히도록 유도하여 피해를 극소화한다.
  2. `vssadmin` 등 볼륨 섀도 카피 삭제 시도를 ETW로 선제 포착·동결하여 정상 파일의 섀도 복사본 복구 가능성을 보전한다.
  3. 궁극적으로 Phase 3 `blackwall_flt.sys`의 `IRP_MJ_WRITE` 프리-라이트 동기 차단을 통해 디스크 기록 전 단계에서 원천 차단한다.

### 6.4 랜섬웨어의 보안 에이전트 무력화(Tampering) 시도
- **허들**: 최신 랜섬웨어(Ryuk, LockBit 등)는 암호화 전 보안 서비스 종료(`taskkill`, `net stop`)를 먼저 시도한다.
- **대응 방안**:
  1. 서비스 DACL 강화 + SCM 크래시 자동 재시작(5초 내 부활) 설정.
  2. `KilledProcessCanary` 패턴의 경량 디코이 워치독을 별도 실행하여, 워치독 강제 종료 시도가 감지되는 즉시 공격 주체 프로세스를 동결하고 경고한다.
  3. Phase 3에서 `ObRegisterCallbacks`로 `blackwall-svc.exe` 프로세스 핸들의 `PROCESS_TERMINATE` / `PROCESS_VM_WRITE` 권한을 커널 레벨에서 스트립(Strip)한다.

### 6.5 메모리 덤프 키 추출의 암호학적 한계
- **허들**: 일부 고도화된 랜섬웨어는 파일마다 일회용 대칭키를 생성해 RSA/Curve25519 공개키로 암호화한 뒤 메모리에서 즉시 제로화(`RtlSecureZeroMemory`)한다. 이 경우 RAM 덤프만으로는 모든 파일의 복호화 키를 추출하지 못할 수 있다.
- **대응 방안**:
  - 기획 및 사용자 안내에서 "메모리 키 추출은 대칭키 재사용·미소거 변종 및 동결 시점 활성 키에 대한 **보너스 복구 레이어**"로 명확히 포지셔닝한다.
  - 1차 핵심 목표는 `< 150ms` 초고속 동결과 네트워크 격리를 통해 **전체 디스크 암호화 확산을 초기 몇 개 파일 이내에서 물리적으로 중단시키는 것**으로 설정한다.

### 6.6 글로벌 위협 API 인증 정책 변경 및 오프라인 환경
- **허들**: Abuse.ch API의 `Auth-Key` 의무화, 레이트 리밋, 기업/개인 네트워크의 오프라인·방화벽 환경.
- **대응 방안**:
  - 로컬 SQLite + Bloom Filter 기반 **오프라인 우선(Offline-First)** 동작을 보장하고, 키 없이 동작하는 Tier 1 공개 스냅샷과 선택적 Tier 2 `Auth-Key` 실시간 API 연동을 분리해 설치 직후부터 즉시 보호가 작동하도록 설계한다.

---

## 7. Phase 4 확장 — 다중 프로세스 속도전 · 무암호화 유출 · 파괴형 위협 대응 (명령서 v4.4)

Phase 1~3 + 하드닝 Wave 1~23(`v1.2.0`) 위에 **프로세스 계보 추적, 제로-IRP 읽기 허니토큰, 2단계 유출 탐지, 와이퍼/매직 헤더 파괴 탐지, 무해 시뮬레이터·자가진단·CI 스모크**를 추가한다. 모든 순수 로직은 `blackwall-core`(`#![forbid(unsafe_code)]`, OS 무의존)에 두고 Linux에서 결정적으로 검증하며, Windows FFI(`GetProcessTimes`, `QueryInformationJobObject`, `GetExtendedTcpTable`, `SetTcpEntry`, WFP, `FilterSendMessage`)는 `blackwall-svc`의 `#[cfg(windows)]` 뒤에 격리한다.

### 7.1 프로세스 계보(Lineage) · 신뢰 경계 2계층 · 2-Pass 동결

- **복합 키**: `ProcessKey { pid: u32, create_time_100ns: u64 }` (`GetProcessTimes`의 생성 시각, 100 ns 단위). Windows PID는 재사용되므로 PID 단독 추적은 금지한다. 고정 상한 `LineageTable`(`MAX_LINEAGE = 4_096`)이 ETW `ProcessStart`/`ProcessStop`과 Toolhelp 스냅샷 보강으로 채워지며, 만료 우선 정리 후 최고령 엔트리 퇴거(`KH-084` 원칙).
- **부모 유효성**: `parent.create_time_100ns <= child.create_time_100ns` 일 때만 부모로 인정한다. 시각 역전은 PID 재사용으로 판정해 상향 역추적을 즉시 중단한다.
- **상향 역추적(Attack Root)**: 탐지 PID에서 부모로 거슬러 올라가다 `Stop-at-Boundary`를 만나면 멈추고, 그 직전 비신뢰 자식을 `Attack Root`로 확정한다. 확정된 `Attack Root`의 `ProcessGroupId`를 트리 전체가 공유해 `BehavioralScorer::group_score`가 분산 행위를 한 점수로 합산한다.
- **계층 A — 절대 동결 금지 신뢰 경계(Never-Suspend, Stop-at-Boundary)**: 자체 보호(`blackwall-svc.exe`, `blackwall-tray.exe`, `blackwall-wd-*.exe`)와 `Exclusion::AntiCheat`; 정규화된 실제 OS `SystemRoot`(`GetSystemWindowsDirectoryW`) 접두사(`\SystemRoot\System32\`, `\SysWOW64\`, `\WinSxS\`, `\explorer.exe`)로 확인한 OS 핵심(`System` PID≤4, `Registry`, `smss`, `csrss`, `wininit`, `services`, `lsass`, `svchost`, `winlogon`, `dwm`, `sihost`, `taskhostw`, `spoolsv`, `WmiPrvSE`, `taskeng`, `VSSVC`, `SearchIndexer`, `SearchProtocolHost`, `explorer`, Windows Defender `MsMpEng`/`NisSrv`)과 대화형 셸/IDE 호스트(`WindowsTerminal`, `OpenConsole`, `conhost`, `Code`). 우회 스폰(부모가 진짜 `WmiPrvSE`/`svchost`)이면 브로커는 건드리지 않고 하위 비신뢰 서브트리만 동결하며 `incident.json`에 `spawn_broker_boundary: true`를 남긴다.
- **계층 B — 동결 가능 LOLBins(Suspendable-in-Attack-Tree)**: `cmd.exe`, `powershell.exe`, `pwsh.exe`, `cscript.exe`, `wscript.exe`, `mshta.exe`, `rundll32.exe`, `regsvr32.exe`, `curl.exe`, `certutil.exe`, `bitsadmin.exe`, `robocopy.exe`, `tar.exe`. `%SystemRoot%\System32` 아래에 있어도 비신뢰 부모 밑이거나 스스로 Primary Offender 시그널을 발생시켰다면 동결 대상이다.
- **부분 경로 위장 방어**: 기존 `\windows\system32` 부분 문자열 비교를 폐기하고 실제 `SystemRoot` 기준 정규화 접두사 비교로 바꾼다. `C:\Temp\windows\system32\evil.exe`는 시스템 이미지가 아니다.
- **2-Pass 동결**: Pass 1은 `Attack Root`부터 하향식 BFS로 `NtSuspendProcess`(부모의 스폰 루프를 먼저 차단, 비시스템 전용 Job Object 소속 비신뢰 PID 포함) → Pass 2는 `CreateToolhelp32Snapshot` 재실행으로 Pass 1 중 스폰된 신규 미동결 자식 PID를 마저 동결. 실제 `Suspended` 성공한 모든 PID를 런타임이 기억해 오탐 재개·종료·서비스 종료 시 고아 정지가 없게 한다(PR #23 불변성).
- **덤프 상한**: 1순위 `Primary Offender`, 2순위 `Attack Root`(사건당 최대 2개)까지만 `fast_rw_dump.bin`을 수행하고 후자는 `attack_root_<pid>/fast_rw_dump.bin`으로 분리해 지연·디스크 폭주를 막는다. `freeze_latency_ms`는 `NtSuspendProcess` 루프 완료 시점 기준 `< 150 ms`.
- **`incident.json` 하위 호환 확장**: 기존 스키마 버전·단일 `pid`/`image`/`freeze_latency_ms`/`response_timings`/`score_breakdown` 필드는 Primary Offender 기준 그대로. `#[serde(default, skip_serializing_if = "Vec::is_empty")] frozen_lineage: Vec<FrozenProcessEntry>`(`pid`, `ppid`, `create_time_ms`, `image_path`, `sha256`, `role: attack_root|primary_offender|worker`)와 `#[serde(default)] spawn_broker_boundary: bool` 추가.

### 7.2 Read-Canary — 제로-IRP 게이트와 `FileId` 매칭

- **미끼 파일**: 실제 `%USERPROFILE%\.ssh`/`.aws` 정상 설정은 절대 건드리지 않는다. 보호 폴더/전용 미끼 폴더 안에만 `.env.bw_rcanary`, `id_ed25519_bw_rcanary.pem`, `wallet_seed_bw_rcanary.txt`(헤더 `BWLK-READ-CANARY` + 무해 더미)를 배치하고, `links.rs` 불변 규칙대로 심볼릭 링크·정션은 따라가지 않는다(`skipped_links`).
- **드라이버 프로토콜**: `BW_POLICY` 패턴 슬롯에 `bw_rcanary`를 추가(최대 4개 중 2개 사용). 새 operation 코드 `BW_OP_READ_CANARY = 4`(Pre-Create 이름 매칭으로 실제 Read 오픈이 확인된 경우), `BW_OP_HARDLINK_DENY = 5`(등록 카나리 하드링크 시도 차단→이벤트), `BW_OP_VOLUME_TAMPER = 6`(볼륨 Lock/Dismount/직접 쓰기 차단→이벤트). `BW_POLICY` 끝에 `(VolumeSerial, FileId128) [64]` 테이블을 append하되 기존 `BW_POLICY_ACK` 24/28 바이트 하위 호환 규칙과 마찬가지로 `Size`로 구·신 레이아웃을 구분한다(`BW_POLICY_LEGACY_BYTES = 344`, 신규 `BW_POLICY_BYTES = 344 + 8 + 64*24`).
- **2단계 제로-IRP 게이트**: ① Pre-Create에서 `DesiredAccess`에 실제 데이터 읽기(`FILE_READ_DATA | GENERIC_READ | GENERIC_ALL | MAXIMUM_ALLOWED`)가 있을 때만 검사하고, 속성 조회만 있는 탐색기 오픈은 즉시 `FLT_PREOP_SUCCESS_NO_CALLBACK`. 데이터 읽기 오픈 중 파일 이름이 `bw_rcanary` 패턴과 일치하거나 `FILE_OPEN_BY_FILE_ID` 플래그가 켜진 경우에만 Post-Create 콜백을 요청한다(일반 파일 오픈의 99.999%는 추가 IRP 0). ② Post-Create에서 성공한 비디렉터리 핸들만 `FltQueryInformationFile(FileInternalInformation)`의 `IndexNumber`(128-bit `FileId`)를 서비스가 등록한 최대 64개 `(VolumeSerialNumber, FileId)` 테이블과 비교해 일치 시 `BW_OP_READ_CANARY` 이벤트를 올린다.
- **하드링크 차단**: `BwPreSetInformation`에서 등록 카나리(FileId 매칭 또는 이름 패턴)에 대한 `FileLinkInformation`/`FileLinkInformationEx`를 `STATUS_ACCESS_DENIED`로 즉시 거부하고 `BW_OP_HARDLINK_DENY` 이벤트로 보고한다.
- **유저모드 폴백**: 드라이버 미로드 시 SACL을 임의로 바꾸지 않고, 미끼 파일은 배치하되 실시간 Read 트립와이어는 패시브 상태다. `--doctor`는 FAIL이 아닌 `WARN`(`read-canary: driver not loaded, read tripwire passive`)으로 보고한다.
- **정상 스캐너 제외**: `System`(PID 4), `blackwall-svc.exe`, `MsMpEng.exe`, `SearchIndexer.exe`, `VSSVC.exe`, `OneDrive.exe`, `Exclusion::AntiCheat`, 경로+SHA-256 결속을 통과한 `allowlist` 프로세스.

### 7.3 무암호화 유출 2단계 게이트와 WFP 3중 격리

- **Gate 1 `MassUniqueRead`(+45, 단독 동결 절대 금지)**: 기존 `FileAttributor`(쓰기 귀속 캐시)는 건드리지 않고, ETW `Kernel-File` `Create` 레코드 중 쓰기 비트가 없고 읽기 의도가 있는 보호 폴더 내부 파일 오픈만 경량 추출한다. `ExfilReadTracker`(고정 `1,024` 활성 `ProcessGroupId` 슬롯, 슬롯당 인라인 미니 블룸 필터 `[u64; 16]` = 1,024 bit(4-프로브, 256 bit는 50개 삽입에서 포화되어 거짓 중복이 생긴다)로 동일 파일 반복 Read 중복 제외)가 10초 윈도우 내 고유 파일 `>= 50`이면 `Signal::MassUniqueRead`(+45)를 **그룹당 윈도우 내 최대 1회** 기록하고 트리를 `ExfilSuspect`로 승격한다. `git`/`rg`/`cargo`/컴파일러는 단독으로 `45 < 60`을 넘지 못한다.
- **Gate 2 `ExfilOutboundConfirmed`(+65 → 합산 110 Critical)**: `ExfilSuspect` 트리 소속 **모든 PID**의 활성 TCP/UDP 세션을 `GetExtendedTcpTable`/`GetExtendedUdpTable`(IPv4·IPv6)로 조회해 비로컬 공인 IP와의 `ESTABLISHED`/`SYN_SENT`/활성 외부 UDP가 있으면 기록한다. 루프백(`127.0.0.0/8`, `::1`), 링크로컬(`169.254.0.0/16`, `fe80::/10`), 미지정(`0.0.0.0`, `::`)은 제외하며, 테스트 전용 `--test-exfil-loopback-port <PORT>`가 지정된 때에만 `127.0.0.1:<PORT>`를 외부 아웃바운드와 동등하게 취급한다(실서비스에서 이 플래그가 켜져 있으면 `--doctor`가 WARN).
- **0순위 3중 격리**(덤프보다 앞): ① 활성 외부 IPv4 TCP 연결에 `SetTcpEntry(MIB_TCP_STATE_DELETE_TCB = 12)`로 즉시 절단(IPv6/UDP는 아래 + 2-Pass 동결 스레드 정지로 멈춤). ② 공격 트리가 통신하던 외부 원격 IP에 `ConnectV4`/`ConnectV6` `FWP_ACTION_BLOCK`(`BLOCK_WEIGHT = 0x1_0000`) 필터 삽입(`Condition::RemoteIpV4`는 `FWP_UINT32` **호스트 바이트 오더**, `RemoteIpV6`는 `FWP_BYTE_ARRAY16_TYPE` 16바이트). `Condition::AppId(image)` 차단은 대상 이미지가 정규화된 `%SystemRoot%` **밖**의 비시스템 바이너리일 때만 추가하고, LOLBins(`powershell.exe`, `cmd.exe`, `curl.exe` 등)는 전역 AppId 필터를 생략해 시스템 도구 전역 먹통을 막는다. ③ `--unisolate` 불변성: 모든 신규 필터는 기존 `SUBLAYER_KEY`와 `FilterLayer::ALL` 범위 안에서만 관리하고 `purge()`가 전 레이어를 열거하므로 `FwpmSubLayerDeleteByKey0`가 `FWP_E_IN_USE`로 실패하지 않는다. `PERMIT_WEIGHT > BLOCK_WEIGHT` 루프백/DHCP 허용과 Named Pipe IPC(`BlackWallIPC`, `BlackWallIPCControl`)는 어떤 격리 상태에서도 정상 동작한다.

### 7.4 Wiper 방어와 `HeaderDestruction`

- **복구 무력화 파서 확장(`etw.rs::detect_recovery_disable`)**: 따옴표·다중 공백·`^` 캐럿 난독화 제거 토크나이저 위에서 `bcdedit` + `bootstatuspolicy` + `ignoreallfailures`, `wbadmin delete (systemstatebackup|backup|catalog)`, PowerShell WMI/CIM 섀도 삭제((`get-ciminstance`|`gcim`|`get-wmiobject`|`gwmi`) + `win32_shadowcopy` + (`remove-ciminstance`|`rcim`|`remove-wmiobject`|`rwmi`|`delete`)) 추가. 정상 명령(`vssadmin list shadows`, `vssadmin resize shadowstorage`, `bcdedit /enum`, `recoveryenabled Yes`, `wbadmin start backup`)은 100% 비오탐. 가중치 `80 → 100`으로 첫 명령에서 즉시 동결.
- **볼륨 직접 파괴 차단(미니필터 계층 범위 명시)**: FltMgr 미니필터는 마운트된 볼륨 스택에서 동작하므로 디스크 클래스 드라이버의 Raw 섹터 접근(`\\.\PhysicalDriveN`)까지 단독 보장하지 않는다. 미니필터 계층에서는 비신뢰 유저 프로세스의 `IRP_MJ_FILE_SYSTEM_CONTROL` 중 `FSCTL_LOCK_VOLUME`/`FSCTL_DISMOUNT_VOLUME`과 볼륨 직접 쓰기 오픈(`FILE_OPEN_FOR_BACKUP_INTENT`/`FO_VOLUME_OPEN` 계열 + 쓰기 접근, `file_object->FileName`이 볼륨 디바이스 이름인 오픈)을 Pre-op에서 `STATUS_ACCESS_DENIED`로 거부하고 `BW_OP_VOLUME_TAMPER`(+100 즉시 동결) 이벤트를 보낸다.
- **매직 시그니처(`blackwall-core::magic`)**: `GGUF`(0..4 = `GGUF`), `Safetensors`(0..8 LE u64 `N`, `0 < N <= 100_000_000` 그리고 오프셋 8이 `{`, 공백·빈 `{}` 허용), `SQLite3`(0..16 = `SQLite format 3\0`), `ZIP/DOCX/XLSX/PPTX/JAR`(`PK\x03\x04`), `7z`(`37 7A BC AF 27 1C`), `PNG`, `JPEG`, `PDF`(`%PDF-`), `Parquet`(`PAR1`). `.lance`의 `LANC`는 파일 끝 40바이트 Footer이므로 헤더 매직 테이블에 넣지 않는다.
- **`OpenMagicCache`(고정 512슬롯 LRU, `< 64 KB`)**: 디스크 헤더 사전 전수 스캔 없이, 보호 폴더 내 기존 파일(`>= 4 KiB`)이 쓰기 권한으로 오픈될 때 첫 16바이트만 읽어 유효 `KnownMagicKind`(1바이트 enum)를 기록한다. 오프셋 `0..4096` 쓰기 또는 핸들 클린업 시 첫 4 KiB를 재확인해 원래 유효 매직이 소실되고 동시에 첫 4 KiB 샤논 엔트로피 `>= 7.2 bits/byte`이면 `Signal::HeaderDestruction`(파일당 `+45`, `BENIGN_CONTAINERS` 억제 면제)을 기록한다. 서로 다른 파일 3개 훼손 시 `135 >= 100` Critical. SQLite 정상 트랜잭션(`SQLite format 3\0` 유지, 카운터만 갱신)과 Atomic Save(새 파일도 유효 매직 보유)는 0점.

### 7.5 시뮬레이터 · 자가진단 · CI 스모크

- `blackwall-sim --scenario` 4종 추가: `multi-spawn`(부모 + 3개 이상의 자식 워커 변조 → 트리 전체 동결·추가 스폰 정지), `read-canary`(미끼 `FILE_READ_DATA` 열람 → 즉시 동결; 드라이버 미로드 시 패시브 폴백·무결성 검증), `agent-exfil --exfil-port <PORT>`(쓰기 0바이트, 고유 더미 60개 이상 고속 Read 후 `127.0.0.1:<PORT>` 스트리밍 → 연결 절단·WFP 차단·트리 동결), `header-corrupt`(`GGUF`/`Safetensors`/`SQLite`/`ZIP` 매직 + 1 MiB 고엔트로피 본문 더미 4개 생성 뒤 첫 4 KiB만 난수 덮기 → `HeaderDestruction` 누적으로 동결). `--mode`는 `--scenario`의 별칭.
- `--doctor`는 기존 16개 항목과 JSON 스키마·`--repair`/`--out`·비승격 원칙(PR #34, `KH-194`)을 유지하며 17번째 `read-canary`(미끼 배치 무결성, 드라이버 미로드 시 WARN)와 테스트 루프백 플래그 활성 시 WARN을 추가한다.
- Tier 2 스모크는 `.github/workflows/*.yml`을 수정하지 않고 `scripts/ci-smoke-windows.ps1`(UTF-8 BOM·PowerShell 5.1 `Invoke-NativeCaptured`) 안에 통합한다.

### 7.6 2중 메모리 예산 계산서 (Phase 4 추가분 Private Bytes `<= +1.2 MB`)

| 구조 | 고정 상한 | 1슬롯 크기(추정) | 합계 |
| :--- | ---: | ---: | ---: |
| `LineageTable` | 4,096 엔트리 | ~96 B (`ProcessKey` 16 + ppid 4 + product 4 + image 12 + flags) | ~384 KB |
| `ReadCanary` 식별 테이블 | 64 엔트리 | 24 B `(VolumeSerial u32 + FileId 16 + flags 4)` | ~1.5 KB (`< 16 KB`) |
| `ExfilReadTracker` 슬롯 | 1,024 활성 슬롯 | ~160 B (group 8 + pid 4 + window 8 + count 4 + flags + bloom `[u64;16]` 128) | ~160 KB |
| `OpenMagicCache` + 정적 매직 테이블 | 512 LRU 슬롯 | ~300 B (정규화 경로 문자열 최대 ~260자 + kind 1 + tick 8 + Vec 헤더) | ~150 KB |
| 소켓 테이블 조회/진단 스크래치 | 상한 고정 | `GetExtendedTcpTable` 1회 버퍼(최대 256 KB) | `< 400 KB` |
| **합계** | | | **`~1,095 KB <= 1.2 MB`** |

서비스 유휴 Private Bytes `5.3~6.5 MB` + `1.10 MB` = `~6.4~7.6 MB < 10 MB` 상한. Working Set 상한(`32/14/46 MB`)은 변경하지 않는다. 모든 표는 `purge_expired` 후 최고령 퇴거를 강제한다.

### 7.7 통합 스코어링 표 (기존 7종 + Phase 4 5종 = 12종, `T = 100` Critical)

| 시그널 (`snake_case`) | 가중치 | 단독 동결 | 누적 규칙·오탐 가드 |
| :--- | :---: | :---: | :--- |
| `canary_modify` | +100 | 즉시 | 기존 |
| `threat_intel_or_yara_match` | +100 | 즉시 | 기존 |
| `read_canary_access` | +100 | 즉시 | `FILE_READ_DATA` 실제 열람 한정, 서명 OS/백신/인덱서/`allowlist` 제외 |
| `recovery_disable_cmd` | +100 *(80→100)* | 즉시 | 정규화 커맨드 매칭, 정상 `list`/`enum`/`recoveryenabled Yes` 비오탐 |
| `volume_tamper` | +100 | 즉시 | 미니필터 `FSCTL_LOCK_VOLUME`/`FSCTL_DISMOUNT_VOLUME`/볼륨 직접 쓰기 차단 |
| `watchdog_kill_attempt` | +90 | (승격) | 기존 |
| `c2_network_attempt` | +75 | 아니오 | 기존 |
| `exfil_outbound_confirmed` | +65 | `mass_unique_read` 결합 시 110 | `ExfilSuspect` 트리의 전 PID 외부 활성 세션 |
| `mass_modify_or_ext_change` | +50 | 아니오 | 기존(리네임 폭주) |
| `mass_unique_read` | +45 | **절대 금지** | 10초 윈도우 그룹당 최대 1회 Cap, `git`/`rg`/`cargo` 보호 |
| `entropy_spike` | +45 | 아니오 | 기존 |
| `header_destruction` | 파일당 +45 | 3파일 누적 135 | 유효 `KnownMagicKind` 보유 파일(`>=4 KiB`)의 매직 소실 + 첫 4 KiB 엔트로피 `>=7.2` 동시 충족, `BENIGN_CONTAINERS` 억제 면제 |

### 7.8 무재부팅 원클릭 `.exe` 인플레이스 업그레이드 설계 (`BlackWall-Setup-x64.exe`)

**왜 MSI 업그레이드가 재부팅을 요구할 수 있는가**

1. `blackwall-tray.exe`가 자기 `.exe` 핸들을 쥔 채 실행 중이면 파일 대체가 "사용 중"으로 판정된다(MSI `CloseApplication`이 있지만 트레이가 멈춰 10초 뒤 강제 종료되는 경우 실패 가능).
2. `blackwall-svc.exe`가 SCM `ServiceControl Stop="both" Wait="yes"`로 멈춘 뒤에도 잔여 핸들/자식(디코이 워치독 `blackwall-wd-*.exe`, `--app-update-watch` 감시자)이 남으면 대체 지연.
3. `blackwall_flt.sys`가 `fltmc load`된 상태면 `%ProgramFiles%\BlackWall\driver\blackwall_flt.sys`가 사용 중일 수 있고, Windows Installer는 사용 중 파일을 다음 부팅에 교체하도록 스케줄하며 `3010`(재부팅 필요)을 반환한다.
4. Restart Manager가 사용 중 파일을 감지하면 재부팅을 요구/유발한다.
5. `msiexec` 인자에 `REBOOT=ReallySuppress`가 없거나 호출자가 3010을 재부팅 신호로 해석하면 재부팅 흐름으로 간다.

**구조: 자체 추출 런처 `.exe` (`installer/inplace-launcher.cs` + `installer/build-exe.ps1`)**

- `build-exe.ps1`은 MSI(기존 `build-msi.ps1`)를 만든 뒤 내장 `csc.exe`(Windows/.NET Framework 4.x, 모든 Windows 10/11과 `windows-latest`에 존재)로 `inplace-launcher.cs`를 `/target:winexe /resource:<msi>,BlackWall.msi`로 컴파일해 `BlackWall-Setup-x64.exe`를 만든다. 외부 도구(7z/IExpress)에 의존하지 않는다.
- 런처 실행 순서(사용자는 **더블클릭 한 번 → UAC 한 번**):
  1. 관리자 토큰이 없으면 `ShellExecuteW(..., "runas")`로 자기 자신을 승격 재실행한다.
  2. 내장 MSI 리소스를 `%ProgramData%\BlackWall\Staging\inplace\BlackWall-Setup-x64.msi`에 추출한다(데이터 폴더는 SYSTEM/Administrators 쓰기 가능, 사용자 데이터 `allowlist.json`·`config.json`·`Quarantine`은 MSI가 건드리지 않으므로 그대로 유지된다).
  3. **사전 정리(무재부팅 핵심)**: `fltmc unload BlackWallFlt`(로드된 경우에만, 실패해도 계속) → `sc stop BlackWall`(없으면 무시) → `blackwall-tray.exe`에 정상 종료 요청(같은 이름 프로세스에 `WM_CLOSE`/10초 뒤 종료).
  4. `msiexec /i <msi> /qn /norestart /l*v <log> REBOOT=ReallySuppress REBOOTPROMPT=Suppress MSIRESTARTMANAGERCONTROL=Disable MSIDISABLERMRESTART=1 MSIRMREBOOT=1 REINSTALLMODE=vomus` 실행·대기. 종료 코드 `0`·`3010`·`1641`을 성공으로 보되 `3010/1641`은 "재부팅 없이 교체 완료, 일부 파일만 다음 부팅 반영"으로 기록한다. 실패(`1603` 등)면 MSI 로그 꼬리 + 안내를 띄우고 비-0 종료.
     - 같은 이유로 `BlackWall.wxs`에도 `<Property Id="REBOOT" Value="ReallySuppress" />`, `<Property Id="REBOOTPROMPT" Value="Suppress" />`, `<Property Id="MSIRESTARTMANAGERCONTROL" Value="Disable" />`, `<Property Id="MSIDISABLERMRESTART" Value="1" />`, `<Property Id="MSIRMREBOOT" Value="1" />`를 넣어 어떤 호출 경로(`app_update` 자동 업데이트, 수동 msiexec, exe)에서도 재부팅을 요구하지 않게 한다.
     - 구현 노트: 런처는 C# 5 문법만 쓴다(.NET Framework 4.x 내장 `csc.exe`). 서비스 재기동 뒤 트레이는 `explorer.exe "<install>\blackwall-tray.exe"`로 띄워 승격된 런처가 아니라 로그인 사용자 세션의 비승격 프로세스가 되게 한다. `build-exe.ps1 -MsiPath <msi>`는 이미 빌드된 MSI를 받아 감싸기만 한다(릴리즈 워크플로가 그 경로).
  5. 서비스가 멈춰 있으면 `sc start BlackWall`로 즉시 재기동한다(보호 공백 최소화 — MSI의 `ServiceControl Start="install"`이 이미 시작하지만 한 번 더 확인).
  6. 트레이 복귀: 승격 프로세스에서 직접 띄우면 관리자 토큰 트레이가 되므로(보안 모델 위반), `explorer.exe "<install>\blackwall-tray.exe"`로 셸(비승격 사용자 토큰)에 위임한다. 실패하면 시작 메뉴 바로가기를 안내한다.
  7. 임시 MSI 정리 후 조용히 종료(성공) 또는 `MessageBoxW`로 결과 표시(실패/3010).
- **검증**: CI 스모크(`ci-smoke-windows.ps1`)에서 `build-exe.ps1`을 실행해 `.exe`가 생성되고 내장 MSI 리소스가 있는지, `BlackWall.wxs`에 `REBOOT=ReallySuppress` 계열 속성과 `MajorUpgrade Schedule=afterInstallValidate AllowSameVersionUpgrades=yes`가 있는지 검증한다. 실제 인플레이스 업그레이드 실기(기존 버전 → 새 버전, 데이터 보존, 재부팅 요구 없음)는 `[PENDING_WINDOWS_HOST_VERIFY]`로 남긴다.
- **릴리즈 자산**: `.github/workflows/release.yml`은 토큰 권한상 이 에이전트가 고칠 수 없으므로 `docs/release-workflow-template.yml`에 `build-exe.ps1` 실행과 `BlackWall-Setup-x64.exe` 자산 업로드를 반영하고, 설치된 워크플로 사본은 소유자/협업 에이전트가 같은 내용으로 갱신해야 함을 보고한다.

---

## 부록: 자율 개발 운영 및 품질 게이트 연동

본 설계서(TDD)에 따른 구현은 에이전트 **피클(Pickle)**이 아래 세 가지 운영 문서와 연동하여 수행한다.

1. **지속 개발 및 한도 95% 안전 대기/재시작 (`docs/PROGRESS.md`)**:
   - 일일/주간 한도의 95% 이상을 사용했거나 다음 작업 완료 시 초과가 예상되면 즉시 안전 정리·커밋·푸시 후 `docs/PROGRESS.md`에 체크포인트를 남기고 다음 초기화 시각까지 대기한 뒤 자동 재개한다.
2. **기능 단위 검증·커밋·보고 게이트 (Linux 에이전트 3-Tier 검증 포함, `AGENTS.md` 및 `docs/PICKLE_BRIEF.md` 5.2/5.4절)**:
   - Windows 전용 API는 trait 추상화 + `#[cfg(windows)]` / Mock으로 분리해 Linux 환경에서도 `blackwall-core` 단위 테스트 및 `cargo check --target x86_64-pc-windows-msvc` 크로스체크(Tier 1)를 수행한다.
   - Linux에서 Rust 설치가 불가능하거나 Windows 네이티브 빌드/테스트가 필요할 때는 `.github/workflows/windows-ci.yml` (`windows-latest`, Tier 2)을 1급 검증 게이트로 사용하고, Windows 실기 전용 UI/WFP 확인 항목은 `[PENDING_WINDOWS_HOST_VERIFY]` / `[PENDING_WINDOWS_UI_CAPTURE]`로 표시한 뒤 개발을 이어간다.
3. **엔지니어링 노하우 축적·재활용 (`docs/KNOWHOW.md`)**:
   - 개발·디버깅 중 발견한 Windows API 함정, 크레이트 해결책, 최적화 기법은 커밋 전 `docs/KNOWHOW.md`에 `KH-XXX`로 기록하고, 신규 작업 및 오류 대응 시 반드시 먼저 조회하여 재활용한다.

