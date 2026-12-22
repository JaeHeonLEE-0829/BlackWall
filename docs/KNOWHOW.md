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
| [KH-009](#kh-009-readdirectorychangesw-pid-상관-3단계와-버스트-캐시) | `ReadDirectoryChangesW` PID 상관 3단계와 버스트 캐시 | `crates/blackwall-svc/src/watcher.rs` | `#windows-api`, `#security`, `#performance` | 2026-12-11 |
| [KH-010](#kh-010-wfp-동적-세션-필터-설치-함정) | WFP 동적 세션 필터 설치 함정 | `crates/blackwall-svc/src/wfp.rs` | `#wfp`, `#windows-api` | 2026-12-11 |
| [KH-011](#kh-011-filenotifyinformation-바이트-오프셋-파싱과-열린-파일-알림-지연-대응) | `FILE_NOTIFY_INFORMATION` 바이트 오프셋 파싱과 열린 파일 알림 지연 대응 | `crates/blackwall-svc/src/watcher.rs` | `#windows-api`, `#performance` | 2026-12-11 |
| [KH-012](#kh-012-powershell-51-스모크에서-프로세스-suspended-입증-패턴) | PowerShell 5.1 스모크에서 프로세스 `Suspended` 입증 패턴 | `scripts/ci-smoke-windows.ps1` | `#tooling`, `#vm-test` | 2026-12-11 |
| [KH-013](#kh-013-동결-프로세스-덤프에서-시뮬레이터-aes-키를-100-회복하는-패턴) | 동결 프로세스 덤프에서 시뮬레이터 AES 키를 100% 회복하는 패턴 | `crates/blackwall-sim`, `crates/blackwall-svc/src/dumper.rs` | `#security`, `#performance` | 2026-12-11 |
| [KH-014](#kh-014-tray-icon--muda로-만드는-초경량-win32-트레이-메시지-루프) | `tray-icon` + `muda`로 만드는 초경량 Win32 트레이 메시지 루프 | `crates/blackwall-tray` | `#ui`, `#windows-api`, `#performance` | 2026-12-11 |
| [KH-015](#kh-015-ipc-제어-액션의-토큰-승격-인가와-actionresult-응답) | IPC 제어 액션의 토큰 승격 인가와 `ActionResult` 응답 | `crates/blackwall-svc/src/authz.rs`, `pipe_server.rs`, `blackwall-core/src/ipc.rs` | `#security`, `#windows-api` | 2026-12-11 |
| [KH-016](#kh-016-wfp-호스트-격리의-루프백dhcp-예외는-permit-가중치로-이긴다) | WFP 호스트 격리의 루프백/DHCP 예외는 permit 가중치로 이긴다 | `crates/blackwall-svc/src/wfp.rs` | `#wfp`, `#windows-api`, `#security` | 2026-12-11 |
| [KH-017](#kh-017-헤드리스-트레이-cli로-무인-ci에서-ipc-제어-경로-검증) | 헤드리스 트레이 CLI로 무인 CI에서 IPC 제어 경로 검증 | `crates/blackwall-tray/src/main.rs`, `scripts/ci-smoke-windows.ps1` | `#tooling`, `#vm-test`, `#ui` | 2026-12-11 |
| [KH-018](#kh-018-원-요청-파이프-서버의-인스턴스-공백과-클라이언트-재시도) | 원-요청 파이프 서버의 인스턴스 공백과 클라이언트 재시도 | `crates/blackwall-svc/src/pipe_server.rs`, `crates/blackwall-tray/src/pipe_client.rs` | `#windows-api`, `#tooling`, `#vm-test` | 2026-12-11 |
| [KH-019](#kh-019-지연된-파일-통지가-끝난-프로세스를-다시-동결하는-루프와-그-방지) | 지연된 파일 통지가 끝난 프로세스를 다시 동결하는 루프와 그 방지 | `crates/blackwall-svc/src/runtime.rs` | `#security`, `#windows-api`, `#performance` | 2026-12-11 |
| [KH-020](#kh-020-재개되었는가를-cpu-시간으로-단정하지-말-것) | "재개되었는가"를 CPU 시간으로 단정하지 말 것 | `scripts/ci-smoke-windows.ps1` | `#vm-test`, `#tooling`, `#performance` | 2026-12-11 |
| [KH-021](#kh-021-powershell-스모크에서-멈추지-않는-프로브wmi소켓-금지) | PowerShell 스모크에서 멈추지 않는 프로브(WMI·소켓) 금지 | `scripts/ci-smoke-windows.ps1` | `#vm-test`, `#tooling` | 2026-12-11 |
| [KH-022](#kh-022-파이프-io에-반드시-데드라인을-둘-것-overlapped--이벤트-대기) | 파이프 I/O에 반드시 데드라인을 둘 것 (overlapped + 이벤트 대기) | `crates/blackwall-tray/src/pipe_client.rs` | `#windows-api`, `#tooling` | 2026-12-11 |
| [KH-023](#kh-023-지연-중복-통지--약한-pid-귀속이-ci-러너-프로세스를-동결한-사건-오탐-동결의-실제-경로) | 지연 중복 통지 + 약한 PID 귀속이 CI 러너 프로세스를 동결한 사건 | `crates/blackwall-svc/src/watcher.rs` | `#security`, `#windows-api`, `#vm-test` | 2026-12-11 |
| [KH-024](#kh-024-windows-타깃-cargo-check가-있는-ci에서-c-의존성sqlite-bundledring은-쓸-수-없다) | Windows 타깃 `cargo check`가 있는 CI에서 C 의존성(SQLite bundled/ring)은 쓸 수 없다 | `crates/blackwall-intel/Cargo.toml`, `.github/workflows/windows-ci.yml` | `#tooling`, `#rust`, `#updater` | 2026-12-11 |
| [KH-025](#kh-025-yara-x-1x는-wasmtime을-항상-포함한다-빌드-비용과-최소-기능-조합) | `yara-x` 1.x는 wasmtime을 항상 포함한다 — 빌드 비용과 최소 기능 조합 | `crates/blackwall-intel/src/yara_engine.rs` | `#rust`, `#performance`, `#tooling` | 2026-12-11 |
| [KH-026](#kh-026-서명-업데이터의-검증-순서와-원자-스왑) | 서명 업데이터의 검증 순서와 원자 스왑 | `crates/blackwall-intel/src/updater.rs` | `#updater`, `#security` | 2026-12-11 |
| [KH-027](#kh-027-etw-kernel-file의-write에는-파일명이-없다-fileobject-추적과-50ms-귀속) | ETW `Kernel-File`의 `Write`에는 파일명이 없다 — `FileObject` 추적과 50ms 귀속 | `blackwall-svc/src/etw.rs`, `watcher.rs` | `#etw`, `#windows-api`, `#performance` | 2026-12-11 |
| [KH-028](#kh-028-on-demand-egui-대시보드는-eframeglow를-windows-전용-의존성으로-두고-한글-폰트를-런타임에-읽는다) | On-demand `egui` 대시보드는 `eframe`/`glow`를 Windows 전용 의존성으로 두고 한글 폰트를 런타임에 읽는다 | `crates/blackwall-tray/src/dashboard.rs` | `#ui`, `#rust`, `#performance` | 2026-12-11 |
| [KH-029](#kh-029-killedprocesscanary-디코이-죽음은-믿을-수-있지만-범인은-아니다) | `KilledProcessCanary` — 디코이 죽음은 믿을 수 있지만 범인은 아니다 | `blackwall-svc/src/watchdog.rs`, `blackwall-sim` | `#security`, `#etw`, `#vm-test` | 2026-12-11 |
| [KH-030](#kh-030-windows-경로-리터럴을-linux-단위-테스트에서-매칭할-때의-함정) | Windows 경로 리터럴을 Linux 단위 테스트에서 매칭할 때의 함정 | `blackwall-core/src/canary.rs`, `decoy.rs`, `blackwall-tray` | `#rust`, `#tooling`, `#etw` | 2026-12-11 |
| [KH-031](#kh-031-msi-serviceinstall의-서비스-이름은-windows_service의-service_name과-같아야-한다) | MSI `ServiceInstall`의 서비스 이름은 `windows_service`의 `SERVICE_NAME`과 같아야 한다 | `installer/BlackWall.wxs`, `blackwall-svc/src/service.rs`, `scripts/vm-test/run-e2e.ps1` | `#tooling`, `#windows-api`, `#vm-test` | 2026-12-11 |
| [KH-032](#kh-032-wix-v4v5-원클릭-msi는-스키마를-추측하지-말고-xsd로-검증하라) | WiX v4/v5 원클릭 MSI는 스키마를 추측하지 말고 XSD로 검증하라 | `installer/BlackWall.wxs`, `installer/build-msi.ps1` | `#tooling`, `#vm-test` | 2026-12-11 |
| [KH-033](#kh-033-linux-작업-환경의-powershell-스크립트는-ci-첫-스텝의-ast-파서로-검증한다) | Linux 작업 환경의 PowerShell 스크립트는 CI 첫 스텝의 AST 파서로 검증한다 | `scripts/ci-smoke-windows.ps1`, `scripts/vm-test/run-e2e.ps1` | `#tooling`, `#vm-test` | 2026-12-11 |
| [KH-034](#kh-034-설치형session-0-서비스와-파이프라인-e2e는-분리해서-검증한다) | 설치형(Session 0) 서비스와 파이프라인 E2E는 분리해서 검증한다 | `scripts/vm-test/run-e2e.ps1`, `installer/BlackWall.wxs` | `#vm-test`, `#windows-api`, `#tooling` | 2026-12-11 |
| [KH-035](#kh-035-cargolock을-gitignore에-두면-ci가-어느-날-갑자기-깨진다) | `Cargo.lock`을 `.gitignore`에 두면 CI가 어느 날 갑자기 깨진다 | `.gitignore`, `Cargo.lock`, `.github/workflows/windows-ci.yml` | `#tooling`, `#rust` | 2026-12-11 |
| [KH-036](#kh-036-wfp-호스트-격리-직후의-파이프-재-arm-창은-3초-폴링으로-부족하다) | WFP 호스트 격리 직후의 파이프 재-arm 창은 3초 폴링으로 부족하다 | `scripts/ci-smoke-windows.ps1`, `crates/blackwall-svc/src/pipe_server.rs` | `#vm-test`, `#tooling`, `#wfp` | 2026-12-11 |
| [KH-037](#kh-037-이-작업-환경의-검증-경계--linux만-있다-ci가-빌드하고-vm이-마지막-한-걸음을-증명한다) | 이 작업 환경의 검증 경계 — Linux만 있다: CI가 빌드하고 VM이 마지막 한 걸음을 증명한다 | `docs/PROGRESS.md`, `docs/TDD.md` | `#tooling`, `#vm-test`, `#kernel` | 2026-12-11 |
| [KH-038](#kh-038-windows-latest에는-standalone-wdk가-없다-wdk-nuget--sdk-shareducrt로-커널-드라이버를-컴파일한다) | `windows-latest`에는 standalone WDK가 없다 — WDK NuGet + SDK `shared`/`ucrt`로 커널 드라이버를 컴파일한다 | `driver/build-driver.ps1`, `scripts/ci-smoke-windows.ps1` | `#kernel`, `#tooling`, `#vm-test` | 2026-12-11 |
| [KH-039](#kh-039-fltmgr-통신-포트-프로토콜은-c_assert로-레이아웃을-고정하고-replylength의-의미를-확인한다) | FltMgr 통신 포트 프로토콜은 `C_ASSERT`로 레이아웃을 고정하고 `ReplyLength`의 의미를 확인한다 | `driver/blackwall_flt/blackwall_protocol.h`, `crates/blackwall-svc/src/flt_port.rs` | `#kernel`, `#windows-api`, `#rust` | 2026-12-11 |
| [KH-040](#kh-040-미니필터-콜백의-irqlpaged-풀-규칙과-타임아웃-폴백은-데코이에만-fail-closed) | 미니필터 콜백의 IRQL/paged/풀 규칙과 타임아웃 폴백은 데코이에만 fail-closed | `driver/blackwall_flt/blackwall_comm.c`, `blackwall_flt.c` | `#kernel`, `#security`, `#performance` | 2026-12-11 |
| [KH-041](#kh-041-obregistercallbacks로-서비스를-지킨다-단-scm은-예외이고-데코이는-보호하지-않는다) | `ObRegisterCallbacks`로 서비스를 지킨다 — 단 SCM은 예외이고 데코이는 보호하지 않는다 | `driver/blackwall_flt/blackwall_selfprotect.c` | `#kernel`, `#security` | 2026-12-11 |
| [KH-042](#kh-042-프리-라이트-차단의-본체는-irp_mj_create-게이트다-write와-set_information은-보조이다) | 프리-라이트 차단의 본체는 `IRP_MJ_CREATE` 게이트다 — WRITE와 SET_INFORMATION은 보조이다 | `driver/blackwall_flt/blackwall_flt.c` | `#kernel`, `#security`, `#windows-api` | 2026-12-11 |
| [KH-043](#kh-043-obregistercallbacks에-스레드-콜백을-더하면--열린-것을-거절하는-게-아니라-권한을-깎는다) | `ObRegisterCallbacks`에 스레드 콜백을 더하면 — 열린 것을 거절하는 게 아니라 권한을 깎는다 | `driver/blackwall_flt/blackwall_selfprotect.c` | `#kernel`, `#security`, `#windows-api` | 2026-12-12 |
| [KH-044](#kh-044-드라이버-테스트-서명-파이프라인-signtool-위치-체인-불신-판정-catalog는-있으면-좋다) | 드라이버 테스트 서명 파이프라인 — signtool 위치, 체인 불신 판정, catalog는 '있으면 좋다' | `driver/sign-driver.ps1`, `scripts/ci-smoke-windows.ps1` | `#kernel`, `#tooling`, `#security` | 2026-12-12 |
| [KH-045](#kh-045-wix에-파일-존재-조건부-포함을-넣는-방법-전처리기는-파일-존재를-모른다-빌드-스크립트가-정한다) | WiX에 '파일 존재 조건부 포함'을 넣는 방법 — 전처리기는 파일 존재를 모른다, 빌드 스크립트가 정한다 | `installer/BlackWall.wxs`, `installer/build-msi.ps1`, `scripts/ci-smoke-windows.ps1` | `#tooling`, `#vm-test` | 2026-12-12 |
| [KH-046](#kh-046-복구-e2e는-실제-암호문으로만-증명된다-시뮬레이터의-payload는-암호화가-아니다) | 복구 E2E는 실제 암호문으로만 증명된다 — 시뮬레이터의 payload는 암호화가 아니다 | `crates/blackwall-core/src/recover.rs`, `crates/blackwall-sim/src/scenario.rs` | `#security`, `#vm-test`, `#rust` | 2026-12-12 |
| [KH-047](#kh-047-진짜-tls는-ring-대신-winhttp로-얻는다-크로스체크는-c-컴파일러를-금지해-검증한다) | 진짜 TLS는 `ring` 대신 WinHTTP로 얻는다 — 크로스체크는 C 컴파일러를 금지해 검증한다 | `crates/blackwall-intel/src/transport.rs`, `crates/blackwall-svc/src/intel.rs` | `#tooling`, `#rust`, `#updater` | 2026-12-12 |
| [KH-048](#kh-048-doctor는-없는-선택-기능을-fail로-만들지-않는다-환경을-주입해-linux에서-전부-테스트한다) | doctor는 없는 선택 기능을 FAIL로 만들지 않는다 — 환경을 주입해 Linux에서 전부 테스트한다 | `crates/blackwall-svc/src/doctor.rs`, `crates/blackwall-intel/src/db.rs` | `#tooling`, `#security`, `#rust` | 2026-12-12 |
| [KH-049](#kh-049-aes-복호를-직접-구현할-때의-최소-검증-세트-표준-벡터--패딩--변조) | AES 복호를 직접 구현할 때의 최소 검증 세트 — 표준 벡터 + 패딩 + 변조 | `crates/blackwall-core/src/recover.rs` | `#security`, `#rust` | 2026-12-12 |
| [KH-050](#kh-050-windows-러너에서만-드러난-세-가지-가정-구분자승격여부-verbatim-경로) | Windows 러너에서만 드러난 세 가지 가정 — 구분자·승격 여부·verbatim 경로 | `crates/blackwall-core/src/recover.rs`, `crates/blackwall-svc/src/doctor.rs`, `crates/blackwall-sim/src/scenario.rs` | `#vm-test`, `#rust`, `#tooling` | 2026-12-12 |
| [KH-051](#kh-051-창은-windows에만-있는데-3탭-ui를-ci가-검증하게-만드는-법--뷰-모델--주입식-runner---print--덤프) | 창은 Windows에만 있는데 3탭 UI를 CI가 검증하게 만드는 법 — 뷰 모델 + 주입식 Runner + `--print-*` 덤프 | `crates/blackwall-tray/src/dashboard*`, `scripts/ci-smoke-windows.ps1` | `#ui`, `#rust`, `#tooling` | 2026-12-12 |
| [KH-052](#kh-052-체크박스를-만드는-순간-명령줄이-따라와야-한다---recover-only가-없으면-ui는-거짓말이-된다) | 체크박스를 만드는 순간 명령줄이 따라와야 한다 — `--recover-only`가 없으면 UI는 거짓말이 된다 | `crates/blackwall-svc/src/recover_cli.rs`, `cli.rs`, `crates/blackwall-tray/src/dashboard/recover.rs` | `#ui`, `#security`, `#rust` | 2026-12-12 |
| [KH-053](#kh-053-대시보드의-배너타임라인은-incidentjson에서-읽는다--추측-대신-측정값) | 대시보드의 배너·타임라인은 `incident.json`에서 읽는다 — 추측 대신 측정값 | `crates/blackwall-tray/src/dashboard/incident.rs`, `overview.rs` | `#ui`, `#security`, `#rust` | 2026-12-12 |
| [KH-054](#kh-054-start-process--redirectstandardoutput은-프로세스가-아니라-상속된-핸들을-기다린다--헤드리스-보고는-자식이-파일로-쓰게-하라) | `Start-Process -RedirectStandardOutput`은 프로세스가 아니라 상속된 핸들을 기다린다 — 헤드리스 보고는 자식이 파일로 쓰게 하라 | `scripts/ci-smoke-windows.ps1`, `crates/blackwall-tray/src/{main.rs,options.rs}` | `#tooling`, `#vm-test`, `#rust` | 2026-12-12 |
| [KH-055](#kh-055-손상된-아티팩트는-오류가-아니라-수리-보고다--bom-utf-16-0바이트-절단-json) | 손상된 아티팩트는 "오류"가 아니라 "수리 + 보고"다 — BOM·UTF-16·0바이트·절단 JSON | `crates/blackwall-core/src/robust.rs`, `recover.rs` | `#rust`, `#security`, `#vm-test` | 2026-12-12 |
| [KH-056](#kh-056-복구-배치는-파일-단위로-실패해야-한다--잠긴-파일-하나가-나머지를-막지-않게) | 복구 배치는 파일 단위로 실패해야 한다 — 잠긴 파일 하나가 나머지를 막지 않게 | `crates/blackwall-core/src/recover.rs`, `crates/blackwall-svc/src/recover_cli.rs` | `#security`, `#rust`, `#vm-test` | 2026-12-12 |
| [KH-057](#kh-057-파이프-access-denied는-재시도-대상이-아니다--읽기만-backoff-액션은-절대-재시도-금지) | 파이프 `ACCESS_DENIED`는 재시도 대상이 아니다 — 읽기만 backoff, 액션은 절대 재시도 금지 | `crates/blackwall-tray/src/pipe_client.rs`, `main.rs` | `#windows-api`, `#ui`, `#security` | 2026-12-12 |
| [KH-058](#kh-058-복구-위저드의-대상-폴더는-증거로-채운다--사건-기록--실제-locked-파일--추정) | 복구 위저드의 대상 폴더는 증거로 채운다 — 사건 기록 → 실제 .locked 파일 → 추정 | `crates/blackwall-tray/src/dashboard/hint.rs`, `recover.rs` | `#ui`, `#rust`, `#vm-test` | 2026-12-12 |
| [KH-059](#kh-059-이-컨테이너에서는-pwsh가-시작되지-않는다--etcpasswd-부재-ast-검증은-ci에-맡긴다) | 이 컨테이너에서는 `pwsh`가 시작되지 않는다 — `/etc/passwd` 부재, AST 검증은 CI에 맡긴다 | `scripts/ci-smoke-windows.ps1` | `#tooling`, `#vm-test` | 2026-12-12 |
| [KH-060](#kh-060-로그-파일을-못-여는-것은-서비스가-죽을-이유가-아니다--콘솔-폴백-스테일-락-중복-기동) | 로그 파일을 못 여는 것은 서비스가 죽을 이유가 아니다 — 콘솔 폴백·스테일 락·중복 기동 | `crates/blackwall-svc/src/{logging,main,instance,preflight}.rs`, `crates/blackwall-core/src/singleton.rs` | `#tooling` `#rust` `#vm-test` | 2026-12-12 |
| [KH-061](#kh-061-호스트-격리는-기억이-아니라-기록으로-끝낸다--마커--부트-시-잔여-정리---unisolate) | 호스트 격리는 "기억"이 아니라 "기록"으로 끝낸다 — 마커·부트 시 잔여 정리·`--unisolate` | `crates/blackwall-svc/src/{isolation,wfp,action_service}.rs` | `#wfp` `#security` `#windows-api` | 2026-12-12 |
| [KH-062](#kh-062-프리플라이트는-시작을-막지-않는다--warn--조치-문장-디스크가-없으면-덤프도-줄인다) | 프리플라이트는 시작을 막지 않는다 — WARN + 조치 문장, 디스크가 없으면 덤프도 줄인다 | `crates/blackwall-svc/src/{preflight,hygiene}.rs`, `crates/blackwall-core/src/retention.rs` | `#tooling` `#performance` `#vm-test` | 2026-12-12 |
| [KH-063](#kh-063-powershell에는-백슬래시-이스케이프가-없다--정규식은-작은따옴표로-주석은-먼저-걷어낸다) | PowerShell에는 백슬래시 이스케이프가 없다 — 정규식은 작은따옴표로, 주석은 먼저 걷어낸다 | `scripts/ci-smoke-windows.ps1` | `#tooling` `#vm-test` | 2026-12-12 |
| [KH-064](#kh-064-디코이-이벤트-폭주는-한-번의-폴이다--약한-귀속은-시간-간격으로-세고-io-델타는-파일-크기를-덮어야-한다) | 디코이 이벤트 폭주는 한 번의 폴이다 — 약한 귀속은 시간 간격으로 세고 I/O 델타는 파일 크기를 덮어야 한다 | `crates/blackwall-svc/src/watcher.rs`, `scripts/ci-smoke-windows.ps1` | `#security` `#vm-test` `#windows-api` | 2026-12-12 |
| [KH-065](#kh-065-windows-058의-fwpm_filter_enum_template0는-정확하다-바인딩을-추측으로-고치면-0xc0000005가-난다) | `windows` 0.58의 `FWPM_FILTER_ENUM_TEMPLATE0`는 정확하다 — 바인딩을 추측으로 고치면 0xC0000005가 난다 | `crates/blackwall-svc/src/wfp.rs` | `#windows-api` `#rust` | 2026-12-12 |
| [KH-066](#kh-066-파이프-서버는-응답을-flush한-뒤에-인스턴스를-닫는다--disconnectnamedpipe는-버퍼를-버린다) | 파이프 서버는 응답을 flush한 뒤에 인스턴스를 닫는다 — `DisconnectNamedPipe`는 버퍼를 버린다 | `crates/blackwall-svc/src/pipe_server.rs`, `crates/blackwall-tray/src/pipe_client.rs` | `#windows-api` `#vm-test` `#security` | 2026-12-12 |
| [KH-067](#kh-067-fwpmfiltercreateenumhandle0의-actionmask0은-아무것도-매치하지-않는다) | `FwpmFilterCreateEnumHandle0`의 `actionMask=0`은 "아무것도 매치하지 않는다" | `crates/blackwall-svc/src/wfp.rs` | `#windows-api` `#wfp` | 2026-12-12 |
| [KH-068](#kh-068-진행률-jsonl은-stderr로-보낸다--stdout은-문서-하나로-남긴다) | 진행률 JSONL은 stderr로 보낸다 — stdout은 문서 하나로 남긴다 | `crates/blackwall-svc/src/recover_cli.rs`, `scripts/ci-smoke-windows.ps1` | `#tooling` `#vm-test` | 2026-12-13 |
| [KH-069](#kh-069-재개-체크포인트는-기억이-아니라-증명이다--크기mtime출력-다이제스트-재검증) | 재개 체크포인트는 "기억"이 아니라 "증명"이다 — 크기·mtime·출력 다이제스트 재검증 | `crates/blackwall-core/src/recover.rs` | `#security` `#rust` | 2026-12-13 |
| [KH-070](#kh-070-sqlite-cantopen은-고장이-아니라-다른-프로세스다--의사는-busy를-corrupt로-부르면-안-된다) | SQLite `CANTOPEN`은 고장이 아니라 "다른 프로세스"다 — 의사는 busy를 corrupt로 부르면 안 된다 | `crates/blackwall-intel/src/db.rs`, `crates/blackwall-svc/src/doctor.rs` | `#rust` `#vm-test` `#security` | 2026-12-13 |
| [KH-071](#kh-071-user_version은-읽고-나서-써라--다운그레이드가-스키마를-되돌려-찍는-문제) | `user_version`은 읽고 나서 써라 — 다운그레이드가 스키마를 되돌려 찍는 문제 | `crates/blackwall-intel/src/db.rs` | `#rust` `#security` | 2026-12-13 |
| [KH-072](#kh-072-격리-정리는-소유자가-없을-때만--살아있는-서비스를-대신-풀어주지-않는다) | 격리 정리는 소유자가 없을 때만 — 살아있는 서비스를 대신 풀어주지 않는다 | `crates/blackwall-svc/src/doctor.rs`, `isolation.rs` | `#wfp` `#security` `#vm-test` | 2026-12-13 |
| [KH-073](#kh-073-자동-복구-n건은-문장이-아니라-스키마-필드다) | "자동 복구 N건"은 문장이 아니라 스키마 필드다 | `crates/blackwall-svc/src/doctor.rs`, `crates/blackwall-tray/src/dashboard/doctor.rs` | `#tooling` `#ui` | 2026-12-13 |
| [KH-074](#kh-074-ui가-보여주는-점검-목록은-서비스의-목록이어야-한다--7개-슬롯에-10개가-들어오면-3개가-사라진다) | UI가 보여주는 점검 목록은 서비스의 목록이어야 한다 — 7개 슬롯에 10개가 들어오면 3개가 사라진다 | `crates/blackwall-tray/src/dashboard/doctor.rs` | `#ui` `#tooling` | 2026-12-13 |
| [KH-075](#kh-075-프로세스-경계를-넘는-중단은-신호가-아니라-파일이다--2단계-중단과-파이프-배수-상한) | 프로세스 경계를 넘는 중단은 신호가 아니라 파일이다 — 2단계 중단과 파이프 배수 상한 | `crates/blackwall-tray/src/dashboard/recover.rs`, `run.rs`, `crates/blackwall-svc/src/recover_cli.rs` | `#ui` `#rust` `#windows-api` | 2026-12-13 |
| [KH-076](#kh-076-업데이트는-바이트를-바꾼-것으로-끝나지-않는다--활성화-검증마지막-정상-본자기-치유-기동) | 업데이트는 바이트를 바꾼 것으로 끝나지 않는다 — 활성화 검증·마지막 정상 본·자기 치유 기동 | `crates/blackwall-intel/src/updater.rs`, `crates/blackwall-svc/src/intel.rs` | `#updater` `#security` `#rust` | 2026-12-13 |
| [KH-077](#kh-077-카탈로그-서명은-authenticode-패스에서-서명-없음으로-보인다--이름디렉터리로-제외하라) | 카탈로그 서명은 Authenticode 패스에서 "서명 없음"으로 보인다 — 이름+디렉터리로 제외하라 | `crates/blackwall-svc/src/exclusions.rs`, `runtime.rs` | `#security` `#windows-api` `#rust` | 2026-12-13 |
| [KH-078](#kh-078-디코이-자가-치유는-탐지가-아니다--자기가-쓴-파일은-watcher에서-지워라) | 디코이 자가 치유는 탐지가 아니다 — 자기가 쓴 파일은 watcher에서 지워라 | `crates/blackwall-svc/src/decoy_guard.rs`, `watcher.rs`, `main.rs` | `#security` `#windows-api` `#rust` | 2026-12-13 |
| [KH-079](#kh-079-의사가-고치는-순간-측정이-바뀐다--읽기와-수리를-분리하라) | 의사가 고치는 순간 측정이 바뀐다 — 읽기와 수리를 분리하라 | `crates/blackwall-svc/src/doctor.rs`, `crates/blackwall-intel/src/updater.rs` | `#tooling` `#updater` `#rust` | 2026-12-13 |
| [KH-080](#kh-080-scm은-진행률만-본다--stop_pending-체크포인트preshutdown워커-종료-경합) | SCM은 진행률만 본다 — `STOP_PENDING` 체크포인트·`PRESHUTDOWN`·워커 종료 경합 | `crates/blackwall-svc/src/service.rs`, `shutdown.rs`, `main.rs` | `#windows-api` `#vm-test` `#security` | 2026-12-13 |
| [KH-081](#kh-081-풍선-클릭에는-payload가-없다--마지막-표시를-기억하고-창은-메시지-루프-밖에서-열어라) | 풍선 클릭에는 payload가 없다 — 마지막 표시를 기억하고, 창은 메시지 루프 밖에서 열어라 | `crates/blackwall-tray/src/notify.rs`, `tray_win.rs`, `dashboard.rs` | `#ui` `#windows-api` `#rust` | 2026-12-13 |
| [KH-082](#kh-082-점검이-늘어도-ui가-잘리지-않게-하려면-순서만-고정하고-나머지는-붙여라) | 점검이 늘어도 UI가 잘리지 않게 하려면 "순서"만 고정하고 나머지는 붙여라 | `crates/blackwall-tray/src/dashboard/doctor.rs` | `#ui` `#tooling` `#rust` | 2026-12-13 |
| [KH-083](#kh-083-허용-목록은-경로가-아니라-파일에-결속한다--경로-일치는-후보일-뿐이다) | 허용 목록은 경로가 아니라 파일에 결속한다 — 경로 일치는 "후보"일 뿐이다 | `crates/blackwall-svc/src/allowlist.rs`, `whitelist.rs`, `runtime.rs` | `#security` `#rust` `#performance` | 2026-12-13 |
| [KH-084](#kh-084-폭주는-큐에서-막고-상태는-ttl과-상한으로-막는다--10000-이벤트에도-메모리는-평평하다) | 폭주는 큐에서 막고 상태는 TTL과 상한으로 막는다 — 10,000 이벤트에도 메모리는 평평하다 | `crates/blackwall-svc/src/{watcher,runtime}.rs`, `crates/blackwall-core/src/scorer.rs` | `#performance` `#security` `#rust` | 2026-12-13 |
| [KH-085](#kh-085-재연결은-공짜지만-다시-붙었다는-말은-공짜가-아니다--전이를-측정하고-지난-세션의-기억을-버려라) | 재연결은 공짜지만 "다시 붙었다"는 말은 공짜가 아니다 — 전이를 측정하고 지난 세션의 기억을 버려라 | `crates/blackwall-tray/src/reconnect.rs`, `notify.rs`, `tray_win.rs` | `#ui` `#rust` `#windows-api` | 2026-12-13 |
| [KH-086](#kh-086-msi는-실패-조치를-3개까지만-쓴다--서비스가-매-기동마다-5단계-사다리를-스스로-재적용한다) | MSI는 실패 조치를 3개까지만 쓴다 — 서비스가 매 기동마다 5단계 사다리를 스스로 재적용한다 | `crates/blackwall-svc/src/scm_hardening.rs`, `installer/BlackWall.wxs` | `#windows-api` `#tooling` `#security` | 2026-12-13 |
| [KH-087](#kh-087-링크는-네-가지-모양이다--is_symlink만-보면-정션에서-무한-재귀한다) | 링크는 네 가지 모양이다 — `is_symlink()`만 보면 정션에서 무한 재귀한다 | `crates/blackwall-core/src/links.rs`, `recover.rs`, `retention.rs`, `crates/blackwall-svc/src/canary_deploy.rs`, `decoy_guard.rs` | `#windows-api` `#security` `#rust` | 2026-12-13 |
| [KH-088](#kh-088-읽지-못한-것은-다시-쓰지-않는다--삭제치유cli가-공유하는-한-가지-규칙) | 읽지 못한 것은 다시 쓰지 않는다 — 삭제·치유·CLI가 공유하는 한 가지 규칙 | `crates/blackwall-svc/src/allowlist.rs`, `canary_deploy.rs`, `crates/blackwall-core/src/retention.rs` | `#security` `#rust` `#tooling` | 2026-12-13 |
| [KH-089](#kh-089-scm을-읽어라--적용했다와-그대로다-사이에는-query_서비스_config2w가-있다) | SCM을 읽어라 — "적용했다"와 "그대로다" 사이에는 `QueryServiceConfig2W`가 있다 | `crates/blackwall-svc/src/scm_hardening.rs`, `doctor.rs` | `#windows-api` `#security` `#rust` | 2026-12-13 |
| [KH-090](#kh-090-자의진단의-fail은-지금-보호가-안-될-때만-쓴다--드리프트는-warn--fixed다) | 자가진단의 FAIL은 "지금 보호가 안 될 때"만 쓴다 — 드리프트는 WARN + FIXED다 | `crates/blackwall-svc/src/doctor.rs` | `#tooling` `#rust` `#security` | 2026-12-13 |

| [KH-091](#kh-091-약한-신호는-한-번만-점수화한다--고엔트로피-쓰기와-리네임-버스트가-동결을-만들지-않게) | 약한 신호는 한 번만 점수화한다 — 고엔트로피 쓰기와 리네임 버스트가 동결을 만들지 않게 | `crates/blackwall-core/src/high_entropy.rs`, `crates/blackwall-svc/src/runtime.rs` | `#security` `#rust` `#performance` | 2026-12-13 |
| [KH-092](#kh-092-지원-번들은-키를-담지-않는다--key_hex-마스킹-덤프-미포함-링크-미추적) | 지원 번들은 키를 담지 않는다 — `key_hex` 마스킹, 덤프 미포함, 링크 미추적 | `crates/blackwall-svc/src/support_bundle.rs` | `#security` `#tooling` `#rust` | 2026-12-13 |
| [KH-093](#kh-093-start-process는-인자를-인용하지-않는다--한글경로는-따옴표와-인코딩-둘-다-필요하다) | `Start-Process`는 인자를 인용하지 않는다 — 한글·공백 경로는 따옴표와 인코딩 둘 다 필요하다 | `scripts/ci-smoke-windows.ps1`, `scripts/vm-test/*.ps1`, `driver/build-driver.ps1` | `#tooling` `#vm-test` | 2026-12-13 |
| [KH-094](#kh-094-로그-경로를-한-곳에서-결정하라--기본값이-없으면-지원-번들은-영원히-missing이다) | 로그 경로를 한 곳에서 결정하라 — 기본값이 없으면 지원 번들은 영원히 `missing`이다 | `crates/blackwall-svc/src/{config,logging,support_bundle,main}.rs` | `#tooling` `#rust` `#security` | 2026-12-13 |
| [KH-095](#kh-095-검증-전에-etag를-쓰지-마라--한-번의-깨진-응답이-영원한-최신이다) | 검증 전에 ETag를 쓰지 마라 — 한 번의 깨진 응답이 영원한 "최신"이다 | `crates/blackwall-intel/src/updater.rs` | `#updater` `#security` `#rust` | 2026-12-13 |
| [KH-096](#kh-096-서명된-옛-릴리스는-업데이트가-아니다--버전은-경로-조각이고-바닥은-설치본이다) | 서명된 옛 릴리스는 업데이트가 아니다 — 버전은 경로 조각이고, 바닥은 설치본이다 | `crates/blackwall-intel/src/updater.rs` | `#updater` `#security` | 2026-12-13 |
| [KH-097](#kh-097-증거와-결정을-분리하라--해시가-바뀌었다는-사실은-업데이트인지-교체인지-말하지-않는다) | 증거와 결정을 분리하라 — 해시가 바뀌었다는 사실은 업데이트인지 교체인지 말하지 않는다 | `crates/blackwall-svc/src/allowlist.rs`, `crates/blackwall-tray/src/dashboard/overview.rs` | `#security` `#ui` | 2026-12-13 |
| [KH-098](#kh-098-의사복구탈출구가-묻는-대상은-멈출-수-있다--유한-대기로-물어라) | 의사·복구·탈출구가 묻는 대상은 멈출 수 있다 — 유한 대기로 물어라 | `crates/blackwall-core/src/robust.rs`, `crates/blackwall-svc/src/{flt_port,wfp,isolation}.rs` | `#driver` `#hardening` `#rust` | 2026-12-13 |
| [KH-099](#kh-099-taskbarcreated는-top-level-창에만-온다--메시지-전용-창의-트레이-아이콘은-셸-재시작-뒤-영원히-사라진다) | `TaskbarCreated`는 top-level 창에만 온다 — 메시지 전용 창의 트레이 아이콘은 셸 재시작 뒤 사라진다 | `crates/blackwall-tray/src/{notify,taskbar,tray_win}.rs` | `#tray` `#win32` `#ui` | 2026-12-13 |
| [KH-100](#kh-100-꽉-찬-디스크는-권한-없음으로-보인다--쓰기-전에-계산하고-임시-파일은-실패해도-지워라) | 꽉 찬 디스크는 "권한 없음"으로 보인다 — 쓰기 전에 계산하고 임시 파일은 실패해도 지워라 | `crates/blackwall-core/src/space.rs`, `recover.rs`, `blackwall-svc/src/space_probe.rs` | `#recovery` `#hardening` `#rust` | 2026-12-13 |
| [KH-101](#kh-101-방화벽-엔진이-멈춰-있으면-관리자-권한이-아니라-bfe가-멈췄다고-말해야-한다) | 방화벽 엔진이 멈춰 있으면 "관리자 권한"이 아니라 "BFE가 멈췄다"고 말해야 한다 | `crates/blackwall-svc/src/{firewall,isolation,doctor}.rs` | `#wfp` `#doctor` `#hardening` | 2026-12-13 |
| [KH-102](#kh-102-이름이-이미-있는-파일은-덮지-않는다--세-가지-답과-링크를-통과하지-않는-이름-찾기) | 이름이 이미 있는 파일은 덮지 않는다 — 세 가지 답과, 링크를 통과하지 않는 이름 찾기 | `crates/blackwall-core/src/recover.rs`, `blackwall-svc/src/recover_cli.rs` | `#recovery` `#hardening` `#rust` | 2026-12-13 |
| [KH-103](#kh-103-크래시-루프는-로그가-아니라-원장ledger으로-판정한다--시작정상-종료-마커와-인스턴스-락-순서) | 크래시 루프는 로그가 아니라 원장(ledger)으로 판정한다 — 시작·정상 종료 마커와 인스턴스 락 순서 | `crates/blackwall-core/src/crash.rs`, `blackwall-svc/src/{main,doctor}.rs` | `#hardening` `#doctor` `#rust` | 2026-12-13 |
| [KH-104](#kh-104-msi가-컴파일된다는-것은-내용이-있다는-뜻이-아니다--msiexec-a로-포장을-뜯어-검증하라) | MSI가 컴파일된다는 것은 내용이 있다는 뜻이 아니다 — `msiexec /a`로 포장을 뜯어 검증하라 | `scripts/ci-smoke-windows.ps1`, `installer/BlackWall.wxs` | `#tooling` `#installer` `#hardening` | 2026-12-13 |
| [KH-105](#kh-105-tray-icon은-wm_close를-처리하지-않는다--업그레이드의-정중한-종료는-우리-창이-필요하다) | `tray-icon`은 `WM_CLOSE`를 처리하지 않는다 — 업그레이드의 "정중한 종료"는 우리 창이 필요하다 | `crates/blackwall-tray/src/{close_window,tray_win}.rs`, `installer/BlackWall.wxs` | `#installer` `#tray` `#win32` | 2026-12-13 |
| [KH-106](#kh-106-programdata는-권한이-아니다--acl을-패키지가-써야-하고-쓰기-경로는-localappdata로-모아야-한다) | `%ProgramData%`는 권한이 아니다 — ACL을 패키지가 써야 하고, 쓰기 경로는 `%LOCALAPPDATA%`로 모아야 한다 | `installer/BlackWall.wxs`, `crates/blackwall-tray/src/paths.rs`, `crates/blackwall-svc/src/install_layout.rs` | `#installer` `#security` `#hardening` | 2026-12-13 |
| [KH-107](#kh-107-라디오-버튼은-argv에-들어가기-전까지-기능이-아니다--두-정책이-한-실행에-찍히는-버그) | 라디오 버튼은 argv에 들어가기 전까지 기능이 아니다 — 한 실행에 두 정책이 찍히는 버그 | `crates/blackwall-tray/src/dashboard/{recover,run}.rs`, `options.rs` | `#ui` `#recovery` `#rust` | 2026-12-13 |
| [KH-108](#kh-108-재개-체크포인트는-최적화이므로-크기를-정해야-한다--상한과-묶음-쓰기) | 재개 체크포인트는 최적화이므로 크기를 정해야 한다 — 상한과 묶음 쓰기 | `crates/blackwall-core/src/recover.rs` | `#recovery` `#performance` `#rust` | 2026-12-13 |
| [KH-109](#kh-109-경로는-pathbuf가-아니라-정체성으로-비교하라--verbatim-접두사와-대소문자가-살아있는-사건을-지운다) | 경로는 `PathBuf`가 아니라 정체성으로 비교하라 — verbatim 접두사와 대소문자가 살아있는 사건을 지운다 | `crates/blackwall-core/src/{links,retention}.rs`, `crates/blackwall-svc/src/hygiene.rs` | `#security` `#rust` `#hardening` | 2026-12-13 |
| [KH-110](#kh-110-지울-수-없는-아티팩트는-지웠거나-이름을-대라--0바이트-인덱스와-읽기-전용-덤프) | 지울 수 없는 아티팩트는 "지웠거나 이름을 대라" — 0바이트 인덱스와 읽기 전용 덤프 | `crates/blackwall-core/src/retention.rs`, `scripts/ci-smoke-windows.ps1` | `#hardening` `#vm-test` `#rust` | 2026-12-13 |
| [KH-111](#kh-111-shellexecuteexw-runas는-파이프를-주지-않는다---out-파일과-링크크기-가드를-한-쌍으로) | `ShellExecuteExW runas`는 파이프를 주지 않는다 — `--out` 파일과 링크·크기 가드를 한 쌍으로 | `crates/blackwall-tray/src/elevate.rs`, `crates/blackwall-svc/src/{cli,doctor}.rs` | `#security` `#installer` `#rust` | 2026-12-13 |
| [KH-112](#kh-112-바이트-모드-파이프는-한-번의-readfile로-끝나지-않는다--길이-헤더를-먼저-두-개의-예산-그리고-peek) | 바이트 모드 파이프는 한 번의 `ReadFile`로 끝나지 않는다 — 길이 헤더를 먼저, 두 개의 예산, 그리고 `Peek` | `crates/blackwall-core/src/ipc.rs`(`FrameReader`), `crates/blackwall-svc/src/pipe_server.rs`, `crates/blackwall-tray/src/pipe_client.rs` | `#win32` `#hardening` `#rust` | 2026-12-13 |
| [KH-113](#kh-113-uac-프롬프트는-자동화할-수-없다--결정-표를-순수-함수로-꺼내-실기-토큰에-대고-단정하라) | UAC 프롬프트는 자동화할 수 없다 — 결정 표를 순수 함수로 꺼내 실기 토큰에 대고 단정하라 | `crates/blackwall-tray/src/{elevate,dashboard/run}.rs`, `crates/blackwall-tray/src/main.rs`(`--elevation-plan`) | `#tooling` `#hardening` `#ui` | 2026-12-13 |
| [KH-114](#kh-114-상승된-msi는-비승격-세션-1-프로세스를-띄울-수-없다--제약을-문서화하고-매니페스트를-ci가-검사한다) | 상승된 MSI는 비승격 세션 1 프로세스를 띄울 수 없다 — 제약을 문서화하고 매니페스트를 CI가 검사한다 | `installer/BlackWall.wxs`, `scripts/ci-smoke-windows.ps1` | `#installer` `#tray` `#security` | 2026-12-13 |
| [KH-115](#kh-115-단위-테스트가-programdata를-만지면-그-테스트는-러너의-상태를-검사한다) | 단위 테스트가 `%ProgramData%`를 만지면 그 테스트는 러너의 상태를 검사한다 | `crates/blackwall-svc/src/preflight.rs`(tests) | `#tooling` `#vm-test` `#rust` | 2026-12-13 |
| [KH-116](#kh-116-동시성은-스레드를-늘린-것이-아니라-한-숫자다--풀-인스턴스-상한-세는-자가-같은-값) | 동시성은 스레드를 늘린 것이 아니라 한 숫자다 — 풀·인스턴스 상한·세는 자가 같은 값 | `crates/blackwall-svc/src/pipe_server.rs` | `#win32` `#performance` `#hardening` | 2026-12-13 |
| [KH-117](#kh-117-flushfilebuffers에는-데드라인이-없다--답이-전달됐는지는-클라이언트가-닫는-것으로-본다) | `FlushFileBuffers`에는 데드라인이 없다 — 답이 전달됐는지는 클라이언트가 닫는 것으로 본다 | `crates/blackwall-svc/src/pipe_server.rs`(`deliver`, `wait_for_client_close`) | `#win32` `#hardening` `#rust` | 2026-12-13 |
| [KH-118](#kh-118-요청-크기-예산은-프로토콜-상한과-따로-정한다--동시-연결-수가-메모리-상한을-정한다) | 요청 크기 예산은 프로토콜 상한과 따로 정한다 — 동시 연결 수가 메모리 상한을 정한다 | `crates/blackwall-svc/src/pipe_server.rs`(`IPC_MAX_REQUEST_BYTES`) | `#win32` `#performance` `#hardening` | 2026-12-13 |
| [KH-119](#kh-119-지연을-재는-도구는-프로세스-시작-시간을-빼고-재야-한다---status-latency) | 지연을 재는 도구는 프로세스 시작 시간을 빼고 재야 한다 — `--status-latency` | `crates/blackwall-tray/src/main.rs`, `options.rs`, `scripts/ci-smoke-windows.ps1` | `#tooling` `#vm-test` `#hardening` | 2026-12-13 |
| [KH-120](#kh-120-허용-목록-제거도---out-파일로-답한다--runas는-파이프를-주지-않기-때문) | 허용 목록 제거도 `--out` 파일로 답한다 — runas는 파이프를 주지 않기 때문 | `crates/blackwall-svc/src/main.rs`, `crates/blackwall-tray/src/{elevate,dashboard/run,overview}.rs` | `#security` `#ui` `#hardening` | 2026-12-13 |
| [KH-121](#kh-121-msi의-바로가기는-wxs가-아니라-shortcut-테이블로-검증하라--관리자-설치의-lnk는-도구에-따라-없다) | MSI의 바로가기는 `.wxs`가 아니라 `Shortcut` 테이블로 검증하라 — 관리자 설치의 `.lnk`는 도구에 따라 없다 | `installer/BlackWall.wxs`, `scripts/ci-smoke-windows.ps1`(`Test-MsiShortcutTable`) | `#installer` `#tooling` `#hardening` | 2026-12-13 |
| [KH-122](#kh-122-이-스모크-스크립트의-어서션에-한글을-쓰지-마라--bom-없는-utf-8을-ansi로-읽는다) | 이 스모크 스크립트의 어서션에 한글을 쓰지 마라 — BOM 없는 UTF-8을 ANSI로 읽는다 | `scripts/ci-smoke-windows.ps1` | `#tooling` `#vm-test` | 2026-12-13 |
| [KH-123](#kh-123-침묵-예산은-접속할-때가-아니라-tick마다-정한다--헤드룸-2슬롯과-300ms) | 침묵 예산은 접속할 때가 아니라 tick마다 정한다 — 헤드룸 2슬롯과 300 ms | `crates/blackwall-svc/src/pipe_server.rs` | `#ipc` `#performance` `#hardening` | 2026-12-14 |
| [KH-124](#kh-124-손상된-캐시는-고치고-고칠-수-없으면-저하-모드라고-말한다--inteldb) | 손상된 캐시는 고치고, 고칠 수 없으면 "저하 모드"라고 말한다 — `intel.db` | `crates/blackwall-svc/src/{intel,doctor,main}.rs` | `#security` `#hardening` `#rust` | 2026-12-14 |
| [KH-125](#kh-125-폴백의-폴백에-expect를-남기지-마라--보호는-저장소가-없어도-돌아야-한다) | 폴백의 폴백에 `expect()`를 남기지 마라 — 보호는 저장소가 없어도 돌아야 한다 | `crates/blackwall-svc/src/intel.rs` | `#rust` `#hardening` | 2026-12-14 |
| [KH-126](#kh-126-join에는-데드라인이-없다--남은-예산을-scm-상태로-바꿔라) | `join`에는 데드라인이 없다 — 남은 예산을 SCM 상태로 바꿔라 | `crates/blackwall-svc/src/{shutdown,service,hygiene}.rs`, `crates/blackwall-core/src/retention.rs` | `#windows-api` `#hardening` `#rust` | 2026-12-14 |
| [KH-127](#kh-127-재접속-폭주는-예산으로-못-이긴다--경쟁하지-않는-두-번째-파이프를-둔다) | 재접속 폭주는 예산으로 못 이긴다 — 경쟁하지 않는 두 번째 파이프를 둔다 | `crates/blackwall-core/src/ipc.rs`, `crates/blackwall-svc/src/pipe_server.rs`, `crates/blackwall-tray/src/{pipe_client,options,main}.rs` | `#ipc` `#performance` `#hardening` | 2026-12-14 |
| [KH-128](#kh-128-지원-번들은-로그-꼬리가-아니라-마커-색인을-담아야-한다) | 지원 번들은 로그 꼬리가 아니라 마커 색인을 담아야 한다 | `crates/blackwall-svc/src/support_bundle.rs`, `logging.rs`, `service.rs` | `#tooling` `#hardening` | 2026-12-14 |
| [KH-129](#kh-129-같은-초에-두-번-내보낸-번들은-한-폴더에서-섞인다--스탬프-충돌과-잘린-첫-줄) | 같은 초에 두 번 내보낸 번들은 한 폴더에서 섞인다 — 스탬프 충돌과 잘린 첫 줄 | `crates/blackwall-svc/src/support_bundle.rs`(`unique_bundle_directory`, `tail_lines`, `read_regular_limited`) | `#tooling` `#rust` `#hardening` | 2026-12-14 |
| [KH-130](#kh-130-예약-레인을-직접-노린-폭주에-남는-것은-pid별-패널티다--그래서-4슬롯이면-충분하다) | 예약 레인을 직접 노린 폭주에 남는 것은 PID별 패널티다 — 그래서 4슬롯이면 충분하다 | `crates/blackwall-svc/src/pipe_server.rs`, `scripts/ci-smoke-windows.ps1`(10c-E) | `#ipc` `#performance` `#hardening` | 2026-12-14 |
| [KH-131](#kh-131-허용-목록은-두-프로세스가-쓴다--3방향-병합과-실행-중-반영과-고유-임시-이름) | 허용 목록은 두 프로세스가 쓴다 — 3방향 병합·실행 중 반영·고유 임시 이름 | `crates/blackwall-svc/src/allowlist.rs`, `crates/blackwall-core/src/atomic.rs` | `#security` `#hardening` `#rust` | 2026-12-14 |
| [KH-132](#kh-132-파이프-이름은-누구나-먼저-차지할-수-있다--연결한-상대의-신원을-물어라) | 파이프 이름은 누구나 먼저 차지할 수 있다 — 연결한 상대의 신원을 물어라 | `crates/blackwall-tray/src/pipe_client.rs`, `scripts/ci-smoke-windows.ps1`(0e) | `#windows-api` `#security` `#hardening` | 2026-12-14 |
| [KH-133](#kh-133-첫-인스턴스-플래그는-이름이-아직-내-것인가를-커널에-묻는다--거절은-점유의-증거다) | 첫 인스턴스 플래그는 "이름이 아직 내 것인가"를 커널에 묻는다 — 거절은 점유의 증거다 | `crates/blackwall-svc/src/pipe_probe.rs`(신규), `pipe_server.rs`, `doctor.rs`, `scripts/ci-smoke-windows.ps1`(0f) | `#windows-api` `#security` `#ipc` `#hardening` | 2026-12-14 |
| [KH-134](#kh-134-답이-프레임에-안-들어가면-정보를-버려라--보호-상태는-버리지-마라) | 답이 프레임에 안 들어가면 정보를 버려라 — 보호 상태는 버리지 마라 | `crates/blackwall-core/src/ipc.rs`(`fit_status_frame`), `crates/blackwall-svc/src/pipe_server.rs`, `crates/blackwall-tray/src/dashboard/overview.rs` | `#ipc` `#ui` `#hardening` | 2026-12-14 |
| [KH-135](#kh-135-상한-없는-읽기는-언젠가-2-gib짜리-파일을-읽는다--증거를-읽는-코드에-천장을-두어라) | 상한 없는 읽기는 언젠가 2 GiB짜리 파일을 읽는다 — 증거를 읽는 코드에 천장을 두어라 | `crates/blackwall-core/src/robust.rs`(`read_artifact_text_limited`), `crates/blackwall-tray/src/dashboard/incident.rs` | `#rust` `#hardening` `#ui` | 2026-12-14 |
| [KH-136](#kh-136-창-없이는-누를-수-없는-버튼은-ci가-증명할-수-없다--덤프를-같은-경로로-만들어라) | 창 없이는 누를 수 없는 버튼은 CI가 증명할 수 없다 — 덤프를 같은 경로로 만들어라 | `crates/blackwall-tray/src/main.rs`(`--print-support-bundle`), `dashboard/doctor.rs`(`record_bundle`), `scripts/ci-smoke-windows.ps1`(12e) | `#ui` `#tooling` `#hardening` | 2026-12-14 |
| [KH-137](#kh-137-사용자의-결정을-담은-파일에서는-우리가-기록한-본문이-이겨야-한다--아니면-재승인이-되돌아간다) | 사용자의 결정을 담은 파일에서는 우리가 기록한 본문이 이겨야 한다 — 아니면 재승인이 되돌아간다 | `crates/blackwall-svc/src/allowlist.rs`(`reconcile_entries`) | `#security` `#rust` `#hardening` | 2026-12-14 |
| [KH-138](#kh-138-동결은-사실이고-덤프는-운이다--증거-폴더를-덤프보다-먼저-만들어라) | 동결은 사실이고 덤프는 운이다 — 증거 폴더를 덤프보다 먼저 만들어라 | `crates/blackwall-core/src/pipeline.rs`, `crates/blackwall-svc/src/runtime.rs` | `#rust` `#hardening` | 2026-12-14 |
| [KH-139](#kh-139-디코이가-있다는-것과-작동한다는-것은-다르다--읽기-전용과-0바이트를-고쳐라) | 디코이가 "있다"는 것과 "작동한다"는 것은 다르다 — 읽기 전용과 0바이트를 고쳐라 | `crates/blackwall-svc/src/decoy_guard.rs` | `#security` `#hardening` | 2026-12-14 |
| [KH-140](#kh-140-로그-꼬리에만-남는-상태는-번들이-설명할-수-없다--마커를-상태와-같이-등록하라) | 로그 꼬리에만 남는 상태는 번들이 설명할 수 없다 — 마커를 상태와 같이 등록하라 | `crates/blackwall-svc/src/support_bundle.rs`(`DIAGNOSTIC_MARKERS`) | `#tooling` `#hardening` | 2026-12-14 |
| [KH-141](#kh-141-이름은-기동할-때만-물을-수-없다--클라이언트의-질문을-주기적으로-다시-물어라) | 이름은 기동할 때만 물을 수 없다 — 클라이언트의 질문을 주기적으로 다시 물어라 | `crates/blackwall-svc/src/pipe_audit.rs`(신규), `pipe_probe.rs`(`sample`), `main.rs`(`--ipc-lane-audit`), `doctor.rs`(`audit_view`) | `#ipc` `#windows-api` `#hardening` | 2026-12-14 |
| [KH-142](#kh-142-프레임-예산의-가드는-제품의-상한에서-닿지-않을-수-있다--상한과-넘는-지점을-둘-다-재라) | 프레임 예산의 가드는 제품의 상한에서 닿지 않을 수 있다 — 상한과 넘는 지점을 둘 다 재라 | `crates/blackwall-svc/src/main.rs`(`--status-frame-load`, `measure_status_frame_load`), `crates/blackwall-core/src/ipc.rs`(`fit_status_frame`) | `#ipc` `#measurement` `#hardening` | 2026-12-14 |
| [KH-143](#kh-143-읽을-수-없는-기록은-덮어쓰기-전에-옆으로-옮겨라--기록은-그-때가-가장-아깝다) | 읽을 수 없는 기록은 덮어쓰기 전에 옆으로 옮겨라 — 기록은 그 때가 가장 아깝다 | `crates/blackwall-svc/src/allowlist.rs`(`record_tamper_events`, `preserve_unreadable`, `MAX_TAMPER_BYTES`) | `#security` `#rust` `#hardening` | 2026-12-14 |
| [KH-144](#kh-144-사용자의-결정-파일은-자르지-말고-천장을-두고-옆으로-옮겨라) | 사용자의 결정 파일은 자르지 말고, 천장을 두고 옆으로 옮겨라 | `crates/blackwall-svc/src/allowlist.rs`(`MAX_ALLOWLIST_BYTES`, `read_file`, `persist`), `doctor.rs`(`inspect_allowlist`), `main.rs`(`--allowlist-check`) | `#security` `#hardening` | 2026-12-14 |
| [KH-145](#kh-145-매분-덮어쓰는-기록은-지금만-말한다--상한-있는-이력을-남기고-손상분은-보존하라) | 매분 덮어쓰는 기록은 "지금"만 말한다 — 상한 있는 이력을 남기고 손상분은 보존하라 | `crates/blackwall-svc/src/pipe_audit.rs`(`SquatEvent`, `note_squat`, `preserve_unreadable`), `doctor.rs`(`audit_view`), `main.rs`(`--ipc-lane-audit`) | `#ipc` `#hardening` | 2026-12-14 |
| [KH-146](#kh-146-벽시계가-뒤로-가면-10초-창은-영원히-열려-있다--saturating_sub은-미래를-만료시키지-못한다) | 벽시계가 뒤로 가면 10초 창은 영원히 열려 있다 — `saturating_sub`은 미래를 만료시키지 못한다 | `crates/blackwall-core/src/scorer.rs`(`observe_clock`, `CLOCK_REWIND_TOLERANCE_MS`), `runtime.rs`(`StateStats`), `main.rs`(`scorer_clock_rewind`) | `#rust` `#security` `#hardening` | 2026-12-14 |
| [KH-147](#kh-147-있다와-되돌릴-수-있다는-다르다--마지막-정상-본은-컴파일해-보고-임시-폴더로-복사하라) | "있다"와 "되돌릴 수 있다"는 다르다 — 마지막 정상 본은 컴파일해 보고 임시 폴더로 복사하라 | `crates/blackwall-intel/src/updater.rs`(`ensure_last_known_good`, `GoodCopy`, `inspect_rule_set`), `doctor.rs`(`check_intel_rules`) | `#updater` `#hardening` | 2026-12-14 |
| [KH-148](#kh-148-천장은-호출자가-아니라-리더가-가져야-한다--상태-파일-여섯-개를-한-함수로-모은-이유) | 천장은 호출자가 아니라 리더가 가져야 한다 — 상태 파일 여섯 개를 한 함수로 모은 이유 | `crates/blackwall-core/src/robust.rs`(`read_artifact_text`, `preserve_aside`), `crash.rs`, `blackwall-svc/src/isolation.rs` | `#rust` `#hardening` | 2026-12-14 |
| [KH-149](#kh-149-상태-파일-하나가-서비스를-패닉시킬-수-있다--카운터와-미래-시각을-믿지-마라) | 상태 파일 하나가 서비스를 패닉시킬 수 있다 — 카운터와 미래 시각을 믿지 마라 | `crates/blackwall-core/src/crash.rs`(`sanitize`, `MAX_COUNTER`, `LEDGER_CLOCK_TOLERANCE_MS`) | `#rust` `#security` `#hardening` | 2026-12-14 |
| [KH-150](#kh-150-readdirectorychangesw는-두-가지-방식으로-조용히-실패한다--0바이트-성공은-오버플로다) | `ReadDirectoryChangesW`는 두 가지 방식으로 조용히 실패한다 — 0바이트 성공은 오버플로다 | `crates/blackwall-svc/src/watcher.rs`(`classify_completion`, `WatchHealth`, `rearm_delay_ms`) | `#windows-api` `#security` `#hardening` | 2026-12-14 |
| [KH-151](#kh-151-읽을-수-없는-마커는-없음이-아니다--세-가지-답으로-말하라) | 읽을 수 없는 마커는 "없음"이 아니다 — 세 가지 답으로 말하라 | `crates/blackwall-svc/src/intel.rs`(`DegradedMarker`, `inspect_degraded_marker`), `doctor.rs`(`with_unreadable_marker_note`) | `#rust` `#hardening` | 2026-12-14 |
| [KH-152](#kh-152-복구-위저드의-작업량은-키-파일-하나가-정한다--읽을-때-세어라) | 복구 위저드의 작업량은 키 파일 하나가 정한다 — 읽을 때 세어라 | `crates/blackwall-core/src/recover.rs`(`load_candidates`, `MAX_LOADED_CANDIDATES`) | `#security` `#performance` `#hardening` | 2026-12-14 |
| [KH-153](#kh-153-스핀락이-올린-irql에서-페이징-가능한-이름을-읽지-마라--정책만-복사하고-이름은-락-밖에서-비교한다) | 스핀락이 올린 IRQL에서 페이징 가능한 이름을 읽지 마라 — 정책만 복사하고 이름은 락 밖에서 비교한다 | `driver/blackwall_flt/blackwall_policy.c`(`BwPolicyNameMayMatch`) | `#kernel` `#security` | 2026-12-14 |
| [KH-154](#kh-154-fltsendmessage와-fltcloseclientport는-같은-변수의-주소를-공유해야-한다) | `FltSendMessage`와 `FltCloseClientPort`는 "같은 변수의 주소"를 공유해야 한다 | `driver/blackwall_flt/blackwall_comm.c`(`BwCommAskVerdict`, `BwDisconnectNotify`, `BwCommClose`), `blackwall_flt.h` | `#kernel` `#windows-api` | 2026-12-14 |
| [KH-155](#kh-155-fltsendmessage의-replybuffer에는-filter_reply_header가-들어-있다--오프셋은-offsetof로-길이는-replylength로) | `FltSendMessage`의 `ReplyBuffer`에는 `FILTER_REPLY_HEADER`가 들어 있다 — 오프셋은 `offsetof`로, 길이는 `ReplyLength`로 **`[PENDING_WINDOWS_HOST_VERIFY]`**(문서 해석, VM 실측 전) | `driver/blackwall_flt/blackwall_comm.c`(`BwDecodeReply`), `blackwall_protocol.h`, `crates/blackwall-svc/src/flt_port.rs`(`encode_reply_frame`, `REPLY_BYTES`) | `#kernel` `#rust` `#windows-api` | 2026-12-14 |
| [KH-156](#kh-156-integritycheck는-명령줄이-아니라-pe-헤더가-증거다--dllcharacteristics를-읽어라) | `/INTEGRITYCHECK`는 명령줄이 아니라 PE 헤더가 증거다 — `DllCharacteristics`를 읽어라 | `driver/build-driver.ps1`(`Get-ImageDllCharacteristics`), `scripts/vm-test/driver-verify.ps1`, `blackwall_flt.vcxproj` | `#kernel` `#tooling` `#vm-test` | 2026-12-14 |
| [KH-157](#kh-157-하이퍼바이저가-있다는-vm-게스트의-증거가-아니다--펌웨어-신원으로-판별하라) | "하이퍼바이저가 있다"는 VM 게스트의 증거가 아니다 — 펌웨어 신원으로 판별하라 | `driver/sign-driver.ps1`, `scripts/vm-test/driver-verify.ps1`(`Get-VirtualMachineEvidence`), `scripts/ci-smoke-windows.ps1` | `#vm-test` `#tooling` `#security` | 2026-12-14 |
| [KH-158](#kh-158-지우는-경로-인자는-정규화화이트리스트기존-내용-검사-뒤에만-쓴다--그리고-만든-신뢰는-되돌리는-명령을-함께-준다) | 지우는 경로 인자는 정규화·화이트리스트·기존 내용 검사 뒤에만 쓴다 — 그리고 만든 신뢰는 되돌리는 명령을 함께 준다 | `scripts/vm-test/driver-verify.ps1`(`Resolve-SafeSandboxPath`), `driver/sign-driver.ps1`(`-CleanupCert`) | `#vm-test` `#security` `#tooling` | 2026-12-14 |
| [KH-159](#kh-159-안전-스위치를-호출자가-조건-없이-넘기면-게이트는-없는-것과-같다--호출-조건은-환경-신호로-좁혀라) | 안전 스위치를 호출자가 조건 없이 넘기면 게이트는 없는 것과 같다 — 호출 조건은 환경 신호로 좁혀라 | `scripts/ci-smoke-windows.ps1`(운전자 서명 블록), `driver/sign-driver.ps1`(`-ConfirmVmGuest`) | `#tooling` `#security` `#vm-test` | 2026-12-14 |
| [KH-160](#kh-160-powershell-배열-스플래팅은-위치-인자다--명명-인자는-해시테이블로-넘겨라) | PowerShell 배열 스플래팅(`@array`)은 위치 인자다 — 명명 인자는 해시테이블로 넘겨라 | `scripts/ci-smoke-windows.ps1`(`$signParams`), 모든 PS 스크립트의 조건부 인자 | `#tooling` `#powershell` | 2026-12-14 |
| [KH-161](#kh-161-게이트가-세-스크립트에-있으면-게이트도-셋이다--복제냐-공용-파일이냐는-호출-경로가-정하고-복제면-같은-텍스트를-테스트로-고정하라) | 게이트가 세 스크립트에 있으면 게이트도 셋이다 — 복제냐 공용 파일이냐는 호출 경로가 정하고, 복제면 "같은 텍스트"를 테스트로 고정하라 | `scripts/vm-test/run-e2e.ps1`, `scripts/vm-test/driver-verify.ps1`, `driver/sign-driver.ps1`, `scripts/vm-test/Test-VmGuestGate.ps1` | `#tooling` `#vm-test` `#security` | 2026-12-14 |
| [KH-162](#kh-162-powershell-7의-iswindows는-자동-변수다--대입은-즉시-오류-그리고-lastexitcode는-정상-종료한-스크립트가-갱신하지-않는다) | PowerShell 7의 `$IsWindows`는 자동 변수다 — 대입은 즉시 오류, 그리고 `$LASTEXITCODE`는 정상 종료한 스크립트가 갱신하지 않는다 | `scripts/vm-test/run-e2e.ps1`, `scripts/vm-test/Test-VmGuestGate.ps1` | `#tooling` `#powershell` | 2026-12-14 |
| [KH-163](#kh-163-러너에서-실행된다는-배포-조건의-증거가-아니다--릴리스-실행-파일의-임포트-테이블을-ci가-읽어라) | "러너에서 실행된다"는 배포 조건의 증거가 아니다 — 릴리스 실행 파일의 임포트 테이블을 CI가 읽어라 | `.cargo/config.toml`, `scripts/pe-import-audit.ps1`, `scripts/ci-smoke-windows.ps1` | `#tooling` `#rust` `#windows-api` | 2026-12-14 |
| [KH-164](#kh-164-프로그램msi-자동-업데이트의-검증-순서와-fstransport의-평범한-폴더-지원) | 프로그램(MSI) 자동 업데이트의 검증 순서와 `FsTransport`의 "평범한 폴더" 지원 | `blackwall-intel`, `blackwall-svc` | `#updater` `#security` | 2026-12-14 |
| [KH-165](#kh-165-검증과-설치-사이의-틈을-배타-핸들로-닫는다) | 검증과 설치 사이의 틈을 배타 핸들로 닫는다 | `blackwall-intel`, `blackwall-svc` | `#updater` `#windows-api` | 2026-12-14 |
| [KH-166](#kh-166-서비스가-자기-자신을-교체할-때-scm워치독자가보호와-싸우지-않게-하는-hand-off) | 서비스가 자기 자신을 교체할 때 SCM·워치독·자가보호와 싸우지 않게 하는 hand-off | `blackwall-core`, `blackwall-svc` | `#updater` `#windows-api` `#security` | 2026-12-14 |
| [KH-167](#kh-167-ed25519-공개키를-빌드에-넣는-방법과-자리표시자미설정-구분--수작업-최소화) | Ed25519 공개키를 빌드에 넣는 방법과 자리표시자(미설정) 구분 · 수작업 최소화 | `blackwall-intel`, `scripts/setup-app-update-key.ps1` | `#updater` `#tooling` | 2026-12-14 |
| [KH-168](#kh-168-디코이의-죽음은-종료-코드가-지목한다--시작-실패와-외부-살해를-가르는-순서) | 디코이의 죽음은 종료 코드가 지목한다 — 시작 실패와 외부 살해를 가르는 순서 | `crates/blackwall-svc/src/watchdog.rs`, `main.rs`, `doctor.rs`, `crates/blackwall-core/src/decoy.rs` | `#watchdog` `#windows` `#false-positive` | 2026-12-14 |
| [KH-169](#kh-169-powershell-51에서-start-process--passthru의-exitcode는-waitforexit-뒤에-빈다--살아-있을-때-handle을-열어라) | PowerShell 5.1에서 `Start-Process -PassThru`의 `ExitCode`는 `WaitForExit` 뒤에 빈다 — 살아 있을 때 `Handle`을 열어라 | `scripts/vm-test/run-e2e.ps1`(`Invoke-Tray`, `Invoke-Msi`, 서비스·시뮬레이터 시작) | `#tooling` `#powershell` `#vm-test` | 2026-12-14 |
| [KH-170](#kh-170-판정이-로그를-보지-않고도-pass가-날-수-있다--따옴표-or-줄바꿈-이미-끝난-프로세스) | 판정이 로그를 보지 않고도 PASS가 날 수 있다 — 따옴표·`-or` 줄바꿈·이미 끝난 프로세스 | `scripts/vm-test/driver-verify.ps1`, `crates/blackwall-svc/src/logging.rs` | `#tooling` `#powershell` `#vm-test` `#kernel` | 2026-12-14 |
| [KH-171](#kh-171-커널의-실패-이유를-유저모드로-가져오는-가장-싼-방법--ack-끝에-ntstatus를-싣고-앞으로만-늘린다) | 커널의 실패 이유를 유저모드로 가져오는 가장 싼 방법 — ACK 끝에 `NTSTATUS`를 싣고 앞으로만 늘린다 | `driver/blackwall_flt/blackwall_protocol.h`, `blackwall_policy.c`, `blackwall_comm.c`, `crates/blackwall-svc/src/flt_port.rs`, `main.rs` | `#kernel` `#windows-api` `#rust` `#vm-test` | 2026-12-14 |
| [KH-172](#kh-172-메모리-예산은-working-set-하나로-재지-마라--private-bytesworking-set---private을-함께-읽어라) | 메모리 예산은 Working Set 하나로 재지 마라 — Private Bytes·Working Set - Private을 함께 읽어라 | `scripts/vm-test/run-e2e.ps1`(`Measure-IdleBudget`·`Get-PrivateBytesMb`), `scripts/ci-smoke-windows.ps1`(`Invoke-IdleMemoryProbe`), `docs/TDD.md`(§2 성능 목표), `AGENTS.md`(§3 리소스 예산) | `#memory` `#performance` `#vm-test` | 2026-12-14 |
| [KH-173](#kh-173-utilpermissionex는-dacl을-교체하지만-보호하지-않는다--상속을-끊는-것은-protected_dacl이고-그-구현은-하나여야-한다) | `util:PermissionEx`는 DACL을 **교체**하지만 **보호**하지 않는다 — 상속을 끊는 것은 `PROTECTED_DACL`이고, 그 구현은 하나여야 한다 | `installer/BlackWall.wxs`(`HardenDataFolderAcl`), `crates/blackwall-svc/src/install_layout.rs`, `crates/blackwall-svc/src/main.rs`(`--harden-data-acl`), `scripts/vm-test/run-e2e.ps1`(`Get-DataFolderAclReport`) | `#security` `#windows-api` `#msi` | 2026-12-14 |
| [KH-174](#kh-174-windows-powershell-51은-1요소-배열을-풀어-버린다--return-arr와-호출부-를-함께-써라-그리고-51-자식에게-ps7의-psmodulepath를-물려주지-마라) | Windows PowerShell 5.1은 1요소 배열을 풀어 버린다 — `return ,$arr`와 호출부 `@()`를 함께 써라 (그리고 5.1 자식에게 PS7의 `PSModulePath`를 물려주지 마라) | `scripts/vm-test/run-e2e.ps1`(`Get-BlackWallProducts`), `scripts/vm-test/Test-RunE2eHelpers.ps1`, `scripts/ci-smoke-windows.ps1`(5.1·pwsh 두 번 실행) | `#powershell` `#tooling` `#vm-test` | 2026-12-14 |
| [KH-175](#kh-175-etw-소비자를-강제-종료하면-커널-세션이-남는다----max-seconds로-스스로-끝내게-하라) | ETW 소비자를 강제 종료하면 커널 세션이 남는다 — `--max-seconds`로 스스로 끝내게 하라 | `scripts/ci-smoke-windows.ps1`(`Invoke-IdleMemoryProbe`), `crates/blackwall-svc/src/etw.rs`, `crates/blackwall-svc/src/shutdown.rs` | `#etw` `#windows` `#tooling` | 2026-12-14 |
| [KH-176](#kh-176-자식-프로세스의-준비는-시간이-아니라-조건으로-기다려라--고정-start-sleep은-러너가-느린-날-거짓-실패를-만든다) | 자식 프로세스의 준비는 시간이 아니라 **조건**으로 기다려라 — 고정 `Start-Sleep`은 러너가 느린 날 거짓 실패를 만든다 | `scripts/ci-smoke-windows.ps1`(파이프 사칭 검사, 잠금 폴더 검사) | `#test` `#tooling` `#powershell` | 2026-12-14 |
| [KH-177](#kh-177-best-effort-락은-락이-아니다--배타성은-커널에게-맡기고-재읽기-검증으로-상호배제를-대신하지-마라) | best-effort 락은 락이 아니다 — 배타성은 커널에게 맡기고, 재읽기 검증으로 상호배제를 대신하지 마라 | `crates/blackwall-core/src/atomic.rs`(`FileLock`), `crates/blackwall-svc/src/allowlist.rs`(`persist`) | `#concurrency` `#rust` `#test` | 2026-12-15 |
| [KH-178](#kh-178-테스트는-자기가-시작하지-않은-프로세스를-죽이지-않는다--픽스처-pid에-terminateprocess를-부르면-ci-스텝이-통째로-죽는다) | 테스트는 자기가 시작하지 않은 프로세스를 죽이지 않는다 — 픽스처 PID에 `TerminateProcess`를 부르면 CI 스텝이 통째로 죽는다 | `crates/blackwall-sim/src/watchdog_scenario.rs`(`run_with_killer`), `crates/blackwall-sim/src/scenario.rs` | `#test` `#ci` `#windows-api` | 2026-12-15 |
| [KH-179](#kh-179-같은-이름의-etw-세션은-프로세스보다-오래-산다--alreadyexist면-멈추고-한-번만-다시-시작하되-판정이-사유를-읽게-하라) | 같은 이름의 ETW 세션은 프로세스보다 오래 산다 — `AlreadyExist`면 멈추고 **한 번만** 다시 시작하되, 판정이 사유를 읽게 하라 | `crates/blackwall-svc/src/etw.rs`(`start_recovering_stale`), `crates/blackwall-svc/src/main.rs`(`etw_started`), `scripts/vm-test/run-e2e.ps1`, `scripts/ci-smoke-windows.ps1`(logman) | `#etw` `#windows-api` `#tooling` | 2026-12-16 |
| [KH-180](#kh-180-powershell-목록-반환은-한-모양만--로-정규화하고-return-arr를-겹치지-마라) | PowerShell 목록 반환은 **한 모양만** — `@()`로 정규화하고 `return ,$arr`를 겹치지 마라 | `scripts/vm-test/run-e2e.ps1`(`Get-BlackWallProducts`), `scripts/vm-test/Test-RunE2eHelpers.ps1` | `#powershell` `#tooling` `#vm-test` | 2026-12-16 |
| [KH-181](#kh-181-없는-매크로-이름의-ifndef-폴백은-0이-되어-기능을-조용히-끈다--wdk-상수는-이름을-확인하고-폴백은-문서-값으로) | 없는 매크로 이름의 `#ifndef` 폴백은 0이 되어 기능을 조용히 끈다 — WDK 상수는 이름을 확인하고, 폴백은 문서 값으로 | `driver/blackwall_flt/blackwall_selfprotect.c`(`ObCallbackRegistrationVersion` → `OB_FLT_REGISTRATION_VERSION`), `scripts/vm-test/driver-verify.ps1` | `#kernel` `#windows-api` `#security` | 2026-12-16 |
| [KH-182](#kh-182-wix-확장은-버전-없이-추가하지-마라--툴셋과-같은-버전으로-고정해야-wix6101wix0144를-피한다) | WiX 확장은 버전 없이 추가하지 마라 — 툴셋과 같은 버전으로 고정해야 WIX6101/WIX0144를 피한다 | `installer/build-msi.ps1`, `.github/workflows/windows-ci.yml`, `scripts/ci-smoke-windows.ps1` | `#tooling` `#vm-test` | 2026-12-16 |
| [KH-183](#kh-183-powershell-51에서-네이티브-표준-오류는-예외가-된다--실패가-정상인-호출은-invoke-nativecaptured로-감싸라) | PowerShell 5.1에서 네이티브 표준 오류는 예외가 된다 — 실패가 정상인 호출은 `Invoke-NativeCaptured`로 감싸라 | `scripts/vm-test/driver-verify.ps1`(`Invoke-NativeCaptured`), `scripts/vm-test/run-e2e.ps1`, `scripts/ci-smoke-windows.ps1`, `scripts/vm-test/Test-NativeCapture.ps1` | `#powershell` `#tooling` `#vm-test` | 2026-12-16 |
| [KH-184](#kh-184-windows-powershell-51-파이프는-코드페이지-65001에서-utf-8-bom을-붙인다--시크릿과-바이너리-입력은-파일-리다이렉션으로-넘겨라) | Windows PowerShell 5.1 파이프는 코드페이지 65001에서 UTF-8 BOM을 붙인다 — 시크릿과 바이너리 입력은 파일 리다이렉션으로 넘겨라 | `scripts/setup-app-update-key.ps1`, `.github/workflows/release.yml`, `crates/blackwall-intel/src/app_update.rs` | `#powershell` `#tooling` `#security` `#updater` | 2026-12-16 |
| [KH-185](#kh-185-동결-지연은-nrsuspendprocess-완료까지다--전체-응답-시간으로-재면-덤프-크기가-회귀처럼-보인다) | 동결 지연은 `NtSuspendProcess` 완료까지다 — 전체 응답 시간으로 재면 덤프 크기가 회귀처럼 보인다 | `crates/blackwall-core/src/pipeline.rs`(`ResponseTimings`), `crates/blackwall-svc/src/runtime.rs`(`freeze_latency_ms`), `crates/blackwall-svc/src/artifacts.rs`(`incident.json`), `scripts/vm-test/run-e2e.ps1` | `#performance` `#vm-test` `#security` | 2026-12-16 |
| [KH-186](#kh-186-working-set의-증가는-이미지페이지일-수-있다--세-숫자와-기동-기준선을-함께-남겨라) | Working Set의 증가는 이미지·공유 페이지일 수 있다 — 세 숫자와 기동 기준선을 함께 남겨라 | `crates/blackwall-svc/src/main.rs`(`memory` 줄), `scripts/vm-test/run-e2e.ps1`(`Measure-IdleBudget`), `docs/TDD.md`(§목표 성능 지표), `AGENTS.md`(§3) | `#performance` `#etw` `#vm-test` | 2026-12-16 |
| [KH-187](#kh-187-etag는-릴리즈를-알리거나-설치를-시작한-뒤에만-저장하라--304가-정책-전환과-실패-재시도를-가리지-않게-하라) | ETag는 릴리즈를 알리거나 설치를 시작한 뒤에만 저장하라 — `304`가 정책 전환과 실패 재시도를 가리지 않게 하라 | `crates/blackwall-intel/src/app_update.rs`(`remember`·`forget`), `crates/blackwall-svc/src/app_update.rs`(`cycle`) | `#updater` `#security` `#rust` | 2026-12-16 |
| [KH-188](#kh-188-같은-파일을-읽는-경로가-둘이면-먼저-읽은-쪽이-받아들인-보고서도-로그로-가야-한다--fast-path가-버린-allowlist-재적재) | 같은 파일을 읽는 경로가 둘이면 먼저 읽은 쪽이 받아들인 보고서도 로그로 가야 한다 — fast path가 버린 allowlist 재적재 | `crates/blackwall-svc/src/allowlist.rs`(`pending_reloads`·`note_reload`·`take_reload_notices`·`MAX_PENDING_RELOADS`), `crates/blackwall-svc/src/action_service.rs`(`refresh_allowlist`) | `#rust` `#security` `#vm-test` | 2026-12-16 |
| [KH-189](#kh-189-재시작-동작이-든-복구-사다리는-service_start-권한이-있는-핸들로만-쓸-수-있다--설치된-서비스에서만-보이는-apply_failed) | 재시작 동작이 든 복구 사다리는 `SERVICE_START` 권한이 있는 핸들로만 쓸 수 있다 — 설치된 서비스에서만 보이는 `apply_failed` | `crates/blackwall-svc/src/scm_hardening.rs`(`imp::apply`) | `#rust` `#windows-api` `#host-verify` | 2026-12-19 |
| [KH-190](#kh-190-kernel-file-namedelete11는-삭제가-아니다--system-pid-4의-이름-캐시-정리를-미끼-삭제로-읽지-마라) | `Kernel-File` `NameDelete`(11)는 삭제가 아니다 — System(pid 4)의 이름 캐시 정리를 미끼 삭제로 읽지 마라 | `crates/blackwall-svc/src/etw.rs`(`decode_record`) | `#etw` `#rust` `#host-verify` | 2026-12-20 |
| [KH-191](#kh-191-감사-판정이-ours가-아니면-이제-우리-레인이라고-말하지-마라--busy를-만난-스모크-간헐-실패) | 감사 판정이 `ours`가 아니면 "이제 우리 레인"이라고 말하지 마라 — `busy`를 만난 스모크 간헐 실패 | `crates/blackwall-svc/src/doctor.rs`(`audit_view`), `scripts/ci-smoke-windows.ps1`(0e-b) | `#rust` `#ci` `#security` | 2026-12-20 |
| [KH-192](#kh-192-알림-토스트와-로그-콘솔은-대시보드처럼-자식-프로세스로--알림-본문은-파일로-넘겨라) | 알림 토스트와 로그 콘솔은 대시보드처럼 자식 프로세스로 — 알림 본문은 파일로 넘겨라 | `crates/blackwall-tray/src/{toast,alert}.rs`, `dashboard/{console,logo}.rs` | `#ui` `#egui` `#rust` | 2026-12-20 |
| [KH-193](#kh-193-원클릭-업데이트-버튼은-승격-자식의-표준출력-대신-app_updatejson과-종료-코드로-말하게-하라--사이버펑크-블랙월-테마와-데이터-프리미티브-로고) | 원클릭 업데이트 버튼은 승격 자식의 표준출력 대신 `app_update.json`과 종료 코드로 말하게 하라 — 사이버펑크 블랙월 테마와 데이터 프리미티브 로고 | `crates/blackwall-tray/src/dashboard/{update,logo}.rs`, `dashboard.rs`(테마·배경 스트림), `model.rs`(트레이 아이콘), `scripts/{preview-logo.py,ci-smoke-windows.ps1}` | `#ui` `#egui` `#updater` `#rust` | 2026-12-21 |
| [KH-194](#kh-194-비승격-doctor의-etw데이터-폴더-fail은-진단-프로세스의-토큰을-보호-실패로-읽은-것이다--서비스-scm-상태와-자기-로그로-답하라) | 비승격 `--doctor`의 ETW·데이터 폴더 FAIL은 진단 프로세스의 토큰을 보호 실패로 읽은 것이다 — 서비스 SCM 상태와 자기 로그로 답하라 | `crates/blackwall-svc/src/doctor.rs`, `support_bundle.rs` | `#doctor` `#windows-api` `#security` `#rust` | 2026-12-21 |
| [KH-195](#kh-195-pid-재사용은-pidcreate_time으로-가르고-systemroot-신뢰-경계와-동결-가능한-lolbins는-따로-둔다--2-pass-동결은-attack-root-먼저) | PID 재사용은 `(pid, create_time)`으로 가르고 `%SystemRoot%` 신뢰 경계와 동결 가능한 LOLBins는 따로 둔다 — 2-Pass 동결은 Attack Root 먼저 | `crates/blackwall-core/src/lineage.rs`, `crates/blackwall-svc/src/{freezer.rs,pipeline.rs,runtime.rs,artifacts.rs}` | `#security` `#windows-api` `#rust` | 2026-12-21 |
| [KH-196](#read-canary는-pre-create-이름-토큰과-file_open_by_file_id만-통과시키고-post-create에서-fileid로-확인하라--bw_policy-344--1884-레거시-상호호환) | Read-Canary는 Pre-Create 이름 토큰과 `FILE_OPEN_BY_FILE_ID`만 통과시키고 Post-Create에서 FileId로 확인하라 — `BW_POLICY` 344 → 1884 레거시 상호호환 | `driver/blackwall_flt/{blackwall_protocol.h,blackwall_flt.c,blackwall_policy.c,blackwall_comm.c}`, `crates/blackwall-svc/src/{flt_port.rs,canary_deploy.rs}`, `crates/blackwall-core/src/read_canary.rs` | `#kernel` `#windows-api` `#security` `#rust` | 2026-12-21 |
| [KH-197](#getextendedtcptable의-포트는-네트워크-바이트-오더이고-udp-owner-pid-테이블에는-원격-주소가-없다--wfp-remoteipv4는-호스트-바이트-오더-fwp_uint32) | `GetExtendedTcpTable`의 포트는 네트워크 바이트 오더이고 UDP owner-PID 테이블에는 원격 주소가 없다 — WFP `RemoteIpV4`는 호스트 바이트 오더 `FWP_UINT32` | `crates/blackwall-svc/src/{sockets.rs,wfp.rs}`, `crates/blackwall-core/src/exfil.rs` | `#windows-api` `#wfp` `#performance` `#rust` | 2026-12-21 |
| [KH-198](#safetensors-헤더는-byte8이-여는-중괄호인지만-본다-공백-허용--헤더-파괴는-매직-소실과-첫-4k-엔트로피-72-동시-충족일-때만-1회-기록) | Safetensors 헤더는 byte[8]이 여는 중괄호인지만 본다(공백 허용) — HeaderDestruction은 매직 소실과 첫 4 KiB 엔트로피 ≥ 7.2 동시 충족일 때만 1회 기록 | `crates/blackwall-core/src/high_entropy.rs`, `crates/blackwall-svc/src/{runtime.rs,etw.rs}` | `#security` `#rust` `#etw` | 2026-12-21 |
| [KH-199](#무재부팅-원클릭-exe는-cscexe로-만든-c-5-런처가-내장-msi를-풀어-트레이minifilter서비스-순으로-내리고-rebootreallysuppress로-msiexec한-뒤-explorerexe로-트레이를-되살린다) | 무재부팅 원클릭 `.exe`는 `csc.exe`로 만든 C# 5 런처가 내장 MSI를 풀어 트레이→minifilter→서비스 순으로 내리고 `REBOOT=ReallySuppress`로 msiexec한 뒤 `explorer.exe`로 트레이를 되살린다 | `installer/{inplace-launcher.cs,build-exe.ps1,BlackWall.wxs}`, `docs/release-workflow-template.yml` | `#tooling` `#windows-api` `#updater` | 2026-12-21 |
| [KH-200](#phase-4-시뮬레이터-스모크는-드라이버-유무로-read-canary를-분기하고-etw-드레인-틱보다-긴-대기를-둬야-헤더-캡처가-이긴다) | Phase 4 시뮬레이터 스모크는 드라이버 유무로 read-canary를 분기하고, ETW 드레인 틱보다 긴 대기를 둬야 헤더 캡처가 이긴다 | `crates/blackwall-sim/src/{main.rs,phase4_scenarios.rs}`, `scripts/ci-smoke-windows.ps1` | `#tooling` `#vm-test` `#etw` | 2026-12-21 |
| [KH-201](#kh-201-kernel-file-cleanupclose로-fileobjecttracker-엔트리를-evict하고-namecreate의-filekey를-fileobject로-쓰지-마라--dwarfaxe-오탐) | `Kernel-File` `Cleanup`/`Close`로 `FileObjectTracker` 엔트리를 evict하고 `NameCreate`의 `FileKey`를 `FileObject`로 쓰지 마라 — DwarfAxe 오탐 | `crates/blackwall-svc/src/etw.rs` | `#etw` `#windows-api` `#security` | 2026-12-21 |
| [KH-202](#kh-202-etw-카나리-터치의-이중-가드--배포된-카나리의-결정적-바이트와-비교해-변하지-않았음을-증명할-때만-무시하라) | ETW 카나리 터치의 이중 가드 — 배포된 카나리의 결정적 바이트와 비교해 "변하지 않음"을 증명할 때만 무시하라 | `crates/blackwall-svc/src/canary_guard.rs`, `main.rs` | `#etw` `#security` | 2026-12-21 |
| [KH-203](#kh-203-동결-실패--wfp-차단-단독도-격리-상태로-기록하고-해제-버튼을-열어라--fully_frozen만으로-산출물을-가르지-마라) | 동결 실패 + WFP 차단 단독도 격리 상태로 기록하고 해제 버튼을 열어라 — `fully_frozen`만으로 산출물을 가르지 마라 | `crates/blackwall-core/src/pipeline.rs`, `crates/blackwall-svc/src/runtime.rs`, `crates/blackwall-core/src/ipc.rs`, `crates/blackwall-tray/src/{model.rs,dashboard/overview.rs}` | `#windows-api` `#wfp` `#ui` | 2026-12-21 |
| [KH-204](#kh-204-powershell-51에서-receive-job--wait은--timeout을-무시한다--스모크의-sink-job-을-먼저-stop-job하고-받아라) | PowerShell 5.1에서 `Receive-Job -Wait`은 `-Timeout`을 무시한다 — 스모크의 sink job을 먼저 `Stop-Job`하고 받아라 | `scripts/ci-smoke-windows.ps1` | `#tooling` `#vm-test` | 2026-12-21 |
| [KH-205](#kh-205-비승격-트레이대시보드의-제어-액션은-같은-바이너리를-runas-one-shot으로-재진입시켜라--elevation_required-거부는-클라이언트-책임) | 비승격 트레이·대시보드의 제어 액션은 같은 바이너리를 `runas` one-shot으로 재진입시켜라 — `elevation_required` 거부는 클라이언트 책임 | `crates/blackwall-tray/src/{elevate.rs,main.rs,tray_win.rs,dashboard.rs,dashboard/run.rs}` | `#windows-api` `#ui` `#security` | 2026-12-21 |
| [KH-206](#kh-206-exfil-gate-2는-사설cgnatulaudp-로컬-주소를-외부로-보지-말고-소켓-소유자-제외와-critical-이후-차단을-지켜라) | Exfil Gate 2는 사설·CGNAT·ULA·UDP 로컬 주소를 외부로 보지 말고, 소켓 소유자 제외와 Critical 이후 차단을 지켜라 | `crates/blackwall-core/src/exfil.rs`, `crates/blackwall-svc/src/{sockets,runtime}.rs` | `#wfp` `#security` `#windows-api` | 2026-12-22 |
| [KH-207](#kh-207-호출자-image만으로-서명제외를-판정하지-말고-os-해소-경로에서-다시-검사하라--wfp-appid-시스템-가드) | 호출자 `image`만으로 서명·제외를 판정하지 말고 OS 해소 경로에서 다시 검사하라 — WFP `AppId` 시스템 가드 | `crates/blackwall-svc/src/{runtime,main,whitelist,exclusions,freezer,wfp}.rs` | `#security` `#wfp` `#windows-api` | 2026-12-22 |
| [KH-208](#kh-208-헤더-파괴리네임-버스트신뢰-경계는-실사용-포맷과-원자적-저장을-먼저-걸러라) | 헤더 파괴·리네임 버스트·신뢰 경계는 실사용 포맷(벤나인 매직)·원자적 저장(`.tmp`)·설치된 IDE/터미널을 먼저 걸러라 | `crates/blackwall-core/src/{high_entropy,lineage}.rs` | `#security` `#rust` | 2026-12-22 |
| [KH-209](#kh-209-etw-fileobject-pid-결속비실행-cli-호스트-제외와-워처-filetime약한-귀속-캐시-수정) | ETW `FileObject` PID 결속·비실행 CLI 호스트 제외와 워처 `FILETIME`·약한 귀속 캐시 수정 | `crates/blackwall-svc/src/{etw,watcher,main}.rs` | `#etw` `#windows-api` `#security` | 2026-12-22 |
| [KH-210](#kh-210-개발빌드캐시-경로는-약한-신호에서만-제외하고-브라우저런처는-설치-경로-이중-조건으로-신뢰-경계에-포함하라) | 개발·빌드·캐시 경로는 약한 신호에서만 제외하고, 브라우저·런처는 설치 경로 이중 조건으로 신뢰 경계에 포함하라 | `crates/blackwall-core/src/{high_entropy,lineage}.rs`, `crates/blackwall-svc/src/runtime.rs` | `#security` `#rust` | 2026-12-22 |
| [KH-211](#kh-211-windows-카탈로그-서명-폴백은-lolbins복구-도구msiexec를-거부한-채-사용하라) | Windows 카탈로그 서명 폴백은 LOLBins·복구 도구·`msiexec.exe`를 거부한 채 사용하라 | `Cargo.toml`, `crates/blackwall-svc/src/whitelist.rs` | `#windows-api` `#security` `#rust` | 2026-12-22 |
| [KH-212](#kh-212-오탐-방어-회귀는-정상-워크로드-시뮬레이터benign-workloads와-비허용목록-복사본으로-ci에서-실증하라) | 오탐 방어 회귀는 정상 워크로드 시뮬레이터(`benign-workloads`)와 비허용목록 복사본으로 CI에서 실증하라 | `crates/blackwall-sim/src/{main,phase4_scenarios}.rs`, `scripts/ci-smoke-windows.ps1`, `crates/blackwall-core/tests/false_positive_matrix.rs` | `#tooling` `#vm-test` `#security` | 2026-12-22 |
| [KH-217](#kh-217-v132-출시-전-적대적-정합성-감사-카탈로그-복사-우회클라우드-스푸핑단축-매직-충돌이름-변경-호스트-보완) | v1.3.2 출시 전 적대적 정합성 감사 — 카탈로그 복사 우회·클라우드 스푸핑·단축 매직 충돌·이름 변경 호스트 보완 | `crates/blackwall-svc/src/{whitelist,exclusions,etw}.rs`, `crates/blackwall-core/src/high_entropy.rs` | `#security` `#windows-api` `#etw` | 2026-12-22 |
| [KH-218](#kh-218-v133-전수-감사--호스트-실측-근거-수정과-설치된-호스트에서-테스트-실행-금지) | v1.3.3 전수 감사 — 호스트 실측 근거 수정과 설치된 호스트에서 테스트 실행 금지 | `crates/blackwall-svc/src/{etw,logging,hygiene,exclusions,app_update,runtime,action_service,pipe_server}.rs`, `crates/blackwall-core/src/{exfil,high_entropy,recover}.rs`, `crates/blackwall-intel/src/lib.rs`, `crates/blackwall-tray/src/{model,pipe_client}.rs` | `#audit` `#etw` `#false-positive` `#testing` | 2026-12-22 |
| [KH-219](#kh-219-v133-스트레스-테스트-실측--cpu-포화-시-etw-유실과-남은-감사-항목) | v1.3.3 스트레스 테스트 실측 — CPU 포화 시 ETW 유실과 남은 감사 항목 | `crates/blackwall-svc/src/etw.rs`, `scripts/ci-smoke-windows.ps1` | `#stress` `#etw` `#ipc` `#audit` | 2026-12-22 |
| [KH-220](#kh-220-v134-잔여-감사-항목-수정--etw-드레인-상한과-이름만-보는-제외-규칙) | v1.3.4 잔여 감사 항목 수정 — ETW 드레인 상한과 이름만 보는 제외 규칙 | `crates/blackwall-svc/src/{main.rs,etw.rs,exclusions.rs,runtime.rs}` | `#etw` `#exclusions` `#update` `#audit` | 2026-12-22 |
| [KH-221](#kh-221-v135-잔여-감사-2차--이름만-믿는-규칙-제거-파이프-토큰-권한-etw-버스트에서-지킬-레코드) | v1.3.5 잔여 감사 2차 — 이름만 믿는 규칙 제거, 파이프 토큰 권한, ETW 버스트에서 지킬 레코드 | `crates/blackwall-core/src/lineage.rs`, `crates/blackwall-svc/src/{etw.rs,exclusions.rs,authz.rs,pipe_server.rs}` | `#etw` `#exclusions` `#authz` `#audit` `#driver` | 2026-12-22 |
| [KH-222](#kh-222-v136-잔여-감사-3차--덤프-여유-공간-재측정-사건-db-실패-로그-서비스-무응답-알림) | v1.3.6 잔여 감사 3차 — 덤프 여유 공간 재측정, 사건 DB 실패 로그, 서비스 무응답 알림 | `crates/blackwall-svc/src/{freezer.rs,runtime.rs,main.rs}`, `crates/blackwall-tray/src/{notify.rs,reconnect.rs,tray_win.rs}` | `#etw` `#dump` `#tray` `#audit` | 2026-12-22 |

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

### [KH-009] `ReadDirectoryChangesW` PID 상관 3단계와 버스트 캐시
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-svc/src/watcher.rs`
- **태그**: `#windows-api` `#security` `#performance`
- **상황 / 증상**: 카나리 변조 알림에는 PID가 없고, `GetProcessIoCounters` 델타만으로는 유휴 CI 러너에서도 후보가 2~3개 나올 수 있음. 오탐 동결은 실제 사용자 도구를 멈추므로 절대 허용할 수 없음(KH-002).
- **원인**: 디렉터리 통지 API는 요청자 컨텍스트를 반환하지 않고, I/O 카운터는 "범인일 가능성이 높은 순위"만 줄 뿐 확정 근거가 아님.
- **검증된 해결책**:
  1. **1순위 `restart_manager`**: `RmStartSession` → `RmRegisterResources(카나리 경로)` → `RmGetList`로 그 파일 핸들을 **지금** 쥐고 있는 프로세스 PID를 얻는다. 시뮬레이터/랜섬웨어처럼 핸들을 열어둔 주체는 정확히 잡힌다(CI 스모크에서 `attribution=restart_manager`, `correlate_ms=25`).
  2. **2순위 `io_counter_delta`**: 200 ms 주기 샘플러가 `\Windows` 밖 프로세스의 `GetProcessIoCounters().WriteTransferCount`를 12개 보관하고, 이벤트 시점 값과 300~1500 ms 전 기준값의 차이를 비교한다. 최대 델타가 4 KiB 이상이고 2위의 2배 이상일 때만 채택한다.
  3. **3순위 `recent_process`**: `\Windows` 밖에서 3분 내 시작한 프로세스가 **정확히 1개**일 때만.
  4. 어느 것도 성립하지 않으면 PID 없이 이벤트만 기록하고 **동결하지 않는다**.
  - 성공한 상관 결과는 2초간 캐시해, 같은 주체가 4개 카나리를 연속 변조할 때 Restart Manager 왕복을 1회로 줄인다(로그 `correlate_ms=0`).
- **재발 방지 주의사항**: 상관 실패를 "탐지 실패"로 뭉개지 말고 `attribution` 필드로 항상 남긴다. CI 스모크가 이 값을 읽어 어떤 경로로 통과했는지 보고한다.

### [KH-010] WFP 동적 세션 필터 설치 함정
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-svc/src/wfp.rs`
- **태그**: `#wfp` `#windows-api`
- **상황 / 증상**: 관리자 권한으로 실행해도 `FwpmSubLayerAdd0`가 `0x80320023`으로 실패하고, 서브레이어를 고친 뒤에는 `FwpmFilterAdd0`가 같은 코드로 실패해 `incident.json`에 `isolate:<pid>:fail`만 남음.
- **원인**: `0x80320023` = `FWP_E_NULL_DISPLAY_NAME`. WFP는 **서브레이어와 필터 모두** `displayData.name`이 NULL이면 추가를 거부한다(필터는 선택 항목처럼 보이지만 필수).
- **검증된 해결책**:
  - `FWPM_SESSION0 { flags: FWPM_SESSION_FLAG_DYNAMIC }`로 엔진을 열고, `FwpmSubLayerAdd0`에 `displayData.name = PWSTR("BlackWall")`, `FwpmFilterAdd0`에 각각 `"BlackWall process outbound block"` / `"BlackWall host isolation"`을 넣는다. 이름 버퍼는 호출 동안 살아 있어야 한다(`Vec<u16>` + NUL).
  - 프로세스 차단은 `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6` + `FWPM_CONDITION_ALE_APP_ID`(`FWP_BYTE_BLOB_TYPE`, `FWP_MATCH_EQUAL`) + `FwpmGetAppIdFromFileName0` blob, `FWP_ACTION_BLOCK`.
  - 동적 세션이므로 엔진 핸들이 닫히면(서비스 종료·크래시) 필터가 자동 소거된다. 별도 정리 코드가 필요 없다.
- **재발 방지 주의사항**: 네트워크 격리는 **best effort**로 취급한다. 실패 시에도 `incident.json`의 `errors`에 남기고 동결·덤프는 계속 진행하며, 스모크 스크립트가 `isolate:<pid>:ok` 단계를 실제로 검사하게 한다(로 Hierarchical 로그만 보고 넘어가지 말 것).
- **알려진 한계(Phase 1)**: 호스트 전체 격리는 루프백/DHCP/업데이트 예외 필터를 아직 넣지 않아 로컬 통신까지 차단한다. Phase 2에서 permit 필터(가중치 우선순위) 추가 예정.

### [KH-011] `FILE_NOTIFY_INFORMATION` 바이트 오프셋 파싱과 열린 파일 알림 지연 대응
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-svc/src/watcher.rs`
- **태그**: `#windows-api` `#performance`
- **상황 / 증상**: 첫 Windows CI 스모크에서 감지가 전혀 되지 않았고, 서비스 로그의 경로가 `C:\BlackWallSandbox_CI\!0რ邡Ư^@…` 같은 깨진 문자열로 찍힘. `is_canary_path`가 항상 false → `not_a_canary`로 전부 무시.
- **원인**: 두 가지가 겹쳤다.
  1. `FILE_NOTIFY_INFORMATION`을 `ptr::read_unaligned`로 **값 복사**해 읽었다. 이 구조체는 `WCHAR FileName[1]` 유연 배열로 끝나므로, 복사본의 `FileName` 포인터는 원본 버퍼가 아니라 스택 복사본을 가리켜 이름이 쓰레기가 된다.
  2. NTFS는 **핸들이 열려 있는 파일**의 디렉터리 통지(LAST_WRITE 등)를 닫힐 때까지 지연·병합한다. 랜섬웨어(와 시뮬레이터)는 핸들을 열어둔 채 쓰므로 통지가 "암호화가 끝난 뒤" 몰려서 온다.
- **검증된 해결책**:
  - 파싱은 반드시 바이트 오프셋으로: `NextEntryOffset(0..4)`, `Action(4..8)`, `FileNameLength(8..12)`, 이름은 `12..12+len` 바이트를 UTF-16LE로 디코드한다.
  - 통지에 의존하지 않는 **카나리 무결성 폴링**을 추가: 500 ms마다 카나리 4종의 `(size, mtime)`을 기준값과 비교해 Created/Modified/Deleted 이벤트를 합성하고, 동일한 PID 상관 경로를 태운다. 폴더당 초당 stat 8회로 리소스 예산에 영향 없음.
  - 시뮬레이터는 카나리를 `truncate` 후 12 KiB로 **키우면서** 쓰고(크기 변화는 즉시 통지됨), `.locked` 생성·`.enc` 리네임까지 수행해 통지 경로와 폴링 경로를 모두 검증한다.
- **재발 방지 주의사항**: Windows 파일 통지는 "빠르다"고 가정하지 않는다. 열린 파일·대량 변경·버퍼 오버플로(`bytes == 0`)를 모두 전제로 설계하고, 통지 기반 탐지와 폴링 기반 탐지를 항상 함께 둔다.

### [KH-012] PowerShell 5.1 스모크에서 프로세스 `Suspended` 입증 패턴
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `scripts/ci-smoke-windows.ps1`
- **태그**: `#tooling` `#vm-test`
- **상황 / 증상**: `Get-Process`에는 "Suspended" 상태가 없고, `Win32_Thread` WMI 조회는 환경에 따라 없거나 부정확할 수 있어 "동결되었는가?"를 스크립트로 증명하기 어려움.
- **원인**: Win32 API의 스레드 상태(`ThreadState=Wait`, `ThreadWaitReason=Suspended`)는 WMI/`THREADENTRY32`로 안정적으로 노출되지 않는다.
- **검증된 해결책**:
  - 시뮬레이터는 동결을 기다리는 동안 **의도적으로 CPU를 태우는 스핀 루프**를 돈다. 스크립트는 `Get-Process -Id <pid>`의 `TotalProcessorTime`을 1.5초 간격으로 두 번 읽어 **델타가 0이면 동결**, 0보다 크면 미동결로 판정한다(CI 실측 `delta 0s`).
  - 보조 근거: ① 프로세스가 살아 있음(`HasExited == $false`), ② `incident.json`의 `frozen=true`/`terminated=false`, ③ 서비스 로그의 `msg="suspended"`, ④ (정보용) `Get-CimInstance Win32_Thread -Filter "ProcessHandle='<pid>'"`의 `ThreadState=5 & ThreadWaitReason=5` 개수(실측 4/4).
  - 판정 불가 시 즉시 실패시키지 말고 위 근거를 모두 로그에 남긴 뒤 조합으로 판단한다.
- **재발 방지 주의사항**: "종료되지 않음"과 "동결됨"은 다른 주장이다. 둘을 각각 별도 assertion으로 검사하고, `TerminateProcess` 미사용은 `incident.json`의 `terminated=false`로 증명한다.

### [KH-013] 동결 프로세스 덤프에서 시뮬레이터 AES 키를 100% 회복하는 패턴
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-sim/src/scenario.rs`, `crates/blackwall-svc/src/dumper.rs`, `crates/blackwall-svc/src/artifacts.rs`
- **태그**: `#security` `#performance`
- **상황 / 증상**: "동결된 프로세스 RAM에서 키를 복원한다"를 CI에서 재현·검증해야 하는데, 키가 스택·레지스터·최적화로 사라지거나 덤프 필터에서 빠지면 결과가 비결정적이 된다.
- **원인**: `MEM_PRIVATE | PAGE_READWRITE`만 덤프하므로, 키가 매핑 이미지/공유 섹션에 있거나 컴파일러가 미사용 버퍼를 제거하면 복원 불가.
- **검증된 해결책**:
  - 시뮬레이터는 고정 32바이트 키를 `expand_key_with(key, AesVariant::Aes256)`로 확장해 **4 KiB `Vec<u8>`(힙, 64바이트 오프셋)** 에 넣고 `black_box(&*buffer)`로 매 루프마다 참조해 최적화 제거를 막는다. 4 KiB 힙 할당은 `MEM_PRIVATE | PAGE_READWRITE`에 정확히 놓인다.
  - 덤프는 `VirtualQueryEx`로 `State=MEM_COMMIT && Type=MEM_PRIVATE && (Protect&0xFF) ∈ {PAGE_READWRITE, PAGE_WRITECOPY}`만, 64 KiB `ReadProcessMemory` 청크로 순차 기록한다(CI 실측 9개 영역 / 288~292 KiB / 1 ms).
  - 스캔은 `blackwall_core::key_scanner::scan_file`(1 MiB 청크 + 255B 오버랩)로 수행하고, `key_candidates.json`에 `offset·variant·key_len·schedule_len·key_hex`를 남긴다(CI 실측 offset 223893, `AES-256`, hex 일치).
  - 스모크 스크립트는 시뮬레이터 stdout/`blackwall_sim_scenario.json`의 `expected_aes256_key_hex`와 `key_candidates.json`의 `key_hex`를 **문자열 비교**해 복원을 확정한다.
- **재발 방지 주의사항**: 덤프 크기 상한(`--max-dump-mb`)과 후보 상한(32)을 유지하고, "키 후보"는 확정 키가 아님을 사용자 안내에서 단정하지 않는다(KH-007).

### [KH-014] `tray-icon` + `muda`로 만드는 초경량 Win32 트레이 메시지 루프
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-tray/src/tray_win.rs`, `model.rs`, `Cargo.toml`
- **태그**: `#ui` `#windows-api` `#performance`
- **상황 / 증상**: 상시 RAM `< 7MB` 목표를 지키면서 트레이 아이콘 + 컨텍스트 메뉴를 Rust로 구현해야 했고, Linux 개발 환경에서도 워크스가 깨지지 않아야 했다.
- **원인**: `tray-icon`은 플랫폼별 의존성이 다르다(Windows는 `windows-sys`+`muda`, Linux는 gtk/libappindicator/libxdo). Cargo의 `[target.'cfg(windows)'.dependencies]`로 감싸지 않으면 Linux `cargo test --workspace`가 GTK 개발 패키지를 요구한다. 또 `tray-icon`은 자기 숨은 창의 `WndProc`에서 `TrackPopupMenu`를 직접 돌리므로 **그 스레드에서 메시지를 디스패치**해야 클릭이 동작한다.
- **검증된 해결책**:
  - `tray-icon = "0.19"`를 `[target.'cfg(windows)'.dependencies]`에만 넣고, `windows` 크레이트는 `features = ["Win32_UI_WindowsAndMessaging"]`를 덧붙여 `PeekMessageW`/`TranslateMessage`/`DispatchMessageW`만 사용한다.
  - 루프는 `PeekMessage` + `Sleep(50ms)` 폴링 루프다(`GetMessageW`는 블록되어 상태 폴링이 멈춘다). 아이들 CPU는 사실상 0%, 클릭 반응은 50ms 이내.
  - 아이콘은 에셋 없이 `Icon::from_rgba(render_icon_rgba(color), 16, 16)`로 코드에서 16×16 방패를 그린다(버퍼 1 KiB). 색은 초록(보호)/빨강(동결)/주황(격리·연결 끊김) 3종.
  - `muda`의 `MenuItem`은 **id를 생성 시 고정**하고 rename API가 없다. PID가 들어가는 행은 id를 `resume`/`terminate`로 고정하고 클릭 시점의 `TrayState`에서 PID를 해석한다(`model::command_for`). 라벨/활성 여부는 `set_text`/`set_enabled`로 갱신한다.
- **재발 방지 주의사항**: `--print-menu`처럼 메뉴 모델을 텍스트로 덤프하는 경로를 항상 남겨 둘 것. Win32 창을 띄우지 않고도 메뉴 구성과 인에이블 상태를 회귀 검증할 수 있다(KH-017).

### [KH-015] IPC 제어 액션의 토큰 승격 인가와 `ActionResult` 응답
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-svc/src/authz.rs`, `pipe_server.rs`, `action_service.rs`, `crates/blackwall-core/src/ipc.rs`
- **태그**: `#security` `#windows-api`
- **상황 / 증상**: Milestone 2까지 파이프 서버는 사용자 액션을 로그만 남기고 실행하지 않았다. 실행을 붙이려면 "누가 보냈는가"를 서버가 스스로 판단해야 하고, 트레이는 액션이 실제로 수행됐는지 알아야 한다(스모크 자동화에도 필요).
- **원인**: SDDL ACL은 연결 권한만 제한하며 대화형 사용자(`IU`)도 연결할 수 있다. 즉 `FalsePositiveResume`/`Terminate`를 일반 사용자 토큰으로 보낼 수 있다. 또한 기존 응답 스키마는 `StatusSnapshot` 하나뿐이라 "거부됨"과 "수행됨"을 구분할 수 없었다.
- **검증된 해결책**:
  - `GetNamedPipeClientProcessId(pipe)` → `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` → `OpenProcessToken(TOKEN_QUERY)` → `GetTokenInformation(TokenElevation)`로 **클라이언트**의 `TokenIsElevated`를 요청마다 확인한다(windows 0.58에서 `OpenProcessToken`은 `Win32::System::Threading`, `TokenElevation`은 상수 `TOKEN_INFORMATION_CLASS(20)`).
  - 판정은 `ClientPrivilege{Elevated, StandardUser, Unknown}` + `authz::authorize`로 분리해 Linux 단위 테스트로 검증하고, **Unknown은 거부**(fail-closed)한다.
  - 응답에 `IpcMessage::ActionResult { action, pid, accepted, detail, completed_at_ms }`를 추가하고 `PROTOCOL_VERSION`을 1→2로 올렸다(KH-008 규칙). 구버전 서비스는 `Status`로만 응답하므로 트레이는 `ActionReply::Unconfirmed`로 정직하게 표시한다.
  - `detail`은 `resume:4242:ok; unblock:4242:ok; allowlist:1`처럼 grep 가능한 형식으로 남겨 스모크와 로그가 같은 문자열을 검사한다.
- **재발 방지 주의사항**: 새 IPC 엔트리포인트를 추가할 때 디스패처(`ActionDispatcher`)를 거치게 하면 인가 단계를 건너뛸 수 없다. `--console` 모드도 인가를 우회하는 플래그를 두지 않았다(CI는 관리자 러너에서 실행된다).

### [KH-016] WFP 호스트 격리의 루프백/DHCP 예외는 permit 가중치로 이긴다
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-svc/src/wfp.rs`
- **태그**: `#wfp` `#windows-api` `#security`
- **상황 / 증상**: 호스트 전체 격리가 루프백까지 막아 로컬 DB/개발 서버/에이전트 통신이 끊겼고, DHCP 리스를 잃으면 격리를 해제해도 네트워크가 복구되지 않는다(TDD 3.2.C가 요구하는 예외).
- **원인**: 블록 필터만 4개 레이어에 깔면 모든 트래픽이 차단된다. WFP는 **같은 가중치의 permit과 block 중 무엇이 이기는지 정의하지 않는다**(arbitration은 weight → 조건 특이도 순). permit을 그냥 추가하면 루프백이 여전히 막힐 수 있다.
- **검증된 해결책**:
  - permit 필터를 명시 가중치 `PERMIT_WEIGHT = 0x20000`, block을 `BLOCK_WEIGHT = 0x10000`으로 두고 `FWPM_FILTER0.weight`를 `FWP_UINT64`로 지정한다(`FWP_EMPTY`=자동 가중치는 permit/block 우열을 보장하지 않음).
  - 루프백: `FWPM_CONDITION_FLAGS` + `FWP_MATCH_FLAGS_ALL_SET` + `FWP_CONDITION_FLAG_IS_LOOPBACK(0x1)` permit을 4개 레이어 모두에 건다.
  - DHCP: `IP_PROTOCOL == 17(UDP)` + `IP_REMOTE_PORT == 67`(v4 요청)/`547`(v6 요청), 수신 레이어는 `IP_LOCAL_PORT == 68`/`546`(응답) permit을 건다.
  - 필터 집합을 `FilterSpec` 데이터로 만들어 `process_block_specs`/`host_isolation_specs`를 Linux에서 단위 테스트한다(모든 레이어에 루프백 permit 존재, permit 가중치 > block 가중치, DHCP 4종 존재).
  - 인스톨 중 하나라도 실패하면 **이번 시도에서 추가한 필터를 전부 롤백**한다. permit 없는 반쪽 격리는 격리 없음보다 위험하다.
- **재발 방지 주의사항**: 호스트 격리는 CI에서 실제로 켜 보고 루프백 TCP 연결이 살아 있는지 확인한다(`Test-LoopbackConnect`). DHCP 예외는 러너에 DHCP 클라이언트가 없어 실측 불가 → `[PENDING_WINDOWS_HOST_VERIFY]`.

### [KH-017] 헤드리스 트레이 CLI로 무인 CI에서 IPC 제어 경로 검증
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-tray/src/options.rs`, `main.rs`, `scripts/ci-smoke-windows.ps1`
- **태그**: `#tooling` `#vm-test` `#ui`
- **상황 / 증상**: `windows-latest` 러너에는 데스크톱 세션이 없어 트레이 아이콘을 띄울 수 없고 클릭도 흉내낼 수 없다. 그런데 오탐 재개/종료/호스트 격리는 실제 서비스에서 검증해야 한다.
- **원인**: GUI 이벤트는 자동화할 수 없지만, 트레이가 보내는 것은 결국 파이프 위의 JSON 한 프레임이다.
- **검증된 해결책**:
  - 같은 바이너리에 `--status`(상태 JSON), `--print-menu`(메뉴 모델 텍스트), `--action <name> --pid N`(액션 전송)을 넣는다. 종료 코드로 결과 구분: `0` accepted, `4` refused, `3` 서비스 미도달.
  - 스모크는 `--print-menu`의 `id=resume:<pid> enabled=true` 같은 **ASCII id**로 단정한다. 한국어 라벨은 콘솔 코드페이지에서 깨질 수 있으므로 문자열 비교에 쓰지 않는다.
  - 오탐 재개 검증: 서비스가 `accepted=true`를 돌려주고 → 시뮬레이터 CPU 델타가 다시 0보다 커지고 → `allowlist.json`에 항목이 생기고 → 서비스 로그에 `resume:<pid>:ok`가 남는지 4중으로 확인한다.
- **재발 방지 주의사항**: 이 CLI는 진단용으로도 유용하므로 트레이 UI와 동작이 어긋나지 않게 같은 `model`/`pipe_client` 코드를 공유해야 한다. GUI 경로에만 로직을 두면 CI가 검증하는 것과 사용자가 보는 것이 달라진다.

### [KH-018] 원-요청 파이프 서버의 인스턴스 공백과 클라이언트 재시도
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-svc/src/pipe_server.rs`, `crates/blackwall-tray/src/pipe_client.rs`, `scripts/ci-smoke-windows.ps1`
- **태그**: `#windows-api` `#tooling` `#vm-test`
- **상황 / 증상**: 같은 바이너리(`4a0740f`)로 돌린 CI 스모크가 첫 실행은 전부 PASS, 다음 실행은 `status reports host_isolated=true` 한 항목만 FAIL. 바로 뒤의 unisolate와 그 다음 `--status`는 정상이었다. 즉 상태는 맞는데 **그 요청 하나만 서비스에 닿지 않았다**.
- **원인**: 파이프 서버가 `CreateNamedPipeW` → `ConnectNamedPipe` → `serve` → `DisconnectNamedPipe`를 순차로 도는 구조라, disconnect와 다음 `CreateNamedPipeW` 사이에 **파이프 이름이 존재하지 않는 구간**이 생긴다. 그 구간에 클라이언트가 `CreateFileW`하면 `ERROR_PIPE_BUSY`가 아니라 `ERROR_FILE_NOT_FOUND`가 오고, `WaitNamedPipeW`는 기다릴 인스턴스가 없어 즉시 반환한다. 3회 즉시 재시도로는 이 구간을 피하지 못해 "서비스 없음"으로 오판했다.
- **검증된 해결책**:
  - **서비스**: 다음 인스턴스를 현재 클라이언트를 *서비스하기 전에* 미리 만든다(arm → serve → disconnect → swap). 이러면 요청 사이에 이름이 사라지는 창이 거의 없어진다. 인스턴스 생성이 실패하면 500 ms 간격으로 재시도하고, `ConnectNamedPipe`가 `ERROR_PIPE_CONNECTED` 외 오류면 그 인스턴스를 교체한다(같은 인스턴스로 스핀하지 않음).
  - **클라이언트**: `CreateFileW` 실패 시 `WaitNamedPipeW(100ms)` + 25 ms sleep으로 최대 12회 재시도하고, 마지막 오류 문자열을 메시지에 남긴다. 최악의 경우(서비스 다운) 약 0.4초 안에 "unreachable"로 끝난다.
  - **스모크**: `--status`는 3초까지 폴링해 확인하고(250 ms 간격), `Invoke-Tray`는 종료 코드 3(미도달)일 때 300 ms 간격으로 1~2회 더 시도한다. 상태 확인을 "한 번의 왕복"에 걸지 않는다.
- **재발 방지 주의사항**: 커스텀 IPC를 "연결 1회 = 요청 1건"으로 설계하면 **이름이 비는 창**이 생긴다는 것을 전제해야 한다. 클라이언트에는 반드시 유한 재시도를 넣고, 테스트는 단일 왕복 성공에 의존하지 않게 폴링으로 작성한다.

### [KH-019] 지연된 파일 통지가 끝난 프로세스를 다시 동결하는 루프와 그 방지
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-svc/src/runtime.rs`
- **태그**: `#security` `#windows-api` `#performance`
- **상황 / 증상**: CI 스모크에서 오탐 재개 후 시뮬레이터의 CPU 델타가 0으로 측정됐고, `--status`의 `frozen_processes`에 **같은 PID가 수십 개, `image_path`가 빈 문자열, 점수가 2200→2500으로 증가하는 유령 레코드**가 쌓여 있었다.
- **원인**: 두 가지가 겹쳤다.
  1. 동결 성공 여부(`fully_frozen`)만 `frozen` 집합에 기록했다. 그래서 **Suspend가 실패한 프로세스**(이미 종료된 프로세스 등)는 다음 이벤트마다 파이프라인을 다시 돌려 레코드를 계속 추가했다.
  2. 시뮬레이터가 잡고 있던 카나리 핸들이 프로세스 종료와 함께 닫히면서 **지연돼 있던 `ReadDirectoryChangesW` 통지가 한꺼번에 도착**(KH-011)하고, 2초 버스트 캐시(KH-009)가 이를 이미 죽은 PID에 귀속시켰다. 그 PID는 `terminate`로 `frozen`에서 지워진 상태라 "새 위협"으로 보였다. 프로세스가 없으니 이미지 경로는 비어 있고, allowlist 경로 매칭도 빈 경로로는 성립하지 않는다.
- **검증된 해결책**:
  - `handled: HashMap<u32, HandledProcess { image_path }>`로 **한 프로세스당 한 번만 대응**한다. 동결 성공·실패와 무관하게 기록하고, 이미 있으면 `AlreadyFrozen`으로 즉시 반환한다.
  - `false_positive_resume`은 이 항목을 **지운다**(다시 잘못하면 재동결 가능). `terminate`는 **남긴다**(죽은 PID의 지연 통지를 무시).
  - PID 재사용은 이미지 경로가 **둘 다 비어 있지 않고 다를 때** 새 프로세스로 간주해 다시 평가한다.
  - `frozen_processes`(트레이 표시)에는 **실제로 동결된 프로세스만** 넣는다. Suspend 실패는 알림(`alerts`)과 로그로만 남긴다.
- **재발 방지 주의사항**: "대응을 시도했다"와 "동결에 성공했다"는 다른 상태다. 성공 플래그 하나로 중복 대응을 막으면, 실패한 대상이 무한 재시도 루프를 만든다. 지연 통지(KH-011)와 결합하면 **이미 끝난 사건이 새 사건처럼 보이는** 전형적인 패턴이므로, 대응 이력은 반드시 PID 단위로 남긴다.

### [KH-020] "재개되었는가"를 CPU 시간으로 단정하지 말 것
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `scripts/ci-smoke-windows.ps1`, `crates/blackwall-sim/src/scenario.rs`
- **태그**: `#vm-test` `#tooling` `#performance`
- **상황 / 증상**: 오탐 재개 검증에서 `Get-Process.TotalProcessorTime` 델타가 간헐적으로 0으로 나와 실패했다. 서비스 로그는 `resume:…:ok`였고 재동결 흔적(`detection`)도 없었다.
- **원인**: 시뮬레이터는 동결되기 전에 카나리 12회 덮어쓰기를 250 ms 간격으로 수행한다. 동결이 공격 도중에 걸리면 재개 후 **남은 쓰기 작업**을 이어서 하느라 대부분 sleep 상태가 되고, 1.5초 CPU 델타는 실제로 거의 0이 된다(스핀 단계에 들어가기 전). 즉 측정 구간의 동작이 CPU를 태우지 않았다.
- **검증된 해결책**:
  - 재개 증거를 **두 신호의 OR**로 판정한다: ① 동일 구간 CPU 델타 > 0, ② 샌드박스 카나리 중 하나 이상의 `LastWriteTimeUtc` 변화. 샌드박스를 쓰는 프로세스는 시뮬레이터뿐이므로 ②는 실행 재개의 직접 증거다.
  - 참고 정보로 재개 후 스레드 상태(`Win32_Thread` Wait/Suspended 개수)를 로그에 남긴다(KH-012).
- **재발 방지 주의사항**: "프로세스가 동작 중"이라는 주장은 **그 프로세스만 만들 수 있는 관측 가능한 부작용**(파일 쓰기, 소켓 연결, 로그 출력)으로 증명한다. 스케줄링·sleep 패턴에 의존하는 CPU 시간은 보조 지표로만 쓴다.

### [KH-021] PowerShell 스모크에서 멈추지 않는 프로브(WMI·소켓) 금지
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `scripts/ci-smoke-windows.ps1` (권장: `.github/workflows/windows-ci.yml` 단계 타임아웃)
- **태그**: `#vm-test` `#tooling`
- **상황 / 증상**: 동일 커밋(`fcd3eaa`)의 첫 CI 실행은 전 항목 PASS였는데, 재실행(rerun)은 `Run Windows CI smoke verification` 단계에서 12분 넘게 멈춰 워크플로가 끝나지 않았다(수동 취소).
- **원인**: 스모크 스크립트의 두 프로브가 **시간 상한이 없는 블로킹 호출**이었다. ① `Get-CimInstance Win32_Thread`(WMI 스레드 상태, 정보용)는 러너 부하 상태에서 수 분씩 걸릴 수 있고, ② `TcpListener.AcceptTcpClient()`는 SYN 이후 핸드셰이크가 완료되지 않으면 무한 대기한다. PowerShell 5.1에는 cmdlet 타임아웃이 없어 스크립트가 그대로 멈춘다.
- **검증된 해결책**:
  - WMI 스레드 상태 프로브를 제거하고 `Get-Process ... .Threads.Count`(정보용)로 대체한다. 동결/재개 판정은 이미 `TotalProcessorTime` 델타 + 카나리 파일 쓰기로 충분하다(KH-020).
  - 소켓 수락은 `AcceptTcpClientAsync()` + `Wait(TimeoutMs)`로 상한을 둔다.
  - 워크플로의 스모크 단계에 `timeout-minutes: 8`을 거는 것이 바람직하다(스모크 자체 소요는 1분 미만). 다만 이 리포지토리에 연결된 GitHub App 토큰에는 `workflows` 권한이 없어(`refusing to allow a GitHub App to create or update workflow`) 워크플로 파일은 에이전트가 커밋할 수 없다 → 사용자가 직접 추가해야 한다.
- **재발 방지 주의사항**: CI 자동화에는 **시간 상한이 없는 블로킹 호출을 남기지 않는다**(WMI, `AcceptTcpClient`, `Wait-Process` 무한 대기 등). 정보용 프로브는 판정에 필요한 최소한으로 줄이고, 단계 타임아웃을 항상 함께 건다.

### [KH-022] 파이프 I/O에 반드시 데드라인을 둘 것 (overlapped + 이벤트 대기)
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-tray/src/pipe_client.rs`, `scripts/ci-smoke-windows.ps1`
- **태그**: `#windows-api` `#tooling` `#vm-test`
- **상황 / 증상**: CI 재실행(rerun)에서 `Run Windows CI smoke verification` 단계가 두 번 연속 10분 이상 멈췄다(첫 실행은 통과). 스크립트를 `& $trayExe`로 호출하던 구조라 자식이 끝나지 않으면 스크립트 전체가 멈춘다.
- **원인**: 동기(블로킹) `ReadFile`은 서비스가 응답하지 않으면 **무한 대기**한다. 파이프 이름/인스턴스 상태에 따라 연결은 성립했는데 응답이 오지 않는 경우(서비스가 다른 클라이언트를 처리 중이거나, 상대가 프레임을 쓰지 않고 끊긴 경우) 클라이언트는 영원히 매달린다. PowerShell의 `&` 호출과 결합하면 CI 단계 전체가 멈춘다.
- **검증된 해결책**:
  - `CreateFileW`에 `FILE_FLAG_OVERLAPPED`를 주고, 연산마다 `OVERLAPPED { hEvent }` + `WaitForSingleObject(event, 5000)` → `GetOverlappedResult`로 완료를 확인한다. 타임아웃이면 `TransportError::Io("… did not answer within 5000 ms")`로 실패시킨다. `ERROR_IO_PENDING(997)`은 정상 응답이므로 별도 처리.
  - 스모크는 자식 프로세스를 `Start-Process -PassThru` + `$child.WaitForExit(15000)`로 기다리고, 초과 시 `Stop-Process`로 정리한 뒤 실패 처리한다. 결과는 stdout/stderr 파일에서 읽는다.
  - 서비스 쪽은 인스턴스를 미리 arm해 두어(KH-018) 응답 지연 자체를 줄인다.
- **재발 방지 주의사항**: IPC 클라이언트·테스트 하네스에서 **블로킹 `ReadFile`/`& exe` 조합을 쓰지 않는다**. 모든 상대 I/O는 데드라인을 가져야 하고, 실패는 "행"이 아니라 "타임아웃 오류"로 드러나야 한다.

#### [KH-022 보강] overlapped 파이프 I/O에서 반드시 지킬 두 가지
- `ERROR_IO_PENDING`은 **HRESULT**로 온다: windows-rs의 `Error::code()`는 `HRESULT_FROM_WIN32(997)` = `0x800703E5`이므로 `err.code().0 != 997` 비교는 항상 참이 되어 정상 완료를 오류로 만든다. `windows::Win32::Foundation::ERROR_IO_PENDING.to_hresult()`와 비교해야 한다(이 실수로 CI 스모크가 `ReadFile: Overlapped I/O operation is in progress. (0x800703E5)`로 전 항목 실패했다).
- 수동 리셋 이벤트를 재사용한다면 연산 **전에** `ResetEvent`를 호출한다. 그러지 않으면 이전 완료 신호 때문에 `WaitForSingleObject`가 즉시 반환하고 `GetOverlappedResult(..., false)`가 `ERROR_IO_INCOMPLETE`를 낸다.

### [KH-023] 지연 중복 통지 + 약한 PID 귀속이 CI 러너 프로세스를 동결한 사건 (오탐 동결의 실제 경로)
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-svc/src/watcher.rs`
- **태그**: `#security` `#windows-api` `#performance` `#vm-test`
- **상황 / 증상**: CI 잡이 스모크 단계에서 3분쯤 지나 "cancelled"로 끝나거나(재실행 2회 연속) 단계가 10분 넘게 멈췄다. 아티팩트를 열어 보니 서비스 로그에 `detection pid=2368 image_path=C:\actions-runner\...\Runner.Worker.exe` → `suspended pids=2368,1516`가 찍혀 있었다. **CI 러너 워커를 동결해서** 러너가 하트비트를 잃고 GitHub이 잡을 취소한 것이었다.
- **원인**: 두 결함이 겹쳤다.
  1. 카나리 무결성 폴러가 **이미 통지 경로가 보고한 변경을 다시 보고**했다. 시뮬레이터가 쓴 카나리의 mtime/size는 폴러의 기준값에 반영되지 않아, 폴러가 500 ms 뒤 같은 파일을 "modified"로 재보고했다(그 사이 유효한 탐지는 이미 완료).
  2. 그 재보고의 PID 귀속이 `io_counter_delta`(약한 증거)였고, 당시 가장 많이 쓰고 있던 `Runner.Worker.exe`(로그 기록)가 후보 1위가 되어 **무고한 프로세스가 동결**됐다. 게다가 호스트 격리 중에는 `WinVerifyTrust`가 네트워크를 못 써서 서명 검증이 실패 → 서명 필터도 막지 못했다.
- **검증된 해결책**:
  - **폴러 기준값 동기화**: 통지(또는 이전 폴 이벤트)로 카나리 경로를 보고할 때마다 그 경로의 `CanaryMeta`를 다시 읽어 기준값을 갱신한다. 폴러는 *통지가 놓친* 변경만 보고한다.
  - **약한 귀속 게이트(`WeakAttributionGate`)**: `restart_manager`(핸들 보유 = 확정)는 즉시 사용하고, `io_counter_delta`/`recent_process`는 **같은 PID가 서로 다른 두 번의 폴에서 지목**될 때만 인정한다. 한 폴에서 여러 카나리를 지목해도 1회로 센다(코릴레이터의 2초 버스트 캐시 때문에 같은 답이 반복되므로 이벤트가 아니라 폴 단위로 센다).
  - 첫 약한 지목은 `canary_weak_attribution ... action=withheld`로 로그만 남기고 런타임에는 PID 없이 넘긴다(동결 안 함).
- **재발 방지 주의사항**: "누가 썼는가"에 대한 추측(I/O 카운터·최근 프로세스)은 **단독으로 사람의 프로그램을 멈출 근거가 못 된다**. 특히 백그라운드 자동화(CI 러너, 인덱서, 빌드)는 항상 디스크를 많이 쓰므로, 확인적 증거(핸들 소유)나 반복 관측 없이 동결하면 시스템 전체를 멈춘다. 교훈적으로 이 사건은 제품의 "오탐은 즉시 복구 가능해야 한다"는 목표가 실제로 얼마나 중요한지를 보여준다 — 그리고 테스트 환경에서도 오탐이 나면 그 환경 자체가 죽는다.

> **정정(KH-021·KH-022의 원인 설명 보강)**: 위 두 항목에서 다룬 "스모크 단계가 멈췄다"의 실제 주원인은 이 항목이다(러너 워커 동결 → 러너 하트비트 상실 → 잡 취소). 시간 상한이 없는 프로브(WMI·`AcceptTcpClient`)와 스모크의 `& exe` 호출도 실제로 위험하므로 수정은 유효하지만, 그것만으로는 원인이 해결되지 않았다는 점을 기록해 둔다.

### [KH-024] Windows 타깃 `cargo check`가 있는 CI에서 C 의존성(SQLite `bundled`/`ring`)은 쓸 수 없다
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-intel/Cargo.toml`, `.github/workflows/windows-ci.yml`
- **태그**: `#tooling` `#rust` `#updater`
- **상황 / 증상**: 새 `blackwall-intel`에 `rusqlite = { features = ["bundled"] }`를 넣고 푸시하자 `linux-cross-check` 잡이 `cargo check --workspace --target x86_64-pc-windows-msvc` 단계에서 100초 만에 실패했다: `error: failed to run custom build command for libsqlite3-sys v0.41.0 ... cc-rs: failed to find tool "lib.exe"`.
- **원인**: `cargo check --target <triple>`은 링크를 하지 않지만 **의존성 build script는 실행**하고, `libsqlite3-sys`의 build script는 그 자리에서 C amalgamation을 **타깃용으로** 컴파일한다. ubuntu 러너에는 MSVC 툴체인이 없으므로 msvc 타깃용 C 컴파일은 원천적으로 불가능하다. cc-rs는 msvc 타깃에서 `cl.exe`/`lib.exe`를 찾고, 없으면 호스트 `cc`로 대체하지 않는다(`--target=x86_64-pc-windows-msvc`를 gcc에 넘기면 그대로 실패). 이 저장소는 GitHub App 토큰에 `workflows` 권한이 없어 워크플로를 고칠 수도 없다(KH-021).
- **검증된 해결책**:
  - rusqlite를 **타깃별 의존성**으로 나눈다:
    `[target.'cfg(not(windows))'.dependencies] rusqlite = { version = "0.30", features = ["bundled"] }`
    `[target.'cfg(windows)'.dependencies] rusqlite = { version = "0.30", features = ["winsqlite3"] }`
    → Windows 트리플에서는 Windows 내장 `winsqlite3.dll`에 링크하므로 **C 컴파일이 0건**이고, 크로스체크가 MSVC 툴체인 없이 통과한다. Windows 네이티브 빌드도 빨라진다.
  - 로컬에서 CI와 같은 조건 재현: `env -u CC -u AR cargo check --workspace --target x86_64-pc-windows-msvc`(C 컴파일러가 하나도 없는 상태) — 이게 통과해야 CI도 통과한다.
  - 부작용: Windows에서는 OS 제공 SQLite 버전(Windows 10 1903+ ≈ 3.28+)을 쓰므로 `ON CONFLICT DO UPDATE`(3.24+)까지만 안전하게 가정한다. `rusqlite` 0.31+에서 `winsqlite3` 기능이 제거되었으므로 상향 시 대안(순수 Rust SQLite 또는 워크플로 수정)이 필요하다.
  - **TLS도 같은 이유로 못 넣는다**: `reqwest`/`ureq`는 `rustls`→`ring`(C/asm)을 끌고 오고, ring은 msvc 타깃용으로 크로스 컴파일되지 않는다. 그래서 이번 마일스톤은 `HttpTransport` 트레이트(요청 3필드: url/If-None-Match/Auth-Key, 응답 status/ETag/body)로 HTTP 의미론을 고정하고, 실제 TLS 전송 구현은 인스톨러 단계로 미뤘다. 테스트는 `MockTransport`(정확한 요청 기록)와 `FsTransport`(디렉터리를 릴리스 서버처럼 서빙, ETag/304 동일 동작)로 네트워크 없이 전 구간을 검증한다.
- **재발 방지 주의사항**: 이 워크스페이스에 의존성을 추가할 때는 **항상 `cargo check --target x86_64-pc-windows-msvc`를 C 컴파일러 없이** 먼저 돌려 본다. `cc`, `bindgen`, `nasm`, `ring`, `openssl-sys`, `libsqlite3-sys(bundled)`가 보이면 그 전에 타깃 분리를 생각한다.

### [KH-025] `yara-x` 1.x는 wasmtime을 항상 포함한다 — 빌드 비용과 최소 기능 조합
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-intel/src/yara_engine.rs`, `Cargo.toml`
- **태그**: `#rust` `#performance` `#tooling`
- **상황 / 증상**: `yara-x`를 넣자 로컬 4 GB 컨테이너에서 `rustc-LLVM ERROR: out of memory (Allocation failed)`로 `cranelift-codegen` 컴파일이 죽었고, `wasmtime`의 build script는 `src/runtime/vm/helpers.c`를 cc-rs로 컴파일하려다 `failed to find tool "ar"`로 실패했다.
- **원인**: `yara-x` 1.x는 WASM 기반 모듈 시스템 때문에 `wasmtime`(+`cranelift`)을 **비선택 의존성**으로 항상 포함한다. 디버그 프로파일의 `debuginfo=2`가 cranelift의 거대한 코드 생성과 겹치면 3 GB 이상을 쓴다. cc-rs는 `CC`/`AR`을 요구한다(로컬 컨테이너에는 둘 다 없다, KH-006).
- **검증된 해결책**:
  - `CARGO_PROFILE_DEV_DEBUG=0`(+`CARGO_PROFILE_TEST_DEBUG=0`)과 `CARGO_BUILD_JOBS=1~2`로 메모리 사용을 절반 이하로 줄이면 4 GB에서도 컴파일된다(캐시가 있으므로 300초 제한을 여러 번 나눠 실행).
  - `AR`은 `zig ar` 래퍼, `CC`는 cc-rs가 넘기는 `--target=x86_64-unknown-linux-gnu`를 zig 트리플(`-target x86_64-linux-gnu`)로 바꿔 주는 래퍼를 쓴다(zig의 clang은 Rust 트리플을 파싱하지 못한다).
  - 기능은 `default-features = false, features = ["constant-folding", "exact-atoms", "fast-regexp"]`로 최소화했다. 사전 생성된 protobuf 코드(`src/modules/protos/generated`)가 크레이트에 포함되어 있어 `protoc`이 필요 없고, `default-modules`(pe/elf/macho/crx…)를 끄면 컴파일 시간과 바이너리 크기가 크게 줄어든다. 기본 번들 룰은 `import`를 쓰지 않으므로 기능 손실이 없다.
  - API: `Compiler::new()` → `add_source()` → `build() -> Rules`; `Scanner::new(&rules)`는 `&mut`가 필요하므로 **스캔마다 새 Scanner를 만든다**(컴파일 1회·스캔 다수). `Rules`는 `Send + Sync`라 `Arc`로 공유 가능(테스트로 고정). 파일 스캔은 `use_mmap(false)`로 서비스 주소 공간을 지킨다.
  - 타임아웃은 `set_timeout(2s)` — 악성/병리적 룰이 대응 파이프라인을 붙잡지 못하게 한다.
- **재발 방지 주의사항**: Windows CI에서 `yara-x`+`wasmtime`은 콜드 캐시 기준 수 분이 걸린다(스모크 포함 10분 내외). 잡 타임아웃을 짧게 잡지 말고, 룰 번들 교체 시 `YaraEngine::validate_source`(스테이징 dry-run)를 반드시 먼저 통과시킨다.

### [KH-026] 서명 업데이터의 검증 순서와 원자 스왑
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-intel/src/updater.rs`
- **태그**: `#updater` `#security`
- **상황 / 증상**: "변조된 해시 또는 잘못된 Ed25519 서명을 가진 패키지를 거부하고 기존 상태를 그대로 유지"를 테스트로 증명해야 했다. 서명 대상이 매니페스트인지 룰 파일인지, 파싱 후 재직렬화한 JSON에 서명을 검증하면 안 되는 이유를 코드로 고정해야 했다.
- **원인**: JSON을 파싱해 다시 직렬화하면 키 순서·공백이 달라져 서명이 깨진다. 또 매니페스트가 `rules_sha256`/`rules_size`를 고정하지 않으면 "서명은 유효하지만 다른 룰"을 넣을 수 있다.
- **검증된 해결책**:
  - **서명 대상은 "서버가 준 매니페스트 원문 바이트"**다(`UpdateCheck.manifest_bytes`). `apply`는 이 바이트를 그대로 `verify_strict`에 넣고, 파싱된 구조체는 표시/검증에만 쓴다.
  - 매니페스트가 룰 번들의 `sha256`과 `size`를 **고정**한다. 적용 순서: ① signature asset 수신 → ② `verify_strict`(실패 시 즉시 중단) → ③ 룰 번들 수신 → ④ size 비교(먼저, 거대 응답 해시 비용 회피) → ⑤ SHA-256 비교 → ⑥ 스테이징 기록 → ⑦ `yara-x` 컴파일 dry-run → ⑧ `active → active.bak-<ts>` rename 후 `staging/version → active` rename(실패 시 백업 복원).
  - 자산 이름은 **파일명만** 허용: `/`, `\`, `:`(ADS), `..`, 선행 `.`, 비-`.yar` 확장자를 거부하고 버전 문자열도 `[A-Za-z0-9._-]`로 제한한다.
  - 테스트는 "거부 후 active 디렉터리 스냅샷(경로→바이트)이 동일"을 비교한다. 백업 디렉터리가 생기지 않았는지도 함께 확인해 "검증 전에 상태를 건드리지 않음"을 증명한다.
  - `verify_strict`를 쓴다(작은 차수 키/비정규 서명 거부). 공개키는 32바이트 hex로 주입한다.
- **재발 방지 주의사항**: 서명 검증을 "다운로드 성공 후"로 미루지 말 것. 실패 경로에서 스테이징 디렉터리를 반드시 지우고, 스왑 전에는 active를 절대 수정하지 않는다(서비스가 룰 없이 뜨는 상태를 만들지 않는다).

### [KH-027] ETW `Kernel-File`의 `Write`에는 파일명이 없다 — `FileObject` 추적과 50ms 귀속
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-svc/src/etw.rs`, `watcher.rs`
- **태그**: `#etw` `#windows-api` `#performance`
- **상황 / 증상**: Phase 2의 핵심은 "파일 쓰기를 커널이 알려주는 정확한 PID로 귀속"하는 것인데, `Microsoft-Windows-Kernel-File`의 `Write`(id 16) 이벤트 payload에는 `Irp`/`FileObject`/`FileKey`/`IOSize`만 있고 **파일 이름이 없다**. 파일명은 `Create`(12)와 `NameCreate`(10)/`NameDelete`(11)/`RenamePath`(27)/`DeletePath`(26)에만 있다.
- **원인**: 커널은 I/O 요청마다 이름을 다시 만들지 않는다. 이름은 파일 객체(FileObject)에 붙어 있고 write는 그 객체 포인터만 넘긴다. 이벤트 헤더의 `ProcessId`는 I/O를 발행한 프로세스이므로 **귀속은 헤더에서**, **이름은 Create에서** 얻어 둘을 이어야 한다.
- **검증된 해결책**:
  - `FileObjectTracker`: `Create`(12)의 `(FileObject, FileName)`을 4,096개 상한 + 5분 TTL로 보관하고, `Write`(16)에서 그 `FileObject`를 조회해 경로를 복원한다. 등록되지 않은 FileObject의 write는 버린다(`unnamed_file_event`).
  - 키워드 필터를 `KERNEL_FILE_KEYWORD_CREATE | FILENAME | WRITE`(0x16)로 걸어 **읽기(Read) 이벤트를 아예 받지 않는다**. 인덱서가 카나리를 "읽는" 것과 랜섬웨어가 "쓰는" 것을 구분하는 가장 값싼 방법이다.
  - `Create` 단독은 "파일을 열었다"는 뜻이므로 점수를 주지 않는다(`file_open`). 수정으로 인정하는 것은 `Write`/`RenamePath`/`DeletePath`/`NameDelete`뿐이다.
  - 귀속 캐시(`FileAttributor`)는 `(경로, PID, 시각)`을 512개까지 보관하고 **50ms 이내** 항목만 인정한다. `ReadDirectoryChangesW`의 DOS 경로(`C:\...`)와 ETW의 NT 경로(`\Device\HarddiskVolume3\...`)는 문자열이 다르므로, 정규화된 전체 경로를 먼저 비교하고 없으면 **소문자 파일명**으로 매칭한다.
  - 소비자는 `ferrisetw 1.2`(windows 0.57을 함께 가져온다)를 Windows 전용 의존성으로만 넣었다. `cargo check --target x86_64-pc-windows-msvc`를 C 컴파일러 없이 통과하는 것을 먼저 확인했다(KH-024 규칙).
  - 콜백은 ETW 스레드에서 실행되므로 `catch_unwind`로 감싸고(FFI 경계로 panic이 새면 UB), `Mutex<VecDeque>` 기반 8,192개 큐에 `try_lock`으로만 넣는다. 가득 차면 가장 오래된 것을 버리고 `etw_dropped`로 계수한다.
- **재발 방지 주의사항**: 이벤트 ID·필드명은 provider manifest에 의존한다. 필드명이 바뀌면 **오류가 아니라 "탐지 0건"**으로 보이므로, 종료 시 `etw_pushed`/`etw_canary_writes` 카운터를 로그로 남기고 CI 스모크가 `etw_started`를 확인하게 했다. 새 필드를 쓸 때는 `Parser::try_parse` 실패로 이벤트 전체를 버리지 말고 `Option`으로 처리한다.

### [KH-028] On-demand `egui` 대시보드는 `eframe`/`glow`를 Windows 전용 의존성으로 두고 한글 폰트를 런타임에 읽는다
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-tray/src/dashboard.rs`, `crates/blackwall-tray/Cargo.toml`
- **태그**: `#ui` `#rust` `#performance`
- **상황 / 증상**: TDD는 "사용자가 열 때만 `egui` 창을 만들고 닫으면 Drop"을 요구하는데, `eframe`을 일반 의존성으로 넣으면 Linux `cargo test --workspace`가 X11/GL 시스템 라이브러리를 링크하려다 실패하고, msvc 크로스체크에서 C/asm 빌드 스크립트가 끼면 CI가 깨진다(KH-024). 또한 `egui` 기본 폰트는 라틴 문자만 있어 `[오탐: 재개]` 같은 한글 라벨이 빈 사각형으로 나온다.
- **원인**: `eframe`은 winit/glutin/glow를 통해 플랫폼 윈도잉에 의존하고, Linux 호스트 빌드에서는 개발 패키지가 필요하다. 폰트는 바이너리 크기 때문에 기본 번들에 CJK가 빠져 있다.
- **검증된 해결책**:
  - `eframe = { version = "0.29", default-features = false, features = ["glow", "default_fonts"] }`를 **`[target.'cfg(windows)'.dependencies]`**에만 넣는다. `wgpu` 대신 `glow`를 쓰면 의존성이 전부 순수 Rust이고, `env -u CC -u AR cargo check --workspace --target x86_64-pc-windows-msvc`가 통과한다(실측: 콜드 1분 19초, 웜 8초).
  - 대시보드의 **뷰 모델을 플랫폼 독립 순수 데이터**로 분리하고(`build_view`, `render_text`), `egui` 코드는 `#[cfg(windows)]`에서 그리기만 한다. 그래서 레이아웃·라벨·버튼 활성 규칙·액션 매핑을 Linux 단위 테스트와 `--print-dashboard`(텍스트 덤프)로 검증할 수 있고, 스모크 스크립트도 창 없이 `button id=dashboard:resume:<pid> enabled=true`를 확인한다.
  - 한글 폰트는 `%WINDIR%\Fonts\malgun.ttf`(없으면 `malgunbd.ttf`, `gulim.ttc`)를 **런타임에 읽어** `FontDefinitions`에 등록한다. 바이너리에 폰트를 넣지 않으므로 크기가 늘지 않고, 폰트가 없으면 기본 폰트로 계속 동작한다.
  - 창은 `eframe::run_native`가 반환될 때(닫힐 때) GL 컨텍스트·폰트 아틀라스와 함께 사라진다. 트레이 루프는 창이 열려 있는 동안 멈추고, 창이 스스로 1초마다 상태를 새로 읽는다.
- **재발 방지 주의사항**: 대시보드에 로직을 넣지 말고 반드시 뷰 모델에 둘 것. GUI 경로에만 있는 규칙은 CI가 검증할 수 없고, 트레이 메뉴와 대시보드가 서로 다른 판단을 하게 된다(KH-017과 같은 이유). `panic = "abort"` 릴리스 프로파일에서도 `eframe`은 정상 빌드된다.

### [KH-029] `KilledProcessCanary` — 디코이 죽음은 믿을 수 있지만 범인은 아니다
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-svc/src/watchdog.rs`, `crates/blackwall-sim/src/watchdog_scenario.rs`, `crates/blackwall-core/src/decoy.rs`
- **태그**: `#security` `#etw` `#vm-test`
- **상황 / 증상**: "디코이 워치독이 죽으면 공격자를 즉시 동결"을 구현하려 했지만, Windows는 `TerminateProcess`를 호출한 PID를 알려주지 않는다. 디코이 사망 자체는 100% 확실한 신호인데 **누가 죽였는지**는 user-mode에서 확정할 방법이 없다.
- **원인**: 커널은 프로세스 종료 이벤트(`ProcessStop`)에 종료된 PID만 담고, 핸들을 연 주체는 노출하지 않는다. 약한 추측(I/O 카운터·최근 프로세스)으로 동결하면 KH-023의 사고(CI 러너 동결)가 재현된다.
- **검증된 해결책**:
  - **죽음 감지**: 서비스가 `blackwall-wd-<N>.exe`(자기 실행 파일을 복사해 만든 디코이)를 1~4개 띄우고 250ms마다 `Child::try_wait`로 생존을 확인한다. 우리가 `stop_all()`로 멈춘 것은 공격이 아니므로 `stopping` 플래그로 제외하고, **한 번 보고한 사망은 다시 보고하지 않는다**(지연 통지 중복 방지, KH-019).
  - **귀속**: `ChainedAttributor`가 ① 테스트 채널(`--watchdog-report-dir`, 시뮬레이터가 자기 PID를 적는 디렉터리 — 프로덕션에서는 켜지 않는다) ② ETW `ProcessStart` 이력(`RecentProcessTable`, 30초 창) 순으로 묻는다. 후보가 **정확히 1개일 때만** `Unique`, 2개 이상이면 `Ambiguous`로 **아무도 동결하지 않고** `watchdog_kill_unattributed reason=ambiguous candidates=N` 로그만 남긴다.
  - **즉시 동결**: `Signal::WatchdogKillAttempt` 가중치는 TDD대로 90이지만 디코이 사망은 오탐일 수 없으므로, `Runtime::on_watchdog_kill`이 **severity만 Critical로 승격**해 바로 동결한다(점수는 90으로 정직하게 남는다). TDD Phase 2 DoD "디코이 종료 시도 시 공격 프로세스 즉시 동결"에 대응.
  - **디코이 수명**: 디코이는 `--decoy-parent <service pid>`를 받아 부모가 사라지면 스스로 종료한다. 이게 없으면 서비스가 강제 종료될 때 디코이가 exe를 잡고 남아 CI 정리(`Remove-Item`)가 실패한다. 서비스는 종료 시 `stop_all()` + 빈 레지스트리 발행, 스모크는 `Get-Process -Name "blackwall-wd-*"`로 잔여분을 정리한다.
  - 레지스트리(`<quarantine>/watchdogs/registry.json`)는 시뮬레이터/디버깅용으로 공개하지만, 시뮬레이터는 **레지스트리에 있고 이름이 `blackwall-wd-N.exe`이며 그 디렉터리 안에 있는 PID**만 죽인다. 잘못된 레지스트리로 다른 프로세스를 죽일 수 없게 하는 마지막 방어선이다.
- **재발 방지 주의사항**: "디코이가 죽었다"와 "누가 죽였다"를 절대 같은 신뢰도로 다루지 말 것. 귀속 실패는 실패가 아니라 **정보**이며, 그 상태에서 무언가를 동결하면 제품의 신뢰가 먼저 죽는다(KH-023).

### [KH-030] Windows 경로 리터럴을 Linux 단위 테스트에서 매칭할 때의 함정
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `crates/blackwall-core/src/canary.rs`, `decoy.rs`, `crates/blackwall-tray/src/model.rs`
- **태그**: `#rust` `#tooling` `#etw`
- **상황 / 증상**: `is_canary_path(Path::new(r"\Device\HarddiskVolume3\...\!00_bw_canary_01.docx"))`가 Linux 테스트에서 false를 돌려주고, 트레이의 `image_name(r"C:\Users\me\Downloads\sim.exe")`가 전체 경로를 반환했다. Windows CI에서는 통과하던 코드가 Linux 단위 테스트에서만 실패한다.
- **원인**: Unix에서 `\`는 평범한 파일 이름 문자이므로 `Path::file_name()`/`components()`가 Windows 경로를 분해하지 않는다. ETW는 NT 디바이스 경로(`\Device\...`)를, `ReadDirectoryChangesW`는 DOS 경로를 주므로 두 문자열을 비교하는 코드는 포터블 테스트에서 반드시 이 차이를 만난다.
- **검증된 해결책**:
  - 경로의 **마지막 구성요소만** 필요할 때는 `Path` API 대신 `text.rsplit(['\\', '/']).next()`를 쓴다(양쪽 구분자 허용). `blackwall-core::canary::is_canary_path`, `decoy::is_decoy_image`, 트레이 `image_name`에 적용.
  - 전체 경로 비교가 필요하면 소문자 정규화 후 비교하고, DOS/NT 차이는 **파일명 매칭으로 흡수**한다(`FileAttributor::lookup`).
  - 테스트는 실제 Windows 경로 문자열(`r"C:\..."`, `r"\Device\..."`)을 그대로 사용한다. 테스트에서 `/tmp/...`로 바꿔 통과시키면 실제 Windows 동작을 검증하지 못한다.
- **재발 방지 주의사항**: Windows 경로를 다루는 순수 함수를 새로 만들면, Linux `cargo test`에서 **Windows 형식 리터럴로** 먼저 테스트하라. `cfg(windows)`로 감싸 테스트를 건너뛰면 이 부류의 버그는 Tier 2까지 살아남는다.

### [KH-031] MSI `ServiceInstall`의 서비스 이름은 `windows_service`의 `SERVICE_NAME`과 같아야 한다
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `installer/BlackWall.wxs`, `crates/blackwall-svc/src/service.rs`, `scripts/vm-test/run-e2e.ps1`
- **태그**: `#tooling` `#windows-api` `#vm-test`
- **상황 / 증상**: 인스톨러 작업 지시에는 "Session 0 서비스 `BlackWallSvc`"로 적혀 있었지만 코드의 `SERVICE_NAME`은 `BlackWall`이다. MSI가 다른 이름으로 서비스를 등록하면 서비스가 시작 직후(오류 1083 "지정된 서비스는 실행되도록 구성된 실행 파일을 구현하지 않습니다") 실패하고, 사용자에게는 "설치했는데 서비스가 안 뜬다"로만 보인다.
- **원인**: `windows_service::service_dispatcher::start(SERVICE_NAME, ffi_service_main)`는 **SCM이 넘긴 이름**으로 디스패치한다. SCM에 등록된 이름과 상수가 다르면 콜백을 찾지 못해 프로세스가 바로 종료된다.
- **검증된 해결책**:
  - `ServiceInstall/@Name`과 `ServiceControl/@Name`을 `BlackWall`로 코드와 일치시킨다(서비스 표시 이름만 `BlackWall Ransomware Defence`).
  - E2E는 `-ServiceName` 기본값을 `BlackWall`로 두고 `Resolve-ServiceName`이 `BlackWall` 다음 `BlackWallSvc`를 조회해, 문서상 이름과 실제 이름이 어긋나도 무엇이 등록됐는지 리포트에 남긴다.
  - 설치 후 `Get-Service`(이름·Running·StartType), 프로세스 `Path`(`%ProgramFiles%\BlackWall`), `SessionId=0`을 각각 별도 어서션으로 확인한다.
- **재발 방지 주의사항**: 서비스 이름을 바꾸려면 `service.rs` 상수, `.wxs`, `sc.exe` 예시, E2E를 **한 커밋에서** 함께 바꾸고 `Get-Service`로 확인한다. 이름만 바꾸고 코드 상수를 두면 설치 직후 조용히 실패한다.

### [KH-032] WiX v4/v5 원클릭 MSI는 스키마를 추측하지 말고 XSD로 검증하라
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `installer/BlackWall.wxs`, `installer/build-msi.ps1`, `scripts/ci-smoke-windows.ps1`
- **태그**: `#tooling` `#vm-test`
- **상황 / 증상**: Linux 작업 환경에는 `wix`도 `dotnet`도 없고 `windows-latest` 러너에도 WiX가 없어, `.wxs`가 **한 번도 컴파일되지 않은 채** 저장소에 들어갈 위험이 있었다. 인터넷 예제는 v3 기준이 많아 그대로 옮기면 v4/v5에서 빌드가 깨진다.
- **원인**: v4에서 `Product`가 `Package`로 바뀌고 속성·자식 요소가 이동했다(예: `Win64` → `Bitness`, `MajorUpgrade/@Schedule` 삭제, `Package/@Id` 없음). 확장 요소는 네임스페이스(`http://wixtoolset.org/schemas/v4/wxs/util`)와 NuGet 확장 패키지가 둘 다 필요하다.
- **검증된 해결책**:
  - 공식 v4 스키마(`wixtoolset/web` 저장소의 `src/xsd4/wix.xsd`, `util.xsd`)를 내려받아, 서로의 `xs:import`를 로컬 파일로 고정한 뒤 `lxml`로 `.wxs`를 **스키마 검증**했다. 이 검증이 실제 오류를 미리 잡았다: ① v4 `MajorUpgrade`에 `Schedule` 속성이 없음, ② `Component/@Win64`가 없고 `Bitness="always64"`를 써야 함, ③ `util:ServiceConfig`는 `ResetPeriodInDays`·`RestartServiceDelayInSeconds`를 생략하면 v4에서 빌드 실패(int.MinValue가 최소값 검사를 통과하지 못함, wixtoolset/issues#7150).
  - 크래시 복구는 `ServiceInstall` 안의 `<util:ServiceConfig FirstFailureActionType="restart" SecondFailureActionType="restart" ThirdFailureActionType="restart" RestartServiceDelayInSeconds="5" ResetPeriodInDays="1"/>`로 authoring한다. `sc.exe qfailure`에 `5000`이 찍히고, E2E가 서비스 프로세스를 강제 종료해 SCM이 실제로 다시 띄우는지 확인한다.
  - 빌드는 `wix build -arch x64 -ext WixToolset.Util.wixext -d SourceDir=target\release -o …`로 수행하고, `installer/build-msi.ps1`이 확장 캐시를 먼저 보충한다. 확장은 툴셋과 같은 버전으로 고정한다 — `wix --version`에서 읽은 버전으로 `wix extension add -g WixToolset.Util.wixext/<버전>`(예: `WixToolset.Util.wixext/5.0.2`)을 추가한다(버전 없이 추가하면 최신 메이저를 받아 빌드가 WIX6101/WIX0144로 실패한다 → `KH-182`). `-arch x64`가 `ProgramFiles64Folder`와 64비트 구성 요소를 일치시킨다.
  - `MajorUpgrade AllowSameVersionUpgrades="yes"`로 같은 버전 재설치(복구 경로)를 허용하고 다운그레이드는 막는다. `MediaTemplate EmbedCab="yes"`로 단일 `.msi`를 만든다.
  - CI 스모크는 wix v4+가 **있는 경우에만** 실제 빌드를 수행하고, 없으면 `.wxs` XML well-formedness만 검사한다(러너에 WiX가 없으므로 실패시키지 않는다). ICE 검증은 Windows에서 `build-msi.ps1 -Validate`.
- **재발 방지 주의사항**: `.wxs`를 고칠 때마다 스키마 검증을 먼저 통과시킬 것. 추측으로 고친 WiX 소스는 Windows VM에서 처음 열었을 때 실패하고, 그때는 원인과 증상이 멀리 떨어져 있다.

### [KH-033] Linux 작업 환경의 PowerShell 스크립트는 CI 첫 스텝의 AST 파서로 검증한다
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `scripts/ci-smoke-windows.ps1`, `scripts/vm-test/run-e2e.ps1`, `installer/build-msi.ps1`
- **태그**: `#tooling` `#vm-test`
- **상황 / 증상**: Linux 컨테이너에는 PowerShell이 없고(Linux용 `pwsh` 7.4 tarball은 libicu·invariant 조합에서 초기화에 실패했다), `.ps1` 구문 오류는 6분짜리 Windows CI의 마지막 스모크 단계에서야 드러난다. 그때는 빌드·테스트 시간을 이미 다 쓴 뒤다.
- **원인**: PowerShell 파서는 Windows(또는 pwsh)에서만 돌고, CI 워크플로 파일은 에이전트 토큰에 `workflows` 권한이 없어 수정할 수 없다(KH-021).
- **검증된 해결책**:
  - 에이전트 로컬에서는 괄호·따옴표·here-string 균형, `&&`/`||`/`??`/`?:`, 비ASCII 문자를 검사하는 경량 린트로 1차 확인한다(문자열·주석을 걷어낸 뒤 검사).
  - `scripts/ci-smoke-windows.ps1`의 **맨 앞**(빌드·서비스 기동 전)에서 `[System.Management.Automation.Language.Parser]::ParseFile()`로 `scripts/**`와 `installer/*.ps1`의 모든 스크립트를 AST 파싱하고, 오류가 있으면 즉시 FAIL + 줄 번호를 남긴다.
  - 같은 단계에서 `installer/*.wxs`를 `XmlDocument.Load()`로 well-formedness 검사를 한다. wix v4+가 설치된 러너에서만 실제 MSI 빌드까지 수행한다.
  - `sc.exe qfailure`의 동작 이름은 OS 언어에 따라 번역된다(한국어 "다시 시작"). 문자열 대신 **5000ms 숫자**만 확인하고, 실제 재시작은 서비스 프로세스를 강제 종료해 기능으로 입증한다.
- **재발 방지 주의사항**: 스크립트를 추가하면 `Invoke-StaticChecks`가 `scripts/`·`installer/` 하위 `*.ps1`을 자동으로 집는다. `.ps1`에 비ASCII를 넣지 말 것 — BOM 없는 UTF-8 `.ps1`은 PowerShell 5.1이 ANSI로 읽어 한글이 깨진다.

### [KH-034] 설치형(Session 0) 서비스와 파이프라인 E2E는 분리해서 검증한다
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `scripts/vm-test/run-e2e.ps1`, `installer/BlackWall.wxs`, `crates/blackwall-svc/src/service.rs`
- **태그**: `#vm-test` `#windows-api` `#tooling`
- **상황 / 증상**: MSI로 설치한 서비스는 SCM이 인자 없이 띄우므로 `%ProgramData%\BlackWall\Protected`를 감시하고 stdout 로그가 어디에도 남지 않는다. 그런데 `blackwall-sim`의 안전 가드는 `ProgramData` 구성 요소를 거부하므로(설치된 서비스의 감시 폴더를 공격할 수 없다) 한 번의 실행으로 "설치 검증"과 "동결·키 복원"을 모두 볼 수 없다.
- **원인**: Session 0 서비스는 대화형 세션이 없고, TDD의 "설치 후 무인 가동"과 "시뮬레이터로 동결 검증"은 서로 다른 감시 폴더를 요구한다. 실제 사용자 폴더를 서비스에 넘기는 배선은 아직 미구현이다.
- **검증된 해결책**(`run-e2e.ps1`의 A/C/D 구간 분리):
  - **A 설치**: `msiexec /i … /qn /norestart /l*v` → 서비스 등록·Running·`StartType=Automatic`·**`SessionId=0`**·이미지 경로(`%ProgramFiles%\BlackWall`)·`sc qfailure`의 5000ms·ProgramData 폴더 5종·`HKLM\SOFTWARE\BlackWall` 값·HKLM Run 값·ARP 항목·`Protected`에 카나리 4종 **실제 배포**(=서비스가 진짜 돎)·`Restart-Service`(부팅 프록시)·`Stop-Process` 강제 종료 후 SCM 자동 재시작·`-PreviousMsiPath`로 메이저 업그레이드 후 ARP 1건.
  - **C 런타임**: 설치 서비스를 먼저 정지(WFP 필터·격리 폴더 충돌 방지)한 뒤 `blackwall-svc --console --watch-dir C:\BlackWallSandbox`로 같은 바이너리를 띄워 동결·덤프·키 복원·디코이 시나리오 D·트레이 IPC(`--status`/`--print-menu`/`--print-dashboard`)·유휴 RAM을 검증.
  - **D 제거**: `msiexec /x` 후 서비스·바이너리·Run 값·ARP·`HKLM\SOFTWARE\BlackWall` 제거를 확인. 런타임 데이터(격리 덤프·디코이 사본)는 MSI 소유가 아니므로 지우지 않고 개수만 INFO로 남긴다.
  - **유휴 RAM**: 60초 대기 후 2초 간격 5회 샘플의 **최댓값**을 쓴다(최소값은 의미 없음). 디코이(`blackwall-wd-*`)는 서비스/트레이 25MB 예산 밖이므로 INFO로만 집계한다.
- **재발 방지 주의사항**: 설치형에서 "동결이 안 된다"는 보고가 오면 먼저 감시 폴더가 `Protected`라는 사실을 확인할 것. 설치만 검증하려면 `-SkipConsolePipeline`, 파이프라인만 검증하려면 `-MsiPath` 없이 실행한다.

### [KH-035] `Cargo.lock`을 `.gitignore`에 두면 CI가 어느 날 갑자기 깨진다
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `.gitignore`, `Cargo.lock`, `.github/workflows/windows-ci.yml`
- **태그**: `#tooling` `#rust`
- **상황 / 증상**: 2026-12-11 10:44Z 푸시(`7640bba`)에서 **두 잡이 동시에** 컴파일 실패했다. 오류는 `error[E0616]: field 'face' of struct 'PreParsedSubtables' is private` (`ab_glyph-0.2.32/src/ttfp.rs:160`). 코드는 변경 전과 동일했고 직전 `main` Run은 통과했었다.
- **원인**: `.gitignore`에 `Cargo.lock`이 있어 **CI에는 잠금 파일이 없었다**. Cargo가 매 실행마다 "Locking 490 packages to highest compatible versions"로 새로 해석하고, 그 사이 `owned_ttf_parser 0.25.2`가 공개되면서 `ab_glyph 0.2.32`(private 필드 접근)와 비호환이 되었다. 로컬 빌드는 우연히 0.25.1이 든 `Cargo.lock`을 쓰고 있어 통과했다 — 즉 로컬과 CI가 다른 그래프를 빌드하고 있었다.
- **검증된 해결책**:
  - 애플리케이션/바이너리 워크스페이스는 `Cargo.lock`을 **커밋한다**. `.gitignore`에서 제거하고(`git add -f` 불필요) 기존 `main` 커밋 후 `cargo metadata --locked`로 잠금 파일이 manifest와 일치하는지 확인한다.
  - 의존성 업데이트는 의도적으로 `cargo update -p <crate>` 후 Tier 1+Tier 2로 검증해 커밋한다. 잠금 파일은 "검증된 그래프"의 기록이다.
  - CI 워크플로에 `--locked`를 넣는 것이 이상적이지만, 워크플로 수정 권한이 없을 때도(KH-021) 잠금 파일이 추적되면 cargo가 함부로 재해석하지 않는다.
- **재발 방지 주의사항**: "어제까지 통과했는데 코드를 안 바꿨는데 깨졌다"면 의존성 재해석을 먼저 의심하라. 로컬과 CI가 같은 `Cargo.lock`을 쓰는지(`git ls-files Cargo.lock`) 확인하는 것이 첫 진단이다. GUI 스택(`eframe`→`ab_glyph`→`owned_ttf_parser`)처럼 얕은 추상화 사이의 private 필드 접근은 upstream patch 릴리스만으로도 깨진다.

### [KH-036] WFP 호스트 격리 직후의 파이프 재-arm 창은 3초 폴링으로 부족하다
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `scripts/ci-smoke-windows.ps1`, `crates/blackwall-svc/src/pipe_server.rs`, `crates/blackwall-svc/src/wfp.rs`
- **태그**: `#vm-test` `#tooling` `#wfp`
- **상황 / 증상**: 문서만 바꾼 커밋(Run `48770272430`, 바이너리는 직전 3회 Run과 동일)에서 `tray --action host-isolate`가 `accepted=true`·`host_isolate:ok`로 성공한 직후의 `tray --status`가 **연속 두 번 exit 3**(서비스 미도달)을 돌려주며 `status reports host_isolated=true`가 실패했다. 그 다음 교환(루프백 검사 이후)에서는 정상이었고, unisolate와 이후 status도 모두 PASS였다.
- **원인**: 서비스는 연결 1건당 요청 1개를 처리하고 다음 인스턴스를 서비스한다(KH-018). `host_isolate`는 WFP 레이어 4개(연결·수신·permit)를 순서대로 설치하며 응답하는데, 설치가 끝난 직후가 정확히 파이프 재-arm 창이다. 스모크의 폴링 창은 3초였고 `Invoke-Tray` 한 번이 exit 3에서 내부 재시도(3회, 15초 데드라인)를 돌기 때문에 실제로는 **두 번의 교환**밖에 시도되지 않았다.
- **검증된 해결책**:
  - 격리 성공 후 **700ms settle**을 주고, 폴링 창을 **10초**로 늘린다(같은 어서션 유지). 수정 후 Run `48771572848`에서 `tray --status (isolated): exit=0`·`PASS: status reports host_isolated=true`로 첫 교환에 통과했다.
  - "상태가 결국 반영된다"는 주장과 "상태가 즉시 반영된다"는 주장을 분리한다. 전자는 폴링으로 검증하고, 후자를 요구하려면 서비스 쪽에서 액션 완료 시점을 IPC로 알려야 한다.
- **재발 방지 주의사항**: 격리·해제처럼 WFP 필터를 대량으로 만지는 액션 직후의 IPC 검사는 **넉넉한 폴링 + settle**을 기본으로 두라. 3초짜리 창은 빠른 러너에서만 통과하는 테스트를 만든다.

### [KH-037] 이 작업 환경의 검증 경계 — Linux만 있다: CI가 빌드하고 VM이 마지막 한 걸음을 증명한다
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `docs/PROGRESS.md`, `docs/TDD.md`, `.github/workflows/windows-ci.yml`
- **태그**: `#tooling` `#vm-test` `#kernel`
- **상황 / 증상**: Phase 3는 커널 드라이버를 다루는데, 개발 에이전트의 작업 공간에는 Windows가 없다(중첩 Windows 11 VM도 없다). "빌드가 통과했다"와 "드라이버가 실제 Windows 11에서 로드되어 파일 쓰기를 막았다"는 전혀 다른 주장인데, 이 둘을 뭉개면 사용자는 검증되지 않은 커널 코드를 자기 PC에서 처음 만나게 된다.
- **원인**: 커널 드라이버 검증은 ① 컴파일(툴체인) ② 로드(테스트 서명 + 재부팅) ③ 동작(실제 I/O와 상호작용) ④ 서명(MS 파트너 센터)의 네 단계로 나뉘고, 이 환경은 ①만 직접 할 수 있다. ②~④는 물리/가상 Windows 호스트와 인증서가 필요하다.
- **검증된 해결책(이번 마일스톤에서 확정한 분업)**:
  - **에이전트가 하는 것**: Rust Tier 1(`fmt`/`clippy`/`test`, Windows 타깃 `cargo check`), 프로토콜 단위 테스트, PowerShell AST 검사, 그리고 **CI에서의 실제 드라이버 컴파일**(KH-038).
  - **GitHub Actions `windows-latest`**: `cargo test --workspace`, `clippy -D warnings`, `cargo build --release`, MSI 실제 빌드(WiX), 스모크(E2E), **`blackwall_flt.sys` 실제 컴파일**. 즉 "빌드·테스트·패키징"은 모두 CI가 증명한다.
  - **사용자의 Windows 11 VM이 하는 것**: `[PENDING_WINDOWS_HOST_VERIFY]` — `bcdedit /set testsigning on` → 재부팅 → `driver-verify.ps1`(설치·`fltmc load`·프리-라이트 차단·`taskkill` 차단·언로드) → Driver Verifier 스트레스 24시간 → MSI 설치 후 실제 재부팅 무인 가동 → 유휴 60초 RAM 실측.
  - 문서에는 이 분업을 **PROGRESS 상단 표 + `[PENDING_WINDOWS_HOST_VERIFY]` 목록**으로 항상 함께 적는다. CI Run URL은 "무엇이 증명되었는지"의 증거로 붙이고, "실기에서 로드됨"의 증거로 쓰지 않는다.
- **재발 방지 주의사항**: 커널 코드를 다루는 마일스톤에서는 ① 컴파일 성공 ② 로드 성공 ③ 동작 증명 ④ 서명을 **각각 다른 문장으로** 보고하라. 이 환경에서 ②~④를 "확인했다"고 쓰는 것은 거짓이다. 반대로 ①을 CI에서 실제로 돌리지 않고 "코드를 작성했다"로 끝내는 것도 피해야 한다(그래서 드라이버 빌드를 스모크 스크립트에 넣었다).

### [KH-038] `windows-latest`에는 standalone WDK가 없다 — WDK NuGet + SDK `shared`/`ucrt`로 커널 드라이버를 컴파일한다
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `driver/build-driver.ps1`, `scripts/ci-smoke-windows.ps1`, `driver/blackwall_flt/blackwall_flt.vcxproj`
- **태그**: `#kernel` `#tooling` `#vm-test`
- **상황 / 증상**: Phase 3 드라이버를 CI에서 컴파일하려 했으나 `windows-latest`(Windows Server 2025)에는 WDK가 없다. `%ProgramFiles(x86)%\Windows Kits\10\Include\<ver>\km\fltKernel.h`가 존재하지 않고(`km` 헤더 0개), 이미지 매니페스트에 "Windows Driver Kit Visual Studio Extension"이 보여도 그것은 VS의 DriverKit 워크로드일 뿐 `km` 트리를 설치하지 않는다. `Cargo` 워크스페이스 검사만으로는 드라이버 소스가 한 번도 컴파일되지 않는다.
- **원인**: GitHub는 2025년에 standalone WDK를 이미지에서 제거했고(`actions/runner-images` #13071), Microsoft의 권장 대체 경로는 **NuGet 패키지**(`Microsoft.Windows.WDK.x64`)다. 이 패키지는 `c/Include/<ver>/km`(헤더 642개, `crt` 포함)와 `c/Lib/<ver>/km/x64`(`fltMgr.lib`, `BufferOverflowK.lib`)만 담고 있고, `shared`/`ucrt` 헤더는 담고 있지 않다. 즉 `ntdef.h`·`guiddef.h`·`winnt.h`(→ `PROCESS_TERMINATE` 등)·`sal.h` 계열은 **설치된 Windows SDK**에서 와야 한다.
- **검증된 해결책**:
  1. `vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`로 VS 설치 경로를 찾고 `VC\Auxiliary\Build\vcvarsall.bat`를 호출한다(PATH에 `cl`/`link`를 넣는 유일하게 신뢰할 수 있는 방법).
  2. `km` 헤더는 (a) 설치된 WDK가 있으면 그것을, 없으면 (b) `api.nuget.org/v3-flatcontainer/microsoft.windows.wdk.x64/index.json`에서 **SDK의 `Include` 버전과 같은 major.minor.build**의 안정 버전을 골라 `.nupkg`(≈111MB)를 받아 `Expand-Archive`로 푼다. `shared`/`ucrt`는 설치된 SDK에서 가져온다(같은 버전대라야 ABI가 맞는다).
  3. 컴파일: `cl /c /W4 /GS- /Oi /O2 /D_WIN64 /DAMD64 /DNTDDI_VERSION=0x0A00000C /D_WIN32_WINNT=0x0A00 /D_KERNEL_MODE=1 /I<km> /I<shared> /I<ucrt> /Fo<obj>\ *.c`
     - `NTDDI_VERSION=0x0A00000C`(NTDDI_WIN10_VB)를 반드시 준다. `Wd1`/`ExAllocatePool2`/`FileRenameInformationEx` 같은 최신 선언이 이 가드 뒤에 있다.
     - `/GS-`로 스택 쿠키를 끄면 CRT 없이도 링크가 단순해진다.
  4. 링크: `link /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /MACHINE:X64 /NODEFAULTLIB /LIBPATH:<km\x64> ntoskrnl.lib fltMgr.lib BufferOverflowK.lib`
  5. 종료 코드로 파이프라인이 "여기서는 못 만든다"와 "깨졌다"를 구분하게 한다: `0` 성공, `3` 툴체인/헤더 없음(SKIP), `1` 컴파일 실패(FAIL). WiX 단계(KH-032)와 같은 규약이다.
- **재발 방지 주의사항**: ① 이 이미지에서 `msbuild <driver>.vcxproj`를 기대하지 말 것 — WDK VS 확장과 `km` 트리가 없으면 실패한다. `.vcxproj`는 WDK가 설치된 개발자 PC용으로 남겨 두고, CI는 `build-driver.ps1`(cl/link 직접 호출)을 쓴다. ② WDK NuGet의 `km`와 설치된 SDK의 `shared` 버전이 어긋나면 알 수 없는 구조체 크기 오류가 나므로 SDK 버전 접두사로 패키지를 고른다. ③ 드라이버 빌드는 네트워크(누겟)를 쓰므로 오프라인 러너에서는 SKIP으로 떨어져야 한다(절대 FAIL 아님).
- **정정(같은 날, CI 1회차가 드러낸 것)**:
  1. SDK 존재 확인은 `shared\winnt.h`가 아니라 **`shared\ntdef.h`**로 해야 한다. `winnt.h`는 `um`에만 있고 드라이버 include 경로에는 일부러 들어가지 않는다. `km\ntddk.h`가 `ntdef.h`·`ntstatus.h`를 include하므로 `shared`만 있으면 된다(`ucrt`는 있으면 추가, 없어도 됨).
  2. **`PROCESS_TERMINATE` 계열은 km 헤더에 없다**(`wdm.h`에는 `FILE_*`·`GENERIC_*`·`MAXIMUM_ALLOWED`만 있다). `um\winnt.h`를 끌어오면 커널 빌드가 오염되므로, `#ifndef PROCESS_TERMINATE … #define 0x0001` 식으로 문서화된 값을 드라이버에 두고 `#ifndef` 가드로 중복 정의만 피한다.
  3. **진행 메시지를 성공 스트림에 쓰면 함수 반환값이 오염된다**: `Write-Output`으로 진행 로그를 내보내면 `Install-WdkNuGet`의 반환값이 `("[driver] downloading https://…", "D:\…\c")` 배열이 되고, 이어지는 `Join-Path $wdkRoot "Include"`가 `Cannot find drive. A drive with the name '[driver] downloading https' does not exist`로 죽는다(3회차 CI). 진행 로그는 `Write-Host`(사람용) + 로그 파일(자식 프로세스 캡처용)로만 보내고, **성공 스트림에는 반환값만** 남긴다. 반대로 자식을 `& script`로 부르면 예외가 부모(스모크)까지 전파되어 그 실행 전체가 죽으므로, 자식은 `Start-Process powershell.exe -RedirectStandardOutput/-Error -Wait`로 띄워 종료 코드·로그로만 판정한다(KH-022 패턴).
  4. **PowerShell 5.1의 `Expand-Archive -Force`는 .NET Core 전용 오버로드를 부른다**: `Cannot find an overload for "ExtractToDirectory" and the argument count: "3"`(4회차 CI). .NET Framework에는 2인자 오버로드만 있으므로 `Add-Type -AssemblyName System.IO.Compression.FileSystem` + `[System.IO.Compression.ZipFile]::ExtractToDirectory($zip, $dir)`를 쓴다(대상 폴더는 미리 비워 둬야 한다).
  5. **`RTL_CONSTANT_STRING`은 초기화 전용이다**: `portName = RTL_CONSTANT_STRING(...)`처럼 대입에 쓰면 컴파일 오류다(초기자 리스트). 런타임에는 `RtlInitUnicodeString(&portName, L"...")`을 쓴다.
  6. **`wdm.h`에는 `PROCESS_TERMINATE` 같은 PROCESS_* 권한 비트가 없다**(2번 항목과 같은 이유).
  7. **`Start-Process -RedirectStandardOutput` 자식의 `WaitForExit(ms)`는 손자 프로세스가 파이프를 물면 끝나지 않는다**: 빌드 스크립트를 그렇게 띄웠더니 빌드는 `RESULT: PASS`로 끝났는데도(`blackwall_flt.sys` 20,480B 생성) 스모크가 25분 동안 멈춰 잡을 취소해야 했다(`cmd` → `cl`/`link`가 상속한 핸들 때문). 진행 로그를 호스트로 보내는 스크립트라면 **in-session(`& script`)으로 호출**하고 결과는 종료 코드와 파일로 판정하라. 스트림을 파일로 리디렉션하는 자식은 "출력이 끝나기를 기다리는" API와 함께 쓰지 않는다.

### [KH-039] FltMgr 통신 포트 프로토콜은 `C_ASSERT`로 레이아웃을 고정하고 `ReplyLength`의 의미를 확인한다
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `driver/blackwall_flt/blackwall_protocol.h`, `crates/blackwall-svc/src/flt_port.rs`
- **태그**: `#kernel` `#windows-api` `#rust`
- **상황 / 증상**: 커널과 유저모드가 같은 구조체를 각자 정의하면 필드 하나만 어긋나도 "조용히 다른 해석"이 된다(경로가 깨지거나 PID가 엉뚱해진다). 또 `FilterGetMessage`로 받은 버퍼의 **본문 길이를 어디서 얻는지**가 문서에 명확히 적혀 있지 않아, `ReplyLength`를 수신 길이로 오해하기 쉽다.
- **원인**: `FILTER_MESSAGE_HEADER.ReplyLength`는 "**기대되는 응답**의 길이(응답 헤더 포함)"이지 수신 메시지의 길이가 아니다. 수신 본문 길이는 API가 알려주지 않으므로, 프로토콜이 고정 크기여야 안전하게 파싱할 수 있다. 또한 커널의 `ReplyBuffer`는 `FILTER_REPLY_HEADER` + 데이터를 **하나의 연속 구조체**로 두고 `ReplyLength = sizeof(구조체)`(패딩 포함)로 넘겨야 `STATUS_BUFFER_OVERFLOW`가 나지 않는다.
- **검증된 해결책**:
  - 모든 메시지를 **고정 크기**로 정의하고 각 필드 오프셋을 주석 표로 못박는다: `BW_EVENT`=560B(헤더 40B + `WCHAR[260]`), `BW_VERDICT`=16B, `BW_POLICY`=344B(24 + 4×32×2 + 16×4), `BW_POLICY_ACK`=24B.
  - C 쪽은 `C_ASSERT(sizeof(BW_EVENT) == 560)`과 `C_ASSERT(FIELD_OFFSET(...) == n)`으로 **컴파일 타임에** 레이아웃을 고정한다. Rust 쪽은 같은 상수를 `layout_constants_match_the_c_header` 테스트로 고정하고, 테스트에서 **드라이버가 만들 바이트를 손으로 조립**해 디코더에 넣는다(자기 인코더와만 왕복하면 레이아웃 오류를 못 잡는다).
  - 메시지마다 `Size`와 `ProtocolVersion`을 첫 두 필드로 두고, 디코더는 **읽기 전에** 둘을 검사한다(`BadSize`/`BadVersion`). 길이 필드(`PathChars`)는 상한(`260`)을 넘으면 거부한다.
  - 커널→유저 이벤트는 `FltSendMessage(... , replyBuffer=&packet, replyLength=sizeof(packet), timeout)`로 보내고, 수신한 `replyLength >= offsetof(Verdict)+16`, `DecisionId` 일치, `Version` 일치를 모두 확인한 뒤에만 verdict를 채택한다. 하나라도 어긋나면 데코이 수정은 **차단**으로 처리하고 카운터만 올린다.
  - 유저→커널 설정은 `FilterSendMessage`의 **출력 버퍼가 곧 응답**이다(`MessageNotifyCallback`의 `OutputBuffer`/`ReturnOutputBufferLength`). 별도의 응답 API가 필요 없다.
- **재발 방지 주의사항**: 프로토콜을 바꿀 때는 ① `BW_PROTOCOL_VERSION` ② C_ASSERT ③ Rust 상수 테스트 ④ 드라이버/서비스 양쪽 로그의 버전 필드를 **한 커밋에서** 바꾼다. `FilterGetMessage` 버퍼는 반드시 정렬된 구조체(`#[repr(C)]` 헤더 + 본문)로 잡고, 매 호출 전에 0으로 초기화해 이전 메시지의 잔여 바이트를 읽지 않게 한다.

### [KH-040] 미니필터 콜백의 IRQL/paged/풀 규칙과 타임아웃 폴백은 데코이에만 fail-closed
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `driver/blackwall_flt/blackwall_comm.c`, `driver/blackwall_flt/blackwall_flt.c`
- **태그**: `#kernel` `#security` `#performance`
- **상황 / 증상**: "프리-라이트 차단"은 유저모드 응답을 기다려야 하는데, 그 대기가 파일 시스템 스택 안에서 일어난다. 잘못하면 ① IRQL 위반으로 BSOD ② 서비스가 멈췄을 때 모든 I/O가 멈추는 교착 ③ 페이지 폴트로 인한 자기 잠금이 생긴다.
- **원인**: `FltSendMessage`는 `IRQL <= APC_LEVEL`에서만 호출 가능하고 응답을 기다리는 동안 스레드를 블록한다. 콜백은 항상 PASSIVE라고 보장되지 않으며, 필터링 중인 볼륨의 페이지를 폴트하면 그 자체가 교착이다.
- **검증된 해결책**:
  - **PASSIVE 확인 후에만 대기**: `KeGetCurrentIrql() != PASSIVE_LEVEL`이면 이벤트를 보내지 않고 카운터(`IrqlSkips`)만 올리고 I/O를 통과시킨다. 추측으로 BSOD를 만들지 않는다.
  - **코드/데이터 배치**: `DriverEntry`/`Unload`/통신 콜백은 `PAGED_CODE()` + `#pragma alloc_text(PAGE/INIT)`, 파일 pre/post 콜백과 그들이 부르는 함수는 **비페이징**. 정책 구조체와 메시지는 `ExAllocatePool2(POOL_FLAG_NON_PAGED, ...)`.
  - **공유 상태**: 정책은 `KSPIN_LOCK` 하나로, 클라이언트 포트 포인터는 `InterlockedCompareExchangePointer`, 카운터는 `InterlockedIncrement`로만 만진다. post-op(≤ DISPATCH)은 카운터만 만진다.
  - **폴백 정책을 데이터로 결정**: 서비스가 연결되지 않았으면 정책 자체가 없으므로 즉시 통과(설치되지 않은 것과 동일). 연결됐는데 응답이 없으면(`STATUS_TIMEOUT`) **데코이 수정만 차단**하고 카운터를 올린다. 데코이는 정상 프로그램이 절대 건드리지 않는 파일(`bw_canary_` 토큰)이므로 fail-closed의 오탐 비용이 0에 가깝고, 서비스가 멈춘 순간이 랜섬웨어의 창이 되지 않는다.
  - **포트는 1개 연결만**: `FltCreateCommunicationPort(..., MaxConnections=1)` + `InterlockedCompareExchangePointer`로 두 번째 서비스를 거부한다. 포트 보안 서술자는 `FltBuildDefaultSecurityDescriptor(FLT_PORT_ALL_ACCESS)`로 SYSTEM/Administrators만 허용한다.
  - **연결 해제 시 정책 무효화**: 서비스가 사라지면 `Enforce=0`으로 되돌린다(유저모드가 없는데 커널이 판단하지 않는다).
  - **언로드 순서**: `ObUnRegisterCallbacks` → 통신 포트 닫기 → `FltUnregisterFilter` → 정책 해제. 역순이면 콜백이 해제된 상태를 만질 수 있다.
- **재발 방지 주의사항**: "유저모드 대기"가 들어간 커널 경로는 항상 ① IRQL ② 타임아웃 ③ 서비스 부재 ④ 서비스 폭주(응답 지연) 네 경우를 각각 상수로 남겨라. 대기 시간은 임의로 늘리지 말고 정책 값(기본 500ms, 50~5000ms 클램프)으로만 바꾼다.

### [KH-041] `ObRegisterCallbacks`로 서비스를 지킨다 — 단 SCM은 예외이고 데코이는 보호하지 않는다
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `driver/blackwall_flt/blackwall_selfprotect.c`, `crates/blackwall-svc/src/flt_port.rs`
- **태그**: `#kernel` `#security`
- **상황 / 증상**: TDD 6.4는 "`taskkill /F`로 서비스를 죽이지 못하게" 요구한다. 그런데 핸들 권한을 무조건 깎으면 ① SCM(`services.exe`)이 서비스를 멈출 수 없어 MSI 제거·재시작이 깨지고 ② 테스트 하네스가 콘솔 서비스를 정리하지 못하며 ③ 데코이를 보호하면 `KilledProcessCanary` 시나리오 D가 영원히 발동하지 않는다.
- **원인**: `ObRegisterCallbacks`의 pre-op은 **모든** 핸들 생성/복제를 본다. 대상뿐 아니라 **요청자**와 **운영 경로**까지 고려하지 않으면 제품이 스스로를 잠근다. 덧붙여 보호 대상 PID를 커널에 하드코딩하면 서비스가 재시작될 때 낡은 PID가 남는다.
- **검증된 해결책**:
  - **보호 대상은 정책에서 온다**: 서비스가 `BW_POLICY.ProtectedPids`에 자기 PID를 넣어 보낸다(`PolicyRequest::for_service`). 재시작하면 새 PID로 다시 설정되고, 연결이 끊기면 목록이 비워져 보호도 사라진다(제품이 스스로를 영구히 잠그지 않는다).
  - **예외 3종**: ① 대상 == 요청자(자기 자신) ② 요청자 이미지가 `services.exe`(SCM) ③ 대상이 System(PID 4). ②는 `PsGetProcessImageFileName`(헤더에 없어 `extern` 선언; ntoskrnl이 오래전부터 export)으로 **할당 없이** 비교한다.
  - **깎는 권한**: `PROCESS_TERMINATE | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_SUSPEND_RESUME | PROCESS_CREATE_THREAD | PROCESS_SET_INFORMATION | PROCESS_SET_QUOTA`.
  - **제네릭 별칭 처리**: `MAXIMUM_ALLOWED`/`GENERIC_ALL`/`GENERIC_WRITE`/`GENERIC_READ`/`GENERIC_EXECUTE`는 나중에 구체 권한으로 매핑되므로, 해당 비트를 지우고 `PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | READ_CONTROL`만 남긴다. 이걸 빼먹으면 `PROCESS_ALL_ACCESS` 요청이 그대로 통과해 보호가 무력화된다.
  - **데코이는 보호하지 않는다**: 데코이의 죽음이 신호이므로, 보호하면 탐지가 사라진다.
  - **등록 실패는 치명적이지 않다**: `ObRegisterCallbacks`가 실패해도 파일 필터는 계속 동작하고, `BW_POLICY_ACK.Flags`의 `BW_ACK_FLAG_SELF_PROTECTED` 비트로 서비스에 알린다(서비스 로그에 `self_protected=false`).
  - 등록 Version은 **`OB_FLT_REGISTRATION_VERSION`**(= `OB_FLT_REGISTRATION_VERSION_0100`, `0x0100`)이다. `wdm.h`가 정의하고, Microsoft Learn의 `OB_CALLBACK_REGISTRATION` 문서도 이 값을 쓰라고 하며, WDK의 `general/obcallback` 샘플도 그대로 쓴다. **0은 지원 값이 아니다** — `ObRegisterCallbacks`는 그 밖의 값을 `STATUS_INVALID_PARAMETER(0xC000000D)`로 거절한다. 2026-12-11에 이 자리에 "헤더에 그 상수가 없으니 `#ifndef` 폴백으로 0을 정의한다(유일한 지원 값)"이라고 적은 것은 **틀린 기록**이고, 그 폴백이 VM 실측(이슈 #12)에서 자기 보호를 통째로 껐다 → `KH-181`.
- **재발 방지 주의사항**: 핸들 보호를 넣은 뒤에는 반드시 `sc stop`(성공해야 함)·`sc start`·MSI 제거·`taskkill /F`(실패해야 함)를 **한 세트로** 검증하라. `PsGetProcessImageFileName`은 문서화되지 않은 export이므로, 다른 방법(SID/토큰 검사)으로 대체 가능한지 여지를 남겨 두고 예외 판단은 한 함수에 모아 둔다.

### [KH-042] 프리-라이트 차단의 본체는 `IRP_MJ_CREATE` 게이트다 — WRITE와 SET_INFORMATION은 보조이다
- **작성일**: 2026-12-11
- **관련 크레이트/파일**: `driver/blackwall_flt/blackwall_flt.c`
- **태그**: `#kernel` `#security` `#windows-api`
- **상황 / 증상**: "`IRP_MJ_WRITE` 프리-오퍼레이션에서 막으면 첫 쓰기도 막을 수 있다"는 기대와 달리, ① 쓰기 경로는 볼륨당 초당 수천 건이라 매번 정규화 이름 조회를 하면 성능 예산이 날아가고 ② `FILE_OBJECT->FileName`이 비어 있는 경우(이름 없이 연 핸들)에는 어떤 파일인지조차 알 수 없고 ③ 랜섬웨어의 첫 동작은 대개 **truncate를 포함한 쓰기 가능 오픈**(`CreateFile(GENERIC_WRITE)` → `SetEndOfFile`)이다.
- **원인**: 파일 시스템의 쓰기 IRP에는 이름이 보장되지 않는다(이름은 `FILE_OBJECT`에 붙어 있고, 상대/ID 기반 오픈에서는 비어 있다). 반면 **쓰기 권한을 요청하는 create**는 공격의 시작점이고 빈도도 훨씬 낮으며, 여기서 거부하면 이후 어떤 쓰기도 일어날 수 없다.
- **검증된 해결책**:
  - **게이트는 CREATE**: `DesiredAccess & (FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_EA|FILE_WRITE_ATTRIBUTES|DELETE|WRITE_DAC|WRITE_OWNER|FILE_DELETE_CHILD|GENERIC_WRITE|GENERIC_ALL|MAXIMUM_ALLOWED)`이고 이름이 패턴과 맞으면 서비스에 verdict를 묻고 `STATUS_ACCESS_DENIED`로 완료한다(`FLT_PREOP_COMPLETE`).
  - **저비용 1차 필터**: `FILE_OBJECT->FileName`(이미 메모리에 있는 이름)에 대해 대소문자 무시 부분 문자열 검사를 한다. 파일명 부분만 보고, 첫 글자 프리필터로 대부분의 위치를 한 번에 탈락시킨다. 여기서 걸리지 않으면 `FltGetFileNameInformation`을 **호출하지 않는다**.
  - **빈 이름 처리**: CREATE는 정규화 이름 조회(느린 경로)로 넘어가고, WRITE/SET_INFORMATION은 건너뛰며 `NamelessWrites` 카운터를 올린다(핫 패스에 정규화 조회를 넣지 않는다). 이 한계는 README/PROGRESS에 명시한다.
  - **SET_INFORMATION**: `FileRenameInformation`/`FileRenameInformationEx`는 rename, `FileDispositionInformation`/`FileDispositionInformationEx`는 delete로 매핑한다. 데코이를 `.locked`로 바꾸는 공격이 여기서 막힌다.
  - **paging I/O 제외**: `FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO`로 메모리 관리자가 쓰는 페이지 I/O는 보지 않는다(프로세스 핸들이 아니고, 보면 시스템 전체 지연만 늘어난다).
  - **post-op은 검증된 호출에만**: pre-op이 `FLT_PREOP_SUCCESS_WITH_CALLBACK`을 돌려준 경우(=실제로 verdict를 물어 통과시킨 데코이 작업)에만 post-op이 돌아 최종 상태를 기록한다. 일반 I/O에는 추가 비용이 0이다.
  - **파일명 매칭은 파일명 부분만**: `!00_bw_canary_01.docx.locked`도 매칭되어야 하므로 접미사 비교가 아니라 부분 문자열 비교를 쓴다.
- **재발 방지 주의사항**: 커널 필터의 성능은 "핫 패스에 무엇을 넣지 않았는가"로 결정된다. 이름 조회·할당·로그·DB 접근은 **패턴이 이미 매칭된 뒤**에만. 새 오퍼레이션을 추가할 때는 그 오퍼레이션이 초당 몇 건인지 먼저 생각하고, 빈 `FILE_OBJECT->FileName` 케이스를 항상 상정하라.

### [KH-043] `ObRegisterCallbacks`에 스레드 콜백을 더하면 — 열린 것을 거절하는 게 아니라 권한을 깎는다
- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `driver/blackwall_flt/blackwall_selfprotect.c`, `blackwall_protocol.h`, `crates/blackwall-svc/src/flt_port.rs`
- **태그**: `#kernel` `#security` `#windows-api`
- **상황 / 증상**: Phase 3 Milestone 1은 `PsProcessType` 하나만 등록해 `taskkill /F`는 막았지만, 그 프로세스의 **스레드** 핸들로는 여전히 `TerminateThread`·`SuspendThread`·`SetThreadContext`·`SetThreadToken`이 가능했다. 프로세스를 죽이지 않고 스레드만 멈추면 프로세스는 살아 있고 SCM 재시작 정책도 발동하지 않으므로, 서비스는 "가동 중"인데 감시는 멈춘 상태가 된다.
- **원인**: 두 가지가 섞여 있었다. ① 핸들 보호는 오브젝트 타입별로 등록해야 한다(`OB_OPERATION_REGISTRATION.ObjectType`이 하나의 타입만 가리킨다). ② `ObRegisterCallbacks`의 pre-op은 "핸들 열기를 거절"하는 API가 아니라 **`DesiredAccess`를 깎는** API다. 그래서 `OpenThread(THREAD_SUSPEND_RESUME)`는 그대로 성공하고, 뒤따르는 `SuspendThread`가 `ERROR_ACCESS_DENIED(5)`로 실패한다. 이 차이를 모르면 "OpenThread가 성공했으니 보호가 안 걸렸다"고 오판한다.
- **검증된 해결책**:
  - `operations[2]`에 `PsThreadType`을 추가하고 `OperationRegistrationCount = 2`로 등록한다. `ObRegisterCallbacks`는 **전부 아니면 전무**이므로 하나의 handle로 두 콜백이 함께 살거나 함께 죽는다 → ack 플래그(`BW_ACK_FLAG_THREAD_PROTECTED 0x8`)도 이 성공 하나로 판단한다.
  - 대상 스레드의 소유 프로세스는 `IoThreadToProcess(PETHREAD)`로 얻어(할당 없음) 기존 보호 PID 목록(`BwPolicyIsProtectedPid`)과 대조한다. 서비스가 재시작하면 새 PID가 정책으로 오므로 커널에 PID를 하드코딩하지 않는다.
  - 깎는 스레드 권한: `THREAD_TERMINATE | THREAD_SUSPEND_RESUME | THREAD_SET_CONTEXT | THREAD_SET_INFORMATION | THREAD_SET_THREAD_TOKEN`, 남기는 권한: `THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | READ_CONTROL`. 제네릭 별칭(`MAXIMUM_ALLOWED`/`GENERIC_*`)은 프로세스와 동일하게 처리하되 **남기는 권한 집합이 다르므로** `BwReduceAccess(DesiredAccess, Stripped, Surviving)`로 일반화했다.
  - 예외는 프로세스와 같은 3종(자기 자신·`services.exe`·System). 특히 서비스가 자기 스레드를 조작하는 경로(스레드 풀 정리, 종료)를 막으면 제품이 스스로 멈춘다.
  - `THREAD_*` 비트도 `wdm.h`에 없다 — `PROCESS_*`와 같이 `#ifndef` 폴백으로 문서화된 값을 드라이버에 둔다(`um\winnt.h`를 끌어오면 커널 빌드가 오염된다, KH-038).
- **재발 방지 주의사항**: 커널 쪽 보호를 검증할 때는 "핸들이 열렸는가"가 아니라 **"그 핸들로 위험한 동작이 성공하는가"**를 본다(`taskkill`은 실패, `sc stop`은 성공, `SuspendThread`는 5). 새 오브젝트 타입(토큰·디버그)을 추가할 때도 등록 개수·ack 플래그·예외 3종을 같은 커밋에서 함께 늘려라.

### [KH-044] 드라이버 테스트 서명 파이프라인 — signtool 위치, 체인 불신 판정, catalog는 '있으면 좋다'
- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `driver/sign-driver.ps1`, `scripts/ci-smoke-windows.ps1`, `driver/blackwall_flt/blackwall_flt.inf`
- **태그**: `#kernel` `#tooling` `#security`
- **상황 / 증상**: 서명 없이는 어떤 드라이버도 로드되지 않는데(DSE 활성 환경은 WHQL/Attestation, `testsigning on` 환경도 테스트 서명 필요), 이 저장소에는 인증서도 서명 단계도 없었다. CI에서 "서명까지 실제로 되는가"를 증명해야 하는데 서명 도구 위치·인증서 신뢰·검증 결과 해석이 모두 플랫폼마다 달랐다.
- **원인**: ① `signtool.exe`는 **Windows SDK**(`Windows Kits\10\bin\<ver>\x64`)에 있고 WDK NuGet 패키지에는 없다. `inf2cat.exe`는 WDK/SDK의 `bin\<ver>\x86`에 있고 `windows-latest`에는 standalone WDK가 없으므로(KH-038) 대개 **없다**. ② 자체 서명 인증서는 체인이 신뢰 루트에 없으므로 `signtool verify /pa`가 실패한다(서명이 틀린 게 아니다). ③ `signtool verify`의 종료 코드만 보면 "테스트 인증서라 실패"와 "서명이 깨졌다"를 구분할 수 없다.
- **검증된 해결책**:
  - 서명 인증서를 3가지 경로로 받는다: `-PfxPath`(+`-PfxPassword`, `Import-PfxCertificate`로 CurrentUser\My에 임시 import 후 기본적으로 제거), `-CertThumbprint`(이미 설치된 인증서, `LocalMachine\My`면 `/sm`), 없으면 `New-SelfSignedCertificate -Type CodeSigningCert`로 테스트 인증서 생성.
  - 테스트 인증서는 `LocalMachine\Root` + `LocalMachine\TrustedPublisher`에 넣어야 `signtool verify /pa`가 체인을 만든다(관리자 토큰 필요; 실패해도 서명 자체는 유효하므로 SKIP이 아니라 경고로 처리).
  - 서명: `signtool sign /fd sha256 /sha1 <thumb> [/sm] /d "<desc>" [/tr <url> /td sha256] <file>`. 타임스탬프는 기본 **없음**(오프라인 러너가 실패하지 않게), 릴리스에서만 `-TimestampUrl`.
  - 검증은 두 겹: `signtool verify /pa /v`가 0이면 끝, 실패하면 `Get-AuthenticodeSignature`로 ① 서명자 thumbprint가 우리 인증서인지 ② `Status`가 `Valid`/`UntrustedRoot`/`NotTrusted`/`UnknownError` 중 무엇인지 본다. **thumbprint 불일치·`HashMismatch`·`NotSigned`만 실패**로 판정하고, 체인 불신은 PASS+경고로 남긴다.
  - catalog는 `inf2cat /driver:<dir> /os:10_X64`가 있을 때만 만들고(없으면 `-RequireCatalog`를 주지 않는 한 경고), 실패해도 `.sys` 임베디드 서명 검증은 계속한다. `.cat`은 PE 이미지가 아니라 `Get-AuthenticodeSignature`가 읽지 못하므로 catalog의 `verify /pa` 실패는 체인 경고로 처리한다.
  - CI 규약: `signtool.exe`가 없으면 종료 코드 **3(SKIP)**, 서명·검증 실패는 **1(FAIL)**. 빌드 스크립트와 같은 0/3/1 규약을 지켜 "여기서는 못 한다"와 "깨졌다"를 구분한다.
- **재발 방지 주의사항**: 서명은 **파일을 바꾼다**(해시가 달라진다, 크기가 커진다). 그래서 ① MSI 패키징은 반드시 서명 **뒤**에 하고 ② 아티팩트로 내보내는 `.sys`도 서명본이어야 하며 ③ `sign.log`에 before/after SHA-256과 서명자 thumbprint를 남겨라. `.pfx`·`.pvk`·`.cat`은 `.gitignore`에 이미 있다 — 인증서를 저장소에 넣지 말 것.

### [KH-045] WiX에 '파일 존재 조건부 포함'을 넣는 방법 — 전처리기는 파일 존재를 모른다, 빌드 스크립트가 정한다
- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `installer/BlackWall.wxs`, `installer/build-msi.ps1`, `scripts/ci-smoke-windows.ps1`
- **태그**: `#tooling` `#vm-test`
- **상황 / 증상**: 드라이버를 MSI에 넣으려면 `<File Source="$(var.DriverDir)\blackwall_flt.sys">`가 필요한데, 드라이버를 컴파일하지 못한 러너(오프라인, C++ 툴셋 없음)에서는 그 파일이 없어 **MSI 빌드 자체가 실패**한다. 그렇다고 드라이버를 항상 요구하면 Phase 2에서 통과하던 CI가 깨진다.
- **원인**: WiX 전처리기(`<?ifdef?>`)는 **변수의 정의 여부**만 알지 파일 시스템을 보지 못한다. 또 전처리 결과로 `<Fragment>`나 `<ComponentGroup>`이 비면 컴파일 오류가 될 수 있어, 조건을 잘못 감싸면 "드라이버가 있을 때만"이 아니라 "항상 깨지는" authoring이 된다.
- **검증된 해결책**:
  - 조건의 근거를 **빌드 스크립트**가 만든다: `blackwall_flt.sys`/`.inf`가 실제로 있으면 `-d DriverDir=<dir>`, `.cat`이 있으면 `-d DriverCat=<file>`을 넘기고, 없으면 아무것도 넘기지 않는다(`invoke wix build` 인자 배열에 조건부로 추가).
  - `.wxs`에서는 `<?ifdef DriverDir?>`로 `<ComponentGroup Id="DriverComponents">`와 `<Feature>`의 `<ComponentGroupRef>`를 각각 감싼다. `ComponentGroup`은 `Fragment`가 아니라 `<Package>` 바로 아래에 두면, 조건이 꺼졌을 때 `Fragment`가 비어 컴파일 오류가 나는 문제를 피할 수 있다.
  - 드라이버 폴더(`DriverFolder`)는 `<StandardDirectory>` 안에 **무조건** 선언한다(컴포넌트가 없으면 폴더도 만들어지지 않으므로 무해). 이렇게 해야 파일 참조(`Directory="DriverFolder"`)와 조건부 컴포넌트가 한쪽에만 존재하는 모순이 없다.
  - 폴더 컴포넌트는 `CreateFolder` + `RemoveFolder On="uninstall"` + 키패스 `HKLM\SOFTWARE\BlackWall\DriverDir`로 두어, E2E가 "MSI가 폴더를 만들었다"를 레지스트리로 확인할 수 있게 한다.
  - authoring은 여전히 **스키마 검증**을 먼저 통과시킨다(KH-032, `/workspace/.wixschema/validate.py`). `<?ifdef?>`는 XML 처리 명령(PI)이라 well-formedness와 XSD 검증을 모두 통과한다.
- **재발 방지 주의사항**: "환경에 따라 달라지는 산출물"은 `.wxs`가 스스로 판단하게 만들지 말고, **빌드 스크립트가 `-d` 변수로 사실을 알려주게** 하라. 그리고 MSI에 무엇이 들어갔는지 로그 한 줄(`driver staged in the MSI: True/False`)로 남겨, 설치 결과와 대조할 수 있게 하라.

### [KH-046] 복구 E2E는 실제 암호문으로만 증명된다 — 시뮬레이터의 payload는 암호화가 아니다

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `crates/blackwall-core/src/recover.rs`, `crates/blackwall-sim/src/scenario.rs`, `scripts/ci-smoke-windows.ps1`
- **태그**: `#security` `#vm-test` `#rust`
- **상황 / 증상**: "추출 키 기반 파일 복구 어시스턴트"의 E2E를 만들려고 `blackwall-sim`을 확인했더니, 시뮬레이터가 쓰는 `.locked` 트윈은 **암호문이 아니라 xorshift 의사난수 12 KiB**였다. 즉 어떤 키로도 복호되지 않는다. 그 상태에서 "복구 성공"을 주장하면 그건 측정이 아니라 연출이다.
- **원인**: Phase 1의 시뮬레이터 목적은 "고엔트로피 쓰기 → 탐지 → 동결 → 덤프에서 키 회수"였고, 파일 내용은 탐지 신호(엔트로피·크기 변화)만 만들면 충분했다. 복구 단계가 생기면서 "덤프의 키"와 "파일의 암호"가 이어져야 할 필요가 처음 생겼다.
- **검증된 해결책**:
  - 암호 형식을 `blackwall-core::recover`의 `BWLK` 컨테이너로 고정했다: `magic(4) + version + variant + mode + flags + IV(16) + plaintext_len(8) + plaintext_sha256(32)` = 헤더 64 B. 헤더에 **평문 SHA-256**이 있어 "이 키가 맞는다"가 확률이 아니라 증명이 된다(틀린 키는 `HashMismatch`/`InvalidPadding`).
  - 시뮬레이터는 `.locked`를 이 컨테이너로 쓰고, **암호화하는 평문은 `canary::generate_content(spec)`**(서비스가 배포하는 것과 같은 결정적 바이트)로 한다. 그래서 기대 해시를 **공격 전에** `blackwall_sim_scenario.json`의 `recovery_targets[]`에 적을 수 있고, 프로세스가 공격 도중 동결되어도 기대값이 남는다.
  - 스모크는 `--recover --dry-run --json`(쓰기 0) → `--recover --recover-output … --json` → `Get-FileHash` 비교로 "평문과 바이트 동일"을 확인한다.
  - **함정**: 시뮬레이터가 동결되면 공격 도중에 멈출 수 있다. 그래서 `.locked` 트윈을 **데코이 덮어쓰기보다 먼저** 쓴다(동결 시점과 무관하게 최소 1개는 디스크에 존재). 스모크도 기대 목록 전체가 아니라 **실제로 존재하는 트윈**만 검사한다(`present=…`).
- **재발 방지 주의사항**: "복구했다"를 테스트로 주장하려면 ① 암호 형식이 명세되어 있고 ② 기대 평문의 해시를 사전에 알 수 있어야 한다. 랜덤 payload에 "복원 성공" 로그를 붙이는 것은 KH-037이 금지하는 종류의 거짓 보고다. 새 암호 형식을 추가하면 `ENCRYPTED_SUFFIXES`와 `recovery_targets`를 **같은 커밋에서** 늘려라.

### [KH-047] 진짜 TLS는 `ring` 대신 WinHTTP로 얻는다 — 크로스체크는 C 컴파일러를 금지해 검증한다

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `crates/blackwall-intel/src/transport.rs`, `crates/blackwall-svc/src/intel.rs`, `crates/blackwall-svc/src/main.rs`
- **태그**: `#tooling` `#rust` `#updater`
- **상황 / 증상**: TDD는 `reqwest(rustls)`를 요구하지만, 이 저장소의 `linux-cross-check`는 우분투에서 **MSVC C 컴파일러 없이** `cargo check --target x86_64-pc-windows-msvc`를 돌린다. `rustls`는 `ring`(C/asm)을 끌고 오므로 그 잡이 원천적으로 깨진다(KH-024). 그렇다고 TLS를 계속 미루면 "실제 전송"이 영원히 없다.
- **원인**: TLS 스택 선택은 보안 취향이 아니라 **빌드 그래프 제약**이다. `cargo check --target`은 링크를 하지 않지만 의존성 build script는 타깃용으로 실행한다.
- **검증된 해결책**:
  - **Windows: `winhttp.dll` FFI**(`windows` crate의 `Win32_Networking_WinHttp`, Schannel·시스템 인증서 저장소 사용). C 의존성 0, `Cargo.lock` 변화 0. 흐름은 `WinHttpOpen(ACCESS_TYPE_DEFAULT_PROXY) → SetTimeouts → Connect → OpenRequest(WINHTTP_FLAG_SECURE) → AddRequestHeaders → SendRequest → ReceiveResponse → QueryHeaders(status) → ReadData 루프`.
  - **상태 코드**: `WinHttpQueryHeaders(WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, PCWSTR::null(), …)`로 u32를 받는다. `WINHTTP_QUERY_CUSTOM` + 헤더 이름으로 `ETag`를 읽는다(버퍼는 256 u16이면 충분; `ERROR_INSUFFICIENT_BUFFER`는 `None` 처리).
  - **헤더 주입 방지**: `If-None-Match`/`Auth-Key`/`Content-Type` 값에서 CR·LF·제어문자를 제거하고 1024자로 자른다(서버가 준 ETag도 신뢰하지 않는다).
  - **재시도는 전송 계층에만**: `RetryingTransport<T>`가 `IntelError::Transport`만 재시도한다(HTTP 404/500은 서버의 **답**이므로 재시도하지 않는다). 백오프는 250ms×2^n, 상한 2초, 시도 상한 기본 3회. 카운터(`attempts`/`retries`/`failures`/`last_error`)를 `TransportStats`로 노출해 "오프라인"이 로그에 남게 했다.
  - **검증 방법**: `CC_x86_64_pc_windows_msvc=/bin/false`로 두고 `cargo check --workspace --target x86_64-pc-windows-msvc`를 돌린다. 이 환경에서 통과하면 **msvc 타깃용 C 컴파일이 0건**임이 증명된다(CI의 조건과 동등). 로컬 호스트 링커는 `zigcc-target`으로 남겨 두어야 build script가 링크된다.
  - Linux에서는 `TlsHttpTransport`가 `IntelError::Transport("Windows-only …")`를 돌려준다. 테스트/CI는 `MockTransport`·`FsTransport`를 쓰고, "네트워크 없음" 경로 자체를 단위 테스트(`--sync-feed-only` → `status=offline`, exit 0)로 고정했다.
- **재발 방지 주의사항**: 새 HTTP 클라이언트를 논할 때 ① 어떤 C/asm이 딸려오는지 ② `cargo check --target …msvc`가 C 컴파일러 없이 통과하는지 ③ 본문 상한(32 MB)과 타임아웃이 있는지를 먼저 확인하라. `TlsHttpTransport`를 Linux에서 "되는 척"하게 만들지 말 것 — 불가능을 불가능이라고 말하는 것이 제품 신뢰의 일부다.

### [KH-048] doctor는 없는 선택 기능을 FAIL로 만들지 않는다 — 환경을 주입해 Linux에서 전부 테스트한다

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `crates/blackwall-svc/src/doctor.rs`, `crates/blackwall-intel/src/db.rs`, `crates/blackwall-svc/src/flt_port.rs`, `crates/blackwall-svc/src/authz.rs`
- **태그**: `#tooling` `#security` `#rust`
- **상황 / 증상**: "7개 항목 자가진단"은 대부분 Windows 전용 자원(커널 포트, ETW 권한, ProgramData ACL, Program Files 드라이버)을 본다. 그런데 이 환경에는 Windows가 없어서, `#[cfg(windows)]`로만 작성하면 **CI가 한 줄도 실행하지 않는 코드**가 되고, 반대로 전부 FAIL로 두면 드라이버 없는 정상 설치가 "고장"으로 보인다.
- **원인**: 자가진단의 판정 기준은 "고장"이 아니라 **"보호가 원래대로 동작하는가"**다. 커널 미니필터·폰트·드라이버 스테이징은 없어도 유저모드 보호가 계속 도는 선택 요소이므로 `WARN`이 맞고, 손상된 DB/설정 파일과 쓸 수 없는 데이터 폴더만 `FAIL`이다.
- **검증된 해결책**:
  - 모든 체크가 `&DoctorEnv`(플랫폼, 승격 여부, data/intel/allowlist/registry/fonts/driver/watch 경로, repair 여부)만 받게 하고, `DoctorEnv::from_cli`가 서비스와 같은 기본값으로 채운다. 결과: **14개 단위 테스트가 Linux에서 7개 체크 전부**를 합성 파일로 검증한다(손상 DB 수리, 손상 JSON 재초기화, 변조된 데코이, 쓰기 불가 폴더, 승격 여부에 따른 ETW 판정).
  - 수리는 **손상된 경우에만**, 그리고 **항상 rename**(`<name>.corrupt-<stamp>`) 후 재생성이다. 삭제는 없다. `--no-repair`로 전부 끌 수 있다.
  - `intel.db`는 `PRAGMA quick_check`로 판정하고(`Connection::open`은 손상 파일에서도 성공하므로 프래그마가 실질 검사다), `-wal`/`-shm` 동반 파일도 함께 옮겨야 새 DB가 오염을 되살리지 않는다.
  - ETW는 "세션을 실제로 열어 보기" 대신 **승격 토큰 여부**를 본다(진단이 서비스의 ETW 세션을 건드리면 안 된다). 커널 포트는 `FilterConnectCommunicationPort`로 연결했다가 즉시 닫고(**정책은 보내지 않는다** — 진단이 커널 동작을 바꾸면 안 된다).
  - `--json`은 `schema_version`/`platform`/`elevated`/`overall`/`passed`/`warned`/`failed`/`checks[{id,title,status,detail,remediation,action}]`로 고정했다(대시보드가 소비).
  - **함정**: 데이터 폴더 체크가 `create_dir_all`을 하므로 ProgramData를 건드린다. 스모크는 `--intel-dir`/`--quarantine-dir`/`--allowlist-file`/`--watch-dir`를 임시 폴더로 넘겨 러너의 실제 ProgramData를 오염시키지 않는다.
- **재발 방지 주의사항**: 진단 도구는 ① 부작용이 없어야 하고(정책 전송·세션 시작 금지) ② 고칠 때는 되돌릴 수 있어야 하며 ③ "고칠 수 없음"과 "고칠 필요 없음"을 구분해야 한다. 새 체크를 추가할 때도 `DoctorEnv`에 필드를 더하고 Linux 테스트를 함께 넣어라.

### [KH-049] AES 복호를 직접 구현할 때의 최소 검증 세트 — 표준 벡터 + 패딩 + 변조

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `crates/blackwall-core/src/recover.rs`
- **태그**: `#security` `#rust`
- **상황 / 증상**: 복구 어시스턴트에는 AES-128/192/256 복호가 필요한데, `aes`/`cbc` 크레이트를 넣지 않고 순수 Rust로 구현했다(`blackwall-core`는 `#![forbid(unsafe_code)]`, 키 확장은 이미 `key_scanner`에 있음). 직접 구현하면 "왕복은 되는데 틀린" 구현이 가장 위험하다 — 자기 암호문을 자기가 풀면 항상 통과한다.
- **원인**: AES의 흔한 실수 축은 ① 상태 행/열 레이아웃(`state[r][c] = in[r+4c]`) ② `ShiftRows` 방향 ③ 역 `MixColumns` 계수(14/11/13/9) ④ 키 확장의 마지막 라운드 ⑤ CBC 패딩 검증.
- **검증된 해결책**:
  - **FIPS-197 부록 B/C ECB KAT** 3종(128/192/256)을 암호화·복호 양방향으로 고정: `00112233…ff` → `69c4e0d8…c55a` / `dda97ca4…7191` / `8ea2b7ca…6089`.
  - **NIST SP 800-38A** CBC(F.2.1)와 CTR(F.5.1) 벡터로 모드 구현을 고정(키 `2b7e1516…`, IV `000102…`, `7649abac…`/`874d6191…`).
  - CBC는 PKCS#7 패딩 검증을 **복호 결과에** 적용하고(마지막 바이트 1..16, 전 바이트 동일), 평문 길이와 컨테이너 헤더의 길이·SHA-256을 모두 비교한다. 틀린 키는 `InvalidPadding` 또는 `HashMismatch`로 떨어진다.
  - CTR은 블록 정렬이 필요 없다(마지막 부분 블록 허용). CBC에만 정렬 검사를 건다 — 이걸 구분하지 않으면 CTR 컨테이너를 "truncated"로 오판한다.
  - 잘린 헤더/매직 없음/키 길이 불일치를 각각 별도 에러로 두고 테스트한다.
  - Rust 1.100 clippy는 `chunks_exact(16)`에 `chunks_exact_to_as_chunks`를 요구한다(`-D warnings`에서 실패). `as_chunks`는 툴체인 세대에 민감하므로 해당 함수에 `#[allow(clippy::chunks_exact_to_as_chunks)]`를 붙여 CI 툴체인과 로컬 툴체인이 달라도 깨지지 않게 했다.
- **재발 방지 주의사항**: 암호 구현은 **표준 벡터 없이는 커밋하지 말 것**. 또한 "복구 성공"의 판정은 복호 함수의 `Ok`가 아니라 **평문 해시 일치**여야 한다(그래야 잘못된 레이아웃 추측이 파일을 덮어쓰지 않는다).

### [KH-050] Windows 러너에서만 드러난 세 가지 가정 — 구분자·승격 여부·verbatim 경로

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `crates/blackwall-core/src/recover.rs`, `crates/blackwall-svc/src/doctor.rs`, `crates/blackwall-sim/src/scenario.rs`, `scripts/ci-smoke-windows.ps1`
- **태그**: `#vm-test` `#rust` `#tooling`
- **상황 / 증상**: Phase 3 M3를 푸시할 때마다 Windows 잡이 **한 번에 하나씩** 새 실패를 냈다(3회 왕복, 각 12분).
  1. `apply_can_write_into_an_output_directory_and_move_the_original` — `strip_prefix`가 `protected\doc.pdf`를 돌려주는데 테스트는 `protected/doc.pdf`를 기대.
  2. `the_environment_is_resolved_from_the_cli` — `assert!(!env.elevated, "tests do not run elevated")`. GitHub의 Windows 러너는 **Administrator로 실행**된다.
  3. 스모크 10b — `blackwall_sim_scenario.json`의 `encrypted_path`가 `\\?\C:\BlackWallSandbox_CI\…locked`(verbatim)라서 PowerShell `Test-Path`가 False를 돌려줬고, 복구 자체는 `verified=4 written=4`로 성공했는데 "0/4 present"로 실패했다.
- **원인**: 세 가지 모두 **호스트 사실을 코드/테스트가 가정**한 것이다. ① OS별 경로 구분자 ② CI 러너의 권한 ③ 가드가 `canonicalize()`한 경로의 Windows 전용 접두사.
- **검증된 해결책**:
  - 테스트에서 경로를 비교할 때는 `to_string_lossy().replace('\\', "/")`로 정규화한다(또는 `Path`끼리 비교). `cfg(windows)`로 테스트를 건너뛰지 않는다(KH-030).
  - 호스트 상태(승격·폰트·드라이버)는 **단정하지 말고 같은 출처에서 다시 읽어 비교**한다: `assert_eq!(env.elevated, authz::process_is_elevated())`.
  - 보고서/JSON에는 **verbatim 접두사를 제거한 경로**를 쓴다(`display_path`): `\\?\` → 그대로, `\\?\UNC\x` → `\\x`. 파일 연산은 원래 `Path`를 그대로 쓰고 **표시용 문자열만** 바꾼다. 스모크도 방어적으로 접두사를 한 번 더 벗긴다.
- **재발 방지 주의사항**: Tier 1(리눅스)에서 초록인 테스트가 Windows에서 깨지는 이유는 대개 **환경 사실**이다. 새 단위 테스트에 경로 비교·권한·폰트·드라이브 문자를 넣기 전에 "이 값이 이 호스트에서 참인가, 어느 호스트에서나 참인가"를 먼저 물어라. 그리고 스모크가 실패하면 `[smoke]` 로그의 **직전 PASS 줄**을 읽어라 — 이번에도 `recover dry-run: verified=4`가 이미 성공을 증명하고 있었다(원인은 그다음 `Test-Path`였다).

### [KH-051] 창은 Windows에만 있는데 3탭 UI를 CI가 검증하게 만드는 법 — 뷰 모델 + 주입식 Runner + `--print-*` 덤프

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `crates/blackwall-tray/src/dashboard.rs`, `dashboard/overview.rs`, `dashboard/recover.rs`, `dashboard/doctor.rs`, `dashboard/run.rs`, `scripts/ci-smoke-windows.ps1`
- **태그**: `#ui` `#rust` `#tooling`
- **상황 / 증상**: 3탭 대시보드는 `eframe`(Windows 전용 의존성) 위에 그려지므로, Linux Tier 1은 **한 줄도 실행하지 못하고** Windows CI도 세션 없는 러너라 창을 띄울 수 없다. 그런데 이 화면의 값어치는 "버튼이 무엇을 하는가"(오탐 재개, 선택 파일 복구, 손상 자동 복구)에 있어서, 검증 없이 두면 UI와 실제 동작이 조용히 어긋난다.
- **원인**: 화면 코드 안에 규칙(활성 조건·라벨·색·명령 인자)을 넣으면 GUI 경로에만 존재하는 로직이 되어 CI가 볼 수 없다(KH-017/KH-028의 재확인).
- **검증된 해결책**:
  - 탭마다 **순수 데이터 뷰 모델**을 두고 규칙을 전부 거기로 옮겼다: `DashboardView`(배너·카드·타임라인·버튼), `RecoverView`(키 후보·파일 선택·적용 요청), `DoctorView`(7검사·내보내기). `draw()`는 배지 색과 글자만 그린다.
  - 자식 프로세스는 **`Runner` 트레이트 주입**으로 분리했다: `run::recover_json`/`run::doctor_json`이 인자 벡터를 만들고 stdout을 파싱하며, 테스트는 `Fake` 러너로 고정 JSON을 넣는다. 덕분에 "버튼이 만드는 명령"과 "그 JSON 해석"을 Linux에서 동시에 검증한다.
  - 창 없이 같은 경로를 돌리는 덤프를 추가했다: `--print-recover <DIR> [--scan-dir <DIR>]`, `--print-doctor`, 그리고 `--print-dashboard`(탭1 + `recover loaded=false`/`doctor loaded=false`). 스모크는 이 덤프로 탭 스트립·배너·4카드·타임라인·버튼 활성·7검사 id를 확인한다.
  - 긴 작업(`--recover`, `--doctor`)은 **워커 스레드 + `mpsc` 폴링**으로 돌려 창이 멈추지 않게 했다(`Job`). 채널이 끊기면 "작업이 예기치 않게 중단되었습니다"로 오류를 표시한다.
- **재발 방지 주의사항**: 새 버튼/카드를 넣을 때 ① 라벨·활성 조건은 뷰 모델에 ② 인자는 `run::*_args`에 ③ 덤프에 한 줄 추가 ④ 스모크에 한 줄 추가. GUI 코드에 `if`를 새로 쓰고 싶어지면 그 조건은 대개 뷰 모델의 몫이다.

### [KH-052] 체크박스를 만드는 순간 명령줄이 따라와야 한다 — `--recover-only`가 없으면 UI는 거짓말이 된다

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `crates/blackwall-svc/src/cli.rs`, `crates/blackwall-svc/src/recover_cli.rs`, `crates/blackwall-tray/src/dashboard/recover.rs`, `scripts/ci-smoke-windows.ps1`
- **태그**: `#ui` `#security` `#rust`
- **상황 / 증상**: 복구 위저드는 파일별 체크박스를 보여주고 `[선택 파일 복구 실행]`을 누르게 되어 있었다. 그런데 `blackwall-svc --recover`에는 부분 선택 플래그가 없어서, 사용자가 한 파일을 해제해도 **검증된 파일 전부가 기록**된다. 화면이 사용자에게 약속한 것과 실행이 다르다.
- **원인**: UI 요구사항이 CLI 인터페이스에 반영되지 않았다. 반대로("명령이 하는 대로 화면을 줄이자") 가면 체크박스를 없애야 하는데, 그러면 사용자가 원치 않는 파일까지 생산 폴더에 쓰게 된다.
- **검증된 해결책**:
  - `--recover-only <PATH>`(반복 가능)를 추가하고, 스캔 결과를 **보고와 적용 양쪽 전에** 걸러낸다(`restrict_to_selection`). 선택이 비면 전체, 선택이 하나도 안 맞으면 "matched none" 경고 + 아무것도 쓰지 않는다(전체 복구로 되돌아가지 않는다).
  - 경로 비교는 **구분자·대소문자 무시 + `\\?\` 접두사 제거**로 한다(UI가 `canonicalize()`된 경로나 JSON 왕복 경로를 들고 있을 수 있다, KH-030).
  - 스모크는 `--recover-only`로 **1건만 기록**되고 나머지 트윈은 생기지 않았음을 확인한다(파일 시스템에서 직접).
- **재발 방지 주의사항**: 화면에 "선택"·"일부만"·"미리보기"가 등장하면 그 선택이 **실행 인자까지** 도달하는지 먼저 확인하라. 도달하지 않으면 라벨을 바꾸거나 플래그를 만든다 — 둘 중 하나만 한다.

### [KH-053] 대시보드의 배너·타임라인은 `incident.json`에서 읽는다 — 추측 대신 측정값

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `crates/blackwall-tray/src/dashboard/incident.rs`, `dashboard/overview.rs`, `crates/blackwall-svc/src/artifacts.rs`
- **태그**: `#ui` `#security` `#rust`
- **상황 / 증상**: 승인된 목업의 위협 배너에는 "동결됨 / 덤프 완료 / 추출 키 1건"이, 타임라인에는 "카나리 변조 → 동결 → 덤프 → 키 복구 준비"가 시간과 함께 있다. IPC `StatusSnapshot`에는 `FrozenProcess{pid, image_path, score, frozen_at_ms, dump_path}`만 있어 신호·단계·소요 시간이 없으므로, 그 화면을 스냅샷만으로 그리면 **숫자를 지어내야 한다**.
- **원인**: 스냅샷은 "지금 무엇이 동결되어 있는가"를 답하고, 사건의 서사는 `incident.json`(schema 1, Phase 3 M3)이 답한다. 둘은 다른 질문이다.
- **검증된 해결책**:
  - `dump_path`의 부모 폴더가 곧 사건 폴더라는 점을 이용해 `incident.json`을 읽고(`incident::read`), 실패하면 **스냅샷만으로 만든 2줄 타임라인**으로 조용히 폴백한다(창은 절대 열리지 않는 상태가 되지 않는다). 배너 상세에는 "상세 사건 기록(incident.json)을 읽지 못했습니다"를 명시한다.
  - 신호 코드는 한국어 라벨로 매핑하되 **모르는 코드는 원문 유지**(`unknown_future_signal`) — 새 신호가 테이블에서 조용히 사라지지 않게.
  - 단계별 시각은 서비스가 기록하지 않으므로 지어내지 않고, 전체 소요(`latency_ms`)만 `+33ms`로 표시한다.
  - 카드 4종은 `--doctor --json`의 `kernel-port`/`etw`/`data-dir`/`intel-db`에서 채우고, 아직 실행 전이면 배지를 `확인 필요`(중립)로 둔다 — "없음"과 "아직 모름"을 구분한다.
  - 경로 분해는 `Path::parent` 대신 **양쪽 구분자를 직접 처리**했다(`incident::parent_dir`) — Linux 단위 테스트에서 `C:\…\fast_rw_dump.bin`의 부모를 찾기 위해서다(KH-030).
- **재발 방지 주의사항**: 화면에 시간·개수·상태를 넣기 전에 "이 값을 누가 측정했는가"를 물어라. 측정값이 없으면 표시하지 않거나 "모름"으로 표시한다. 스냅샷 스키마를 늘리는 것보다 이미 있는 사건 기록을 읽는 편이 계약 변경이 적다.

### [KH-054] `Start-Process -RedirectStandardOutput`은 프로세스가 아니라 상속된 핸들을 기다린다 — 헤드리스 보고는 자식이 파일로 쓰게 하라

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `scripts/ci-smoke-windows.ps1`, `crates/blackwall-tray/src/main.rs`, `crates/blackwall-tray/src/options.rs`
- **태그**: `#tooling` `#vm-test` `#rust`
- **상황 / 증상**: 3탭 대시보드를 올린 뒤 Windows 스모크가 **두 번 연속 같은 지점**(`tray --action terminate` 직후)에서 **40분 넘게 무출력으로 멈췄다**. 그런데 그 호출의 출력 파일(`tray-…-12.log`)에는 `accepted=true; detail=terminate:1800:ok`가 **완전히** 기록되어 있었다 — 자식은 할 일을 다 했고, 부모(PowerShell)가 돌아오지 않았다. 취소한 러너의 아티팩트에서 스모크 요약 로그가 정확히 그 줄에서 끝난 것으로 위치를 확정했다.
- **원인**: `Start-Process -RedirectStandardOutput/-RedirectStandardError`는 파이프를 만들어 자식의 출력을 파일로 **복사**하고, 그 복사 루프는 **모든 상속된 쓰기 핸들이 닫힐 때** 끝난다. 프로세스 종료(`WaitForExit(15000)`)로는 이 대기를 끊을 수 없어 15초 데드라인도, `HasExited` 폴링도 소용이 없었다. (스모크가 GUI/자식 프로세스를 다루기 시작하면서 이 경로가 처음으로 밟혔다.)
- **검증된 해결책**:
  - 자식이 **보고를 직접 파일로 쓰게** 했다: `blackwall-tray <COMMAND> --out <PATH>`(모든 헤드리스 명령 공통). 표준출력은 비고, PowerShell은 파이프를 소유하지 않는다. GUI에서 실행되는 도구에는 원래 콘솔이 없으므로 이 플래그 자체가 제품 기능이기도 하다.
  - 스모크의 `Invoke-Tray`는 `Start-Process`를 **리다이렉션 없이** 호출하고, `HasExited` 폴링(15초) + 보고 파일 읽기(5회 재시도)로 바뀌었다. 이제 대기와 읽기 어디에도 무한 블록이 없다.
  - 디버깅 순서로도 유효했다: ① 요약 로그가 멈춘 줄 = 블록 지점 ② 그 호출의 출력 파일 내용 = 자식은 정상 ③ 둘을 합치면 "부모의 대기"가 범인.
- **재발 방지 주의사항**: CI 스크립트에서 자식의 stdout을 파일로 받아야 할 때 `-RedirectStandardOutput`을 무조건 신뢰하지 말 것. 자식이 손자 프로세스를 띄우는 순간 복사 루프의 종료 조건이 프로세스 수명과 분리된다. ① 자식에게 `--out` 같은 파일 출력을 주고 ② 부모는 종료 코드와 파일만 보며 ③ 대기는 항상 명시적 데드라인을 둔다(KH-022와 같은 규칙).

### [KH-055] 손상된 아티팩트는 "오류"가 아니라 "수리 + 보고"다 — BOM·UTF-16·0바이트·절단 JSON

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `crates/blackwall-core/src/robust.rs`, `crates/blackwall-core/src/recover.rs`, `crates/blackwall-svc/src/recover_cli.rs`, `crates/blackwall-tray/src/dashboard/incident.rs`
- **태그**: `#rust` `#security` `#vm-test`
- **상황 / 증상**: `key_candidates.json`·`incident.json`은 **사건 직후에 쓰인 파일**이다. 서비스가 동결되거나 디스크가 차거나 복사 도구를 거치면 0바이트, BOM, UTF-16, 절단 상태로 남는다. 이전 구현은 `fs::read_to_string` + `serde_json::from_str`이라 ① BOM 하나에 문서 전체가 "invalid JSON"이 되고 ② UTF-16(PowerShell 5.1 `Out-File` 기본값)은 아예 읽히지 않았고 ③ 절단되면 **키가 파일 안에 멀쩡히 있는데도** 후보 0건으로 끝났다 — 복구 위저드가 가장 필요한 순간에 "복구할 수 없음"을 보여준다.
- **검증된 해결책** (`robust` 모듈로 분리, 11개 단위 테스트):
  - `read_artifact_text`: 0바이트도 텍스트(사유 기록), UTF-8/UTF-16LE/BE BOM은 **디코드 또는 제거**, 잘못된 UTF-8은 U+FFFD로 대체, 끝의 NUL 패딩 제거 — 모든 수리는 `notes`에 남긴다.
  - `parse_json`: BOM/공백을 무시하고, 실패하면 serde의 line/column을 **바이트 오프셋 + 앞뒤 24자 스니펫**으로 바꿔 "어디서 끊겼는지"를 말한다.
  - `salvage_hex_values`: 파싱이 불가능한 문서에서도 `"key_hex":"…"` 값을 32/48/64 hex만 골라 살vage한다. 살vage된 값은 어디까지나 **후보**이며, `BWLK` 다이제스트가 일치해야만 복구로 인정된다(안전 경계 유지).
  - 로더는 "손상 = Err"를 버리고 "손상 = 경고 + 가능한 만큼 로드"로 바꿨다. `key_candidates.json`이 0바이트면 종료 코드 3(키 없음)과 함께 **이유가 warnings에 남는다**.
- **같은 방어를 `allowlist.json`·`registry.json`에도 적용했다(같은 커밋)**: 두 파일은 손상 시 **파괴적 복구** 경로가 있다 — `--doctor`가 "corrupt"로 판정하면 파일을 `.corrupt-<stamp>`로 옮기고 **빈 파일로 다시 쓴다**. BOM 하나로 그 판정이 나면 사용자가 답해 둔 오탐 허용 목록이 통째로 사라진다. 그래서 `AllowlistStore::load`·`doctor::inspect_allowlist`·`decoy::read_registry`를 모두 `robust` 경유로 바꿨다: BOM/UTF-16은 읽히고, 수리 사실은 `load_error`("read despite damage (…)")와 스모크(`config-json` status ≠ FAIL, 파일이 그대로 남아 있음)로 확인한다.
- **재발 방지 주의사항**: 사건 아티팩트를 읽는 코드에 `read_to_string`/`from_str`을 직접 쓰지 말 것. 새 아티팩트(hwp·csv·sqlite 덤프 목록 등)도 `robust`를 통해 읽고, "손상"과 "없음"과 "새 버전"을 서로 다른 메시지로 구분한다. **특히 "손상 → 옮기고 새로 쓴다"는 복구 루틴 앞에는 반드시 BOM/인코딩 관용 리더를 둔다.**

### [KH-056] 복구 배치는 파일 단위로 실패해야 한다 — 잠긴 파일 하나가 나머지를 막지 않게

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `crates/blackwall-core/src/recover.rs` (`scan_directory`/`apply_scan`/`write_atomic`), `crates/blackwall-svc/src/recover_cli.rs`
- **태그**: `#security` `#rust` `#vm-test`
- **상황 / 증상**: 실제 사용자 폴더에는 **반드시** 하나 이상의 파일이 다른 프로그램에 열려 있다(워드·엑셀·탐색기 미리보기·백업 에이전트). 이전 구현은 그 파일을 `warnings`에만 넣고 `files[]`에서 사라지게 했고, 쓰기 실패는 `output_path`를 키로 기록해 **어느 원본이 실패했는지** UI가 알 수 없었다. 사용자 입장에서는 "50개 중 3개가 왜 안 됐는지" 알 방법이 없었다.
- **검증된 해결책**:
  - 스캔 단계의 읽기 실패는 `FileRecovery { error: Some("…open in another program (sharing violation)…") }`로 **행을 유지**한다. `status`는 JSON/UI에서 `ERROR`로 표시되고 배지는 `복구 실패`.
  - `apply_scan`은 `error`가 있는 파일을 `failed`에 넣고 **다음 파일로 계속**한다(테스트: 2개 중 1개 잠김 → 1개 기록 + 1개 실패).
  - 쓰기/되읽기/백업 이동 실패도 **원본 경로를 키로** 기록해 문서의 `files[].error`에 그대로 붙는다. 문서 최상위에 `failed` 카운트 추가(부분 성공은 여전히 종료 코드 0).
  - `write_atomic`의 임시 파일명을 **이름 해시**로 바꿨다: `.{원본이름}.tmp`는 200자 파일명에서 컴포넌트 255자 한도를 넘겨 실패한다. 경로는 Windows에서 240자 이상이면 `\\?\` 접두어를 붙인다(`robust::long_path`).
  - 같은 평문이 이미 있으면 `.recovered` 사본을 만들지 않고 `already recovered`로 건너뛴다. `--overwrite`일 때만 읽기 전용 속성을 한 번 해제하고 그 사실을 note로 남긴다.
  - `--recover`가 스캔 폴더를 찾지 못하면 `--recover-scan` 안내를 함께 출력한다.
- **재발 방지 주의사항**: 파일을 다루는 배치 루프에서 `?`/`return`으로 일괄 중단하지 말 것. 실패는 **항목 단위 결과**로 만들고(경로 + 사유), 집계는 별도 카운트로 한다. 이름을 재료로 임시 파일을 만들지 말 것(길이·금지문자·유니코드).

### [KH-057] 파이프 `ACCESS_DENIED`는 재시도 대상이 아니다 — 읽기만 backoff, 액션은 절대 재시도 금지

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `crates/blackwall-tray/src/pipe_client.rs`, `crates/blackwall-tray/src/main.rs`, `crates/blackwall-tray/src/dashboard.rs`
- **태그**: `#windows-api` `#ui` `#security`
- **상황 / 증상**: ① 서비스가 **꺼진 경우**와 **권한이 없는 경우**가 모두 "pipe unavailable"로 뭉개져 사용자가 할 일을 알 수 없었다. ② 대시보드 창은 매 프레임 UI 스레드에서 파이프를 읽었고, 서비스가 내려가 있으면 `12회 연결 × 3회 읽기 × 125ms`로 **1초 넘게 창이 얼어붙었다** — 바로 그때가 사용자가 창을 보는 순간이다. ③ `--print-dashboard`는 서비스가 없으면 아무것도 출력하지 않고 exit 3이었다.
- **검증된 해결책**:
  - `TransportError::AccessDenied` 분리: `CreateFileW`가 `ERROR_ACCESS_DENIED`(HRESULT_FROM_WIN32 5)를 돌려주면 **즉시** 반환하고 재시도하지 않는다(기다린다고 권한이生기지 않는다). 실측 테스트로 호출 1회를 확인.
  - 모든 오류에 한국어 `remediation()`을 붙였다(`sc start BlackWall`, 관리자 권한, 로그 위치, 버전 불일치). 상태 줄은 "이유 — 할 일" 형식.
  - 읽기 전용 `status_with_retry(attempts)`: 읽기는 안전하므로 backoff 80→160→320→640ms로 재시도, 액션은 **재시도하지 않는다**(이중 실행 방지).
  - 창은 `StatusJob`(워커 스레드)으로 상태를 읽고 프레임은 절대 블록되지 않는다. 결과는 `poll_status()`에서 합쳐지고, 그 사이에도 이전 스냅샷과 오류 문구가 계속 그려진다.
  - `--print-dashboard`는 서비스가 없어도 **오프라인 뷰**(shield amber, `connected=false`, `service_error=`)를 출력하고 exit 3으로 "실시간이 아님"을 알린다 — 사람은 읽을 수 있고 스크립트는 구분할 수 있다.
  - 복구/자가진단 탭은 원래 파이프를 쓰지 않으므로, 서비스가 죽어 있어도 그대로 동작한다(스모크에서 확인).
- **재발 방지 주의사항**: UI 스레드에서 소켓/파이프/자식 프로세스를 기다리지 말 것. 재시도 정책은 "읽기 vs 쓰기"로 나누고, 권한 오류는 재시도 목록에서 뺀다.

### [KH-058] 복구 위저드의 대상 폴더는 증거로 채운다 — 사건 기록 → 실제 .locked 파일 → 추정

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `crates/blackwall-tray/src/dashboard/hint.rs`, `dashboard/recover.rs`
- **태그**: `#ui` `#rust` `#vm-test`
- **상황 / 증상**: 사건 폴더(격리 폴더)에는 `key_candidates.json`과 덤프만 있고 **암호화된 문서는 없다**. 이전 위저드는 "대상 폴더"를 비워 두었고, 사용자는 당황한 상태에서 `C:\Users\<이름>\Documents`를 손으로 입력해야 했다. 반대로 무조건 문서 폴더를 채우면, 실제로는 다른 드라이브에 있는 파일을 놓칠 수 있다.
- **검증된 해결책** (순서가 곧 신뢰도):
  1. `incident.json`의 `scan_roots`(또는 `watch_dir`) — **기록된 사실**.
  2. `BLACKWALL_RECOVER_SCAN` — 스크립트/특이 배치용 명시적 지정.
  3. `%USERPROFILE%\Documents`, OneDrive 문서, 바탕 화면, `%HOMEDRIVE%%HOMEPATH%` 중 **실제로 `*.locked`/`*.enc` 파일이 있는** 폴더 — 증거.
  4. 증거가 없으면 첫 번째로 존재하는 폴더를 **"추정"으로 표시**해 채운다(`guess=true`).
  - 사용자가 필드를 직접 고치면 `scan_auto=false`가 되어 **다시는 덮어쓰지 않는다**.
  - 안내 문구는 어디서 왔는지·몇 개를 찾았는지 말한다: `문서 폴더에서 자동 선택 · 암호화 파일 3개 발견: C:\…`.
  - 환경은 주입식(`Environment`)이라 Linux 단위 테스트에서 `USERPROFILE`·OneDrive·`HOMEDRIVE` 사다리를 전부 검증한다(경로 비교는 `Path::join`으로 만들어 구분자 함정(KH-030)을 피함).
- **재발 방지 주의사항**: "자동 채우기"는 ① 어디서 왔는지 ② 확신인지 추정인지 ③ 사용자가 고치면 멈추는지 — 세 가지를 갖춰야 한다. 그중 하나라도 없으면 자동 채우기는 사용자를 돕는 대신 속인다.

### [KH-059] 이 컨테이너에서는 `pwsh`가 시작되지 않는다 — `/etc/passwd` 부재, AST 검증은 CI에 맡긴다

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `scripts/ci-smoke-windows.ps1`, `scripts/vm-test/*.ps1`
- **태그**: `#tooling` `#vm-test`
- **상황 / 증상**: `.toolchain/pwsh`(7.4.6)가 들어 있는데도 `pwsh -NoProfile -Command "…"`가 `No such file or directory`를 여러 번 찍고 `The shell cannot be started. A failure occurred during initialization:`로 종료 코드 70을 낸다. `pwsh --version`만 정상이다. 원인은 이 샌드박스에 **`/etc/passwd`가 없고**(`getpwuid` 실패) `/etc`가 쓰기 불가라 만들 수도 없다는 것 — .NET 호스트가 사용자 정보를 못 읽어 초기화에 실패한다.
- **검증된 해결책**: 로컬에서는 ① 문자열/주석을 제외한 **괄호 균형 검사**(Python)로 구조를 확인하고 ② PowerShell 문법의 최종 판정은 CI의 `Test-PowerShellSyntax`(AST 파서)에 맡긴다. 즉 KH-033의 "CI 첫 스텝 AST 검증"이 이 환경에서 유일한 문법 게이트다. 새 스크립트는 CI에서 먼저 문법을 통과시키고 나서 스모크 로직을 신뢰한다.
- **2026-12-14 보강 — 이 컨테이너에서도 `pwsh`를 실제로 돌리는 방법을 찾았다**(이슈 #4 검증에 사용, 리포지토리 밖 `/workspace/tools`에만 둔다):
  1. `/etc/passwd` 부재로 `getpwuid`가 실패하는 문제 → `getpwuid`/`getpwuid_r`/`getpwnam`/`getgrgid`/`getgrgid_r`를 정적 항목으로 답하는 C shim(`nsspasswd.so`, `zig cc -shared -fPIC`)을 `LD_PRELOAD`.
  2. 그 다음에는 `.NET`이 `OutOfMemoryException at Thread.StartCore`로 죽는다 — 이 샌드박스(gVisor)는 **스택 크기를 지정한 `pthread_create`를 EINVAL로 거절**하고(256KB 스택을 쓰는 .NET 스레드풀 게이트 스레드가 전부 실패), glibc는 `clone3`이 `ENOSYS`일 때만 `clone`으로 폴백하지만 여기서는 `EINVAL`이 온다. → `pthread_create`를 감싸 **EINVAL이면 기본 8MB 스택으로 한 번 재시도**하는 shim(`thrshim.so`).
  3. 실행: `LD_PRELOAD="/workspace/tools/nsspasswd.so /workspace/tools/thrshim.so" /workspace/.toolchain/pwsh75/pwsh -NoProfile -File <script>` → 7.5.4가 정상 동작(AST 파싱·스크립트 실제 실행·테스트 하네스 모두). `pwsh --version`만 보던 시절과 달리 **"실행해 봤다"고 말할 수 있는 근거**가 생겼다.
  4. 주의: 이 shim은 **로컬 검증 전용**이며 리포지토리에 넣지 않는다(러너에는 멀쩡한 libc·`/etc/passwd`가 있다). 그리고 여기서 통과한 것은 **pwsh 7.5의 판정**이지 Windows PowerShell 5.1의 판정이 아니다 — 5.1 전용 동작은 여전히 Tier 2/VM이 답한다(KH-162).
- **재발 방지 주의사항**: 이 컨테이너에서 PowerShell 스크립트를 "실행해 봤다"고 말하지 말 것. 검증 계층을 정확히 말한다(Tier 1은 Rust만, PowerShell은 Tier 2).

### [KH-060] 로그 파일을 못 여는 것은 서비스가 죽을 이유가 아니다 — 콘솔 폴백·스테일 락·중복 기동

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `crates/blackwall-svc/src/{logging,main,instance,preflight,config}.rs`, `crates/blackwall-core/src/singleton.rs`
- **태그**: `#tooling` `#rust` `#vm-test`
- **상황 / 증상**: ① `Logger::new`가 실패하면 서비스가 `EXIT_CONFIG`로 종료했고, SCM은 `ServiceConfig`의 재시작 정책(1·2·3차 5초)에 따라 같은 실패를 세 번 반복하는 **크래시 루프**를 돌았다 — 로그 파일 하나가 잠겨 있을 뿐인데 보호가 멈춘다. ② 같은 데이터 폴더로 두 번째 `blackwall-svc --console`을 띄우면 조용히 두 인스턴스가 같은 격리 폴더·파이프·디코이 레지스트리를 두고 다퉜다. ③ 반대로 크래시 뒤 남은 락 파일을 "있으니 거부"로 처리하면 사용자는 자기 백신을 다시 켤 수 없다.
- **검증된 해결책**:
  - 로거는 **콘솔 폴백**: 실패 시 `Logger::stdout`으로 계속 돌고 `WARN log_file_unavailable detail=… fallback="console only"`를 남긴다. 보호 루프는 그대로 시작한다.
  - `blackwall_core::singleton`이 단일 인스턴스 규칙을 데이터로 갖는다: 파일 없음→획득, PID 없음/다른 이미지(PID 재사용)/0바이트·절단·상위 스키마→**회수**, 같은 이미지의 살아 있는 PID→**중복**(exit 0 + `WARN already_running`). 락 파일은 `<격리폴더>/state/blackwall-svc.lock`, 해제는 "내 토큰이 남아 있을 때만" 지우므로 새 인스턴스의 락을 옛 인스턴스가 지우지 않는다. 11개 단위 테스트 + 스모크(같은 폴더 두 번째 기동 → exit 0·`already_running`·첫 인스턴스 생존).
  - 트레이도 같은 가드를 쓴다(`%LOCALAPPDATA%\BlackWall\statelackwall-tray.lock`): 두 번째 실행은 아이콘을 만들지 않고 성공 종료. `--instance-hold <ms>`(테스트 전용)로 **두 개의 실제 프로세스**로 CI에서 증명한다(`instance=duplicate` → 홀더 종료 후 `instance=acquired`).
  - `--log-file`을 아예 주지 않으면 로테이션 정책(8 MiB × 3 + 14일)을 `Logger::new`가 직접 적용한다.
- **재발 방지 주의사항**: 보호 프로그램의 기동 경로에서 "설정이 마음에 안 듦"은 종료 사유가 아니다. 종료는 **보호가 불가능할 때만**(예: `--watch-dir`이 없음) 쓰고, 나머지는 WARN + 폴백 + 조치 문장으로 처리한다. 락 파일은 언제나 "회수 가능"을 기본값으로 설계한다.

### [KH-061] 호스트 격리는 "기억"이 아니라 "기록"으로 끝낸다 — 마커·부트 시 잔여 정리·`--unisolate`

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `crates/blackwall-svc/src/{isolation,wfp,action_service,main}.rs`, `crates/blackwall-tray/src/{dashboard/overview,dashboard/hint}.rs`
- **태그**: `#wfp` `#security` `#windows-api`
- **상황 / 증상**: WFP 필터는 동적 세션(`FWPM_SESSION_FLAG_DYNAMIC`)이라 프로세스가 죽으면 사라진다. 그러나 ① 서비스가 **살아 있으나 멈춘** 경우(교착·디버거·드라이버 지연) 핸들이 열린 채라 격리가 유지되고, 파이프가 응답하지 않으니 트레이로도 풀 수 없다 — 사용자는 인터넷 없이 남는다. ② 재시작 뒤에는 "직전 프로세스가 격리 중이었는지"를 알 방법이 없어 잔여 필터를 인지하지 못한다.
- **검증된 해결책**:
  - 격리를 **걸기 전에** `<격리폴더>/state/host_isolation.json`에 의도를 적고(사유·시각·필터 수·PID), **모두 해제한 뒤** 지운다. 원자적 tmp→rename.
  - 기동 시 마커가 있으면(=직전에 격리 중 사망) **이 프로세스가 필터를 걸기 전에 존재하는 BlackWall 필터는 정의상 잔여**이므로 정적 세션에서 열거·삭제하고 `WARN stale_isolation_cleared filters_removed=N`을 남긴다. 필터를 먼저 지우고 서브레이어를 지운다(`FWP_E_IN_USE` 회피).
  - `blackwall-svc --unisolate`(별칭 `--clear-isolation`, `--dry-run`/`--json`): 관리자 권한만 있으면 되고 **서비스·트레이·파이프가 없어도** 동작한다. 실측: 실행 중인 서비스의 세션 필터 **12개를 다른 프로세스가 삭제**(`filters_removed=12`, `status=clean`)했다.
  - 살아 있는 서비스는 2초마다 마커를 확인하는 **조정(reconcile)** 을 한다: 마커가 사라졌으면 자기 상태를 해제로 바꾸고 `WARN isolation_reconciled`를 남긴다(빨간 방패가 유령 필터를 가리키지 않게).
  - 격리 시도마다 서브레이어를 다시 추가한다(외부 `--unisolate`가 서브레이어를 지웠어도 다음 격리가 동작 — 스모크가 "격리 → 외부 해제 → 재격리"로 확인).
- **재발 방지 주의사항**: "네트워크를 막는 기능"은 반드시 ① 세션 스코프로 저절로 풀리고 ② 파일로 의도를 남기고 ③ 사용자가 서비스 없이 실행할 수 있는 해제 명령을 갖는다. 이 세 가지 중 하나라도 없으면 그 기능은 사용자를 볼모로 잡는다.

### [KH-062] 프리플라이트는 시작을 막지 않는다 — WARN + 조치 문장, 디스크가 없으면 덤프도 줄인다

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `crates/blackwall-svc/src/{preflight,hygiene}.rs`, `crates/blackwall-core/src/retention.rs`
- **태그**: `#tooling` `#performance` `#vm-test`
- **상황 / 증상**: 데이터 폴더가 읽기 전용(ACL 복원·다른 계정 설치), `state` 폴더만 쓰기 불가, `intel` 폴더 권한 오류, 허용목록 폴더 잠김 — 각각이 "덤프는 되는데 사건 기록이 안 됨" 같은 절반의 보호를 만들었고, 로그에는 아무 흔적이 없었다. 또 디스크가 거의 찬 상태에서 128 MiB 덤프를 쓰려다 실패하면 **키를 잃는다**.
- **검증된 해결책**:
  - `preflight::check`가 5개 경로(격리·state·intel·허용목록 부모·로그 파일)를 **쓰기 프로브 파일**로 검사하고, 각 항목에 `id` + `detail` + `remediation`을 붙여 WARN으로 남긴다. 실패해도 기동은 계속된다(`data_dir_readonly`, `state_dir_readonly`, `intel_dir_readonly`, `allowlist_unwritable`, `log_unwritable`).
  - `RetentionPolicy::disk_reserve_bytes`(512 MiB)와 `dump_allowance(requested, free, reserve)`로 **덤프 상한을 여유 공간에 맞춘다**(1 MiB 미만이면 덤프 생략). 여유 공간을 모르는 플랫폼(Linux 테스트)은 요청값을 그대로 쓴다.
  - 장기 운용 상한: 사건 폴더(개수 60·2 GiB·365일, **최신 5개는 항상 보존**), `*.corrupt-*` 백업(최신 3개·45일), 로그(8 MiB × 3 + 14일), **1시간 유예**(지금 쓰는 사건은 절대 건드리지 않음), 사용자가 복구한 평문(`Recovered`)은 **삭제하지 않고 집계만**. 기동 시 + 6시간마다, 그리고 `--prune-only [--json]`로 즉시.
  - `--doctor`가 10검사로 늘었다: `isolation-state`, `retention`, `startup-lock`(스테일 락은 WARN, 실패 아님).
- **재발 방지 주의사항**: "장기 운용" 기능은 삭제 규칙보다 **보존 규칙**이 먼저다(최신 N·유예·사용자 산출물 제외). 그리고 디스크를 쓰는 모든 경로(덤프·복구·로그)는 "남은 공간"을 입력으로 받아야 한다.

### [KH-063] PowerShell에는 백슬래시 이스케이프가 없다 — 정규식은 작은따옴표로, 주석은 먼저 걷어낸다

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `scripts/ci-smoke-windows.ps1`
- **태그**: `#tooling` `#vm-test`
- **상황 / 증상**: MSI 정적 감사에서 `"...Target=\"blackwall-tray\.exe\""`라고 썼더니 PowerShell은 `"`를 이스케이프로 보지 않아 **문자열이 거기서 끝나고**, 스크립트 전체가 `ParserError: Unexpected token`으로 **실행조차 되지 않았다**(run 48990776606, 줄 478). 이 환경에서는 `pwsh`를 실행할 수 없어(KH-059) 로컬 검증으로는 잡히지 않았다.
- **검증된 해결책**:
  - 정규식은 **작은따옴표**(`'...\...'`)로 쓴다. 작은따옴표 안에서는 백슬래시가 그대로 정규식에 전달되고 `"`도 자유롭게 쓸 수 있다.
  - XML 주석을 먼저 제거한 뒤 감사한다: `[regex]::Replace($text, '(?s)<!--.*?-->', '')`. 주석은 "우리는 blackwall-svc.exe를 강제 종료하지 않는다"처럼 **찾는 문자열 자체를 언급**하므로, 주석을 남기면 감사가 거짓 실패한다.
  - Python 구조 린트(`/workspace/tools/pslint.py`)가 ASCII·괄호 균형을 보지만, **escape 오류는 CI의 AST 파서가 유일한 게이트**다. 큰 스크립트 수정 뒤에는 반드시 CI에서 첫 스텝을 통과시키고 나서 스모크 결과를 믿는다.
- **재발 방지 주의사항**: PowerShell 문자열 안에 `\"`를 쓰지 말 것. 비ASCII 문자(em dash·한글)도 ANSI 해석 위험이 있으므로 스크립트에는 ASCII만 쓴다.

### [KH-064] 디코이 이벤트 폭주는 한 번의 폴이다 — 약한 귀속은 시간 간격으로 세고 I/O 델타는 파일 크기를 덮어야 한다

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `crates/blackwall-svc/src/watcher.rs`, `scripts/ci-smoke-windows.ps1`, `crates/blackwall-svc/src/cli.rs`
- **태그**: `#security` `#vm-test` `#windows-api`
- **상황 / 증상**: run 48991600439에서 서비스가 **CI 러너 자신의 `Runner.Worker.exe`(pid 980)** 를 12초 만에 동결했고, 러너가 진행 보고를 못 하게 되어 잡이 취소됐다. 원인 두 가지: ① 무결성 스캐너는 디코이마다 이벤트를 내고 메인 루프는 이벤트마다 **각자의 밀리초**를 찍는데, 게이트가 "서로 다른 타임스탬프 = 서로 다른 폴"로 세어 3 ms 안의 4개 이벤트를 4폴로 인정했다. ② `io_delta_owner`가 **4 KiB 이상**이면 후보로 인정해, 백그라운드에서 8 KiB를 쓴 러너가 12 KiB 디코이의 범인으로 지목됐다.
- **검증된 해결책**:
  - `WeakAttributionGate::MIN_POLL_GAP_MS = 400`: 두 번째 폴은 **400 ms 이상 떨어져야** 인정한다(무결성 스캔 주기 500 ms보다 짧고, 한 버스트(수 ms)보다 훨씬 길다). 실제 암호화기는 계속 쓰므로 다음 스캔에서 정상적으로 동결된다.
  - `io_delta_owner(expected_bytes)`: 후보의 델타가 **현재 파일 크기 이상**이어야 한다(읽을 수 없으면 기존 4 KiB 하한). "남의 백그라운드 트래픽"이 이 디코이의 증거가 되지 않게 한다.
  - 테스트 하네스 전용 `--protect-pid <N>`(반복): 스모크가 자기 PowerShell과 모든 `Runner.Worker` PID를 넘겨 절대 동결되지 않게 한다. **러너는 스스로 [오탐: 재개]를 누를 수 없다** — 이는 제품이 아니라 러너의 성질이므로 제품 기본값을 바꾸지 않는다.
- **재발 방지 주의사항**: 약한 증거(휴리스틱)로 무고한 프로세스를 멈추는 설계는 "폴 수"를 셀 때 **시간 간격**을 함께 봐야 한다. 이벤트 수 ≠ 관측 횟수다. 그리고 I/O 카운터 같은 공유 지표는 **대상 파일의 크기**로 정규화해야 의미가 생긴다.

### [KH-065] `windows` 0.58의 `FWPM_FILTER_ENUM_TEMPLATE0`는 정확하다 — 바인딩을 추측으로 고치면 0xC0000005가 난다

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `crates/blackwall-svc/src/wfp.rs`
- **태그**: `#windows-api` `#rust`
- **상황 / 증상**: `FwpmFilterCreateEnumHandle0`가 `FWP_E_NEVER_MATCH`(0x80320033)를 돌려주자, 바인딩이 `providerData`를 빠뜨렸다고 **추측**하고 `#[repr(C)]` 구조체를 직접 선언해(80바이트, 크기 단언까지) 넘겼다. 결과는 그 호출에서의 **0xC0000005**(run 48996485942). 공식 문서(`fwpmtypes.h`)를 확인하니 `FWPM_FILTER_ENUM_TEMPLATE0`는 정확히 바인딩이 선언한 9개 필드이고, `providerData`는 `FWPM_FILTER0`/`FWPM_PROVIDER0`의 멤버다.
- **검증된 해결책**: 바인딩 구조체를 그대로 쓰고, 실제 원인인 `actionMask`를 고친다(KH-067). **레이아웃을 손으로 재정의하기 전에 헤더(learn.microsoft.com 또는 fwpmtypes.h)를 먼저 읽는다.** 추측으로 만든 C 레이아웃은 `const _: () = assert!(size_of == N)` 같은 단언으로도 검증되지 않는다 — 크기만 맞고 오프셋이 틀리면 더 조용히, 더 나쁘게 깨진다.
- **재발 방지 주의사항**: FFI 구조체가 이상하다고 느껴지면 ① 공식 헤더 확인 ② 문서화된 필드 의미 확인(여기서는 `actionMask`) ③ 그래도 필요하면 `C_ASSERT`/오프셋 주석 + 실기 검증. "바인딩이 틀렸을 것"이라는 가설은 마지막에 둔다.

### [KH-066] 파이프 서버는 응답을 flush한 뒤에 인스턴스를 닫는다 — `DisconnectNamedPipe`는 버퍼를 버린다

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `crates/blackwall-svc/src/pipe_server.rs`, `crates/blackwall-tray/src/pipe_client.rs`, `scripts/ci-smoke-windows.ps1`
- **태그**: `#windows-api` `#vm-test` `#security`
- **상황 / 증상**: `terminate`가 서비스 로그에는 `accepted=true terminate:8872:ok`로 남았는데 트레이는 "service closed the pipe before replying"으로 실패했고, 스모크가 액션을 재시도해 **이미 죽은 PID에 두 번째 terminate**를 보내 `Access is denied`가 났다(run 48994167520). 서버는 응답을 `WriteFile`한 직후 `DisconnectNamedPipe`를 호출하는데, 이 API는 **클라이언트가 아직 읽지 않은 데이터를 버린다**. 클라이언트는 자기 write가 끝난 뒤에야 읽으므로, 바쁜 순간에는 이 경쟁에서 진다.
- **검증된 해결책**:
  - 서버가 `WriteFile` 성공 후 **`FlushFileBuffers(pipe)`** 를 호출한다. 블로킹 파이프에서 이 호출은 클라이언트가 버퍼를 다 읽을 때까지 기다린다 → 응답 유실 없음.
  - 스모크/클라이언트 쪽도 원칙을 지킨다: **액션은 절대 자동 재시도하지 않는다**(KH-057). 재시도는 읽기 전용 명령에만. 응답을 잃은 액션은 "결과를 확인하라"로 보고해야 한다.
- **재발 방지 주의사항**: 요청-응답 파이프에서 "썼다"와 "전달됐다"는 다르다. 서버는 닫기 전에 flush(또는 클라이언트 종료 대기)하고, 클라이언트는 부작용 있는 요청을 재전송하지 않는다.

### [KH-067] `FwpmFilterCreateEnumHandle0`의 `actionMask=0`은 "아무것도 매치하지 않는다"

- **작성일**: 2026-12-12
- **관련 크레이트/파일**: `crates/blackwall-svc/src/wfp.rs`
- **태그**: `#windows-api` `#wfp`
- **상황 / 증상**: 템플릿의 `actionMask`를 0으로 두고 호출하니 모든 레이어에서 `FWP_E_NEVER_MATCH`(0x80320033). `flags`나 `layerKey` 문제로 오진하기 쉬웠다.
- **검증된 해결책**: 문서상 `actionMask`는 "필터의 action type에 이 비트가 하나라도 포함된 필터만 반환"이고, **`0xFFFFFFFF`가 'action type 무시'** 를 뜻한다. 즉 0은 "어떤 필터도 매치하지 않음"이다. `ACTION_MASK_IGNORE = 0xFFFF_FFFF` + `numFilterConditions = 0`(문서: "0이면 모든 필터가 매치")이면 해당 레이어의 모든 필터를 열거한다. 실측: `--unisolate`가 12개 필터를 열거·삭제.
- **재발 방지 주의사항**: WFP 열거 API는 "0 = 제한 없음"이 아니라 **"0 = 매치 없음"** 인 필드가 있다. 열거가 비어 보이면 먼저 마스크/플래그 의미를 문서에서 확인한다.

### [KH-068] 진행률 JSONL은 stderr로 보낸다 — stdout은 문서 하나로 남긴다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/recover_cli.rs`, `scripts/ci-smoke-windows.ps1`
- **태그**: `#tooling` `#vm-test`
- **상황 / 증상**: `--recover --json`은 "stdout에 JSON 문서 하나"라는 계약을 갖는데, 여기에 진행률 줄을 섞으면 사람이 읽는 CLI도, JSON을 파싱하는 트레이·스모크도 깨진다. 스모크의 `ConvertFrom-JsonDocument`는 **출력 전체에서 첫 `{`부터 마지막 `}`까지** 잘라 파싱하므로, stdout+stderr를 합친 문자열에 JSON 줄이 섞이면 문서가 잘린다.
- **검증된 해결책**:
  - 진행률(`--progress-jsonl`)은 **stderr에 한 줄씩** 쓴다. stdout에는 최종 문서만 남는다.
  - `Invoke-Svc`가 `Stdout`/`Stderr`를 **따로** 돌려주게 해서, 진행률을 검사하는 어서션은 `$run.Stderr`, 문서를 파싱하는 어서션은 `$run.Stdout`을 쓴다(`Output`은 두 개의 합으로 유지해 기존 호출부를 건드리지 않는다).
  - 사람용 모드(`--json` 없음)에서도 진행률은 stderr로 보내 stdout의 보고서를 깨끗하게 유지한다.
- **재발 방지 주의사항**: 기계가 읽는 출력에 진행률을 넣고 싶으면 **다른 스트림**으로 보낸다. 한 스트림에 두 형식을 섞는 순간 파서가 조용히 오작동한다.

### [KH-069] 재개 체크포인트는 "기억"이 아니라 "증명"이다 — 크기·mtime·출력 다이제스트 재검증

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-core/src/recover.rs`
- **태그**: `#security` `#rust`
- **상황 / 증상**: 대용량 폴더 복구는 파일당 후보 키 수만큼 복호화를 시도하므로, 1,000개 중 900개에서 중단되면 나머지 100개를 위해 900개를 다시 계산한다. 그렇다고 "체크포인트에 있으면 건너뛴다"로 만들면, 사용자가 이미 복구한 파일을 **지웠거나 고쳤거나**, 같은 이름의 다른 파일이 생겼을 때 조용히 건너뛰어 "복구됐다는데 파일이 없다"가 된다.
- **검증된 해결책**: 체크포인트(`recover_checkpoint.json`)는 **최적화일 뿐 권위가 아니다.** `RecoveryCheckpoint::proof()`가 매번 디스크에서 세 가지를 다시 확인한다.
  1. 암호화 파일 크기가 기록과 같고, (기록했으면) mtime도 같다.
  2. 기록된 평문 경로가 실제로 존재하고,
  3. **그 파일의 SHA-256이 기록된 다이제스트와 같다.**
  하나라도 어긋나면 그 파일은 "다시 작업"이다. 항목은 성공한 파일에 대해서만, **파일마다** `tmp`→rename으로 기록하므로 중단·강제 종료·정전에도 마지막으로 성공한 지점까지 남는다. 지문(fingerprint: 키 집합·출력 폴더·옵션·스캔 폴더)이 다른 체크포인트는 신뢰하지 않고 경고 후 처음부터 한다. 손상된 체크포인트는 경고일 뿐 실패가 아니다.
- **재발 방지 주의사항**: "이미 했다"를 기억으로 판단하는 캐시는 반드시 **출력물 자체를 다시 해시**해 확인한다. 특히 사용자의 문서를 다루는 도구에서는 "건너뜀"이 "잃어버림"이 되기 쉽다.

### [KH-070] SQLite `CANTOPEN`은 고장이 아니라 "다른 프로세스"다 — 의사는 busy를 corrupt로 부르면 안 된다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-intel/src/db.rs`, `crates/blackwall-svc/src/doctor.rs`
- **태그**: `#rust` `#vm-test` `#security`
- **상황 / 증상**: `blackwall_intel.db`에는 서비스·`--doctor`·`--sync-feed-only`가 동시에 접근할 수 있다. 예전 `quick_check()`는 아무 분류 없이 `Connection::open`/`PRAGMA quick_check` 오류를 전부 `Corrupt`로 돌려주었고, `--doctor`(repair)는 `Corrupt`를 보면 **파일을 옆으로 옮기고 새로 만든다**. 즉 피드 동기화가 쓰는 중이거나 백신·백업 도구가 파일을 잡고 있으면 **멀쩡한 IOC 데이터베이스를 격리**해 버린다.
- **검증된 해결책**:
  - 모든 연결에 `busy_timeout = 5000`을 **가장 먼저** 적용한다(1,000ms는 짧았다). WAL이라 쓰기는 직렬화되지만 읽기는 막히지 않는다.
  - 오류를 분류한다: `ErrorCode::DatabaseBusy`/`DatabaseLocked`/`CannotOpen`은 `DbHealth::Busy`(WARN, "아무것도 읽지 않았고 아무것도 바꾸지 않았다"), 그 외만 `Corrupt`.
  - Windows에서 다른 프로세스가 `FileShare.None`으로 잡은 파일은 SQLite가 **`SQLITE_CANTOPEN`** 으로 보고한다 — 이것도 busy다. 스모크가 `[System.IO.File]::Open(...,'None')`으로 실제로 이 경로를 검증한다.
- **재발 방지 주의사항**: "읽지 못했다"와 "깨졌다"는 다르다. 자동 복구(격리·재생성)를 실행하는 조건은 **내용이 실제로 손상됐다는 증거**뿐이어야 한다.

### [KH-071] `user_version`은 읽고 나서 써라 — 다운그레이드가 스키마를 되돌려 찍는 문제

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-intel/src/db.rs`
- **태그**: `#rust` `#security`
- **상황 / 증상**: 예전 `ThreatDb::open()`은 `CREATE TABLE IF NOT EXISTS`를 실행한 뒤 **무조건** `PRAGMA user_version = 1`을 썼다. 새 버전이 `user_version=2`로 만든 파일을 옛 빌드가 열면, 옛 빌드는 자기가 아는 테이블만 만들고 버전을 **1로 되돌려 찍는다**. 그 뒤 새 빌드는 "마이그레이션 완료"로 오판해 자기 스키마를 건너뛰고, 파일은 두 버전이 섞인 상태가 된다 — 조용한 손상이다.
- **검증된 해결책**:
  - `journal_mode` 같은 **파일을 쓰는 pragma보다 먼저** `user_version`을 읽는다.
  - `found > SCHEMA_VERSION`이면 `IntelError::SchemaTooNew { found, supported }`로 **열기를 거부**하고 파일을 건드리지 않는다(단위 테스트가 파일의 `user_version`이 99 그대로인지 확인).
  - `found < SCHEMA_VERSION`일 때만 마이그레이션하고 그때만 스탬프한다.
  - 필수 테이블이 사라진 경우(`DbHealth::MissingTables`)는 `CREATE TABLE IF NOT EXISTS`로 **행을 건드리지 않고** 표만 되살린다.
  - 의사(repair)는 `SchemaNewer`를 만나면 파일을 `*.corrupt-<stamp>`로 옆으로 옮기고 새로 만든다(삭제하지 않는다) — 업데이트로 되돌릴 수 있게.
- **재발 방지 주의사항**: 스키마 마커는 **읽기 전용 계약**으로 먼저 확인하고, 쓰기는 "내가 실제로 올렸을 때"만.

### [KH-073] "자동 복구 N건"은 문장이 아니라 스키마 필드다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/doctor.rs`, `crates/blackwall-tray/src/dashboard/doctor.rs`
- **태그**: `#tooling` `#ui`
- **상황 / 증상**: `--doctor`는 이미 "무엇을 고쳤는지"를 `action` 문자열(`"FIXED: …"`)로만 알려 주었다. 그래서 대시보드·사용자·스크립트가 "몇 건 고쳤나"를 알려면 **문장을 읽어 추측**해야 했고, 문구를 다듬는 순간 숫자가 바뀌는 구조였다. `retention` 검사의 `action`은 "서비스가 6시간마다 정리한다"는 **예고**라서, 접두어만 보고 세면 고치지 않은 일을 고쳤다고 보고하게 된다.
- **검증된 해결책**:
  - `CheckResult.fixed: bool`과 `DoctorReport.fixed: usize`를 추가하고, **실제로 이번 실행이 고친 자리만** `with_fix(...)`, 예고는 `with_action(...)`(fixed=false)로 나눈다. `with_action`은 항상 `fixed=false`를 다시 써서, 순서 실수로 거짓 카운트가 살아나지 않게 했다.
  - 스키마 1은 그대로 두고 필드만 더한다(`passed`/`warned`/`failed` 의미 불변, `fixed`는 `#[serde(default)]`). 오래된 트레이는 `fixed`가 없어도 `action` 접두어로 세는 폴백을 갖는다.
  - 화면 문구는 `fixed_line()` **한 곳**에서 만들고, egui 패널과 `--print-doctor` 덤프가 같은 문자열을 쓴다.
- **재발 방지 주의사항**: "몇 개 했나"는 **세어야 하는 사실**이므로 JSON에 숫자로 있어야 한다. 사람이 읽는 문장을 파싱해 지표를 만드는 순간, 카피 편집이 계측을 깬다. 스모크가 화면 문구를 단언하려면 그 문구가 **덤프에도** 있어야 한다(창 안에서만 만든 문자열은 CI가 볼 수 없다).

### [KH-074] UI가 보여주는 점검 목록은 서비스의 목록이어야 한다 — 7개 슬롯에 10개가 들어오면 3개가 사라진다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-tray/src/dashboard/doctor.rs`
- **태그**: `#ui` `#tooling`
- **상황 / 증상**: 자가진단 탭은 `CHECK_IDS: [&str; 7]` 슬롯을 순서대로 채워 그렸다. Wave 2에서 서비스가 검사를 7 → 10개로 늘렸지만 이 배열은 그대로여서, `isolation-state`·`retention`·`startup-lock` 세 검사는 **화면에서만 조용히 사라졌다**. `--print-doctor`(덤프)는 서비스 문서를 그대로 순회해 10개를 보여 줬기 때문에, 덤프만 보는 한 아무도 눈치채지 못한다.
- **검증된 해결책**: 슬롯 배열을 10개로 맞추고, 테스트가 `ordered_checks().len() == CHECK_IDS.len()`과 각 슬롯의 한국어 제목 존재를 함께 단언하게 했다. 모르는 id는 서비스 제목을 그대로 쓰는 기존 규칙은 유지.
- **재발 방지 주의사항**: "고정 목록 + 서비스가 늘어나는 항목" 조합은 반드시 **목록 길이와 서비스 개수를 함께 단언**한다. 화면에 그려지지 않는 항목은 테스트가 초록이어도 사용자에게는 없는 기능이다.

### [KH-075] 프로세스 경계를 넘는 중단은 신호가 아니라 파일이다 — 2단계 중단과 파이프 배수 상한

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-tray/src/dashboard/recover.rs`, `dashboard/run.rs`, `crates/blackwall-svc/src/recover_cli.rs`
- **태그**: `#ui` `#rust` `#windows-api`
- **상황 / 증상**: 복구 위저드의 `[복구 중단]`은 창과 **다른 프로세스**(`blackwall-svc --recover`)가 하는 일을 멈춰야 한다. `TerminateProcess`는 파일을 쓰는 도중에 떨어질 수 있고, 그러면 평문 반쪽과 "복구됨" 주장이 갈라진다. Ctrl+C도 없다(자식은 stdin을 닫은 상태로 뜬다).
- **검증된 해결책**:
  - **1단계(정상)**: `--stop-file <PATH>`. 배치는 파일 경계마다 그 경로의 존재를 확인하고, 체크포인트를 쓴 **뒤에** 멈춘다(`ProgressControl::Stop`). 문서에 `stopped: true`, 종료 코드는 **0** — 사용자가 시킨 정지다. `Started` 단계에서도 정지를 존중해, 매우 이른 중단은 **한 파일도 쓰지 않는다**.
  - 진행률이 0부터 보이도록 체크포인트를 **배치 시작 시 한 번** 쓴다(끝난 파일은 0개라고 정직하게).
  - **2단계(강제)**: 트레이는 정지 요청 후 유예(20초) 안에 자식이 끝나지 않으면 `kill`한다. 체크포인트가 파일마다 있으므로 강제 종료도 `--resume`으로 이어진다.
  - **파이프 배수 상한**: `kill` 후 `join`은 손자 프로세스가 상속 핸들을 쥐고 있으면 30초씩 매달린다(`sh -c 'sleep 30'`로 재현). 리더 결과는 채널로 받고, 정상 종료는 5초·강제 종료는 300ms의 **공유 데드라인**으로 끊는다. 이걸 고치기 전에는 200ms 취소가 30초 멈춤으로 보였다.
  - 중단 파일은 다음 실행 전에 **지운다**. 남아 있으면 다음 배치가 첫 경계에서 멈춰 "위저드가 고장 난 것"처럼 보인다.
- **재발 방지 주의사항**: 자식 프로세스를 멈춰야 할 때 "죽인다"를 첫 수단으로 쓰지 말 것. **일을 나누는 경계**가 이미 있다면(여기선 파일) 그 경계에서 멈추게 하고, 죽이는 것은 유예 뒤의 마지막 수단으로 둔다.

### [KH-076] 업데이트는 바이트를 바꾼 것으로 끝나지 않는다 — 활성화 검증·마지막 정상 본·자기 치유 기동

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-intel/src/updater.rs`, `crates/blackwall-svc/src/intel.rs`
- **태그**: `#updater` `#security` `#rust`
- **상황 / 증상**: 업데이터는 서명·크기·SHA-256·드라이런을 통과한 번들만 원자적으로 스왑했지만, **스왑 뒤에 그 디렉터리가 실제로 로드되는지**는 확인하지 않았다. 게다가 스왑은 되돌릴 근거를 `.bak-<stamp>` 하나에만 두었고, 그 이름은 매번 달라져 정지 상태에서 "무엇이 마지막 정상이었나"를 찾을 수 없었다. 실행 중 서비스가 새 번들을 컴파일하지 못하면, 다음 재시작도 같은 방식으로 실패한다.
- **검증된 해결책**:
  - **활성화 검증**: 스왑 직후 활성 디렉터리를 **디스크에서 다시 읽어** 지문과 `applied.json`(스키마·digest)을 확인하고 다시 컴파일한다(`verify_rule_dir(dir, expected_sha, require_audit)`). 스테이징도 스왑 전에 자기 사본을 읽어 컴파일한다 — 압축 해제·백신 재작성·불량 섹터는 메모리 드라이런을 통과하고 디스크에서 실패한다.
  - **마지막 정상 본**: 이전 활성 집합을 `<active>.good`으로 **복사**해 둔다(이름이 고정이라 정지 상태에서도 찾을 수 있다). `<active>.bak-<stamp>`는 감사용으로 남기고 최신 3개만 유지한다.
  - **실패 시 롤백**: 활성화 실패는 새 디렉터리를 `rules.failed-<stamp>`로 **옮겨 보존**하고 `.bak`을 되돌린 뒤 `rollback.json`(사유·복원 여부)을 남긴다. 이전 집합이 없으면 내장 룰로 내려간다.
  - **첫 로드 자기 치유**: 서비스 기동 시 `load_active_bundle()`이 같은 검사를 하고, 실패하면 `.good`을 컴파일해 **그것을 활성 디렉터리에 복사**한 뒤 롤백 기록을 남긴다. 다음 재시작은 이미 정상이다.
  - `blackwall-svc --intel-rules-check <INTEL_DIR>`로 이 경로 전체를 Windows 스모크에서 실제 볼륨으로 검증한다(정상 → 변조 → 롤백 → 치유).
- **재발 방지 주의사항**: "검증된 교체"는 세 가지를 모두 갖춰야 한다 — ① 교체 **전** 사본 검증, ② 교체 **후** 실제 로드 검증, ③ 실패 시 **되돌릴 고정 이름의 사본**. 감사 문서(`applied.json`)는 BOM 하나로 파싱이 깨지면 digest 검사가 조용히 꺼지므로, 읽기 전에 BOM을 벗긴다.

### [KH-072] 격리 정리는 소유자가 없을 때만 — 살아있는 서비스를 대신 풀어주지 않는다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/doctor.rs`, `crates/blackwall-svc/src/isolation.rs`
- **태그**: `#wfp` `#security` `#vm-test`
- **상황 / 증상**: `--unisolate`(수동 탈출구)는 사용자가 명시적으로 실행하므로 항상 옳다. 그러나 `--doctor`가 자동으로 같은 정리를 하면, **사용자가 방금 건 격리**를 서비스가 살아있는 동안 풀어버려 네트워크가 다시 열린다. 반대로 마커만 보고 WARN만 내면, 서비스가 격리 중에 죽어 남은 필터를 사용자가 직접 `--unisolate`를 쳐야만 치울 수 있다.
- **검증된 해결책**: 소유권을 **두 신호로** 확인한 뒤에만 정리한다.
  1. 마커가 지목한 `service_pid`가 살아있고 이미지가 `blackwall-svc.exe`인가,
  2. 인스턴스 락(`state/blackwall-svc.lock`)이 가리키는 서비스가 살아있는가.
  둘 다 없으면 **stale**이므로 `run_escape`(필터 열거·삭제 + 마커 정리)를 실행하고 리포트에 `FIXED`를 남긴다. `--no-repair`는 절대 바꾸지 않고, 권한이 없으면(`not_elevated`) WARN + 승격 안내, 정리 실패는 FAIL + `--unisolate` 안내. 마커가 없을 때도 엔진을 **읽기 전용 열거**(`dry_run`)해 남은 필터가 있는지 확인하고, 없으면 아무것도 하지 않는다.
- **재발 방지 주의사항**: 자동 복구가 "보안 상태를 약화"시키는 도구라면, 실행 조건은 **소유자가 죽었다는 증거**여야 한다. 살아있는 프로세스가 소유한 상태는 사용자만 풀 수 있다.

### [KH-077] 카탈로그 서명은 Authenticode 패스에서 "서명 없음"으로 보인다 — 이름+디렉터리로 제외하라

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/exclusions.rs`, `crates/blackwall-svc/src/runtime.rs`
- **태그**: `#security` `#windows-api` `#rust`
- **상황 / 증상**: 디코이를 건드린 프로세스를 `+100`으로 채점하기 전에 `WinVerifyTrust`로 서명을 확인하지만, Defender(`MsMpEng.exe`)처럼 **카탈로그 서명**만 가진 바이너리는 `WTD_CHOICE_FILE` 검사에서 "서명 없음"(`Unsigned`)으로 나온다. 즉 백신이 디코이를 검역소로 옮기는 순간, 백신 자신을 동결할 수 있는 경로가 열려 있었다. BlackWall 트레이도 보호 PID 목록에 없어서 자기 자신을 동결할 수 있었다.
- **원인**: `WINTRUST_DATA`의 `dwUnionChoice = WTD_CHOICE_FILE`은 파일에 **내장된** 서명만 본다. 카탈로그 서명은 `WTD_CHOICE_CATALOG`(또는 `WTD_CHOICE_FILE` + 카탈로그 조회)이 필요한 별도 경로이고, `WTD_CACHE_ONLY_URL_RETRIEVAL`로 오프라인 검증을 강제하면 카탈로그를 못 찾는다. 서명 검사만으로 "안전한 시스템 프로세스"를 식별할 수 없다는 뜻이다.
- **검증된 해결책**:
  - `ExclusionTable::classify(image) -> Option<Exclusion>`을 새로 두고 런타임 빠른 경로(`on_file_event` / `on_signal` / `on_binary`)에서 `filter.skip_reason` 다음에 확인한다. 서명 검증보다 먼저(싸고 결정적) 작동한다.
  - **이름만으로는 제외하지 않는다.** 반드시 *이름 + 신뢰 디렉터리* 쌍으로 판정한다: OS 목록은 `\Windows\` 아래, 보안 제품은 `\Windows Defender\`/`\Microsoft Security Client\`, 동기화 클라이언트는 `\OneDrive\`·`\Microsoft OneDrive\`·`\Dropbox\` 등, BlackWall 자신은 `blackwall-svc.exe`/`blackwall-tray.exe`이면서 `\BlackWall\` 폴더(또는 `current_exe()`의 부모)인 경우.
  - 파일명은 `Path::file_name()`이 아니라 **정규화 문자열의 마지막 조각**에서 얻는다. Linux 단위 테스트에서 `C:\Windows\System32\svchost.exe`는 구분자가 없어 `file_name()`이 경로 전체를 돌려주기 때문이다(KH-030). 정규화는 소문자화 + `\`→`/` + 반복 구분자 축약 + `\\?\` 접두 제거(verbatim 경로, KH-050).
  - 단위 테스트로 `C:\Users\Public\svchost.exe`, `%TEMP%\MsMpEng.exe`, `Downloads\OneDrive.exe`, `C:\Program Files\BlackWallish\blackwall-svc.exe`가 **제외되지 않음**을 고정했다(이름만 보고 제외하면 그대로 우회 경로가 된다).
  - `blackwall-svc --exclusion-check <IMAGE> [--json]`로 실제 설치 경로에 대해 판정을 그대로 볼 수 있게 했다(CI 스모크가 Defender/시스템/사용자 폴더 3건을 검증).
- **재발 방지 주의사항**: 보안 제품에서 "이 프로세스는 건드리지 않는다"는 목록은 **공격자가 읽을 수 있는 문서**다. 이름, 폴더, 서명 중 최소 두 개를 요구하고, 하나라도 사용자 쓰기 가능 경로면 제외하지 않는다.

### [KH-078] 디코이 자가 치유는 탐지가 아니다 — 자기가 쓴 파일은 watcher에서 지워라

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/decoy_guard.rs`, `crates/blackwall-svc/src/watcher.rs`, `crates/blackwall-svc/src/main.rs`
- **태그**: `#security` `#windows-api` `#rust`
- **상황 / 증상**: 디코이는 사용자 폴더에 있는 평범한 문서라서 Defender 검역·OneDrive 동기화·사용자의 폴더 정리로 사라진다. 서비스가 5초마다 사라진 디코이를 다시 만들면, 그 **쓰기 자체가 디코이 변경 이벤트**가 되어 `ReadDirectoryChangesW`와 500ms 무결성 폴링에 잡히고, I/O 델타 추정이 그 순간 쓰던 **엉뚱한 프로세스**를 지목해 동결할 수 있다(오탐 동결).
- **검증된 해결책**:
  - `DecoyGuard`가 디렉터리별로 (a) 최소 30초 간격, (b) 시간당 12회 상한으로만 재생성하고, 상한에 걸리면 `decoy_thrashing` WARN을 남기고 **멈춘다**(도구와 쓰기 전쟁을 하지 않는다). 없는 디렉터리는 만들지 않는다(사용자가 뺀 것이다).
  - 재생성한 경로를 `watcher.note_self_write(paths, now)`로 **먼저** 알리고, watcher는 `SelfWriteWindow`(TTL 5초)에 걸린 이벤트를 런타임에 넘기지 않고 baseline만 갱신한다(`canary_self_write` 로그). 무결성 폴링도 같은 창을 확인한다.
  - 순서가 중요하다: 치유 → `note_self_write` → `poll_events`. 반대로 하면 이벤트가 먼저 소비된다.
  - `blackwall-svc --decoy-heal-check <DIR> [--json]`로 서비스 없이 같은 결정을 한 번에 볼 수 있게 했다(빈 폴더 → 4개 생성, 1개 삭제 → 1개 복구, 그다음 → 0개).
- **재발 방지 주의사항**: 보호 도구가 **스스로 쓰는 파일**은 반드시 "내가 썼다"를 먼저 기록해야 한다. 그렇지 않으면 자가 치유가 곧 오탐 동결이고, 사용자는 백신 대신 자기 백업 프로그램이 멈춘 화면을 보게 된다.

### [KH-079] 의사가 고치는 순간 측정이 바뀐다 — 읽기와 수리를 분리하라

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/doctor.rs`, `crates/blackwall-intel/src/updater.rs`
- **태그**: `#tooling` `#updater` `#rust`
- **상황 / 증상**: `--doctor`에 11번째 검사 `intel-rules`(설치된 YARA 번들이 실제로 컴파일되는가, 자기 치유가 가능한가)를 넣을 때, 기존 `load_active_bundle()`을 그대로 쓰면 **검사가 곧 롤백**이 되어 `--doctor --json --no-repair`도 디스크를 바꾼다. 진단 도구가 측정 대상을 바꾸면 `--no-repair`가 거짓말이 된다.
- **검증된 해결책**:
  - 읽기 전용 `inspect_rule_set(active_root) -> RuleSetState`를 추가해 활성 번들 컴파일 결과, `applied.json` 유무, `.good` 유무, `rules.failed-*` 개수, `rollback.json` 파싱 결과를 한 번에 모은다.
  - 수리는 `env.repair`일 때만, 좁게: ① 활성 실패 + `.good` 있음 → **실서비스와 같은** `load_active_bundle()`로 롤백(`FIXED`), ② 활성 실패 + `.good` 없음 → 손상 폴더를 `rules.failed-<stamp>`로 **옮겨 보존**(삭제 금지, 내장 룰로 동작), ③ 활성 정상 + `.good` 없음 → `ensure_last_known_good()`로 검증된 사본 생성(`FIXED`).
  - 수리 후 **다시 측정**해 리포트가 "이번 실행이 남긴 상태"를 말하게 하고, `fixed` 필드로 집계한다(KH-073). `.good` 경로는 `good_root_for()` 하나로 통일해 업데이터·기동 롤백·의사가 같은 답을 쓰게 했다.
  - 롤백 기록은 `YYYY-MM-DDTHH:MM:SSZ`로 사람이 읽을 수 있게 출력한다(사용자가 "내가 업데이트한 그날"과 연결할 수 있어야 한다).
- **재발 방지 주의사항**: 진단 명령의 기본값은 **아무것도 바꾸지 않는 것**이다. 수리는 `--no-repair`로 끌 수 있어야 하고, 수리 경로는 서비스가 쓰는 코드와 같아야 한다(별도 구현은 검증되지 않은 두 번째 진실이 된다).

### [KH-080] SCM은 진행률만 본다 — STOP_PENDING 체크포인트·PRESHUTDOWN·워커 종료 경합

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/service.rs`, `crates/blackwall-svc/src/shutdown.rs`, `crates/blackwall-svc/src/main.rs`
- **태그**: `#windows-api` `#vm-test` `#security`
- **상황 / 증상**: 세 가지가 동시에 틀려 있었다. ① `stop_rx.recv()`가 무한 대기라 워커(탐지 루프)가 스스로 끝나면(`--max-seconds`, 치명적 설정 오류) 서비스가 살아있는 채로 보호만 멈췄고 SCM은 영원히 기다렸다. ② `PRESHUTDOWN`을 받지 않아 시스템 종료가 더 짧은 STOP 창을 썼다. ③ 플러시 중 `STOP_PENDING`을 한 번만 보고해 체크포인트가 고정 → SCM은 "진행 없음"으로 읽고 `wait_hint` 후 강제 종료할 수 있었다(동결 프로세스 재개가 사라진다).
- **검증된 해결책**:
  - **경합 대기**: `recv_timeout(500ms)` + `JoinHandle::is_finished()`로 "제어 요청"과 "워커 종료" 중 먼저 오는 것을 받는다. 워커가 먼저 끝나면 `WorkerFinished`로 `SERVICE_STOPPED`를 보고한다.
  - **제어 수용**: `ServiceControlAccept::STOP | SHUTDOWN | PRESHUTDOWN`을 등록하고 셋 다 같은 종료 경로로 보내되 예산을 다르게 둔다(STOP 20s / SHUTDOWN 30s / PRESHUTDOWN 90s — preshutdown 기본 창 180s 안쪽).
  - **진행률**: `ShutdownMonitor`가 2초마다 체크포인트를 +1 해 `STOP_PENDING`을 재보고하고, 예산을 넘으면 서비스가 **스스로** 기다림을 끝낸다(`over_budget`).
  - **플러시 순서를 상수로 고정**(`FLUSH_STEPS` 7단계): 새 작업 중단 → 디코이 정지 → 미니필터 포트 닫기 → **격리 해제 + 동결 재개** → **인스턴스 락 해제** → 파이프 종료 → watcher/ETW 종료. 락을 파이프보다 먼저 놓는 이유: SCM 재시작·MSI 업그레이드가 새 바이너리를 띄울 때 이 프로세스가 아직 플러시 중이면 중복 실행으로 거절되면 안 된다.
  - 시간은 주입(`now_ms`)하고, `rebase()`로 예산의 기준점을 "제어가 도착한 순간"으로 옮긴다(일주일 켜둔 서비스가 시작 시각 기준으로 이미 초과 상태가 되면 안 된다).
- **재발 방지 주의사항**: 서비스 종료는 "플래그를 세우고 join"이 전부가 아니다. ① 누가 먼저 끝날지 모르는 두 스레드의 경합, ② SCM에 진행률을 계속 말할 방법, ③ 강제 종료되어도 **가장 중요한 한 단계(동결 재개)**가 먼저 끝나도록 하는 순서 — 이 셋을 함께 설계해야 한다.

### [KH-081] 풍선 클릭에는 payload가 없다 — 마지막 표시를 기억하고, 창은 메시지 루프 밖에서 열어라

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-tray/src/notify.rs`, `crates/blackwall-tray/src/tray_win.rs`, `crates/blackwall-tray/src/dashboard.rs`
- **태그**: `#ui` `#windows-api` `#rust`
- **상황 / 증상**: 풍선 본문이 "[오탐: 재개] 또는 [프로세스 종료]를 골라 주십시오"라고 안내하는데, 클릭해도 아무 일도 없었다(사용자가 트레이 메뉴를 직접 찾아야 했다). `NIN_BALLOONUSERCLICK`은 **어느 풍선의 클릭인지 알려주지 않는다**: 아이콘 단위 메시지이고 payload가 없다.
- **검증된 해결책**:
  - 아이콘 단위 사건 → 대시보드 탭 결정을 **데이터**로 만들었다: `NotificationKind::target_tab()`(동결·격리 해제 → `overview`, 보호 중단·의사 실패 → `doctor`). 동결 풍선이 `recover` 탭을 열면 이름은 맞지만 사용자가 누를 `[오탐: 재개]` 버튼이 없는 화면이 나온다 — 풍선이 한 약속과 화면이 보여주는 버튼이 같아야 한다.
  - 클릭 대상은 `dispatch()`가 성공적으로 표시한 **마지막 풍선**(`remember_shown`)이다. 표시에 실패한 풍선은 클릭 대상이 되지 않는다.
  - `NIN_*` 코드는 `windows` 크레이트를 끌어오지 않고 상수로 적고(`0x0402`~`0x0405`), `event_in_word()`가 **v4 레이아웃(상위 워드=이벤트, 하위 워드=아이콘 ID)과 레거시(lParam 전체=메시지)** 를 모두 읽는다. 한 레이아웃만 가정하면 셸 버전에 따라 클릭이 조용히 죽는다.
  - 창 프로시저는 **큐에 탭만 넣고** `LRESULT(0)`을 돌려준다. `egui` 창을 `PeekMessage` 안에서 열면 중첩 메시지 루프가 생겨 트레이 폴링(방패 색)이 멈춘다. 트레이 루프가 pump 직후 큐를 비우며 `dashboard::open_on(state, tab)`을 호출한다.
  - 콜백 메시지는 `RegisterWindowMessageW("BlackWallBalloonCallback")`로 등록하고 `NOTIFYICONDATAW.uCallbackMessage`에 넣는다(등록 실패 시 `0` → 클릭 라우팅만 꺼지고 풍선은 계속 뜬다).
  - 세션 없는 CI에서는 `--notify-selftest`가 풍선마다 `route kind=… tab=…` 줄을 출력해 라우팅을 고정한다.
- **재발 방지 주의사항**: 셸 알림은 "무엇을 보여줬는지"를 기억해 두지 않으면 클릭을 해석할 수 없다. 그리고 윈도우 프로시저 안에서 UI를 열지 말 것 — 이벤트를 큐에 넣고 소유 루프에서 여는 것이 유일하게 안전한 순서다.

### [KH-082] 점검이 늘어도 UI가 잘리지 않게 하려면 "순서"만 고정하고 나머지는 붙여라

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-tray/src/dashboard/doctor.rs`
- **태그**: `#ui` `#tooling` `#rust`
- **상황 / 증상**: KH-074에서 슬롯 목록을 서비스 목록에서 나오게 고쳤지만, 그 목록은 여전히 **고정 배열 10개**였다. `--doctor`가 11번째 검사(`intel-rules`)를 추가하자 같은 문제가 재발할 자리가 그대로였다: 배열에 없는 id는 그리지 않으므로 요약은 11건인데 목록은 10건이 된다.
- **검증된 해결책**: `CHECK_IDS`를 **그리기 순서**로만 사용하고, 서비스 문서에 있으나 배열에 없는 검사는 **문서 순서대로 뒤에 붙인다**(`ordered_checks()`). 빈 탭은 알려진 슬롯을 `미확인`으로 채워 레이아웃이 안정적이고, 새 검사는 사라지지 않는다. 단위 테스트가 "모르는 12번째 검사"(`future-check`)를 문서에 넣어 목록 마지막에 나타나는지, `--print-doctor` 텍스트에도 남는지 고정한다.
- **재발 방지 주의사항**: 데이터 기반 UI에서 하드코딩해도 되는 것은 **순서·라벨**뿐이다. "보여줄 집합"을 하드코딩하면 서버(서비스)가 늘어난 만큼 조용히 사라진다.

### [KH-083] 허용 목록은 경로가 아니라 파일에 결속한다 — 경로 일치는 "후보"일 뿐이다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/allowlist.rs`, `whitelist.rs`, `runtime.rs`
- **태그**: `#security` `#rust` `#performance`
- **상황 / 증상**: `[오탐: 재개]`로 사용자가 지운 프로그램은 `allowlist.json`에 **경로만**으로 저장되어(해시는 "감사용") 그 경로에 다른 바이너리가 놓이면 그대로 신뢰를 물려받았다. 사용자 폴더(`%LOCALAPPDATA%`, `%TEMP%`)는 공격자도 쓸 수 있으므로 이는 "한 번 허용한 경로는 영원한 우회로"라는 구멍이다.
- **원인**: 핫 패스에서 해싱을 피하려고 경로 문자열 비교만 남긴 설계. 해시가 기록되어 있어도 비교에 쓰이지 않았다.
- **검증된 해결책**:
  - `AllowlistStore::check()`가 판정을 **4상태**로 돌려준다: `NotListed` / `Allowed`(해시 없는 옛 항목) / `Verified` / `HashMismatch` / `Unverified`. `bypasses()`는 `NotListed`와 `HashMismatch`에서만 false — 즉 **다른 파일이면 점수화 경로로 되돌아간다**(별도 가중치를 더하지 않는다; 오탐 위험 없이 기존 탐지가 처리한다).
  - 비용은 경로가 목록에 **있고** 해시가 기록된 경우에만 발생한다. `(정규화 경로, 크기, mtime)` 키로 다이제스트를 캐시하고 **TTL 5초**를 둔다. burst에서 파일을 10번 검사해도 읽기는 1회(테스트로 고정). mtime을 되돌린 같은 크기 교체도 5초 안에 다시 읽혀 잡힌다 — 캐시를 영구히 믿지 않는다.
  - 파일을 못 읽는 경우(Locked/삭제)는 **변조가 아니다**: 실행 중인 백업 에이전트는 자기 이미지를 잠근다. `Unverified`로 두고 통과시키되 카운터(`unverified_count`)로 남긴다. 반대로 `metadata()`가 성공했는데 해시가 다르면 그건 교체다.
  - 경로 정규화를 한 곳으로 모았다: `\\?\`, `\\.\`, `\\?\UNC\`, `/` 구분자, 중복 구분자, `.` 컴포넌트, 컴포넌트 끝의 공백·마침표, 대소문자. 하나라도 빠지면 같은 파일이 다른 항목이 되어 **사용자가 지운 프로그램이 다시 동결**되거나, 반대로 항목이 영원히 매치되지 않는다.
  - 무한 증가 방지: 로드 시 빈 경로·중복을 **최신 결정만 남겨** 정리하고(무엇을 버렸는지 `load_error`에 기록), `MAX_ENTRIES=512` 상한(가장 오래된 결정부터). `add()`도 같은 상한을 적용한다.
  - `HashMismatch`는 `mismatch_count()`로 세고 `take_mismatch_notice()`로 **한 번만** 로그에 남긴다(`allowlist_hash_mismatch`, 조치 문장 포함). 조용히 무시하면 사용자는 왜 다시 동결됐는지 알 수 없다.
  - 이 판정을 **서비스 없이 출력하는 문**을 따로 두었다: `blackwall-svc --allowlist-check <IMAGE> [--allowlist-file <JSON>] [--json]` → `listed=`/`status=`/`bypass=`/`expected_sha256`/`actual_sha256`. CI가 임시 exe를 허용 목록에 넣고 → `verified`/`bypass=true` 확인 → 같은 경로를 다른 바이트로 덮고 → `hash_mismatch`/`bypass=false` 확인까지 **실제 NTFS에서** 한다(서비스·카나리 공격 없이).
- **재발 방지 주의사항**: "사용자가 허용했다"는 결정은 **그때 그 파일**에 대한 것이다. 경로만 저장하는 허용 목록은 사용자 폴더에서 곧 우회로가 된다. 해시를 저장했다면 **비교에도 써야** 하고, 비교 비용은 캐시(TTL 포함)로 다스려야 한다.

### [KH-084] 폭주는 큐에서 막고 상태는 TTL과 상한으로 막는다 — 10,000 이벤트에도 메모리는 평평하다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/watcher.rs`, `runtime.rs`, `crates/blackwall-core/src/scorer.rs`
- **태그**: `#performance` `#security` `#rust`
- **상황 / 증상**: 압축 해제·`cargo build`·`npm install`은 보호 폴더에 수천 개 파일을 몇 초에 만든다. 그때 ① `std::sync::mpsc::channel()`(무제한)에 통지가 쌓이고, ② 한 번의 `poll_events`가 **전부** `Vec`으로 긁어오고, ③ 런타임의 `handled: HashMap<PID, …>`·`records`·`alerts`가 사건마다 늘어나 아무것도 줄지 않았다. 일주일 켜두면 그대로 메모리 증가다.
- **검증된 해결책**:
  - 큐를 `sync_channel(4096)`으로 바꾸고 감시 스레드는 **`try_send`**만 쓴다(OS 콜백을 절대 막지 않는다). 가득 차면 **최신 통지**를 버리고 `AtomicU64`로 센다(`watch_dropped`). 안전한 이유: 디코이에 대한 첫 이벤트가 이미 +100이고, 큐 깊이는 10초 창에 필요한 양보다 훨씬 크다.
  - `poll_events`는 **한 번에 1,024개**까지만 꺼낸다(`take_bounded`, 플랫폼 독립이라 Linux에서 테스트). 나머지는 큐에 남아 다음 tick에서 처리되므로 종료 체크포인트·파이프 서버가 폭주에 붙잡히지 않는다.
  - 런타임 상태는 **상한 + TTL**: `handled`(PID 결정) 10분 TTL·4,096 상한(버스트가 끝난 뒤 재사용된 PID를 영원히 "이미 처리됨"으로 막지 않는다), 동결 레코드 512, 알림 이력 512(대기 수는 이력 길이가 아니라 별도 카운터 `pending_alerts`), 사용자 결정 감사 256. 30초마다 `prune_stale()`이 만료·유령 항목을 정리하고 `state_caps` 한 줄로 크기를 남긴다(`evicted=…` 포함).
  - 스코어러는 프로세스 맵에 **4,096 상한**을 두되, 먼저 만료 창을 purge하고 그래도 가득이면 **가장 오래된 이벤트의 프로세스**를 내보낸다 — 살아있는 10초 창은 절대 먼저 버리지 않는다.
- **재발 방지 주의사항**: 폭주 방어는 세 곳을 함께 봐야 한다: **생산자(큐 상한) · 소비자(회당 처리량) · 누적 상태(TTL·상한)**. 하나만 고치면 다른 곳에서 같은 일이 일어난다. 그리고 상한을 두면 **버린 것을 세어 로그에 남겨야** 한다 — 조용한 드롭은 다음 디버깅을 불가능하게 만든다.

### [KH-085] 재연결은 공짜지만 "다시 붙었다"는 말은 공짜가 아니다 — 전이를 측정하고 지난 세션의 기억을 버려라

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-tray/src/reconnect.rs`, `notify.rs`, `tray_win.rs`
- **태그**: `#ui` `#rust` `#windows-api`
- **상황 / 증상**: 파이프는 요청당 1연결이라 서비스가 재시작해도 **다음 폴이 자동으로 새 인스턴스에 붙는다**. 그런데 사용자에게는 아무 일도 일어나지 않은 것처럼 보였고(2초 뒤 초록), 로그에도 흔적이 없었으며, 더 나쁘게 **풍선 알림 센터가 지난 세션의 동결 PID를 기억**해 새 세션의 첫 사건을 쿨다운으로 삼켜버릴 수 있었다.
- **검증된 해결책**:
  - `ReconnectTracker::observe(online, detail, now) -> Transition`(Unchanged/Lost/Restored{outage, failed_polls}). 첫 실패는 `Lost`(보호가 시작된 적이 없다는 사실도 알려야 한다), 연속 실패는 침묵(방패가 이미 말한다), 복구는 **중단 길이와 실패 횟수**를 담아 한 번만 말한다.
  - 트레이 상태줄에 "서비스 재연결됨 — N초 끊겼다가 돌아왔습니다 (실패 M회)"가 남고, `eprintln`으로 `service_reconnected outage_ms=… failed_polls=…`가 로그에 남는다.
  - 복구 시 `NotificationCenter::forget_session()`: `frozen:` 기억만 지우고 `was_isolated`/`was_protected` **기준선을 다시 배운다**(새 세션의 첫 스냅샷이 "보호 중단" 전이로 오해되지 않게). `doctor_failed` 같은 호스트 단위 쿨다운은 유지한다.
  - 테스트는 **고정 `Instant` 기준점**을 하나 잡고 상대 시간으로 돈다. `Instant::now() + n`을 매번 부르면 테스트 자체의 마이크로초가 outage에 섞여 `outage == 4s` 같은 단언이 깨진다.
  - 세션 없는 CI에서는 `--reconnect-selftest`가 7단계 스크립트를 출력해 `lost`/`restored outage_ms=4000 failed_polls=2`/`summary … outages=2 restores=2`를 단언한다.
- **재발 방지 주의사항**: "자동으로 다시 붙는다"는 것은 **사용자에게 설명됐다**는 뜻이 아니다. 재연결에는 ① 전이(끊김/복구) ② 측정(얼마나) ③ **지난 세션 기억의 폐기**가 함께 있어야 한다. 그리고 시간 기반 상태 기계는 기준 시각을 한 번만 잡아야 테스트가 흔들리지 않는다.

### [KH-086] MSI는 실패 조치를 3개까지만 쓴다 — 서비스가 매 기동마다 5단계 사다리를 스스로 재적용한다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/scm_hardening.rs`, `installer/BlackWall.wxs`, `crates/blackwall-svc/src/main.rs`
- **태그**: `#windows-api` `#tooling` `#security`
- **상황 / 증상**: 설치 프로그램이 `util:ServiceConfig`로 1·2·3차 실패에 재시작(5초, 1일 후 카운터 리셋)을 걸어두었다. 그런데 SCM은 **N번째 실패에 N번째 조치**를 적용하고 조치가 떨어지면 더 이상 아무것도 하지 않는다 — 하루에 4번 죽으면(또는 재부팅 전까지) 그 PC는 **보호 없이** 남는다. 게다가 SCM 기본값은 "프로세스가 비정상 종료"만 실패로 보므로, `main`이 오류 코드를 돌려주며 `SERVICE_STOPPED`를 보고하면 재시작되지 않는다.
- **원인 / 확인한 사실**:
  - WiX **v4/v5**의 `util:ServiceConfig`에는 `SubsequentFailureActionType`도 `FailureActionsWhen`도 **없다**(v3에만 있었다). 문서에 있는 것은 First/Second/Third + `RestartServiceDelayInSeconds` + `ResetPeriodInDays`뿐이다. 여기에 v3 속성을 적으면 `wix build`가 스키마에서 실패한다.
  - MSI의 `MsiServiceConfigFailureActions` 테이블(`Actions`/`DelayActions`, `~` 구분 배열)은 길이 제한을 두지 않지만, 설치 시점에만 쓰이고 "비정상 종료도 실패로" 플래그는 별도 테이블(`MsiServiceConfig`, ConfigType 4)이다. 우리 MSI는 그 테이블을 쓰지 않는다.
  - `ChangeServiceConfig2W(SERVICE_CONFIG_FAILURE_ACTIONS)`는 `cActions` 배열을 **원하는 만큼** 받고, 배열보다 많은 실패에는 **마지막 조치를 반복**한다. `SERVICE_CONFIG_FAILURE_ACTIONS_FLAG=TRUE`가 "0이 아닌 종료 코드도 실패"를 켠다.
- **검증된 해결책**:
  - `scm_hardening::RecoveryPlan`(플랫폼 독립 데이터): 사다리 `restart/5s, 15s, 30s, 60s, 300s`, `reset=86400`, `fail_on_nonzero_exit=true`. **reboot 조치는 금지**(사용자 PC를 우리가 재부팅하지 않는다) — 테스트가 코드 값까지 고정한다.
  - Windows에서는 서비스가 **매 기동마다**(콘솔 모드 제외) `OpenSCManagerW` → `OpenServiceW(SERVICE_CHANGE_CONFIG)` → `ChangeServiceConfig2W` 2회(조치 + 플래그)로 **스스로 재적용**한다. 설치 후 `sc failure`나 복구 도구가 바꿔놓아도 다음 기동이 되돌린다. 실패는 WARN 한 줄이고 기동을 막지 않는다.
  - `blackwall-svc --service-hardening`(+`--verify`)이 계획과 `sc.exe failure …` 명령줄을 그대로 출력한다. 서비스가 없는 호스트(CI 러너·Linux)는 `status=not_installed`/`windows_only`로 **정직하게** 답하고, 그래서 스모크가 "applied라고 거짓말하지 않음"을 단언할 수 있다.
  - `windows` 0.58 주의: 구조체 이름은 `SERVICE_FAILURE_ACTIONSW`이고 `lpRebootMsg`/`lpCommand`는 `PCWSTR`이 아니라 **`PWSTR`**(null은 `PWSTR::null()`), `TRUE`는 `Win32::Foundation`에 있다. `Win32_System_Services` 피처가 필요하다.
- **재발 방지 주의사항**: 설치 프로그램에 쓴 "재시작 정책"은 **설치 시점의 설정**일 뿐 보장이 아니다. 서비스가 살아있는 동안 스스로 재적용하고, 그 사실을 헤드리스 명령으로 증명할 수 있어야 "죽으면 다시 살아난다"고 말할 수 있다.


### [KH-087] 링크는 네 가지 모양이다 — `is_symlink()`만 보면 정션에서 무한 재귀한다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-core/src/links.rs`, `recover.rs`, `retention.rs`, `crates/blackwall-svc/src/canary_deploy.rs`, `decoy_guard.rs`
- **태그**: `#windows-api` `#security` `#rust`
- **상황 / 증상**: 복구 스캔·보존 정리·디코이 치유는 모두 "사용자의 폴더"를 재귀적으로 걷는다. 그 폴더 안의 링크 한 줄(`mklink /J loop .`)이면 끝나지 않는 순회가 되고, `mklink /J door D:\` 한 줄이면 읽지 말아야 할 파일을 읽고(그리고 보존 정리는 **삭제**) 다른 디스크로 나간다. 기존 코드는 `DirEntry::file_type().is_symlink()`로 막고 있었고, Linux 테스트는 전부 통과했다.
- **원인 / 확인한 사실** (Windows 러너가 실측한 표 — 추정이 아니라 CI 출력으로 확인):

  | 항목 | `file_type().is_symlink()` | `is_dir()` | `FILE_ATTRIBUTE_REPARSE_POINT` |
  | :--- | :---: | :---: | :---: |
  | 심볼릭 링크(파일/디렉터리, `mklink`) | true | false | true |
  | 정션(`mklink /J`) | **true** | **false** | true |
  | 볼륨 탑재 지점 | true | false | true |
  | OneDrive 자리표시자 / dedup / appexeclink | **false** | false | true |

  두 가지가 따라온다. ① `std`는 **정션을 링크로 본다**(그래서 `is_symlink()`만으로도 최신 Rust에서는 링크를 건너뛴다 — 다만 이는 표준 라이브러리의 성질이고, 남은 리파스 태그는 링크로 보고되지 않으므로 속성 검사가 필요하다). ② 진짜 함정은 **`fs::metadata()`(링크를 따라감)로 크기를 재고 `is_dir()`로 판단하던 코드**다 — 정션의 `metadata()`는 대상 디렉터리를 돌려주므로 `is_dir()`가 true가 되고, 그때부터 순회는 폴더 밖으로 나가거나 `loop -> .`에서 끝나지 않는다. 실제로 `retention::directory_size`/`Entry::read`가 그랬고 `remove_dir_all` 계획에도 정션이 후보로 올라올 수 있었다.
- **검증된 해결책**:
  - `blackwall_core::links`: `link_at(path) -> io::Result<Option<LinkKind>>`(심볼릭 vs 리파스 포인트), `link_kind_of(&Metadata)`(반드시 `symlink_metadata`/`DirEntry::file_type`처럼 **따라가지 않은** 메타데이터), `is_link`, 그리고 경고 문장 생성기 두 개(순회용·쓰기 차단용).
  - 순회: 디렉터리로 내려가기 **전에** `link_at`(=`symlink_metadata`)을 묻고, 링크면 `skipped_links`를 세고 `"<path>: a symbolic link or junction is not followed"` / `"… a reparse point that is not a symbolic link is not followed"`를 warnings에 남긴다. 숫자를 세는 이유는 "폴더를 봤다"와 "폴더 밖으로 나가지 않았다"가 다른 주장이기 때문이다(`RecoveryScan.skipped_links`, `--recover --json`).
  - 보존: `Entry::read`가 링크를 `ErrorKind::InvalidInput`으로 **거부**하고, `apply()`가 계획에 링크가 들어 있어도 지우지 않고 오류로 보고하며, `directory_size`는 링크를 0바이트로 보고 들어가지 않는다.
  - 디코이: `symlink_metadata`로 먼저 보고 링크면 `withheld + reason=decoy_path_is_link`, 쓰기는 `OpenOptions::create_new(true)`(=CREATE_NEW) — 검사와 쓰기 사이에 링크가 생겨도 **따라 쓰지 않고 `AlreadyExists`로 실패**한다(TOCTOU 봉합).
  - 테스트는 `#[cfg(unix)]` 심볼릭 링크로 같은 세 가지(밖으로 나가기·자기 루프·끊긴 링크)를 고정하고, Windows 정션은 CI 스모크가 `New-Item -ItemType Junction`으로 실제로 만들어 검증한다(정션 생성에는 권한이 필요 없다). 첫 실행에서 **실측값이 내 가정을 뒤집었다**: `skipped_links=2, files_scanned=0`으로 두 정션을 모두 건너뛰었지만 경고 문구는 "symbolic link"였다(정션을 링크로 보는 `std`의 동작) → 표와 문구를 실측에 맞게 고치고, 스모크는 "**각 링크가 이름으로 보고된다**(조용히 건너뛰지 않는다)"를 단언하도록 바꿨다.
- **재발 방지 주의사항**: 크로스 플랫폼 코드에서 "링크"를 `is_symlink()` 하나로 판단하지 말고, **`metadata()`(따라감) 대신 `symlink_metadata`/`DirEntry::file_type`(안 따라감)**을 쓰십시오. 그리고 **쓰기 경로**에도 같은 검사가 필요합니다 — 순회에서 건너뛰는 것만으로는 디코이 이름을 링크로 바꿔치기해 폴더 밖 파일을 덮어쓰는 공격을 막지 못합니다. 마지막으로, 플랫폼 동작을 문서에 표로 적을 때는 **그 플랫폼에서 실제로 돌려본 값**을 적으십시오(이 항목의 첫 표는 틀렸고 CI가 고쳤습니다).

### [KH-088] 읽지 못한 것은 다시 쓰지 않는다 — 삭제·치유·CLI가 공유하는 한 가지 규칙

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/allowlist.rs`, `canary_deploy.rs`, `crates/blackwall-core/src/retention.rs`
- **태그**: `#security` `#rust` `#tooling`
- **상황 / 증상**: 세 가지 요구가 같은 함정을 향하고 있었다. ① `allowlist.json`에서 항목 하나를 지워 달라는 CLI(`--allowlist-remove`), ② 디코이를 다시 놓는 치유, ③ 깨진 `allowlist.json`을 읽는 서비스. ①에서 손상된 파일을 "읽고" 정리된 항목만 다시 쓰면 **사용자가 남긴 모든 결정이 조용히 사라진다**(사용자는 그 프로그램들을 다시 허용해야 하고, 그 사이 예약 백업이 두 번 동결된다). ②에서 디코이 경로에 링크가 있으면 `fs::write`가 링크를 따라가 **보호 폴더 밖**에 파일을 만든다.
- **원인 / 확인한 사실**:
  - `robust::read_artifact_text`는 BOM/UTF-16을 읽고 *고쳐서* 넘겨준다(이건 사용자의 파일이므로 옳다). 그러나 **파싱 자체가 실패한 파일**은 "빈 목록"과 구분되어야 한다.
  - `fs::write`는 경로가 링크면 따라간다. `path.exists()`는 링크를 따라가므로 검사로 쓸 수 없고, 검사와 쓰기 사이에도 시간 틈이 있다.
- **검증된 해결책**:
  - `allowlist::remove_from_file(path, image)`: 읽기 실패/파싱 실패는 **에러**로 돌려주고 파일을 그대로 둔다(호출자는 exit 2). 항목이 없으면 아무것도 쓰지 않는다(바이트 단위로 동일). 있을 때만 `write_file`(같은 폴더 `<name>.json.tmp` → rename)로 원자 교체. 비교는 탐지 경로와 같은 정규화(대소문자·양쪽 구분자·`\\?\`).
  - `canary_deploy::write_new`: `create_new(true)`로 열고 실패하면 `AlreadyExists`→`existing`, 그 외 에러는 보고. 링크는 `symlink_metadata`로 먼저 걸러 `"…: a symbolic link is where a decoy belongs, so nothing was written through it"`.
  - `retention::Entry::read`: `symlink_metadata` 사용 + 링크 거부. `apply()`도 삭제 직전에 한 번 더 확인한다(계획이 손으로 만들어진 경우 대비).
- **재발 방지 주의사항**: "손상된 파일은 비어 있는 파일과 같다"는 가정을 **쓰기 경로**에 가져가지 마십시오. 읽기에서는 관대하게(BOM/UTF-16), 쓰기에서는 엄격하게(파싱 성공한 것만)가 규칙입니다. 그리고 `exists()` + `write()` 조합은 검사가 아니라 희망입니다.

### [KH-089] SCM을 읽어라 — "적용했다"와 "그대로다" 사이에는 `QueryServiceConfig2W`가 있다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/scm_hardening.rs`, `doctor.rs`
- **태그**: `#windows-api` `#security` `#rust`
- **상황 / 증상**: 웨이브 6은 재시작 사다리를 매 기동마다 재적용했지만 **읽어오지는** 못했다(`observe()`가 항상 `None`). 그래서 `--doctor`는 "SCM이 지금 무엇을 갖고 있는지"를 말할 수 없었고, 관리자가 `sc failure`로 되돌렸거나 그룹 정책이 덮었을 때 사용자는 알 수 없었다. `--service-hardening --verify`도 모든 호스트에서 `status=unavailable`이었다.
- **원인 / 확인한 사실**:
  - `QueryServiceConfig2W(hservice, SERVICE_CONFIG_FAILURE_ACTIONS, lpBuffer, cbBufSize, &needed)`: 버퍼가 작으면 `ERROR_INSUFFICIENT_BUFFER`와 함께 **필요한 크기**를 돌려준다(조치가 0개여도 구조체 크기만큼은 필요하다). 두 번째 호출에서 같은 버퍼에 `SERVICE_FAILURE_ACTIONSW`가 채워지고 `lpsaActions`는 **그 버퍼 안**을 가리킨다.
  - `Delay`는 **밀리초**이고 우리 계획은 초 단위다 → 초로 나눠 비교해야 같은 사다리인지 알 수 있다.
  - 비정상 종료 플래그는 별도 레벨 `SERVICE_CONFIG_FAILURE_ACTIONS_FLAG`(`SERVICE_FAILURE_ACTIONS_FLAG` 하나)다.
  - 서비스 없음은 `ERROR_SERVICE_DOES_NOT_EXIST`(1060)이고, `windows::core::Error::code()`는 `HRESULT_FROM_WIN32` 형태이므로 **하위 16비트로 비교**해야 한다(`code & 0xFFFF == 1060`). 접근 거부와 구분하지 않으면 "설치가 깨졌다"가 "설치 안 됨"으로 보인다.
- **검증된 해결책**:
  - `ObservedPlan { ladder: Vec<(FailureAction, u32)>, reset_period_secs, fail_on_nonzero_exit }` — **개수만 비교하면 안 된다**. "5번 재시작"은 1초 간격 5번도 만족하므로, 지연까지 비교해야 "사다리를 지켰다"고 말할 수 있다(`difference()`가 `actions 5/5 (restart/1s,… instead of restart/5s,…)`처럼 이름을 댄다).
  - 버퍼는 `Vec<u64>`로 잡아 8바이트 정렬을 보장하고 `&mut [u8]`로 넘긴다(`Vec<u8>`은 정렬이 1이라 `SERVICE_FAILURE_ACTIONSW` 캐스팅이 UB). `cActions`는 64개 상한으로 자른다.
  - `query() -> RecoveryQuery { WindowsOnly, NotInstalled, Unreadable(String), Configured(ObservedPlan) }` — 네 가지 답을 네 문장으로. `--service-hardening --verify`, `--doctor`가 같은 함수를 쓴다.
- **재발 방지 주의사항**: 설정을 "썼다"는 로그는 설정이 "그대로 있다"는 뜻이 아닙니다. 쓰기 API가 있으면 읽기 API도 구현해 **같은 실행 안에서 재측정**해야 하고, 비교는 값(지연·플래그)까지 해야 합니다.

### [KH-090] 자가진단의 FAIL은 "지금 보호가 안 될 때"만 쓴다 — 드리프트는 WARN + FIXED다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/doctor.rs`
- **태그**: `#tooling` `#rust` `#security`
- **상황 / 증상**: 웨이브 5~7에서 검사가 11개 → 12개로 늘면서 "무엇을 FAIL로 부를 것인가"가 반복해서 문제가 됐다. 재시작 사다리가 `sc failure`로 약해진 상태는 **지금 보호는 정상**이고 **네 번째 크래시 이후**가 위험하다. 이걸 FAIL로 만들면 `--doctor`가 exit 1이 되어, 건강한 설치에서도 붉은 화면이 뜬다.
- **검증된 해결책**:
  - 규칙을 한 줄로 고정: **FAIL = 보호가 지금 작동하지 않는다**(손상된 룰 번들, 쓸 수 없는 데이터 폴더). 설정 드리프트·선택 기능 부재·읽을 수 없는 외부 상태는 **WARN**이다.
  - 드리프트는 WARN + `remediation`(직접 칠 명령: `blackwall-svc --service-hardening` 또는 `sc.exe failure …`), 수리했으면 `fixed=true` + `action`("re-applied … (was actions 3/5 …)"). 수리는 `env.repair && env.elevated`일 때만 시도하고, **쓰기 후 다시 읽어** 결과를 보고한다(수용되었지만 여전히 다르면 `fixed=false` + "still reads differently").
  - 검사는 `check_all_with(env, &dyn RecoveryBackend)`로 주입 가능하게 만들어, Windows에만 있는 5가지 분기(미설치·읽기 실패·일치·드리프트·수리 실패)를 Linux에서 가짜 SCM으로 전부 테스트한다. 실제 백엔드는 `PlatformRecovery` 하나뿐이다.
- **재발 방지 주의사항**: 새 검사를 추가할 때 ① 이 실패가 **지금** 보호를 멈추는가 ② 사용자가 **한 줄로** 고칠 수 있는가 ③ **고칠 수 있는데 고쳤는가**(fixed)를 먼저 정하십시오. 붉은색은 비상용이고, 비상이 아닌 붉은색은 곧 무시됩니다.

### [KH-091] 약한 신호는 한 번만 점수화한다 — 고엔트로피 쓰기와 리네임 버스트가 동결을 만들지 않게

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-core/src/high_entropy.rs`, `crates/blackwall-svc/src/runtime.rs`
- **태그**: `#security` `#rust` `#performance`
- **상황 / 증상**: TDD의 `EntropySpike`(+45)와 `MassModifyOrExtChange`(+50)는 **가중치만 보면 안전**하다(60/100 아래). 그러나 10초 윈도우는 **횟수**를 세므로, 정상 프로그램이 10초에 압축 파일을 세 번 저장하거나 압축을 풀면 135점이 되어 동결된다. 사용자 입장에서 이것은 오탐이 아니라 "제품이 미쳤다"이다. 두 신호는 원래 ETW/관측기가 **경로를 모른 채** 던질 수 있어서, "무엇을 썼는지"로 걸러낼 자리도 없었다.
- **검증된 해결책**:
  - `WeakSignalGuard`(코어, PID당 창 하나·이벤트 이력 없음)가 **횟수 상한**을 진다. 고엔트로피 쓰기는 창당 1회만, 리네임 버스트도 창당 1회만 점수화된다 → 첫 신호가 만료되기 전에 같은 신호가 두 번 들어갈 수 없으므로 **약한 신호 두 개로 100점에 도달하는 경로가 사라진다**(`a_rename_burst_alone_never_reaches_the_critical_threshold`).
  - **정상 컨테이너 표**: `.zip .7z .gz .zst .xz .tar .docx .pdf .jpg .mp4 …`처럼 **압축이 설계인** 확장자는 `benign_container`로 점수화하지 않는다. 확장자는 마지막 성분만(`report.gz.locked`는 해당 없음), 대소문자 무시. `.exe`/`.dll`은 표에 넣지 않는다(패킹된 PE는 slow path 가치가 있다).
  - 리네임은 **새 이름**의 확장자로 판정한다: `report.tmp → report.docx`(압축 해제)는 세지 않고, `report.docx → report.docx.locked`(랜섬웨어)는 센다. 카나리 리네임은 +100 신호와 중복되므로 세지 않는다.
  - 판정 근거는 `incident.json`의 `score_breakdown`으로 나간다 — `facts.rename_burst`, `facts.canary_hit`, `facts.authenticode`, `facts.exclusion`, `suppressed`(거부한 근거)까지. 화면과 지원 번들이 "왜 동결했나"를 추측하지 않게 하려면 숫자를 함께 저장해야 한다.
- **재발 방지 주의사항**: 새 신호를 추가할 때 ① **가중치 × 가능한 횟수**가 임계값을 넘는지 ② 경로를 알 수 있는가(안다면 표로 걸러라) ③ 같은 신호가 한 창에서 두 번 들어올 수 있는가를 먼저 확인하십시오. `on_signal`은 **직접 호출자도** 게이트를 통과한다(우회 경로를 남기면 미래의 관측기가 그리로 간다).

### [KH-092] 지원 번들은 키를 담지 않는다 — `key_hex` 마스킹, 덤프 미포함, 링크 미추적

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/support_bundle.rs`, `crates/blackwall-tray/src/dashboard/{doctor,run}.rs`
- **태그**: `#security` `#tooling` `#rust`
- **상황 / 증상**: "지원 번들 보내주세요"는 사용자가 **가장 위험한 순간**에 하는 행동이다. 격리 폴더에는 복구용 AES 후보 키(`key_candidates.json`)와 프로세스 메모리 원본(`fast_rw_dump.bin`)이 있고, 이 둘이 메일로 나가면 암호화된 문서가 그대로 복호화된다. 반대로 "아무것도 못 보냄"이면 지원이 불가능하다.
- **검증된 해결책**:
  - **복사하지 않는 것**: 덤프와 `key_candidates.json`은 목록에도 없다. 사건은 `pid·score·signals·key_scan.candidate_count·score_breakdown`만 요약한다(개수는 진단에 필요하고 키는 아니다).
  - **필드 단위 마스킹**: JSON을 재귀 순회하며 `SECRET_FIELDS`(=`key_hex`, `auth_key`, `password`, `token`, `secret`, `private_key` …)의 **문자열 값을** `**redacted**`로 바꾸고 개수를 센다. 이름 정확 일치(대소문자 무시)인 이유: "key"를 포함하는 모든 필드를 지우면 `key_scan`·`key_candidates`까지 사라져 보고서가 무의미해진다. 개수는 `manifest.json.redacted_fields`와 보고서 `redacted`에 남는다.
  - **링크 미추적**: 모든 읽기는 `link_at()`(symlink_metadata)을 먼저 통과한다. `rollback.json`이 링크면 복사하지 않고 `skipped_links`에 **경로를 적는다**. 격리 폴더 순회는 **한 단계만** 하고 링크 디렉터리는 들어가지 않는다.
  - **수리 금지**: `DoctorEnv.repair = false`로 고정한다. 번들을 뜨는 행위가 손상 파일을 옮기면 "지원"이 "변조"가 된다(쓰기 프로브가 데이터 폴더를 만들 수 있다는 사실은 문서에 적는다).
  - **manifest 마지막**: 모든 파일의 SHA-256을 담은 `manifest.json`을 **맨 마지막에** 쓴다. 반쯤 만들어진 번들은 manifest가 없고, 그게 반쯤 만들어진 번들의 정직한 설명이다.
- **재발 방지 주의사항**: 번들에 새 파일을 추가할 때 ① 사용자가 **몰래** 들고 나가면 안 되는 바이트가 있는가 ② 그 파일이 **링크일 수 있는가** ③ 읽기 위해 **다른 것을 실행/수리**하는가. 셋 다 "아니오"일 때만 넣으십시오.

### [KH-093] `Start-Process`는 인자를 인용하지 않는다 — 한글·공백 경로는 따옴표와 인코딩 둘 다 필요하다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `scripts/ci-smoke-windows.ps1`, `scripts/vm-test/run-e2e.ps1`, `scripts/vm-test/driver-verify.ps1`, `driver/build-driver.ps1`
- **태그**: `#tooling` `#vm-test`
- **상황 / 증상**: 이 사용자의 홈은 `C:\Users\이재헌`이고 문서 폴더에는 공백이 있다. PowerShell에서 `Start-Process -ArgumentList $array`는 배열을 **공백으로 이어 붙이고 인용하지 않는다** → `--watch-dir C:\Users\이재헌\내 문서`가 두 인자로 도착해 서비스가 `--watch-dir`만 받고 죽는다. CI 러너 경로에는 공백이 없어서 이 버그는 **사용자 PC에서만** 나타난다. `& $exe @args`(호출 연산자)와 `& $exe $a $b`는 PowerShell이 각 인자를 인용하므로 안전하다.
- **검증된 해결책**:
  - `ConvertTo-ArgumentLine` 하나로 통일: 공백/`"`가 있으면 인용하고, **끝 백슬래시를 먼저 두 배로** 만든 뒤(`"C:\Temp\"`의 `\"`는 이스케이프된 인용부호로 읽힌다) 내부 `"`를 `\"`로 바꾼다. 세 스크립트(스모크·E2E·드라이버 검증)에 같은 함수를 두고 모든 `-ArgumentList` 호출을 통과시킨다.
  - `driver/build-driver.ps1`은 `cl`/`link` 명령줄을 **`build.cmd`에 써서** 실행한다. `Set-Content -Encoding ascii`는 저장소 경로의 한글을 `?`로 바꿔 빌드를 깨뜨리므로 `-Encoding Oem`(cmd.exe가 읽는 코드 페이지)으로 쓴다.
  - Rust 쪽은 원래 안전하다(`PathBuf` + `Command::args(&[String])`, 쉘 없음). 확인해야 하는 것은 **스크립트와 MSI/드라이버 도구**뿐이다.
  - CI 스모크는 `%TEMP%\한글 경로 테스트`(코드 포인트로 조립 — 이 파일은 BOM 없는 UTF-8이고 PS 5.1은 한글 리터럴을 ANSI로 읽는다, KH-004) 아래에서 `--recover`·`--allowlist-check`·`--support-bundle`을 실제로 돌리고, 문서가 한글 경로를 **그대로 되돌려 주는지** 단언한다.
- **재발 방지 주의사항**: 새 스크립트에서 외부 exe를 띄울 때 `-ArgumentList`에 배열을 그대로 넘기지 마십시오. 경로가 들어가는 인자는 반드시 위 함수를 통과시키고, 경로가 들어간 **파일**(.cmd/.bat/.rsp)을 쓸 때는 인코딩을 명시하십시오.

### [KH-094] 로그 경로를 한 곳에서 결정하라 — 기본값이 없으면 지원 번들은 영원히 `missing`이다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/config.rs`(`effective_log_file`), `logging.rs`, `support_bundle.rs`, `doctor.rs`, `hygiene.rs`, `main.rs`
- **태그**: `#tooling` `#rust` `#security`
- **상황 / 증상**: SCM은 서비스를 **인자 없이** 띄운다. 그런데 로그 파일은 `--log-file`이 있을 때만 열렸고, 없으면 stdout으로만 썼다 — Session 0에서 stdout은 아무도 읽지 않는 구멍이다. 결과적으로 **설치된 서비스는 로그를 남기지 않았고**, `--support-bundle`은 사용자가 가장 먼저 요구하는 자료를 `missing`으로만 적을 수 있었다. `--doctor`·`--prune-only`도 "로그가 없다"는 답을 하거나 회전할 파일을 몰랐다.
- **검증된 해결책**:
  - **결정은 한 함수**: `config::effective_log_file(options) -> Option<PathBuf>` — ① `--log-file`(항상 이긴다) ② `--no-log-file`(명시적 침묵) ③ `<data dir>\logs\blackwall-svc.log`. 서비스 루프·doctor·지원 번들·`--prune-only`가 **모두 이 함수**를 쓴다. 두 곳에서 경로를 유도하면 "로그가 없다"와 "로그가 자라고 있다"가 동시에 참이 된다.
  - **데이터 폴더를 따른다**: `<data dir>`는 `--intel-dir`의 부모(= `%ProgramData%\BlackWall`). 그래서 `--intel-dir D:\bw\intel`로 띄운 실행(테스트·두 번째 데이터 폴더)은 `D:\bw\logs\...`에 쓴다 — 테스트가 `%ProgramData%`를 오염시키지 않고, 번들이 같은 폴더를 본다.
  - **회전은 시작과 주기 양쪽**: `Logger::new`가 열기 전에 `rotate_log(8 MiB, keep 3)`을 시도하고, 서비스는 6시간마다 `hygiene::run`으로 다시 회전한다. 회전 실패는 치명적이지 않다(로그가 계속 커질 뿐, 보호는 돈다).
  - **링크는 쓰지 않는다**: 로그의 부모 폴더나 파일 자체가 링크면 `ErrorKind::InvalidInput`으로 열기를 거부하고 콘솔로 폴백한다. SYSTEM 토큰으로 `logs\blackwall-svc.log -> C:\Windows\System32\drivers\etc\hosts`에 append하면 로그 한 줄이 그 파일의 편집이 된다(KH-087의 쓰기 판).
  - **번들은 후보를 나열한다**: `--log-file`(있으면)·그 `.1`·기본 경로·기본 `.1`·옛 이름(`svc.log`, `logs/svc.log`)을 **모두** 시도하고, 없으면 경고에 **시도한 경로 전부와 기대 경로**를 적는다. "없다"는 답도 사용자가 다음에 무엇을 볼지 알려 줘야 한다.
- **재발 방지 주의사항**: 새 산출물(로그·감사·캐시)을 추가할 때 ① **인자 없는 설치**에서 그 파일이 만들어지는가 ② 그 경로를 소비하는 쪽(번들·doctor·정리)이 **같은 함수**로 유도하는가 ③ 그 경로가 링크일 수 있는가를 확인하십시오.

### [KH-095] 검증 전에 ETag를 쓰지 마라 — 한 번의 깨진 응답이 영원한 "최신"이다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-intel/src/updater.rs`(`Updater::check`)
- **태그**: `#updater` `#security` `#rust`
- **상황 / 증상**: 조건부 GET은 `If-None-Match`로 트래픽을 아낀다. 문제는 **ETag를 먼저 저장하고 매니페스트를 나중에 검증**하던 순서였다. 응답이 잘렸거나(프록시·캡티브 포털) 검증에 실패한 매니페스트라도 ETag는 디스크에 남고, 다음 확인은 그 ETag를 보내 `304 Not Modified`를 받는다 — **그 릴리스는 영원히 적용되지 않는데 로그는 "최신"이라고 말한다**. 자동 업데이트에서 이건 조용한 정지다(규칙은 영원히 낡는다).
- **검증된 해결책**:
  - 순서를 뒤집는다: 파싱 → `validate()` → **그 다음에** ETag 저장. 실패하면 아무것도 캐시되지 않으므로 다음 실행이 무조건 다시 받는다. 테스트: `a_manifest_that_does_not_validate_does_not_cache_its_etag` — 실패 후 두 번째 check의 `if_none_match`가 `None`이고 좋은 릴리스가 보인다.
  - 응답 본문에도 상한을 둔다: 매니페스트 64 KiB, 서명 문서 4 KiB. 서명을 확인하기 **전에** 읽는 바이트는 전부 공격자가 고른 크기다(`response.json()`이 기가바이트를 파싱할 수 있었다).
- **재발 방지 주의사항**: 캐시·검증자(ETag, Last-Modified, 해시)를 저장하는 코드는 **"검증을 통과한 뒤"** 에만 쓰십시오. 순서가 뒤집히면 실패가 캐시된다.

### [KH-096] 서명된 옛 릴리스는 업데이트가 아니다 — 버전은 경로 조각이고, 바닥은 설치본이다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-intel/src/updater.rs`(`safe_version`, `RuleVersion`, `installed_version`, `is_link`)
- **태그**: `#updater` `#security`
- **상황 / 증상**: 두 가지가 동시에 비어 있었다. ① **버전이 경로 조각**이라는 사실: 스테이징은 `staging\<version>`이고, 문자 검사(`alnum . - _`)만 하던 시절 `version: ".."`는 통과했다. 그러면 `remove_dir_all(staging\..)`이 **intel 폴더 자체**를 지운다. 서명이 유효해도 마찬가지다 — 경로 탈출은 서명과 무관한 결함이다. ② **롤백 공격**: 서명이 유효한 *옛* 매니페스트(미러의 낡은 자산, 재생된 릴리스)를 받으면 이미 고친 구멍이 있는 규칙으로 되돌아간다. 당시 `apply`는 설치된 버전을 아예 읽지 않았다.
- **검증된 해결책**:
  - `RuleVersion`(숫자 1~4조각 + 선택적 `-rc`)으로 **파싱되는 것만** 버전으로 인정한다: `2026.12.1` O, `..`/`v1.2`/`2026..1`/`2026.12.1/..` X. 스테이징 경로는 이 파싱 결과에서만 만든다.
  - **버전 단조성**: `applied.json`의 버전이 바닥이다. `candidate < installed` → 거부("downgrade is not an update"). `== installed`는 바이트가 같을 때만 재설치(멱등 repair/retry), **다르면 거부**(같은 버전을 다른 바이트로 갈아치우는 것은 교체다). `applied.json`이 없는 옛 설치는 비교할 바닥이 없으므로 서명·크기·해시 검사를 그대로 통과해야 한다.
  - **`min_app_version`을 실제로 집행**: 앱 버전(`CARGO_PKG_VERSION`)보다 높은 최소 버전을 요구하는 릴리스는 거부한다(스캐너 기능이 없는 빌드에 그 규칙을 넣지 않는다).
  - **링크 거부**: `staging\<version>`·스테이징 루트·활성 폴더가 링크면 아무것도 쓰지 않는다(`is_symlink` + `FILE_ATTRIBUTE_REPARSE_POINT`; `blackwall-intel`은 `blackwall-core`에 의존하지 않으므로 같은 규칙을 최소 형태로 다시 둔다).
  - 주의: 두 형태 모두 **다음 실행에서 파일을 지우기 전에** 검사한다. "지우고 나서 확인"은 이미 늦다.
- **재발 방지 주의사항**: 사용자·원격 입력으로 경로 조각을 만들 때 ① `..`·`.`·구분자·콜론이 **파싱 단계에서** 불가능한가 ② 삭제/rename 전에 링크 검사를 하는가 ③ "더 새 것"을 확인하지 않고 덮어쓰는가를 보십시오.

### [KH-097] 증거와 결정을 분리하라 — 해시가 바뀌었다는 사실은 업데이트인지 교체인지 말하지 않는다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/allowlist.rs`(`MismatchTriage`, `version_folder`), `artifacts.rs`, `runtime.rs`, `main.rs`, `crates/blackwall-tray/src/dashboard/{incident,overview}.rs`
- **태그**: `#security` `#ui`
- **상황 / 증상**: 사용자가 허용한 프로그램이 스스로 업데이트하면(`chrome.exe`가 `…\Application\120.0.6099.109\`에서 바뀜) 해시가 달라져 동결된다. 이때 화면에 "해시가 바뀌어 차단됨"만 있으면 사용자는 **자기가 허용한 프로그램이 왜 멈췄는지** 모른 채 보안을 끄거나, 반대로 진짜 교체를 업데이트로 오해해 재개한다. 둘 다 나쁘다.
- **검증된 해결책**:
  - **측정만 한다**: `MismatchTriage`가 ① 현재 파일의 Authenticode 판정 ② 경로에 버전 형식 폴더가 있는가(`120.0.6099.109`, `app-1.0.9034`, `v2.1` — 순수 문자열 판정, Linux에서 테스트) ③ 승인이 얼마나 오래됐는가(`allowlist` 항목의 `added_at_ms`)를 모아 `evidence`로 남긴다. `likely_update = 서명 있음 && 버전 폴더` 이며, **이것은 결정이 아니다**.
  - **두 갈래로 안내한다**: `incident.json.allowlist.if_update`("정품이면 [오탐: 재개]로 새 파일을 승인 — 승인은 경로가 아니라 해시에 묶인다")와 `if_not_update`("재개하지 말고 `--support-bundle`로 기록 보관, 낡은 승인은 `--allowlist-remove`"). 배너는 `likely_update`에 따라 **첫 문장만** 바꾼다.
  - **보안은 그대로**: 동결은 이미 끝났고 `bypass`는 꺼진 채다. 재개는 사용자가 누르는 버튼이고, 그 승인은 새 해시에 묶여 다음 교체에 다시 판단된다. 자동 재개·자동 화이트리스트는 없다.
  - `--allowlist-check`도 같은 triage와 두 갈래 문장을 출력해, 사건이 생기기 **전에** 같은 답을 얻을 수 있게 한다(JSON 필드 포함).
- **재발 방지 주의사항**: "왜 막았나"를 설명하는 기능을 만들 때 ① **증거**(측정값)와 **결정**(막을지 말지)을 다른 필드에 두십시오 ② 증거가 결론처럼 읽히는 문장을 쓰지 마십시오("업데이트입니다" X, "업데이트일 수 있습니다 — 확인할 것: …" O) ③ 설명이 자동 조치를 켜지 않게 하십시오.

### [KH-098] 의사·복구·탈출구가 묻는 대상은 멈출 수 있다 — 유한 대기로 물어라

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-core/src/robust.rs`(`with_deadline`, `DeadlineError`), `crates/blackwall-svc/src/flt_port.rs`(`PORT_PROBE_BUDGET_MS`, `PortProbe::TimedOut`), `crates/blackwall-svc/src/doctor.rs`(`check_kernel_port`), `crates/blackwall-svc/src/wfp.rs`(정리 예산), `crates/blackwall-svc/src/isolation.rs`(`PURGE_BUDGET_MS`)
- **태그**: `#etw` `#driver` `#hardening` `#rust`
- **상황 / 증상**: `--doctor`의 첫 검사는 `FilterConnectCommunicationPort`로 미니필터 포트에 붙는다. 이 API에는 타임아웃 인자가 없다. 드라이버가 로드되어 있지만 **멈춰 있으면**(필터 안에서 브레이크, 자체 I/O에서 교착) 이 호출은 돌아오지 않고, 사용자가 원인을 찾으려고 연 진단 명령이 그대로 멈춘다. `--unisolate`의 WFP 열거·삭제도 같은 성질이라, 탈출구가 함께 잠긴다.
- **검증된 해결책**:
  - `robust::with_deadline(budget, work)` — 작업을 워커 스레드에서 돌리고 `recv_timeout`으로 회수한다. 스레드는 **detach**한다(Rust에서 syscall 안의 스레드를 안전하게 중단할 수 없고, 호출자는 출력 후 곧 종료하는 원샷 CLI다). 중요한 것은 **호출자가 절대 막히지 않는 것**이다.
  - 포트 프로브는 3초(`PORT_PROBE_BUDGET_MS`) → `PortProbe::TimedOut`이라는 **별도 상태**로 보고한다. "실패(권한/프로토콜)"와 "무응답(교착)"은 사용자가 할 일이 다르다 — 전자는 관리자 권한, 후자는 언로드/재부팅이다.
  - WFP 정리에는 **전체 예산**(`PURGE_BUDGET_MS` = 20초)을 두고 레이어 사이·삭제 루프 안에서 `Instant::elapsed`로 확인한다. 예산을 넘으면 `PurgeOutcome.budget_exceeded`를 세우고 남은 일을 포기한 뒤, 보고서는 `partial` + "재부팅이 확실한 길"로 끝난다. **마커는 지우지 않는다**(다음 기동이 다시 정리한다).
  - 테스트: `a_bounded_call_that_never_answers_is_a_timeout_not_a_hang`(120ms 예산, 5초 작업 → 1초 안에 반환), `a_cleanup_that_ran_out_of_budget_keeps_the_marker_and_says_reboot`.
- **재발 방지 주의사항**: 커널·서비스·드라이버에 묻는 진단 경로를 새로 만들 때 ① 이 호출이 **멈출 수 있는가** ② 멈췄을 때 사용자가 기다리는 것이 합당한가 ③ 무응답을 "실패"와 **다른 상태**로 보고하는가를 확인하십시오. 타임아웃은 "검사를 건너뛴다"가 아니라 "무응답이라고 말한다"여야 합니다.

### [KH-099] `TaskbarCreated`는 top-level 창에만 온다 — 메시지 전용 창의 트레이 아이콘은 셸 재시작 뒤 영원히 사라진다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-tray/src/notify.rs`(balloon: `window`, `wnd_proc`, `add_icon`, `pump_shell_recovery`), `crates/blackwall-tray/src/taskbar.rs`(`ShellRecovery`), `crates/blackwall-tray/src/tray_win.rs`
- **태그**: `#tray` `#win32` `#ui`
- **상황 / 증상**: `explorer.exe`가 재시작하면(업데이트·크래시·사용자가 작업 표시줄을 죽임) 세션의 **모든 알림 영역 아이콘이 지워진다**. 셸은 `RegisterWindowMessageW("TaskbarCreated")`를 **모든 top-level 창에 브로드캐스트**해 다시 넣으라고 알린다. BlackWall의 방패 아이콘은 `tray-icon` 0.19가 스스로 처리하지만, **풍선 아이콘은 `HWND_MESSAGE`(메시지 전용 창)에 붙어 있었다** — 메시지 전용 창은 top-level이 아니므로 브로드캐스트를 받지 못한다. 증상은 조용하다: `Shell_NotifyIconW(NIM_MODIFY)`가 `FALSE`를 돌려줄 뿐, 사용자는 "동결됐다"는 알림이 끊긴 것을 나중에야 안다.
- **검증된 해결책**:
  - 풍선 창을 **숨은 top-level 창**으로 만든다: `WS_POPUP` + `WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE`, `WS_VISIBLE` 없음, 0×0. 작업 표시줄·Alt+Tab·클릭 영역에 나타나지 않으면서 브로드캐스트는 받는다.
  - **창 프로시저에서는 세지 않는다**: `TaskbarCreated`를 받으면 카운터만 올리고(`PENDING_RESTARTS`), `NIM_ADD`는 트레이 루프(`pump_shell_recovery`, 50ms 주기)와 `BalloonSink::show`가 한다. 창 프로시저 안에서 셸을 호출하면 자신에게 재진입할 수 있다.
  - **스로틀은 하되 영구 억제는 하지 않는다**(`taskbar::ShellRecovery`): 재추가 간격 1초, 그 안의 메시지는 **하나의 대기 재추가로 접힌다**(가장 이른 due 시각 유지 — 스트림이 계속 와도 영원히 미루지 않는다). 폭주(60초에 4회 이상)는 `storm=true`로 기록한다. 즉시 재추가가 일어나면 대기분은 취소한다(아이콘 깜빡임 방지).
  - **`NIM_MODIFY` 실패는 증거다**: 아이콘이 없다는 뜻이므로 5초 간격으로 1회 `NIM_ADD` 후 재시도한다(`on_balloon_failed`). 영구 고장 셸에서 폴마다 `NIM_ADD`하는 것을 막는 것이 간격이다.
  - 검증: Linux 단위 테스트 13개(`ShellRecovery`) + `--taskbar-selftest`(고정 스크립트: re_add → deferred → due_early=false → re_add → storm → heal/skipped) + Windows 스모크가 그 출력을 단언. `explorer.exe`를 재시작하는 일은 CI 잡 안에서 불가능하므로 **결정표를 출력으로 고정**했다.
- **재발 방지 주의사항**: 알림 영역·셸 통합을 만들 때 ① 브로드캐스트를 받는 창인가(top-level인가) ② 재추가가 **상태(아이콘·툴팁·메뉴)** 를 복원하는가 ③ 폭주 시 영구 억제하지 않는가 ④ "실패"가 조용한 `FALSE`인 API에서 실패를 **증거로 승격**했는가를 확인하십시오.

### [KH-100] 꽉 찬 디스크는 "권한 없음"으로 보인다 — 쓰기 전에 계산하고, 임시 파일은 실패해도 지워라

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-core/src/space.rs`(`SpacePolicy`·`SpaceVerdict`·`forecast`), `crates/blackwall-core/src/recover.rs`(`plan_space`, `apply_scan_guarded`, `write_atomic`, `move_to_backup`), `crates/blackwall-svc/src/space_probe.rs`(`GetDiskFreeSpaceExW`/`df`), `crates/blackwall-svc/src/recover_cli.rs`(`EXIT_NO_SPACE`, `--space-available`)
- **태그**: `#recovery` `#hardening` `#rust`
- **상황 / 증상**: 복구 배치는 검증된 파일마다 평문을 쓴다. `C:`가 거의 찼으면 앞의 몇 개는 성공하고, 그 다음 `write_all`이 `ERROR_DISK_FULL`(112)이나 `ERROR_HANDLE_DISK_FULL`로 실패한다. 사용자에게 보이는 것은 파일별 "access denied"/"not enough space"이고, 폴더에는 **`.bwrecover-….tmp` 반쪽 파일**이 남는다 — 어느 문서가 온전한지 알 수 없다. 원인은 ① 공간을 **쓰기 전에 계산하지 않은 것** ② `write_atomic`이 `File::create` 뒤 `write_all` 실패 시 임시 파일을 지우지 않은 것 ③ 백업 이동이 **읽기 전용 원본**에서 `MoveFileEx` 거부(Windows는 `FILE_ATTRIBUTE_READONLY` 파일의 rename/delete를 거부)로 실패한 것이다.
- **검증된 해결책**:
  - 평문 크기는 `BWLK` 헤더에 있으므로 **정확한 합**을 낸다(추정 아님). 여유 마진은 32 MiB 또는 5% 중 큰 값(`SpacePolicy`) — 파일시스템 메타데이터·동시에 존재하는 임시 파일·배치가 도는 동안의 다른 사용을 덮는다.
  - 판정은 4가지: `fits` / `tight`(마진의 1/4 미만이 남음, 막지는 않음) / `short`(부족분 명시, **시작 거부**) / `unknown`(플랫폼이 못 알려줌 → **막지 않는다**: 공간을 모른다고 사용자 파일 복구를 거부하는 것이 더 나쁘다).
  - `files == 0`인 배치는 **절대 막지 않는다** — 두 번째 `--recover`(이미 다 된 상태)가 꽉 찬 디스크에서 "이미 복구됨"을 말하지 못하면 안 된다.
  - 대형 배치는 16파일마다 다시 측정하고, 마진보다 적게 남으면 **파일 사이에서** 멈춘다(체크포인트는 이미 저장됨 → `--resume`으로 이어서).
  - 출구: `EXIT_NO_SPACE = 5` + `--recover --json`의 `space{verdict,needed_bytes,available_bytes,shortfall_bytes}` + `space_blocked: true`. **드라이런에서도 같은 계획**을 싣는다(위저드가 `[복구]` 누르기 전에 경고). `--space-available <BYTES>`로 꽉 찬 디스크를 **예행**한다(CI).
  - `write_atomic`은 실패 시 임시 파일을 지운다. 백업 이동은 평범한 rename이 실패하고 원본이 읽기 전용일 때만 속성을 풀고 1회 재시도하며, 그 사실을 `notes`에 남긴다.
  - 테스트: core 17개(`a_full_disk_stops_the_batch_before_the_first_file`, `a_volume_that_runs_out_mid_batch_stops_between_files`, `a_write_that_fails_leaves_no_temporary_behind`, `a_read_only_original_can_still_be_moved_to_the_backup_folder`, `files_that_will_not_be_written_are_not_counted_against_the_disk` …) + svc 2개(exit 5 / 드라이런 0).
- **재발 방지 주의사항**: "여러 파일을 쓰는" 기능을 만들 때 ① 총 필요량을 **쓰기 전에** 계산했는가 ② 모를 때의 기본값이 **진행**인가(차단이 아님) ③ 실패가 임시 산출물을 남기지 않는가 ④ 공간 부족을 **다른 exit code/문장**으로 말하는가를 확인하십시오.

### [KH-101] 방화벽 엔진이 멈춰 있으면 "관리자 권한"이 아니라 "BFE가 멈췄다"고 말해야 한다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/firewall.rs`(`FirewallState`, `state_from_service_state`, `query`), `crates/blackwall-svc/src/isolation.rs`(`run_escape_with`), `crates/blackwall-svc/src/doctor.rs`(`check_firewall_engine`)
- **태그**: `#wfp` `#doctor` `#hardening`
- **상황 / 증상**: WFP의 모든 실패를 "관리자 권한 필요"로 안내하던 시절, **BFE(Base Filtering Engine) 서비스가 정지**된 PC에서는 `FwpmEngineOpen0`이 `FWP_E_SERVICE_NOT_RUNNING`(`0x8032_000C`)으로 실패했다. 사용자는 전원을 켜도 안 되는 안내를 받았고, 더 나쁘게는 `--doctor`의 격리 검사가 그 실패를 `NotEvaluated`로 접어 **PASS**로 보고했다 — 실제로는 **아무 방화벽도 집행되지 않는** 상태였다(BlackWall의 호스트 격리도, Windows 방화벽도).
- **검증된 해결책**:
  - 상태를 **WFP보다 먼저 SCM으로** 읽는다(`firewall::query`: `OpenSCManagerW` → `OpenServiceW("BFE")` → `QueryServiceStatusEx`). `dwCurrentState` → `Running` / `Stopped{label}` / `NotInstalled` / `Unknown` / `NotEvaluated` 분류는 숫자 매핑 함수로 분리해 Linux에서 전수 테스트한다.
  - `nothing_can_be_filtered()`는 **Stopped/NotInstalled만** 참이다. `Unknown`은 참이 아니다 — SCM 조회 실패를 "격리가 풀렸다"로 바꾸면 사용자가 잘못된 결정을 한다.
  - `--unisolate`: 엔진이 멈춰 있으면 **WFP에 아무것도 묻지 않고**(묻으면 실패가 권한 오류처럼 보인다) `status=clean` + `firewall_engine=stopped` + `net start bfe` 안내 + `elapsed_ms`. 마커는 지운다(남은 격리는 없다).
  - `--doctor`: **13번째 검사 `firewall-engine`**. `FAIL`은 보호가 실제로 꺼진 경우(Stopped/NotInstalled)에만, `Unknown`은 WARN(KH-090 규칙). 대시보드 슬롯 목록에도 추가(순서는 끝에 붙임, KH-082).
  - 테스트: `firewall` 6개(상태 매핑·unknown 낙관 금지), `isolation` 3개(멈춘 엔진은 묻지 않음 / unknown은 그대로 정리 / 예산 초과는 마커 유지), doctor JSON 검사 수 12→13.
- **호스트 전용 단정 주의**: `query()`를 `NotEvaluated`와 비교하는 테스트를 그대로 두면 Windows 네이티브 테스트에서 **실제 BFE 상태**가 나와 실패한다(Wave 10 첫 CI 실행). 플랫폼 의존 함수의 테스트는 `#[cfg(not(windows))]`/`#[cfg(windows)]`로 답을 나누고, Windows 쪽은 "분류된 상태 중 하나"를 단정한다.
- **재발 방지 주의사항**: 플랫폼 서비스에 의존하는 기능에서 실패 코드를 해석할 때 ① 그 실패가 **권한**인지 **서비스 정지**인지 구분했는가 ② 서비스 정지는 "보호가 꺼졌다"는 사실이므로 PASS로 접지 않았는가 ③ 상태를 모를 때 낙관(정상)으로도 비관(격리 해제)으로도 단정하지 않았는가를 확인하십시오.

### [KH-102] 이름이 이미 있는 파일은 덮지 않는다 — 세 가지 답과, 링크를 통과하지 않는 이름 찾기

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-core/src/recover.rs`(`ConflictPolicy`·`ConflictOutcome`·`resolve_target`·`numbered_name`·`find_identical`·`Slot`), `crates/blackwall-svc/src/recover_cli.rs`(`on_conflict`, `renamed`, `overwritten`, `conflict_skipped`, `skip_reason`), `crates/blackwall-svc/src/cli.rs`(`--on-conflict`)
- **태그**: `#recovery` `#hardening` `#rust`
- **상황 / 증상**: 복구된 평문은 원래 이름으로 쓰인다. 그 이름에 이미 파일이 있으면(사용자가 클라우드에서 되돌려 놓았거나, 랜섬웨어가 남긴 쓰레기이거나, 다른 백업 도구가 만든 사본) 예전 코드는 `report.docx.recovered`, `report.docx.recovered.2` … 로 이름을 밀었다. 세 가지 문제가 있었다: ① 사용자가 "내 파일이 어디 갔나"를 찾기 어려운 이름(확장자 뒤에 붙은 접미사는 탐색기 미리보기·연결 프로그램이 열지 못한다) ② **두 번째 실행마다 사본이 하나씩 늘었다**(`(recovered 1)`이 이미 있는데 새 이름을 또 골랐다) ③ 점유 판정이 `Path::exists()`라 **링크를 따라갔다** — 그 이름이 다른 곳을 가리키는 링크면 "쓰기"가 폴더 밖 파일의 편집이 된다(KH-087의 쓰기 판).
- **검증된 해결책**:
  - 정책을 값으로 만든다: `ConflictPolicy::{Skip, Rename, Overwrite}`, 기본 `Rename`. `ApplyOptions.overwrite: bool`은 그대로 두고 `on_conflict: Option<ConflictPolicy>`가 `None`이면 `overwrite`에서 답을 유도한다 — 기존 호출자(트레이 위저드·스모크·E2E)의 의미가 바뀌지 않는다. 서로 모순되는 조합(`--overwrite` + `--on-conflict skip`)은 **사용 오류(exit 2)**로 거절한다: 둘 중 하나를 조용히 고르면 사용자는 어느 파일이 교체됐는지 모른다.
  - `rename`은 **확장자 앞**에 번호를 넣는다(`report (recovered 3).docx`). 확장자 없는 이름·`.recovered`로 끝나는 이름은 끝에 붙인다. 999개까지 시도하고, 전부 점유면 그 파일은 "쓸 곳이 없다"로 보고한다(덮지 않는다).
  - 점유 판정은 `symlink_metadata` + `links::link_kind_of`로 4가지: `Free` / `Plain` / `Link(kind)` / `Unreadable`. **링크는 절대 쓰지 않는다** — `rename`은 다음 번호로, `skip`은 사유와 함께 남기고, `overwrite`(유일하게 파일을 교체하는 정책)는 링크 자리를 **거부**한다(읽기 전용 재시도가 경로를 통해 대상의 속성을 건드릴 수 있기 때문). `Unreadable`은 "점유됐다"가 아니라 "모른다"이므로 쓰기를 시도하고 **OS의 오류를 그대로** 보고한다(부모가 파일인 경우 등).
  - **재실행 멱등성**: 정책이 `overwrite`가 아니면 이름을 고르기 *전에* 자기 이름 + `(recovered 1..64)` 후보 중 **크기가 같은 것만** 읽어 해시를 비교하고, 같으면 "이미 복구됨"으로 건너뛴다. 크기 필터가 비용을 사실상 0으로 만든다(대부분 1회 `stat`). 이로써 버튼을 두 번 눌러도 사본이 늘지 않는다.
  - `--recover --json`에는 `on_conflict`, `renamed`, `overwritten`, `conflict_skipped`, 파일별 `conflict`(`renamed`/`overwritten`, 없으면 생략)와 `skip_reason`을 싣는다. 사람용 출력은 `conflict=renamed (…)` 한 줄과 요약 문장 3종.
  - 테스트: core 8개(`the_conflict_policy_is_parsed_case_insensitively_and_overwrite_keeps_its_meaning`, `skip_policy_leaves_a_taken_name_alone_and_says_why`, `overwrite_policy_replaces_the_file_and_says_that_it_did`, `a_second_run_over_a_taken_name_writes_no_third_copy`, `a_link_at_the_target_name_is_never_a_place_to_write`, `a_numbered_name_keeps_the_extension_where_a_shell_expects_it` …) + svc 5개(문서 필드·직렬화·skip 2건) + Windows 스모크 4묶음(rename/skip/재실행/모순).
- **재발 방지 주의사항**: 파일을 "원래 이름"으로 쓰는 기능을 만들 때 ① 덮을지 말지를 **정책 값**으로 두고 기본값이 안전한가 ② 점유 판정이 링크를 따라가지 않는가 ③ 같은 작업을 두 번 했을 때 **산출물이 늘지 않는가** ④ 이름을 고른 뒤 다시 확인했는가(후보 선택과 실제 쓰기 사이)를 확인하십시오. "이름이 다르면 안전하다"는 착각의 반대 사례가 `report.docx.recovered`입니다 — 안전하지만 쓸모없는 이름입니다.

### [KH-103] 크래시 루프는 로그가 아니라 원장(ledger)으로 판정한다 — 시작·정상 종료 마커와 인스턴스 락 순서

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-core/src/crash.rs`(`CrashLedger`·`CrashState`·`CRASH_LOOP_WINDOW_MS`), `crates/blackwall-svc/src/main.rs`(`run_service_loop` 0b2 / 7.1), `crates/blackwall-svc/src/doctor.rs`(`check_crash_loop`, 14번째)
- **태그**: `#hardening` `#doctor` `#rust`
- **상황 / 증상**: "이 방어 프로그램이 계속 죽고 있나?"에 답할 수단이 없었다. 로그는 꼬리를 읽고 파싱해야 하고, **기동 중에 죽는 서비스는 로그를 열지도 못해 아무 흔적이 없다**. SCM 장애 카운터는 `sc failure` 한 번에 초기화되고, 트레이는 서비스에 붙지 못하면 그냥 호박색이 될 뿐이다. 즉 사용자가 보는 "빨간 방패"와 "서비스가 5분마다 재기동"이 같은 화면이었다.
- **검증된 해결책**:
  - `<data>\crash_state.json`에 **이벤트 원장**을 둔다: `start` / `clean_exit` / `unclean_exit` (+ `starts_total`·`clean_total`·`unclean_total`, `crash_loop_at_ms`, `last_clean_shutdown_ms`). 스키마 1, 모든 필드에 serde 기본값.
  - **죽음은 다음 기동이 기록한다**: 원장의 마지막 이벤트가 `start`인데 새 `start`가 오면 그 사이의 종료는 **비정상**이다(프로세스가 죽어서 아무것도 쓸 수 없었다). 시각은 그 실행의 시작 시각을 쓴다 — 그 죽음의 정직한 근사값이다.
  - **루프 판정**: 10분 창 안의 `unclean_exit` ≥ 2(그리고 그 사이에 `clean_exit` 없음). SCM 사다리(5/15/30/60/300초)를 생각하면 "매번 죽는 서비스"는 두 번째에서 걸리고, 정전·작업 관리자 강제 종료 한 번은 절대 루프가 되지 않는다. 창 밖의 죽음은 **집계에만** 남는다("24시간에 3회 비정상 종료"는 말할 가치가 있지만 루프는 아니다).
  - **순서가 정확성이다**: `begin_start()`는 **인스턴스 락을 잡은 뒤**에 호출한다. 중복 기동이 원장을 쓰면 돌고 있는 서비스를 죽은 것처럼 만들 수 있다. 정상 종료 마커는 **플러시 7단계가 모두 끝난 뒤**(`record_step` 이후, ETW 정지 직전) 쓴다 — 끝나지 않은 종료를 "정상"이라고 주장하지 않기 위해서다(KH-080과 같은 규칙).
  - **알람은 치유되면 사라진다**: `crash_loop_at_ms`가 `last_clean_shutdown_ms`보다 이르면 "이미 회복된 과거"다. 이 규칙이 없으면 한 번 나쁜 오후를 보낸 PC가 영원히 빨간 검사를 달고 산다.
  - 실패는 **전부 경고**: 파일이 없거나, 비었거나, 깨졌거나(BOM 포함), 더 새 스키마여도 서비스는 그대로 기동한다. 원장은 보호를 막을 자격이 없다(KH-060). 다만 파싱 실패·BOM은 의사에게 WARN으로 알린다(사용자가 메모장으로 열어 저장하면 BOM이 붙는다 — `serde_json`은 BOM을 거부하므로 **원장이 스스로 벗긴다**).
  - 상한: 이벤트 32개 / 24시간. 200회 재기동을 넣어도 파일은 8 KiB 미만(단위 테스트로 고정).
  - `--doctor` **14번째 검사 `crash-loop`**: 루프가 **미해결**이면 FAIL(지금 보호가 안 된다 — KH-090), 24시간 내 비정상 종료 1회 이상은 WARN, 기록 없음은 PASS. 힌트는 `--support-bundle <DIR>`을 지목한다(번들 안의 `doctor.json`이 이 검사를 포함한다). 대시보드 슬롯에도 **끝에** 추가(KH-082).
  - 테스트: core 11개(죽음 1회≠루프, 2회=루프, 정상 종료가 알람을 지움, 창 밖, 손상/BOM/빈 파일, 상한, 왕복) + doctor 2개 + Windows 스모크(실 콘솔 1회 실행 → `start`+`clean_exit`; 조작한 루프 파일 → FAIL + exit≠0 + 힌트; 정상 종료 추가 → FAIL 아님).
- **재발 방지 주의사항**: "반복 실패"를 판정하는 기능을 만들 때 ① 실패를 **누가 언제** 기록하는가(죽는 프로세스는 아무것도 못 쓴다 → 다음 실행이 기록해야 한다) ② 판정 창이 **정상적인 재시작**을 루프로 만들지 않는가 ③ 한 번의 회복 뒤 알람이 사라지는가 ④ 원장 쓰기가 보호 기동보다 뒤에 있는가(락 뒤) ⑤ 원장이 깨져도 제품이 멈추지 않는가를 확인하십시오.

### [KH-104] MSI가 컴파일된다는 것은 내용이 있다는 뜻이 아니다 — `msiexec /a`로 포장을 뜯어 검증하라

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `scripts/ci-smoke-windows.ps1`(`Invoke-MsiUnpackCheck`), `installer/BlackWall.wxs`
- **태그**: `#tooling` `#installer` `#hardening`
- **상황 / 증상**: `wix build`가 성공하고 MSI가 0바이트가 아니라는 것까지만 확인했다. 그런데 `<File Source="$(var.SourceDir)\blackwall-svc.exe">`의 경로가 틀리거나, `<ifdef DriverDir>` 블록이 조용히 빠지거나, `<Directory>`가 잘못 묶이면 **빌드는 성공하고 설치본에는 아무것도 없다**. 실제 설치(`msiexec /i`)는 CI 러너에서 서비스를 등록하고 Program Files를 건드리므로 무인 잡에서 하기 어렵다.
- **검증된 해결책**:
  - **행정 설치(administrative install)**: `msiexec /a <MSI> /qn TARGETDIR=<temp> /l*v <log>`. 패키지의 캐비닛을 **실제 설치와 같은 방식으로** 풀어 놓되 서비스·레지스트리·Program Files는 건드리지 않는다. 러너에서 안전하고, **소스가 아니라 진짜 MSI 바이트**를 읽는 유일한 단계다.
  - 단정: ① `blackwall-svc.exe`·`blackwall-tray.exe`가 각각 정확히 1개 ② 비어 있지 않음 ③ **릴리스 빌드와 SHA-256 동일**(패키지가 이번 실행의 바이너리를 담았다) ④ 둘이 같은 `BlackWall` 폴더 ⑤ 드라이버를 스테이징한 빌드면 `blackwall_flt.sys`·`.inf`가 `driver\` 하위에 있고 `.sys`는 서명된 산출물과 해시 동일 ⑥ 사용자 데이터(`allowlist.json`·`config.json`·덤프·키 후보)가 **없다** ⑦ 파일 수가 예상(2 또는 4~5) 이하 ⑧ exit 0(1619/1620/1639는 러너 한계가 아니라 산출물 결함).
  - 행정 설치 이미지에는 **패키지 자신의 사본(`.msi`)이 페이로드와 함께** 들어간다(그 이미지로 나중에 설치할 수 있게). 그러므로 페이로드 수를 셀 때 `.msi`를 제외해야 한다 — 첫 실행은 5개를 기대했는데 6개가 나와 실패했다.
  - 레이아웃은 **이름으로 찾고** 상대 위치로 단정한다: 행정 설치의 최상위 폴더 이름(`ProgramFiles64Folder` 등)은 WiX 버전에 따라 다를 수 있으므로 절대 경로를 고정하지 않고, `BlackWall` 폴더와 그 안의 `driver` 폴더라는 **제품이 의존하는 모양**만 검사한다.
  - PowerShell 5.1: `/l*v <path>`는 **한 인자**로 넘겨야 하고(공백 포함 → `ConvertTo-ArgumentLine`이 인용), `Out-File -Encoding utf8`은 BOM을 붙이므로 JSON 픽스처는 `[System.IO.File]::WriteAllText(..., New-Object System.Text.UTF8Encoding($false))`로 쓴다.
  - **`Start-Process -Wait`로 msiexec을 기다리지 마라**: `-Wait`는 그 프로세스만이 아니라 **자식 트리 전체**가 끝나기를 기다린다. `msiexec`은 Windows Installer 서비스(`msiexec.exe /V`)를 남기는 경우가 있어 첫 wave-11 CI 실행이 **21분 동안 아무 출력 없이** 멈췄다(스모크 로그가 `MSI unpack:` 줄에서 끊겼다). `-PassThru` + `$proc.WaitForExit(180000)`은 **그 프로세스만** 기다리므로 정상 종료 직후 돌아오고, 예산을 넘으면 죽이고 FAIL로 보고한다(KH-021의 규칙을 외부 설치 프로그램에도 적용).
- **재발 방지 주의사항**: 설치 산출물을 검증할 때 ① "빌드 성공"과 "내용이 맞다"를 다른 주장으로 분리했는가 ② 패키지를 **실제로 풀어** 바이트를 비교했는가 ③ 사용자 데이터가 패키지에 섞이지 않았는가 ④ 설치/제거의 **순서**를 소스 수준에서 단정했는가(KH-105)를 확인하십시오.

### [KH-105] `tray-icon`은 `WM_CLOSE`를 처리하지 않는다 — 업그레이드의 "정중한 종료"는 우리 창이 필요하다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-tray/src/close_window.rs`, `crates/blackwall-tray/src/tray_win.rs`, `installer/BlackWall.wxs`(`util:CloseApplication`, `MajorUpgrade`)
- **태그**: `#installer` `#tray` `#win32`
- **상황 / 증상**: MSI 업그레이드/제거는 `blackwall-tray.exe`를 교체해야 하므로 `util:CloseApplication`(Target=`blackwall-tray.exe`, Timeout=10, `TerminateProcess=1`)으로 창을 닫으라고 요청한다. 그런데 `tray-icon` 0.19의 숨은 창 프로시저는 `WM_CLOSE`를 처리하지 않아 `DefWindowProcW`가 **창을 파괴**했다. 결과: ① 아이콘은 프로세스가 죽을 때까지 **유령**으로 남고 ② 프로세스는 계속 돌며(디스패치할 메시지가 없을 뿐) ③ 설치 프로그램이 **10초를 기다린 뒤** 강제 종료(exit 1)한다. 모든 업그레이드·제거마다 반복되는 지연이었고, 로그에는 아무것도 남지 않았다.
- **검증된 해결책**:
  - 트레이가 **자기 top-level 창**을 하나 만든다(보이지 않음, `WS_OVERLAPPED`만 — `WS_VISIBLE` 없음). `util:CloseApplication`은 `EnumWindows`로 프로세스의 top-level 창을 찾으므로 **보이지 않아도** 찾는다(메시지 전용 창 `HWND_MESSAGE`는 못 찾는다 — KH-099의 반대 경우).
  - 창 프로시저는 `WM_CLOSE` → 원자적 플래그만 세우고 `0`을 반환한다(창을 파괴하지 않는다). 루프가 50ms 틱에서 플래그를 보고 `[종료]` 메뉴와 **같은 경로**(`drop(tray)`)로 빠져나간다 → 아이콘 제거, exit 0, 유령 없음. `WM_QUERYENDSESSION`은 1(저장할 작업 없음), `WM_ENDSESSION`(wParam≠0)도 같은 플래그를 세운다 — 로그오프·종료가 트레이 때문에 늦어지지 않게.
  - 검증: `--close-selftest`가 **실제 창 + 실제 `PostMessageW(WM_CLOSE)` + 실제 펌프**로 `created=true / requested_before=false / posted=true handled=true / endsession_answer=1 / endsession_requested=true`를 출력하고 Windows 스모크가 그 줄들을 단정한다. 설치 프로그램은 CI 잡에서 돌릴 수 없으므로 "설치 프로그램이 기다리는 그 메시지"를 직접 재현하는 것이 이 검증의 핵심이다.
  - **업그레이드 순서**: `<MajorUpgrade Schedule="afterInstallValidate">`(WiX 기본값이지만 **명시**한다). 이 순서에서만 옛 제품의 제거가 새 설치 **전에** 일어나므로, 옛 패키지의 `ServiceControl Remove="uninstall"`이 새 패키지가 방금 등록한 서비스와 트레이 Run 값을 지우는 일이 없다(`afterInstallExecute`/`afterInstallFinalize`로 바뀌면 정확히 그 사고가 난다). 스모크가 이 속성을 소스 수준에서 단정한다.
  - **HRESULT 함정(첫 Windows CI 실행이 잡은 결함)**: `RegisterClassW`가 0을 돌려줬을 때 `Error::from_win32()`의 `.code().0`은 1410이 아니라 **`HRESULT_FROM_WIN32(1410)` = `0x8007_0582`** 다(하위 16비트가 Win32 코드). 그대로 1410과 비교했더니 **같은 프로세스의 두 번째 창 생성이 실패**로 보였다(테스트 프로세스가 두 번 만든다). Win32 코드 비교는 `(code.0 as u32) & 0xFFFF`로 한다.
  - 남은 한계: 업그레이드 뒤 트레이는 **다음 로그온**에 돌아온다(HKLM Run). 상승된 설치 프로그램이 사용자 세션의 트레이를 띄우면 권한이 다른 두 번째 인스턴스가 되므로, 이번 웨이브에서는 의도적으로 시작하지 않았다(Wave 12 후보).
- **재발 방지 주의사항**: "설치 프로그램이 실행 중인 앱을 닫는다"를 다룰 때 ① 그 앱이 **그 메시지에 답하는가**(라이브러리가 대신 처리한다고 가정하지 말 것) ② 답하지 않을 때 벌어지는 일(유령 아이콘·타임아웃·강제 종료)을 확인했는가 ③ 파괴가 아니라 **정상 종료 경로**로 빠져나가는가 ④ 업그레이드에서 옛 제품 제거가 새 설치보다 **먼저**인가를 확인하십시오.

### [KH-106] `%ProgramData%`는 권한이 아니다 — ACL을 패키지가 써야 하고, 쓰기 경로는 `%LOCALAPPDATA%`로 모아야 한다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `installer/BlackWall.wxs`(`util:PermissionEx` × 18), `crates/blackwall-tray/src/paths.rs`, `crates/blackwall-svc/src/install_layout.rs`, `scripts/ci-smoke-windows.ps1`(`Test-MsiLockPermissions`), `scripts/vm-test/run-e2e.ps1`
- **상황 / 증상**: Wave 11 감사의 마지막 항목은 "MSI가 만든 `%ProgramData%\BlackWall`에 **표준 사용자가 파일을 만들 수 있는지** 아무도 모른다"였다. `%ProgramData%`의 상속 ACL은 머신 정책에 달려 있고, 기본값은 루트에 `Users: 폴더 만들기/데이터 추가`를 준다. 그 폴더에는 `allowlist.json`(어떤 프로그램을 절대 동결하지 않을지), 룰 번들, `intel.db`, 격리 폴더가 들어 있다 — **표준 사용자가 쓸 수 있으면 방어 정책을 사용자가 편집할 수 있다**는 뜻이다. 반대쪽 위험도 있었다: 트레이(비관리자)가 지원 번들을 `%ProgramData%`에 내보내면 관리자가 테스트할 때는 되고 사용자에게는 `ACCESS_DENIED`가 난다.
- **검증된 해결책**:
  - **두 폴더, 두 계약**: `%ProgramData%\BlackWall` = SYSTEM/Administrators 쓰기, Users **읽기만**. `%LOCALAPPDATA%\BlackWall` = 그 사용자. 트레이가 *만드는* 모든 것(복구된 평문, 진단 JSON, 지원 번들, 단일 인스턴스 락)은 `crates/blackwall-tray/src/paths.rs`의 네 함수만 거치게 통합했고, `per_user_root_from(local, temp)`로 환경을 주입해 Linux 단위 테스트가 "네 폴더 모두 LOCALAPPDATA 아래, ProgramData 아님"을 단정한다.
  - **WiX**: 데이터 폴더 컴포넌트 **6개 각각**의 `<CreateFolder>` 안에 `util:PermissionEx` 3줄(SYSTEM full, Administrators full, Users `Read/Traverse/ReadAttributes/ReadExtendedAttributes/ReadPermission/Synchronize`, 모두 `Inheritable="yes"`). ① `Append`를 쓰지 않으므로 DACL이 **대체**된다(상속된 `CREATOR OWNER: full`이 남지 않는다) ② 부모의 ACE 전파에 기대지 않고 6개 폴더가 각자 정책을 갖는다(같은 설치 안에서 **먼저** 만들어진 하위 폴더에는 SetNamedSecurityInfo가 자동 전파되지 않는다) ③ `GenericRead`는 문서상 "read 권한 부여에 실패할 수 있다"고 적혀 있어 쓰지 않고 개별 권한을 나열했다 ④ 계정 이름은 `SYSTEM`/`Administrators`/`Users` — **SAM 계정명**이라 표시 언어(한국어 Windows)와 무관하다.
  - **세 층의 검증**: ⓐ Rust `install_layout` 테스트가 `.wxs`를 텍스트로 읽어 18개 항목·권한·상속을 단정하고, **Users에 쓰기 권한이 하나라도 있으면 실패**한다(주석은 먼저 걷어낸다 — 이 파일은 자기 규칙을 주석으로 설명하므로) ⓑ 스모크가 같은 것을 PowerShell 정규식으로 한 번 더 보고, **빌드된 MSI의 ACL 테이블**(COM `WindowsInstaller.Installer` + `InvokeMember`)을 읽어 18행·6개 폴더·Users 행 6개를 단정한다(소스가 아니라 패키지). **테이블 이름은 WiX 버전의 세부다**: WiX v4/v5는 `Wix4SecureObject`(`SecureObject`/`Table`/`User`/`Permission`/`Attributes`)에 쓰고 `Wix4ExecSecureObjects_X64`로 적용하며, `MsiLockPermissionsEx`(`LockObject`/`SDDLText`)는 MSI 원 schema 쪽 이름이다 — 첫 실행이 옛 이름을 찾다 실패했고, 둘 다 읽되 새 이름을 먼저 시도하도록 고쳤다. 또 WiX는 `User="SYSTEM"`을 **`[WIX_ACCOUNT_LOCALSYSTEM]`** 로 바꿔 넣는다(설치 시 지역화된 계정 이름으로 풀린다) — 스모크가 두 표기를 모두 받는다. 테이블의 `Permission`은 **접근 마스크 정수**라서 패키지 자체에 "읽는 쪽이 쓸 수 있나"를 물을 수 있다(실측: SYSTEM `268435456`=`GENERIC_ALL`, Users 여섯 행 모두 `1179817`=`0x1200A9`=`FILE_GENERIC_READ|FILE_GENERIC_EXECUTE`) ⓒ VM 스크립트가 **설치된 DACL**을 `Get-Acl` + SID(`S-1-5-32-545`)로 읽어 "Users가 읽을 수 있고 쓸 수 없다"를 본다(`icacls` 출력은 지역화되어 파싱하지 않는다).
  - **결과적으로 생긴 제약**: `blackwall-svc --doctor --repair`를 **표준 사용자**로 돌리면 이제 ProgramData 쓰기가 실패한다. 의사는 이미 `elevated=false`를 문서에 담고 검사별로 "관리자 권한으로 실행하라"는 조치 문장을 내므로 기능이 조용히 죽지는 않지만, 트레이의 `[자가진단 수리]` 버튼이 UAC를 띄우지 않는 것은 남은 UX 부채다(Wave 13 후보: `ShellExecuteExW runas` + `--out`).
- **재발 방지 주의사항**: 권한 경계를 만들 때 ① 그 폴더에 **무엇이 들어 있는가**(정책 파일이면 쓰기 권한 = 정책 편집 권한) ② 비관리자 구성 요소가 그 폴더에 **쓰는 경로가 있는가** ③ ACL을 소스·패키지·설치본 **세 곳**에서 확인했는가 ④ 계정 이름이 지역화에 안전한가(SAM 이름 vs 표시 이름) ⑤ 상속에 기대지 않고 폴더마다 썼는가를 확인하십시오.

### [KH-107] 라디오 버튼은 argv에 들어가기 전까지 기능이 아니다 — 한 실행에 두 정책이 찍히는 버그

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-tray/src/dashboard/{recover,run}.rs`, `crates/blackwall-tray/src/options.rs`, `crates/blackwall-svc/src/recover_cli.rs`
- **상황 / 증상**: Wave 11이 서비스에 `--on-conflict rename|skip|overwrite`를 넣었지만 사용자는 고를 수 없었다(항상 기본값). 이번 Wave에서 위저드에 라디오 그룹을 붙였더니, 헤드리스 덤프가 **`on_conflict=rename ... applied=skip`** 을 찍었다 — 화면의 선택과 실제 실행이 다르게 보고된 것이다. 원인은 `run_recover`가 **요청이 아니라 `RecoverView::new()`의 기본값으로 뷰를 만들었기** 때문: 실제 창은 자기 뷰의 값을 요청에 넣으므로 정상이었고, `--print-recover`(와 그 위에 서는 스모크)만 거짓말을 했다.
- **검증된 해결책**:
  - 정책 어휘는 **하나**: 트레이는 `blackwall_core::recover::ConflictPolicy`를 그대로 쓴다(`name()`/`parse()`/`CHOICES`). 한국어 라벨만 트레이 쪽(`conflict_label`)에 둔다 — 두 개의 enum을 만들면 CLI와 UI가 서로 다른 답을 갖게 된다.
  - `RecoverRequestModel.on_conflict`는 **드라이런에도** `--on-conflict <policy>`를 항상 붙인다(기본값도 명시). 인자 벡터에 있는 플래그가 "화면의 선택이 프로세스에 닿았다"의 증거다.
  - 덤프는 **두 값을 따로** 찍는다: `on_conflict=<화면의 선택> label=<한국어> applied=<서비스가 실제로 쓴 정책>`. 사용자가 결과를 보는 중에 라디오를 바꾸면 두 값이 달라지고, 그 사실이 화면에도 문장으로 나온다(`↳ 마지막 실행은 --on-conflict skip 로 수행되었습니다`).
  - 결과 수치도 **셋으로 분리**: `renamed` / `conflict_skipped` / `already_present`. "복구 5건"이 두 개는 기존 파일을 교체했고 하나는 건너뛴 것을 숨기면 안 된다.
  - 검증: 트레이 단위 테스트 5개(인자 벡터, 기본값=안전, 라벨 3개 구분, 세 수치 분리, 정책 변경이 미리보기를 버리지 않음) + `options` 파싱 테스트(오타는 `skip, rename, overwrite`를 나열하는 사용 오류) + `run_recover` 회귀 테스트 + Windows 스모크(`--print-recover --on-conflict skip|overwrite`가 `applied=`까지 일치, 오타 exit 2, `output_dir`이 LOCALAPPDATA 아래).
- **재발 방지 주의사항**: UI에 선택 항목을 추가할 때 ① 그 값이 **명령줄/프로토콜에 도달**하는지 ② 헤드리스 덤프가 **화면과 같은 값**을 찍는지(뷰를 요청에서 시작하라) ③ 결과 문서가 "무엇을 했는지"를 **선택과 분리해서** 보고하는지 ④ 기본값이 안전한 쪽인지 ⑤ 오타가 조용히 기본값이 되지 않는지 확인하십시오.

### [KH-108] 재개 체크포인트는 최적화이므로 크기를 정해야 한다 — 상한과 묶음 쓰기

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-core/src/recover.rs`(`CHECKPOINT_MAX_ENTRIES`, `CheckpointCadence`, `RecoveryCheckpoint::record`)
- **상황 / 증상**: `recover_checkpoint.json`은 **파일 하나를 끝낼 때마다** `tmp` → `rename` + `sync_all`로 다시 쓰였다. 항목이 파일 수만큼 늘어나므로 ① 크기가 파일 수에 **비례**하고(30만 파일이면 수십 MB — 위저드가 읽는 4 MiB 상한을 넘는다) ② 총 쓰기량이 **제곱**이 된다(12,000 파일 배치 = 12,000회 fsync + 매번 커지는 문서). "복구가 끝나면 지워지는 파일"이 아니라 한 번의 복구 동안 사용자의 디스크를 갉아먹는 파일이었다.
- **검증된 해결책**:
  - **상한**: 최근 `CHECKPOINT_MAX_ENTRIES = 10_000`개만 유지하고 `completed_at_ms`가 오래된 것부터 버린다. 안전한 이유는 체크포인트의 계약 자체다: 항목은 **최적화**일 뿐이고, 신뢰하기 전에 매번 디스크로 재증명한다(암호문 크기·mtime + 평문 SHA-256). 버려진 항목은 "그 파일을 다시 한다"는 뜻이며 **데이터 손실이 아니다**. 10,000개 ≈ 3 MB로 위저드의 4 MiB 읽기 한도 안에 남는다.
  - **묶음 쓰기**: `CheckpointCadence`(순수, 시간을 주입받음)가 `32개 또는 1초` 중 먼저 오는 쪽에서 쓴다. **예외는 항상 강제**: 배치 시작(진행 0/N), 사용자 중단 직전(알림이 Stop을 돌려준 뒤), 여유 공간 부족으로 멈출 때, 배치 완료. `--resume`이 "이미 한 일을 다시 하지 않는다"는 약속을 지키는 지점이 바로 이 강제 쓰기다.
  - 검증: 상한 테스트(10,257개 기록 → 10,000개, 최신 유지·최고 오래된 것 제거, 직렬화 크기 < 4 MiB), cadence 테스트(개수/시간/없음), 0바이트 체크포인트 로드(경고 + 처음부터), 그리고 기존 중단·재개 테스트가 그대로 통과(중단 시점의 체크포인트가 모든 완료 파일을 담는다).
- **재발 방지 주의사항**: "진행 상황을 파일에 기록"할 때 ① 항목 수에 상한이 있는가 ② 쓰기 빈도가 작업량에 **제곱**으로 비례하지 않는가 ③ 상한을 넘겨 버린 정보가 **정확성**을 해치지 않는가(최적화 vs 권위) ④ 중단·완료 시점에 강제 쓰기가 있는가를 확인하십시오.

### [KH-109] 경로는 `PathBuf`가 아니라 정체성으로 비교하라 — verbatim 접두사와 대소문자가 살아있는 사건을 지운다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-core/src/{links,retention,recover}.rs`, `crates/blackwall-svc/src/hygiene.rs`
- **상황 / 증상**: 보존 정리는 "지금 쓰고 있는 사건 폴더는 절대 지우지 않는다"를 `entry.path != path`로 판정했다. 그런데 같은 폴더가 `read_dir`에서는 `C:\ProgramData\...\inc_1-42`, `robust::long_path`를 거친 쪽에서는 `\\?\C:\ProgramData\...\inc_1-42`로 도착한다. 문자열 비교는 이 둘을 **다른 폴더**로 보므로, 시계 보정 등으로 오래된 것처럼 보이는 순간 **응답이 쓰고 있는 폴더를 지울 수 있다**. (실제로는 `grace_ms` 1시간과 `incident_min_keep` 5가 먼저 막지만, 두 겹의 방어 중 하나가 눈이 먼 상태였다.)
- **검증된 해결책**:
  - `links::path_key(path)` 하나로 통일: 소문자 + `/` 구분자 + `\\?\` 접두사 제거. `recover::normalise_path`(체크포인트용)가 이것을 위임 호출하므로 **두 곳이 같은 답**을 낸다.
  - 대소문자를 항상 접는 이유: POSIX에서는 다른 폴더가 같아 보일 수 있지만, 이 키를 쓰는 두 호출자(체크포인트·보존)는 모두 **무언가를 유지하는** 판단에 쓴다. 과잉 일치는 "더 지키는" 쪽으로 틀린다.
  - 테스트: `\\?\c:\programdata\...\INC_...-6`을 in_use로 주고 `C:\ProgramData\...\inc_...-6`이 계획에서 빠지는지 단정.
- **재발 방지 주의사항**: 경로 동등성 판단이 **삭제·건너뛰기**를 좌우한다면 ① 두 경로가 어디서 왔는가(`read_dir` vs `long_path` vs JSON) ② 접두사·구분자·대소문자를 정규화하는 **단일 함수**를 쓰는가 ③ 틀렸을 때 어느 쪽이 안전한가를 확인하십시오.

### [KH-110] 지울 수 없는 아티팩트는 "지웠거나 이름을 대라" — 0바이트 인덱스와 읽기 전용 덤프

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-core/src/retention.rs`(`apply`, `Entry::read`), `scripts/ci-smoke-windows.ps1`
- **상황 / 증상**: 보존 정리는 6시간마다 **무인으로** 돈다. 그런데 사건 폴더 안에는 전원이 꺼지며 남은 **0바이트 `incident.json`/`key_candidates.json`/`recover_checkpoint.json`**, 복원 도구가 되살린 **읽기 전용 덤프**가 있을 수 있고, AV가 덤프 핸들을 잡고 있을 수도 있다. 하나가 `?`로 실패하면 나머지 격리가 무한정 자란다 — `--prune-only`가 막으려던 바로 그 실패다.
- **검증된 해결책**:
  - `apply`는 **항목 단위**로 실패를 모은다(`errors`), 이미 없어진 것은 성공으로 센다. 지울 수 없는 폴더 하나는 로그 한 줄이고, 나머지는 계속 지운다.
  - **0바이트 인덱스 파일은 판정에 쓰이지 않는다**: 사건 폴더의 나이는 폴더의 mtime이고, `Entry::read`는 링크만 거부한다. 스모크가 0바이트 3종을 가진 오래된 폴더 7개를 만들어 "가장 오래된 2개가 사라지고 5개가 남는다"를 단정한다.
  - **읽기 전용 덤프**는 플랫폼에 따라 결과가 다르다(러스트의 `remove_dir_all`은 Windows에서 POSIX 삭제 + `IGNORE_READONLY_ATTRIBUTE`를 시도한다). 그래서 스모크는 결과를 고정하지 않고 **규칙**을 단정한다: "전부 지웠거나(removed=2, errors=0) 전부 거부했고 이름을 댔거나(errors=2, exit=1)" — 어느 쪽이든 **조용히 건너뛰는 경우는 없다**. 단위 테스트는 같은 규칙을 권한 있는 계정(루트/시스템)에서도 거짓 통과하지 않도록 **장애물 자체를 프로브**해 분기한다.
- **재발 방지 주의사항**: 무인 정리 패스를 만들 때 ① 실패가 패스를 멈추지 않는가 ② 실패가 **보고**되는가(exit 코드 포함) ③ 손상된 메타데이터가 판정을 막지 않는가 ④ 플랫폼별로 결과가 달라질 수 있는 부분을 "규칙"으로 단정했는가를 확인하십시오.

### [KH-111] `ShellExecuteExW runas`는 파이프를 주지 않는다 — `--out` 파일과 링크·크기 가드를 한 쌍으로

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-tray/src/elevate.rs`, `crates/blackwall-svc/src/cli.rs`(`--out`, `--repair`), `crates/blackwall-svc/src/doctor.rs`(`write_report`), `crates/blackwall-tray/src/dashboard/run.rs`(`doctor_outcome`), `scripts/ci-smoke-windows.ps1`
- **태그**: `#security` `#installer` `#rust`
- **상황 / 증상**: Wave 12가 `%ProgramData%\BlackWall`을 `SYSTEM`/`Administrators` 쓰기·`Users` 읽기로 잠그자, 표준 사용자가 `[손상 파일 자동 복구]`를 눌러도 손상된 `intel.db`/`allowlist.json`을 옆으로 옮길 수 없다(의사는 "관리자 권한으로 실행"이라는 문장만 냈다). 수리는 **승격**되어야 하는데, 비승격 프로세스가 승격을 얻는 유일한 지원 경로는 셸의 `runas` 동사이고, `ShellExecuteExW`는 부모에게 **stdout 파이프를 줄 수 없다**(`hProcess`만 준다). `CreateProcess` + `STARTUPINFO`로 파이프를 물려줄 수는 있지만 그건 이미 승격된 자식이 아니라 같은 토큰의 자식이다.
- **검증된 해결책**:
  - 자식이 **파일에 쓴다**: `blackwall-svc --doctor --repair --json --out <PATH>`. 새 플래그 `--out`은 stdout에 쓸 바이트를 **같은 폴더의 `.tmp-<pid>` → rename**으로 쓴다(반쯤 쓰인 문서를 읽는 순간이 없다). `--repair`는 기본 동작의 **명시적 표기**이고 `--no-repair`와 함께 오면 오류다(둘 다 받아 조용히 하나를 고르면 사용자는 무엇이 바뀌었는지 모른다).
  - 경로는 **사용자 소유 폴더**: `%LOCALAPPDATA%\BlackWall\temp\doctor-elevated-<stamp>-<pid>.json`. 승격된 자식은 같은 사용자 SID로 도는 승격 토큰이라 쓸 수 있고, 비승격 트레이는 읽고 지울 수 있다. `%ProgramData%`에 두면 정확히 그 사용자에게 `ACCESS_DENIED`가 난다(KH-106의 연장).
  - **읽기 가드 3종**: ① `links::link_at` — 사용자가 쓸 수 있는 폴더의 재파스 포인트가 **관리자 권한으로 쓰인 파일**을 다른 곳으로 돌릴 수 있다 ② 정규 파일만 ③ 4 MiB 상한(실제 문서는 수십 KiB). 크기 초과는 **읽지 않고** 거부하며, 읽기는 **삭제하지 않는다** — 경로를 소유한 호출자(`finish`)만 자기 임시 파일을 지운다(`--doctor-from-out`으로 사용자가 지목한 파일은 남긴다).
  - **취소는 오류가 아니다**: `ERROR_CANCELLED`(1223, `HRESULT_FROM_WIN32`)는 사용자가 UAC에서 [아니오]를 누른 것이고, 아무것도 시도되지 않았고 아무것도 바뀌지 않았다. 트레이는 이를 **통지**로 표시한다(`DoctorView.notice`, 앰버색): "관리자 권한 승인을 취소했습니다 — 수리는 실행하지 않았고, 보호 상태는 그대로입니다." 마지막 실제 보고서는 화면에 그대로 남는다.
  - **이미 승격된 트레이는 `runas`를 쓰지 않는다**(`TokenElevation`). 갖고 있는 권리에 UAC를 다시 묻는 것은 답할 수 없는 질문이다.
  - **시간 초과는 죽이지 않는다**: 180초(환경변수로 조정) 안에 끝나지 않으면 `TimedOut`이고, 문서가 이미 있으면 그것이 답, 없으면 "계속 진행 중"이라는 통지다. 승격된 수리를 `rename`과 `recreate` 사이에서 죽이는 것이 느린 수리보다 나쁘다.
  - `--out` 문서는 아직 `--json`일 때만 쓴다(사람용 보고도 같은 경로를 쓸 수 있게 `human_report`를 문자열화했다 — 출력 바이트가 stdout과 **동일**하다는 것을 테스트가 단정한다).
- **재발 방지 주의사항**: 승격이 필요한 기능을 만들 때 ① 승격된 자식과 **어떻게 대화하는가**(파이프는 없다) ② 그 파일을 **누가 쓸 수 있고 누가 읽을 수 있는가** ③ 읽기 전에 링크·크기를 검사하는가 ④ **취소를 실패로 보고하지 않는가** ⑤ 시간 초과에 프로세스를 죽여 부분 상태를 만드는가를 확인하십시오.

### [KH-112] 바이트 모드 파이프는 한 번의 `ReadFile`로 끝나지 않는다 — 길이 헤더를 먼저, 두 개의 예산, 그리고 `Peek`

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-core/src/ipc.rs`(`FrameReader`), `crates/blackwall-svc/src/pipe_server.rs`(`receive_request`, `ReceiveWatch`), `crates/blackwall-tray/src/pipe_client.rs`(`read_reply`), `scripts/ci-smoke-windows.ps1`
- **태그**: `#win32` `#hardening` `#rust`
- **상황 / 증상**: 서비스의 `serve_client`는 `ReadFile`을 **한 번**, 64 KiB 버퍼로 호출하고 그 바이트를 `reply_for`에 넘겼다. 파이프는 `PIPE_TYPE_BYTE`이므로 그 가정은 세 가지로 깨진다: ① **아무것도 쓰지 않는 클라이언트**가 연결만 하면 `ReadFile`이 **영원히** 블록하고, 인스턴스를 하나씩 서비스하는 **단일 스레드**가 죽어 트레이 전체가 "서비스 응답 없음"이 된다(파이프 DACL은 모든 대화형 사용자에게 GRGW를 준다 — 악의가 없어도 된다) ② 64 KiB를 넘는 프레임은 **잘려서** `Incomplete`가 되고, 그 요청은 조용히 *상태 조회*로 분류되어 **액션이 실행되지 않은 채** 정상 응답처럼 보인다 ③ 두 번의 쓰기로 나뉜 프레임도 같은 방식으로 오분류된다.
- **검증된 해결책**:
  - **길이 헤더를 먼저 믿지 않고 검사한다**: `FrameReader`가 4바이트를 받는 즉시 선언 길이를 `MAX_FRAME_BYTES`(1 MiB)와 비교해 **본문을 한 바이트도 버퍼링하기 전에** 거부한다. 버퍼는 `4 + MAX_FRAME_BYTES`를 넘지 않고, 선언된 본문 뒤의 바이트는 **버리지 않고 무시**한다(연결당 요청 1개).
  - **두 개의 예산**(`ReceiveWatch`, 순수 상태 기계): 첫 바이트 전에는 **2초**(`IPC_IDLE_TIMEOUT_MS`), 첫 바이트 뒤에는 **4초**(`IPC_FRAME_TIMEOUT_MS`). 시계는 인자로 주입되어 Linux에서 표 전체가 테스트된다. 2초는 트레이의 재시도 예산(연결 12회 × 100ms + 3회 읽기) 안에 들어온다.
  - **`PeekNamedPipe` 폴링**: 10ms 간격으로 도착 바이트 수를 보고, **프레임에 아직 필요한 만큼만** `ReadFile`한다(`missing()`). 1 MiB 프레임 하나는 몇 번의 읽기로 조립되고, 위조된 헤더는 한 번의 거부로 끝난다. `PIPE_WAIT`+블로킹 핸들을 그대로 두고 overlapped로 바꾸지 않은 이유: `ConnectNamedPipe(None)`도 overlapped 규약을 요구하게 되어 수락 경로 전체를 고쳐야 한다.
  - **클라이언트도 같은 리더**: `read_reply`가 `FrameReader`를 쓰므로 ① 선언 길이가 큰 응답은 헤더만으로 거부 ② 버퍼가 최대 프레임을 넘지 않음 ③ JSON이 아닌 본문은 `Protocol` 오류(패닉·행 없음)다.
  - **로그로 구분**: `ipc_client_timeout`(무언 클라이언트), `ipc_frame_rejected`(위조/절단/닫힘), `ipc_frame_malformed`(완성됐지만 JSON이 아님 — 이 경우는 **상태 스냅샷**으로 답해 헬스체크를 살려 둔다). 스모크가 `System.IO.Pipes.NamedPipeClientStream`으로 네 가지 적대적 피어(4 GiB 헤더·절단 프레임·쓰레기 JSON·2.6초 침묵)를 실제로 보내고, **각각 뒤에 `--status`가 다시 답하는지**를 12초 예산으로 확인한다.
- **재발 방지 주의사항**: 파이프/소켓 서버를 쓸 때 ① 한 번의 읽기가 메시지 하나라고 가정했는가 ② **침묵**하는 피어가 스레드를 영원히 잡을 수 있는가 ③ 길이 필드를 신뢰하는가 ④ 읽기 상한이 선언 길이와 **독립**인가 ⑤ 거부를 로그로 구분해 사후에 원인을 알 수 있는가를 확인하십시오.

### [KH-113] UAC 프롬프트는 자동화할 수 없다 — 결정 표를 순수 함수로 꺼내 실기 토큰에 대고 단정하라

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-tray/src/elevate.rs`(`plan`, `finish`, `quote_argument`), `crates/blackwall-tray/src/dashboard/run.rs`(`doctor_outcome`, `ElevatedLauncher`), `crates/blackwall-tray/src/main.rs`(`--elevation-plan`, `--doctor-from-out`), `scripts/ci-smoke-windows.ps1`
- **태그**: `#tooling` `#hardening` `#ui`
- **상황 / 증상**: 승격 경로의 **성공**은 사람이 UAC 창에서 [예]를 눌러야만 일어나고, CI 러너는 그 창을 볼 수도 누를 수도 없다(러너 자체가 이미 승격이거나, 무인이라 프롬프트가 뜨면 잡이 멈춘다). 그런데 승격 코드를 `#[cfg(windows)]` 안에만 두면 Linux 단위 테스트는 아무것도 못 보고, Windows 스모크는 "실행해 봤더니 된다/안 된다"만 말할 수 있다.
- **검증된 해결책**:
  - **결정은 순수 함수**: `elevate::plan(repair, already_elevated, out_dir, stamp, pid) -> Launch { Direct{args} | Elevated{out,args} }`. 표 전체(재점검=승격 없음, 승격된 트레이의 수리=직접 실행, 표준 사용자의 수리=`runas`+`--out`)가 Linux에서 인자 벡터까지 단정된다.
  - **실행은 주입**: `trait ElevatedLauncher`(실제는 `ShellLauncher`=`ShellExecuteExW`, 테스트는 파일을 쓰는 가짜)로 `doctor_outcome`을 통과시키면 **모든 종료 방식**(문서/거부/시간 초과+문서/시간 초과+무문서/실행 실패)이 한 번씩 검증된다. 실패 경로가 성공 경로보다 중요하다 — 거부된 UAC가 빨간 오류가 되면 사용자는 보호가 깨졌다고 믿는다.
  - **Windows 실기에서는 토큰에 대고 단정**: `blackwall-tray --elevation-plan`이 `elevation elevated=<bool> …`와 `plan repair=false runas=…`, `plan repair=true runas=…`를 출력하고, 스모크는 **`runas`가 그 프로세스의 실제 토큰과 정확히 반대**인지 확인한다(승격이면 false, 아니면 true). UAC 창 없이 결정 표 전부를 실기에서 검증하는 방법이다.
  - **파일 계약은 실제로 왕복**: `blackwall-svc --doctor --out`이 stdout에 **아무것도 쓰지 않고** 파일에 14검사 문서를 쓰는지, `blackwall-tray --doctor-from-out`이 그 문서를 뷰 모델로 읽는지, 5 MiB 파일은 **거부**되는지를 스모크가 실측한다(플래그가 UI 거짓말이 되지 않게 — KH-052의 규칙).
  - **인자 인용은 따로 단정**: `ShellExecuteExW`는 `lpParameters` **한 문자열**을 받으므로 `CommandLineToArgvW` 규칙(공백·탭·따옴표에만 인용, 인용 앞 백슬래시 2배, 끝 백슬래시 2배)을 직접 구현했고, 한국어·공백·끝 백슬래시·내장 따옴표 케이스를 단위 테스트한다. 여기서 틀리면 **관리자 권한으로 다른 경로의 프로그램**이 실행된다.
- **재발 방지 주의사항**: 자동화할 수 없는 상호작용(동의 창, 결제 확인, 서명)이 낀 기능을 만들 때 ① **결정**과 **실행**을 분리했는가 ② 실패·취소·시간 초과를 각각 테스트했는가 ③ 실기에서 **관측 가능한 형태**(출력 한 줄, 파일 하나)로 결정을 노출했는가 ④ 인자·경로 인용을 별도 테스트했는가를 확인하십시오.

### [KH-114] 상승된 MSI는 비승격 세션 1 프로세스를 띄울 수 없다 — 제약을 문서화하고 매니페스트를 CI가 검사한다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `installer/BlackWall.wxs`(머리말 "Where the tray comes back after an upgrade"), `scripts/ci-smoke-windows.ps1`(`mt.exe` 매니페스트 검사, WXS 정적 감사)
- **태그**: `#installer` `#tray` `#security`
- **상황 / 증상**: Wave 11이 업그레이드 때 트레이를 정중히 닫는 데까지 갔지만, **업그레이드 뒤 트레이가 돌아오는 것**은 다음 로그온(HKLM `Run`)까지 기다린다. "설치 직후 자동 복귀"를 넣으려 했으나 Windows Installer의 구조가 그것을 막는다: 대화형 설치/업그레이드는 **이미 승격**된 프로세스에서 돌고(부트스트래퍼가 관리자 권한을 먼저 받는다), immediate CA는 그 승격 토큰으로, deferred CA는 `SYSTEM`(세션 0)으로 실행된다. `msiexec`은 토큰을 **낮출 수 없고**, 세션 0에는 아이콘을 놓을 데스크톱이 없다. 즉 MSI가 트레이를 띄우면 **관리자 권한 트레이**가 되고, 그것은 트레이 설계(비승격, 세션 1, 요청마다 서버가 토큰 재확인 — KH-015)를 정면으로 깬다.
- **검증된 해결책**:
  - **하지 않는다, 그리고 이유를 적는다**: 패키지는 ① `util:CloseApplication`으로 트레이를 닫고 ② `HKLM\...\Run`(로그온 사용자 토큰으로 실행됨)을 유지하고 ③ 사용자가 `%ProgramFiles%\BlackWall\blackwall-tray.exe`를 직접 실행할 수 있게 둔다. `RunOnce`·예약 작업·`explorer.exe` 핸드오프는 **검증할 수 없거나** 토큰이 확인되지 않으므로 넣지 않았고, 그 사실을 WXS 머리말에 **제약 그대로** 적었다.
  - **검증 가능한 두 가지로 대체**: ① 스모크가 `.wxs`(주석 제거 후)에서 `SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run` + `Name="BlackWallTray"`가 있는지, `CustomAction`이 `blackwall-tray`를 실행하지 **않는지**, 패키지 어디에도 `requireAdministrator|highestAvailable|requestedExecutionLevel`이 없는지를 단정한다 ② 릴리스 빌드 **바이너리 바이트**(ASCII·UTF-16LE 두 디코딩)에서 `requireAdministrator`/`highestAvailable`이 없고, `<requestedExecutionLevel level="…">`가 있다면 그 값이 `asInvoker`임을 단정한다. 설치는 CI 잡에서 못 하지만, "트레이는 누가 어떻게 띄우든 승격을 요구하지 않는다"는 제품 불변식은 이렇게 실측된다.
  - **`mt.exe -inputresource:<exe>;#1`는 이 리포지토리에서 아무것도 못 준다**: rustc는 매니페스트를 **기본으로 넣지 않으므로** 리소스 #1이 없고, 첫 실행은 `mt.exe produced no manifest (SKIP)`로 끝났다. 없는 매니페스트는 아무것도 요구하지 않는다(윈도 기본값 `asInvoker`) — 그래서 "추출해서 검사" 대신 **바이트 스캔**으로 바꿨다: 툴 부재·리소스 부재로 SKIP 되는 검사는 아무것도 보증하지 않는다. 빌드 스크립트가 나중에 매니페스트를 넣어도 같은 검사가 잡는다.
- **재발 방지 주의사항**: 설치 프로그램이 앱을 "다시 띄우게" 만들고 싶을 때 ① 그 앱이 **어떤 토큰**으로 돌아야 하는지 먼저 정했는가 ② MSI의 CA가 그 토큰을 만들 수 있는가(없다) ③ 대안이 **CI에서 검증되는가** ④ 검증 불가능한 마법을 넣는 대신 **제약과 우회 절차**를 문서화했는가를 확인하십시오.

### [KH-115] 단위 테스트가 `%ProgramData%`를 만지면 그 테스트는 러너의 상태를 검사한다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/preflight.rs`(tests), `crates/blackwall-svc/src/{hygiene,instance}.rs`(tests)
- **태그**: `#tooling` `#vm-test` `#rust`
- **상황 / 증상**: Wave 13의 세 번째 Windows 실행에서 `preflight::tests::a_healthy_data_folder_produces_no_findings`가 갑자기 실패했다. 같은 테스트는 두 실행 전에 통과했고 코드는 바뀌지 않았다. 원인: 헬퍼가 `CliOptions { quarantine_dir, ..Default::default() }`로 설정을 만들었고 `intel_dir`가 **머신 전역** `%ProgramData%\BlackWall\intel`로 해석됐다. 그 폴더가 설치본 ACL(Wave 12: Users 읽기 전용)로 존재하면 "건강한 폴더"가 실제 발견사항(`intel_dir_readonly`)을 낸다 — 테스트가 **러너의 상태**를 검사한 것이다.
- **검증된 해결책**:
  - 테스트 헬퍼에서 **검사 대상 폴더를 전부** 임시 루트 안으로 지정한다(`intel_dir`, `allowlist_file`, `quarantine_dir`). 기본값에 기대는 설정은 단위 테스트에서 금지.
  - 증상이 **환경 의존**이라 재현이 안 될 때는 ① 그 테스트가 만지지 않은 경로가 있는가 ② CI 러너에서만 존재하는 폴더·ACL이 있는가를 먼저 본다. 이번에는 실패 메시지가 경로를 그대로 알려 줬다.
- **재발 방지 주의사항**: "건강하다"를 단정하는 테스트를 쓸 때 ① 그 판정이 읽는 모든 경로가 테스트가 만든 것인가 ② 기본값이 머신 전역 경로로 해석되는 설정을 쓰지 않았는가 ③ 러너 이미지가 바뀌어도 같은 답이 나오는가를 확인하십시오.

### [KH-116] 동시성은 스레드를 늘린 것이 아니라 한 숫자다 — 풀·인스턴스 상한·세는 자가 같은 값

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/pipe_server.rs`(`IPC_MAX_CONCURRENT`, `PIPE_INSTANCES`, `Connections`, `worker`)
- **태그**: `#win32` `#performance` `#hardening`
- **상황 / 증상**: 서비스가 Named Pipe 인스턴스를 **하나씩 순차로** 서비스했고, 파이프 DACL은 모든 대화형 사용자에게 연결을 허용한다. 그래서 ① 아무것도 쓰지 않는 클라이언트가 단일 서빙 스레드를 자기 idle 예산(2초) 동안 잡았고, ② 그 순간 트레이의 `[오탐: 재개]`/`[프로세스 종료]`/`--status`가 그 뒤에 줄을 섰다. 랜섬웨어 동결 중이라면 정확히 사용자가 기다릴 수 없는 순간이다.
- **원인**: `ConnectNamedPipe`는 **블로킹**이라 "여러 연결을 동시에 받는" 방법이 하나뿐이다 — 인스턴스마다 기다리는 스레드. 인스턴스를 미리 만들어 두고(`CreateNamedPipeW`) 한 스레드가 순서대로 `ConnectNamedPipe`를 부르는 구조는, 연결된 클라이언트를 **서비스하기 전까지** 다음 인스턴스에 `ConnectNamedPipe`를 걸 수 없어서 동시성이 생기지 않는다(클라이언트는 연결은 되지만 응답은 순차).
- **검증된 해결책**:
  - `IPC_MAX_CONCURRENT = 8`개의 워커 스레드가 각자 **create → ConnectNamedPipe → serve → DisconnectNamedPipe → close** 루프를 돈다. 8개 중 하나가 클라이언트를 서비스하는 동안 나머지 7개는 `ConnectNamedPipe`에서 기다리므로 다음 요청은 즉시 받힌다.
  - `CreateNamedPipeW`의 `nMaxInstances`도 **같은 8**로 준다. 9번째 연결은 커널이 `ERROR_PIPE_BUSY`로 거절하고, 트레이는 읽기 요청을 재시도한다(KH-018·KH-057) — 즉 "줄 세우기"가 아니라 "지금은 안 됨"이 된다.
  - 워커 수를 인위적으로 늘리면 상한이 저절로 올라가므로, `Connections` 카운터(`try_enter`/`Slot`)가 **같은 규칙을 테스트 가능한 곳에** 한 번 더 적는다. 슬롯을 못 얻은 워커는 그 연결을 **응답 없이 닫는다**(상한을 넘겨 서비스하는 것보다 낫다).
  - Wave 13의 **다음 인스턴스 선-arm**(KH-018)은 풀에서는 불필요하다: 다른 워커들이 이미 이름을 살려 두고 있고, 워커당 인스턴스를 2개 잡으면 커널 버퍼가 두 배가 된다.
- **재발 방지 주의사항**: "동시 접속 지원"을 스레드 개수만 늘려 주장하지 마십시오. ① 인스턴스 상한과 서비스 동시성이 **같은 숫자**인가 ② 그 숫자가 어디에 적혀 있고 테스트가 그것을 아는가 ③ 상한을 넘은 연결이 **조용히 사라지는가, 답을 받는가**(여기서는 커널의 BUSY + 클라이언트 재시도) ④ 스레드마다 잡는 커널/유저 버퍼가 예산 안인가를 확인하십시오.

### [KH-117] `FlushFileBuffers`에는 데드라인이 없다 — 답이 전달됐는지는 클라이언트가 닫는 것으로 본다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/pipe_server.rs`(`deliver`, `client_state`, `wait_for_client_close`, `IPC_REPLY_DRAIN_MS`)
- **태그**: `#win32` `#hardening` `#rust`
- **상황 / 증상**: KH-066 이후 서버는 응답을 `WriteFile`한 뒤 **`FlushFileBuffers`**를 호출해 "클라이언트가 다 읽을 때까지" 기다렸다. 그 호출에는 **타임아웃 인자도, 취소 경로도** 없다. 질문만 하고 답을 읽지 않는 클라이언트 하나가 그 스레드를 **프로세스 수명 내내** 잡을 수 있었고, 스레드가 하나뿐이던 시절에는 그것이 곧 "비승격 프로세스가 IPC 전체를 멈출 수 있다"였다.
- **검증된 해결책**:
  - 전달을 **기다리지 않고 관찰**한다: 우리 클라이언트는 한 프레임을 읽고 **즉시 파이프를 닫으므로**, 서버는 `PeekNamedPipe`로 그 닫힘을 본다(`ERROR_BROKEN_PIPE` / `ERROR_PIPE_NOT_CONNECTED` / `ERROR_NO_DATA`).
  - 대기는 `IPC_REPLY_DRAIN_MS`(1.5초)로 유한하다. 시간이 지나면 그 인스턴스만 버리고 워커는 다음 클라이언트를 받는다. `ipc_reply_undelivered`가 그 사실을 남긴다.
  - KH-066의 교훈(닫기 전에 전달)은 유지된다: 닫힘을 **본 뒤에** `DisconnectNamedPipe`하므로 정상 클라이언트의 응답은 버려지지 않는다. 버려지는 것은 **읽지 않는** 클라이언트의 응답뿐이다.
  - 판정 로직은 클로저 주입(`wait_for_client_close`)으로 꺼내 Linux에서 세 가지 종결(닫힘/영원히 열림/조회 불가)을 모두 테스트한다.
- **재발 방지 주의사항**: "전달 보장"을 `FlushFileBuffers`처럼 **데드라인 없는 API**로 구현했다면, 그 보장은 상대가 협조할 때만 성립한다. ① 상한이 있는가 ② 상한이 지났을 때 무엇을 잃는지 문장으로 말할 수 있는가 ③ 그 손실이 액션(부작용) 응답인지 읽기 응답인지 구분했는가(KH-057)를 확인하십시오.

### [KH-118] 요청 크기 예산은 프로토콜 상한과 따로 정한다 — 동시 연결 수가 메모리 상한을 정한다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/pipe_server.rs`(`IPC_MAX_REQUEST_BYTES`, `IPC_READ_CHUNK_BYTES`, `request_over_budget`)
- **태그**: `#win32` `#performance` `#hardening`
- **상황 / 증상**: 프로토콜의 `MAX_FRAME_BYTES`(1 MiB)는 **응답**(동결 프로세스 목록이 길어질 수 있다)을 위한 값이다. 그 상한을 요청에도 그대로 쓰면, 동시 연결 8개가 각각 1 MiB 프레임을 조립하는 동안 서비스가 8 MiB를 붙들 수 있다. 상시 RAM 예산이 25MB인 제품에서 그것은 "폭주가 OOM을 만든다"는 뜻이다.
- **검증된 해결책**:
  - **요청 예산은 따로**: `IPC_MAX_REQUEST_BYTES = 64 KiB`(실제 요청은 1 KiB 안팎). 읽기마다 `request_over_budget(buffered)`를 검사해 넘으면 **본문을 더 읽기 전에** 거절하고 로그를 남긴다.
  - 읽기 청크도 16 KiB로 줄여 연결당 유저 공간 버퍼를 작게 유지한다(`PIPE_BUFFER_BYTES` 64 KiB는 **커널** 파이프 버퍼로 유지 — 작은 응답이 블로킹 없이 복사되게 하려면 필요하다).
  - 불변식을 **컴파일 타임**에 단정한다: `IPC_MAX_REQUEST_BYTES < MAX_FRAME_BYTES`, `IPC_READ_CHUNK_BYTES <= IPC_MAX_REQUEST_BYTES`, `IPC_MAX_REQUEST_BYTES * IPC_MAX_CONCURRENT <= 1 MiB`. 동시성을 바꾸는 사람이 예산도 같이 보게 된다.
- **재발 방지 주의사항**: 프레임/메시지 상한을 하나만 두면 그것은 **가장 큰 합법 메시지**를 기준으로 정해지고, 동시성은 그 위에 곱해진다. ① 요청과 응답의 상한이 같은가 ② 상한 × 동시성이 메모리 예산 안인가 ③ 그 곱을 테스트가 아는가를 확인하십시오.

### [KH-119] 지연을 재는 도구는 프로세스 시작 시간을 빼고 재야 한다 — `--status-latency`

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-tray/src/main.rs`(`print_status_latency`, `latency_line`), `options.rs`(`--status-latency`, `--repeat`), `scripts/ci-smoke-windows.ps1`
- **태그**: `#tooling` `#vm-test` `#hardening`
- **상황 / 증상**: "무언 클라이언트가 붙어 있어도 `--status`가 500ms 안에 답하는가"를 CI에서 재려 했더니, `--status` 한 번은 **프로세스 시작 + DLL 로드 + 파이프 왕복**이다. 러너가 느린 날에는 파이프가 멀쩡해도 500ms를 넘고, 반대로 파이프가 순차 서비스로 돌아가도 측정이 흔들린다. 프로세스 시작 시간이 측정 대상을 덮는다.
- **검증된 해결책**:
  - `blackwall-tray --status-latency [--repeat N]`(기본 5, 1~50 클램프)를 추가해 **한 프로세스 안에서** N번 왕복하고 `min_ms`/`max_ms`/`avg_ms`를 한 줄로 출력한다. 재시도 없이 1회 시도만 잰다 — 재시도는 찾으려는 지연을 숨긴다.
  - 스모크는 ① 기준선(피어 없음) ② 무언 피어 6개를 붙든 상태 각각에서 `max_ms < 500`을 단정하고, 0ms는 **정상**(로컬 파이프는 1ms 미만)으로 취급한다.
  - 집계 문장은 순수 함수(`latency_line`)로 꺼내 테스트한다 — 측정이 하나도 없을 때 `max_ms=0`(즉 "즉시")을 출력하지 않는 것까지.
- **재발 방지 주의사항**: 성능 주장을 프로세스 실행 시간으로 재면 그 숫자는 **무엇을 재는지 모르는 숫자**다. ① 측정 대상(파이프/자식/DB)별로 한 프로세스 안에서 반복하는 모드를 만들었는가 ② 재시도를 끈 상태로 쟀는가 ③ "0ms"가 가능한 정상값인지 아닌지를 구분했는가를 확인하십시오.

### [KH-120] 허용 목록 제거도 `--out` 파일로 답한다 — runas는 파이프를 주지 않기 때문

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `crates/blackwall-svc/src/main.rs`(`allowlist_remove`, `emit_report`), `crates/blackwall-svc/src/doctor.rs`(`write_report`), `crates/blackwall-tray/src/{elevate,dashboard/run,dashboard/overview,dashboard}.rs`
- **태그**: `#security` `#ui` `#hardening`
- **상황 / 증상**: `allowlist_hash_mismatch` 배너의 두 번째 갈래("재개하지 마십시오")는 사용자를 **관리자 권한 명령 창에서 `blackwall-svc --allowlist-remove "<경로>"`를 직접 타이핑하는 일**로 보냈다. `%ProgramData%\BlackWall\allowlist.json`은 Wave 12 이후 `Users` 쓰기 불가이므로 승격이 필요하고, 트레이에는 그 버튼이 없었다.
- **검증된 해결책**:
  - `--allowlist-remove`에 **`--out <PATH>`**를 추가한다(`--doctor`와 같은 원자적 temp+rename, stdout은 비어 있음). 트레이의 `[허용 목록에서 제거]`는 표준 사용자일 때 `ShellExecuteExW runas`로 이 명령을 띄우고, **파이프가 없으므로 파일로** 답을 받는다(KH-111의 같은 규칙). 이미 승격된 트레이는 같은 명령을 자식 프로세스로 직접 실행한다 — **두 경로의 argv와 파일 계약이 같아서** 파서·실패 모드가 하나다.
  - 트레이는 답을 `elevate::read_out`(링크 거부·4 MiB 상한)으로 읽고, 자기 임시 파일은 읽은 뒤 지운다(`finish`와 같은 규칙). 결과는 두 가지가 아니라 **여섯 가지 문장**이다: Removed(남은 건수 포함) / NotListed / NoFile / Damaged / Declined(오류 아님) / StillRunning.
  - 버튼은 **최신 사건이 `hash_mismatch`일 때만** 활성화된다. 제거할 경로를 말할 수 없는 버튼은 거짓말이다(KH-052).
  - 헤드리스 쌍둥이 `blackwall-tray --allowlist-remove <PATH>`를 두어 스모크가 **실제 경로**(계획 → 자식 → 문서 → 문장)를 승격된 러너에서 그대로 검증한다. 스모크는 `ProgramData` 환경 변수를 임시 폴더로 돌려 러너의 실제 목록을 건드리지 않는다(`default_allowlist_path`가 `ProgramData`를 읽는다).
- **재발 방지 주의사항**: 승격이 필요한 쓰기 기능을 만들 때 ① 답을 **파일**로 받는 계약이 있는가 ② 그 파일을 읽는 쪽에 링크·크기 가드가 있는가 ③ 취소(거부)·시간 초과·손상 파일이 각각 **다른 문장**인가 ④ 실패를 성공처럼 보이게 하는 기본값(`status` 미상 → "완료")이 없는가를 확인하십시오.

### [KH-121] MSI의 바로가기는 `.wxs`가 아니라 `Shortcut` 테이블로 검증하라 — 관리자 설치의 `.lnk`는 도구에 따라 없다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `installer/BlackWall.wxs`(`StartMenuComponents`), `scripts/ci-smoke-windows.ps1`(`Test-MsiShortcutTable`), `crates/blackwall-svc/src/install_layout.rs`
- **태그**: `#installer` `#tooling` `#hardening`
- **상황 / 증상**: 시작 메뉴 바로가기를 추가하고 `msiexec /a`(관리자 설치)로 뜯어 `.lnk`가 나오는지로 검증하려 했다. 관리자 설치는 **파일을 복사하는** 단계이고 `.lnk` 생성은 셸/Shortcut 테이블 처리에 달려 있어, 이미지에 `.lnk`가 **있을 수도 없을 수도** 있다. `.lnk` 유무로 단정하면 도구 버전에 따라 빨간 실행이 난다.
- **검증된 해결책**:
  - 권위는 **`Shortcut` 테이블**이다: `WindowsInstaller.Installer` COM으로 `SELECT Shortcut, Directory_, Name, Target, WkDir FROM Shortcut`을 읽어 `Target`이 `[INSTALLFOLDER]blackwall-tray.exe`인지 단정한다(포맷 문자열이라 설치 경로를 몰라도 된다).
  - `.lnk`는 **있으면 보고**, 있으면 이름(`BlackWall.lnk`)과 **최대 1개**만 단정한다. 페이로드 개수 계산에서는 `.lnk`를 빼고 센다(패키지 내용 검사는 "예상 밖 파일"을 잡는 검사이므로).
  - `.wxs` 감사(정적)는 별도로 유지한다: `ProgramMenuFolder` 아래 폴더, `Target`이 트레이, `Advertise` 없음, `RemoveFolder On="uninstall"`, 그리고 **Feature가 그 ComponentGroup을 참조**하는지(참조 없는 fragment는 컴파일되고 설치되지 않는다).
  - 비광고(non-advertised) 바로가기는 컴포넌트의 **key path가 될 수 없다** — HKCU 마커 값을 key path로 두는 WiX 표준 패턴을 쓴다.
- **재발 방지 주의사항**: 패키지 산출물을 "설치해 보지 않고" 검증할 때 ① 그 사실의 **권위 있는 표**(MSI 테이블)를 읽었는가 ② 파일 시스템 부산물에 의존하는 단정은 **있을 때만** 검사하는가 ③ `Feature`→`ComponentGroup`→`Component` 사슬이 닫혀 있는가를 확인하십시오.

### [KH-122] 이 스모크 스크립트의 어서션에 한글을 쓰지 마라 — BOM 없는 UTF-8을 ANSI로 읽는다

- **작성일**: 2026-12-13
- **관련 크레이트/파일**: `scripts/ci-smoke-windows.ps1`
- **태그**: `#tooling` `#vm-test`
- **상황 / 증상**: 대시보드 버튼을 `... enabled=false label=허용 목록에서 제거`로 단정하려 했다. 이 파일은 **BOM 없는 UTF-8**이고 Windows PowerShell 5.1은 그런 파일을 시스템 ANSI 코드페이지로 읽는다 — 문자열 리터럴이 깨져 비교가 실패하고, 실패 원인은 "버튼이 없다"로 보인다.
- **검증된 해결책**:
  - 어서션은 **ASCII 식별자와 상태**로만 쓴다(`button id=dashboard:allowlist-remove:<pid> enabled=false`). 라벨은 번역이고 id는 계약이다 — 화면 문구를 검증해야 한다면 트레이가 `--out`으로 쓰는 UTF-8 파일을 `Get-Content -Encoding UTF8`으로 읽어 비교한다.
  - 이 파일의 한글은 **주석에만** 둔다(깨져도 실행에는 영향이 없다).
- **재발 방지 주의사항**: PowerShell 5.1이 읽는 스크립트에서 비ASCII를 **동작**에 쓰려면 ① 파일에 BOM을 넣었는가 ② 아니면 ASCII만 쓰는가 ③ 명령 출력과 비교할 때 그 출력의 인코딩을 명시했는가를 확인하십시오.

### [KH-123] 침묵 예산은 접속할 때가 아니라 tick마다 정한다 — 헤드룸 2슬롯과 300 ms

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-svc/src/pipe_server.rs`(`idle_budget_for`, `ReceiveWatch::tick_with`, `Connections`)
- **태그**: `#ipc` `#performance` `#hardening`
- **상황 / 증상**: 웨이브 14에서 워커를 8개로 늘리고 인스턴스 상한도 8로 맞췄더니, **무언 클라이언트 8개**가 풀 전체를 점유할 수 있게 되었다. 파이프 DACL은 대화형 사용자 누구에게나 연결을 허용하므로, 권한 없는 프로세스가 8개를 붙여 두면 정당한 `--status`·`[오탐: 재개]`가 **남의 2초 유휴 예산** 뒤에 서게 된다. 웨이브 14 스모크의 "6개 동시" 시험은 이 경우를 잡지 못했다(2슬롯이 남아 있었다).
- **검증된 해결책**:
  - 예산을 **접속 시점에 한 번** 정하면 부족하다: 먼저 붙은 피어는 8개가 모두 차기 전의 값을 그대로 들고 있기 때문이다. 그래서 `ReceiveWatch::tick_with(now, has_bytes, idle)`로 **매 tick의 예산**을 인자로 받고, 워커가 `Connections::idle_budget_ms()`(=`idle_budget_for(active, limit)`)를 매번 계산해 넘긴다.
  - 규칙은 숫자 하나다: `IPC_HEADROOM_RESERVE = 2` → 8 중 **6**이 차면 무언 클라이언트의 예산이 2000 ms에서 **300 ms**로 접힌다. 실측: 8개를 전부 붙여도 `--status-latency`의 최악 왕복이 **3자리 ms**로 끝난다(스모크 `10c-C`).
  - 예약은 `limit - 1`로 상한을 둔다(1슬롯 풀이 "항상 압박"이 되면 안 된다). 그리고 **시작된 프레임**은 압박 중에도 4초 예산을 유지한다 — 압박은 "말이 없는" 피어를 대상으로 하고, 절반 보낸 정당한 요청을 자르면 안 된다.
  - 관측은 3개로 나눈다: `ipc_idle_budget`(규칙이 발동: budget_ms/base_ms/active/limit), `ipc_silent_evicted`(pressure=true/false + 누적 evicted/evicted_under_pressure), 그리고 `ipc_concurrency_peak`(웨이브 14). "느리다"와 "누가 붙잡고 있다"는 다른 사실이고, 이 셋이 그걸 구분한다.
- **재발 방지 주의사항**: 자원 풀에 상한을 둘 때 ① 그 상한을 **외부인이 전부 채울 수 있는가** ② 채웠을 때 정당한 요청이 기다리는 시간은 **얼마인가** ③ 기다리는 시간이 상한과 **같은 파일·같은 테스트**에 적혀 있는가를 확인하십시오. "8개까지 동시에"는 용량이고, "8개가 다 차도 답한다"는 별개의 보장이다.

### [KH-124] 손상된 캐시는 고치고, 고칠 수 없으면 "저하 모드"라고 말한다 — `intel.db`

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-svc/src/intel.rs`(`DegradeReason`, `Degraded`, `open_store`), `doctor.rs`(`check_intel_db`/`with_degraded_note`), `main.rs`(`ready` 로그)
- **태그**: `#security` `#hardening` `#rust`
- **상황 / 증상**: `intel.db`가 잘리거나 쓰레기 바이트이거나 경로가 디렉터리이면 서비스는 **인메모리 폴백**으로 조용히 내려갔다. 세 가지가 문제였다. ① 사용자에게 **말이 없었다**(로그 한 줄 `intel_db_fallback`뿐이고 `--doctor`는 파일만 검사하므로 PASS를 냈다) ② 폴백의 폴백이 `.expect()`여서 메모리 압박 시 **패닉** 가능 ③ 다음 기동마다 같은 파일을 다시 열다 실패하는 **반복**은 고쳐지지 않았다.
- **검증된 해결책**:
  - 실패를 **다섯 가지 답**으로 나눈다(`classify_intel_failure`): `corrupt`(고쳐야 함) / `busy`(기다려야 함) / `permission`(권한) / `schema_too_new`(되돌리면 안 됨) / `unwritable`(경로). 문자열 분류는 순수 함수라 Linux에서 표 전체를 시험한다.
  - **corrupt는 격리 후 재건**: `quarantine_and_rebuild`로 원본을 `*.corrupt-<stamp>`로 **옮겨 보관**하고 새 DB를 만든 뒤 한 번 더 연다. 사용자는 `intel_db_recovered`와 백업 경로를 받는다. 지우지 않는 이유는 그 파일이 증거이기 때문이다.
  - **busy는 재시도**: `--doctor`·`--sync-feed-only`가 같은 파일을 쓴다. 200 ms 간격 3회(각 시도에 SQLite busy_timeout 5 s) 후에야 저하로 내려간다 — 기동 경합으로 정상 DB를 포기하지 않는다.
  - **그 외는 저하 모드**: 인메모리 스토어로 계속 보호하고, `intel_degraded`(state/intel_off/still_on/marker)를 남기며, `<intel>/intel_degraded.json` 마커를 쓴다. `--doctor`는 그 마커를 읽어 **파일이 지금 건강해도** WARN + `degraded intel mode (reason=… source=…)`를 내고, Overview는 닥터 결과를 그대로 보여주므로 화면에도 뜬다. 정상 기동은 마커를 지운다(`intel_recovered`).
  - 런타임 조회 실패는 **세어서 요약**한다: `streak`/`total`로 1회·3회·100회마다만 경고(`intel_db_error`). 이벤트 폭주 중 조회 실패는 로그를 지우개로 문지르는 일이 되기 쉽다.
- **재발 방지 주의사항**: "캐시가 깨져도 동작한다"는 것을 기능으로 만들 때 ① **고칠 수 있는 것**(corrupt)과 **기다릴 것**(busy)과 **말만 할 것**(permission/schema)을 구분했는가 ② 원본을 **보관**하는가 ③ 저하 상태가 **다른 프로세스에서 보이는가**(마커 파일) ④ 정상 복귀 시 그 표시를 **지우는가**를 확인하십시오.

### [KH-125] 폴백의 폴백에 `expect()`를 남기지 마라 — 보호는 저장소가 없어도 돌아야 한다

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-svc/src/intel.rs`(`Mutex<Option<IntelScanner>>`, `unavailable_error`), `crates/blackwall-tray`의 사용처 없음(서비스 전용)
- **태그**: `#rust` `#hardening`
- **상황 / 증상**: 인메모리 스토어 생성마저 실패하는 경우를 `unwrap_or_else(|| … .expect("in-memory intel store"))`로 처리하고 있었다. 실제로 도달하기는 어렵지만, 도달하면 **보호 프로그램이 캐시를 못 만들어 죽는** 형태다 — 설치 목적과 정반대.
- **검증된 해결책**:
  - 스토어를 `Mutex<IntelScanner>`가 아니라 **`Mutex<Option<IntelScanner>>`**로 둔다. `None`은 "스토어 없음"이라는 정직한 상태이고, 모든 조회는 `Err(IntelError::Db("… degraded: …"))`를 돌려준다. 런타임은 이미 `Err`를 `Ignored("intel_error")`로 처리하고 **clean으로 읽지 않는다**.
  - `ioc_count`/`rule_count`/`stats`는 0/기본값을 돌려준다(상태 표시용 숫자에게 "없음"은 0이다).
  - 스토어 없음도 **실패 카운터에 포함**한다(`unavailable_error`가 `note_failure` 호출). 그러지 않으면 "계속 묻고 계속 없다"가 로그에 안 남는다.
- **재발 방지 주의사항**: 폴백을 여러 단계로 만들 때 ① 마지막 단계도 **실패할 수 있는가** ② 그 실패가 `expect`/`panic`인가 ③ 반환형을 `Option`으로 바꾸는 비용이 패닉보다 싼가를 확인하십시오. 특히 서비스(Session 0)에서 패닉은 사용자에게 "보호가 조용히 사라짐"으로 보인다.

### [KH-126] `join`에는 데드라인이 없다 — 남은 예산을 SCM 상태로 바꿔라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-svc/src/shutdown.rs`(`wait_for_finish`, `WORKER_JOIN_GRACE`, `EXIT_FLUSH_OVER_BUDGET`), `service.rs`, `hygiene.rs`(`run_interruptible`), `crates/blackwall-core/src/retention.rs`(`apply_cancellable`, `ApplyReport::interrupted`)
- **태그**: `#windows-api` `#hardening` `#rust`
- **상황 / 증상**: SCM 스레드가 `STOP_PENDING` 체크포인트를 올리다가 예산이 차면 루프를 `break`하고 **곧바로 `worker.join()`**을 불렀다. `join`은 데드라인이 없어서, 워커가 한 번 끼면 서비스는 `STOP_PENDING`에 **영원히** 머문다 — 결국 SCM이 프로세스를 죽이고, 그 순간이 하필 동결 해제·격리 해제 도중일 수 있다. 또 하나: 6시간 주기 정리(hygiene)가 **탐지 루프 안에서** 돌기 때문에 `sc stop`이 그 뒤에 줄을 섰다.
- **검증된 해결책**:
  - `wait_for_finish(|| worker.is_finished(), WORKER_JOIN_GRACE, WORKER_JOIN_POLL)` — 예산이 끝난 뒤 1.5초만 더 보고, 아니면 `SERVICE_STOPPED`를 **`EXIT_FLUSH_OVER_BUDGET(4)`**로 보고하고 `std::process::exit`으로 끝낸다. "예산 초과"는 숨길 사실이 아니라 **보고할 사실**이다(로그에 `shutdown_join_timeout` + `flush=` 누락 단계).
  - 정리 패스는 **중단 가능**하게 바꾼다: `hygiene::run_interruptible(…, cancel)` → `retention::apply_cancellable(&plan, cancel)`이 폴더 **사이**에서 확인하고 `ApplyReport::interrupted`로 "덜 했다"를 남긴다. 이미 지운 것은 되돌리지 않고, 남은 일은 다음 기동의 패스가 한다.
  - 순서 불변식은 그대로: 동결 해제 → 격리 해제 → 락 해제 → 파이프 정지(웨이브 5의 `FLUSH_STEPS`). 이번 웨이브는 **그 순서가 끝까지 갔는지**를 시간으로 보장한다.
  - 스모크는 `--max-seconds`로 스스로 끝나는 실행에서 `flush="reason=… steps=7/7 complete=true"`와 `shutdown_join_timeout` **부재**를 단정한다. 실제 `sc stop` 중간 중단은 `[PENDING_WINDOWS_HOST_VERIFY]`(VM에서 `sc stop` + 이벤트 뷰어).
- **재발 방지 주의사항**: 종료 예산을 설계할 때 ① 예산이 찬 뒤에도 **블록될 수 있는 호출**이 남아 있는가(`join`, `recv`, `WaitForSingleObject(INFINITE)`, `FlushFileBuffers`) ② 중단 플래그를 **어디서 확인하는가**(긴 루프의 항목 사이인가, 루프 밖인가) ③ 예산 초과가 **눈에 보이는 값**(exit code·로그 필드)으로 나가는가를 확인하십시오.

### [KH-127] 재접속 폭주는 예산으로 못 이긴다 — 경쟁하지 않는 두 번째 파이프를 둔다

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-core/src/ipc.rs`(`CONTROL_PIPE_NAME`, `CONNECT_ORDER`), `crates/blackwall-svc/src/pipe_server.rs`(`LANES`, `CONTROL_INSTANCES`, `SilenceLedger`, `probation_ms`), `crates/blackwall-tray/src/{pipe_client,options,main}.rs`(`connect_via`, `lane()`, `--pipe`)
- **태그**: `#ipc` `#performance` `#hardening`
- **상황 / 증상**: 웨이브 15는 8개 풀이 꽉 차면 무언 피어의 침묵 예산을 300 ms로 접어 **0.3초에 풀을 비웠다**. 그런데 그 피어가 **비워지는 즉시 다시 붙는** 경우에는 이 방식이 성립하지 않는다. 이름 있는 파이프의 빈 인스턴스는 **`CreateFileW`를 먼저 부른 쪽**이 가져가고, 재접속 루프는 이미 돌고 있는 반면 트레이는 스케줄되어야 하기 때문이다. 즉 이기는 것은 \"얼마나 오래 붙잡고 있느냐\"가 아니라 **누가 먼저 부르느냐**이고, 그 경쟁은 서버가 정하는 예산으로는 이길 수 없다. 실측으로 확인했다: 10개 프로세스가 재접속하는 동안 예산은 정상 동작했지만(`penalised=37`), 공유 파이프로 붙는 정당한 요청은 계속 그 경쟁에 참여해야 한다.
- **검증된 해결책**:
  - **같은 요청을 두 번째 이름에서도 받는다**: `\\.\pipe\BlackWallIPCControl`(예약 제어 레인, 인스턴스 `CONTROL_INSTANCES = 4`). 프레이밍·요청·디스패처·권한 규칙은 **전부 동일**하고 다른 것은 풀뿐이다. 폭주는 공유 이름에만 닿으므로 두 풀은 **경쟁하지 않는다** — 레이스를 이기는 규칙이 아니라, 레이스가 없는 구조다.
  - **클라이언트는 예약 레인을 먼저 시도**한다: `CONNECT_ORDER = [CONTROL, MAIN]`. 제어 레인이 `ERROR_FILE_NOT_FOUND`(구버전 서비스)나 `ERROR_PIPE_BUSY`면 다음 이름으로 넘어가고, `ERROR_ACCESS_DENIED`는 **판정**이므로 즉시 반환한다(두 이름은 같은 SDDL이라 결과가 같다). `auto`는 레인당 4회, 단일 레인 지정은 12회 — 폴백 예산을 앞 레인이 다 먹지 않게 나눈다.
  - **증거를 남기는 계측**: `--status-latency`의 한 줄에 `lane=control`을 붙였다(`--pipe auto|control|main`). \"폭주 중에도 답했다\"와 \"폭주가 그 파이프에 닿지 않았다\"는 다른 주장이고, 어느 레인이 답했는지 말하지 않는 측정은 둘을 구분하지 못한다.
  - **두 번째 방어선(같은 레인을 노린 폭주)**: `SilenceLedger`가 **PID별** 침묵 축출 횟수를 기억하고, 그 클라이언트의 다음 접속 예산을 **150 ms → 75 ms**로 접는다(`probation_ms = min(pool, penalty)`). 패널티는 **줄이기만** 한다(풀 규칙보다 길게 만들 수 없다). 60초 TTL·최대 256개 PID·뮤텍스 중독 시 읽기 통과(패닉 금지, KH-125)로 상한을 둔다.
  - 실측(Tier 2 `windows-latest`): 10개 프로세스가 14초 동안 **206회** 재접속하는 동안 `--status-latency --pipe auto` = `min_ms=0 max_ms=34 avg_ms=6~8 lane=control`(2회 표본 모두), 폭주 종료 뒤 공유 레인 `--pipe main` = `max_ms=0 lane=main`. 같은 PID 최다 축출 **21회**, `ipc_concurrency_peak`는 공유 8/8 · 제어 3/4.
- **재발 방지 주의사항**: \"외부인이 채울 수 있는 자원\"의 응답성을 설계할 때 ① 그 자원이 **경쟁(누가 먼저 부르나)** 으로 배분되는가 ② 배분이 경쟁이라면 **예산·타임아웃은 답이 아니다** ③ 정당한 클라이언트에게 **다른 이름·다른 풀**을 줄 수 있는가 ④ 그 우회로가 실제로 쓰였는지 **로그/측정값에 이름으로** 남는가를 확인하십시오. 그리고 예약 레인은 **작아야** 한다(인스턴스마다 64 KiB 커널 버퍼 + 스레드).

### [KH-128] 지원 번들은 로그 꼬리가 아니라 '마커 색인'을 담아야 한다

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-svc/src/support_bundle.rs`(`DIAGNOSTIC_MARKERS`, `scan_highlights`, `collect_log_highlights`, `intel_state_document`), `logging.rs`(`append_event`, `format_line`), `service.rs`
- **태그**: `#tooling` `#hardening`
- **상황 / 증상**: 번들은 로그의 **마지막 400줄**만 담는다. 그런데 웨이브 14~15가 만든 상태들은 **한 번만** 쓰이는 줄이다: `intel_degraded`(기동 시 1회), `ipc_idle_budget`·`ipc_silent_evicted`(폭주 중), `shutdown_join_timeout`(종료 시 1회), `intel_db_recovered`, `crash_loop`, `decoy_healed`. 사건 하나가 초당 수십 줄을 쓰므로, 사용자가 \"번들을 보내주세요\"를 받고 내보낼 때쯤 그 줄은 이미 밀려나 있다. 즉 **번들이 그 상태를 설명할 수 없었다**. 게다가 `shutdown_join_timeout`은 SCM 스레드가 `eprintln!`으로만 썼다 — 세션 0에서 stderr는 아무도 읽지 않으므로 **로그 파일에도 남지 않았다**.
- **검증된 해결책**:
  - **`logs/highlights.json`**: 로그 파일 **전체**(회전 8 MiB 이내, `MAX_LOG_SCAN_BYTES`)를 스캔해 `DIAGNOSTIC_MARKERS` 17종 각각의 `count`·`last_line_number`·`last_line`(300자 상한)을 남긴다. 0건인 마커도 **행을 지우지 않고 `count=0`으로** 남긴다 — \"이 로그에 `shutdown_join_timeout`이 없다\"는 답이고, 빠진 행은 답이 아니다. `pressure=true` 같은 **플래그 조각**도 표에 넣어 한 줄이 두 사실(축출 + 압박)을 나눠 갖게 했다. 순수 함수(`scan_highlights(bytes)`)라 Linux 테스트로 표 전체를 고정한다.
  - **상태 파일을 문서로**: `intel-state.json`(degraded 여부 + 마커 원문 + DB 크기), `crash-state.json`, `host-isolation.json`, `rules-applied.json`, `recover-checkpoint.json`(`--recover-checkpoint DIR`을 준 경우). `intel-state.json`은 **좋은 경우에도** 쓴다: `degraded:false`가 \"IOC 저장소 없이 보호 중이 아니다\"라는 답이고, 나쁜 경우에만 생기는 파일은 그 답을 줄 수 없다.
  - **말하지 않은 누락은 누락이다**: `not_applicable` 필드로 \"`recover_checkpoint.json`은 폴더를 지정하지 않아 담지 않았다\"를 manifest에 적는다. `missing`(없다)과 `not_applicable`(안 담았다)은 다른 사실이다.
  - **로그에 남길 수 없는 곳에서 남기기**: `logging::append_event(path, level, event, fields)` — 로거 없이 **같은 형식**으로 한 줄 append(`t=-`는 이 스레드에 단조 시계 원점이 없다는 표시), 링크 경로 거부·회전 없음. `service.rs`의 `shutdown_join_timeout`이 이 경로로 기록된다.
  - 실측(Tier 2): 번들 인덱스 `markers=17 present=11 evicted=225` — 꼬리에는 없던 `ipc_control_lane_started`·`ipc_silent_evicted`가 인덱스에 남았다.
- **재발 방지 주의사항**: \"진단 번들\"을 만들 때 ① 번들이 담는 로그가 **꼬리**인가 ② 문제의 증거가 **한 번만 쓰이는 줄**인가 ③ 그 줄이 **로그 파일에 실제로 도달**하는가(stderr로 끝나지 않는가) ④ 어떤 파일을 **왜** 담지 않았는지 말하는 필드가 있는가를 확인하십시오. 상한(바이트·줄·개수)은 그대로 두되, **상한에 걸린 사실 자체**를 manifest에 적어야 한다.

### [KH-129] 같은 초에 두 번 내보낸 번들은 한 폴더에서 섞인다 — 스탬프 충돌과 잘린 첫 줄

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-svc/src/support_bundle.rs`(`unique_bundle_directory`, `tail_lines`, `read_regular_limited`, `MAX_DOCUMENT_BYTES`)
- **태그**: `#tooling` `#rust` `#hardening`
- **상황 / 증상**: 번들 폴더 이름은 UTC **초** 스탬프(`blackwall-support-YYYYMMDD-HHMMSS`)였다. 같은 초에 두 번 내보내면(사용자가 두 번 클릭, 트레이와 스크립트가 동시에) `create_dir_all`이 기존 폴더를 그대로 쓰고 **두 실행의 파일이 한 manifest 아래 섞인다** — 증거로 쓰라고 만든 폴더가 증거를 흐린다. 또 둘: 400줄/512 KiB로 자른 로그의 **첫 줄이 줄 중간에서 시작**해 깨진 줄처럼 보였고, 상태 파일 복사는 **크기 상한 없이** `read`했다(2 GiB짜리 `crash_state.json`이면 그대로 메모리에 올라간다).
- **검증된 해결책**:
  - `unique_bundle_directory(output_dir, now_ms)`: 이름이 이미 있으면 `-2`, `-3` … (`MAX_BUNDLES_PER_STAMP = 100`). 있는 폴더는 **절대 재사용하지 않는다**. 100개가 차면 덮어쓰는 대신 **에러로 멈추고** 무엇을 옮겨야 하는지 말한다.
  - `tail_lines`: 예산이 줄 중간에서 시작하면 **첫 조각을 버린다**(첫 `\n` 이후부터). 한 줄이 예산보다 길면 아무것도 담지 않는다. 덤으로 줄 상한을 셀 때 파일 끝의 빈 요소를 세지 않아 \"마지막 400줄\"이 실제로 400줄이 된다.
  - `read_regular_limited(path, MAX_DOCUMENT_BYTES = 4 MiB)`: 링크는 여전히 `read_regular`가 거부하고, 상한을 넘으면 **읽지 않고** 경고에 파일명과 크기를 적는다(잘린 JSON을 복사하면 두 번째 가짜 오류가 생긴다).
- **재발 방지 주의사항**: \"한 번 실행하면 폴더 하나\"를 만드는 코드에서 ① 이름이 **충돌할 수 있는 해상도**인가 ② 충돌 시 덮어쓰기/섞기/거부 중 무엇인가 ③ 잘라낸 텍스트의 **경계**가 줄 경계인가 ④ 복사하는 파일에 **크기 상한**이 있는가를 확인하십시오. 증거를 담는 폴더는 특히 ②가 \"섞기\"면 안 된다.

### [KH-130] 예약 레인을 직접 노린 폭주에 남는 것은 PID별 패널티다 — 그래서 4슬롯이면 충분하다

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-svc/src/pipe_server.rs`(`CONTROL_INSTANCES`, `idle_budget_for`, `SilenceLedger`, `probation_ms`), `scripts/ci-smoke-windows.ps1`(10c-E)
- **태그**: `#ipc` `#performance` `#hardening`
- **상황 / 증상**: 웨이브 16은 사용자의 경로를 공유 파이프 밖으로 옮겼다(예약 레인). 그러나 그 레인의 **이름을 아는** 폭주는 예약 레인을 직접 채울 수 있고, 그러면 남는 방어선은 PID별 재접속 패널티(150→75 ms)뿐이다. 그때 "사용자가 체감할 만큼 느려지는가"는 계산으로 답할 수 없고, **측정**해야 한다. 웨이브 16은 그 측정을 실기 항목으로 남겨 두었다.
- **검증된 해결책**:
  - **폭주를 직접 걸어 본다**: 10개 `powershell` 프로세스가 12초 동안 `\\.\pipe\BlackWallIPCControl`에 재접속하며 **600 ms 보유**(= 모든 침묵 예산보다 길다 → **서비스가** 끊고 패널티가 쌓인다), 그 사이 `--status-latency --repeat 3 --pipe control`로 **폴백 없이** 그 레인만 2회 측정.
  - **왜 600 ms 보유인가**: 보유 시간이 예산보다 짧으면 클라이언트가 **스스로** 떠나므로 축출도, 패널티도 없다. 그건 폭주가 아니라 그냥 짧은 연결이다(단위 테스트로는 절대 드러나지 않는 함정).
  - **풀 크기 4의 근거**: 4 인스턴스 · 헤드룸 2 → 2개가 차면 압박 예산 300 ms. 첫 위반은 300 ms, 같은 PID의 다음은 150 ms, 그다음은 75 ms이므로, 10개가 계속 붙어도 점유율은 오히려 **내려간다**(측정된 최악 지연은 1.5초 한참 아래). 레인을 6으로 늘리면 커널 버퍼 64 KiB × 2 + 스레드 2개를 더 쓰면서 이득은 거의 없다 — **정당한 클라이언트는 트레이·대시보드 액션·스크립트 `--status` 세 개**뿐이다.
  - **측정은 레인 이름과 서버 신원을 함께 말한다**: `lane=control server=installed`. 어느 파이프가 답했는지, 그 답이 **우리 서비스**인지(KH-132) 말하지 않는 측정은 폭주가 닿았는지 아닌지를 구분하지 못한다.
- **재발 방지 주의사항**: "외부인이 채울 수 있는 풀"의 크기를 정할 때 ① 풀을 채우는 클라이언트가 **스스로 떠나는가, 끊겨야 하는가**(전자면 패널티가 안 쌓인다) ② 정당한 클라이언트가 **몇 개**인지 셀 수 있는가 ③ 크기를 늘릴 때 드는 비용(인스턴스당 커널 버퍼·스레드)을 숫자로 말할 수 있는가 ④ 측정값이 **어느 레인·어느 서버**의 것인지 함께 남는가를 확인하십시오.

### [KH-131] 허용 목록은 두 프로세스가 쓴다 — 3방향 병합과 실행 중 반영과 고유 임시 이름

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-svc/src/allowlist.rs`(`merge_entries`, `persist`, `refresh_if_changed`, `ReloadReport`), `crates/blackwall-core/src/atomic.rs`(`replace`, `DirLock`), 호출부 `isolation.rs`·`crash.rs`·`decoy.rs`·`intel.rs`·`recover.rs`
- **태그**: `#security` `#hardening` `#rust`
- **상황 / 증상**: `allowlist.json`에는 **두 프로세스**가 쓴다. 실행 중인 서비스(사용자가 `[오탐: 재개]`를 누를 때)와, 승격이 필요한 `blackwall-svc --allowlist-remove`(대시보드의 `[허용 목록에서 제거]`, runas 자식은 부모의 파이프를 물려받지 못한다). 세 결함이 겹쳐 있었다.
  1. **고유하지 않은 임시 이름**: `<file>.json.tmp` 하나를 공유했다. 두 writer가 겹치면 B가 A의 반쯤 쓴 임시 파일을 truncate하고, A의 rename이 **그 짧아진 본문**을 제자리에 놓는다 → 손상된(또는 빈) 허용 목록 = 사용자가 지운 프로그램이 전부 다시 신뢰된다. `host-isolation.json`(서비스 + `--unisolate`)도 같은 구조였다.
  2. **되돌림(lost update)**: 서비스는 메모리에 든 목록으로 파일을 통째로 덮어썼다. 사용자가 방금 지운 승인은 다음 `[오탐: 재개]`에서 **되살아났다**.
  3. **실행 중 무효**: 서비스는 파일을 기동 때 한 번만 읽으므로, 삭제는 **재시작 전까지** 효력이 없었다(그 사이 그 프로그램은 계속 탐지에서 빠진다).
- **검증된 해결책**:
  - **고유 임시 이름**: `blackwall-core::atomic::replace[_durable]` — `<name>.<pid>-<counter>.tmp` + rename(짧은 재시도, 실패 시 임시 삭제). 같은 프리미티브를 상태 파일 6곳이 함께 쓴다.
  - **3방향 병합**: `base`(이 store가 마지막으로 읽거나 쓴 파일) · `memory`(지금 메모리) · `disk`(지금 파일). 결과는 **disk에 우리 변경만 재생**한 것 — 우리가 지운 것은 disk에 있어도 넣지 않고, 우리가 더한 것만 덧붙인다. 즉 남의 추가는 살고 사용자의 삭제는 이긴다.
  - **교차 프로세스 잠금**: `DirLock`(디렉터리 존재가 곧 잠금, `create_dir`는 모든 플랫폼에서 원자적). 5초 지난 잠금은 인수, 1.5초 예산이 지나면 **best-effort로 진행**(사용자가 방금 내린 결정을 다른 프로세스가 느리다는 이유로 버리지 않는다). → **2026-12-15 교체됨**: 이 best-effort 규칙이 실제 경합에서 결정을 잃어(Windows 러너 2회 재현) 커널의 배타 락 `FileLock`(`flock`/`LockFileEx`)으로 바뀌었다 — `KH-177`.
  - **실행 중 반영**: `refresh_if_changed`가 파일의 `(size, mtime)` 스탬프를 보고 바뀌었으면 병합해 메모리에 반영한다. 호출 지점은 **탐지 fast path**(`evaluate`, 0.5초 스로틀 = `metadata()` 한 번)와 **상태 조회**(`ServiceState::status` — 트레이가 2초마다 부른다). 변경은 `allowlist_reloaded added= removed= entries=`로 남는다.
- **재발 방지 주의사항**: "사용자의 결정을 담는 파일"을 설계할 때 ① 그 파일에 **몇 개의 프로세스**가 쓰는가(승격 자식·escape hatch·doctor) ② 임시 이름이 **writer마다 다른가** ③ 덮어쓰기가 **읽고-고치고-쓰기**인가(그렇다면 남의 변경을 무엇으로 합칠지 정해야 한다) ④ 변경이 **실행 중인 프로세스에 언제** 도달하는가 ⑤ 그 도달이 **로그로 증명**되는가를 확인하십시오.

### [KH-132] 파이프 이름은 누구나 먼저 차지할 수 있다 — 연결한 상대의 신원을 물어라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-tray/src/pipe_client.rs`(`ServerIdentity`, `ServerVerdict`, `judge_server`, `query_server_identity`, `TransportError::Impostor`), `crates/blackwall-tray/src/main.rs`(`server=`·`status_error=`), `scripts/ci-smoke-windows.ps1`(0e)
- **태그**: `#windows-api` `#security` `#hardening`
- **상황 / 증상**: 이름 있는 파이프는 **먼저 부른 쪽**이 만들고, 한 이름에 **여러 서버 인스턴스**가 붙을 수 있다. 그래서 비승격 프로세스가 `\\.\pipe\BlackWallIPCControl`에 인스턴스를 열고 상태 요청에 `{"protected":true, ...}`를 돌려주면, 트레이는 **아무도 지키지 않는 PC에 초록 방패**를 그렸다. `[오탐: 재개]`도 그 impostor가 "accepted"라고 답한다(실제로는 아무것도 재개하지 않는다). 서비스가 꺼져 있을 때는 이름이 비어 있으므로 더 쉽다.
- **검증된 해결책**:
  - **연결 직후 OS에 묻는다**: `GetNamedPipeServerProcessId` → `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` → `QueryFullProcessImageNameW` + 토큰의 `TokenElevation`. 응답 본문은 한 바이트도 믿기 전에 판정한다.
  - **판정 규칙은 "관리자 권한 없이 가능한가"**: ① 트레이 옆의 `blackwall-svc.exe`와 **같은 이미지 경로**면 신뢰(Program Files는 관리자만 쓸 수 있다) ② 이름이 `blackwall-svc.exe`이고 **승격**되어 있으면 신뢰(포터블 배치) ③ 그 밖은 **Impostor**. 사용자가 자기 폴더에서 `blackwall-svc.exe`를 복사해 띄운 것은 서비스가 아니다(서비스는 절대 비승격으로 돌지 않는다).
  - **못 물어봤으면 `unverified`**: 조회가 실패하는 경우(보호된 프로세스 등)에 **거부**하면 사용자 서비스까지 막힌다. 그래서 답은 쓰되 보고에 `server=unverified`로 남긴다 — 확인하지 않은 신원을 확인한 것처럼 말하지 않는다.
  - **Impostor는 재시도하지 않는다**(같은 낯선 프로세스에 같은 질문을 다시 하는 것뿐) 그리고 **다른 레인으로 폴백**한다(제어 레인이 점유됐어도 공유 레인이 진짜 서비스일 수 있다).
  - **실패도 보고서에 쓴다**: `--status`는 `status_error=...`, `--status-latency`는 `status_latency_error=...`를 `--out` 파일에 남긴다(stderr는 세션 0·스크립트에서 아무도 읽지 않는다 — KH-128과 같은 교훈).
  - **CI 증명**: 서비스가 **뜨기 전**에 PowerShell로 `BlackWallIPCControl` impostor를 띄워 `9.9.9-impostor`라는 가짜 스냅샷을 답하게 하고, `--status --pipe control`이 (a) 0이 아닌 종료 (b) `status_error=` (c) "served by somebody else" (d) 가짜 버전 문자열이 **보고서에 없음** (e) 실제로 impostor가 연결을 받았음(카운트 ≥ 1)을 단정한다.
- **재발 방지 주의사항**: 로컬 IPC 클라이언트를 만들 때 ① 이름을 **먼저** 차지할 수 있는가 ② 한 이름에 여러 서버가 붙을 수 있는가 ③ 응답을 **누가 보냈는지** 확인하는가(이미지·토큰·세션) ④ 확인할 수 없을 때 **열어 둘지 닫을지**를 근거와 함께 정했는가 ⑤ 그 판정이 **로그/보고서에 이름으로** 남는가를 확인하십시오.

### [KH-133] 첫 인스턴스 플래그는 "이름이 아직 내 것인가"를 커널에 묻는다 — 거절은 점유의 증거다

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-svc/src/pipe_probe.rs`(신규: `claim`, `identify`, `classify`, `LaneState`, `LaneProbe`), `crates/blackwall-svc/src/pipe_server.rs`(`claim_lane`, `worker`의 `initial` 핸들), `crates/blackwall-svc/src/doctor.rs`(`ipc-pipe`, `lane_verdict`), `crates/blackwall-svc/src/main.rs`(`--pipe-selfcheck`), `scripts/ci-smoke-windows.ps1`(0f·3a)
- **태그**: `#windows-api` `#security` `#ipc` `#hardening`
- **상황 / 증상**: 웨이브 17은 **클라이언트**를 지켰다(연결한 상대의 신원을 확인하고 impostor의 답을 거부, KH-132). 그런데 그 거부는 **아무 데도 기록되지 않았다**: 서비스 입장에서 자기 이름이 이미 남에게 잡혀 있었다는 사실을 알 방법이 없었고, 사용자는 "트레이가 갑자기 서비스에 못 붙는다"만 보았다. 지원 번들에도 닥터에도 근거가 없으니 support에 보낼 것이 없다. 반대 방향의 위험도 있었다: **"이름이 비었나?"를 확인한 뒤 만들면**, 확인과 생성 사이에 누가 먼저 만들면 그대로 점유당한다 — 검사와 생성이 **한 연산**이어야 한다.
- **검증된 해결책**:
  - **`FILE_FLAG_FIRST_PIPE_INSTANCE`가 그 한 연산이다**: `CreateNamedPipeW`에 이 플래그를 주면 **그 이름에 인스턴스가 하나도 없을 때만** 생성된다. 성공 = 이름은 우리 것(그 핸들을 그대로 **서빙 인스턴스로 쓴다** — 검사와 서빙이 같은 핸들이라 이름이 사라지는 창이 없다, KH-018).
  - **거절 코드는 5만이 아니다 — 231도 "이미 있다"다**: 문서가 말하는 `ERROR_ACCESS_DENIED`(5)만 처리했더니, **이미 돌고 있는 우리 서비스**의 파이프에서 `ERROR_PIPE_BUSY`(231)가 돌아왔다(`windows-latest`, Run 49173806238). 인스턴스가 모두 붙어 있으면 5가 아니라 231이라고 답하는 것이다. 5·231을 모두 "이름이 점유됐다"로 읽어야 자기 서비스도, impostor도 **같은 경로로** 식별된다(231을 일반 실패로 넘기면 `unknown`이 되어, 이 검사가 가장 정확해야 하는 경우에 눈이 먼다).
  - **거절은 질문으로 이어진다**: 5를 받으면 `CreateFileW`로 **클라이언트처럼** 붙어 `GetNamedPipeServerProcessId` → `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` → `QueryFullProcessImageNameW` + 토큰 `TokenElevation`으로 **누가 잡고 있는지**를 OS에 묻는다(트레이가 서버 신원을 묻는 것과 같은 증거, 반대 방향).
  - **판정은 "관리자 없이 가능한가"**: ① pid가 우리 자신 → `ours` ② 이미지 경로가 우리 이미지와 같다 → `service`(같은 바이너리의 다른 복사본 = 포터블 설치/재시작 겹침, **공격이 아니다**) ③ 이름이 `blackwall-svc.exe`이고 **승격**되어 있다 → `service`(서비스는 절대 비승격으로 돌지 않는다) ④ 나머지 → `impostor` ⑤ 신원을 못 읽었다 → `unknown`(**거부가 아니다** — 자기 전임자를 거부하면 업그레이드마다 보안 사건이 찍힌다).
  - **네 가지 마커, 네 가지 반응**: `ipc_pipe_claimed`(info) / `ipc_pipe_squatted`(warn, 점유 pid·이미지·승격 여부·`action=`) / `ipc_pipe_dual_service`(warn) / `ipc_pipe_holder_unknown`(warn). **점유당해도 서비스는 뜬다**: 탐지·동결·덤프·WFP는 파이프를 쓰지 않고, 트레이는 그 레인의 답을 거부하며(KH-132) 다른 레인으로 폴백한다. 여기서 기동을 거부하면 **비승격 프로그램이 BlackWall을 꺼 두는 권한**을 갖게 된다.
  - **한 번 더, 같은 코드로**: `--pipe-selfcheck [--json]`(exit 0 = 아무도 안 잡음/우리 것, 3 = impostor, 4 = 이 플랫폼에서는 못 물어봄)이 **같은 `claim`**을 일회용으로 돌리고, 닥터의 15번째 `ipc-pipe` 검사가 같은 함수를 읽는다(`probe_lane`). 한쪽이 통과하면서 다른 쪽이 실패할 수 없는 구조다.
  - **CI 증명(0f·3a)**: impostor가 제어 레인을 잡고 있는 동안 `--pipe-selfcheck`가 `state=impostor holder_pid=<impostor>`·exit 3, `--doctor`가 `ipc-pipe=FAIL`("another program")+`main: nothing holds`, 그리고 **실제 콘솔 서비스**를 띄워 로그에 `ipc_pipe_squatted lane=control holder_pid=<impostor>`가 남고 **빈 레인(`--pipe main`)은 답하는지**를 확인. 서비스가 뜬 뒤에는 `ipc_pipe_claimed` 두 줄(양 레인)과 `--pipe-selfcheck`가 `state=service holder_pid=<서비스 pid>`·exit 0.
- **재발 방지 주의사항**: "이름을 가질 수 있는 자원"을 다룰 때 ① 검사와 생성이 **원자적인가**(아니면 검사는 장식이다) ② 생성 거절의 **문서화된 오류 코드**가 무엇인지 확인했는가 ③ 잡고 있는 쪽이 **누구인지 말할 수 있는가**(그리고 못 말할 때의 답을 정했는가) ④ 점유 상태에서 **서비스를 계속 돌릴지** 결정했는가(거부는 공격자에게 준 권한이다) ⑤ 그 판정이 **로그·닥터·원샷 도구** 어디서든 같은 이름으로 보이는가를 확인하십시오.

### [KH-134] 답이 프레임에 안 들어가면 정보를 버려라 — 보호 상태는 버리지 마라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-core/src/ipc.rs`(`fit_status_frame`, `StatusSnapshot::frozen_truncated`, `STATUS_PATH_CHARS`, `STATUS_WATCHED_DIRS`), `crates/blackwall-svc/src/pipe_server.rs`(`reply_for_noted`, `reply_for_request_noted`, `frame_for_message`, `ipc_status_trimmed`), `crates/blackwall-tray/src/dashboard/overview.rs`
- **태그**: `#ipc` `#ui` `#hardening`
- **상황 / 증상**: 상태 답변은 `IpcMessage::to_frame()`으로 1 MiB 상한을 넘으면 **실패**하고, 서비스는 `status_fallback()`으로 답했다 — 그 스냅샷은 `protected: false`다. 즉 **동결 목록이 길다**는 이유만으로, 랜섬웨어 사건 한가운데에서 트레이에 "보호되지 않음"이 그려질 수 있었다. `MAX_FROZEN_RECORDS` 512개 × Windows 경로 상한(~32k)이면 33 MiB까지 가능하므로 **이론적 상황이 아니다**. 반대로 조용히 잘라서 보내면 사용자는 "12건 중 4건"을 전체로 읽는다 — 거짓말을 **조용한 쪽으로** 옮기는 것뿐이다.
- **검증된 해결책**:
  - **양보의 순서를 정한다**: `fit_status_frame`은 ① 그대로 → ② 이미지/덤프 경로를 512자로 자르고(레코드는 유지) → ③ 오래된 레코드부터 버리고(최신 유지, 사용자가 판단할 대상) → ④ 감시 폴더를 8개로 자른다. **`protected`·`host_isolated`·`uptime_secs`는 절대 건드리지 않는다** — 방패가 되는 필드다.
  - **버린 수를 말한다**: `StatusSnapshot::frozen_truncated`(serde `default` + 0이면 직렬화 생략 → **구버전 트레이는 보던 문서 그대로** 본다). 트레이 카드는 `2건 (일부 생략 10건)`으로 쓰고, 서비스는 같은 사실을 `ipc_status_trimmed dropped=`로 남긴다.
  - **답하는 코드는 하나**: `frame_for_message`가 상태 답변을 `fit_status_frame`으로 보내고, `reply_for_noted`/`reply_for_request_noted`가 **버린 수를 함께** 돌려준다(기존 `reply_for`/`reply_for_request` 시그니처는 유지 → 호출부·테스트 무변경). 폴백은 "빈 스냅샷조차 안 들어갈 때"만 남는다.
  - **테스트**: 512 × 30k 경로 → `dropped=0`, 경로가 `…`로 잘리고 `protected=true`; 5,000 레코드 → `kept + dropped == 5,000`·최신 유지·`protected=true`; 정상 답변은 **바이트까지 동일**(잘림 없음).
- **재발 방지 주의사항**: 크기 상한이 있는 채널로 **진실을 말하는 답**을 보낼 때 ① 넘쳤을 때의 폴백이 **다른 뜻**을 말하고 있지 않은가(`protected:false` 사례) ② 무엇을 먼저 버릴지 **순서를 정했는가**(장식 → 개수 → 요약) ③ 버린 사실을 **수가 아니라 문장**으로 말하는가 ④ 새 필드가 **구버전 reader를 깨지 않는가**(default + 0 생략) ⑤ 그 필드가 UI에서 **보이는가**(잘린 목록을 전체로 읽지 않게)를 확인하십시오.

### [KH-135] 상한 없는 읽기는 언젠가 2 GiB짜리 파일을 읽는다 — 증거를 읽는 코드에 천장을 두어라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-core/src/robust.rs`(`read_artifact_text_limited`, `MAX_ARTIFACT_BYTES`), `crates/blackwall-tray/src/dashboard/incident.rs`(`read`)
- **태그**: `#rust` `#hardening` `#ui`
- **상황 / 증상**: 대시보드는 배너와 타임라인을 그리려고 격리 폴더의 `incident.json`을 `robust::read_artifact_text`로 읽었다 — **`fs::read`에 상한이 없다**. 정상적인 파일은 몇 KB지만, 잘린 쓰기·다른 프로그램이 채운 폴더·거대한 파일로 바뀐 경우가 바로 UI가 살아 있어야 하는 순간이다. 지원 번들은 이미 같은 이유로 `read_regular_limited`(4 MiB)를 갖고 있었지만(KH-129), **화면 쪽 독자는 그 교훈을 받지 않았었다**.
- **검증된 해결책**:
  - `read_artifact_text_limited(path, max)`: `metadata().len()`을 **읽기 전에** 보고, 넘으면 `io::ErrorKind::InvalidData`로 **두 수치를 문장에 담아** 거부한다("missing"·"denied"와 구별되게). `metadata`와 `read` 사이에 자라는 경우까지 `bytes.len()`으로 다시 확인.
  - `MAX_ARTIFACT_BYTES = 4 MiB`(실제 문서의 3자리수 배, 유휴 25 MB 예산 안에서 디코딩 사본까지 감당). `const { assert!(...) }`로 **빌드 시점**에 하한을 고정.
  - 대시보드는 그 거부를 한국어 한 문장으로 바꿔 보여주고("진단 파일로 보기에는 너무 큽니다 …이 사건 폴더는 배너와 타임라인 없이 열립니다") 원본은 **건드리지 않는다**.
- **재발 방지 주의사항**: 증거·아티팩트를 읽는 코드를 쓸 때 ① 읽는 대상의 **현실적 크기**와 **최악의 크기**를 각각 말할 수 있는가 ② 상한을 `read` **뒤가 아니라 앞에** 두었는가 ③ 초과를 **어떤 오류 종류**로 돌려주는가(호출자가 문구를 파싱하지 않게) ④ 사용자에게 **무엇이 안 보이는지** 말하는가 ⑤ 원본을 고치지 않는가를 확인하십시오.

### [KH-136] 창 없이는 누를 수 없는 버튼은 CI가 증명할 수 없다 — 덤프를 같은 경로로 만들어라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-tray/src/main.rs`(`print_support_bundle`), `crates/blackwall-tray/src/options.rs`(`--print-support-bundle`), `crates/blackwall-tray/src/dashboard/doctor.rs`(`record_bundle`, `bundle_line`), `crates/blackwall-tray/src/dashboard.rs`(`poll_jobs`), `scripts/ci-smoke-windows.ps1`(12e)
- **태그**: `#ui` `#tooling` `#hardening`
- **상황 / 증상**: `[지원 번들 내보내기]` 버튼은 웨이브 8부터 있었지만 **`#[cfg(windows)]` 창 안에서만** 존재했다. CI 러너는 UAC 없이 창을 띄우고 버튼을 누를 수 없으므로, 그 버튼이 실제로 어떤 명령을 어떤 인자로 실행하고 결과를 어디에 접어 넣는지는 **한 번도 검증된 적이 없었다**. 그리고 창에서만 존재하는 기능은 "데스크톱 세션이 있는 사용자"만 쓸 수 있는 기능이다 — support에 번들이 도착하지 않는 이유가 될 수 있다.
- **검증된 해결책**:
  - **결과 접기는 뷰 모델의 메서드 하나**: `DoctorView::record_bundle(directory, redacted)` — 창(`poll_jobs`)과 덤프가 **같은** 메서드를 부르고, 화면 문장은 `bundle_line()` 하나에서 나온다(마스킹 수가 0이 아니면 `(비밀값 마스킹 N건)`).
  - **덤프는 창과 같은 순서**: `--print-support-bundle`은 ① `--doctor --no-repair`(창이 탭을 열 때 하는 일) ② `--support-bundle <DIR> --json` ③ 접기 ④ 탭 전체 출력 + `bundle directory=… redacted=… exists=true|false`. 실패는 `bundle_error=` + exit 3(창의 footer 문장과 같은 내용).
  - **CI는 폴더를 실제로 확인한다**: exit 0 · 버튼 `enabled=true` · `bundle directory=`의 경로가 `%LOCALAPPDATA%`(러너에서는 임시 폴더로 바꿔 둠) 아래에 **실재** · `manifest.json`이 유효 JSON이고 파일 목록이 비어 있지 않으며 `key_hex`를 담지 않음 · 화면 문장(`bundle_line=`)이 같은 폴더를 이름으로 부른다.
- **재발 방지 주의사항**: 대시보드 버튼을 만들 때 ① 그 버튼이 실행하는 **명령·인자**를 창 없이 확인할 수 있는가 ② 결과 문장을 **한 곳**에서 만드는가(창과 덤프가 갈라지지 않게) ③ 덤프가 `--out`으로도 쓸 수 있는가(스크립트가 stdout 파이프를 소유하지 않게) ④ CI가 **산출물의 실체**(폴더·manifest)까지 확인하는가 ⑤ 실패도 **보고서에** 남는가를 확인하십시오.

### [KH-137] 사용자의 결정을 담은 파일에서는 우리가 기록한 본문이 이겨야 한다 — 아니면 재승인이 되돌아간다

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-svc/src/allowlist.rs`(`reconcile_entries`, `restore_recorded_decisions`, `note_tamper`, `TamperEvent`, `TamperLedger`), `crates/blackwall-svc/src/action_service.rs`(`log_allowlist_tamper`), `crates/blackwall-svc/src/main.rs`(30초 스윕)
- **태그**: `#security` `#rust` `#hardening`
- **상황 / 증상**: `allowlist.json`은 **두 프로세스**가 쓴다 — 서비스(`[오탐: 재개]` 결정)와 `--allowlist-remove`(삭제). Wave 17이 그 경합(고유 임시 이름·3방향 병합·실행 중 반영)을 닫았지만, 병합 규칙 자체에 두 구멍이 남아 있었다.
  1. **재승인이 되돌아갔다**: 경로가 이미 목록에 있는데 본문이 다르면 **파일 쪽이 이겼다**. 자동 업데이트된 프로그램을 Wave 9의 안내대로 `[오탐: 재개]`로 다시 승인하면, 메모리에 새 해시를 넣고 `persist`가 파일의 **옛 해시를 다시 써서** 기억까지 되돌렸다 → 그 프로그램은 다음 쓰기에서 또 동결되고, 사용자는 같은 질문을 영원히 받는다. (실제 사용 경로다: 앱이 스스로 업데이트하면 해시 불일치 → 동결 → 재승인.)
  2. **손으로 고친 해시가 조용히 채택됐다**: 누군가 파일에서 기존 승인의 `sha256`만 바꿔 두면, 그 승인은 **다른 바이너리**에 묶인다. 실행 중에는 로그 한 줄도, 사후에는 근거도 없었다.
- **검증된 해결책**:
  - 병합의 축을 "존재는 삭제가 이긴다 / **본문은 우리가 기록한 결정이 이긴다**"로 다시 정의했다(`reconcile_entries`). 디스크가 `base`와 같고 메모리가 다르면 **우리 변경**(재승인)을 쓰고, 디스크만 다르면 **외부 편집**이라 기록된 본문을 유지한다.
  - 외부 편집은 **디스크에도 되돌린다**(`restore_recorded_decisions`): 실행 중 메모리만 지키면 재시작 때 파일이 이겨서 같은 구멍이 다시 열린다. 되돌리기는 **락 안에서 다시 읽고** 재조정하므로, 그 사이 다른 프로세스가 **추가**한 항목은 살아남는다.
  - 남기는 것은 세 곳이다: ① `allowlist_external_tamper kind=added|modified path=… recorded=… found=… reverted=…` **경고 로그** ② `allowlist_tamper.json`(allowlist 옆, 최신 16건, `--allowlist-remove`로만 지운 삭제는 변조가 아니다) ③ `--doctor` **16번째 `allowlist-integrity`**(7일 안의 편집은 WARN, 지나면 PASS — 기록은 남는다).
  - **추가는 그대로 채택한다**(손으로 쓴 항목은 예전부터 `allowed_no_digest`로 honored). 대신 `digestless`(다이제스트 없는 추가 = 그 경로의 **무엇이든** 탐지를 건너뛴다)를 따로 세서 문장에 넣는다. 채택을 막으면 사용자가 도구로 추가한 정당한 항목이 사라지는 쪽으로 틀린다 — 틀릴 방향은 **기록하고 알리는** 쪽이어야 한다.
- **파생 결함(같은 날, Windows 러너가 잡음)**: 변조 원장 쓰기를 **허용 목록의 임계 구역 안**에 두었더니, 원장이 자기 잠금을 기다리는 동안 허용 목록 잠금도 함께 잡혀 여섯 writer가 **두 번씩** 줄을 섰다 → 느린 러너에서 1.5초 예산을 넘긴 하나가 잠금 없이 진행해 **남의 결정을 덮어썼다**(`writers_that_overlap_keep_every_decision`이 `app4.exe`를 잃음). 교훈 둘: ① **임계 구역 안에서 다른 잠금을 잡지 않는다**(진단용 파일은 잠금 밖에서, 이벤트는 이미 큐·로그에 있다) ② **best-effort 잠금에는 그 자체의 방어**가 필요하다 — `persist`는 읽는 사이 파일의 `(size, mtime)`이 바뀌면 **다시 병합**한다(최대 3회, `metadata()` 한 번).
- **재발 방지 주의사항**: 사용자의 결정을 담는 파일의 병합을 설계할 때 ① **존재**와 **본문**을 따로 정했는가 ② 본문 충돌의 승자가 "지금 파일"이면 **사용자가 같은 결정을 다시 내릴 수 있는가**(재승인이 되돌아가지 않는가) ③ 외부 편집을 **디스크에도** 되돌리는가(메모리만 지키면 재시작이 진다) ④ 되돌리기가 **다시 읽고 병합**하는가(그 사이의 정당한 쓰기를 지우지 않게) ⑤ 무엇을 **변조로 보지 않을지**(문서화된 사용자 조치)를 정했는가를 확인하십시오.

### [KH-138] 동결은 사실이고 덤프는 운이다 — 증거 폴더를 덤프보다 먼저 만들어라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-core/src/pipeline.rs`(`DefenderPipeline::respond`, `ResponseStep::Failed`), `crates/blackwall-core/src/traits.rs`(`MockProcessControl::fail_dump_for`), `crates/blackwall-svc/src/runtime.rs`(`respond_critical`)
- **태그**: `#rust` `#hardening`
- **상황 / 증상**: 응답 파이프라인은 `root_suspended`일 때만 덤프하고, **덤프가 성공했을 때만** `quarantine_dir`을 채웠다. 그런데 사건 기록(`incident.json`·`key_candidates.json`)은 `quarantine_dir`이 있을 때만 쓰인다. 그래서 덤프가 실패하면 — 보호 프로세스, 동결된 사이 다른 제품이 종료, 디스크 참 — **프로세스는 실제로 동결됐는데 증거가 하나도 남지 않았다**: 대시보드 사건 목록에 없고, 지원 번들에 폴더가 없고, 사용자는 "왜 멈췄는지"를 물을 곳이 없다. 동결은 사용자 기계에서 **이미 일어난 일**이고, 덤프는 그 뒤에 오는 **운에 가까운 단계**다.
- **검증된 해결책**:
  - 격리 폴더를 **덤프 전에** 만든다(`create_dir_all`). 폴더 생성 실패도 `ResponseStep::Failed{stage:"quarantine_dir"}` + `errors`로 남기고 계속한다.
  - 그러면 `quarantine_dir = Some`, `dump = None`인 조합이 정상 상태가 되고, `incident.json`이 `dump: null`·`errors: ["…no longer readable"]`·`response_steps: [… "failed:dump:…"]`로 쓰인다. `key_candidates.json`은 `scan_error: "dump not found"`로 **왜 후보가 없는지**를 말한다(빈 후보 목록은 "키가 없었다"로 읽힌다).
  - 테스트는 mock에 `fail_dump_for(pid)`를 넣어 **Linux에서** 두 층을 고정한다: 코어(폴더가 생기고 `Failed{stage:"dump"}` 단계가 남는다) + 서비스(`incident.json`의 `frozen=true`·`dump=null`·오류 문장·실패 단계).
- **재발 방지 주의사항**: "동결 → 격리 → 덤프"처럼 **성공이 보장되지 않는 단계 뒤에 증거 쓰기**를 두었을 때 ① 증거의 조건이 그 단계의 성공인가 ② 실패하면 사용자는 **무엇을 보고** 상황을 아는가 ③ 실패 자체가 **문서에 단계로** 남는가 ④ 빈 결과(후보 0건)와 **못 읽음**을 구분하는 문장이 있는가를 확인하십시오. 동결처럼 **되돌릴 수 없는 조치**의 증거는 그 조치에 붙여야 한다.

### [KH-139] 디코이가 "있다"는 것과 "작동한다"는 것은 다르다 — 읽기 전용과 0바이트를 고쳐라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-svc/src/decoy_guard.rs`(`inspect`, `HealReport::damaged/repaired/written`, `restore_writable`), `crates/blackwall-svc/src/main.rs`(`decoy_repaired`), `scripts/ci-smoke-windows.ps1`(10d-quinquies-2)
- **태그**: `#security` `#hardening`
- **상황 / 증상**: 자가치유는 **없어진** 디코이만 되살렸다(`symlink_metadata` → `NotFound`). 그런데 디코이의 일은 **쓰이면 알리는 것**이다. ① 어떤 도구가 디코이를 **읽기 전용**으로 만들어 두면 랜섬웨어의 쓰기가 실패해 **알림이 생기지 않는다**(트립와이어가 조용히 꺼진다) ② Defender 격리·중단된 쓰기가 남긴 **0바이트 스텁**은 "존재"하므로 영원히 그대로 남고, `--doctor data-dir`도 "있다"고만 셌다 ③ 읽기 전용 디코이는 "있으니 괜찮다"는 답을 만든다 — 가장 나쁜 종류의 초록불이다.
- **검증된 해결책**:
  - 존재 검사 루프에서 한 단계 더 묻는다: `metadata.permissions().readonly()` → `read_only`, `metadata.len() == 0` → `empty`. 둘 다 `HealReport.damaged`로 **이름과 이유**를 남긴다.
  - **읽기 전용**은 속성만 되돌리고(내용은 건드리지 않는다) `repaired`에 넣는다. 크로스 플랫폼 함정: Rust의 `Permissions::set_readonly(false)`는 Unix에서 **world-writable(666)**이 된다(clippy `permissions_set_readonly_false`) → Unix는 `mode | 0o200`(소유자 쓰기 비트)만, Windows는 읽기 전용 **속성 비트**를 지운다.
  - **0바이트**는 파일을 지우고 `deploy_canaries`가 정규 문서 바이트로 다시 쓰게 한다(`deploy`는 존재하는 파일을 건너뛰므로 지우지 않으면 영원히 빈 파일이다). 결과는 `healed`로 센다(없어진 것을 되살린 것과 같은 사건).
  - 예산·스래싱 규칙(시간당 12회, 30초 간격)을 **그대로** 적용한다 — 속성을 계속 되돌리는 폴더도 "계속 지우는 폴더"와 같은 종류의 싸움이다. 로그는 `decoy_repaired`(`summary` + `paths` + `damaged`), 번들 마커 인덱스에도 등록.
  - CI: `--decoy-heal-check <DIR> --json`이 이제 `damaged`/`repaired`를 낸다. 깨끗한 폴더 → 한 디코이 `ReadOnly` 속성, 한 디코이 0바이트 → `damaged=2 repaired=1 healed=1`, 두 파일이 실제로 고쳐졌는지(속성 비트 0, 크기 > 0) → 세 번째 실행은 `repaired=0 healed=0`.
- **재발 방지 주의사항**: "있으면 된다"로 검사하던 자원(디코이·카나리·센티넬)을 다시 볼 때 ① 그 자원이 **무엇을 하면 일이 되는지**(쓰기·읽기·실행) ② 그 동작이 **속성·크기·권한** 때문에 불가능해질 수 있는가 ③ 불가능한 상태를 "존재한다"고 세는 검사가 있는가 ④ 고칠 때 **내용**을 건드리는가 **속성**만 건드리는가 ⑤ 되돌리기가 **다시 싸우는 루프**가 되지 않게 예산을 공유하는가를 확인하십시오.

### [KH-140] 로그 꼬리에만 남는 상태는 번들이 설명할 수 없다 — 마커를 상태와 같이 등록하라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-svc/src/support_bundle.rs`(`DIAGNOSTIC_MARKERS`, `collect_json_copy`)
- **태그**: `#tooling` `#hardening`
- **상황 / 증상**: `logs/highlights.json`은 `DIAGNOSTIC_MARKERS`에 **등록된** 이름만 전 로그에서 센다(400줄 꼬리가 스크롤로 잃는 한 줄짜리 상태를 살리려고 Wave 16이 만든 장치). 그런데 Wave 18이 만든 `ipc_pipe_squatted`·`ipc_pipe_dual_service`·`ipc_pipe_holder_unknown`·`ipc_status_trimmed`는 **로그에는 있는데 목록에는 없었다** — 폭주 중에 한 번 쓰이고 밀려나면 번들은 그 사실을 영원히 모른 채 도착한다. 목록을 만든 규칙("상태가 생길 때 등록한다")이 다음 웨이브에서 지켜지지 않은 것이다.
- **검증된 해결책**:
  - 네 마커 + Wave 19의 `allowlist_external_tamper`·`decoy_repaired`를 등록했다. 목록은 **데이터**이므로(동작 변화 없음) 0건인 마커도 `count=0` 행으로 남는다 — "이 로그에 `ipc_pipe_squatted`가 없다"가 답이다.
  - 상태 파일이 있으면 번들에 **문서로** 복사한다: `allowlist-tamper.json`(없으면 `missing`에 이름이 남는다 — "기록이 없다"와 "담지 않았다"를 구분).
  - 새 상태를 만드는 웨이브는 **같은 커밋에서** 마커를 등록하는 것이 규칙이다(체크리스트: 새 `logger.warn/info` 이름이 한 줄짜리 상태인가? 그렇다면 마커 목록에 넣는다).
- **재발 방지 주의사항**: 진단 번들이 "로그 꼬리 + 마커 색인" 구조라면 ① 새 상태 이름을 **누가 언제** 등록하는가 ② 등록되지 않은 이름을 잡아내는 검사가 있는가(예: 소스의 `logger.*("...")` 목록과 마커 목록의 차집합) ③ 마커가 0건일 때도 행이 남는가 ④ 새 **상태 파일**이 생겼을 때 번들·닥터·대시보드 세 곳이 같은 사실을 말하는가를 확인하십시오.

### [KH-141] 이름은 기동할 때만 물을 수 없다 — 클라이언트의 질문을 주기적으로 다시 물어라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-svc/src/pipe_audit.rs`(신규: `Verdict`, `reading`, `decide`, `cycle`, `AuditFile`), `crates/blackwall-svc/src/pipe_probe.rs`(`Sample`, `sample`, `ask_status`), `crates/blackwall-svc/src/main.rs`(`--ipc-lane-audit`, 서비스 주기 점검), `crates/blackwall-svc/src/doctor.rs`(`audit_view`), `scripts/ci-smoke-windows.ps1`(0f·3a-2)
- **태그**: `#ipc` `#windows-api` `#hardening`
- **상황 / 증상**: Wave 18은 `FILE_FLAG_FIRST_PIPE_INSTANCE`로 **기동 시점에 한 번** "이 이름이 아직 내 것인가"를 물었다(KH-133). 그런데 서비스는 몇 주를 산다. 그 사이 ① 워커가 인스턴스를 만들지 못해 **이름이 비고**(그 순간 누구나 차지할 수 있다) ② 다른 프로세스가 같은 이름에 **인스턴스를 더 만들고**(이름 하나에 서버 여럿 — 커널이 어느 쪽으로 연결할지 정한다) ③ 이름은 있는데 **아무 답도 없고**(모든 인스턴스가 무언 피어에 붙잡혀) ④ 풀이 죽어 이름이 사라질 수 있다. 네 가지 모두 기동 로그에는 아무 흔적이 없다.
- **검증된 해결책**:
  - **클라이언트의 질문을 서비스 안에서 되풀이한다**(`sample`): `CreateFileW` → `GetNamedPipeServerProcessId`로 **누가 답했는지** 먼저 읽고 → 진짜 `Status` 프레임을 보내 → **완성된 답**을 예산(750 ms) 안에서 디코드한다. 한 번의 왕복이 "누가 있나"와 "답이 오나"를 함께 답한다.
  - **연결만 하고 끊는 프로브는 쓰지 않는다**: 서버 쪽에서 그것은 **프레임 도중에 끊긴 클라이언트**와 구분되지 않아 워커가 `ipc_frame_rejected`(경고)를 남긴다 — 분당 두 줄의 경고는 로그를 무시하게 만든다. `Status` 요청은 트레이가 보내는 것과 같으므로 서버는 평범한 클라이언트로 본다(그리고 감사는 accept→파싱→디스패치→프레임 축약→전달까지 **전 구간**을 검증한다).
  - **정체는 답이 아니라 연결에서 정한다**: 무언 사칭 프로세스도 이름을 쥐고 있으면 트레이에 답할 수 있는 위치에 있다 → `Silent`가 아니라 **`Impostor`**로 판정한다(침묵은 "우리 레인이 죽었다"는 뜻이지 "낯선 놈이 아니다"가 아니다).
  - **한 표본은 표본일 뿐이다**: 이름 하나에 서버가 둘이면 커널이 연결마다 정하므로, 레인당 **3표본**을 떠서 **최악**을 취한다(`reading`). 사칭이 세 번 중 한 번 잡히면 보고한다 — 시작 시점의 claim은 **인구조사**, 주기 감사는 **순찰**이다.
  - **상태 머신은 순수 함수**(`decide`): 사칭은 **첫 주기에 즉시**, 그 밖의 상태(`vacant`·`silent`·`unverified`·`busy`·`unchecked`)는 **두 번째 주기**에 확정(기동·폭주 중 한 번은 사실일 수 있다), 나쁜 상태가 계속되면 **한 시간에 한 번**만 되풀이하고, 회복은 한 번만 말한다(`ipc_lane_recovered`). 로그는 `ipc_pipe_squatted … detected=runtime`, `ipc_lane_vacant`, `ipc_lane_unresponsive`, `ipc_lane_unverified`, `ipc_lane_busy`.
  - **기록은 로그 밖에 둔다**: `ipc-lanes.json`(레인별 verdict·서빙 수·연속 주기·마지막 사칭 시각/pid/이미지). `--doctor ipc-pipe`가 이 파일을 **합쳐** 읽는다 — 신선한 사칭은 FAIL, 떠난 사칭은 24시간 WARN("그때는 다른 프로그램이 답했습니다"), 서비스가 도는데 기록이 오래됐다면 WARN(감사 자체가 멈췄다). 지원 번들에도 동봉.
  - **한 번만 묻는 도구를 따로 둔다**(`--ipc-lane-audit`, exit 0/3/4/5): 서비스 루프와 **같은 `cycle`**을 부르므로 도구가 통과하는데 서비스가 실패할 수 없다. Windows CI는 이 도구로 세 경우(사칭이 쥔 레인·빈 레인·정상 서비스)를 실측한다.
- **실측(Windows runner, Run [49195215430](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49195215430))**: ① 사칭이 제어 레인을 쥔 동안 `--ipc-lane-audit` **exit=3**·`control verdict=impostor served=3/3 holder_pid=<powershell>`·`main verdict=vacant`·`notices=["squatted:control:1"]`, 같은 기록을 읽은 `--doctor`가 **FAIL + "answering the control lane at runtime"** ② 실행 중 서비스가 **t=10.107 s**에 스스로 `ipc_lane_audit lanes="main=ours,control=ours"`를 남기고 `%ProgramData%\BlackWall\ipc-lanes.json`을 썼으며 원샷이 **exit=0**·양 레인 `ours 3/3 holder_pid=<서비스 pid>`. 리눅스에서는 `verdict=unchecked`·exit 4로 "물어보지 못했다"를 0으로 말하지 않는다(테스트 20개).
- **파생 결함(같은 날, 러너가 잡음)**: 서비스가 1주기를 쓴 뒤 원샷이 `cycles=1`로 기록을 덮어써 `--doctor`가 "1 cycle(s)"라고 말했다 → `cycles = max(자기 카운터, 이전+1)`로 **최고값**을 유지(원샷도 실제로 돌린 1주기를 센다). 두 writer가 번갈아 쓰는 카운터는 "각자의 값"이 아니라 **관측된 최고값**이어야 한다.
- **주의**: `dual service`(같은 제품의 두 번째 인스턴스)는 `ours`로 접는다 — 트레이의 KH-132 판정과 같은 이유(정상 업그레이드·포터블 사본마다 FAIL을 찍지 않는다).
- **재발 방지 주의사항**: "기동 때 확인했다"로 끝나는 검사를 다시 볼 때 ① 그 사실이 **시간이 지나면 변할 수 있는가**(이름·소유권·포트·파일 권한·세션) ② 변했을 때 **누가 알아야 하는가**(사용자·닥터·번들) ③ 확인 자체가 **대상에 부담**을 주는가(여기서는 경고 로그) ④ 표본 수와 확정 규칙이 **소음과 발견 사이**에서 정해졌는가 ⑤ 그 검사를 **한 번만 실행하는 도구**가 있는가(CI가 증명할 수 있게)를 확인하십시오.

### [KH-142] 프레임 예산의 가드는 제품의 상한에서 닿지 않을 수 있다 — 상한과 넘는 지점을 둘 다 재라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-svc/src/main.rs`(`--status-frame-load`, `measure_status_frame_load`, `load_snapshot`), `crates/blackwall-core/src/ipc.rs`(`fit_status_frame`, `MAX_FRAME_BYTES`), `crates/blackwall-svc/src/runtime.rs`(`MAX_FROZEN_RECORDS`)
- **태그**: `#ipc` `#measurement` `#hardening`
- **상황 / 증상**: Wave 18은 1 MiB를 넘는 상태 답변이 `protected:false`로 폴백되던 것을 경로 축약 → 레코드 축약 → 감시 폴더 축약으로 바꾸고 버린 수를 `frozen_truncated`로 말하게 했다(KH-134). 그런데 "수천 동결에서 실제로 그 일이 나는가"는 **아무도 재지 않았다**. 그리고 재어 보니: 런타임의 동결 목록 상한이 **512건**이므로 그 가드는 **제품 자신의 상태에서는 닿지 않는다**.
- **검증된 해결책**:
  - `--status-frame-load N [--frame-path-chars N] [--json]`: **합성 스냅샷**으로 `fit_status_frame`을 그대로 통과시켜 `unfitted_bytes`·`fitted_bytes`·`dropped`·`frozen_truncated`·`decoded`·`protected`·`elapsed_ms`를 낸다. 보고서가 `synthetic=true`와 "이 측정은 아무 프로세스도 동결하지 않는다"를 **먼저** 말한다(합성 데이터를 실측처럼 보이게 하지 않는다).
  - 측정값(2026-12-14; Linux debug 빌드와 **Windows release runner**가 같은 바이트 수를 냈다): 512건·경로 260자 → **311,187 B**, **dropped=0**(release 1 ms). 512건·경로 32,767자(Windows 최대) → 원본 **33,858,407 B** → **836,167 B**, **dropped=0**(경로 축약이 일했다). 2,048건(상한의 4배) → **1,242,071 B** → **623,861 B**, **dropped=1,024 = frozen_truncated**, `protected=true`, 디코드 성공(release 11 ms). 20,000건(debug) → 12.2 MB → 767 KB, dropped=18,750, **1,230 ms**.
  - 그러므로 오늘의 답은 **"가드는 옳고, 상한 아래에서는 불필요하다"**이다. 테스트 3건이 그 경계를 고정한다: 상한에서 dropped=0(정상 경로·최대 경로 둘 다) / 상한 4배에서 dropped>0이고 **센 수 = 버린 수**이며 `protected`가 살아 있다.
  - 상한을 올리는 변경(예: 동결 목록 512 → 4,096)은 이제 **측정으로 승인**할 수 있다: `--status-frame-load 4096`이 dropped>0을 말하면 트레이는 `2건 (일부 생략 N건)`을 그리게 되고, 그것이 허용 가능한지가 결정 사항이 된다. 반대로 20,000건의 1.2초는 축약이 `O(n log n)`(반씩 줄이며 매번 복제·직렬화)임을 보여 준다 — 상한을 크게 올릴 계획이면 축약 알고리즘부터 손봐야 한다.
- **재발 방지 주의사항**: "넘치면 줄인다"류의 방어를 만들었을 때 ① **현재 상한에서 그 상황이 실제로 도달 가능한가** ② 도달 불가능하다면 그것을 **문서에 적었는가**(다음 사람이 "왜 이 코드가 있나"를 묻지 않게) ③ 상한을 올릴 때 **무엇을 재야 하는지** 도구가 있는가 ④ 그 도구의 출력이 **합성임을 스스로 말하는가** ⑤ 축약의 비용(시간·복제)도 측정했는가를 확인하십시오.

### [KH-143] 읽을 수 없는 기록은 덮어쓰기 전에 옆으로 옮겨라 — 기록은 그 때가 가장 아깝다

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-svc/src/allowlist.rs`(`load_tamper_ledger`, `record_tamper_events`, `preserve_unreadable`, `MAX_TAMPER_BYTES`), `crates/blackwall-core/src/robust.rs`(`read_artifact_text_limited`)
- **태그**: `#security` `#rust` `#hardening`
- **상황 / 증상**: `allowlist_tamper.json`(변조 원장, 최신 16건)은 읽기-수정-쓰기로 갱신된다. 그 읽기가 **손상된 파일**을 만나면 빈 원장 + note를 돌려주고, 다음 변조 이벤트가 그 위에 **새 원장을 썼다** — 즉 손상은 "읽을 수 없다"고 보고된 뒤 **첫 이벤트에서 조용히 사라졌다**. 하필 그 순간이 가장 아까운 순간이다(손상 자체가 변조의 흔적일 수 있다). 덤으로 이 파일은 **상한 없이** `read_artifact_text`로 읽혀서, 큰 파일로 바꿔 두면 서비스(변조 이벤트마다)와 `--doctor`가 그대로 메모리에 올렸다(KH-135의 규칙이 이 파일에만 빠져 있었다).
- **검증된 해결책**:
  - 읽기에 **1 MiB 천장**(`MAX_TAMPER_BYTES`, 실제 원장은 ~6 KB)을 둔다 — 초과는 **자르지 않고 거부**한다(기록은 증거다).
  - `record_tamper_events`가 load의 **notes가 비어 있지 않으면** 쓰기 전에 `allowlist_tamper.json.corrupt-<stamp>`로 **옮긴다**(best effort, 이름 충돌 시 `-1`… 접미사). 옮기기는 실패해도 쓰기를 막지 않는다 — 증거는 지키되 보호를 멈추지 않는다.
  - 테스트 3건: 손상 원장이 **바이트 그대로** `.corrupt-*`로 남고 새 원장은 정상 로드 / 초과 원장은 읽지 않고 거부된 뒤에도 보존 / 손으로 40건을 채운 원장에 1건을 더하면 **최신 16건**만 남고 가장 오래된 25건이 사라진다(회전 경계).
- **재발 방지 주의사항**: 읽기-수정-쓰기로 갱신되는 **기록·원장·카운터** 파일을 다시 볼 때 ① 읽기 실패 시 무엇을 쓰는가(빈 값 위에 쓰는가) ② 쓰기 전에 **원본을 보존**하는가 ③ 읽기에 **크기 천장**이 있는가 ④ 손상은 "없음"으로 읽히는가("읽을 수 없음"과 구분되는가) ⑤ 회전 상한을 넘겼을 때 **무엇이 사라지는지** 테스트가 고정하는가를 확인하십시오.

### [KH-144] 사용자의 결정 파일은 자르지 말고, 천장을 두고 옆으로 옮겨라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-svc/src/allowlist.rs`(`MAX_ALLOWLIST_BYTES`, `read_file`, `ReadProblem`, `persist`, `PreservedAllowlist`), `crates/blackwall-svc/src/doctor.rs`(`inspect_allowlist`), `crates/blackwall-svc/src/main.rs`(`--allowlist-check`, `allowlist_oversize_preserved`)
- **태그**: `#security` `#hardening`
- **상황 / 증상**: Wave 20이 변조 원장(`allowlist_tamper.json`)에만 1 MiB 천장을 두었고, **결정 본문인 `allowlist.json`은 끝까지 상한 없이** `read_artifact_text`로 읽혔다. 세 곳이 그랬다: 서비스 기동(`load`), 실행 중 재읽기(`refresh_if_changed`)와 쓰기 병합(`persist`), 그리고 `--doctor`. 512건 상한 × 경로가 정상이면 100 KB 남짓인 파일을 몇 MiB로 바꿔 두면 25 MB 예산을 쓰는 서비스가 통째로 메모리에 올렸다. 그리고 그 상태에서 사용자가 `[오탐: 재개]`를 누르면 병합이 디스크를 `None`(읽을 수 없음)으로 보고 **메모리 내용을 그 위에 썼다** — 한 번도 읽지 못한 파일이 조용히 사라졌다.
- **검증된 해결책**:
  - 읽기를 한 함수(`read_file`)로 모으고 **읽기 전에 4 MiB 천장**(`MAX_ALLOWLIST_BYTES`; 64건 × 260자 경로 ≈ 18 KB, 512건 정상 ≈ 100 KB이므로 40배 여유)을 둔다. 초과는 **자르지 않고 거부**한다 — 결정은 증거이므로 반쪽짜리 목록을 채택하면 사용자가 지운 프로그램이 다시 동결된다.
  - 거부 사유를 종류로 나눈다(`ReadProblem::{TooLarge, Io, Damaged}`). 그것이 쓰기 지점의 행동을 가른다: 손상·읽기 불가는 **그대로 둔다**(`--allowlist-remove`는 거부, 실행 중 서비스는 자기 결정 유지), **너무 큰 파일만** `allowlist.json.oversize-<stamp>`로 옮긴 뒤 새 파일을 쓴다. 방금 내린 결정은 증거 **옆에** 기록되고, 아무것도 덮어 지우지 않는다(KH-143의 규칙을 결정 파일에 적용).
  - 보존은 **쓰기 시점 한 번**: 옆으로 옮긴 뒤에는 파일이 없으므로 재시도 루프의 다음 회차가 정상적으로 병합·기록한다(루프 상한 3회 안에서 끝난다). 옮기기가 실패해도 쓰기는 막지 않는다 — 보호를 멈추지 않는다는 KH-143의 원칙 그대로다.
  - 남기는 곳: ① `allowlist_oversize_preserved`(경로·바이트·옮긴 곳) 경고 로그 ② `--allowlist-check`의 `load_error=`(그 자리에서 "왜 아무것도 목록에 없나"를 답한다) ③ `--doctor`의 `config-json` 검사가 같은 천장으로 읽고, 초과면 손상으로 보고해 **옮겨서 보관한 뒤** 빈 목록을 새로 만든다.
  - 테스트 3건: 초과 파일은 **읽지 않고 거부**되며 다음 쓰기가 **바이트 그대로** `.oversize-*`로 보존하고 새 결정 1건을 기록한다 / `--allowlist-remove` 같은 읽기 전용 명령은 초과 파일을 **건드리지 않고** 실패한다(옆으로 옮기지도 않는다) / 64건·긴 경로 목록(≈18 KB)은 정상 로드된다(천장이 실사용을 방해하지 않는다).
- **재발 방지 주의사항**: 상한을 두는 파일이 **사람의 결정을 담고 있을 때** ① 초과를 자를 것인가 거부할 것인가(자를 수 있는 것은 로그뿐이다) ② 거부한 뒤 **쓰기 경로**가 그 파일을 덮어쓰는가 ③ 덮어쓴다면 쓰기 **전에** 옆으로 옮기는가 ④ 읽기 전용 명령도 같은 거부를 지키는가 ⑤ 그 사실이 **로그·원샷 도구·닥터** 세 곳에서 같은 문장으로 보이는가를 확인하십시오.

### [KH-145] 매분 덮어쓰는 기록은 "지금"만 말한다 — 상한 있는 이력을 남기고 손상분은 보존하라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-svc/src/pipe_audit.rs`(`MAX_SQUAT_HISTORY`, `SquatEvent`, `note_squat`, `preserve_unreadable`, `AuditFile::squats`, `Notice::RecordPreserved`), `crates/blackwall-svc/src/doctor.rs`(`audit_view`), `crates/blackwall-svc/src/main.rs`(`--ipc-lane-audit`, `notice_word`)
- **태그**: `#ipc` `#hardening`
- **상황 / 증상**: Wave 20의 `ipc-lanes.json`은 매 분 덮어써지면서 레인마다 **마지막 사칭 1건**(`last_squat_ms/pid/image`)만 남겼다. 그래서 월요일에 사칭이 있었고 수요일에 다른 프로그램이 사칭하면 기록에는 수요일만 남는다 — 사용자가 "어제 왜 트레이가 답을 안 했나"를 물을 때 답할 곳이 없다. 그리고 이 기록은 **읽을 수 없으면 다음 주기가 그대로 덮어썼다**: 손상 자체가 변조의 흔적일 수 있는데, 가장 아까운 순간에 사라졌다(KH-143이 원장에 적용한 규칙이 이 파일에는 빠져 있었다).
- **검증된 해결책**:
  - `AuditFile.squats: Vec<SquatEvent>` — 최신 `MAX_SQUAT_HISTORY`(16)건의 **상한 있는 이력**. 16건이면 몇 KB이고, 사람과 `--doctor`가 그대로 읽을 수 있다.
  - **이력은 "본 횟수"가 아니라 "사건"을 센다**(`note_squat`): 같은 레인에 같은 pid·이미지가 계속 답하면 한 건(한 시간이 지나도 한 건), 다른 프로그램이 답하거나 레인이 정상으로 돌아온 뒤 다시 사칭하면 새 건. 이 규칙이 없으면 16건이 16분치가 되어 월요일 기록이 20분 만에 밀려난다.
  - 읽을 수 없는 기록은 **덮어쓰기 전에** `ipc-lanes.json.corrupt-<stamp>`로 옮긴다(`preserve_unreadable`, best effort — 옮기기 실패가 주기를 막지 않는다). 그 사실은 `Notice::RecordPreserved`로 로그(`ipc_lanes_record_preserved`)·원샷 보고(`preserved:record:<path>`)·마커 색인에 함께 남는다.
  - 보이는 곳을 늘렸다: `--ipc-lane-audit` 텍스트 보고는 `history squats=N`과 각 사건 한 줄, JSON은 `squats` 배열, `--doctor`의 `ipc-pipe` 상세는 "N sighting(s) on record, newest … lane pid … (언제)".
  - 테스트 2건 신규(+기존 1건 확장): 같은 사칭이 60주기 답해도 1건·다른 프로그램은 새 건·정상 복귀 뒤 같은 프로그램도 새 건 / 17주기(34사건)를 넘기면 **최신 16건**만 남고 마지막이 최신 사건 / 손상 기록이 **바이트 그대로** `.corrupt-*`로 남고 새 기록은 정상 로드.
- **재발 방지 주의사항**: 주기적으로 **덮어쓰는** 상태 파일을 다시 볼 때 ① 그것이 답해야 하는 질문이 "지금"뿐인가, 과거도 있는가 ② 과거가 필요하면 **상한 있는 이력**이 있고 회전이 **사건 단위**인가(주기 단위면 이력이 몇 분치밖에 안 된다) ③ 읽기 실패 시 덮어쓰기 전에 **보존**하는가 ④ 이력이 로그·원샷·닥터·번들에서 보이는가를 확인하십시오.

### [KH-146] 벽시계가 뒤로 가면 10초 창은 영원히 열려 있다 — `saturating_sub`은 미래를 만료시키지 못한다

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-core/src/scorer.rs`(`CLOCK_REWIND_TOLERANCE_MS`, `BehavioralScorer::observe_clock`, `ClockRewind`), `crates/blackwall-svc/src/runtime.rs`(`StateStats::clock_rewinds`, `take_clock_rewind`), `crates/blackwall-svc/src/main.rs`(`scorer_clock_rewind`)
- **태그**: `#rust` `#security` `#hardening`
- **상황 / 증상**: 점수 창의 만료 판정은 전부 `now_ms.saturating_sub(event.at_ms) >= window`다. 서비스의 `now_ms()`는 `Instant`가 아니라 **`SystemTime`(벽시계)** 이므로 시간 서비스 보정·사용자의 시계 변경·VM 스냅샷 복원·RTC 배터리 방전으로 **뒤로 갈 수 있고**, 그때 `saturating_sub`은 미래의 이벤트에 대해 0을 돌려준다 → 그 이벤트는 **영원히 "방금"** 이다. 카나리를 건드린 프로세스의 점수 100이 시계가 따라잡을 때까지(한 시간일 수도, 하루일 수도) 유지되고, `purge_expired`도 그 항목을 놓지 못하며, 사용자가 오탐으로 재개한 프로그램이 재개될 때마다 다시 동결된다(KH-019의 재동결 루프가 전혀 다른 원인으로 재현). 게다가 링 버퍼가 정렬을 잃어 `prune`이 앞에서 멈춘다.
- **검증된 해결책**:
  - 창을 재는 모든 진입점(`record`, `purge_expired`)이 먼저 **시계를 흡수**한다(`observe_clock`): 마지막으로 본 타임스탬프보다 `CLOCK_REWIND_TOLERANCE_MS`(2초) 넘게 뒤로 가면 **새 시간선**으로 보고, 새 `now`보다 미래인 이벤트를 **버린다**(그 이벤트에는 정직한 만료를 계산할 방법이 없다). 창은 다음 이벤트가 다시 채운다 — 닫히지 않는 창이 무고한 프로그램을 계속 동결하는 쪽보다 약한 증거 몇 초를 잃는 쪽이 싸다.
  - 2초 이내의 역행(스레드 간 전달 순서 흔들림)은 **버리지 않고 클램프**한다: `now = max(now, last_seen)`으로 링 버퍼의 단조성을 지키고, 증거를 잃지 않는다.
  - `ClockRewind { at_ms, dropped, rewinds }`를 큐에 두고 서비스 30초 스윕이 `scorer_clock_rewind` 한 줄로 남긴다. `StateStats` 요약에도 `rewinds=…/…`가 들어가 30초마다 `state_caps`에 실린다.
  - 테스트 4건: 한 시간 뒤로 간 시계에서 `purge_expired`가 항목을 **풀어 준다**(점수 0, `rewinds=1`, `dropped=1`, 통지는 한 번) / 역행 뒤 첫 이벤트는 45점만 센다(145점이면 동결) / 1초 역행은 클램프되어 두 이벤트가 살고 창은 제때 닫힌다 / 앞으로 점프하면 즉시 전부 만료되고 역행으로 세지 않는다.
- **재발 방지 주의사항**: 시간 기반 창·TTL·스로틀을 다시 볼 때 ① 시계가 **단조인가**(`Instant`인가 `SystemTime`인가) ② 만료 판정이 `saturating_sub`으로 미래를 0으로 접는가 ③ 시계가 뒤로 갔을 때 **미래로 남은 항목**을 누가 지우는가 ④ 그 사실이 로그·상태 요약에 보이는가 ⑤ 클램프(작은 흔들림)와 재기준(큰 역행)의 **경계값**이 테스트로 고정됐는가를 확인하십시오.

### [KH-147] "있다"와 "되돌릴 수 있다"는 다르다 — 마지막 정상 본은 컴파일해 보고 임시 폴더로 복사하라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-intel/src/updater.rs`(`ensure_last_known_good`, `GoodCopy`, `rename_aside`, `RuleSetState::good`/`can_heal`), `crates/blackwall-svc/src/doctor.rs`(`check_intel_rules`, `describe_rule_state`)
- **태그**: `#updater` `#hardening`
- **상황 / 증상**: 자가치유의 원천인 `<rules>.good`(마지막 정상 본)을 검사하는 코드는 **`rules.yar` 파일이 있는지**만 물었다(`has_good`). 그래서 ① 부분 복사(복사 중 크래시·디스크 참)로 잘린 `rules.yar`가 들어간 `.good` ② 손으로/도구로 망가진 `.good` 둘 다 "있음"으로 보고됐고, `--doctor --repair`조차 `!has_good`일 때만 복사했으므로 **영원히 고쳐지지 않았다**. 그 상태에서 나쁜 업데이트가 오면 기동 롤백이 `.good`을 컴파일하다 실패하고 사용자는 내장 룰로 남는다 — "스스로 치유된다"는 초록불이 가장 나쁜 종류의 초록불이다(KH-139와 같은 교훈이 업데이터에 그대로 있었다). 덤으로 `copy_dir`을 **안정된 이름에 바로** 했기 때문에, 복사가 중간에 실패하면 반쪽 `.good`이 남아 그 다음 검사가 또 "있음"이라고 답했다.
- **검증된 해결책**:
  - `inspect_rule_set`이 `good: Result<usize, String>`을 낸다 — 본문을 **컴파일해 보고** 규칙 수 또는 이유를 담는다. `has_good`(파일 존재)와 `can_heal()`(컴파일됨)을 분리하고, `summary()`에도 `good_compiles=`를 넣는다.
  - `ensure_last_known_good`는 **동작하는 사본은 절대 건드리지 않고**, 깨진 사본은 `<rules>.good.corrupt-<stamp>`로 **보존한 뒤** 활성 번들에서 다시 만든다. 반환값은 `GoodCopy { written, repaired, kept_at }`.
  - 새 사본은 **임시 디렉터리(`<rules>.good.tmp-<pid>`)에 복사 → 그 자리에서 컴파일 검증 → rename**. 중간 실패는 임시 폴더를 지우고 오류를 돌려주므로 반쪽 `.good`이 안정된 이름이 되는 일이 없다.
  - 닥터는 `active.is_ok() && good.is_err()`이면 `--repair`에서 같은 함수를 부르고, 상세 문장은 `last known good=present but does not compile (…)`, 조치 문장은 "replaced the last known good copy at … (it did not compile, so a bad update could not have rolled back); the broken copy was kept at …"가 된다.
  - 테스트 3건 신규(+기존 1건 갱신): 잘린 `.good`은 `state.good.is_err()`로 드러나고 복구 뒤 **실제로 롤백이 된다**(활성 번들을 망가뜨려 `source=last_good` 확인) / 반쪽 `.good`(rules.yar만, applied.json 없음)도 복구되어 전체 번들이 돌아온다 / 동작하는 사본은 두 번째 호출에서 `changed()==false`.
- **재발 방지 주의사항**: "백업/사본이 있으면 치유된다"고 말하는 코드를 다시 볼 때 ① 검사가 **존재**인가 **기능**인가 ② 기능 검사가 실패했을 때 **고치는 경로**가 있는가(없으면 그 실패는 영원하다) ③ 사본 만들기가 **원자적인가**(임시 이름 + rename) ④ 고칠 때 원본을 **보존**하는가 ⑤ "없음"과 "있지만 작동 안 함"이 로그·닥터·요약에서 **다른 문장**인가를 확인하십시오.

### [KH-148] 천장은 호출자가 아니라 리더가 가져야 한다 — 상태 파일 여섯 개를 한 함수로 모은 이유

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-core/src/robust.rs`(`read_artifact_text`, `read_artifact_text_limited`, `preserve_aside`), `crates/blackwall-core/src/crash.rs`, `crates/blackwall-core/src/decoy.rs`, `crates/blackwall-svc/src/isolation.rs`, `crates/blackwall-svc/src/allowlist.rs`, `crates/blackwall-svc/src/pipe_audit.rs`
- **태그**: `#rust` `#hardening`
- **상황 / 증상**: Wave 18은 대시보드의 `incident.json`에, Wave 21은 `allowlist.json`과 변조 원장에 읽기 천장을 두었다. 그런데 **같은 폴더의 나머지 상태 파일**은 여전히 `read_artifact_text`/`fs::read`/`read_to_string`으로 **통째로** 읽혔다: `crash_state.json`(서비스 기동마다 · 닥터), `host_isolation.json`(기동마다), `watchdogs/registry.json`, `key_candidates.json`(복구 위저드), `recover_checkpoint.json`, `intel_degraded.json`. 넷은 서비스 자신의 데이터 폴더, 둘은 격리 폴더 안이므로 **SYSTEM으로 도는 무엇이든**(설치 관리자, 반쯤 죽은 라이터, 남겨진 도구) 그 자리에 4 GiB 파일을 놓을 수 있고, 25 MB 유휴 예산을 약속한 프로세스가 그것을 메모리에 올렸다. 근본 원인은 함수가 아니라 **규율**이었다: 천장을 호출자가 기억해야 하는 구조에서는 새 호출자가 생길 때마다 빠진다.
- **검증된 해결책**:
  - `read_artifact_text(path)`가 **스스로** `MAX_ARTIFACT_BYTES`(4 MiB)를 적용한다(`read_artifact_text_limited`에 위임). 상한 초과는 `io::ErrorKind::InvalidData` + 두 숫자를 담은 문장으로 돌아오고, 남은 상한이 더 좁은 호출자(`allowlist` 4 MiB·변조 원장 1 MiB·`ipc-lanes` 256 KiB·`intel_degraded` 64 KiB)만 `*_limited`를 직접 쓴다. **상한 없는 변형은 이제 없다.**
  - `robust::preserve_aside(path, kind)`가 `<파일명>.<kind>-<stamp>` 규칙·충돌 접미사·best-effort 재시도를 한 곳에서 제공한다. 세 벌로 흩어져 있던 구현(allowlist, pipe_audit, doctor)이 이 함수를 부르고, 이번 웨이브에서 **크래시 원장·격리 마커**도 같은 규칙을 얻었다.
  - 보존 시점은 **쓰기(또는 삭제) 직전**: 크래시 원장은 `load_at`이 "무엇으로 보존할지"만 기억하고 첫 `save(&mut self)`가 옆으로 옮긴 뒤 새 문서를 쓴다(`preserved()`로 경로 공개, 기동 로그 `crash_state_preserved`). 닥터의 격리 수리는 마커를 **지우기 전에** 옮긴다 — 제품에서 "읽지 못한 파일을 지우는" 유일한 경로였다.
  - 0바이트 파일은 보존하지 않고, 파싱 실패·상한 초과·"다른 프로그램의 문서"는 보존한다. 비용은 rename 한 번이고, 잃는 것은 없다.
- **재발 방지 주의사항**: 새 상태 파일을 읽을 때 ① 상한이 **리더 안에** 있는가 ② 그 파일을 **다시 쓰는** 코드가 있다면 읽기 실패 시 원본을 **어디로 옮기는가** ③ 읽기 실패의 **종류**(없음/권한/너무 큼/손상)가 로그·닥터에서 **다른 문장**인가 ④ 보존이 읽기 명령(`--doctor --no-repair`)의 부작용이 되지 않았는가(쓰기 시점에만)를 확인하십시오.

### [KH-149] 상태 파일 하나가 서비스를 패닉시킬 수 있다 — 카운터와 미래 시각을 믿지 마라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-core/src/crash.rs`(`CrashState::sanitize`, `clamp_counter`, `clamp_future`, `bump`, `MAX_COUNTER`, `LEDGER_CLOCK_TOLERANCE_MS`, `CrashLedger::load_at`/`save`)
- **태그**: `#rust` `#security` `#hardening`
- **상황 / 증상**: `crash_state.json`은 SYSTEM/Administrators만 쓸 수 있지만 **쓰이는 파일**이고, 서비스는 그것을 기동마다 읽는다. 세 가지가 그대로 위험했다. ① `unclean_total += 1` 같은 **평범한 덧셈**: 파일이 `u64::MAX`를 담고 있으면 디버그 빌드(그리고 `cargo test`)는 **패닉**("attempt to add with overflow"), 릴리스 빌드는 0으로 **되감긴다** — 하나는 장부 때문에 생긴 보호 중단, 다른 하나는 "몇 번 죽었나"에 대한 거짓말 ② `unclean_within`이 `now.saturating_sub(at)`으로 재는데, **미래** 시각은 "0 ms 전"이 되어 10분 창 안에 **영원히** 들어 있다 → 시계가 한 번 앞으로 갔다가(잘못된 CMOS·RTC가 낡은 VM 재개·NTP 보정) 돌아오면 닥터의 크래시 루프가 **끝나지 않는다**(KH-146과 같은 교훈이 두 번째 파일에 그대로 있었다) ③ 읽기가 통째여서 4 GiB 파일이 그대로 메모리에 올라왔다(KH-148).
- **검증된 해결책**:
  - `CrashState::sanitize(now_ms)`가 로드 직후 한 번: `now + 2초`보다 미래인 이벤트는 **버리고**(이유 기록), 세 단일 시각(`crash_loop_at_ms`·`last_unclean_start_ms`·`last_clean_shutdown_ms`)도 같은 기준으로 지우며, 정렬을 정상화한다(`last_event()`가 "직전 실행"을 읽는 자리라 순서가 곧 의미다).
  - 카운터는 `MAX_COUNTER`(10억)로 클램프하고, 증가는 `bump()`(= `saturating_add(1).min(MAX_COUNTER)`)로만 한다. 2초 이내의 미래 시각은 "시계를 두 번 읽은 사이의 쓰기"로 보고 그대로 둔다(테스트로 경계 고정).
  - 상한 초과·파싱 실패 파일은 첫 `save`가 `.oversize-*`/`.corrupt-*`로 보존한다(KH-143/144의 규칙을 원장에 적용).
  - 테스트 6건 신규: 포화 카운터가 기동을 패닉시키지 않는다 / 미래 이벤트가 사라져 유령 루프가 안 생긴다(같은 파일을 sanitize 없이 읽으면 루프가 된다는 대조 포함) / 미래 루프 알람은 지워지고 2초 이내는 남는다 / 4 MiB+1 원장은 거부되고 보존된다 / 손상 원장이 보존된다 / BOM 원장은 조용히 읽힌다.
- **재발 방지 주의사항**: 파일에서 온 숫자로 ① **덧셈**을 하기 전에 상한이 있는가 ② **시간 차**를 낼 때 미래를 고려했는가(`saturating_sub`은 미래를 0으로 만든다) ③ 그 파일을 **다시 쓰는 경로**가 원본을 보존하는가 ④ "장부 때문에 보호가 멈추지 않는다"(KH-060)를 **패닉 없는 코드**로 지키고 있는가(주석이 아니라 테스트로).

### [KH-150] `ReadDirectoryChangesW`는 두 가지 방식으로 조용히 실패한다 — 0바이트 성공은 오버플로다

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-svc/src/watcher.rs`(`classify_completion`, `WatchCompletion`, `WatchHealth`, `rearm_delay_ms`, `sleep_interruptible`, `open_directory`), `crates/blackwall-svc/src/support_bundle.rs`(`DIAGNOSTIC_MARKERS`)
- **태그**: `#windows-api` `#security` `#hardening`
- **상황 / 증상**: 워처 스레드는 동기 `ReadDirectoryChangesW`를 부르고 결과를 `if result.is_err() || bytes == 0 { sleep(50ms); continue }`로 처리했다. 두 경우 모두 **"아무 일 없었다"**로 접혔는데, 실제 의미는 정반대다. ① **버퍼 오버플로**: 문서화된 동작은 "버퍼가 넘치면 전체 버퍼를 버리고 성공으로 끝나며 `lpBytesReturned`는 0" — 즉 그 창의 변경 알림은 **사라졌는데** 로그도 카운터도 없다. 카나리 감시의 근거가 바로 그 알림이다(무결성 폴은 남지만 **PID 귀속**이 사라진다) ② **핸들 상실**: 폴더가 지워지거나 볼륨이 사라지면 호출이 실패한다. 그런데 루프는 **죽은 핸들로 계속 기다릴 뿐** 다시 열지 않으므로, 카나리 감시는 프로세스 수명 내내 꺼진 채 어떤 로그에도 흔적이 없다. "초록불인데 감시가 없다"는 이 제품에서 가장 나쁜 실패다.
- **검증된 해결책**:
  - `classify_completion(ok, bytes)`가 `Notified(n)` / `Overflow` / `Lost`로 **세 갈래**를 낸다(플랫폼 독립, 단위 테스트로 모든 분기 고정).
  - `Overflow` → `watch_overflow` 경고(1분 스로틀, `overflows=` 누적) + "무결성 폴은 계속 돈다"를 문장에 명시. 20줄/초가 8 MiB 회전 로그를 지우지 않게 하기 위한 스로틀이다.
  - `Lost` → `watch_lost`(에피소드당 1줄), 핸들을 버리고 `250 ms → 5 s` 백오프로 **스스로 재무장**. 첫 재개 실패는 `watch_rearm_failed`(이유: 없음 vs 권한거부는 사용자에게 다른 답), 성공은 `watch_rearmed`(`away_ms=`).
  - 대기는 50 ms 단위로 끊겨 `sc stop`이 5초를 기다리지 않는다(`sleep_interruptible`, 테스트로 고정). 세 마커 모두 `DIAGNOSTIC_MARKERS`에 등록되어 지원 번들의 색인이 된다(KH-140).
  - 스모크 20(d)가 실제로 폴더를 지우고 다시 만들어 `watch_lost` → `watch_rearmed`를 확인한다(실행 중 서비스 대상).
- **재발 방지 주의사항**: Windows 대기 API를 다룰 때 ① **성공 + 0바이트**가 무엇을 뜻하는지 문서로 확인했는가 ② 실패 후 **다시 무장**하는 경로가 있는가(없으면 그 실패는 영구적이다) ③ 상태 전이가 **로그·카운터**로 남는가(에피소드당 1줄 + 스로틀) ④ 종료 요청이 백오프를 **끊을 수 있는가** ⑤ 폴링으로 대체된 감시의 **정확도 손실**(여기서는 PID 귀속)을 문장으로 말하는가.

### [KH-151] 읽을 수 없는 마커는 "없음"이 아니다 — 세 가지 답으로 말하라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-svc/src/intel.rs`(`DegradedMarker`, `inspect_degraded_marker`, `MAX_DEGRADED_MARKER_BYTES`), `crates/blackwall-svc/src/doctor.rs`(`with_unreadable_marker_note`, `check_intel_db`)
- **태그**: `#rust` `#hardening`
- **상황 / 증상**: `intel_degraded.json`은 "지금 서비스가 IOC 저장소 **없이** 보호 중"이라고 말하는 마커다. 닥터는 `read_to_string(..).ok()?` → `Option`으로 읽었으므로 **파일이 없음**과 **읽을 수 없음**(64 KiB를 넘는 쓰레기, 다른 프로그램의 JSON, 상한 밖 크기)이 같은 `None`이었다. 결과적으로 ① 서비스가 저하 모드인데 마커가 손상돼 있으면 `intel-db` 검사가 **PASS** ② 4 GiB로 바뀐 마커도 조용히 무시됐다. Wave 15의 규칙("저하 상태는 초록불이면 안 된다")이 마커 자체의 손상 앞에서 무너진 자리다.
- **검증된 해결책**:
  - `DegradedMarker { Missing, Degraded(Degraded), Unreadable(String) }`와 `inspect_degraded_marker`: `metadata()`로 **읽기 전에** 64 KiB 상한을 보고, 초과면 "the marker is N bytes, larger than …" 문장으로 `Unreadable`. JSON/버전 불일치도 `Unreadable`. 기존 `read_degraded_marker() -> Option<Degraded>`는 상태만 원하는 호출자를 위해 남긴다.
  - 닥터는 `Unreadable`이면 상태를 **PASS→WARN으로만** 올리고(FAIL은 내리지 않는다) "이 검사는 지금 서비스가 저하 모드인지 말할 수 없다"는 문장 + "서비스 재시작(건강한 기동이 마커를 지운다)" 조치를 붙인다. **저하를 지어내지는 않는다** — 판단 불가라고 말한다.
  - 기존 테스트(`an_unreadable_degraded_marker_changes_nothing_about_a_sound_database`)의 판단을 **의도적으로 뒤집어** 개명·갱신했다: "읽을 수 없는 마커는 상태의 증거가 아니다"(여전히 참)와 "그래도 PASS라고 답하지 않는다"(새 규칙)를 함께 고정.
- **재발 방지 주의사항**: 마커/플래그 파일을 읽을 때 ① `Option`으로 접기 전에 **"없음"과 "읽을 수 없음"이 다른 사용자 문장**인지 ② 읽을 수 없을 때 상태를 **올리기만** 하는가(모르는 것을 FAIL로 만들지, PASS로 덮지) ③ 크기 상한이 **읽기 전에** 있는가.

### [KH-152] 복구 위저드의 작업량은 키 파일 하나가 정한다 — 읽을 때 세어라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-core/src/recover.rs`(`load_candidates`, `MAX_LOADED_CANDIDATES`, `KEY_CANDIDATES_WRITTEN_MAX`), `crates/blackwall-svc/src/artifacts.rs`(`MAX_KEY_CANDIDATES`)
- **태그**: `#security` `#performance` `#hardening`
- **상황 / 증상**: `key_candidates.json`의 후보 키는 **스캔한 모든 파일**에 시도된다(기본 상한 4,096파일). 서비스는 한 사건에 최대 **32개**만 쓰는데, 리더는 개수를 세지 않았다. 4 MiB 상한 안에서도 수만 개 키가 들어가므로(키 하나 ≈ 60바이트), 손상되거나 다른 도구가 만든 파일 하나가 **사건 중에 여는** 복구 위저드를 "끝나지 않는 진행 표시줄"로 만들 수 있었다.
- **검증된 해결책**:
  - `MAX_LOADED_CANDIDATES = 256`(제품이 쓰는 32의 8배 — 손으로 고친 파일의 여유)로 `.take()`하고, 초과분은 **버렸다고 말한다**("N candidates is more than this wizard will try (256), so the first 256 were kept — a file this product wrote holds at most 32").
  - 두 상수가 **어긋나지 않도록** 서비스 쪽에 컴파일 타임 assert를 두었다(`artifacts.rs`: `MAX_KEY_CANDIDATES == KEY_CANDIDATES_WRITTEN_MAX`, `MAX_LOADED >= 8×`).
  - 테스트: 296개 키 문서 → 256개 로드 + 경고 2건(초과 사실·실제 개수).
- **재발 방지 주의사항**: 파일이 **작업량**을 정하는 경로(키 × 파일, 항목 × 재시도)를 볼 때 ① 리더가 **개수를 세는가** ② 그 상한이 **제품이 쓰는 값**과 문서로 연결돼 있는가(한쪽만 바꾸면 경고가 쏟아진다) ③ 초과를 **조용히 자르지 않고** 말하는가.

### [KH-153] 스핀락이 올린 IRQL에서 페이징 가능한 이름을 읽지 마라 — 정책만 복사하고 이름은 락 밖에서 비교한다

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `driver/blackwall_flt/blackwall_policy.c`(`BwPolicyNameMayMatch`), `blackwall_flt.h`
- **상황 / 증상**: 정책 락(`KSPIN_LOCK`)을 잡은 채 파일 이름(`Name->Buffer`)을 훑고 있었다. 파일 이름은 `FILE_OBJECT->FileName`이든 `FltGetFileNameInformation`의 결과든 **페이징 가능한 풀**일 수 있는데, 스핀락은 IRQL을 DISPATCH_LEVEL로 올린다. 그 상태에서 페이징 메모리를 건드리면 페이지 폴트를 처리할 수 없어 `IRQL_NOT_LESS_OR_EQUAL` 버그체크로 끝난다(BlackWall 이슈 #1-1). 이 함수는 create/write/set-information마다 불리므로, VM에서 처음 로드하는 순간부터 맞을 수 있는 자리였다.
- **원인**: 락이 지켜야 하는 것은 **공유 정책 테이블**인데, 편의상 "비교 전체"를 락 안에 넣었다. 보호 대상(공유 상태)과 접근 규칙(메모리 종류)이 섞인 전형적인 커널 실수다. 대안인 `EX_PUSH_LOCK`/`ERESOURCE`로 내리는 방법은 ERESOURCE만 APC_LEVEL 이하라, 콜백이 DISPATCH에서도 불릴 수 있다는 전제를 포기해야 한다.
- **검증된 해결책**:
  - 락 안에서는 **패턴 테이블만** 스택 버퍼로 복사한다(`WCHAR patterns[4][32]` + `ULONG lengths[4]` ≈ 272B, `RtlCopyMemory`는 사용 중인 항목 수만큼). 스택은 비페이징이므로 DISPATCH_LEVEL에서 읽어도 안전하다.
  - 락을 풀고 **콜러의 IRQL에서** 이름을 훑는다. 이름 순회 비용(가장 긴 부분)은 락 밖으로 나가 락 점유 시간도 짧아졌다.
  - `PatternCount`를 복사 시점에 `BW_MAX_PATTERNS`로 한번 더 클램프한다(방어적 — `BwPolicyApply`가 이미 거부하지만, 읽기 쪽이 그 불변식에 의존하지 않게).
- **재발 방지 주의사항**: 락 안 코드를 볼 때 ① 락이 올리는 IRQL을 적어 보고 ② 그 IRQL에서 만지는 모든 포인터의 **풀 종류**를 확인하고 ③ 유저/파일에서 온 완충(buffer)은 원칙적으로 락 밖으로 빼라. 커널 스택 사용량은 한 번에 수백 바이트 이내로 유지한다.

### [KH-154] `FltSendMessage`와 `FltCloseClientPort`는 "같은 변수의 주소"를 공유해야 한다

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `driver/blackwall_flt/blackwall_comm.c`(`BwCommAskVerdict`, `BwDisconnectNotify`, `BwCommClose`), `blackwall_flt.h`(`BW_GLOBALS.ClientPort`)
- **상황 / 증상**: 전역 클라이언트 포트를 지역 변수에 복사한 뒤 `FltSendMessage(..., &localCopy, ...)`를 불렀고, `FltCloseClientPort`도 다른 지역 변수의 주소로 불렀다(이슈 #1-2).
- **원인**: 두 API는 모두 `PFLT_PORT *`를 받는데, 그 이유가 문서에 명시돼 있다. MS Learn `FltCloseClientPort`: "To ensure that any messages sent by FltSendMessage are synchronized properly when the communication client port is being closed, **FltCloseClientPort sets this variable to NULL**." 즉 FltMgr는 **그 변수**를 NULL로 만들어 진행 중인 send와 close를 동기화한다. 지역 복사본은 값이 같을 뿐 **다른 변수**이므로, close가 send 쪽에 보이지 않는다 — 해제 중인 포트로 메시지를 보내는 경주가 남는다.
- **검증된 해결책**:
  - 구조체 필드 타입을 `PVOID` → `PFLT_PORT`로 바꾸고, 보내는 쪽은 `FltSendMessage(g_Bw.Filter, &g_Bw.ClientPort, ...)`, 닫는 쪽은 `FltCloseClientPort(g_Bw.Filter, &g_Bw.ClientPort)`로 **같은 필드의 주소**를 넘긴다(NULL 입력 금지이므로 호출 전에 `g_Bw.ClientPort != NULL` 확인 — FltCloseClientPort가 반환 시 NULL로 만든다).
  - published 읽기/쓰기는 그대로 `InterlockedCompareExchangePointer((PVOID volatile *)&g_Bw.ClientPort, ...)`; 타입이 바뀌었으므로 캐스팅 지점을 함께 고친다.
  - `FltSendMessage`는 IRQL ≤ APC_LEVEL이므로 PASSIVE 확인은 그대로 둔다(콜백이 fast path에서 DISPATCH로 올 수 있다).
- **재발 방지 주의사항**: 포인터의 포인터를 받는 API를 볼 때 ① 문서에 "변수를 NULL로 만든다"는 문장이 있는지 ② 내가 넘긴 것이 그 변수인지(지역 복사본이 아닌지)를 확인하라. 핸들이나 포트를 다루는 API에서 "정리 함수와 사용 함수가 같은 변수를 공유"하는 패턴은 Windows 커널에서 반복해서 나온다.

### [KH-155] `FltSendMessage`의 `ReplyBuffer`에는 `FILTER_REPLY_HEADER`가 들어 있다 — 오프셋은 `offsetof`로, 길이는 `ReplyLength`로

> **상태 표기: `[PENDING_WINDOWS_HOST_VERIFY]`** — "헤더 포함 전체가 온다"는 **VM에서 아직 실측하지 않은 문서 해석**이다(2026-12-14 이슈 #3-3이 지적). 코드는 두 레이아웃을 모두 받으므로 어느 쪽이 오든 동작하지만, **어느 레이아웃이 실제로 오는지는 VM 실측으로만 확정된다.**

- **작성일**: 2026-12-14 (2026-12-14 표기 보완 — 이슈 #3-3)
- **관련 크레이트/파일**: `driver/blackwall_flt/blackwall_comm.c`(`BwDecodeReply`, `BwTryDecodeVerdict`), `blackwall_protocol.h`(`BW_REPLY_PACKET`), `crates/blackwall-svc/src/flt_port.rs`(`encode_reply_frame`, `REPLY_BYTES`)
- **상황 / 증상**: 이슈 #1-4는 "커널 `ReplyBuffer`에는 본문만 오므로 `FIELD_OFFSET(BW_REPLY_PACKET, Verdict)`에서 읽으면 모든 응답이 잘못된 응답으로 처리되어 차단된다"고 추정했다. **WDK 문서(Remarks)는 헤더를 포함한 전체가 온다고 읽히고, 현재 오프셋(16)이 그 해석과 일치한다.** 다만 그 추정이 사실이었다면 증상은 "모든 카나리 쓰기 차단 + `BadReplies` 카운터"뿐이라 원인을 찾기 어렵다.
- **원인**: 두 문서의 문장이 서로 다르게 읽힌다. `FltSendMessage` Remarks: "use **offsetof(REPLY_STRUCT, Data)** to locate the beginning of the Data structure within ReplyBuffer, and examine the **ReplyLength** output value to determine the actual number of bytes written by the user-mode application." 즉 커널이 받는 버퍼는 유저모드 `FilterReplyMessage`가 넘긴 `FILTER_REPLY_HEADER` + 본문 그대로이고, `ReplyLength`가 실제 기록된 바이트 수다. **반대 근거(이슈 #3-3)**: Microsoft의 scanner 미니필터 샘플은 커널에서 `replyLength = sizeof(SCANNER_REPLY)`로 받고 버퍼 맨 앞에서 본문을 읽는 것으로 알려져 있다. 그렇다면 실제로는 **본문만** 오고 두 번째 경로(오프셋 0)가 쓰이며 `verdict arrived without FILTER_REPLY_HEADER` 경고가 **나오는 쪽이 정상**이다. 어느 해석이 맞는지는 문서 문장만으로 갈리지 않으므로, 여기서는 **추론으로 표기**하고 실측으로 넘긴다.
- **검증된 해결책**:
  - `BW_REPLY_PACKET`(= `FILTER_REPLY_HEADER` + `BW_VERDICT`, 32B)를 유지하고 `C_ASSERT(FIELD_OFFSET(BW_REPLY_PACKET, Verdict) == sizeof(FILTER_REPLY_HEADER))`로 오프셋을 컴파일 타임에 고정한다.
  - 디코더는 `BwTryDecodeVerdict`로 **필드 전부**(`Size`·`ProtocolVersion`·`DecisionId`·`Action`)를 검증하고, 문서 레이아웃(오프셋 16)을 먼저 시도한 뒤 **본문만 온 경우**(오프셋 0)도 같은 기준으로 받아 준다. 두 레이아웃은 첫 4바이트(헤더 `Status`=0 vs `Size`=16)로 절대 혼동되지 않는다 — 그 성질을 Rust 테스트로 고정했다.
  - 유저모드 프레임 조립을 플랫폼 독립 함수(`encode_reply_frame`)로 빼서 **리눅스 단위 테스트**가 오프셋을 고정한다(`the_reply_frame_keeps_the_verdict_after_the_filter_reply_header`).
- **`[PENDING_WINDOWS_HOST_VERIFY]` 실측 절차 (VM에서 이 순서로)**: `driver-verify.ps1` 실행 중 커널 추적(DebugView/WinDbg, `DPFLTR_WARNING_LEVEL`)에서 아래 문장을 찾아 **그 결과를 이 항목에 그대로 적는다**:
  - `verdict arrived without FILTER_REPLY_HEADER reply_length=16` → **본문만 오는 레이아웃**이다. 문서 해석이 틀렸다는 뜻이므로 이 제목·결론을 그 사실로 고치고, 오프셋 16 경로를 "기본"으로 설명하지 않는다(같은 로그에서 `BadReplies=0`·카나리 차단·`flt_canary_blocked`가 정상인지 함께 확인).
  - 문장이 없음 → **헤더 포함 레이아웃**이 맞다. `reply_length=32`가 남는지도 함께 적는다.
  - 어느 쪽이든 **추론을 사실로 올려 적지 않고**, 확인한 문장과 값만 쓴다. 확인 뒤 이 표기를 지운다.
- **재발 방지 주의사항**: 이슈/리뷰의 추정이 WDK 문서와 다르면 **코드를 만지기 전에 문서부터 인용해 판정**하고, 맞더라도 "틀렸을 때 조용히 망가지는" 자리면 양쪽 해석을 필드 검증으로 받아 주는 방어를 둔다. 커널-유저 프로토콜은 항상 `C_ASSERT` + 리눅스 단위 테스트 두 겹으로 고정한다. **문서 해석만으로 내린 결론에는 `[PENDING_WINDOWS_HOST_VERIFY]`를 붙이고, 어떤 로그의 어떤 문장을 보면 확정되는지까지 적어 둔다.**

### [KH-156] `/INTEGRITYCHECK`는 명령줄이 아니라 PE 헤더가 증거다 — `DllCharacteristics`를 읽어라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `driver/build-driver.ps1`(`Get-ImageDllCharacteristics`), `driver/blackwall_flt/blackwall_flt.vcxproj`, `scripts/vm-test/driver-verify.ps1`
- **상황 / 증상**: `ObRegisterCallbacks`로 핸들 권한을 깎는 자기 보호는 `/INTEGRITYCHECK`로 링크된 이미지에서만 등록된다. 없으면 `STATUS_ACCESS_DENIED`로 실패하고, 드라이버는 그 실패를 삼켜 "자기 보호만 없는" 상태로 계속 돈다(이슈 #1-3). 그런데 이 옵션은 소스에 흔적을 남기지 않는다 — `#define`도 아니고 런타임 값도 아니다.
- **원인**: 링커 플래그는 **산출물의 PE 옵셔널 헤더**에만 반영된다(`IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY` = `0x0080`). 빌드 스크립트가 인자를 넘겼다는 사실은 컴파일러 버전·프로젝트 파일·다른 빌드 경로 중 하나가 빠져도 증명이 되지 않는다(이 저장소는 `build-driver.ps1`(cl/link 직접)와 `.vcxproj`(WDK/msbuild) **두 경로**로 빌드한다).
- **검증된 해결책**:
  - `cl.exe`/`link.exe` 경로와 `.vcxproj`의 `<AdditionalOptions>` 양쪽에 `/INTEGRITYCHECK`를 넣는다.
  - 빌드 스크립트가 산출된 `.sys`를 직접 열어 `e_lfanew`(0x3C) → `PE\0\0` → 옵셔널 헤더 매직(0x20B = PE32+) → `DllCharacteristics`(PE32+는 오프셋 0x46, PE32는 0x42)를 읽고 **0x0080 비트가 없으면 빌드 실패(exit 1)** 로 끝낸다. `Get-FileHash` 같은 모듈 cmdlet을 쓰지 않는 것과 같은 이유로 `BinaryReader`만 쓴다(KH-038).
  - VM 검증 스크립트도 **로드하기 직전의 바이너리**에서 같은 비트를 검사해 션으로 남긴다 — "빌드가 통과했다"가 아니라 "올리려는 파일에 플래그가 있다"를 본다.
- **재발 방지 주의사항**: 보안 관련 링커 옵션(`/INTEGRITYCHECK`, `/GUARD:CF`, `/DEP`, `/SAFESEH`)은 ① 모든 빌드 경로에 넣고 ② **산출물의 헤더를 읽어** 확인하라. "옵션을 넘겼다"는 주장은 회귀를 막지 못한다.

### [KH-157] "하이퍼바이저가 있다"는 VM 게스트의 증거가 아니다 — 펌웨어 신원으로 판별하라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `driver/sign-driver.ps1`(`Get-VirtualMachineEvidence`), `scripts/vm-test/driver-verify.ps1`, `scripts/ci-smoke-windows.ps1`
- **상황 / 증상**: 드라이버를 실제로 올리는 스크립트(`driver-verify.ps1`)와 테스트 인증서를 머신 전체에 신뢰시키는 스크립트(`sign-driver.ps1`)가 **아무 확인 없이** 실제 PC에서도 그대로 진행됐다(이슈 #2-1).
- **원인**: 흔히 쓰는 `Win32_Processor.VirtualizationFirmwareEnabled`/`HypervisorPresent`는 **게스트 여부**를 답하지 않는다. VBS(가상화 기반 보안)나 Hyper-V가 켜진 실제 PC에서도 참이고, 하이퍼바이저 **호스트**는 실제 머신이다. 반대로 "게스트 신원"은 펌웨어(SMBIOS)가 제조사·모델명에 직접 적어 두므로 그 값을 읽어야 한다.
- **검증된 해결책**:
  - `Win32_ComputerSystem`(Manufacturer/Model) + `Win32_ComputerSystemProduct`(Vendor/Name/Version) + `Win32_BIOS`(**Manufacturer만**)를 **필드별로 따로** 두고 `VMware`, `VirtualBox`, `VBOX`, `innotek`, `QEMU`, `KVM`, `Xen`, `Parallels`, `Virtual Machine`(Hyper-V/Azure), `Hyper-V`, `Bochs`, `bhyve`, `OpenStack`, `Google Compute Engine`, `Amazon EC2`, `Droplet`, `HVM domU` 토큰으로 판정한다(`Get-CimInstance`, 실패 시 `Get-WmiObject`; `wmic`은 Windows 11 24H2에서 제거됨).
  - **증거는 '신원 필드'에서만, 짧은 토큰은 단어 경계로(이슈 #3-1)**: BIOS **일련번호(`SerialNumber`)와 BIOS 버전(`SMBIOSBIOSVersion`)은 비교하지 않는다.** 이 두 필드는 자산 태그·서비스 태그·펌웨어 빌드 문자열이라 실제 PC에서 `KVM`·`XEN`·`VBOX`가 **우연히 부분 일치**할 수 있고, 그 오판은 게이트를 **열어** 버리므로(보호하려는 기계에서) 위험한 방향의 오판이다. 토큰 비교는 `\b` + `[regex]::Escape($token)` + `\b` — `KVM`은 KVM이라 적힌 필드에만 맞고 `KVMX1234`에는 맞지 않는다. 필드를 하나로 합치지 않는 이유도 같다(인접한 두 값 사이에서 토큰이 걸칠 수 있다).
  - 판별 결과와 근거를 **필드 이름과 함께** 로그에 남긴다(`guest identity matched: Virtual Machine (system model), Hyper-V (product vendor/name/version)` + `manufacturer='' model='' product='' bios=''`). 비교한 필드 목록과 "일련번호·BIOS 버전은 비교하지 않는다"도 한 줄 남긴다. 판별 불가는 "unknown"으로 말하고, 그때만 `-ConfirmVmGuest`(사람의 명시적 단언)를 받는다.
  - 실제 PC에서의 릴리스 서명 경로는 살린다: `-AllowNonVmHost` + 실제 인증서(`-PfxPath`/`-CertThumbprint`)만 허용하고, 이때 머신 신뢰 저장소는 **강제로 건드리지 않는다**(`-NoTrust`와 동일). 자체 서명 테스트 경로는 어떤 스위치로도 실제 PC에서 진행되지 않는다.
  - CI(`windows-latest`)는 Azure VM이라 모델이 `Virtual Machine`으로 나오지만, 러너 이미지가 SMBIOS 표기를 바꾸면 게이트가 조용히 CI를 막는다 → `ci-smoke-windows.ps1`은 **`$env:GITHUB_ACTIONS -eq 'true'`일 때만** `-ConfirmVmGuest`를 넘긴다(이슈 #3-2에서 "상시 전달"을 좁혔다. 상시 전달은 실제 PC에서 관리자 권한으로 돌린 스모크에서 게이트를 통째로 건너뛰게 했다 → KH-159).
- **재발 방지 주의사항**: "위험한 일을 하는 스크립트"에는 ① 대상 환경을 **적극적으로 식별**하는 게이트 ② 식별 불가 시 **중단**(추측 금지) ③ 사람의 명시적 단언 스위치 ④ 그 스위치의 **범위 제한**(무엇까지 허용하는지)을 함께 넣어라. 그리고 게이트를 넣을 때 **CI가 그 스크립트를 어떻게 부르는지** 먼저 확인하라 — 여기서는 워크플로가 아니라 `ci-smoke-windows.ps1`이 유일한 호출자였다.

### [KH-158] 지우는 경로 인자는 정규화·화이트리스트·기존 내용 검사 뒤에만 쓴다 — 그리고 만든 신뢰는 되돌리는 명령을 함께 준다

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `scripts/vm-test/driver-verify.ps1`(`Resolve-SafeSandboxPath`), `driver/sign-driver.ps1`(`-CleanupCert`, `Remove-TestCertificate`)
- **상황 / 증상**: `-SandboxDir`은 이름에 `BlackWallSandbox`가 들어 있기만 하면 통과했고, 이미 있는 폴더는 `Remove-Item -Recurse -Force`로 지웠다. `..`이 섞인 경로도, 시스템 폴더도 걸러지지 않았다. 또 테스트 인증서를 `LocalMachine\Root`·`TrustedPublisher`에 넣은 뒤 **지우는 단계가 없었다**(이슈 #2-2, #2-3).
- **원인**: "이름 검사"는 경로 검사가 아니다. `C:\Windows\..\Windows\BlackWallSandbox`도 이름 검사를 통과하고, `Test-Path`로 존재를 본 뒤 재귀 삭제하는 코드는 인자가 무엇을 가리키는지 **먼저 확정하지 않는다**. 인증서 쪽은 "설치가 목적"이라 정리 단계를 설계에서 빼먹은 경우다.
- **검증된 해결책**:
  - 순서를 고정한다: ① 와일드카드/예약 문자 거부 ② 세그먼트에 `..`이 있으면 거부 ③ `[System.IO.Path]::GetFullPath`로 절대 경로화 ④ 드라이브 루트 거부 ⑤ 마지막 세그먼트가 `*BlackWallSandbox*`인지 ⑥ `$env:WINDIR`/`ProgramFiles`/`ProgramFiles(x86)`/`ProgramData` 및 그 하위 거부 ⑦ **이미 있으면 내용 검사**(하위 폴더·데코이가 아닌 파일·64개 초과면 거부 — 이 스크립트가 지울 대상이 아니다).
  - 백슬래시 리터럴은 `[char]92`처럼 숫자로 써서 PowerShell 따옴표·인코딩 문제를 피한다(경로 문자열을 코드로 만드는 스크립트에서 반복해서 물린다).
  - 인증서는 `-CleanupCert`(스위치)로 되돌린다. `-CertThumbprint`가 있으면 그 인증서, 없으면 `-Subject`(기본 `CN=BlackWall Test Code Signing`)와 일치하는 것을 `CurrentUser\My`, `LocalMachine\Root`, `LocalMachine\TrustedPublisher`에서 제거하고, 쓰기 실패한 저장소가 있으면 exit 2로 알린다. 서명 성공 시 **지우는 명령줄을 thumbprint와 함께 출력**하고 `sign.log`에도 남긴다.
  - 정리 모드는 VM 게이트보다 **앞**에 둔다 — 실제 PC에서 잘못 신뢰한 인증서를 지우는 일은 오히려 실제 PC에서 필요하다.
- **재발 방지 주의사항**: ① 인자를 받아 **삭제/덮어쓰기**하는 코드는 "정규화 → 화이트리스트 → 기존 내용 검사"를 함수 하나로 묶고, 거부 사유를 문장으로 돌려줘라(조용한 실패 금지) ② 환경을 바꾸는 스크립트(신뢰 저장소, 서비스 등록, 드라이버 로드)는 같은 스크립트 안에 **되돌리는 경로**를 함께 넣어라.

### [KH-159] 안전 스위치를 호출자가 조건 없이 넘기면 게이트는 없는 것과 같다 — 호출 조건은 환경 신호로 좁혀라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `scripts/ci-smoke-windows.ps1`(드라이버 서명 블록), `driver/sign-driver.ps1`(`-ConfirmVmGuest`, exit 4), `scripts/vm-test/driver-verify.ps1`
- **상황 / 증상**: 이슈 #2에서 `sign-driver.ps1`·`driver-verify.ps1`에 "VM 게스트가 아니면 exit 4로 중단" 게이트를 넣었는데, 이슈 #3-2가 **유일한 호출자**를 지적했다: `ci-smoke-windows.ps1`이 서명기를 부를 때 `-ConfirmVmGuest`를 **항상** 넘겼고, 스크립트 자신은 자기가 CI 러너인지 확인하지 않았다. 그래서 빌드 도구가 있는 **실제 PC에서 관리자 권한으로** 스모크를 돌리면 판별을 통째로 건너뛰고 테스트 인증서가 `LocalMachine\Root`·`LocalMachine\TrustedPublisher`에 들어갔다 — #2 답글의 "실제 PC에서는 구조적으로 불가능"이 이 경로에서만은 성립하지 않았다.
- **원인**: 게이트는 스크립트가 **스스로** 판별하도록 설계했는데, 그 스위치의 실제 의미는 "판별하지 말고 통과시켜라"(게이트 해제)였다. 이름은 `-ConfirmVmGuest`(게스트임을 확인한다)라서 호출자 입장에서는 **안전해 보였고**, "러너 이미지의 SMBIOS 표기가 바뀌어도 CI가 막히지 않게" 하려는 의도가 상시 전달로 굳었다. 게이트를 만든 사람과 호출자를 고친 사람이 같은 커밋에서 **호출 경로를 함께 보지 않은** 것이 원인이다.
- **검증된 해결책**:
  - 호출 조건을 **환경 신호**로 좁힌다: `$onGitHubActions = ($env:GITHUB_ACTIONS -eq "true")`일 때만 `-ConfirmVmGuest`를 넘기고, 그 사실과 아니면 "서명기 자체 판별에 맡긴다"를 **요약에 한 줄** 남긴다. 
  - 비CI 실행에서 서명기가 **게이트 때문에 거부(exit 4)**하면 그건 실패가 아니라 **SKIP**이다 — 올바른 결과는 "아무것도 신뢰되지 않았다"이고, 스모크의 서명 단계는 원래 그 기계에서 돌릴 단계가 아니다. 문장에 "테스트 인증서는 여기서 신뢰되지 않았다"를 적는다.
  - **CI에서는 exit 4를 SKIP으로 가리지 않는다**(`-and -not $onGitHubActions` 조건). CI는 항상 게스트를 단언하므로 거기서 exit 4가 나오면 그것은 진짜 회귀다 — 빨간불이어야 한다.
  - 로그·요약에 **어느 경로로 갔는지**(`VM guest asserted (-ConfirmVmGuest) because GITHUB_ACTIONS=true` / `no -ConfirmVmGuest (GITHUB_ACTIONS is not 'true')`)를 남겨, 아티팩트만 보고 판단할 수 있게 한다.
- **재발 방지 주의사항**: ① 게이트를 넣을 때 **호출자 전부를 `grep`해서** 스위치가 상시 전달되는 곳이 없는지 확인하라(여기서 호출자는 워크플로가 아니라 `ci-smoke-windows.ps1` 하나였다 — KH-157). ② 스위치 이름은 **무엇을 하는지**(게이트 해제)로 짓고, "확인"처럼 들리게 짓지 마라. ③ 자동화 신호(`GITHUB_ACTIONS`)와 사람의 단언은 **다른 조건**으로 다뤄라. ④ 거부를 SKIP으로 낮추는 예외는 **비CI에만** 한정하고, 그 예외가 CI까지 덮지 않는지 조건문을 눈으로 확인하라.

### [KH-160] PowerShell 배열 스플래팅은 위치 인자다 — 명명 인자는 해시테이블로 넘겨라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `scripts/ci-smoke-windows.ps1`(드라이버 서명 블록), 조건부 인자를 만드는 모든 `.ps1`
- **상황 / 증상**: 이슈 #3-2로 `& $signScript -DriverDir $driverOut -ConfirmVmGuest`를 조건부 호출로 바꾸면서 `$signArgs = @("-DriverDir", $driverOut)` + `& $signScript @signArgs`로 적었다. 파싱은 통과하고 스크립트도 실행됐지만, 가짜 서명기로 실제 블록을 돌려 보니 서명기가 `DriverDir='-DriverDir'`로 받았다 — 인자가 **한 칸씩 밀려** 경로가 다음 파라미터(`-CertThumbprint`)로 들어갔고, 서명은 엉뚱한 이유로 실패했을 것이다. `-ConfirmVmGuest` 스위치도 위치 인자 문자열로 넘어가 **켜지지 않았다**.
- **원인**: PowerShell의 `@변수` 스플래팅은 **배열이면 요소를 위치 인자로**, **해시테이블이면 키를 명명 인자로** 펼친다. `"-DriverDir"`은 파라미터 **이름**이 아니라 그냥 문자열 값이므로 첫 번째 위치 파라미터에 들어간다. 문법 오류가 아니라 **바인딩 의미**의 문제라 정적 검사(AST 파싱)로는 잡히지 않는다.
- **검증된 해결책**:
  - 명명 인자는 해시테이블로 만든다: `$signParams = @{ DriverDir = $driverOut }` → 조건이 맞으면 `$signParams["ConfirmVmGuest"] = $true` → `& $signScript @signParams`. PowerShell 5.1에서도 동작하고, 스위치에는 `$true`를 넣으면 된다.
  - 호출 블록을 **가짜 실행 파일로 실제 실행하는 테스트**를 붙여 확인했다: `scripts/ci-smoke-windows.ps1`의 서명 블록을 AST(`IfStatementAst`)로 잘라 내고, 인자를 `$args`/`param`으로 찍는 가짜 `sign-driver.ps1`을 임시 `repoRoot`에 두고 네 경우(CI/비CI × exit 0/4)를 돌려 ① `-ConfirmVmGuest` 전달 여부 ② exit 4 → SKIP ③ CI에서 exit 4 → FAIL ④ 요약 문장을 고정했다.
- **재발 방지 주의사항**: 인자를 **조건부로 조립해 외부 스크립트에 넘기는** 코드는 ① 해시테이블 스플래팅만 쓰고 ② 그 블록을 **가짜 대상으로 실제 실행**해 본다. "파싱이 통과했다"는 호출이 맞았다는 증거가 아니고, Windows 전용 스크립트는 CI에서 그 단계가 돌기 전까지 이 종류의 오류가 조용히 남는다.

### [KH-161] 게이트가 세 스크립트에 있으면 게이트도 셋이다 — 복제냐 공용 파일이냐는 호출 경로가 정하고, 복제면 "같은 텍스트"를 테스트로 고정하라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `scripts/vm-test/run-e2e.ps1`, `scripts/vm-test/driver-verify.ps1`, `driver/sign-driver.ps1`(`Get-CimInstanceSafe`, `Get-VirtualMachineEvidence`), `scripts/vm-test/Test-VmGuestGate.ps1`, `scripts/ci-smoke-windows.ps1`(`Invoke-StaticChecks`)
- **상황 / 증상**: 이슈 #2에서 `sign-driver.ps1`·`driver-verify.ps1`에 VM 게스트 게이트를 넣었지만 `run-e2e.ps1`에는 없었다(이슈 #4). 그 스크립트는 `-MsiPath`가 있으면 MSI를 설치해 LocalSystem 자동 시작 서비스·ProgramData 폴더·로그온 Run 항목을 만들고, 없어도 빌드된 바이너리로 서비스를 띄워 **실제 프로세스를 동결하고 WFP 필터를 설치**한다. 즉 게이트가 없는 쪽이 오히려 손대는 범위가 가장 넓었다.
- **원인**: 같은 판별 함수를 스크립트마다 복사해 넣는 방식이었고(`#2`), 세 번째 호출 지점(설치·런타임 파이프라인)을 세지 않았다. 복사본은 서로 어긋나도 **아무도 실패하지 않는다** — 한 곳만 고치면 나머지 두 곳은 조용히 옛 판별로 돌아간다.
- **검증된 해결책**:
  - **공용 파일로 빼지 않은 이유**: `driver/README.md`는 `driver/` 디렉터리를 그 자체로 실행하는 경로(`.\driver\sign-driver.ps1`)를 문서화하고 있고 `ci-smoke-windows.ps1`도 `driver\sign-driver.ps1`을 직접 부른다. `driver/`가 `scripts/`를 상대 경로로 참조하면 **배포·단독 실행이 깨진다**. 반면 `run-e2e.ps1`과 `driver-verify.ps1`은 같은 폴더에서 항상 함께 배포되고 `run-e2e`가 이미 `driver-verify.ps1`을 경로로 부른다. 결론: **배포 단위가 다르면 복제 + 동일성 테스트**, 같은 단위면 공용 파일. 여기서는 세 스크립트의 두 함수를 **문자 단위로 동일**하게(주석까지 같은 텍스트) 만들고, 동일성을 테스트가 강제한다.
  - **동일성 검사**: `Test-VmGuestGate.ps1`이 각 파일을 AST로 파싱해 `FunctionDefinitionAst.Extent.Text`를 꺼내 줄바꿈·줄 끝 공백만 정규화한 뒤 비교한다(주석 한 줄만 달라도 FAIL — 그것이 "동기화 유지"의 뜻이다). 파일이 3개뿐이라 비교는 6회, 실패 시 `reference 108 lines, this copy 109 lines`처럼 **어느 복사본이 몇 줄 다른지** 말한다.
  - **동작 검사(게이트 자체)**: 9가지 신원(GitHub 러너·VMware·VirtualBox·QEMU/KVM·Xen → 게스트 / **BIOS 일련번호에 `KVM`·BIOS 버전에 `VBOX`가 든 물리 Dell**·`KVMX1234` 커스텀 PC·ASUS 노트북 → 실제 PC / 판별 불가 → unknown)을 가짜 `Get-CimInstanceSafe`로 넣어 `IsGuest`와 `Detection`을 확인한다.
  - **동작 검사(호출부)**: `run-e2e.ps1`의 거부 `if` 블록을 AST로 잘라 내(stub `Add-Info`/`Add-Refused`/`Add-Check` + `param($IsGuest,[switch]$ConfirmVmGuest)`) 세 경우를 실제로 실행한다 — 비게스트 → **exit 4**·`REFUSED` 기록·이후 문장 미실행, 비게스트+`-ConfirmVmGuest` → 계속, 게스트 → 계속. `Invoke-DriverSection`도 잘라 내 **가짜 `driver-verify.ps1`**에 인자를 찍게 해 `ConfirmVmGuest=off/on`과 `DriverDir` 값이 밀리지 않았는지(KH-160) 확인한다.
  - **CI 배선**: `ci-smoke-windows.ps1`의 `Invoke-StaticChecks`가 이 테스트를 실행하고 **exit 0을 단언**한다. 스모크 본문에 로직을 인라인하지 않은 이유는 ① 같은 파일을 로컬 `pwsh`에서도 그대로 돌려 볼 수 있고 ② `scripts/vm-test/*.ps1`라서 AST 검사 대상에 자동으로 들어가기 때문이다. 테스트는 임시 폴더의 stub만 상대하므로 **어떤 러너에서 돌려도 설치·기동·로드가 없다**.
  - **거부 기록**: 게이트에서 멈춘 실행의 리포트가 `RESULT: PASS`로 남으면 아티팩트가 거짓말을 한다. `Add-Refused`(Status `REFUSED`)를 따로 두고 요약/JSON 결과를 `REFUSED`로 쓴다(exit 4는 그대로).
- **재발 방지 주의사항**: ① 위험한 스크립트를 세는 일은 `grep`으로 **호출 지점이 아니라 부작용**(`Invoke-Msi`, 서비스 등록, `fltmf load`, 인증서 저장소)을 기준으로 하라 — `run-e2e.ps1`은 "VM E2E"라는 이름 때문에 안전해 보였지만 실질 위험이 가장 컸다. ② 복제를 허용했다면 **동일성 검사를 같은 커밋에** 넣어라(사람이 지키는 규칙은 다음 커밋에서 깨진다). ③ 복제본 비교는 주석까지 포함해 **문자 단위**로 하라. 정규화를 많이 할수록 "동기화"의 의미가 흐려진다.

### [KH-162] PowerShell 7의 `$IsWindows`는 자동 변수다 — 대입은 즉시 오류, 그리고 `$LASTEXITCODE`는 정상 종료한 스크립트가 갱신하지 않는다

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `scripts/vm-test/run-e2e.ps1`(`Invoke-Prerequisites`), `scripts/vm-test/Test-VmGuestGate.ps1`(`Invoke-Harness`)
- **상황 / 증상**: `run-e2e.ps1`이 `$isWindows = ($env:OS -eq "Windows_NT")`로 시작했고, 이슈 #4 게이트를 `pwsh` 7.5.4로 검증하려고 실행하자 `Cannot overwrite variable IsWindows because it is read-only or constant`로 **게이트를 지나자마자 죽었다**. Windows PowerShell 5.1에는 `$IsWindows`가 없어 지금까지 드러나지 않았다(이 스크립트는 VM의 5.1에서만 돌아 CI가 볼 수 없다). 테스트 하네스 쪽에서는 `& script.ps1` 뒤에 읽은 `$LASTEXITCODE`가 **직전 실행의 4**를 그대로 들고 있어, 게이트를 통과한 경우까지 "exit 4"로 읽혔다.
- **원인**: ① PowerShell 6+는 `$IsWindows`/`$IsLinux`/`$IsMacOS`를 읽기 전용 자동 변수로 제공하고 변수 이름 비교는 대소문자를 구분하지 않는다 — `$isWindows`도 같은 변수다. ② `$LASTEXITCODE`는 **네이티브 명령이나 `exit`를 호출한 실행**만 갱신한다. 정상 종료한 스크립트는 값을 남겨 두므로, 하네스가 연속 실행하면 이전 값이 그대로 보인다.
- **검증된 해결책**:
  - 지역 변수 이름을 `$onWindows`로 바꾸고, 왜 그런지 한 줄 주석을 붙인다(다음 사람이 `$isWindows`로 "정리"하지 않도록).
  - 테스트 하네스는 호출 직전에 `$global:LASTEXITCODE = 0`으로 초기화하고, 생성한 스크립트는 마지막에 `exit 0`을 스스로 호출한다. 두 가지를 함께 두면 "정상 종료"와 "exit 0"이 같은 값이 된다.
  - PowerShell 스크립트를 검증할 때는 **5.1과 7 양쪽**을 의식한다: 5.1에 없는 자동 변수(`$IsWindows`), 7에 없는 `Get-WmiObject`(그래서 `Get-CimInstance`가 먼저), `Set-Content -Encoding utf8`의 BOM 차이.
- **재발 방지 주의사항**: ① Windows 전용 스크립트라도 `pwsh` 7로 **한 번은 실행**해 본다 — `$IsWindows` 같은 7의 자동 변수 충돌과 문자열 인코딩 문제가 5.1에서는 보이지 않는다. ② 테스트가 스크립트를 연속 실행해 `$LASTEXITCODE`를 읽는다면 반드시 먼저 초기화하라. ③ 자동 변수(`$args`, `$input`, `$PSItem`, `$IsWindows`)와 같은 이름의 지역 변수를 쓰지 마라.

### [KH-163] "러너에서 실행된다"는 배포 조건의 증거가 아니다 — 릴리스 실행 파일의 임포트 테이블을 CI가 읽어라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `.cargo/config.toml`, `scripts/pe-import-audit.ps1`, `scripts/ci-smoke-windows.ps1`(`0a`·`1c`), `installer/BlackWall.wxs`, `.github/workflows/windows-ci.yml`
- **상황 / 증상**: 이슈 #6 — 클린 Windows 11 IoT Enterprise LTSC 2024(26100) VM에 MSI를 처음 설치하자 `blackwall-svc.exe --help`가 `0xC0000135`(STATUS_DLL_NOT_FOUND)로 죽었고, SCM이 7009(30000ms 안에 연결 없음)를 남기고, MSI가 `Error 1920` → `InstallFinalize` `Return value 3` → **1603 롤백**으로 끝났다. 같은 레포의 `windows-latest` CI는 스모크까지 전부 초록이었다.
- **원인**:
  - Rust의 `x86_64-pc-windows-msvc` 타깃은 기본이 **C 런타임 동적 링크**다. 레포에 `.cargo/config.toml`이 없었고 `RUSTFLAGS`도 없었으므로 `cargo build --release`는 `VCRUNTIME140.dll`을 임포트하는 실행 파일을 만들었다. 이 DLL은 Windows 기본 구성 요소가 아니라 Visual C++ 재배포 패키지의 것이다.
  - **CI가 이것을 볼 수 없는 구조**였다: `windows-latest` 이미지에는 재배포 패키지가 이미 설치돼 있고, 스모크는 MSI를 `msiexec /a`로 **풀어서 내용만** 확인한다. 즉 "러너에서 잘 실행된다"는 사실은 "사용자 PC에서 실행된다"의 증거가 아니다.
  - 릴리스 아티팩트도 검사하지 않았다.
- **검증된 해결책**:
  - **`+crt-static`을 레포 설정으로 고정**: `.cargo/config.toml`의 `[target.x86_64-pc-windows-msvc]`에 `rustflags = ["-C", "target-feature=+crt-static"]`. `cargo check -v`의 rustc 명령줄에 `-C target-feature=+crt-static`이 실제로 붙는 것을 확인했다(설정이 조용히 무시되는 경우를 배제).
  - **환경 변수가 설정을 이긴다**: `RUSTFLAGS`/`CARGO_ENCODED_RUSTFLAGS`가 있으면 이 값은 **대체**된다. 그래서 ① 워크플로·스크립트 어디에도 `RUSTFLAGS`를 두지 않았는지 `grep`으로 확인하고 ② 아래의 임포트 검사로 **결과물**을 검사한다. 설정 파일의 존재를 신뢰하지 않고 산출물을 믿는 쪽이 맞다.
  - **판정은 `dumpbin` 없이도 되게**: `scripts/pe-import-audit.ps1`이 PE 헤더를 직접 읽는다(`e_lfanew` 0x3C → `PE\0\0` → 옵셔널 헤더 매직 → 데이터 디렉터리). PE32+는 디렉터리 오프셋 112, PE32는 96이며, **일반 임포트(디렉터리 1)** 와 **지연 로드 임포트(디렉터리 13)** 를 모두 읽는다. `dumpbin /dependents`는 지연 로드를 보여 주지 않으므로 이 차이가 의미 있다. `dumpbin.exe`는 러너에 PATH로 없고 `vswhere -find`로 찾아야 하므로 **보조 증거**로만 쓰고(찾으면 `/dependents` 원문을 아티팩트에 남기고 두 목록을 합쳐 판정), 판정 자체는 파서가 한다.
  - **무엇을 실패로 볼지**: ① `VCRUNTIME140*`, `MSVCP140*`, `CONCRT140`, `VCCORLIB140`, `VCOMP140` = 재배포 패키지 → FAIL. ② `ucrtbase.dll`·`api-ms-win-crt-*` = **동적 CRT의 흔적**(정적 링크면 나타나지 않는다) → FAIL. `ucrtbase.dll`이 클린 Win11에 있다는 사실만으로 통과시키지 않는 이유는, 그것이 보인다는 것 자체가 `+crt-static`이 적용되지 않았다는 신호이기 때문이다. ③ 그 밖의 이름은 "OS 구성 요소"로 표시하고, 어느 목록에도 없는 이름은 **NOTE**(실패 아님)로 남긴다 — 하드코딩 화이트리스트는 다음 의존성에서 거짓 실패를 만든다.
  - **`winsqlite3.dll`은 위험이 아니다**: `blackwall-intel`이 `rusqlite`의 `winsqlite3` 기능으로 링크하는 **Windows 내장 SQLite**(System32, Windows 10 1803+/11)이며, KH-024의 결정(리눅스 크로스체크가 C 컴파일 없이 돌게 하려고)에 따른 것이다. 실측에서 `blackwall-svc.exe`의 임포트에 있고 `tray`/`sim`에는 없다(그 크레이트가 `intel`을 쓰지 않는다).
  - **검사가 실제로 실패하는지 증명**: `-SelfTest`가 **합성 PE 이미지**(정상, `VCRUNTIME140.dll`, `MSVCP140.dll`, `api-ms-win-crt-*`, `ucrtbase.dll`, 지연 로드 전용, PE32, 없는 파일, PE가 아닌 파일)를 임시 폴더에 만들고 15개 판정을 단언한다. 아무것도 실행·설치하지 않는다. 스모크 `Invoke-StaticChecks`의 `1c`가 이 self-test의 exit 0을 단언하므로, 파서가 조용히 "항상 통과"로 퇴화하면 CI가 빨간불이 된다.
  - **실측 대조**: 수정 전 CI 아티팩트(`a894c7b`의 `blackwall-windows-artifacts`)의 세 실행 파일에 이 검사를 돌려 **FAIL 6건**(각 파일의 `VCRUNTIME140.dll` + 6종 `api-ms-win-crt-*`)을 재현했다 — 이슈의 진단이 맞다는 것을 코드가 스스로 말한다. 수정 뒤에는 같은 검사가 PASS여야 한다.
- **재발 방지 주의사항**: ① "러너에서 실행/설치된다"를 배포 조건의 증거로 쓰지 마라. 러너 이미지는 사용자 PC보다 **더 많은 것이 설치된** 환경이다. ② 배포물의 성질(의존 DLL, 서명, 아키텍처, 매니페스트)은 **산출물을 읽어서** 검사하라 — 빌드 설정 파일은 무시될 수 있다(`RUSTFLAGS`). ③ 검사기에는 **자기 자신을 실패시켜 보는 테스트**를 함께 넣어라. ④ 예외 목록은 "허용 목록"보다 "거부 목록 + NOTE"가 안전하다. ⑤ `dumpbin` 같은 외부 도구는 보조로만 쓰고, 판정을 그것에 의존시키지 마라(PATH에 없거나 버전에 따라 출력 형식이 다르다).
### [KH-164] 프로그램(MSI) 자동 업데이트의 검증 순서와 `FsTransport`의 "평범한 폴더" 지원

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-intel/src/app_update.rs`, `crates/blackwall-intel/src/transport.rs`, `crates/blackwall-svc/src/app_update.rs`
- **상황 / 증상**: 룰셋 업데이터는 이미 "매니페스트 크기 → Ed25519 → 번들 크기 → SHA-256 → 버전" 순서를 지키지만, **프로그램 자체(MSI)** 를 바꾸는 경로는 없었다(이슈 #5). 그리고 `--app-update-url <폴더>`로 네트워크 없는 VM에서 전 과정을 돌리려 하자 첫 확인이 `HTTP 404`로 죽었다.
- **원인**: ① `FsTransport::publish`는 URL 문자열을 파일명으로 정규화한 `<sanitized-url>.body`를 쓴다(테스트용 미러). 사용자가 만든 **평범한 릴리즈 폴더**(`blackwall-app-manifest.json`, `.sig`, `.msi`)에는 그런 파일이 없다. ② 경로 마지막 요소를 그대로 쓰면 `..`·`:`·`\`가 섞인 URL이 루트 밖을 가리킬 수 있다.
- **검증된 해결책**:
  - `FsTransport::get`이 **먼저** `<root>/<URL 마지막 요소>` 실제 파일을 찾고, 없으면 기존 `.body` 미러로 폴백한다. `.etag` 사이드카가 있으면 `If-None-Match`도 그대로 동작한다(GitHub Releases와 같은 의미).
  - 마지막 요소가 비었거나 `.`/`..`/`:`/`\`를 포함하거나 `.`으로 시작하면 **404**로 답한다(루트 밖을 이름 붙일 수 없다). `candidate.parent() == root` 검사를 함께 둔다.
  - 프로그램 매니페스트는 `driver_changed`에 **기본값을 두지 않는다**(serde에서 필드 누락 = 파싱 실패). "필드가 없으면 false"로 읽으면 드라이버가 바뀐 릴리즈가 `auto`에서 자동 설치된다 — 이 파일에서 가장 위험한 기본값이다.
  - ETag는 **릴리즈를 알리거나 설치를 시작한 뒤에만** 저장한다(`AppUpdater::remember`). 찾기만 한 릴리즈는 아직 처리한 것이 아니고, 거부한 응답도 저장하지 않는다("봤다"고 기억하면 영원히 304만 받는다 — KH의 wave 9 교훈을 프로그램 경로에도 그대로 적용). 상태 파일의 정책이 지금 정책과 다르거나 상태 파일이 없으면 `AppUpdater::forget`으로 버려 매니페스트를 다시 받아 지금 정책으로 판단한다(2026-12-16 PR #19로 갱신 → `KH-187`).
  - `AppUpdater::check_with(conditional)` — 주기 확인은 조건부(304 = 싸다), **행동할 확인**(사용자가 설치를 누름, `--app-update-check`)은 무조건부. 304는 "이 릴리즈에 주기 확인이 할 일이 없다"(알렸거나 설치 프로그램을 시작했다)는 뜻일 때만 받는다. 304가 "설치할 것이 없다"로 읽히면 안 된다.
- **재발 방지 주의사항**: ① "로컬 폴더 = 릴리즈 서버"를 약속하는 기능은 **사람이 만든 파일 이름**으로 읽어야 한다(정규화 키는 테스트 내부 형식). ② 서명 대상(매니페스트 원문 바이트)과 검증 대상(같은 바이트)이 같아야 하며, 파싱 후 재직렬화한 값을 검증하면 안 된다.

### [KH-165] 검증과 설치 사이의 틈을 배타 핸들로 닫는다

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-intel/src/app_update.rs`(`StagedPackage`, `open_locked`), `crates/blackwall-svc/src/app_update.rs`(`AppUpdateService::apply`)
- **상황 / 증상**: MSI를 검증한 뒤 `msiexec /i <path>`를 띄우기까지 사이에 파일이 바뀌면, 검증한 것과 설치되는 것이 달라진다(TOCTOU). SYSTEM 권한 서비스가 설치를 실행하므로 이 틈은 곧 권한 상승 경로다.
- **원인**: 경로로 검증하고 경로로 실행하면 두 순간 사이의 파일 정체성을 아무도 보장하지 않는다. `%ProgramData%`의 ACL은 **폴더**를 지킬 뿐 파일 교체 시도를 막지 않는다.
- **검증된 해결책**:
  - 스테이징 파일을 `FILE_SHARE_READ`**만**으로 연 핸들을 `StagedPackage`가 **업데이트가 끝날 때까지** 들고 있는다 → 다른 프로세스(관리자 포함)는 그 파일을 쓰기·이름변경·삭제할 수 없다. 설치는 읽기만 하므로 `msiexec`은 정상 동작한다.
  - 설치 **직전에 경로를 다시 해시**한다(`StagedPackage::verify`). 핸들은 Windows에서 교체를 막고, 공유 모드를 무시하는 파일시스템(다른 볼륨·네트워크 경로)에서는 재해시가 잡는다. 두 겹인 이유가 이것이다.
  - 실패 시 스테이징 디렉터리를 **지운다** — 반쯤 쓰인 패키지가 다음 실행에서 "스테이징됨"으로 오해되지 않도록.
- **재발 방지 주의사항**: ① "검증했다"와 "그 파일을 실행한다"는 다른 주장이다. 실행 직전 재검증 + 배타 핸들을 함께 써라. ② 핸들을 잡은 채로 `verify()`가 **경로**를 읽어야 한다(핸들만 읽으면 교체를 못 본다). ③ `FILE_SHARE_READ`만 주면 우리 자신도 쓰기 핸들을 다시 열 수 없으니, 쓰기는 열기 전에 끝내고 `sync_all`까지 마쳐라.

### [KH-166] 서비스가 자기 자신을 교체할 때 SCM·워치독·자가보호와 싸우지 않게 하는 hand-off

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-core/src/upgrade.rs`, `crates/blackwall-svc/src/app_update.rs`, `crates/blackwall-svc/src/runtime.rs`(`exclusion_for`), `crates/blackwall-svc/src/main.rs`(`handle_watchdog_events`), `installer/BlackWall.wxs`
- **상황 / 증상**: MSI 업그레이드는 `ServiceControl Stop="both"`로 **서비스를 멈춘 뒤** 바이너리를 바꾼다. 그 순간 ① 디코이 워치독은 "서비스가 죽었다 + 방금 뜬 새 프로세스(`msiexec.exe`)"를 보고 공격으로 오인해 동결할 수 있고, ② SCM 실패 사다리는 서비스를 5초 뒤 다시 띄워 MSI가 바꾸려는 파일을 잡을 수 있고, ③ 카나리 자가치유는 설치가 만지는 폴더에 파일을 다시 쓴다.
- **원인**: 세 하위 시스템 모두 "서비스의 죽음"을 **자기 신호**로만 해석한다. 업그레이드는 그 죽음이 **정상**이라는 사실을 그들만 모른다.
- **검증된 해결책**:
  - 서비스가 `msiexec`를 띄우기 **전에** `%ProgramData%\BlackWall\app-upgrade.json` hand-off를 쓴다(`preparing` → `installing` + launcher PID). ACL은 MSI가 부여한 그대로(SYSTEM/Administrators full, Users 읽기)라 사용자는 쓸 수 없다.
  - **신뢰 범위를 좁힌다**: ① 시간 한정(20분 창, 2분 시계 오차 허용 — 미래 시각 마커는 위조로 보고 무시), ② 이름 한정(`msiexec.exe` 하나만, PID가 아니라 **이름**으로 — PID 재사용을 상속하지 않도록), ③ 상태 구분(`preparing`은 재시작을 막지 않는다: 마커를 쓰고 설치를 띄우기 전에 죽으면 그건 진짜 크래시다 → `installing`만 `suppresses_restart`).
  - 깨진/이상한 마커는 `Unusable`로 읽어 **없는 것으로 취급**하고 감사 로그에 남긴다(자가보호를 끄는 파일은 공격자가 가장 쓰고 싶은 파일이다).
  - `ExclusionTable`은 그대로 두고 `Runtime::exclusion_for`가 **msiexec 이름일 때만** 마커를 읽어 `Exclusion::UpgradeInstaller`(`excluded_upgrade_installer`)를 돌려준다 — 평범한 이벤트에서는 파일 I/O 0회, 정적 제외 목록은 변하지 않는다.
  - 워치독은 죽은 디코이 이벤트를 **여전히 로그**로 남기되(`watchdog_kill_suppressed_upgrade`), 귀속·동결·응답만 보류하고 디코이는 다시 띄운다.
  - 설치 실패 대비: 서비스가 `msiexec` 직전에 **분리된 감시 프로세스**(`--app-update-watch`)를 띄운다. SCM 실패 사다리는 **정상 종료**에는 발동하지 않으므로(설치가 서비스를 정상 정지시킨다) 설치가 실패하면 아무도 보호를 되살리지 않는다. 감시자는 창이 지나도 상태가 `installed`가 아니면 `failed`를 기록하고 `sc start`로 보호를 되돌린다. **창 안에서는 절대 손대지 않는다**(그게 설치를 깨는 유일한 동작이다).
  - 다음 기동에서 `reconcile_startup`: 마커의 `to_version`이 실행 버전이면 `app_upgrade_installed`(성공), 아니면 `app_upgrade_incomplete`(기존 버전 유지·실패 기록). 추측이 아니라 **버전 비교**로 판정한다.
- **재발 방지 주의사항**: ① 자가보호 예외를 만들 때는 "무엇을·얼마 동안·어떤 상태에서" 세 가지를 모두 좁혀라. ② 종료 코드 0의 "정상 정지"는 SCM 사다리를 타지 않는다 — 그 빈틈을 감시 프로세스로 메워야 한다. ③ 설치 도중 서비스를 **다시 시작하지 마라**. 파일 잠금 충돌의 원인은 거의 항상 이것이다.

### [KH-167] Ed25519 공개키를 빌드에 넣는 방법과 자리표시자(미설정) 구분 · 수작업 최소화

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-intel/app_update_pubkey.txt`, `crates/blackwall-intel/src/app_update.rs`(`pubkey_from_text`, `app_trust_key`), `crates/blackwall-svc/src/app_update.rs`(`generate_key_pair`, `sign_manifest_file`, `verify_signature`), `scripts/setup-app-update-key.ps1`, `docs/release-workflow-template.yml`
- **상황 / 증상**: 프로그램 업데이트 키는 **바이너리에 박혀** 있어야 하는데(서명 검증의 신뢰 뿌리), 소유자는 아직 키를 만들지 않았다. 코드 상수로 두면 키를 바꿀 때마다 Rust를 고쳐야 하고, 키가 없을 때 "확인은 하지만 절대 성공할 수 없는" 상태를 구분할 방법도 필요했다.
- **원인**: 공개키는 빌드 산출물의 일부이고, 개인키는 절대 저장소에 들어가면 안 된다. 그리고 "키가 비어 있음"과 "키가 잘못됨"은 운영자가 취할 행동이 다르다(전자는 설정 안내, 후자는 파일 손상).
- **검증된 해결책**:
  - 공개키는 `include_str!("../app_update_pubkey.txt")`로 빌드에 들어간다. 파일에는 `#` 주석과 값 한 줄만 있고, **32바이트 0(hex 64자)** 을 **자리표시자**로 정의해 `app_trust_key()`가 `MissingTrustKey`를 돌려준다. 서비스는 `app_update_no_trust_key`를 남기고 아무 요청도 하지 않는다(확인하는 척이 가장 나쁘다).
  - 키 생성·서명·검증을 **같은 Rust 코드**로 제공한다: `blackwall-svc --app-update-keygen`, `--app-update-sign`, `--app-update-verify`. 스크립트에 두 번째 구현을 두면 "서명이 검증되지 않는다"가 시작된다. 서명 대상은 **매니페스트 원문 바이트**(재직렬화 금지).
  - 소유자 수작업은 `scripts/setup-app-update-key.ps1` 하나로 접었다: 키 쌍 생성 → 공개키 파일에 기록 → GitHub Environment(`app-update-signing` + 필수 검토자) 생성 → `gh secret set`(stdin으로 넣어 프로세스 목록에도 안 남음). 그 뒤는 워크플로 파일 복사 + 커밋 + 태그뿐이다.
  - 릴리즈 워크플로는 **Environment의 필수 검토자**가 붙은 secret으로만 서명하고, 서명 뒤 `--app-update-verify`로 **그 빌드의 공개키**로 검증해 실패하면 릴리즈를 만들지 않는다(공개키 커밋을 잊은 상태로 배포되는 것을 막는 마지막 문).
  - 서비스 쪽에는 `--app-update-public-key`(신뢰 키 주입)를 두어 **VM E2E가 일회용 키 쌍으로 전 과정**을 돌 수 있게 했다(제품 키는 그대로 자리표시자).
- **호스트 안전 키 생성 (이슈 #5 리뷰 반영)**: 소유자 규칙은 BlackWall을 VM 안에서만 빌드·실행하는 것인데, 그 VM에는 네트워크가 없어 `gh`로 Secret을 등록할 수 없다 → 키 생성과 Secret 등록이 **서로 다른 기계**에서 가능해야 한다. 서명 키는 결국 32바이트이므로 범용 도구로 만든다:
  ```
  openssl genpkey -algorithm ED25519 -out key.pem
  openssl pkey -in key.pem -outform DER -out priv.der        # PKCS#8: 302e020100300506032b657004220420 + seed(32)
  openssl pkey -in key.pem -pubout -outform DER -out pub.der # SPKI: 302a300506032b6570032100 + pubkey(32)
  ```
  **접두사를 검사하고 마지막 32바이트를 꺼낸다**(길이만 믿지 않는다). 이렇게 꺼낸 시드로 `--app-update-sign`, 그 공개키로 `--app-update-verify`가 통과하는 것을 로컬에서 실측했다 — `blackwall-svc`를 빌드·실행하지 않고도 제품이 쓰는 것과 **같은 키 쌍**을 만들 수 있다. 스크립트 기본값은 이 경로이고 `-UseBlackwallBinary`는 개발 PC 전용 옵션으로 분리했다. Git for Windows의 `openssl.exe`가 PATH에 없는 흔한 경우를 위해 후보 경로(`Program Files` 아래 `Git` 폴더의 `usr`·`mingw64` `bin`)를 순서대로 찾는다.
- **재발 방지 주의사항**: ① 신뢰 뿌리를 파일 하나로 두면 교체가 "1줄 커밋"이 된다 — 대신 **자리표시자를 명시적으로 거부**하라. ② 개인키는 `RUNNER_TEMP`에 쓰고 `finally`에서 지운다(로그·아티팩트·저장소 어디에도 남기지 않는다). ③ PowerShell 스크립트는 ASCII로 쓴다(PowerShell 5.1이 BOM 없는 파일을 ANSI로 읽는다 — KH-004). ④ 시드 파일에 **줄바꿈을 넣지 마라**(`Set-Content -NoNewline`): 다른 도구가 읽을 때 64자가 아니게 된다. ⑤ 키를 만드는 기계와 Secret을 등록하는 기계가 다를 수 있다는 제약을 스크립트 설계에 반영하라(네트워크가 필요한 단계와 키 자료가 필요한 단계를 분리).

### [KH-168] 디코이의 죽음은 종료 코드가 지목한다 — 시작 실패와 외부 살해를 가르는 순서

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `crates/blackwall-svc/src/watchdog.rs`(`DecoyExit`, `RestartPolicy`, `Health`), `crates/blackwall-svc/src/main.rs`(`handle_watchdog_events`), `crates/blackwall-svc/src/doctor.rs`(`describe_decoy_watchdog`), `crates/blackwall-core/src/decoy.rs`(`DecoyExitRecord`, `DecoyHealthFile`)
- **상황 / 증상**: 이슈 #7의 VM 실측에서 런타임 DLL을 `target\release`에만 둔 채 `run-e2e.ps1`을 돌리자 `decoy watchdog process alive`가 실패하고, 이어진 시나리오 점수가 `90`(`WatchdogKillAttempt` 가중치)으로 나왔다. 디코이 복사본(`%ProgramData%\BlackWall\Quarantine\watchdogs\blackwall-wd-1.exe`)이 `VCRUNTIME140.dll`을 찾지 못해 **10 ms 남짓 만에 스스로 끝났고**(종료 코드 `0xC0000135`과 그 시간은 VM 실측이 아니라 원인에서 끌어낸 추정이다 — CI가 실제로 본 값은 `0x00000001` + 257 ms다. 추정과 실측을 섞어 적으면 다음 사람이 "그 코드로 죽는 것을 봤다"고 믿는다), 서비스는 그것을 "살해"로 읽어 최근 30초 안에 시작한 무관한 프로세스를 지목·동결한 뒤 디코이를 **250 ms 간격 없이** 다시 띄웠다.
- **원인**: Windows는 `TerminateProcess`를 호출한 PID를 알려주지 않는다. 그래서 `is_alive()`가 "죽었나"만 보고, 귀속(attribution)은 "죽기 직전에 시작한 프로세스 하나"라는 간접 증거에 기댄다 — **죽음의 종류를 읽지 않으면 자멸도 살해로 보인다**. 종료 코드(`GetExitCodeProcess`)는 그 종류를 말해 주는데 아무도 읽지 않았다.
- **검증된 해결책**:
  - **판정 순서가 중요하다: 나이 먼저, 코드 나중.** `uptime_ms < STARTUP_GRACE_MS(3 s)`이면 코드가 무엇이든 `start_failed`다. DLL 없음은 `0xC0000135`, 잘못된 이미지는 `0xC000007B`, DLL 초기화 실패는 `0xC0000142`, 진입점 없음은 `0xC0000139`로 끝나지만, **`0`이나 `1`로 끝나는 시작 실패도 실제로 있다**(러너가 실행을 거부하거나 정책이 막는 경우). 코드만 보면 그런 자멸을 `self_exit`/`terminated`로 잘못 읽는다.
  - 나이를 통과한 뒤의 표: `0` → `self_exit`(서비스가 사라져 스스로 끝난 경우), `>= 0xC0000000` → `crashed`(아무도 고르지 않는 코드 = 크래시), `0xFFFFFFFF` → `terminated`(`TerminateProcess(h, (UINT)-1)`), 그 외 → `terminated`(살해). **외부 살해로 인정하는 것은 `terminated` 하나뿐**이다.
  - **확실하지 않으면 동결하지 않는다.** `unknown`(코드를 못 읽음)·`self_exit`·`start_failed`·`crashed`는 `WatchdogEvent::Ended`로 보고하고 귀속·점수·동결을 **하지 않는다**. 로그에는 `watchdog_decoy_ended`와 함께 `kind=`·`exit_code=0x%08X`·`uptime_ms=`·`detail=`이 남는다. 대가는 문서화된 트레이드오프다: **종료 코드 `0`으로 죽이는 살해자는 동결되지 않는다**(죽음 자체는 증거로 남고 디코이는 교체된다). 오탐 동결이 더 나쁘다는 이 제품의 판단(KH-023)과 같은 방향이다.
  - **재시작은 시계를 두고 한다**(`RestartPolicy`): 자멸/시작 실패는 500 ms부터 두 배씩(최대 60 s), 5회 연속이면 서킷 브레이커가 걸려 10분 간격의 탐색 재시도로 접힌다(`watchdog_restart_deferred`·`watchdog_suspended`). 살해는 500 ms 뒤 바로 교체하고 실패 횟수에 세지 않는다(공격으로 패턴을 비우면 안 된다). 60초를 살아남은 디코이는 `watchdog_recovered`로 연속 실패·대기·차단을 모두 초기화한다.
  - **상태는 파일로 남긴다**: `watchdogs\health.json`(`target`·살아 있는 디코이·연속 실패·`suspended`·다음 재시작 시각·교체/살해/자멸 횟수·마지막 종료 기록). `--doctor`의 `data-dir` 항목이 이 파일을 읽어 `decoy watchdog: 0/1 alive …; last decoy ended on its own (could not start: STATUS_DLL_NOT_FOUND (exit code 0xC0000135 after 12 ms)), next replacement in 4.0 s`처럼 **이유와 다음 시각**을 말하고, 서킷 브레이커가 걸렸으면 WARN이다. 파일은 **변화가 있을 때만 + 30초마다** 다시 쓴다(250 ms 폴마다 쓰면 그 자체가 부하).
- **재발 방지 주의사항**: ① "죽었다"와 "죽였다"를 같은 사건으로 다루지 마라 — 종료 코드와 나이를 **먼저** 읽고, 애매하면 아무도 지목하지 않는다. ② 종료 코드를 `i32`로 다루면 `0xC0000135`이 음수로 보인다: `ExitStatus::code()`를 `as u32`로 되돌려 `0x%08X`로 찍어라(로그만 보고도 원인이 보인다). ③ 디코이를 만드는 쪽(정적 링크·런타임 동봉)과 감시하는 쪽(이 판정)은 **같은 커밋에서** 점검하라 — 한쪽만 고치면 다른 쪽이 조용히 오탐을 낸다. ④ 재시작 루프에는 반드시 상한을 두라: 없으면 실패 1건이 초당 4회의 프로세스 생성이 된다.

### [KH-169] PowerShell 5.1에서 `Start-Process -PassThru`의 `ExitCode`는 `WaitForExit` 뒤에 빈다 — 살아 있을 때 `Handle`을 열어라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `scripts/vm-test/run-e2e.ps1`(`Invoke-Tray`·`Invoke-Msi`·`Invoke-ServiceSection`·`Invoke-WatchdogScenario`·`Measure-IdleBudget`·`Invoke-UninstallSection`)
- **상황 / 증상**: 이슈 #7의 VM 실행에서 트레이 검사 세 개가 모두 `exit `(빈 값)으로 찍혔고, `tray --status reaches the service`만 `ExitCode -eq 0`을 요구해 실패했다. 서비스·시뮬레이터의 `service exited with code ` 문장도 코드 없이 나왔다. 같은 스크립트를 `ci-smoke-windows.ps1`(pwsh 7)에서는 문제가 없어, CI가 이 결함을 한 번도 보지 못했다.
- **원인**: Windows PowerShell 5.1의 `Start-Process -PassThru`는 `System.Diagnostics.Process`를 돌려주지만, **프로세스 핸들은 처음 `Handle`(또는 `ExitCode` 외 다른 핸들 의존 속성)을 읽을 때 열린다**. `Start-Process -Wait`/`WaitForExit()`가 먼저 끝나면 그 사이 자식이 종료·회수되어 핸들을 열 수 없고, `ExitCode`는 `$null`로 남는다. .NET의 `Process.ExitCode`는 캐시된 종료 상태에서 오므로, **살아 있을 때 한 번 여는 것**이 전부다.
- **검증된 해결책**:
  - `Start-Process -PassThru` 직후, `$null -eq $child` 검사 **바로 다음 줄**에 `try { $null = $child.Handle } catch { }`를 둔다. `try/catch`는 이유가 있다 — 이미 종료된 자식이면 `Handle`이 예외를 던지고, 그 예외가 스크립트를 죽이면 안 된다.
  - 대상은 `WaitForExit`를 부르는 곳만이 아니다: `-Wait`로 기다리는 `msiexec`도, `HasExited`/`ExitCode`를 나중에 읽는 트레이·시뮬레이터·서비스도 같다. **`-PassThru`를 쓰는 모든 곳**을 `grep`해 점검하라.
  - 실패 문장에 코드를 넣어 두면 다음 실행에서 바로 드러난다(`"tray ... exit " + $code`, `"service exited with code " + $ExitCode`).
- **재발 방지 주의사항**: ① 5.1 전용 결함은 CI(pwsh 7)가 **구조적으로 볼 수 없다** — `run-e2e.ps1`처럼 VM에서만 도는 스크립트는 결과 문장에 값을 찍어 VM 로그가 스스로 말하게 하라. ② `$LASTEXITCODE`(네이티브 명령)와 `Process.ExitCode`(Start-Process)를 섞지 마라 — 전자는 명령 실행 뒤에만 갱신된다(KH-162). ③ `-PassThru`를 쓰는 코드를 복사해 새로 만들 때 `Handle` 한 줄도 함께 복사하라: 이 버그는 **복사본마다** 다시 생긴다.

### [KH-170] 판정이 로그를 보지 않고도 PASS가 날 수 있다 — 따옴표·`-or` 줄바꿈·이미 끝난 프로세스

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `scripts/vm-test/driver-verify.ps1`(`Test-LogContains` 호출부 전부, `Get-TestsigningState`, 스레드 프로브, 종료·카운터 판정), `crates/blackwall-svc/src/logging.rs`(`format_line`), `crates/blackwall-svc/src/main.rs`(`detection`·`suspended`·`shutdown`)
- **상황 / 증상**: VM 실측(이슈 #9)에서 같은 실행이 **맞는 줄을 FAIL**로 판정하고(`flt_port_connected`, `flt_canary_blocked pid=`), **맞지 않는 줄을 PASS**로 판정했다(`service froze the attacking process`, `thread handle rights stripped`, `service stopped cleanly`, `flt_blocked=0`). 스크립트의 실패 4건 중 2건이 스크립트 쪽 이유였고, 통과 22건 중 3건은 근거가 없었다.
- **원인 4가지 — 모두 "판정이 무엇을 읽었는지"를 확인하지 않은 같은 결함이다**:
  1. **로그가 따옴표를 붙인다**: `logging.rs`가 `msg="{}"`로 쓰므로 실제 줄은 `msg="flt_port_connected"`다. 스크립트는 `msg=flt_port_connected`를 정규식으로 찾았다 — 있는 줄을 못 찾는다.
  2. **`-or`는 줄 끝에서 식을 잇지 않는다**: 명령 호출(`Test-LogContains -Path ... -or` + 다음 줄 `(...)`)에서 첫 줄은 그 자리에서 끝나고 둘째 줄은 별개 문장이 된다. 스크립트 블록이 **값 두 개**를 내고 `[bool](& $Condition)`은 두 원소짜리 배열을 **항상 참**으로 읽는다 → 로그와 무관하게 PASS. `(...) -or (...)`로 묶으면 하나의 불리언이 된다.
  3. **이미 끝난 프로세스를 검사했다**: `taskkill /F`가 성공하면 서비스는 없다. 그 뒤 `$svcProcess.Threads`는 빈 목록이고 `attempts=0` 경로가 SKIP이 아니라 다른 분기를 타 PASS가 됐으며, `WaitForExit`는 이미 끝난 프로세스에 즉시 `true`를 돌려주고, `flt_blocked`는 **서비스가 스스로 쓴 `shutdown` 요약 줄에만** 있으므로 강제 종료된 실행에서는 0으로 읽힌다. 셋 다 "살아 있는 서비스"를 전제한 판정이다.
  4. **설치 실패를 다음 줄이 덮었다**: `sc create`가 실패해도 `New-Item`이 서비스 키를 만들기 때문에 "service key installed"가 PASS였다. 게다가 `type=`의 값 목록은 `own|share|kernel|filesys|rec|interact`뿐이라 `filesystem`은 그 자체로 실패다(0x800704db는 그 결과).
- **검증된 해결책**:
  - 패턴은 **로그에 실제로 찍히는 한 줄**을 그대로 옮겨 적는다(따옴표 포함). `-match`는 정규식이므로 `"`는 이스케이프가 필요 없다 — PowerShell 문자열에서 큰따옴표를 넣으려면 작은따옴표 문자열(`'msg="flt_port_connected"'`)을 쓰는 것이 가장 안전하다.
  - 조건 블록은 **값 하나**를 내야 한다: `(...) -or (...)`. `Wait-For`처럼 `[bool]`로 강제하는 헬퍼는 배열을 참으로 읽으므로 이 실수를 숨긴다(`@()|?` 류의 출력도 같은 함정).
  - 전제가 깨진 판정은 FAIL이 아니라 **SKIP + 이유**로 남긴다 — `taskkill`이 서비스를 끝냈으면 스레드·정상 종료·`flt_blocked`는 답할 수 없고, 그 사실을 detail에 적는다. 서비스가 남긴 `shutdown` 요약 줄의 유무로 카운터를 읽을지 정한다.
  - 설치처럼 **다음 단계가 부작용으로 성공 조건을 만들어 주는** 경우, 그 단계의 종료 코드를 **독립된 판정**으로 세우고 실패하면 다음 단계로 가지 않는다(정리 함수를 먼저 호출한다).
  - 정리 함수는 **멱등**하게(언로드 → `sc delete` → 키 → 파일) 만들고 실패 경로 셋이 같이 쓴다. `exit 1` 앞에서 정리하지 않으면 다음 실행이 앞 실험의 잔해 위에서 시작한다.
- **재발 방지 주의사항**: ① 새 판정을 넣을 때 **일부러 틀린 로그**(패턴이 없는 로그)로 FAIL이 나는지 먼저 확인하라 — 이 스크립트의 PASS 세 건은 그 확인이 없어서 통과했다. ② 로그 형식을 바꾸면 스크립트 패턴을 같은 커밋에서 고쳐라(`logging.rs`의 `format_line`이 유일한 원본이다). ③ `-or`/`-and`로 여러 줄을 묶지 말고, 묶어야 하면 괄호로 감싼 뒤 결과 타입을 `[bool]`로 명시하라. ④ "프로세스가 살아 있다"를 전제한 판정 앞에는 생존 확인을 두고, 아니면 SKIP으로 내려라. ⑤ `bcdedit`의 `testsigning` 값은 빌드에 따라 `On`/`Off` 또는 `Yes`/`No`다 — 둘 다 접어서 비교하라(이슈 #9-8). ⑥ **반대 방향의 함정도 있다**: `logging.rs`는 값에 공백·`=`가 없으면 **따옴표 없이** 쓴다(`detail=EtwNativeError(AlreadyExist)`). 패턴을 `detail="([^"]*)"`로만 쓰면 정확히 *공백 없는 사유*를 놓쳐 VM의 FAIL 줄에 이유가 붙지 않는다(이슈 #11). 둘 다 읽어라 — `'detail=(?:"(?<quoted>[^"]*)"|(?<bare>[^\s"]+))'`(2026-12-16, `KH-179`).

### [KH-171] 커널의 실패 이유를 유저모드로 가져오는 가장 싼 방법 — ACK 끝에 `NTSTATUS`를 싣고 앞으로만 늘린다

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `driver/blackwall_flt/blackwall_protocol.h`(`BW_POLICY_ACK`, `BW_POLICY_ACK_LEGACY_BYTES`), `blackwall_policy.c`(`BwPolicyApply`), `blackwall_comm.c`(`BwMessageNotify`), `blackwall_selfprotect.c`(`BwSelfProtectStart`), `crates/blackwall-svc/src/flt_port.rs`(`PolicyAck::decode`), `crates/blackwall-svc/src/main.rs`(`flt_port_connected`)
- **상황 / 증상**: VM 실측(이슈 #10)에서 `blackwall_flt.sys`는 로드·고도 370030 부착·쓰기 전 차단까지 동작했는데 ACK가 `self_protected=false thread_protected=false`였고, 관리자 권한 `taskkill /F`가 서비스를 그대로 종료했다. 원인은 `ObRegisterCallbacks` 실패로 읽혔지만 **그 `NTSTATUS`는 `BW_TRACE`(DbgPrint)로만** 나가 VM에 커널 디버거가 없으면 볼 수 없었다. `DebugView`를 켜지 않은 실행에서는 "왜 자기 보호가 꺼졌는가"에 답할 방법이 없었다.
- **원인**: 실패값을 **진단 전용 채널**(커널 추적)에만 두면 실측 환경에서 사라진다. 유저모드가 이미 받고 있는 구조체(ACK)에 필드 하나를 더하는 비용은 4바이트인데, 그 4바이트가 없어서 재측정 한 번을 통째로 써야 했다.
- **검증된 해결책**:
  - `BW_POLICY_ACK` **끝에** `ULONG SelfProtectStatus`를 붙여 24 → 28바이트. 기존 필드의 오프셋은 그대로 두고 `C_ASSERT`로 `Flags`=20·`SelfProtectStatus`=24·크기 28를 고정한다. `BwPolicyApply`는 유효성 검사 **전에** 값을 채운다(정책이 거부되어도 이 계층은 설명해야 한다).
  - **호환은 양방향으로 만든다**: `BwMessageNotify`는 `min(sizeof ack, OutputBufferLength)`만큼 복사하고 `reply.Size`를 **복사한 길이**로 다시 쓴다. 그러면 24바이트 버퍼를 가진 옛 서비스는 옛 레이아웃 그대로 받고(자기 보호 플래그는 유효, 상태는 없음), 새 서비스는 28바이트를 받는다. `sizeof(ack)`를 무조건 쓰면 짧은 버퍼가 오류가 되어 **강제 플래그까지 잃는다**.
  - 서비스 쪽 디코더는 **정확히 두 크기(24/28)만** 받고 그 사이 값은 거부한다. `Option<u32>`로 두어 "모른다"(`None`, 옛 드라이버)와 "성공"(0)을 **구분**한다 — `None`을 0으로 접으면 옛 드라이버에서 "등록됨"으로 읽힌다.
  - 로그는 한 줄에 `self_protect_status=0x%08X`로 남기고, 두 플래그 중 하나라도 false면 **레벨을 `warn`으로** 올린다. 운영자는 `info` 줄에서 어떤 필드를 봐야 하는지 알 필요가 없어야 한다. 스크립트(`driver-verify.ps1`)는 같은 값을 읽어 `STATUS_ACCESS_DENIED` 같은 말로 풀어 주고, `taskkill` 판정의 detail에도 함께 넣는다.
- **재발 방지 주의사항**: ① 커널 실패값은 **커널 디버거 없이도 읽을 수 있게** 설계하라 — 실측 VM에는 디버거가 없다. ② 구조체 확장은 **꼬리에만**, 크기는 `Size` 필드로 말하고, 파서는 **아는 크기만** 받아라(추측 금지). ③ "모른다"와 "0(성공)"을 같은 값으로 표현하지 마라. ④ 진단 필드를 추가하면 **레벨도 함께** 설계하라: 정상은 `info`, 결함은 `warn`이어야 로그를 훑는 사람이 놓치지 않는다.

### [KH-172] 메모리 예산은 Working Set 하나로 재지 마라 — Private Bytes·Working Set - Private을 함께 읽어라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `scripts/vm-test/run-e2e.ps1`(`Measure-IdleBudget`·`Get-PrivateBytesMb`), `scripts/ci-smoke-windows.ps1`(`Invoke-IdleMemoryProbe`), `docs/TDD.md`(§2 성능 목표), `AGENTS.md`(§3 리소스 예산)
- **상황 / 증상**: 이슈 #7 요청 4 — VM 실측이 `service idle RAM` 20.21 MB(예산 18 MB), `tray idle RAM` 9.29 MB(예산 7 MB), 합계 29.5 MB(예산 25 MB)로 세 검사가 모두 실패했다. 그런데 시나리오를 하나도 돌리지 않은 클린 설치 단발 측정은 서비스 Working Set 19.98 MB에 **Private 5.31 MB**였다. "18 MB를 넘었다"는 사실만으로는 제품이 메모리를 낭비하는지, 재는 방법이 틀렸는지 알 수 없었다.
- **원인**:
  - **Working Set은 상주한 모든 페이지**다. 프로세스가 매핑한 실행 파일의 이미지 페이지와 시스템 DLL(`kernel32`, `ntdll`, `winsqlite3`, `winhttp` …)의 공유 페이지가 전부 들어간다. `+crt-static`(이슈 #6)은 그 이미지를 크게 만들었고, 그 페이지들은 **파일 기반이라 압박을 받으면 회수된다** — 페이지 파일을 쓰지도 않는다.
  - 작업 관리자의 "Private"(=`PrivateMemorySize64`, 커밋)는 **상주 여부와 무관한 약속된 메모리**다. 그래서 "Working Set 20 MB / Private 5 MB"는 모순이 아니라 서로 다른 질문의 답이다.
  - 세 번째 숫자가 빠져 있었다: **Working Set - Private**(성능 카운터). 이것만이 "상주했으면서 다른 프로세스의 것이 아닌" 몫, 즉 이미지·공유 페이지를 뺀 실제 상주량이다.
- **검증된 해결책**:
  - CI 러너(`windows-latest`)에서 `blackwall-svc --console`을 샌드박스에 띄우고 12초 유휴 뒤 5회 표본으로 세 숫자를 함께 잰다: `Get-Process`의 `WorkingSet64`(Working Set), `Get-Counter '\Process(blackwall-svc)\Working Set - Private'`(성능 카운터, 실패하면 n/a), `PrivateMemorySize64`(커밋). 결과는 `ci-artifacts/idle-memory-<stamp>.json`으로 남긴다.
  - **실측(2026-12-14, run 49308348255)**: 실행 파일 7.71 MB(디스크), Working Set **16.21 MB**, 그중 이미지·공유 **12.88 MB**, Working Set - Private **3.33 MB**, Private Bytes **5.30 MB**. 즉 VM이 "예산 초과"라고 부른 20 MB의 80 %는 제품이 상주시킨 자기 메모리가 아니다.
  - 예산을 **두 지표**로 나눈다: Private Bytes(서비스 10 / 트레이 5 / 합계 15 MB, 실측의 약 2배)와 Working Set(서비스 26 / 트레이 12 / 합계 38 MB, 실측의 약 1.3배 — 회수 가능한 이미지 페이지 몫). E2E는 여섯 검사를 모두 남기고, 각 detail에 두 숫자를 함께 찍는다.
  - **줄일 것을 찾았는가**: 찾지 못했다. Private Working Set 3.33 MB / 커밋 5.30 MB는 SQLite 페이지 캐시 상한 2 MB(`mmap_size=0`), ETW 버퍼, 감시 스레드 스택을 포함한 값이고, 상주 버퍼를 더 줄이면 기능(ETW·WFP·감시)을 빼야 한다. 늘어난 몫은 이미지이며, 그 이미지는 #6의 "VC++ 재배포 패키지 없이 뜨는 실행 파일"과 맞바꾼 값이다.
- **재발 방지 주의사항**: ① 메모리 예산을 세울 때 **어느 지표인지** 먼저 적어라 — 지표 없는 "18 MB"는 아무것도 판정하지 못한다. ② Working Set만 보는 검사는 "이미지를 키운 커밋"을 회귀로 오인한다. 반대로 Private만 보면 "거대한 이미지"를 놓친다. 둘 다 남겨라. ③ 성능 카운터는 로컬라이즈된 인스턴스 이름을 쓰므로 실패를 삼키지 말고 `n/a`로 보고하라. ④ 측정 시점의 기능 플래그를 함께 적어라(설치된 서비스와 `--console`은 같지 않다).

### [KH-173] `util:PermissionEx`는 DACL을 **교체**하지만 **보호**하지 않는다 — 상속을 끊는 것은 `PROTECTED_DACL`이고, 그 구현은 하나여야 한다

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `installer/BlackWall.wxs`(`HardenDataFolderAcl`), `crates/blackwall-svc/src/install_layout.rs`(`DATA_FOLDER_SDDL`·`harden_data_folders`·`DATA_FOLDER_SUBFOLDERS`), `crates/blackwall-svc/src/main.rs`(`--harden-data-acl`·서비스 기동), `scripts/vm-test/run-e2e.ps1`(`Get-DataFolderAclReport`)
- **상황 / 증상**: 이슈 #8 — MSI로 설치한 뒤 `%ProgramData%\BlackWall`과 그 다섯 하위 폴더의 DACL을 읽어 보니 `AreAccessRulesProtected = False`였고, `util:PermissionEx`가 넣은 세 항목 **옆에** 부모에서 상속된 `(A;CIID;DCLCRPCR;;;BU)`(Users가 파일·폴더 생성)와 `(A;OICIIOID;GA;;;CO)`(만든 사람이 그 파일의 모든 권한)가 그대로 있었다. 권한을 올리지 않은 토큰이 실제로 데이터 폴더에 파일을 만들었다.
- **원인**: `util:PermissionEx`는 지정한 계정의 항목을 **교체**할 뿐, DACL의 `SE_DACL_PROTECTED` 플래그를 세우지 않는다. 보호되지 않은 DACL에는 부모의 상속 가능 항목이 계속 도착한다 — 즉 "명시 항목을 썼다"와 "상속을 끊었다"는 다른 일이다. 주석이 후자를 했다고 적고 있었으니(그것도 틀린 방향으로) 문서만 읽어서는 알 수 없었다.
- **검증된 해결책**:
  - **SDDL 한 줄로 정책을 고정**: `O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)`. `D:PAI`의 `P`가 보호다. `0x1200a9`는 `Read+Traverse+ReadAttributes+ReadEA+ReadPermissions+Synchronize`(= `util:PermissionEx`가 만드는 마스크)를 숫자로 쓴 것이라, VM이 출력한 SDDL과 눈으로 대조할 수 있다.
  - **적용은 Rust에서**: `SetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL | PROTECTED_DACL | OWNER, …)`. 소유자도 함께 SYSTEM으로 되돌린다 — **객체의 소유자는 언제나 DACL을 다시 쓸 수 있으므로**, 표준 사용자가 설치 전에 `C:\ProgramData\BlackWall`을 만들어 두었다면 항목만 고쳐서는 부족하다. 관리자 토큰은 `SeRestorePrivilege`가 **비활성**이라 1314가 나므로 `AdjustTokenPrivileges`로 먼저 켠다.
  - **설치와 기동이 같은 함수를 부른다**: MSI는 `FileRef`+`ExeCommand` 타입 18, `Execute="deferred" Impersonate="no" Return="check"`, `InstallFiles` 뒤, 조건 `NOT REMOVE`로 `blackwall-svc --harden-data-acl`을 한 번 돌리고(제거 시에는 실행 파일이 이미 없을 수 있으니 제외), 서비스는 기동할 때마다 같은 함수를 다시 적용한다(구버전이 만든 폴더·미리 만들어진 폴더·손으로 고친 DACL의 자기 치유). 정책이 두 벌(icacls 문자열 + Rust)이 되지 않는다.
  - **검증은 텍스트가 아니라 실물**: CI 러너는 진짜 NTFS이므로 `install_layout::acl_tests`가 부모에 Users 생성 권한을 심고 자식 폴더를 만든 뒤(VM이 측정한 상태) 적용하고 DACL을 다시 읽어 `protected=yes`·상속 항목 0·Users 쓰기 0·SYSTEM 전체·소유자 SYSTEM을 확인한다. **변경 전에 만든 파일**도 함께 확인한다 — Windows는 바뀐 상속 항목을 기존 자식에게 전파하므로 `allowlist.json` 같은 기존 파일도 함께 닫힌다.
  - MSI 쪽은 `CustomAction`/`InstallExecuteSequence` 테이블을 읽어 확인한다(타입 3090 = 18|1024|2048|64, 시퀀스 4001, 조건 `NOT REMOVE`). 소스만 검사하면 `wix build`가 떨어뜨린 액션을 놓친다.
- **재발 방지 주의사항**: ① "ACL을 썼다"와 "상속을 끊었다"를 같은 말로 쓰지 마라. ② 소유자를 빼먹으면 항목이 옳아도 그 폴더는 소유자의 것이다. ③ 권한 상승이 필요한 단계는 지연(deferred)·비임퍼소네이션으로 실행하고 실패를 `check`로 올려라 — 표준 사용자가 쓸 수 있는 데이터 폴더는 경고가 아니라 설치 실패다. ④ 자기 치유를 넣어라: 설치 시점에만 맞는 ACL은 다음 버전·다음 사용자·손으로 고친 뒤에 조용히 틀려진다. ⑤ Windows PowerShell의 `Get-Acl`로 읽은 `AreAccessRulesProtected`가 유일한 "상속이 끊겼다" 증거다(SDDL의 `AI`/`ID` 플래그와 함께 보라).

### [KH-174] Windows PowerShell 5.1은 1요소 배열을 풀어 버린다 — `return ,$arr`와 호출부 `@()`를 함께 써라 (그리고 5.1 자식에게 PS7의 `PSModulePath`를 물려주지 마라)

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `scripts/vm-test/run-e2e.ps1`(`Get-BlackWallProducts`), `scripts/vm-test/Test-RunE2eHelpers.ps1`, `scripts/ci-smoke-windows.ps1`(5.1/pwsh 두 번 실행)
- **상황 / 증상**: 이슈 #8 — VM의 Windows PowerShell 5.1.26100에서 프로그램 추가/제거 항목은 정확히 1개였는데 `Get-BlackWallProducts`의 반환값 `.Count`가 `$null`이어서 "Add/Remove Programs entry present"가 실패했다. 같은 스크립트가 CI(pwsh 7)에서는 초록이었다.
- **원인**:
  - 5.1은 함수의 출력 파이프라인을 **열거**하므로 1요소 배열이 스칼라(psobject)로 풀린다. 그 psobject에는 `Count` 속성이 없어 `.Count`가 `$null`이 된다(PS 7은 스칼라에도 `Count`=1을 준다 — 그래서 CI가 구조적으로 볼 수 없었다).
  - 두 번째 함정은 **환경**이다: CI가 5.1 검사를 위해 `powershell.exe`를 띄우면 자식이 부모(pwsh 7)의 `PSModulePath`를 물려받고, 5.1은 PS7의 .NET Core 모듈 복사본(`Microsoft.PowerShell.Security`)을 찾아 **로드하지 못한다**. 첫 실행에서 `Set-Acl`/`Get-Acl`이 이것 때문에 실패했고, 그 실패는 제품 결함이 아니라 실행 환경 결함이었다.
- **검증된 해결책**:
  - 함수는 `return ,$found`로 **배열 자체**를 돌려주고, 호출부도 `@(Get-BlackWallProducts)`로 감싼다. 둘을 함께 두면 한쪽을 나중에 지워도 다른 쪽이 버틴다. 0건일 때는 `@($null).Count = 0`이 답이므로 호출부 `@()`가 반드시 필요하다.
  - **2026-12-16 정정(이슈 #11)**: 위 문장의 **"둘을 함께"는 틀렸다**. `return ,$arr`가 낸 배열 하나를 호출부 `@()`가 **원소 하나로 감싸므로** `@(,array).Count`는 0건에서도 2건에서도 **1**이다. 그래서 VM은 빈 ARP를 `entries=1`로 FAIL했고 "major upgrade leaves exactly one product entry"는 항상 PASS였다(pwsh 7.5 실측: 옛 모양 `1/1/1`, 새 모양 `0/1/2`). **한쪽만 고른다** — 함수는 `return $found`처럼 그대로 돌려주고 모든 호출부가 `@(...)`로 정규화한다. 이 짝을 헬퍼 시험이 스크립트가 **실제로 쓰는 호출 모양**으로 0·1·2건을 세어 고정한다 → `KH-180`.
  - 헬퍼는 `-Roots`를 받아 테스트가 HKCU의 임시 키를 씨앗으로 쓸 수 있게 한다(실기 HKLM을 읽지 않고도 0/1/2건을 모두 재현).
  - 5.1 자식은 `[Environment]::GetEnvironmentVariable("PSModulePath","Machine")` 값으로 실행하고, 끝나면 부모 값을 복원한다(`Start-Process` 직전에 `$env:PSModulePath`를 바꾸고 `finally`에서 되돌린다 — `-Command` 문자열 인용 문제를 피하는 가장 단순한 방법).
  - 테스트를 **두 호스트에서 모두** 돌린다: `powershell.exe`(5.1)와 pwsh 7. 한쪽만 통과하면 고친 것이 아니다. 실측: 5.1 → `checks=32 pass=32`, pwsh 7.6.10 → `checks=32 pass=32`. 1요소 케이스는 5.1에서 `count=1 type=Object[]`로 확인된다.
- **재발 방지 주의사항**: ① 함수가 "목록"을 돌려주면 호출부에서만 `@()`로 정규화하라(`return ,$list`를 **덧붙이면 0건과 2건이 1건이 된다** — 2026-12-16 정정, `KH-180`). ② VM에서만 도는 스크립트의 결함은 CI가 **구조적으로** 볼 수 없다 — 그래서 그 스크립트의 헬퍼를 CI가 추출해 두 호스트에서 실행해야 한다. ③ 5.1을 자식으로 띄울 때는 `PSModulePath`를 기계 값으로 되돌려라. ④ `.Count`가 `$null`인지 0인지로 분기하지 말고 `@(...)`로 정규화하라.

### [KH-175] ETW 소비자를 강제 종료하면 커널 세션이 남는다 — `--max-seconds`로 스스로 끝내게 하라

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `scripts/ci-smoke-windows.ps1`(`Invoke-IdleMemoryProbe`), `crates/blackwall-svc/src/etw.rs`, `crates/blackwall-svc/src/shutdown.rs`
- **상황 / 증상**: 이슈 #7 요청 4의 메모리 측정을 위해 CI 스모크에 "유휴 서비스를 띄워 12초 재고 `Stop-Process -Force`로 정리"하는 단계를 넣었더니, 그 뒤에 도는 스모크의 ETW 검사 두 개가 실패했다(`kernel ETW session started (Kernel-Process + Kernel-File)`, `ETW reported a canary write with the exact kernel pid`). 제품 코드는 바뀌지 않았는데도.
- **원인**: ETW 세션은 프로세스가 `CloseTrace`(또는 정상 종료 시 정리)로 닫아야 사라지고, 강제 종료는 그 정리를 건너뛴다. `StartTraceW`는 같은 이름의 세션이 남아 있으면 `ERROR_ALREADY_EXISTS`로 실패한다. 즉 **측정 도구가 다음 검사를 오염시켰다** — 제품 결함이 아니라 하네스 결함이다.
- **검증된 해결책**:
  - 서비스는 이미 `--max-seconds`로 **정상 종료**한다(종료 시퀀스가 ETW 세션을 닫고, WFP 필터를 정리하고, 동결한 프로세스를 재개한다). 측정 예산을 `유휴 + 표본 + 여유`로 주고, 표본이 끝나면 **스스로 끝날 때까지 기다린다**. 강제 종료는 예산을 넘겼을 때만, 그리고 그 사실을 WARN/FAIL로 남긴다(다음 검사가 왜 실패했는지 로그가 말하게).
  - 종료 코드 0을 함께 단언한다 — `--max-seconds` 경로가 깨지면 측정 자체가 무효다.
- **재발 방지 주의사항**: ① 커널 자원(ETW 세션·WFP 필터·드라이버 포트)을 잡는 프로세스는 **정상 종료 경로로** 정리하라. ② 측정·진단 도구도 테스트 환경의 일부다 — 도구가 만든 부작용은 다음 검사의 실패로 나타나고, 원인을 찾는 데 가장 오래 걸린다. ③ 강제 종료가 필요하면 그 직후 같은 자원을 쓰는 검사를 의심하라.

### [KH-176] 자식 프로세스의 준비는 시간이 아니라 **조건**으로 기다려라 — 고정 `Start-Sleep`은 러너가 느린 날 거짓 실패를 만든다

- **작성일**: 2026-12-14
- **관련 크레이트/파일**: `scripts/ci-smoke-windows.ps1`(파이프 사칭 검사, 잠금 폴더 검사)
- **상황 / 증상**: 두 번의 main 실행이 서로 다른 곳에서 빨간불이었다. ① `watch_lost`를 본 직후 같은 로그 스냅샷에서 `watch_rearm_failed`를 찾아 `lost_logged=True rearm_failed_logged=False`로 실패 ② `powershell.exe` 사칭 서버를 띄우고 `Start-Sleep -Seconds 3` 뒤 프로브했더니 `pipe unavailable … (0x80070002) (after 12 attempts)`로 연결 0건 — 뒤따르는 파이프 관련 10건이 모두 "빈 레인"을 재었다.
- **원인**: 둘 다 **두 사건 사이의 시간**을 상수로 가정했다. 감시자는 손실을 먼저 적고 재시도 간격(0.25초에서 5초까지) 뒤에 다시 연다. `powershell.exe -File`의 기동 시간은 러너의 부하·백신·콜드 스타트에 따라 3초를 넘는다. 같은 코드가 어떤 실행에서는 통과하고 어떤 실행에서는 실패하는, 전형적인 경쟁 조건이다.
- **검증된 해결책**:
  - **준비 신호를 직접 기다린다**: 사칭 서버는 루프 첫 줄에서 파이프를 만들고 클라이언트가 붙을 때까지 들고 있으므로, `\\.\pipe\BlackWallIPCControl` 이름이 존재하는 것이 곧 "준비됨"이다. `Test-Path`를 250 ms 간격으로 최대 45초 폴링하고, 프로세스가 죽으면 즉시 빠져나온다. 준비 실패는 그 자체로 한 줄의 실패다(다음 검사들이 엉뚱한 것을 재지 않게).
  - **사건을 기다릴 때도 조건으로**: 로그의 두 줄은 순서가 있고 간격이 있다. 첫 줄을 본 스냅샷에서 두 번째 줄을 찾지 말고, 두 번째 줄이 나타날 때까지(또는 상한까지) 다시 읽는다. 상한은 그 사건의 **내부** 최대 지연(재시도 상한 5초)보다 넉넉히 크게 잡는다.
  - 상한을 넘겼을 때는 **무엇을 기다렸는지**를 문장으로 남긴다(`the impostor holds the control lane name before the probe runs`).
- **재발 방지 주의사항**: ① 자식 프로세스·로그 줄·파일·파이프를 기다릴 때 `Start-Sleep <상수>`를 쓰지 마라 — 대신 그 대상이 만들어 내는 **관찰 가능한 신호**를 폴링하라. ② 신호가 없는 대상이면 상한을 그 대상의 내부 지연에서 계산해라(추측 금지). ③ 준비 대기를 생략하면 실패가 **엉뚱한 검사**에서 나타난다 — 원인을 찾는 데 가장 오래 걸리는 형태다. ④ 두 번의 실행에서 다른 곳이 터지면 제품이 아니라 하네스의 시간 가정을 먼저 의심하라.

### [KH-177] best-effort 락은 락이 아니다 — 배타성은 커널에게 맡기고, 재읽기 검증으로 상호배제를 대신하지 마라

- **작성일**: 2026-12-15
- **관련 크레이트/파일**: `crates/blackwall-core/src/atomic.rs`(`FileLock`, `DirLock` 대체), `crates/blackwall-svc/src/allowlist.rs`(`persist`·`PERSIST_ATTEMPTS`·`serialise_file`), 테스트 `writers_that_overlap_keep_every_decision`·`a_storm_of_overlapping_writers_loses_no_decision`
- **상황 / 증상**: `allowlist.json`의 read-merge-write가 겹칠 때 결정 하나가 사라졌다. Windows 러너에서 2026-12-14에 두 번 재현(`writers_that_overlap_keep_every_decision`, 6스레드 중 `app4.exe` 유실)됐고, 리눅스에서는 같은 코드가 1218 테스트 내내 통과했다. 재실행하면 초록이 되는, 전형적인 간헐 실패다.
- **원인**:
  - **락이 조언이었다**: wave 17의 `DirLock`은 디렉터리 존재가 곧 잠금이었지만, 1.5초 예산 안에 못 잡으면 **그냥 쓰도록** 되어 있었다("사용자가 방금 내린 결정을 다른 프로세스가 느리다는 이유로 버리지 않는다"). 즉 배타성이 *정상 경로에서만* 성립했다.
  - **인수 규칙이 살아 있는 보유자를 이겼다**: 잠금 디렉터리의 mtime이 5초보다 오래되면 인수했는데, Windows 타이머 틱·느린 볼륨·백신 스캔이 겹치면 살아 있는 writer의 임계 구역이 5초를 넘길 수 있다. 그 순간 두 writer가 동시에 "내가 잡았다"고 믿는다.
  - **스탬프가 틱에 묶였다**: 변경 감지를 `(len, mtime)`으로 했으므로 같은 크기 본문 두 개가 같은 틱에 쓰이면 두 파일이 **구분되지 않는다**. 그래서 "내가 읽은 뒤 바뀌었나"라는 재확인이 거짓으로 통과했다.
- **검증된 해결책**:
  - **커널의 배타 락으로 교체**: `std::fs::File::try_lock`(Rust 1.89+, 유닉스 `flock`, 윈도우 `LockFileEx`)을 `<target>.lock` 파일에 잡는다. 프로세스가 어떻게 끝나든 OS가 풀어 주므로 **staleness 규칙이 필요 없고**, 두 번째 writer는 실제로 기다린다. `flock`은 *open file description*에 붙으므로 같은 프로세스의 다른 핸들끼리도 충돌한다(같은 이유로 POSIX 레코드 락 `fcntl`은 쓰면 안 된다 — 그건 프로세스 단위라 같은 프로세스 안에서 충돌하지 않는다). `#![forbid(unsafe_code)]`와 무의존성을 유지하려면 표준 라이브러리 구현을 쓰는 것이 가장 좋다.
  - **예산은 남긴다**: 보호가 멈추면 안 되므로 획득은 `budget`까지만 기다리고 실패를 `Ok(None)`으로 알린다. 대신 그 경로에는 ① rename 전 **바이트 비교**, ② write 후 **재읽기 검증**을 두고, 시도 횟수를 3→5로 늘렸다(시도마다 락을 다시 잡는다).
  - **재읽기 검증이 상호배제를 대신하지 못한다는 것을 실측했다**: 락을 강제로 실패시킨 상태에서 8 writer × 6 결정을 돌리면 두 가드가 모두 있어도 유실이 발생한다. 다른 writer가 **우리 재읽기 뒤에** 자기 본문을 rename하면, 그 뒤에 읽어서는 존재를 알 수 없기 때문이다. 즉 "결정이 절대 유실되지 않는다"는 주장의 근거는 락(상호배제)뿐이고, 가드는 락을 못 잡은 예외 경로의 창을 줄이는 장치다. 이 구분을 코드 주석에 문장으로 남겼다.
  - **락 파일은 데이터 폴더에 남는다**: `<data>\allowlist.json.lock`(0바이트)이 허용 목록 옆에 생긴다. 지우지 않는 것이 규칙이다(지우면 다음 opener와 경쟁한다). 보존 기간 정리(`retention`)는 격리·백업 폴더만 보므로 이 파일을 건드리지 않는다.
  - **적대적 보유자에 대한 상한**: 데이터 폴더 ACL이 Users 읽기 전용이라 표준 사용자 프로세스도 락 파일을 열 수 있다. 그래도 지연 상한은 예산(1.5초)이고 그 뒤에는 가드로 **진행**하므로, 최악은 "결정 기록이 1.5초 늦다"이지 "기록되지 않는다"가 아니다. 보유자의 신원을 확인하는 일은 락의 일이 아니다 — 그건 IPC 레인에서 이미 하고 있다(KH-132).
  - **스트레스 테스트를 결정적으로**: 각 writer가 *매 write마다* store를 새로 load해서(항상 stale base) 남의 rename과 교차하게 만들고, 8×6=48개 결정이 전부 남고 중복이 없으며 `.tmp` 잔여물이 없는지 한 번에 본다. 예전 코드는 이 테스트에서 결정적으로 실패하고, 새 코드에서는 결정적으로 통과한다.
- **재발 방지 주의사항**: ① "락"이라 부르려면 **실패했을 때 쓰지 않는** 락이어야 한다 — 실패 시 진행하는 락은 최적화일 뿐이다. ② 변경 감지를 `(len, mtime)`으로 하지 마라(같은 틱·같은 크기를 구분 못 한다). 본문 비교는 싸다. ③ 재읽기 검증은 **그 시점까지**를 증명할 뿐 다음 writer를 막지 못한다 — CAS가 없는 파일 시스템에서 유실 방지의 유일한 근거는 상호배제다. ④ 락 파일은 남겨라(지우면 다음 opener와 경쟁한다). ⑤ 예전 디렉터리 락이 남긴 `<file>.lock` 디렉터리는 "보유된 락"이 아니므로 지우고 진행해야 업그레이드가 파일을 막지 않는다.

### [KH-178] 테스트는 자기가 시작하지 않은 프로세스를 죽이지 않는다 — 픽스처 PID에 `TerminateProcess`를 부르면 CI 스텝이 통째로 죽는다

- **작성일**: 2026-12-15
- **관련 크레이트/파일**: `crates/blackwall-sim/src/watchdog_scenario.rs`(`run_with_killer`, `run`, `terminate`), 테스트 `the_report_is_on_disk_before_anything_is_killed`·`a_kill_that_fails_is_reported_and_leaves_the_report_in_place`, `crates/blackwall-sim/src/scenario.rs`(테스트 정리 `cleanup`)
- **상황 / 증상**: `cargo test --workspace`가 `blackwall-sim` 테스트 바이너리에서 **`test result` 줄 없이 exit 1**로 끝났다(2026-12-14, Run 49230376324 1회차, 재실행은 PASS). 28개 중 25개만 `ok`가 찍혔고, 남은 3개(`run_attack` 테스트 2개 + `the_report_is_written_before_the_kill_is_attempted`)가 진행 중인 시점에 프로세스가 사라졌다. 실패한 테스트 이름도, 패닉 문장도, `error: test failed` 줄도 없었다. 처음에는 백신 휴리스틱(고엔트로피 페이로드·모조 키 스케줄)으로 의심했지만 아니었다.
- **원인**: 그 테스트가 픽스처의 PID(4321)에 **실제 Win32 `TerminateProcess`**를 호출했다. 러너에서 4321은 살아 있는 남의 프로세스(스텝의 PowerShell 호스트일 수 있다)이고, 그것을 죽이면 **스텝이 exit 1로 끊긴다** — libtest의 출력 버퍼는 아직 끝나지 않은 테스트와 함께 사라지므로 "전부 ok였는데 결과 줄이 없다"는 모양이 된다. `cargo test`는 자기 자식이 죽은 걸 보고하지 못한 채 상위가 먼저 죽는다.
- **검증된 해결책**:
  - **죽이는 함수를 주입**한다: `run_with_killer(registry, report_dir, now_ms, out, &kill)`가 본체이고 `run(...)`은 `&terminate`를 넘긴다. 테스트는 기록기 클로저를 넘겨 **아무 프로세스도 건드리지 않고** 순서를 검증한다 — 클로저가 호출되는 *그 시점에* 보고서 디렉터리를 읽어 "이미 1건이 있고, 그 보고서가 지금 죽이려는 PID를 지목한다"를 단언한다(사후 검사보다 엄격하다).
  - 실패 경로도 테스트한다: kill이 오류를 돌려주면 그 이유가 반환되고 **보고서는 디스크에 남는다**(서비스는 디코이가 사라진 순간 그 보고서를 읽는다).
  - **테스트가 만든 자원은 테스트가 닫는다**: 시나리오 테스트는 디코이 핸들을 쥔 채 `remove_dir_all`을 불렀고, Windows는 열린 파일을 지우지 못하므로 매 실행마다 `%TEMP%`에 12 KiB 고엔트로피 파일과 `.locked` 컨테이너가 남았다(다음 실행의 스캐너가 주울 쓰레기). 핸들을 먼저 비우고 지운다.
- **재발 방지 주의사항**: ① PID는 **소유권 증명이 아니다** — 테스트 픽스처의 PID로 프로세스 API를 부르지 마라. 부를 수밖에 없다면 함수를 주입해 테스트가 기록만 하게 하라. ② "테스트 결과 줄이 없이 exit 1"은 제품 실패가 아니라 **프로세스 수준 중단**의 신호다(외부 kill·abort). 그때는 출력이 잘린 지점에서 *진행 중이던 테스트*를 지목하라 — 마지막 `ok` 다음의 것이 범인이다. ③ 남의 PID를 만질 수 있는 테스트는 CI에서 간헐적으로만 터지고 원인 추적에 가장 오래 걸린다. ④ Windows에서 열린 파일은 지워지지 않는다 — 온도 폴더를 쓰는 테스트는 핸들 먼저 닫고 지워라.

### [KH-179] 같은 이름의 ETW 세션은 프로세스보다 오래 산다 — `AlreadyExist`면 멈추고 **한 번만** 다시 시작하되, 판정이 사유를 읽게 하라

- **작성일**: 2026-12-16
- **관련 크레이트/파일**: `crates/blackwall-svc/src/etw.rs`(`start_recovering_stale`·`StartFailure`·`KernelEtwSession`), `crates/blackwall-svc/src/main.rs`(`etw_started`의 `took_over_stale=true`), `scripts/vm-test/run-e2e.ps1`(ETW 판정·`etw_` 줄 출력), `scripts/ci-smoke-windows.ps1`(logman으로 같은 이름을 미리 점유), `crates/blackwall-svc/src/logging.rs`(`format_line` 주석)
- **상황 / 증상**: VM 재시험(main `7fee116`, 이슈 #11)에서 `checks=97 pass=95`로 **`FAIL [runtime] kernel ETW session started - msg=etw_started (Kernel-Process + Kernel-File)`**가 났다. FAIL 줄에 **사유가 없었고**(스크립트 기본 문구가 그대로 찍혔다), 같은 커밋의 CI 스모크는 초록이었다. 제품 입장에서는 커널 텔레미터(정확한 PID 귀속)가 그 실행 내내 꺼져 있었다는 뜻이다.
- **원인 두 겹**:
  1. **세션은 프로세스보다 오래 산다**: ETW 세션은 소비자가 `CloseTrace`(정상 종료)로 닫아야 사라지고, 강제 종료는 그 정리를 건너뛴다. `run-e2e.ps1`은 MSI로 설치된 서비스를 `Stop-Service`로 멈추고 800 ms 뒤 콘솔 서비스를 띄우는데, 그 사이에 세션이 남아 `StartTraceW`가 `ERROR_ALREADY_EXISTS`를 돌려줬다. `etw.rs`의 주석은 "a stale session with the same name is stopped at start-up"이라고 적혀 있었지만 **그 코드가 없었다** — 저장소 어디에서도 `stop_trace_by_name`을 부르지 않았다. 즉 강제 종료된 서비스는 재부팅 전까지 ETW 없이 돈다.
  2. **판정이 사유를 못 읽었다**: `etw.rs`는 오류를 `format!("{err:?}")`로 넘기므로 사유가 `EtwNativeError(AlreadyExist)`처럼 **공백 없이** 찍히고, `logging.rs`의 `format_line`은 공백·`=`가 없는 값에 **따옴표를 붙이지 않는다**. 두 스크립트의 정규식은 `detail="..."`(따옴표 있는 모양)만 찾았으므로 정확히 *공백 없는 사유*를 놓쳤다 — 그래서 VM 보고서에는 "FAIL"만 남고 왜인지는 남지 않았다(`KH-170`의 반대 방향 함정).
- **검증된 해결책**:
  - **복구 규칙을 순수 함수로**: `start_recovering_stale(start, stop)`가 ① 첫 시도가 `Ok`면 그대로 ② `AlreadyExists`면 `stop_trace_by_name(TRACE_NAME)` ③ 그래도 `AlreadyExists`면 "이름이 살아남았다, 재부팅이 필요하다"는 **문장**으로 보고 ④ 그 밖의 오류는 **그대로** 돌려준다(부작용 없음). 남의 트레이스를 멈추는 일은 실제 부작용이므로 조건을 좁게 잡았다: 오직 `AlreadyExists`에서, 오직 한 번, 이름은 우리 것(`BlackWall-KernelTelemetry`)뿐이다.
  - **`ferrisetw` 1.2.0의 타입으로 판별**: `TraceError::EtwNativeError(EvntraceNativeError::AlreadyExist)`가 정확히 `ERROR_ALREADY_EXISTS`다(`stop_trace_by_name(&str) -> TraceResult<()>`도 이 크레이트에 있다). 문자열 비교로 판별하면 크레이트가 문구를 바꿀 때 조용히 깨진다.
  - **stop 뒤 50 ms**: `ControlTrace(STOP)`은 버퍼를 플러시하고 돌아오지만 이름 해제는 ETW 워커가 마무리한다. 같은 마이크로초에 다시 시작하면 여전히 `ALREADY_EXISTS`가 올 수 있어 한 번의 재시도 앞에 스케줄러 한 틱을 둔다.
  - **로그가 인수를 말하게**: 인수했으면 `etw_started` 줄에 `took_over_stale=true`가 붙는다. 이 줄은 "이전 소비자가 정상 종료하지 않았다"는 뜻이고, VM 재측정에서 바로 읽을 수 있는 증거다.
  - **판정이 양쪽 모양을 읽게**: `'detail=(?:"(?<quoted>[^"]*)"|(?<bare>[^\s"]+))'`. FAIL이면 `svc.log`의 **모든 `etw_` 줄**을 보고서에 찍는다(꼬리 40줄이 아니라).
  - **CI가 실제 API로 검증**: `ci-smoke-windows.ps1`이 서비스를 띄우기 **전에** `logman create trace BlackWall-KernelTelemetry -ets`로 같은 이름을 점유하고, 서비스가 인수해 `etw_started … took_over_stale=true`를 남기는지 단언한다(`logman`이 없거나 점유에 실패하면 WARN으로 남기고 그 사실을 요약에 적는다 — 조용히 통과하지 않는다). 정리는 `finally`에서 `logman stop`.
  - **단위 테스트 5건**(리눅스에서 실행): 성공 시 아무것도 멈추지 않음 · `AlreadyExists`→stop→재시도 1회 · 다른 오류는 원문 그대로 반환하고 stop 없음 · stop 실패는 `stale session could not be stopped: …` · 두 번째도 `AlreadyExists`면 "survived the stop / reboot"로 끝나고 **루프를 돌지 않는다**.
- **재발 방지 주의사항**: ① 커널 자원(ETW 세션·포트·콜백)을 잡는 프로세스는 **정상 종료**가 1차 방어고(KH-175), 인수는 2차다 — 둘 다 있어야 한다. ② "같은 이름이면 실패"하는 API를 다룰 때, 그 실패가 **기능이 조용히 사라지는** 형태인지 먼저 확인하라(여기서는 탐지의 정확도가 떨어졌고 로그 한 줄만 남았다). ③ 실패를 `{:?}`로 로그에 넘기면 그 문구가 **공백을 포함하는지**까지 보고, 소비하는 정규식을 같은 커밋에서 맞춰라. ④ 판정 스크립트는 FAIL일 때 **원본 줄**을 남겨라 — 판정 문구만 남기면 다음 실행도 추측한다.

### [KH-180] PowerShell 목록 반환은 **한 모양만** — `@()`로 정규화하고 `return ,$arr`를 겹치지 마라

- **작성일**: 2026-12-16
- **관련 크레이트/파일**: `scripts/vm-test/run-e2e.ps1`(`Get-BlackWallProducts`와 호출부 4곳, `ARP entry removed` 판정), `scripts/vm-test/Test-RunE2eHelpers.ps1`
- **상황 / 증상**: 이슈 #11 — 제거는 실제로 성공했는데(`msiexec` exit 0, 서비스·파일·Run 항목·`HKLM\SOFTWARE\BlackWall` 모두 사라짐) **`FAIL [uninstall] ARP entry removed - entries=1`**이 났다. 같은 검사가 이전 커밋(`8428f71`)에서는 `entries=0`으로 PASS였다.
- **원인**: 이슈 #8의 수정이 `Get-BlackWallProducts`를 `return ,$found`로 바꾸면서 호출부의 `@(...)`를 **그대로 두었다**. 두 장치는 각각 옳지만 겹치면 `@(,array)`가 되어 **배열 하나를 원소 하나로 가진 배열**이 된다 → 0건에서도 2건에서도 `.Count`가 1. 그래서 "ARP entry removed"(0이어야 PASS)는 실제로는 항상 FAIL이고, 반대로 "major upgrade leaves exactly one product entry"는 **항상 PASS**였다(2건이어도 1로 세어지므로). 5.1 전용 문제가 아니다 — pwsh 7.5에서 같은 모양을 재 보면 `1/1/1`이다(옛 모양), 새 모양(`return $found` + 호출부 `@()`)은 `0/1/2`.
- **검증된 해결책**:
  - **함수는 그대로 돌려주고 호출부가 정규화한다**: `return $found` + 모든 호출부 `@(Get-BlackWallProducts)`. `@()`는 "한 겹 더 감싸기"가 아니라 "목록으로 정규화"이므로, **한 곳(호출부)에서만** 한다. `return ,$found`는 지운다 — 5.1 언롤링은 호출부 `@()`가 이미 막는다.
  - **시험이 스크립트와 같은 모양을 재게**: 헬퍼 시험이 `@(Get-BlackWallProducts -Roots …)`로 0·1·2건을 세고(각각 0/1/2), 1건일 때 `$single[0].DisplayName`이 **제품 객체**인지(배열이 아닌지) 확인한다. 예전 시험은 `$empty = Get-BlackWallProducts`처럼 **스크립트가 쓰지 않는 모양**으로 재서 이 결함을 통과시켰다.
  - **모양 자체를 고정**: `return ,$found`가 없다는 것, 네 호출부가 모두 `@(...)`라는 것, 그리고 `^\s*\$[A-Za-z]+\s*=\s*Get-BlackWallProducts`(감싸지 않은 대입)가 **0건**이라는 것을 정규식으로 단언한다.
  - **FAIL이면 이름을 찍는다**: `ARP entry removed`가 실패하면 남은 항목의 `key`(=Uninstall 키 이름)·`DisplayName`·버전·`UninstallString`을 보고서에 남긴다 — 다음 VM 실행이 "개수"가 아니라 "무엇"을 본다.
- **재발 방지 주의사항**: ① 같은 일을 하는 방어를 **두 겹으로 겹치지 마라**(`@()`와 `return ,`은 대체가 아니라 **중첩**이다). ② "항상 참인 검사"를 의심하라 — `-eq 1`이 늘 참이면 major upgrade 같은 조건도 늘 초록이다(테스트가 실제로 FAIL할 수 있는지 먼저 확인). ③ 헬퍼 시험은 **프로덕션 코드가 쓰는 호출 모양 그대로** 재야 한다(다른 모양으로 재면 회귀를 못 잡는다 — KH-174의 교훈이 여기서 재확인됐다). ④ 5.1 언롤링 같은 호스트 차이는 `@()` 하나로 닫고, 호스트별 분기를 만들지 마라.

### [KH-181] 없는 매크로 이름의 `#ifndef` 폴백은 0이 되어 기능을 조용히 끈다 — WDK 상수는 이름을 확인하고, 폴백은 문서 값으로

- **작성일**: 2026-12-16
- **관련 크레이트/파일**: `driver/blackwall_flt/blackwall_selfprotect.c`(`BwSelfProtectStart`의 `registration.Version`), `crates/blackwall-svc/src/flt_port.rs`(`self_protect_status` 표시), `scripts/vm-test/driver-verify.ps1`
- **상황 / 증상**: 이슈 #12 — VM에서 `self_protected=false thread_protected=false self_protect_status=0xC000000D (STATUS_INVALID_PARAMETER)`이었고, 관리자 `taskkill /F`가 서비스를 그대로 죽였다. 드라이버 로드·고도 부착·프리 라이트 차단은 모두 PASS였다(즉 커널 이미지는 정상, **등록 호출만** 거절됐다).
- **원인**: `OB_CALLBACK_REGISTRATION.Version`에 `ObCallbackRegistrationVersion`이라는 **존재하지 않는 이름**을 쓰고 `#ifndef`로 0을 폴백하고 있었다. `wdm.h`의 실제 상수는 `OB_FLT_REGISTRATION_VERSION`(= `_0100`, `0x0100`)이고, Microsoft Learn의 구조체 문서도 "Drivers should specify OB_FLT_REGISTRATION_VERSION"이라고 적으며 WDK `general/obcallback` 샘플도 그렇게 쓴다. 0은 지원 값이 아니므로 `ObRegisterCallbacks`가 `STATUS_INVALID_PARAMETER`로 거절했고, 코드는 그 실패를 **삼켜** 파일 필터만으로 계속 돌았다(자기 보호만 조용히 없는 상태).
- **검증된 해결책**:
  - `registration.Version = OB_FLT_REGISTRATION_VERSION;`로 바꾸고, 없는 이름의 폴백을 지운다.
  - **폴백을 남겨야 한다면 문서 값으로, 그리고 0을 컴파일 시간에 막는다**: `#ifndef OB_FLT_REGISTRATION_VERSION / #define … 0x0100 / #endif` + `C_ASSERT(OB_FLT_REGISTRATION_VERSION != 0);`. 이렇게 하면 헤더가 이름을 옮겨도 기능이 **조용히 꺼지지 않는다**.
  - **값을 로그로 노출**: 등록 직전에 `BW_TRACE(… "self-protection registration version 0x%04X altitude %wZ", registration.Version, &altitude)`. CI 컴파일은 이 값이 옳다는 것을 증명하지 못하므로, VM의 `self_protect_status`(KH-171)와 함께 **실제 값**이 보여야 한다.
  - **완료 표기는 VM 뒤에**: CI는 커널 콜백을 실행하지 못한다. `docs/PROGRESS.md`는 `ObRegisterCallbacks` 런타임 성공을 `[PENDING_WINDOWS_HOST_VERIFY]`로 남긴다(빌드 통과 ≠ 등록 성공).
- **재발 방지 주의사항**: ① `#ifndef` 폴백을 쓸 때 **이름이 실제로 있는지** 문서/헤더로 확인하라 — 추측한 이름은 폴백이 늘 적용되어 "컴파일은 되는데 동작이 다른" 상태를 만든다. ② 폴백 값은 **문서가 말하는 값**이어야 하고, 무효 값(0)이면 `C_ASSERT`로 막아라. ③ 실패를 삼키는 커널 코드는 그 실패를 **유저모드로 올려라**(KH-171의 ACK `SelfProtectStatus`) — 이번에 원인을 10분 만에 특정한 것은 그 필드 덕분이다. ④ 커널 구조체/상수의 정확성은 Tier 2(드라이버 컴파일)와 Tier 3(VM 실행)만 답한다.

---

### [KH-182] WiX 확장은 버전 없이 추가하지 마라 — 툴셋과 같은 버전으로 고정해야 WIX6101/WIX0144를 피한다

- **작성일**: 2026-12-16
- **관련 크레이트/파일**: `installer/build-msi.ps1`, `.github/workflows/windows-ci.yml`, `scripts/ci-smoke-windows.ps1`
- **태그**: `#tooling` `#vm-test`
- **상황 / 증상**: `v0.1.0` 태그의 첫 릴리즈 실행(49753219848)이 "Build the MSI" 단계에서 실패했다. 로그에는 `warning WIX6101 ... WixToolset.Util.wixext/7.0.1 is compatible with WiX v5` 뒤에 `error WIX0144`가 찍혔고, 매니페스트·서명·게시 단계는 건너뛰어져 릴리즈가 만들어지지 않았다. `installer/build-msi.ps1`을 직접 실행하는 CI 단계는 없었고, 같은 러너에서 스모크 스크립트(`scripts/ci-smoke-windows.ps1`)는 통과하고 있었다.
- **원인**: `installer/build-msi.ps1`이 util 확장을 버전 없이 `wix extension add -g WixToolset.Util.wixext`로 추가해서 최신 메이저 7.0.1이 캐시에 받아졌고, 러너에 설치된 WiX 5.0.2가 이를 읽지 못했다(`wix build`가 확장을 불러오지 못해 WIX0144). 스모크 스크립트는 `WixToolset.Util.wixext/5.0.2`처럼 버전을 붙여 추가하고 있어서 통과했다. 버전 없이 추가하면 툴셋을 올리지 않은 사이 새 메이저가 들어오는 날 빌드가 깨진다.
- **검증된 해결책**:
  - `wix --version` 출력(`5.0.2+aa65968c`)에서 `+` 앞부분을 툴셋 버전으로 읽고, `wix extension add -g WixToolset.Util.wixext/<버전>`(예: `WixToolset.Util.wixext/5.0.2`)으로 추가한다. 캐시에 이미 있는지 보는 `wix extension list -g` 검사도 확장 ID와 그 버전을 함께 매칭하고, `wix`가 없을 때의 안내 문구도 버전 붙은 명령으로 적는다.
  - 릴리즈 워크플로가 쓰는 스크립트는 CI가 **같은 명령**으로 먼저 돌린다: Windows CI의 스모크 앞에 `dotnet tool install --global wix --version 5.*` → `./installer/build-msi.ps1 -Configuration Release -ProductVersion '0.1.0.0'` 단계를 두고, MSI가 없으면 실패시킨다(PR #14, 실행 49756249442). 이 실행에서 `[msi] adding extension WixToolset.Util.wixext/5.0.2`와 `BlackWall-Setup-x64.msi` 4,730,880바이트 생성(MSI RESULT: PASS), 스모크 1,067개 어서션 PASS를 확인했다.
- **재발 방지 주의사항**: ① 릴리즈 워크플로만 쓰는 스크립트는 CI가 같은 명령으로 한 번은 돌아야 한다 — "CI는 초록인데 릴리즈 첫 실행에서만 깨지는" 간극이 이번 실패를 가능하게 했다. ② WiX 확장은 툴셋의 주 버전과 어긋나면 WIX6101/WIX0144로 끝나므로 `WixToolset.*` 확장은 항상 `wix --version`에서 읽은 버전으로 고정하라. ③ 태그로 도는 워크플로는 **그 태그가 가리키는 커밋**의 스크립트를 쓰므로, 스크립트를 고친 뒤에는 기존 태그를 지우고 머지된 커밋에 다시 푸시해야 릴리즈가 고쳐진 스크립트로 돈다.

---

### [KH-183] PowerShell 5.1에서 네이티브 표준 오류는 예외가 된다 — 실패가 정상인 호출은 `Invoke-NativeCaptured`로 감싸라

- **작성일**: 2026-12-16
- **관련 크레이트/파일**: `scripts/vm-test/driver-verify.ps1`(`Invoke-NativeCaptured`, 881행 `taskkill` 포함 9곳), `scripts/vm-test/run-e2e.ps1`(3곳), `scripts/ci-smoke-windows.ps1`(15곳), `scripts/vm-test/Test-NativeCapture.ps1`(신규)
- **태그**: `#powershell` `#tooling` `#vm-test`
- **상황 / 증상**: 이슈 #15 — VM 재시험에서 이슈 #12의 수정이 실제 커널에서 동작했고(`self_protected=true thread_protected=true self_protect_status=0x00000000`), `taskkill /F`가 **실제로 거절됐는데**(`ERROR: The process with PID 3708 could not be terminated.`) 그 거절 문장이 예외로 잡혀 스크립트가 `catch`로 빠졌다: `[driver-verify] unexpected error: ERROR: The process with PID 3708 could not be terminated.` · `at: … driver-verify.ps1:881 char:24` · `RESULT: FAIL (exception)`. 그 뒤의 **스레드 핸들 권한 검사**와 `--max-seconds` **정상 종료/flt_blocked 검사**는 PASS도 SKIP도 아니고 아예 실행되지 않았다(앞까지 PASS 20 · FAIL 0). 같은 코드가 CI(pwsh 7)에서는 초록이었다.
- **원인**: 113행 `$ErrorActionPreference = "Stop"` 아래 881행 `$killOutput = (& taskkill.exe /F /PID … 2>&1 | Out-String)`. **Windows PowerShell 5.1은 네이티브 프로그램의 표준 오류를 ErrorRecord로 바꾸고**, `2>&1`로 합치면 그 레코드가 파이프라인으로 가는데 **Stop 아래에서는 종료 오류**가 된다. 자기 보호가 꺼져 있던 이전 실행에서는 `taskkill`이 성공해 표준 오류가 없었으므로 드러나지 않았고, **거절이 정상 동작이 된 순간에만** 터졌다. pwsh 7은 네이티브 표준 오류에 `$ErrorActionPreference`를 적용하지 않으므로 CI는 이 함정을 **구조적으로** 볼 수 없다(KH-059와 같은 사각지대).
- **검증된 해결책**:
  - **한 호출만 낮추는 헬퍼**: `Invoke-NativeCaptured -FilePath <exe> -Arguments @(...)` — `try`에서 `$ErrorActionPreference = "Continue"`로 낮추고 `finally`에서 원래 값으로 되돌린 뒤, `Output`(표준 출력 + 표준 오류를 프로그램이 쓴 순서대로 병합)과 `ExitCode`(`$LASTEXITCODE`)를 돌려준다. 판정은 지금처럼 `$LASTEXITCODE`(→ `ExitCode`)와 프로세스 생존으로 한다. 스크립트의 나머지는 **Stop을 유지**하므로 진짜 오류는 여전히 멈춘다.
  - **PowerShell 스크립트 호출은 `-NamedArguments`(해시테이블 splat)로, 네이티브 프로그램만 `-Arguments`로**: **배열 splat은 값을 위치 인자로 넘긴다**(`KH-160` — 이 저장소가 이미 겪고 적어 둔 함정이다). 그래서 `@("-RepoRoot", $path)`는 이름이 아니라 **두 개의 위치 값**이 되어 두 번째가 `A positional parameter cannot be found that accepts argument 'D:\a\BlackWall\BlackWall'`로 죽었고(CI [49785545530](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49785545530), 게이트 테스트 호출), `-Names @(...)`처럼 값이 배열이면 `… argument 'System.Object[]'`가 됐다(CI [49783738029](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/49783738029), PE 감사 호출). 해시테이블 splat(`& $script @NamedArguments`)은 이름→값 매핑이라 이름도 배열도 그대로 도착한다. 시험이 `@{ Tag = 'probe'; Names = @('alpha','beta','gamma') }`로 `count=3` · `names=alpha|beta|gamma`를 고정한다. **두 번 모두 시험(그리고 스모크)이 먼저 실패해 알려 줬다** — 프로덕션과 같은 모양으로 시험을 만들어 둔 값이다(KH-180 ③).
  - **같은 모양을 한 곳으로**: `driver-verify.ps1` 9곳(`bcdedit` · `fltmc unload` · `sc delete`×2 · `fltmc filters` · `sc create` · `fltmc load` · `taskkill` · catch의 `sc delete`), `run-e2e.ps1` 3곳(`sc qfailure` · `fltmc filters` · 정리 `fltmc unload`/`sc delete`), `ci-smoke-windows.ps1` 15곳(`dotnet tool install` · 게이트/헬퍼/PE 감사 스크립트 · `wix --version`/`extension list`/`extension add`/`build` · `logman create`/`query`/`stop`×5 · 디코이 감사). `sc create`의 argv(`type=` `filesys` `start=` `demand` …)는 그대로 넘긴다(이슈 #9-1이 고친 값).
  - **헬퍼 시험이 프로덕션 텍스트를 실행**: `scripts/vm-test/Test-NativeCapture.ps1`이 세 스크립트에서 `Invoke-NativeCaptured`를 **AST로 추출**해 세 텍스트가 같은 글자인지 단언하고, 그 텍스트를 `Invoke-Expression`으로 정의해 **실제 프로그램**에 쓴다 — `cmd /c "echo stdout-line & echo stderr-line 1>&2 & exit 7"`(throw 없음 · exit 7 · 두 줄 모두 `Output`), 표준 오류만 쓰고 exit 3, 조용한 exit 0, 그리고 **이슈의 그 명령** `taskkill /F /PID <이미 종료된 PID>`(비0 종료 · 거절 문장이 `Output`). 이어서 `$ErrorActionPreference`가 Stop으로 **복원**됐는지(진짜 오류는 여전히 멈추는지)와 호출부 모양(`& … 2>&1` 잔존 **0건**, `taskkill`·`sc create`·`sc qfailure`·`logman query`가 헬퍼를 지나는지)을 정규식으로 고정한다. `ci-smoke-windows.ps1`이 1b2(이슈 #8·#11 헬퍼)와 같은 방식으로 **5.1 + pwsh 두 호스트**에서 실행한다.
  - **catch 경로도 같은 함정**: 예외 처리 안의 `& sc.exe delete $serviceName | Out-Null`(2>&1 없음)도 5.1에서 표준 오류가 종료 오류가 되어 **정리 도중 다시 터진다**. 같은 헬퍼로 바꿨다.
  - **같은 VM 실행이 드러낸 두 번째 결함**: 패치한 VM 실행의 `service stopped cleanly - exited=True exit_code=unreadable`은 이 스크립트가 `Start-Process -PassThru` 직후 `.Handle`을 열지 않았기 때문이다(`run-e2e.ps1`에는 있던 한 줄이 `driver-verify.ps1`에 없었다, `KH-169`). 서비스 시작 직후 `try { $null = $script:svcProcess.Handle } catch { }`를 넣어 다음 실행이 `exit_code=0`을 **판정에 쓰게** 했고, 헬퍼 시험이 그 줄의 존재를 단언한다.
- **재발 방지 주의사항**: ① 5.1에서 네이티브 호출의 표준 오류는 `2>&1` 유무와 무관하게 예외 후보다 — **"실패가 정상"인 호출**(거절·없는 대상·오프라인)은 전부 헬퍼로 감싸라. ② `$LASTEXITCODE`만 보고 판정하되, 그 값을 잃지 않게 헬퍼가 `ExitCode`로 함께 돌려주게 하라. ③ **pwsh 7에서만 도는 CI는 이 함정을 영원히 못 본다** — VM에서 도는 스크립트는 `powershell.exe` 자식 프로세스로 **한 번 더** 돌려라(KH-180 ③의 `PSModulePath` 처리 포함). ④ 호출부 모양을 정규식으로 고정해 새 `& … 2>&1`이 다시 들어오지 못하게 하라. ⑤ 같은 함수를 세 스크립트가 **같은 글자**로 들고 있게 하고 시험이 추출해 비교하라 — 한 곳만 고치는 수정은 다음 VM에서 다시 터진다.
### [KH-184] Windows PowerShell 5.1 파이프는 코드페이지 65001에서 UTF-8 BOM을 붙인다 — 시크릿과 바이너리 입력은 파일 리다이렉션으로 넘겨라

- **작성일**: 2026-12-16
- **관련 크레이트/파일**: `scripts/setup-app-update-key.ps1`, `.github/workflows/release.yml`("Sign the manifest"), `crates/blackwall-intel/src/app_update.rs`
- **태그**: `#powershell` `#tooling` `#security` `#updater`
- **상황 / 증상**: `v0.1.0` 릴리즈의 "Sign the manifest" 단계가 `is not a 32-byte hex Ed25519 seed`로 실패했다. 디스크의 `app-update-signing-key.seed`는 64자 hex로 정확했고, 공개키를 빌드에 넣는 단계와 지문 확인도 통과하고 있었다. 시크릿은 읽을 수 없으니 화면에는 "키는 맞는데 서명만 안 되는" 모양으로만 보였다.
- **원인**: 키 등록 스크립트가 시드를 `$seed | & gh secret set APP_UPDATE_SIGNING_KEY --env $Environment`처럼 **파이프**로 넘겼다. Windows PowerShell 5.1은 문자열을 네이티브 프로그램의 표준 입력으로 보낼 때 `$OutputEncoding`으로 인코딩하는데, 콘솔 코드페이지가 65001이면 그 값이 "UTF-8 with BOM"이라 시크릿이 `BOM + 64자`(65바이트)로 저장됐다. 릴리즈 워크플로는 `shell: pwsh`(PowerShell 7 / .NET Core)에서 `$env:APP_UPDATE_SIGNING_KEY.Trim()`을 쓰는데 .NET Core의 `Trim()`은 U+FEFF를 공백으로 보지 않고, Rust 서명기의 `trim()`도 마찬가지여서 BOM이 그대로 남았다. PowerShell 5.1(.NET Framework)의 `Trim()`은 U+FEFF를 지우므로, "등록할 때도 Trim이 있으니 괜찮다"는 가정이 두 런타임 사이에서만 깨진 것이다.
- **검증된 해결책**:
  - 값을 파이프하지 말고 **시드 파일 자체를 표준 입력으로** 준다. `Push-Location -LiteralPath $KeyDir` 뒤 `& cmd.exe /d /c ("gh secret set APP_UPDATE_SIGNING_KEY --env " + $Environment + " --repo " + $repo + " < " + $seedFileName)`. cmd.exe의 `<`는 코드페이지와 무관하게 디스크의 바이트를 그대로 넘기고, 값은 명령줄에도 프로세스 목록에도 나타나지 않는다(`finally { Pop-Location }`으로 폴더를 되돌린다).
  - 넘기기 전에 **바이트로** 검사한다: `[System.IO.File]::ReadAllBytes($seedFile)`로 길이가 정확히 64이고 모든 바이트가 `0-9a-fA-F`인지 보고 아니면 실패시킨다. 파일 끝에 개행 하나만 붙어도 시크릿이 깨지므로, 이 검사가 실패를 등록 단계로 당겨 온다(검사 직후 `Remove-Variable seedBytes`).
  - `cmd.exe` 줄에는 따옴표를 쓰지 않는다(PowerShell 5.1은 네이티브 프로그램용 중첩 따옴표를 망가뜨린다). 대신 `-Environment`와 `--repo`를 `^[A-Za-z0-9._-]+$` / `^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`로 검증해 따옴표가 필요 없는 문자만 받고, 폴더를 옮기므로 `--repo`를 명시한다.
  - 같은 원칙을 파일 쪽에도 적용한다: 시드를 쓸 때는 `Set-Content -Encoding ASCII -NoNewline`으로 **한 줄, 개행 없이** 쓴다(v0.1.0의 스크립트도 이미 그렇게 썼다).
- **재발 방지 주의사항**: ① 시크릿·해시·키·바이너리처럼 바이트 단위로 정확해야 하는 값은 PowerShell 5.1에서 네이티브 도구로 **파이프하지 마라** — 코드페이지가 65001인 날 앞에 BOM이 붙는다. 파일 리다이렉션(`< file`)이나 임시 파일 경로 인자를 쓴다. ② "Trim()이 있으니 괜찮다"는 통하지 않는다 — U+FEFF를 공백으로 보는지는 런타임(.NET Framework / .NET Core)과 언어(Rust)마다 다르다. ③ 시크릿은 되읽어 확인할 수 없으므로 이 결함은 **사용 단계(서명)** 에서만 드러난다. 등록 스크립트가 넘기기 전에 바이트를 검사해야 실패가 등록 단계에서 끝난다. ④ 이 수정은 PR #16(실행 49785132653: Linux Core 1m12s, Windows Native 15m35s 모두 PASS)으로 `main`에 들어갔고, 실제 시크릿 바이트가 맞는지는 `v0.1.1` 태그 릴리즈의 서명 단계가 처음 답한다 — CI는 시크릿을 만들지 않으므로 이 경로를 증명하지 못한다.


---

### [KH-185] 동결 지연은 `NtSuspendProcess` 완료까지다 — 전체 응답 시간으로 재면 덤프 크기가 회귀처럼 보인다

- **작성일**: 2026-12-16
- **관련 크레이트/파일**: `crates/blackwall-core/src/pipeline.rs`(`ResponseTimings`·`DefenderPipeline::respond`), `crates/blackwall-svc/src/runtime.rs`(`DetectionOutcome::freeze_latency_ms`·`detect_to_respond_ms`), `crates/blackwall-svc/src/artifacts.rs`(`incident.json`의 `freeze_latency_ms`·`response_timings`), `crates/blackwall-svc/src/main.rs`(`detection` 로그), `scripts/vm-test/run-e2e.ps1`(판정)
- **태그**: `#performance` `#vm-test` `#security`
- **상황 / 증상**: 이슈 #17 — 같은 VM, 같은 시나리오에서 `FAIL [runtime] freeze latency < 150 ms (TDD) - 240 ms`가 났다. 12-14(`8428f71`)에는 같은 검사가 20 ms로 PASS였고, 그 사이 잠긴 것은 없었다. 다른 지표(`frozen=true`, `terminated=false`, CPU 정지, WFP 차단, 키 복구)는 모두 PASS였으므로 사용자에게는 "동결은 되는데 숫자 하나가 빨갛다"로 보였다. 같은 실행의 덤프는 319,488 → 688,128 바이트로 두 배가 넘었다.
- **원인**: `runtime.rs`의 `latency_ms`가 `self.pipeline.respond(&alert)` **전체**를 감싼 시간이었는데, TDD의 KPI는 `탐지 → 프로세스 동결 지연`이고 그 창은 "카나리 변조 또는 임계 스코어 도달 시점 ~ **`NtSuspendProcess` 완료**"로 이미 적혀 있었다. `respond`는 그 뒤에 WFP 필터 설치, 격리 폴더 생성, `fast_rw_dump.bin` 쓰기까지 하므로, 동결과 무관한 **덤프 크기**가 동결 지연으로 보고됐다. 즉 제품 회귀가 아니라 **측정 대상이 틀린 판정**이었고, 동시에 VM 보고서에는 어느 단계가 느렸는지 알 방법이 없었다(240 ms 한 덩어리).
- **검증된 해결책**:
  - **단계별 계측을 파이프라인 안에** 넣는다: `ResponseTimings { tree_expand_ms, suspend_ms, freeze_latency_ms, isolate_ms, quarantine_ms, dump_ms, total_ms }`. `Instant::now()` 하나를 `respond` 진입에 두고, 트리 열거 뒤, suspend 루프 뒤, WFP 뒤, 폴더 생성 뒤, 덤프 뒤에 읽어 차이를 남긴다. `freeze_latency_ms`는 **`started`부터 suspend 루프가 끝난 시점**까지(= 트리 열거 + 모든 `NtSuspendProcess`)로 정의했다. 열거도 "동결까지"의 일부이므로 안에 넣는 쪽이 보수적이다.
  - **판정은 `freeze_latency_ms`로, 전체는 계속 기록**: `incident.json`에 `freeze_latency_ms`(정수)와 `response_timings`(선택, 0이면 생략)를 더하고, 'freeze latency < 150 ms (TDD)' 검사가 그 값을 읽는다. `latency_ms`는 그대로 남겨 `response pipeline total < 2000 ms (review)`로만 본다(스톨 감지용). 같은 표의 다음 KPI인 '네트워크 격리 < 250 ms'도 `isolate_ms`로 처음 검사한다.
  - **"탐지 → 응답 시작"도 남긴다**: `detect_to_respond_ms = now_ms - signal_at_ms`(호출자가 이미 쓰는 같은 벽시계). TDD 창의 앞부분(패스트패스·스코어러·알림 생성)은 응답기가 볼 수 없으므로 `detection` 로그에 함께 찍어 `freeze_latency_ms`와 더하면 전체 창이 된다.
  - **하위 호환**: `incident.json`의 새 필드는 `#[serde(default)]`이고, E2E는 옛 스키마(필드 없음)를 만나면 `latency_ms`로 되돌아가되 **그 사실을 보고서에 한 줄로 말한다**(조용히 다른 것을 재지 않는다).
  - **테스트가 "따로 잰다"를 증명**: `MockProcessControl::set_suspend_delay(40 ms)`로 suspend를 느리게 만들어 `suspend_ms >= 40`, `freeze_latency_ms >= suspend_ms`, `dump_ms < freeze_latency_ms`, `total_ms >= freeze + isolate + dump`를 단언한다. 목이 즉시 반환하면 모든 값이 0이라 `Instant`를 잘못 옮긴 회귀가 보이지 않는다.
- **재발 방지 주의사항**: ① KPI 표의 **측정 창**을 코드가 재는 값과 한 문장으로 일치시켜라 — "지연"이라는 단어는 어디서 시작해 어디서 끝나는지 말하지 않는다. ② 한 숫자로 여러 단계를 감싸면 **가장 큰 단계(여기서는 덤프)** 가 그 숫자의 정체가 된다. 단계 이름을 붙여 남겨라. ③ 기준을 바꿀 때는 **옛 숫자도 계속 기록**하라(리뷰용 상한과 함께) — 안 그러면 회귀를 다른 각도에서 못 본다. ④ 판정 스크립트가 스키마 변화를 만나면 **추측하지 말고 말하게** 하라.

### [KH-186] Working Set의 증가는 이미지·공유 페이지일 수 있다 — 세 숫자와 기동 기준선을 함께 남겨라

- **작성일**: 2026-12-16
- **관련 크레이트/파일**: `crates/blackwall-svc/src/main.rs`(`log_memory`·`memory_snapshot`, `MEMORY_LOG_INTERVAL_S`, `ready`/`app_update`/`idle` 시점), `crates/blackwall-svc/src/app_update.rs`(`cycle`의 신뢰 키 선검사), `scripts/vm-test/run-e2e.ps1`(`Measure-IdleBudget`·`Get-WorkingSetPrivateMb`·기동 기준선), `docs/TDD.md`(§목표 성능 지표), `AGENTS.md`(§3)
- **태그**: `#performance` `#etw` `#vm-test`
- **상황 / 증상**: 이슈 #17 — 같은 VM의 같은 측정이 12-14 `20.21 MB`(ETW 시작됨) → 12-16 오전 `13.8 MB`(ETW 시작 안 됨) → 12-16 저녁 `26.95 MB`(ETW 시작됨, Private 6.48 MB)로 움직였고, Working Set 상한 26 MB를 0.95 MB 넘겨 FAIL이 났다. Private Bytes는 6.48 MB로 10 MB 예산 안이었다. 한 실행당 한 번씩 잰 값이라 "제품이 커졌나"와 "같은 이미지가 더 상주했나"를 구분할 수 없었다.
- **원인**:
  - **Working Set은 상주 페이지 전부**다(이미지·시스템 DLL의 파일 기반 공유 페이지 포함). **Private Bytes는 커밋**이라 상주 여부와 무관하다. 그래서 "WS 26.95 / Private 6.48"은 모순이 아니고, 그 차이 **20.47 MB가 이미지·공유 페이지**다(CI 유휴 측정은 16.21 MB 중 12.88 MB).
  - **12-14 → 12-16의 6.74 MB는 커밋이 아니다**: 같은 사이 Private은 5.75 → 6.48 MB(+0.73 MB)뿐이다. 코드를 보면 그 사이 새로 매핑되는 것이 둘 있다. ⓐ **ETW 소비자**(`ferrisetw` + `tdh.dll` 스키마 처리) — ETW가 꺼진 실행이 13.8 MB인 것이 그 반대 증거다. ⓑ **프로그램 자동 업데이트의 TLS 스택** — `6599da1`(12-16)이 컴파일된 공개키를 넣기 전에는 `cycle()`이 `NoTrustKey`로 **네트워크를 만지기 전에** 끝났고, 그 뒤로는 서비스 기동 60초 뒤 첫 주기가 실제로 GitHub에 TLS 연결을 시도하며 `winhttp`/`secur32`/`crypt32`를 매핑한다. 반대로 `AppUpdateService::new`/`reconcile_startup`은 마커 파일만 읽으므로 기동 자체의 초기화 비용은 아니다(코드로 확인).
  - **측정 지점이 달랐다**: 상한 26 MB는 CI 러너의 *응답을 한 번도 하지 않은* 유휴 콘솔 서비스(16.21 MB)에서 1.3배로 잡은 값인데, VM E2E는 **688 KB 덤프 + 키 스캔을 끝낸 뒤** 같은 프로세스를 잰다. 응답 경로는 실행 파일의 코드 페이지를 훨씬 많이 건드리므로 WS가 커지고, 그 페이지들은 회수 가능한 파일 기반 페이지다.
- **검증된 해결책**:
  - **서비스가 자기 메모리를 말한다**: `GetProcessMemoryInfo` + `PROCESS_MEMORY_COUNTERS_EX2`(`Win32_System_ProcessStatus`)로 `ws_mb`/`ws_private_mb`/`private_mb`를 `memory` 로그 줄로 남긴다. 시점은 `ready`, 프로그램 업데이트 주기 직후, 그리고 5분마다(`MEMORY_LOG_INTERVAL_S`) — **언제 늘었는지**가 숫자와 함께 남는다. Linux에서는 `None`(제품이 Windows 전용).
  - **E2E가 기동 기준선과 분해를 남긴다**: 콘솔 서비스가 `ready`가 된 직후의 WS/Private을 기준선으로 저장하고, 유휴 측정에서 `image/shared = WS - Working Set Private`(카운터가 없으면 `WS - Private Bytes`, 그 사실을 적는다)와 `기준선 대비 증가분`을 함께 보고한다. 같은 로그에서 `etw_started`와 `app_update_cycle` 횟수·마지막 줄도 함께 찍어 "무엇이 로드됐나"를 붙인다.
  - **상한을 근거와 함께 현실화**: Working Set 상한을 서비스 26→32 / 트레이 12→14 / 합계 38→46 MB(측정값 26.95/10.44/37.39의 약 1.2배)로 올리고, **Private 상한 10/5/15 MB는 그대로** 둔다. 실제 커밋 회귀는 계속 실패하고, 이미지 페이지가 회수되지 않고 계속 늘어나는 회귀도 상한에 걸린다.
  - **줄일 것을 찾았는가**: 이번에는 찾지 못했다. `AppUpdateService::new`·`reconcile_startup`은 파일 읽기뿐이고(추측을 코드로 반증), TLS 스택은 업데이트 확인이라는 기능 자체의 비용이며, ETW는 PID 귀속의 근거다. 줄이려면 기능을 빼야 한다.
- **재발 방지 주의사항**: ① 메모리 판정은 **세 숫자**(Working Set / Working Set - Private / Private Bytes)와 **측정 시점의 기능 플래그**를 함께 남겨라 — 숫자 하나는 질문 하나만 답한다. ② 예산은 **응답을 한 번도 하지 않은 콜드 상태**와 **덤프·스캔을 끝낸 상태**를 구분해 잡아라(다르면 둘 다 재라). ③ 시계열을 남겨라: 기동 직후·첫 네트워크 주기 직후·주기적 — 한 실행 한 값으로는 증가의 원인을 말할 수 없다. ④ 새 기능이 시스템 DLL을 매핑하면 Working Set이 계단처럼 오른다 — 기능을 넣을 때 그 몫을 예산에 적어라.

### [KH-187] ETag는 릴리즈를 알리거나 설치를 시작한 뒤에만 저장하라 — `304`가 정책 전환과 실패 재시도를 가리지 않게 하라

- **작성일**: 2026-12-16
- **관련 크레이트/파일**: `crates/blackwall-intel/src/app_update.rs`(`AppUpdater::check_with`·`remember`·`forget`, `APP_ETAG_FILE`), `crates/blackwall-svc/src/app_update.rs`(`AppUpdateService::cycle`·`remember`)
- **태그**: `#updater` `#security` `#rust`
- **상황 / 증상**: 2026-12-16 격리된 Hyper-V VM(0.1.0 → 0.1.1)에서 서비스가 기본 정책 `notify`로 0.1.1을 알렸고, `--app-update-policy auto`로 바꾸고 서비스를 재시작했더니 `app_update_reconciled state=none policy=auto` 뒤 주기 확인이 `app_update_cycle outcome=not_modified`만 기록했다. 120초를 기다려도 설치는 시작되지 않았고, 상태 파일(`app_update.json`)은 `"policy": "notify"`, `"phase": "available"`, 같은 `checked_at_ms` 그대로였다. 같은 이유로 `auto`에서 내려받기·스테이징이 한 번 실패한 릴리즈도 다음 주기 확인이 다시 시도하지 않았다(이슈 #5 후속, PR #19).
- **원인**: `AppUpdater::check_with`가 더 새로운 릴리즈를 **찾은 순간** 매니페스트의 ETag를 저장했다. 그 뒤의 주기 확인은 모두 `If-None-Match`로 `304`를 받고, **정책을 읽기도 전에** `not_modified`로 끝났다. ETag가 가리던 것은 "이 릴리즈를 처리했다"가 아니라 "이 매니페스트를 봤다"였고, 그래서 ① `notify`에서 알린 릴리즈는 `auto`로 바꿔도 매니페스트가 바뀔 때까지 설치되지 않았고 ② 실패한 내려받기는 "본 것"으로 남아 재시도 기회가 사라졌다.
- **검증된 해결책**:
  - **찾기와 처리를 나눈다**: `check_with`는 더 이상 ETag를 저장하지 않는다. `AppUpdater::remember(&release)`가 그 릴리즈의 ETag를 저장하고(호스트가 ETag를 안 보냈으면 아무것도 안 함), `AppUpdater::forget()`이 지운다(파일이 없으면 오류가 아니다). 거부한 응답의 ETag를 저장하지 않는 기존 규칙은 그대로다.
  - **서비스가 처리의 끝에서 부른다**: `cycle`은 릴리즈를 알린 뒤(`Announced`)와 설치 프로그램을 시작한 뒤(`InstallerStarted`)에 `remember`를 부른다. `StageOnly`(`--app-update-check`), 실패한 스테이징, 시작하지 못한 설치 프로그램에서는 부르지 않는다. ETag를 쓰지 못하면 경고 한 줄(`app_update_etag_unwritable`)이고 오류가 아니다 — 다음 주기 확인이 매니페스트를 다시 받을 뿐이다.
  - **정책이 바뀌면 캐시를 버린다**: 주기 확인(`PerPolicy`)에서 상태 파일의 정책이 지금 정책과 다르거나 상태 파일이 없으면 `forget`을 먼저 부른다. 무조건부로 한 번만 묻지 않고 ETag를 지우는 이유는, 바로 그 확인이 네트워크 오류로 실패해 상태 파일이 새 정책으로 다시 쓰여도 다음 확인이 그 릴리즈를 놓치지 않게 하기 위해서다. ETag 파일을 지우지 못하면 경고(`app_update_etag_unremovable`)를 남기고 그 확인만 무조건부로 한다.
  - **바꾸지 않은 것**: 설치 프로그램이 시작된 뒤 실패한 설치는 주기 확인이 다시 시작하지 않는다(실패하는 설치가 주기마다 되풀이되지 않게 하는 선택, 다시 시도는 "지금 설치"로 한다). `auto`가 드라이버가 바뀐 릴리즈를 알리기만 하는 것, `off`가 아무것도 보지 않는 것, 최신일 때 ETag를 저장하지 않는 것도 그대로다.
  - **테스트**: 서비스 5개 추가(`notify`에서 알린 뒤 `auto`면 설치 시작, 정책 변경 뒤 첫 확인이 실패해도 다음 확인이 설치, `auto`에서 깨진 내려받기 뒤 다음 주기 확인이 재시도, `--app-update-check`로 스테이징만 한 릴리즈를 주기 확인이 판단, `auto`에서 드라이버 릴리즈는 한 번 알리고 조용함 — 앞의 네 개는 고치기 전 코드에서 `NotModified`로 실패함을 확인), intel 1개 추가·1개 수정. Linux `cargo test --workspace` 1329개 통과·실패 0개, Windows CI(PR 실행 49810560975, push 재실행 49810537432 attempt 2) 모두 통과.
- **재발 방지 주의사항**: ① **"찾았다"는 "처리했다"가 아니다** — 단축 응답용 캐시(ETag)는 부수효과를 낸 뒤에만 저장하라. ② 정책·설정에 따라 결과가 달라지는 판단을 `304` 같은 단축 응답이 가려서는 안 된다 — 그 판단의 입력이 바뀌면(정책이 바뀌거나 상태 파일이 없으면) 캐시를 버려라. ③ **실패는 다음 주기에 다시 시도할 수 있어야 한다** — 실패하기 전에 "봤다"고 기록하면 재시도 자체가 사라진다. ④ 상태가 바뀐 것을 알아챘을 때는 "이번만 무조건부"보다 캐시를 지워라 — 이번 확인이 실패해 상태 파일이 새 값으로 덮여도 다음 확인이 놓치지 않는다.

### [KH-188] 같은 파일을 읽는 경로가 둘이면 먼저 읽은 쪽이 받아들인 보고서도 로그로 가야 한다 — fast path가 버린 allowlist 재적재

- **작성일**: 2026-12-16
- **관련 크레이트/파일**: `crates/blackwall-svc/src/allowlist.rs`(`AllowlistStore::evaluate`·`note_reload`·`take_reload_notices`, `pending_reloads`·`MAX_PENDING_RELOADS`), `crates/blackwall-svc/src/action_service.rs`(`ServiceState::refresh_allowlist`), `scripts/ci-smoke-windows.ps1`(smoke 16b)
- **태그**: `#rust` `#security` `#vm-test`
- **상황 / 증상**: PR #19의 push 실행 49810537432 1차 시도에서 smoke 16b의 검사 두 건이 실패했다 — `the running service adopted the removal and logged it (allowlist_reloaded removed=1)`와 이어지는 `entries=0` 검사다. `--allowlist-remove`는 exit 0이었고 파일은 0개 항목이었는데, 스모크가 20초 동안 상태를 32번 읽는 사이 `allowlist_reloaded` 줄이 서비스 로그에 나오지 않았다. 같은 커밋의 pull_request 실행 49810560975와 재실행은 PASS였고, 그 실행에서는 첫 상태 읽기에 `msg="allowlist_reloaded" entries=0 added=0 removed=1 reloads=4`가 나왔다. 제품은 편집을 적용했는데 "적용했다"는 말만 사라지는 간헐 실패였다.
- **원인**: 실행 중 서비스가 `allowlist.json`을 읽는 경로가 둘이다 — 탐지 fast path(`evaluate`, 파일 이벤트마다, 500 ms 스로틀)와 상태 경로(`refresh_allowlist`, 트레이가 2초마다 읽는 상태마다). **먼저 읽은 쪽이 그 편집을 받아들이고**(스탬프 갱신) 다른 쪽은 스탬프가 같아 아무것도 하지 않는다. 그런데 `allowlist_reloaded` 로그는 상태 경로만 남겼고 fast path는 `refresh_if_changed`가 돌려준 `ReloadReport`를 그대로 버렸다 — 편집이 fast path에 먼저 닿으면 **적용은 되지만 로그가 남지 않았다**. 16b는 상태 읽기로 그 줄을 기다리는 검사라서, fast path가 이기는 순서를 만나면 실패하고 아니면 통과했다.
- **검증된 해결책**:
  - **버리지 않고 큐에 둔다**: `evaluate`는 보고서를 `pending_reloads: Mutex<Vec<ReloadReport>>`에 넣고(`note_reload`), 상태 경로가 `take_reload_notices()`로 비우며 가져간다. 로그 규칙과 같은 규칙을 큐 쪽에도 적용해, 항목이 늘지도 줄지도 않았고 읽기 오류도 없는 보고서는 넣지 않는다 — 큐에 넣었다면 상태 경로가 직접 읽었을 때는 나오지 않았을 줄이 나온다.
  - **직접 읽은 쪽은 큐에 넣지 않는다**: `refresh_if_changed`를 부른 쪽은 이미 보고서를 들고 있으므로 그 보고서를 큐에 넣지 않는다. 이것이 "각 재적재는 정확히 한 번"을 지키는 조건이다.
  - **순서를 지킨다**: `refresh_allowlist`는 큐에서 꺼낸 보고서를 **자기 보고서보다 먼저** 같은 형식으로 남겨, 로그 순서가 편집 순서와 같아진다.
  - **상한과 정직한 필드**: 큐는 `MAX_PENDING_RELOADS`(16)로 제한하고 오래된 것부터 버린다(상태를 아무도 읽지 않을 때만 닿는 상한). `reloads=`는 전처럼 **로그를 쓰는 시점의 누적 재적재 횟수**이므로, 큐에서 나온 줄은 그 사이에 다른 재적재가 있었으면 자기 순번보다 큰 값을 보일 수 있다.
  - **탐지는 바꾸지 않는다**: fast path가 먼저 편집을 받아들이는 것, 500 ms 스로틀, 스탬프 비교, 변조 통지(`allowlist_external_tamper`) 경로는 그대로다.
  - **테스트 2건**: fast path가 받아들인 제거가 이어지는 `refresh_if_changed`가 `None`인데도 `take_reload_notices()`에서 `removed=1`·`entries=0`으로 한 번 나오고(큐에 넣는 줄을 빼면 0건으로 실패), 상태 경로가 직접 받아들인 보고서는 큐에 없으며 큐가 상한을 지키고 담긴 것은 모두 항목이 바뀐 보고서다.
- **재발 방지 주의사항**: ① **같은 입력을 두 경로가 읽고 "먼저 온 쪽이 적용"하는 구조에서는 보고서를 읽은 경로가 아니라 공유 지점(큐)으로 보내라** — 어느 쪽이 이길지는 타이밍이 정한다. ② **로그·통지·사건 기록의 규칙(조용한 편집은 남기지 않는다)은 큐에 넣는 쪽에도 같이 적용하라** — 아니면 우회 경로에서만 나오는 줄이 생긴다. ③ **한 번만 남기는 계약은 "누가 이미 들고 있는가"로 지켜라** — 직접 읽은 호출자의 보고서는 큐에 넣지 않는다. ④ 소비자가 잠시 없을 수 있으니 **큐에 상한**을 두고, 대신 필드의 의미(`reloads=`는 로그 시점 누적)를 문서와 주석에 적어 순번으로 오해되지 않게 하라. ⑤ 스모크·E2E가 **경합 상대 중 한쪽의 산출물**을 기다리는 검사는 그 자체로 간헐 실패를 만든다 — 검사가 "제품이 편집을 잃었다"를 보는 것인지 "제품이 말을 안 했다"를 보는 것인지 나누고, 후자면 어느 경로가 이겨도 남도록 제품을 고쳐라. ⑥ CI에서 재현되지 않는 실패는 코드와 단위 테스트로 원인을 좁히되, **그 실행이 실제로 그 순서였는지는 로그로 확인하지 못했다고 보고하라**(이번에는 실패한 시도의 아티팩트를 받지 못했다). 이 수정은 PR #20으로 `main`에 들어갔고(`67a252e`), 실행 49819272341·49819286291이 모두 PASS하며 16b가 `removal while the service runs: msg="allowlist_reloaded" entries=0 added=0 removed=1 reloads=4`로 통과했다.

### [KH-189] 재시작 동작이 든 복구 사다리는 `SERVICE_START` 권한이 있는 핸들로만 쓸 수 있다 — 설치된 서비스에서만 보이는 `apply_failed`

- **작성일**: 2026-12-19
- **관련 크레이트/파일**: `crates/blackwall-svc/src/scm_hardening.rs`(`imp::apply`)
- **태그**: `#rust` `#windows-api` `#host-verify`
- **상황 / 증상**: 0.1.1 MSI를 실기(Windows 10 19045, 관리자)에 설치하자 서비스가 기동마다 `service_recovery … status=apply_failed`를 남겼고, `--doctor`의 `service-recovery`는 `actions 3/5`(MSI의 `util:ServiceConfig` 값) WARN이었다. 관리자 셸의 `--service-hardening`도 같은 답이었다. CI 러너에는 서비스가 없어 `not_installed`만 나오므로 Tier 1/2에서는 보이지 않는다.
- **원인**: `OpenServiceW`를 `SERVICE_CHANGE_CONFIG`만으로 열었다. `ChangeServiceConfig2W(SERVICE_CONFIG_FAILURE_ACTIONS)`는 목록에 `SC_ACTION_RESTART`가 있으면 핸들에 `SERVICE_START`도 요구한다(없으면 `ERROR_ACCESS_DENIED`).
- **검증된 해결책**: `SERVICE_CHANGE_CONFIG | SERVICE_START`로 연다. 같은 실기에서 고친 빌드의 `--service-hardening` → `status=applied`, `--verify` → `status=verified matches=true`, `sc qfailure` → 5/15/30/60/300초 다섯 단계.
- **재발 방지 주의사항**: SCM 설정 API는 "바꾸려는 내용"에 따라 추가 접근 권한을 요구한다. 서비스가 설치된 곳에서만 도는 경로는 `not_installed`가 아닌 답을 VM/실기에서 한 번은 확인한다.

### [KH-190] `Kernel-File` `NameDelete`(11)는 삭제가 아니다 — System(pid 4)의 이름 캐시 정리를 미끼 삭제로 읽지 마라

- **작성일**: 2026-12-20
- **관련 크레이트/파일**: `crates/blackwall-svc/src/etw.rs`(`decode_record`)
- **태그**: `#etw` `#rust` `#host-verify`
- **상황 / 증상**: 1.0.0 실기 로그에서 `etw_canary_write ... operation=delete` 661건 중 648건이 `pid=4`(System)였고, 해당 미끼 파일은 모두 그대로 있었다. 동결은 없었지만 미끼 삭제 신호가 스코어러로 들어가고 있었다.
- **원인**: `NameDelete`(11)는 커널이 FileKey ↔ 이름 매핑(이름 캐시)을 거둘 때 나오는 이벤트이고 실제 삭제가 아니다. 그 정리는 주로 System 워커가 한다. 실제 삭제는 `DeletePath`(26)로 따로 온다.
- **검증된 해결책**: `header_pid == 4`인 `NameDelete`는 `decode_record`에서 버린다. 사용자 프로세스의 `NameDelete`와 모든 pid의 `DeletePath`는 그대로 둔다. 단위 테스트 `a_name_teardown_by_system_is_not_a_delete`를 추가했다.
- **재발 방지 주의사항**: ETW 이벤트 이름만 보고 의미를 정하지 말고, 실기 로그에서 "그 이벤트 뒤에 파일이 실제로 바뀌었는가"를 대조하라. 사용자 모드 랜섬웨어는 pid 4로 동작할 수 없다.

### [KH-191] 감사 판정이 `ours`가 아니면 "이제 우리 레인"이라고 말하지 마라 — `busy`를 만난 스모크 간헐 실패

- **작성일**: 2026-12-20
- **관련 크레이트/파일**: `crates/blackwall-svc/src/doctor.rs`(`audit_view`), `scripts/ci-smoke-windows.ps1`(0e-b)
- **태그**: `#rust` `#ci` `#security`
- **상황 / 증상**: CI 50526598712의 1차 시도에서 스모크 검사 `the audit record names the lane a stranger answered`가 실패했다. 재실행에서는 통과했다.
- **원인**: 감사 주기에 가짜 서버의 인스턴스가 모두 응답 중이면 판정이 `impostor`가 아니라 `busy`가 된다. 이때 doctor는 사칭 이력 문장을 쓰는데, 그 문장이 판정과 상관없이 "that lane is ours now"라고 했다. 가짜가 아직 이름을 쥐고 있는데 거짓 보고를 한 것이다. 스모크는 `impostor` 문장만 기대했다.
- **검증된 해결책**: "ours now"는 판정이 `Ours`일 때만 쓰고, 나머지는 "the latest check read that lane as <verdict>"로 쓴다. 스모크는 두 문장(`answering the control lane at runtime` 또는 `answered the control lane`)을 모두 받는다. 단위 테스트 `a_busy_lane_after_a_sighting_is_not_called_ours`를 추가했다.
- **재발 방지 주의사항**: 경합 상대가 있는 검사는 판정이 어느 쪽으로 나와도 같은 사실을 확인하도록 써라(KH-188 ⑤). 상태를 말하는 문장은 그 상태를 증명한 판정에서만 나와야 한다.

### [KH-192] 알림 토스트와 로그 콘솔은 대시보드처럼 자식 프로세스로 — 알림 본문은 파일로 넘겨라

- **작성일**: 2026-12-20
- **관련 크레이트/파일**: `crates/blackwall-tray/src/toast.rs`, `src/alert.rs`, `src/dashboard/console.rs`, `src/dashboard/logo.rs`, `src/notify.rs`(`ToastSink`)
- **태그**: `#ui` `#egui` `#rust`
- **상황 / 증상**: 1.1.0에서 셸 풍선을 블랙월 토스트(오른쪽 아래, 슬라이드 인, 로고, 12초)로 바꾸고, 대시보드 헤더에 미확인 알림 `!`, 설명 카드, 초록 터미널 로그 콘솔(최근 500줄, 전체 복사)을 넣었다.
- **검증된 해결책**:
  - 토스트는 `blackwall-tray --toast` 자식 프로세스다. GL 컨텍스트 메모리는 프로세스가 끝나야 돌아오기 때문이다(#27). 트레이 상주 예산을 지킨다.
  - 알림 본문은 명령줄이 아니라 `%LOCALAPPDATA%\BlackWall\state\pending_alert.json`으로 넘긴다. 토스트를 닫아도 대시보드의 `!`가 같은 파일을 읽어 남아 있고, `✔ 확인 완료`가 파일을 지운다.
  - 토스트를 띄우지 못하면 `ToastSink`가 기존 셸 풍선으로 되돌아간다.
  - 창은 `with_visible(false)`로 만든 뒤 첫 프레임에서 `SPI_GETWORKAREA`(물리 픽셀 / `pixels_per_point`)의 오른쪽 아래로 옮기고 보인다. 투명 창은 `App::clear_color`가 `[0.0; 4]`를 돌려줘야 한다. 슬라이드는 창을 움직이지 않고 창 안의 카드를 움직인다.
  - 로그는 `%ProgramData%\BlackWall\logs\blackwall-svc.log`의 마지막 256KB만 읽는다(Users 읽기 권한).
  - 로고는 이미지 없이 `egui::Painter` 도형으로 그린다(어떤 DPI에서도 선명하고, 바이너리 자산이 없다).
- **재발 방지 주의사항**: 토스트가 연 대시보드는 트레이가 추적하는 자식이 아니므로 드물게 창이 두 개 뜰 수 있다. 로컬 `cargo test -p blackwall-svc`의 `acl_tests` 3건과 `a_healthy_linux_host_reports_only_warnings`는 비관리자 Windows 호스트에서 원래부터 실패한다(1.0.0 코드에서도 동일). CI가 게이트다. **블랙월이 설치된 호스트에서 `blackwall-svc` 테스트를 돌리지 마라**: 테스트가 `%TEMP%`에서 미끼 파일을 `.locked`로 바꾸므로 설치된 서비스가 테스트 바이너리를 랜섬웨어로 탐지해 동결한다(2026-12-20: 42ms 탐지, 22ms 동결). 그러면 `cargo test`는 끝나지 않는다. 테스트 프로세스를 종료해도 동결 기록은 남는다. egui 기본 글꼴과 맑은 고딕에는 `✕ ⧉ ⟳ ▣` 글리프가 없어 네모로 나온다. `×`를 쓰거나 선으로 그려라(`✔ ⚠ › ●`는 나온다).

### [KH-193] 원클릭 업데이트 버튼은 승격 자식의 표준출력 대신 `app_update.json`과 종료 코드로 말하게 하라 — 사이버펑크 블랙월 테마와 데이터 프리미티브 로고

- **작성일**: 2026-12-21
- **관련 크레이트/파일**: `crates/blackwall-tray/src/dashboard/update.rs`, `dashboard/logo.rs`, `dashboard.rs`(`theme`·`paint_data_streams`·`UpdateJob`), `dashboard/overview.rs`, `model.rs`(`render_icon_rgba`), `main.rs`(`app_update_install`), `scripts/preview-logo.py`, `scripts/preview-dashboard.py`, `scripts/ci-smoke-windows.ps1`, `docs/reports/screenshots/20261221_*`
- **태그**: `#ui` `#egui` `#updater` `#rust`
- **상황 / 증상**: 대시보드에 원클릭 업데이트 버튼을 달라는 요청과 함께 로고·UI를 블랙월 사이버펑크(칠흑 `#05050A` + 선혈 크림슨 `#FF1A2D`/`#C80D1F`/`#4D040B` 수직 데이터 장벽)로 재디자인했다. 함께 드러난 함정 두 가지: ① `ShellExecuteExW runas`로 띄운 `blackwall-svc --app-update-check --app-update-apply` 자식의 stdout은 부모(트레이)로 돌아오지 않는다. ② Linux 호스트에서 `cargo test --workspace`를 돌리면 `blackwall-tray`의 오래된 테스트(`open(...)` 호출)가 컴파일에 실패했다(CI는 Linux에서 `-p blackwall-core`만 돌리고 tray 테스트는 Windows에서만 컴파일해 가려져 있었다).
- **원인**: ① 승격 자식은 `SW_HIDE` + `ShellExecuteExW`라 파이프가 없다. 결과의 단일 진실은 서비스가 쓰는 `%ProgramData%\BlackWall\app_update.json`과 자식의 종료 코드뿐이다. ② 대시보드 창을 자식 프로세스로 옮기며 `open`이 `open_on`으로 바뀌었는데 `#[cfg(not(windows))]` 테스트만 옛 이름을 불렀다.
- **검증된 해결책**:
  - **상태 기계는 순수 데이터**: `UpdateState`(Idle → Checking → UpToDate / Available / Installing / Failed)와 `resolve_outcome`·`button_for`가 모든 문장·색 의도를 결정하고 Linux에서 단위 테스트된다. `Installing`(state 파일 `applying`)과 `UpToDate`만 초록(`Tone::Good`), UAC 취소·정책 `off`는 주황(`Tone::Warn`), 실제 실패는 빨강(`Tone::Bad`) — 누르면 다시 시도.
  - **작업은 워커 스레드, 결과는 파일**: `UpdateJob`이 `run_elevated_svc(UPDATE_ARGS)`(트레이 메뉴의 `app_update_install`과 같은 상수)를 백그라운드에서 돌리고, 실행 중에는 `app_update.json`을 300 ms 간격으로 읽되 시작 시점의 `(checked_at_ms, phase)`와 달라진 **새 기록만** 반영한다. 그렇지 않으면 방금 표시한 "UAC 취소" 문장이 1초 뒤 그대로 남아 있는 옛 파일로 덮여 사라진다. 1초 갱신도 같은 키 비교로만 덮어쓴다.
  - **쫀득한 버튼**: `spring_step`(언더댐프드 스프링 k=260/c=18, dt 0.05 클램프)로 호버·누름 스케일이 살짝 넘쳤다 자리 잡고, `approach`(프레임률 독립 지수 접근)로 색·회전·캡션 페이드를 보간한다. 회전하는 스피너 호(그라데이션 점), 초록 전환 시 글로우 펄스+체크, 실패 시 `!` 원, 설치는 아래 화살표 — 아이콘은 모두 선으로 그린다(`✔`/`⚠` 같은 글리프에 기대지 않는다, KH-192). 캡션은 문장이 바뀔 때 페이드+상승.
  - **테마**: `theme` 팔레트만 바꿔 카드·탭·배지·토스트·버튼이 한 번에 사이버펑크로 간다. 배경은 `paint_data_streams`가 오른쪽으로 갈수록 밝아지는 수직 크림슨 스트림을 그리고, 250 ms 갱신 루프에서 `time` 기반 위상으로 천천히 숨쉰다(60 Hz 요청 없음).
  - **로고·아이콘**: 로고는 `Prim::{Rect,Line,Circle}` 데이터(`logo::emblem()`)로 두고 egui 페인터·SVG(`logo::svg()`)·JSON-Pillow 미리보기(`scripts/preview-logo.py`)가 **같은 목록**을 그린다. 트레이 아이콘은 16×16 RGBA 픽셀(모서리 챔퍼 + `#C80D1F` 프레임 + 5개 수직 슬랫의 데이터 장벽, 중심 첨탑이 가장 높고 밝다)이고 상태 색(네온 에메랄드/앰버/핫 레드)만 바뀐다.
  - **미리보기 산출물**: `cargo test -p blackwall-tray preview_artifacts -- --ignored --nocapture` → `python3 scripts/preview-logo.py` → `docs/reports/screenshots/20261221_blackwall_logo.svg|png`, `20261221_blackwall_tray_icons.png`. `preview-dashboard.py`는 새 팔레트·헤더 로고·업데이트 카드를 그려 `20261221_blackwall_dashboard_overview_preview.png`를 만든다(여전히 실제 egui 캡처가 아니다 — `[PENDING_WINDOWS_UI_CAPTURE]`).
- **재발 방지 주의사항**: 승격 자식(`ShellExecuteExW runas`)에게는 stdout을 기대하지 마라 — 파일(상태 문서) + 종료 코드 + 승격 결과(`Declined`/`TimedOut`) 세 가지로 분기하라. 같은 상태 파일을 UI가 폴링할 때는 **내가 읽은 마지막 키**와 비교해 새 기록만 받아라. `cargo clippy --workspace --all-targets -- -D warnings`의 게이트는 Windows 타깃이다(로컬 Linux는 `--target x86_64-pc-windows-msvc`로, 호스트 Linux clippy는 기존 `alert.rs`/`notify.rs`의 비-Windows dead_code로 원래부터 실패한다). `dashboard/logo.rs`를 Linux 테스트에서도 쓰려면 egui 의존(`draw`/`paint`)만 `#[cfg(windows)]`로 가두고 프리미티브·SVG는 공용으로 둔다.

### [KH-194] 비승격 `--doctor`의 ETW·데이터 폴더 FAIL은 진단 프로세스의 토큰을 보호 실패로 읽은 것이다 — 서비스 SCM 상태와 자기 로그로 답하라

- **작성일**: 2026-12-21
- **관련 크레이트/파일**: `crates/blackwall-svc/src/doctor.rs`(`ServiceState`·`query_service_state`·`etw_log_state`·`check_etw`·`DataDirWrite`·`check_data_dir_with`), `crates/blackwall-svc/src/support_bundle.rs`
- **태그**: `#doctor` `#windows-api` `#security` `#rust`
- **상황 / 증상**: 사용자의 실기 서비스 로그는 `etw_stats pushed=1,351,824 attributed=75,717 tracked_objects=2,418`로 SYSTEM 서비스의 ETW와 디코이 워치독이 정상이었는데, 일반 사용자 권한 `--doctor`와 트레이 대시보드 자가진단은 `etw` = FAIL(`"not elevated: opening a Kernel-Process real-time session needs Administrator"`)과 `data-dir` = FAIL(`"C:\ProgramData\BlackWall is not writable: 액세스가 거부되었습니다. (os error 5)"`)을 띄웠다.
- **원인**: 두 검사 모두 "진단 프로세스 자체"의 권한을 봤다. 실제 ETW 세션과 데이터 폴더 쓰기는 LocalSystem 서비스가 소유한다. 게다가 Wave 12(이슈 #8)에서 `%ProgramData%\BlackWall`을 SYSTEM/Administrators 전용 쓰기, Users 읽기 전용으로 잠갔기 때문에 표준 사용자는 원래 쓸 수 없다 — 정상 동작이 FAIL로 보였다.
- **검증된 해결책**:
  - **서비스 상태**: `ServiceState`와 `query_service_state()` — `OpenSCManagerW(SC_MANAGER_CONNECT)` → `OpenServiceW(SERVICE_QUERY_STATUS)` → `QueryServiceStatusEx`(대화형 사용자에게 기본 허용되는 읽기 권한). Linux·합성 환경은 `NotEvaluated`, 매핑은 순수 함수 `service_state_from_scm`.
  - **`etw`**: 승격이면 기존 문구 그대로 PASS. 비승격이면 서비스 로그(활성 + `.1..3` 회전 슬롯)의 끝에서 최신 상태 줄을 찾는다 — `etw_started`/`etw_restarted` → Running(위쪽의 최신 `etw_stats`에서 `pushed/attributed/tracked_objects` 요약), `etw_unavailable` → Unavailable, `etw_disabled` → Disabled, `shutdown` → Stopped. 활성 로그 mtime이 120초 이내(서비스는 10초마다 `etw_stats`를 쓴다)이고 서비스가 Running이면 PASS, Running인데 `etw_unavailable`이면 FAIL, 중지·미설치·오래된 로그·로그 없음은 WARN. `etw_stats`는 ETW가 꺼져 있어도 찍히므로 단독 가동 근거로 쓰지 않는다.
  - **`data-dir`**: 쓰기 프로브가 Windows + 비승격 + `PermissionDenied`일 때만 `SkippedNotElevated`, 그 외(승격인데 거부, Linux, 다른 오류)는 FAIL. 스킵 시에는 디코이 무결성·워치독 상태·`ServiceState`로 판정: Running + 이상 없음 → PASS(문구에 비승격이라 프로브를 건너뛴 사실과 서비스 가동을 명시), 중지/미설치/미확인 또는 디코이 변조·누락 → WARN, `create_dir_all` 실패나 승격 거부 → FAIL. 판정은 `check_data_dir_with(env, DataDirWrite)`로 분리해 ACL 없는 어느 플랫폼에서도 테스트한다.
  - **테스트 13건 추가**(총 1378): SCM 매핑, 비승격 PASS(unavailable/disabled/stopped/stale/missing/rotated/restart), 쓰기 거부 분류, 스킵 PASS/WARN, 디코이 변조·누락, 승격/기타 오류 FAIL.
- **재발 방지 주의사항**: `--doctor`의 검사 대상은 "진단 프로세스가 할 수 있나"가 아니라 "지금 보호가 되고 있나"다(KH-090 연장). 서비스가 소유한 자원은 서비스의 SCM 상태와 서비스가 스스로 남긴 기록으로 판정하고, 진단 프로세스의 토큰은 "직접 확인을 건너뛰었다"는 설명으로만 쓴다. 로그의 `etw_stats`처럼 설정과 무관하게 찍히는 줄을 가동 증거로 쓰지 마라 — 상태를 바꾸는 줄(`etw_started`/`etw_unavailable`/`etw_disabled`/`shutdown`)의 최신 것만 믿어라. Windows 전용 SCM 호출은 `#[cfg(windows)] service_query`로 가두고 매핑은 순수 함수로 Linux에서도 테스트한다.

### [KH-195] PID 재사용은 `(pid, create_time)`으로 가르고 `%SystemRoot%` 신뢰 경계와 동결 가능한 LOLBins는 따로 둔다 — 2-Pass 동결은 Attack Root 먼저

- **작성일**: 2026-12-21
- **관련 크레이트/파일**: `crates/blackwall-core/src/lineage.rs`, `crates/blackwall-svc/src/{freezer.rs,pipeline.rs,runtime.rs,artifacts.rs}`
- **태그**: `#security` `#windows-api` `#rust`
- **상황 / 증상**: Phase 4 Task 4-1: PID 하나만으로 부모를 찾던 기존 하향 BFS(`freezer.rs::process_tree`)는 PID 재사용과 부분 경로 위장(`C:\Windows\Temp\svchost.exe`, `C:\Windows2\System32\cmd.exe`)을 구분하지 못했고, 공격자가 `cmd.exe`·`curl.exe` 같은 자식 LOLBin에게 일을 나눠 주면 신호가 프로세스별로 쪼개져 합산 임계값(100)에 닿지 않았다.
- **원인**: PID는 재사용되고, 경로 접두사만 맞춰 보면 신뢰 경계가 뚫리며, `%SystemRoot%\System32\cmd.exe`는 OS 핵심(절대 동결 금지)도 아니고 완전 비신뢰(즉시 동결)도 아닌 중간 등급이다.
- **검증된 해결책**:
- `ProcessKey { pid, create_time_100ns }`로 키를 잡는다. 자식의 부모가 존재하되 부모의 생성 시각이 자식보다 **역전**되면(재사용 PID) 부모 연결을 끊는다. `LineageTable`은 4,096개 상한, TTL 초과분은 먼저 정리하고 그다음 가장 오래된 것을 축출한다.
  - `TrustClass`: `SelfProtected`(blackwall-svc/tray/wd-*), `TrustBoundary`(WinSxS, System32의 OS 바이너리, `Program Files/WindowsApps`의 `Code.exe`만), `SuspendableLolbin`(`%SystemRoot%` 아래라도 `cmd.exe`·`powershell.exe`·`curl.exe`·`wmic.exe` 등 — **동결 허용**), `Untrusted`.
  - 정규화는 `/`→`\`, 소문자, `\\?\` 제거. `is_under_system_root`는 `SystemRoot`(GetSystemWindowsDirectoryW → 환경변수 → `C:\Windows`) 경계에서 `\` 단위로만 비교해 `C:\Windows2\...`를 안에 있는 것으로 보지 않는다.
  - Attack Root = 계보를 위로(`MAX_UPWARD_DEPTH=16`) 올라가며 `TrustBoundary`/`SelfProtected`에 닿기 직전의 `Untrusted` 프로세스. 공격 트리의 모든 자손은 `ProcessGroupId = Attack Root pid` 하나를 공유해 `scorer`가 **트리 합산**한다.
  - 2-Pass 동결: 1패스에서 Attack Root를 먼저 `NtSuspendProcess`한 뒤 자식만 동결(루트가 살아 있으면 계속 스폰하므로). 2패스에서 `process_tree`를 다시 불러(툴헬프 스냅숏) 새로 생긴 PID를 추가 동결하고, Attack Root 메모리를 한 번 더 덤프한다(`attack_root_<pid>/`). `fully_frozen`은 Attack Root 동결 성공 여부.
  - ETW `ProcessStart`/`ProcessStop`으로 계보를 채우고(부모 pid와 생성 시각은 `process_identity` — Toolhelp + `GetProcessTimes`), 스냅숏 경로가 빠진 구간을 메운다.
- **재발 방지 주의사항**: Job Object 자식 열거 API는 다른 프로세스의 job 핸들을 얻을 수 없어 넣지 않았다 — 2패스 Toolhelp 재스윕이 스폰 경쟁을 덮는다. 신뢰 판정은 반드시 전체 경로 정규화 후 `SystemRoot` 경계에서 `\` 단위로 비교하라. LOLBin을 `TrustBoundary`로 묶으면 공격자가 `cmd.exe /c vssadmin delete shadows`를 시키고도 동결되지 않는다.
- **추가 검증(Windows CI 2026-12-21)**: 상향 추적은 `LineageTable::mark_boundary_pid`로 표시한 PID(서비스 자신 + `--protect-pid`로 받은 하네스 PID: CI의 pwsh/Runner.Worker)에서 멈춘다. 이 표시가 없으면 CI처럼 sim의 부모가 추적되지 않는 하네스 셸인 환경에서 공격 루트가 Runner.Listener까지 올라가 엉뚱한 프로세스를 동결한다. 보호 PID는 `class_of()`에서 `TrustBoundary`로 취급되고 `spawn_broker_boundary` 집계에서도 제외한다. Windows `process_tree`는 시그니처 `(protected, system_root, root, max_depth)`이며 `process_tree(pid, 0)`은 Attack Root 한 항목만 돌려줘 `describe_process`가 그 이미지를 얻는다(무재부팅 exe·CI를 거치며 확인).

### [KH-196] Read-Canary는 Pre-Create 이름 토큰과 `FILE_OPEN_BY_FILE_ID`만 통과시키고 Post-Create에서 FileId로 확인하라 — `BW_POLICY` 344 → 1884 레거시 상호호환

- **작성일**: 2026-12-21
- **관련 크레이트/파일**: `driver/blackwall_flt/{blackwall_protocol.h,blackwall_flt.c,blackwall_policy.c,blackwall_comm.c}`, `crates/blackwall-svc/src/{flt_port.rs,canary_deploy.rs}`, `crates/blackwall-core/src/read_canary.rs`
- **태그**: `#kernel` `#windows-api` `#security` `#rust`
- **상황 / 증상**: Phase 4 Task 4-2: 크레덴셜 스틸러는 파일을 바꾸지 않고 읽기만 한다. 쓰기 Pre-Create 게이트만 있던 미니필터는 데이터 읽기 오픈을 볼 수 없었고, 이름만 검사하면 `FILE_OPEN_BY_FILE_ID`나 하드링크로 우회된다. 정책 요청(`BW_POLICY`)은 344바이트 고정이었다.
- **원인**: 1) 모든 create에 Post-Create를 붙이면 오버헤드가 크다. 2) `FltQueryInformationFile(FileInternalInformation)`/`FltQueryVolumeInformation(FileFsVolumeInformation)`은 PASSIVE_LEVEL 전용이다. 3) Create의 `CreateOptions`(FILE_OPEN_BY_FILE_ID)와 DesiredAccess를 구분해야 한다. 4) 서비스와 드라이버를 다른 순서로 배포해도 깨지면 안 된다.
- **검증된 해결책**:
- **제로-IRP 게이트**: Pre-Create에서 `DesiredAccess & BW_READ_DATA_MASK`(FILE_READ_DATA|GENERIC_READ|GENERIC_ALL|MAXIMUM_ALLOWED)이고 디렉터리 오픈이 아니며, ① 이름이 패턴 `bw_rcanary`에 걸리거나 ② `Options & FILE_OPEN_BY_FILE_ID`일 때만 `FLT_PREOP_SUCCESS_WITH_CALLBACK`(Post-Create 호출). 속성 전용 오픈(`FILE_READ_ATTRIBUTES|READ_CONTROL|SYNCHRONIZE`)은 마스크에 없어 비용 0. 그 외 모든 create는 `FLT_PREOP_SUCCESS_NO_CALLBACK`.
  - **Post-Create FileId 확인**: `BwFileIdentity`가 `FltQueryInformationFile(FileInternalInformation).IndexNumber`(8바이트, 128비트 중 하위)와 `FltQueryVolumeInformation(FileFsVolumeInformation).VolumeSerialNumber`를 읽어 정책 테이블(최대 64개, 각 24B: serial u32 + FileId[16] + flags u32)과 비교. `KeGetCurrentIrql()!=PASSIVE_LEVEL`이면 `IrqlSkips`만 올리고 건너뛴다(버그체크 방지). 일치하면 `BW_OP_READ_CANARY`를 보내고, 서비스가 block을 답하면 **Post-Create에서 `Data->IoStatus.Status = STATUS_ACCESS_DENIED`**로 핸들을 무효화한다.
  - **하드링크 차단**: `IRP_MJ_SET_INFORMATION`의 `FileLinkInformation`/`FileLinkInformationEx`는 대상이 이름 패턴 또는 FileId로 허니토큰이면 `STATUS_ACCESS_DENIED`로 즉시 완료하고 `BW_OP_HARDLINK_DENY`를 통보한다(서비스는 `ReadCanaryAccess`로 채점).
  - **정책 레이아웃 호환**: `BW_POLICY` 344바이트는 그대로, 뒤에 `CanaryCount u32` + `64×24B`를 붙여 `BW_POLICY_PHASE4`(1884B)로 확장. 드라이버는 `Size==344`(레거시, 허니토큰 없음)와 `Size==1884` 둘 다 받는다. `BwMessageNotify`의 풀 할당 크기도 `BW_POLICY_BYTES`로 늘리고 `InputBufferLength` 상한을 그 값으로 바꿔야 한다(안 그러면 1884B 요청이 먼저 거절된다). `ExAllocatePool2`가 0으로 채우므로 짧은 요청의 꼬리는 자연히 0.
  - **허니토큰 배치**: `*.bw_rcanary`(예: `.env.bw_rcanary`, `id_ed25519_bw_rcanary.pem`, `wallet_seed_bw_rcanary.txt`) — 실제 `.env`/`.ssh`/`.aws` 파일은 건드리지 않고, 내용은 `BWLK-READ-CANARY` 헤더 + 더미. `create_new`로만 쓰고 심볼릭 링크 자리는 거부. 배치 후 `BY_HANDLE_FILE_INFORMATION`으로 `(dwVolumeSerialNumber, nFileIndexHigh/Low)`를 모아 `PolicyRequest::with_read_canaries`로 보낸다.
  - 유저모드 WARN 폴백: 드라이버 미로드 시 `--doctor read-canary`가 `read-canary: driver not loaded, read tripwire passive` WARN(FAIL 아님).
- **재발 방지 주의사항**: Post-Create에서 상태를 바꿔 op를 실패시키는 것은 Create에서만 안전하다. `FltQuery*`는 IRQL 가드 없이 부르면 PASSIVE 위반이다. 경로 해시·FileId 테이블은 고정 상한(64)을 지키고 정책 재적용 때 통째로 교체하라. `is_phase4_trip()` op는 서비스의 `run_reader`가 block으로 답해야 한다(안 그러면 읽기/볼륨 차단이 통과된다).

### [KH-197] `GetExtendedTcpTable`의 포트는 네트워크 바이트 오더이고 UDP owner-PID 테이블에는 원격 주소가 없다 — WFP `RemoteIpV4`는 호스트 바이트 오더 `FWP_UINT32`

- **작성일**: 2026-12-21
- **관련 크레이트/파일**: `crates/blackwall-svc/src/{sockets.rs,wfp.rs}`, `crates/blackwall-core/src/exfil.rs`
- **태그**: `#windows-api` `#wfp` `#performance` `#rust`
- **상황 / 증상**: Phase 4 Task 4-3: 무암호화 유출은 파일 수정이 전혀 없어 기존 신호가 0이다. 보호 폴더 파일 50개 이상을 10초 안에 읽고 소켓으로 내보내는 트리를 잡아야 하면서, `cargo`/`git`/`rg`가 수천 파일을 읽는 것과 구분해야 했다.
- **원인**: ① WFP 유저모드 `ALE_AUTH_CONNECT`에는 PID 조건이 없고(AppId/원격 IP만) 이미 ESTABLISHED된 연결은 새 connect 필터로 끊기지 않는다. ② 시스템 LOLBin에 전역 `AppId` 차단을 걸면 사용자의 모든 PowerShell/curl이 먹통이 된다. ③ 256비트 블룸 필터는 50개 삽입이면 포화되어 고유 파일 집계가 무너진다. ④ IPHLPAPI 구조체는 바이트 오더가 섞여 있다.
- **검증된 해결책**:
- **Gate 1**: ETW `Kernel-File` create 중 쓰기 비트 없고 읽기 비트 있는 것을 `EtwOutcome::FileRead`로 경보(쓰기 귀속 캐시는 건드리지 않는다). `ExfilReadTracker`(1,024 슬롯 × ~160B, 슬롯당 1,024비트 인라인 블룸 4-프로브 + FNV-1a)가 보호 폴더 내부 경로만, Attack Root 그룹 단위로 고유 파일을 센다. 10초 윈도우에 50개 도달 시 `MassUniqueRead`(+45)를 **그룹당 윈도우당 1회만** 기록(45 < 60 → 단독 동결 불가). `git`/`rg`/`cargo` 보호의 핵심은 이 Cap.
  - **Gate 2**: `ExfilSuspect` 승격 트리에만 `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)`/`GetExtendedUdpTable(UDP_TABLE_OWNER_PID)`(IPv4+IPv6)으로 트리 소속 모든 PID의 소켓을 본다. `ESTABLISHED`(5)/`SYN_SENT`(3)만 outbound. 루프백·링크로컬·미지정·멀티캐스트 제외, CI 훅 `--test-exfil-loopback-port <PORT>`일 때만 `127.0.0.1:<PORT>`를 외부로 간주. 일치 시 `ExfilOutboundConfirmed`(+65 → 45+65=110 Critical).
  - **0순위 격리**: ① `SetTcpEntry(MIB_TCPROW_LH{State=MIB_TCP_STATE_DELETE_TCB(12)})`로 그 PID의 활성 외부 IPv4 TCP 세션을 즉시 절단. ② WFP `exfil_block_specs(remote, app_id)`: 원격 IP 차단(`ConnectV4`는 `Condition::RemoteIpV4`, 값은 `FWP_UINT32` + **호스트 바이트 오더 `u32::from_ne_bytes(octets)`**; IPv6는 `FWP_BYTE_ARRAY16_TYPE` 포인터 — `OwnedValues::address_v6`가 add 호출 동안 박스를 붙잡는다). `AppId(image)`는 `is_system_binary`가 아닐 때만 추가. ③ 2-Pass 동결.
  - **IPHLPAPI 함정**: `dwLocalPort`/`dwRemotePort`는 네트워크 바이트 오더의 하위 16비트(`u16::from_be((raw & 0xFFFF) as u16)`). `dwRemoteAddr`(v4)는 `to_ne_bytes()`가 옥텟 순서. 테이블 행 읽기는 오프셋 4부터 `ptr::read_unaligned`(헤더가 u32라 정렬이 4). UDP owner-PID 테이블에는 원격 주소가 없어, `0.0.0.0`/`::`도 루프백도 아닌 로컬 주소에 바인드된 UDP만 outbound로 보고 그 주소를 remote로 쓴다.
  - 단위 테스트: `MassUniqueRead` 단독 45(동결 없음), 부모 읽기+자식 `curl` 소켓→110 동결·`BlockRemote`·자식 `Suspend`, 루프백은 훅 포트에서만 외부.
- **실제 Windows ETW Create의 함정(KH-200 실측)**: `Microsoft-Windows-Kernel-File` Create(ID 12)의 `CreateOptions`는 **ZwCreateFile options 워드**다 — 상위 8비트=disposition(`0x01000060` = FILE_OPEN<<24 | SYNCHRONOUS_IO_NONALERT | NON_DIRECTORY_FILE), 하위 24비트=옵션(0x1=FILE_DIRECTORY_FILE)이고 `DesiredAccess`가 **없다**. 그래서 "읽기 비트가 있는 create"로 읽기 오픈을 판별하던 초기 구현은 오탐도 정탐도 못 했다. 수정: create에서 `GENERIC_WRITE`(비트30 — 실제 options 워드에는 절대 없음, mock/구식 필드 전용)만 쓰기 오픈으로 보고, 디렉터리 오픈(`options & FILE_DIRECTORY_FILE`)을 뺀 모든 create는 `FileRead` 후보로 올린 뒤 **런타임이 protected root·제외 테이블(explorer/인덱서/AV)·보호 PID로 거른다**. `FILE_WRITE_DATA`(0x2)=FILE_WRITE_THROUGH, `FILE_APPEND_DATA`(0x4)=FILE_SEQUENTIAL_ONLY와 충돌하므로 쓰기 판정에 low 비트를 쓰지 않는다. 모든 create가 후보가 되므로 `note_read_open`은 `describe_process`(Toolhelp 스냅숏)를 먼저 부르지 말고 ETW가 채운 `lineage.image_of`로 이미지를 얻어야 한다(`image_for`, 없을 때만 스냅숏).
  - **키워드 마스크 실물(가장 큰 원인)**: `Microsoft-Windows-Kernel-File` 실제 키워드는 `FILENAME=0x10, FILEIO=0x20, OP_END=0x40, CREATE=0x80, READ=0x100, WRITE=0x200, DELETE_PATH=0x400, RENAME_SETLINK_PATH=0x800, CREATE_NEW_FILE=0x1000`다. 초기 코드는 `CREATE=0x2, FILENAME=0x4, WRITE=0x10`으로 잘못 적어 둔 탓에 세션에 실제로는 `FILENAME`만 걸려 `NameCreate`/`NameDelete`만 들어왔고 Create/Write 레코드는 한 건도 오지 않았다(경로는 `NameCreate`의 `FileKey`로 채워져 겉으로는 동작하는 것처럼 보였다 — `etw_stats pushed`가 시뮬레이터의 초당 오픈 수와 맞는지가 진단 지표). 마스크를 실제 값으로 고치고 `CREATE|WRITE|DELETE_PATH|RENAME`을 켠다(READ 0x100은 계속 제외). 켠 직후에는 Volume-wide create/write가 흘러들어 경량 조기 탈출(`is_protected_path`·`lineage.image_of`)이 중요해진다.
  - **NT 장치 경로 → DOS 경로**: ETW `FileName`은 `\Device\HarddiskVolume3\...`인데 보호 루트는 `C:\...`다. `dos_path()`가 `QueryDosDeviceW`(A:..Z:, OnceLock 캐시)로 장치 접두사를 드라이브 문자로 바꾸고 `\??\`도 벗긴다. `is_protected_path`, `note_read_open`, `note_file_write_event` 입구에서 통일해 변환하고 파일 읽기(`read_header`)도 변환된 경로로 한다.
  - **루프백 WFP 블록 금지**: CI 훅 포트로 잡힌 원격지가 루프백이면 원격 IP 전역 차단(`127.0.0.1`)을 만들지 않고 비시스템 이미지 AppId 필터만 건다. 그러지 않으면 이후 스모크의 로컬 TCP가 모두 막힌다(`exfil_block_specs`: remote.is_loopback()이면 원격 IP 스펙 생략, app_id None이면 빈 목록).
- **재발 방지 주의사항**: 블룸 필터 비트 수를 줄이면 임계값(50) 자체가 거짓 중복으로 막힌다(256비트 3-프로브는 기대 거짓양성 ~2건/50). WFP 새 필터는 반드시 기존 `FilterLayer::ALL`과 같은 `SUBLAYER_KEY` 안에서 만들어야 `--unisolate`의 `FwpmSubLayerDeleteByKey0`가 `FWP_E_IN_USE`로 실패하지 않는다. `unblock_process`는 같은 pid의 multiple entry를 모두 지워야 한다(원격 IP 필터가 두 번째 entry). `Condition::RemoteIpV4` 값은 호스트 오더.

### [KH-198] Safetensors 헤더는 byte[8]이 여는 중괄호인지만 본다(공백 허용) — HeaderDestruction은 매직 소실과 첫 4 KiB 엔트로피 ≥ 7.2 동시 충족일 때만 1회 기록

- **작성일**: 2026-12-21
- **관련 크레이트/파일**: `crates/blackwall-core/src/high_entropy.rs`, `crates/blackwall-svc/src/{runtime.rs,etw.rs}`
- **태그**: `#security` `#rust` `#etw`
- **상황 / 증상**: Phase 4 Task 4-4: 와이퍼 확장(`bcdedit bootstatuspolicy ignoreallfailures`, `wbadmin delete systemstatebackup|backup`, PowerShell `Get-CimInstance Win32_ShadowCopy | Remove-CimInstance` 등)과 간헐적 암호화(첫 4 KiB만 난수로 덮는 ENCFORGE형) 탐지. 기존 `BENIGN_CONTAINERS` 억제 때문에 `.zip/.gguf/.sqlite` 쓰기 고엔트로피는 점수가 0이었다.
- **원인**: ① ETW `Create`(쓰기 비트)와 이후 `Write` op가 **둘 다** `EtwOutcome::Attributed`로 오므로 매직 캡처(오픈)와 파괴 검증(쓰기)이 같은 콜백에서 순서대로 처리돼야 한다. ② `$_.Delete()`는 토큰화하면 `$_.delete`가 되어 `delete`와 같지 않다. ③ `^` 캐럿 난독화는 토큰 양끝이 아니라 중간에도 온다(`vs^sadmin`). ④ Safetensors 헤더는 여는 중괄호 바로 뒤에 큰따옴표가 온다고 가정하면 공백(`{ `)·빈 헤더(`{}`)를 놓친다.
- **검증된 해결책**:
- `detect_recovery_disable` 확장(새 파서 없음): `tokenize`에서 `^`를 전부 제거, `bcdedit_bootstatuspolicy_ignores_failures`, `wbadmin delete (catalog|systemstatebackup|backup)`, `cim_shadow_copy_delete`(getter `get-ciminstance|gcim|get-wmiobject|gwmi`가 `win32_shadowcopy` 앞, remover `remove-ciminstance|rcim|remove-wmiobject|rwmi|delete|*.delete`가 뒤). 기존 정상 명령(`vssadmin list shadows`, `bcdedit /enum`, `recoveryenabled Yes`, `wbadmin start backup`, `gcim win32_shadowcopy`)은 그대로 None. `Signal::RecoveryDisableCmd` 가중치 80→100.
  - `KnownMagicKind::from_header`: GGUF, ZIP `PK\x03\x04`, 7z `37 7A BC AF 27 1C`, PNG 8B, JPEG `FF D8 FF`, PDF `%PDF-`, Parquet `PAR1`, SQLite `SQLite format 3\0`(16B), Safetensors(`u64 LE N`, `0 < N <= 100_000_000`, `byte[8] == b'{'` — 공백/빈 헤더 허용). `.lance`의 `LANC`는 footer(마지막 40B)라 테이블에 넣지 않는다.
  - `OpenMagicCache`(고정 512슬롯 LRU, 경로는 소문자·`\` 정규화): 쓰기 권한 오픈 시 파일 크기 ≥ 4,096B이면 첫 16B로 매직을 기록. 이후 같은 경로 이벤트에서 첫 4 KiB를 다시 읽어 `KnownMagicKind::from_header`가 **원래와 달라졌고** `shannon_entropy(4KiB) >= 7.2`이면 `HeaderDestruction`(+45, 파일당 1회 — `check_header`가 항목을 제거)을 반환. 매직이 사라졌지만 엔트로피가 낮으면(정상 형식 변경) 항목만 제거하고 0점. SQLite 트랜잭션(매직 유지)과 atomic save(새 임시 파일도 유효 매직)는 0점.
  - 서비스 연결: `Attributed { pid, path }` → `Runtime::note_file_write_event` → 미추적이면 헤더 캡처, 추적 중이면 `check_header` → `score_and_respond(HeaderDestruction)`. 3파일 = 135 ≥ 100 Critical.
  - 와이퍼 명령줄 검증은 절대 실제 `vssadmin`/`bcdedit`를 실행하지 않고 문자열 벡터 단위 테스트로만 한다. 볼륨 차단은 미니필터 계층(`IRP_MJ_FILE_SYSTEM_CONTROL`의 `FSCTL_LOCK_VOLUME`/`FSCTL_DISMOUNT_VOLUME`, `\Device\HarddiskVolumeN` 직접 쓰기 오픈)이며 raw `\\.\PhysicalDriveN`은 이 계층 범위 밖(TDD §7.4).
- **재발 방지 주의사항**: 헤더 캡처는 ETW 쓰기-오픈 이벤트가 드레인된 시점에 디스크에서 읽는다 — 한 서비스 틱(50 ms) 안에 오픈과 파괴가 모두 끝나면 원래 매직을 볼 수 없다(커널 측 캡처가 다음 단계). 시뮬레이터와 CI는 오픈 후 ETW 드레인보다 긴 대기를 둔다(KH-200). `ReadCanary`/`VolumeTamper`/`HardlinkDeny` op는 서비스가 block으로 답한다.
- **Windows 실측 보강(2026-12-21)**: 실제 ETW Create에는 쓰기 비트가 없으므로 "쓰기 오픈에서 매직 캡처"는 실전에서 `Write` 수정 이벤트의 `Attributed`로만 온다 — `note_file_write_event`는 변환된 DOS 경로로 `is_protected_path`를 통과시킨 뒤 미추적 파일이면 현재 헤더를 기록하고, 추적 중이면 4 KiB를 다시 읽어 검증한다. `HeaderDestruction` 채점에는 생성된 파일 경로가 아니라 `describe_process(pid).image_path`를 넘겨야 WFP 이미지 격리·제외 판정이 맞는다.

### [KH-199] 무재부팅 원클릭 `.exe`는 `csc.exe`로 만든 C# 5 런처가 내장 MSI를 풀어 트레이→minifilter→서비스 순으로 내리고 `REBOOT=ReallySuppress`로 msiexec한 뒤 `explorer.exe`로 트레이를 되살린다

- **작성일**: 2026-12-21
- **관련 크레이트/파일**: `installer/{inplace-launcher.cs,build-exe.ps1,BlackWall.wxs}`, `docs/release-workflow-template.yml`
- **태그**: `#tooling` `#windows-api` `#updater`
- **상황 / 증상**: 사용자가 PC를 재부팅하기 어려운 상태에서 CloudVault처럼 설치 `.exe` 하나만 눌러 새 버전으로 갈아끼워 달라고 했다. 기존 MSI는 트레이를 닫고 서비스를 재시작하지만, 드라이버/서비스/트레이가 파일을 잡고 있으면 Windows Installer가 재부팅(3010)을 요청할 수 있고, 업그레이드 뒤 트레이를 비승격으로 다시 띄우는 것도 필요했다.
- **원인**: Windows Installer는 자체적으로 비승격 세션 1 프로세스를 띄울 수 없고, `msiexec`의 기본값은 Restart Manager를 켜 재시작을 예약할 수 있다. 업데이트용 Rust 코드(`app_update.rs`)는 서명된 MSI 자동 업데이트용으로 그대로 두고, 수동 설치 경로를 별도 래퍼로 만드는 것이 안전하다.
- **검증된 해결책**:
- `installer/inplace-launcher.cs`: C# WinExe(**C# 5 문법만** — .NET Framework 4.x의 내장 `csc.exe`가 컴파일). MSI를 `/resource:<msi>,BlackWall.msi`로 내장 → 비관리자면 `ShellExecuteW(..., "runas", ...)`로 자기 승격 → `%ProgramData%\BlackWall\Staging\inplace`에 MSI 추출 → **트레이 WM_CLOSE(5초 뒤 kill) → `fltmc unload BlackWallFlt` → `sc stop BlackWall`(STOPPED 30초 대기)** 순서 → `msiexec /i <msi> /qn /norestart /l*v <log> REBOOT=ReallySuppress REBOOTPROMPT=Suppress MSIRESTARTMANAGERCONTROL=Disable MSIDISABLERMRESTART=1 MSIRMREBOOT=1 REINSTALLMODE=vomus` → 종료 코드 0/3010/1641 모두 성공으로 간주(재부팅 안 함) → `sc start BlackWall`(RUNNING 20초 대기) → `explorer.exe "<install>\blackwall-tray.exe"`로 **비승격** 트레이 재기동 → 추출 MSI 삭제, 로그 보존, MessageBox(실패 경로는 이전 서비스 재기동).
  - `installer/BlackWall.wxs`: 같은 속성(`REBOOT=ReallySuppress` 등)을 패키지 기본값으로 선언해 손으로 `msiexec /i` 해도 재부팅을 요구하지 않게 했고, major upgrade·`CloseApplication`·`ServiceControl Stop="both" Wait="yes"`는 그대로 유지.
  - `installer/build-exe.ps1`: `build-msi.ps1`(기존 MSI가 있으면 `-MsiPath`로 재사용) → `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe`(없으면 32비트 Framework) `/target:winexe /platform:anycpu /optimize+ /resource:<msi>,BlackWall.msi /out:<exe>` → EXE가 MSI보다 큰지 검증.
  - 파이프라인: `docs/release-workflow-template.yml`에 `build-exe.ps1` 단계와 `BlackWall-Setup-x64.exe` 자산 업로드를 추가(개발 토큰에 `workflows` 권한이 없어 `.github/workflows/release.yml` 복사는 소유자/협업 에이전트 몫 — KH-021). 자동 업데이트 클라이언트와 매니페스트는 MSI 그대로다(서명 대상 불변).
- **재발 방지 주의사항**: `csc.exe` v4.0.30319는 C# 5다 — 문자열 보간, `?.`, `nameof`, 식 본문 멤버를 쓰면 컴파일에 실패한다. PowerShell 5.1에서 자식 프로세스 출력 수집은 `& ... 2>&1`이 아니라 `Start-Process -RedirectStandardOutput/-RedirectStandardError`로 하라(stderr가 종료 오류가 된다, 이슈 #15). `explorer.exe <경로>`는 승격 프로세스에서 불러도 로그인 사용자 세션의 비승격 인스턴스에 위임되어 트레이가 비승격으로 뜬다. 서비스 종료는 반드시 정상 `sc stop`으로 — 강제 종료는 동결된 프로세스를 풀지 못한다.

### [KH-200] Phase 4 시뮬레이터 스모크는 드라이버 유무로 read-canary를 분기하고, ETW 드레인 틱보다 긴 대기를 둬야 헤더 캡처가 이긴다

- **작성일**: 2026-12-21
- **관련 크레이트/파일**: `crates/blackwall-sim/src/{main.rs,phase4_scenarios.rs}`, `scripts/ci-smoke-windows.ps1`
- **태그**: `#tooling` `#vm-test` `#etw`
- **상황 / 증상**: Phase 4 Task 4-5: `blackwall-sim`에 4개 신규 시나리오(`multi-spawn`, `read-canary`, `agent-exfil --exfil-port`, `header-corrupt`)를 넣고 `scripts/ci-smoke-windows.ps1`에 붙였을 때, GitHub `windows-latest`는 minifilter가 로드되지 않는 환경이라 read-canary가 다른 결과를 낸다. 헤더 파괴 시나리오는 간헐적으로 헤더 캡처를 놓칠 수 있었다.
- **원인**: ① `windows-latest`에는 `blackwall_flt.sys`가 없어 `flt_port_connected`가 없다 → 데이터 읽기로는 동결되지 않는 것이 정상(패시브 폴백). ② 서비스 ETW 드레인은 50 ms tick이므로 시뮬레이터가 열자마자 첫 4 KiB를 덮으면 쓰기-오픈 이벤트가 드레인될 때는 이미 매직이 사라져 있다. ③ 에이전트 유출은 실제 인터넷 없이 외부 소켓을 만들어야 한다.
- **검증된 해결책**:
- 시뮬레이터(`phase4_scenarios.rs`): `multi-spawn`은 자기 exe를 `--internal-worker <i>`로 3개 스폰(자식은 stdout을 버리고 샌드박스 데코이만 덮어씀), `read-canary`는 샌드박스에 `*.bw_rcanary`가 없으면 만들고 `File::open`(FILE_READ_DATA) 반복, `agent-exfil`은 더미 64개를 한 번 심고(쓰기) 400 ms 뒤부터는 읽기만 반복하며 `127.0.0.1:<port>`로 전송, `header-corrupt`는 유효 매직 4종 1 MiB 파일을 심고 파일마다 write 핸들 오픈 → **350 ms 대기(ETW 드레인)** → 첫 4 KiB만 난수로 덮기 → 350 ms 대기. `--mode`를 `--scenario` 별칭으로 허용.
  - CI(`ci-smoke-windows.ps1`): 메인 서비스 인수에 `--test-exfil-loopback-port 45123`을 추가하고, Phase 4 블록(16-ter)에서 각 시나리오를 띄워 서비스 로그의 `msg="detection" pid=<pid>`를 기다린 뒤 트레이 `false-positive-resume`/`terminate`로 정리한다. `read-canary`는 로그에 `flt_port_connected`가 있으면 동결을, 없으면 종료 코드 3(패시브)과 허니토큰 무결성(`BWLK-READ-CANARY`)+`read_canaries_deployed` 로그를 확인한다. `agent-exfil`은 `Start-Job`으로 TCP 리스너를 띄우고 로그에 `exfil_outbound_confirmed`·`mass_unique_read`를 확인, `header-corrupt`는 `header_destruction`을 확인한다.
  - 닥터: 17번째 `read-canary` 검사(허니토큰 무결성 FAIL, 없음 WARN, 드라이버 미로드 WARN, `--test-exfil-loopback-port` 활성 시 WARN + 포트 명시). 스모크의 `checks=16`→`checks=17` 단언과 필수 id 목록을 함께 갱신.
  - EXE 빌드 스모크(`Invoke-ExeBuild`): `build-exe.ps1`을 `Invoke-NativeCaptured`(powershell.exe는 네이티브라 `-Arguments`)로 실행해 exit 0, EXE > MSI 크기, 컴파일된 UTF-16 문자열에 `BlackWall.msi`·`REBOOT=ReallySuppress`가 들어 있는지 확인.
- **CI 운영에서 드러난 함정들(2026-12-21, 7~8차 CI 수정 끝에 확인)**:
  - **allowlist 오염**: 메인 시나리오의 오탐 재개(`false-positive-resume`)가 `blackwall-sim.exe` 경로를 allowlist에 추가한다(by path). 이후 Phase 4 시나리오가 같은 exe를 쓰면 `event_ignored reason=user_allowlisted`가 되어 아무리 읽고 써도 동결되지 않는다. 해결: 시나리오마다 샌드박스에 **다른 이름의 사본**(`bw-p4-ms-sim.exe`, `bw-p4-rc-sim.exe`, `bw-p4-exfil-sim.exe`, `bw-p4-hc-sim.exe`)을 복사해 실행한다. 시나리오별로 이름이 달라야 앞 시나리오의 재개가 뒤 시나리오를 면제하지 않는다.
  - **다중 작성자 귀속**: `io_delta_owner`는 상위 두 후보가 비슷하면(2배 미만) 귀속을 포기한다. 워커 3개가 모두 데코이를 쓰면 `io_delta_candidates`가 동점이 되어 `unattributed_canary_event`가 된다. 따라서 multi-spawn 시뮬레이터는 **워커 0만 기록**하고 나머지는 대기한다 — 공격 트리(Attack Root=부모)는 한 명만 잡혀도 전부 동결된다. 반대로 CI 셸이 자체 출력으로 I/O 델타 최상위에 오르면 보호 PID로 무시되므로, 스모크 루프에서는 로그를 통째로 다시 읽는 폴링을 피한다(읽기 카운터는 쓰기 델타에 안 들어가지만 셸 출력은 들어간다).
  - **메인 서비스 수명 150초**: 스모크의 메인 서비스는 `--max-seconds 150`이다. 실패한 시나리오 대기(25+20+20초)를 그대로 기다리면 서비스가 중간에 스스로 종료해 이후 단계(16b GUI 없음 허용 목록 재로드 등)까지 연쇄 실패한다. 대기 상한을 짧게(12~15초) 두고 각 시나리오 `--run-seconds`도 12초로 줄여 정상 경로에서 총 소요가 150초 안에 들게 한다.
  - **UTF-16 검사 정렬**: 컴파일된 .NET exe의 사용자 문자열 힙은 홀수 오프셋에서 시작할 수 있어 `Encoding.Unicode.GetString(bytes)` 한 번으로는 못 찾는다. 오프셋 0과 1 두 정렬로 디코드해 찾는다. `csc.exe`(Framework 4.x)는 C# 5만 받는다.
  - **드라이버 `BW_POLICY_BYTES` 재정의 금지**: 헤더에 기존 레거시 매크로가 있으므로 Phase 4 크기는 `BW_POLICY_PHASE4_BYTES`(1884)로 새 이름을 쓴다. 재정의하면 `C_ASSERT(sizeof(BW_POLICY)==BW_POLICY_BYTES)`가 음수 첨자로 깨진다. `blackwall_comm.c`의 풀 할당·`InputBufferLength` 상한은 `BW_POLICY_PHASE4_BYTES`를 쓴다.
- **재발 방지 주의사항**: 새 doctor 검사를 추가하면 `doctor.rs`·`support_bundle.rs` 테스트뿐 아니라 `ci-smoke-windows.ps1`의 고정 개수(`checks=16`)·필수 id 목록도 함께 고쳐야 한다. 시뮬레이터-서비스 이벤트 경합은 이벤트가 드레인될 시간(350 ms)을 두거나 서비스 쪽에서 인정하는 순서를 고정해야 한다. `windows-latest`에서 드라이버가 필요한 검증은 반드시 드라이버 없음 분기를 정상 경로로 가져야 한다.

### [KH-201] `Kernel-File` `Cleanup`/`Close`로 `FileObjectTracker` 엔트리를 evict하고 `NameCreate`의 `FileKey`를 `FileObject`로 쓰지 마라 — DwarfAxe 오탐

- **작성일**: 2026-12-21
- **관련 크레이트/파일**: `crates/blackwall-svc/src/etw.rs` (`FileObjectTracker`, `CanaryFileObjects`, `admit_to_queue`, `windows_impl::decode`)
- **태그**: `#etw` `#windows-api` `#security`
- **상황 / 증상**: 이슈 #35 — 실기 1.3.0에서 정식 서명된 `DwarfAxe.exe`(메이플스토리 오버레이)의 일반 파일 쓰기가 카나리 `zzz_bw_canary_03.pdf` 수정(`etw_canary_write pid=22412 path=\Device\HarddiskVolume2\ProgramData\BlackWall\Protected\zzz_bw_canary_03.pdf operation=write`)으로 오탐되어 점수 100·WFP 차단됐다. 같은 로그에서 System(pid 4) 1,792건·brave.exe 113건도 같은 카나리에 오귀속됐고, 카나리의 `LastWriteTime`은 이틀 전 그대로였다.
- **원인**: ① `is_consumed_event`가 `Close`(14)를 드롭해 `FileObjectTracker` 엔트리가 5분 TTL까지 남았다. Windows는 `FILE_OBJECT` 메모리를 풀에 반납하고 다음 open에 같은 주소를 재할당하므로, 재할당된 주소를 쓰는 다른 프로세스의 `Write`(16)가 옛 경로(카나리)로 resolve됐다. ② `NameCreate`(10)/`NameDelete`(11) 페이로드는 `FileKey`(파일 **이름**의 핸들, PerfView 주석: "a handle that represents a file NAME (not an open file)")만 싣는데, 디코더가 `FileObject`가 없으면 `FileKey`를 `file_object`로 대체해 `op=Create`와 함께 tracker에 넣었다 — `Write`의 `FILE_OBJECT`와 다른 값 스페이스가 같은 표에 섞였다. ③ `FILE_OBJECT` 주소를 다시 쓸 때 `order`에 옛 슬롯이 남아 살아 있는 엔트리를 먼저 축출하는 중복 슬롯 문제(다른 구현의 리뷰에서 지적된 함정)도 `remove`가 `order`를 정리하도록 막았다.
- **검증된 해결책**:
  - `FILE_CLEANUP_ID = 13`·`FILE_CLOSE_ID = 14`를 `is_consumed_event`에 포함. `decode_record`는 둘 다 `KernelEvent::FileObjectReleased { file_object }`로 디코드하고 `EtwProcessor::on_event`가 `tracker.remove(object)` 후 `EtwOutcome::Ignored("file_object_released")`. `Cleanup`(마지막 핸들 닫힘)이 보통 먼저 오고 `Close`(마지막 참조 해제, IRP_MJ_CLOSE)가 뒤따른다 — 둘 중 먼저 오는 것이 지우고 다른 하나는 no-op(PerfView 실시간 세션도 `FileIOCleanup`에서 `Remove(data.FileObject)`를 한다). `Kernel-File`의 `Write`는 발행 스레드가 `NtWriteFile`에서 이벤트를 남기고 핸들이 열려 있는 동안이므로, 핸들이 닫힌 뒤의 캐시 매니저 페이징 쓰기(pid 4)는 작성자가 아니다 — 그게 오히려 소음이었다.
  - **큐 예산**: `Close`/`Cleanup`은 기계 전체에서 초당 수천 건이다. 전부 큐(8,192)에 넣으면 `Create`/`Write` 레코드를 밀어낸다. `CanaryFileObjects`(상한 1,024, FIFO)를 콜백과 프로세서가 공유해, 콜백이 `Create`(12)의 `FileName`이 `canary::is_canary_path`일 때만 그 `FileObject`를 기억하고 `Cleanup`/`Close`는 `claim(object)`가 참일 때(그 객체의 첫 해제)만 큐로 보낸다(`admit_to_queue`). `Cleanup`/`Close`의 스키마 조회는 `FileObject` 한 필드만 파싱하고, 일반 파일의 close는 큐 슬롯을 쓰지 않는다.
  - `NameCreate`/`NameDelete` 디코드 결과는 `file_object: None`(FileKey를 FileObject 자리에 넣지 않는다). `FileObjectTracker::remove`는 `order.retain`으로 같은 키의 옛 슬롯을 지워 재사용 주소가 다시 insert돼도 라이브 엔트리가 먼저 축출되지 않게 하고, 단위 테스트 `an_evicted_file_object_can_be_tracked_again_without_duplicating_its_order_slot`로 고정.
- **재발 방지 주의사항**: 포인터/핸들 주소로 커널 객체를 추적하는 표는 반드시 **해제 이벤트에서 evict**해야 한다. TTL은 해제를 대신하지 못한다. 서로 다른 식별자(`FileObject` vs `FileKey`)를 같은 키 공간에 넣지 마라. 고빈도 해제 이벤트를 소비할 때는 관심 객체만 통과시키는 필터를 큐 앞에 둬야 다른 탐지 레코드가 굶지 않는다. 같은 함정을 피하려면 이벤트 13/14를 켜는 키워드(`FILEIO 0x20`)가 이미 세션에 포함돼 있어야 한다.

### [KH-202] ETW 카나리 터치의 이중 가드 — 배포된 카나리의 결정적 바이트와 비교해 "변하지 않음"을 증명할 때만 무시하라

- **작성일**: 2026-12-21
- **관련 크레이트/파일**: `crates/blackwall-svc/src/canary_guard.rs` (신규), `crates/blackwall-svc/src/main.rs`(ETW 드레인 루프)
- **태그**: `#etw` `#security`
- **상황 / 증상**: 이슈 #35의 핵심 증거 — ETW가 `etw_canary_write`를 찍었는데 카나리 파일은 전혀 바뀌지 않았다. tracker 수정만으로는 그 순간의 실제 파일 상태와 교차 검증하지 않으므로, 다른 경로(큐 드롭으로 Close 레코드 소실, 5분 TTL 사이의 오래된 엔트리 등)로 같은 오탐이 남을 수 있다.
- **원인 / 전제**: 카나리 4종은 `canary::generate_content(spec)`이 이름(`CanarySpec`)만으로 **결정적**으로 만드는 8 KiB 문서다. 그래서 "변했는가"는 기준 스냅샷 없이 파일 바이트를 다시 계산해 비교하는 것만으로 증명된다.
- **검증된 해결책**: `canary_guard::verify_canary_change(path) -> CanaryState::{Changed(reason), Pristine, Unverifiable(reason)}`.
  - 경로는 `runtime::dos_path`로 NT 장치 경로를 드라이브 경로로 바꿔 읽고, 파일 이름이 정규 카나리(`CanarySpec::parse`)일 때만 기대 바이트를 만든다.
  - `symlink_metadata` → 링크(`replaced_by_link`)·없음(`missing` = 삭제/이름 변경)·길이 다름(`size_changed` = 시뮬레이터의 truncate 후 12 KiB 쓰기) → `Changed`. 길이가 같을 때만 `take(expected.len()+1)`로 상한을 두고 읽어 바이트 비교 → 다르면 `content_changed`, 같으면 `Pristine`.
  - `Unverifiable`(정규 이름이 아닌 `.locked` 쌍둥이, 열기/읽기 실패)는 **탐지를 유지**한다. "변하지 않음을 증명한 경우에만 무시"다 — 놓친 공격이 여분의 경고보다 비싸다.
  - `main.rs`의 ETW 드레인에서 `EtwOutcome::CanaryTouched`가 나오면 `canary_guard::is_pristine_decoy(&path)`일 때만 `etw_canary_write_unconfirmed`(reason=decoy_pristine)를 남기고 `continue` — `etw_canary_writes` 카운터·스코어러·대응은 건드리지 않는다. 실제 수정(시뮬레이터·실제 랜섬웨어)은 바이트가 다르므로 기존처럼 `etw_canary_write`와 동결로 이어진다. minifilter(`flt_canary_blocked`)는 쓰기가 디스크에 닿기 전에 차단될 수 있어 이 가드를 적용하지 않는다(별도 경로).
  - 단위 테스트: 손대지 않은 카나리 Pristine, truncate/성장 `size_changed`, 같은 크기 1바이트 변경 `content_changed`, 삭제 `missing`, `.locked` 쌍둥이 Unverifiable, 심볼릭 링크 `replaced_by_link`.
- **재발 방지 주의사항**: 카나리 내용/크기를 바꾸는 배포·자가치유가 생기면 이 기대치도 함께 바뀐다. `generate_content`의 결정성(같은 `CanarySpec`이면 같은 바이트)을 깨지 마라. 진단 로그의 `etw_canary_write_unconfirmed`가 늘면 tracker evict 경로(큐 드롭 등)를 먼저 의심하라.

### [KH-203] 동결 실패 + WFP 차단 단독도 격리 상태로 기록하고 해제 버튼을 열어라 — `fully_frozen`만으로 산출물을 가르지 마라

- **작성일**: 2026-12-21
- **관련 크레이트/파일**: `crates/blackwall-core/src/pipeline.rs` (`ResponseOutcome::network_isolated`·`isolated_without_freeze`), `crates/blackwall-svc/src/runtime.rs` (`FrozenRecord::suspended`, `isolated`), `crates/blackwall-core/src/ipc.rs` (`FrozenProcess::{quarantine_dir, suspended}`), `crates/blackwall-tray/src/{model.rs,notify.rs,dashboard/overview.rs,dashboard/incident.rs}`
- **태그**: `#windows-api` `#wfp` `#ui`
- **상황 / 증상**: 이슈 #35의 두 번째 결함 — `attack_root`(MapleStory.exe, 18196)의 `NtSuspendProcess`가 `0xc0000022`(보호 프로세스)로 실패하고 감지 대상(DwarfAxe.exe, 22412)의 WFP 아웃바운드 차단(`isolate=27ms`)은 성공했다. 그런데 `pipeline.respond`는 `quarantine_dir`을 `if root_suspended` 아래에서만 만들었고 `runtime.respond_critical`은 `response.fully_frozen`일 때만 `FrozenRecord`를 남겨, 상태가 `active_alerts: 1 · frozen_processes: [] · incident none`이 됐다. 대시보드 `[오탐: 재개]`는 `frozen_processes`의 최신 항목이 있어야 활성화되므로 눌리지 않았고, **서비스 재시작(`Restart-Service BlackWall`) 외에 WFP 차단을 풀 방법이 없었다**. 게임은 인게임 경매장 접속 불가 상태로 남았다.
- **원인**: "대응이 일어났다"를 하드코딩된 `root_suspended` 하나로 판정한 것. `IsolateNetwork { ok: true }`도 실제 격리이고, 드로잉·격리 폴더·사용자 해제 경로가 모두 동결 플래그에 묶여 있었다.
- **검증된 해결책**:
  - `pipeline.rs`: `IsolateNetwork { ok: true }`(pid == alert.pid)면 `root_suspended || isolated`에서 격리 폴더를 만들고 `incident.json`을 쓰게 했다(덤프는 여전히 `root_suspended`일 때만, 아니면 `DumpSkipped`; 둘 다 실패하면 폴더 없음). `ResponseOutcome::network_isolated()`·`isolated_without_freeze()` 추가. `incident.json`은 `frozen:false`·`suspended_pids:[]`·`response_steps`에 `suspend:18196:fail`·`isolate:22412:ok`·`dump_skipped:…`로 정직하게 남는다.
  - `runtime.rs`: `FrozenRecord.suspended: bool`과 `Runtime.isolated: HashSet<u32>`를 추가. 동결이면 `frozen`에, 격리 단독이면 `isolated`에 넣고 둘 다 레코드를 push한다. `prune_stale`은 `frozen || isolated` 레코드를 유지한다(예전 `retain`은 격리 단독 레코드를 곧바로 지웠다). `status_snapshot`은 `FrozenProcess { dump_path, quarantine_dir, suspended }`를 싣는다. SQLite `action_taken`은 `ISOLATED_ONLY`. `false_positive_resume`은 레코드가 `suspended:false`면 `resume`을 부르지 않고(`resume:<pid>:skipped(not_suspended)`) `unblock_process(pid)`로 WFP 필터를 지우며 `isolated`에서도 뺀다. `shutdown`도 `isolated`의 `unblock_process`를 불러 종료 시 차단이 남지 않는다.
  - IPC/트레이: `FrozenProcess`에 `serde(default)` 필드 `quarantine_dir`·`suspended`(`default_true`, 정상 동결은 JSON에 `suspended`를 쓰지 않아 이전 서비스와 호환). 트레이는 `suspended:false` 항목을 "동결"이 아니라 "네트워크 차단(동결 실패)"로 말하고(메뉴 `[오탐: 격리 해제]`, 상태줄·배너·배지·풍선), 대시보드 버튼은 같은 `dashboard:resume:<pid>` ID로 라벨만 `격리 해제`로 바꿔 활성화한다(같은 `FalsePositiveResume` IPC — 격리 해제가 곧 같은 액션). `incident.rs`는 `response_steps`의 `isolate:<pid>:ok`로 `network_isolated`를 계산해 `freeze_label` "네트워크 차단", 배너 "위협 탐지 — 동결 실패, 네트워크 차단"으로 표시하고, `dump_path` 없이도 `quarantine_dir`로 `incident.json`을 읽는다.
- **재발 방지 주의사항**: 대응 단계의 결과(동결·격리·덤프)는 각각 따로 기록하고 사용자에게 노출하라. 기존 테스트 `a_failed_suspend_is_attempted_only_once_per_process`는 "기록 0건"을 기대했는데, 이제 격리가 성공했으면 1건(`suspended:false`)이 맞다. `fit_status_frame`의 경로 축약에 `quarantine_dir`도 포함시켰다.

### [KH-204] PowerShell 5.1에서 `Receive-Job -Wait`은 `-Timeout`을 무시한다 — 스모크의 sink job을 먼저 `Stop-Job`하고 받아라

- **작성일**: 2026-12-21
- **관련 크레이트/파일**: `scripts/ci-smoke-windows.ps1` (Phase 4 `agent-exfil`의 `Start-Job` TCP sink)
- **태그**: `#tooling` `#vm-test`
- **상황 / 증상**: 이슈 #35 수정 푸시의 Windows CI(run [50813668403](https://github.com/JaeHeonLEE-0829/BlackWall/actions/runs/50813668403))에서 Linux 잡과 Windows 빌드·clippy·테스트·MSI는 전부 PASS했는데 스모크만 4개 단언이 실패했다 — `phase4 header-corrupt` 동결 미발생 2건과 그 뒤 `allowlist_reloaded removed=1` 류 2건. 로그를 보면 `agent-exfil resume`(13:54:10) 뒤 `header-corrupt`(13:55:28)까지 78초 빈 틈이 있었고, 그 사이에 메인 서비스의 `--max-seconds 150` 수명이 끝나 pipe 가 `file not found`가 됐다.
- **원인**: `agent-exfil`의 sink job은 `deadline = now + 80s`까지 도는 `Start-Job`이다. 스크립트의 `Receive-Job -Job $sinkJob -Wait -Timeout 10`은 Windows PowerShell 5.1에서 `-Wait`을 만나면 `-Timeout`을 지키지 않고 잡이 스스로 끝날 때까지 기다렸다(=80초). 타이밍이 맞을 때(본 프로세스가 만든 1.3.0 그린 런)는 sink job이 먼저 에러로 끝나 틈이 없었고, 이번엔 잡이 살아 있어 틈이 났다. 즉 이번 변경과는 무관한 스크립트의 잠복 레이스다.
- **검증된 해결책**: `Stop-Job`을 먼저 부르고 `Receive-Job`(대기 없음)으로 출력을 받은 뒤 `Remove-Job -Force`한다. sink 출력(`sink bytes=…`)은 요약용 정보일 뿐 단언이 아니다. 단언·대기 조건·상한은 하나도 바꾸지 않았다.
- **재발 방지 주의사항**: PS 5.1의 `Receive-Job -Wait -Timeout`을 쓰지 마라. 백그라운드 잡이 스스로 끝나기를 기대하는 코드는 "메인 서비스 수명(150s)"을 소비한다 — 스모크 블록의 잡·대기에는 항상 명시적인 `Stop-Job`/짧은 deadline을 둔다.

### [KH-205] 비승격 트레이·대시보드의 제어 액션은 같은 바이너리를 `runas` one-shot으로 재진입시켜라 — `elevation_required` 거부는 클라이언트 책임

- **작성일**: 2026-12-21
- **관련 크레이트/파일**: `crates/blackwall-tray/src/elevate.rs` (`action_plan`·`action_args`·`ActionLaunch`·`ActionOutcome`·`parse_action_report`), `dashboard/run.rs` (`action_outcome`·`tray_program`), `dashboard.rs` (`ActionJob`·`start_action`), `tray_win.rs`, `main.rs` (`send_action`)
- **태그**: `#windows-api` `#ui` `#security`
- **상황 / 증상**: 이슈 #36 — 표준(비승격) 사용자 세션의 트레이/대시보드에서 `[오탐: 재개]`·`[프로세스 종료]`·`[호스트 전체 격리/해제]`를 누르면 UAC 창 없이 비승격 토큰으로 IPC를 보내 서비스가 `... 거부됨: elevation_required`로 거부했다. 이슈 #35의 오탐 때 일반 사용자가 GUI로는 Brave 트리를 되살릴 수 없었다.
- **원인**: 서비스 `authz.rs`가 비승격 클라이언트의 제어 액션 4종을 fail-closed로 거부하는 것은 **정상**이다. 클라이언트가 승격 헬퍼 경로를 타지 않고 `crate::send(action)`을 그대로 불렀다. `--doctor --repair`·`--allowlist-remove`·업데이트 버튼은 이미 `ShellExecuteExW runas` + `--out` 회수 패턴이 있었다.
- **검증된 해결책**:
  - `elevate.rs`: `action_plan(action, already_elevated, out_dir, stamp, pid) -> ActionLaunch::{Direct{action}, Elevated{args, out_path}}`. 이미 승격이면 `Direct`(기존처럼 `client.action(action)` 직접 전송 — 권한을 이미 가진 프로세스에 UAC를 또 띄우지 않는다), 비승격이면 `Elevated`: `blackwall-tray --action <name> [--pid N] [--no-whitelist] [--note …] --out <tmp>`. `--out` 회수 파일은 `action-elevated-<stamp>-<pid>.txt`. 취소 안내 `ACTION_DECLINED_NOTICE`, 시간 초과 안내 `ACTION_STILL_RUNNING_NOTICE`.
  - `dashboard/run.rs::action_outcome(launcher, tray_program, action, already_elevated, out_dir, stamp)`: `Direct`는 `crate::send(action)`의 `ActionReply`를 `ActionOutcome::{Accepted, Refused, Failed}`로 접고, `Elevated`는 기존 `elevate::finish`(링크·크기 가드로 `--out` 읽고 삭제)를 거쳐 자식의 텍스트 보고서(`action=…`, `pid=…`, `accepted=true|false|unknown`, `detail=…`)를 `parse_action_report`로 해석한다. `StillRunning`은 "계속 진행 중일 수 있음" 안내, `Declined`는 오류가 아닌 안내다.
  - 승격 자식은 **같은 `blackwall-tray.exe`**의 기존 헤드리스 `--action … --out <file>` 모드다(새 실행 파일·새 프로토콜 없음). `main.rs::send_action`은 전송 실패(`Err`) 때도 `accepted=unknown`/`detail=<오류>`를 보고서에 기록해 부모가 이유를 읽을 수 있게 했다(자식에게는 콘솔이 없다).
  - `dashboard.rs`: 응답 버튼이 UI 스레드에서 `crate::send`를 동기 호출하던 것을 `ActionJob`(워커 스레드 + mpsc, `AllowlistJob`과 같은 모양)으로 옮겼다 — UAC 대기 중에도 창이 멈추지 않는다. 결과 문장은 `footer`/`last_action`에 남고, 수락 또는 실패면 상태를 새로 읽는다. `tray_win.rs`도 메뉴 클릭을 워커 스레드로 보내고 루프가 `try_recv`로 결과를 회수한다(한 번에 한 조치만).
  - 회귀 테스트: `action_plan` 승격=`Direct`(runas 없음)/비승격=`Elevated`(정확한 인자·`--out`), 4종 액션의 인자, 생성된 인자를 `options::parse`가 그대로 받는지, 보고서 파싱(Accepted/Refused/unknown/손상), `action_outcome`의 승격 자식 성공·취소·시간 초과·거부, 취소 안내가 실패로 분류되지 않음.
- **재발 방지 주의사항**: 서비스의 `elevation_required` 거부를 제거하지 마라 — 그건 보안 경계다. 새 제어 액션을 추가하면 `options::build_action`·`elevate::action_args`·`dashboard`/`tray_win` 경로를 함께 늘려야 한다. 자식에게는 콘솔이 없으므로 결과는 반드시 `--out`에 남겨야 하고, 부모는 링크를 따라가지 않고 상한을 두고 읽는다. `tray_program()`은 `current_exe`의 형제 `blackwall-tray(.exe)`를 우선한다(테스트 바이너리에서도 실제 트레이를 찾는다).

### [KH-206] Exfil Gate 2는 사설·CGNAT·ULA·UDP 로컬 주소를 외부로 보지 말고, 소켓 소유자 제외와 Critical 이후 차단을 지켜라

- **작성일**: 2026-12-22
- **관련 크레이트/파일**: `crates/blackwall-core/src/exfil.rs`, `crates/blackwall-svc/src/{sockets.rs,runtime.rs}`
- **태그**: `#wfp` `#security` `#windows-api`
- **상황 / 증상**: ① `is_public_v4`가 RFC 1918(`10/8`, `172.16/12`, `192.168/16`), CGNAT(`100.64/10`), 벤치마크(`198.18/15`), `0/8`, `240/4`를 외부 주소로 취급했고 `is_public_v6`는 ULA(`fc00::/7`)를 통과시켰다. ② `sockets.rs`가 `UDP_TABLE_OWNER_PID`에 원격 주소가 없는데 로컬 주소를 `remote`에 채워 넣고 있어, 공인 IP가 붙은 호스트에서는 자기 자신 IP를 WFP로 차단할 위험이 있었다. ③ `disconnect_external`이 사설망 연결을 건너뛰지 않았다. ④ `evaluate_exfil_group`이 보호/동결/격리/서명/제외 PID 검사 없이, 그리고 `Severity::Critical` 확인 **전에** `disconnect_external`·`block_remote_endpoint`를 호출하고, 발동 뒤에도 suspect 슬롯을 지우지 않았다.
- **검증된 해결책**:
  - `exfil.rs`: `is_public_v4`에서 `is_private()`, `0/8`, `100.64/10`, `198.18/15`, `240/4` 제외, `is_public_v6`에서 `fc00::/7` 제외. `ExfilReadTracker::clear_group(group)` 추가.
  - `sockets.rs`: `UDP_TABLE_OWNER_PID` 조회 블록과 미사용 UDP 헬퍼 제거(TCP v4/v6 ESTABLISHED·SYN_SENT만 보고). `disconnect_external`은 `!is_public_v4(remote)`일 때 건너뛴다.
  - `runtime.rs::evaluate_exfil_group`: 보호/동결/격리/동일 이미지 `handled`/서명/제외 PID를 건너뛰고, `ExfilOutboundConfirmed` + `with_group_total`이 `Severity::Critical`일 때만 `exfil.clear_group` 후 `disconnect_external` → `block_remote_endpoint` → `respond_critical` 실행.
- **재발 방지 주의사항**: 원격 피어를 모르는 API(UDP owner-PID 테이블 등)의 로컬 주소를 절대 `remote` 필드에 채우지 마라. 네트워크 차단/세션 절단은 반드시 `Severity::Critical` 확정과 소유자 제외 검사 **뒤**에 실행한다.

### [KH-207] 호출자 `image`만으로 서명·제외를 판정하지 말고 OS 해소 경로에서 다시 검사하라 — WFP `AppId` 시스템 가드

- **작성일**: 2026-12-22
- **관련 크레이트/파일**: `crates/blackwall-svc/src/{runtime.rs,main.rs,whitelist.rs,exclusions.rs,freezer.rs,wfp.rs}`
- **태그**: `#security` `#wfp` `#windows-api`
- **상황 / 증상**: ① `note_file_activity`가 리네임된 **문서 경로**를 `image`로 넘겼고, `main.rs`의 미니필터 드레인도 `ReadCanaryAccess`/`VolumeTamper`에 데이터 파일 경로를 `image`로 넘겼다. ② `score_and_respond`는 호출자가 준 `image`에만 `filter.skip_reason`을 돌려 빈 경로(`""`)나 데이터 경로가 들어오면 OS에서 해소된 서명/허용 목록 바이너리도 Fast-Path를 우회해 오탐 동결됐다. ③ `on_file_event`는 `protected_roots`가 설정돼도 범위 밖 카나리 이벤트를 무시하지 않았다. ④ `exclusions.rs`/`whitelist.rs`가 `\Device\HarddiskVolume...` NT 경로를 `dos_path`로 변환하지 않았다. ⑤ `exclusions.rs::is_security_root`가 Defender 경로만 허용해 서드파티 백신 목록이 사실상 죽은 코드였고, `freezer.rs::snapshot_rows`가 조회 실패 시 가짜 `C:\unknown\<name>.exe`를 만들었으며, `wfp.rs::block_process`가 빈 경로나 시스템 바이너리 `AppId` 차단을 거부하지 않았다.
- **검증된 해결책**:
  - `runtime.rs`: `score_and_respond`가 `dos_path` 정규화 뒤 OS 해소 `root.image_path`가 비어 있지 않고 `caller_image`와 다르면 `filter.skip_reason`과 `exclusion_for`를 재검사. `note_file_activity`와 `main.rs` 미니필터 드레인(`ReadCanaryAccess`/`VolumeTamper`)은 `Path::new("")` 전달. `on_file_event`는 `protected_roots`가 비어 있지 않으면 범위 밖 카나리를 `outside_protected_roots`로 무시. `image_for`는 production Windows에서 단일 `OpenProcess`(`freezer::process_image`)를 우선 사용(`#[cfg(all(windows, not(test)))]`로 테스트의 Mock 격리 유지).
  - `whitelist.rs`/`exclusions.rs`/`main.rs`(`handle_etw_outcome`): 모든 이미지 분류·해시·서명·허용 목록 진입점에서 `dos_path` 변환. `exclusions.rs`는 OS 프로세스 14종, 국내/외 백신(`V3Svc.exe`, `ASDSvc.exe`, `AYSvc.exe`, `AYAgent.exe`) 및 `Program Files`/`ProgramData` 기반 `is_security_root`, 국내/외 클라우드 동기화(`MYBOX`, `SynologyDrive`, `MEGAsync`, `Box`) 추가.
  - `freezer.rs`: 조회 실패 폴백을 `PathBuf::new()`로 교체. `wfp.rs`: `is_safe_app_id_target`으로 빈 경로·시스템 바이너리(`powershell.exe`, `curl.exe`, `svchost.exe` 등) 전역 `AppId` 차단 거부.
- **재발 방지 주의사항**: 이벤트 경로(문서/카나리)를 절대 프로세스 `image` 인자에 넣지 마라. 호출자 입력이 비어 있을 수 있으므로 서명·제외 검사의 최종 게이트는 항상 OS 해소 이미지여야 한다.

### [KH-208] 헤더 파괴·리네임 버스트·신뢰 경계는 실사용 포맷(벤나인 매직)·원자적 저장(`.tmp`)·설치된 IDE/터미널을 먼저 걸러라

- **작성일**: 2026-12-22
- **관련 크레이트/파일**: `crates/blackwall-core/src/{high_entropy.rs,lineage.rs}`, `crates/blackwall-svc/src/runtime.rs`
- **태그**: `#security` `#rust`
- **상황 / 증상**: ① `BENIGN_CONTAINERS`에 DB(`.sqlite`, `.ldb`, `.parquet`), AI 모델(`.gguf`, `.safetensors`, `.onnx`), 게임 에셋(`.wz`, `.pak`, `.vpk`, `.assets`), 한글 문서(`.hwp`, `.hwpx`), 폰트(`.woff2`, `.ttf`), 부분 다운로드(`.crdownload`, `.part`)가 빠져 고엔트로피 쓰기가 오탐됐다. ② 원자적 저장(`.tmp`→`.txt`)과 동일 확장자 리네임(`a.txt`→`b.TXT`)이 리네임 버스트에 누적됐다. ③ `HeaderDestructionGuard`가 PNG→JPEG/WebP/ZSTD 등 정상 포맷 변환을 헤더 파괴로 오탐할 수 있었고, `Safetensors`는 offset 8의 `{`만 확인해 랜덤 바이트가 우연히 매치(1/256)될 수 있었다. ④ `note_file_write_event`가 서명/제외 작성자와 4 KiB 미만으로 줄어든 파일을 거르지 않았다. ⑤ `lineage.rs`의 설치형 호스트가 `Code.exe`뿐이라 Cursor/Antigravity/Visual Studio/JetBrains/WindowsTerminal(`WindowsApps`) 등 개발 환경 프로세스가 신뢰 경계로 인정되지 않았다.
- **검증된 해결책**:
  - `high_entropy.rs`: 실사용 컨테이너 확장자 대폭 보강(`.bin`은 기존 테스트 계약을 위해 의도적 제외), `is_temp_extension` 기반 `atomic_save_rename` 및 `same_extension_rename` 무시, `Safetensors` offset 9 JSON 문자/공백 검사, `has_benign_magic`으로 정상 포맷 간 전환 무시.
  - `runtime.rs::note_file_write_event`: `image_for`로 서명/제외 작성자를 즉시 제외·`forget`하고, 재검증 전 파일 존재·크기(`>= 4 KiB`) 재확인.
  - `lineage.rs`: `TRUST_BOUNDARY_IMAGES`에 셸/보안 프로세스 7종 추가, `INSTALLED_HOST_IMAGES` + `is_installed_app_dir`(`Program Files`, `Program Files (x86)`, `AppData\Local\Programs`, JetBrains Toolbox)로 스푸핑(`%TEMP%`, `Public`)은 차단하면서 정상 IDE/터미널만 신뢰 경계로 보호.
- **재발 방지 주의사항**: 확장자 허용 목록에 `.bin`을 넣지 마라(`an_unknown_extension_is_scored_once_per_window` 계약). 신뢰 경계 확장은 반드시 이름 + 공식 설치 경로 이중 조건을 유지한다.

### [KH-209] ETW `FileObject` PID 결속·비실행 CLI 호스트 제외와 워처 `FILETIME`·약한 귀속 캐시 수정

- **작성일**: 2026-12-22
- **관련 크레이트/파일**: `crates/blackwall-svc/src/{etw.rs,watcher.rs,main.rs}`
- **태그**: `#etw` `#windows-api` `#security`
- **상황 / 증상**: ① `Close` 이벤트가 큐 드롭으로 유실되거나 처리 전이면 다른 PID가 재활용된 `FileObject` 주소로 쓰기를 했을 때 이전 PID의 카나리 경로로 오귀속됐다. ② `admit_to_queue`가 Read-Canary 경로를 추적하지 않았다. ③ `detect_recovery_disable`이 `git commit -m "vssadmin delete shadows /all"`이나 `rg "wbadmin delete catalog"`처럼 문자열을 인용만 하는 비실행 CLI까지 탐지(+80)했다. ④ `watcher.rs::imp::describe_process`가 Windows `FILETIME`(1601 에포크)에서 Unix 에포크(`116_444_736_000_000_000`)를 빼지 않아 모든 프로세스의 나이가 0처럼 계산됐다. ⑤ `Correlator::attribute`가 약한 추정(`io_counter_delta`, `recent_process`)도 2초 캐시에 넣어 두 번째 폴이 같은 추정을 반복해 `WeakAttributionGate`를 통과할 위험이 있었다. ⑥ `start_watching`이 `FILE_NOTIFY_CHANGE_ATTRIBUTES`로 속성 변경만에도 반응했고, `WeakAttributionGate`를 거치지 않고 `event.pid`를 바로 채웠다. ⑦ `main.rs`의 워처 루프는 `FileAction::Modified` 카나리 이벤트에 `canary_guard::is_pristine_decoy` 이중 가드를 적용하지 않았다.
- **검증된 해결책**:
  - `etw.rs`: `FileObjectTracker`에 `opener_pid`를 저장(`insert_for_pid`/`resolve_for_pid`, 서로 다른 non-zero PID면 거부). `admit_to_queue`에 `read_canary::is_read_canary_path` 포함. `detect_recovery_disable`이 `NON_EXEC_COMMAND_HOSTS`(`git`, `gh`, `rg`, `grep`, `findstr`, `cargo`, `rustc`, `code`, `cursor`, `antigravity` 등)로 시작하는 명령줄을 무시.
  - `watcher.rs`: `filetime_100ns_to_unix_ms`로 에포크 오프셋 차감 및 단위 테스트 고정. `Correlator::attribute`는 `is_conclusive_attribution(method)`일 때만 `self.recent` 캐시. `SYSTEM_IMAGE_NAMES` 보강 + `recent_non_system_processes`에 `ExclusionTable` 적용. `start_watching`에서 `FILE_NOTIFY_CHANGE_ATTRIBUTES` 제거 및 `WeakAttributionGate` 적용(`canary_weak_attribution action=withheld`).
  - `main.rs`: 워처 `FileAction::Modified` 카나리 이벤트에도 `canary_guard::is_pristine_decoy` 이중 가드 적용(`watcher_canary_write_unconfirmed`).
- **재발 방지 주의사항**: Windows `FILETIME`을 Unix ms로 바꿀 때는 항상 `116_444_736_000_000_000`을 빼고 `saturating_sub` 후 `10_000`으로 나눠라. 약한 귀속 결과는 절대 버스트 캐시에 넣지 마라.

### [KH-210] 개발·빌드·캐시 경로는 약한 신호에서만 제외하고, 브라우저·런처는 설치 경로 이중 조건으로 신뢰 경계에 포함하라

- **작성일**: 2026-12-22
- **관련 크레이트/파일**: `crates/blackwall-core/src/{high_entropy.rs,lineage.rs}`, `crates/blackwall-svc/src/runtime.rs`
- **태그**: `#security` `#rust`
- **상황 / 증상**: ① `Documents` 아래의 개발 프로젝트(`.git`, `.venv`, `node_modules`, `target/debug`, `.cargo`)나 브라우저/GPU 캐시(`Code Cache`, `GPUCache`, `DXCache`)는 수십~수백 개의 파일을 빠르게 읽고 리네임해 `MassUniqueRead`·`MassModifyOrExtChange`·`HeaderDestruction` 오탐을 부른다. ② Chrome/Edge/Brave/Firefox/Whale/Steam/Discord/KakaoTalk/Claude/Unity Hub 같은 상주 런처가 자식 프로세스를 띄우면 신뢰 경계가 없어 런처 전체 트리가 공격 루트로 묶일 수 있었다.
- **검증된 해결책**:
  - `high_entropy.rs::is_dev_or_cache_path`: 디렉터리 세그먼트 24종·메타데이터(`desktop.ini`, `Thumbs.db`, `.DS_Store`)·빌드 확장자(`.pyc`, `.rlib`, `.rmeta`, `.pdb`, `.ilk`, `.lnk`)를 검사하되 **`\temp\`·`\tmp\`는 의도적으로 제외**(테스트 샌드박스 경로 보호). `WeakSignalGuard::note_rename`과 `runtime.rs::{note_read_open, note_file_write_event}`의 약한/휴리스틱 신호에만 적용하고 확정 신호(카나리·디코이 살해·복구 무력화·볼륨 변조·YARA/해시)는 절대 제외하지 않는다.
  - `lineage.rs`: `INSTALLED_HOST_IMAGES`에 브라우저·게임 런처·메신저·Claude·Unity Hub 16종 추가, `is_installed_app_dir`에 각 공식 `AppData\Local\...` 경로만 허용(`\temp\`, `\downloads\`, `\public\`, `\.local\bin\` 금지).
- **재발 방지 주의사항**: 경로 기반 휴리스틱 제외를 추가할 때는 절대 `\temp\`를 넣지 말고 확정 신호 경로에서는 호출하지 마라.

### [KH-211] Windows 카탈로그 서명 폴백은 LOLBins·복구 도구·`msiexec.exe`를 거부한 채 사용하라

- **작성일**: 2026-12-22
- **관련 크레이트/파일**: `Cargo.toml`, `crates/blackwall-svc/src/whitelist.rs`
- **태그**: `#windows-api` `#security` `#rust`
- **상황 / 증상**: `svchost.exe`, `notepad.exe`, `cmd.exe` 등 많은 Windows 기본 바이너리는 내장 서명이 아니라 카탈로그(`.cat`) 서명(`SignatureType=Catalog`)이라 `WTD_CHOICE_FILE` 단독 검증이 `Unsigned`로 떨어졌다(실기 확인: 2026-12-22 호스트에서 `svchost.exe`/`cmd.exe`/`notepad.exe` 모두 `Status=Valid IsOS=True SigType=Catalog`). 그렇다고 무조건 카탈로그 서명을 통과시키면 공격 트리의 LOLBins(`cmd.exe`, `powershell.exe`, `curl.exe`, ...)까지 스킵된다.
- **검증된 해결책**: `Cargo.toml`에 `Win32_Security_Cryptography_Catalog` 추가 후, `whitelist.rs::imp::verify`에서 `WTD_CHOICE_FILE` 실패 시 **`!is_catalog_bypass_denied(image)`** 일 때만 `CryptCATAdminAcquireContext2(DRIVER_ACTION_VERIFY, SHA256→SHA1)` → `CryptCATAdminCalcHashFromFileHandle2` → `CryptCATAdminEnumCatalogFromHash` → `CryptCATCatalogInfoFromContext` → `WinVerifyTrustEx(WTD_CHOICE_CATALOG, WTD_CACHE_ONLY_URL_RETRIEVAL)` 순으로 검증하고 RAII 가드로 모든 핸들을 정리한다. `LOLBINS` 전체와 `vssadmin.exe`·`wmic.exe`·`wbadmin.exe`·`bcdedit.exe`·`diskshadow.exe`·`cipher.exe`·`msiexec.exe`는 카탈로그 폴백을 거부한다.
- **재발 방지 주의사항**: 카탈로그 서명 우회를 열 때는 반드시 이중 용도 LOLBin/복구 도구/인스톨러를 차단 목록에 묶어 두고, `windows-latest` 실기 테스트로 `svchost.exe == Signed`와 `cmd.exe != Signed`를 동시에 고정하라.

### [KH-212] 오탐 방어 회귀는 정상 워크로드 시뮬레이터(`benign-workloads`)와 비허용목록 복사본으로 CI에서 실증하라

- **작성일**: 2026-12-22
- **관련 크레이트/파일**: `crates/blackwall-sim/src/{main.rs,phase4_scenarios.rs}`, `scripts/ci-smoke-windows.ps1`, `crates/blackwall-core/tests/false_positive_matrix.rs`
- **태그**: `#tooling` `#vm-test` `#security`
- **상황 / 증상**: Run `50833818239`에서 `d89bb5b`의 `score_and_respond` 수정으로 `allowlist.json`이 OS 해소 경로에도 정상 적용되자, Step 13에서 이미 허용 목록에 올라간 `$simExe`를 그대로 실행하던 Step 16(`watchdog`)이 `user_allowlisted`로 무시되어 실패했다(오히려 수정이 정상 동작한다는 반증). 또, "공격은 잡는다"는 스모크는 있어도 "일상 작업 7종은 안 잡는다"는 실기 스모크는 없었다.
- **검증된 해결책**:
  - `ci-smoke-windows.ps1` Step 16이 비허용목록 복사본(`bw-wd-sim.exe`)을 실행하고 Phase 4 끝 정리 루프에서 제거하게 수정. 메인 서비스 `--max-seconds`를 150 → 190초로 여유 확보.
  - `blackwall-sim --scenario benign-workloads` 추가: 원자적 저장 30건·동일 확장자 리네임 30건·PNG→JPEG/WebP/ZSTD/GZIP 변환 4건·SQLite 트랜잭션 5건·`.venv`/`.git` 60읽기+25리네임+TCP 스트림·정상 컨테이너 8종·카나리 읽기 전용 열기를 실행하고 종료 코드 `0`과 `msg="detection" pid=` **0건**을 CI가 단언.
  - `crates/blackwall-core/tests/false_positive_matrix.rs`로 IP 매트릭스·파일 매트릭스·Safetensors 랜덤 오매칭 상한·벤나인 전환 10종·런처 계보·5,000 이벤트 퍼즈를 상시 검증.
- **재발 방지 주의사항**: 허용 목록을 건드리는 스모크 단계 뒤의 공격 시뮬레이션은 반드시 별도 경로 복사본을 실행하고 끝에 정리하라. 정상 워크로드 스모크의 sink job은 `KH-204` 규칙대로 `Stop-Job` 후 `Receive-Job`으로 회수한다.

### [KH-213] 실기 BlackWall 1.3.1이 도는 호스트에서 카나리 생성 테스트 금지 — `language_server.exe` 신뢰 경계 포함

- **작성일**: 2026-12-22
- **관련 크레이트/파일**: `crates/blackwall-core/src/lineage.rs`, `crates/blackwall-core/tests/false_positive_matrix.rs`, `docs/PROGRESS.md`
- **태그**: `#safety` `#testing` `#lineage`
- **상황 / 증상**: 실시간 `BlackWall 1.3.1`이 동작 중인 개발 PC에서 필터 없는 `cargo test -p blackwall-core`를 실행하자, `%TEMP%` 아래에 `!00_bw_canary_01.docx`를 생성하는 단위 테스트들이 실제 서비스(`etw_canary_write` → `detection score=100`)에 걸렸고, `1.3.1`에는 `outside_protected_roots` 가드와 `Antigravity.exe`/`claude.exe`/`language_server.exe` 신뢰 경계가 없어 `blackwall_core-*.exe` → `cargo.exe` → `powershell.exe` → `language_server.exe` → `Antigravity.exe` 트리 전체가 동결(`frozen=3/4`)되며 에이전트가 먹통이 됐다.
- **검증된 해결책**:
  - **로컬 테스트 안전 수칙**: `BlackWall 1.3.1`이 켜진 PC에서는 `cargo test --workspace`, 필터 없는 `cargo test -p blackwall-core`/`blackwall-svc`/`blackwall-sim`, `canary::tests`, `canary_guard`, `decoy_guard`, `scenario_maplestory_dwarfaxe`, `benign_workloads_complete_cleanly_inside_temp_sandbox`를 **절대 실행하지 않는다**. 디스크에 `*bw_canary*` 파일을 쓰지 않는 필터링 테스트만 로컬에서 실행하고(`frozen=0` 확인), 전체 워크스페이스 테스트·스모크는 GitHub Actions `windows-latest`에서 실행한다.
  - **`language_server.exe` 신뢰 경계 보강**: `lineage.rs::classify_image`에서 `language_server.exe`/`language_server_windows_x64.exe`를 `\appdata\local\programs\antigravity\resources\bin\` 또는 `\program files\antigravity\resources\bin\` 경로에 한해 `TrustClass::TrustBoundary`로 보호해(`C:\Temp\`·타 `Programs\evil\` 경로는 여전히 `Untrusted`), 하위 빌드/테스트 프로세스의 오탐이 IDE 서버 자체로 번지지 않게 막았다.
  - **로컬 Defender 오탐 메모**: 이 호스트에서는 Windows Defender가 미서명 디버그 `target\debug\build\blackwall-svc\...\blackwall_svc-*.exe` 실행을 반복 차단한다(`os error 225`, `ThreatID 2147807749` — 2026-12-19·12-20에도 동일 발생). Defender 제외를 건드리지 말고 로컬에서는 `cargo test -p blackwall-svc --no-run`(및 `clippy --all-targets`)으로 컴파일만 확인하고 실제 실행 검증은 Tier 2 GitHub Actions `windows-latest`에서 수행한다.

### [KH-214] ETW `FILE_CREATE_ID`의 상위 8비트(`CreateDisposition`)를 확인하지 않으면 파일 60개 생성만으로 `MassUniqueRead`가 켜진다

- **작성일**: 2026-12-22
- **관련 크레이트/파일**: `crates/blackwall-svc/src/etw.rs`(`FILE_OPEN_DISPOSITION`), `crates/blackwall-sim/src/phase4_scenarios.rs`(`benign-workloads`)
- **태그**: `#etw` `#windows-api` `#false-positive`
- **상황 / 증상**: Run `50847241745`에서 새로 추가한 실기 스모크 `benign-workloads`(`pid=7692`)가 `signals=exfil_outbound_confirmed,mass_unique_read score=110`으로 동결됐다. `svc-*.log` 확인 결과 `.venv`/`.git` 읽기를 시작하기도 전(`t=89.966s`)에 원자적 저장 30건(`.tmp`)과 동일 확장자 리네임 30건(`.txt`)의 `std::fs::write` 호출만으로 이미 `score=45`(`MassUniqueRead`)가 기록됐다. 원인: `etw.rs`가 `FILE_CREATE_ID`의 비디렉터리(`options & FILE_DIRECTORY_FILE == 0`) 이벤트 **전부**를 `EtwOutcome::FileRead`로 넘겨, 새 파일을 만드는 `FILE_CREATE`(2)·`FILE_OVERWRITE_IF`(5)까지 기존 파일 읽기로 집계했기 때문.
- **검증된 해결책**: `etw.rs`에 `FILE_OPEN_DISPOSITION = 1`을 추가하고 `(options >> 24) == FILE_OPEN_DISPOSITION`일 때만 `EtwOutcome::FileRead`를 발행한다. `FILE_SUPERSEDE`(0)·`FILE_CREATE`(2)·`FILE_OPEN_IF`(3)·`FILE_OVERWRITE`(4)·`FILE_OVERWRITE_IF`(5)는 무시하고 단위 테스트로 고정했으며, 기존 파일 읽기(`File::open` = `OPEN_EXISTING` = `FILE_OPEN`) 기반 `agent-exfil`은 그대로 탐지된다.
- **재발 방지 주의사항**: Windows `Kernel-File` `Create`의 `CreateOptions`는 상위 8비트가 `CreateDisposition`, 하위 24비트가 옵션 플래그다. "기존 파일 열기" 휴리스틱에는 반드시 상위 바이트 `FILE_OPEN`(1) 조건을 걸어라.

### [KH-215] `MoveFileExW`·`DeleteFileW`도 `FILE_OPEN(1)`을 쓰므로 `FILE_NON_DIRECTORY_FILE`·리파스/삭제 플래그까지 걸러라 — 스모크 기준선은 변경 전에 측정

- **작성일**: 2026-12-22
- **관련 크레이트/파일**: `crates/blackwall-svc/src/etw.rs`, `crates/blackwall-svc/src/runtime.rs`(`note_read_open`), `scripts/ci-smoke-windows.ps1`(Step 16b)
- **태그**: `#etw` `#windows-api` `#false-positive` `#ci`
- **상황 / 증상**: ① Run `50850824769`에서 `KH-214` 이후에도 `benign-workloads`(`pid=8720`)가 Step 3 직전(`t=90.676s`)에 여전히 `score=45`(`MassUniqueRead`)를 찍고 동결됐다. `std::fs::rename`(`MoveFileExW`) 60건(원자적 저장 30 + 동일 확장자 리네임 30)이 `CreateDisposition=FILE_OPEN(1)` + `FILE_OPEN_REPARSE_POINT(0x0020_0000)`(`FILE_NON_DIRECTORY_FILE` 미포함)로 열리면서 `EtwOutcome::FileRead`로 집계됐기 때문. 또한 `note_read_open`이 `.tmp`/`.part`/`.crdownload`/`.swp` 등 임시 확장자를 거르지 않았다. ② 같은 실행의 Step 16b는 서비스가 실제로 `t=151.943s msg="allowlist_reloaded" entries=0 added=0 removed=1 reloads=6`을 기록했는데도 실패했다 — `$reloadsBefore`를 `--allowlist-remove` **실행 뒤**에 세어 이미 반영된 `reloads=6`을 기준선에 포함시켰기 때문.
- **검증된 해결책**:
  - `etw.rs`: `EtwOutcome::FileRead` 조건을 `disposition == FILE_OPEN_DISPOSITION (1)` && `options & FILE_NON_DIRECTORY_FILE != 0` && `options & (FILE_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE | FILE_OPEN_REPARSE_POINT) == 0`으로 강화(`MoveFileExW` `0x0120_0020`, `DeleteFileW` `0x0120_0060`, `FILE_DELETE_ON_CLOSE` `0x0100_1060`, 메타데이터 열기 `0x0100_0020` 차단; 동기 `0x0100_0060`·비동기 `0x0100_0040` `File::open` 통과 단위 테스트 고정).
  - `runtime.rs::note_read_open`: `high_entropy::is_temp_extension(path)` 조기 제외 추가.
  - `ci-smoke-windows.ps1` Step 16b: `$reloadsBefore` 스냅샷을 `--allowlist-remove` 호출 **직전**으로 이동.
- **재발 방지 주의사항**: Windows ETW `FILE_CREATE`에서 `File::open`과 `MoveFileExW`/`DeleteFileW`를 구분하려면 `CreateDisposition`뿐 아니라 `FILE_NON_DIRECTORY_FILE`/`FILE_OPEN_REPARSE_POINT`/`FILE_DELETE_ON_CLOSE` 비트를 함께 검사하라. CI 스모크의 로그 카운트 기준선은 항상 외부 변경 명령 실행 전에 캡처한다.

### [KH-216] 실기 1.3.1 텔레메트리 감사 — `claude.exe`(`pid=19192`) 동결 실증과 Wave B 확장 스모크

- **작성일**: 2026-12-22
- **관련 크레이트/파일**: `crates/blackwall-intel/tests/intel_fp_stress.rs`, `crates/blackwall-svc/src/{allowlist.rs,runtime.rs}`, `crates/blackwall-sim/src/{main.rs,phase4_scenarios.rs}`, `scripts/ci-smoke-windows.ps1`
- **태그**: `#telemetry` `#false-positive` `#yara` `#ci`
- **상황 / 증상**: `2026-12-22 02:55 KST` 실기 `BlackWall 1.3.1` 로그(`C:\ProgramData\BlackWall\logs\blackwall-svc.log`) 감사 결과:
  - `claude.exe`(`C:\Users\pllop\.local\bin\claude.exe`, Authenticode 유효 `CN="Anthropic, PBC"`)가 `pid=15436`(`t=3087.731s`) 및 `pid=19192`(`t=1311.521s`, 현재까지 `frozen=1`)에서 두 차례 `signals=exfil_outbound_confirmed,mass_unique_read score=110`으로 동결됐으며, `WindowsTerminal.exe`(`WindowsApps`)까지 공격 루트로 묶였다. `1.3.1`에는 `evaluate_exfil_group` Fast-Path 제외·`WindowsApps` 신뢰 경계·`KH-214`/`KH-215` ETW `FileRead` 필터가 없었기 때문이다.
  - `t=5510.814s` ETW 누적: `pushed=9,746,911`, `dropped=1,696,251`(17.4%), `attributed=713,621`, `canary_writes=0`, `tracked_objects=799`.
  - `t=5402.103s` 유휴 메모리: `ws_mb=26.90`(`< 32 MB`), `ws_private_mb=9.44`, `private_mb=14.50`(`t=4502s` 이후 평탄 — 지속 누수 아님, 다만 128 MiB 덤프 등 이력 뒤 `AGENTS.md` Private 10 MB 상한 초과로 기록).
- **검증된 해결책 (Wave B)**:
  - `crates/blackwall-intel/tests/intel_fp_stress.rs`: 내장 YARA 정상 코퍼스(PE/PowerShell/한글·영문 문서/JSON/Rust/ZIP/PDF/SQLite/ELF) 오탐 0건, ASCII+UTF-16LE 탐지 불변식, 50,000건 Fast 조회(빈 스토어 `db_lookups=0 && yara_scans=0`, 100 IOC 스토어 `db_lookups <= 500`), 잘못된 룰 dry-run 거부 및 1 MiB 스캔 `< 2s`.
  - `allowlist.rs`/`runtime.rs`: 경로 정규화(`\\?\`/슬래시/대소문자)·바이너리 교체 `HashMismatch`·외부 리로드 `added`/`removed` 보고·서명된 `claude.exe` + `WindowsTerminal.exe` 재현 회귀 테스트.
  - `blackwall-sim` + `ci-smoke-windows.ps1`: `benign-cli-quoting`(실제 `findstr.exe`), `benign-loopback`(비훅 포트 `45124`), `burst-then-attack`(1,500 `.pyc`/2,500 FS ops 후 카나리 공격 → 동결 `< 500ms`) 실기 스모크 추가(`TimeoutSec=230`).
- **재발 방지 주의사항**: 라이브 호스트에서 발견된 동결 PID(`claude.exe` `pid=19192`)는 승격·사용자 세션 소유이므로 자동 종료/재개하지 않고 소유자에게 보고한다.
- **재발 방지 주의사항**: 보안 에이전트가 상주하는 개발 PC에서 자기 제품의 단위 테스트를 돌릴 때는 테스트가 디코이 파일명을 디스크에 생성하는지 먼저 확인하라. 헬퍼 바이너리(`language_server.exe`) 신뢰 경계는 반드시 제품 전용 하위 경로까지 좁혀 스푸핑을 막는다.

### [KH-217] v1.3.2 출시 전 적대적 정합성 감사 — 카탈로그 복사 우회·클라우드 스푸핑·단축 매직 충돌·이름 변경 호스트 보완

- **작성일**: 2026-12-22
- **관련 크레이트/파일**: `crates/blackwall-svc/src/{whitelist,exclusions,etw}.rs`, `crates/blackwall-core/src/high_entropy.rs`, `crates/blackwall-core/tests/false_positive_matrix.rs`, `crates/blackwall-sim/src/phase4_scenarios.rs`
- **태그**: `#security` `#windows-api` `#etw`
- **상황 / 증상**: `747cf06..a596271` 프로덕션 디프 3,244줄 적대적 줄단위 감사에서 4건의 과추론/모순을 발견:
  1. `whitelist.rs::imp::verify`: 해시 기반 카탈로그 폴백이 경로 제한 없이 동작해, `cmd.exe`/`svchost.exe`를 `C:\Temp\helper.exe`로 복사하면 카탈로그 해시 일치로 `Verdict::Signed`가 될 수 있었음. 또한 내장 서명이 있는 `pwsh.exe`가 `lineage.rs`(`SuspendableLolbin`)와 모순되게 `WhitelistCache::skip_reason`을 통과할 수 있었음.
  2. `exclusions.rs::is_cloud_sync_root`: 설치 루트 검증이 없어 `C:\Users\me\Downloads\box\payload.exe`나 `C:\Temp\naver\mybox.exe`가 `Exclusion::CloudSync`로 오분류될 수 있었음.
  3. `high_entropy.rs::has_benign_magic`: 2바이트(`[0x1F, 0x8B]`, `BM`, `MZ`)·단축 프리픽스(`BZh`, `ID3`, `RIFF`, `GIF8`)가 무작위 암호문과 충돌(`~1/21,845`)할 수 있었음.
  4. `etw.rs::detect_recovery_disable`: `NON_EXEC_COMMAND_HOSTS`가 실행 경로와 셸 플래그를 검사하지 않아 `C:\Temp\notepad.exe /c vssadmin delete shadows /all` 같은 이름 변경 셸 실행을 놓칠 수 있었음.
- **검증된 해결책**:
  - `whitelist.rs`: `is_trusted_catalog_location`으로 `%SystemRoot%` 및 드라이브 루트 고정 Windows Defender 디렉터리에서만 카탈로그 폴백을 허용하고, `WhitelistCache::skip_reason`에서 `is_catalog_bypass_denied`를 `WTD_CHOICE_FILE`보다 먼저 검사해 내장 서명 LOLBin(`pwsh.exe`)도 행동 스코어러를 거치도록 수정(단 `verify_authenticode` 자체는 진실한 서명 상태를 보고).
  - `exclusions.rs`: `is_cloud_sync_root`에 `/program files/`, `/program files (x86)/`, `/appdata/local/`, `/appdata/roaming/` 설치 루트 요구 및 `/temp/`, `/tmp/`, `/downloads/`, `/users/public/`, `/desktop/`, `/documents/` 거부 가드 추가.
  - `high_entropy.rs`: GZIP(`1F 8B 08`), GIF(`GIF87a`/`GIF89a`), BZip2(`BZh[1-9]` + π/EOS 매직), ID3v2(버전 < `0xFF` + syncsafe MSB 0), RIFF(`WEBP`/`WAVE`/`AVI `), BMP(`bfReserved1/2 == 0`), PE(`MZ` + 유효 `e_lfanew` → `PE\0\0`)로 강화. 무작위 64바이트 암호문 10,000건 충돌 `0`건 테스트 고정.
  - `etw.rs`: `is_suspicious_non_exec_invocation`으로 드롭 폴더(`\temp\`, `\tmp\`, `\downloads\`, `\users\public\`) 실행 및 `/c`, `/k`, `-command`, `/command`, `-encodedcommand`, `/encodedcommand`, `-enc`, `/enc` 인자 포함 시 `NON_EXEC_COMMAND_HOSTS` 제외를 해제(`git -c ...`, `findstr /C:...`는 계속 제외).
- **재발 방지 주의사항**: 해시 기반 신뢰(카탈로그 서명)는 항상 경로 경계와 함께 적용하고, 예외 목록/매직 시그니처는 스펙이 강제하는 불변 바이트와 설치 루트를 요구하라.

### [KH-218] v1.3.3 전수 감사 — 호스트 실측 근거 수정과 설치된 호스트에서 테스트 실행 금지
- **상황**: 소유자 PC(1.3.2 설치, 가동 6.7시간)의 `logs\blackwall-svc.log`·`Quarantine\*\incident.json`을 근거로 과추론·모순·누락·비효율을 감사했다. 실측: `etw_stats pushed=68.4M dropped=9.9M`(14.5% 유실)·`tracked_objects=4096`(상한에 고정), `memory private_mb=17.35`(목표 10MB 초과), 로그 줄의 92%가 주기 통계(`etw_stats`·`ipc_idle_budget`·`state_caps`), `allowlist_hash_mismatch`(`claude.exe`가 자동 업데이트되어 [오탐: 재개] 결정이 무효). 사건 7건 중 5건은 이 저장소의 테스트 실행 파일(`blackwall_core-*.exe`·`blackwall_svc-*.exe`)의 `canary_modify`였고 트리 확장으로 PID 20여 개(테스트를 실행한 에이전트 세션 포함)가 함께 동결됐다.
- **수정(1.3.3)**:
  - `etw.rs` `decode`: 이벤트 id 게이트를 GUID `format!` 앞으로 옮기고, 카나리 FileObject가 하나도 없을 때 `Cleanup`/`Close`를 스키마 조회·파싱 전에 버린다(결과 동일 — `admit_to_queue`가 어차피 버리던 레코드).
  - `logging.rs`/`hygiene.rs`: 로그 회전 뒤 `Logger::reopen` — 열린 핸들은 rename을 따라가므로 회전 뒤 모든 줄이 `.1`로 가고 다시는 회전하지 않던 결함.
  - `exclusions.rs` `is_security_root`: 설치 루트(`<드라이브>\Program Files`·`Program Files (x86)`·`ProgramData`) 바로 아래만 인정 — `C:\Users\Public\Windows Defender\x.exe`가 동결 제외되던 우회.
  - `app_update.rs`: 알림(`Available`) 뒤 확인/내려받기 실패 시 ETag를 잊어 다음 주기에 다시 알리고, 감독자가 기록한 설치 실패가 `Applying` 상태를 `Failed`로 바꾼다.
  - `runtime.rs`: [오탐: 재개 + 허용 목록]에서 허용 목록 기록이 안 됐으면 `accepted=false`(재개는 수행됨, detail에 사유).
  - `action_service.rs`: 격리 마커를 쓰지 못한 경우(디스크 가득 등) "마커가 외부에서 지워졌다"로 오인해 2초 안에 격리를 풀던 결함 — 이 서비스가 쓴 마커만 조정 대상.
  - `pipe_server.rs`: 요청이 아닌 프레임의 본문(최대 64 KiB, 대화형 사용자가 고른 텍스트)을 로그에 쓰지 않는다. `pipe_client.rs`: 타임아웃 시 `CancelIoEx` + `GetOverlappedResult(wait)` 뒤 반환(대기 중인 OVERLAPPED/버퍼가 스택에서 사라지는 UB).
  - `exfil.rs`/`high_entropy.rs`: 벽시계가 뒤로 가면(>2초) 창을 닫는다(스코어러와 같은 `CLOCK_REWIND_TOLERANCE_MS`). `recover.rs`: 백업 폴더에 같은 이름이 있으면 덮어쓰지 않고 실패로 보고. `intel/lib.rs`: Bloom 재성장 판정을 항목 수 대 비트 수가 아니라 비트 대 비트로.
  - `model.rs`/`overview.rs`: 서비스가 `protected:false`로 답하면 "보호 중" 대신 "보호 확인 안 됨"(주황).
- **보고만 한 것(미수정)**: 드라이버 9건(`blackwall_policy.c`의 `sizeof(BW_POLICY)` vs Phase 4 크기 1884 불일치 의심 등 — VM 검증 필요), `MassUniqueRead(45)+ExfilOutboundConfirmed(65)=110` 가중치 설계, 허용 목록의 해시 결속이 자가 업데이트 프로그램에서 매번 무효가 되는 UX(서명자 결속 필요), ETW `try_lock` 유실, 서비스 Private 17MB, 주기 통계 로그 비중.
- **재발 방지 주의사항**: BlackWall이 **설치된 호스트에서 `cargo test`(core·svc)를 돌리지 마라** — 테스트가 만드는 카나리 이름 파일을 설치된 서비스가 실제 공격으로 보고 테스트와 그 조상 트리(에이전트 세션)를 동결한다. 로컬 게이트는 `cargo fmt` + `cargo clippy --workspace --all-targets -- -D warnings`까지, 테스트는 Windows CI로 한다. 트레이 빌드는 `rc.exe`가 PATH에 있어야 한다(`D:\Windows Kits\10\bin\10.0.22621.0\x64`).

### [KH-219] v1.3.3 스트레스 테스트 실측 — CPU 포화 시 ETW 유실과 남은 감사 항목
- **방법**: (CI 러너, Run 51023877555 스모크) `burst-then-attack`(정상 2,500회 뒤 공격) · 재접속 폭주 10프로세스 · 제어 레인 직접 폭주 · `--status-frame-load`. (호스트, 설치된 1.3.3) 172초 동안 별도 target 폴더에 콜드 `cargo check --workspace --all-targets -j 3`(4코어 중 3코어 포화) + `blackwall-tray --status-latency --repeat 50` 8개 동시 × 2회.
- **실측(CI)**: `burst-then-attack freeze_latency_ms=9`, 재접속 폭주 211회 중 제어 레인 최악 45 ms, 제어 레인 폭주 169회 중 최악 104 ms, 유휴 Working Set 17.52 MB · Private 6.71 MB, 스모크 `RESULT: PASS`.
- **실측(호스트)**: 탐지·동결 0건(`handled=0 alerts=0/0`), IPC 800회 왕복 실패 0 · 최악 141 ms, 서비스 CPU 16.9 s / 172.6 s = 코어 하나의 9.8%, `etw_stats` pushed +859,219 · dropped +149,990(약 15%), 부하 종료 뒤 50초 동안 pushed +232k · dropped +72(0.03%), Private 10.1 → 13.4 MB(`tracked_objects`가 4096 상한 도달), 핸들 430 → 385. 1.3.2의 6.7시간 누적은 pushed 68.4M · dropped 9.9M(14.5%), Private 17~22 MB였다.
- **해석**: 유실은 이벤트율이 아니라 **CPU 포화로 드레인이 밀릴 때** 생긴다(부하 뒤 4,600건/s에서는 0.03%). `EtwQueue::push`는 큐(8192)가 차면 가장 오래된 레코드를 버리고, 드레인이 락을 쥔 순간에는 `try_lock` 실패로 새 레코드를 버린다 — 카나리 쓰기·`vssadmin delete shadows` 시작 레코드도 예외가 아니다(보호 폴더 카나리는 `ReadDirectoryChangesW` 워처가 이중화).
- **남은 감사 항목(미수정 — 탐지/응답 동작을 바꾸므로 VM 검증 뒤에)**: ① ETW 드레인 지연 시 유실(카나리·프로세스 시작 레코드의 무손실 경로 또는 드레인 우선순위) ② 서비스 Private 예산 10 MB 대 실측 13~22 MB(`FileObjectTracker` 4096개) ③ `scorer.rs:126` `MassUniqueRead(45)+ExfilOutboundConfirmed(65)=110` — 전송 바이트 증거 없이 임계 초과(1.3.1에서 `claude.exe` 2회 동결) ④ 허용 목록 해시 결속이 자가 업데이트 프로그램에서 매번 무효(`allowlist_hash_mismatch`) → 서명자 결속 ⑤ `authz.rs:155` 권한을 클라이언트 PID로 조회(파이프 토큰 임퍼소네이션으로 교체) ⑥ `wfp.rs:665` 필터 삭제 실패를 무시하고 `Ok` ⑦ `intel.rs:620` 스캐너 뮤텍스를 쥔 채 HTTP 동기화 ⑧ `main.rs:2388` 업데이트 확인 실패 뒤 6시간 무재시도 ⑨ `runtime.rs:1490` 동결·차단이 모두 실패한 PID를 10분간 `handled` 처리 ⑩ `etw.rs:388` NameDelete(id 11)를 `Delete`로 간주 ⑪ `exclusions.rs:249`·`:290` 폴더 이름만으로 자기/시스템 제외 ⑫ 드라이버 9건(`blackwall_policy.c:172` 크기 검사 등, KH-218).
- **재발 방지 주의사항**: 호스트 스트레스는 정상 워크로드와 IPC 프로브까지만 건다 — 공격 모사·카나리 접촉 부하는 CI/VM에서만(설치된 서비스가 세션 트리를 동결한다).

### [KH-220] v1.3.4 잔여 감사 항목 수정 — ETW 드레인 상한과 이름만 보는 제외 규칙
- **작성일**: 2026-12-22
- **관련 크레이트/파일**: `crates/blackwall-svc/src/{main.rs,etw.rs,exclusions.rs,runtime.rs}`, `AGENTS.md`
- **태그**: `#etw` `#exclusions` `#update` `#audit`
- **상황 / 증상**: `KH-219`의 남은 항목 중 VM 없이 근거를 댈 수 있는 것만 고쳤다.
  - ETW 유실: 서비스 루프가 틱마다 `etw_queue.drain(.., 512)`로 최대 512건만 꺼냈다. 버스트가 그보다 많으면 큐(8192)가 차서 가장 오래된 레코드를 버린다고 **추정**했다(호스트 실측 약 15%, `KH-219`) — 적용 후 총량만 보고 주원인이 아니라고 적었으나 **정정**: 10초 구간별로 보면 유실은 한 번의 버스트에 몰려 있고, 상한 제거로 그 구간의 유실률이 70%→39%로 줄었다(`KH-221`).
  - `exclusions.rs` `is_own_directory`: 경로에 `/blackwall/` 폴더만 있으면 `blackwall-svc.exe`·`blackwall-tray.exe`를 자기 이미지로 제외했다 → `C:\Users\Public\BlackWall\blackwall-svc.exe`는 동결되지 않았다.
  - `is_system_root`: 모든 사용자가 파일을 만들 수 있는 `C:\Windows\Temp\svchost.exe`를 OS 이미지로 제외했다.
  - 업데이트 확인: 부팅 60초 뒤 첫 확인이 실패하면 "확인 실패"가 6시간 남았다.
- **해결책**:
  - 드레인 상한 제거(`usize::MAX`; 큐 용량 8192가 곧 상한). `etw_stats` **줄 끝에** `dropped_full`(큐 포화)·`dropped_locked`(드레인 중 락 경합)를 추가했다 — 기존 필드는 그대로다.
  - 자기 이미지는 실행 중인 서비스의 폴더(`own_dir`)에 있는 것만 인정한다. 워치독(`blackwall-wd-N.exe`)은 이 표가 아니라 `freezer::classify_image`와 보호 PID가 다룬다.
  - Windows 폴더 바로 아래 `temp`/`tmp`는 시스템 루트가 아니다(`whitelist.rs` 카탈로그 신뢰와 같은 기준).
  - 확인이 실패하면 10분 뒤 재시도하되 연속 3회까지만(검증에 실패하는 다운로드를 10분마다 받지 않도록), 그다음은 정책 주기.
  - `AGENTS.md`: 서비스 10MB 상한이 유휴 기준임을 적었다.
- **고치지 않은 것과 이유(모두 VM 검증 필요)**: `wfp.rs` 필터 삭제 실패 보고 — 필터가 세션 범위(`isolation.rs:643`)라 엔진 세션이 끊긴 실패에서는 필터가 이미 없을 수 있고, 그때 오류를 돌려주면 "격리 중"에 갇힌다. `authz.rs` 파이프 토큰 임퍼소네이션, 허용 목록 서명자 결속, `freezer.rs` `classify_image`의 이름만 보는 `blackwall-wd-*.exe` 규칙(`C:\x\blackwall-wd-1.exe`도 never-suspend), 드라이버 9건(`KH-218`).
- **재발 방지 주의사항**: 제외 규칙은 폴더·파일 **이름**이 아니라 서비스가 실제로 아는 위치에 묶는다. `Runtime` 테스트에서 자기 이미지 제외를 확인할 때는 `ExclusionTable::with_own_dir`로 폴더를 명시한다(`for_this_process()`는 테스트 실행 파일의 폴더다).
- **적용 후 실측 (호스트 1.3.4, 2026-12-22 20:14~20:17, `KH-219`와 같은 170초 콜드 `cargo check -j 3`)**: `pushed` +547,948 · `dropped` +72,235, 그중 `dropped_full` 71,637 · `dropped_locked` 598. **드레인 상한 제거만으로는 유실이 해소되지 않았다**(유실 비율 약 15% → 약 12%, 이벤트 양이 달라 개선 근거로 쓸 수 없다). 원인은 락 경합(0.8%)이 아니라 소비 루프가 큐 하나(8192건)만큼 밀리는 것이다 — 다음 단계는 서비스 루프의 틱 소요 시간 계측(어느 단계가 수백 ms를 쓰는지)이고, 큐 용량 증설은 메모리 예산과 맞바꾸는 결정이다. 같은 부하 중 IPC 50회 왕복 실패 0 · 최악 11 ms, 탐지·동결 0건.

### [KH-221] v1.3.5 잔여 감사 2차 — 이름만 믿는 규칙 제거, 파이프 토큰 권한, ETW 버스트에서 지킬 레코드
- **작성일**: 2026-12-22
- **관련 크레이트/파일**: `crates/blackwall-core/src/lineage.rs`, `crates/blackwall-svc/src/{etw.rs,main.rs,exclusions.rs,authz.rs,pipe_server.rs,app_update.rs,watcher.rs}`, `crates/blackwall-intel/src/app_update.rs`, `crates/blackwall-tray/src/{reconnect.rs,pipe_client.rs}`, `docs/RELEASE_SETUP.md`
- **태그**: `#etw` `#exclusions` `#authz` `#audit` `#driver`
- **상황 / 증상**:
  - ETW 유실을 10초 구간별로 보면 부하 내내가 아니라 **한 구간의 버스트**에서만 난다. 1.3.3: 10초에 207,633건이 들어와 146,261건(70%) 유실. 1.3.4(드레인 상한 제거, `KH-220`): 183,332건 중 71,637건(39%) 유실. 그 밖의 구간은 `dropped_full` 0. 소비 루프의 처리량(약 1만 건/s)이 버스트(약 2만 건/s)에 못 미치는 것이 원인이고, 큐는 종류를 가리지 않고 가장 오래된 레코드를 버렸다 — 카나리 `Create`가 버려지면 그 FileObject의 쓰기는 경로를 찾지 못해 `CanaryTouched`가 되지 못한다.
  - `lineage::classify_image`가 `blackwall-svc.exe`·`blackwall-tray.exe`·`blackwall-wd-*.exe`라는 **이름만으로** `SelfProtected`(never-suspend)를 돌려줬다 → 페이로드 이름만 바꾸면 동결되지 않는다(`C:\x\blackwall-wd-1.exe`를 never-suspend로 고정한 테스트까지 있었다).
  - `exclusions.rs`: 클라우드 동기화 제외가 `AppData\Local|Roaming` 아래 폴더 이름까지 인정했고(사용자 권한으로 만들 수 있는 위치), `Program Files`·`ProgramData`·`Windows` 판정이 드라이브를 가리지 않았다(`D:\Program Files\Windows Defender\MsMpEng.exe`).
  - `authz.rs`: 권한을 `GetNamedPipeClientProcessId`가 준 PID의 프로세스 토큰에서 읽었다 → 비권한 프로세스가 핸들을 자식에게 넘기고 종료한 뒤 그 PID가 승격 프로세스에 재사용되면 자식의 요청이 승격 권한으로 인가된다. 파이프는 원격 클라이언트를 거부하지 않았다.
  - 그 밖: 업데이트 크기 상한 불일치(검증 256MiB, 전송 32MiB), 304 응답에서 "마지막 확인" 시각이 움직이지 않음, 트레이가 파이프만 끊겨도 "보호가 멈춰 있습니다"라고 표시, `RELEASE_SETUP.md`가 "소유자 PC에서는 VM 밖에서 실행하지 않는다"고 서술.
- **해결책**:
  - `EtwQueue::push_kept` + `etw::must_keep`: 프로세스 레코드와 카나리에 닿는 레코드(카나리 `Create`, 그 FileObject의 모든 이벤트, 허용된 `Cleanup/Close`, 이름이 카나리인 레코드)는 락을 기다려 넣고, 큐가 차면 **일반 레코드부터** 버린다(앞쪽 256개 안에서 찾고, 없으면 지킬 레코드 중 가장 오래된 것 — `etw_stats`의 `dropped_kept`). 배치가 512건 이상이면 틱 sleep을 건너뛴다.
  - `lineage::is_own_image`: 이름이 맞고 **실행 중인 실행 파일의 폴더 또는 등록된 폴더**(`register_own_image_dir`; 서비스가 `config.watchdog_dir`을 등록)일 때만 자기 이미지다.
  - 클라우드 동기화 제외는 시스템 드라이브의 `Program Files`만. 사용자별 설치본(OneDrive 등)은 서명 fast path가 걸러 준다(`Runtime::on_file_event`에서 `filter.skip_reason`이 제외 표보다 먼저). 시스템·보안·Vanguard 루트는 시스템 드라이브(`freezer::platform_system_root`)에서만 인정한다.
  - `authz::privilege`: `ImpersonateNamedPipeClient` → `OpenThreadToken(TOKEN_QUERY, OpenAsSelf)` → `RevertToSelf`(실패하면 프로세스 중단). 요청을 읽은 **뒤에** 호출한다(읽기 전의 파이프는 임퍼소네이션이 거부된다). 파이프 모드에 `PIPE_REJECT_REMOTE_CLIENTS`.
  - `MAX_APP_MSI_BYTES = transport::MAX_TLS_BODY_BYTES`(실제 MSI는 약 5MB), NotModified에서 `checked_at_ms` 갱신, 트레이 문구 "서비스 연결 끊김 — 보호 상태 확인 안 됨", 문서 정정.
- **고치지 않은 것(근거)**:
  - **드라이버 9건 — 읽기 검증으로 전부 확인.** `blackwall_policy.c:171-177,195`의 `sizeof(BW_POLICY)`는 344, 서비스가 보내는 정책은 1884바이트 → 모든 정책이 `BAD_LAYOUT`으로 거부된다(커널 집행·자기보호가 꺼진 상태). 이것만 고치면 아직 한 번도 돌지 않은 경로가 켜지므로 `blackwall_flt.c:550`(`FltCancelFileOpen` 누락), `:534`(draining 무시), `:217`(`STATUS_BUFFER_OVERFLOW`)와 **함께, VM에 로드해서** 고쳐야 한다. `driver/` 아래를 한 글자라도 바꾸면 `release.yml`이 `driver_changed=true`로 표시해 `auto` 정책이 알림만 한다. 드라이버는 릴리즈 MSI에 들어가지 않으므로 호스트 영향은 없다. 2026-12-22에는 호스트 여유 메모리가 2.1GB라 VM을 띄우지 않았다.
  - `watcher.rs` `SYSTEM_IMAGE_NAMES`(쓰기량 폴백 귀속이 이름만으로 건너뜀 — 프로세스마다 경로 조회가 필요해 비용 측정이 먼저), `watchdog.rs`의 킬 귀속(`decoy::is_decoy_image`, 이름만 — 8.3 경로 표기 차이가 CI 스모크의 디코이 귀속을 깨뜨릴 수 있어 그대로 둠), `wfp.rs` 삭제 실패 보고(`KH-220`), intel `sync_tier1`의 락 보유(경합 경로 없음: 서비스 안의 유일한 동기화가 `set_intel` 전에 실행되고 `feed_sync` 기본값이 꺼짐).
  - 허용 목록 서명자 결속은 만들지 않는다: 서명된 프로그램은 서명 fast path가 걸러 주고(1.3.2부터 `evaluate_exfil_group`도 포함), 서명 없는 프로그램은 해시 결속이 맞다.
- **재발 방지 주의사항**: "이름이나 폴더 이름이 X면 신뢰"는 사용자 권한으로 만들 수 있는 위치에서는 성립하지 않는다 — 시스템 드라이브의 관리자 전용 루트, 서비스가 아는 폴더, 서명 중 하나에 묶는다. `register_own_image_dir`은 프로세스 전역에 추가만 하므로 테스트는 필요한 폴더를 직접 등록한다. 설치된 호스트에서의 테스트는 이름으로 고른 순수 테스트만(`KH-218`).

### [KH-222] v1.3.6 잔여 감사 3차 — 덤프 여유 공간 재측정, 사건 DB 실패 로그, 서비스 무응답 알림
- **작성일**: 2026-12-22
- **관련 크레이트/파일**: `crates/blackwall-svc/src/{freezer.rs,runtime.rs,main.rs}`, `crates/blackwall-tray/src/{notify.rs,reconnect.rs,tray_win.rs}`
- **태그**: `#etw` `#dump` `#tray` `#audit`
- **1.3.5 적용 후 실측(호스트, 2026-12-22 21:16)**: `KH-219`와 같은 부하(170초 cold `cargo check -j 3`)에서 `pushed` 617,974 / `dropped_full` 36,932 / `dropped_locked` 797 / **`dropped_kept` 0**. 유실은 이번에도 한 구간(10초에 193,813건 중 36,932건, 19%)뿐이다 — 버스트 구간 유실률 70%(1.3.3) → 39%(1.3.4) → 19%(1.3.5), 지켜야 할 레코드(프로세스·카나리)는 0건 유실. IPC 100/100, 최대 44ms, private 12.0MB, 탐지 0. 권한 경로: 승격 셸에서 존재하지 않는 PID에 `--action false-positive-resume`을 보내면 로그에 `privilege=elevated`로 인가된 뒤 `OpenProcess` 실패로 응답한다(= 파이프 임퍼소네이션이 실제 서비스에서 동작).
- **상황 / 증상**:
  - 메모리 덤프 상한은 서비스 시작 때 한 번만 여유 공간에 맞췄다(`preflight::dump_cap`). 며칠 뒤 사건이 나면 그 사이 디스크가 찼어도 옛 상한(기본 128MiB)으로 쓴다 → 시스템 드라이브의 마지막 여유 공간을 덤프가 가져갈 수 있다.
  - `Runtime::respond`가 `let _ = intel.record_incident(..)`로 타임라인 DB 기록 실패를 버렸다 → 사건이 대시보드 타임라인에서 빠져도 로그에 흔적이 없다.
  - 서비스가 죽어 있어도 트레이는 주황 방패만 보여 주고 알림을 띄우지 않았다(`NotificationCenter::observe`는 실패한 폴링을 일부러 무시한다). 방패가 오버플로 영역에 숨어 있으면 사용자는 보호가 없는 줄 모른다.
- **해결책**:
  - `freezer.rs` `dump_private_readwrite`: 사건 시점에 `hygiene::free_space_bytes`로 다시 재고 `retention::dump_allowance`(기존 함수)로 상한을 줄이거나 건너뛴다. 사건 폴더가 아직 없을 수 있어 존재하는 가장 가까운 상위 폴더에 묻는다.
  - 기록 실패는 `artifact_error`에 `incident_db: …`로 붙이고, 아티팩트가 정상일 때는 `incident_db_write_failed` 로그 줄로 남긴다.
  - `reconnect::OUTAGE_NOTICE_AFTER`(5분) 이상 응답이 없으면 `NotificationCenter::service_unreachable`이 장애당 한 번 알린다. 5분은 재시작·업데이트(이 PC에서 1~3분)보다 길어 그때는 울리지 않는다. 문구는 "보호 중단"이 아니라 "보호 상태를 확인할 수 없습니다"(`KH-221`의 트레이 문구와 같은 근거).
- **확인만 하고 바꾸지 않은 것(근거)**:
  - **`NameDelete`(11) → `Delete` 매핑**: 서명된 `node.exe`로 카나리 이름 파일 4개를 만들고 30초 뒤 stat 3회·읽기 2회·열고 닫기 2회·삭제 1회를 했다. stat/읽기/열고 닫기는 `delete` 레코드 0건, 실제 삭제 1회는 같은 시각에 2건(`DeletePath` + `NameDelete`). 즉 과추론(지우지 않았는데 삭제로 읽힘)은 재현되지 않았고, 중복은 무해하다 — 카나리 판정은 PID당 한 번이고(`handled`), `Delete`는 카나리 경로에서만 쓰인다. 호스트 로그의 `MSPCManagerCore.exe` "삭제" 44건(임시 폴더의 카나리 이름 파일, 파일당 2건)도 같은 모양이다(청소 프로그램의 실제 삭제, 서명 fast path로 무시됨). `NameDelete`는 delete-on-close처럼 `DeletePath`가 없는 삭제를 잡아 주므로 그대로 둔다.
  - 응답이 완전히 실패한 PID를 10분간 `handled`로 두는 것: `KH-019`의 의도된 결정(이미 끝난 프로세스의 잔여 알림마다 응답 전체를 다시 돌리지 않기 위함). 경보는 사용자에게 가고, 지속되는 실패 원인(보호 프로세스)은 다시 시도해도 같다.
  - `active_alerts`(= `pending_alerts`)가 응답 실패 경보에서 줄지 않는 것: 트레이는 이 값을 쓰지 않고 동결 목록 길이로 계산한다(`dashboard/overview.rs`). 진단 출력에만 남는 값이다.
  - FileObject 추적기의 FIFO 축출(4096), `whitelist` Unknown 판정 캐시(PID 수명·4096건 상한 안에서만 유지, 원인이 결정적이라 재시도해도 같다), `wfp.rs` 엔진 핸들 재개방(필터가 세션 스코프라 핸들을 닫으면 격리가 풀린다 — BFE 재시작 관측 없이 건드리지 않는다), `recover.rs` `write_atomic`의 존재 확인-이름 변경 사이(단일 사용자 CLI), 트레이 2초 폴링(로컬 파이프 열기 1회).
  - 시작 때 디스크가 부족해 줄어든 덤프 상한은 그 뒤 공간이 생겨도 재시작 전까지 유지된다(보수적인 방향이라 그대로 둠).
- **남은 것**: 드라이버 9건(`KH-221`, VM 필요), `watcher.rs`/`watchdog.rs`의 이름 기반 규칙(`KH-221`), `~\.local\bin\claude.exe` 같은 서명된 에이전트 CLI를 계보의 신뢰 경계로 둘지(소유자 결정 — 지금은 `Untrusted`라 자식이 탐지되면 부모 세션까지 동결 대상이다).
- **재발 방지 주의사항**: ETW 이벤트의 의미가 의심되면 서명된 프로그램으로 카나리 **이름**의 파일을 보호 폴더 밖에 만들어 서비스 로그(`etw_canary_write`)로 확인한다 — 로그는 이름으로 걸러 찍고, 서명된 프로그램은 서명 fast path에서 무시되므로 아무것도 동결되지 않는다(프로브 뒤 `state_caps handled=0` 확인). **서명 없는 도구로는 하지 않는다**: 카나리 이름의 파일은 보호 폴더 밖(`%TEMP%`)에서도 판정 대상이 될 수 있고(호스트에서 자체 테스트가 동결된 전례), 서명 없는 프로세스는 동결된다.
