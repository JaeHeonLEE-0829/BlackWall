# AGENTS.md — BlackWall 에이전트 작업 지침

이 저장소는 **BlackWall (블랙월)** — 개인용 경량 원클릭 랜섬웨어 방어 및 대응 시스템 프로젝트입니다.  
작업을 시작하기 전(및 한도 초기화 후 재개 시) 반드시 아래 네 문서를 먼저 읽으십시오.

1. [`docs/TDD.md`](./docs/TDD.md) — 전체 아키텍처, 기술 스택, 모듈 상세 설계, 성능 목표, 로드맵
2. [`docs/PICKLE_BRIEF.md`](./docs/PICKLE_BRIEF.md) — 구현 순서, 모노레포 구조, Phase별 완료 기준(DoD), 자율 운영 프로토콜
3. [`docs/PROGRESS.md`](./docs/PROGRESS.md) — 현재 진행 상태, 한도 안전 대기 체크포인트, 커밋/UI 보고 이력
4. [`docs/KNOWHOW.md`](./docs/KNOWHOW.md) — 축적된 개발·디버깅·OS API·성능 최적화 노하우 지식베이스

---

## 아키텍처 불변 원칙 (Non-Negotiables)

1. **Terminate 대신 Suspend 우선**
   - 악성 행위 임계치 초과 시 프로세스를 즉시 `TerminateProcess` 하지 않습니다.
   - 반드시 `NtSuspendProcess`로 프로세스(및 연관 트리)를 일시 정지해 RAM 상의 암호화 키를 보존한 뒤 메모리 덤프와 WFP 네트워크 격리를 수행합니다.
2. **단계적 유저모드 우선 접근 (Phase 1~2 순수 Rust)**
   - Phase 1~2는 DSE(드라이버 서명 강제)와 BSOD 리스크 없이 빠르게 검증할 수 있도록 순수 Rust 유저모드(`windows-rs`, `ReadDirectoryChangesW`/USN, `ferrisetw`, `yara-x`, WFP)로 구현합니다.
   - 커널 미니필터(`blackwall_flt.sys`, C/WDK)는 Phase 3에서 별도 격리 VM + Driver Verifier 환경에서 추가합니다.
3. **초경량 리소스 예산**
   - 목표 상한: 유휴 CPU `< 0.5%`, 서비스 RAM `< 18MB`, 트레이 RAM `< 7MB` (총 상시 RAM `< 25MB`), 탐지→동결 지연 `< 150ms`.
   - 대용량 파일 전체를 읽어 엔트로피를 계산하거나, 유휴 상태에서 무거운 웹뷰/GUI 컨텍스트를 상시 유지하지 마십시오.
4. **오프라인 우선 및 Abuse.ch 2-Tier 정책**
   - 로컬 SQLite(WAL) + 인메모리 Bloom Filter로 네트워크 없이도 즉시 대조 가능해야 합니다.
   - MalwareBazaar / ThreatFox API는 무료 `Auth-Key` 헤더가 필수이므로, 기본 공개 피드(Tier 1)와 선택적 사용자 Auth-Key 연동(Tier 2, DPAPI 암호화 저장)을 분리합니다.
5. **무결성 검증 없는 자동 업데이트 금지**
   - GitHub Releases 기반 룰셋/모듈/바이너리 업데이트는 반드시 SHA-256 해시 및 Ed25519(또는 Authenticode) 서명 검증과 스테이징 사전 검증(Dry-run) 통과 후에만 Atomic Swap 적용합니다.

---

## 자율 지속 개발 및 한도(Quota) 95% 안전 가드

1. **연속 개발 원칙**: Phase 1 → Phase 2 → Phase 3 순서로 한 기능이 끝나면 `docs/PROGRESS.md`를 갱신하고 다음 마일스톤을 이어서 구현합니다.
2. **한도 95% 안전 정지·대기·재개 프로토콜**:
   - **일일(Daily) 또는 주간(Weekly) 사용 한도의 95% 이상에 도달했거나, 다음 작업 수행 시 95%를 초과할 것으로 예상되면 즉시 새 작업 착수를 중단합니다.** (잔여 5%는 안전 정리·커밋·보고용 비상 버퍼로 보존)
   - 중단 즉시 아래 4단계를 순서대로 수행합니다:
     1. 미완성 실험 코드는 되돌리거나 안전하게 격리하고, 검증 통과분만 `git commit` & `git push origin main` 하여 작업 트리를 `CLEAN` 상태로 만듭니다.
     2. `docs/PROGRESS.md`의 **한도 안전 대기 체크포인트**(`WAITING_QUOTA_RESET`, 중단 시각, 한도 유형, 추정 사용률, 다음 초기화 예정 시각, 안전 커밋 해시, 재개 시 첫 실행 지시)를 기록·커밋합니다.
     3. 사용자에게 현재 완료 현황, 다음 초기화 예정 시각, 대기 진입 상태를 간결히 보고합니다.
     4. **무의미한 폴링 루프 없이** 다음 한도 초기화 시각까지 안전하게 대기한 뒤, 초기화 직후 `docs/PROGRESS.md`와 `docs/KNOWHOW.md`를 먼저 읽고 중단 지점부터 즉시 재시작합니다.

---

## 기능별 검증 · 커밋 · UI 스크린샷 보고 규칙

하나의 기능(모듈/화면/파이프라인)을 구현할 때마다 **반드시 아래 게이트를 모두 통과한 직후 커밋·푸시하고 사용자에게 보고**하십시오.

1. **코드 검증 (Code Verification)**:
   - `cargo fmt --check` 통과
   - `cargo clippy --workspace -- -D warnings` (또는 해당 대상 패키지) 통과
   - `cargo test` 단위·통합 테스트 통과
2. **실검증 (Runtime / Real Verification)**:
   - 실제 실행(`blackwall-svc --console`, `blackwall-tray`, `blackwall-sim --target-dir ...`)을 통해 탐지·동결·덤프·WFP·UI 상호작용과 리소스 수치(RAM/CPU/지연시간)를 직접 확인합니다.
3. **UI 스크린샷 첨부 및 직관적 보고**:
   - UI가 변경되거나 실행 화면이 있는 모든 커밋은 실제 UI/트레이/대시보드(필요 시 시뮬레이터·테스트 결과 창 포함) 스크린샷을 **`docs/reports/screenshots/YYYYMMDD_<slug>.png`**로 저장해 함께 커밋합니다.
   - `docs/PROGRESS.md`에 보고 이력을 누적하고, 사용자에게는 **UI 이미지 + 핵심 변경점(3~5줄) + 코드/실검증 결과표 + 신규 노하우 ID + 다음 작업** 순으로 직관적으로 보고합니다.

---

## 개발 노하우 축적 및 재활용 (`docs/KNOWHOW.md`)

- **먼저 조회**: 새 기능 착수, Windows API/드라이버/빌드 오류 해결, 대기 후 재개 시 반드시 `docs/KNOWHOW.md`의 색인과 태그를 먼저 검색합니다.
- **즉시 기록**: 개발 중 해결한 트러블슈팅, OS API 제약 우회법, 성능 튜닝 기법, 테스트 노하우는 커밋 전에 반드시 `docs/KNOWHOW.md`에 `KH-XXX` 엔트리로 기록합니다.

---

## 안전 가드레일 (Safety Guardrails)

- **실제 악성코드 금지**: 리포지토리에 실제 랜섬웨어 바이너리나 복호화 불가능한 파괴적 테스트 코드를 포함·실행하지 마십시오.
- **시뮬레이터 격리 가드**: 테스트용 시뮬레이터(`blackwall-sim`)는 반드시 명시적 `--target-dir` 인자를 요구하고, 경로가 시스템/실제 사용자 폴더(`C:\Windows`, `Desktop`, `Documents` 등)를 가리킬 경우 실행을 즉시 거부하는 안전장치를 강제해야 합니다.
- **비밀정보 커밋 금지**: `Auth-Key`, 코드 서명 인증서(`.pfx`, `.pvk`), 로컬 DB(`.db`), 메모리 덤프(`.dmp`)는 절대 커밋하지 마십시오.

---

## 권장 작업 흐름

- Phase 1 MVP를 먼저 동작시키고 `cargo test` 및 격리 시뮬레이터 E2E 검증을 통과한 뒤 Phase 2로 진행하십시오.
- Windows 전용 API 코드가 포함되므로 크로스 플랫폼 단위 테스트(`blackwall-core`)와 Windows/VM 타깃 통합 테스트를 명확히 분리하십시오.
