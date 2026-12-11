# AGENTS.md — BlackWall 에이전트 작업 지침

이 저장소는 **BlackWall (블랙월)** — 개인용 경량 원클릭 랜섬웨어 방어 및 대응 시스템 프로젝트입니다.  
작업을 시작하기 전에 반드시 아래 두 문서를 먼저 읽으십시오.

1. [`docs/TDD.md`](./docs/TDD.md) — 전체 아키텍처, 기술 스택, 모듈 상세 설계, 성능 목표, 로드맵
2. [`docs/PICKLE_BRIEF.md`](./docs/PICKLE_BRIEF.md) — 구현 순서, 모노레포 구조, Phase별 완료 기준(DoD)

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

## 안전 가드레일 (Safety Guardrails)

- **실제 악성코드 금지**: 리포지토리에 실제 랜섬웨어 바이너리나 복호화 불가능한 파괴적 테스트 코드를 포함·실행하지 마십시오.
- **시뮬레이터 격리 가드**: 테스트용 시뮬레이터(`blackwall-sim`)는 반드시 명시적 `--target-dir` 인자를 요구하고, 경로가 시스템/실제 사용자 폴더(`C:\Windows`, `Desktop`, `Documents` 등)를 가리킬 경우 실행을 즉시 거부하는 안전장치를 강제해야 합니다.
- **비밀정보 커밋 금지**: `Auth-Key`, 코드 서명 인증서(`.pfx`, `.pvk`), 로컬 DB(`.db`), 메모리 덤프(`.dmp`)는 절대 커밋하지 마십시오.

---

## 권장 작업 흐름

- Phase 1 MVP를 먼저 동작시키고 `cargo test` 및 격리 시뮬레이터 E2E 검증을 통과한 뒤 Phase 2로 진행하십시오.
- Windows 전용 API 코드가 포함되므로 크로스 플랫폼 단위 테스트(`blackwall-core`)와 Windows/VM 타깃 통합 테스트를 명확히 분리하십시오.
