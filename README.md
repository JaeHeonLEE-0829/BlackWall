# BlackWall (블랙월)

**개인용 경량 원클릭 랜섬웨어 방어 및 즉각 대응 시스템**

BlackWall은 상용 보안 솔루션의 무거운 상시 점유율 없이 개인 PC에서 백그라운드로 조용히 동작하며, 랜섬웨어 행위 감지 즉시 프로세스를 **강제 종료(Terminate)하지 않고 일시 정지(Suspend)** 하여 RAM 상의 암호화 키를 보존·추출하고 네트워크를 격리하는 경량 엔드포인트 방어 시스템입니다.

---

## 핵심 비전

1. **원클릭 설치 및 무인 운영**
   - 단일 MSI 인스톨러 실행만으로 Windows 서비스 등록, 카나리 미끼 배치, 트레이 자동 실행, 위협 DB 초기화를 완료하고 재부팅 후에도 무인 운영됩니다.
2. **초경량 리소스 최적화**
   - Rust 코어 엔진과 3단계 이벤트 필터링(Fast/Medium/Slow Path), 인메모리 Bloom Filter를 결합하여 유휴 CPU 0.5% 미만, 총 상시 RAM 25MB 미만(서비스 + 트레이 합산)을 목표로 설계되었습니다.
3. **선제적 방어 + 즉각적 사후 대응**
   - 카나리 파일·대량 I/O·엔트로피 급증·디코이 프로세스 종료(`KilledProcessCanary` 패턴)를 실시간 가중치 스코어링으로 포착해 `NtSuspendProcess`로 즉시 동결하고, WFP 네트워크 격리 및 메모리 덤프/키 후보 추출을 수행합니다.

---

## 주요 문서

- **[상세 기획서 및 기술 설계서 (TDD)](./docs/TDD.md)** — 전체 아키텍처, 기술 스택, 모듈별 상세 설계, 성능 최적화 전략, Phase 1~3 로드맵, VM 자동화 테스트 파이프라인 및 기술적 허들 대응 방안
- **[에이전트 '피클(Pickle)' 개발 브리핑 및 킥오프 프롬프트](./docs/PICKLE_BRIEF.md)** — 피클에게 바로 전달할 수 있는 복붙용 프롬프트, 권장 모노레포 구조, Phase별 완료 기준(DoD)
- **[에이전트 공통 작업 규칙](./AGENTS.md)** — 본 저장소에서 작업하는 모든 AI 코딩 에이전트가 준수해야 하는 아키텍처 불변 원칙과 안전 가드레일

---

## 목표 리포지토리 구조

```text
BlackWall/
├── AGENTS.md                 # AI 에이전트 공통 작업 지침
├── README.md                 # 프로젝트 개요
├── Cargo.toml                # Rust Workspace 매니페스트 (구현 단계에서 생성)
├── docs/
│   ├── TDD.md                # 상세 기획서 및 기술 설계서
│   └── PICKLE_BRIEF.md       # 에이전트 '피클' 전용 개발 브리핑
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
    └── vm-test/              # Hyper-V / VirtualBox 스냅샷 기반 자동화 E2E 검증 스크립트
```

---

## 안전 및 테스트 경고

> **주의:** 실제 랜섬웨어 샘플 바이너리를 호스트 개발 PC에서 절대 다운로드하거나 실행하지 마십시오.  
> 모든 탐지, 동결, 메모리 덤프 및 네트워크 격리 테스트는 반드시 격리된 전용 테스트 디렉터리를 대상으로 동작하는 무해 시뮬레이터(`blackwall-sim`)와 스냅샷 복원 기능이 있는 격리된 VM(가상머신) 환경에서만 수행해야 합니다.
