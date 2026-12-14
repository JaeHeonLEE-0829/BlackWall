# 프로그램 자동 업데이트 — 소유자 설정 안내 (issue #5)

BlackWall이 새 버전을 **스스로 내려받아 서명을 검증하고 설치**하려면 소유자가 한 번 키를 만들고
워크플로를 켜야 합니다. 전체 수작업은 **한 번의 스크립트 실행 + 파일 하나 복사 + 커밋**입니다.

이 문서는 그 순서만 적습니다. 왜 이 순서인지(검증 순서, 왜 프로그램 키를 룰셋 키와 분리했는지,
왜 설치 전에 hand-off 마커를 쓰는지)는 `docs/TDD.md` 3.3.C와 `docs/KNOWHOW.md`의
`KH-164`~`KH-167`에 있습니다.

---

## 한 번만: 5단계 (약 3분)

### 1. 키 쌍 만들기 + 공개키 반영 + Secret·Environment 등록 — **명령 하나**

```powershell
# 저장소 루트, 관리자 PowerShell (gh 로그인 상태)
powershell -ExecutionPolicy Bypass -File scripts/setup-app-update-key.ps1
```

이 스크립트가 하는 일:

| # | 하는 일 | 남는 것 |
| :--- | :--- | :--- |
| 1 | `blackwall-svc --app-update-keygen` 로 Ed25519 키 쌍 생성 (`%TEMP%\blackwall-app-update-key`) | `app-update-signing-key.seed`(개인키), `app-update-pubkey.txt`(공개키) |
| 2 | 공개키를 `crates/blackwall-intel/app_update_pubkey.txt`의 값 줄에 기록 | 커밋할 변경 1줄 |
| 3 | GitHub Environment `app-update-signing` 생성 + **필수 검토자**(본인) 지정 | 승인 없이는 서명 불가 |
| 4 | 개인키를 그 Environment의 Secret `APP_UPDATE_SIGNING_KEY`로 등록 | 저장소·로그·아티팩트에 남지 않음 |
| 5 | 개인키 파일을 안전한 곳으로 옮기라는 안내 출력 | 로컬 백업(잃으면 새로 만들고 재배포) |

### 2. 워크플로 파일 복사

```powershell
Copy-Item docs/release-workflow-template.yml .github/workflows/release.yml
```

(에이전트 토큰에는 `workflows` 권한이 없어 대신 푸시할 수 없습니다 — `KH-021`.)

### 3. 커밋 & 푸시

```powershell
git add crates/blackwall-intel/app_update_pubkey.txt .github/workflows/release.yml
git commit -m "chore(release): program-update signing key + release workflow (#5)"
git push origin main
```

### 4. 릴리즈

```powershell
git tag v0.2.0
git push origin v0.2.0
```

태그를 밀면 워크플로가 MSI를 빌드하고, 매니페스트를 쓰고, **Environment 승인**을 기다립니다.
GitHub의 *Actions → release → Review deployments*에서 승인하면 서명과 릴리즈 업로드가 진행됩니다.

### 5. 클라이언트가 따라가는지 확인 (선택, 권장)

```powershell
# 설치된 서비스가 쓰는 데이터 폴더에서 한 번 확인 (관리자)
& "$env:ProgramFiles\BlackWall\blackwall-svc.exe" --app-update-check
# → [app-update] ... policy=notify announced version=0.2.0 ...  (또는 staged)
```

정책이 `notify`(기본)이면 **알림만** 뜹니다. 설치하려면 트레이 메뉴의
`[새 버전 0.2.0 설치]`를 누르거나(승격 필요) 같은 명령에 `--app-update-apply`를 붙입니다.

---

## 정책 (`off` / `notify` / `auto`)

| 정책 | 하는 일 | 기본 |
| :--- | :--- | :--- |
| `off` | 확인조차 하지 않는다 (네트워크 요청 0회) | |
| `notify` | 확인 → 검증 → **알림만**. 사용자가 설치를 누르면 적용 | ✅ |
| `auto` | 드라이버 미변경 릴리즈는 백그라운드로 적용. **드라이버 변경은 알림만** | |

바꾸는 방법:

```powershell
# 관리자 (파일이 %ProgramData%\BlackWall 안이라 Users는 읽기 전용)
& "$env:ProgramFiles\BlackWall\blackwall-svc.exe" --app-update-policy auto
# 또는 트레이: blackwall-tray.exe --app-update-policy auto   (같은 일을 UAC로 수행)
```

상태를 보는 방법(네트워크 없음):

```powershell
blackwall-tray.exe --print-app-update
# app_update data_dir=C:\ProgramData\BlackWall policy=notify policy_problem=-
# app_update phase=available current=0.1.0 latest=0.2.0 driver_changed=false detail=policy_notify
# app_update headline=새 버전 0.2.0 (현재 0.1.0)
# note kind=app_update_available ... title=새 버전 0.2.0이 있습니다
```

---

## 안전장치 (설정 없이 동작)

- **다운그레이드·동일 버전 거부**: 서명이 맞아도 설치된 버전보다 **엄격히 높을 때만** 적용합니다.
- **드라이버 변경은 자동 적용 금지**: `driver_changed: true`면 `auto`여도 알림만. 드라이버는
  VM 검증(`docs/PROGRESS.md` §0) 뒤 수동 설치가 원칙입니다.
- **재부팅 금지**: `msiexec /qn /norestart`. 재부팅은 사용자가 합니다.
- **스테이징 폴더**: `%ProgramData%\BlackWall\Staging\app\<version>\` — MSI가 부여한 ACL 그대로
  SYSTEM·Administrators만 쓰기 가능, `Users`는 읽기 전용. 검증한 파일은 설치 직전까지
  **배타 핸들**(`FILE_SHARE_READ`만)로 잡고 있어 교체할 수 없습니다.
- **실패하면 기존 버전 유지**: `app-upgrade.json` hand-off가 `failed`로 남고
  `logs\app-update.log`에 이유가 남습니다. 감시 프로세스가 20분 안에 설치가 끝나지 않으면
  서비스를 다시 시작합니다(`--app-update-watch`).
- **키가 없으면 아무것도 하지 않음**: 공개키 파일이 자리표시자(0 64개)면 자동 업데이트는
  `app_update_no_trust_key`를 남기고 거부합니다. 확인하는 척하지 않습니다.

---

## 키를 잃어버렸거나 바꿔야 할 때

1. `scripts/setup-app-update-key.ps1 -Rotate` — 새 키 쌍을 만들고 공개키를 바꾸고 Secret을
   덮어씁니다. **이전 키로 서명한 릴리즈는 새 빌드에서 검증되지 않습니다**(의도된 동작).
2. 공개키 커밋을 푸시하고 새 버전을 태그합니다. 이전 버전은 이전 공개키로 계속 동작합니다.

---

## 문제 해결

| 증상 | 원인 / 조치 |
| :--- | :--- |
| `app_update_no_trust_key` | `app_update_pubkey.txt`가 아직 자리표시자. 1단계를 실행하고 커밋·재빌드 |
| `failed detail=ed25519 signature verification failed` | 서명이 다른 키. Environment Secret이 최신인지, 공개키 커밋이 빌드에 들어갔는지 확인 |
| `failed detail=sha256 mismatch` | 매니페스트가 가리키는 MSI와 실제 자산이 다름. 릴리즈 자산을 다시 올림(`gh release upload --clobber`) |
| `up_to_date latest=0.1.0` 인데 새 버전이 있음 | 태그의 버전이 설치본보다 높지 않음(`v0.1.0` 태그를 다시 밀었는지 확인) |
| `Archived / release 가 없다` | 워크플로가 승인 대기 중. *Review deployments*에서 승인 |
