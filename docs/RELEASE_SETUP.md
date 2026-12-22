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
# 저장소 루트, 일반 PowerShell (gh 로그인 상태, 관리자 권한은 필요 없음)
powershell -ExecutionPolicy Bypass -File scripts/setup-app-update-key.ps1
```

**이 스크립트는 BlackWall을 빌드하거나 실행하지 않습니다.** 키를 만드는 데 BlackWall 바이너리가 필요
없고, 격리 VM에는 네트워크가 없어 `gh`로 Environment/Secret을 등록할 수 없기 때문입니다. (예전 판은
"소유자 PC에서는 BlackWall을 VM 밖에서 빌드·실행하지 않는다"고 적었지만 지금은 사실이 아닙니다 —
2026-12-19부터 소유자 호스트 PC에 BlackWall이 설치되어 실행 중입니다. VM에서만 하는 것은 **커널
드라이버 설치와 공격 파이프라인 시험**입니다. 아래 "소유자 PC의 현재 구성" 참고.) 서명 키는 결국 숫자
32바이트이므로 범용 도구로 만듭니다 — `openssl genpkey
-algorithm ed25519`(Git for Windows에 포함된 `openssl.exe`)로 만든 PKCS#8 DER의 **마지막 32바이트가
시드**, SPKI DER의 **마지막 32바이트가 공개키**이고, 이는 `blackwall-svc --app-update-sign`이 읽는
64자 hex 시드와 같은 값입니다. (개발 PC에서 이미 빌드된 바이너리가 있다면 `-UseBlackwallBinary`로
예전 경로도 쓸 수 있지만, 소유자 설정에는 필요 없습니다.)

이 스크립트가 하는 일:

| # | 하는 일 | 남는 것 |
| :--- | :--- | :--- |
| 1 | 호스트 안전 경로: `openssl genpkey -algorithm ed25519` → DER에서 시드·공개키 추출 (BlackWall 빌드·실행 없음) | `app-update-signing-key.seed`(64자 hex), `.pem`(openssl로 다시 열 수 있는 원본), `app-update-pubkey.txt` |
| 2 | 공개키를 `crates/blackwall-intel/app_update_pubkey.txt`의 값 줄에 기록 | 커밋할 변경 1줄 |
| 3 | GitHub Environment `app-update-signing` 생성 + **필수 검토자**(본인) 지정 + `v*` 태그에서만 배포 허용 | 승인 없이는 서명 불가 (필수 검토자가 실제로 걸려 있을 때만 — 4단계의 2026-12-22 관찰 참고) |
| 4 | 시드를 그 Environment의 Secret `APP_UPDATE_SIGNING_KEY`로 등록 (`gh secret set`, stdin) | 저장소·로그·아티팩트에 남지 않음 |
| 5 | 시드 파일을 오프라인 보관 매체로 옮기고 로컬 사본을 지우라는 안내 출력 | 로컬 백업(잃으면 `-Rotate`) |

> **공개키와 개인키가 맞는지 확인되는 곳**: 릴리즈 워크플로가 서명 직후 `blackwall-svc
> --app-update-verify blackwall-app-manifest.json`을 실행합니다. 이 검증은 **그 빌드에 박혀 나가는
> 공개키**(`app_update_pubkey.txt`)를 쓰므로, 2단계 커밋을 빠뜨렸거나 다른 키를 등록했다면 워크플로가
> 그 자리에서 실패하고 **릴리즈를 만들지 않습니다**. 즉 "키 쌍이 서로 맞는지"와 "빌드에 들어간 공개키가
> 그 키의 것인지"가 배포 전에 자동으로 확인됩니다.

### 2. 워크플로 파일 복사

`.github/workflows/release.yml`이 이미 있으면 이 단계는 건너뜁니다(두 파일은 같은 내용으로 유지합니다).

```powershell
Copy-Item docs/release-workflow-template.yml .github/workflows/release.yml
```

(에이전트 토큰에는 `workflows` 권한이 없어 대신 푸시할 수 없습니다 — `KH-021`. **키 설정이 끝난 뒤
말씀해 주시면 협업 에이전트가 이 파일을 PR로 올릴 수 있습니다.**)

### 3. 커밋 & 푸시

```powershell
git add crates/blackwall-intel/app_update_pubkey.txt .github/workflows/release.yml
git commit -m "chore(release): program-update signing key + release workflow (#5)"
git push origin main
```

### 4. 릴리즈

**태그와 Cargo 버전이 같아야 합니다.** 클라이언트는 매니페스트의 버전을 실행 중인 서비스에 박힌 버전
(루트 `Cargo.toml`의 `[workspace.package] version`)과 비교하므로, 버전을 올리지 않고 태그만 밀면 설치한
뒤에도 같은 릴리즈를 계속 새 버전으로 봅니다. 워크플로는 둘이 다르면 빌드 전에 멈춥니다.

```powershell
# 1) 루트 Cargo.toml 의 [workspace.package] version 을 0.2.0 으로 올리고 (Cargo.lock 도 함께) 커밋·푸시
# 2) 그 커밋에 태그
git tag v0.2.0
git push origin v0.2.0
```

태그를 밀면 워크플로가 시작되어 빌드, 매니페스트, 서명, 릴리즈 업로드가 차례로 진행됩니다. Environment
`app-update-signing`에 **필수 검토자**가 실제로 걸려 있을 때만 잡 전체가 승인(*Actions → release →
Review deployments*)을 기다립니다. **승인 대기를 안전장치로 믿지 마십시오**: 2026-12-22 릴리즈에서는
승인 클릭을 기다리지 않고 워크플로가 끝까지 실행되어 릴리즈가 게시되었습니다. 즉 지금은 **`v*` 태그를
미는 것이 곧 게시**이고, 게시된 릴리즈는 정책이 `auto`인 PC에 스스로 설치됩니다(아래 "소유자 PC의 현재
구성"). 승인 게이트가 필요하면 *Settings → Environments → app-update-signing*에서 필수 검토자를 확인한
뒤 태그를 미십시오. 수동 실행(workflow_dispatch)은 Environment가 `v*` 태그만 받으므로 *Use workflow
from*에서 그 태그를 골라 시작해야 합니다.

### 5. VM 안에서 오프라인으로 확인 (선택, 권장)

이 확인은 **설치본이 있는 격리 VM 안에서** 합니다. 그 VM에는 네트워크가 없으므로 GitHub Releases를
당겨오는 확인은 여기서 할 수 없고, **로컬 릴리즈 폴더**를 릴리즈 서버처럼 쓰는 오프라인 경로가 VM에서의
경로입니다:

```powershell
# VM 안, 관리자 PowerShell. 폴더에는 매니페스트·.sig·MSI 세 파일이 있으면 된다.
#   (예: 호스트에서 만든 릴리즈 폴더를 VM에 복사)
& "$env:ProgramFiles\BlackWall\blackwall-svc.exe" --app-update-check `
    --app-update-url C:\BlackWallReleases\0.2.0 `
    --app-update-public-key <64자 hex 공개키> `
    --app-update-data-dir C:\ProgramData\BlackWall
# → [app-update] ... policy=notify staged version=0.2.0 path=...  (또는 announced/up_to_date)
# 트레이가 읽는 상태(네트워크 불필요):
& "$env:ProgramFiles\BlackWall\blackwall-tray.exe" --print-app-update
```

`--app-update-public-key`를 주지 않으면 **빌드에 박힌 공개키**로 검증합니다(정상 경로). 위처럼 넘기는
것은 일회용 키로 시험할 때입니다. 설치까지 해 보려면 같은 명령에 `--app-update-apply`를 붙입니다
(`[PENDING_WINDOWS_HOST_VERIFY]` 항목 — 일회용 키·로컬 폴더로 하는 이 설치 시험은 VM에서만. 게시된
릴리즈의 실제 MSI 교체·서비스 재기동은 정책이 `auto`인 소유자 호스트 PC에서도 일어납니다).

인터넷이 되는 환경이라면 `--app-update-url` 없이 실행해 GitHub Releases의 `latest`를 그대로 확인합니다.

---

## 정책 (`off` / `notify` / `auto`)

| 정책 | 하는 일 | 기본 |
| :--- | :--- | :--- |
| `off` | 확인조차 하지 않는다 (네트워크 요청 0회) | |
| `notify` | 확인 → 검증 → **알림만**. 사용자가 설치를 누르면 적용 | ✅ |
| `auto` | 드라이버 미변경 릴리즈는 백그라운드로 적용. **드라이버 변경은 알림만** | |

`notify`·`auto`의 주기적 확인 간격은 기본 6시간입니다.

바꾸는 방법:

```powershell
# 관리자 (정책 파일 %ProgramData%\BlackWall\app_update_policy.json 은 Users에게 읽기 전용)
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

### 소유자 PC의 현재 구성 (2026-12-19부터)

- BlackWall은 격리 VM뿐 아니라 **소유자 호스트 PC에도 설치되어 실행 중**이고, 호스트의 정책은 `auto`입니다.
  게시된 릴리즈는 **6시간 안에 호스트에 스스로 설치**됩니다(드라이버 변경 릴리즈는 알림만).
- 따라서 `v*` 태그를 미는 것은 "VM에서 시험할 빌드를 만드는 일"이 아니라 **실사용 PC의 보호 프로그램을
  바꾸는 일**입니다(위 4단계의 승인 대기 주의 참고).
- **커널 드라이버는 호스트에 설치하지 않습니다.** 드라이버 설치·검증과 공격 파이프라인 시험은 계속
  **VM에서만** 합니다.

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
| `failed detail=… ed25519 signature verification failed` | 서명이 다른 키. Environment Secret이 최신인지, 공개키 커밋이 빌드에 들어갔는지 확인 |
| `failed detail=… sha256 mismatch: expected …, got …` | 매니페스트가 가리키는 MSI와 실제 자산이 다름. 릴리즈 자산을 다시 올림(`gh release upload --clobber`) |
| `up_to_date latest=0.1.0` 인데 새 버전이 있음 | 태그의 버전이 설치본보다 높지 않음(`v0.1.0` 태그를 다시 밀었는지 확인) |
| `Archived / release 가 없다` | 워크플로가 승인 대기 중. *Review deployments*에서 승인 |
| 릴리즈가 *Sign the manifest*에서 `is not a 32-byte hex Ed25519 seed`로 실패 | Secret 값이 64자 hex와 바이트 단위로 같지 않음(예: 앞에 UTF-8 BOM). PowerShell 파이프(`$seed \| gh secret set`)로 넣지 말고 시드 파일을 그대로 넘김: 키 폴더에서 `cmd /d /c "gh secret set APP_UPDATE_SIGNING_KEY --env app-update-signing --repo <owner>/<repo> < app-update-signing-key.seed"`. 그 뒤 실패한 실행을 다시 돌리고 승인 |
