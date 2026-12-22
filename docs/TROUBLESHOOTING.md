# BlackWall 문제 해결 안내

이 문서는 사용자가 화면에서 마주치는 상황별로 **무엇을 확인하고 어떤 명령을 쓰면 되는지**만 적습니다. 설계 근거는 `docs/TDD.md`, 진행 기록은 `docs/PROGRESS.md`, 개발 노하우는 `docs/KNOWHOW.md`에 있습니다.

모든 명령은 **관리자 권한** 명령 프롬프트에서 실행합니다.

---

## 1. "허용 목록 경로에서 바이너리 해시가 변경되어 차단됨"

사용자가 [오탐: 재개]로 허용한 프로그램이 동결되었고, `incident.json`에 `allowlist.status = hash_mismatch`가 적힌 경우입니다.

**왜 이런 일이 생기나**: BlackWall은 "이 경로의 이 프로그램"을 허용하며, 그 결정을 파일의 **SHA-256 해시에 묶습니다**. 같은 경로의 파일 내용이 바뀌면 이전 결정을 적용하지 않습니다 — 경로만 믿으면, 그 폴더에 파일을 쓸 수 있는 악성 프로그램이 사용자의 승인을 물려받기 때문입니다.

**두 가지 가능성이 있고, 확인 방법이 다릅니다.**

| 가능성 | 확인할 것 |
| :--- | :--- |
| 정상 업데이트 (Chrome·Edge·Discord·Zoom 등이 스스로 교체) | 방금 그 프로그램이 업데이트되었는지. 파일 속성 → **디지털 서명** 탭의 서명자와 버전. 설치 폴더 이름이 `120.0.6099.109`, `app-1.0.9034`처럼 버전 형식인지 |
| 교체·변조 (다른 프로그램이 같은 이름으로 바뀜) | 서명이 없거나 서명자가 다른지. 최근에 그 프로그램을 설치·업데이트한 적이 없는지 |

### 한 줄로 확인하기

```bat
blackwall-svc --allowlist-check "C:\Users\이재헌\AppData\Local\Google\Chrome\Application\120.0.6099.109\chrome.exe"
```

출력에서 확인할 줄:

- `status=allowlist_hash_mismatch`, `bypass=false` — 이전 승인이 적용되지 않았습니다(정상 동작).
- `signature=signed|unsigned|unknown|unavailable` — 지금 그 파일의 Authenticode 판정입니다.
- `evidence=…` — 버전 형식 폴더, 승인 시각 같은 **측정값**입니다.
- `likely_update=true|false` — 위 측정값이 "스스로 업데이트한 프로그램"에 맞는지. **결정이 아니라 참고**입니다.
- `if_update=…`, `if_not_update=…` — 각 경우에 할 일.

같은 내용은 사건 폴더의 `incident.json`(`allowlist` 섹션)과 대시보드 1번 탭의 배너에도 있습니다.

### 정상 업데이트라고 확인되면

대시보드에서 **[오탐: 재개]** 를 누릅니다. 새 파일의 해시로 승인이 다시 기록되며, 다음에 파일이 또 바뀌면 다시 판단합니다.

### 정상 업데이트가 아니라면

재개하지 마십시오. 동결된 프로세스와 메모리 덤프는 보존됩니다.

```bat
blackwall-svc --support-bundle "C:\Temp"
```

`C:\Temp\blackwall-support-<시각>` 폴더가 생깁니다. 덤프와 키는 들어 있지 않고, 사건 요약·로그·자동 점검 결과만 들어 있으므로 지원 담당자에게 그대로 전달할 수 있습니다.

### 낡은 승인을 지우려면

```bat
blackwall-svc --allowlist-remove "C:\경로\프로그램.exe"
```

파일은 한 번에 교체되며(원자적), 손상된 파일은 거부하고 원본을 그대로 둡니다. 지운 뒤에는 그 프로그램이 다시 동결될 수 있습니다(의도된 동작).

---

## 2. 로그가 어디에 있나

| 실행 방식 | 로그 |
| :--- | :--- |
| 설치된 서비스(인자 없음) | `%ProgramData%\BlackWall\logs\blackwall-svc.log` |
| `--log-file`을 준 실행 | 그 경로 (`.1`, `.2`, `.3` 회전본) |
| `--no-log-file` | 파일 없음(콘솔에만) |

8 MiB에서 `.1`로 회전하고, 회전본은 최대 3개까지 남습니다. `--support-bundle`은 위 경로를 스스로 찾아 마지막 400줄(최대 512 KiB)을 담습니다.

```bat
blackwall-svc --support-bundle "C:\Temp"
```

---

## 3. 자주 쓰는 진단 명령

| 목적 | 명령 |
| :--- | :--- |
| 17개 항목 자동 점검 + 고칠 수 있는 것은 고치기(기본 동작) | `blackwall-svc --doctor` (`--json`으로 기계 판독, `--repair`는 같은 동작을 명시) |
| 아무것도 고치지 않고 점검만 | `blackwall-svc --doctor --no-repair` |
| 지원 번들 | `blackwall-svc --support-bundle "C:\Temp"` |
| 네트워크 고립에서 탈출(비상) | `blackwall-svc --unisolate` |
| 허용 목록 판정 | `blackwall-svc --allowlist-check "<경로>"` |
| 허용 목록에서 제거 | `blackwall-svc --allowlist-remove "<경로>"` |
| 서비스 재시작 사다리 확인 | `blackwall-svc --service-hardening --verify` |
| 규칙 번들 상태 | `blackwall-svc --intel-rules-check "%ProgramData%\BlackWall\intel"` |

---

## 4. 규칙(위협 인텔) 업데이트가 적용되지 않을 때

규칙 번들 업데이트는 다음 순서를 **모두** 통과해야 적용됩니다: 서명(Ed25519) → 크기·SHA-256 → 스테이징 임시 기록 → `yara-x` 컴파일 → 검증된 교체 → 적용 후 재검증.

거부되면 **기존 규칙은 바이트 그대로** 남습니다. 이유는 `%ProgramData%\BlackWall\intel\rollback.json`에, 다음 기동 결과는 서비스 로그와 `--intel-rules-check`에 나옵니다.

- `version … is older than the installed …` — 더 새 규칙을 이미 쓰고 있습니다(다운그레이드는 적용하지 않습니다).
- `this release requires app …` — BlackWall 본체를 먼저 업데이트해야 하는 릴리스입니다.
- `… is not a dotted numeric version` — 매니페스트 형식이 잘못되었습니다(손상되었거나 위조).

프로그램(MSI) 자동 업데이트는 규칙과 별개입니다: `blackwall-tray.exe --print-app-update`의 출력과 `%ProgramData%\BlackWall\logs\app-update.log`를 확인하고, 증상별 조치는 `docs/RELEASE_SETUP.md`의 "문제 해결" 표를 보십시오.
