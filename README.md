# VulnLens — 오픈소스 취약점 빠른 조회 (PWA)

서버 없이 브라우저에서 바로 공개 API를 호출하는 정적 웹앱입니다. 휴대폰 홈 화면에 설치해서 앱처럼 쓸 수 있습니다.

## 기능
- **패키지 조회**: `lodash 4.17.20`, `requests==2.19.0`, `@scope/pkg@1.0.0`, `org.group:artifact 1.2.3`(Maven), purl(`pkg:npm/lodash@4.17.20`)
- **취약점 ID 조회**: `CVE-…`, `GHSA-…`, `PYSEC-…`, `GO-…`, `RUSTSEC-…` 등
- **NVD 제품(CPE) 조회**: SQLite, OpenSSL, nginx, Tomcat처럼 패키지 저장소에 없는 C/C++·서버 소프트웨어는 NVD의 CPE 영향 버전 범위와 입력 버전을 직접 비교 (자주 쓰는 약 90개 제품은 내장 매핑, 그 외는 NVD CPE 사전에서 찾음). 키워드 검색은 보조 수단
- **목록 한꺼번에 점검** (`#b`): 라이브러리 목록을 붙여 넣거나 엑셀(.xlsx/.xls)·CSV·lock·SBOM 파일을 올리면
  - 생태계를 자동으로 찾음: OSV에서 후보 생태계 전체를 한 번에 조회하고, 여러 곳에서 같은 이름이 나오면 deps.dev로 실제 버전이 있는 곳과 목록의 다수 생태계를 기준으로 고름
  - Maven은 artifactId만 적어도 흔한 라이브러리(spring, jackson, log4j, commons 등)의 groupId를 추정
  - OpenSSL, Tomcat 같은 OS·서버 소프트웨어나 찾지 못한 이름은 "확인 불가"로 표시하고 NVD 키워드 검색으로 연결
  - 라이브러리별/취약점별 표 → **엑셀 다운로드**(시트: 라이브러리별, 취약점별, 기준) 또는 CSV 복사
  - 엑셀은 머리글(라이브러리명·패키지·버전·언어·생태계·groupId 등)을 자동 인식. 머리글이 없으면 첫 열을 이름, 다음 열을 버전으로 봄
- **우선순위 판정**: KEV, EPSS, SSVC, CVSS를 조합해 긴급/높음/보통/낮음으로 나누고 판정 근거를 함께 표시
- **출처별 점수 비교**: NVD, CNA, CISA ADP(Vulnrichment), OSV(GHSA)의 점수를 나란히 놓고, 1.0점 이상 차이 나면 "점수 불일치"로 표시
- **권장 업그레이드 버전**, 관심 패키지 일괄 점검, 최근 조회, CISA KEV 최근 등재 목록, 요약·CSV 복사

## 데이터 소스 (모두 CORS 허용 확인)
| 소스 | 엔드포인트 |
|---|---|
| OSV.dev | `api.osv.dev/v1/query`, `querybatch`, `vulns/{id}` |
| NVD | `services.nvd.nist.gov/rest/json/cves/2.0` (키 없이 30초에 5회) |
| CISA KEV | `raw.githubusercontent.com/cisagov/kev-data` (6시간 캐시) |
| CVE.org + CISA ADP | `raw.githubusercontent.com/CVEProject/cvelistV5` |
| FIRST EPSS | `api.first.org/data/v1/epss` |
| deps.dev | `api.deps.dev/v3` (패키지·버전 존재 확인) |
| SheetJS | `cdn.sheetjs.com` 0.20.3 (엑셀 읽기·쓰기, 필요할 때만 SRI 검증 후 로드) |

## 우선순위 기준 (설정에서 EPSS 임계값 변경 가능)
- **긴급**: KEV 등재, EPSS 0.5 이상, 또는 SSVC Exploitation=active
- **높음**: CVSS 9.0 이상, EPSS 0.1 이상, 또는 SSVC에서 PoC 공개이면서 자동화 가능
- **보통**: CVSS 7.0 이상
- **낮음**: 그 외

CVSS는 여러 출처 중 **가장 높은 점수**를 기준으로 삼습니다(보수적 판정).

## 실행
```bash
# PC에서 확인
python -m http.server 8765          # http://localhost:8765

# 같은 Wi-Fi의 휴대폰에서 임시로 확인 (http라서 홈 화면 설치·오프라인 기능은 동작하지 않음)
python -m http.server 8765 --bind 0.0.0.0   # 휴대폰에서 http://<PC IP>:8765
```

## 휴대폰에 설치하기 (HTTPS 호스팅 필요)
정적 파일뿐이라 무료 호스팅에 그대로 올리면 됩니다.
- **GitHub Pages**: 저장소에 이 폴더를 push한 뒤 Settings → Pages → Branch: main / root
- **Cloudflare Pages / Netlify**: 폴더를 드래그 앤 드롭으로 업로드

배포한 주소를 휴대폰에서 열고 다음처럼 설치합니다.
- iPhone(Safari): 공유 → 홈 화면에 추가
- Android(Chrome): 메뉴 → 앱 설치

## 참고
- NVD API 키는 설정 화면에서 넣을 수 있고, 이 기기의 localStorage에만 저장됩니다.
- 판단을 돕는 도구입니다. 실제 조치 전에 원문(NVD, 벤더 권고)을 확인하세요.

## 배포할 때
GitHub Pages는 파일을 10분 동안 캐시합니다. 코드를 바꿨다면 `index.html`의 `?v=...` 값과 `sw.js`의 버전 문자열을 같이 올려 주세요. 휴대폰은 다음에 열 때 새 버전을 받아 자동으로 한 번 새로고침합니다. 화면 맨 아래에 현재 버전이 표시됩니다.
