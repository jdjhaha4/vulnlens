# VulnLens — 오픈소스 취약점 빠른 조회 (PWA)

서버 없이 브라우저에서 바로 공개 API를 호출하는 정적 웹앱입니다. 휴대폰 홈 화면에 설치해서 앱처럼 쓸 수 있습니다.

## 기능
- **패키지 조회**: `lodash 4.17.20`, `requests==2.19.0`, `@scope/pkg@1.0.0`, `org.group:artifact 1.2.3`(Maven), purl(`pkg:npm/lodash@4.17.20`)
- **취약점 ID 조회**: `CVE-…`, `GHSA-…`, `PYSEC-…`, `GO-…`, `RUSTSEC-…` 등
- **NVD 키워드 검색**: OpenSSL, nginx처럼 패키지 생태계 밖의 제품
- **파일 점검**: CycloneDX·SPDX JSON, package-lock.json, package.json, requirements.txt, go.mod, Cargo.lock, poetry.lock, Gemfile.lock, pom.xml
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
