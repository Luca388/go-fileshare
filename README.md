# Go FileShare

Go 표준 라이브러리(`net/http`, `html/template`, `os.Root`)만으로 구현한 보안 중심 파일 업로드 & 외부 공유 웹 서비스입니다.  
웹 브라우저 UI와 `curl` CLI 양쪽 모두로 파일을 업로드하고 공유 링크로 다운로드할 수 있습니다.

## 주요 기능

- **웹 UI & `curl` 업로드/다운로드 동시 지원**
  - 브라우저 드래그&드롭 업로드 및 원클릭 링크/`curl` 명령 복사
  - `curl -F "file=@..."` 멀티파트 업로드 (JSON 응답)
  - `curl -T ...` 간편 PUT 업로드 (공유 URL 텍스트 응답)
  - `curl -O -J <공유링크>` 원본 파일명 유지 다운로드
- **보안 처리 (Defense in Depth)**
  - **경로 검증 & Path Traversal 차단**: 사용자 파일명을 저장 경로에 직접 쓰지 않고 `crypto/rand` 기반 랜덤 토큰(`.bin`)으로 치환, `SafeJoin`(`filepath.Clean` + `filepath.Rel`) 및 Go `os.Root` 커널 수준 격리 이중 적용
  - **확장자 Allowlist + 이중 확장자 차단**: `.png`, `.jpg`, `.jpeg`, `.gif`, `.webp`, `.pdf`, `.zip`, `.gz`, `.txt`, `.md`, `.csv`, `.json`만 허용하며 `.svg`, `.html`, `.php`, `.sh` 및 `shell.php.png` 같은 이중 확장자 차단
  - **Magic Bytes 기반 실제 MIME 검증**: 클라이언트 `Content-Type` 헤더를 신뢰하지 않고 파일 앞 512바이트를 직접 읽어 `http.DetectContentType`으로 실제 형식과 확장자 일치 여부 검사
  - **다운로드 보안 헤더**: `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`
  - **최소 권한 & 리소스 보호**: 저장 디렉토리 `0700` / 파일 `0600`(실행 불가), `http.MaxBytesReader` 용량 제한, IP당 Rate Limit, 만료 파일 자동 정리

## 디렉토리 구조

```text
.
├── cmd/server/main.go            # 서버 진입점, 백그라운드 만료 정리, Graceful Shutdown
├── internal/
│   ├── config/config.go          # 환경변수 설정 로더
│   ├── model/file.go             # 파일 메타데이터 모델
│   ├── security/
│   │   ├── validator.go          # 확장자·Magic Bytes MIME·경로·ID 검증
│   │   ├── ratelimit.go          # IP별 토큰 버킷 Rate Limiter
│   │   └── validator_test.go
│   ├── storage/
│   │   ├── local.go              # 안전 로컬 저장소 (0600, atomic rename, os.Root)
│   │   └── local_test.go
│   └── handler/
│       ├── handler.go            # 웹 UI / curl 업로드 / 공유 다운로드 핸들러
│       ├── middleware.go         # 보안 헤더, 구조화 로깅, Panic 복구, Rate Limit
│       └── handler_test.go
├── web/
│   ├── embed.go                  # //go:embed 단일 바이너리 템플릿 내장
│   └── templates/                # index.html, result.html
├── Dockerfile
└── go.mod
```

## 로컬 실행 & 테스트

```bash
# 단위/보안/HTTP 통합 테스트 (Race Detector 포함)
go test -v -race ./...

# 서버 실행 (기본 포트 8080, 저장 경로 ./data/uploads)
go run ./cmd/server
```

브라우저에서 `http://localhost:8080` 접속하거나 터미널에서 `curl`로 테스트할 수 있습니다.

```bash
# 1. 멀티파트 업로드 (JSON 응답)
curl -F "file=@sample.txt" http://localhost:8080/upload

# 2. 간편 PUT 업로드 (공유 링크 바로 반환)
curl -T sample.txt http://localhost:8080/upload/sample.txt

# 3. 공유 링크 다운로드 (원본 파일명 유지)
curl -O -J http://localhost:8080/f/<FILE_ID>

# 4. 보안 검증 테스트 예시 (MIME 위조 차단 → 415)
printf '<html><script>alert(1)</script></html>' > fake.png
curl -i -F "file=@fake.png" http://localhost:8080/upload
```

## 환경변수

| 변수명 | 기본값 | 설명 |
|---|---|---|
| `PORT` | `8080` | HTTP 서버 포트 |
| `STORAGE_DIR` | `./data/uploads` | 파일 저장 절대/상대 경로 (웹 루트 외부 권장) |
| `BASE_URL` | *(자동 감지)* | 공유 링크에 사용할 외부 URL (예: `https://files.example.com`) |
| `MAX_UPLOAD_MB` | `10` | 파일당 최대 업로드 용량 (MB) |
| `FILE_TTL_HOURS` | `24` | 파일 자동 만료 시간 (시간) |
| `RATE_LIMIT_PER_MIN` | `30` | IP당 분당 최대 업로드 요청 수 |
| `TRUST_PROXY` | `true` | 리버스 프록시(`X-Forwarded-Proto`/`For`) 신뢰 여부 |

## GCP 배포 가이드

### 옵션 A: GCE `e2-micro` VM (로컬 안전 경로 저장 + Always Free 호환)

```bash
# 1. Linux amd64 정적 바이너리 크로스 컴파일
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/go-fileshare-linux ./cmd/server

# 2. GCE VM 생성 (us-central1, e2-micro, pd-standard 30GB)
gcloud compute instances create go-fileshare \
  --zone=us-central1-a \
  --machine-type=e2-micro \
  --boot-disk-type=pd-standard \
  --boot-disk-size=30GB \
  --tags=http-server,https-server

# 3. 바이너리 전송 후 systemd + Caddy(선택)로 실행
gcloud compute scp bin/go-fileshare-linux go-fileshare:~ --zone=us-central1-a
```

### 옵션 B: Cloud Run (가장 빠른 자동 HTTPS 배포)

```bash
gcloud run deploy go-fileshare \
  --source . \
  --region asia-northeast3 \
  --allow-unauthenticated \
  --max-instances 1
```
