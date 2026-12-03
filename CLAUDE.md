# CLAUDE.md

이 파일은 brioly 레포에서 작업하는 Claude Code(와 기여자)를 위한 안내서입니다.

## 프로젝트

**brioly**는 회사의 인프라(AWS 등)와 코드(GitHub)를 스캔해서 아키텍처·기술 스택 현황 문서를 자동 생성하고, 주기적으로 최신 상태로 유지합니다. 온보딩 문서와 JD 소스 텍스트처럼 모델이 쓰는 문서는 brioly Cloud가 만듭니다.

- **현재 상태**: 초기 개발 단계. Go 모듈 `github.com/brioly/brioly`에 `brioly generate`, `diff`, `replay`, `components init`이 있습니다.
- **데이터 모델**: [`docs/design/fact-schema-v0.md`](docs/design/fact-schema-v0.md)(수집 규칙, ID, coverage, secret 규칙)와 [`docs/design/fact-schema-v1.md`](docs/design/fact-schema-v1.md)(속성 등급, 컴포넌트, 주석, 변경 이벤트. 코드에 구현됨).
- 이 레포는 공개를 전제로 합니다. 계획, 가격, 고객 자료, 실제 계정에서 나온 값(계정 ID, ARN, 리소스 이름)을 커밋하지 마세요. 테스트에는 가짜 값을 씁니다.

## 핵심 설계 원칙

아래 원칙을 어기는 코드를 작성하지 마세요. 바꿔야 한다고 판단되면 먼저 제안하고 합의합니다.

1. **수집은 결정적 코드로, LLM은 해석과 서술에만 씁니다. CLI는 처음부터 끝까지 결정적입니다.**
   - **사용자가 설정한 소스(AWS, 클러스터, Cloudflare, Vercel의 API)를 읽는 것 말고 CLI가 밖으로 보내는 요청은 하나뿐입니다**: 버전 지원 종료일 표를 brioly.io에서 받는 GET. 수집한 내용은 담기지 않습니다.
   - **CLI(`cmd/brioly`)는 모델을 부르지 않습니다**(2026-11-26 결정). API 키 설정도, 모델이 쓰는 출력도, `--no-llm` 옵션도 없습니다. `brioly.yaml`의 예전 `llm`·`docs` 항목은 경고와 함께 무시합니다. 모델을 쓰는 코드는 `pkg/enrich`에만 있고, 이 모듈을 가져다 쓰는 brioly Cloud가 부릅니다.
   - 스캔은 SDK와 API 호출로 빠짐없이, 같은 입력이면 같은 출력이 나오게 수집합니다.
   - 스캔 단계에서 MCP나 LLM 에이전트를 쓰지 않습니다.
2. **OSS CLI는 결정적 문서(아키텍처, 기술 스택, 버전 지원, 인터넷 노출 점검, 다이어그램) 생성과 두 스냅샷의 diff까지 온전히 합니다.** 스캔 범위(계정·레포 수)로 기능을 막지 않습니다. 사실 이력 보관, 알림, 팀 기능은 brioly Cloud의 몫입니다.
3. **전체 재스캔, 부분 재작성.**
   - LLM 호출은 컴포넌트 단위로 나누고, 멤버의 structural 해시가 바뀐 컴포넌트만 다시 씁니다.
   - 속성은 `structural` / `detail` / `volatile` 3등급입니다. 서술문에는 structural만, 표의 칸에는 detail까지 씁니다.
   - 변경이 없으면 문서도 바뀌면 안 됩니다. 가짜 diff가 생기면 버그입니다.
   - 조회에 실패한 부분은 "없다"가 아니라 "읽지 못했다"입니다. 이전 스캔의 사실을 이어받아 표시하고(`facts.CarryForward`), 문서에서 지우지 않습니다.
4. **모든 서술에는 근거가 있어야 합니다.**
   - 문서의 각 서술은 `source_ref`(ARN, 파일 경로·라인 등)를 가진 사실에서 나와야 합니다.
   - 추론한 내용은 추론이라고 표시합니다.
5. **다이어그램은 사실 그래프에서 결정적으로 생성합니다**(Mermaid). LLM이 그리게 하지 않습니다.
6. **생성 문서는 고치지 않고, 사람의 지식은 주석으로 둡니다.**
   - 생성 문서는 언제든 통째로 다시 만들 수 있어야 합니다.
   - 사람이 아는 것(이유, 담당자, 주의점)은 컴포넌트·사실에 붙는 주석과 컴포넌트 레지스트리(`components.yaml`)에 둡니다. 대상이 바뀌면 주석을 지우지 않고 "아직 맞나요?"를 묻습니다.
   - 소스 간 충돌은 사실 종류별 신뢰 순서로 처리합니다. 스캔 순서로 정하지 않습니다.
7. **컴포넌트 ID는 앵커(대표 리소스)에서 만들고, 멤버는 규칙으로 묶습니다.** LLM은 요약, 워크로드 세부 역할, 애매한 레포 연결만 맡습니다.
8. **변경의 중요도(severity)는 결정적 규칙으로 정합니다.** LLM은 변경을 요약할 뿐 중요도를 정하지 않습니다.

## 보안 규칙 (반드시 지킬 것)

- **secret을 수집하지 않습니다.** DB 접속 정보, ID/PW, 토큰 등이 해당합니다.
  - Terraform state, Lambda·ECS 환경변수, `.env` 파일, 하드코딩된 키에 secret이 섞여 있을 수 있습니다.
  - 저장하거나 LLM에 보내기 **전에** gitleaks로 마스킹합니다.
- **Cloud는 AWS와 GitHub의 정적 키를 받거나 저장하지 않습니다.**
  - AWS: IAM Role + tenant별 External ID (구성 정보만 읽고 데이터는 읽지 않는 정책. `ReadOnlyAccess`는 쓰지 않음)
  - GitHub: GitHub App
  - 그 밖의 SaaS: OAuth 우선, 지원하지 않으면 API key를 KMS 봉투 암호화로 저장하고 쓰기 전용으로 둠
- **로컬 모드(`generate`, `sync`)는 키를 써도 됩니다**(AWS 자격 증명, Cloud sync 토큰. 모델 키는 쓰지 않습니다).
  - `brioly.yaml`에는 참조(`${ENV_VAR}`)만 적습니다.
  - AWS는 표준 자격 증명 체인을 씁니다.
- **코드 원문 처리 규칙**
  - 수집기 모드에서 LLM 키가 있으면 **A**(로컬에서 요약하고 요약만 전송. 요약 스키마에 원문 코드를 담을 필드를 두지 않음)
  - 키가 없으면 경고 후 동의를 받았을 때만 **B**(Cloud에서 분석 직후 폐기)
  - **A에서 B로 자동 전환하지 않습니다.** 키에 문제가 생기면 실패 처리하고 알립니다.
- **읽기 권한을 과장하지 않습니다.** ECS Task Definition·Lambda API는 환경변수 값을 평문으로 돌려주고, GitHub App은 소스 전체를 읽을 수 있습니다. 고객 안내·문서에서 "메타데이터만 읽는다"고 쓰지 않습니다. "읽을 수 있는 것"과 "저장·전송하는 것"을 구분해서 설명합니다.
- **해시가 같으면 문서도 같아야 합니다.** 렌더링에는 해시에 포함되는 값만 씁니다(커밋 SHA, 줄 번호, revision, volatile 값 출력 금지).
- **confused deputy 방지**: 사용자가 직접 입력한 계정·프로젝트·테넌트 ID를 믿지 않습니다. External ID나 동의 흐름으로 tenant에 묶은 값만 씁니다.
- clone한 코드는 작업 단위 임시 공간에만 두고, 작업이 끝나면 삭제합니다.

## 기술 스택

| 영역 | 선택 |
|---|---|
| CLI, 수집기, Cloud 백엔드·워커 | **Go** |
| 웹 UI | **TypeScript + Next.js** |
| 저장소 | PostgreSQL. 사실은 JSONB + `hash`, 이력은 `valid_from`/`valid_to`. 관계(Edge)는 테이블. 추후 pgvector |
| 작업 큐 | River (Postgres 기반). 필요해지면 Temporal 검토 |
| Secret 마스킹 | gitleaks |
| LLM | Claude Opus 5.5 (`claude-opus-5-5`). 공식 Anthropic SDK(Go: `anthropic-sdk-go`, TS: `@anthropic-ai/sdk`) 사용 |

### LLM 사용 규칙

- 출력은 **structured outputs**로 JSON 스키마를 강제합니다. 결과를 다시 사실 저장소에 넣고 diff해야 하기 때문입니다.
- 주기 스캔은 **Message Batches API**를 씁니다. 지연에 민감하지 않으므로 비용을 50% 줄일 수 있습니다.
- 고정 프롬프트에는 **prompt caching**을 적용합니다.
- **입력 해시 캐시**를 둡니다. 입력이 같으면 LLM을 다시 호출하지 않습니다.
- SDK API는 추측하지 말고 문서(claude-api 스킬, Context7)로 확인한 뒤 작성합니다.

### AI가 쓰는 문서의 규칙: `pkg/enrich/guide.md`

- 온보딩 문서와 JD처럼 LLM이 쓰는 문서에 대해 **정한 판단은 모두 [`pkg/enrich/guide.md`](pkg/enrich/guide.md)에 적습니다.** 이 파일은 바이너리에 포함되어 모든 요청의 시스템 프롬프트로 전달됩니다. 대화에서 정한 글쓰기 규칙(무엇을 쓰고 빼는지, 문서별 역할, 어조)을 Go 코드의 프롬프트 문자열에만 넣지 마세요. 코드의 프롬프트에는 출력 필드 설명처럼 스키마에 묶인 내용만 둡니다.
- **전체를 다시 쓰지 않고 최소한의 diff로 고칩니다.** 쓸 때마다 모델의 답(`enrich.State`)을 호출한 쪽이 저장해 두고(Cloud는 DB에), 다음 실행에서 입력이 같은 단위는 호출 없이 그대로 쓰고, 입력이 바뀐 단위는 이전 답을 함께 주어 바뀐 사실만 반영하게 합니다. 규칙은 가이드의 "Revising" 절에 있습니다.
- 가이드를 고치면 모든 단위가 다시 호출되지만, 이전 답을 받은 수정이므로 문서가 통째로 바뀌지는 않습니다.
- 각주 라벨은 인용한 ID에서 만듭니다(번호가 밀려 diff가 커지는 것을 막기 위함).

## 레포 구성

- **`brioly`** (이 레포, Apache-2.0): CLI, 수집기, 사실 스키마, 해석·렌더링 파이프라인. 명령은 `brioly generate`(로컬 문서 생성)와 `brioly sync`(한 번 수집해 사실만 Cloud로 전송)가 있고, `brioly agent`(상시 실행)는 계획입니다.
- **brioly Cloud**(별도 비공개 레포)는 이 레포를 Go 모듈로 가져다 씁니다. diff 엔진은 이 레포에 둡니다.

커넥터는 지원하는 인증 방식(`role` / `oauth` / `api_key`)을 선언하고, 모두 같은 사실 스키마를 반환합니다.

## 코드 구조

| 경로 | 역할 |
|---|---|
| `cmd/brioly` | CLI (`generate`, `sync`, `components init`, `diff`, `replay`, `version`). 설정을 읽어 `pkg/scan`을 부르고 결과를 파일로 씀. 모델을 부르지 않음(`pkg/enrich`를 import하지 않음) |
| `pkg/scan` | 결정적 파이프라인 전체: 수집 → 마스킹 → 읽지 못한 부분 이어받기 → 컴포넌트 묶기. CLI와 Cloud가 같은 `scan.Run`을 씀. `scan.Clean`(밖에서 온 스냅샷을 다시 마스킹·재계산)과 `scan.Combine`(두 스냅샷을 하나로, 겹치면 앞의 것 우선), `scan.Without`와 제자리 판 `scan.Strip`(저장된 스냅샷에서 한 커넥터의 사실·관계·coverage를 빼고 규칙 관계와 컴포넌트를 다시 만듦), `scan.WithoutFacts`와 제자리 판 `scan.StripFacts`(사실 ID로 지정한 리소스와 그 관계를 빼고 같은 방식으로 다시 만듦. coverage는 그대로, 해당 사실이 없는 스냅샷은 건드리지 않음)도 여기 있음. 빼는 것은 지정한 ID뿐이고 관계(`contains`)를 따라 다른 것을 함께 빼지 않음(클러스터를 빼도 그 안의 서비스는 남음). 레포 안에서 찾은 것을 레포와 함께 빼려는 호출자는 그 ID도 지정함: 레포 안의 사실은 ID가 `레포 ID + ":"`로 시작하고(`facts.RepoPrefix`, `facts.InRepo`. 이름이 같은 글자로 시작할 뿐인 `app-2`나 하위 패키지 `app//admin`은 걸리지 않음), 수집기가 레포 안에 새 사실을 만들 때 이 모양을 지킴(`TestWhatIsFoundInARepositoryCarriesItsID`). 저장된 스냅샷을 다시 조립한 결과는 원래 읽힌 baseline key를 지킴(지금 버전의 key로 찍으면 재분류가 변경으로 보임). secret 마스킹은 프로세스 공용 Redactor 하나를 씀(`redact.Shared`: gitleaks 호출은 한 잠금 아래). AWS 자격 증명은 `aws.Config`로 주입 가능(수임한 Role). 호출한 쪽이 직접 수집한 결과는 `Options.Collected`로 넣음(자격 증명을 `Run`에 넘기지 않는 호출자용. 마스킹·이어받기·컴포넌트는 똑같이 거침) |
| `pkg/facts` | Fact·Edge·Component·Snapshot, kind 레지스트리(`kinds.go`: 속성 등급), 결정적 ID, structural·detail 해시, `Finalize` |
| `pkg/components` | 앵커 기반 컴포넌트 묶기(규칙), `components.yaml` 레지스트리. EKS가 아닌 클러스터는 노드가 가리키는 EC2 인스턴스가 모두 한 VPC에 있으면 그 VPC 안에 둠(`rule:node-instances`). Service·Ingress가 말하는 로드 밸런서 주소가 읽은 로드 밸런서와 같으면 따로 스캔해 합친 경우에도 이음(`hosts.go`). API 서버로 읽은 클러스터(`k8s.cluster`)의 주소가 EKS 클러스터의 endpoint와 같으면 같은 클러스터로 이음(`cluster.go`: `rule:api-server`, observed. AWS와 클러스터를 따로 스캔해 합친 경우용. 문서와 다이어그램은 워크로드를 그 EKS 클러스터 안에 둠). "이 클러스터가 어느 클러스터인가"는 `facts.SameClusters`·`facts.ClusterOf` 한 곳에서만 답함: 워크로드가 어느 클러스터에 있는지 묻는 코드(배포 대상 연결, 컴포넌트 묶기, 문서, 버전 지원)는 엣지를 직접 따라가지 않고 이것을 씀(따로 읽은 클러스터가 함께 읽은 것과 같게 다뤄지도록). workflow가 말한 클러스터는 이름만이 아니라 그 정체로 맞춤(`clusterIs`: EKS면 이름·리전·계정, kubeconfig 이름이 ARN이면 그 안의 이름·리전·계정. 조합은 `TestTheClusterAWorkflowNamesHoweverItWasRead`). 배포 대상과 그것이 가리키는 리소스의 연결도 여기서 규칙으로 만듦(`deploy.go`: `rule:deploy-target`, `rule:deploy-manifest`, `rule:image-push`, `rule:deploy-path`). 이름만으로 이은 연결은 inferred, 후보가 둘 이상이면 고르지 않음(`DeployStatuses`가 문서에 이유를 줌). WAF web ACL은 그것이 앞에 선 로드 밸런서·CloudFront 배포의 컴포넌트에 멤버로 들어감(여럿 앞에 서면 각각의 멤버). `Relations`는 `depends_on`·`routes_to`·`runs_on`과, DNS 레코드가 만드는 `exposes`만 컴포넌트 사이의 relation으로 돌려줌(`Through`가 그 레코드를 줌) |
| `pkg/diff` | 스냅샷 비교, 변경 이벤트, severity 규칙, 속성 변동 집계. baseline key가 registry 버전만 다르면 그 사이 버전들이 바꿨다고 적은 것(`facts.RegistryChanges`)만 빼고 비교하고 `Result.NotCompared`에 무엇을 뺐는지 남김(적히지 않은 버전이 끼어 있거나 label allowlist·components 파일 key가 다르면 지금처럼 `Rebaselined`). 뺀 부분만 다른 사실은 `Result.Reclassified`. 시야에 들어온 사실(소스가 연결됨, 읽지 못하던 목록이 읽힘) 때문에 규칙이 다시 묶은 것은 변경이 아님: 그 사실로 끝이 바뀐 관계(`replaced`), 그 사실을 중심으로 생기며 기존 컴포넌트를 흡수한 컴포넌트는 이벤트를 만들지 않음(`TestRegroupingAroundWhatCameIntoViewIsNoChange`). 멤버 변경에는 ID와 함께 이름을 남김(`Change.BeforeName`/`AfterName`: ID는 비교용, 읽는 것은 이름) |
| `pkg/config` | `brioly.yaml` 로딩, `${VAR}` 치환(파싱 후 값 노드 단위) |
| `pkg/collect/code` | 로컬 레포 수집기. GitHub Actions workflow 파일(`.github/workflows/*.yml`)에서 트리거와 **배포 대상**(`code.deploy_target`)도 읽음: 잘 알려진 액션·명령과 대상 이름이 되는 매개변수의 표(`deploy.go`. 한 줄을 더하면 하나를 더 인식하고, `TestRecognisers`에 사례를 추가)로 인식. 이름은 파일이 직접 말하는 것만 씀(리터럴, `env:`, 리터럴 matrix, 스크립트가 스스로 정한 변수, 같은 레포의 재사용 workflow에 넘기는 입력). 그 밖(`vars`·`secrets`·step 출력·명령 결과)은 추측하지 않고 "무엇에 달려 있는지"를 이름으로 남김(`unresolved`). `run:` 스크립트 본문은 저장하지 않음. `env:`·스크립트 변수·matrix의 값은 인식된 배포 단계가 대상 이름으로 쓸 때만 저장하고, 그 변수의 이름이 secret처럼 보이거나(`secretName`) 값이 gitleaks에 걸리면 저장하지 않음(secret의 **이름**은 저장). 마스킹될 값은 사실 ID에 넣지 않음(ID는 나중에 마스킹되지 않음). 읽는 양과 값의 길이에 한도가 있음(`workflow.go`의 `max…`: 한도에 닿으면 coverage `partial`에 어느 한도인지 적음). 커밋·태그·실행 번호·액션 버전은 해시에 들어가지 않음. GitHub API는 부르지 않음(파일만). 파싱되지 않는 workflow 파일은 스캔을 실패시키지 않고 coverage `code.ci_workflow`·`code.deploy_target`을 `partial`로 남김(이전 스캔의 사실을 이어받음) |
| `pkg/collect/aws` | AWS 수집기. 서비스별 좁은 인터페이스로 fake 테스트 가능. 찾은 EKS 클러스터와 엔드포인트(호스트 → 사실)를 다음 수집기에 넘김. 리전마다 읽는 것(`CollectRegion`: 네트워크, 로드 밸런서, ECS와 예약 태스크, EKS와 nodegroup·Fargate profile, Lambda와 event source mapping, RDS, ElastiCache, DynamoDB, SQS, SNS, API Gateway REST·HTTP·WebSocket, 리전의 WAF web ACL)과 계정에서 한 번 읽는 것(`CollectGlobal`: S3, CloudFront와 그 WAF web ACL, Route 53, IAM Role. 사실과 coverage에 리전이 없고 버킷의 리전은 속성)이 있음. 부르는 action은 `docs/examples/aws-readonly-policy.json`이 전부이고(action을 더하면 이 파일과 brioly Cloud의 Role을 함께 고침), 데이터를 돌려주는 호출(객체, 메시지, 항목)은 없음. 응답에 들어 있어도 사실에 옮기지 않는 것: 정책 문서(버킷·큐·IAM 권한 정책은 요청도 하지 않고, API의 resource policy와 IAM trust policy는 응답에 오지만 trust policy의 principal만 씀), CloudFront custom origin header, API Gateway stage variable, AWS 리소스가 아닌 SNS 구독 endpoint, Route 53 TXT 값, 항목 수·큐 길이·수정 시각·ETag, WAF 규칙이 무엇을 매칭하는지(statement: 주소·헤더 값·패턴. 관리형 규칙 그룹의 이름과 그 밖의 규칙의 이름·동작만 씀)와 custom response body, EventBridge target·schedule의 input(컨테이너 명령·환경변수를 덮어쓸 수 있음)과 rule의 event pattern. **예약 태스크**(`aws.ecs.scheduled_task`, `schedules.go`)는 ECS 태스크를 서비스 없이 시작하는 것(EventBridge rule의 target, EventBridge Scheduler의 schedule)이고 태스크 자체는 읽지 않음(손으로 띄운 태스크는 생겼다 사라져 가짜 diff가 됨). rule은 클러스터를 target으로 하는 것만 찾으므로(`ListRuleNamesByTarget`, default event bus) 다른 rule의 target은 요청하지 않고, 한 시점짜리 schedule(`at(...)`)은 남기지 않음. rule·schedule이 태스크를 시작할 때 쓰는 Role은 태스크의 Role이 아니므로 잇지 않고, rule·schedule만 가리키는 task definition이 이미 지워졌으면 그것만 읽지 않은 것으로 둠(kind는 complete). 둘 중 하나만 읽혔으면 `partial`. Fargate profile의 selector가 어느 워크로드에 맞는지는 계산하지 않음. WAF Classic은 읽지 않고, web ACL과 리소스의 연결(`uses`: 리소스 → web ACL)은 수집기가 ARN으로 만듦(CloudFront는 배포가 말하는 ARN, 로드 밸런서와 REST API stage는 `ListResourcesForWebACL`. stage는 web ACL의 `api_stages`에 남김). "web ACL 없음"은 그 계정·리전의 web ACL coverage가 complete이고 무엇 앞에 있는지 읽지 못한 web ACL이 없을 때만 문서가 말함(`render.webACLsRead`). 호스트 이름으로 잇는 연결(CloudFront origin → 버킷·로드 밸런서, Route 53 레코드 → 로드 밸런서·배포·API·버킷, API의 HTTP integration → 로드 밸런서)은 수집기가 아니라 `pkg/components`의 `hosts.go`가 만들고, ARN으로 잇는 연결(S3 알림, SNS 구독, event source, API → Lambda·listener, 워크로드 → IAM Role)은 수집기가 만듦. 새 권한이 없는 Role에서는 새 kind가 `denied`로 남을 뿐 다른 것은 그대로임(`TestARoleWithoutTheNewPermissions`). 목록은 읽혔는데 리소스 하나만 다를 때: 목록 뒤에 삭제된 것은 없는 것으로, 그 리소스만 거부된 것은 사실의 `unread` 속성으로 남기고 kind는 `complete`(kind를 `partial`로 두면 그 계정·리전의 변경 이벤트가 멈춤), 그 밖의 실패만 `partial`. 읽지 못한 부분의 속성은 빈 값으로 두지 않고 아예 두지 않음(이어받기가 채움). 목록마다 한도가 있고(`aws.go`의 `max…`) 닿으면 `partial`에 한도를 적음. 리스너 규칙의 `conditions`는 조건마다 한 항목이고, 한 조건의 값들(서로 OR)은 그 항목 안에 ` OR `로 묶어 둠(항목끼리는 AND. 값마다 따로 펴면 무엇이 OR이었는지 사라짐) |
| `pkg/collect/kube` | Kubernetes 수집기(선택). 클러스터 API에서 워크로드·Service·Ingress·노드만 GET으로 읽음. Secret·ConfigMap·파드는 읽지 않음. 환경변수 값은 저장하지 않되 지문(`facts.RefHash`) 두 가지만 남김: 값 안의 AWS 호스트 이름(`endpoint_refs`)과, 이름에 `TABLE`·`TABLES`가 한 단어로 있고 secret·사용자를 뜻하는 말이 없는 변수의 값(`table_refs`. gitleaks에 걸리는 값은 제외). 따로 스캔한 AWS 계정의 RDS·ElastiCache(observed, `rule:host-match`)와 DynamoDB 테이블(이름이 같은 것이 하나일 때만, inferred, `rule:table-name`)에 `pkg/components`의 `refs.go`가 이음. 지문을 만드는 대상을 넓히지 않음(모든 값의 해시는 secret의 해시를 남기는 것). 노드는 하나씩이 아니라 클러스터마다 사실 하나(`k8s.nodes`)로 남김: 구성(인스턴스 타입, zone, kubelet 버전, 아키텍처)은 detail, 개수와 EC2 인스턴스 ID는 volatile(스케일 아웃이 변경으로 보이지 않게). 노드의 주소·호스트 이름·그 밖의 라벨·이미지는 저장하지 않음. `nodes` 권한이 없는 예전 ClusterRole에서는 `k8s.nodes`만 "읽지 못함"으로 남음. 의존성 없는 HTTP 클라이언트, 테스트는 가짜 API 서버 |
| `pkg/collect/cloudflare` | Cloudflare 수집기(선택, `sources.cloudflare.api_token`). API 토큰으로 GET만 보냄: zone과 SSL 모드, DNS 레코드와 프록시 여부, Workers(라우트·커스텀 도메인·바인딩 이름), Pages, Tunnel과 라우트, 로드 밸런서와 풀. 변수 값·TXT 내용·터널 토큰은 저장하지 않고, WAF·Access는 읽지 않음. 의존성 없는 HTTP 클라이언트, 테스트는 가짜 API 서버. 토큰을 아예 쓰지 못한 호출자는 `cloudflare.Unread`로 "읽지 못함"을 남겨 이전 사실을 이어받음. 뒤에 있는 것(AWS 로드 밸런서, Ingress)과의 연결은 수집기가 아니라 `pkg/components`의 규칙(`hosts.go`)이 호스트 이름으로 만듦 |
| `pkg/collect/vercel` | Vercel 수집기(선택, `sources.vercel.api_token`). access token으로 GET 세 가지만 보냄(`/v2/teams`, `/v10/projects`, `/v9/projects/{id}/domains`): 팀, 프로젝트(프레임워크·Node.js 버전·root directory·응답이 알려 준 배포 보호), 프로젝트에 배정된 도메인, 연결된 Git 레포, 환경변수의 **이름**과 대상. **Vercel 토큰은 읽기 전용으로 만들 수 없음**(범위 안에서 읽기·쓰기 모두 가능): README와 안내에서 이것을 숨기지 않고 "토큰이 할 수 있는 것 / brioly가 요청하는 것 / 저장하는 것"을 구분해 적음. 팀 하나로 범위를 준 토큰을 권장하고, 프로젝트 하나짜리 토큰은 써 보지 않았으므로 지원한다고 쓰지 않음. 프로젝트 목록 응답에 환경변수 값이 들어 있음: 응답 바이트는 받지만 값은 저장하지 않음(디코딩한 struct에 값이 들어갈 필드가 없음, `TestWhatIsDecodedHasNoPlaceForAValue`). 예외 하나(2026-12-03 결정): Vercel이 평문으로 저장하는 변수(type `plain`)의 값에서 주소의 호스트 이름만 뽑아 지문(`facts.RefHash`)으로 남김(`endpoint_refs`. scheme이 붙은 주소의 호스트, 그리고 변수 이름이 주소라고 말할 때만(`HOST`·`URL`·`ENDPOINT`·`DOMAIN` 등) 값 전체가 호스트 이름인 경우. 이름이 secret·사용자를 뜻하는 변수, `@`가 든 값, gitleaks에 걸리는 값은 제외, encrypted·sensitive 값은 디코딩하지 않음). `pkg/components`의 `refs.go`가 그 지문을 읽은 로드 밸런서·API·CloudFront 배포·다른 프로젝트의 주소(DB·캐시는 잇지 않음), 또는 그것으로 이어지는 DNS 레코드의 이름과 맞춰 `depends_on`을 만듦(`rule:project-endpoint`, observed: 주소가 설정에 있다는 것이지 요청을 본 것이 아님). 지문을 만드는 대상을 넓히지 않음. 값을 돌려주거나 복호화하는 endpoint는 부르지 않음(`TestOnlyTheListedRequestsAreSent`가 보낼 수 있는 요청 모양 전부를 고정: 요청을 더하면 이 테스트와 README의 표를 함께 고침). 배포(ID·URL·커밋), deploy hook, 보호 우회 secret, 멤버·결제·SAML, 도메인 검증 값은 디코딩하지 않음. 사실 ID는 Vercel의 팀·프로젝트 ID로 만듦(이름을 바꿔도 같은 사실). **Region은 항상 팀 ID**(토큰 범위에 따라 달라지지 않음). 팀 목록이 거부되면 팀 이름 없이 프로젝트 목록을 한 번 읽어 그 답을 그 팀의 것으로 받아들이고, 보지 않은 다른 팀은 Region `*` 항목으로 이전 사실을 이어받음(토큰 범위를 좁히면 범위 밖은 다음 스캔에서 삭제로 보임: README에 적음). 확인하지 않은 것을 확인했다고 쓰지 않음: 응답에 없는 보호 종류(Trusted IPs·Passport는 응답 모양에 따라 없음)는 "꺼짐"이 아니라 "API가 알려 주지 않음", 도메인은 "서비스됨"이 아니라 "배정됨", 읽을 수 없는 모양의 환경변수 대상만 `unread`(대상이 없는 변수는 어느 목록에도 없을 뿐, custom environment가 있으면 `custom_env_keys`). 목록은 읽혔는데 프로젝트 하나의 도메인만 거부(401·403)되면 사실의 `unread`, 400(요청을 받아들이지 않음)과 지나갈 수 있는 실패는 거부가 아니라 `error`/`partial`. 페이지는 숫자면 `until`, token이면 `from`으로만 넘기고, 새 항목 없이 다음 페이지가 있다고 하면 오류(읽은 앞부분을 전부로 치지 않음), 다음 페이지가 없다고 하면 끝. 오류 문구는 상태 코드와 정해진 말로만 만듦(응답 본문·네트워크 오류 문구를 옮기지 않음). CLI의 `BRIOLY_VERCEL_API_URL`은 loopback만 받음(쓰기 가능한 토큰). 토큰을 아예 쓰지 못한 호출자는 `vercel.Unread`. 레포·DNS 레코드·workflow와의 연결은 `pkg/components`의 규칙이 만듦: 프로젝트가 말하는 GitHub 레포와 스캔한 레포의 **remote**가 같고 그 스캔이 레포의 어느 디렉터리인지 알 때만 `rule:git-link`(observed. `name:`으로 붙인 ID가 아니라 remote로 맞춤. `name:` 스캔의 디렉터리는 수집기가 `code.repository`의 volatile `checkout_dir`에 적음: 해시·ID·문서에 들어가지 않는 자리), 한 프로젝트에만 배정된 도메인과 이름이 같은 레코드가 Vercel 주소를 가리키면 `rule:host-match`(observed), IP만 가리키면 `rule:project-domain`(inferred), 둘 이상의 프로젝트에 배정된 이름은 잇지 않음, `vercel deploy` 단계는 그 workflow의 레포에 연결된 프로젝트가 하나일 때 `rule:deploy-target`(inferred). Vercel 사실이 없는 스냅샷의 문서는 그대로임 |
| `pkg/redact` | gitleaks 기반 secret 마스킹 |
| `pkg/enrich` | 유일한 LLM 사용처. CLI는 쓰지 않고 brioly Cloud가 씀: 컴포넌트별 설명, 개요, JD 초안. 글쓰기 규칙은 `guide.md`, 이전 답(`State`)을 받아 바뀐 부분만 수정, 온보딩 문서는 코드로 조립. 모델에 보내는 연결(멤버 사이의 edge, 컴포넌트 사이의 relation)에는 추론한 것에만 `inferred`와 근거(`basis`: 만든 규칙의 이름)를 붙임. 규칙 이름의 뜻과 추론한 연결을 쓰는 법은 `guide.md`에 있음(추론을 만드는 규칙을 더하면 가이드에도 설명을 더함. 테스트가 확인). DNS 레코드가 다른 컴포넌트에 호스트 이름을 주는 연결(`exposes`)은 컴포넌트 사이의 relation으로 보내고, 그 레코드를 `through`에 담음(노출되는 컴포넌트가 자기 공개 주소를 쓰고 인용할 수 있게). 컴포넌트 이름은 `render.ComponentTitles`의 것. 온보딩의 컴포넌트 순서는 요청이 지나가는 순서(`roleOrder`, 진입점끼리는 `edgeOrder`). JD의 편집자 메모 제목은 영어 문서에서는 `EditorNotesHeading` 하나로 고정. 한 종류만 쓰는 옵션(`NoOnboarding`, `NoJobDescriptions`). |
| `pkg/lifecycle` | 버전 지원 종료일 조회. 날짜 표는 바이너리에 넣지 않고 `https://brioly.io/lifecycle/v1/data.json`에서 받음(`Fetch`, 형식·날짜 검증). CLI는 스캔 전에 받고, 못 받으면 이유를 출력하고 종료(2026-11-26 결정). Cloud도 같은 주소를 읽음. `BRIOLY_LIFECYCLE_URL`로 주소를 바꿀 수 있음(폐쇄망 미러, 테스트). 표는 `scripts/update-lifecycle.sh`가 endoflife.date에서 만듦. 표에 없는 버전은 추측하지 않고 "모름". 얼마나 임박했는지는 스캔 시각 기준 |
| `pkg/render` | 결정적 문서와 다이어그램, `[[fact-id]]` 인용 해석. 문서: `architecture.md`, `tech-stack.md`, `version-support.md`(버전 지원), `internet-exposure.md`(인터넷 노출 점검. 등급은 고정 규칙. Data stores 절은 RDS를 판정하고, DynamoDB 테이블은 설정만 나열함: 테이블에는 네트워크 주소가 없고 접근을 정하는 IAM·resource policy를 읽지 않으므로 finding을 만들지 않고 그 사실을 절에 적음). 배포 대상이 있는 스냅샷은 `architecture.md`에 Delivery 절(어느 레포의 어느 workflow가 무엇을 배포하는지, 연결되지 않은 대상과 그 이유)이 생김. 없는 스냅샷의 문서는 그대로임(`delivery.go`). 다이어그램에는 그리지 않음(요청 흐름만 그림). 다이어그램에서 버킷·큐·토픽은 선이 닿을 때만, DynamoDB 테이블은 항상 그림. WAF web ACL은 인터넷에 열린 로드 밸런서·CloudFront 배포 앞에 있을 때만 "AWS WAF" 영역에 그리고, 인터넷에서 오는 선은 web ACL을 거쳐 감(내부 로드 밸런서에는 선을 긋지 않음: 인터넷 노출 뷰가 선을 따라가므로. API는 stage마다 다를 수 있어 그리지 않음). `render.NewDiagrams`는 그림을 직접 그리는 쪽(brioly Cloud)을 위한 것: 뷰(시스템, 인터넷 노출, 클러스터별 워크로드)마다 상자의 위치와 선의 경로까지 고정 규칙으로 계산한 `DiagramLayout`과, 리소스별 속성 패널(`ResourcePanel`: structural·detail·label만, volatile 없음)을 줌. 상자가 가리키는 사실은 `Diagrams.FactID`로 찾음(상자 ID는 이름을 담지 않음). CLI가 쓰는 파일(Mermaid)은 여기서 나오지 않고 그대로임. **"없다"는 읽어서 없음을 본 것에만 씀**: 속성으로 읽은 목록이 비었을 때만 `orNone`("nothing")을 쓰고, 다른 사실로 이어지는 연결을 따라가 만든 목록이 비었을 때는 무엇을 따라가지 못했는지 적음(로드 밸런서 뒤는 `graph.behind` 한 곳이 답하고 문서·점검·다이어그램이 모두 이것을 씀. 비었을 때의 말은 `graph.notFollowed`). 추론한 연결은 어느 절에서도 관찰한 것과 같은 문장으로 쓰지 않음(Runtime dependencies는 `dependencyLine`: "appears to use … inferred: 근거"). 사례는 `followed_test.go`. 문서를 파일로 쓰지 않고 보여 주는 쪽(brioly Cloud)은 `render.Files(…, render.Hosted())`로 부름: 그 독자에게 없는 것(components 파일, `facts.json`)을 가리키는 문구가 빠짐(새 문구에서 둘을 가리킬 때는 `g.generatedNote()`·`g.inFacts()`를 씀). 이름이 같은 컴포넌트는 `render.ComponentTitles`가 앵커의 종류를 붙여 구분함("orders (queue)"): 컴포넌트 이름을 독자에게 보이는 곳(Components 표, `pkg/enrich`의 프롬프트와 온보딩 제목)은 `c.Name`이 아니라 이것을 씀. 예·아니오는 모든 표에서 `yesNo`. 사례는 `wording_test.go` |

- 새 kind나 속성을 추가하면 `pkg/facts/kinds.go`에 등급을 선언합니다. 선언하지 않은 속성은 버려지고, 수집기 테스트의 `facts.Undeclared` 검사에서 걸립니다.
- **분류·정규화·묶는 규칙을 바꾸면 `RegistryVersion`을 올리고, 그 버전이 무엇을 바꿨는지 `facts.RegistryChanges`에 빠짐없이 적습니다**(새 kind와 ID·표기가 통째로 바뀐 kind는 `Kinds`, 새로 생겼거나 표기·등급이 바뀐 속성은 `Attributes`, 새로 생겼거나 다르게 판단하는 규칙은 `Producers`, 컴포넌트에 새로 들어가거나 빠지는 kind는 `Members`, 그 밖의 묶기 변화는 `Grouping`). 버전이 다른 두 스냅샷은 적힌 것만 빼고 비교되고(`diff.Compare`), 뺀 것은 `Note`의 문장으로 사용자에게 보입니다. 빠뜨린 것은 아무도 하지 않은 변경으로 나타납니다(가짜 diff). 17 이하 버전은 적혀 있지 않아 그 사이는 비교하지 않습니다. kind 표가 바뀌었는데 버전을 올리지 않으면 `TestARegistryChangeIsDeclared`가 실패합니다(수집기·규칙이 같은 속성을 다르게 쓰는 변경은 이 테스트가 잡지 못하므로 직접 지킵니다).
- 테스트: `go test ./...`. 새 수집기는 "같은 입력이면 같은 해시", "배포(태그·revision 변경)로 해시가 바뀌지 않음", "환경변수 값이 결과에 남지 않음"을 테스트로 보장합니다.
- 테스트는 fake 모델을 씁니다. 실제 Claude API를 부르는 테스트를 추가하지 않습니다.
