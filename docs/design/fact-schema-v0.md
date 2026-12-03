# 사실(Fact) 스키마 v0

> 상태: 현재 코드가 구현한 버전 · 2026-11-23
>
> **다음 버전은 [`fact-schema-v1.md`](fact-schema-v1.md)입니다.** v1이 이 문서의 추론 Fact(2.4절 일부, 3.3절, 5.4절)와 문서 블록 연결(6절)을 대체하고, 속성을 3등급으로 나눕니다. 7절 리뷰 과제의 결정도 v1에 있습니다.

brioly의 모든 문서는 이 스키마로 표현된 **사실(Fact)**과 **관계(Edge)**에서 만들어집니다. 수집기(OSS)와 Cloud가 같은 스키마를 쓰기 때문에, 간편 연결 모드와 수집기 모드를 오가도 이력이 그대로 이어집니다.

## 1. 설계 목표

| 목표 | 이 스키마에서의 장치 |
|---|---|
| **diff가 가능해야 함** | 결정적인 `id`, 정규화된 `attributes`의 `hash` |
| **변경이 없으면 해시도 같아야 함** | 자주 바뀌는 값은 해시에서 제외(`volatile`), 해시 계산 전에 정규화 |
| **모든 서술에 근거가 있어야 함** | 모든 Fact와 Edge에 `source_ref` 또는 `evidence`를 둠 |
| **secret이 새지 않아야 함** | 속성을 **허용 목록(allowlist)** 방식으로 수집하고, 환경변수 값은 저장하지 않음 |
| **수집 실패를 삭제로 오해하지 않아야 함** | 스냅샷에 커넥터별 수집 범위(coverage)를 기록 |
| **관찰한 것과 추론한 것을 구분해야 함** | `derivation: observed | inferred` |

## 2. 데이터 모델

```
Snapshot (스캔 1회)
 ├── coverage[]     커넥터·리전별로 무엇을 수집했고 무엇에 실패했는지
 ├── Fact[]         리소스, 파일, 의존성 등 "무엇이 있는가"
 └── Edge[]         Fact 사이의 관계, "무엇이 무엇과 연결되는가"
```

### 2.1 Fact

```go
type Fact struct {
    SchemaVersion string            `json:"schema_version"`     // "v0"
    ID            string            `json:"id"`                 // 결정적 ID (2.4절)
    Kind          string            `json:"kind"`               // 예: "aws.ec2.vpc" (3절)
    Name          string            `json:"name,omitempty"`     // 사람이 읽는 이름 (Name 태그, 리소스 이름 등)
    Source        Source            `json:"source"`             // 어디서 수집했나
    Ref           SourceRef         `json:"source_ref"`         // 근거 링크
    Attributes    map[string]any    `json:"attributes"`         // 구조적 속성. 해시에 포함됨
    Volatile      map[string]any    `json:"volatile,omitempty"` // 자주 바뀌는 값. 해시에서 제외, 표시용
    Labels        map[string]string `json:"labels,omitempty"`   // 태그와 라벨. 해시에 포함됨
    Derivation    Derivation        `json:"derivation"`
    ObservedAt    time.Time         `json:"observed_at"`        // 해시에서 제외
    Hash          string            `json:"hash"`               // 2.5절
}

type Source struct {
    Connector string `json:"connector"`        // "aws" | "github" | "local_repo"
    Scope     string `json:"scope"`            // AWS 계정 ID, GitHub 조직/레포
    Region    string `json:"region,omitempty"` // AWS 리전 (글로벌 서비스는 비움)
}

type SourceRef struct {
    Type      string `json:"type"`                 // "arn" | "file" | "url"
    Value     string `json:"value"`                // ARN, 레포 내 파일 경로, URL
    LineStart int    `json:"line_start,omitempty"` // type=file일 때
    LineEnd   int    `json:"line_end,omitempty"`
    Commit    string `json:"commit,omitempty"`     // type=file일 때 기준 커밋 SHA
}

type Derivation struct {
    Type     string   `json:"type"`               // "observed" | "inferred"
    Evidence []string `json:"evidence,omitempty"` // inferred일 때 근거가 된 Fact/Edge ID
    Producer string   `json:"producer,omitempty"` // inferred일 때 "model@prompt-version" (예: "claude-opus-5-5@enrich-v0.1")
}
```

### 2.2 Edge

```go
type Edge struct {
    SchemaVersion string     `json:"schema_version"`
    ID            string     `json:"id"`   // sha256(from|type|to) 앞 16바이트를 hex로
    Type          string     `json:"type"` // 2.3절
    From          string     `json:"from"` // Fact ID
    To            string     `json:"to"`   // Fact ID
    Derivation    Derivation `json:"derivation"`
    Ref           *SourceRef `json:"source_ref,omitempty"` // 관계를 직접 보여주는 근거가 있을 때
    Hash          string     `json:"hash"`
}
```

### 2.3 Edge 타입 (v0)

| type | 의미 | 예시 | 주된 derivation |
|---|---|---|---|
| `contains` | 포함 관계 | VPC → Subnet, ECS Cluster → Service | observed |
| `attached_to` | 붙어 있음 | Security Group → ENI·인스턴스·RDS | observed |
| `routes_to` | 트래픽 전달 | ALB Listener Rule → Target Group → ECS Service | observed |
| `runs_on` | 워크로드가 도는 플랫폼 | 레포의 Kubernetes Deployment → EKS 클러스터 (로드 밸런서 태그로 추론) | inferred |
| `depends_on` | 런타임 의존 | ECS Service → RDS (환경변수 값이 RDS 엔드포인트와 일치) | observed / inferred |
| `exposes` | 외부 노출 | Route 53 레코드 → ALB, CloudFront → ALB·S3 | observed |
| `defines` | IaC가 리소스를 정의 | Terraform resource → AWS 리소스 | observed (state나 태그로 매칭) / inferred |
| `built_from` | 이미지의 출처 | 워크로드 → 레포(이름 일치, 배포 경로), Task Definition·워크로드 → 그 이미지를 push하는 배포 대상 | observed / inferred |
| `deploys` | 배포 경로 | workflow의 배포 대상(`code.deploy_target`) → ECS Service / Lambda / 워크로드 ("GitHub Actions 배포 경로" 절) | observed / inferred |
| `uses` | 코드가 사용하는 것 | 레포 → 의존성, 레포 → 프레임워크 | observed |

### 2.4 결정적 ID 규칙

ID는 **같은 대상이면 몇 번을 스캔해도 같은 값**이어야 합니다. 그래야 diff가 동작합니다.

| 대상 | ID 형식 | 예시 |
|---|---|---|
| AWS 리소스 | `aws:` + ARN. ARN이 없는 리소스는 `aws:{service}:{region}:{account}:{type}/{native-id}` | `aws:arn:aws:ec2:ap-northeast-2:123456789012:vpc/vpc-0abc` |
| 레포 | `gh:{owner}/{repo}` 또는 `repo:{name}`(로컬). git 저장소의 하위 폴더(모노레포 패키지)는 `//{하위 경로}`를 붙임 | `gh:acme/api`, `gh:acme/mono//services/api` |
| 레포 안의 파일 | `{레포ID}:file:{path}` | `gh:acme/api:file:Dockerfile` |
| 의존성 | `{레포ID}:dep:{매니페스트 경로}:{ecosystem}:{name}`. 모노레포에서 같은 패키지를 여러 매니페스트가 다른 버전으로 선언하므로 경로를 포함 | `gh:acme/api:dep:package.json:npm:express` |
| k8s 워크로드 | `{레포ID}:k8s:{파일 경로}:{namespace}/{kind}/{name}`. dev·prod overlay가 같은 이름을 쓰므로 경로를 포함 | `gh:acme/infra:k8s:k8s/prod/api.yaml:default/deployment/api` |
| 추론된 Fact | `inferred:{kind}:{members ID들의 정렬된 해시}`. 해시(2.5절)는 evidence의 해시로 계산 | `inferred:component:9f2c…` |

**주의할 점**
- **커밋 SHA와 버전은 ID에 넣지 않습니다.** 커밋 SHA는 `source_ref.commit`에 넣고, 버전은 `attributes`에 넣습니다. 그래야 "express 4.18 → 4.19"가 **같은 Fact의 속성 변경**으로 잡힙니다.
- **ECS Task Definition**은 배포할 때마다 revision이 올라갑니다. 그래서 Fact의 단위를 **family**로 잡고(`…:task-definition/api`), revision 번호는 `volatile`에 넣습니다.

### 2.5 해시 계산

```
hash = sha256( canonical_json({ kind, name, attributes, labels }) )
```

정규화(canonicalization) 규칙은 다음과 같습니다.
1. 객체 키는 사전순으로 정렬합니다.
2. **순서에 의미가 없는 배열은 정렬**합니다. 예: Security Group 규칙, Subnet 목록. 순서에 의미가 있는 배열(예: ALB 규칙의 우선순위)은 kind 정의에서 따로 명시합니다.
3. 숫자와 문자열 표현을 통일합니다. 예: 포트는 항상 정수로 씁니다.
4. `volatile`, `observed_at`, `source_ref.commit`은 **해시에서 제외**합니다.

**무엇을 `volatile`에 넣는가**: 실행 중 태스크 수, 인스턴스 상태, 마지막 수정 시각, 이미지 tag·digest, Task Definition revision 등입니다. 이런 값은 화면에는 보여줄 수 있지만, 이 값이 바뀌었다고 문서를 다시 쓰면 **가짜 diff**가 생깁니다.

> 이미지는 `attributes.image_repository`(예: `123….dkr.ecr…/api`)만 해시에 포함하고, tag와 digest는 `volatile`에 넣습니다.

### 2.6 Snapshot과 coverage

```go
type Snapshot struct {
    SchemaVersion    string     `json:"schema_version"`
    ID               string     `json:"id"`
    StartedAt        time.Time  `json:"started_at"`
    FinishedAt       time.Time  `json:"finished_at"`
    CollectorVersion string     `json:"collector_version"`
    Coverage         []Coverage `json:"coverage"`
    Facts            []Fact     `json:"facts"`
    Edges            []Edge     `json:"edges"`
}

type Coverage struct {
    Connector string   `json:"connector"`        // "aws"
    Scope     string   `json:"scope"`            // 계정 ID
    Region    string   `json:"region,omitempty"`
    Kind      string   `json:"kind"`             // "aws.ecs.service"
    Status    string   `json:"status"`           // "complete" | "partial" | "denied" | "error" | "skipped"
    Detail    string   `json:"detail,omitempty"` // 예: "AccessDenied: ecs:DescribeServices"
}
```

**diff 규칙: 수집 실패는 삭제가 아닙니다.**

상위 목록 조회가 실패하면(예: ECS 클러스터 목록 권한 거부) 그 아래 종류(서비스, Task Definition)도 `skipped`로 기록합니다. 하위 호출이 모두 성공했더라도 목록 자체가 불완전하기 때문입니다.

- 이전 스냅샷에 있던 Fact가 이번에 보이지 않더라도, 해당 `(connector, scope, region, kind)`의 coverage가 `complete`일 때만 **삭제**로 판단합니다.
- 그 외의 상태(`partial`, `denied`, `error`, `skipped`)라면 **"확인 불가"**로 처리하고 문서를 바꾸지 않습니다. 이때 사용자에게 권한 문제를 알립니다.

## 3. Kind 목록 (v0, MVP 범위)

### 3.1 AWS

| kind | 해시에 포함하는 주요 속성 (allowlist) | volatile |
|---|---|---|
| `aws.ec2.vpc` | cidr_blocks, is_default | |
| `aws.ec2.subnet` | vpc_id, cidr_block, az, public(라우팅으로 판단) | available_ip_count |
| `aws.ec2.route_table` | vpc_id, routes(대상 → 타깃 종류와 ID) | |
| `aws.ec2.nat_gateway` / `aws.ec2.internet_gateway` | vpc_id, subnet_id | state |
| `aws.ec2.security_group` | vpc_id, ingress·egress 규칙(정렬) | |
| `aws.ec2.instance` (Auto Scaling 그룹 소속은 제외) | instance_type, subnet_id, sg_ids, ami_id, iam_profile | state, public IP 유무 |
| `aws.autoscaling.group` (Auto Scaling API) | subnet_ids, min_size, max_size, launch template | desired_capacity, 실행 중 인스턴스 수·타입·AMI |
| `aws.elbv2.load_balancer` | type(alb/nlb), scheme, subnets, sg_ids | state |
| `aws.elbv2.listener` / `aws.elbv2.rule` / `aws.elbv2.target_group` | 포트, 프로토콜, 조건(우선순위 순서 유지), 타깃 종류 | 타깃 health |
| `aws.ecs.cluster` / `aws.ecs.service` | launch_type, subnets, sg_ids, LB 연결, task_definition_family | desired_count(오토스케일링으로 바뀜), running_count, 현재 revision |
| `aws.ecs.task_definition` | cpu, memory, 컨테이너(name, image_repository, ports, **env 키 이름만**) | revision, image tag·digest |
| `aws.eks.cluster` / `aws.eks.nodegroup` | version, endpoint 공개 여부, 서브넷, 인스턴스 타입, 크기 범위 | status |
| `aws.lambda.function` | runtime, handler, memory, timeout, vpc_config, **env 키 이름만**, 트리거 | last_modified, code_sha |
| `aws.rds.cluster` / `aws.rds.instance` | engine, engine_version, instance_class, multi_az, storage_encrypted, publicly_accessible, subnet_group, endpoint | status, 클러스터 멤버 수(리플리카 오토스케일링) |
| `aws.elasticache.replication_group` | engine, version, node_type, cluster_mode, multi_az | status |
| `aws.s3.bucket` | region, versioning, encryption, public_access_block (**객체는 수집하지 않음**) | |
| `aws.cloudfront.distribution` | origins, aliases, behaviors 요약 | status |
| `aws.route53.zone` / `aws.route53.record` | 이름, 타입, alias 대상 | |
| `aws.sqs.queue` / `aws.sns.topic` | fifo 여부, DLQ 연결, 구독 대상 종류 | 메시지 수 |
| `aws.apigateway.api` | 타입(REST/HTTP/WS), 엔드포인트 종류, 통합 대상 | |

> AWS 서비스 목록은 아직 확정되지 않았습니다.

### 3.2 코드 (GitHub / 로컬 레포)

| kind | 주요 속성 |
|---|---|
| `code.repository` | 기본 브랜치, 주 언어, 언어 비율(구간 단위로 반올림해서 사소한 변동을 줄임) |
| `code.dependency` | ecosystem(npm, go, pip, maven…), name, version_constraint, dev 여부 |
| `code.framework` | 이름(Next.js, Spring Boot, FastAPI…), 감지 근거 |
| `code.dockerfile` | base_image, 노출 포트, 멀티 스테이지 여부 |
| `code.ci_workflow` | 플랫폼(GitHub Actions…), 트리거와 필터, 배포 대상 종류, 호출하는 workflow, environment, 인증 방식 ("GitHub Actions 배포 경로" 절) |
| `code.deploy_target` | workflow의 job이 배포하는 대상 하나 ("GitHub Actions 배포 경로" 절) |
| `iac.terraform.resource` | resource type, 이름, 모듈 경로 (**state 파일은 읽지 않음**) |
| `k8s.workload` | 종류(Deployment 등), 이미지 저장소, 포트, 레플리카 |

### 3.3 추론 결과 (Enrich 단계, `derivation: inferred`)

| kind | 의미 |
|---|---|
| `inferred.component` | 여러 리소스를 묶은 논리적 컴포넌트. 예: "결제 API = ECS Service + Task Definition + Target Group + 레포 acme/payments" |
| `inferred.component_role` | 컴포넌트의 역할 설명 (짧은 구조화 텍스트) |

추론 결과는 반드시 `evidence`에 근거 Fact와 Edge의 ID를 담습니다. **근거 ID의 해시가 같으면 LLM을 다시 호출하지 않습니다**(입력 해시 캐시).

## 4. secret 방지 규칙

1. **속성은 kind별 허용 목록에 있는 것만 수집합니다.** API 응답을 통째로 저장하지 않습니다. AWS가 응답에 새 필드를 추가해도 자동으로 들어오지 않습니다.
2. **환경변수는 키 이름만 저장합니다.** 값은 저장하지 않습니다.
   - 단, 값이 **이미 수집한 리소스의 엔드포인트와 일치하면**(RDS 엔드포인트, SQS URL, ElastiCache 주소, 다른 서비스의 DNS 등) 값 대신 **`depends_on` Edge**로 바꿔서 남깁니다. 관계 정보는 살리고 값은 버리는 방식입니다.
3. **태그와 라벨**, 그리고 문자열 속성 전체에 gitleaks 규칙으로 마스킹을 적용합니다. 매칭되면 `"[REDACTED]"`로 바꾸고 coverage에 경고를 남깁니다.
4. **Terraform state 파일은 읽지 않습니다**(평문 secret 위험). Terraform은 `.tf` 소스만 파싱합니다.
5. S3 객체, DB 데이터, Secrets Manager·Parameter Store 값은 **API 호출 자체를 하지 않습니다.** M2의 IAM 정책에서도 이 권한을 빼서 이중으로 막습니다.

## 5. 예시

### 5.1 관찰한 Fact: ALB

```json
{
  "schema_version": "v0",
  "id": "aws:arn:aws:elasticloadbalancing:ap-northeast-2:123456789012:loadbalancer/app/api-prod/50dc6c495c0c9188",
  "kind": "aws.elbv2.load_balancer",
  "name": "api-prod",
  "source": { "connector": "aws", "scope": "123456789012", "region": "ap-northeast-2" },
  "source_ref": { "type": "arn", "value": "arn:aws:elasticloadbalancing:ap-northeast-2:123456789012:loadbalancer/app/api-prod/50dc6c495c0c9188" },
  "attributes": {
    "type": "application",
    "scheme": "internet-facing",
    "subnet_ids": ["subnet-0a1", "subnet-0b2"],
    "security_group_ids": ["sg-0lb"]
  },
  "volatile": { "state": "active" },
  "labels": { "env": "prod", "team": "platform" },
  "derivation": { "type": "observed" },
  "observed_at": "2026-11-23T03:00:00Z",
  "hash": "sha256:4be1…"
}
```

### 5.2 환경변수에서 만든 Edge: ECS Service → RDS

ECS 컨테이너의 환경변수 `DB_HOST` 값이 Aurora 클러스터 엔드포인트와 일치하는 경우입니다. 값 자체는 어디에도 저장하지 않습니다.

```json
{
  "schema_version": "v0",
  "id": "e:7c41…",
  "type": "depends_on",
  "from": "aws:arn:aws:ecs:ap-northeast-2:123456789012:service/prod/api",
  "to": "aws:arn:aws:rds:ap-northeast-2:123456789012:cluster:main-db",
  "derivation": { "type": "observed" },
  "source_ref": { "type": "arn", "value": "arn:aws:ecs:ap-northeast-2:123456789012:task-definition/api" },
  "hash": "sha256:91aa…"
}
```

### 5.3 코드 Fact: 의존성

```json
{
  "schema_version": "v0",
  "id": "gh:acme/api:dep:package.json:npm:express",
  "kind": "code.dependency",
  "name": "express",
  "source": { "connector": "github", "scope": "acme/api" },
  "source_ref": { "type": "file", "value": "package.json", "line_start": 14, "line_end": 14, "commit": "3f9e2a1" },
  "attributes": { "ecosystem": "npm", "version_constraint": "^4.19.2", "dev": false },
  "derivation": { "type": "observed" },
  "observed_at": "2026-11-23T03:00:05Z",
  "hash": "sha256:0d3c…"
}
```

### 5.4 추론한 Fact: 컴포넌트

```json
{
  "schema_version": "v0",
  "id": "inferred:component:9f2c51…",
  "kind": "inferred.component",
  "name": "Public API",
  "source": { "connector": "brioly", "scope": "enrich" },
  "source_ref": { "type": "url", "value": "brioly://evidence/9f2c51" },
  "attributes": {
    "summary": "외부 고객용 REST API. ALB를 거쳐 ECS Fargate에서 실행되며 Aurora PostgreSQL을 사용함",
    "members": [
      "aws:arn:aws:elasticloadbalancing:ap-northeast-2:123456789012:loadbalancer/app/api-prod/50dc6c495c0c9188",
      "aws:arn:aws:ecs:ap-northeast-2:123456789012:service/prod/api",
      "gh:acme/api"
    ]
  },
  "derivation": {
    "type": "inferred",
    "evidence": ["aws:arn:aws:ecs:…:service/prod/api", "e:7c41…", "gh:acme/api:file:Dockerfile"],
    "producer": "claude-opus-5-5@enrich-v0.1"
  },
  "observed_at": "2026-11-23T03:02:10Z",
  "hash": "sha256:a71e…"
}
```

> `summary`는 LLM이 생성한 텍스트라서 같은 입력에도 매번 달라질 수 있습니다. 그래서 **추론 Fact의 해시는 `summary`가 아니라 `evidence`의 해시**로 계산합니다(근거가 같으면 같은 Fact). `summary`는 `volatile`로 옮기는 방안도 M1에서 검증합니다.

## 6. 문서 블록과의 연결 (M3 대비, 참고용)

M3의 부분 재작성을 위해 문서의 각 블록은 근거 Fact를 가리킵니다.

```json
{ "block_id": "b_net_01", "fact_refs": ["aws:arn:…:vpc/vpc-0abc", "aws:arn:…:subnet/…"], "facts_hash": "sha256:…", "pinned": false }
```

- `facts_hash`는 `fact_refs`가 가리키는 Fact들의 해시를 모아 계산합니다. 이 값이 바뀐 블록만 다시 씁니다.
- 문서에 찍는 근거 링크는 해시에 포함되는 값(ARN, 파일 경로)만 씁니다. 커밋 SHA·줄 번호·revision은 `facts.json`에만 남깁니다. 그래야 해시가 같을 때 문서도 같습니다.
- `pinned: true`인 블록(사용자가 수정한 블록)은 `facts_hash`가 바뀌었을 때 다시 쓰지 않고 **코멘트로 제안**합니다.

## 7. 열린 질문

> 2026-11-23 Fable 5.2 리뷰에서 나온 설계 과제(아직 결정 전): 컴포넌트 ID를 members 해시가 아닌 영속 ID로 두고 멤버 겹침으로 매칭할지, 속성별 "중요도"(문서에 반영할 변경인지)를 둘지, 섹션을 블록-사실 참조 대신 선택자(kind + 범위)에 묶을지, 스키마·프롬프트·모델 버전이 바뀔 때의 재기준(rebaseline) 규칙.

- [ ] 추론 Fact의 `summary`를 `attributes`에 둘지 `volatile`에 둘지 (5.4절)
- [ ] 멀티 계정 AWS Organizations를 v0에서 지원할지 (Fact ID에는 이미 계정 ID가 들어 있음)
- [ ] 언어 비율의 반올림 구간 (예: 5% 단위)
- [ ] 스냅샷 전송 형식: 전체 스냅샷 vs 변경분만 (MVP는 전체 전송으로 단순하게 시작하는 것을 권장)

## 읽지 못한 부분은 이전 스캔에서 이어받는다 (2026-11-24 추가)

조회가 거부되거나 일부만 성공하면 그 종류에 대해서는 "없다"고 말할 수 없습니다. 그대로 문서를 만들면 읽지 못한 리소스가 삭제된 것처럼 보입니다. 그래서 coverage가 `complete`가 아닌 종류(같은 계정·리전)는 이전 스냅샷(`facts.json`)에서 이어받습니다(`facts.CarryForward`).

| 경우 | 처리 | 표시 |
|---|---|---|
| 이전에 있고 이번에 없는 사실 | 그대로 복사 | `stale: "not_read"`, 문서에는 "(not read in this scan)" |
| 양쪽에 있지만 이번에 값이 빠진 사실(예: 태그 조회 실패) | 빠진 속성과 이름을 이전 값으로 채움 | `stale: "partly_read"`, 문서에는 "(partly read in this scan)" |
| 한쪽 끝이 위 종류인 관계 | 양쪽 끝이 모두 남아 있으면 복사 | `stale: true` |

- `stale`은 해시에 들어가지 않습니다. 이어받은 사실은 이전과 해시가 같아 변경 이벤트가 생기지 않고, "coverage lost" 이벤트만 남습니다.
- 컴포넌트를 묶는 규칙이 만든 관계(`rule:*`)는 복사하지 않고 다시 계산합니다.
- 분류 기준(스키마 버전, `RegistryVersion`, 라벨 허용 목록)이 다른 스냅샷에서는 이어받지 않습니다.
- 한계: 사실이 없는 종류의 조회 실패(예: 네트워크 인터페이스)에서 나온 관계는 이어받지 못합니다. 이 경우 문서는 "읽지 못함"이라고만 씁니다. 읽지 못하는 동안 실제로 삭제된 리소스는 조회가 복구될 때까지 문서에 남습니다.

## Kubernetes 클러스터 읽기 (2026-11-24 추가)

클러스터의 API 서버를 읽는 방법은 두 가지입니다(`pkg/collect/kube`). 자격 증명은 어느 쪽도 저장하지 않습니다.

- **kubeconfig**: brioly.yaml의 `sources.k8s.kubeconfig`가 가리키는 파일의 현재 컨텍스트(또는 `contexts`에 적은 컨텍스트)를 그 파일이 정한 자격 증명(토큰, 클라이언트 인증서, exec 플러그인)으로 읽습니다. EKS·GKE·AKS·자체 구축을 가리지 않습니다. 환경변수 `KUBECONFIG`나 `~/.kube/config`를 스스로 찾아 읽지는 않습니다(예전 이름 `sources.kubernetes`는 경고와 함께 읽힘).
- **`sources.k8s.eks: true`**: AWS 스캔이 찾은 EKS 클러스터마다, 스캔에 쓰는 AWS 신원으로 만든 단기 토큰으로 읽습니다. kubeconfig가 필요 없습니다.

kubeconfig의 API 서버가 AWS 스캔이 찾은 EKS 클러스터와 같으면 그 `aws.eks.cluster` 사실에 붙이고 한 번만 읽습니다. 그렇지 않으면 클러스터를 나타내는 `k8s.cluster` 사실(ID `k8s:cluster:<API 서버 호스트>`, 구조 속성은 버전)을 만듭니다. 이름은 kubeconfig의 클러스터 이름이라 파일마다 다를 수 있습니다.

| 읽는 것 | 사실 | 구조 속성 |
|---|---|---|
| Deployment, StatefulSet, DaemonSet, CronJob | `k8s.workload` | 종류, 네임스페이스, 이미지 저장소, 포트, 스케줄 |
| Service | `k8s.service` | 타입, 포트, 포트 매핑 |
| Ingress | `k8s.ingress` | 클래스, 호스트, 경로 → Service, TLS 여부 |

- **읽지 않는 것**: Secret, ConfigMap, 파드, 로그. 요청 자체를 보내지 않으며 예시 ClusterRole에도 권한이 없습니다.
- **환경변수**: 파드 템플릿에는 값이 평문으로 들어 있습니다. 이름만 `container_env_keys`(detail)로 남기고, 값은 메모리에서 의존 관계를 찾는 데만 쓰고 버립니다. 값 대신 지문 두 가지를 남깁니다(`facts.RefHash`: SHA-256을 줄인 것, 원문은 남기지 않음). `endpoint_refs`(detail)는 값 안의 AWS 호스트 이름(`amazonaws.com`으로 끝나는 것)의 지문, `table_refs`(detail)는 이름에 `TABLE`·`TABLES`가 한 단어로 들어 있고(`TABLEAU`, `STABLE`은 아님) 이름 어디에도 secret·사용자를 뜻하는 말이 없는 변수의 값(테이블 이름 모양이고 gitleaks에 걸리지 않을 때)의 지문입니다. 클러스터와 AWS 계정을 따로 스캔해 합쳤을 때 `pkg/components`의 `refs.go`가 이 지문으로 워크로드를 잇습니다: RDS·ElastiCache의 endpoint와 같으면 `depends_on`(observed, `rule:host-match`), 읽은 DynamoDB 테이블 가운데 이름이 같은 것이 정확히 하나면 `depends_on`(inferred, `rule:table-name`). 지문은 이름을 보여 주지 않지만 secret 수준의 해시가 아닙니다: 이름을 알거나 짐작한 사람은 맞는지 확인할 수 있고, 짧은 값은 대입으로 찾을 수 있습니다. 그래서 자리로 보아 이름인 것(AWS 호스트 이름, 테이블을 가리키는 변수의 값)에만 만들고 대상을 넓히지 않습니다. `amazonaws.com` 호스트 이름은 맞출 대상이 없는 것(큐, 버킷, 다른 계정)에도 지문이 남습니다. 다이어그램에서 web ACL은 인터넷에 열린 로드 밸런서·CloudFront 배포 앞에 있을 때만 그립니다(내부 로드 밸런서와 API의 web ACL은 표에만).
- **ID**: `k8s:<클러스터 사실 ID>:<namespace>/<kind>/<name>`. 레포 매니페스트에서 나온 같은 kind의 사실과는 `source.connector`(`kubernetes`)로 구분합니다.
- **관계(모두 observed)**: 워크로드·Service·Ingress `runs_on` 클러스터, Service `routes_to` 워크로드(selector가 파드 라벨에 포함), Ingress `routes_to` Service, 로드 밸런서 `routes_to` Service·Ingress(status가 보고하는 DNS 이름이 AWS 수집기가 본 이름과 같을 때), 워크로드 `depends_on` 엔드포인트·Service(환경변수 값의 호스트 이름이 정확히 일치할 때).
- **매니페스트와의 연결(inferred)**: 종류·네임스페이스·이름이 같은 매니페스트가 정확히 하나일 때 `defines` 관계로 잇고, 매니페스트는 실행 중인 워크로드의 컴포넌트에 들어갑니다. 여러 개면 잇지 않고 경고합니다.
- **기본 제외**: `kube-system`, `kube-public`, `kube-node-lease` 네임스페이스와 `default/kubernetes` Service.
- **실패 처리**: 401·403은 coverage `denied`, 일부 목록만 실패하면 `partial`. 이전 스캔에서 읽은 사실은 `CarryForward`로 유지됩니다.
- 클러스터를 읽지 않으면 이전처럼 로드 밸런서 태그와 매니페스트로 추론합니다.

## Cloudflare 읽기 (2026-11-26 추가)

Cloudflare API(v4)를 API 토큰으로 읽습니다(`pkg/collect/cloudflare`, brioly.yaml의 `sources.cloudflare.api_token`에는 `${CLOUDFLARE_API_TOKEN}` 같은 참조만 적음). GET 요청만 보내고, 토큰은 `Authorization` 헤더 말고는 어디에도 남지 않습니다(사실, source_ref, 로그, 오류 메시지). 리다이렉트는 따라가지 않습니다.

| 읽는 것 | 사실 | 구조 속성 | detail | volatile |
|---|---|---|---|---|
| Zone, zone 설정 | `cloudflare.zone` | 종류, 활성 여부(상태가 `active`인지), 일시 중지 여부, SSL 모드, Always Use HTTPS, 최소 TLS 버전 | 플랜 | 상태 |
| DNS 레코드 | `cloudflare.dns_record` | zone, 타입, 프록시 여부, 가리키는 곳(A·AAAA·CNAME·MX·NS만) | TTL, 레코드 수 | |
| Worker, 라우트, 커스텀 도메인, 바인딩 | `cloudflare.worker` | 라우트의 호스트(경로는 버리고 "일부 경로"라고만 표시), 도메인, 바인딩(`종류:이름`) | 변수 이름, secret 이름, compatibility date | |
| Pages 프로젝트 | `cloudflare.pages_project` | pages.dev 주소, 커스텀 도메인, 운영 브랜치, 레포 | 환경변수 이름 | |
| Tunnel, 설정 | `cloudflare.tunnel` | 설정 위치, ingress(`호스트 -> 스킴://호스트:포트`, 평가 순서 유지) | 터널 ID | 상태 |
| 로드 밸런서 | `cloudflare.load_balancer` | zone, 프록시·활성 여부, 분배 정책, 기본 풀과 fallback 풀의 이름(순서 유지. 지역별 풀과 규칙의 풀은 읽지 않음) | | |
| 풀 | `cloudflare.lb_pool` | 활성 여부, origin 주소 | | |

- **읽을 수 있는 것과 저장하는 것은 다릅니다.** Worker 설정과 Pages 프로젝트는 평문 변수의 값을 돌려줍니다. 응답에서 이름만 디코딩하고 값은 Go 값으로 만들지도 않습니다(변수와 secret의 **이름**은 저장합니다). TXT를 비롯한 다른 타입의 레코드 내용, 레코드의 comment와 tag, 터널 ingress의 path와 origin 설정, 서비스 주소에 적힌 자격 증명·경로·쿼리, 풀 origin의 Host 헤더는 저장하지 않습니다.
- **요청 자체를 보내지 않는 것**: Worker 코드와 secret, KV·R2·D1 내용, Pages 배포와 빌드 로그, 터널 토큰, 풀의 monitor, WAF·방화벽·rate limiting 규칙, Access, API 토큰, 인증서, 로그.
- **배포로 바뀌는 값은 아예 수집하지 않습니다**(수정 시각, etag, 버전·배포 ID, 레코드 ID). 그래서 배포는 어떤 해시도 바꾸지 않습니다.
- **레코드 사실의 단위는 (zone, 이름, 타입)입니다.** 같은 이름의 A 레코드 여러 개는 한 사실의 `targets`입니다. 모든 레코드가 프록시될 때만 `proxied`가 true입니다.
- **ID에는 모두 계정 ID가 들어갑니다**(같은 이름의 zone이 두 계정에 있을 수 있음. 도메인을 옮기는 동안 한쪽은 pending): `cloudflare:zone/<계정 ID>/<zone>`, `cloudflare:dns/<계정 ID>/<zone>/<TYPE>/<이름>`, `cloudflare:lb/<계정 ID>/<zone>/<호스트>`, `cloudflare:worker/<계정 ID>/<이름>`, `…:pages/…`, `…:tunnel/<계정 ID>/<터널 ID>`, `…:pool/<계정 ID>/<풀 ID>`.
- **Scope는 고정값 `api.cloudflare.com`이고, Region이 읽은 위치입니다**: zone 사실은 빈 값, DNS 레코드와 로드 밸런서는 `<계정 ID>/<zone 이름>`, Worker·Pages·Tunnel·풀은 계정 ID. coverage도 그 단위로 기록하므로 한 zone을 읽지 못해도 다른 zone의 변경과 삭제는 그대로 잡힙니다.
- **zone이나 계정 목록 자체를 읽지 못하면**(만료된 토큰) 어느 zone을 못 읽었는지 이름을 댈 수 없습니다. 이때는 Region이 `*`(`facts.AnyRegion`)인 coverage를 남기고, `CarryForward`는 이것을 그 kind에 대해 **자기 coverage 항목이 없는** region에 적용합니다(이번에 읽은 region은 자기 항목으로 판단). 목록 조회가 일시적으로 실패해 일부 계정을 방문하지 못했을 수 있을 때도 계정 단위 kind에 `*` 항목을 남깁니다. 이전 스캔에서 `complete`였던 zone·계정이 이번 스캔에 항목조차 없으면(토큰이 그 계정을 더 이상 보지 못함) `diff`가 `coverage-lost`로 알립니다. zone도 계정도 하나도 보이지 않는 응답(권한이 좁혀진 토큰의 빈 목록)도 "전부 삭제"가 아니라 읽지 못한 것으로 처리합니다.
- **사실의 속성을 채우는 조회**(zone 설정, Worker 라우트·커스텀 도메인·바인딩, 터널 설정, 계정 목록)는 coverage kind가 따로 있습니다(`cloudflare.zone_settings`, `cloudflare.worker_route`, `cloudflare.worker_domain`, `cloudflare.worker_settings`, `cloudflare.tunnel_configuration`, `cloudflare.account`). 다시 물어도 같은 답이 올 조회(401·403·404를 비롯한 4xx. 408·429 제외)는 그 kind만 `denied`가 되고 사실 자체는 `complete`로 남습니다. 그래야 "항상 없는 권한" 하나 때문에 그 영역의 변경 이벤트가 모두 꺼지지 않습니다(`diff`는 `partial`·`error`가 있는 영역의 이벤트를 만들지 않음). 일시적인 실패(5xx, 네트워크)일 때만 사실의 kind도 `partial`이 되어 이전 값이 채워집니다. 목록 조회도 같습니다: 4xx는 `denied`, 그 밖은 `error`. Worker 라우트는 zone마다 읽지만 계정의 Worker에 붙으므로, 한 zone의 라우트를 읽지 못하면 그 계정 Worker 전체의 `routes`를 비웁니다.
- **실패 처리**: 읽지 못한 값(설정, 라우트, 바인딩, ingress, 풀 이름)은 빈 값이나 대체 문구가 아니라 속성 자체를 비웁니다. 429는 `Retry-After`만큼 기다렸다가 세 번까지 다시 보냅니다. 오류 메시지에는 요청 경로의 틀(`/zones/{zone}/dns_records`)과 HTTP 상태, Cloudflare 오류 코드만 남기고 Cloudflare가 보낸 문구는 버립니다(문구에 요청 주소가 들어 있을 수 있음).
- **뒤에 있는 것과의 연결은 수집기가 만들지 않습니다.** `pkg/components`의 규칙이 스냅샷에 저장된 호스트 이름으로 만듭니다(`rule:*`). 양쪽을 서로 다른 스캔이 읽은 경우(DNS는 CLI, 로드 밸런서는 Cloud)에도 합친 스냅샷에서 연결되게 하기 위해서입니다.

| 관계 | 조건 | derivation |
|---|---|---|
| 레코드 `exposes` 로드 밸런서·Service·Ingress | CNAME 대상이 그 리소스의 DNS 이름과 같음(`dualstack.` 접두사 허용) | observed (`rule:host-match`) |
| 레코드 `exposes` Tunnel·Pages·Worker | 대상이 `<터널 ID>.cfargotunnel.com` 또는 pages.dev 주소, 이름이 커스텀 도메인, (프록시된 레코드만) 이름이 Worker 라우트의 호스트와 정확히 같음 | observed |
| 레코드 `exposes` Ingress | 대상이나 커스텀 도메인으로 연결되지 않았고(Worker 라우트만 걸린 경우 포함), 레코드 이름이 클러스터에서 읽은 Ingress의 host와 같음 | inferred (`rule:ingress-host`) |
| Tunnel `routes_to` 리소스 | ingress의 서비스 호스트가 알려진 엔드포인트와 같음 | observed |
| Tunnel `routes_to` Service | 서비스 호스트가 `이름.네임스페이스.svc…`이고 그런 Service를 가진 클러스터가 하나뿐 | inferred (`rule:service-name`) |
| 풀 `routes_to` 리소스 | origin 주소가 알려진 엔드포인트와 같음 | observed |

- `_`로 시작하는 라벨이 있는 이름(인증서·도메인 검증, DKIM)은 호스트 이름으로 보지 않습니다.
- **인터넷 노출 점검**: 호스트 이름마다 "Cloudflare proxy"인지 "DNS only"인지(일시 중지된 zone은 모두 DNS only, 활성이 아닌 zone은 "Cloudflare가 서비스하지 않음")와, origin에 Cloudflare를 거치지 않고 닿을 수 있는지를 스캔이 본 범위에서만 적습니다. 프록시된 레코드만으로는 origin이 직접 접근을 막는다고 쓰지 않습니다. Worker 라우트가 걸린 이름이라도 레코드가 가리키는 주소가 따로 있으면 그 주소를 origin으로 함께 적습니다. origin이 AWS 로드 밸런서이고 보안 그룹에 **리스너 포트를 덮는 TCP 규칙**이 `0.0.0.0/0`으로 열려 있으면 Medium(ICMP나 다른 포트는 해당 없음), SSL 모드 `off`·`flexible`은 Medium, 프록시로 설정된 레코드가 있는데 zone이 일시 중지면 Medium, `full`은 Low입니다. Cloudflare를 스캔하지 않은 스냅샷의 문서에는 Cloudflare에 관한 문장이 들어가지 않습니다.
- **변경 중요도**: 프록시 해제(레코드), zone 일시 중지, zone이 활성에서 비활성으로 바뀜은 high(`cloudflare-proxy-disabled`), SSL 모드가 `off`·`flexible`로 바뀌면 medium(`origin-encryption-weakened`).
- **범위 밖**: WAF·rate limiting 규칙(규칙식에 헤더 값이 들어갈 수 있고, 정직한 요약 규칙을 아직 정하지 못함), Access(정책의 의미를 해석해야 함), workers.dev 주소, R2·KV·D1, A 레코드의 IP와 AWS 리소스의 연결(AWS 수집기가 공인 IP를 저장하지 않음), CloudFront·API Gateway·S3 웹사이트(AWS 수집기에 아직 없음).

## GitHub Actions 배포 경로 (2026-11-26 추가)

이미 읽고 있는 레포의 workflow 파일(`.github/workflows/*.yml|yaml`)에서 **어느 레포가 어디로 배포하는지**를 읽습니다(`pkg/collect/code`의 `workflow.go`, `deploy.go`, `shell.go`). 설정도 연결 단계도 없습니다. 레포를 읽으면 같이 읽힙니다. GitHub API(실행 이력, environment, secret, variable, deployment)는 부르지 않습니다. 파일만 읽습니다.

### 사실

| kind | ID | structural | detail |
|---|---|---|---|
| `code.ci_workflow` | `{레포ID}:file:{경로}` (그대로) | `platform`, `triggers`(이벤트 이름), `trigger_filters`(`push branches: main` 같은 문자열. branches·tags·paths와 `-ignore`, types, workflows, schedule의 cron. 패턴은 정렬해서 저장하므로 순서를 바꾸는 것은 변경이 아님), `deploy_targets`(대상의 종류: `ecs`, `ecr`, `lambda`, `kubernetes`, …), `calls`(job이 호출하는 재사용 workflow. 다른 레포의 것은 `@ref` 없이 이름만), `environments`, `auth`(`aws:oidc`, `aws:static_keys`, `cloudflare:api_token`) | `actions` |
| `code.deploy_target` | `{레포ID}:deploy:{workflow 경로}:{job}:{target_type}:{대상을 가리키는 값들}` | `target_type`, `job`, `environment`, `conditional`(job이나 step에 `if:`가 있음. 조건식은 저장·평가하지 않음), `auth`(`oidc` / `static_keys` / `role` / `api_token`), `unresolved`, 대상을 가리키는 값(종류마다 다름: `cluster`·`service`, `function`, `bucket`, `distribution`, `stack`, `app`, `registry`·`image`, `namespace`·`workload_kind`·`workload`, `release`·`chart`, `path`·`kustomize`, `worker`, `project`), 파일이 직접 말할 때만 `region`·`account` | `recognized_by`(인식한 액션·명령), `role_to_assume`(리터럴 ARN 또는 `${{ secrets.X }}` 같은 이름), `defined_in`(호출된 workflow에 적힌 단계일 때 그 파일), `resolved_from`(이름을 읽은 다른 파일. 예: `wrangler.toml`) |

- **이름(Name)**은 하는 일을 말합니다: `Deploy to ECS service prod/api`, `Push of container image shop/api (Amazon ECR)`, `Apply of Terraform in infra`. 변경 피드에서 리소스 자체와 헷갈리지 않게 하기 위해서입니다.
- **ID에 들어가는 값**은 대상을 가리키는 값뿐입니다. ID의 각 부분(workflow 경로, job, 값)은 `:`로, 값들은 `/`로 잇습니다. 값은 `A-Za-z0-9._@+=-`만으로 되어 있을 때만 그대로 쓰고(`/`는 workflow 경로와 마지막 값인 이미지 경로·파일 경로에서만 허용), 그 밖의 값(한글, 공백, `:`, 다른 자리의 `/`)과 정해지지 않은 값은 **그 값의 해시**(`~3fa9c1d2e4b5`)로 씁니다. 글자를 하나씩 바꾸지 않으므로 서로 다른 값이 같은 ID가 되지 않습니다(`배포.yml`과 `검증.yml`, `deploy prod.yml`과 `deploy_prod.yml`, cluster `a/b`+service `c`와 `a`+`b/c`). 정해지지 않은 값의 해시에는 식·명령의 해시가 들어가서 서로 다른 `$(…)`나 식은 서로 다른 대상입니다(본문은 저장하지 않음). 만에 하나 같은 ID가 둘 나오면 하나를 빼고 coverage에 적으며 스캔은 계속합니다. job 이름을 바꾸면 다른 대상이고, 키 순서·따옴표·주석·줄 위치를 바꾸는 것은 변경이 아닙니다. 같은 job의 여러 단계가 같은 대상을 가리키면(`kubectl set image` 뒤의 `rollout restart`, matrix 조합) 한 사실입니다.
- **배포로 바뀌는 값은 수집하지 않습니다.** 이미지 tag, 커밋 SHA, 실행 번호, 액션의 `@버전`, step 출력은 어느 등급에도 없습니다. 줄 번호는 `source_ref`에만 있고(해시·문서에 쓰지 않음), 문서의 근거는 파일 경로입니다.
- **관계(수집기, observed)**: 레포 `contains` workflow, workflow `contains` 배포 대상, 호출하는 workflow `uses` 같은 레포의 호출되는 workflow.
- **coverage**: 레포마다 `code.ci_workflow`와 `code.deploy_target` 항목을 항상 남깁니다(workflow가 없는 레포도 `complete`. 그래야 workflow를 지운 것이 삭제로 잡힘). 파싱되지 않는 파일이 있으면 두 항목이 `partial`이 되고 Detail에 `경로: not valid YAML (line N)`만 적습니다(파서의 문구는 파일 내용을 인용할 수 있어 옮기지 않음). 스캔은 실패하지 않고, 레포의 나머지(`code`)는 `complete`로 남으며, 이전 스캔이 읽은 workflow 사실은 `CarryForward`로 유지됩니다("not read in this scan").

### 무엇을 인식하는가

표는 `deploy.go`의 `actionRecognisers`(액션)와 `commandRecognisers`(`run:` 안의 명령)입니다. 한 줄을 더하면 하나를 더 인식합니다. 사례는 `TestRecognisers`에 하나씩 있습니다.

| 대상 (`target_type`) | 인식하는 액션·명령 | 대상을 가리키는 값 |
|---|---|---|
| `ecs_service` | `aws-actions/amazon-ecs-deploy-task-definition`(`service`가 있을 때), `aws ecs update-service`, `ecs deploy` | cluster(없으면 도구의 기본값 `default`), service. ARN이면 이름과 region·account |
| `lambda_function` | `aws lambda update-function-code`, `aws-actions/aws-lambda-deploy`, `appleboy/lambda-action` | function (ARN, `이름:alias` 정규화) |
| `container_image` | `docker push`, `docker buildx build --push`, `docker/build-push-action`(`push`가 적혀 있고 false가 아닐 때. `docker/metadata-action`의 `images`를 따라감) | registry, image(tag·digest 제외). `aws-actions/amazon-ecr-login`의 `registry` 출력은 registry `ecr`("이 job이 로그인한 ECR") |
| `s3_bucket`, `cloudfront_distribution` | `aws s3 sync`/`cp`(목적지가 `s3://`일 때), `jakejarvis/s3-sync-action`, `aws cloudfront create-invalidation` | bucket, distribution |
| `kubernetes_workload` | `kubectl set image`, `kubectl rollout restart` (`rollout status`는 기다리는 것이지 배포가 아니라서 인식하지 않음) | workload_kind(Deployment 등), workload, namespace(적었을 때), cluster(같은 job의 `aws eks update-kubeconfig --name`) |
| `kubernetes_manifests` | `kubectl apply -f`/`-k`, `azure/k8s-deploy` | 레포 안의 경로(`working-directory`, `cd` 반영). URL은 대상이 아님. `-f -`는 "stdin"에 달림 |
| `helm_release` | `helm upgrade`, `helm install` | release, namespace, chart |
| `cloudflare_worker`, `cloudflare_pages_project` | `cloudflare/wrangler-action`, `wrangler deploy`, `wrangler pages deploy`, `cloudflare/pages-action` | 이름. `--name`이 없으면 작업 디렉터리의 `wrangler.toml`/`.json`/`.jsonc`에서 읽음(`--env`면 그 환경의 이름 또는 `이름-환경`) |
| `terraform` | `terraform apply`, `tofu apply`, `terragrunt apply` | 디렉터리 |
| `cloudformation_stack`, `codedeploy_application`, `elastic_beanstalk_environment`, `serverless_framework`, `sam`, `cdk` | `aws cloudformation deploy`, `aws-actions/aws-cloudformation-github-deploy`, `aws deploy create-deployment`, `eb deploy`, `serverless deploy`, `sam deploy`, `cdk deploy` | stack / app / 디렉터리 |
| `github_release`, `github_pages`, `vercel`, `cloud_run_service`, `azure_web_app`, `argocd_application` | `gh release create`, `softprops/action-gh-release`, `goreleaser`, `actions/deploy-pages`, `vercel --prod`, `gcloud run deploy`, `azure/webapps-deploy`, `argocd app sync` | 이름이 있으면 이름. `vercel`은 디렉터리만 알 수 있고(프로젝트 이름은 파일에 없음), Vercel을 스캔했으면 레포로 프로젝트와 이음(아래 "Vercel 읽기") |

인증 방식(`auth`)은 파일이 보여주는 만큼만 말합니다. `oidc`: `aws-actions/configure-aws-credentials`에 `role-to-assume`이 있고, 그 job에서 그 전에 access key를 쓴 적이 없고, job(없으면 workflow)의 `permissions`에 `id-token: write`가 있을 때. `static_keys`: `aws-access-key-id` 입력이 있거나 workflow·job·step의 `env:`에 `AWS_ACCESS_KEY_ID`라는 **이름**이 있을 때. 한 번 key를 쓴 job은 그 뒤에 role을 수임해도(`role-chaining` 포함) `static_keys`입니다. `role`: role을 수임하지만 무엇으로 로그인하는지 파일로 알 수 없을 때(`id-token` 권한이 없음, `web-identity-token-file`, 앞선 자격 증명 없이 `role-chaining`). Cloudflare는 `apiToken` 입력이나 `CLOUDFLARE_API_TOKEN` 이름이 있으면 `api_token`. ECR 이미지의 `account`는 `amazon-ecr-login`의 `registries` 입력이 계정 하나를 리터럴로 적었을 때만 채웁니다(role의 계정으로 채우지 않음: registry와 role의 계정은 다를 수 있음).

### 이름은 파일이 말하는 것만

| 값이 오는 곳 | 처리 |
|---|---|
| 리터럴 | 그대로 |
| `${{ env.X }}`, 스크립트의 `$X`·`${X}` | workflow·job·step의 `env:`에 리터럴로 있으면 그 값(중첩 허용) |
| 스크립트가 스스로 정한 변수(`IMAGE=…`), `cd` | 같은 스크립트 안에서 따라감 |
| `${{ matrix.X }}` | matrix가 파일에 리터럴 목록으로 적혀 있으면 조합마다 대상 하나(include·exclude 규칙 적용, 조합 64개까지) |
| `${{ inputs.X }}` | 같은 레포의 workflow가 `uses: ./.github/workflows/x.yml`로 호출하며 `with:`로 넘긴 값, 또는 호출된 쪽의 `default`. 이때 대상은 **호출한 workflow**의 것이고 job은 `호출job/호출된job`. 호출만 받는 workflow(`workflow_call`뿐이고 레포 안에서 호출됨)는 자기 대상을 따로 만들지 않음. 깊이 3까지 |
| `${{ steps.<id>.outputs.registry }}` (ECR 로그인), `…outputs.tags` (metadata-action) | 위 표대로 |
| 그 밖: `vars.*`, `secrets.*`, 다른 step 출력, `needs.*`, `github.*`, 식(`a \|\| b`, `format(…)`), `$(명령)`, 정의되지 않은 셸 변수 | **정하지 않음.** 값 자리에 `${{ vars.ECS_SERVICE }}`, `$NAME`, `$(...)`, `(expression)`을 쓰고 `unresolved`에 이름을 남김. 식 안의 문자열 리터럴은 버림(이름만 남김) |

다른 레포의 재사용 workflow(`org/repo/.github/workflows/x.yml@ref`)는 `calls`에 이름만 남기고 가져오지 않습니다.

### secret

- `run:` 스크립트 본문은 저장하지 않습니다.
- `env:` 값, 스크립트가 정한 변수의 값, matrix 값은 **한 경우에만** 저장됩니다: 인식된 배포 단계가 그 값을 대상의 이름으로 쓸 때(예: `ECS_SERVICE: api` → `service: api`). 그때도 다음이면 저장하지 않고 "정해지지 않음"으로 둡니다.
  - 그 값을 담은 것의 **이름**이 secret처럼 보일 때(대소문자 무시, `PASSWORD`·`PASSWD`·`PASSPHRASE`·`SECRET`·`TOKEN`·`KEY`·`CREDENTIAL`·`PRIVATE`·`AUTH`·`CERT`·`SIGNATURE`를 포함. `env:`, 스크립트 변수, matrix 키, 입력 이름 모두). 넓게 막습니다(`S3_KEY_PREFIX`도 막힘). 문서에는 `env.DB_PASSWORD`, `$DB_PASSWORD`처럼 이름만 나옵니다.
  - 값이 gitleaks 규칙에 걸릴 때(그 속성의 값으로, 그리고 이름·ID 전체로 다시 확인). 값 자리에 `(a value that looks like a secret)`를 쓰고 ID에는 넣지 않습니다. ID는 저장 뒤에 마스킹되지 않으므로, 마스킹될 값은 처음부터 ID에 들어가지 않아야 합니다. 그래도 ID 전체가 규칙에 걸리면 ID를 해시(`{레포ID}:deploy:~…`)로 바꿉니다. 수집기가 만든 스냅샷을 `scan.Clean`이 "ID가 secret처럼 보인다"며 거절하는 일이 없게 하기 위해서입니다.
  - 256바이트를 넘을 때(`(a value too long to be a name)`).
- 남는 틈: secret처럼 보이지 않는 이름의 변수에 gitleaks가 모르는 모양의 비밀번호를 넣고 그것을 대상 이름 자리에 쓰면(`DB: hunter2` + `--function-name fn-$DB`) 구별할 수 없어 이름으로 저장됩니다.
- `with:`의 다른 입력(`apiToken` 등)은 저장하지 않습니다(있다는 사실만 `auth`). 이미지 주소나 `uses: docker://…`에 적힌 `user:password@`는 버립니다.
- secret·variable의 **이름**(`secrets.DEPLOY_ROLE`)은 저장합니다. 값이 아니고, 파일을 읽는 것으로는 값을 알 수 없습니다. 식 안의 문자열 리터럴과 `if:` 조건식의 본문은 저장하지 않습니다.
- 속성 이름으로 `credentials`를 쓰지 않는 이유: `pkg/redact`가 그런 이름의 값을 통째로 가립니다. 그래서 `auth`입니다.
- 그 뒤에 다른 사실과 똑같이 gitleaks 마스킹을 거칩니다.
- 테스트: 같은 입력이면 같은 해시, 배포가 바꾸는 것(액션 SHA 고정, 이미지 tag, 실행 번호, 주석)으로 해시와 ID가 바뀌지 않음, 키 순서를 바꿔도 같음, `env:`·`run:`·`with:`·식 안에 심은 가짜 토큰이 사실과 문서 어디에도 없음, secret 이름의 변수 값이 어디에도 없음, 토큰 모양의 값이 ID에 없고 `scan.Clean`이 받아들임.

### 한도

레포는 작다고 믿을 수 없고, 몇백 바이트짜리 workflow가 끝없는 일을 시킬 수 있습니다(두 배씩 커지는 변수, 자기 자신을 가리키는 `env`, matrix × 수십 단계). 그래서 읽는 양을 세고 모든 값의 길이를 묶습니다.

| 한도 | 값 |
|---|---|
| workflow 파일 하나 | 1 MB (넘으면 읽지 않음) |
| 레포의 workflow 파일 합계 | 8 MB (이름 순으로 읽다가 넘는 파일부터 읽지 않음) |
| 해석하고 단어로 나누는 스크립트·값의 양 | workflow 하나(호출하는 것 포함) 4 MB, 레포 24 MB |
| job·matrix 조합 | 레포 5000 (matrix를 참조하지 않는 job은 조합을 하나로 봄) |
| job의 step | 300 |
| `run:` 스크립트 하나 | 128 KB (넘으면 그 스크립트만 읽지 않음) |
| 값(이름) 하나 | 256바이트, 정해지지 않은 부분 4개까지 |
| 레포의 배포 대상 | 1000 |

- `env` 값은 step마다 한 번만 해석하고, 자기 자신으로 돌아오는 값은 "정해지지 않음"입니다. wrangler 설정 파일은 경로마다 한 번만 읽습니다. gitleaks에 묻는 것도 값마다 한 번입니다.
- 한도에 닿으면 거기까지 읽은 것은 두고, coverage를 `partial`로 남기며 Detail에 **어느 한도인지**를 적습니다(`…/x.yml: reading stopped at a limit (4 MB of scripts and values per workflow); deploy targets beyond it are missing`). 같은 파일이면 항상 같은 곳에서 멈추고 같은 사실이 나옵니다(파일 이름 순, 고정된 한도).
- **한도에 계속 닿는 레포의 결과**: 그 레포의 `code.ci_workflow`·`code.deploy_target`은 고칠 때까지 `partial`입니다. 그동안 (1) 그 레포의 workflow에서 지운 배포 대상이 "not read in this scan"으로 남고(지워진 것인지 한도 밖으로 밀린 것인지 구별할 수 없음), (2) `diff`가 그 레포의 변경 이벤트를 내지 않습니다(`partial` 영역의 기존 규칙). 한도는 실제 workflow가 닿지 않을 만큼 크게 잡았고, 닿는 파일은 문서의 "Not read"에 이름이 나옵니다. 측정: 모든 한도에 닿는 레포를 읽는 데 빠른 코어에서 약 2.5초.

### 연결 (`pkg/components/deploy.go`)

수집기는 연결하지 않습니다. 스냅샷 전체에 대한 규칙이 만듭니다(workflow는 Cloud가, 인프라는 CLI가 읽은 경우에도 합친 스냅샷에서 이어지도록).

| 관계 | 조건 | derivation |
|---|---|---|
| 대상 `deploys` ECS 서비스 | 서비스 이름과 클러스터 이름이 같음. workflow가 region·account를 적었으면 그것도 같아야 함 | 둘 다 적었으면 observed, 아니면 inferred (`rule:deploy-target`) |
| 대상 `deploys` Lambda 함수 / Cloudflare Worker·Pages | 이름이 같음(적었으면 region·account도. Cloudflare는 계정 ID) | 위와 같음(Cloudflare는 계정 ID를 적었으면 observed) |
| 대상 `deploys` Kubernetes 워크로드 | 종류·이름이 같고, 적었으면 namespace와 클러스터도 같음. 클러스터에서 읽은 워크로드가 먼저, 없으면 매니페스트 | inferred |
| 대상 `deploys` 매니페스트의 워크로드 | 같은 레포에서, `kubectl apply -f`가 가리킨 파일이거나 그 디렉터리 바로 아래 파일(`-k`는 아래 전체). 여러 개면 모두 | observed (`rule:deploy-manifest`) |
| Task Definition·워크로드 `built_from` 대상(이미지) | 실행하는 이미지 저장소가 push하는 것과 같음 | 양쪽이 registry까지 같으면 observed, registry가 `ecr`이고 account·region을 모르면 inferred (`rule:image-push`) |
| 워크로드 `built_from` 레포 | 아래 "컴포넌트" | inferred (`rule:deploy-path`) |

- **후보가 없으면** 잇지 않고, 문서에 "workflow에 이름이 있지만 읽은 것 중에는 없음"으로 적습니다(스캔하지 않는 계정·리전·클러스터에 있을 수 있음).
- **후보가 둘 이상이면**(같은 이름의 서비스가 두 리전에, 같은 경로의 이미지가 두 계정의 ECR에) 고르지 않습니다. 경고를 내고, 문서에 후보를 모두 적습니다.
- **매니페스트 경로에 워크로드가 없으면** "그 경로에서 워크로드 매니페스트를 찾지 못함"으로 적습니다(스캔하지 않는 곳에 있을 수 있다는 문구는 맞지 않음: 경로는 레포 안).
- **이름이 정해지지 않은 대상**은 잇지 않습니다("파일로는 알 수 없음: `vars.X`에 달림").
- **brioly가 읽지 않는 종류**(S3, CloudFront, Helm release, Terraform 등)는 "이 종류의 리소스는 읽지 않음"으로 적습니다.
- `components.DeployStatuses(snapshot)`가 대상마다 이 판정을 돌려줍니다(문서가 이유를 쓰는 데 씀).

**컴포넌트** (ID는 그대로 앵커에서 나오고, 아래는 멤버 규칙):
- 워크로드 컴포넌트는 자기 멤버를 배포하거나 그 이미지를 push하는 배포 대상과, 그 대상이 든 workflow를 멤버로 갖습니다.
- 어디에도 연결되지 않은 대상은 그 레포가 속한 컴포넌트에 남습니다(레포 확장 규칙에 추가).
- **레포가 컴포넌트의 코드라는 근거**는 둘이고 무게가 다릅니다. (1) 레포의 workflow가 push하는 이미지를 **그 컴포넌트만** 실행한다(모노레포가 여러 컴포넌트의 이미지를 만들면 각각의 코드. 여러 컴포넌트가 함께 쓰는 사이드카 이미지는 근거가 아님). 이 근거가 레포 하나를 가리키면 이름과 상관없이 그 레포입니다. (2) 이미지를 만들지는 않지만 그 컴포넌트를 배포하고, **그 레포가 배포하는 워크로드 컴포넌트가 그것 하나뿐**이다. 이 근거는 **이름 일치보다 약합니다**: 이름이 정확히 맞는 레포가 하나 있으면 그 레포가 코드이고(배포만 하는 레포는 배포를 돌리는 곳일 수 있음), 이름으로 정해지지 않을 때(후보 없음, 또는 후보 여럿 중 하나가 배포하는 레포)만 씁니다.

### 문서와 변경 중요도

- `architecture.md`에 **Delivery** 절: 연결된 대상은 문장으로("**api** (ECS service) is deployed by workflow **Deploy** of **acme/api**, job `deploy`, environment `production`. It runs on push (branches `main`). Signs in to AWS through GitHub's OIDC provider …"), inferred면 무엇으로 맞췄고 무엇이 없어서 확정이 아닌지를 덧붙입니다. 연결되지 않은 대상은 이유와 함께 표로 적습니다. `tech-stack.md`의 CI/CD 항목에는 트리거의 필터와, job별 대상·호출하는 workflow·environment·인증 방식이 붙습니다.
- 배포 대상이 없는 스냅샷의 문서는 이전과 바이트 단위로 같습니다. 다이어그램에는 그리지 않습니다(요청 흐름만 그리는 그림에 레포와 배포 선을 넣으면 읽기 어려워짐).
- 서술문에는 structural 값만 씁니다(`role_to_assume`은 detail이라 `facts.json`에만).
- **변경 중요도**: workflow의 `auth`에 `aws:static_keys`가 새로 생기면 medium(`deploy-keys-stored`: OIDC였거나 인증이 없던 workflow가 저장된 access key를 쓰기 시작함). 배포 대상의 추가·삭제와 그 밖의 변경은 일반 규칙대로 low입니다(대상이 가리키는 리소스 자체의 추가·삭제는 이미 medium).
- `RegistryVersion` 7.

### 한계

- 인식 표에 없는 액션, composite action, 단계가 부르는 스크립트(`./deploy.sh`, `make deploy`, npm script)는 보지 못합니다.
- `if:` 조건은 평가하지 않습니다. 단계가 적혀 있으면 대상이고, job이나 step에 조건이 있으면 `conditional`로 표시해 문서에 "conditionally"라고 씁니다. 셸 함수의 인자(`$1`, `$@`)는 정해지지 않은 값입니다. `paths` 필터는 트리거에 그대로 적을 뿐, 어느 대상이 어느 경로에 묶이는지는 해석하지 않습니다.
- 다른 CI, 클러스터 안의 Argo CD·Flux, Terraform 리소스(workflow 단계가 아닌)로 하는 배포는 workflow 파일에 없습니다.
- Helm release는 클러스터의 워크로드와 잇지 않습니다(클러스터에서 release 라벨을 읽지 않음).
- `echo aws ecs …`처럼 따옴표 없이 명령을 출력만 하는 줄, heredoc 본문의 줄은 명령으로 읽힐 수 있습니다.
- workflow 파일 하나가 파싱되지 않는 동안에는 그 레포의 다른 workflow에서 지운 대상도 이전 스캔의 것으로 남습니다(coverage 단위가 레포·kind).

## AWS: 저장소·전송·DNS·API·메시징·IAM Role (2026-11-27 추가)

`RegistryVersion` 8. kind와 속성 등급은 `pkg/facts/kinds.go`와 v1 문서의 표에 있습니다. 여기에는 무엇을 부르고 무엇을 남기지 않는지를 적습니다.

| 서비스 | 부르는 것 | 남기지 않는 것 |
|---|---|---|
| S3 (계정에서 한 번) | `ListBuckets`, (리전이 없을 때만) `GetBucketLocation`, `GetPublicAccessBlock`, `GetBucketPolicyStatus`, `GetBucketNotificationConfiguration`, 계정의 `GetPublicAccessBlock`(버킷마다 복사하지 않고 사실 하나 `aws.s3.account_public_access_block`으로 둠: 계정 설정 하나가 바뀌면 변경도 하나) | 객체는 나열도 읽기도 하지 않음. 버킷 정책 문서와 ACL은 요청하지 않음. 알림의 이벤트 종류와 key 필터, 생성 시각 |
| CloudFront (한 번) | `ListDistributions` | custom origin header(이름과 값), 수정 시각, ETag, comment |
| Route 53 (한 번) | `ListHostedZones`, `ListResourceRecordSets`(AWS 서비스가 관리하는 zone, 즉 `LinkedService`가 있는 Cloud Map·ECS service discovery zone의 레코드는 읽지 않음: task마다 레코드가 생겨 배포할 때마다 바뀜. zone은 `managed_by`와 함께 남김) | TXT와 A·AAAA·CNAME·MX·NS 밖의 모든 type의 값(Cloudflare 수집기와 같은 규칙) |
| IAM (한 번) | `ListRoles`, Role마다 `ListAttachedRolePolicies`·`ListRolePolicies` | 권한 정책 문서는 요청하지 않음. trust policy는 principal만 쓰고 조건은 버림. 사용자·그룹·access key는 읽지 않음. `/aws-service-role/` Role은 사실로 만들지 않음 |
| API Gateway (리전) | REST: `GetRestApis`, `GetResources`(embed=methods), `GetStages`, `GetVpcLinks`, `GetDomainNames`, `GetBasePathMappings`. HTTP·WebSocket: `GetApis`, `GetRoutes`, `GetIntegrations`, `GetStages`, `GetApiMappings` | resource policy, stage variable, request template, HTTP integration URI의 경로와 query(호스트만 남김). API key·export·authorizer는 요청하지 않음 |
| SQS (리전) | `ListQueues`, `GetQueueAttributes`(이름을 지정한 속성만: ARN, FIFO, redrive policy, 암호화, visibility timeout, 보존 기간) | 큐 정책, 메시지 수, 시각은 요청하지 않음. 메시지는 받지 않음 |
| SNS (리전) | `ListTopics`, topic마다 `ListSubscriptionsByTopic`(최대 5쪽 = 500개. 넘는 topic은 일부만 읽지 않고 `unread`로 표시) | 구독 endpoint는 프로토콜이 sqs·lambda·firehose일 때만(ARN) 관계로 남김. 이메일 주소, 전화번호, URL은 남기지 않음. 구독 수는 volatile |
| DynamoDB (리전) | `ListTables`, `DescribeTable` | 항목 수, 크기, stream label. 항목은 읽지 않음 |
| ElastiCache (리전) | `DescribeReplicationGroups`, `DescribeCacheClusters`, `DescribeServerlessCaches` | replication group의 멤버 cluster는 사실로 만들지 않음(버전과 보안 그룹을 읽는 데만 씀) |
| Lambda (리전) | `ListEventSourceMappings` | mapping은 사실이 아니고 관계만 만듦. coverage는 `aws.lambda.event_source_mapping`으로 따로 남김(권한이 없어도 함수의 coverage는 complete) |

**관계**
- ARN으로 읽은 것(수집기, observed): 버킷 → 알림 대상(topic, queue, function), topic → 구독한 queue·function, queue → DLQ, queue·table(stream) → 그것이 trigger하는 function, API → Lambda function·로드 밸런서(REST는 VPC link의 대상, HTTP는 listener), function·task definition → IAM Role(`uses`). 대상이 스캔하지 않은 리전이나 계정에 있으면 관계만 남고 어디에도 이어지지 않습니다.
- 호스트 이름으로 이은 것(`pkg/components/hosts.go`, observed, `rule:host-match`): CloudFront origin → 버킷·로드 밸런서·API, Route 53 레코드 → 로드 밸런서·배포·API(기본 endpoint와 custom domain의 대상)·버킷(S3 website alias는 레코드와 이름이 같은 버킷), API의 HTTP integration 호스트 → 로드 밸런서. 환경변수 값에 ElastiCache endpoint가 있으면 기존 규칙대로 `depends_on`이 생깁니다.

**컴포넌트**: cache와 table은 데이터 저장소입니다. 버킷·queue·topic은 계정마다 많고 대부분 문서가 다루는 흐름 밖에 있어서, 다른 사실과 관계(routes_to, depends_on, exposes)가 있을 때만 컴포넌트가 됩니다. 나머지도 문서의 표에는 나옵니다. IAM Role은 컴포넌트가 아니고 그 Role로 실행되는 워크로드의 멤버입니다.

**공개 버킷의 판단**: `policy_public`(AWS의 `GetBucketPolicyStatus`)이 true이고 버킷과 계정(계정 사실) 어느 쪽의 public access block에도 `RestrictPublicBuckets`가 켜져 있지 않을 때입니다. ACL로 열린 버킷은 판단하지 않고 문서의 "Not covered"에 적습니다.

**권한이 없는 Role**: 새 호출이 거부되면 그 kind의 coverage가 `denied`가 되고 다른 kind는 그대로입니다. 스캔은 실패하지 않습니다.

**리소스 하나만 읽지 못한 경우** (`unread`): 목록은 읽혔는데 리소스 하나에 대한 호출만 결과가 다를 때는 원인별로 다르게 다룹니다.

| 그 리소스에 대한 호출의 결과 | 처리 | 이유 |
|---|---|---|
| 목록 뒤에 삭제됨(`NoSuchBucket`, `NoSuchEntity`, `ResourceNotFoundException`, `NonExistentQueue`, `NotFoundException`) | 없는 것으로 봄. 오류 아님 | 실제로 없음 |
| 거부(`AccessDenied` 계열. 예: 버킷 자신의 정책이 스캐너를 거부) | 사실은 남기고 구조 속성 `unread`에 읽지 못한 부분의 이름을 적음(`policy_status`, `attributes`, `routes` 등). 그 부분이 채웠을 속성은 없음. kind의 coverage는 `complete` | 매 스캔 똑같이 거부되므로 kind를 `partial`로 두면 그 계정·리전의 변경 이벤트가 영원히 나오지 않음(`pkg/diff`의 `stable`은 `partial`·`error`가 하나라도 있으면 그 범위에서 이벤트를 만들지 않음). "없다"가 아니라 "읽지 못했다"는 사실 자신이 말하고, 문서는 그 칸에 "not read"를, 이름 옆에 "(not fully read)"를 씀. 같은 거부는 같은 해시 |
| 그 밖(throttle, timeout, 5xx) | 지금까지와 같이 kind가 `partial`. 읽지 못한 속성은 두지 않고(빈 값으로 두지 않음) 이전 스캔의 값을 이어받음 | 다음 스캔에서는 될 수 있으므로 값이 사라졌다 나타나면 안 됨 |

`stable`은 바꾸지 않았습니다. Lambda event source mapping처럼 사실을 만들지 않는 목록에서 읽은 관계는 edge의 `producer`에 그 coverage kind를 적어, 그 목록이 실패한 스캔에서 `CarryForward`가 이전 관계를 이어받습니다.

**읽는 양의 한도** (`pkg/collect/aws/aws.go`의 `max…`): 버킷 1000, Role 2000, hosted zone당 record set 20000, 리전마다 queue 2000, topic 2000, table 1000, API 종류별 300, topic당 구독 500. 한도에 닿으면 거기까지만 읽고 coverage를 `partial`로 남기며 detail에 한도를 적습니다(`pkg/collect/code`의 한도와 같은 방식). 한도에 계속 닿는 계정은 그 범위의 변경 이벤트가 나오지 않습니다(받아들인 한계). AWS가 목록을 돌려주는 순서는 보장되지 않으므로 한도 밖의 것이 스캔마다 달라질 수 있습니다. API Gateway `GetResources`는 계정당 2초에 5번으로 고정돼 있어(AWS 문서의 quota 표) 호출 사이를 0.5초 띄우고 재시도를 8번까지 합니다.

**IAM trust policy**: `trusted_accounts`에는 계정 ID만 둡니다. 목록으로 말할 수 없는 것은 `trust_flags`에 둡니다: `anyone`(조건 없이 `*`), `anyone_with_conditions`, `not_principal`(이름을 댄 principal만 빼고 모두), `not_principal_with_conditions`, `federated_without_conditions`. 조건의 내용은 남기지 않습니다. 인터넷 노출 점검은 `anyone`·`not_principal`을 High, `federated_without_conditions`를 Medium으로 적습니다.

**이름만으로는 잇지 않음**: Route 53(와 Cloudflare) 레코드를 CloudFront 배포나 API에 잇는 것은 레코드의 대상이 그 배포의 도메인 이름이나 API의 주소일 때뿐입니다. 배포의 alias나 API의 custom domain이 레코드 이름과 같다는 것만으로는 잇지 않습니다(레코드가 다른 곳을 가리킬 수 있음).

**한계**: EC2 인스턴스 프로필과 EKS의 IRSA는 Role과 잇지 않습니다. API Gateway의 authorizer가 무엇을 검사하는지, CloudFront 뒤의 origin이 배포만 받는지는 읽지 않습니다. Route 53 zone은 다이어그램에 그리지 않습니다(DNS는 요청이 지나는 길이 아님). ElastiCache의 지원 종료일은 Redis OSS만 표에 있고(`amazon-elasticache-redis`) Valkey와 Memcached는 "모름"으로 나옵니다.

## Vercel 읽기 (2026-11-30 추가)

Vercel API를 access token으로 읽습니다(`pkg/collect/vercel`, brioly.yaml의 `sources.vercel.api_token`에는 `${VERCEL_TOKEN}` 같은 참조만 적음). 주소는 `https://api.vercel.com`으로 고정이고 `ClientOptions.BaseURL`로만 바꿀 수 있습니다(테스트용). CLI의 `BRIOLY_VERCEL_API_URL`은 **loopback 주소만** 받습니다: Vercel 토큰은 쓰기도 할 수 있으므로 환경변수 하나로 다른 호스트에 보내지지 않게 합니다(Cloudflare 토큰은 읽기 전용이라 https 주소를 받음). loopback이 아니면 어떤 요청도 보내기 전에 멈추고, 메시지에 그 값을 옮기지 않습니다. 토큰은 `Authorization` 헤더 말고는 어디에도 남지 않고, 리다이렉트는 따라가지 않습니다.

- **Vercel 토큰은 읽기 전용으로 만들 수 없습니다.** 범위(계정 전체, 팀 하나, 프로젝트 하나) 안에서 읽기와 쓰기를 모두 할 수 있습니다: 배포, 설정 변경, 환경변수 값 조회. brioly가 보내는 요청과 저장하는 것이 좁을 뿐, 토큰 자체가 좁은 것이 아닙니다. README와 안내에서 이것을 그대로 말합니다.
- **보내는 요청은 GET 세 가지뿐입니다.**

| 요청 | 저장하는 것 | 응답에 들어 있지만 디코딩하지 않는 것 |
|---|---|---|
| `GET /v2/teams` | 팀 ID, slug, 이름 | 멤버, 결제, SAML 설정, 초대 코드 |
| `GET /v10/projects` (`teamId`를 붙이거나, 팀을 모를 때는 붙이지 않음) | 이름, 프레임워크, Node.js 버전, root directory, 함수 region, 연결된 Git 레포와 production branch, 응답이 알려 준 배포 보호의 종류와 범위, 환경변수의 **이름**과 대상 | **환경변수의 값**(`value`, `vsmValue`, `legacyValue`, `internalContentHint.encryptedValue`)과 comment, 최근 배포(ID·URL·커밋·만든 사람), deploy hook URL, 보호 우회 secret, Trusted IP 주소, 분석·방화벽 설정 |
| `GET /v9/projects/{id}/domains` | 도메인 이름, redirect 대상, 연결된 branch나 custom environment, 검증 여부 | 도메인 검증에 쓰는 값(`verification`) |

- **값에 대해 말할 수 있는 것**: 응답의 바이트는 프로세스가 받습니다(값 포함). 그 값은 디코딩하지 않고(디코딩하는 struct에 필드가 없음: `envVar`는 `key`, `target`, `customEnvironmentIds`뿐), 저장하지도 어디에 쓰지도 않습니다. "프로그램 안에 값이 존재하지 않는다"고 쓰지 않습니다. `TestWhatIsDecodedHasNoPlaceForAValue`가 struct의 모양을 고정합니다. 값을 돌려주는 endpoint(`/v1/projects/{id}/env/{id}`, `/v1/env/{id}`)와 `decrypt` 파라미터는 쓰지 않고, `/v10/projects/{id}/env`도 부르지 않습니다(이름은 프로젝트 목록에 이미 있음). `TestOnlyTheListedRequestsAreSent`가 클라이언트가 보낼 수 있는 요청 모양 전부를 목록과 대조합니다.
- **배포로 바뀌는 값은 아예 수집하지 않습니다**(배포 ID·URL, 커밋, 수정 시각, 상태). 그래서 배포는 어떤 해시도 바꾸지 않습니다. volatile 속성도 없습니다.

| 사실 | ID | 구조 속성 | detail |
|---|---|---|---|
| `vercel.team` | `vercel:team/<팀 ID>` (Name은 slug) | | `team_name` |
| `vercel.project` | `vercel:project/<팀 ID>/<프로젝트 ID>` (Name은 프로젝트 이름) | `domains`(프로젝트에 배정되고 검증된 production 도메인. `*.vercel.app` 포함), `redirects`(`a -> b`), `branch_domains`(`호스트 (branch 이름)`, `호스트 (environment slug)`), `repository`, `git_provider`, `production_branch`, `root_directory`, `framework`, `node_version`, `deployment_protection`, `unread` | `unverified_domains`, `function_regions`, `env_keys`(production), `preview_env_keys`, `development_env_keys`, `custom_env_keys` |

- **도메인은 "배정됨"까지만 압니다.** 검증된 도메인은 Vercel이 그 프로젝트에 배정한 이름입니다(요청이 Vercel에 오면 그 프로젝트가 답함). 그 이름의 DNS가 Vercel을 가리키는지는 이 목록으로 알 수 없으므로 문서에서 "서비스된다"고 쓰지 않고 "배정되어 있다"고 씁니다.
- **`deployment_protection`은 응답이 알려 준 종류마다 한 항목입니다**(`종류:범위`). 종류는 `vercel_authentication`·`password`·`trusted_ips`·`passport`, 범위는 Vercel의 값 그대로이거나 꺼져 있으면 `off`. OpenAPI 문서의 프로젝트 응답 모양 셋 가운데 둘에는 `trustedIps`(와 `customEnvironments`)가 없습니다. **응답에 없는 종류는 항목이 없고, "꺼짐"이 아니라 "알 수 없음"입니다.** 문서는 종류별로 켜짐 / 꺼짐 / "API가 알려 주지 않음"을 따로 적습니다.
- **환경변수 대상**: `target`(목록이나 문자열)에 있는 production·preview·development마다 그 목록에 넣습니다. 응답이 그 변수의 custom environment(`customEnvironmentIds`)를 말하면 `target`이 무엇이든(없음, null, 빈 목록 포함) `custom_env_keys`에 넣습니다. 대상이 하나도 없는 변수(빈 목록·null·없음, custom environment도 없음)는 잘 읽힌 것이고 어느 목록에도 들어가지 않을 뿐입니다(`unread` 아님). `target`이 **읽을 수 없는 모양**(객체, 숫자 등)일 때만 사실에 `unread: ["the targets of some environment variables"]`를 남깁니다.
- **ID는 Vercel이 준 팀·프로젝트 ID로 만듭니다.** 이름을 바꿔도 같은 사실이고(컴포넌트와 주석이 유지됨), 응답의 이름이 무엇이든 ID에 들어가지 않습니다. ID 모양(`[A-Za-z0-9_-]{1,64}`)이 아닌 값은 쓰지 않고 그 항목을 건너뛰며 coverage를 `partial`로 남깁니다. 프레임워크·region·provider 같은 짧은 값과 환경변수 이름·호스트 이름도 정해진 모양일 때만 저장합니다. Vercel의 ID처럼 생긴 값(무작위로 보이는 긴 영숫자)이 secret 마스킹에 걸리지 않는지는 `TestSnapshotPassesCloudCleaning`이 확인합니다.
- **Scope는 고정값 `api.vercel.com`, Region은 읽은 위치입니다**: 팀 사실은 빈 값, 프로젝트는 **항상 팀 ID**(토큰의 범위와 무관. 사실의 region이 토큰 범위에 따라 달라지면 범위를 바꾼 뒤 첫 스캔에서 이어받기와 coverage가 어긋남). coverage도 팀 단위라서 한 팀을 읽지 못해도 다른 팀의 변경과 삭제는 그대로 잡힙니다. 팀 목록 자체를 읽지 못하면 Region `*`(`facts.AnyRegion`) 항목을 남깁니다(Cloudflare와 같음). 이전에 `complete`였던 팀이 이번에 항목조차 없으면 `diff`가 `coverage-lost`로 알립니다.
- **토큰 범위별 동작**
  - 팀 목록이 읽히면(계정 전체 토큰, 팀 토큰): 팀마다 `/v10/projects?teamId=…`.
  - 팀을 하나도 모를 때(팀 목록이 거부되거나 비어 있음): `teamId` 없이 `/v10/projects`를 한 번 부릅니다(Vercel이 토큰에서 팀을 정함). 프로젝트의 `accountId`가 팀이고 region입니다. **그 응답을 "이 토큰이 그 팀에서 보는 것"으로 그대로 받아들입니다**(`complete`). 팀 이름을 붙여 다시 묻지 않고, 프로젝트별 region도 만들지 않습니다. `vercel.team`은 거부된 대로 `denied`입니다. 팀 목록을 읽지 못했으면(거부든 지나갈 수 있는 실패든) 이 답에 없는 팀은 "보지 않은" 것이지 없어진 것이 아니므로 Region `*` 항목을 남겨 이전 스캔이 본 다른 팀의 프로젝트를 이어받습니다.
  - brioly는 토큰에게 범위를 물을 수 없습니다. 그래서 **토큰 범위를 좁히면 범위 밖으로 나간 프로젝트는 다음 스캔에서 삭제된 것으로 보입니다**(README에 적음). 프로젝트 하나짜리 토큰은 문서상 팀 목록이 거부되고 자기 프로젝트만 보이는 것으로 되어 있지만 **실제로 써 보지 않았습니다**. 지원한다고 안내하지 않습니다.
  - 프로젝트의 `accountId`가 팀 목록에 없는 팀을 가리키면 팀 목록이 전부가 아니라는 뜻이므로 `vercel.team`을 `partial`로 둡니다(이전 스캔의 팀 사실을 이어받고 삭제로 알리지 않음).
- **실패 처리**(AWS·Cloudflare와 같은 규칙)
  - 목록은 읽혔는데 프로젝트 하나의 도메인만 거부(401·403, Vercel의 오류 본문 있음): 그 사실에 `unread: ["domains"]`를 남기고 도메인 속성은 **두지 않으며**, kind는 `complete`.
  - 목록과 도메인 요청 사이에 삭제된 프로젝트(404): 없는 것으로. 단, 목록의 모든 프로젝트가 404이면 삭제가 아니라 `unread`로 처리합니다(요청 자체가 API가 기대하는 것이 아닐 때 전부를 삭제로 읽지 않기 위함).
  - **400을 비롯해 "요청을 받아들이지 않음"(`ErrRejected`)은 권한 거부가 아닙니다.** `denied`가 아니라 `error`/`partial`("읽지 못함")이 되고 이전 값이 채워집니다. 목록 중간의 400도 같습니다(읽은 앞부분을 전부로 치지 않음).
  - 지나갈 수 있는 실패(5xx, 네트워크, 429가 계속됨, 중간의 차단 페이지): 그 팀의 `vercel.project`가 `partial`이 되어 이전 값이 채워집니다.
  - 응답에 환경변수 목록이 없으면 `unread: ["environment variables"]`.
  - 한도: 팀 200개, 팀당 프로젝트 2,000개(넘으면 `partial`에 한도를 적음. 팀 이름 없이 읽은 목록이 한도에 닿아도 같음), 프로젝트당 도메인 300개·환경변수 2,000개(넘으면 일부만 읽지 않고 `unread`).
  - 4xx는 본문이 Vercel의 오류 객체(`{"error":{"code":…}}`)일 때만 API의 답으로 봅니다. 아니면 `ErrNotAPI`(지나갈 수 있는 실패). 오류 문구는 상태 코드로 만들고, 응답의 문구와 code는 옮기지 않습니다. 연결 실패도 HTTP 클라이언트의 문구(주소, 호스트·포트, 프록시가 쓴 것)를 옮기지 않고 정해진 말("the connection was refused", "the request timed out", …)로 적습니다. `invalidToken: true`이면 고정 문구를 붙이고 더 요청하지 않습니다. 429는 `Retry-After`(없으면 `X-RateLimit-Reset`)만큼, 최대 30초씩 세 번까지 기다립니다.
- **페이지 넘기기**: `pagination.next`가 숫자(시각)이면 `until`로, 문자열(continuation token)이면 `from`으로 돌려보냅니다(API 문서가 각각 그렇게 적음). 다른 파라미터로 바꿔 시도하지 않습니다. 새 항목이 없는데 다음 페이지가 있다고 하는 페이지는 "목록이 끝나지 않음" 오류이고, 읽은 앞부분을 전부로 치지 않습니다. 다음 페이지가 없다고 하는 페이지는 무엇이 들어 있든 목록의 끝입니다(`until`이 경계를 포함하면 마지막 페이지가 앞 페이지의 마지막 항목을 다시 줄 수 있음). 페이지 크기(`limit=100`)를 첫 요청에서 받아들이지 않으면(400) `limit` 없이 API의 기본 크기로 읽습니다.
- **프로젝트 목록은 수정 시각 순으로 페이지가 나뉩니다.** 프로젝트가 100개를 넘는 팀에서, 목록을 읽는 도중에 수정된 프로젝트는 두 페이지 사이로 빠져 그 스캔 한 번에서 빠질 수 있습니다(다음 스캔에서 돌아옴. 그 사이 diff는 삭제와 추가로 보임). API가 스냅샷 일관성을 주지 않아 수집기에서 막을 방법이 없고, 알려진 한계로 둡니다.
- **연결은 수집기가 만들지 않습니다.** `pkg/components`의 규칙이 스냅샷 전체에서 만듭니다(양쪽을 다른 스캔이 읽어도 합친 스냅샷에서 연결됨).

| 관계 | 조건 | derivation |
|---|---|---|
| 프로젝트 `built_from` 레포 | 프로젝트의 `git_provider`가 `github`이고 `repository`(`org/repo`)가 스캔한 레포의 **remote**가 말하는 GitHub 레포와 같음(대소문자 무시). root directory를 따로 스캔했으면(그 스캔의 디렉터리가 정확히 같음. 경로는 대소문자 구분) 그 스캔, 아니면 레포 전체의 스캔. 디렉터리를 알 수 없는 스캔은 후보가 아님. 후보가 둘이면 잇지 않음 | observed (`rule:git-link`) |
| 프로젝트 `built_from` 레포 | 위에 해당하지 않고 레포 이름이 프로젝트 이름이나 `repository`의 마지막 부분과 같은 레포가 하나뿐. 단 프로젝트가 레포를 말하고 있고 후보가 **다른 owner의 GitHub 레포**이면 잇지 않음 | inferred (`rule:name-match`, 기존 규칙) |
| 레코드 `exposes` 프로젝트 | 레코드 이름이 **한** 프로젝트에 배정된 도메인이고 대상이 Vercel 주소(`cname.vercel-dns.com`, `*.vercel-dns-NNN.com`, `*.vercel.app`) | observed (`rule:host-match`) |
| 레코드 `exposes` 프로젝트 | 레코드 이름이 어느 프로젝트에도 배정되지 않았고 대상이 한 프로젝트의 `*.vercel.app` 주소 | observed (`rule:host-match`) |
| 레코드 `exposes` 프로젝트 | 레코드 이름이 한 프로젝트에 배정된 도메인이고 대상이 IP 주소뿐(apex의 A 레코드), 같은 host의 Ingress가 없을 때 | inferred (`rule:project-domain`) |
| 배포 대상(`vercel`) `deploys` 프로젝트 | workflow가 있는 레포(remote가 말하는 GitHub 레포)에 연결된 프로젝트가 하나. 여럿이면 root directory가 배포 단계의 디렉터리와 같은 것. 그래도 정해지지 않으면 연결하지 않음(ambiguous) | inferred (`rule:deploy-target`) |

- **레코드 이름이 둘 이상의 프로젝트에 배정되어 있으면 어느 것과도 잇지 않습니다**(대상이 Vercel이든 IP든 한쪽의 `*.vercel.app` 주소든). `app.example.com CNAME other.vercel.app`은 `app.example.com`이 배정된 프로젝트로 이어지고(Vercel은 요청받은 이름으로 답함), `other.vercel.app`의 주인은 그 이름이 아무 프로젝트에도 배정되지 않았을 때만 이어집니다.
- **레포가 무엇인지는 remote로 정합니다.** brioly.yaml의 `name:`은 레포 ID의 이름 부분을 바꾸므로, ID로 맞추면 사용자가 붙인 이름 위에 observed 연결이 설 수 있습니다. `rule:git-link`와 `vercel` 배포 대상 연결은 레포 사실의 remote(`source_ref`)가 가리키는 GitHub 레포로만 맞춥니다. remote가 GitHub가 아닌 레포는 이름으로만(inferred) 이어집니다.
- **스캔이 레포의 어느 디렉터리인지 알 때만 observed로 잇습니다.** 이름 없이 스캔하면 ID가 말합니다(`gh:org/repo`는 전체, `gh:org/repo//dir`는 그 디렉터리). `name:`을 붙이면 ID에서 디렉터리가 사라지므로, 수집기가 `code.repository` 사실의 volatile 속성 `checkout_dir`에 따로 적습니다(전체면 `.`). volatile에 두는 것은 "살아 있는 상태"라서가 아니라 이 등급이 어떤 해시에도 문서에도 들어가지 않아서, 이전에 스캔한 레포의 해시·ID·문서가 하나도 바뀌지 않기 때문입니다. 연결은 프로젝트의 root directory와 같은 디렉터리의 스캔(없으면 전체 스캔) 하나에만 만듭니다. 다른 디렉터리의 스캔과, 디렉터리를 알 수 없는 스캔(`checkout_dir`를 적기 전 버전이 `name:`으로 만든 것: ID의 이름이 remote의 이름과 다르고 기록이 없음)은 후보가 아니고 전체 스캔을 "둘 중 하나"로 만들지도 않습니다. 남는 틈: 예전 버전이 하위 디렉터리를 레포 자신의 이름으로(`name: repo`) 스캔한 스냅샷은 전체 스캔과 구별되지 않습니다.
- Vercel이 프로젝트마다 주는 A 레코드 IP는 프로젝트마다 달라서 알 수 없습니다. 그래서 IP를 가리키는 레코드는 이름만으로 잇고 inferred로 표시합니다. 다른 이름을 가리키는 CNAME(Vercel 주소가 아님)은 잇지 않습니다.
- Vercel 사실이 없는 스냅샷에서 `vercel` 배포 대상은 이전처럼 "brioly가 읽지 않는 종류"로 남습니다.
- **문서**: `architecture.md`에 Vercel 절(팀별 프로젝트 표), `tech-stack.md`에 프레임워크와 Node.js 버전, `version-support.md`에 프로젝트의 Node.js 버전(날짜는 Node.js 자체의 것이고, Vercel이 그 버전을 언제 내리는지는 표에 없다고 문서가 말함), `internet-exposure.md`에 프로젝트에 배정된 도메인과 배포 보호. 다이어그램에는 Vercel 영역이 생기고 production 도메인이 배정된 프로젝트로 인터넷에서 선이 갑니다.
- **인터넷 노출 점검의 규칙**은 하나입니다: Vercel Authentication과 password protection이 **둘 다 꺼져 있다고 응답이 말하고**, 켜져 있다고 알려진 다른 보호가 없는 프로젝트는 Low. Trusted IPs와 Passport는 응답이 알려 줄 때만 셈에 넣고, 알려 주지 않았으면 finding 문장이 그 종류를 이름으로 적습니다("unless a protection the API did not report for it is on (…)"). 확인하지 않은 것을 확인했다고 쓰지 않습니다.
- **변경 중요도**: 새 규칙은 없습니다. 프로젝트의 추가·삭제는 다른 워크로드처럼 medium(`significant-resource`), 속성 변경은 low(`structural`), 환경변수 이름 변경은 info입니다. high로 평가되는 Vercel 변경은 없습니다.
- **범위 밖**: 배포와 로그, 방화벽 규칙, 배포 보호로 누가 로그인할 수 있는지, cron, 스토리지·통합, Vercel에 등록한 도메인과 Vercel DNS의 레코드, 사용량·결제.
