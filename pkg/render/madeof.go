package render

import (
	"sort"
	"strconv"
	"strings"

	"github.com/brioly/brioly/pkg/facts"
)

// kindNouns says what a fact of each kind is called in a sentence: one of
// them, several of them. Every kind of the registry has an entry
// (TestEveryKindHasANoun), so a list of facts of mixed kinds can always
// say what each one is.
var kindNouns = map[string][2]string{
	"aws.ec2.vpc":                        {"VPC", "VPCs"},
	"aws.ec2.subnet":                     {"subnet", "subnets"},
	"aws.ec2.route_table":                {"route table", "route tables"},
	"aws.ec2.internet_gateway":           {"internet gateway", "internet gateways"},
	"aws.ec2.nat_gateway":                {"NAT gateway", "NAT gateways"},
	"aws.ec2.security_group":             {"security group", "security groups"},
	"aws.ec2.instance":                   {"instance", "instances"},
	"aws.autoscaling.group":              {"Auto Scaling group", "Auto Scaling groups"},
	"aws.eks.cluster":                    {"EKS cluster", "EKS clusters"},
	"aws.eks.nodegroup":                  {"node group", "node groups"},
	"aws.eks.fargate_profile":            {"Fargate profile", "Fargate profiles"},
	"aws.ecs.scheduled_task":             {"scheduled task", "scheduled tasks"},
	"aws.wafv2.web_acl":                  {"web ACL", "web ACLs"},
	"aws.ecs.cluster":                    {"ECS cluster", "ECS clusters"},
	"aws.ecs.service":                    {"ECS service", "ECS services"},
	"aws.ecs.task_definition":            {"task definition", "task definitions"},
	"aws.lambda.function":                {"Lambda function", "Lambda functions"},
	"aws.elbv2.load_balancer":            {"load balancer", "load balancers"},
	"aws.elbv2.listener":                 {"listener", "listeners"},
	"aws.elbv2.rule":                     {"listener rule", "listener rules"},
	"aws.elbv2.target_group":             {"target group", "target groups"},
	"aws.rds.cluster":                    {"database cluster", "database clusters"},
	"aws.rds.instance":                   {"database instance", "database instances"},
	"aws.s3.bucket":                      {"bucket", "buckets"},
	"aws.s3.account_public_access_block": {"account public access block", "account public access blocks"},
	"aws.cloudfront.distribution":        {"CloudFront distribution", "CloudFront distributions"},
	"aws.route53.hosted_zone":            {"hosted zone", "hosted zones"},
	"aws.route53.record":                 {"DNS record", "DNS records"},
	"aws.apigateway.api":                 {"API", "APIs"},
	"aws.sqs.queue":                      {"queue", "queues"},
	"aws.sns.topic":                      {"topic", "topics"},
	"aws.dynamodb.table":                 {"table", "tables"},
	"aws.elasticache.cache":              {"cache", "caches"},
	"aws.iam.role":                       {"IAM role", "IAM roles"},
	"code.repository":                    {"repository", "repositories"},
	"code.dependency":                    {"dependency", "dependencies"},
	"code.framework":                     {"framework", "frameworks"},
	"code.dockerfile":                    {"Dockerfile", "Dockerfiles"},
	"code.ci_workflow":                   {"workflow", "workflows"},
	"code.deploy_target":                 {"deploy target", "deploy targets"},
	"iac.terraform.resource":             {"Terraform resource", "Terraform resources"},
	"iac.terraform.module":               {"Terraform module", "Terraform modules"},
	"k8s.cluster":                        {"Kubernetes API", "Kubernetes APIs"},
	"k8s.nodes":                          {"nodes", "nodes"},
	"k8s.service":                        {"Service", "Services"},
	"k8s.ingress":                        {"Ingress", "Ingresses"},
	"k8s.workload":                       {"workload", "workloads"},
	"cloudflare.zone":                    {"zone", "zones"},
	"cloudflare.dns_record":              {"DNS record", "DNS records"},
	"cloudflare.worker":                  {"Worker", "Workers"},
	"cloudflare.pages_project":           {"Pages project", "Pages projects"},
	"cloudflare.tunnel":                  {"Tunnel", "Tunnels"},
	"cloudflare.load_balancer":           {"load balancer", "load balancers"},
	"cloudflare.lb_pool":                 {"pool", "pools"},
	"vercel.team":                        {"team", "teams"},
	"vercel.project":                     {"project", "projects"},
}

// countedKinds are kinds whose facts have no name of their own (a listener
// rule is "priority 1"): a list says how many there are, not what they are
// called.
var countedKinds = map[string]bool{"aws.elbv2.rule": true, "k8s.nodes": true}

// maxNamed is how many facts of one kind a list names before it says how
// many more there are.
const maxNamed = 5

// madeOf says what a component is made of: its anchor by name, then its
// other members by kind, each kind saying what it is. Kinds are in the
// order of their name, members of a kind in the order of theirs, so the
// same component always reads the same.
func madeOf(g *graph, c facts.Component) string {
	byKind := map[string][]string{}
	for _, m := range c.Members {
		if f, ok := g.byID[m]; ok && f.ID != c.Anchor {
			byKind[f.Kind] = append(byKind[f.Kind], displayName(f))
		}
	}
	kinds := make([]string, 0, len(byKind))
	for k := range byKind {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	parts := []string{displayName(g.byID[c.Anchor])}
	for _, k := range kinds {
		names := byKind[k]
		sort.Strings(names)
		noun, ok := kindNouns[k]
		if !ok {
			noun = [2]string{k, k}
		}
		what := noun[0]
		if len(names) > 1 {
			what = noun[1]
		}
		if countedKinds[k] {
			parts = append(parts, strconv.Itoa(len(names))+" "+what)
			continue
		}
		more := ""
		if len(names) > maxNamed {
			more = " and " + strconv.Itoa(len(names)-maxNamed) + " more"
			names = names[:maxNamed]
		}
		parts = append(parts, what+" "+strings.Join(names, ", ")+more)
	}
	return strings.Join(parts, "; ")
}

// KindNoun says what one fact of a kind is called in a sentence ("queue",
// "load balancer"), or "" for a kind without a name.
func KindNoun(kind string) string { return kindNouns[kind][0] }

// ComponentTitles gives every component the name a reader is shown, by
// component ID: its name, and where several components have the same name
// (a queue and a database both called "orders"), the name with what its
// anchor is, "orders (queue)". Two of one name and one kind keep the same
// title: nothing short tells them apart.
func ComponentTitles(s *facts.Snapshot) map[string]string {
	shared := map[string]int{}
	for _, c := range s.Components {
		shared[c.Name]++
	}
	kind := map[string]string{}
	for _, c := range s.Components {
		if shared[c.Name] > 1 {
			if f, ok := s.FactByID(c.Anchor); ok {
				kind[c.ID] = f.Kind
			}
		}
	}
	out := make(map[string]string, len(s.Components))
	for _, c := range s.Components {
		out[c.ID] = c.Name
		if noun := KindNoun(kind[c.ID]); noun != "" {
			out[c.ID] = c.Name + " (" + noun + ")"
		}
	}
	return out
}
