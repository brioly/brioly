package aws

import (
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/wafv2"
	waftypes "github.com/aws/aws-sdk-go-v2/service/wafv2/types"

	"github.com/brioly/brioly/pkg/facts"
)

// ---- WAF ----

// wafResourceTypes are the kinds of resource asked for, of each regional
// web ACL: the ones brioly reads. (The web ACL of a CloudFront distribution
// is named by the distribution itself.)
var wafResourceTypes = []waftypes.ResourceType{waftypes.ResourceTypeApplicationLoadBalancer, waftypes.ResourceTypeApiGateway}

// collectWebACLs reads the web ACLs of one scope: a region's (in front of
// load balancers and REST API stages), or CloudFront's, which are read
// once per account. WAF Classic is not read.
//
// What is kept of a web ACL: its default action, the names of the managed
// rule groups it uses, and the name and action of its other rules. What a
// rule matches is not kept: a statement can hold addresses, header values
// and patterns somebody wrote, and none of it is needed to say that a
// firewall stands in front of something. Custom response bodies and token
// domains are not kept either.
func (s *scan) collectWebACLs(c WAFAPI, scope waftypes.Scope) {
	if c == nil {
		return
	}
	const kind = "aws.wafv2.web_acl"
	var list []waftypes.WebACLSummary
	var err, part error
	var marker *string
	for {
		var out *wafv2.ListWebACLsOutput
		if out, err = c.ListWebACLs(s.ctx, &wafv2.ListWebACLsInput{Scope: scope, NextMarker: marker, Limit: aws.Int32(100)}); err != nil {
			break
		}
		list = append(list, out.WebACLs...)
		if len(list) > maxWebACLs {
			list, part = list[:maxWebACLs], errLimit("web ACLs", maxWebACLs)
			break
		}
		// The last page has no marker, or (as this API has answered) a
		// marker and nothing listed.
		if marker = out.NextMarker; aws.ToString(marker) == "" || len(out.WebACLs) == 0 {
			break
		}
	}
	for _, w := range list {
		arn := aws.ToString(w.ARN)
		f := s.fact(arn, kind, aws.ToString(w.Name))
		f.Attributes["scope"] = strings.ToLower(string(scope))
		out, e := c.GetWebACL(s.ctx, &wafv2.GetWebACLInput{Name: w.Name, Id: w.Id, Scope: scope})
		switch {
		case gone(e):
			continue
		case e != nil:
			part = firstErr(part, unread(&f, "rules", e))
		case out.WebACL != nil:
			describeWebACL(&f, out.WebACL)
		}
		if scope == waftypes.ScopeRegional {
			var rerr error // one failure is said once, whichever type it was for
			stages := []string{}
			for _, t := range wafResourceTypes {
				res, e := c.ListResourcesForWebACL(s.ctx, &wafv2.ListResourcesForWebACLInput{WebACLArn: w.ARN, ResourceType: t})
				if e != nil {
					if !gone(e) {
						rerr = firstErr(rerr, e)
					}
					continue
				}
				for _, r := range res.ResourceArns {
					id, stage := s.wafResource(r)
					if id == "" {
						continue
					}
					s.edge(facts.EdgeUses, id, f.ID)
					if stage != "" {
						stages = append(stages, stage)
					}
				}
			}
			if rerr != nil {
				part = firstErr(part, unread(&f, "resources", rerr))
			} else {
				// A web ACL is put on a stage of an API, not on the API.
				f.Attributes["api_stages"] = facts.SortedStrings(stages)
			}
		}
		s.add(f)
	}
	s.coverParts(kind, err, part, "web ACL")
}

// wafResource returns the fact a web ACL's resource is: a load balancer by
// its ARN, a stage of a REST API as its API, with the stage as "API ID/stage".
func (s *scan) wafResource(arn string) (id, stage string) {
	if strings.Contains(arn, ":elasticloadbalancing:") {
		return facts.AWSID(arn), ""
	}
	if i := strings.Index(arn, "/restapis/"); i >= 0 && strings.Contains(arn, ":apigateway:") {
		api, rest, _ := strings.Cut(arn[i+len("/restapis/"):], "/")
		name, ok := strings.CutPrefix(rest, "stages/")
		if !ok || name == "" {
			return "", ""
		}
		return facts.AWSID(arn[:i] + "/restapis/" + api), api + "/" + name
	}
	return "", ""
}

func describeWebACL(f *facts.Fact, w *waftypes.WebACL) {
	switch d := w.DefaultAction; {
	case d != nil && d.Block != nil:
		f.Attributes["default_action"] = "block"
	case d != nil && d.Allow != nil:
		f.Attributes["default_action"] = "allow"
	}
	f.Attributes["managed_by_firewall_manager"] = w.ManagedByFirewallManager
	managed, rules := []string{}, []string{}
	for _, r := range w.Rules {
		st := r.Statement
		switch {
		case st != nil && st.ManagedRuleGroupStatement != nil:
			m := st.ManagedRuleGroupStatement
			name := aws.ToString(m.VendorName) + "/" + aws.ToString(m.Name)
			if r.OverrideAction != nil && r.OverrideAction.Count != nil {
				name += " (count only)"
			}
			managed = append(managed, name)
		case st != nil && st.RuleGroupReferenceStatement != nil:
			action := "rule group"
			if r.OverrideAction != nil && r.OverrideAction.Count != nil {
				action += ", count only"
			}
			rules = append(rules, aws.ToString(r.Name)+" ("+action+")")
		default:
			action := ruleAction(r.Action)
			if st != nil && st.RateBasedStatement != nil {
				action = "rate limit, " + action
			}
			rules = append(rules, aws.ToString(r.Name)+" ("+action+")")
		}
	}
	// The rule groups AWS Firewall Manager puts before and after them.
	for _, g := range append(append([]waftypes.FirewallManagerRuleGroup{}, w.PreProcessFirewallManagerRuleGroups...), w.PostProcessFirewallManagerRuleGroups...) {
		rules = append(rules, aws.ToString(g.Name)+" (Firewall Manager rule group)")
	}
	sort.Strings(managed)
	sort.Strings(rules)
	f.Attributes["managed_rule_groups"] = managed
	f.Attributes["rules"] = rules
}

func ruleAction(a *waftypes.RuleAction) string {
	switch {
	case a == nil:
		return "no action"
	case a.Block != nil:
		return "block"
	case a.Allow != nil:
		return "allow"
	case a.Count != nil:
		return "count"
	case a.Captcha != nil:
		return "captcha"
	case a.Challenge != nil:
		return "challenge"
	}
	return "other"
}
