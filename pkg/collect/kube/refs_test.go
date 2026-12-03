package kube

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/brioly/brioly/pkg/facts"
)

// What a workload's environment says about a database or a table is kept
// as a fingerprint, so that a scan of the AWS account made elsewhere can be
// matched with it: never the address, never a value.
func TestWhatAWorkloadNamesIsKeptAsAFingerprint(t *testing.T) {
	items := map[string]string{}
	for k, v := range cluster {
		items[k] = v
	}
	items["/apis/apps/v1/deployments"] = `[
	  {"metadata":{"name":"api","namespace":"default"},
	   "spec":{"template":{"metadata":{"labels":{"app":"api"}},"spec":{"containers":[{"image":"api:1","env":[
	     {"name":"DB_URL","value":"postgres://app:PLANTED-PASSWORD@Orders.abc.r.rds.amazonaws.com:5432/shop"},
	     {"name":"CARTS_TABLE","value":"acme-carts"},
	     {"name":"TABLE_SECRET","value":"PLANTED-SECRET"},
	     {"name":"TABLEAU_PWD","value":"Summer2026"},{"name":"STABLE_PIN","value":"1234"},{"name":"PORTABLE_MODE","value":"fast"},
	     {"name":"TABLE_PASS","value":"hunter2"},{"name":"TABLE_USER","value":"bob"},{"name":"TABLE_PWD","value":"Winter2026"},
	     {"name":"TABLE_SALT","value":"pepper"},{"name":"TABLE_DSN","value":"dsn-value"},
	     {"name":"TABLE_HEADER","value":"not a table name"},
	     {"name":"PARTNER","value":"https://api.partner.example.com/v1"},
	     {"name":"MODE","value":"PLANTED-MODE"}]}]}}}},
	  {"metadata":{"name":"plain","namespace":"default"},
	   "spec":{"template":{"metadata":{"labels":{"app":"plain"}},"spec":{"containers":[{"image":"plain:1"}]}}}}]`
	srv, _ := apiServer(t, items, 0)
	// No endpoint is known: the cluster is scanned without its AWS account.
	res := Collect(context.Background(), client(t, srv), target(), Options{Now: opts().Now})

	var api, plain facts.Fact
	for _, f := range res.Facts {
		if extra := facts.Undeclared(f); len(extra) > 0 {
			t.Errorf("%s sets values its kind does not declare: %v", f.Kind, extra)
		}
		switch f.Name {
		case "api":
			api = f
		case "plain":
			plain = f
		}
	}
	if got, want := api.Attributes["endpoint_refs"], []string{facts.RefHash("orders.abc.r.rds.amazonaws.com")}; !reflect.DeepEqual(got, want) {
		t.Errorf("endpoint_refs = %v, want the fingerprint of the database's address only", got)
	}
	if got, want := api.Attributes["table_refs"], []string{facts.RefHash("acme-carts")}; !reflect.DeepEqual(got, want) {
		t.Errorf("table_refs = %v, want the fingerprint of the table's name only", got)
	}
	for _, key := range []string{"endpoint_refs", "table_refs"} {
		if _, ok := plain.Attributes[key]; ok {
			t.Errorf("a workload that names nothing has %s", key)
		}
	}
	// A fingerprint of a short value can be found by trying: none is made
	// of a value that is not a table's name by the name of its variable.
	for _, value := range []string{"PLANTED-SECRET", "Summer2026", "1234", "fast", "hunter2", "bob", "Winter2026", "pepper", "dsn-value"} {
		for _, ref := range api.Attributes["table_refs"].([]string) {
			if ref == facts.RefHash(value) {
				t.Errorf("a fingerprint of %q was kept", value)
			}
		}
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"PLANTED", "rds.amazonaws.com", "acme-carts", "partner.example.com", "postgres"} {
		if strings.Contains(strings.ToLower(string(raw)), strings.ToLower(text)) {
			t.Errorf("the result holds %q: a value of an environment variable was kept", text)
		}
	}
}
