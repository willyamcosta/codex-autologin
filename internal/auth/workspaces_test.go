package auth

import (
	"context"
	"net/http"
	"testing"
)

func TestListChatGPTWorkspacesReturnsOrderedAccessiblePlans(t *testing.T) {
	client := testAuthClient([]fakeExchange{
		{method: http.MethodGet, path: "/api/auth/session", status: http.StatusOK,
			response: `{"user":{"email":"user@example.test"},"accessToken":"access"}`},
		{method: http.MethodGet, path: "/backend-api/accounts/check/v4-2023-04-27", status: http.StatusOK,
			response: `{"account_ordering":["team","personal","inactive"],"accounts":{"team":{"can_access_with_session":true,"account":{"account_id":"team","structure":"workspace","name":"Example Team","plan_type":"team"}},"personal":{"can_access_with_session":true,"account":{"account_id":"personal","structure":"personal","plan_type":"plus"}},"inactive":{"can_access_with_session":false,"account":{"account_id":"inactive","plan_type":"team"}}}}`},
	})
	workspaces, err := client.ListChatGPTWorkspaces(context.Background(), "session=test", "user@example.test")
	if err != nil || len(workspaces) != 2 {
		t.Fatalf("workspaces = %+v, err = %v", workspaces, err)
	}
	if workspaces[0].ID != "team" || workspaces[0].PlanType != "team" ||
		workspaces[1].ID != "personal" || workspaces[1].PlanType != "plus" {
		t.Fatalf("workspaces = %+v", workspaces)
	}
}

func TestWorkspacesForAccountSelectsMatchingSession(t *testing.T) {
	client := testAuthClient([]fakeExchange{{
		method: http.MethodPost, path: "/api/accounts/session/select", status: http.StatusOK,
		response: `{"oai-client-auth-session":{"workspaces":[{"id":"selected","kind":"team","name":"Target"}]}}`,
	}})
	flow, err := client.newFlow()
	if err != nil {
		t.Fatal(err)
	}
	wrong := "Wrong"
	data := clientAuthSessionData{
		UnifiedSessions: []unifiedSessionEntry{
			{ID: "us_other", Username: username{Value: "other@example.test"}},
			{ID: "us_target", Username: username{Value: "target@example.test"}},
		},
		Workspaces: []workspaceEntry{{ID: "wrong", Kind: "team", Name: &wrong}},
	}
	workspaces, err := flow.workspacesForAccount(context.Background(), data, "target@example.test")
	if err != nil || len(workspaces) != 1 || workspaces[0].ID != "selected" {
		t.Fatalf("workspaces = %+v, err = %v", workspaces, err)
	}
}

func TestWorkspacesForAccountRejectsMissingSession(t *testing.T) {
	client := testAuthClient(nil)
	flow, err := client.newFlow()
	if err != nil {
		t.Fatal(err)
	}
	data := clientAuthSessionData{UnifiedSessions: []unifiedSessionEntry{
		{ID: "us_other", Username: username{Value: "other@example.test"}},
	}}
	if _, err := flow.workspacesForAccount(context.Background(), data, "target@example.test"); err == nil {
		t.Fatal("accepted workspaces from another account")
	}
}
