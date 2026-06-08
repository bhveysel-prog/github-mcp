package github

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/github/github-mcp-server/internal/toolsnaps"
	"github.com/github/github-mcp-server/pkg/translations"
	"github.com/google/go-github/v87/github"
	"github.com/google/jsonschema-go/jsonschema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sampleAdvisoryVulnerabilities() []any {
	return []any{
		map[string]any{
			"package": map[string]any{
				"ecosystem": "npm",
				"name":      "example-package",
			},
			"vulnerable_version_range": "< 2.0.0",
			"patched_versions":         "2.0.0",
		},
	}
}

func mockRepositorySecurityAdvisory() *github.SecurityAdvisory {
	return &github.SecurityAdvisory{
		GHSAID:      github.Ptr("GHSA-xxxx-xxxx-xxxx"),
		Summary:     github.Ptr("Stored XSS in Core"),
		Description: github.Ptr("A stored XSS vulnerability in Core."),
		Severity:    github.Ptr("high"),
		State:       github.Ptr("draft"),
	}
}

func Test_CreateRepositorySecurityAdvisory(t *testing.T) {
	toolDef := CreateRepositorySecurityAdvisory(translations.NullTranslationHelper)
	tool := toolDef.Tool
	require.NoError(t, toolsnaps.Test(tool.Name, tool))

	assert.Equal(t, "create_repository_security_advisory", tool.Name)
	assert.NotEmpty(t, tool.Description)
	assert.False(t, tool.Annotations.ReadOnlyHint)

	schema, ok := tool.InputSchema.(*jsonschema.Schema)
	require.True(t, ok, "InputSchema should be of type *jsonschema.Schema")
	assert.ElementsMatch(t, schema.Required, []string{"owner", "repo", "summary", "description", "vulnerabilities"})

	mockAdvisory := mockRepositorySecurityAdvisory()
	expectedRequestBody := map[string]any{
		"summary":     "Stored XSS in Core",
		"description": "A stored XSS vulnerability in Core.",
		"severity":    "high",
		"vulnerabilities": []any{
			map[string]any{
				"package": map[string]any{
					"ecosystem": "npm",
					"name":      "example-package",
				},
				"vulnerable_version_range": "< 2.0.0",
				"patched_versions":         "2.0.0",
			},
		},
	}

	tests := []struct {
		name             string
		mockedClient     *http.Client
		requestArgs      map[string]any
		expectError      bool
		expectedAdvisory *github.SecurityAdvisory
		expectedErrMsg   string
	}{
		{
			name: "successful advisory creation",
			mockedClient: MockHTTPClientWithHandlers(map[string]http.HandlerFunc{
				PostReposSecurityAdvisoriesByOwnerByRepo: expectRequestBody(t, expectedRequestBody).andThen(
					mockResponse(t, http.StatusCreated, mockAdvisory),
				),
			}),
			requestArgs: map[string]any{
				"owner":           "octo",
				"repo":            "hello-world",
				"summary":         "Stored XSS in Core",
				"description":     "A stored XSS vulnerability in Core.",
				"severity":        "high",
				"vulnerabilities": sampleAdvisoryVulnerabilities(),
			},
			expectError:      false,
			expectedAdvisory: mockAdvisory,
		},
		{
			name: "successful advisory creation with cvss only",
			mockedClient: MockHTTPClientWithHandlers(map[string]http.HandlerFunc{
				PostReposSecurityAdvisoriesByOwnerByRepo: expectRequestBody(t, map[string]any{
					"summary":            "Stored XSS in Core",
					"description":        "A stored XSS vulnerability in Core.",
					"cvss_vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
					"vulnerabilities": []any{
						map[string]any{
							"package": map[string]any{
								"ecosystem": "npm",
								"name":      "example-package",
							},
							"vulnerable_version_range": "< 2.0.0",
							"patched_versions":         "2.0.0",
						},
					},
				}).andThen(mockResponse(t, http.StatusCreated, mockAdvisory)),
			}),
			requestArgs: map[string]any{
				"owner":            "octo",
				"repo":             "hello-world",
				"summary":          "Stored XSS in Core",
				"description":      "A stored XSS vulnerability in Core.",
				"cvssVectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
				"vulnerabilities":  sampleAdvisoryVulnerabilities(),
			},
			expectError:      false,
			expectedAdvisory: mockAdvisory,
		},
		{
			name: "missing required summary",
			mockedClient: MockHTTPClientWithHandlers(map[string]http.HandlerFunc{
				PostReposSecurityAdvisoriesByOwnerByRepo: mockResponse(t, http.StatusCreated, mockAdvisory),
			}),
			requestArgs: map[string]any{
				"owner":           "octo",
				"repo":            "hello-world",
				"description":     "A stored XSS vulnerability in Core.",
				"vulnerabilities": sampleAdvisoryVulnerabilities(),
			},
			expectError:    true,
			expectedErrMsg: "missing required parameter: summary",
		},
		{
			name: "missing severity and cvss",
			mockedClient: MockHTTPClientWithHandlers(map[string]http.HandlerFunc{
				PostReposSecurityAdvisoriesByOwnerByRepo: mockResponse(t, http.StatusCreated, mockAdvisory),
			}),
			requestArgs: map[string]any{
				"owner":           "octo",
				"repo":            "hello-world",
				"summary":         "Stored XSS in Core",
				"description":     "A stored XSS vulnerability in Core.",
				"vulnerabilities": sampleAdvisoryVulnerabilities(),
			},
			expectError:    true,
			expectedErrMsg: "exactly one of severity or cvssVectorString must be provided",
		},
		{
			name: "both severity and cvss set",
			mockedClient: MockHTTPClientWithHandlers(map[string]http.HandlerFunc{
				PostReposSecurityAdvisoriesByOwnerByRepo: mockResponse(t, http.StatusCreated, mockAdvisory),
			}),
			requestArgs: map[string]any{
				"owner":            "octo",
				"repo":             "hello-world",
				"summary":          "Stored XSS in Core",
				"description":      "A stored XSS vulnerability in Core.",
				"severity":         "high",
				"cvssVectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
				"vulnerabilities":  sampleAdvisoryVulnerabilities(),
			},
			expectError:    true,
			expectedErrMsg: "severity and cvssVectorString cannot both be set",
		},
		{
			name: "API error handling",
			mockedClient: MockHTTPClientWithHandlers(map[string]http.HandlerFunc{
				PostReposSecurityAdvisoriesByOwnerByRepo: func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte(`{"message": "Forbidden"}`))
				},
			}),
			requestArgs: map[string]any{
				"owner":           "octo",
				"repo":            "hello-world",
				"summary":         "Stored XSS in Core",
				"description":     "A stored XSS vulnerability in Core.",
				"severity":        "high",
				"vulnerabilities": sampleAdvisoryVulnerabilities(),
			},
			expectError:    true,
			expectedErrMsg: "failed to create repository security advisory",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := mustNewGHClient(t, tc.mockedClient)
			deps := BaseDeps{Client: client}
			handler := toolDef.Handler(deps)
			request := createMCPRequest(tc.requestArgs)

			result, err := handler(ContextWithDeps(context.Background(), deps), &request)

			if tc.expectedErrMsg != "" {
				if tc.expectError {
					if err != nil {
						assert.Contains(t, err.Error(), tc.expectedErrMsg)
						return
					}
					require.NotNil(t, result)
					assert.True(t, result.IsError)
					assert.Contains(t, getTextResult(t, result).Text, tc.expectedErrMsg)
					return
				}
			}

			require.NoError(t, err)
			textContent := getTextResult(t, result)

			var returnedAdvisory github.SecurityAdvisory
			err = json.Unmarshal([]byte(textContent.Text), &returnedAdvisory)
			require.NoError(t, err)
			assert.Equal(t, *tc.expectedAdvisory.GHSAID, *returnedAdvisory.GHSAID)
			assert.Equal(t, *tc.expectedAdvisory.Summary, *returnedAdvisory.Summary)
			assert.Equal(t, *tc.expectedAdvisory.Description, *returnedAdvisory.Description)
			assert.Equal(t, *tc.expectedAdvisory.Severity, *returnedAdvisory.Severity)
		})
	}
}

func Test_UpdateRepositorySecurityAdvisory(t *testing.T) {
	toolDef := UpdateRepositorySecurityAdvisory(translations.NullTranslationHelper)
	tool := toolDef.Tool
	require.NoError(t, toolsnaps.Test(tool.Name, tool))

	assert.Equal(t, "update_repository_security_advisory", tool.Name)
	assert.NotEmpty(t, tool.Description)
	assert.False(t, tool.Annotations.ReadOnlyHint)

	schema, ok := tool.InputSchema.(*jsonschema.Schema)
	require.True(t, ok, "InputSchema should be of type *jsonschema.Schema")
	assert.ElementsMatch(t, schema.Required, []string{"owner", "repo", "ghsaId"})

	mockAdvisory := mockRepositorySecurityAdvisory()
	mockAdvisory.State = github.Ptr("published")

	tests := []struct {
		name             string
		mockedClient     *http.Client
		requestArgs      map[string]any
		expectError      bool
		expectedAdvisory *github.SecurityAdvisory
		expectedErrMsg   string
	}{
		{
			name: "successful advisory update",
			mockedClient: MockHTTPClientWithHandlers(map[string]http.HandlerFunc{
				PatchReposSecurityAdvisoriesByOwnerByRepoByGhsaID: expect(t, expectations{
					path:        "/repos/octo/hello-world/security-advisories/GHSA-xxxx-xxxx-xxxx",
					requestBody: map[string]any{"state": "published", "severity": "high"},
				}).andThen(mockResponse(t, http.StatusOK, mockAdvisory)),
			}),
			requestArgs: map[string]any{
				"owner":    "octo",
				"repo":     "hello-world",
				"ghsaId":   "GHSA-xxxx-xxxx-xxxx",
				"state":    "published",
				"severity": "high",
			},
			expectError:      false,
			expectedAdvisory: mockAdvisory,
		},
		{
			name: "missing required ghsaId",
			mockedClient: MockHTTPClientWithHandlers(map[string]http.HandlerFunc{
				PatchReposSecurityAdvisoriesByOwnerByRepoByGhsaID: mockResponse(t, http.StatusOK, mockAdvisory),
			}),
			requestArgs: map[string]any{
				"owner": "octo",
				"repo":  "hello-world",
				"state": "published",
			},
			expectError:    true,
			expectedErrMsg: "missing required parameter: ghsaId",
		},
		{
			name: "no update fields provided",
			mockedClient: MockHTTPClientWithHandlers(map[string]http.HandlerFunc{
				PatchReposSecurityAdvisoriesByOwnerByRepoByGhsaID: mockResponse(t, http.StatusOK, mockAdvisory),
			}),
			requestArgs: map[string]any{
				"owner":  "octo",
				"repo":   "hello-world",
				"ghsaId": "GHSA-xxxx-xxxx-xxxx",
			},
			expectError:    true,
			expectedErrMsg: "at least one of summary, description, vulnerabilities, cveId, cweIds, severity, cvssVectorString, credits, or state must be provided for update",
		},
		{
			name: "both severity and cvss set on update",
			mockedClient: MockHTTPClientWithHandlers(map[string]http.HandlerFunc{
				PatchReposSecurityAdvisoriesByOwnerByRepoByGhsaID: mockResponse(t, http.StatusOK, mockAdvisory),
			}),
			requestArgs: map[string]any{
				"owner":            "octo",
				"repo":             "hello-world",
				"ghsaId":           "GHSA-xxxx-xxxx-xxxx",
				"severity":         "high",
				"cvssVectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			},
			expectError:    true,
			expectedErrMsg: "severity and cvssVectorString cannot both be set",
		},
		{
			name: "API error handling",
			mockedClient: MockHTTPClientWithHandlers(map[string]http.HandlerFunc{
				PatchReposSecurityAdvisoriesByOwnerByRepoByGhsaID: func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusUnprocessableEntity)
					_, _ = w.Write([]byte(`{"message": "Validation Failed"}`))
				},
			}),
			requestArgs: map[string]any{
				"owner":  "octo",
				"repo":   "hello-world",
				"ghsaId": "GHSA-xxxx-xxxx-xxxx",
				"state":  "published",
			},
			expectError:    true,
			expectedErrMsg: "failed to update repository security advisory",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := mustNewGHClient(t, tc.mockedClient)
			deps := BaseDeps{Client: client}
			handler := toolDef.Handler(deps)
			request := createMCPRequest(tc.requestArgs)

			result, err := handler(ContextWithDeps(context.Background(), deps), &request)

			if tc.expectedErrMsg != "" {
				if tc.expectError {
					if err != nil {
						assert.Contains(t, err.Error(), tc.expectedErrMsg)
						return
					}
					require.NotNil(t, result)
					assert.True(t, result.IsError)
					assert.Contains(t, getTextResult(t, result).Text, tc.expectedErrMsg)
					return
				}
			}

			require.NoError(t, err)
			textContent := getTextResult(t, result)

			var returnedAdvisory github.SecurityAdvisory
			err = json.Unmarshal([]byte(textContent.Text), &returnedAdvisory)
			require.NoError(t, err)
			assert.Equal(t, *tc.expectedAdvisory.GHSAID, *returnedAdvisory.GHSAID)
			assert.Equal(t, *tc.expectedAdvisory.State, *returnedAdvisory.State)
		})
	}
}

func Test_RequestCVEForRepositorySecurityAdvisory(t *testing.T) {
	toolDef := RequestCVEForRepositorySecurityAdvisory(translations.NullTranslationHelper)
	tool := toolDef.Tool
	require.NoError(t, toolsnaps.Test(tool.Name, tool))

	assert.Equal(t, "request_cve_for_repository_security_advisory", tool.Name)
	assert.NotEmpty(t, tool.Description)
	assert.False(t, tool.Annotations.ReadOnlyHint)

	schema, ok := tool.InputSchema.(*jsonschema.Schema)
	require.True(t, ok, "InputSchema should be of type *jsonschema.Schema")
	assert.ElementsMatch(t, schema.Required, []string{"owner", "repo", "ghsaId"})

	tests := []struct {
		name           string
		mockedClient   *http.Client
		requestArgs    map[string]any
		expectError    bool
		expectedText   string
		expectedErrMsg string
	}{
		{
			name: "successful CVE request",
			mockedClient: MockHTTPClientWithHandlers(map[string]http.HandlerFunc{
				PostReposSecurityAdvisoriesCveByOwnerByRepoByGhsaID: mockResponse(t, http.StatusOK, nil),
			}),
			requestArgs: map[string]any{
				"owner":  "octo",
				"repo":   "hello-world",
				"ghsaId": "GHSA-xxxx-xxxx-xxxx",
			},
			expectError:  false,
			expectedText: "CVE request submitted successfully",
		},
		{
			name: "successful CVE request with accepted status",
			mockedClient: MockHTTPClientWithHandlers(map[string]http.HandlerFunc{
				PostReposSecurityAdvisoriesCveByOwnerByRepoByGhsaID: func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusAccepted)
				},
			}),
			requestArgs: map[string]any{
				"owner":  "octo",
				"repo":   "hello-world",
				"ghsaId": "GHSA-xxxx-xxxx-xxxx",
			},
			expectError:  false,
			expectedText: "CVE request submitted successfully",
		},
		{
			name: "missing required ghsaId",
			mockedClient: MockHTTPClientWithHandlers(map[string]http.HandlerFunc{
				PostReposSecurityAdvisoriesCveByOwnerByRepoByGhsaID: mockResponse(t, http.StatusOK, nil),
			}),
			requestArgs: map[string]any{
				"owner": "octo",
				"repo":  "hello-world",
			},
			expectError:    true,
			expectedErrMsg: "missing required parameter: ghsaId",
		},
		{
			name: "API error handling",
			mockedClient: MockHTTPClientWithHandlers(map[string]http.HandlerFunc{
				PostReposSecurityAdvisoriesCveByOwnerByRepoByGhsaID: func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte(`{"message": "Forbidden"}`))
				},
			}),
			requestArgs: map[string]any{
				"owner":  "octo",
				"repo":   "hello-world",
				"ghsaId": "GHSA-xxxx-xxxx-xxxx",
			},
			expectError:    true,
			expectedErrMsg: "failed to request CVE for repository security advisory",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := mustNewGHClient(t, tc.mockedClient)
			deps := BaseDeps{Client: client}
			handler := toolDef.Handler(deps)
			request := createMCPRequest(tc.requestArgs)

			result, err := handler(ContextWithDeps(context.Background(), deps), &request)

			if tc.expectedErrMsg != "" {
				if tc.expectError {
					if err != nil {
						assert.Contains(t, err.Error(), tc.expectedErrMsg)
						return
					}
					require.NotNil(t, result)
					assert.True(t, result.IsError)
					assert.Contains(t, getTextResult(t, result).Text, tc.expectedErrMsg)
					return
				}
			}

			require.NoError(t, err)
			textContent := getTextResult(t, result)
			assert.Equal(t, tc.expectedText, textContent.Text)
		})
	}
}

func Test_ParseAdvisoryVulnerabilities(t *testing.T) {
	t.Run("required missing parameter", func(t *testing.T) {
		_, err := parseAdvisoryVulnerabilities(map[string]any{}, "vulnerabilities", true)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "missing required parameter: vulnerabilities")
	})

	t.Run("invalid parameter type", func(t *testing.T) {
		_, err := parseAdvisoryVulnerabilities(map[string]any{
			"vulnerabilities": "not-an-array",
		}, "vulnerabilities", true)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid vulnerabilities")
	})

	t.Run("valid vulnerabilities", func(t *testing.T) {
		vulns, err := parseAdvisoryVulnerabilities(map[string]any{
			"vulnerabilities": sampleAdvisoryVulnerabilities(),
		}, "vulnerabilities", true)
		require.NoError(t, err)
		require.Len(t, vulns, 1)
		assert.Equal(t, "npm", vulns[0].Package.Ecosystem)
		require.NotNil(t, vulns[0].Package.Name)
		assert.Equal(t, "example-package", *vulns[0].Package.Name)
	})
}

func Test_validateSeverityOrCVSS(t *testing.T) {
	t.Run("create requires exactly one", func(t *testing.T) {
		assert.NoError(t, validateSeverityOrCVSS("high", "", true))
		assert.NoError(t, validateSeverityOrCVSS("", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", true))
		assert.Error(t, validateSeverityOrCVSS("", "", true))
		assert.Error(t, validateSeverityOrCVSS("high", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", true))
	})

	t.Run("update rejects both but allows neither", func(t *testing.T) {
		assert.NoError(t, validateSeverityOrCVSS("", "", false))
		assert.NoError(t, validateSeverityOrCVSS("high", "", false))
		assert.NoError(t, validateSeverityOrCVSS("", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", false))
		assert.Error(t, validateSeverityOrCVSS("high", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", false))
	})
}
