package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"

	"github.com/certimate-go/certimate/pkg/core"
	"github.com/certimate-go/certimate/pkg/core/accesschecker"
)

func probeAccess(ctx context.Context, access accessConfig) *core.AccessCheckResult {
	base, err := url.Parse(string(access.BaseUrl))
	if err != nil || base.Host == "" || base.User != nil || (base.Scheme != "http" && base.Scheme != "https") {
		return accesschecker.Inconclusive(core.ErrAccessCheckConfigInvalid.Error(), core.AccessCheckItemStatusSkipped, nil)
	}
	endpoint := base.JoinPath("")
	endpoint.RawQuery = ""
	digest := hmac.New(sha256.New, []byte(access.ApiSecret))
	digest.Write([]byte(string(access.ApiKey) + "&" + string(access.ApiSecret)))
	payload, err := json.Marshal(map[string]any{"id": 1, "method": "listZones", "params": []string{string(access.ApiKey), hex.EncodeToString(digest.Sum(nil)), "forward"}})
	if err != nil {
		return accesschecker.Inconclusive(core.ErrAccessCheckConfigInvalid.Error(), core.AccessCheckItemStatusSkipped, nil)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(payload))
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := accesschecker.HTTPClient()
	response, err := client.Do(req)
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	defer response.Body.Close()
	if response.StatusCode/100 != 2 {
		return accesschecker.CredentialVerdict(response.StatusCode, "", nil)
	}
	var body struct {
		Value []json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&body); err != nil || !(body.Value != nil) {
		return accesschecker.Inconclusive(core.AccessCheckReasonRemoteError, core.AccessCheckItemStatusPassed, nil)
	}
	return accesschecker.Passed(nil)
}
