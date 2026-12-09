package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	upstream "github.com/go-acme/lego/v5/providers/dns/namesurfer"
)

const (
	providerType = "namesurfer-dns"
	accessType   = "namesurfer-dns"
)

type accessConfig struct {
	BaseUrl   setting `json:"baseUrl"`
	ApiKey    setting `json:"apiKey"`
	ApiSecret setting `json:"apiSecret"`
}

func (c accessConfig) validate() error {
	if c.BaseUrl == "" {
		return fmt.Errorf("DNS access config requires %s", "baseUrl")
	}
	if c.ApiKey == "" {
		return fmt.Errorf("DNS access config requires %s", "apiKey")
	}
	if c.ApiSecret == "" {
		return fmt.Errorf("DNS access config requires %s", "apiSecret")
	}
	return nil
}

type providerConfig struct {
	dnsSettings
	View               setting `json:"view"`
	HttpTimeout        setting `json:"httpTimeout"`
	InsecureSkipVerify setting `json:"insecureSkipVerify"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	values := map[string]string{
		"NAMESURFER_BASE_URL":             string(access.BaseUrl),
		"NAMESURFER_API_KEY":              string(access.ApiKey),
		"NAMESURFER_API_SECRET":           string(access.ApiSecret),
		"NAMESURFER_VIEW":                 string(opts.View),
		"NAMESURFER_HTTP_TIMEOUT":         string(opts.HttpTimeout),
		"NAMESURFER_INSECURE_SKIP_VERIFY": string(opts.InsecureSkipVerify),
	}
	if opts.TTL > 0 {
		values["NAMESURFER_TTL"] = strconv.Itoa(opts.TTL)
	}
	restore, err := withEnvironment(values)
	if err != nil {
		return nil, err
	}
	defer restore()
	return upstream.NewDNSProvider()
}

func (*server) RuntimeConfig(context.Context) (json.RawMessage, error) {
	defaults := upstream.NewDefaultConfig()
	return json.Marshal(map[string]any{
		"propagation_timeout_seconds":          defaults.PropagationTimeout / time.Second,
		"propagation_polling_interval_seconds": defaults.PollingInterval / time.Second,
		"sequential":                           false,
		"sequence_interval_seconds":            0,
	})
}
