package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	upstream "github.com/go-acme/lego/v5/providers/dns/iijdpf"
)

const (
	providerType = "iijdpf-dns"
	accessType   = "iijdpf-dns"
)

type accessConfig struct {
	ApiToken       setting `json:"apiToken"`
	DpmServiceCode setting `json:"dpmServiceCode"`
}

func (c accessConfig) validate() error {
	if c.ApiToken == "" {
		return fmt.Errorf("DNS access config requires %s", "apiToken")
	}
	if c.DpmServiceCode == "" {
		return fmt.Errorf("DNS access config requires %s", "dpmServiceCode")
	}
	return nil
}

type providerConfig struct {
	dnsSettings
	ApiEndpoint setting `json:"apiEndpoint"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	values := map[string]string{
		"IIJ_DPF_API_TOKEN":        string(access.ApiToken),
		"IIJ_DPF_DPM_SERVICE_CODE": string(access.DpmServiceCode),
		"IIJ_DPF_API_ENDPOINT":     string(opts.ApiEndpoint),
	}
	if opts.TTL > 0 {
		values["IIJ_DPF_TTL"] = strconv.Itoa(opts.TTL)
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
