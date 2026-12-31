package server

import (
	"github.com/Coeternal-LLC/director-office/go/internal/config"
	"github.com/Coeternal-LLC/director-office/go/internal/model"
	"github.com/Coeternal-LLC/director-office/go/internal/office"
	"github.com/Coeternal-LLC/director-office/go/internal/routing"
)

// configuredDirector is only for the Director. Manager and Auditor clients
// retain their own endpoints and credentials.
func configuredDirector(cfg config.Config, env func(string) string) (office.Model, error) {
	params := map[string]any{
		"reasoning_effort": cfg.ReasoningEffort,
		"max_tokens":       float64(cfg.MaxTokens),
		"temperature":      cfg.Temperature,
		"seed":             float64(cfg.Seed),
	}
	if cfg.ModelProvider != nil {
		params["provider"] = cfg.ModelProvider
	}
	return routing.Director(model.Endpoint{
		BaseURL: cfg.ModelBaseURL, APIKey: cfg.ModelAPIKey, Model: cfg.ModelName,
		Params: params, Timeout: cfg.ModelTimeout,
	}, cfg.CharterPath, env)
}
