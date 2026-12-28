package modelgateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode"
)

const chatGPTCatalog = "https://api.openai.com/v1/models"

type Model struct {
	Slug        string `json:"slug"`
	DisplayName string `json:"display_name"`
}

// ChatGPTModels is an explicit host operation before task creation. A task
// never queries the catalog and cannot select a different model on failure.
func ChatGPTModels(ctx context.Context, source func(context.Context) (string, error)) ([]Model, error) {
	client := providerClient()
	return chatGPTModels(ctx, &client, source)
}

func chatGPTModels(ctx context.Context, client *http.Client, source func(context.Context) (string, error)) ([]Model, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, chatGPTCatalog, nil)
	if err != nil || ctx.Err() != nil || source == nil {
		return nil, errors.New("invalid model catalog request")
	}
	token, err := source(ctx)
	if err != nil || !validCredential(token) {
		return nil, errors.New("ChatGPT credentials unavailable")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("ChatGPT model catalog unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("ChatGPT model catalog request denied")
	}
	var catalog struct {
		Models []struct {
			Model
			Visibility string `json:"visibility"`
		} `json:"models"`
	}
	const limit = 4 << 20
	media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if media != "application/json" || err != nil || len(data) > limit ||
		json.Unmarshal(data, &catalog) != nil || catalog.Models == nil {
		return nil, errors.New("invalid ChatGPT model catalog")
	}
	visible := make([]Model, 0, len(catalog.Models))
	for _, item := range catalog.Models {
		if item.Visibility != "list" {
			continue
		}
		if !safeModel.MatchString(item.Slug) || item.DisplayName == "" || len(item.DisplayName) > 256 ||
			strings.IndexFunc(item.DisplayName, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			return nil, errors.New("invalid ChatGPT model entry")
		}
		visible = append(visible, item.Model)
	}
	return visible, nil
}
