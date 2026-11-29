package specgen

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

const (
	maxSpecBytes   = 20 << 20
	defaultTimeout = 60 * time.Second
)

// orDefaultClient returns client, or a client with the default timeout when nil.
func orDefaultClient(client *http.Client) *http.Client {
	if client == nil {
		return &http.Client{Timeout: defaultTimeout}
	}
	return client
}

// CachedFetcher serves specs from dir and downloads the ones it lacks. The
// client's transport decides proxy use; the default honors HTTPS_PROXY.
func CachedFetcher(dir string, client *http.Client) Fetcher {
	client = orDefaultClient(client)
	return func(ctx context.Context, key, specURL string) ([]byte, error) {
		file := filepath.Join(dir, url.PathEscape(key)+".json")
		if data, err := os.ReadFile(file); err == nil {
			return data, nil
		}
		data, err := download(ctx, client, specURL)
		if err != nil {
			return nil, err
		}
		tmp, err := os.CreateTemp(dir, ".spec-*")
		if err != nil {
			return nil, err
		}
		_, werr := tmp.Write(data)
		cerr := tmp.Close()
		if err := errors.Join(werr, cerr); err != nil {
			return nil, errors.Join(err, removeTemp(tmp.Name()))
		}
		if err := os.Rename(tmp.Name(), file); err != nil {
			return nil, errors.Join(err, removeTemp(tmp.Name()))
		}
		return data, nil
	}
}

func removeTemp(name string) error {
	if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func download(ctx context.Context, client *http.Client, specURL string) ([]byte, error) {
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, specURL, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			last = err
			continue
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxSpecBytes+1))
		resp.Body.Close()
		switch {
		case err != nil:
			last = err
		case resp.StatusCode != http.StatusOK:
			last = fmt.Errorf("GET %s: %s", specURL, resp.Status)
		case len(data) > maxSpecBytes:
			return nil, fmt.Errorf("GET %s: larger than %d bytes", specURL, maxSpecBytes)
		default:
			return data, nil
		}
	}
	return nil, last
}
