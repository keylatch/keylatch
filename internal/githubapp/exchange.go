package githubapp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

type app struct {
	id   int64
	slug string
	key  []byte
}

// secretText reads a JSON string into bytes that can be wiped, which a string
// cannot. Only the escapes a PEM block uses are understood.
type secretText []byte

func (s *secretText) UnmarshalJSON(data []byte) error {
	if len(data) < 2 || data[0] != '"' || data[len(data)-1] != '"' {
		return errors.New("not a string")
	}
	in := data[1 : len(data)-1]
	out := make([]byte, 0, len(in))
	for i := 0; i < len(in); i++ {
		c := in[i]
		if c != '\\' {
			out = append(out, c)
			continue
		}
		i++
		if i == len(in) {
			clear(out)
			return errors.New("bad escape")
		}
		switch in[i] {
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case '\\', '/', '"':
			out = append(out, in[i])
		default:
			clear(out)
			return errors.New("bad escape")
		}
	}
	*s = out
	return nil
}

// convert trades the code from GitHub for the new App. The reply also holds a
// client secret and a webhook secret; neither is read, and the whole reply is
// wiped before this returns.
func (a API) convert(ctx context.Context, code string) (*app, error) {
	status, body, err := a.do(ctx, http.MethodPost, "/app-manifests/"+code+"/conversions", "")
	defer clear(body)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrExchange
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return nil, ErrExchange
	}
	var reply struct {
		ID   int64      `json:"id"`
		Slug string     `json:"slug"`
		PEM  secretText `json:"pem"`
	}
	if err := json.Unmarshal(body, &reply); err != nil || reply.ID <= 0 || !slugRE.MatchString(reply.Slug) || len(reply.PEM) == 0 {
		clear(reply.PEM)
		return nil, ErrExchange
	}
	return &app{id: reply.ID, slug: reply.Slug, key: reply.PEM}, nil
}
