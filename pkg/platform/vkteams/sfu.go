package vkteams

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"

	"github.com/theairblow/turnable/pkg/platform/okcalls"
	"github.com/theairblow/turnable/pkg/platform/sfu"
)

// vkteamsClientType is what the calls SDK reports when the backend does not name a client type
const vkteamsClientType = "PORTAL"

// backend lets the sfu layer start and join VK Teams guest calls
type backend struct {
	h         *Handler
	bandwidth float64 // outbound rate of every room in bytes/sec
}

// backend returns the call backend of the handler
func (H *Handler) backend() sfu.Backend {
	return &backend{h: H, bandwidth: float64(H.section.Bandwidth) * 1024}
}

// Create starts a new guest call and joins it
func (b *backend) Create(ctx context.Context) (sfu.Room, error) {
	var room sfu.Room
	err := b.h.withSession(ctx, func(callToken, sessionKey string) error {
		r, err := startConversation(ctx, callToken, sessionKey)
		if err != nil {
			return err
		}
		room, err = b.connect(ctx, okcalls.ParseConversation(anyMap(r)))
		return err
	})
	return room, err
}

// Join joins an existing call by its link
func (b *backend) Join(ctx context.Context, link string) (sfu.Room, error) {
	var room sfu.Room
	err := b.h.withSession(ctx, func(callToken, sessionKey string) error {
		fields := okcalls.JoinFields(callsAppKey, sessionKey, link, strconv.Itoa(protocolVersion), "anonymToken", callToken)
		form := url.Values{}
		for i := 0; i+1 < len(fields); i += 2 {
			form.Set(fields[i], fields[i+1])
		}
		r, err := formPost(ctx, "join", callsEndpoint, form)
		if err != nil {
			return err
		}
		conv := okcalls.ParseConversation(anyMap(r))
		conv.Link = okcalls.LinkID(link)
		room, err = b.connect(ctx, conv)
		return err
	})
	return room, err
}

// connect brings the media path of a call up
func (b *backend) connect(ctx context.Context, conv okcalls.Conversation) (sfu.Room, error) {
	clientType := conv.ClientType
	if clientType == "" {
		clientType = vkteamsClientType
	}
	return okcalls.Connect(ctx, okcalls.Params{
		Endpoint:   conv.Endpoint,
		Link:       conv.Link,
		Version:    protocolVersion,
		ClientType: clientType,
		Origin:     "https://myteam.mail.ru",
		UserAgent:  userAgent,
		Bandwidth:  b.bandwidth,
		Log:        b.h.logger(),
	})
}

// anyMap converts a raw JSON object into the generic form the call parsers read
func anyMap(raw map[string]json.RawMessage) map[string]any {
	data, _ := json.Marshal(raw)
	var out map[string]any
	_ = json.Unmarshal(data, &out)
	return out
}
