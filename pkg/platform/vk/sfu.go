package vk

import (
	"context"
	"fmt"

	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/platform/okcalls"
	"github.com/theairblow/turnable/pkg/platform/sfu"
)

// vkProtocolVersion is the calls protocol version of VK's web client
const vkProtocolVersion = 5

// backend lets the sfu layer start and join VK calls
type backend struct {
	h         *Handler
	bandwidth float64 // outbound rate of every room in bytes/sec
}

// backend returns the call backend of the handler for a section
func (V *Handler) backend(section Section) sfu.Backend {
	return &backend{h: V, bandwidth: float64(section.Bandwidth) * 1024}
}

// Create starts a new call and joins it
func (b *backend) Create(ctx context.Context) (sfu.Room, error) {
	var room sfu.Room
	err := b.h.eachAccount(ctx, int(b.h.accounts.Add(1)-1), func(ctx context.Context, acct Account) error {
		sessionKey, err := b.h.callSession(ctx, acct)
		if err != nil {
			return err
		}
		info, err := b.h.startConversation(ctx, sessionKey)
		if err != nil {
			return fmt.Errorf("vk: start conversation: %w", classifyAccountError(err))
		}
		room, err = b.connect(ctx, okcalls.Conversation{Link: info.CallID, Endpoint: info.Endpoint})
		return err
	})
	return room, err
}

// Join joins an existing call by its link
func (b *backend) Join(ctx context.Context, link string) (sfu.Room, error) {
	var room sfu.Room
	err := b.h.eachAccount(ctx, int(b.h.accounts.Add(1)-1), func(ctx context.Context, acct Account) error {
		sessionKey, err := b.h.callSession(ctx, acct)
		if err != nil {
			return err
		}
		resp, err := b.h.postVKForm(ctx, vkCallsEndpoint, common.NewValues(
			okcalls.JoinFields(vkCallsAppKey, sessionKey, link, fmt.Sprint(vkProtocolVersion))...,
		), map[string]string{"Origin": "https://vk.ru", "Referer": "https://vk.ru/"})
		if err != nil {
			return err
		}
		if err := checkVKCallsError(resp); err != nil {
			return fmt.Errorf("vk: join call: %w", classifyAccountError(err))
		}
		conv := okcalls.ParseConversation(resp)
		conv.Link = okcalls.LinkID(link)
		room, err = b.connect(ctx, conv)
		return err
	})
	return room, err
}

// connect brings the media path of a call up
func (b *backend) connect(ctx context.Context, conv okcalls.Conversation) (sfu.Room, error) {
	return okcalls.Connect(ctx, okcalls.Params{
		Endpoint:   conv.Endpoint,
		Link:       conv.Link,
		Version:    vkProtocolVersion,
		ClientType: common.FirstNonEmpty(conv.ClientType, "VK"),
		Origin:     "https://vk.ru",
		UserAgent:  b.h.browserProfile().UserAgent,
		Bandwidth:  b.bandwidth,
		Log:        b.h.logger(),
	})
}
