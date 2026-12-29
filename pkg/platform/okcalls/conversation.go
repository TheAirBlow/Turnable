// Package okcalls speaks the calls protocol of OK, shared by every platform built on its calls backend.
package okcalls

import (
	"strings"

	"github.com/theairblow/turnable/pkg/common"
)

// Capabilities is the feature flags string this client reports when it joins a call
const Capabilities = "6F7F"

// Conversation is a call as the calls backend describes it after it was started or joined
type Conversation struct {
	ID       string // Conversation ID
	Link     string // Join link ID, empty when the call has none
	Endpoint string // Signaling websocket URL, token included

	ClientType string // Client type the server expects in the signaling URL, empty when it did not say
}

// ParseConversation reads the response of vchat.startConversation or vchat.joinConversationByLink
func ParseConversation(raw map[string]any) Conversation {
	payload := raw
	if inner, ok := raw["response"].(map[string]any); ok {
		payload = inner
	}
	return Conversation{
		ID:       common.StringifyAny(payload["id"]),
		Link:     LinkID(common.FirstNonEmpty(common.StringifyAny(payload["join_link"]), common.StringifyAny(payload["joinLink"]))),
		Endpoint: common.StringifyAny(payload["endpoint"]),

		ClientType: common.StringifyAny(payload["client_type"]),
	}
}

// LinkID extracts the call ID from a join link, or returns it unchanged when it is one already
func LinkID(link string) string {
	link = strings.TrimSuffix(strings.TrimSpace(link), "/")
	if idx := strings.LastIndex(link, "join/"); idx >= 0 {
		return link[idx+len("join/"):]
	}
	return link
}

// JoinFields returns the form fields of vchat.joinConversationByLink as alternating keys and values
func JoinFields(appKey, sessionKey, link string, protocolVersion string, extra ...string) []string {
	return append([]string{
		"method", "vchat.joinConversationByLink",
		"format", "JSON",
		"application_key", appKey,
		"session_key", sessionKey,
		"joinLink", LinkID(link),
		"isVideo", "false",
		"protocolVersion", protocolVersion,
		"capabilities", Capabilities,
	}, extra...)
}
