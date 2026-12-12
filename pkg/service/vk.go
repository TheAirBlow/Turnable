package service

import (
	"github.com/theairblow/turnable/pkg/platform/vk"
	pb "github.com/theairblow/turnable/pkg/service/proto"
)

// vkAccountInfo converts a stored account, leaving the cookie out
func vkAccountInfo(acct vk.Account) *pb.VkAccountInfo {
	return &pb.VkAccountInfo{
		Id:          acct.ID,
		Name:        acct.Name,
		AddedAt:     acct.AddedAt,
		LastRefresh: acct.LastRefresh,
		Bad:         acct.Bad,
	}
}

// vkAccountInfos lists the stored accounts in the order they are tried, with an error text when they cannot be read
func vkAccountInfos() ([]*pb.VkAccountInfo, string) {
	accounts, err := vk.ListAccounts()
	if err != nil {
		return nil, err.Error()
	}

	out := make([]*pb.VkAccountInfo, len(accounts))
	for i, acct := range accounts {
		out[i] = vkAccountInfo(acct)
	}
	return out, ""
}

// vkEventTypes maps account changes to their protobuf event types
var vkEventTypes = map[vk.AccountEventKind]pb.VkAccountEventType{
	vk.AccountAdded:     pb.VkAccountEventType_VK_ACCOUNT_EVENT_TYPE_ADDED,
	vk.AccountMarkedBad: pb.VkAccountEventType_VK_ACCOUNT_EVENT_TYPE_MARKED_BAD,
	vk.AccountRestored:  pb.VkAccountEventType_VK_ACCOUNT_EVENT_TYPE_RESTORED,
	vk.AccountDeleted:   pb.VkAccountEventType_VK_ACCOUNT_EVENT_TYPE_DELETED,
	vk.AccountReordered: pb.VkAccountEventType_VK_ACCOUNT_EVENT_TYPE_REORDERED,
}

// queueVkAccountEvent hands a change to the VK accounts to the forwarder without ever blocking the VK code that caused it
func (s *Server) queueVkAccountEvent(ev vk.AccountEvent) {
	select {
	case s.vkEvents <- ev:
	default:
		s.log.Warn("vk account event dropped, the queue is full", "account", ev.Account.ID)
	}
}

// forwardVkAccountEvents broadcasts changes to the VK accounts to every connected service client until the service stops
func (s *Server) forwardVkAccountEvents(stop <-chan struct{}) {
	defer s.bgWG.Done()

	for {
		select {
		case <-stop:
			return
		case ev := <-s.vkEvents:
			event := &pb.VkAccountEvent{EventType: vkEventTypes[ev.Kind]}
			if ev.Kind != vk.AccountReordered {
				event.Account = vkAccountInfo(ev.Account)
				s.log.Info("vk account changed", "event", event.EventType.String(), "account", ev.Account.ID, "reason", ev.Account.Bad)
			}

			s.broadcast(&pb.Response{Payload: &pb.Response_VkAccountEvent{VkAccountEvent: event}})
		}
	}
}
