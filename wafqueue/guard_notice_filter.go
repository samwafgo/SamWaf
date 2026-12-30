package wafqueue

import "SamWaf/global"

func shouldPushGuardBell(ruleOrReason string) bool {
	return global.ShouldPushWSGuardBell(ruleOrReason)
}
