package mgmt

import "github.com/Easy5GCore/EasyCore-HA/ownerclaim"

func coreInfo() ownerclaim.CoreInfo {
	return ownerclaim.CoreInfo{InstanceID: "em-1", Name: "test-manager", Product: "easymanager", Version: "t"}
}

func ownerIn() ownerclaim.Owner {
	return ownerclaim.Owner{InstanceID: "em-1", Name: "test-manager", Product: "easymanager", Version: "t",
		Nodes: []ownerclaim.OwnerNode{{Name: "em", URL: "https://203.0.113.5:8443", Fingerprint: "00:11"}}, CallerAddresses: []string{"127.0.0.0/8"}}
}
