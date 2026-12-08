package request

import "SamWaf/model/common/request"

type WafPrivateInfoAddReq struct {
	PrivateKey              string `json:"private_key" form:"private_key"`
	PrivateValue            string `json:"private_value" form:"private_value"`
	PrivateGroupName        string `json:"private_group_name"`         //分组名称
	PrivateGroupBelongCloud string `json:"private_group_belong_cloud"` //分组归属云
	Remarks                 string `json:"remarks" form:"remarks"`
}
type WafPrivateInfoEditReq struct {
	Id                      string `json:"id" form:"id"`
	PrivateKey              string `json:"private_key" form:"private_key"`
	PrivateValue            string `json:"private_value" form:"private_value"`
	PrivateGroupName        string `json:"private_group_name"`         //分组名称
	PrivateGroupBelongCloud string `json:"private_group_belong_cloud"` //分组归属云
	Remarks                 string `json:"remarks" form:"remarks"`
}
type WafPrivateInfoDetailReq struct {
	Id string `json:"id"   form:"id"`
}
type WafPrivateInfoDelReq struct {
	Id string `json:"id"   form:"id"`
}
type WafPrivateInfoSearchReq struct {
	PrivateGroupName        string `json:"private_group_name" form:"private_group_name"`
	PrivateGroupBelongCloud string `json:"private_group_belong_cloud" form:"private_group_belong_cloud"`
	request.PageInfo
}
