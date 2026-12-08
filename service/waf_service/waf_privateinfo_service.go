package waf_service

import (
	"SamWaf/common/uuid"
	"SamWaf/customtype"
	"SamWaf/global"
	"SamWaf/model"
	"SamWaf/model/baseorm"
	"SamWaf/model/request"
	"errors"
	"gorm.io/gorm"
	"time"
)

type WafPrivateInfoService struct{}

var WafPrivateInfoServiceApp = new(WafPrivateInfoService)

func (receiver *WafPrivateInfoService) AddApi(req request.WafPrivateInfoAddReq) error {
	var bean = &model.PrivateInfo{
		BaseOrm: baseorm.BaseOrm{
			Id:          uuid.GenUUID(),
			USER_CODE:   global.GWAF_USER_CODE,
			Tenant_ID:   global.GWAF_TENANT_ID,
			CREATE_TIME: customtype.JsonTime(time.Now()),
			UPDATE_TIME: customtype.JsonTime(time.Now()),
		},

		PrivateKey:              req.PrivateKey,
		PrivateValue:            req.PrivateValue,
		PrivateGroupName:        req.PrivateGroupName,
		PrivateGroupBelongCloud: req.PrivateGroupBelongCloud,
		Remarks:                 req.Remarks,
	}
	global.GWAF_LOCAL_DB.Create(bean)
	return nil
}

func (receiver *WafPrivateInfoService) CheckIsExistApi(req request.WafPrivateInfoAddReq) int {
	var total int64 = 0
	/*where条件*/
	var whereField = ""
	var whereValues []interface{}
	//where字段
	whereField = ""

	if len(req.PrivateKey) > 0 {
		if len(whereField) > 0 {
			whereField = whereField + " and "
		}
		whereField = whereField + " private_key=? "
	}
	if len(req.PrivateGroupName) > 0 {
		if len(whereField) > 0 {
			whereField = whereField + " and "
		}
		whereField = whereField + " private_group_name=? "
	}
	if len(req.PrivateGroupBelongCloud) > 0 {
		if len(whereField) > 0 {
			whereField = whereField + " and "
		}
		whereField = whereField + " private_group_belong_cloud=? "
	}
	//where字段赋值

	if len(req.PrivateKey) > 0 {
		if len(whereField) > 0 {
			whereValues = append(whereValues, req.PrivateKey)
		}
	}
	if len(req.PrivateGroupName) > 0 {
		if len(whereField) > 0 {
			whereValues = append(whereValues, req.PrivateGroupName)
		}
	}
	if len(req.PrivateGroupBelongCloud) > 0 {
		if len(whereField) > 0 {
			whereValues = append(whereValues, req.PrivateGroupBelongCloud)
		}
	}

	global.GWAF_LOCAL_DB.Model(&model.PrivateInfo{}).Where(whereField, whereValues...).Count(&total)
	return int(total)
}

func (receiver *WafPrivateInfoService) ModifyWithOutValueApi(req request.WafPrivateInfoEditReq) error {
	return receiver.modifyPrivateInfo(req, false)
}

func (receiver *WafPrivateInfoService) ModifyApi(req request.WafPrivateInfoEditReq) error {
	return receiver.modifyPrivateInfo(req, true)
}

func (receiver *WafPrivateInfoService) modifyPrivateInfo(req request.WafPrivateInfoEditReq, updateValue bool) error {
	now := customtype.JsonTime(time.Now())

	if req.Id != "" {
		var existing model.PrivateInfo
		if err := global.GWAF_LOCAL_DB.Model(&model.PrivateInfo{}).
			Where("id = ? AND tenant_id = ? AND user_code = ?", req.Id, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).
			First(&existing).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return errors.New("未找到对应记录")
			}
			return err
		}

		var total int64
		if err := global.GWAF_LOCAL_DB.Model(&model.PrivateInfo{}).
			Where("private_key = ? AND private_group_name = ? AND private_group_belong_cloud = ? AND id <> ? AND tenant_id = ? AND user_code = ?",
				req.PrivateKey, req.PrivateGroupName, req.PrivateGroupBelongCloud, req.Id, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).
			Count(&total).Error; err != nil {
			return err
		}
		if total > 0 {
			return errors.New("当前记录已经存在")
		}

		beanMap := map[string]interface{}{
			"private_key":                req.PrivateKey,
			"private_group_name":         req.PrivateGroupName,
			"private_group_belong_cloud": req.PrivateGroupBelongCloud,
			"remarks":                    req.Remarks,
			"update_time":                now,
		}
		if updateValue {
			beanMap["private_value"] = req.PrivateValue
		}

		res := global.GWAF_LOCAL_DB.Model(&model.PrivateInfo{}).
			Where("id = ? AND tenant_id = ? AND user_code = ?", req.Id, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).
			Updates(beanMap)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return errors.New("未找到对应记录")
		}
		return nil
	}

	// 未传 Id 时（兼容历史 OpenAPI 调用方），仅按完整三元组定位且要求恰好匹配 1 行
	if req.PrivateKey == "" || req.PrivateGroupName == "" || req.PrivateGroupBelongCloud == "" {
		return errors.New("未指定记录id时，密钥键、分组名称与分组归属云均不能为空")
	}

	var total int64
	if err := global.GWAF_LOCAL_DB.Model(&model.PrivateInfo{}).
		Where("private_key = ? AND private_group_name = ? AND private_group_belong_cloud = ? AND tenant_id = ? AND user_code = ?",
			req.PrivateKey, req.PrivateGroupName, req.PrivateGroupBelongCloud, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).
		Count(&total).Error; err != nil {
		return err
	}
	if total == 0 {
		return errors.New("未找到对应记录")
	}
	if total > 1 {
		return errors.New("匹配到多条记录，请指定记录id进行编辑")
	}

	beanMap := map[string]interface{}{
		"remarks":     req.Remarks,
		"update_time": now,
	}
	if updateValue {
		beanMap["private_value"] = req.PrivateValue
	}

	res := global.GWAF_LOCAL_DB.Model(&model.PrivateInfo{}).
		Where("private_key = ? AND private_group_name = ? AND private_group_belong_cloud = ? AND tenant_id = ? AND user_code = ?",
			req.PrivateKey, req.PrivateGroupName, req.PrivateGroupBelongCloud, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).
		Updates(beanMap)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return errors.New("未找到对应记录")
	}
	return nil
}
func (receiver *WafPrivateInfoService) GetDetailApi(req request.WafPrivateInfoDetailReq) model.PrivateInfo {
	var bean model.PrivateInfo
	global.GWAF_LOCAL_DB.Where("id=?", req.Id).Find(&bean)
	return bean
}
func (receiver *WafPrivateInfoService) GetDetailByIdApi(id string) model.PrivateInfo {
	var bean model.PrivateInfo
	global.GWAF_LOCAL_DB.Where("id=?", id).Find(&bean)
	return bean
}
func (receiver *WafPrivateInfoService) GetListApi(req request.WafPrivateInfoSearchReq) ([]model.PrivateInfo, int64, error) {
	var list []model.PrivateInfo
	var total int64 = 0
	query := global.GWAF_LOCAL_DB.Model(&model.PrivateInfo{})
	if req.PrivateGroupBelongCloud != "" {
		query = query.Where("private_group_belong_cloud = ?", req.PrivateGroupBelongCloud)
	}
	if req.PrivateGroupName != "" {
		query = query.Where("private_group_name LIKE ?", "%"+req.PrivateGroupName+"%")
	}
	query.Count(&total)
	query.Limit(req.PageSize).Offset(req.PageSize * (req.PageIndex - 1)).Find(&list)

	return list, total, nil
}
func (receiver *WafPrivateInfoService) DelApi(req request.WafPrivateInfoDelReq) error {
	var bean model.PrivateInfo
	err := global.GWAF_LOCAL_DB.Where("id = ? AND tenant_id = ? AND user_code = ?", req.Id, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).First(&bean).Error
	if err != nil {
		return err
	}
	err = global.GWAF_LOCAL_DB.Where("id = ? AND tenant_id = ? AND user_code = ?", req.Id, global.GWAF_TENANT_ID, global.GWAF_USER_CODE).Delete(&model.PrivateInfo{}).Error
	return err
}

func (receiver *WafPrivateInfoService) GetDistinctPrivateKeysPureApi() ([]string, error) {
	var keys []string
	err := global.GWAF_LOCAL_DB.Model(&model.PrivateInfo{}).
		Distinct("private_key").
		Where("private_key <> ''").
		Pluck("private_key", &keys).Error
	return keys, err
}

func (receiver *WafPrivateInfoService) GetListPureApi() ([]model.PrivateInfo, int64, error) {
	var list []model.PrivateInfo
	var total int64 = 0
	global.GWAF_LOCAL_DB.Model(&model.PrivateInfo{}).Find(&list)
	global.GWAF_LOCAL_DB.Model(&model.PrivateInfo{}).Count(&total)

	return list, total, nil
}

// GetListByGroupAndBelongCloudPureApi 依据分组名称和所属云查询
func (receiver *WafPrivateInfoService) GetListByGroupAndBelongCloudPureApi(groupName string, belongCloud string) ([]model.PrivateInfo, int64, error) {
	var list []model.PrivateInfo
	var total int64 = 0
	global.GWAF_LOCAL_DB.Model(&model.PrivateInfo{}).Where("private_group_name = ? and private_group_belong_cloud=?", groupName, belongCloud).Find(&list)
	global.GWAF_LOCAL_DB.Model(&model.PrivateInfo{}).Where("private_group_name = ? and private_group_belong_cloud=?", groupName, belongCloud).Count(&total)

	return list, total, nil
}
