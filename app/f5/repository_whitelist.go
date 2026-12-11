package f5

import (
	"ai-dekawaf/helper"
	"ai-dekawaf/httpclient"
	"ai-dekawaf/request"
	"ai-dekawaf/response"
	"context"
	"fmt"
	"net/url"
	"strings"
)

// asmEventFields are the only fields read from logged ASM requests. The full
// record holds the visitor's raw request, which must not be read or logged.
const asmEventFields = "id,clientIp,virtualServerName,requestDatetime,requestStatus"

// asmEventOrder sorts logged requests oldest first. F5 returns the newest first
// by default, so a poll cut short would skip the older requests for good.
const asmEventOrder = "requestDatetime asc"

// odataEscape encodes an OData query value; spaces must be %20, not "+".
func odataEscape(value string) string {
	return strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
}

// asmEventFilter builds the $filter of an ASM request query. Every condition
// was checked on BIG-IP 17.1. F5 ignores a filter on a field it does not know
// and returns every request, so only these known fields are used.
// requestDatetime has whole seconds, so "ge" keeps the requests logged in the
// same second as Since; reading one of them twice does no harm.
func asmEventFilter(query request.F5ASMEventQuery) string {
	filter := fmt.Sprintf("virtualServerName eq '%s'", query.VirtualServerName)
	if query.Since != "" {
		filter += fmt.Sprintf(" and requestDatetime ge '%s'", query.Since)
	}
	if query.ExcludeBlocked {
		filter += " and requestStatus ne 'blocked'"
	}
	return filter
}

func (r *repository) PatchVSSecurity(ctx context.Context, fullpath string, req request.F5PatchVSSecurity) (data response.F5VS, err error) {
	res, err := httpclient.Patch(ctx, f5URL(pathLTMVirtual, helper.FormatF5Path(fullpath)), jsonHeaders(), req)
	if err != nil {
		return data, err
	}
	err = decodeF5Response(res, "patch vs security", &data)
	if err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) ListASMEventRequests(ctx context.Context, query request.F5ASMEventQuery) (data response.F5ListASMEventRequests, err error) {
	if query.VirtualServerName == "" {
		return data, fmt.Errorf("list asm event requests: virtual server name is required")
	}
	rawQuery := fmt.Sprintf("$filter=%s&$select=%s&$orderby=%s&$top=%d&$skip=%d",
		odataEscape(asmEventFilter(query)), asmEventFields, odataEscape(asmEventOrder), query.Top, query.Skip)
	res, err := httpclient.Get(ctx, f5URL("%s?%s", pathASMEventRequests, rawQuery), jsonHeaders())
	if err != nil {
		return data, err
	}
	err = decodeF5Response(res, "list asm event requests", &data)
	if err != nil {
		return data, err
	}
	return data, nil
}

// GetASMEventRequest returns the logged request with the given ID. The support
// ID on the F5 blocking page is this ID.
func (r *repository) GetASMEventRequest(ctx context.Context, id string) (data response.F5ASMEventRequest, err error) {
	res, err := httpclient.Get(ctx, f5URL("%s/%s?$select=%s", pathASMEventRequests, url.PathEscape(id), asmEventFields), jsonHeaders())
	if err != nil {
		return data, err
	}
	err = decodeF5Response(res, "get asm event request", &data)
	if err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) CreateAddressList(ctx context.Context, req request.F5CreateAddressList) (data response.F5AddressList, err error) {
	res, err := httpclient.Post(ctx, f5URL(pathAddressList), jsonHeaders(), req)
	if err != nil {
		return data, err
	}
	err = decodeF5Response(res, "create address list", &data)
	if err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) UpdateAddressList(ctx context.Context, fullpath string, req request.F5UpdateAddressList) (data response.F5AddressList, err error) {
	res, err := httpclient.Patch(ctx, f5URL(pathAddressList+"/%s", helper.FormatF5Path(fullpath)), jsonHeaders(), req)
	if err != nil {
		return data, err
	}
	err = decodeF5Response(res, "update address list", &data)
	if err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) DeleteAddressList(ctx context.Context, fullpath string) (err error) {
	res, err := httpclient.Delete(ctx, f5URL(pathAddressList+"/%s", helper.FormatF5Path(fullpath)), jsonHeaders())
	if err != nil {
		return err
	}
	err = decodeF5Response(res, "delete address list", nil)
	if err != nil {
		return err
	}
	return nil
}

func (r *repository) CreateFirewallPolicy(ctx context.Context, req request.F5CreateFirewallPolicy) (data response.F5FirewallPolicy, err error) {
	res, err := httpclient.Post(ctx, f5URL(pathFirewallPolicy), jsonHeaders(), req)
	if err != nil {
		return data, err
	}
	err = decodeF5Response(res, "create firewall policy", &data)
	if err != nil {
		return data, err
	}
	return data, nil
}

func (r *repository) DeleteFirewallPolicy(ctx context.Context, fullpath string) (err error) {
	res, err := httpclient.Delete(ctx, f5URL(pathFirewallPolicy+"/%s", helper.FormatF5Path(fullpath)), jsonHeaders())
	if err != nil {
		return err
	}
	err = decodeF5Response(res, "delete firewall policy", nil)
	if err != nil {
		return err
	}
	return nil
}
