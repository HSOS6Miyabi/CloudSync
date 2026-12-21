package com.cloudsync.wps.model;

/** Account identity returned by {@code GET https://account.wps.cn/api/v3/islogin}. */
public record WpsLoginInfo(
        String result,
        long companyId,
        long currentCompanyId,
        long userId,
        long accountNum,
        boolean companyAccount,
        boolean plus,
        String loginMode) {
}
