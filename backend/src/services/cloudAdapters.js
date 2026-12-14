export const CLOUD_SAMPLES = {
  aws_cloudtrail: {
    eventID: 'ct-9f81a2b4-77c1',
    eventTime: '2026-12-11T19:20:00Z',
    eventSource: 'iam.amazonaws.com',
    eventName: 'CreateAccessKey',
    sourceIPAddress: '198.51.100.145',
    userIdentity: {
      type: 'IAMUser',
      userName: 'cloud.ops@securex.ai',
      arn: 'arn:aws:iam::123456789012:user/cloud.ops',
    },
    userAgent: 'aws-cli/2.15.0 Python/3.11 Linux/x86_64',
    errorCode: 'AccessDenied',
    requestParameters: { userName: 'prod-admin-root' },
  },
  azure_activity: {
    id: 'az-act-440219',
    eventTimestamp: '2026-12-11T19:21:00Z',
    operationName: { value: 'Microsoft.Authorization/roleAssignments/write' },
    caller: 'cloud.ops@securex.ai',
    httpRequest: {
      clientIpAddress: '91.92.240.118',
      method: 'PUT',
      uri: '/subscriptions/sub-01/providers/Microsoft.Authorization/roleAssignments',
    },
    resultType: 'Failure',
    level: 'Critical',
  },
  gcp_audit: {
    insertId: 'gcp-aud-88231',
    timestamp: '2026-12-11T19:22:00Z',
    protoPayload: {
      serviceName: 'storage.googleapis.com',
      methodName: 'storage.buckets.setIamPolicy',
      authenticationInfo: { principalEmail: 'analyst@securex.ai' },
      requestMetadata: {
        callerIp: '45.155.205.91',
        callerSuppliedUserAgent: 'google-cloud-sdk gcloud/470.0.0',
      },
      status: { code: 7, message: 'PERMISSION_DENIED' },
    },
  },
};

export function normalizeCloudEvent(provider, rawPayload) {
  if (!rawPayload || typeof rawPayload !== 'object') {
    throw new Error('Cloud event payload must be a JSON object');
  }

  if (provider === 'aws_cloudtrail') {
    const eventName = rawPayload.eventName;
    const sourceIp = rawPayload.sourceIPAddress;
    if (!eventName || !sourceIp) {
      throw new Error('AWS CloudTrail payload requires eventName and sourceIPAddress');
    }
    const isDenied = Boolean(rawPayload.errorCode);
    const isSensitiveIam = /CreateAccessKey|Attach|AssumeRole|PutUserPolicy|DeleteTrail/i.test(eventName);
    return {
      cloudProvider: 'aws_cloudtrail',
      eventType: isSensitiveIam ? 'SUSPICIOUS_ACCESS_PATTERN' : 'UNUSUAL_API_REQUEST',
      username: rawPayload.userIdentity?.userName || 'aws-iam-principal',
      sourceIp: String(sourceIp),
      timestamp: rawPayload.eventTime || new Date().toISOString(),
      scenario: `AWS CloudTrail: ${eventName}`,
      requestInfo: {
        provider: 'AWS CloudTrail',
        service: rawPayload.eventSource || 'aws',
        operation: eventName,
        userAgent: rawPayload.userAgent || 'aws-sdk',
        errorCode: rawPayload.errorCode || null,
      },
      failed_login_attempts: isDenied ? 6 : 0,
      login_frequency_per_min: isSensitiveIam ? 18 : 6,
      unique_ips_for_user: 2,
      ip_reputation_risk: isDenied ? 0.62 : 0.25,
      unusual_hour_or_geo_score: isSensitiveIam ? 0.78 : 0.25,
      endpoint_access_rate: isSensitiveIam ? 85 : 22,
      unique_endpoints_accessed: isSensitiveIam ? 22 : 6,
      suspicious_payload_score: isSensitiveIam && isDenied ? 0.65 : 0.15,
    };
  }

  if (provider === 'azure_activity') {
    const op = rawPayload.operationName?.value || rawPayload.operationName;
    const sourceIp = rawPayload.httpRequest?.clientIpAddress || rawPayload.callerIpAddress;
    if (!op || !sourceIp) {
      throw new Error('Azure Activity Log payload requires operationName and httpRequest.clientIpAddress');
    }
    const isFailure = /fail/i.test(String(rawPayload.resultType || ''));
    const isPrivilege = /roleAssignments|elevateAccess|policies/i.test(String(op));
    return {
      cloudProvider: 'azure_activity',
      eventType: isPrivilege ? 'SUSPICIOUS_ACCESS_PATTERN' : 'UNUSUAL_API_REQUEST',
      username: rawPayload.caller || 'azure-principal',
      sourceIp: String(sourceIp),
      timestamp: rawPayload.eventTimestamp || new Date().toISOString(),
      scenario: `Azure Activity: ${op}`,
      requestInfo: {
        provider: 'Microsoft Azure Activity Logs',
        operation: op,
        method: rawPayload.httpRequest?.method || 'POST',
        uri: rawPayload.httpRequest?.uri || '/',
        resultType: rawPayload.resultType || 'Success',
      },
      failed_login_attempts: isFailure ? 8 : 0,
      login_frequency_per_min: isPrivilege ? 20 : 5,
      unique_ips_for_user: 3,
      ip_reputation_risk: isFailure ? 0.72 : 0.28,
      unusual_hour_or_geo_score: isPrivilege ? 0.80 : 0.30,
      endpoint_access_rate: isPrivilege ? 95 : 24,
      unique_endpoints_accessed: isPrivilege ? 24 : 5,
      suspicious_payload_score: isPrivilege ? 0.58 : 0.10,
    };
  }

  if (provider === 'gcp_audit') {
    const proto = rawPayload.protoPayload || {};
    const methodName = proto.methodName;
    const sourceIp = proto.requestMetadata?.callerIp;
    if (!methodName || !sourceIp) {
      throw new Error('GCP Audit Log payload requires protoPayload.methodName and requestMetadata.callerIp');
    }
    const denied = Boolean(proto.status?.code && proto.status.code !== 0);
    const sensitive = /setIamPolicy|CreateServiceAccountKey|DeleteSink/i.test(methodName);
    return {
      cloudProvider: 'gcp_audit',
      eventType: sensitive ? 'SUSPICIOUS_ACCESS_PATTERN' : 'UNUSUAL_API_REQUEST',
      username: proto.authenticationInfo?.principalEmail || 'gcp-service-account',
      sourceIp: String(sourceIp),
      timestamp: rawPayload.timestamp || new Date().toISOString(),
      scenario: `GCP Audit: ${methodName}`,
      requestInfo: {
        provider: 'Google Cloud Audit Logs',
        service: proto.serviceName || 'gcp',
        methodName,
        userAgent: proto.requestMetadata?.callerSuppliedUserAgent || 'gcloud',
        status: proto.status?.message || 'OK',
      },
      failed_login_attempts: denied ? 5 : 0,
      login_frequency_per_min: sensitive ? 16 : 4,
      unique_ips_for_user: 2,
      ip_reputation_risk: denied ? 0.64 : 0.22,
      unusual_hour_or_geo_score: sensitive ? 0.74 : 0.22,
      endpoint_access_rate: sensitive ? 82 : 20,
      unique_endpoints_accessed: sensitive ? 19 : 5,
      suspicious_payload_score: sensitive && denied ? 0.62 : 0.12,
    };
  }

  throw new Error(`Unsupported cloud integration provider: ${provider}`);
}
