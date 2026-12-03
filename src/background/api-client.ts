import { redactString } from '../shared/redact.js';
import type { HttpClient } from '../shared/chrome-adapters.js';
import {
  buildServerQueryParams,
  FilterSyntaxError,
  type ServerQueryParams,
} from '../shared/filter-validator.js';
import {
  AttributeListResponseSchema,
  ErrorResponseSchema,
  EventsResponseSchema,
  GroupsListResponseSchema,
  IncidentIdSchema,
  IncidentSchema,
  IncidentUpdatePayloadSchema,
  isAllowedApiUrl,
  isLoopbackHostname,
  normalizeApiOrigin,
  OcmGroupSchema,
  parseIncidentV1Response,
  parseIncidentV2Response,
  TimelineResponseSchema,
  toChromeOriginPattern,
  UsersListResponseSchema,
} from '../shared/schemas.js';
import type {
  AttributeSpec,
  DiagnosticsResult,
  ErrorCategory,
  ErrorResponse,
  Event,
  ExtensionConfig,
  ExtensionSecrets,
  Incident,
  IncidentUpdatePayload,
  OcmGroup,
  OcmUserSummary,
  ProxyControlLevel,
  ProxyMode,
  TimelineEntry,
} from '../shared/types.js';

export const MAX_V2_PAGES = 10;
export const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;
export const MAX_RESPONSE_BYTES = 5 * 1024 * 1024;
export const V1_INCIDENT_CEILING = 500;
export const MISSING_API_BASE_URL_MESSAGE =
  'API Base URL is not configured. Set your API Base URL in Options -> Connection & Shift.';

export interface OcmApiErrorInit {
  readonly message: string;
  readonly category: ErrorCategory;
  readonly httpStatus: number | null;
  readonly endpoint: string;
  readonly errorResponse?: ErrorResponse | undefined;
  readonly errors?: readonly unknown[] | undefined;
  readonly isTimeout?: boolean | undefined;
  readonly cause?: unknown;
}

/**
 * Typed error thrown by the IBM On-Call Manager API client with exact error classification.
 */
export class OcmApiError extends Error {
  public readonly category: ErrorCategory;
  public readonly httpStatus: number | null;
  public readonly endpoint: string;
  public readonly errorResponse?: ErrorResponse;
  public readonly errors?: readonly unknown[];
  public readonly isTimeout: boolean;

  public constructor(init: OcmApiErrorInit) {
    super(init.message, init.cause !== undefined ? { cause: init.cause } : undefined);
    this.name = 'OcmApiError';
    this.category = init.category;
    this.httpStatus = init.httpStatus;
    this.endpoint = init.endpoint;
    this.isTimeout = init.isTimeout ?? false;
    if (init.errorResponse !== undefined) {
      this.errorResponse = init.errorResponse;
    }
    if (init.errors !== undefined) {
      this.errors = init.errors;
    }
  }
}

export interface ApiClientOptions {
  readonly timeoutMs?: number | undefined;
  readonly now?: (() => number) | undefined;
  readonly hasHostPermission?: ((originPattern: string) => Promise<boolean>) | undefined;
}

export type OcmApiClientOptions = ApiClientOptions;

export interface QueryValidators {
  readonly etag?: string | undefined;
  readonly lastModified?: string | undefined;
}

export interface QueryIncidentsOptions {
  readonly now?: Date | number | undefined;
  readonly lookbackHours?: number | undefined;
  readonly incidentAttributes?: readonly AttributeSpec[] | undefined;
  readonly eventAttributes?: readonly AttributeSpec[] | undefined;
  readonly enableAutoPushdown?: boolean | undefined;
  readonly pageSize?: number | undefined;
  readonly maxPages?: number | undefined;
  readonly signal?: AbortSignal | undefined;
  readonly allowAuthorizationOverride?: boolean | undefined;
  readonly validators?: QueryValidators | undefined;
}

export interface QueryIncidentsResult {
  readonly incidents: readonly Incident[];
  readonly endpointUsed: '/incidentquery/v2' | '/incidentquery/v1';
  readonly pagesFetched: number;
  readonly hasMore?: boolean | undefined;
  readonly hitV1LimitWarning: boolean;
  readonly truncatedByPageCap: boolean;
  readonly notModified: boolean;
  readonly etag?: string | undefined;
  readonly lastModified?: string | undefined;
  readonly totalIncidents?: number | undefined;
  readonly latencyMs: number;
}

export interface ConnectionDiagnosticsOutput {
  readonly diagnostics: DiagnosticsResult;
  readonly incidentAttributes?: readonly AttributeSpec[] | undefined;
  readonly eventAttributes?: readonly AttributeSpec[] | undefined;
}

export interface RequestHeaderOptions {
  readonly allowAuthorizationOverride?: boolean | undefined;
}

export interface OcmApiClient {
  queryIncidents(
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    options?: QueryIncidentsOptions,
  ): Promise<QueryIncidentsResult>;
  fetchIncidentAttributes(
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    signal?: AbortSignal,
    options?: RequestHeaderOptions,
  ): Promise<readonly AttributeSpec[]>;
  fetchEventAttributes(
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    signal?: AbortSignal,
    options?: RequestHeaderOptions,
  ): Promise<readonly AttributeSpec[]>;
  fetchIncidentById(
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    incidentId: string,
    signal?: AbortSignal,
    options?: RequestHeaderOptions,
  ): Promise<Incident>;
  fetchIncidentEvents(
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    incidentId: string,
    signal?: AbortSignal,
    options?: RequestHeaderOptions,
  ): Promise<readonly Event[]>;
  fetchIncidentTimeline(
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    incidentId: string,
    signal?: AbortSignal,
    options?: RequestHeaderOptions,
  ): Promise<readonly TimelineEntry[]>;
  fetchGroups(
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    signal?: AbortSignal,
    options?: RequestHeaderOptions,
  ): Promise<readonly OcmGroup[]>;
  fetchGroupByIdentifier(
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    query: string,
    byId: boolean,
    signal?: AbortSignal,
    options?: RequestHeaderOptions,
  ): Promise<OcmGroup | null>;
  updateIncident(
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    incidentId: string,
    payload: IncidentUpdatePayload,
    signal?: AbortSignal,
    options?: RequestHeaderOptions,
  ): Promise<Incident | null>;
  fetchUsers(
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    groupId?: boolean,
    signal?: AbortSignal,
    options?: RequestHeaderOptions,
  ): Promise<readonly OcmUserSummary[]>;
  testConnection(
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    options?: {
      readonly signal?: AbortSignal | undefined;
      readonly proxyControlStatus?: ProxyControlLevel | undefined;
      readonly allowAuthorizationOverride?: boolean | undefined;
    },
  ): Promise<ConnectionDiagnosticsOutput>;
}

/**
 * Encodes HTTP Basic Authentication header value using UTF-8 safe base64 encoding.
 */
export function encodeBasicAuthHeader(username: string, password: string): string {
  const bytes = new TextEncoder().encode(`${username}:${password}`);
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return `Basic ${btoa(binary)}`;
}

/**
 * Resolves the effective IBM OCM API base URL, honoring reverse-proxy custom base URLs when active.
 */
export function resolveEffectiveApiBaseUrl(config: ExtensionConfig): string {
  const raw =
    config.proxyConfig.mode === 'reverse' &&
    config.proxyConfig.customBaseUrl !== undefined &&
    config.proxyConfig.customBaseUrl.trim().length > 0
      ? config.proxyConfig.customBaseUrl
      : config.apiBaseUrl;
  return raw.trim().replace(/\/+$/, '');
}

/**
 * Builds request headers for IBM OCM requests. Custom reverse-proxy headers never overwrite the
 * IBM `Authorization` Basic auth header unless `allowAuthorizationOverride` is explicitly enabled.
 */
export function buildRequestHeaders(
  config: ExtensionConfig,
  secrets: ExtensionSecrets,
  options?: RequestHeaderOptions,
): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: 'application/json',
  };

  const allowAuthOverride = options?.allowAuthorizationOverride === true;
  let hasExplicitCustomAuth = false;

  if (config.proxyConfig.mode === 'reverse') {
    for (const [rawKey, rawValue] of Object.entries(secrets.reverseProxyHeaders)) {
      const key = rawKey.trim();
      if (key.length === 0) {
        continue;
      }
      if (key.toLowerCase() === 'authorization') {
        if (!allowAuthOverride) {
          continue;
        }
        hasExplicitCustomAuth = true;
      }
      headers[key] = rawValue;
    }
  }

  if (!hasExplicitCustomAuth) {
    headers['Authorization'] = encodeBasicAuthHeader(config.apiKeyName, secrets.apiKeyPassword);
  }

  return headers;
}

const HTTP_400_AUTH_PATTERN = /authoriz|authenticat|credential|api[\s_-]?key/i;

function toPlainRecord(value: unknown): Readonly<Record<string, unknown>> | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return undefined;
  }
  return value as Record<string, unknown>;
}

function extractNestedErrorText(rawError: unknown): string | undefined {
  if (typeof rawError === 'string') {
    const trimmed = rawError.trim();
    return trimmed.length > 0 ? trimmed.slice(0, 500) : undefined;
  }
  const obj = toPlainRecord(rawError);
  if (obj === undefined) {
    return undefined;
  }
  const candidates = [
    obj['message'],
    obj['error'],
    obj['detail'],
    obj['description'],
    obj['reason'],
  ];
  for (const candidate of candidates) {
    if (typeof candidate === 'string' && candidate.trim().length > 0) {
      return candidate.trim().slice(0, 500);
    }
  }
  if (typeof obj['code'] === 'string' && obj['code'].trim().length > 0) {
    return obj['code'].trim().slice(0, 500);
  }
  try {
    const serialized = JSON.stringify(obj);
    return serialized.length > 2 ? serialized.slice(0, 500) : undefined;
  } catch {
    return undefined;
  }
}

function parseErrorResponseBody(bodyText: string): {
  readonly errorResponse?: ErrorResponse | undefined;
  readonly plainTextMessage?: string | undefined;
} {
  const trimmed = bodyText.trim();
  if (trimmed.length === 0) {
    return {};
  }
  try {
    const parsedJson: unknown = JSON.parse(trimmed);
    if (typeof parsedJson === 'string') {
      const msg = parsedJson.trim();
      return msg.length > 0 ? { plainTextMessage: msg.slice(0, 500) } : {};
    }
    const parsedRecord = toPlainRecord(parsedJson);
    let normalizedPayload: unknown = parsedJson;
    let fallbackMessage: string | undefined;
    if (parsedRecord?.['error'] !== undefined && typeof parsedRecord['error'] !== 'string') {
      fallbackMessage = extractNestedErrorText(parsedRecord['error']);
      const withoutObjectError: Record<string, unknown> = {};
      for (const key of Object.keys(parsedRecord)) {
        if (key !== 'error') {
          withoutObjectError[key] = parsedRecord[key];
        }
      }
      if (fallbackMessage !== undefined) {
        withoutObjectError['error'] = fallbackMessage;
      }
      normalizedPayload = withoutObjectError;
    }
    const result = ErrorResponseSchema.safeParse(normalizedPayload);
    if (result.success) {
      return {
        errorResponse: result.data,
        ...(fallbackMessage !== undefined ? { plainTextMessage: fallbackMessage } : {}),
      };
    }
    return fallbackMessage !== undefined ? { plainTextMessage: fallbackMessage } : {};
  } catch {
    return { plainTextMessage: trimmed.replace(/\s+/g, ' ').slice(0, 500) };
  }
}

function formatErrorDetails(errorResponse: ErrorResponse | undefined): string | undefined {
  if (errorResponse === undefined) {
    return undefined;
  }
  const detailParts: string[] = [];
  if (errorResponse.errors !== undefined) {
    for (const item of errorResponse.errors) {
      if (typeof item === 'string') {
        if (item.trim().length > 0) {
          detailParts.push(item.trim());
        }
      } else if (item.message !== undefined && item.message.trim().length > 0) {
        detailParts.push(item.message.trim());
      } else if (item.code !== undefined && item.code.trim().length > 0) {
        detailParts.push(item.code.trim());
      }
    }
  }
  const baseMessage = errorResponse.message ?? errorResponse.error;
  if (baseMessage !== undefined && detailParts.length > 0) {
    return `${baseMessage} (${detailParts.join('; ')})`;
  }
  if (baseMessage !== undefined) {
    return baseMessage;
  }
  return detailParts.length > 0 ? detailParts.join('; ') : undefined;
}

/**
 * Classifies non-2xx HTTP responses from IBM OCM or upstream proxies into `ErrorCategory`.
 */
export function classifyHttpError(
  status: number,
  bodyText: string,
  endpoint: string,
  extraSecrets: readonly string[] = [],
): OcmApiError {
  const { errorResponse: parsedBody, plainTextMessage } = parseErrorResponseBody(bodyText);
  const rawDetail =
    formatErrorDetails(parsedBody) ?? plainTextMessage ?? `HTTP ${String(status)} on ${endpoint}`;
  const detail = redactString(rawDetail, extraSecrets);

  let category: ErrorCategory;
  if (status === 401 || status === 403) {
    category = 'auth';
  } else if (status === 407) {
    category = 'proxy_auth';
  } else if (status === 400) {
    category = HTTP_400_AUTH_PATTERN.test(detail) ? 'auth' : 'filter_syntax';
  } else if (status === 422) {
    category = 'filter_syntax';
  } else if (status === 429) {
    category = 'rate_limit';
  } else if (status >= 500) {
    category = 'server';
  } else {
    category = 'unknown';
  }

  return new OcmApiError({
    message: detail,
    category,
    httpStatus: status,
    endpoint,
    errorResponse: parsedBody,
    errors: parsedBody?.errors,
  });
}

function getErrorMessageAndCode(err: unknown): { message: string; code: string } {
  if (err instanceof Error) {
    const cause = err.cause;
    let causeMessage = '';
    let causeCode = '';
    if (typeof cause === 'object' && cause !== null) {
      const record = cause as Record<string, unknown>;
      if (typeof record['message'] === 'string') {
        causeMessage = record['message'];
      }
      if (typeof record['code'] === 'string') {
        causeCode = record['code'];
      }
    }
    const ownCode =
      'code' in err && typeof (err as Record<string, unknown>)['code'] === 'string'
        ? ((err as Record<string, unknown>)['code'] as string)
        : '';
    return {
      message: causeMessage.length > 0 ? `${err.message}: ${causeMessage}` : err.message,
      code: ownCode.length > 0 ? ownCode : causeCode,
    };
  }
  return { message: String(err), code: '' };
}

/**
 * Classifies network/transport exceptions thrown by `fetch()` into exact `ErrorCategory`.
 */
export function classifyFetchException(
  err: unknown,
  endpoint: string,
  proxyMode: ProxyMode,
  timedOut: boolean,
  extraSecrets: readonly string[] = [],
): OcmApiError {
  if (err instanceof OcmApiError) {
    return err;
  }

  const { message, code } = getErrorMessageAndCode(err);
  const combined = `${message} ${code}`.toLowerCase();
  const safeMessage = redactString(
    timedOut ? `Request timed out on ${endpoint}` : message,
    extraSecrets,
  );

  if (
    combined.includes('407') ||
    combined.includes('proxy_auth') ||
    combined.includes('proxy auth') ||
    combined.includes('err_proxy_auth')
  ) {
    return new OcmApiError({
      message: safeMessage,
      category: 'proxy_auth',
      httpStatus: 407,
      endpoint,
      isTimeout: timedOut,
      cause: err,
    });
  }

  if (
    combined.includes('err_cert') ||
    combined.includes('ssl') ||
    combined.includes('tls') ||
    combined.includes('certificate') ||
    combined.includes('cert_')
  ) {
    return new OcmApiError({
      message: safeMessage,
      category: 'tls',
      httpStatus: null,
      endpoint,
      isTimeout: timedOut,
      cause: err,
    });
  }

  if (combined.includes('redirect')) {
    return new OcmApiError({
      message:
        'Request blocked: server attempted an HTTP redirect (credentials are never forwarded across redirects).',
      category: 'network',
      httpStatus: null,
      endpoint,
      isTimeout: timedOut,
      cause: err,
    });
  }

  if (
    combined.includes('proxy') ||
    combined.includes('socks') ||
    combined.includes('err_tunnel') ||
    ((proxyMode === 'scoped' || proxyMode === 'pac_url') &&
      (combined.includes('econnrefused') ||
        combined.includes('err_connection_refused') ||
        combined.includes('failed to fetch')))
  ) {
    return new OcmApiError({
      message: safeMessage,
      category: 'proxy_unreachable',
      httpStatus: null,
      endpoint,
      isTimeout: timedOut,
      cause: err,
    });
  }

  return new OcmApiError({
    message: safeMessage,
    category: 'network',
    httpStatus: null,
    endpoint,
    isTimeout: timedOut,
    cause: err,
  });
}

function collectExtraSecrets(secrets: ExtensionSecrets): string[] {
  const list: string[] = [];
  if (secrets.apiKeyPassword.length > 0) {
    list.push(secrets.apiKeyPassword);
  }
  if (secrets.proxyPassword.length > 0) {
    list.push(secrets.proxyPassword);
  }
  for (const val of Object.values(secrets.reverseProxyHeaders)) {
    if (val.length > 0) {
      list.push(val);
    }
  }
  return list;
}

function appendQueryParams(url: URL, params: ServerQueryParams): void {
  url.searchParams.set('starttime', params.starttime);
  if (params.endtime !== undefined) {
    url.searchParams.set('endtime', params.endtime);
  }
  if (params.incident_filter !== undefined) {
    url.searchParams.set('incident_filter', params.incident_filter);
  }
  if (params.event_combiner !== undefined) {
    url.searchParams.set('event_combiner', params.event_combiner);
  }
  if (params.event_filter_1 !== undefined) {
    url.searchParams.set('event_filter_1', params.event_filter_1);
  }
  if (params.event_filter_2 !== undefined) {
    url.searchParams.set('event_filter_2', params.event_filter_2);
  }
  if (params.event_filter_3 !== undefined) {
    url.searchParams.set('event_filter_3', params.event_filter_3);
  }
  if (params.event_filter_4 !== undefined) {
    url.searchParams.set('event_filter_4', params.event_filter_4);
  }
  if (params.event_filter_5 !== undefined) {
    url.searchParams.set('event_filter_5', params.event_filter_5);
  }
  if (params.page_size !== undefined) {
    url.searchParams.set('page_size', String(params.page_size));
  }
  if (params.next_page_token !== undefined) {
    url.searchParams.set('next_page_token', params.next_page_token);
  }
}

function validateIncidentIdOrThrow(incidentId: string, endpoint: string): string {
  const parsed = IncidentIdSchema.safeParse(incidentId);
  if (!parsed.success) {
    throw new OcmApiError({
      message: `Incident ID "${incidentId}" does not match required IBM UUID v1 pattern.`,
      category: 'schema',
      httpStatus: null,
      endpoint,
      errors: parsed.error.issues,
    });
  }
  return parsed.data;
}

/**
 * Creates a strict, injectable IBM On-Call Manager Swagger 2.0 REST client.
 */
export function createOcmApiClient(
  http: HttpClient,
  clientOptions?: ApiClientOptions,
): OcmApiClient {
  const timeoutMs = clientOptions?.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  const nowFn = clientOptions?.now ?? ((): number => Date.now());
  const hasHostPermission = clientOptions?.hasHostPermission;

  const readBoundedResponseText = async (response: Response, endpoint: string): Promise<string> => {
    const rawContentLength = response.headers.get('content-length');
    if (rawContentLength !== null) {
      const trimmedLen = rawContentLength.trim();
      if (/^\d+$/.test(trimmedLen)) {
        const declaredBytes = Number(trimmedLen);
        if (Number.isFinite(declaredBytes) && declaredBytes > MAX_RESPONSE_BYTES) {
          await response.body?.cancel().catch(() => undefined);
          throw new OcmApiError({
            message: `Response from ${endpoint} exceeded maximum size limit of ${String(MAX_RESPONSE_BYTES)} bytes.`,
            category: 'schema',
            httpStatus: response.status,
            endpoint,
          });
        }
      }
    }
    const bodyText = await response.text();
    const actualBytes = new TextEncoder().encode(bodyText).byteLength;
    if (actualBytes > MAX_RESPONSE_BYTES) {
      throw new OcmApiError({
        message: `Response from ${endpoint} exceeded maximum size limit of ${String(MAX_RESPONSE_BYTES)} bytes.`,
        category: 'schema',
        httpStatus: response.status,
        endpoint,
      });
    }
    return bodyText;
  };

  interface HttpGetOutcome {
    readonly notModified: boolean;
    readonly notFound?: boolean | undefined;
    readonly etag?: string | undefined;
    readonly lastModified?: string | undefined;
    readonly json?: unknown;
  }

  interface HttpGetExtraOptions {
    readonly extraSearchParams?: Readonly<Record<string, string>> | undefined;
    readonly allowNotFound?: boolean | undefined;
  }

  interface HttpRequestParams {
    readonly method: 'GET' | 'POST';
    readonly config: ExtensionConfig;
    readonly secrets: ExtensionSecrets;
    readonly endpointPath: string;
    readonly queryParams?: ServerQueryParams | undefined;
    readonly extraSearchParams?: Readonly<Record<string, string>> | undefined;
    readonly headerOptions?: RequestHeaderOptions | undefined;
    readonly extraHeaders?: Readonly<Record<string, string>> | undefined;
    readonly body?: string | undefined;
    readonly signal?: AbortSignal | undefined;
  }

  const executeHttpRequest = async (
    params: HttpRequestParams,
  ): Promise<{ readonly response: Response; readonly extraSecrets: string[] }> => {
    const {
      method,
      config,
      secrets,
      endpointPath,
      queryParams,
      extraSearchParams,
      headerOptions,
      extraHeaders,
      body,
      signal,
    } = params;
    const baseUrl = resolveEffectiveApiBaseUrl(config);
    if (baseUrl.length === 0) {
      throw new OcmApiError({
        message: MISSING_API_BASE_URL_MESSAGE,
        category: 'unknown',
        httpStatus: null,
        endpoint: endpointPath,
      });
    }
    let parsedBaseUrl: URL;
    let requestUrl: URL;
    try {
      parsedBaseUrl = new URL(baseUrl);
      if (!isAllowedApiUrl(baseUrl)) {
        throw new OcmApiError({
          message: `Disallowed API base URL "${baseUrl}". API URLs must use https:// (or http://localhost / http://127.0.0.1 for local testing).`,
          category: 'network',
          httpStatus: null,
          endpoint: endpointPath,
        });
      }
      requestUrl = new URL(`${baseUrl}${endpointPath}`);
    } catch (err: unknown) {
      if (err instanceof OcmApiError) {
        throw err;
      }
      throw new OcmApiError({
        message: `Invalid API base URL "${baseUrl}"`,
        category: 'network',
        httpStatus: null,
        endpoint: endpointPath,
        cause: err,
      });
    }

    const targetOrigin = normalizeApiOrigin(baseUrl);
    const hasStoredCredentials =
      secrets.apiKeyPassword.length > 0 || Object.keys(secrets.reverseProxyHeaders).length > 0;
    if (
      secrets.apiOrigin.trim().length > 0 &&
      secrets.apiOrigin !== targetOrigin &&
      hasStoredCredentials
    ) {
      throw new OcmApiError({
        message:
          'Stored credentials are bound to a different API origin. Re-enter your API key in Options -> Connection & Shift.',
        category: 'auth',
        httpStatus: null,
        endpoint: endpointPath,
      });
    }

    const sendsCredentials =
      config.apiKeyName.trim().length > 0 ||
      secrets.apiKeyPassword.length > 0 ||
      (config.proxyConfig.mode === 'reverse' &&
        Object.keys(secrets.reverseProxyHeaders).length > 0);
    if (
      hasHostPermission !== undefined &&
      !isLoopbackHostname(parsedBaseUrl.hostname) &&
      sendsCredentials
    ) {
      const pattern = toChromeOriginPattern(baseUrl);
      if (pattern === null || !(await hasHostPermission(pattern))) {
        throw new OcmApiError({
          message: `Host permission is not granted for ${pattern ?? baseUrl}. Click Grant Host Access in Options -> Connection & Shift before sending credentials.`,
          category: 'auth',
          httpStatus: null,
          endpoint: endpointPath,
        });
      }
    }

    if (queryParams !== undefined) {
      appendQueryParams(requestUrl, queryParams);
    }
    if (extraSearchParams !== undefined) {
      for (const [key, value] of Object.entries(extraSearchParams)) {
        requestUrl.searchParams.set(key, value);
      }
    }

    const extraSecrets = collectExtraSecrets(secrets);
    const headers = buildRequestHeaders(config, secrets, headerOptions);
    if (extraHeaders !== undefined) {
      for (const [key, value] of Object.entries(extraHeaders)) {
        headers[key] = value;
      }
    }

    const controller = new AbortController();
    let timedOut = false;

    const onExternalAbort = (): void => {
      controller.abort(signal?.reason);
    };

    if (signal !== undefined) {
      if (signal.aborted) {
        controller.abort(signal.reason);
      } else {
        signal.addEventListener('abort', onExternalAbort, { once: true });
      }
    }

    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);

    try {
      const response = await http.fetch(requestUrl.toString(), {
        method,
        headers,
        credentials: 'omit',
        redirect: 'error',
        ...(body !== undefined ? { body } : {}),
        signal: controller.signal,
      });
      return { response, extraSecrets };
    } catch (err: unknown) {
      throw classifyFetchException(
        err,
        endpointPath,
        config.proxyConfig.mode,
        timedOut,
        extraSecrets,
      );
    } finally {
      clearTimeout(timer);
      if (signal !== undefined) {
        signal.removeEventListener('abort', onExternalAbort);
      }
    }
  };

  const executeHttpGet = async (
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    endpointPath: string,
    queryParams?: ServerQueryParams,
    signal?: AbortSignal,
    headerOptions?: RequestHeaderOptions,
    validators?: QueryValidators,
    extraOptions?: HttpGetExtraOptions,
  ): Promise<HttpGetOutcome> => {
    const validatorHeaders: Record<string, string> = {};
    if (validators?.etag !== undefined && validators.etag.trim().length > 0) {
      validatorHeaders['If-None-Match'] = validators.etag;
    }
    if (validators?.lastModified !== undefined && validators.lastModified.trim().length > 0) {
      validatorHeaders['If-Modified-Since'] = validators.lastModified;
    }

    const { response, extraSecrets } = await executeHttpRequest({
      method: 'GET',
      config,
      secrets,
      endpointPath,
      queryParams,
      extraSearchParams: extraOptions?.extraSearchParams,
      headerOptions,
      extraHeaders: validatorHeaders,
      signal,
    });

    const rawEtag = response.headers.get('etag');
    const rawLastMod = response.headers.get('last-modified');
    const respEtag = rawEtag !== null && rawEtag.trim().length > 0 ? rawEtag.trim() : undefined;
    const respLastModified =
      rawLastMod !== null && rawLastMod.trim().length > 0 ? rawLastMod.trim() : undefined;

    if (response.status === 304) {
      return {
        notModified: true,
        etag: respEtag ?? validators?.etag,
        lastModified: respLastModified ?? validators?.lastModified,
      };
    }

    if (extraOptions?.allowNotFound === true && response.status === 404) {
      return {
        notModified: false,
        notFound: true,
      };
    }

    const bodyText = await readBoundedResponseText(response, endpointPath);
    if (!response.ok) {
      throw classifyHttpError(response.status, bodyText, endpointPath, extraSecrets);
    }

    if (bodyText.trim().length === 0) {
      throw new OcmApiError({
        message: `Empty JSON response received from ${endpointPath}`,
        category: 'schema',
        httpStatus: response.status,
        endpoint: endpointPath,
      });
    }

    try {
      return {
        notModified: false,
        etag: respEtag,
        lastModified: respLastModified,
        json: JSON.parse(bodyText) as unknown,
      };
    } catch (err: unknown) {
      throw new OcmApiError({
        message: `Malformed JSON response from ${endpointPath}`,
        category: 'schema',
        httpStatus: response.status,
        endpoint: endpointPath,
        cause: err,
      });
    }
  };

  const executeHttpPost = async (
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    endpointPath: string,
    bodyPayload: unknown,
    signal?: AbortSignal,
    headerOptions?: RequestHeaderOptions,
  ): Promise<unknown> => {
    const { response, extraSecrets } = await executeHttpRequest({
      method: 'POST',
      config,
      secrets,
      endpointPath,
      headerOptions,
      extraHeaders: { 'Content-Type': 'application/json' },
      body: JSON.stringify(bodyPayload),
      signal,
    });

    if (response.status === 303) {
      return null;
    }

    const bodyText = await readBoundedResponseText(response, endpointPath);
    if (!response.ok) {
      const apiErr = classifyHttpError(response.status, bodyText, endpointPath, extraSecrets);
      if (response.status === 409 && !/bad state transition/i.test(apiErr.message)) {
        throw new OcmApiError({
          message: `Bad state transition: ${apiErr.message}`,
          category: apiErr.category,
          httpStatus: 409,
          endpoint: apiErr.endpoint,
          errorResponse: apiErr.errorResponse,
          errors: apiErr.errors,
          cause: apiErr,
        });
      }
      if (
        response.status === 403 &&
        endpointPath.startsWith('/incimgmt/v1/') &&
        !/cem\.incidents\.edit_incidents|edit_incidents/i.test(apiErr.message)
      ) {
        throw new OcmApiError({
          message: `${apiErr.message} (API key requires cem.incidents.edit_incidents)`,
          category: apiErr.category,
          httpStatus: 403,
          endpoint: apiErr.endpoint,
          errorResponse: apiErr.errorResponse,
          errors: apiErr.errors,
          cause: apiErr,
        });
      }
      throw apiErr;
    }

    const trimmed = bodyText.trim();
    if (trimmed.length === 0) {
      return null;
    }

    try {
      return JSON.parse(trimmed) as unknown;
    } catch (err: unknown) {
      throw new OcmApiError({
        message: `Malformed JSON response from ${endpointPath}`,
        category: 'schema',
        httpStatus: response.status,
        endpoint: endpointPath,
        cause: err,
      });
    }
  };

  const fetchJson = async (
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    endpointPath: string,
    queryParams?: ServerQueryParams,
    signal?: AbortSignal,
    headerOptions?: RequestHeaderOptions,
  ): Promise<unknown> => {
    const res = await executeHttpGet(
      config,
      secrets,
      endpointPath,
      queryParams,
      signal,
      headerOptions,
    );
    return res.json;
  };

  const parseWithSchema = <T>(
    endpoint: string,
    parser: (payload: unknown) => T,
    payload: unknown,
  ): T => {
    try {
      return parser(payload);
    } catch (err: unknown) {
      throw new OcmApiError({
        message: `Schema validation failed for ${endpoint}: ${err instanceof Error ? err.message : String(err)}`,
        category: 'schema',
        httpStatus: 200,
        endpoint,
        cause: err,
      });
    }
  };

  const queryIncidents = async (
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    options?: QueryIncidentsOptions,
  ): Promise<QueryIncidentsResult> => {
    const startedAt = nowFn();
    let baseParams: ServerQueryParams;
    try {
      baseParams = buildServerQueryParams({
        now: options?.now ?? nowFn(),
        lookbackHours: options?.lookbackHours ?? config.lookbackHours,
        serverIncidentFilter: config.serverIncidentFilter,
        eventCombiner: config.eventCombiner,
        eventFilters: config.eventFilters,
        alertRules: config.alertRules,
        enableAutoPushdown: options?.enableAutoPushdown ?? false,
        incidentAttributes:
          options?.incidentAttributes !== undefined && options.incidentAttributes.length > 0
            ? options.incidentAttributes
            : undefined,
        eventAttributes:
          options?.eventAttributes !== undefined && options.eventAttributes.length > 0
            ? options.eventAttributes
            : undefined,
        pageSize: options?.pageSize,
      });
    } catch (err: unknown) {
      if (err instanceof FilterSyntaxError) {
        throw new OcmApiError({
          message: err.message,
          category: 'filter_syntax',
          httpStatus: null,
          endpoint: '/incidentquery/v2',
          errors: err.errors,
          cause: err,
        });
      }
      throw err;
    }

    const headerOpts: RequestHeaderOptions | undefined =
      options?.allowAuthorizationOverride !== undefined
        ? { allowAuthorizationOverride: options.allowAuthorizationOverride }
        : undefined;

    const maxPages =
      options?.maxPages !== undefined && Number.isFinite(options.maxPages)
        ? Math.max(1, Math.min(MAX_V2_PAGES, Math.floor(options.maxPages)))
        : MAX_V2_PAGES;
    const collectedById = new Map<string, Incident>();
    let pagesFetched = 0;
    let nextPageToken: string | undefined;
    let totalIncidents: number | undefined;
    let truncatedByPageCap = false;
    let lastHasMore = false;
    let singlePageEtag: string | undefined;
    let singlePageLastModified: string | undefined;

    try {
      while (pagesFetched < maxPages) {
        const isFirstPage = pagesFetched === 0;
        const pageParams: ServerQueryParams =
          nextPageToken !== undefined
            ? { ...baseParams, next_page_token: nextPageToken }
            : baseParams;
        const outcome = await executeHttpGet(
          config,
          secrets,
          '/incidentquery/v2',
          pageParams,
          options?.signal,
          headerOpts,
          isFirstPage ? options?.validators : undefined,
        );

        if (isFirstPage && outcome.notModified) {
          return {
            incidents: [],
            endpointUsed: '/incidentquery/v2',
            pagesFetched: 1,
            hasMore: false,
            hitV1LimitWarning: false,
            truncatedByPageCap: false,
            notModified: true,
            ...(outcome.etag !== undefined ? { etag: outcome.etag } : {}),
            ...(outcome.lastModified !== undefined ? { lastModified: outcome.lastModified } : {}),
            latencyMs: Math.max(0, nowFn() - startedAt),
          };
        }

        const normalized = parseWithSchema(
          '/incidentquery/v2',
          parseIncidentV2Response,
          outcome.json,
        );
        pagesFetched += 1;
        lastHasMore = normalized.hasMore;

        if (isFirstPage && !normalized.hasMore) {
          singlePageEtag = outcome.etag;
          singlePageLastModified = outcome.lastModified;
        }

        for (const incident of normalized.incidents) {
          collectedById.set(incident.id, incident);
        }
        if (normalized.totalIncidents !== undefined) {
          totalIncidents = normalized.totalIncidents;
        }

        if (normalized.hasMore && normalized.nextPageToken !== undefined) {
          if (pagesFetched >= maxPages) {
            truncatedByPageCap = true;
            break;
          }
          nextPageToken = normalized.nextPageToken;
        } else {
          break;
        }
      }

      return {
        incidents: [...collectedById.values()],
        endpointUsed: '/incidentquery/v2',
        pagesFetched,
        hasMore: lastHasMore,
        hitV1LimitWarning: false,
        truncatedByPageCap,
        notModified: false,
        ...(singlePageEtag !== undefined ? { etag: singlePageEtag } : {}),
        ...(singlePageLastModified !== undefined ? { lastModified: singlePageLastModified } : {}),
        totalIncidents,
        latencyMs: Math.max(0, nowFn() - startedAt),
      };
    } catch (err: unknown) {
      if (
        err instanceof OcmApiError &&
        (err.httpStatus === 404 || err.httpStatus === 501) &&
        pagesFetched === 0
      ) {
        const v1Params: ServerQueryParams = {
          starttime: baseParams.starttime,
          ...(baseParams.endtime !== undefined ? { endtime: baseParams.endtime } : {}),
          ...(baseParams.incident_filter !== undefined
            ? { incident_filter: baseParams.incident_filter }
            : {}),
          ...(baseParams.event_combiner !== undefined
            ? { event_combiner: baseParams.event_combiner }
            : {}),
          ...(baseParams.event_filter_1 !== undefined
            ? { event_filter_1: baseParams.event_filter_1 }
            : {}),
          ...(baseParams.event_filter_2 !== undefined
            ? { event_filter_2: baseParams.event_filter_2 }
            : {}),
          ...(baseParams.event_filter_3 !== undefined
            ? { event_filter_3: baseParams.event_filter_3 }
            : {}),
          ...(baseParams.event_filter_4 !== undefined
            ? { event_filter_4: baseParams.event_filter_4 }
            : {}),
          ...(baseParams.event_filter_5 !== undefined
            ? { event_filter_5: baseParams.event_filter_5 }
            : {}),
        };
        const v1Json = await fetchJson(
          config,
          secrets,
          '/incidentquery/v1',
          v1Params,
          options?.signal,
          headerOpts,
        );
        const v1Incidents = parseWithSchema('/incidentquery/v1', parseIncidentV1Response, v1Json);
        return {
          incidents: v1Incidents,
          endpointUsed: '/incidentquery/v1',
          pagesFetched: 1,
          hitV1LimitWarning: v1Incidents.length >= V1_INCIDENT_CEILING,
          truncatedByPageCap: false,
          notModified: false,
          totalIncidents: v1Incidents.length,
          latencyMs: Math.max(0, nowFn() - startedAt),
        };
      }
      throw err;
    }
  };

  const fetchIncidentAttributes = async (
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    signal?: AbortSignal,
    options?: RequestHeaderOptions,
  ): Promise<readonly AttributeSpec[]> => {
    const endpoint = '/incidentquery/v1/incidentattributes';
    const json = await fetchJson(config, secrets, endpoint, undefined, signal, options);
    return parseWithSchema(endpoint, (payload) => AttributeListResponseSchema.parse(payload), json);
  };

  const fetchEventAttributes = async (
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    signal?: AbortSignal,
    options?: RequestHeaderOptions,
  ): Promise<readonly AttributeSpec[]> => {
    const endpoint = '/incidentquery/v1/eventattributes';
    const json = await fetchJson(config, secrets, endpoint, undefined, signal, options);
    return parseWithSchema(endpoint, (payload) => AttributeListResponseSchema.parse(payload), json);
  };

  const fetchIncidentById = async (
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    incidentId: string,
    signal?: AbortSignal,
    options?: RequestHeaderOptions,
  ): Promise<Incident> => {
    const endpointPattern = '/incidentquery/v1/{id}';
    const validId = validateIncidentIdOrThrow(incidentId, endpointPattern);
    const endpoint = `/incidentquery/v1/${encodeURIComponent(validId)}`;
    const json = await fetchJson(config, secrets, endpoint, undefined, signal, options);
    return parseWithSchema(endpoint, (payload) => IncidentSchema.parse(payload), json);
  };

  const fetchIncidentEvents = async (
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    incidentId: string,
    signal?: AbortSignal,
    options?: RequestHeaderOptions,
  ): Promise<readonly Event[]> => {
    const endpointPattern = '/incidentquery/v1/{id}/events';
    const validId = validateIncidentIdOrThrow(incidentId, endpointPattern);
    const endpoint = `/incidentquery/v1/${encodeURIComponent(validId)}/events`;
    const json = await fetchJson(config, secrets, endpoint, undefined, signal, options);
    return parseWithSchema(endpoint, (payload) => EventsResponseSchema.parse(payload), json);
  };

  const fetchIncidentTimeline = async (
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    incidentId: string,
    signal?: AbortSignal,
    options?: RequestHeaderOptions,
  ): Promise<readonly TimelineEntry[]> => {
    const endpointPattern = '/incidentquery/v1/{id}/timeline';
    const validId = validateIncidentIdOrThrow(incidentId, endpointPattern);
    const endpoint = `/incidentquery/v1/${encodeURIComponent(validId)}/timeline`;
    const json = await fetchJson(config, secrets, endpoint, undefined, signal, options);
    return parseWithSchema(endpoint, (payload) => TimelineResponseSchema.parse(payload), json);
  };

  const fetchGroups = async (
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    signal?: AbortSignal,
    options?: RequestHeaderOptions,
  ): Promise<readonly OcmGroup[]> => {
    const endpoint = '/groups/v1';
    const json = await fetchJson(config, secrets, endpoint, undefined, signal, options);
    return parseWithSchema(endpoint, (payload) => GroupsListResponseSchema.parse(payload), json);
  };

  const fetchGroupByIdentifier = async (
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    query: string,
    byId: boolean,
    signal?: AbortSignal,
    options?: RequestHeaderOptions,
  ): Promise<OcmGroup | null> => {
    const trimmedQuery = query.trim();
    if (trimmedQuery.length === 0) {
      throw new OcmApiError({
        message: 'Group identifier query must not be empty.',
        category: 'schema',
        httpStatus: null,
        endpoint: '/groups/v1/{query}',
      });
    }
    const endpoint = `/groups/v1/${encodeURIComponent(trimmedQuery)}`;
    const res = await executeHttpGet(
      config,
      secrets,
      endpoint,
      undefined,
      signal,
      options,
      undefined,
      {
        extraSearchParams: { groupId: byId ? 'true' : 'false' },
        allowNotFound: true,
      },
    );
    if (res.notFound === true) {
      return null;
    }
    return parseWithSchema(endpoint, (payload) => OcmGroupSchema.parse(payload), res.json);
  };

  const updateIncident = async (
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    incidentId: string,
    payload: IncidentUpdatePayload,
    signal?: AbortSignal,
    options?: RequestHeaderOptions,
  ): Promise<Incident | null> => {
    const endpointPattern = '/incimgmt/v1/{id}';
    const validId = validateIncidentIdOrThrow(incidentId, endpointPattern);
    const parsedPayload = IncidentUpdatePayloadSchema.safeParse(payload);
    if (!parsedPayload.success) {
      throw new OcmApiError({
        message:
          parsedPayload.error.issues[0]?.message ??
          `Schema validation failed for ${endpointPattern}`,
        category: 'schema',
        httpStatus: null,
        endpoint: endpointPattern,
        errors: parsedPayload.error.issues,
      });
    }
    const endpoint = `/incimgmt/v1/${encodeURIComponent(validId)}`;
    const json = await executeHttpPost(
      config,
      secrets,
      endpoint,
      parsedPayload.data,
      signal,
      options,
    );
    if (json === null) {
      return null;
    }
    return parseWithSchema(endpoint, (raw) => IncidentSchema.parse(raw), json);
  };

  const fetchUsers = async (
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    groupId = true,
    signal?: AbortSignal,
    options?: RequestHeaderOptions,
  ): Promise<readonly OcmUserSummary[]> => {
    const endpoint = '/users/v1';
    const res = await executeHttpGet(
      config,
      secrets,
      endpoint,
      undefined,
      signal,
      options,
      undefined,
      {
        extraSearchParams: { groupId: groupId ? 'true' : 'false' },
      },
    );
    return parseWithSchema(endpoint, (payload) => UsersListResponseSchema.parse(payload), res.json);
  };

  const testConnection = async (
    config: ExtensionConfig,
    secrets: ExtensionSecrets,
    options?: {
      readonly signal?: AbortSignal | undefined;
      readonly proxyControlStatus?: ProxyControlLevel | undefined;
      readonly allowAuthorizationOverride?: boolean | undefined;
    },
  ): Promise<ConnectionDiagnosticsOutput> => {
    const startedAt = nowFn();
    const endpoint = '/incidentquery/v1/incidentattributes';
    const headerOpts: RequestHeaderOptions | undefined =
      options?.allowAuthorizationOverride !== undefined
        ? { allowAuthorizationOverride: options.allowAuthorizationOverride }
        : undefined;

    try {
      const incidentAttributes = await fetchIncidentAttributes(
        config,
        secrets,
        options?.signal,
        headerOpts,
      );
      let eventAttributes: readonly AttributeSpec[] = [];
      try {
        eventAttributes = await fetchEventAttributes(config, secrets, options?.signal, headerOpts);
      } catch (eventErr: unknown) {
        if (
          !(eventErr instanceof OcmApiError) ||
          (eventErr.httpStatus !== 404 && eventErr.httpStatus !== 501)
        ) {
          throw eventErr;
        }
      }

      const latencyMs = Math.max(0, nowFn() - startedAt);
      return {
        diagnostics: {
          ok: true,
          latencyMs,
          httpStatus: 200,
          endpoint,
          proxyMode: config.proxyConfig.mode,
          message: `Connected cleanly (${String(incidentAttributes.length)} incident attributes, ${String(eventAttributes.length)} event attributes synced).`,
          attributeCount: incidentAttributes.length,
          ...(options?.proxyControlStatus !== undefined
            ? { proxyControlStatus: options.proxyControlStatus }
            : {}),
        },
        incidentAttributes,
        eventAttributes,
      };
    } catch (err: unknown) {
      const latencyMs = Math.max(0, nowFn() - startedAt);
      const apiErr = classifyFetchException(
        err,
        endpoint,
        config.proxyConfig.mode,
        false,
        collectExtraSecrets(secrets),
      );
      return {
        diagnostics: {
          ok: false,
          latencyMs,
          httpStatus: apiErr.httpStatus,
          endpoint: apiErr.endpoint,
          proxyMode: config.proxyConfig.mode,
          errorCategory: apiErr.category,
          message: apiErr.message,
          ...(apiErr.errors !== undefined ? { errors: apiErr.errors } : {}),
          ...(options?.proxyControlStatus !== undefined
            ? { proxyControlStatus: options.proxyControlStatus }
            : {}),
        },
      };
    }
  };

  return {
    queryIncidents,
    fetchIncidentAttributes,
    fetchEventAttributes,
    fetchIncidentById,
    fetchIncidentEvents,
    fetchIncidentTimeline,
    fetchGroups,
    fetchGroupByIdentifier,
    updateIncident,
    fetchUsers,
    testConnection,
  };
}
