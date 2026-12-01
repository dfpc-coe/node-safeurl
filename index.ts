export { isSafeUrl, isPrivateIPv4, isPrivateIPv6 } from './lib/safeurl.js';
export type { SafeUrlOptions } from './lib/safeurl.js';
export { default as fetch, TypedResponse } from './lib/fetch.js';
export type { FetchInit } from './lib/fetch.js';
export {
    guardedAgent,
    guardedConnector,
    installGlobalGuard,
    uninstallGlobalGuard,
    isGlobalGuardInstalled,
    BLOCKED_CODE,
} from './lib/dispatcher.js';
export type { GuardOptions, BlockedError } from './lib/dispatcher.js';
