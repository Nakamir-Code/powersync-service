import { fetchOidcToken, makeExpiryParser } from '@powersync/lib-services-framework';
import * as mongo from 'mongodb';
import ConnectionURI from 'mongodb-connection-string-url';
import * as timers from 'timers/promises';
import { BaseMongoConfigDecoded, MongoOidcConfig, normalizeMongoConfig } from '../types/types.js';

/**
 * Time for new connection to timeout.
 */
export const MONGO_CONNECT_TIMEOUT_MS = 10_000;

/**
 * Time for individual requests to timeout the socket.
 */
export const MONGO_SOCKET_TIMEOUT_MS = 60_000;

/**
 * Time for individual requests to timeout the operation.
 *
 * This is time spent on the cursor, not total time.
 *
 * Must be less than MONGO_SOCKET_TIMEOUT_MS to ensure proper error handling.
 */
export const MONGO_OPERATION_TIMEOUT_MS = 40_000;

/**
 * Time for individual checksums requests to timeout the operation.
 *
 * This is time spent on the cursor, not total time.
 *
 * Must be less than MONGO_SOCKET_TIMEOUT_MS to ensure proper error handling.
 */
export const MONGO_CHECKSUM_TIMEOUT_MS = 50_000;

/**
 * Timeout specifically for clear operations.
 *
 * Previously, this was used to control batch sizes. Now we use different batching, and this is just a fallback,
 * and we reduce batch sizes when hitting this.
 */
export const MONGO_CLEAR_OPERATION_TIMEOUT_MS = 15_000;

export interface MongoConnectionOptions {
  maxPoolSize?: number;
  powersyncVersion?: string;
}

/**
 * Create a MongoClient for the storage database.
 */
export function createMongoClient(config: BaseMongoConfigDecoded, options?: MongoConnectionOptions) {
  const normalized = normalizeMongoConfig(config);
  return new mongo.MongoClient(normalized.uri, {
    ...oidcHttpAuthOptions(normalized.uri, normalized.oidc, normalized.username, normalized.password),
    // Time for connection to timeout
    connectTimeoutMS: MONGO_CONNECT_TIMEOUT_MS,
    // Time for individual requests to timeout
    socketTimeoutMS: MONGO_SOCKET_TIMEOUT_MS,
    // How long to wait for new primary selection
    serverSelectionTimeoutMS: 30_000,

    // Identify the client
    appName: options?.powersyncVersion ? `powersync-storage ${options.powersyncVersion}` : 'powersync-storage',
    // Deprecated in the driver - in a future release we may have to rely on appName only.
    driverInfo: {
      // This is merged with the node driver info.
      name: 'powersync-storage',
      version: options?.powersyncVersion
    },

    lookup: normalized.lookup,

    // Avoid too many connections:
    // 1. It can overwhelm the source database.
    // 2. Processing too many queries in parallel can cause the process to run out of memory.
    maxPoolSize: options?.maxPoolSize ?? 8,

    maxConnecting: 3,
    // High enough to keep connections available when storage metrics are collected once per minute.
    maxIdleTimeMS: 80_000
  });
}

/**
 * Wait up to a minute for authentication errors to resolve.
 *
 * There can be a delay between an Atlas user being created, and that user being
 * available on the database cluster. This works around it.
 *
 * This is specifically relevant for migrations and teardown - other parts of the stack
 * can generate handle these failures and just retry or restart.
 */
export async function waitForAuth(db: mongo.Db) {
  const start = Date.now();
  while (Date.now() - start < 60_000) {
    try {
      await db.command({ ping: 1 });
      // Success
      break;
    } catch (e) {
      if (e.codeName == 'AuthenticationFailed') {
        await timers.setTimeout(1_000);
        continue;
      }
      throw e;
    }
  }
}

/**
 * MongoClient OIDC auth options; if null, uses SCRAM.
 */
export function oidcHttpAuthOptions(
  uri: string,
  oidc: MongoOidcConfig | undefined,
  username?: string,
  password?: string
): mongo.MongoClientOptions {
  if (oidc == null) {
    return { auth: { username, password } };
  }
  // Expiry dialect is config-driven; default to the standard relative OAuth2 `expires_in`.
  const parseExpiry = makeExpiryParser(oidc.expiry ?? { field: 'expires_in', kind: 'relative' });
  return {
    authMechanism: 'MONGODB-OIDC',
    authMechanismProperties: {
      OIDC_CALLBACK: () => fetchOidcToken(oidc.token_url, oidc.token_headers, { parseExpiry }),
      ALLOWED_HOSTS: oidcAllowedHosts(uri)
    }
  };
}

/**
 * Hosts the driver may send the OIDC token to: the hosts in the configured URI.
 *
 * The driver's default list only covers MongoDB Atlas. An SRV URI resolves to hosts that share
 * its parent domain, so that domain is allowed as a wildcard.
 */
export function oidcAllowedHosts(uri: string): string[] {
  const parsed = new ConnectionURI(uri);
  return parsed.hosts.map((host) => {
    const hostname = host.startsWith('[') ? host.slice(1, host.indexOf(']')) : host.split(':')[0];
    const labels = hostname.split('.');
    return parsed.isSRV && labels.length > 2 ? `*.${labels.slice(1).join('.')}` : hostname;
  });
}

export const isMongoServerError = (error: any): error is mongo.MongoServerError => {
  return error instanceof mongo.MongoServerError || error?.name == 'MongoServerError';
};

export const isMongoNamespaceNotFoundError = (error: unknown): error is mongo.MongoServerError => {
  return isMongoServerError(error) && error.codeName === 'NamespaceNotFound';
};

export const isMongoNetworkTimeoutError = (error: any): error is mongo.MongoNetworkTimeoutError => {
  return error instanceof mongo.MongoNetworkTimeoutError || error?.name == 'MongoNetworkTimeoutError';
};
