export type PqcAlgorithm =
  | "ml-dsa-44"
  | "ml-dsa-65"
  | "ml-dsa-87"
  | "slh-dsa-sha2-128s"
  | "slh-dsa-sha2-128f"
  | "slh-dsa-shake-128f";

export declare const PROTOCOL_VERSION: "2.0.0-pqc";
export declare const PLAYER_DID_PREFIX: "did:ogfl:pqc1:";
export declare const SERVER_ID_PREFIX: "srv:ogfl:pqc1:";
export declare const DEFAULT_PQC_ALGORITHM: "ml-dsa-65";
export declare const ALLOWED_PQC_ALGORITHMS: Set<PqcAlgorithm>;

export interface PqcKeypair {
  id: string;
  algorithm: PqcAlgorithm;
  publicKeySpkiB64Url: string;
  publicKeyPem: string;
  privateKeyPem: string;
}

export interface AuthChallenge {
  challengeId: string;
  nonce: string;
  gameId: string;
  algorithm: PqcAlgorithm;
  expiresAtMs: number;
  messageToSign: string;
}

export interface SignedAuthResponse {
  playerDid: string;
  playerPublicKey: string;
  challengeId: string;
  signature: string;
}

export interface ExportConsent {
  playerDid: string;
  playerPublicKey: string;
  assetId: string;
  fromGameId: string;
  toGameId: string;
  lockNonce: string;
  expiresAtMs: number;
  playerSignature: string;
}

export interface TrustPartnerRule {
  serverId: string;
  publicKeySpkiB64Url?: string;
  gameId: string;
  displayName?: string;
  allowAchievements?: boolean;
  allowAssetImport?: boolean;
  allowedAssetClasses?: string[];
  peerUrl?: string;
}

export interface AccountView {
  playerDid: string;
  chainHeight: number;
  headHash: string;
  profile: Record<string, unknown> | null;
  achievements: Array<{
    entryId: string;
    issuerServerId: string;
    gameId: string;
    achievementId: string;
    title: string | null;
    earnedAtMs: number;
    metadata: Record<string, unknown>;
  }>;
  filteredUntrustedAchievements: number;
  assets: Array<{
    assetId: string;
    assetClass: string;
    originGameId: string;
    originServerId: string;
    currentGameId: string;
    currentServerId: string;
    ownerDid: string;
    status: "active" | "locked";
    activeLockEntryId: string | null;
    trustedByThisNode: boolean;
  }>;
}

export declare function generatePqcKeypair(prefix?: string, algorithm?: PqcAlgorithm): PqcKeypair;
export declare function signPqcMessage(messageUtf8: string, privateKeyPem: string): string;
export declare function verifyPqcSignature(
  identityId: string,
  expectedPrefix: string,
  publicKeySpkiB64Url: string,
  messageUtf8: string,
  signatureB64Url: string
): boolean;

export declare class OgflPlayerClient {
  readonly id: string;
  readonly algorithm: PqcAlgorithm;
  readonly publicKeySpkiB64Url: string;
  readonly publicKeyPem: string;
  readonly privateKeyPem: string;

  constructor(keypair: PqcKeypair);
  static create(algorithm?: PqcAlgorithm): OgflPlayerClient;
  static fromJSON(json: string | PqcKeypair): OgflPlayerClient;
  toJSON(): PqcKeypair;
  signAuthChallenge(challenge: AuthChallenge): SignedAuthResponse;
  createSignedProfileUpdate(params: {
    seq: number;
    prevHash: string;
    payload: Record<string, unknown>;
    timestampMs?: number;
  }): Record<string, unknown>;
  createAssetExportConsent(params: {
    assetId: string;
    fromGameId: string;
    toGameId: string;
    ttlMs?: number;
    lockNonce?: string;
  }): ExportConsent;
}

export declare class OgflGameAdapter {
  constructor(config: { nodeUrl: string; adminToken?: string; timeoutMs?: number });
  getNodeInfo(): Promise<Record<string, unknown>>;
  requestLoginChallenge(playerDid: string): Promise<AuthChallenge>;
  verifyLoginResponse(resp: SignedAuthResponse): Promise<{ verified: boolean; playerDid: string; gameId: string; verifiedAtMs: number }>;
  getAccountView(playerDid: string): Promise<AccountView>;
  submitSignedEntry(entry: Record<string, unknown>): Promise<{ appended: boolean; duplicate: boolean; entry: Record<string, unknown> }>;
  attestAchievement(params: { playerDid: string; achievementId: string; title?: string | null; metadata?: Record<string, unknown> }): Promise<{ appended: boolean; entry: Record<string, unknown> }>;
  mintTransferableAsset(params: { playerDid: string; assetId?: string; assetClass: string; metadataHash?: string | null; metadata?: Record<string, unknown> }): Promise<{ appended: boolean; entry: Record<string, unknown> }>;
  lockAssetForExport(consent: ExportConsent): Promise<{ appended: boolean; entry: Record<string, unknown> }>;
  claimImportedAsset(params: { playerDid: string; lockEntryId: string }): Promise<{ appended: boolean; entry: Record<string, unknown> }>;
  cancelExpiredExport(params: { playerDid: string; lockEntryId: string }): Promise<{ appended: boolean; entry: Record<string, unknown> }>;
  trustPartnerServer(rule: TrustPartnerRule): Promise<{ serverId: string; rule: Record<string, unknown> }>;
  getTrustPolicy(): Promise<{ trustedServers: Record<string, unknown> }>;
}

export declare function createFederationNode(config: {
  gameId: string;
  displayName?: string;
  host?: string;
  port?: number;
  serverId: string;
  serverPublicKeySpkiB64Url: string;
  serverPrivateKeyPem: string;
  adminToken: string;
  walPath?: string | null;
  peers?: string[];
  trustPolicy?: { trustedServers?: Record<string, unknown> };
  syncIntervalMs?: number;
}): {
  start(): Promise<{ host: string; port: number; url: string }>;
  stop(): Promise<void>;
};
