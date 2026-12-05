import { AuthTokenExpiredError, expiredToken } from '../auth-errors';
import { InternalServerError, XRPCError } from '../errors';
import { logger } from '../logger';
import { ResourceAuthError } from '../oauth/resource';

type ErrorDetails = Record<string, unknown>;

export class SpaceNotFound extends XRPCError {
  constructor(message = 'Space not found', details?: ErrorDetails) {
    super('SpaceNotFound', message, 400, details);
    this.name = 'SpaceNotFound';
  }
}

export class SpaceAlreadyExists extends XRPCError {
  constructor(message = 'Space already exists', details?: ErrorDetails) {
    super('SpaceAlreadyExists', message, 400, details);
    this.name = 'SpaceAlreadyExists';
  }
}

export class SpaceDeleted extends XRPCError {
  constructor(message = 'Space has been deleted', details?: ErrorDetails) {
    super('SpaceDeleted', message, 400, details);
    this.name = 'SpaceDeleted';
  }
}

export class UnsupportedPolicy extends XRPCError {
  constructor(message = 'Unsupported space policy', details?: ErrorDetails) {
    super('UnsupportedPolicy', message, 400, details);
    this.name = 'UnsupportedPolicy';
  }
}

export class PolicyMismatch extends XRPCError {
  constructor(message = 'Space policy mismatch', details?: ErrorDetails) {
    super('PolicyMismatch', message, 400, details);
    this.name = 'PolicyMismatch';
  }
}

export class NotAuthorized extends XRPCError {
  constructor(message = 'Not authorized', details?: ErrorDetails) {
    super('NotAuthorized', message, 400, details);
    this.name = 'NotAuthorized';
  }
}

export class AccountNotAuthorized extends XRPCError {
  constructor(message = 'Account is not authorized', details?: ErrorDetails) {
    super('AccountNotAuthorized', message, 400, details);
    this.name = 'AccountNotAuthorized';
  }
}

export class AppNotAuthorized extends XRPCError {
  constructor(message = 'Application is not authorized', details?: ErrorDetails) {
    super('AppNotAuthorized', message, 400, details);
    this.name = 'AppNotAuthorized';
  }
}

export class InvalidDelegationToken extends XRPCError {
  constructor(message = 'Invalid delegation token', details?: ErrorDetails) {
    super('InvalidDelegationToken', message, 400, details);
    this.name = 'InvalidDelegationToken';
  }
}

export class InvalidClientAttestation extends XRPCError {
  constructor(message = 'Invalid client attestation', details?: ErrorDetails) {
    super('InvalidClientAttestation', message, 400, details);
    this.name = 'InvalidClientAttestation';
  }
}

export class RegistrationNotConfirmed extends XRPCError {
  constructor(
    message = 'Notify endpoint did not confirm the registration',
    details?: ErrorDetails,
  ) {
    super('RegistrationNotConfirmed', message, 400, details);
    this.name = 'RegistrationNotConfirmed';
  }
}

export class InvalidSpaceMac extends XRPCError {
  constructor(message = 'Invalid space MAC request', details?: ErrorDetails) {
    super('InvalidSpaceMac', message, 400, details);
    this.name = 'InvalidSpaceMac';
  }
}

export class InvalidCredential extends XRPCError {
  constructor(
    message = 'Credential is not scoped to this space',
    details?: ErrorDetails,
  ) {
    super('InvalidCredential', message, 400, details);
    this.name = 'InvalidCredential';
  }
}

export class BadSpaceAudience extends XRPCError {
  constructor(
    message = 'Space audience does not match the request',
    details?: ErrorDetails,
  ) {
    super('BadSpaceAudience', message, 401, details);
    this.name = 'BadSpaceAudience';
  }
}

export class BadSpaceSignature extends XRPCError {
  constructor(message = 'Invalid space HTTP signature', details?: ErrorDetails) {
    super('BadSpaceSignature', message, 401, details);
    this.name = 'BadSpaceSignature';
  }
}

export class CredentialRevoked extends XRPCError {
  constructor(
    message = 'Space credential has been revoked',
    details?: ErrorDetails,
  ) {
    super('CredentialRevoked', message, 401, details);
    this.name = 'CredentialRevoked';
  }
}

export class RecordNotFound extends XRPCError {
  constructor(message = 'Record not found', details?: ErrorDetails) {
    super('RecordNotFound', message, 400, details);
    this.name = 'RecordNotFound';
  }
}

export class RecordAlreadyExists extends XRPCError {
  constructor(message = 'Record already exists', details?: ErrorDetails) {
    super('RecordAlreadyExists', message, 400, details);
    this.name = 'RecordAlreadyExists';
  }
}

export class InvalidRecord extends XRPCError {
  constructor(message = 'Invalid record', details?: ErrorDetails) {
    super('InvalidRecord', message, 400, details);
    this.name = 'InvalidRecord';
  }
}

export class InvalidSpaceUri extends XRPCError {
  constructor(message = 'Invalid space URI', details?: ErrorDetails) {
    super('InvalidSpaceUri', message, 400, details);
    this.name = 'InvalidSpaceUri';
  }
}

export class InvalidCursor extends XRPCError {
  constructor(message = 'Invalid cursor', details?: ErrorDetails) {
    super('InvalidCursor', message, 400, details);
    this.name = 'InvalidCursor';
  }
}

export class InvalidRepoFile extends XRPCError {
  constructor(message = 'Invalid space repo archive', details?: ErrorDetails) {
    super('InvalidRepoFile', message, 400, details);
    this.name = 'InvalidRepoFile';
  }
}

export class InvalidSpaceMeta extends XRPCError {
  constructor(message = 'Invalid space metadata archive', details?: ErrorDetails) {
    super('InvalidSpaceMeta', message, 400, details);
    this.name = 'InvalidSpaceMeta';
  }
}

export class RepoMismatch extends XRPCError {
  constructor(message = 'Space repository mismatch', details?: ErrorDetails) {
    super('RepoMismatch', message, 400, details);
    this.name = 'RepoMismatch';
  }
}

export class FutureRev extends XRPCError {
  constructor(message = 'Repo revision is in the future', details?: ErrorDetails) {
    super('FutureRev', message, 400, details);
    this.name = 'FutureRev';
  }
}

export class BlobNotFound extends XRPCError {
  constructor(message = 'Blob not found', details?: ErrorDetails) {
    super('BlobNotFound', message, 400, details);
    this.name = 'BlobNotFound';
  }
}

export class RepoNotFound extends XRPCError {
  constructor(message = 'Repo not found', details?: ErrorDetails) {
    super('RepoNotFound', message, 400, details);
    this.name = 'RepoNotFound';
  }
}

export class RepoTakendown extends XRPCError {
  constructor(message = 'Repo has been takendown', details?: ErrorDetails) {
    super('RepoTakendown', message, 400, details);
    this.name = 'RepoTakendown';
  }
}

export class RepoSuspended extends XRPCError {
  constructor(message = 'Repo is suspended', details?: ErrorDetails) {
    super('RepoSuspended', message, 400, details);
    this.name = 'RepoSuspended';
  }
}

export class RepoDeactivated extends XRPCError {
  constructor(message = 'Repo has been deactivated', details?: ErrorDetails) {
    super('RepoDeactivated', message, 400, details);
    this.name = 'RepoDeactivated';
  }
}

export class AccountTakedown extends XRPCError {
  constructor(message = 'Account has been taken down', details?: ErrorDetails) {
    super('AccountTakedown', message, 401, details);
    this.name = 'AccountTakedown';
  }
}

export class AccountDeactivated extends XRPCError {
  constructor(message = 'Account is deactivated', details?: ErrorDetails) {
    super('AccountDeactivated', message, 401, details);
    this.name = 'AccountDeactivated';
  }
}

export class UpstreamFailure extends XRPCError {
  constructor(message = 'Upstream space request failed', details?: ErrorDetails) {
    super('UpstreamFailure', message, 502, details);
    this.name = 'UpstreamFailure';
  }
}

export class SpaceConflictError extends XRPCError {
  constructor(
    message = 'Space state conflicted with concurrent update',
    details?: ErrorDetails,
  ) {
    super('SpaceConflictError', message, 503, details);
    this.name = 'SpaceConflictError';
  }
}

function withPrivateErrorHeaders(response: Response): Response {
  response.headers.set('Cache-Control', 'private, no-store');
  response.headers.set('Vary', 'Authorization');
  return response;
}

export function spaceErrorResponse(error: unknown, requestId?: string): Response {
  if (error instanceof AuthTokenExpiredError) {
    return withPrivateErrorHeaders(expiredToken(error.message));
  }
  if (error instanceof ResourceAuthError) {
    if (error.code === 'use_dpop_nonce') {
      const headers = new Headers({
        'Content-Type': 'application/json',
        'WWW-Authenticate':
          'DPoP error="use_dpop_nonce", error_description="Resource server requires nonce in DPoP proof"',
      });
      if (error.nonce) {
        headers.set('DPoP-Nonce', error.nonce);
      }
      if (requestId) {
        headers.set('X-Request-ID', requestId);
      }
      return withPrivateErrorHeaders(
        new Response(
          JSON.stringify({
            error: 'use_dpop_nonce',
            error_description: error.message,
          }),
          { status: 401, headers },
        ),
      );
    }
    if (error.code === 'expired_token') {
      return withPrivateErrorHeaders(expiredToken(error.message));
    }
    return withPrivateErrorHeaders(
      new XRPCError('InvalidToken', error.message, 401).toResponse(requestId),
    );
  }
  if (error instanceof XRPCError) {
    return withPrivateErrorHeaders(error.toResponse(requestId));
  }
  logger.error('space_unhandled_error', error, requestId ? { requestId } : undefined);
  return withPrivateErrorHeaders(
    new InternalServerError('Internal server error').toResponse(requestId),
  );
}
