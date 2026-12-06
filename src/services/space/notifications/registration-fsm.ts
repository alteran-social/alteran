export type SyncerRegistrationRemovalReason =
  | 'authorizationDenied'
  | 'expiryNoticeAbandoned'
  | 'spaceDeleted'
  | 'evicted';

export type SyncerRegistrationState =
  | { readonly tag: 'unregistered' }
  | {
      readonly tag: 'confirming';
      readonly endpoint: string;
      readonly token: string;
      readonly challenge: string;
    }
  | {
      readonly tag: 'active';
      readonly endpoint: string;
      readonly token: string;
      readonly expiresAt: string;
    }
  | {
      readonly tag: 'lapsedPendingNotice';
      readonly endpoint: string;
      readonly token: string;
      readonly expiresAt: string;
    }
  | {
      readonly tag: 'expiryNotified';
      readonly endpoint: string;
      readonly token: string;
      readonly expiresAt: string;
    }
  | {
      readonly tag: 'removed';
      readonly reason: SyncerRegistrationRemovalReason;
    };

export type SyncerRegistrationEvent =
  | {
      readonly tag: 'beginConfirmation';
      readonly endpoint: string;
      readonly token: string;
      readonly challenge: string;
    }
  | {
      readonly tag: 'confirmationSucceeded';
      readonly expiresAt: string;
    }
  | { readonly tag: 'confirmationFailed' }
  | {
      readonly tag: 'renewed';
      readonly expiresAt: string;
    }
  | {
      readonly tag: 'lapsed';
      readonly nowIso: string;
    }
  | { readonly tag: 'expiryNoticeClaimed' }
  | {
      readonly tag: 'removed';
      readonly reason: SyncerRegistrationRemovalReason;
    };

export function syncerRegistrationStateFromRow(
  row: {
    readonly endpoint: string;
    readonly token: string;
    readonly expiresAt: string;
    readonly expiryNotified: number;
  } | null,
  nowIso: string,
): SyncerRegistrationState {
  if (row === null) {
    return { tag: 'unregistered' };
  }
  if (row.expiresAt > nowIso) {
    return {
      tag: 'active',
      endpoint: row.endpoint,
      token: row.token,
      expiresAt: row.expiresAt,
    };
  }
  if (row.expiryNotified !== 0) {
    return {
      tag: 'expiryNotified',
      endpoint: row.endpoint,
      token: row.token,
      expiresAt: row.expiresAt,
    };
  }
  return {
    tag: 'lapsedPendingNotice',
    endpoint: row.endpoint,
    token: row.token,
    expiresAt: row.expiresAt,
  };
}

export function transitionSyncerRegistration(
  state: SyncerRegistrationState,
  event: SyncerRegistrationEvent,
): SyncerRegistrationState {
  switch (state.tag) {
    case 'unregistered':
    case 'removed':
      if (event.tag === 'beginConfirmation') {
        return {
          tag: 'confirming',
          endpoint: event.endpoint,
          token: event.token,
          challenge: event.challenge,
        };
      }
      throw new Error(
        `Syncer registration state "${state.tag}" cannot apply "${event.tag}"`,
      );

    case 'confirming':
      switch (event.tag) {
        case 'confirmationSucceeded':
          return {
            tag: 'active',
            endpoint: state.endpoint,
            token: state.token,
            expiresAt: event.expiresAt,
          };
        case 'confirmationFailed':
          return { tag: 'unregistered' };
        default:
          throw new Error(
            `Syncer registration state "confirming" cannot apply "${event.tag}"`,
          );
      }

    case 'active':
      switch (event.tag) {
        case 'renewed':
          return {
            tag: 'active',
            endpoint: state.endpoint,
            token: state.token,
            expiresAt: event.expiresAt,
          };
        case 'lapsed':
          if (state.expiresAt > event.nowIso) {
            return state;
          }
          return {
            tag: 'lapsedPendingNotice',
            endpoint: state.endpoint,
            token: state.token,
            expiresAt: state.expiresAt,
          };
        case 'removed':
          return { tag: 'removed', reason: event.reason };
        default:
          throw new Error(
            `Syncer registration state "active" cannot apply "${event.tag}"`,
          );
      }

    case 'lapsedPendingNotice':
      switch (event.tag) {
        case 'renewed':
          return {
            tag: 'active',
            endpoint: state.endpoint,
            token: state.token,
            expiresAt: event.expiresAt,
          };
        case 'expiryNoticeClaimed':
          return {
            tag: 'expiryNotified',
            endpoint: state.endpoint,
            token: state.token,
            expiresAt: state.expiresAt,
          };
        case 'removed':
          return { tag: 'removed', reason: event.reason };
        default:
          throw new Error(
            `Syncer registration state "lapsedPendingNotice" cannot apply "${event.tag}"`,
          );
      }

    case 'expiryNotified':
      switch (event.tag) {
        case 'renewed':
          return {
            tag: 'active',
            endpoint: state.endpoint,
            token: state.token,
            expiresAt: event.expiresAt,
          };
        case 'removed':
          return { tag: 'removed', reason: event.reason };
        default:
          throw new Error(
            `Syncer registration state "expiryNotified" cannot apply "${event.tag}"`,
          );
      }
  }
}
