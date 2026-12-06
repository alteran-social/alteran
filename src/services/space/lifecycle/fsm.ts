import { SpaceAlreadyExists, SpaceNotFound } from '../../../lib/space/errors';
import {
  MEMBER_SPACE_POLICY_TYPE,
  type SpacePolicy,
  areMembersPublished,
} from '../policies/policy-validation';

export type SpaceLifecycleState =
  | { readonly tag: 'nonexistent' }
  | { readonly tag: 'active'; readonly policy: SpacePolicy }
  | { readonly tag: 'deleted'; readonly deletedAt: string };

export type SpaceLifecycleEvent =
  | { readonly tag: 'create'; readonly policy: SpacePolicy }
  | { readonly tag: 'updatePolicy'; readonly policy: SpacePolicy }
  | { readonly tag: 'delete'; readonly deletedAt: string };

export type SpaceLifecycleEffect =
  | {
      readonly tag: 'created';
      readonly recreatedFromDeleted: boolean;
      readonly policy: SpacePolicy;
    }
  | {
      readonly tag: 'policyUpdated';
      readonly previousPolicy: SpacePolicy;
      readonly nextPolicy: SpacePolicy;
      readonly discardMembers: boolean;
      readonly memberPublishChanged: boolean;
    }
  | {
      readonly tag: 'deleted';
      readonly deletedAt: string;
    }
  | {
      readonly tag: 'alreadyDeleted';
    };

export type SpaceLifecycleTransition = {
  readonly state: SpaceLifecycleState;
  readonly effect: SpaceLifecycleEffect;
};

export function spaceLifecycleStateFromRow(
  spaceRow: { readonly deletedAt: string | null } | null,
  policy: SpacePolicy | null,
): SpaceLifecycleState {
  if (spaceRow === null) {
    return { tag: 'nonexistent' };
  }
  if (spaceRow.deletedAt !== null) {
    return { tag: 'deleted', deletedAt: spaceRow.deletedAt };
  }
  if (policy === null) {
    return { tag: 'nonexistent' };
  }
  return { tag: 'active', policy };
}

export function transitionSpaceLifecycle(
  state: SpaceLifecycleState,
  event: SpaceLifecycleEvent,
): SpaceLifecycleTransition {
  switch (event.tag) {
    case 'create': {
      switch (state.tag) {
        case 'active':
          throw new SpaceAlreadyExists('Space already exists');
        case 'nonexistent':
          return {
            state: { tag: 'active', policy: event.policy },
            effect: {
              tag: 'created',
              recreatedFromDeleted: false,
              policy: event.policy,
            },
          };
        case 'deleted':
          return {
            state: { tag: 'active', policy: event.policy },
            effect: {
              tag: 'created',
              recreatedFromDeleted: true,
              policy: event.policy,
            },
          };
      }
    }

    case 'updatePolicy': {
      switch (state.tag) {
        case 'nonexistent':
        case 'deleted':
          throw new SpaceNotFound('Space not found');
        case 'active':
          return {
            state: { tag: 'active', policy: event.policy },
            effect: {
              tag: 'policyUpdated',
              previousPolicy: state.policy,
              nextPolicy: event.policy,
              discardMembers:
                state.policy.$type === MEMBER_SPACE_POLICY_TYPE &&
                event.policy.$type !== MEMBER_SPACE_POLICY_TYPE,
              memberPublishChanged:
                areMembersPublished(state.policy) !==
                areMembersPublished(event.policy),
            },
          };
      }
    }

    case 'delete': {
      switch (state.tag) {
        case 'nonexistent':
          throw new SpaceNotFound('Space not found');
        case 'deleted':
          return {
            state,
            effect: { tag: 'alreadyDeleted' },
          };
        case 'active':
          return {
            state: { tag: 'deleted', deletedAt: event.deletedAt },
            effect: { tag: 'deleted', deletedAt: event.deletedAt },
          };
      }
    }
  }
}
