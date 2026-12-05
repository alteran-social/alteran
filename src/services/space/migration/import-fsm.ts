import type { DidString, SpaceRefString } from '@atproto/syntax';

export type StagedImportState =
  | {
      readonly tag: 'streaming';
      readonly importId: string;
      readonly bytesRead: number;
      readonly recordCount: number;
    }
  | {
      readonly tag: 'verified';
      readonly importId: string;
      readonly space: SpaceRefString;
      readonly repo: DidString;
      readonly recordCount: number;
      readonly setHash: Uint8Array;
    }
  | {
      readonly tag: 'committed';
      readonly importId: string;
      readonly space: SpaceRefString;
      readonly rev: string;
      readonly recordCount: number;
    }
  | {
      readonly tag: 'aborted';
      readonly importId: string;
      readonly reason: string;
    };

export type StagedImportEvent =
  | {
      readonly tag: 'recordStaged';
      readonly bytesRead: number;
    }
  | {
      readonly tag: 'streamVerified';
      readonly space: SpaceRefString;
      readonly repo: DidString;
      readonly setHash: Uint8Array;
    }
  | {
      readonly tag: 'swapCommitted';
      readonly rev: string;
    }
  | {
      readonly tag: 'abort';
      readonly reason: string;
    };

export function createStagedImportState(importId: string): StagedImportState {
  return {
    tag: 'streaming',
    importId,
    bytesRead: 0,
    recordCount: 0,
  };
}

export function transitionStagedImport(
  state: StagedImportState,
  event: StagedImportEvent,
): StagedImportState {
  switch (state.tag) {
    case 'streaming':
      switch (event.tag) {
        case 'recordStaged':
          return {
            tag: 'streaming',
            importId: state.importId,
            bytesRead: event.bytesRead,
            recordCount: state.recordCount + 1,
          };
        case 'streamVerified':
          return {
            tag: 'verified',
            importId: state.importId,
            space: event.space,
            repo: event.repo,
            recordCount: state.recordCount,
            setHash: event.setHash,
          };
        case 'abort':
          return {
            tag: 'aborted',
            importId: state.importId,
            reason: event.reason,
          };
        case 'swapCommitted':
          throw new Error(
            'Illegal staged import transition: cannot commit before archive verification completes',
          );
      }
      break;
    case 'verified':
      switch (event.tag) {
        case 'swapCommitted':
          return {
            tag: 'committed',
            importId: state.importId,
            space: state.space,
            rev: event.rev,
            recordCount: state.recordCount,
          };
        case 'abort':
          return {
            tag: 'aborted',
            importId: state.importId,
            reason: event.reason,
          };
        case 'recordStaged':
        case 'streamVerified':
          throw new Error(
            `Illegal staged import transition: cannot apply "${event.tag}" after verification`,
          );
      }
      break;
    case 'committed':
      throw new Error(
        `Illegal staged import transition: import ${state.importId} is already committed`,
      );
    case 'aborted':
      if (event.tag === 'abort') {
        return state;
      }
      throw new Error(
        `Illegal staged import transition: import ${state.importId} is already aborted`,
      );
  }
}
