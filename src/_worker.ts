import { createPdsFetchHandler } from './worker/runtime';
import { createPdsScheduledHandler } from './worker/scheduled';
import { Sequencer } from './worker/sequencer';

const fetch = createPdsFetchHandler();
const scheduled = createPdsScheduledHandler();

export default { fetch, scheduled };

export { Sequencer };
