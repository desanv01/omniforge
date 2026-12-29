import { installHistoryListener } from "./features/cases/draft-history";

// The router restores a traversed entry synchronously. Register before
// hydration so a dirty case can intercept the move before it unmounts.
installHistoryListener(window);
