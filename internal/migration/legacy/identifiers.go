// Package legacy contains identifiers that may be RETIRED at explicit cutover.
// It deliberately has no SQLite dependency and never runs a command.
package legacy

const Table = "natpanel"
const Marker = "natpanel-managed-v2"

var Chains = [4]string{"NATPANEL_PRE", "NATPANEL_POST", "NATPANEL_FWD", "NATPANEL_IN"}
