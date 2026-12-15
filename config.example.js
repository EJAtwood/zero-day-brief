// Copy to config.js (git-ignored) and edit. Every key is optional.
window.ZDB_CONFIG = {
  tz: "America/New_York",            // IANA time zone for displayed times (default: the browser's)
  tzLabel: "ET",                     // short label shown after times
  schedule: "weekdays 6:00 AM ET",   // shown as "Auto update ..." when a scheduled job publishes the brief
  confirmed: ["Example Vendor", "Example Product"],  // stack you know you run: scored Mission & Well-being High
  tools: {                           // names used in the "Where to check" hints
    scanner: "Your vulnerability scanner",
    sca: "Your SCA / container scanning tool",
    itsm: "your ticketing system"
  },
  refreshTrigger: ""                 // Claude-hosted copies only: the trigger the Refresh button fires
};
