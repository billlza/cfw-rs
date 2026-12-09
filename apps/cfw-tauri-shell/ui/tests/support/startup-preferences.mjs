// The preferences that a renderer started with CFM_TEST_STARTUP_PREFERENCES
// meets. "unreadable" makes each read of them fail, as the host refuses a file
// it cannot read, until a test answers them again, and lists their file among
// those the host cannot read. Any other value is refused, so that no test
// starts on a scenario that does not exist.
export const UNREADABLE_PREFERENCES = "settings JSON is invalid: expected value at line 1 column 2";

export function applyStartupPreferences(responses, scenario = process.env.CFM_TEST_STARTUP_PREFERENCES) {
  if (scenario === undefined) return;
  if (scenario !== "unreadable") throw new Error(`unknown startup preferences scenario: ${scenario}`);
  responses.read_settings_snapshot = () => {
    throw new Error(UNREADABLE_PREFERENCES);
  };
  responses.read_unreadable_settings = [{ file: "preferences", reason: UNREADABLE_PREFERENCES, replaceable: true }];
}
