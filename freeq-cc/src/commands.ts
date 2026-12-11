/**
 * The `/freeq` subcommands. The subcommand table and parser live in
 * `@freeq/harness-kit/commands`; this file adds Claude Code's command-file
 * template (`commands/<name>.md`, written by `npm run commands`).
 */
import type { Command } from "@freeq/harness-kit/commands";

export {
  COMMANDS,
  CONFIRMABLE,
  parseTyped,
  type Command,
  type CommandArg,
  type ParseTypedOptions,
  type Typed,
} from "@freeq/harness-kit/commands";

/**
 * The plugin's command file for a subcommand. Its text goes to Claude only
 * after the hook has run the subcommand and attached the answer, so it asks
 * Claude to show that answer and nothing more. `disable-model-invocation`
 * keeps the model from running it on its own. `npm run commands` writes
 * every file; a test checks they match.
 */
export function commandFile(c: Command): string {
  const hint = c.args.map((a) => (a.required ? `<${a.name}>` : `[${a.name}]`)).join(" ");
  return [
    "---",
    `description: ${JSON.stringify(c.description)}`,
    ...(hint ? [`argument-hint: ${JSON.stringify(hint)}`] : []),
    "disable-model-invocation: true",
    "---",
    "freeq has already run this command and attached its answer. Show me that answer exactly as it is, and nothing else. Do not run any tool. If no answer from freeq is attached, say that freeq-cc is not running in this session.",
    "",
  ].join("\n");
}
