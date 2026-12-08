#!/usr/bin/env node
import { Command } from 'commander';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { initCommand } from './commands/init';
import { challengeCommand } from './commands/challenge';
import { signCommand } from './commands/sign';
import { verifyCommand } from './commands/verify';
import { modesCommand } from './commands/modes';
import { inspectCommand } from './commands/inspect';
import { capsuleCommand } from './commands/capsule';

const program = new Command();

program
  .name('tickauth')
  .description('TickAuth CLI - Temporal Authorization Protocol')
  .version((JSON.parse(readFileSync(resolve(__dirname, '../package.json'), 'utf8')) as {version: string}).version);

program.addCommand(initCommand);
program.addCommand(challengeCommand);
program.addCommand(signCommand);
program.addCommand(verifyCommand);
program.addCommand(modesCommand);
program.addCommand(inspectCommand);
program.addCommand(capsuleCommand);

void program.parseAsync(process.argv).catch((error: Error) => {
  console.error('TickAuth:', error.message);
  process.exitCode = 1;
});

if (!process.argv.slice(2).length) {
  program.outputHelp();
}
