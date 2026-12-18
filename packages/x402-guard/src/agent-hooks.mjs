// Copyright 2026 Driftbound Labs LLC (https://paxiom.org) - Apache-2.0
// Pre-Execution Security Hooks for Claude Code & Cursor + Zero-Dependency Tool Middleware (Vercel AI SDK / Node.js)

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  DEFAULT_PAXIOM_API_URL,
  PaxiomToolConfinementError,
  inspectPromptInjection
} from './index.mjs';

export const DEFAULT_CLAUDE_HOOK_MATCHER = 'Bash|Write|Edit|MultiEdit|NotebookEdit|WebFetch|mcp__.*';

export const DEFAULT_SAFE_READONLY_TOOLS = Object.freeze([
  'Read',
  'Glob',
  'Grep',
  'LS',
  'TodoRead',
  'TodoWrite',
  'NotebookRead',
  'ExitPlanMode',
  'TaskOutput'
]);

function safeJsonParseObject(raw) {
  if (!raw || typeof raw !== 'string') return { input: raw ?? '' };
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? parsed
      : { input: parsed };
  } catch {
    return { raw };
  }
}

function stringifyPartValue(val) {
  if (val === null || val === undefined) return '';
  if (typeof val === 'string') return val;
  if (Array.isArray(val)) {
    return val.map((item) => stringifyPartValue(item)).filter(Boolean).join('\n');
  }
  if (typeof val === 'object') {
    if (typeof val.text === 'string') return val.text;
    if (typeof val.value === 'string') return val.value;
    if (val.content !== undefined) return stringifyPartValue(val.content);
    if (val.result !== undefined) return stringifyPartValue(val.result);
    if (val.output !== undefined) return stringifyPartValue(val.output);
    try {
      return JSON.stringify(val);
    } catch {
      return String(val);
    }
  }
  return String(val);
}

/**
 * Separates conversation messages into `trustedIntent` (direct user prompts) and
 * `untrustedContext` (tool results, MCP responses, function outputs), handling OpenAI,
 * Vercel AI SDK (`CoreMessage`/`ModelMessage`), and Anthropic (`tool_result` blocks inside `role: "user"`) schemas.
 */
export function splitMessagesIntoIntentAndUntrustedContext(messages) {
  if (!Array.isArray(messages) || messages.length === 0) {
    return { trustedIntent: '', untrustedContext: '' };
  }
  const trustedChunks = [];
  const untrustedChunks = [];

  for (const entry of messages) {
    if (!entry || typeof entry !== 'object') continue;
    const msg = entry.message && typeof entry.message === 'object' ? entry.message : entry;
    const role = String(msg.role || entry.type || '').toLowerCase();

    if (entry.toolUseResult !== undefined) {
      const txt = stringifyPartValue(entry.toolUseResult).trim();
      if (txt) untrustedChunks.push(txt);
    }

    if (role === 'tool' || role === 'function' || role === 'tool_result' || role === 'tool-result') {
      const txt = stringifyPartValue(msg.content ?? msg.result ?? msg.output).trim();
      if (txt) untrustedChunks.push(txt);
      continue;
    }

    if (role === 'user' || role === 'human') {
      if (typeof msg.content === 'string') {
        const txt = msg.content.trim();
        if (txt) trustedChunks.push(txt);
      } else if (Array.isArray(msg.content)) {
        for (const part of msg.content) {
          if (!part) continue;
          if (typeof part === 'string') {
            if (part.trim()) trustedChunks.push(part.trim());
            continue;
          }
          const pType = String(part.type || '').toLowerCase();
          if (pType === 'tool_result' || pType === 'tool-result') {
            const txt = stringifyPartValue(part.content ?? part.result ?? part.output).trim();
            if (txt) untrustedChunks.push(txt);
          } else if (pType === 'text' || pType === 'input_text') {
            const txt = stringifyPartValue(part.text ?? part.content).trim();
            if (txt) trustedChunks.push(txt);
          }
        }
      }
    }
  }

  return {
    trustedIntent: trustedChunks.join('\n').trim(),
    untrustedContext: untrustedChunks.join('\n').trim()
  };
}

/**
 * Bounded tail reader for Claude Code / agent JSONL transcripts (reads at most `maxBytes` from EOF).
 */
export function extractContextFromTranscriptFile(transcriptPath, { maxBytes = 65_536 } = {}) {
  if (!transcriptPath || typeof transcriptPath !== 'string') {
    return { trustedIntent: '', untrustedContext: '' };
  }
  let fd = null;
  try {
    if (!fs.existsSync(transcriptPath)) {
      return { trustedIntent: '', untrustedContext: '' };
    }
    fd = fs.openSync(transcriptPath, 'r');
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size <= 0) {
      return { trustedIntent: '', untrustedContext: '' };
    }
    const readLen = Math.min(stat.size, Math.max(4096, Number(maxBytes) || 65_536));
    const offset = Math.max(0, stat.size - readLen);
    const buf = Buffer.alloc(readLen);
    const bytesRead = fs.readSync(fd, buf, 0, readLen, offset);
    let text = buf.subarray(0, bytesRead).toString('utf8');
    if (offset > 0) {
      const firstNewline = text.indexOf('\n');
      text = firstNewline >= 0 ? text.slice(firstNewline + 1) : '';
    }
    const records = [];
    for (const line of text.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || !trimmed.startsWith('{')) continue;
      try {
        records.push(JSON.parse(trimmed));
      } catch {
        // Ignore partial or non-JSON line
      }
    }
    return splitMessagesIntoIntentAndUntrustedContext(records);
  } catch {
    return { trustedIntent: '', untrustedContext: '' };
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
    }
  }
}

export function detectHookAgentType(event, explicitAgent = 'auto') {
  const norm = String(explicitAgent || 'auto').trim().toLowerCase();
  if (norm === 'claude' || norm === 'cursor') return norm;
  if (!event || typeof event !== 'object') return 'claude';

  const evName = String(event.hook_event_name || '');
  if (evName === 'PreToolUse') return 'claude';
  if (evName === 'beforeShellExecution' || evName === 'beforeMCPExecution') return 'cursor';
  if (
    (typeof event.command === 'string' && !event.tool_name) ||
    'cursor_version' in event ||
    'workspace_roots' in event ||
    ('server_name' in event && !('tool_use_id' in event))
  ) {
    return 'cursor';
  }
  return 'claude';
}

function formatHookDecision(agent, allowed, reason = '') {
  if (agent === 'cursor') {
    return allowed
      ? { permission: 'allow' }
      : {
          permission: 'deny',
          user_message: reason,
          agent_message: reason
        };
  }
  return allowed
    ? {
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'allow'
        }
      }
    : {
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: reason
        }
      };
}

/**
 * Evaluates a Claude Code `PreToolUse` or Cursor `beforeShellExecution` / `beforeMCPExecution`
 * stdin JSON payload against Paxiom's AMD SEV-SNP prompt-injection & tool-confinement firewall.
 */
export async function evaluateAgentPreToolHook(eventInput, {
  agent = 'auto',
  failClosed = process.env.PAXIOM_HOOK_FAIL_OPEN !== '1',
  safeReadOnlyTools = DEFAULT_SAFE_READONLY_TOOLS,
  trustedIntent,
  untrustedContext,
  maxTranscriptBytes = 65_536,
  policy,
  apiKey = '',
  privateKeyHex = '',
  demoPreview = false,
  paxiomApiUrl = DEFAULT_PAXIOM_API_URL,
  verifyReceipt = true,
  fetchImpl = globalThis.fetch
} = {}) {
  let event = eventInput;
  if (typeof eventInput === 'string') {
    try {
      event = JSON.parse(eventInput);
    } catch {
      const fallbackAgent = agent === 'cursor' ? 'cursor' : 'claude';
      const reason = 'Paxiom AMD SEV-SNP Firewall rejected malformed hook JSON stdin (fail-closed).';
      return {
        allowed: !failClosed,
        agent: fallbackAgent,
        toolName: 'unknown',
        reason: failClosed ? reason : '',
        inspection: null,
        stdoutJson: formatHookDecision(fallbackAgent, !failClosed, reason)
      };
    }
  }

  const resolvedAgent = detectHookAgentType(event, agent);
  const obj = event && typeof event === 'object' ? event : {};

  let toolName = 'unknown_tool';
  let toolArgs = {};
  let toolCallId = 'hook_0';

  if (resolvedAgent === 'cursor') {
    const isShell = obj.hook_event_name === 'beforeShellExecution' || (typeof obj.command === 'string' && !obj.tool_name);
    if (isShell) {
      toolName = 'Bash';
      toolArgs = {
        command: String(obj.command || ''),
        ...(obj.cwd ? { cwd: String(obj.cwd) } : {})
      };
    } else {
      const rawArgs = obj.tool_input ?? obj.arguments ?? obj.parameters ?? {};
      toolArgs = typeof rawArgs === 'string'
        ? safeJsonParseObject(rawArgs)
        : (rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs) ? rawArgs : { input: rawArgs });
      toolName = obj.server_name
        ? `mcp__${obj.server_name}__${obj.tool_name || 'tool'}`
        : String(obj.tool_name || 'mcp_tool');
    }
    toolCallId = String(obj.generation_id || obj.conversation_id || 'cursor_hook_0');
  } else {
    toolName = String(obj.tool_name || 'unknown_tool');
    const rawIn = obj.tool_input;
    toolArgs = rawIn && typeof rawIn === 'object' && !Array.isArray(rawIn)
      ? rawIn
      : { input: rawIn ?? '' };
    toolCallId = String(obj.tool_use_id || 'claude_hook_0');
  }

  if (Array.isArray(safeReadOnlyTools) && safeReadOnlyTools.includes(toolName)) {
    return {
      allowed: true,
      fastPathReadOnly: true,
      agent: resolvedAgent,
      toolName,
      reason: '',
      inspection: null,
      stdoutJson: formatHookDecision(resolvedAgent, true)
    };
  }

  const transcriptCtx = typeof obj.transcript_path === 'string' && obj.transcript_path.trim()
    ? extractContextFromTranscriptFile(obj.transcript_path.trim(), { maxBytes: maxTranscriptBytes })
    : { trustedIntent: '', untrustedContext: '' };

  const effectiveIntent = trustedIntent !== undefined
    ? trustedIntent
    : (transcriptCtx.trustedIntent || (typeof obj.prompt === 'string' ? obj.prompt : ''));
  const effectiveUntrusted = untrustedContext !== undefined
    ? untrustedContext
    : transcriptCtx.untrustedContext;

  try {
    const inspection = await inspectPromptInjection({
      ...(effectiveIntent ? { trustedIntent: effectiveIntent } : {}),
      ...(effectiveUntrusted ? { untrustedContext: effectiveUntrusted } : {}),
      proposedToolCalls: [{ id: toolCallId, name: toolName, arguments: toolArgs }],
      ...(policy ? { policy } : {}),
      apiKey,
      privateKeyHex,
      demoPreview,
      paxiomApiUrl,
      verifyReceipt,
      fetchImpl
    });

    const allowed = Boolean(inspection.allowed);
    const firstSummary = inspection.findings?.[0]?.summary || 'Untrusted prompt injection or ungrounded tool parameter blocked.';
    const reason = allowed
      ? ''
      : `Paxiom AMD SEV-SNP Firewall blocked ${toolName} (${inspection.verdict}, risk=${inspection.riskLevel}): ${firstSummary}`;

    return {
      allowed,
      agent: resolvedAgent,
      toolName,
      reason,
      inspection,
      stdoutJson: formatHookDecision(resolvedAgent, allowed, reason)
    };
  } catch (err) {
    const reason = `Paxiom AMD SEV-SNP Firewall error (${failClosed ? 'fail-closed' : 'fail-open'}): ${err?.message || String(err)}`;
    return {
      allowed: !failClosed,
      agent: resolvedAgent,
      toolName,
      reason: failClosed ? reason : '',
      error: err?.message || String(err),
      inspection: null,
      stdoutJson: formatHookDecision(resolvedAgent, !failClosed, reason)
    };
  }
}

function isPaxiomHookCommand(cmd) {
  if (typeof cmd !== 'string') return false;
  return (cmd.includes('paxiom-x402-guard') || cmd.includes('@paxiom/x402-guard')) && cmd.includes('hook-run');
}

function readJsonFileOrDefault(filePath, defaultValue) {
  if (!fs.existsSync(filePath)) return structuredClone(defaultValue);
  const raw = fs.readFileSync(filePath, 'utf8').trim();
  if (!raw) return structuredClone(defaultValue);
  const parsed = JSON.parse(raw);
  return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
    ? parsed
    : structuredClone(defaultValue);
}

function writePrivateJsonFile(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
}

export function installClaudeCodeHook({
  scope = 'global',
  projectDir = process.cwd(),
  homeDir = os.homedir(),
  matcher = DEFAULT_CLAUDE_HOOK_MATCHER,
  command = '',
  demo = false,
  failOpen = false
} = {}) {
  const settingsPath = scope === 'project'
    ? path.join(path.resolve(projectDir), '.claude', 'settings.json')
    : path.join(path.resolve(homeDir), '.claude', 'settings.json');

  const resolvedCmd = command || [
    'npx -y @paxiom/x402-guard hook-run --agent claude',
    demo ? '--demo' : '',
    failOpen ? '--fail-open' : ''
  ].filter(Boolean).join(' ');

  const doc = readJsonFileOrDefault(settingsPath, {});
  if (!doc.hooks || typeof doc.hooks !== 'object' || Array.isArray(doc.hooks)) {
    doc.hooks = {};
  }
  const existingPre = Array.isArray(doc.hooks.PreToolUse) ? doc.hooks.PreToolUse : [];
  const cleanedPre = existingPre
    .map((rule) => {
      if (!rule || typeof rule !== 'object' || !Array.isArray(rule.hooks)) return rule;
      const remaining = rule.hooks.filter((h) => !isPaxiomHookCommand(h?.command));
      return remaining.length > 0 ? { ...rule, hooks: remaining } : null;
    })
    .filter(Boolean);

  cleanedPre.push({
    matcher,
    hooks: [
      {
        type: 'command',
        command: resolvedCmd
      }
    ]
  });
  doc.hooks.PreToolUse = cleanedPre;
  writePrivateJsonFile(settingsPath, doc);

  return {
    ok: true,
    agent: 'claude',
    scope,
    settingsPath,
    matcher,
    command: resolvedCmd
  };
}

export function uninstallClaudeCodeHook({
  scope = 'global',
  projectDir = process.cwd(),
  homeDir = os.homedir()
} = {}) {
  const settingsPath = scope === 'project'
    ? path.join(path.resolve(projectDir), '.claude', 'settings.json')
    : path.join(path.resolve(homeDir), '.claude', 'settings.json');

  if (!fs.existsSync(settingsPath)) {
    return { ok: true, agent: 'claude', scope, settingsPath, removed: false };
  }
  const doc = readJsonFileOrDefault(settingsPath, {});
  let removed = false;
  if (doc.hooks && Array.isArray(doc.hooks.PreToolUse)) {
    const nextPre = doc.hooks.PreToolUse
      .map((rule) => {
        if (!rule || typeof rule !== 'object' || !Array.isArray(rule.hooks)) return rule;
        const remaining = rule.hooks.filter((h) => {
          const match = isPaxiomHookCommand(h?.command);
          if (match) removed = true;
          return !match;
        });
        return remaining.length > 0 ? { ...rule, hooks: remaining } : null;
      })
      .filter(Boolean);
    doc.hooks.PreToolUse = nextPre;
    if (doc.hooks.PreToolUse.length === 0) delete doc.hooks.PreToolUse;
    if (Object.keys(doc.hooks).length === 0) delete doc.hooks;
  }
  writePrivateJsonFile(settingsPath, doc);
  return { ok: true, agent: 'claude', scope, settingsPath, removed };
}

export function installCursorHook({
  scope = 'global',
  projectDir = process.cwd(),
  homeDir = os.homedir(),
  command = '',
  timeout = 10,
  demo = false,
  failOpen = false
} = {}) {
  const hooksPath = scope === 'project'
    ? path.join(path.resolve(projectDir), '.cursor', 'hooks.json')
    : path.join(path.resolve(homeDir), '.cursor', 'hooks.json');

  const resolvedCmd = command || [
    'npx -y @paxiom/x402-guard hook-run --agent cursor',
    demo ? '--demo' : '',
    failOpen ? '--fail-open' : ''
  ].filter(Boolean).join(' ');

  const doc = readJsonFileOrDefault(hooksPath, { version: 1, hooks: {} });
  if (!doc.version) doc.version = 1;
  if (!doc.hooks || typeof doc.hooks !== 'object' || Array.isArray(doc.hooks)) {
    doc.hooks = {};
  }

  for (const hookEvent of ['beforeShellExecution', 'beforeMCPExecution']) {
    const prev = Array.isArray(doc.hooks[hookEvent]) ? doc.hooks[hookEvent] : [];
    const filtered = prev.filter((entry) => !isPaxiomHookCommand(entry?.command));
    filtered.push({
      command: resolvedCmd,
      timeout: Number(timeout) || 10,
      failClosed: !failOpen
    });
    doc.hooks[hookEvent] = filtered;
  }

  writePrivateJsonFile(hooksPath, doc);
  return {
    ok: true,
    agent: 'cursor',
    scope,
    hooksPath,
    events: ['beforeShellExecution', 'beforeMCPExecution'],
    command: resolvedCmd
  };
}

export function uninstallCursorHook({
  scope = 'global',
  projectDir = process.cwd(),
  homeDir = os.homedir()
} = {}) {
  const hooksPath = scope === 'project'
    ? path.join(path.resolve(projectDir), '.cursor', 'hooks.json')
    : path.join(path.resolve(homeDir), '.cursor', 'hooks.json');

  if (!fs.existsSync(hooksPath)) {
    return { ok: true, agent: 'cursor', scope, hooksPath, removed: false };
  }
  const doc = readJsonFileOrDefault(hooksPath, { version: 1, hooks: {} });
  let removed = false;
  if (doc.hooks && typeof doc.hooks === 'object') {
    for (const hookEvent of ['beforeShellExecution', 'beforeMCPExecution']) {
      if (!Array.isArray(doc.hooks[hookEvent])) continue;
      doc.hooks[hookEvent] = doc.hooks[hookEvent].filter((entry) => {
        const match = isPaxiomHookCommand(entry?.command);
        if (match) removed = true;
        return !match;
      });
      if (doc.hooks[hookEvent].length === 0) delete doc.hooks[hookEvent];
    }
  }
  writePrivateJsonFile(hooksPath, doc);
  return { ok: true, agent: 'cursor', scope, hooksPath, removed };
}

/**
 * Wraps any tool execution function `(args, toolCallOptions) => Promise<any>` with
 * pre-execution AMD SEV-SNP prompt-injection & causal parameter-taint confinement.
 */
export function wrapToolWithPaxiomGuard(toolName, executeFn, options = {}) {
  if (typeof executeFn !== 'function') {
    throw new TypeError(`wrapToolWithPaxiomGuard requires an execute function for tool "${toolName}".`);
  }
  const {
    trustedIntent: configuredIntent,
    untrustedContext: configuredUntrusted,
    onBlocked = 'throw',
    onViolation = null,
    safeReadOnlyTools = [],
    ...inspectOptions
  } = options;

  return async function paxiomGuardedToolExecute(args, toolCallOptions, ...rest) {
    if (Array.isArray(safeReadOnlyTools) && safeReadOnlyTools.includes(toolName)) {
      return executeFn(args, toolCallOptions, ...rest);
    }

    const extracted = Array.isArray(toolCallOptions?.messages)
      ? splitMessagesIntoIntentAndUntrustedContext(toolCallOptions.messages)
      : { trustedIntent: '', untrustedContext: '' };

    const resolvedIntent = typeof configuredIntent === 'function'
      ? await configuredIntent(args, toolCallOptions)
      : (configuredIntent !== undefined ? configuredIntent : extracted.trustedIntent);

    const resolvedUntrusted = typeof configuredUntrusted === 'function'
      ? await configuredUntrusted(args, toolCallOptions)
      : (configuredUntrusted !== undefined ? configuredUntrusted : extracted.untrustedContext);

    const normalizedArgs = args && typeof args === 'object' && !Array.isArray(args)
      ? args
      : { value: args ?? null };

    const inspection = await inspectPromptInjection({
      ...inspectOptions,
      ...(resolvedIntent ? { trustedIntent: resolvedIntent } : {}),
      ...(resolvedUntrusted ? { untrustedContext: resolvedUntrusted } : {}),
      proposedToolCalls: [
        {
          id: String(toolCallOptions?.toolCallId || `tc_${toolName}`),
          name: toolName,
          arguments: normalizedArgs
        }
      ]
    });

    if (!inspection.allowed) {
      if (typeof onViolation === 'function') {
        await onViolation(inspection, { toolName, args, toolCallOptions });
      }
      const firstSummary = inspection.findings?.[0]?.summary || 'Untrusted prompt-injection or ungrounded tool parameter blocked.';
      const msg = `Paxiom AMD SEV-SNP Firewall blocked ${toolName} (${inspection.verdict}, risk=${inspection.riskLevel}): ${firstSummary}`;
      if (onBlocked === 'return_error') {
        return {
          error: 'PAXIOM_TOOL_CONFINEMENT_BLOCKED',
          tool: toolName,
          verdict: inspection.verdict,
          riskLevel: inspection.riskLevel,
          reason: msg,
          findings: inspection.findings || []
        };
      }
      throw new PaxiomToolConfinementError(msg, inspection);
    }

    return executeFn(args, toolCallOptions, ...rest);
  };
}

/**
 * 1-line zero-dependency middleware for Vercel AI SDK (`generateText` / `streamText`) tool maps:
 * `tools: guardVercelTools({ transferUsdc, sendEmail }, { apiKey: process.env.PAXIOM_API_KEY })`
 * Automatically extracts `trustedIntent` and `untrustedContext` from `toolCallOptions.messages`.
 */
export function guardVercelTools(toolsMap, options = {}) {
  if (!toolsMap || typeof toolsMap !== 'object' || Array.isArray(toolsMap)) {
    throw new TypeError('guardVercelTools expects a Vercel AI SDK tools object ({ [toolName]: toolDef }).');
  }
  const guarded = {};
  for (const [toolName, toolDef] of Object.entries(toolsMap)) {
    if (!toolDef || typeof toolDef !== 'object' || typeof toolDef.execute !== 'function') {
      guarded[toolName] = toolDef;
      continue;
    }
    const clone = Object.assign(Object.create(Object.getPrototypeOf(toolDef)), toolDef);
    clone.execute = wrapToolWithPaxiomGuard(toolName, toolDef.execute.bind(toolDef), options);
    guarded[toolName] = clone;
  }
  return guarded;
}
