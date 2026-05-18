#!/usr/bin/env node

import chalk from 'chalk';
import ora from 'ora';
import promptsLib from 'prompts';
import readline from 'readline';
import { exec } from 'child_process';
import { glob as globLib } from 'glob';
import { readFile as fsReadFile, writeFile as fsWriteFile, mkdir as fsMkdir } from 'fs/promises';
import { existsSync as fsExistsSync } from 'fs';
import { join } from 'path';
import { pathToFileURL } from 'url';

import { runFirstDeploy, DEFAULT_API_URL } from './deploy.js';

const API_URL = DEFAULT_API_URL;
const CONFIG_FILE = '.itsalive';

function defaultOpenUrl(url) {
  const cmd = process.platform === 'darwin' ? 'open' :
              process.platform === 'win32' ? 'start' : 'xdg-open';
  exec(`${cmd} ${url}`);
}

function defaultSleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function defaultSpinner(text) {
  return ora(text);
}

// Real interactive prompt — uses raw stdin/readline. Tests inject a stub via
// deps.promptSubdomain to avoid touching the TTY.
function defaultPromptSubdomain(initial = '') {
  return new Promise((resolve) => {
    const suffix = chalk.dim('.itsalive.co');
    let value = initial;
    let error = '';

    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stdout,
    });

    const render = () => {
      readline.clearLine(process.stdout, 0);
      readline.cursorTo(process.stdout, 0);
      if (error) {
        process.stdout.write(chalk.red(`? `) + chalk.bold('Subdomain: ') + `${value} ${suffix}\n  ${chalk.red(error)}`);
        readline.moveCursor(process.stdout, 0, -1);
        readline.cursorTo(process.stdout, 13 + value.length);
      } else {
        process.stdout.write(chalk.cyan('? ') + chalk.bold('Subdomain: ') + value + ' ' + suffix);
        readline.cursorTo(process.stdout, 13 + value.length);
      }
    };

    const validate = (v) => {
      if (!v) return 'Subdomain is required';
      if (!/^[a-z0-9-]+$/.test(v)) {
        return 'Use only lowercase letters, numbers, and hyphens';
      }
      if (v.length < 3 || v.length > 30) {
        return 'Must be 3-30 characters';
      }
      return '';
    };

    process.stdin.setRawMode(true);
    process.stdin.resume();
    render();

    const onData = (key) => {
      const char = key.toString();

      if (char === '\r' || char === '\n') {
        error = validate(value);
        if (!error) {
          process.stdout.write('\x1b[A\x1b[2K' + chalk.green('✔ ') + chalk.bold('Subdomain: ') + chalk.cyan(value) + chalk.dim('.itsalive.co') + '\n');
          process.stdin.setRawMode(false);
          process.stdin.off('data', onData);
          rl.close();
          resolve(value);
        } else {
          render();
        }
      } else if (char === '\x03') {
        console.log('\n\nDeployment cancelled.');
        process.exit(0);
      } else if (char === '\x7f' || char === '\b') {
        value = value.slice(0, -1);
        error = '';
        render();
      } else if (char >= ' ' && char <= '~') {
        value += char.toLowerCase();
        error = '';
        render();
      }
    };

    process.stdin.on('data', onData);
  });
}

export function defaultDeps() {
  return {
    argv: process.argv,
    cwd: () => process.cwd(),
    existsSync: fsExistsSync,
    readFile: fsReadFile,
    writeFile: fsWriteFile,
    mkdir: fsMkdir,
    glob: globLib,
    prompts: promptsLib,
    promptSubdomain: defaultPromptSubdomain,
    fetchImpl: (input, init) => globalThis.fetch(input, init),
    sleep: defaultSleep,
    openUrl: defaultOpenUrl,
    exit: (code) => process.exit(code),
    log: (...args) => console.log(...args),
    errorLog: (...args) => console.error(...args),
    spinner: defaultSpinner,
  };
}

async function createStarterSite(deps, subdomain) {
  const frontendDir = join(deps.cwd(), 'frontend');
  if (!deps.existsSync(frontendDir)) {
    await deps.mkdir(frontendDir, { recursive: true });
  }

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${subdomain}.itsalive.co</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body {
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      color: #fff;
    }
    .container {
      text-align: center;
      padding: 2rem;
    }
    h1 {
      font-size: 2.5rem;
      margin-bottom: 1rem;
      background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
      background-clip: text;
    }
    p {
      color: #888;
      font-size: 1.1rem;
    }
  </style>
</head>
<body>
  <div class="container">
    <h1>${subdomain}.itsalive.co</h1>
    <p>Coming soon</p>
  </div>
</body>
</html>`;

  await deps.writeFile(join(frontendDir, 'index.html'), html);
  return 'frontend';
}

async function checkSubdomain(deps, subdomain, email) {
  try {
    const res = await deps.fetchImpl(`${API_URL}/check-subdomain`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ subdomain, email }),
    });
    const data = await res.json();
    return data.available;
  } catch (e) {
    // If check fails, let them proceed and handle error during deploy
    return true;
  }
}

function parseArgs(deps) {
  const args = deps.argv.slice(2);
  const flags = {};

  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--dir' || args[i] === '-d') {
      flags.dir = args[i + 1];
      i++;
    } else if (args[i] === '--help' || args[i] === '-h') {
      deps.log(`
Usage: npx itsalive-co [options]

Options:
  -d, --dir <folder>  Folder to deploy (overrides saved config)
  -h, --help          Show this help message
`);
      deps.exit(0);
    }
  }

  return flags;
}

async function firstDeploy(deps, files, publishDir, subdomain, email) {
  deps.log(chalk.cyan('\n📧 Check your email to verify...\n'));
  const spinner = deps.spinner('Waiting for you...').start();
  let succeeded = false;

  const result = await runFirstDeploy({
    apiUrl: API_URL,
    subdomain,
    email,
    files,
    fetchImpl: deps.fetchImpl,
    readFile: async (file) => deps.readFile(join(deps.cwd(), publishDir, file)),
    sleep: deps.sleep,
    onEvent: (ev) => {
      if (!succeeded && ev.kind === 'status:poll' && ev.verified) {
        spinner.succeed('Verified!');
        succeeded = true;
      }
    },
  });

  if (!succeeded) spinner.succeed('Verified!');

  return {
    subdomain: result.subdomain,
    domain: result.domain,
    email: result.email,
    deployToken: result.deployToken,
  };
}

async function pushDeploy(deps, config, files, publishDir) {
  const pushRes = await deps.fetchImpl(`${API_URL}/push`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ deployToken: config.deployToken, files }),
  });

  const pushData = await pushRes.json();

  if (pushData.error) {
    if (pushData.error.includes('token') || pushData.error.includes('auth') || pushData.error.includes('Invalid')) {
      deps.log(chalk.yellow('\nToken expired. Run npx itsalive-co to re-authenticate.\n'));
      const configPath = join(deps.cwd(), CONFIG_FILE);
      await deps.writeFile(configPath, '{}');
    } else {
      deps.log(chalk.red(`\nError: ${pushData.error}\n`));
    }
    deps.exit(1);
  }

  config.subdomain = pushData.subdomain;
  config.domain = pushData.domain;

  await uploadFiles(deps, files, `${API_URL}/push/upload`, config.deployToken, publishDir);

  return config;
}

async function uploadFiles(deps, files, baseUrl, deployToken = null, publishDir = '.') {
  const total = files.length;
  let uploaded = 0;

  const renderProgress = () => {
    const pct = total === 0 ? 0 : Math.round((uploaded / total) * 100);
    const filled = Math.round(pct / 5);
    const bar = '█'.repeat(filled) + '░'.repeat(20 - filled);
    return `Uploading ${bar} ${uploaded}/${total}`;
  };

  const spinner = deps.spinner(renderProgress()).start();

  const batchSize = 10;
  for (let i = 0; i < files.length; i += batchSize) {
    const batch = files.slice(i, i + batchSize);
    await Promise.all(batch.map(async (file) => {
      const filePath = join(deps.cwd(), publishDir, file);
      const content = await deps.readFile(filePath);
      let uploadUrl = `${baseUrl}?file=${encodeURIComponent(file)}`;
      if (deployToken) {
        uploadUrl += `&token=${encodeURIComponent(deployToken)}`;
      }

      await deps.fetchImpl(uploadUrl, {
        method: 'PUT',
        body: content,
        headers: {
          'Content-Type': getContentType(file),
        },
      });
      uploaded++;
      spinner.text = renderProgress();
    }));
  }

  spinner.succeed(`Uploaded ${total} files`);
}

async function uploadFunctions(deps, functionFiles, deployToken, publishDir, subdomain) {
  deps.log(chalk.cyan(`\n  Deploying ${functionFiles.length} function(s)...`));

  for (const file of functionFiles) {
    const filePath = join(deps.cwd(), publishDir, file);
    const content = await deps.readFile(filePath);
    const r2Path = `_functions/${file}`;
    const uploadUrl = `${API_URL}/push/upload?file=${encodeURIComponent(r2Path)}&token=${encodeURIComponent(deployToken)}`;

    await deps.fetchImpl(uploadUrl, {
      method: 'PUT',
      body: content,
      headers: { 'Content-Type': 'application/javascript' },
    });
  }

  deps.log(chalk.green(`  ${functionFiles.length} function(s) deployed`));
}

async function uploadSecrets(deps, deployToken) {
  const envPath = join(deps.cwd(), '.env.itsalive');
  if (!deps.existsSync(envPath)) return;

  const content = await deps.readFile(envPath, 'utf-8');
  const secrets = content.split('\n')
    .filter(line => line.trim() && !line.startsWith('#'))
    .map(line => {
      const eqIndex = line.indexOf('=');
      if (eqIndex === -1) return null;
      return [line.slice(0, eqIndex).trim(), line.slice(eqIndex + 1).trim()];
    })
    .filter(entry => entry && entry[0] && entry[1]);

  if (secrets.length === 0) return;

  deps.log(chalk.cyan(`\n  Uploading ${secrets.length} secret(s)...`));

  for (const [key, value] of secrets) {
    await deps.fetchImpl(`${API_URL}/secrets/${key}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ value, deploy_token: deployToken }),
    });
  }

  deps.log(chalk.green(`  ${secrets.length} secret(s) uploaded`));
}

async function writeItsaliveMd(deps, domain, publishDir = '.') {
  const itsaliveMdPath = join(deps.cwd(), 'ITSALIVE.md');
  const claudeMdPath = join(deps.cwd(), 'CLAUDE.md');
  const referenceLine = 'See ITSALIVE.md for itsalive.co deployment and API documentation.';

  const publishDirNote = publishDir === '.'
    ? 'The entire project directory is deployed.'
    : `Only the \`${publishDir}/\` directory is deployed.`;

  let templateContent = '';
  try {
    const res = await deps.fetchImpl(`${API_URL}/docs/itsalive-md`);
    if (res.ok) {
      templateContent = await res.text();
    }
  } catch (e) {
    // Fall through to fallback
  }

  if (!templateContent) {
    templateContent = `## Authentication

### Login
\\\`\\\`\\\`javascript
const res = await fetch('https://api.itsalive.co/auth/login', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  credentials: 'include',
  body: JSON.stringify({ email: userEmail })
});
\\\`\\\`\\\`

### Check if logged in
\\\`\\\`\\\`javascript
const res = await fetch('https://api.itsalive.co/auth/me', { credentials: 'include' });
if (res.ok) { const { user } = await res.json(); }
\\\`\\\`\\\`

### Logout
\\\`\\\`\\\`javascript
await fetch('https://api.itsalive.co/auth/logout', { method: 'POST', credentials: 'include' });
\\\`\\\`\\\`

## Database

\\\`\\\`\\\`javascript
// Save (requires login)
await fetch('https://api.itsalive.co/db/{collection}/{id}', {
  method: 'PUT',
  headers: { 'Content-Type': 'application/json' },
  credentials: 'include',
  body: JSON.stringify({ ... })
});

// Get
const res = await fetch('https://api.itsalive.co/db/{collection}/{id}', { credentials: 'include' });

// List
const { items } = await fetch('https://api.itsalive.co/db/{collection}', { credentials: 'include' }).then(r => r.json());

// Delete (must be creator)
await fetch('https://api.itsalive.co/db/{collection}/{id}', { method: 'DELETE', credentials: 'include' });
\\\`\\\`\\\`

## User-Private Data

\\\`\\\`\\\`javascript
// Save
await fetch('https://api.itsalive.co/me/{key}', {
  method: 'PUT',
  headers: { 'Content-Type': 'application/json' },
  credentials: 'include',
  body: JSON.stringify({ ... })
});

// Get
const res = await fetch('https://api.itsalive.co/me/{key}', { credentials: 'include' });
\\\`\\\`\\\``;
  }

  const itsaliveContent = `<!--
  DO NOT EDIT THIS FILE
  This file is automatically generated by itsalive.co and will be overwritten on each deploy.
  Add your own instructions to CLAUDE.md instead.
-->

# itsalive.co Integration

This app is deployed to https://${domain}

${publishDirNote}

## Deploying Updates

Run \`npx itsalive-co\` to deploy changes. No email verification needed after the first deploy.

${templateContent}
`;

  await deps.writeFile(itsaliveMdPath, itsaliveContent);

  if (deps.existsSync(claudeMdPath)) {
    const claudeContent = await deps.readFile(claudeMdPath, 'utf-8');
    if (!claudeContent.includes('ITSALIVE.md')) {
      await deps.writeFile(claudeMdPath, referenceLine + '\n\n' + claudeContent);
    }
  } else {
    await deps.writeFile(claudeMdPath, referenceLine + '\n');
  }
}

function getContentType(path) {
  const ext = path.split('.').pop().toLowerCase();
  const types = {
    html: 'text/html',
    css: 'text/css',
    js: 'application/javascript',
    mjs: 'application/javascript',
    json: 'application/json',
    png: 'image/png',
    jpg: 'image/jpeg',
    jpeg: 'image/jpeg',
    gif: 'image/gif',
    svg: 'image/svg+xml',
    ico: 'image/x-icon',
    woff: 'font/woff',
    woff2: 'font/woff2',
    ttf: 'font/ttf',
    eot: 'application/vnd.ms-fontobject',
    webp: 'image/webp',
    mp4: 'video/mp4',
    webm: 'video/webm',
    mp3: 'audio/mpeg',
    wav: 'audio/wav',
    pdf: 'application/pdf',
    xml: 'application/xml',
    txt: 'text/plain',
    md: 'text/markdown',
  };
  return types[ext] || 'application/octet-stream';
}

export async function main(depsOverride = {}) {
  const deps = { ...defaultDeps(), ...depsOverride };
  const flags = parseArgs(deps);

  deps.log(chalk.bold('\n🚀 itsalive.co\n'));

  const configPath = join(deps.cwd(), CONFIG_FILE);
  let config = null;
  let publishDir = flags.dir || '.';

  if (flags.dir && !deps.existsSync(join(deps.cwd(), flags.dir))) {
    deps.errorLog(chalk.red(`Directory "${flags.dir}" does not exist`));
    deps.exit(1);
    return;
  }

  if (deps.existsSync(configPath)) {
    try {
      const configData = await deps.readFile(configPath, 'utf-8');
      const parsed = JSON.parse(configData);
      if (parsed.deployToken) {
        config = parsed;
        if (!flags.dir) {
          publishDir = config.publishDir || '.';
        }
      }
    } catch (e) {
      // Invalid config, will do fresh deploy
    }
  }

  if (!config) {
    let subdomain = await deps.promptSubdomain();

    const emailResponse = await deps.prompts({
      type: 'text',
      name: 'email',
      message: 'Email:',
      validate: (value) => {
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) {
          return 'Enter a valid email address';
        }
        return true;
      },
    });

    if (!emailResponse.email) {
      deps.log('\nCancelled.');
      deps.exit(0);
      return;
    }

    if (!flags.dir) {
      const frontendDirs = [
        'frontend',
        'src/frontend',
        'client',
        'src/client',
        'public',
        'dist',
        'build',
        'www',
        'web',
      ];
      const foundDir = frontendDirs.find(dir => deps.existsSync(join(deps.cwd(), dir)));

      if (foundDir) {
        const dirResponse = await deps.prompts({
          type: 'text',
          name: 'publishDir',
          message: 'Folder to deploy:',
          initial: foundDir,
          validate: (value) => {
            const fullPath = join(deps.cwd(), value);
            if (!deps.existsSync(fullPath)) {
              return `Directory "${value}" does not exist`;
            }
            return true;
          },
        });

        if (!dirResponse.publishDir) {
          deps.log('\nCancelled.');
          deps.exit(0);
          return;
        }

        publishDir = dirResponse.publishDir;
      } else {
        publishDir = '.';
      }
    }

    let available = await checkSubdomain(deps, subdomain, emailResponse.email);
    while (!available) {
      const suggestions = [
        `${subdomain}${Math.floor(Math.random() * 100)}`,
        `${subdomain}-app`,
        `my-${subdomain}`,
      ];

      deps.log(chalk.yellow(`\n😅 Oops! ${subdomain}.itsalive.co is taken.\n`));
      deps.log(chalk.dim(`   Try one of these, or make up your own:\n`));
      suggestions.forEach(s => deps.log(chalk.dim(`   • ${s}.itsalive.co`)));
      deps.log('');

      subdomain = await deps.promptSubdomain(subdomain);
      available = await checkSubdomain(deps, subdomain, emailResponse.email);
    }

    config = {
      _pending: true,
      subdomain,
      email: emailResponse.email,
      publishDir,
    };
  }

  const searchPath = join(deps.cwd(), publishDir);

  const allFiles = await deps.glob('**/*', {
    cwd: searchPath,
    ignore: [
      'node_modules/**',
      '.git/**',
      '.env*',
      '*.log',
      '.DS_Store',
      'CLAUDE.md',
      'ITSALIVE.md',
      '.itsalive',
    ],
    nodir: true,
  });

  const functionFiles = allFiles.filter(f => f.startsWith('api/') && f.endsWith('.js'));
  const files = allFiles.filter(f => !(f.startsWith('api/') && f.endsWith('.js')));
  const functionPublishDir = publishDir;

  const hasIndex = files.some(f => f === 'index.html' || f.endsWith('/index.html'));
  if (files.length > 0 && !hasIndex) {
    deps.log(chalk.yellow('\n⚠ No index.html found\n'));
  }

  try {
    if (config.deployToken) {
      await pushDeploy(deps, config, files, publishDir);
    } else if (files.length === 0) {
      deps.log(chalk.dim('\nCreating starter site...\n'));
      publishDir = await createStarterSite(deps, config.subdomain);
      config.publishDir = publishDir;

      const starterFiles = ['index.html'];

      config = await firstDeploy(deps, starterFiles, publishDir, config.subdomain, config.email);
      config.publishDir = publishDir;
      await deps.writeFile(configPath, JSON.stringify(config, null, 2));

      if (functionFiles.length > 0) {
        await uploadFunctions(deps, functionFiles, config.deployToken, functionPublishDir, config.subdomain);
      }
      await uploadSecrets(deps, config.deployToken);

      await writeItsaliveMd(deps, config.domain, publishDir);

      const url = `https://${config.domain}`;
      deps.log(chalk.green.bold(`\n✨ https://${config.domain}\n`));
      deps.log(chalk.dim(`   Start vibing with Claude!\n`));

      const { open } = await deps.prompts({
        type: 'confirm',
        name: 'open',
        message: 'Open in browser?',
        initial: true,
      });
      if (open) deps.openUrl(url);
      return config;
    } else {
      config = await firstDeploy(deps, files, publishDir, config.subdomain, config.email);
      config.publishDir = publishDir;
      await deps.writeFile(configPath, JSON.stringify(config, null, 2));
    }

    if (functionFiles.length > 0) {
      await uploadFunctions(deps, functionFiles, config.deployToken, functionPublishDir, config.subdomain);
    }

    await uploadSecrets(deps, config.deployToken);

    await writeItsaliveMd(deps, config.domain, publishDir);

    const url = `https://${config.domain}`;
    deps.log(chalk.green.bold(`\n✨ https://${config.domain}\n`));

    const { open } = await deps.prompts({
      type: 'confirm',
      name: 'open',
      message: 'Open in browser?',
      initial: true,
    });
    if (open) deps.openUrl(url);
    return config;
  } catch (error) {
    deps.errorLog(chalk.red('\nDeployment failed:'), error.message);
    deps.exit(1);
  }
}

// Auto-run only when invoked as a script. When imported (e.g. by the smoke
// harness), main() must be called explicitly with injected deps.
const isMain = (() => {
  try {
    return import.meta.url === pathToFileURL(process.argv[1]).href;
  } catch {
    return false;
  }
})();
if (isMain) {
  main().catch((e) => { console.error(e); process.exit(1); });
}
