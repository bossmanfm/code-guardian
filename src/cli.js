const { Command } = require('commander');
const chalk = require('chalk');
const fs = require('fs').promises;
const path = require('path');
const { execSync } = require('child_process');

const RULES = {
  secrets: {
    name: 'Secret Detection',
    patterns: [
      { regex: /['"]?(?:api[_-]?key|apikey)['"]?\s*[:=]\s*['"][a-zA-Z0-9]{20,}['"]/i, desc: 'API Key exposed' },
      { regex: /['"]?(?:secret[_-]?key|secretkey)['"]?\s*[:=]\s*['"][a-zA-Z0-9]{20,}['"]/i, desc: 'Secret Key exposed' },
      { regex: /ghp_[a-zA-Z0-9]{36}/, desc: 'GitHub Personal Access Token' },
      { regex: /sk-[a-zA-Z0-9]{48}/, desc: 'OpenAI API Key' },
      { regex: /['"]?password['"]?\s*[:=]\s*['"][^'"]{8,}['"]/i, desc: 'Password in code' },
      { regex: /private[_-]?key['"]?\s*[:=]/i, desc: 'Private Key reference' }
    ],
    severity: 'CRITICAL'
  },
  debug: {
    name: 'Debug Statements',
    patterns: [
      { regex: /console\.(log|debug|warn|error)\s*\(/, desc: 'Console statement' },
      { regex: /debugger\s*;?/, desc: 'Debugger statement' }
    ],
    severity: 'WARNING',
    exclude: [/\.test\./, /\.spec\./, /__tests__/, /scripts\//]
  },
  todos: {
    name: 'TODO/FIXME Tracking',
    patterns: [
      { regex: /\/\/\s*TODO[:\s]+(.+)/i, desc: 'TODO comment' },
      { regex: /\/\/\s*FIXME[:\s]+(.+)/i, desc: 'FIXME comment' },
      { regex: /\/\/\s*HACK[:\s]+(.+)/i, desc: 'HACK comment' }
    ],
    severity: 'INFO'
  },
  security: {
    name: 'Security Issues',
    patterns: [
      { regex: /eval\s*\(/, desc: 'Dangerous eval() usage' },
      { regex: /innerHTML\s*=/, desc: 'XSS risk: innerHTML' },
      { regex: /document\.write\s*\(/, desc: 'XSS risk: document.write' },
      { regex: /setTimeout\s*\(\s*["']/, desc: 'setTimeout with string' },
      { regex: /child_process/, desc: 'Child process usage - review carefully' },
      { regex: /fs\.[^\s]+\s*\(.*['"]`/, desc: 'Dynamic path in fs call' }
    ],
    severity: 'WARNING'
  },
  quality: {
    name: 'Code Quality',
    patterns: [
      { regex: /\/\/\s*REMOVE|DELETE|TEMP/i, desc: 'Temporary code marker' },
      { regex: /var\s+/, desc: 'Use let/const instead of var' },
      { regex: /==\s*null|==\s*undefined/, desc: 'Use === for null check' },
      { regex: /function\s*\([^)]*\)\s*\{[^{}]*\}/, desc: 'Consider arrow function' }
    ],
    severity: 'INFO'
  }
};

const EXCLUDED_DIRS = ['node_modules', '.git', 'dist', 'build', 'coverage', '.next'];

class CodeGuardian {
  async getFiles(paths) {
    const files = [];
    
    for (const p of paths) {
      const stat = await fs.stat(p).catch(() => null);
      if (!stat) continue;
      
      if (stat.isDirectory()) {
        const entries = await fs.readdir(p, { withFileTypes: true });
        for (const entry of entries) {
          if (entry.isFile() && this.shouldScan(entry.name)) {
            files.push(path.join(p, entry.name));
          } else if (entry.isDirectory() && !EXCLUDED_DIRS.includes(entry.name)) {
            files.push(...await this.getFiles([path.join(p, entry.name)]));
          }
        }
      } else if (this.shouldScan(p)) {
        files.push(p);
      }
    }
    
    return [...new Set(files)];
  }

  shouldScan(filename) {
    const ext = path.extname(filename);
    return ['.js', '.ts', '.jsx', '.tsx', '.py', '.go', '.java', '.rb'].includes(ext);
  }

  async scanFile(filepath) {
    const content = await fs.readFile(filepath, 'utf8').catch(() => null);
    if (!content) return [];

    const issues = [];
    const lines = content.split('\n');

    for (const [category, rule] of Object.entries(RULES)) {
      // Skip if file matches exclusion patterns
      if (rule.exclude?.some(p => p.test(filepath))) continue;

      for (const pattern of rule.patterns) {
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          const match = line.match(pattern.regex);
          if (match) {
            issues.push({
              file: filepath,
              line: i + 1,
              category,
              severity: rule.severity,
              message: pattern.desc,
              code: line.trim().slice(0, 60)
            });
          }
        }
      }
    }

    return issues;
  }

  async scan(paths) {
    const files = await this.getFiles(paths.length > 0 ? paths : ['.']);
    const allIssues = [];

    for (const file of files) {
      const issues = await this.scanFile(file);
      allIssues.push(...issues);
    }

    return allIssues;
  }

  getGitModified() {
    try {
      const output = execSync('git diff --name-only HEAD', { encoding: 'utf8' });
      return output.trim().split('\n').filter(f => f && this.shouldScan(f));
    } catch {
      return [];
    }
  }
}

const guardian = new CodeGuardian();
const program = new Command();

program
  .name('guard')
  .description('Code quality guardian')
  .version('1.0.0');

program
  .command('scan [files...]')
  .description('Scan files for issues')
  .option('-g, --git', 'Scan only git modified files')
  .option('-s, --severity <level>', 'Minimum severity (CRITICAL/WARNING/INFO)', 'INFO')
  .action(async (files, options) => {
    const targets = options.git ? guardian.getGitModified() : files;
    
    if (options.git && targets.length === 0) {
      console.log(chalk.yellow('\n📭 No modified files to scan\n'));
      return;
    }

    console.log(chalk.cyan('\n🔍 Scanning for code issues...\n'));
    
    const issues = await guardian.scan(targets);
    const filtered = issues.filter(i => {
      const levels = { CRITICAL: 3, WARNING: 2, INFO: 1 };
      return levels[i.severity] >= levels[options.severity];
    });

    if (filtered.length === 0) {
      console.log(chalk.green('✅ No issues found!\n'));
      return;
    }

    // Group by file
    const byFile = {};
    for (const issue of filtered) {
      if (!byFile[issue.file]) byFile[issue.file] = [];
      byFile[issue.file].push(issue);
    }

    let criticalCount = 0;
    let warningCount = 0;
    let infoCount = 0;

    for (const [file, fileIssues] of Object.entries(byFile)) {
      console.log(chalk.bold(file));
      for (const issue of fileIssues) {
        const color = issue.severity === 'CRITICAL' ? chalk.red :
                     issue.severity === 'WARNING' ? chalk.yellow : chalk.gray;
        console.log(`  ${color(`[${issue.severity}]`)} Line ${issue.line}: ${issue.message}`);
        console.log(`    ${chalk.gray(issue.code)}`);
        
        if (issue.severity === 'CRITICAL') criticalCount++;
        else if (issue.severity === 'WARNING') warningCount++;
        else infoCount++;
      }
      console.log();
    }

    console.log(chalk.bold('Summary:'));
    if (criticalCount) console.log(chalk.red(`  ${criticalCount} Critical`));
    if (warningCount) console.log(chalk.yellow(`  ${warningCount} Warnings`));
    if (infoCount) console.log(chalk.gray(`  ${infoCount} Info`));
    console.log();
  });

program
  .command('rules')
  .description('List enabled rules')
  .action(() => {
    console.log(chalk.cyan('\n📋 Enabled Rules\n'));
    for (const [key, rule] of Object.entries(RULES)) {
      const color = rule.severity === 'CRITICAL' ? chalk.red :
                   rule.severity === 'WARNING' ? chalk.yellow : chalk.gray;
      console.log(`${color(`[${rule.severity}]`)} ${rule.name}`);
      console.log(`  ${rule.patterns.length} patterns`);
      console.log();
    }
  });

program
  .command('todos')
  .description('Find all TODO/FIXME comments')
  .action(async () => {
    console.log(chalk.cyan('\n📝 TODO/FIXME Comments\n'));
    
    const issues = await guardian.scan(['.']);
    const todos = issues.filter(i => i.category === 'todos');

    if (todos.length === 0) {
      console.log('No TODOs found\n');
      return;
    }

    for (const todo of todos) {
      console.log(`${chalk.yellow(todo.file)}:${todo.line}`);
      console.log(`  ${todo.message}`);
      console.log(`  ${chalk.gray(todo.code)}\n`);
    }
  });

program.parse();
