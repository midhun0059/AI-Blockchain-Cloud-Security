import { spawn } from 'node:child_process';
import { config } from '../config.js';

function runPython(scriptPath, args = [], stdinData = null) {
  return new Promise((resolve, reject) => {
    const proc = spawn(config.pythonBin, [scriptPath, ...args], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      proc.kill('SIGKILL');
      reject(new Error('Python AI process timed out'));
    }, 8000);

    proc.stdout.on('data', (chunk) => {
      stdout += chunk.toString();
    });

    proc.stderr.on('data', (chunk) => {
      stderr += chunk.toString();
    });

    proc.on('error', (err) => {
      clearTimeout(timer);
      reject(new Error(`Failed to invoke Python AI engine: ${err.message}`));
    });

    proc.on('close', (code) => {
      clearTimeout(timer);
      if (code !== 0) {
        return reject(new Error(`Python AI process exited with code ${code}: ${stderr.trim()}`));
      }
      try {
        return resolve(JSON.parse(stdout));
      } catch (err) {
        return reject(new Error(`Invalid JSON from Python AI engine: ${err.message}`));
      }
    });

    if (stdinData !== null) {
      proc.stdin.write(JSON.stringify(stdinData));
    }
    proc.stdin.end();
  });
}

export function analyzeEventWithPython(eventPayload) {
  return runPython(config.aiScriptPath, [], eventPayload || {});
}

export function getModelMetricsWithPython() {
  return runPython(config.aiScriptPath, ['--metrics']);
}

export function retrainModelWithPython() {
  return runPython(config.aiTrainerPath, []);
}
