import js from '@eslint/js';
import eslintConfigPrettier from 'eslint-config-prettier/flat';
import pluginSecurity from 'eslint-plugin-security';
import { defineConfig } from 'eslint/config';
import tseslint from 'typescript-eslint';

export default defineConfig(
  // 1. Global ignores + base presets
  {
    ignores: ['dist/**', 'node_modules/**', '**/*.d.ts'],
  },
  js.configs.recommended,
  ...tseslint.configs.recommendedTypeChecked,
  pluginSecurity.configs.recommended,

  // 2. Custom typed, security, and boundary rules
  {
    files: ['**/*.ts'],
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    rules: {
      '@typescript-eslint/no-explicit-any': 'error',
      '@typescript-eslint/no-non-null-assertion': 'error',
      '@typescript-eslint/switch-exhaustiveness-check': 'error',
      '@typescript-eslint/consistent-type-definitions': ['error', 'interface'],
      '@typescript-eslint/no-unused-vars': [
        'error',
        {
          argsIgnorePattern: '^_',
          varsIgnorePattern: '^_',
          caughtErrorsIgnorePattern: '^_',
        },
      ],
      '@typescript-eslint/no-unused-expressions': ['error', { allowTaggedTemplates: true }],
      '@typescript-eslint/no-floating-promises': [
        'error',
        {
          allowForKnownSafeCalls: [
            {
              from: 'package',
              name: [
                'test',
                'describe',
                'it',
                'suite',
                'before',
                'after',
                'beforeEach',
                'afterEach',
              ],
              package: 'node:test',
            },
          ],
        },
      ],
      '@typescript-eslint/no-misused-promises': [
        'error',
        { checksVoidReturn: { attributes: false } },
      ],
      eqeqeq: ['error', 'always'],
      'no-else-return': ['error', { allowElseIf: false }],
      'max-depth': ['error', 4],
      'security/detect-object-injection': 'off',
      'security/detect-eval-with-expression': 'error',
      'security/detect-bidi-characters': 'error',
      'security/detect-invisible-characters': 'error',
      'security/detect-buffer-noassert': 'error',
      'security/detect-new-buffer': 'error',
      'security/detect-pseudoRandomBytes': 'error',
    },
  },
  // Stdio JSON-RPC safety: stdout is reserved for MCP protocol frames; log only to stderr.
  {
    files: ['src/**/*.ts'],
    rules: {
      'no-console': ['error', { allow: ['warn', 'error'] }],
      'no-restricted-syntax': [
        'error',
        {
          selector: "MemberExpression[object.name='process'][property.name='stdout']",
          message:
            'Do not use process.stdout in src/** (stdout is reserved for stdio JSON-RPC framing; use stderr/logger).',
        },
      ],
    },
  },
  // CLI subcommands (`login`, `logout`, `status`, `--help`, `--version`) own human/JSON stdout output;
  // `no-console` remains enforced so stray console.log calls are still rejected.
  {
    files: ['src/cli.ts'],
    rules: {
      'no-restricted-syntax': 'off',
    },
  },

  // 3. Test overrides (tsconfig.json already includes "test", so projectService covers both)
  {
    files: ['test/**/*.ts'],
    rules: {
      // Tests use mkdtempSync temp directories and synthetic bearer tokens in mock HTTP servers.
      'security/detect-non-literal-fs-filename': 'off',
      'security/detect-possible-timing-attacks': 'off',
    },
  },

  // 4. Disable type-checked rules for JS/config files (must follow custom typed rules)
  {
    files: ['**/*.js', '**/*.mjs', '**/*.cjs'],
    ...tseslint.configs.disableTypeChecked,
  },

  // Docs7 validator reads docs files by dynamic repository paths passed via CLI.
  {
    files: ['scripts/validate-docs7.mjs'],
    rules: {
      'security/detect-non-literal-fs-filename': 'off',
    },
  },

  // 5. Prettier compatibility (must be last)
  eslintConfigPrettier,
);
