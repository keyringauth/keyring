import { describe, expect, test } from 'bun:test'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import ts from 'typescript'

const root = resolve(import.meta.dir, '..')
const fixturePath = resolve(import.meta.dir, 'fixtures/public-api.json')

const formatFlags = ts.TypeFormatFlags.NoTruncation | ts.TypeFormatFlags.UseAliasDefinedOutsideCurrentScope

type ExportEntry =
  | { kind: 'class', constructor: string, members: Record<string, string> }
  | { kind: 'interface', members: Record<string, string> }
  | { kind: 'type', type: string }
  | { kind: 'function' | 'value' | 'value+type', type: string }

function collectMembers(checker: ts.TypeChecker, type: ts.Type, symbol: ts.Symbol): Record<string, string> {
  const members: Record<string, string> = {}

  for (const prop of checker.getPropertiesOfType(type).sort((a, b) => a.name.localeCompare(b.name))) {
    // Skip inherited Error / Object builtins so Node/TS lib bumps don't churn the snapshot.
    const decls = prop.getDeclarations() ?? []
    const isLocal = decls.some(d => !d.getSourceFile().isDeclarationFile)
    if ((!isLocal && (symbol.flags & ts.SymbolFlags.Class) !== 0)
      || decls.some(d => ts.getCombinedModifierFlags(d) & (ts.ModifierFlags.Private | ts.ModifierFlags.Protected))
      || prop.name.startsWith('#')) {
      continue
    }
    const optional = (prop.flags & ts.SymbolFlags.Optional) !== 0 ? '?' : ''
    members[`${prop.name}${optional}`] = checker.typeToString(checker.getTypeOfSymbol(prop), undefined, formatFlags)
  }

  for (const info of checker.getIndexInfosOfType(type)) {
    const key = checker.typeToString(info.keyType, undefined, formatFlags)
    const val = checker.typeToString(info.type, undefined, formatFlags)
    members[`[index: ${key}]`] = val
  }

  return members
}

function describeSymbol(checker: ts.TypeChecker, symbol: ts.Symbol): ExportEntry {
  const target = (symbol.flags & ts.SymbolFlags.Alias) !== 0 ? checker.getAliasedSymbol(symbol) : symbol
  const flags = target.flags
  const isValue = (flags & ts.SymbolFlags.Value) !== 0
  const isType = (flags & ts.SymbolFlags.Type) !== 0

  if ((flags & ts.SymbolFlags.Class) !== 0) {
    return {
      kind: 'class',
      constructor: checker.getTypeOfSymbol(target).getConstructSignatures().map(signature => checker.signatureToString(signature, undefined, formatFlags)).join(' | '),
      members: collectMembers(checker, checker.getDeclaredTypeOfSymbol(target), target),
    }
  }

  if ((flags & ts.SymbolFlags.Interface) !== 0) {
    return {
      kind: 'interface',
      members: collectMembers(checker, checker.getDeclaredTypeOfSymbol(target), target),
    }
  }

  if ((flags & ts.SymbolFlags.TypeAlias) !== 0) {
    return {
      kind: 'type',
      type: checker.typeToString(
        checker.getDeclaredTypeOfSymbol(target),
        undefined,
        formatFlags | ts.TypeFormatFlags.InTypeAlias,
      ),
    }
  }

  const kind = (flags & ts.SymbolFlags.Function) !== 0
    ? 'function'
    : isValue && isType
      ? 'value+type'
      : isValue
        ? 'value'
        : 'type'

  const type = isValue
    ? checker.typeToString(checker.getTypeOfSymbol(target), undefined, formatFlags)
    : checker.typeToString(checker.getDeclaredTypeOfSymbol(target), undefined, formatFlags)

  return { kind, type }
}

function collectPublicApi(): Record<string, Record<string, ExportEntry>> {
  const pkg = JSON.parse(readFileSync(resolve(root, 'package.json'), 'utf8')) as {
    exports: Record<string, { types?: string, import?: string }>
  }

  const configFile = ts.readConfigFile(resolve(root, 'tsconfig.json'), ts.sys.readFile)
  if (configFile.error) {
    throw new Error(ts.flattenDiagnosticMessageText(configFile.error.messageText, '\n'))
  }

  const parsed = ts.parseJsonConfigFileContent(configFile.config, ts.sys, root)
  const program = ts.createProgram({ rootNames: parsed.fileNames, options: parsed.options })
  const checker = program.getTypeChecker()

  const api: Record<string, Record<string, ExportEntry>> = {}

  for (const subpath of Object.keys(pkg.exports).sort()) {
    const entry = pkg.exports[subpath]
    const distTypes = entry?.types
    if (!distTypes) {
      throw new Error(`Export [${subpath}] is missing a types entry in package.json.`)
    }

    const sourcePath = resolve(root, distTypes.replace(/^\.\/dist\//, 'src/').replace(/\.d\.ts$/, '.ts'))
    const sourceFile = program.getSourceFile(sourcePath)
    if (!sourceFile) {
      throw new Error(`Could not load source file [${sourcePath}] for export [${subpath}].`)
    }

    const moduleSymbol = checker.getSymbolAtLocation(sourceFile)
    if (!moduleSymbol) {
      throw new Error(`Could not resolve module symbol for [${subpath}].`)
    }

    const exportsMap: Record<string, ExportEntry> = {}
    const exported = checker.getExportsOfModule(moduleSymbol).sort((a, b) => a.name.localeCompare(b.name))

    for (const sym of exported) {
      exportsMap[sym.name] = describeSymbol(checker, sym)
    }

    api[subpath] = exportsMap
  }

  return api
}

// What frontends build on: every subpath listed in package.json#exports, its
// exported names, whether each is a value or type, and its resolved TypeScript
// signature or members. A rename, accidental internal export, or signature
// break shows up here immediately.
//
// For an intentional change: run UPDATE_PUBLIC_API=1 bun test tests/public-api.test.ts,
// commit tests/fixtures/public-api.json with it, and note it in UPGRADE.md.
describe('public API snapshot', () => {
  test('keeps the exported surface across every package subpath, or says which changed', () => {
    const api = collectPublicApi()

    if (process.env.UPDATE_PUBLIC_API) {
      mkdirSync(dirname(fixturePath), { recursive: true })
      writeFileSync(fixturePath, `${JSON.stringify(api, null, 2)}\n`)
    }

    const expected = JSON.parse(readFileSync(fixturePath, 'utf8'))
    expect(api).toEqual(expected)
  })
})
