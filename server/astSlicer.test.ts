import assert from 'node:assert/strict';
import test from 'node:test';
import { sliceProgramAst, validateTestCodeSyntax } from './astSlicer';

test('sliceProgramAst extracts real TypeScript backward/forward slices and branch predicates', async () => {
  const code = `
export interface CartItem {
  price: number;
  qty: number;
}

const TAX_RATE = 0.2;
const UNUSED_CONST = 999;

function helperRound(v: number): number {
  return Math.round(v * 100) / 100;
}

export function calculateCheckoutTotal(items: CartItem[], coupon?: string): number {
  let subtotal = 0;
  for (const item of items) {
    subtotal += item.price * item.qty;
  }
  if (coupon === 'VIP50') {
    subtotal *= 0.5;
  }
  if (subtotal > 1000) {
    subtotal -= 100;
  }
  return helperRound(subtotal * (1 + TAX_RATE));
}

export function checkoutHandler(items: CartItem[]) {
  return calculateCheckoutTotal(items, 'VIP50');
}
`;

  const slice = await sliceProgramAst({
    language: 'typescript',
    sourceCode: code,
    targetFunction: 'calculateCheckoutTotal',
  });

  assert.equal(slice.found, true);
  assert.equal(slice.syntaxValid, true);
  assert.equal(slice.parameters.length, 2);
  assert.equal(slice.parameters[0].name, 'items');
  assert.equal(slice.parameters[0].typeHint, 'CartItem[]');
  assert.equal(slice.parameters[1].optional, true);
  assert.ok(slice.backwardSliceSymbols.includes('CartItem'));
  assert.ok(slice.backwardSliceSymbols.includes('TAX_RATE'));
  assert.ok(slice.backwardSliceSymbols.includes('helperRound'));
  assert.ok(!slice.minimalCompilableSlice.includes('UNUSED_CONST'));
  assert.ok(slice.forwardSliceCallers.includes('checkoutHandler'));
  assert.ok(slice.branchPredicates.some((p) => p.extractedLiterals.includes('VIP50')));
  assert.ok(slice.branchPredicates.some((p) => p.extractedLiterals.includes(1000)));
});

test('sliceProgramAst parses real Python AST with predicates and callers', async () => {
  const pyCode = `
RATE_LIMIT = 10

def _clamp(v: int) -> int:
    return max(0, v)

def check_quota(used: int, tier: str = "free") -> bool:
    if tier == "enterprise":
        return True
    if used >= RATE_LIMIT:
        return False
    return _clamp(RATE_LIMIT - used) > 0

def api_entry(u: int):
    return check_quota(u)
`;

  const slice = await sliceProgramAst({
    language: 'python',
    sourceCode: pyCode,
    targetFunction: 'check_quota',
  });

  assert.equal(slice.found, true);
  assert.equal(slice.syntaxValid, true);
  assert.ok(slice.backwardSliceSymbols.includes('RATE_LIMIT'));
  assert.ok(slice.backwardSliceSymbols.includes('_clamp'));
  assert.ok(slice.forwardSliceCallers.includes('api_entry'));
  assert.ok(slice.branchPredicates.some((p) => p.extractedLiterals.includes('enterprise')));
});

test('validateTestCodeSyntax catches syntax errors before sandbox execution', async () => {
  const badTs = await validateTestCodeSyntax({
    language: 'typescript',
    testCode: 'import test from "node:test"; test("x", () => { const a = ; });',
  });
  assert.equal(badTs.valid, false);
  assert.ok(badTs.errors.length > 0);

  const goodPy = await validateTestCodeSyntax({
    language: 'python',
    testCode: 'import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1, 1)\n',
  });
  assert.equal(goodPy.valid, true);
});
