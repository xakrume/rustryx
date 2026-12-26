// @vitest-environment node
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { contrastRatio, evaluate, luminance, parseHex, parseThemes } from './contrast-lib.mjs'

const tokensCss = readFileSync(new URL('../src/styles/tokens.css', import.meta.url), 'utf8')

describe('contrast math', () => {
  it('matches the WCAG reference values', () => {
    expect(contrastRatio('#000000', '#ffffff')).toBeCloseTo(21, 5)
    expect(contrastRatio('#ffffff', '#ffffff')).toBeCloseTo(1, 5)
    // #767676 on white is the well known 4.54:1 boundary of AA text.
    expect(contrastRatio('#767676', '#ffffff')).toBeCloseTo(4.54, 2)
    expect(luminance('#fff')).toBeCloseTo(1, 5)
  })

  it('parses short hex and rejects values with alpha', () => {
    expect(parseHex('#0f0')).toEqual([0, 255, 0])
    expect(() => parseHex('#00000080')).toThrow()
    expect(() => parseHex('rgb(0 0 0)')).toThrow()
  })
})

describe('design tokens', () => {
  it('defines exactly the same color tokens in the light and the dark theme', () => {
    const { light, dark } = parseThemes(tokensCss)
    expect([...light.keys()].sort()).toEqual([...dark.keys()].sort())
    expect(light.size).toBeGreaterThan(30)
  })

  it('meets WCAG AA for every checked pair in both themes', () => {
    const { results, errors } = evaluate(tokensCss)
    expect(errors).toEqual([])
    const failing = results.filter((r) => !r.pass).map((r) => `${r.theme} ${r.fg} on ${r.bg}`)
    expect(failing).toEqual([])
    expect(results.some((r) => r.theme === 'light')).toBe(true)
    expect(results.some((r) => r.theme === 'dark')).toBe(true)
  })

  it('must_not_pass_a_low_contrast_pair', () => {
    // A mid gray such as #9aa3ad with white text is about 2.6:1: the checker has to reject it.
    const broken = tokensCss.replace('--color-accent: #17202a;', '--color-accent: #9aa3ad;')
    expect(broken).not.toBe(tokensCss)
    const { results } = evaluate(broken)
    const bad = results.filter((r) => !r.pass && r.theme === 'light' && r.fg === 'on-accent')
    expect(bad).toHaveLength(1)
  })

  it('must_not_accept_a_token_that_skips_the_proof', () => {
    const extra = tokensCss
      .replace('@theme {', '@theme {\n  --color-mystery: #123456;')
      .replace(
        '--color-background: #12171d;',
        '--color-background: #12171d;\n  --color-mystery: #654321;',
      )
    expect(parseThemes(extra).dark.has('mystery')).toBe(true)
    const { errors } = evaluate(extra)
    expect(errors.some((e) => e.startsWith('--color-mystery is not in any checked'))).toBe(true)
  })

  it('must_not_accept_a_theme_that_misses_a_token', () => {
    const broken = tokensCss.replace(/ {2}--color-chart-6: #4fd1e0;\n/, '')
    const { errors } = evaluate(broken)
    expect(errors.some((e) => e.includes('--color-chart-6'))).toBe(true)
  })

  it('must_not_pass_a_format_color_that_cannot_carry_its_label', () => {
    // A bright mustard such as #d2a63a under the white label is about 2.3:1.
    const broken = tokensCss.replace('--color-format-5: #94700f;', '--color-format-5: #d2a63a;')
    expect(broken).not.toBe(tokensCss)
    const { results } = evaluate(broken)
    const bad = results.filter((r) => !r.pass && r.theme === 'light' && r.bg === 'format-5')
    expect(bad.map((r) => r.fg)).toEqual(['on-format'])
  })

  it('proves every format color against its label, the page, a panel and the dock', () => {
    const { results } = evaluate(tokensCss)
    for (let i = 1; i <= 8; i += 1) {
      const name = `format-${i}`
      const light = results.filter((r) => r.theme === 'light' && (r.fg === name || r.bg === name))
      expect(light.map((r) => `${r.fg} on ${r.bg}`)).toEqual([
        `on-format on ${name}`,
        `${name} on background`,
        `${name} on card`,
        `${name} on muted`,
      ])
    }
  })

  it('keeps the focus ring on the signal color and proves attention text as text', () => {
    const themes = parseThemes(tokensCss)
    for (const tokens of Object.values(themes)) {
      expect(tokens.get('ring')).toBe(tokens.get('signal'))
    }
    const { results } = evaluate(tokensCss)
    const attention = results.filter((r) => r.fg === 'signal-text')
    expect(attention.length).toBeGreaterThan(0)
    expect(attention.every((r) => r.kind === 'text' && r.pass)).toBe(true)
    // The signal itself is a graphic color: it is never proven, or usable, as text.
    expect(results.filter((r) => r.fg === 'signal').every((r) => r.kind === 'ui')).toBe(true)
  })
})
