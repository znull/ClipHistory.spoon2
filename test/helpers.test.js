'use strict'

const test = require('node:test')
const assert = require('node:assert/strict')
const crypto = require('node:crypto')
const fs = require('node:fs')
const path = require('node:path')
const Module = require('node:module')

// Stub node:sqlite when running on Node < 22.5
const origLoad = Module._load
Module._load = function(request) {
    if (request === 'node:sqlite') return { DatabaseSync: class MockDB {} }
    return origLoad.apply(this, arguments)
}

const spoonDir = path.resolve(__dirname, '..')
const spoon = require(path.join(spoonDir, 'init.js'))
const h = spoon._helpers
const sha256 = s => crypto.createHash('sha256').update(s).digest('hex')

test('spoon.json has required Hammerspoon 2 manifest fields', () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(spoonDir, 'spoon.json'), 'utf8'))
    for (const key of ['name', 'author', 'version', 'description']) {
        assert.equal(typeof manifest[key], 'string')
        assert.ok(manifest[key].trim().length > 0, `${key} must be non-empty`)
    }
    assert.equal(manifest.name, 'ClipHistory')
    assert.match(manifest.minimumHSVersion, /^\d+\.\d+\.\d+/)
})

test('Spoon exports match Hammerspoon 2 conventions', () => {
    assert.equal(typeof spoon, 'object')
    assert.notEqual(spoon, null)
    // hs.spoons.load() sets these from spoon.json; init.js must not export them
    for (const reserved of ['name', 'author', 'description', 'version']) {
        assert.equal(Object.prototype.hasOwnProperty.call(spoon, reserved), false)
    }
    assert.equal(typeof spoon.init, 'function')
    assert.equal(typeof spoon.start, 'function')
    assert.equal(typeof spoon.stop, 'function')
    assert.equal(typeof spoon.bindings, 'object')
    assert.equal(typeof spoon.bindings.toggle.pressed, 'function')
    assert.deepEqual(spoon.defaultHotkeys.toggle, [['cmd', 'shift'], 'c'])
    // init() must be safe and side-effect-free without hs globals
    assert.equal(spoon.init(), spoon)
    assert.equal(spoon.isRunning(), false)
})

test('UTF-8 encode/decode round-trips ASCII, multibyte, and emoji', () => {
    for (const sample of ['', 'hello world', 'café naïve', '日本語 🎉 🚀 👩🏽‍💻', 'a\nb\tc\uFFFC']) {
        const bytes = h.utf8Encode(sample)
        assert.equal(Buffer.from(bytes).toString('utf8'), sample)
        assert.equal(h.utf8DecodePure(bytes), sample)
    }
})

test('hashBytes handles small and chunked large payloads and detects single-bit changes', () => {
    const a = new Uint8Array([0, 1, 2, 255])
    const b = new Uint8Array([0, 1, 2, 254])
    assert.notEqual(h.hashBytes(a, sha256), h.hashBytes(b, sha256))

    const large = new Uint8Array(70000)
    for (let i = 0; i < large.length; i++) large[i] = i & 0xff
    const large2 = new Uint8Array(large)
    large2[69999] ^= 1
    assert.notEqual(h.hashBytes(large, sha256), h.hashBytes(large2, sha256))
})

test('hashItems ignores transient metadata UTIs', () => {
    const h1 = h.hashItems([{
        'public.utf8-plain-text': h.utf8Encode('abc'),
        'org.nspasteboard.source': h.utf8Encode('com.apple.Safari'),
    }], sha256)
    const h2 = h.hashItems([{
        'public.utf8-plain-text': h.utf8Encode('abc'),
        'org.nspasteboard.source': h.utf8Encode('org.mozilla.firefox'),
    }], sha256)
    assert.equal(h1, h2)
})

test('filterPersistableUTIs skips webarchives, dynamic UTIs, OLE metadata, and Word link quirk', () => {
    assert.deepEqual(
        h.filterPersistableUTIs([
            'public.utf8-plain-text',
            'com.apple.webarchive',
            'dyn.ah62d',
            'com.microsoft.ole.source.123',
            'public.html',
        ]),
        ['public.utf8-plain-text', 'public.html']
    )
    assert.deepEqual(
        h.filterPersistableUTIs([
            'public.utf8-plain-text',
            'com.microsoft.Link-Source',
            'com.microsoft.ObjectLink',
            'com.adobe.pdf',
        ]),
        ['public.utf8-plain-text']
    )
})

test('sanitizeTitle strips U+FFFC and formats special symbols', () => {
    assert.equal(h.sanitizeTitle('  a\tb\nc\uFFFC ', true), '··a⇥b⏎c·')
    assert.equal(h.sanitizeTitle('  a\tb\nc\uFFFC ', false), 'a b c')
})

test('parseHexColor parses 3/6/8-digit hex colors', () => {
    assert.equal(h.parseHexColor('#fff').normalized, '#FFFFFF')
    assert.equal(h.parseHexColor('1e90ff').normalized, '#1E90FF')
    assert.equal(h.parseHexColor('#ff000080').a, 128 / 255)
    assert.equal(h.parseHexColor('not-a-color'), null)
})

test('decodeFileURL strips file:// and decodes percent-encoding', () => {
    assert.equal(h.decodeFileURL('file:///Users/znull/My%20File.txt'), '/Users/znull/My File.txt')
})

test('filterRows supports exact, regexp, fuzzy, mixed, and image OCR search', () => {
    const rows = [
        { id: 1, title: 'Image (42.0 KB)', plain_text: null, ocr_text: 'Invoice #98765 Total $120.00', app_name: 'Preview' },
        { id: 2, title: 'hammerspoon config', plain_text: 'hammerspoon config', ocr_text: null, app_name: 'Neovim' },
        { id: 3, title: 'foo_bar_baz', plain_text: 'foo_bar_baz', ocr_text: null, app_name: 'Safari' },
    ]
    assert.deepEqual(h.filterRows(rows, '98765', 'exact').map(r => r.id), [1])
    assert.deepEqual(h.filterRows(rows, '^foo.*baz$', 'regexp').map(r => r.id), [3])
    assert.deepEqual(h.filterRows(rows, 'Invoice #\\d+', 'regexp').map(r => r.id), [1])
    assert.deepEqual(h.filterRows(rows, 'hmcfg', 'fuzzy').map(r => r.id), [2])
    assert.deepEqual(h.filterRows(rows, 'hmcfg', 'mixed').map(r => r.id), [2])
    assert.deepEqual(h.filterRows(rows, '[invalid', 'mixed').map(r => r.id), [])
})

test('computeChooserFrame handles cursor, center, and window modes with clamping', () => {
    const sf = { x: 0, y: 25, w: 1440, h: 875 }
    const cursor = h.computeChooserFrame('cursor', sf, 520, 400, { x: 1300, y: 800 }, null)
    assert.equal(cursor.x, 1440 - 520 - 8)
    assert.equal(cursor.y, 25 + 875 - 400 - 8)

    const centered = h.computeChooserFrame('center', sf, 520, 400, null, null)
    assert.equal(centered.x, (1440 - 520) / 2)

    const win = h.computeChooserFrame('window', sf, 520, 400, null, { x: 100, y: 100, w: 800, h: 600 })
    assert.equal(win.x, 100 + (800 - 520) / 2)
    assert.equal(win.y, 100 + (600 - 400) / 2)
})

test('computePreviewFrame prefers right, flips left near edge, and clamps y', () => {
    const sf = { x: 0, y: 25, w: 1440, h: 875 }
    const right = h.computePreviewFrame({ x: 100, y: 100, w: 520, h: 400 }, sf, 380, 380)
    assert.equal(right.x, 100 + 520 + 8)
    assert.equal(right.y, 100)

    const left = h.computePreviewFrame({ x: 900, y: 100, w: 520, h: 400 }, sf, 380, 380)
    assert.equal(left.x, 900 - 8 - 380)

    const bottom = h.computePreviewFrame({ x: 100, y: 700, w: 520, h: 180 }, sf, 380, 380)
    assert.equal(bottom.y, sf.y + sf.h - 380 - 8)
})
