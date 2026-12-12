'use strict';

// Проверка единых правил порта в web/app.js (зеркало config.py).

const test = require('node:test');
const assert = require('node:assert/strict');

const {
    PROXY_PORT_MIN,
    PROXY_PORT_MAX,
    validateProxyPort,
    normalizeCheckMode
} = require('../web/app.js');

test('пустое значение означает автопоиск', () => {
    for (const value of [null, undefined, '', '   ']) {
        const result = validateProxyPort(value);
        assert.equal(result.auto, true);
        assert.equal(result.port, null);
        assert.equal(result.error, null);
    }
});

test('корректные порты принимаются', () => {
    for (const value of [1, 10809, '10809', ' 1 ', 65535, '65535', 10809.0]) {
        const result = validateProxyPort(value);
        assert.equal(result.error, null);
        assert.equal(result.auto, false);
        assert.equal(result.port, Number(value));
    }
    assert.equal(PROXY_PORT_MIN, 1);
    assert.equal(PROXY_PORT_MAX, 65535);
});

test('0, выход за диапазон и нечисловые значения отклоняются', () => {
    const values = [
        0,
        -1,
        65536,
        '0',
        '-1',
        '65536',
        'abc',
        '10809.5',
        '+10809',
        '1e4',
        true,
        10809.5
    ];
    for (const value of values) {
        const result = validateProxyPort(value);
        assert.equal(result.port, null, `value=${String(value)}`);
        assert.equal(result.auto, false, `value=${String(value)}`);
        assert.ok(result.error, `value=${String(value)}`);
    }
});

test('недоступный All Nodes не попадает в режим проверки', () => {
    // Кнопка All Nodes отключена: историческое значение «all» ведёт себя как Proxy.
    assert.equal(normalizeCheckMode('proxy'), 'proxy');
    assert.equal(normalizeCheckMode('all'), 'proxy');
    assert.equal(normalizeCheckMode('direct'), 'direct');
    assert.equal(normalizeCheckMode(''), 'direct');
    assert.equal(normalizeCheckMode(undefined), 'direct');
    assert.equal(normalizeCheckMode('unknown'), 'direct');
});
