'use strict';

// Точечный ретест (↻) в таблице сервисов: обновляется только одна строка,
// остальные результаты и их порядок сохраняются.

const test = require('node:test');
const assert = require('node:assert/strict');

const { replaceServiceResult } = require('../web/app.js');

test('замена строки не теряет остальные сервисы', () => {
    const services = [
        { id: 'openai', name: 'OpenAI', country: 'US', availability: 'available' },
        { id: 'netflix', name: 'Netflix', country: 'DE', availability: 'region_blocked' },
        { id: 'youtube', name: 'YouTube', country: 'DE', availability: 'available' }
    ];
    const updated = { id: 'netflix', name: 'Netflix', country: 'FR', availability: 'available' };

    const result = replaceServiceResult(services, updated);

    assert.equal(result.length, 3);
    assert.deepEqual(result.map((item) => item.id), ['openai', 'netflix', 'youtube']);
    assert.equal(result[1], updated);
    assert.equal(result[0], services[0]);
    assert.equal(result[2], services[2]);
    assert.equal(result[0].country, 'US');
    assert.equal(result[2].country, 'DE');
});

test('исходный массив не мутируется', () => {
    const services = [{ id: 'one', country: 'US' }];
    const result = replaceServiceResult(services, { id: 'one', country: 'CA' });

    assert.notEqual(result, services);
    assert.equal(services[0].country, 'US');
    assert.equal(result[0].country, 'CA');
});

test('неизвестный id добавляется, не затирая существующие', () => {
    const services = [{ id: 'one', country: 'US' }];
    const result = replaceServiceResult(services, { id: 'two', country: 'DE' });

    assert.deepEqual(result.map((item) => item.id), ['one', 'two']);
});

test('пустой ответ не портит таблицу', () => {
    const services = [{ id: 'one', country: 'US' }];

    assert.deepEqual(replaceServiceResult(services, null), services);
    assert.deepEqual(replaceServiceResult(services, {}), services);
    assert.deepEqual(replaceServiceResult(null, { id: 'x' }), [{ id: 'x' }]);
});

test('невалидный список не ломает обновление', () => {
    assert.deepEqual(replaceServiceResult(undefined, { id: 'x' }), [{ id: 'x' }]);
    assert.deepEqual(replaceServiceResult('bad', null), []);
});
