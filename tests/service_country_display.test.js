'use strict';

// Проверка бейджа страны в таблице сервисов (web/app.js): ISO-код и флаг
// берутся только при валидных данных, а фолбэк по IP маршрута помечается
// отдельно, чтобы не выдавать его за ответ сервиса.

const test = require('node:test');
const assert = require('node:assert/strict');

const { normalizeCountryCode, formatCountryBadge } = require('../web/app.js');

test('двухбуквенный ISO-код нормализуется в верхний регистр', () => {
    assert.equal(normalizeCountryCode('de'), 'DE');
    assert.equal(normalizeCountryCode('  ca  '), 'CA');
});

test('длинные названия и служебные коды не превращаются в страну', () => {
    for (const value of ['Germany', 'ROU', 'XX', 'T1', 'ZZ', 'AP', 'EU', '', null, 42, 'ß']) {
        assert.equal(normalizeCountryCode(value), '', `value: ${value}`);
    }
});

test('бейдж сервиса ссылается на локальный флаг 15×10', () => {
    const badge = formatCountryBadge({ country: 'de', country_source: 'service' });

    assert.equal(badge.text, 'DE');
    assert.equal(badge.code, 'DE');
    assert.equal(badge.flagSrc, 'flags/de.png');
    assert.equal(badge.hasFlag, true);
    assert.equal(badge.className, 'country-badge');
    assert.match(badge.title, /по заголовку\/редиректу\/телу ответа сервиса/);
});

test('фолбэк по IP маршрута визуально отличается и честно описан', () => {
    const badge = formatCountryBadge({ country: 'SG', country_source: 'route' });

    assert.equal(badge.text, 'SG');
    assert.equal(badge.className, 'country-badge is-route');
    assert.match(badge.title, /ipinfo/);
    assert.match(badge.title, /сервис страну не сообщил/);
});

test('без данных остаётся прочерк без запроса флага', () => {
    for (const service of [{}, { country: null }, { country: 'XX' }, { country: 'Germany' }]) {
        const badge = formatCountryBadge(service);
        assert.equal(badge.text, '—');
        assert.equal(badge.hasFlag, false);
        assert.equal(badge.flagSrc, '');
        assert.equal(badge.className, 'country-badge is-empty');
        assert.match(badge.title, /Страна не определена/);
    }
});

test('неизвестный источник не ломает бейдж', () => {
    const badge = formatCountryBadge({ country: 'US', country_source: 'guess' });

    assert.equal(badge.text, 'US');
    assert.equal(badge.className, 'country-badge');
    assert.doesNotMatch(badge.title, /ipinfo/);
});
