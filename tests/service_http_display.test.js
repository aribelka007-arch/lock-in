'use strict';

// Проверка отображения HTTP-кода в таблице сервисов (web/app.js):
// резервная проверка не должна скрывать фактический ответ основного адреса.

const test = require('node:test');
const assert = require('node:assert/strict');

const { formatHttpStatus } = require('../web/app.js');

test('резервная проверка показывает оба HTTP-кода', () => {
    const result = formatHttpStatus({
        code: 200,
        primary_status_code: 403,
        fallback_url: 'https://claude.ai/favicon.ico'
    });

    assert.equal(result.text, '403 → 200');
    assert.match(result.title, /HTTP 403/);
    assert.match(result.title, /claude\.ai\/favicon\.ico/);
    assert.match(result.title, /HTTP 200/);
});

test('без резервной проверки остаётся один код', () => {
    assert.equal(formatHttpStatus({ code: 200 }).text, '200');
    assert.equal(formatHttpStatus({ code: 403 }).text, '403');
    assert.equal(formatHttpStatus({}).text, '—');
    assert.equal(formatHttpStatus({ code: 200 }).title, '');
});

test('основной код не дублируется, если он совпадает с итоговым', () => {
    const result = formatHttpStatus({
        code: 200,
        primary_status_code: 200,
        fallback_url: 'https://example.com/favicon.ico'
    });

    assert.equal(result.text, '200');
    assert.equal(result.title, '');
});

test('резервная проверка без кода показывает прочерк', () => {
    const result = formatHttpStatus({
        code: null,
        primary_status_code: 403,
        fallback_url: 'https://example.com/favicon.ico'
    });

    assert.equal(result.text, '403 → —');
});

test('401 с запросом авторизации получает честную подсказку', () => {
    const result = formatHttpStatus({ code: 401, auth_challenge: true });

    assert.equal(result.text, '401');
    assert.match(result.title, /запросил авторизацию/);
    assert.match(result.title, /не сетевая ошибка и не блокировка/);
    assert.match(result.title, /без входа не проверялся/);
});

test('обычный 401 без признаков авторизации не получает подсказку', () => {
    assert.equal(formatHttpStatus({ code: 401 }).title, '');
    assert.equal(formatHttpStatus({ code: 401, auth_challenge: false }).title, '');
});

test('auth_challenge не подставляет текст 401 при другом/пустом коде', () => {
    assert.equal(formatHttpStatus({ code: null, auth_challenge: true }).title, '');
    assert.equal(formatHttpStatus({ code: 403, auth_challenge: true }).title, '');
});
