// Единые правила порта для UI и бэкенда (config.py / proxy_port.py):
// пустое значение — автопоиск, всё остальное должно быть целым числом
// от 1 до 65535 без знака и дробной части. 0 и выход за диапазон — ошибка.
const PROXY_PORT_MIN = 1;
const PROXY_PORT_MAX = 65535;

function validateProxyPort(value) {
    const raw = String(value === null || value === undefined ? '' : value).trim();
    if (!raw) {
        return { port: null, auto: true, error: null };
    }
    if (!/^[0-9]+$/.test(raw)) {
        return {
            port: null,
            auto: false,
            error: `Порт «${raw}» некорректен: укажите целое число от ${PROXY_PORT_MIN} до ${PROXY_PORT_MAX}.`
        };
    }
    const port = Number(raw);
    if (!Number.isSafeInteger(port) || port < PROXY_PORT_MIN || port > PROXY_PORT_MAX) {
        return {
            port: null,
            auto: false,
            error: `Порт ${raw} вне диапазона: укажите целое число от ${PROXY_PORT_MIN} до ${PROXY_PORT_MAX}.`
        };
    }
    return { port, auto: false, error: null };
}

// Режим «All Nodes» не реализован и отключён в интерфейсе. Историческое
// значение «all» трактуем как обычный Proxy, чтобы не обещать перебор узлов.
function normalizeCheckMode(mode) {
    return mode === 'proxy' || mode === 'all' ? 'proxy' : 'direct';
}

// HTTP-код для таблицы сервисов. Если доступность подтвердил резервный URL,
// показываем «403 → 200», чтобы фактический ответ основного адреса не терялся.
function formatHttpStatus(service) {
    const data = service || {};
    const hasCode = data.code !== undefined && data.code !== null && data.code !== '';
    const primaryCode = data.primary_status_code;
    const hasPrimary = primaryCode !== undefined && primaryCode !== null && primaryCode !== '';
    const fallbackUrl = data.fallback_url || '';
    const usedFallback = Boolean(fallbackUrl) && hasPrimary
        && (!hasCode || Number(primaryCode) !== Number(data.code));

    if (usedFallback) {
        return {
            text: `${primaryCode} → ${hasCode ? data.code : '—'}`,
            title: `Основной URL: HTTP ${primaryCode}; резервная проверка ${fallbackUrl}: HTTP ${hasCode ? data.code : '—'}`
        };
    }
    // 401 с запросом входа — полученный ответ сервиса, а не сетевая ошибка.
    // Полный доступ при этом не подтверждён: авторизацию не обходим.
    const authChallenge = Boolean(data.auth_challenge)
        && hasCode && Number(data.code) === 401;
    const authTitle = authChallenge
        ? 'Сервис ответил HTTP 401 и запросил авторизацию: это не сетевая ошибка и не блокировка, доступ без входа не проверялся'
        : '';
    return {
        text: hasCode ? String(data.code) : '—',
        title: authTitle
    };
}

// Страна берётся только из двухбуквенного ISO-кода. Служебные маркеры CDN
// (XX, T1) и длинные названия не превращаем в бейдж, чтобы не выдумывать
// страну; для неизвестного кода остаётся прочерк.
const COUNTRY_UNKNOWN_CODES = new Set(['XX', 'T1', 'ZZ', 'AP', 'A1', 'A2', 'O1', 'EU', 'UN']);

function normalizeCountryCode(value) {
    if (typeof value !== 'string') return '';
    // Проверяем исходную строку до upper(): иначе, например, «ß» станет «SS».
    const raw = value.trim();
    if (!/^[A-Za-z]{2}$/.test(raw)) return '';
    const code = raw.toUpperCase();
    if (COUNTRY_UNKNOWN_CODES.has(code)) return '';
    return code;
}

// Модель бейджа страны для таблицы сервисов. Флаг — локальный PNG 15×10 px
// из пака pixel-flags; если кода нет, флаг не запрашивается вовсе.
function formatCountryBadge(service) {
    const data = service || {};
    const code = normalizeCountryCode(data.country);
    if (!code) {
        return {
            text: '—',
            code: '',
            flagSrc: '',
            hasFlag: false,
            className: 'country-badge is-empty',
            title: 'Страна не определена: сервис не сообщил её, и подтверждённых данных о стране нет'
        };
    }
    const source = data.country_source === 'service' || data.country_source === 'route'
        ? data.country_source
        : '';
    const title = source === 'route'
        ? `Страна egress-IP по данным ipinfo: ${code} (сервис страну не сообщил)`
        : source === 'service'
            ? `Страна, которую видит сервис: ${code} (по заголовку/редиректу/телу ответа сервиса)`
            : `Страна, которую видит сервис: ${code}`;
    return {
        text: code,
        code,
        flagSrc: `flags/${code.toLowerCase()}.png`,
        hasFlag: true,
        className: source === 'route' ? 'country-badge is-route' : 'country-badge',
        title
    };
}

// Точечный ретест и потоковые события обновляют только одну строку:
// остальные результаты (включая страну и ошибки) должны сохраниться как есть.
function replaceServiceResult(services, service) {
    const list = Array.isArray(services) ? services.slice() : [];
    if (!service || !service.id) return list;
    const index = list.findIndex((item) => item && item.id === service.id);
    if (index >= 0) {
        list[index] = service;
    } else {
        list.push(service);
    }
    return list;
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        PROXY_PORT_MIN,
        PROXY_PORT_MAX,
        validateProxyPort,
        normalizeCheckMode,
        formatHttpStatus,
        normalizeCountryCode,
        formatCountryBadge,
        replaceServiceResult
    };
}

function onReady(fn) {
    // В автотестах Node DOM отсутствует: файл подключается только ради
    // чистых функций валидации.
    if (typeof document === 'undefined') return;
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', fn);
    } else {
        fn();
    }
}

onReady(() => {
    const state = {
        mode: 'direct',
        isRunning: false,
        services: [],
        filterQuery: '',
        renderScheduled: false,
        // id сервисов, которые сейчас перепроверяются точечно (↻).
        retesting: new Set(),
        // Токен текущего запуска: защищает от опоздавших событий прошлой проверки.
        runToken: null,
        // Настройки из бэкенда, явность выбора порта и последний маршрут.
        appInfo: null,
        portExplicit: false,
        portFromEnv: false,
        portError: null,
        lastTarget: null,
        lastDetection: null
    };

    const DEFAULT_PORT = 10809;
    const PORT_STORAGE_KEY = 'lockin.proxyPort';

    // Если бэкенд не ответил за это время, снова включаем кнопку, чтобы
    // пользователь мог повторить проверку без перезапуска приложения.
    // Запас больше худшего случая из трёх попыток на IP, DNS и сервисы.
    const CHECK_TIMEOUT_MS = 180000;

    const elements = {
        proxyPort: document.getElementById('proxy-port'),
        detectPortBtn: document.getElementById('detect-port-btn'),
        btnDirect: document.getElementById('btn-direct'),
        btnProxy: document.getElementById('btn-proxy'),
        runBtn: document.getElementById('run-btn'),
        refreshIpBtn: document.getElementById('refresh-ip-btn'),
        backendStatus: document.getElementById('backend-status'),
        backendStatusText: document.getElementById('backend-status-text'),
        appVersion: document.getElementById('app-version'),

        proxyTarget: document.getElementById('proxy-target'),
        proxyTargetNote: document.getElementById('proxy-target-note'),
        diagnosticsBtn: document.getElementById('diagnostics-btn'),

        valIp: document.getElementById('val-ip'),
        valLoc: document.getElementById('val-loc'),
        valOrg: document.getElementById('val-org'),
        valLat: document.getElementById('val-lat'),

        dnsCard: document.getElementById('dns-card'),
        dnsBadge: document.getElementById('dns-badge'),
        dnsMode: document.getElementById('dns-mode'),
        dnsResolver: document.getElementById('dns-resolver'),
        dnsLatency: document.getElementById('dns-latency'),
        dnsDetail: document.getElementById('dns-detail'),

        servicesCount: document.getElementById('services-count'),
        servicesTbody: document.getElementById('services-tbody'),
        serviceSearch: document.getElementById('service-search'),

        statusDot: document.getElementById('status-dot'),
        statusText: document.getElementById('status-text'),
        statusTimestamp: document.getElementById('status-timestamp'),
        progressFill: document.getElementById('progress-fill'),

        checkAlert: document.getElementById('check-alert'),
        checkAlertTitle: document.getElementById('check-alert-title'),
        checkAlertMessage: document.getElementById('check-alert-message'),
        checkAlertClose: document.getElementById('check-alert-close'),

        diagModal: document.getElementById('diag-modal'),
        diagText: document.getElementById('diag-text'),
        diagCopy: document.getElementById('diag-copy'),
        diagOpenLog: document.getElementById('diag-open-log'),
        diagClose: document.getElementById('diag-close'),
        diagDone: document.getElementById('diag-done'),
        diagNote: document.getElementById('diag-note')
    };

    let api = null;

    function createMockApi() {
        return {
            get_app_info: async () => ({
                app_name: 'LOCK.IN',
                version: '1.3',
                default_port: DEFAULT_PORT,
                proxy_host: '127.0.0.1',
                proxy_port: DEFAULT_PORT,
                port_from_env: false,
                candidates: [10809, 10808, 7897, 2080, 20808, 7890, 1080],
                default_mode: 'direct',
                log_path: 'Browser mode: log unavailable',
                data_dir: 'Browser mode',
                frozen: false
            }),
            detect_proxy_port: async () => ({
                host: '127.0.0.1',
                port: DEFAULT_PORT,
                open_port: DEFAULT_PORT,
                found: true,
                auto: true,
                proxy_url: `http://127.0.0.1:${DEFAULT_PORT}`,
                proxy_label: `127.0.0.1:${DEFAULT_PORT}`,
                message: 'Browser mode: демонстрационный прокси',
                candidates: [DEFAULT_PORT],
                probes: []
            }),
            get_diagnostics_report: async () => (
                'LOCK.IN 1.3 — отчёт диагностики (Browser mode)\n\n' +
                'Отчёт доступен в приложении: там же есть файл лога в LocalAppData.'
            ),
            open_log_folder: async () => false,
            run_check: async () => {
                await new Promise((r) => setTimeout(r, 700));
                return {
                    target: {
                        mode: 'proxy',
                        mode_label: 'Proxy (через локальный прокси)',
                        host: '127.0.0.1',
                        port: DEFAULT_PORT,
                        proxy_label: `127.0.0.1:${DEFAULT_PORT}`,
                        port_open: true
                    },
                    ip_info: {
                        success: true,
                        ip: '185.220.101.5',
                        country: 'DE',
                        region: 'Hesse',
                        city: 'Frankfurt',
                        asn: 'AS208395 BitLaunch',
                        provider: { asn: 'AS208395', name: 'BitLaunch' },
                        latency: 142
                    },
                    dns_info: {
                        success: true,
                        status: 'Признаков утечки не обнаружено',
                        mode: 'proxy',
                        mode_label: `через прокси 127.0.0.1:${DEFAULT_PORT}`,
                        resolver: '192.0.2.53',
                        latency: 38,
                        detail: 'Резолверы различаются: 192.0.2.53 через прокси и 198.51.100.53 напрямую; разные подсети и DNS-провайдеры. Признаков утечки не обнаружено'
                    },
                    results: [
                        { id: 'google', name: 'Google', status: 'Доступен', code: 200, latency: 45, reason: 'OK' },
                        { id: 'youtube', name: 'YouTube', status: 'Доступен', code: 200, latency: 52, reason: 'OK' }
                    ]
                };
            },
            retest_service: async (serviceId) => ({
                ok: true,
                service: {
                    id: serviceId,
                    name: serviceId,
                    status: 'Доступен',
                    badge: 'badge-success',
                    code: 200,
                    latency: Math.floor(Math.random() * 80) + 20,
                    reason: 'Browser mode: демонстрационный повторный ответ',
                    availability: 'available',
                    availability_confirmed: true,
                    unlocked: true,
                    country: 'DE',
                    country_source: 'route'
                },
                summary: {
                    level: 'ok',
                    title: 'Проверка успешно завершена',
                    message: 'Проверка успешно завершена',
                    detail: 'Все проверки прошли успешно',
                    errors: [],
                    warnings: []
                }
            })
        };
    }

    function syncApi() {
        if (window.pywebview && window.pywebview.api) {
            api = window.pywebview.api;
            if (elements.backendStatusText) {
                elements.backendStatusText.textContent = 'Pywebview Connected';
            }
            if (elements.backendStatus) {
                elements.backendStatus.classList.remove('is-mock');
                elements.backendStatus.classList.add('is-connected');
            }
            return true;
        }
        if (!api) {
            api = createMockApi();
        }
        if (elements.backendStatusText) {
            elements.backendStatusText.textContent = 'Browser Mode (Mock)';
        }
        if (elements.backendStatus) {
            elements.backendStatus.classList.remove('is-connected');
            elements.backendStatus.classList.add('is-mock');
        }
        return false;
    }

    syncApi();
    window.addEventListener('pywebviewready', syncApi);

    function parsePort(value, fallback = DEFAULT_PORT) {
        const result = validateProxyPort(value);
        return result.auto || result.error ? fallback : result.port;
    }

    function readStoredPort() {
        try {
            const raw = window.localStorage.getItem(PORT_STORAGE_KEY);
            if (!raw) return null;
            const result = validateProxyPort(raw);
            return result.auto || result.error ? null : result.port;
        } catch (err) {
            return null;
        }
    }

    function saveStoredPort(port) {
        try {
            window.localStorage.setItem(PORT_STORAGE_KEY, String(port));
        } catch (err) {
            // localStorage может быть недоступен в file:// — порт всё равно работает.
        }
    }

    function clearStoredPort() {
        try {
            window.localStorage.removeItem(PORT_STORAGE_KEY);
        } catch (err) {
            // Игнорируем: это только удобство, а не обязательная настройка.
        }
    }

    function setPortValue(value, explicit) {
        const result = validateProxyPort(value);
        if (result.error) {
            if (elements.proxyPort) elements.proxyPort.value = '';
            state.portExplicit = false;
            state.portError = result.error;
        } else {
            const port = result.auto ? DEFAULT_PORT : result.port;
            if (elements.proxyPort) elements.proxyPort.value = String(port);
            state.portExplicit = Boolean(explicit);
            state.portError = null;
        }
        state.lastTarget = null;
        updateTargetPreview();
        return result.port;
    }

    function setDetectBusy(busy) {
        if (!elements.detectPortBtn) return;
        elements.detectPortBtn.disabled = Boolean(busy);
        elements.detectPortBtn.textContent = busy ? 'Поиск...' : 'Авто';
        elements.detectPortBtn.setAttribute('aria-busy', busy ? 'true' : 'false');
    }

    // Показывает, куда реально уйдут запросы в выбранном режиме.
    function updateTargetPreview(target) {
        if (!elements.proxyTarget) return;
        const info = target || state.lastTarget;
        const noteEl = elements.proxyTargetNote;
        const setNote = (text, warning) => {
            if (!noteEl) return;
            noteEl.textContent = text;
            noteEl.classList.toggle('is-warning', Boolean(warning));
        };

        if (state.mode === 'direct') {
            elements.proxyTarget.textContent = 'Напрямую (Direct)';
            setNote('прокси не используется; запросы идут по системному маршруту (включая TUN, если он включён)', false);
            return;
        }

        if (info && info.error) {
            elements.proxyTarget.textContent = 'некорректный порт';
            setNote(info.error, true);
            return;
        }

        const inputCheck = validateProxyPort(elements.proxyPort?.value);
        const inputError = inputCheck.error || (inputCheck.auto ? state.portError : null);
        if (inputError) {
            elements.proxyTarget.textContent = 'некорректный порт';
            setNote(inputError, true);
            return;
        }

        const fallbackPort = inputCheck.auto ? DEFAULT_PORT : inputCheck.port;
        const port = info && info.port ? info.port : fallbackPort;
        const host = (info && info.host) || (state.appInfo && state.appInfo.proxy_host) || '127.0.0.1';
        const label = (info && info.proxy_label) || `${host}:${port}`;
        elements.proxyTarget.textContent = label;

        const modeNote = 'HTTP-прокси';
        if (info && info.port_open === false) {
            setNote('не найден — проверьте порт в клиенте или выберите Direct', true);
        } else if (info && info.port_open === true) {
            setNote(`${modeNote} · порт открыт`, false);
        } else {
            setNote(`${modeNote} · порт будет проверен при запуске`, false);
        }
    }

    function targetFromDetection(result) {
        if (!result) return null;
        const port = parsePort(result.port, DEFAULT_PORT);
        const host = result.host || (state.appInfo && state.appInfo.proxy_host) || '127.0.0.1';
        return {
            mode: state.mode,
            host,
            port,
            proxy_label: result.proxy_label || `${host}:${port}`,
            port_open: result.found,
            auto: true,
            message: result.message || ''
        };
    }

    // Серверный target — источник правды: он учитывает реально выбранный
    // (или автоматически найденный) порт. Явный порт пользователя не трогаем.
    function applyServerTarget(target) {
        if (!target) return;
        state.lastTarget = target;
        if (target.error) {
            state.portError = target.error;
            setStatus(target.error, 'error');
            showAlert('error', 'Некорректный порт прокси', target.error);
        } else if (target.auto) {
            const check = validateProxyPort(target.port);
            if (!check.error && !check.auto && elements.proxyPort) {
                elements.proxyPort.value = String(check.port);
                state.portExplicit = false;
                state.portFromEnv = false;
                state.portError = null;
            }
        }
        updateTargetPreview(target);
    }

    async function detectPort(options = {}) {
        const announce = options.announce !== false;
        syncApi();
        if (!api || typeof api.detect_proxy_port !== 'function') {
            if (announce) {
                showAlert('warning', 'Автоопределение недоступно', 'Откройте приложение LOCK.IN: в браузере локальные порты не проверяются.');
            }
            return null;
        }

        setDetectBusy(true);
        if (announce) setStatus('Ищу локальный прокси на 127.0.0.1...', 'active');
        try {
            const result = await api.detect_proxy_port();
            state.lastDetection = result || null;
            state.portExplicit = false;
            state.portFromEnv = false;
            state.portError = null;
            clearStoredPort();

            const port = parsePort(result && result.port, DEFAULT_PORT);
            if (elements.proxyPort) elements.proxyPort.value = String(port);
            state.lastTarget = targetFromDetection(result);
            updateTargetPreview();

            if (result && result.found) {
                const label = (state.lastTarget && state.lastTarget.proxy_label) || `127.0.0.1:${port}`;
                setStatus(`Прокси найден: ${label}`, 'success');
            } else {
                const message = (result && result.message)
                    || `Локальный прокси не найден. Оставлен порт ${port}: проверьте порт в клиенте или выберите режим Direct.`;
                setStatus(`Локальный прокси не найден — оставлен порт ${port}`, 'active');
                if (announce) showAlert('warning', 'Локальный прокси не найден', message);
            }
            return result;
        } catch (err) {
            const message = (err && (err.message || String(err))) || 'Ошибка автоподбора';
            setStatus(`Не удалось определить порт: ${message}`, 'error');
            if (announce) showAlert('error', 'Автоопределение порта не выполнено', message);
            return null;
        } finally {
            setDetectBusy(false);
        }
    }

    function waitForBackend(timeoutMs = 3000) {
        if (window.pywebview && window.pywebview.api) {
            syncApi();
            return Promise.resolve(true);
        }
        return new Promise((resolve) => {
            let settled = false;
            const finish = (ok) => {
                if (settled) return;
                settled = true;
                window.removeEventListener('pywebviewready', onReady);
                resolve(ok);
            };
            const onReady = () => {
                syncApi();
                finish(Boolean(window.pywebview && window.pywebview.api));
            };
            window.addEventListener('pywebviewready', onReady);
            setTimeout(() => {
                syncApi();
                finish(Boolean(window.pywebview && window.pywebview.api));
            }, timeoutMs);
        });
    }

    async function initialize() {
        await waitForBackend();
        syncApi();

        let info = null;
        try {
            if (api && typeof api.get_app_info === 'function') {
                info = await api.get_app_info();
            }
        } catch (err) {
            console.warn('Не удалось получить настройки приложения:', err);
        }
        state.appInfo = info || {};
        if (elements.appVersion && state.appInfo.version) {
            elements.appVersion.textContent = `v${state.appInfo.version}`;
        }
        const defaultPort = parsePort(state.appInfo.default_port, DEFAULT_PORT);
        const savedPort = readStoredPort();
        const envCheck = state.appInfo.port_from_env
            ? validateProxyPort(state.appInfo.proxy_port)
            : null;
        const envError = envCheck && (envCheck.error || envCheck.auto)
            ? `CLASH_PROXY_PORT задан некорректно: укажите целое число от ${PROXY_PORT_MIN} до ${PROXY_PORT_MAX} или уберите переменную окружения.`
            : null;

        if (savedPort !== null) {
            setPortValue(savedPort, true);
            setStatus(`Порт прокси сохранён вручную: ${savedPort}`, 'neutral');
            if (envError) {
                showAlert('error', 'Некорректный порт из CLASH_PROXY_PORT', envError);
            }
        } else if (envCheck) {
            if (envError) {
                if (elements.proxyPort) elements.proxyPort.value = '';
                state.portExplicit = false;
                state.portError = envError;
                updateTargetPreview();
                setStatus('CLASH_PROXY_PORT задан некорректно — проверьте переменную окружения', 'error');
                showAlert('error', 'Некорректный порт из CLASH_PROXY_PORT', envError);
            } else {
                state.portFromEnv = true;
                setPortValue(envCheck.port, true);
                setStatus(`Порт прокси из CLASH_PROXY_PORT: ${envCheck.port}`, 'neutral');
            }
        } else {
            setPortValue(defaultPort, false);
            await detectPort({ announce: false });
        }
        updateTargetPreview();
    }

    function setDiagNote(text, isError) {
        if (!elements.diagNote) return;
        elements.diagNote.textContent = text || '';
        elements.diagNote.classList.toggle('is-error', Boolean(isError));
    }

    function closeDiagnostics() {
        if (elements.diagModal) elements.diagModal.hidden = true;
    }

    async function openDiagnostics() {
        if (!elements.diagModal) return;
        elements.diagModal.hidden = false;
        setDiagNote('');
        if (elements.diagText) elements.diagText.value = 'Собираю отчёт...';
        syncApi();
        try {
            if (!api || typeof api.get_diagnostics_report !== 'function') {
                throw new Error('Диагностика доступна только в приложении LOCK.IN');
            }
            const report = await api.get_diagnostics_report();
            if (elements.diagText) elements.diagText.value = report || 'Отчёт пуст';
        } catch (err) {
            const message = (err && (err.message || String(err))) || 'Не удалось собрать отчёт';
            if (elements.diagText) elements.diagText.value = `Ошибка: ${message}`;
            setDiagNote(message, true);
        }
    }

    async function copyDiagnostics() {
        const text = elements.diagText ? elements.diagText.value : '';
        if (!text) {
            setDiagNote('Отчёт ещё не готов', true);
            return;
        }

        let copied = false;
        try {
            if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
                await navigator.clipboard.writeText(text);
                copied = true;
            }
        } catch (err) {
            copied = false;
        }

        if (!copied) {
            try {
                elements.diagText.focus();
                elements.diagText.select();
                copied = document.execCommand('copy');
            } catch (err) {
                copied = false;
            }
        }

        setDiagNote(
            copied
                ? 'Отчёт скопирован в буфер обмена.'
                : 'Не удалось скопировать автоматически: текст выделен, нажмите Ctrl+C.',
            !copied
        );
    }

    async function openLogFolder() {
        syncApi();
        try {
            if (!api || typeof api.open_log_folder !== 'function') {
                throw new Error('Открытие папки логов доступно только в приложении LOCK.IN');
            }
            const opened = await api.open_log_folder();
            if (opened) {
                setDiagNote('Папка логов открыта в проводнике.');
            } else {
                const path = (state.appInfo && state.appInfo.log_path) || 'см. отчёт выше';
                setDiagNote(`Не удалось открыть папку автоматически. Лог: ${path}`, true);
            }
        } catch (err) {
            const message = (err && (err.message || String(err))) || 'Не удалось открыть папку логов';
            setDiagNote(message, true);
        }
    }

    function setProgress(percent, indeterminate = false) {
        if (!elements.progressFill) return;
        if (indeterminate) {
            elements.progressFill.className = 'progress-bar-fill indeterminate';
            elements.progressFill.style.width = '';
        } else {
            elements.progressFill.className = 'progress-bar-fill';
            elements.progressFill.style.width = `${Math.max(0, Math.min(100, percent))}%`;
        }
    }

    function setStatus(text, type = 'active') {
        if (elements.statusText) {
            elements.statusText.textContent = text;
            elements.statusText.title = text;
        }
        if (elements.statusDot) elements.statusDot.className = `status-indicator ${type}`;
        if (elements.statusTimestamp) elements.statusTimestamp.textContent = new Date().toLocaleTimeString();
    }

    // Плашка ошибки в верхней части окна: видна сразу, без прокрутки вниз.
    function hideAlert() {
        if (!elements.checkAlert) return;
        elements.checkAlert.hidden = true;
    }

    function showAlert(level, title, message) {
        if (!elements.checkAlert) return;
        const safeLevel = level === 'warning' ? 'warning' : 'error';
        const safeTitle = title || (safeLevel === 'warning' ? 'Замечание проверки' : 'Ошибка проверки');
        const safeMessage = message || 'Подробности в логе приложения.';

        elements.checkAlert.className = `alert-banner alert-${safeLevel}`;
        if (elements.checkAlertTitle) elements.checkAlertTitle.textContent = safeTitle;
        if (elements.checkAlertMessage) {
            elements.checkAlertMessage.textContent = safeMessage;
            elements.checkAlertMessage.title = safeMessage;
        }
        elements.checkAlert.hidden = false;
    }

    function applySummary(summary) {
        if (!summary) return;
        if (summary.level === 'ok') {
            hideAlert();
            return;
        }
        showAlert(summary.level, summary.title, summary.detail || summary.message);
    }

    // События старого (уже перезапущенного или просроченного) запуска
    // игнорируем, иначе они перетирают результаты свежей проверки.
    function isStaleRun(detail) {
        const runId = detail && detail.run_id;
        return Boolean(runId) && runId !== state.runToken;
    }

    // Перед новым запуском убираем данные прошлой ноды: пока идёт проверка,
    // в окне не должен висеть старый IP, иначе кажется, что маршрут не сменился.
    function clearResults() {
        setChipText(elements.valIp, '—');
        setChipText(elements.valLoc, '—');
        setChipText(elements.valOrg, '—');
        setChipText(elements.valLat, '—');
    }

    function setChipText(el, text) {
        if (!el) return;
        const value = text || '—';
        el.textContent = value;
        // Полный текст доступен по наведению, если он обрезан по строкам
        el.title = value;
    }

    function renderIpInfo(info) {
        if (!info || !info.success) {
            setChipText(elements.valIp, 'Ошибка');
            setChipText(elements.valLoc, 'Нет данных');
            setChipText(elements.valOrg, '—');
            setChipText(elements.valLat, '—');
            return;
        }

        setChipText(elements.valIp, info.ip || '—');
        const locText = [info.city, info.region, info.country].filter(Boolean).join(', ');
        setChipText(elements.valLoc, locText || '—');
        setChipText(elements.valOrg, info.asn || info.provider?.name || info.org || '—');
        setChipText(elements.valLat, info.latency ? `${info.latency} мс` : '—');
    }

    const DNS_BADGES = {
        'Признаков утечки не обнаружено': 'badge-success',
        'Есть признаки возможной утечки': 'badge-warning',
        'Утечка обнаружена': 'badge-danger',
        'Ошибка': 'badge-danger',
        'Проверка...': 'badge-neutral'
    };

    function renderDnsInfo(info) {
        if (!elements.dnsCard) return;

        const status = info?.status
            || (info?.success ? 'Признаков утечки не обнаружено' : 'Ошибка');
        const badgeClass = DNS_BADGES[status] || 'badge-danger';

        if (elements.dnsBadge) {
            elements.dnsBadge.textContent = status;
            elements.dnsBadge.className = `badge ${badgeClass}`;
        }

        setChipText(elements.dnsMode, info?.mode_label || info?.mode || '—');
        setChipText(elements.dnsResolver, info?.resolver || '—');

        const hasLatency = info?.latency !== undefined && info?.latency !== null;
        setChipText(elements.dnsLatency, hasLatency ? `${info.latency} мс` : '—');

        const detail = info?.detail || info?.error || 'Нет данных';
        if (elements.dnsDetail) {
            elements.dnsDetail.textContent = detail;
            elements.dnsDetail.title = detail;
            elements.dnsDetail.classList.toggle('is-error', status === 'Ошибка');
        }
    }

    function setDnsLoading() {
        if (!elements.dnsCard) return;
        renderDnsInfo({
            status: 'Проверка...',
            mode_label: '—',
            resolver: '—',
            latency: null,
            detail: 'Проверяю, куда уходят DNS-запросы...'
        });
    }

    function escapeHtml(str) {
        if (str === null || str === undefined) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
    }

    const BADGE_CLASSES = ['badge-success', 'badge-warning', 'badge-danger', 'badge-neutral'];

    function resolveBadge(service) {
        if (!service) return 'badge-neutral';

        // Сервис сам сообщил о недоступности по региону: http-код может быть
        // 200, но доступность не подтверждена — не красим в «успех» даже
        // если бэкенд ошибочно прислал success-бейдж.
        if (service.availability === 'region_blocked' || service.region_blocked === true) {
            return 'badge-warning';
        }

        if (BADGE_CLASSES.includes(service.badge)) return service.badge;

        const hasCode = service.code !== undefined && service.code !== null && service.code !== '';
        const code = hasCode ? Number(service.code) : null;
        const status = String(service.status || '').toLowerCase();

        if (!hasCode || Number.isNaN(code) || code === 0 || /ошибка/.test(status)) {
            return 'badge-danger';
        }
        if (code === 401) return 'badge-warning';
        // 403 от сервиса — это полученный HTTP-ответ, а не доказанная
        // сетевая блокировка. Не красим его в «фатальный» красный.
        if (code === 403) return 'badge-warning';
        if (code === 200 || code === 204) return 'badge-success';
        if (service.unlocked === true) return 'badge-success';
        if (code >= 300 && code < 400) return 'badge-warning';
        if (/заблокирован|ограничен/.test(status)) return 'badge-danger';
        if (/доступен/.test(status)) return 'badge-success';
        if (code >= 400) return 'badge-warning';
        return 'badge-neutral';
    }

    function resolveIndicator(badgeClass) {
        if (badgeClass === 'badge-success') return 'success';
        if (badgeClass === 'badge-danger') return 'error';
        if (badgeClass === 'badge-warning') return 'active';
        return '';
    }

    function renderServicesNow() {
        state.renderScheduled = false;
        if (!elements.servicesTbody) return;

        const query = state.filterQuery.trim().toLowerCase();
        const filtered = query
            ? state.services.filter((s) => (s.name || '').toLowerCase().includes(query))
            : state.services;

        if (elements.servicesCount) {
            elements.servicesCount.textContent = `${filtered.length} / ${state.services.length}`;
        }

        if (filtered.length === 0) {
            elements.servicesTbody.innerHTML = `
                <tr>
                    <td colspan="7" style="text-align: center; color: var(--text-muted); padding: 24px;">
                        Сервисы не найдены или проверка ещё не запускалась
                    </td>
                </tr>
            `;
            return;
        }

        elements.servicesTbody.innerHTML = filtered.map((s) => {
            const statusText = s.status || 'Неизвестно';
            const badgeClass = resolveBadge(s);
            const indicatorClass = resolveIndicator(badgeClass);
            const latencyText = s.latency !== undefined && s.latency !== null ? `${s.latency} ms` : '—';
            const detailText = s.reason || s.error || '';
            const country = formatCountryBadge(s);
            // 403 → 200: основной адрес ответил отказом/антиботом, а доступность
            // подтвердил резервный URL. Показываем оба кода, чтобы не скрывать
            // фактический ответ основного адреса.
            const httpStatus = formatHttpStatus(s);
            const retestBusy = state.retesting.has(s.id);
            const retestDisabled = state.isRunning || state.retesting.size > 0;

            return `
                <tr>
                    <td style="font-weight: 500;">${escapeHtml(s.name)}</td>
                    <td>
                        <span class="${country.className}" title="${escapeHtml(country.title)}" aria-label="${escapeHtml(country.title)}">
                            ${country.hasFlag ? `<img class="country-flag" src="${country.flagSrc}" alt="" width="15" height="10" loading="lazy" onerror="this.remove()">` : ''}
                            <span class="country-code mono">${escapeHtml(country.text)}</span>
                        </span>
                    </td>
                    <td>
                        <span class="badge ${badgeClass}">
                            <span class="status-indicator ${indicatorClass}"></span>
                            ${escapeHtml(statusText)}
                        </span>
                    </td>
                    <td class="mono"${httpStatus.title ? ` title="${escapeHtml(httpStatus.title)}"` : ''}>${escapeHtml(httpStatus.text)}</td>
                    <td class="mono">${escapeHtml(latencyText)}</td>
                    <td><div class="cell-details" title="${escapeHtml(detailText)}">${escapeHtml(detailText)}</div></td>
                    <td class="retest-cell">
                        <button type="button" class="retest-btn${retestBusy ? ' is-busy' : ''}" data-retest-id="${escapeHtml(s.id)}" title="Повторить проверку этого сервиса" aria-label="Повторить проверку ${escapeHtml(s.name || s.id)}" aria-busy="${retestBusy ? 'true' : 'false'}"${retestDisabled ? ' disabled' : ''}>↻</button>
                    </td>
                </tr>
            `;
        }).join('');
    }

    function scheduleRenderServices() {
        if (state.renderScheduled) return;
        state.renderScheduled = true;
        requestAnimationFrame(renderServicesNow);
    }

    function showSkeleton() {
        if (!elements.servicesTbody) return;
        elements.servicesTbody.innerHTML = `
            <tr class="skeleton-row"><td><div class="skeleton-bar w-70"></div></td><td><div class="skeleton-bar w-30"></div></td><td><div class="skeleton-bar w-50"></div></td><td><div class="skeleton-bar w-30"></div></td><td><div class="skeleton-bar w-40"></div></td><td><div class="skeleton-bar w-90"></div></td><td><div class="skeleton-bar w-30"></div></td></tr>
            <tr class="skeleton-row"><td><div class="skeleton-bar w-80"></div></td><td><div class="skeleton-bar w-30"></div></td><td><div class="skeleton-bar w-40"></div></td><td><div class="skeleton-bar w-30"></div></td><td><div class="skeleton-bar w-50"></div></td><td><div class="skeleton-bar w-70"></div></td><td><div class="skeleton-bar w-30"></div></td></tr>
            <tr class="skeleton-row"><td><div class="skeleton-bar w-60"></div></td><td><div class="skeleton-bar w-30"></div></td><td><div class="skeleton-bar w-50"></div></td><td><div class="skeleton-bar w-30"></div></td><td><div class="skeleton-bar w-40"></div></td><td><div class="skeleton-bar w-80"></div></td><td><div class="skeleton-bar w-30"></div></td></tr>
        `;
    }

    window.addEventListener('check-progress', (e) => {
        const detail = e.detail || {};
        if (isStaleRun(detail)) return;
        syncApi();
        if (detail.target) {
            applyServerTarget(detail.target);
            if (
                detail.target.mode !== 'direct'
                && detail.target.port_open === false
                && !detail.target.error
            ) {
                showAlert(
                    'warning',
                    'Локальный прокси не найден',
                    detail.target.message
                        || 'Порт не отвечает: проверьте, запущен ли клиент и совпадает ли порт, либо выберите режим Direct.'
                );
            }
        }
        if (detail.message && !(detail.target && detail.target.error)) {
            setStatus(detail.message, 'active');
        }
        if (detail.progress !== undefined) setProgress(detail.progress, false);
        if (detail.ip_info) renderIpInfo(detail.ip_info);
    });

    window.addEventListener('dns-result', (e) => {
        const detail = e.detail || {};
        if (isStaleRun(detail)) return;
        syncApi();
        if (detail.dns_info) renderDnsInfo(detail.dns_info);
        if (detail.message) setStatus(detail.message, 'active');
        if (detail.progress !== undefined) setProgress(detail.progress, false);
    });

    window.addEventListener('service-result', (e) => {
        const detail = e.detail || {};
        if (isStaleRun(detail)) return;
        if (detail.service) {
            state.services = replaceServiceResult(state.services, detail.service);
            scheduleRenderServices();
        }
        if (detail.progress !== undefined) {
            setProgress(detail.progress, false);
        }
    });

    // Немедленный сбой (IP/DNS) — показываем, не дожидаясь конца проверки.
    window.addEventListener('check-alert', (e) => {
        const detail = e.detail || {};
        if (isStaleRun(detail)) return;
        showAlert(detail.level, detail.title, detail.message);
    });

    // Итоговая сводка: закрашивает/скрывает плашку после завершения.
    window.addEventListener('check-finished', (e) => {
        const detail = e.detail || {};
        if (isStaleRun(detail)) return;
        if (detail.summary) applySummary(detail.summary);
    });

    function setMode(mode) {
        // Кнопка All Nodes отключена: в состояние попадают только Direct/Proxy.
        state.mode = normalizeCheckMode(mode);
        [elements.btnDirect, elements.btnProxy].forEach((btn) => {
            if (btn) btn.classList.remove('active');
        });
        if (state.mode === 'direct' && elements.btnDirect) elements.btnDirect.classList.add('active');
        if (state.mode === 'proxy' && elements.btnProxy) elements.btnProxy.classList.add('active');
        updateTargetPreview();
    }

    if (elements.btnDirect) elements.btnDirect.addEventListener('click', () => setMode('direct'));
    if (elements.btnProxy) elements.btnProxy.addEventListener('click', () => setMode('proxy'));

    if (elements.proxyPort) {
        elements.proxyPort.addEventListener('input', () => {
            const check = validateProxyPort(elements.proxyPort.value);
            state.portExplicit = !check.auto;
            state.portFromEnv = false;
            state.portError = check.error || null;
            state.lastTarget = null;
            state.lastDetection = null;
            updateTargetPreview();
        });
        elements.proxyPort.addEventListener('change', () => {
            const check = validateProxyPort(elements.proxyPort.value);
            state.portFromEnv = false;
            state.lastTarget = null;
            state.lastDetection = null;
            if (check.error) {
                // Некорректный явный порт не заменяем молча на 10809.
                state.portExplicit = true;
                state.portError = check.error;
                setStatus(check.error, 'error');
                showAlert('error', 'Некорректный порт прокси', check.error);
                updateTargetPreview();
                return;
            }
            state.portError = null;
            if (check.auto) {
                state.portExplicit = false;
                clearStoredPort();
            } else {
                elements.proxyPort.value = String(check.port);
                state.portExplicit = true;
                saveStoredPort(check.port);
            }
            updateTargetPreview();
        });
    }
    if (elements.detectPortBtn) {
        elements.detectPortBtn.addEventListener('click', () => detectPort({ announce: true }));
    }
    if (elements.diagnosticsBtn) {
        elements.diagnosticsBtn.addEventListener('click', openDiagnostics);
    }
    if (elements.diagClose) elements.diagClose.addEventListener('click', closeDiagnostics);
    if (elements.diagDone) elements.diagDone.addEventListener('click', closeDiagnostics);
    if (elements.diagCopy) elements.diagCopy.addEventListener('click', copyDiagnostics);
    if (elements.diagOpenLog) elements.diagOpenLog.addEventListener('click', openLogFolder);
    if (elements.diagModal) {
        elements.diagModal.addEventListener('click', (e) => {
            if (e.target === elements.diagModal) closeDiagnostics();
        });
    }
    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && elements.diagModal && !elements.diagModal.hidden) {
            closeDiagnostics();
        }
    });

    async function retestService(serviceId) {
        if (!serviceId || state.isRunning || state.retesting.has(serviceId)) return;
        syncApi();

        if (!api || typeof api.retest_service !== 'function') {
            showAlert(
                'warning',
                'Повторная проверка недоступна',
                'Откройте приложение LOCK.IN: в браузере сетевые проверки не выполняются.'
            );
            return;
        }

        const portCheck = validateProxyPort(elements.proxyPort?.value);
        const portError = portCheck.error || (portCheck.auto ? state.portError : null);
        if (portError) {
            setStatus(portError, 'error');
            showAlert('error', 'Некорректный порт прокси', portError);
            return;
        }

        const current = state.services.find((s) => s && s.id === serviceId);
        const name = (current && current.name) || serviceId;
        const runToken = `retest-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
        const port = portCheck.auto ? null : portCheck.port;
        const mode = normalizeCheckMode(state.mode);

        state.retesting.add(serviceId);
        scheduleRenderServices();
        setStatus(`Повторная проверка: ${name}...`, 'active');

        try {
            const res = await api.retest_service(serviceId, port, mode, runToken);
            if (!res || res.ok === false || !res.service) {
                throw new Error((res && res.error) || 'Пустой ответ от бэкенда');
            }
            // Обновляем только эту строку: остальные результаты не трогаем.
            state.services = replaceServiceResult(state.services, res.service);
            renderServicesNow();
            if (res.target) applyServerTarget(res.target);
            if (res.summary) applySummary(res.summary);
            const level = res.summary && res.summary.level;
            const statusType = level === 'error' ? 'error' : (level === 'warning' ? 'active' : 'success');
            setStatus(`Сервис ${res.service.name || name} перепроверен`, statusType);
        } catch (err) {
            console.error(err);
            const message = (err && (err.message || String(err))) || 'Ошибка связи';
            showAlert('error', 'Повторная проверка не выполнена', message);
            setStatus(`Ошибка повторной проверки: ${message}`, 'error');
        } finally {
            state.retesting.delete(serviceId);
            scheduleRenderServices();
        }
    }

    async function runCheck() {
        if (state.isRunning) return;
        if (state.retesting.size > 0) {
            setStatus('Дождитесь завершения точечной проверки сервиса', 'active');
            return;
        }
        syncApi();

        const portCheck = validateProxyPort(elements.proxyPort?.value);
        const portError = portCheck.error || (portCheck.auto ? state.portError : null);
        if (portError) {
            setStatus(portError, 'error');
            showAlert('error', 'Некорректный порт прокси', portError);
            return;
        }

        const runToken = `run-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
        state.runToken = runToken;
        state.isRunning = true;
        state.services = [];
        hideAlert();
        if (elements.runBtn) elements.runBtn.disabled = true;

        const port = portCheck.auto ? null : portCheck.port;
        // Группа не выбирается в интерфейсе: бэкенд не переключает группы.
        const group = '';
        const mode = normalizeCheckMode(state.mode);
        if (state.portExplicit && !state.portFromEnv && port !== null) saveStoredPort(port);
        const modeLabel = mode === 'proxy' ? 'Proxy' : 'Direct';
        const portLabel = port > 0 ? `порт ${port}` : 'порт будет определён автоматически';

        // Старые значения стираем сразу: иначе до конца проверки в окне
        // висит IP предыдущей ноды и кажется, что маршрут не переключился.
        clearResults();
        renderServicesNow();
        showSkeleton();
        setProgress(0, true);
        setDnsLoading();
        updateTargetPreview();
        setStatus(`Запуск проверки (режим: ${modeLabel}, ${portLabel})...`, 'active');

        // Страховка от зависшего запроса: через две минуты возвращаем
        // управление в окно, чтобы проверку можно было повторить без
        // перезапуска приложения.
        const watchdog = setTimeout(() => {
            if (state.runToken !== runToken) return;
            state.runToken = null;
            state.isRunning = false;
            if (elements.runBtn) elements.runBtn.disabled = false;
            setProgress(100, false);
            showAlert(
                'error',
                'Проверка не ответила',
                'За три минуты не пришёл ответ. Нажмите «Запустить проверку» ещё раз — перезапускать приложение не нужно.'
            );
            setStatus('Проверка не ответила за 3 минуты — запустите ещё раз', 'error');
            try {
                if (api && typeof api.cancel_check === 'function') api.cancel_check();
            } catch (cancelErr) {
                console.warn('Не удалось остановить проверку:', cancelErr);
            }
            // Кнопки ↻ были отрисованы с disabled, пока шёл прогон:
            // перерисовываем таблицу уже после снятия флага.
            scheduleRenderServices();
        }, CHECK_TIMEOUT_MS);

        try {
            const res = await api.run_check(port, group, mode, runToken);
            if (state.runToken !== runToken) return; // запуск уже неактуален
            if (!res) throw new Error('Пустой ответ от бэкенда');

            if (res.target) {
                applyServerTarget(res.target);
            }
            if (res.ip_info) renderIpInfo(res.ip_info);
            if (res.dns_info) renderDnsInfo(res.dns_info);
            // Пустой список — тоже валидный результат (например, фатальная
            // ошибка проверки): таблицу всё равно перерисовываем, иначе она
            // останется со скелетоном до перезапуска.
            state.services = Array.isArray(res.results) ? res.results : [];
            renderServicesNow();
            setProgress(100, false);
            if (res.summary) {
                applySummary(res.summary);
                const statusType = res.summary.level === 'error'
                    ? 'error'
                    : (res.summary.level === 'warning' ? 'active' : 'success');
                setStatus(res.summary.message, statusType);
            } else if (res.ip_info && res.ip_info.success === false) {
                setStatus(`Проверка завершена: ${res.ip_info.error || 'не удалось определить IP'}`, 'error');
            } else if (res.dns_info && res.dns_info.success === false) {
                setStatus(`Проверка завершена, но DNS: ${res.dns_info.detail || 'ошибка'}`, 'error');
            } else {
                setStatus('Проверка успешно завершена', 'success');
            }

            if (
                res.target
                && res.target.mode !== 'direct'
                && res.target.port_open === false
                && !res.target.error
                && (!res.summary || res.summary.level === 'ok')
            ) {
                showAlert(
                    'warning',
                    'Локальный прокси не найден',
                    res.target.message
                        || 'Порт не отвечает: проверьте, запущен ли клиент и совпадает ли порт, либо выберите режим Direct.'
                );
            }
        } catch (err) {
            if (state.runToken !== runToken) return;
            console.error(err);
            const message = (err && (err.message || String(err))) || 'Ошибка связи';
            showAlert('error', 'Проверка не выполнена', message);
            setStatus(`Ошибка: ${message}`, 'error');
            renderIpInfo({ success: false, error: message });
            renderDnsInfo({
                status: 'Ошибка',
                mode_label: '—',
                resolver: '—',
                latency: null,
                detail: message
            });
            state.services = [];
            renderServicesNow();
            setProgress(100, false);
        } finally {
            clearTimeout(watchdog);
            if (state.runToken === runToken) {
                state.isRunning = false;
                if (elements.runBtn) elements.runBtn.disabled = false;
                // Финальный рендер в try/catch выполняется, пока isRunning
                // ещё true, поэтому кнопки ↻ могли остаться disabled.
                scheduleRenderServices();
            }
        }
    }

    if (elements.runBtn) elements.runBtn.addEventListener('click', runCheck);
    if (elements.refreshIpBtn) elements.refreshIpBtn.addEventListener('click', runCheck);
    if (elements.checkAlertClose) elements.checkAlertClose.addEventListener('click', hideAlert);

    if (elements.serviceSearch) {
        elements.serviceSearch.addEventListener('input', (e) => {
            state.filterQuery = e.target.value || '';
            scheduleRenderServices();
        });
    }

    if (elements.servicesTbody) {
        elements.servicesTbody.addEventListener('click', (e) => {
            const button = e.target.closest('button[data-retest-id]');
            if (!button || !elements.servicesTbody.contains(button)) return;
            retestService(button.dataset.retestId);
        });
    }

    setStatus('Готов к работе', 'neutral');
    initialize();
});
