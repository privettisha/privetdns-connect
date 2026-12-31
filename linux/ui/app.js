(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const token = location.hash.slice(1);
  const input = $('hostname');
  const dialog = $('dialog');
  const validSession = /^[a-f0-9]{48}$/.test(token);
  const states = {
    checking: ['Проверяем…', 'Получаем состояние службы на этом компьютере.'],
    off: ['Отключён', 'Через PrivetDNS пойдут только запросы к доменам из списка.'],
    on: ['Подключён', 'Служба Smart DNS запущена. Обычные сайты используют DNS вашей сети.'],
    repair: ['Служба остановлена', 'Восстановите настройки сети и подключите Smart DNS заново.'],
    error: ['Статус неизвестен', 'Убедитесь, что PrivetDNS Connect запущен в терминале.'],
    install: ['Подключаем…', 'Проверяем соединение и настраиваем DNS. Оставьте терминал открытым.'],
    remove: ['Отключаем…', 'Возвращаем прежние настройки DNS. Оставьте терминал открытым.'],
  };
  let domains = [];
  let state = 'checking';
  let busy = false;

  async function api(path, body) {
    const read = body === undefined;
    let response;
    try {
      response = await fetch('/api/' + path, {
        method: read ? 'GET' : 'POST',
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'error',
        signal: read ? AbortSignal.timeout(8000) : undefined,
        headers: {'X-PrivetDNS-Session': token, ...(read ? {} : {'Content-Type': 'application/json'})},
        body: read ? undefined : JSON.stringify(body),
      });
    } catch {
      throw Error('Нет связи с приложением. Откройте адрес из терминала Connect.');
    }
    if (response.status === 403) throw Error('Сеанс завершён. Откройте новый адрес из терминала Connect.');
    const data = await response.json().catch(() => null);
    if (!data || !response.ok) throw Error(data?.error || 'Не удалось получить ответ от Connect.');
    return data;
  }

  function showMessage(text = '', invalid = false) {
    $('message').textContent = text;
    $('message').hidden = !text;
    input.setAttribute('aria-invalid', String(invalid));
  }
  function mask(visible = false) {
    input.type = visible ? 'text' : 'password';
    const label = visible ? 'Скрыть имя' : 'Показать имя';
    $('reveal').title = label;
    $('reveal').setAttribute('aria-label', label);
    $('reveal').querySelector('use').setAttribute('href', visible ? '#i-hide' : '#i-eye');
  }
  function render(next) {
    state = next;
    busy = ['checking','install','remove'].includes(state);
    document.body.dataset.state = state;
    document.body.setAttribute('aria-busy', String(busy));
    $('status').textContent = states[state][0];
    $('description').textContent = states[state][1];
    const installed = ['on','repair','remove'].includes(state);
    $('entry').hidden = !['off','install'].includes(state);
    $('restore').hidden = !installed;
    $('connect').hidden = installed || state === 'error';
    $('connect').disabled = state !== 'off';
    $('remove').hidden = !installed;
    $('remove').disabled = !installed || busy;
    $('remove').querySelector('span').textContent = state === 'repair' ? 'Восстановить DNS' :
      state === 'remove' ? 'Восстанавливаем DNS…' : 'Отключить';
    $('connect').querySelector('span').textContent = state === 'checking' ? 'Проверяем…' :
      state === 'install' ? 'Подключаем…' : 'Подключить';
    $('refresh').disabled = busy || !validSession;
    $('refresh').hidden = !validSession;
    ['hostname','paste','reveal','help'].forEach(id => $(id).disabled = state !== 'off');
    $('domains').disabled = !domains.length;
    $('count').textContent = domains.length || '';
    if (installed || state === 'error') input.value = '';
    if (state !== 'off') mask();
  }
  async function refresh(error = '') {
    try {
      const data = await api('status');
      if (typeof data.installed !== 'boolean' || typeof data.healthy !== 'boolean')
        throw Error('Ответ приложения неполный. Обновите статус.');
      domains = Array.isArray(data.domains) ? data.domains : [];
      render(data.installed ? (data.healthy ? 'on' : 'repair') : 'off');
      showMessage(error);
    } catch (e) {
      render('error');
      showMessage([error, e.message].filter(Boolean).join('\n'));
    }
  }
  $('refresh').onclick = () => {
    if (busy || !validSession) return;
    showMessage();
    render('checking');
    refresh();
  };
  async function operate(action, body) {
    if (busy || !validSession) return;
    render(action);
    showMessage();
    let error = '';
    try {
      await api(action, body);
      input.value = '';
    } catch (e) {
      error = e.message;
    }
    await refresh(error);
  }
  $('connect-form').onsubmit = event => {
    event.preventDefault();
    if (state !== 'off') return;
    const host = input.value.trim().toLowerCase().replace(/\.$/, '');
    if (!/^[a-z2-7]{32}\.dot\.privetdns\.ru$/.test(host)) {
      mask();
      showMessage('Нужно имя DoT из карточки Linux. Оно заканчивается на .dot.privetdns.ru.', true);
      input.focus();
      return;
    }
    operate('install', {host});
  };
  input.oninput = () => showMessage();
  $('reveal').onclick = () => mask(input.type === 'password');
  document.addEventListener('visibilitychange', () => { if (document.hidden) mask(); });
  $('paste').onclick = async () => {
    mask();
    try {
      const value = await navigator.clipboard.readText();
      if (state !== 'off') return;
      input.value = value.trim().slice(0, 160);
      showMessage(input.value ? '' : 'Скопируйте имя DoT из кабинета.');
    } catch {
      showMessage('Вставьте имя в поле с помощью Ctrl+V.');
    }
    input.focus();
  };

  function showDialog(id, title, focusId) {
    mask();
    $('dialog-title').textContent = title;
    ['tutorial','catalog','confirmation'].forEach(name => $(name).hidden = name !== id);
    dialog.showModal();
    $(focusId).focus();
  }
  $('help').onclick = () => showDialog('tutorial', 'Где взять имя DoT?', 'close');
  $('close').onclick = $('cancel').onclick = () => dialog.close();
  dialog.addEventListener('keydown', event => {
    if (event.key === 'Escape') {
      event.preventDefault();
      dialog.close();
    }
  });
  $('remove').onclick = () => {
    const repair = state === 'repair';
    $('confirm').textContent = repair ? 'Восстановить' : 'Отключить';
    showDialog('confirmation', repair ? 'Восстановить DNS?' : 'Отключить Smart DNS?', 'cancel');
  };
  $('confirm').onclick = () => {
    dialog.close();
    if (state === 'on' || state === 'repair') operate('remove', {});
  };
  function filterDomains() {
    const query = $('search').value.toLowerCase().trim().replace(/\.$/, '');
    const matches = domains.filter(domain => domain.includes(query) || query.endsWith('.' + domain));
    const items = (matches.length ? matches : ['Совпадений нет']).map(domain => {
      const li = document.createElement('li');
      li.textContent = domain;
      return li;
    });
    $('results').replaceChildren(...items);
    $('results').scrollTop = 0;
  }
  $('domains').onclick = () => {
    $('search').value = '';
    filterDomains();
    showDialog('catalog', 'Домены в этой версии', 'search');
  };
  $('search').oninput = filterDomains;
  if (validSession) {
    render('checking');
    refresh();
  } else {
    render('error');
    showMessage('Откройте адрес, который показан в терминале PrivetDNS Connect.');
  }
})();
