(function () {
  'use strict';

  var THEME_KEY = 'fr_ui_theme';
  var LOGO_KEY = 'fr_custom_logo';
  var DEFAULT_LOGO = '/static/logo-mark.png';
  var META = {
    pixel: '像素复古',
    apple: '苹果极简',
    deepseek: 'DeepSeek 蓝',
    openai: 'OpenAI 黑白',
    yiming: '一鸣乳品',
    dark: '暗夜极客'
  };

  function normalizeTheme(v) {
    return Object.prototype.hasOwnProperty.call(META, v) ? v : 'pixel';
  }

  function readStoredTheme() {
    try {
      return normalizeTheme(window.localStorage.getItem(THEME_KEY) || 'pixel');
    } catch (e) {
      return 'pixel';
    }
  }

  function readStoredLogo() {
    try {
      var v = window.localStorage.getItem(LOGO_KEY) || '';
      return v.indexOf('data:image/') === 0 ? v : '';
    } catch (e) {
      return '';
    }
  }

  document.documentElement.setAttribute('data-ui-theme', readStoredTheme());
  document.documentElement.setAttribute('data-custom-logo', readStoredLogo() ? '1' : '0');

  function applyLogoToDom(customDataUrl) {
    var src = customDataUrl || DEFAULT_LOGO;
    document.documentElement.setAttribute('data-custom-logo', customDataUrl ? '1' : '0');
    var logos = document.querySelectorAll('img[data-app-logo]');
    for (var i = 0; i < logos.length; i++) {
      if (logos[i].getAttribute('src') !== src) logos[i].setAttribute('src', src);
    }
    var preview = document.getElementById('logo-preview-img');
    if (preview) preview.setAttribute('src', src);
    var label = document.getElementById('logo-current-label');
    if (label) label.textContent = customDataUrl ? '自定义 Logo（已在当前浏览器生效）' : '默认内置 Logo';
  }

  function syncThemeCards(key) {
    var cards = document.querySelectorAll('.theme-card[data-theme-choice]');
    for (var i = 0; i < cards.length; i++) {
      var on = cards[i].getAttribute('data-theme-choice') === key;
      cards[i].classList.toggle('is-active', on);
      cards[i].setAttribute('aria-pressed', on ? 'true' : 'false');
    }
    var label = document.getElementById('theme-current-name');
    if (label) label.textContent = META[key];
  }

  function applyTheme(rawKey, persist) {
    var key = normalizeTheme(rawKey);
    document.documentElement.setAttribute('data-ui-theme', key);
    if (persist) {
      try { window.localStorage.setItem(THEME_KEY, key); } catch (e) {}
    }
    syncThemeCards(key);
    var note = document.getElementById('theme-status-note');
    if (note && persist) {
      note.textContent = '已切换为「' + META[key] + '」并自动保存到本机浏览器，刷新页面或重新登录后依然生效。';
    }
    window.requestAnimationFrame(function () {
      window.dispatchEvent(new Event('resize'));
    });
  }

  function saveCustomLogo(dataUrl) {
    try {
      window.localStorage.setItem(LOGO_KEY, dataUrl);
      return true;
    } catch (e) {
      return false;
    }
  }

  function clearStoredLogo() {
    try { window.localStorage.removeItem(LOGO_KEY); } catch (e) {}
  }

  function readRasterFile(file) {
    return new Promise(function (resolve, reject) {
      var url = URL.createObjectURL(file);
      var img = new Image();
      img.onload = function () {
        try {
          var w = img.naturalWidth || img.width || 128;
          var h = img.naturalHeight || img.height || 128;
          if (!w || !h) throw new Error('图片尺寸无效');
          var scale = Math.min(1, 128 / Math.max(w, h));
          var cw = Math.max(1, Math.round(w * scale));
          var ch = Math.max(1, Math.round(h * scale));
          var canvas = document.createElement('canvas');
          canvas.width = cw;
          canvas.height = ch;
          var ctx = canvas.getContext('2d');
          ctx.drawImage(img, 0, 0, cw, ch);
          URL.revokeObjectURL(url);
          resolve(canvas.toDataURL('image/png'));
        } catch (err) {
          URL.revokeObjectURL(url);
          reject(err);
        }
      };
      img.onerror = function () {
        URL.revokeObjectURL(url);
        reject(new Error('图片文件无法解析'));
      };
      img.src = url;
    });
  }

  function readSvgFile(file) {
    return new Promise(function (resolve, reject) {
      var reader = new FileReader();
      reader.onload = function () {
        var s = String(reader.result || '');
        if (s.indexOf('data:image/svg+xml') !== 0 || s.length > 256 * 1024) {
          reject(new Error('SVG 文件过大或格式不正确（上限 256KB）'));
          return;
        }
        resolve(s);
      };
      reader.onerror = function () { reject(new Error('读取 SVG 文件失败')); };
      reader.readAsDataURL(file);
    });
  }

  function bindUi() {
    var currentTheme = normalizeTheme(document.documentElement.getAttribute('data-ui-theme'));
    applyTheme(currentTheme, false);
    applyLogoToDom(readStoredLogo());

    var cards = document.querySelectorAll('.theme-card[data-theme-choice]');
    for (var i = 0; i < cards.length; i++) {
      cards[i].addEventListener('click', function () {
        applyTheme(this.getAttribute('data-theme-choice'), true);
      });
    }

    var resetThemeBtn = document.getElementById('btn-reset-ui-theme');
    if (resetThemeBtn) {
      resetThemeBtn.addEventListener('click', function () { applyTheme('pixel', true); });
    }

    var fileInput = document.getElementById('logo-file-input');
    var uploadBtn = document.getElementById('btn-upload-logo');
    var resetLogoBtn = document.getElementById('btn-reset-logo');
    var logoNote = document.getElementById('logo-status-note');

    function setLogoNote(text) {
      if (logoNote) logoNote.textContent = text;
    }

    if (uploadBtn && fileInput) {
      uploadBtn.addEventListener('click', function () { fileInput.click(); });
      fileInput.addEventListener('change', function () {
        var file = fileInput.files && fileInput.files[0];
        fileInput.value = '';
        if (!file) return;
        var isSvg = file.type === 'image/svg+xml' || /\.svg$/i.test(file.name || '');
        var isRaster = /^image\/(png|jpeg|webp)$/.test(file.type || '') || /\.(png|jpe?g|webp)$/i.test(file.name || '');
        if (!isSvg && !isRaster) {
          setLogoNote('不支持的文件类型：请选择 PNG、JPG、WebP 或 SVG 图片。');
          return;
        }
        if (!isSvg && file.size > 5 * 1024 * 1024) {
          setLogoNote('图片文件超过 5MB，请先压缩后再上传。');
          return;
        }
        var task = isSvg ? readSvgFile(file) : readRasterFile(file);
        task.then(function (dataUrl) {
          var savedOk = saveCustomLogo(dataUrl);
          applyLogoToDom(dataUrl);
          setLogoNote(savedOk
            ? 'Logo 已替换并保存到当前浏览器，登录页与顶部导航栏已同步更新。'
            : 'Logo 已在本页面临时生效，但浏览器存储空间不足未能持久保存，请换更简洁的图片。');
        }).catch(function (err) {
          setLogoNote('Logo 处理失败：' + (err && err.message ? err.message : '未知错误'));
        });
      });
    }

    if (resetLogoBtn) {
      resetLogoBtn.addEventListener('click', function () {
        clearStoredLogo();
        applyLogoToDom('');
        setLogoNote('已恢复默认内置 Logo。');
      });
    }

    window.addEventListener('storage', function (e) {
      if (e.key === THEME_KEY) applyTheme(e.newValue || 'pixel', false);
      if (e.key === LOGO_KEY) applyLogoToDom(e.newValue && e.newValue.indexOf('data:image/') === 0 ? e.newValue : '');
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bindUi);
  } else {
    bindUi();
  }
})();
