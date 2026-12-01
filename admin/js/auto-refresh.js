/**
 * 表格自动刷新调度：默认关闭，由页面提供 refresh/canRefresh
 */
(function (window) {
	'use strict';

	var GUARD_MS = 30000; // 请求未回调时兜底恢复调度，避免自动刷新永久停止

	function pad(n) {
		return n < 10 ? '0' + n : '' + n;
	}

	function timeText() {
		var d = new Date();
		return pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
	}

	function init(opts) {
		var $ = opts.$;
		var $updated = $(opts.updated);
		var seconds = 0;
		var timer = null;
		var guard = null;
		var paused = false;
		var disposed = false;

		function clearTimer() {
			clearTimeout(timer);
			clearTimeout(guard);
			timer = guard = null;
		}

		// pear admin 切换 tab 不触发 visibilitychange；隐藏 iframe 尺寸为 0
		function isVisible() {
			return !document.hidden && window.innerWidth > 0 && window.innerHeight > 0;
		}

		function schedule(delay) {
			clearTimer();
			if (disposed || paused || !seconds) {
				return;
			}
			timer = setTimeout(run, typeof delay === 'number' ? delay : seconds * 1000);
		}

		function finish() {
			schedule(); // 同时清掉请求兜底定时器
		}

		function run() {
			timer = null;
			if (disposed || paused || !seconds) {
				return;
			}
			// 不可见或不在首页时跳过请求，但保留调度
			if (!isVisible() || (opts.canRefresh && !opts.canRefresh())) {
				schedule();
				return;
			}

			guard = setTimeout(finish, GUARD_MS);
			var issued = true;
			try {
				issued = opts.refresh() !== false;
			} catch (e) {
				issued = false;
			}
			if (!issued) {
				finish(); // 未真正发起请求时直接排下一次
			}
		}

		function setSeconds(value) {
			seconds = Number(value) || 0;
			schedule(); // 0 会在 schedule 内停止调度
		}

		function markUpdated() {
			$updated.text('最后更新 ' + timeText());
		}

		document.addEventListener('visibilitychange', function () {
			if (document.hidden) {
				clearTimer();
			} else {
				schedule(0); // 切回页面立即刷新一次
			}
		});

		window.addEventListener('beforeunload', function () {
			disposed = true;
			clearTimer();
		});

		return {
			setSeconds: setSeconds,
			getSeconds: function () { return seconds; },
			pause: function () { paused = true; clearTimer(); },
			resume: function () { paused = false; schedule(); },
			finish: finish,
			markUpdated: markUpdated
		};
	}

	window.AutoRefresh = { init: init };
})(window);
