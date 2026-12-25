(function(window) {
	'use strict';

	var TEXT_INHERITED = '跟随全局';
	var TEXT_INDEPENDENT = '站点独立配置';
	var TIP_INHERITED = '当前站点跟随全局设置，修改后将创建站点独立配置，不再随全局设置变化';
	var TIP_INDEPENDENT = '当前站点使用独立配置，不受全局设置影响';

	// 恢复按钮跟随 Pear 主题色，跨页面保持一致
	function syncThemeAccent() {
		var color = null;
		var second = null;
		try {
			color = localStorage.getItem('theme-color-color');
			second = localStorage.getItem('theme-color-second');
		} catch (e) {
			return;
		}
		var style = document.documentElement.style;
		if (color) {
			style.setProperty('--site-inherit-accent', color);
		}
		if (second) {
			style.setProperty('--site-inherit-accent-soft', second);
		}
	}
	syncThemeAccent();
	window.addEventListener('storage', function(e) {
		if (e.key === 'theme-color-color' || e.key === 'theme-color-second') {
			syncThemeAccent();
		}
	});

	function getJQuery() {
		return (window.layui && (window.layui.$ || window.layui.jquery)) || window.jQuery || window.$;
	}

	function isSite(siteId) {
		return String(siteId == null ? '0' : siteId) !== '0';
	}

	function getLayer() {
		if (window.layui && layui.layer) {
			return layui.layer;
		}
		return window.layer;
	}

	// 渲染来源标签与恢复按钮：全局视图隐藏；站点视图按 inherited 显示“跟随全局”或“站点独立配置”
	function applyScope(target, siteId, inherited, locked, opts) {
		opts = opts || {};
		var $ = getJQuery();
		var $tag = $(target.tag);
		var $btn = target.restore ? $(target.restore) : $();
		var siteView = isSite(siteId);

		if (!siteView) {
			$tag.hide();
			$btn.hide();
			return;
		}

		$tag.show()
			.text(inherited ? TEXT_INHERITED : TEXT_INDEPENDENT)
			.attr('title', inherited ? (opts.inheritedTip || TIP_INHERITED) : (opts.independentTip || TIP_INDEPENDENT));
		if ($btn.length) {
			$btn.toggle(!inherited).prop('disabled', !!locked);
		}
	}

	// 跟随全局状态下首次编辑时确认创建站点独立配置，取消时执行 onCancel 恢复控件状态
	function confirmFork(inherited, siteId, onConfirm, onCancel, opts) {
		opts = opts || {};
		if (!inherited || !isSite(siteId)) {
			onConfirm();
			return;
		}

		var layer = getLayer();
		var confirmed = false;
		var message = opts.message || '当前站点跟随全局设置，本次修改后将创建站点独立配置（仅对当前站点生效），不再随全局设置变化。';

		layer.confirm(message, {
			icon: 3,
			title: opts.title || '创建站点独立配置',
			btn: [opts.okText || '继续修改', '取消'],
			end: function() {
				if (!confirmed && onCancel) {
					onCancel();
				}
			}
		}, function(index) {
			confirmed = true;
			layer.close(index);
			onConfirm();
		});
	}

	// 恢复跟随全局前的确认
	function confirmRestore(message, onConfirm, opts) {
		opts = opts || {};
		var layer = getLayer();
		layer.confirm(message, {
			icon: 3,
			title: opts.title || '恢复跟随全局',
			btn: [opts.okText || '确认恢复', '取消']
		}, function(index) {
			layer.close(index);
			onConfirm();
		});
	}

	window.SiteInherit = {
		isSite: isSite,
		applyScope: applyScope,
		confirmFork: confirmFork,
		confirmRestore: confirmRestore
	};
})(window);
