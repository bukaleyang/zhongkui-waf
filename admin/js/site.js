/**
 * 站点下拉公共逻辑：统一文案、全量加载、按域名/备注搜索
 * 站点数据始终从 /sites/list 实时获取，本文件只是静态脚本，不需要随站点变化重新生成
 */
(function (window) {
	'use strict';

	function getJQuery() {
		return (window.layui && (window.layui.$ || window.layui.jquery)) || window.jQuery || window.$;
	}

	// 单个域名直接显示，多个域名取第一个并带上数量
	function siteDisplayName(site) {
		var names = (site && site.serverNames) || [];
		if (!names.length) {
			return '';
		}
		return names.length > 1 ? (names[0] + ' 等 ' + names.length + ' 个域名') : names[0];
	}

	var SITE_DESCRIPTION_MAX = 12;

	// 备注过长时截断显示，完整内容放在 title / data-keywords 中
	function truncateDescription(description) {
		var text = String(description || '');
		return text.length > SITE_DESCRIPTION_MAX ? (text.slice(0, SITE_DESCRIPTION_MAX) + '…') : text;
	}

	// 有站点描述时放在前面，例如：官网 · a.com 等 3 个域名
	function siteLabel(site) {
		var text = siteDisplayName(site) || ('站点 ' + ((site && site.id) || ''));
		var description = truncateDescription(site && site.description);
		return description ? (description + ' · ' + text) : text;
	}

	// 悬停提示：完整备注 + 完整域名列表
	function siteTitle(site) {
		var parts = [];
		var description = String((site && site.description) || '');
		var names = (site && site.serverNames) || [];
		if (description) {
			parts.push(description);
		}
		if (names.length) {
			parts.push(names.join(', '));
		} else if (site) {
			parts.push('站点 ' + (site.id || ''));
		}
		return parts.join(' · ');
	}

	// 搜索关键词：完整备注 + 全部域名（截断后的备注后半段也能搜到）
	function siteKeywords(site) {
		var keywords = [];
		var description = String((site && site.description) || '');
		var names = (site && site.serverNames) || [];
		if (description) {
			keywords.push(description);
		}
		for (var i = 0; i < names.length; i++) {
			keywords.push(names[i]);
		}
		return keywords.join(',');
	}

	// 生成下拉选项：显示文案保持简短，完整内容放在 data-title / data-keywords 中
	function createSiteOption(site) {
		var $ = getJQuery();
		var $option = $('<option>').val(site.id).text(siteLabel(site));
		$option.attr('data-domains', ((site && site.serverNames) || []).join(','));
		$option.attr('data-keywords', siteKeywords(site));
		var title = siteTitle(site);
		if (title) {
			$option.attr('data-title', title);
		}
		return $option;
	}

	// 全量加载站点下拉：/sites/list 默认每页 10 条，这里显式传大 limit，避免站点超过 10 个时漏项
	function loadSiteOptions(select, success) {
		var $ = getJQuery();
		var $select = $(select);

		$.get('/sites/list', {page: 1, limit: 10000}, function(res) {
			var sites = (res && res.data) || [];
			sites = sites.slice().sort(function(a, b) {
				return Number(a.id) - Number(b.id);
			});

			// 保留第一项占位选项（全部站点 / 全局设置）
			$select.find('option:gt(0)').remove();
			$.each(sites, function(index, site) {
				$select.append(createSiteOption(site));
			});

			if (typeof success === 'function') {
				success(sites);
			}
		}, 'json');
	}

	// form.render 之后调用：补全 dd 的搜索关键词，并让 lay-search 支持按域名/备注搜索
	// 下拉仍只显示简短文案，搜索匹配使用 option 上保存的完整备注和域名列表
	function bindSiteSearch(select) {
		var $ = getJQuery();
		var $select = $(select);
		var $wrap = $select.next('.layui-form-select');
		if (!$wrap.length) {
			return;
		}

		var $dl = $wrap.find('dl');
		var keywordsById = {};
		var titlesById = {};

		$select.find('option').each(function() {
			var $option = $(this);
			var value = String($option.val());
			keywordsById[value] = $option.attr('data-keywords') || $option.attr('data-domains') || '';
			titlesById[value] = $option.attr('data-title') || '';
		});

		$dl.children('dd').each(function() {
			var $dd = $(this);
			var value = String($dd.attr('lay-value'));
			if (Object.prototype.hasOwnProperty.call(keywordsById, value)) {
				$dd.attr('data-keywords', keywordsById[value]);
				if (titlesById[value]) {
					$dd.attr('title', titlesById[value]);
				}
			}
		});

		var $input = $wrap.find('input');

		// 选中后的输入框悬停时也显示完整备注和域名
		function syncInputTitle() {
			var title = titlesById[String($select.val())] || '';
			if (title) {
				$input.attr('title', title);
			} else {
				$input.removeAttr('title');
			}
		}
		syncInputTitle();
		$dl.off('click.siteTitle').on('click.siteTitle', 'dd', function() {
			setTimeout(syncInputTitle, 0);
		});

		// 只有开启 lay-search 的 select 才能输入搜索
		if (!$input.length || $input.prop('readonly') || $input.data('siteSearchBound')) {
			return;
		}
		$input.data('siteSearchBound', true);

		var timer = null;
		$input.on('input propertychange', function() {
			var query = $.trim(this.value);
			clearTimeout(timer);
			// 等 layui 自带的搜索过滤（防抖 50ms）执行完，再按完整关键词补回匹配项
			timer = setTimeout(function() {
				if (!query) {
					return;
				}

				var lower = query.toLowerCase();
				var anyMatched = false;
				$dl.children('dd').not('.layui-select-tips,.layui-select-create-option').each(function() {
					var $dd = $(this);
					var keywords = ($dd.attr('data-keywords') || '').toLowerCase();
					if (keywords && keywords.indexOf(lower) !== -1) {
						$dd.removeClass('layui-hide');
					}
					if (!$dd.hasClass('layui-hide')) {
						anyMatched = true;
					}
				});

				if (anyMatched) {
					$dl.children('p.layui-select-none').remove();
				}
			}, 80);
		});
	}

	window.siteDisplayName = siteDisplayName;
	window.siteLabel = siteLabel;
	window.createSiteOption = createSiteOption;
	window.loadSiteOptions = loadSiteOptions;
	window.bindSiteSearch = bindSiteSearch;
})(window);
