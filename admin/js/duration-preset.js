// 屏蔽时长预设：下拉选项、秒数反解、自定义输入框显隐、展示格式化统一维护
// 用法：DurationPreset.render('下拉id', {input: '输入框id', selected: 600});
//      下拉留空壳，选项由 render 生成；提交用 read，列表展示用 format
var DurationPreset = (function() {
	// [秒数, 文案]，顺序即下拉顺序；调整档位只改这里
	var PRESETS = [
		[60, '1 分钟'],
		[300, '5 分钟'],
		[600, '10 分钟'],
		[1800, '30 分钟'],
		[3600, '1 小时'],
		[43200, '12 小时'],
		[86400, '1 天'],
		[259200, '3 天'],
		[604800, '7 天']
	];

	// 下拉 id -> 自定义输入框 id
	var PAIRS = {};

	function byId(id) {
		return document.getElementById(id);
	}

	// 自定义输入框显隐；预设模式下把秒数写回输入框，保证表单提交有值
	function sync(selectId) {
		var select = byId(selectId);
		var input = byId(PAIRS[selectId]);
		if (!select || !input) {
			return;
		}

		var isCustom = select.value === 'custom';
		var wrap = input.closest ? input.closest('.expire-custom-wrap') : null;
		(wrap || input).style.display = isCustom ? '' : 'none';

		if (!isCustom) {
			input.value = select.value;
		}

		// 单位后缀按模式切换文案（data-preset-text 为空则隐藏）；弹窗内的后缀随输入行一起显隐
		var group = (select.closest ? select.closest('.layui-input-group') : null) || select.parentNode;
		var nodes = group.children;
		for (var i = 0; i < nodes.length; i++) {
			var node = nodes[i];
			if (node.className && node.className.indexOf('expire-seconds-suffix') !== -1) {
				var text = node.getAttribute(isCustom ? 'data-custom-text' : 'data-preset-text');
				node.textContent = text || '';
				node.style.display = text ? '' : 'none';
			}
		}
	}

	// 秒数回填：命中预设则选中，否则落到自定义并回显
	function set(selectId, seconds) {
		var select = byId(selectId);
		if (!select) {
			return;
		}

		seconds = parseInt(seconds, 10);
		if (isNaN(seconds)) {
			seconds = 0;
		}

		select.value = String(seconds);
		if (select.value !== String(seconds)) {
			select.value = 'custom';
		}

		var input = byId(PAIRS[selectId]);
		if (input) {
			input.value = seconds;
		}
		sync(selectId);
	}

	// 读取秒数；选自定义但输入非法时返回 null
	function read(selectId) {
		var select = byId(selectId);
		var input = byId(PAIRS[selectId]);
		if (!select || !input) {
			return null;
		}

		if (select.value === 'custom') {
			var value = String(input.value || '').trim();
			if (value.length === 0 || !/^\d+$/.test(value)) {
				return null;
			}
			return parseInt(value, 10);
		}

		return parseInt(select.value, 10);
	}

	// 列表展示：命中预设用预设文案，其余按 天/小时/分/秒 混合显示
	function format(seconds) {
		seconds = parseInt(seconds, 10) || 0;
		if (seconds === 0) {
			return '永久';
		}

		for (var i = 0; i < PRESETS.length; i++) {
			if (PRESETS[i][0] === seconds) {
				return PRESETS[i][1];
			}
		}

		var units = [[86400, '天'], [3600, '小时'], [60, '分'], [1, '秒']];
		var parts = [];
		for (var j = 0; j < units.length; j++) {
			var value = Math.floor(seconds / units[j][0]);
			seconds -= value * units[j][0];
			if (value > 0) {
				parts.push(value + ' ' + units[j][1]);
			}
		}
		return parts.join(' ');
	}

	// 生成下拉选项；permanent=false 时不出现“永久”，selected 为默认秒数
	function render(selectId, opts) {
		opts = opts || {};

		var select = byId(selectId);
		if (!select) {
			return;
		}

		if (opts.input) {
			PAIRS[selectId] = opts.input;
		}

		var html = '';
		for (var i = 0; i < PRESETS.length; i++) {
			html += '<option value="' + PRESETS[i][0] + '">' + PRESETS[i][1] + '</option>';
		}
		if (opts.permanent !== false) {
			html += '<option value="0">永久</option>';
		}
		html += '<option value="custom">' + (opts.customText || '自定义…') + '</option>';
		select.innerHTML = html;

		if (opts.selected != null) {
			set(selectId, opts.selected);
		}
	}

	return {
		render: render,
		set: set,
		sync: sync,
		read: read,
		format: format
	};
})();
