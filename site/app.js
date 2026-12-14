// SPDX-License-Identifier: MIT

(() => {
	document.querySelectorAll('[data-copy-target]').forEach((btn) => {
		btn.addEventListener('click', async () => {
			const id = btn.getAttribute('data-copy-target');
			const el = id ? document.getElementById(id) : null;
			if (!el) return;
			try {
				await navigator.clipboard.writeText(el.textContent?.trim() || '');
				const prev = btn.textContent;
				btn.textContent = 'Copied';
				setTimeout(() => {
					btn.textContent = prev || 'Copy';
				}, 1500);
			} catch {
				// Ignore clipboard permission errors
			}
		});
	});
})();
