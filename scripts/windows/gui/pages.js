// Consumed by `playwright-cli run-code --filename`. All IPC below is the
// installed application's real IPC, including rejection tests for copied-folder
// migration. No renderer state is injected.
(async (page) => {
  // Product identity is delivered by boot_payload below. The shared page has
  // no #product-name element; wait for its actual navigation to be rendered.
  await page.locator('#nav button[data-page="general"][aria-current="page"]').waitFor();
  const backend = await page.evaluate(async () => {
    if (typeof window.__TAURI_INTERNALS__?.invoke !== 'function') {
      throw new Error('The page is not the native Tauri webview');
    }
    const invoke = window.__TAURI_INTERNALS__.invoke;
    return {
      boot: await invoke('boot_payload'),
      engine: await invoke('engine_snapshot'),
      platform: await invoke('current_platform_design'),
    };
  });
  if (backend.boot.product.name !== 'Clash for Windows' ||
      backend.boot.product.operating_system !== 'windows' ||
      backend.engine.unavailable_reason !== null ||
      backend.engine.capabilities.local_proxy !== true ||
      backend.engine.capabilities.system_proxy !== true ||
      backend.engine.snapshot.state.state !== 'off') {
    throw new Error(`Installed desktop bootstrap did not admit the runtime: ${JSON.stringify(backend)}`);
  }
  const expected = ['general', 'proxies', 'profiles', 'providers', 'logs', 'connections', 'rules', 'settings', 'feedback'];
  const actual = await page.locator('#nav button[data-page]').evaluateAll(nodes => nodes.map(node => node.dataset.page));
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`Shared page inventory differs: ${JSON.stringify(actual)}`);
  }
  const pages = [];
  for (const id of expected) {
    const checks = {};
    await page.locator(`#nav button[data-page="${id}"]`).click();
    await page.locator(`#nav button[data-page="${id}"][aria-current="page"]`).waitFor();
    const heading = await page.locator('#page-title').innerText();
    const content = await page.locator('#page').innerText();
    if (!heading.trim() || !content.trim()) throw new Error(`Empty shared page: ${id}`);
    // The sidebar shows the connection state as a light beside its name.
    const sidebar = await page.evaluate(() => {
      const light = document.getElementById('sidebar-status-dot').getBoundingClientRect();
      const label = document.getElementById('sidebar-status');
      const name = label.getBoundingClientRect();
      const bounds = document.querySelector('.sidebar').getBoundingClientRect();
      return { state: label.textContent.trim(), width: light.width, height: light.height,
        inside: light.left >= bounds.left && light.right <= name.left && name.right <= bounds.right };
    });
    if (sidebar.state !== 'Disconnected' || sidebar.width < 12 || sidebar.height < 12 || !sidebar.inside) {
      throw new Error(`The sidebar does not show its connection light on ${id}: ${JSON.stringify(sidebar)}`);
    }
    if (id === 'general') {
      const tunHelp = page.locator('[data-action="tun-info"]');
      if ((await tunHelp.getAttribute('title')) !== 'TUN Mode routes device traffic through a Windows virtual network adapter.') {
        throw new Error('Windows TUN help does not describe the host platform');
      }
      await tunHelp.click();
      const dialog = page.getByRole('dialog', { name: 'Info', exact: true }).filter({
        has: page.getByRole('heading', { name: 'TUN Mode', exact: true }),
      });
      await dialog.waitFor();
      const help = await dialog.innerText();
      if (!help.includes('Windows virtual network adapter') || /macOS|NetworkExtension|System Settings/u.test(help)) {
        throw new Error('Windows TUN help contains foreign platform instructions');
      }
      checks.tun_help = help;
      await page.screenshot({ path: 'windows-tun-help.png' });
      await dialog.locator('button[data-glass-dismiss]').click();
      await dialog.waitFor({ state: 'hidden' });
    }
    if (id === 'feedback' && !content.includes(backend.platform.startup_strategy)) {
      throw new Error('Windows startup architecture is missing from the Feedback page');
    }
    if (id === 'profiles') {
      if (await page.locator('[data-action="migrate-legacy-profiles"]').count()) {
        throw new Error('Windows offers the macOS in-place migration');
      }
      await page.locator('[data-action="import-profile-file"]:enabled').waitFor();
      await page.locator('[data-action="import-profile"]:enabled').waitFor();

      await page.locator('[data-action="migrate-copied-legacy-profiles"]').click();
      const source = page.getByRole('dialog', { name: 'Import from a copied legacy folder', exact: true });
      const directory = source.locator('input[name="sourceDirectory"][required]');
      await directory.waitFor();
      if (await directory.inputValue() !== '') {
        throw new Error('Windows migration supplied a source path without the user choosing it');
      }
      await source.locator('button[data-glass-dismiss]').click();
      await source.waitFor({ state: 'hidden' });

      const attempts = [
        { command: 'preview_legacy_cfw_profile_migration', args: {}, refusal: 'Enter the full path' },
        { command: 'preview_legacy_cfw_profile_migration', args: { sourceDirectory: 'profiles' },
          refusal: 'Enter the full path' },
        { command: 'commit_legacy_cfw_profile_migration',
          args: { previewId: '00000000-0000-4000-8000-000000000000', confirmed: true },
          refusal: 'legacy migration preview is missing or expired' },
      ];
      const migration = await page.evaluate(async (requests) => {
        const results = [];
        for (const { command, args } of requests) {
          try {
            await window.__TAURI_INTERNALS__.invoke(command, args);
            results.push({ command, rejected: false });
          } catch (error) { results.push({ command, rejected: true, error: String(error) }); }
        }
        return results;
      }, attempts);
      if (!migration.every((item, i) => item.rejected && item.error.startsWith(attempts[i].refusal))) {
        throw new Error(`Windows copied-folder migration admission is incorrect: ${JSON.stringify(migration)}`);
      }
      checks.copied_legacy_folder_dialog = true;
      checks.legacy_profile_migration_rejections = migration;
    }
    if (id === 'settings') {
      const families = await page.locator('[data-font-family] option').evaluateAll(nodes => nodes.map(node => node.value));
      if (JSON.stringify(families) !== JSON.stringify(['', 'Segoe UI', 'Consolas']) ||
          content.includes('System Settings › Network') ||
          !content.includes('Manage DNS for each active adapter in Windows Settings')) {
        throw new Error('Fresh Windows preferences contain foreign font or DNS instructions');
      }
      if (backend.engine.capabilities.tunnel !== true ||
          backend.platform.tun_strategy !== 'Wintun adapter created and routed by the Windows authority service' ||
          !content.includes(backend.platform.tun_strategy)) {
        throw new Error('Windows preferences do not describe the tunnel the backend offers');
      }
    }
    await page.screenshot({ path: `${id}.png` });
    pages.push({ id, heading, content, checks, snapshot: await page.locator('body').ariaSnapshot() });
  }
  await page.locator('#nav button[data-page="settings"]').click();
  await page.locator('[data-action="quit-app"]').waitFor();
  return { backend, pages, native_gui_exercised: true, network_mode_exercised: false, release_accepted: false };
})
