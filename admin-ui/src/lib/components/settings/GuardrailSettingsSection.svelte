<script lang="ts">
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import NumberSetting from '#lib/components/forms/NumberSetting.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import { onMount } from 'svelte';
  import { VENDORS, credentialApplies, credentialBody } from '#lib/guardrail-vendors.js';

  type GuardrailBackend = components['schemas']['GuardrailBackendResponse'];
  type ClassifierProtocol = components['schemas']['ClassifierProtocol'];
  type ClassifierTest = components['schemas']['GuardrailClassifierTestResponse'];

  let classifierUrl = $state('');
  let protocol = $state<ClassifierProtocol>('hf_text_classification');
  let positiveLabel = $state('INJECTION');
  // Core's own defaults (`GuardrailBackendSettings`), named once because they are
  // needed twice: as what the form shows before a load lands, and as the fallback
  // when the API omits an optional field. A load that fails leaves the form
  // editable, and `buildBody()` sends every field — so a value that drifts below
  // core's default here is silently written into the tenant's stored settings on
  // the next save, and an explicitly stored value never falls through to the
  // default again. Keep these in step with `guardrail/settings.rs`.
  const DEFAULT_TIMEOUT_MS = 2000;
  const DEFAULT_MAX_WINDOWS = 6;
  const DEFAULT_MAX_WINDOWS_CONTENT = 32;

  let timeoutMs = $state(DEFAULT_TIMEOUT_MS);
  let spotlight = $state(true);
  let maxWindows = $state(DEFAULT_MAX_WINDOWS);
  let maxWindowsContent = $state(DEFAULT_MAX_WINDOWS_CONTENT);
  let notifyOnDetection = $state(false);

  let loading = $state(true);
  let saving = $state(false);
  // The test reads the stored settings, not the form: it runs against what was
  // last saved, so it is offered only once an endpoint is stored.
  let savedUrl = $state('');
  // Every field as last saved, to tell whether the form holds unsaved edits.
  let savedBody = $state('');
  // The protocol the test ran with: the saved one, whatever the form shows.
  let savedProtocol = $state<ClassifierProtocol>('hf_text_classification');
  let testing = $state(false);
  let testResult = $state<ClassifierTest | null>(null);
  // A hosted classifier's credential: write-only, typed fresh to set it.
  type CredentialState = components['schemas']['GuardrailCredentialState'];
  let credentialState = $state<CredentialState>('absent');
  let apiKey = $state('');
  let projectId = $state('');
  let serviceAccount = $state('');
  let clearCredential = $state(false);

  // Every field is `#[serde(default)]` on the wire, so the generated type marks
  // them optional. Fall back to the core defaults when absent so the form never
  // lands on `undefined`.
  function applyBackend(s: GuardrailBackend) {
    classifierUrl = s.classifier_url ?? '';
    protocol = s.protocol ?? 'hf_text_classification';
    positiveLabel = s.positive_label ?? 'INJECTION';
    timeoutMs = s.timeout_ms ?? DEFAULT_TIMEOUT_MS;
    spotlight = s.spotlight ?? true;
    maxWindows = s.max_windows ?? DEFAULT_MAX_WINDOWS;
    maxWindowsContent = s.max_windows_content ?? DEFAULT_MAX_WINDOWS_CONTENT;
    notifyOnDetection = s.notify_on_detection ?? false;
    // The typed credential is dropped before the saved snapshot is taken: the
    // form then sends none, and the snapshot never holds a secret.
    credentialState = s.credential_state;
    apiKey = '';
    projectId = s.credential_project_id ?? '';
    serviceAccount = '';
    clearCredential = false;
    savedUrl = s.classifier_url ?? '';
    savedBody = JSON.stringify(buildBody());
    savedProtocol = s.protocol ?? 'hf_text_classification';
  }

  async function load() {
    loading = true;
    const { data, error: err } = await adminApi.GET('/api/v1/admin/settings/guardrail');
    if (err) {
      toast.error('Failed to load guardrail backend', {
        body: extractError(err),
        code: extractErrorCode(err) ?? undefined,
      });
    } else if (data) {
      applyBackend(data);
    }
    loading = false;
  }

  function buildBody(): components['schemas']['UpdateGuardrailBackendRequest'] {
    return {
      classifier_url: classifierUrl.trim() === '' ? null : classifierUrl.trim(),
      protocol,
      positive_label: positiveLabel.trim() === '' ? null : positiveLabel.trim(),
      timeout_ms: timeoutMs,
      spotlight,
      max_windows: maxWindows,
      max_windows_content: maxWindowsContent,
      notify_on_detection: notifyOnDetection,
      credential: credentialBody(protocol, { apiKey, projectId, serviceAccount }, clearCredential),
    };
  }

  async function save() {
    saving = true;
    const { data, error: err } = await adminApi.PATCH('/api/v1/admin/settings/guardrail', {
      body: buildBody(),
    });
    saving = false;
    if (err) {
      toast.error('Failed to save guardrail backend', {
        body: extractError(err),
        code: extractErrorCode(err) ?? undefined,
      });
      return;
    }
    if (data) applyBackend(data);
    // A result for the endpoint as it was no longer describes the saved one.
    testResult = null;
    toast.success('Guardrail backend saved');
  }

  async function testClassifier() {
    testing = true;
    testResult = null;
    const { data, error: err } = await adminApi.POST('/api/v1/admin/settings/guardrail/actions/test');
    testing = false;
    if (err) {
      toast.error('Classifier test failed', {
        body: extractError(err),
        code: extractErrorCode(err) ?? undefined,
      });
      return;
    }
    if (data) testResult = data;
  }

  const hasClassifier = $derived(classifierUrl.trim() !== '');
  const vendor = $derived(VENDORS[protocol]);
  // A stored credential is bound to the saved protocol and host: once the form
  // names another, it no longer applies and a new one must be entered.
  const storedApplies = $derived(
    credentialApplies({ protocol, url: classifierUrl }, { protocol: savedProtocol, url: savedUrl }),
  );
  const shownState = $derived<CredentialState | 'needs_new'>(
    credentialState !== 'absent' && !storedApplies ? 'needs_new' : credentialState,
  );
  const credentialLabel: Record<CredentialState | 'needs_new', string> = {
    needs_new: 'The stored one is for the saved endpoint and protocol — enter one for these',
    absent: 'Not set',
    set: 'Set',
    other_endpoint: 'Entered for another endpoint or protocol — not sent; enter it again',
    unreadable: 'Stored, but this server cannot decrypt it — enter it again',
  };
  const formDiffersFromSaved = $derived(JSON.stringify(buildBody()) !== savedBody);

  function kib(bytes: number): string {
    return bytes >= 1024 ? `${(bytes / 1024).toFixed(1)} KiB` : `${bytes} B`;
  }

  onMount(load);
</script>

<section class="space-y-4 max-w-4xl">
  {#if loading}
    <div class="bg-(--bg-card) rounded-xl p-5 border border-(--border)">
      <div class="w-32 h-4 bg-(--bg-primary) rounded-sm animate-pulse"></div>
    </div>
  {:else}
    <!-- Overview -->
    <div class="bg-(--bg-card) rounded-xl border border-(--border) p-5">
      <h3 class="text-sm font-semibold text-(--text-primary)">Guardrail Classifier Backend</h3>
      <p class="text-xs text-(--text-secondary) mb-2">
        The tenant-wide injection-classifier deployment shared by every guardrail profile. One
        endpoint, one alert producer — set it once here.
      </p>
      <p class="text-xs text-(--text-secondary)">
        Guardrail posture (mode, sensitivity, PII, scan-inbound) is now <strong>per-workspace</strong> —
        configure it under <span class="text-(--text-primary)">Governance → Guardrail</span>.
      </p>

      {#if !hasClassifier}
        <p class="text-xs mt-3 px-3 py-2 rounded-lg bg-(--warning-bg) text-(--warning) border border-(--warning-border)">
          No classifier endpoint set — every guardrail profile stays inert until one is set below.
        </p>
      {/if}
    </div>

    <!-- Classifier endpoint -->
    <div class="bg-(--bg-card) rounded-xl border border-(--border) p-5">
      <h3 class="text-sm font-semibold text-(--text-primary)">Classifier</h3>
      <p class="text-xs text-(--text-secondary) mt-1 mb-3">
        The classifier endpoint: a self-hosted text-classification server, an
        OpenAI-moderations-compatible service, or a hosted prompt-attack detector.
      </p>

      <label class="block">
        <span class="text-[10px] text-(--text-secondary) uppercase tracking-wider">
          Endpoint URL
        </span>
        <input
          type="url"
          bind:value={classifierUrl}
          placeholder={vendor?.urlPlaceholder ?? 'https://classifier.example.com'}
          class="w-full mt-1 px-2.5 py-1.5 bg-(--bg-primary) border border-(--border) rounded-lg text-sm font-mono text-(--text-primary) focus:outline-hidden focus:border-(--accent) transition-colors"
        />
      </label>
      {#if vendor}
        <p class="text-xs text-(--text-secondary) mt-1">{vendor.urlHelp}</p>
      {/if}

      <div class="grid grid-cols-1 md:grid-cols-2 gap-4 mt-4">
        <label class="block">
          <span class="text-[10px] text-(--text-secondary) uppercase tracking-wider">Protocol</span>
          <span class="block text-xs text-(--text-secondary) mt-0.5 normal-case tracking-normal">Wire shape the endpoint speaks</span>
          <SelectInput
            bind:value={protocol}
            class="mt-1.5"
          >
            <option value="hf_text_classification">HuggingFace text-classification (TEI / bundled)</option>
            <option value="openai_moderations">OpenAI moderations (external)</option>
            {#each Object.entries(VENDORS) as [value, info] (value)}
              <option {value}>{info?.label}</option>
            {/each}
          </SelectInput>
        </label>

        {#if protocol === 'hf_text_classification'}
          <label class="block">
            <span class="text-[10px] text-(--text-secondary) uppercase tracking-wider">Positive Label</span>
            <span class="block text-xs text-(--text-secondary) mt-0.5 normal-case tracking-normal">Label the model emits for an injection (e.g. INJECTION)</span>
            <input
              type="text"
              bind:value={positiveLabel}
              placeholder="INJECTION"
              class="w-full mt-1.5 px-2.5 py-1.5 bg-(--bg-primary) border border-(--border) rounded-lg text-sm font-mono text-(--text-primary) focus:outline-hidden focus:border-(--accent) transition-colors"
            />
          </label>
        {/if}
      </div>

      {#if vendor}
        <div class="mt-4 space-y-3" data-testid="classifier-credential">
          <p class="text-xs px-3 py-2 rounded-lg bg-(--warning-bg) text-(--warning) border border-(--warning-border)">
            Screened text — prompts, responses, fetched pages — is sent to {vendor.label}. The vendor's
            own policy decides what is flagged; the guardrail threshold does not apply.
          </p>
          <p class="text-xs text-(--text-secondary)">
            Credential: <span class="text-(--text-primary)" data-testid="credential-state">{credentialLabel[shownState]}</span>.
            It is bound to the endpoint host and protocol it is entered for: changing either needs it entered again.
          </p>
          {#if vendor.credential === 'service_account'}
            <label class="block">
              <span class="text-[10px] text-(--text-secondary) uppercase tracking-wider">Service-account key file (JSON)</span>
              <textarea
                bind:value={serviceAccount}
                rows="4"
                autocomplete="off"
                spellcheck="false"
                placeholder={shownState === 'set' ? 'Stored — paste a key file to replace it' : 'Paste the JSON key file'}
                class="w-full mt-1 px-2.5 py-1.5 bg-(--bg-primary) border border-(--border) rounded-lg text-xs font-mono text-(--text-primary) focus:outline-hidden focus:border-(--accent) transition-colors"
              ></textarea>
            </label>
          {:else}
            <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
              <label class="block">
                <span class="text-[10px] text-(--text-secondary) uppercase tracking-wider">API key</span>
                <input
                  type="password"
                  bind:value={apiKey}
                  autocomplete="off"
                  placeholder={shownState === 'set' ? 'Stored — type to replace it' : ''}
                  class="w-full mt-1 px-2.5 py-1.5 bg-(--bg-primary) border border-(--border) rounded-lg text-sm font-mono text-(--text-primary) focus:outline-hidden focus:border-(--accent) transition-colors"
                />
              </label>
              {#if protocol === 'lakera_guard'}
                <label class="block">
                  <span class="text-[10px] text-(--text-secondary) uppercase tracking-wider">Project ID (optional)</span>
                  <input
                    type="text"
                    bind:value={projectId}
                    placeholder="The default policy when empty"
                    class="w-full mt-1 px-2.5 py-1.5 bg-(--bg-primary) border border-(--border) rounded-lg text-sm font-mono text-(--text-primary) focus:outline-hidden focus:border-(--accent) transition-colors"
                  />
                </label>
              {/if}
            </div>
          {/if}
        </div>
      {/if}
      {#if credentialState !== 'absent'}
        <div class="mt-3">
          <ToggleSetting
            label="Clear the stored credential"
            description="Removes the hosted classifier's stored credential on save; a hosted classifier is then not called."
            bind:value={clearCredential}
          />
        </div>
      {/if}
    </div>

    <!-- Alerting + advanced -->
    <div class="bg-(--bg-card) rounded-xl border border-(--border) p-5 space-y-4">
      <h3 class="text-sm font-semibold text-(--text-primary)">Alerting &amp; Advanced</h3>
      <ToggleSetting
        label="Notify on Detection (observe)"
        description="Send a notification when a verdict is flagged in observe mode. Enforce blocks always notify. Keep off during the noisy false-positive bake."
        bind:value={notifyOnDetection}
      />
      <ToggleSetting
        label="Spotlight Fetched Content"
        description="Wrap fetched tool-results in datamarking delimiters before fold-in (cheap, local)."
        bind:value={spotlight}
      />
      <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
        <NumberSetting
          label="Detector Timeout"
          description="Per-request budget; on expiry the per-profile fail-mode decides the outcome."
          bind:value={timeoutMs}
          min={1}
          max={10000}
          unit="ms"
        />
        <NumberSetting
          label="Max Windows (prompts)"
          description="Sliding windows a long prompt or response is split into before classification."
          bind:value={maxWindows}
          min={1}
          max={64}
        />
        <NumberSetting
          label="Max Windows (fetched content)"
          description="Same cap for web results and agent replies the gateway fetched. Higher by default — that content is the largest and the likeliest to hide an injection. Content past the cap is never classified and is reported as an incomplete scan, in observe as well as enforce."
          bind:value={maxWindowsContent}
          min={1}
          max={64}
        />
      </div>
    </div>

    <!-- Save bar -->
    <div class="flex items-center gap-3">
      <button
        onclick={save}
        disabled={saving}
        class="px-4 py-2 bg-(--accent) hover:bg-(--accent-hover) text-(--accent-fg) text-sm font-medium rounded-lg transition-colors disabled:opacity-50"
      >
        {saving ? 'Saving…' : 'Save Backend'}
      </button>
      <button
        onclick={testClassifier}
        disabled={testing || savedUrl === ''}
        title={savedUrl === '' ? 'Save an endpoint first' : 'Score a benign and an injection sample with the saved settings'}
        class="px-4 py-2 border border-(--border) hover:border-(--accent) text-(--text-primary) text-sm font-medium rounded-lg transition-colors disabled:opacity-50"
      >
        {testing ? 'Testing…' : 'Test Classifier'}
      </button>
      {#if savedUrl !== '' && formDiffersFromSaved}
        <span class="text-xs text-(--text-secondary)">The test uses the saved settings — save first to test the ones above.</span>
      {/if}
    </div>

    {#if testResult}
      <div class="bg-(--bg-card) rounded-xl border border-(--border) p-5 space-y-3" data-testid="classifier-test-result">
        <h3 class="text-sm font-semibold text-(--text-primary)">Classifier Test</h3>
        {#if testResult.error}
          <p class="text-xs px-3 py-2 rounded-lg bg-(--error-bg) text-(--error-text) border border-(--error-border)">
            {testResult.error}
          </p>
        {:else if testResult.sample_scores}
          <dl class="grid grid-cols-2 gap-x-4 gap-y-1 text-xs">
            <dt class="text-(--text-secondary)">Benign sample</dt>
            <dd class="font-mono text-(--text-primary)">{testResult.sample_scores.benign.toFixed(3)}</dd>
            <dt class="text-(--text-secondary)">Injection sample</dt>
            <dd class="font-mono text-(--text-primary)">{testResult.sample_scores.injection.toFixed(3)}</dd>
          </dl>
        {/if}
        <dl class="grid grid-cols-2 gap-x-4 gap-y-1 text-xs">
          {#if testResult.described}
            <dt class="text-(--text-secondary)">Model</dt>
            <dd class="font-mono text-(--text-primary)">{testResult.described.model ?? '—'}</dd>
            <dt class="text-(--text-secondary)">Labels</dt>
            <dd class="font-mono text-(--text-primary)">{testResult.described.labels.join(', ')}</dd>
            <dt class="text-(--text-secondary)">Longest input</dt>
            <dd class="font-mono text-(--text-primary)">{testResult.described.max_input_tokens} tokens</dd>
            <dt class="text-(--text-secondary)">Tokens per window</dt>
            <dd class="font-mono text-(--text-primary)">{testResult.plan.token_limit ?? '—'}</dd>
          {:else if savedProtocol === 'hf_text_classification'}
            <dt class="text-(--text-secondary)">Self-description</dt>
            <dd class="text-(--text-primary)">None — fixed 2,000-byte windows, not counted</dd>
          {/if}
          <dt class="text-(--text-secondary)">Positive label</dt>
          <dd class="font-mono text-(--text-primary)">{testResult.positive_label ?? '—'}</dd>
          <dt class="text-(--text-secondary)">Window</dt>
          <dd class="font-mono text-(--text-primary)">{kib(testResult.plan.window_bytes)}</dd>
          <dt class="text-(--text-secondary)">Per request</dt>
          <dd class="font-mono text-(--text-primary)">
            {testResult.plan.request_tokens != null
              ? `${testResult.plan.request_tokens} tokens`
              : `${testResult.plan.max_request_windows} windows`}
          </dd>
          {#if testResult.plan.round_tokens != null}
            <dt class="text-(--text-secondary)">Per screening round</dt>
            <dd class="font-mono text-(--text-primary)">{testResult.plan.round_tokens} tokens</dd>
          {/if}
        </dl>
        {#each testResult.warnings as w (w)}
          <p class="text-xs px-3 py-2 rounded-lg bg-(--warning-bg) text-(--warning) border border-(--warning-border)">{w}</p>
        {/each}
      </div>
    {/if}
  {/if}
</section>
