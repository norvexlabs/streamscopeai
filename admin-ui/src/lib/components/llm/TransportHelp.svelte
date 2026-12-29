<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';

  // What a transport means for the URL an operator types and the credential it
  // rides with. Rendered under the transport picker on both the create wizard
  // and a server's settings, which must describe it identically.
  let { transport }: { transport: string } = $props();

  const help = $derived(
    transport === 'azure_openai_entra'
      ? m.llm_transport_azure_entra({ document: '{"tenant_id", "client_id", "client_secret"}' })
      : transport.startsWith('azure_openai')
        ? m.llm_transport_azure({ path: '{URL}/openai/v1/…' })
        : transport === 'aws_bedrock'
          ? m.llm_transport_bedrock({ path: '{URL}/openai/v1/…' })
          : transport === 'google_vertex'
            ? m.llm_transport_vertex()
            : transport === 'chatgpt_codex'
              ? m.llm_transport_codex()
              : m.llm_transport_standard(),
  );
</script>

<p class="mt-1 text-xs text-(--text-secondary)">
  {m.llm_transport_intro()}
  <RichText text={help} codeClass="" strongClass="font-normal italic" />
</p>
