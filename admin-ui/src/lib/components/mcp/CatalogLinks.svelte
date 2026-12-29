<!-- The pages a catalogue entry names: its website and its repository. -->
<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import Icon from '#lib/components/Icon.svelte';

  let { website, repository }: { website: string | null; repository: string | null } = $props();
  const links = $derived.by(() => {
    const all: { href: string | null; label: string }[] = [
      { href: website, label: m.mcp_link_website() },
      { href: repository, label: m.mcp_link_repository() },
    ];
    return all.filter((l): l is { href: string; label: string } => !!l.href);
  });
</script>

{#if links.length > 0}
  <div class="flex flex-wrap gap-3 pt-1">
    {#each links as l (l.label)}
      <a href={l.href} target="_blank" rel="noopener noreferrer" class="inline-flex items-center gap-1 text-(--accent) hover:underline">
        <Icon name="externalLink" size="xs" tone="info" />{l.label}
      </a>
    {/each}
  </div>
{/if}
