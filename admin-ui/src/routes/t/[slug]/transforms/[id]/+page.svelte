<script lang="ts">
  import type { PageProps } from './$types';
  import TransformProgram from './TransformProgram.svelte';

  let { params }: PageProps = $props();
</script>

<!-- Built anew for each record: an answer that lands late finds the page it was
     asked for gone, and can neither fill nor be saved into another one's form. -->
{#key params.id}
  <TransformProgram {params} />
{/key}
