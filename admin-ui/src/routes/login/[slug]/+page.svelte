<script lang="ts">
  import '../../../app.css';
  import LoginCard from '#lib/components/LoginCard.svelte';
  import LocaleSelector from '#lib/components/LocaleSelector.svelte';

  let { data, form } = $props();
</script>

<div class="fixed top-4 right-4 z-10">
  <LocaleSelector />
</div>
<LoginCard variant="admin" tenant={data.tenant} notFound={data.notFound} unavailable={data.unavailable} {form} />
