<script lang="ts">
  // Console — one request of the audit log.
  import RequestView from '#lib/components/browse/RequestView.svelte';
  import { consolePlane } from '#lib/browse/planes.js';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();
</script>

<RequestView plane={consolePlane} requestId={params.id} />
