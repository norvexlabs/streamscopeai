// Where a filter's field stands: in the one-line bar its control says what it
// holds ("All kinds") and its caption is left to a screen reader; in the Filters
// box, and anywhere else, the caption is shown.
import { getContext, setContext } from 'svelte';

type Place = 'bar' | 'box';
const KEY = Symbol('filter-place');

export const provideFilterPlace = (place: Place): void => void setContext(KEY, place);
export const inFilterBar = (): boolean => getContext<Place | undefined>(KEY) === 'bar';
