import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { Window } from 'happy-dom';

// The arsenal deck is one static file plus two explicit routes. The behaviours
// that matter — cursor stays visible, scenes change only when a bottom tab is
// clicked — live in that file, so the test loads it the way a browser would.
const here = path.dirname(fileURLToPath(import.meta.url));
const html = readFileSync(path.join(here, '../static/about/index.html'), 'utf8');
const server = readFileSync(path.join(here, '../src/index.ts'), 'utf8');

describe('/about', () => {
  it('is served at /about and /about/', () => {
    expect(server).toContain("reply.sendFile('about/index.html')");
    expect(server).toContain("'/about'");
    expect(server).toContain("'/about/'");
  });

  it('loads Archivo and IBM Plex Mono from Google Fonts', () => {
    expect(html).toContain(
      'https://fonts.googleapis.com/css2?family=Archivo:wght@400;700;900&family=IBM+Plex+Mono:wght@400;600&display=swap',
    );
    expect(html).not.toContain('jsdelivr');
  });

  it('keeps the cursor, then counts down five seconds and advances', () => {
    expect(html).not.toContain('cursor:none');
    expect(html).toContain('const HOLD_MS = 5000');
    expect(html).toContain('next scene');
    expect(html).toContain('held >= HOLD_MS');
  });

  it('switches scene only when a bottom tab is clicked', async () => {
    const window = new Window({
      url: 'http://localhost/about',
      settings: { disableJavaScriptEvaluation: false },
    });
    // The deck paints an infinite canvas loop. Stub the context so that loop
    // cannot throw before the tabs are wired, and do not wait for it to go idle.
    const brush = new Proxy(() => brush, {
      get: () => brush,
      apply: () => brush,
    });
    window.HTMLCanvasElement.prototype.getContext = () => brush as unknown as CanvasRenderingContext2D;
    window.document.write(html);
    window.document.close();

    const tabs = [...window.document.querySelectorAll('#nav .tab')] as HTMLButtonElement[];
    const scenes = [...window.document.querySelectorAll('.scene')];
    expect(tabs).toHaveLength(scenes.length);
    expect(tabs.length).toBeGreaterThan(1);
    expect(tabs.every((tab) => tab.tagName === 'BUTTON')).toBe(true);
    expect(scenes[0].classList.contains('on')).toBe(true);

    tabs[2].click();
    expect(scenes[2].classList.contains('on')).toBe(true);
    expect(scenes[0].classList.contains('on')).toBe(false);
    expect(tabs[2].classList.contains('on')).toBe(true);

    await window.happyDOM.abort();
    await window.close();
  });
});
