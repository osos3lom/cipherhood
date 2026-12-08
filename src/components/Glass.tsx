import { type HTMLAttributes, type PointerEvent, forwardRef } from 'react';

/**
 * Liquid glass surface.
 * Layers (back → front): refracted backdrop (blur + saturate + SVG displacement),
 * tint, specular rim with a pointer-following highlight, then content.
 * Quality is switched globally via body[data-glass="liquid|frost|solid"].
 */
export const Glass = forwardRef<HTMLDivElement, HTMLAttributes<HTMLDivElement> & { strong?: boolean }>(function Glass(
  { className = '', children, onPointerMove, strong, ...rest },
  ref,
) {
  const move = (e: PointerEvent<HTMLDivElement>) => {
    const el = e.currentTarget;
    const r = el.getBoundingClientRect();
    el.style.setProperty('--mx', `${((e.clientX - r.left) / r.width) * 100}%`);
    el.style.setProperty('--my', `${((e.clientY - r.top) / r.height) * 100}%`);
    onPointerMove?.(e);
  };
  return (
    <div ref={ref} className={`lg ${strong ? 'lg-strong' : ''} ${className}`} onPointerMove={move} {...rest}>
      <span className="lg-fx" aria-hidden />
      <span className="lg-tint" aria-hidden />
      <span className="lg-shine" aria-hidden />
      {children}
    </div>
  );
});

/** SVG filters referenced by .lg-fx — rendered once at the app root. */
export function GlassFilters() {
  return (
    <svg width="0" height="0" style={{ position: 'absolute' }} aria-hidden focusable="false">
      <defs>
        <filter id="lg-refract" x="-10%" y="-10%" width="120%" height="120%" colorInterpolationFilters="sRGB">
          <feTurbulence type="fractalNoise" baseFrequency="0.008 0.011" numOctaves="2" seed="11" result="noise" />
          <feGaussianBlur in="noise" stdDeviation="2.4" result="soft" />
          <feDisplacementMap in="SourceGraphic" in2="soft" scale="46" xChannelSelector="R" yChannelSelector="G" />
        </filter>
        <filter id="lg-refract-strong" x="-10%" y="-10%" width="120%" height="120%" colorInterpolationFilters="sRGB">
          <feTurbulence type="fractalNoise" baseFrequency="0.004 0.007" numOctaves="2" seed="3" result="noise" />
          <feGaussianBlur in="noise" stdDeviation="3" result="soft" />
          <feDisplacementMap in="SourceGraphic" in2="soft" scale="80" xChannelSelector="R" yChannelSelector="G" />
        </filter>
      </defs>
    </svg>
  );
}

export function Aurora() {
  return (
    <div className="aurora" aria-hidden>
      <i />
      <i />
      <i />
      <i />
      <div className="aurora-pattern" />
    </div>
  );
}
