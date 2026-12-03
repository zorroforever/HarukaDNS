export function AmbientBackdrop() {
  return (
    <>
      <svg className="pointer-events-none fixed h-0 w-0 opacity-0" aria-hidden="true">
        <defs>
          <filter id="liquid-glass-refraction" x="-10%" y="-10%" width="120%" height="120%">
            <feTurbulence
              type="fractalNoise"
              baseFrequency="0.012 0.018"
              numOctaves={2}
              seed={7}
              result="noise"
            />
            <feGaussianBlur in="noise" stdDeviation={1.2} result="softNoise" />
            <feDisplacementMap
              in="SourceGraphic"
              in2="softNoise"
              scale={6}
              xChannelSelector="R"
              yChannelSelector="G"
            />
          </filter>
        </defs>
      </svg>
      <div className="ambient-backdrop">
        <div
          className="ambient-orb"
          style={{ width: 420, height: 420, top: "-6%", left: "8%", background: "var(--orb-1)" }}
        />
        <div
          className="ambient-orb"
          style={{
            width: 380,
            height: 380,
            top: "14%",
            right: "6%",
            background: "var(--orb-3)",
            animationDelay: "-7s",
          }}
        />
        <div
          className="ambient-orb"
          style={{
            width: 360,
            height: 360,
            bottom: "-8%",
            left: "42%",
            background: "var(--orb-2)",
            animationDelay: "-13s",
          }}
        />
      </div>
    </>
  );
}
