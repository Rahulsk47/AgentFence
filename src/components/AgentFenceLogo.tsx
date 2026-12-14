import React from 'react';

interface LogoProps {
  size?: number;
  showWordmark?: boolean;
  className?: string;
}

export function AgentFenceLogo({
  size = 28,
  showWordmark = true,
  className = '',
}: LogoProps) {
  return (
    <span className={`inline-flex items-center gap-2.5 select-none ${className}`}>
      <svg
        width={size}
        height={size}
        viewBox="0 0 36 36"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
        className="shrink-0"
      >
        {/* Outer Zero-Trust Shield Silhouette */}
        <path
          d="M18 2.5L5.5 7.5V16.8C5.5 24.6 10.8 31.3 18 33.5C25.2 31.3 30.5 24.6 30.5 16.8V7.5L18 2.5Z"
          fill="#0D1830"
          stroke="#3B82F6"
          strokeWidth="2"
          strokeLinejoin="round"
        />
        {/* Inner Perimeter Fence Frame */}
        <path
          d="M18 6.8L9.2 10.3V16.8C9.2 22.5 13 27.4 18 29.3C23 27.4 26.8 22.5 26.8 16.8V10.3L18 6.8Z"
          stroke="#6366F1"
          strokeOpacity="0.65"
          strokeWidth="1.25"
          strokeLinejoin="round"
        />
        {/* AI Neural Lattice & Central Enforcement Core */}
        <path
          d="M18 11.2V24.5M12.8 15.2L18 18L23.2 15.2M13.6 21.2L18 18L22.4 21.2"
          stroke="#60A5FA"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        <circle cx="18" cy="18" r="2.6" fill="#3B82F6" stroke="#E2E8F0" strokeWidth="1.2" />
        <circle cx="18" cy="11.2" r="1.4" fill="#93C5FD" />
        <circle cx="12.8" cy="15.2" r="1.3" fill="#818CF8" />
        <circle cx="23.2" cy="15.2" r="1.3" fill="#818CF8" />
        <circle cx="18" cy="24.5" r="1.4" fill="#10B981" />
      </svg>
      {showWordmark && (
        <span className="font-display font-bold tracking-tight text-slate-50 whitespace-nowrap shrink-0 text-base">
          AgentFence
        </span>
      )}
    </span>
  );
}
