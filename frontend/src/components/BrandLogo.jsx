import React from 'react';

export default function BrandLogo({ size = 'md' }) {
  const dim = size === 'lg' ? 'w-11 h-11' : 'w-9 h-9';
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      fill="none"
      className={`${dim} shrink-0`}
      aria-hidden="true"
    >
      <rect
        width="64"
        height="64"
        rx="14"
        className="fill-blue-50 stroke-blue-200 dark:fill-slate-900 dark:stroke-blue-800/80"
        strokeWidth="2"
      />
      <path
        d="M32 10L50 17.5V30C50 42.2 42.2 51.8 32 55C21.8 51.8 14 42.2 14 30V17.5L32 10Z"
        fill="#2563EB"
        stroke="#1D4ED8"
        strokeWidth="1.5"
      />
      <circle cx="32" cy="26.5" r="3.8" fill="#FFFFFF" />
      <circle cx="24.5" cy="37" r="2.7" fill="#DBEAFE" />
      <circle cx="39.5" cy="37" r="2.7" fill="#DBEAFE" />
      <path
        d="M32 30.3V37M32 37L24.5 37M32 37L39.5 37"
        stroke="#FFFFFF"
        strokeWidth="1.8"
        strokeLinecap="round"
      />
    </svg>
  );
}
