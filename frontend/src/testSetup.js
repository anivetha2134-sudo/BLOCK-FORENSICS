import "@testing-library/jest-dom";

// Polyfill ResizeObserver for Recharts ResponsiveContainer in jsdom
class ResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}
global.ResizeObserver = ResizeObserver;
