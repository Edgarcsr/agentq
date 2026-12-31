import { useEffect, useRef } from "react";

// The padlock of the banner (assets/banner/dither.js): lucide's lock, stroked,
// shaded toward a light at the top left and drawn with a 4x4 Bayer matrix.
const LOCK =
  "M5 11h14a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2Z M7 11V7a5 5 0 0 1 10 0v4";
const VIEWBOX = 24;
const STROKE = 2;
const BAYER = [
  [0, 8, 2, 10],
  [12, 4, 14, 6],
  [3, 11, 1, 9],
  [15, 7, 13, 5],
];
// Shadow to highlight, around orange-500.
const PALETTE: [number, number, number][] = [
  [26, 8, 0],
  [154, 52, 18],
  [249, 115, 22],
  [255, 214, 170],
];
const LIGHT = [-0.6, -0.5];

const colorAt = (t: number) => {
  const scaled = Math.min(Math.max(t, 0), 1) * (PALETTE.length - 1);
  const index = Math.min(Math.floor(scaled), PALETTE.length - 2);
  const mix = scaled - index;
  const [from, to] = [PALETTE[index], PALETTE[index + 1]];
  return from.map((channel, i) =>
    Math.round(channel + (to[i] - channel) * mix)
  );
};

const seeded = (x: number, y: number) => {
  const n = Math.sin(x * 127.1 + y * 311.7 + 7 * 74.7) * 43_758.5453;
  return n - Math.floor(n);
};

const draw = (canvas: HTMLCanvasElement) => {
  const context = canvas.getContext("2d");
  if (!context) {
    return;
  }
  const size = canvas.width;
  const cell = Math.max(3, Math.round(size / 140));
  const radius = size * 0.36;
  const center = size / 2;

  const mask = document.createElement("canvas");
  mask.width = size;
  mask.height = size;
  const maskContext = mask.getContext("2d");
  if (!maskContext) {
    return;
  }
  const scale = (radius * 2) / VIEWBOX;
  maskContext.translate(center - radius, center - radius);
  maskContext.scale(scale, scale);
  maskContext.lineWidth = STROKE;
  maskContext.lineCap = "round";
  maskContext.lineJoin = "round";
  maskContext.stroke(new Path2D(LOCK));
  const coverage = maskContext.getImageData(0, 0, size, size).data;

  const lightLength = Math.hypot(LIGHT[0], LIGHT[1]);
  context.clearRect(0, 0, size, size);
  for (let y = 0; y < size; y += cell) {
    for (let x = 0; x < size; x += cell) {
      const dx = (x + cell / 2 - center) / radius;
      const dy = (y + cell / 2 - center) / radius;
      const sampleX = Math.min(size - 1, Math.floor(x + cell / 2));
      const sampleY = Math.min(size - 1, Math.floor(y + cell / 2));
      const inside = coverage[(sampleY * size + sampleX) * 4 + 3] > 127;
      let intensity: number;
      if (inside) {
        const facing = (dx * LIGHT[0] + dy * LIGHT[1]) / lightLength;
        intensity = Math.min(1, Math.max(0.3, 0.72 + 0.45 * facing));
      } else {
        // A sparse, dusty glow around the shape.
        const distance = Math.hypot(dx, dy);
        intensity =
          Math.max(0, 0.22 - Math.max(0, distance - 0.6) * 0.3) *
          (0.3 + seeded(x, y)) *
          0.6;
      }
      const threshold = (BAYER[(y / cell) % 4][(x / cell) % 4] + 0.5) / 16;
      if (intensity > threshold) {
        const [r, g, b] = colorAt(intensity);
        context.fillStyle = `rgb(${r} ${g} ${b})`;
        context.fillRect(x, y, cell - 1, cell - 1);
      }
    }
  }
};

export const DitheredLock = ({ className }: { className?: string }) => {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) {
      return;
    }
    const render = () => {
      const pixels = Math.round(
        canvas.clientWidth * Math.min(window.devicePixelRatio, 2)
      );
      if (pixels > 0 && canvas.width !== pixels) {
        canvas.width = pixels;
        canvas.height = pixels;
        draw(canvas);
      }
    };
    render();
    const observer = new ResizeObserver(render);
    observer.observe(canvas);
    return () => observer.disconnect();
  }, []);

  return <canvas aria-hidden className={className} ref={canvasRef} />;
};
