"use client";

import { useEffect, useRef } from "react";

type NetworkNode = {
  x: number;
  y: number;
  vx: number;
  vy: number;
  radius: number;
  depth: number;
  phase: number;
  accent: boolean;
};

export function ThreatNetwork() {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d", { alpha: true });
    if (!ctx) return;

    const motionQuery = window.matchMedia("(prefers-reduced-motion: reduce)");
    let reduced = motionQuery.matches;
    let width = 1;
    let height = 1;
    let nodes: NetworkNode[] = [];
    let frameId = 0;
    let previous = 0;

    const pointer = { x: -1000, y: -1000, active: false };

    const resize = () => {
      const rect = canvas.getBoundingClientRect();
      width = Math.max(1, rect.width);
      height = Math.max(1, rect.height);
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    const seed = () => {
      const count = Math.max(24, Math.min(72, Math.round(width / 20)));
      nodes = Array.from({ length: count }, (_, index) => {
        const depth = 0.45 + Math.random() * 0.55;
        return {
          x: Math.random() * width,
          y: Math.random() * height,
          vx: (Math.random() - 0.5) * 0.24 * depth,
          vy: (Math.random() - 0.5) * 0.2 * depth,
          radius: (0.8 + Math.random() * 1.5) * depth,
          depth,
          phase: Math.random() * Math.PI * 2,
          accent: index % 9 === 0,
        };
      });
    };

    const draw = (time: number, step: number) => {
      ctx.clearRect(0, 0, width, height);
      const linkDistance = Math.min(146, Math.max(92, width * 0.095));

      for (const node of nodes) {
        if (step > 0) {
          node.x += node.vx * step;
          node.y += node.vy * step;

          if (node.x < 0 || node.x > width) node.vx *= -1;
          if (node.y < 0 || node.y > height) node.vy *= -1;

          if (pointer.active) {
            const dx = node.x - pointer.x;
            const dy = node.y - pointer.y;
            const distance = Math.hypot(dx, dy);
            if (distance > 0 && distance < 130) {
              const force = (1 - distance / 130) * 0.012;
              node.vx += (dx / distance) * force;
              node.vy += (dy / distance) * force;
            }
          }

          node.vx = Math.max(-0.42, Math.min(0.42, node.vx * 0.996));
          node.vy = Math.max(-0.42, Math.min(0.42, node.vy * 0.996));
        }

        node.x = Math.max(0, Math.min(width, node.x));
        node.y = Math.max(0, Math.min(height, node.y));
      }

      for (let i = 0; i < nodes.length; i += 1) {
        for (let j = i + 1; j < nodes.length; j += 1) {
          const first = nodes[i];
          const second = nodes[j];
          const dx = first.x - second.x;
          const dy = first.y - second.y;
          const distance = Math.hypot(dx, dy);
          if (distance > linkDistance) continue;

          const strength = (1 - distance / linkDistance) * first.depth * second.depth;
          ctx.strokeStyle = `rgba(96,165,250,${(strength * 0.22).toFixed(3)})`;
          ctx.lineWidth = 0.7;
          ctx.beginPath();
          ctx.moveTo(first.x, first.y);
          ctx.lineTo(second.x, second.y);
          ctx.stroke();

          if (!reduced && (i + j) % 23 === 0) {
            const progress = (time * 0.00009 + i * 0.17 + j * 0.03) % 1;
            const packetX = first.x + (second.x - first.x) * progress;
            const packetY = first.y + (second.y - first.y) * progress;
            ctx.fillStyle = `rgba(167,139,250,${(0.25 + strength * 0.5).toFixed(3)})`;
            ctx.beginPath();
            ctx.arc(packetX, packetY, 1.4, 0, Math.PI * 2);
            ctx.fill();
          }
        }
      }

      for (const node of nodes) {
        const pulse = reduced ? 0.7 : 0.62 + Math.sin(time * 0.0018 + node.phase) * 0.28;
        const alpha = (0.35 + node.depth * 0.5) * pulse;
        ctx.fillStyle = node.accent
          ? `rgba(167,139,250,${alpha.toFixed(3)})`
          : `rgba(125,211,252,${alpha.toFixed(3)})`;
        ctx.shadowColor = node.accent ? "rgba(139,92,246,0.8)" : "rgba(56,189,248,0.7)";
        ctx.shadowBlur = node.accent ? 12 * pulse : 6 * pulse;
        ctx.beginPath();
        ctx.arc(node.x, node.y, node.radius * (0.9 + pulse * 0.25), 0, Math.PI * 2);
        ctx.fill();
        ctx.shadowBlur = 0;
      }
    };

    const frame = (time: number) => {
      if (!previous) previous = time;
      const step = Math.min((time - previous) / 16.67, 2);
      previous = time;
      draw(time, step);
      frameId = window.requestAnimationFrame(frame);
    };

    const start = () => {
      window.cancelAnimationFrame(frameId);
      previous = 0;
      if (reduced) draw(0, 0);
      else frameId = window.requestAnimationFrame(frame);
    };

    const observer = new ResizeObserver(() => {
      resize();
      seed();
      start();
    });

    const onPointerMove = (event: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      pointer.x = event.clientX - rect.left;
      pointer.y = event.clientY - rect.top;
      pointer.active = true;
    };
    const onPointerLeave = () => {
      pointer.active = false;
    };
    const onMotionChange = () => {
      reduced = motionQuery.matches;
      seed();
      start();
    };

    resize();
    seed();
    start();
    observer.observe(canvas);
    window.addEventListener("pointermove", onPointerMove, { passive: true });
    document.addEventListener("pointerleave", onPointerLeave);
    motionQuery.addEventListener("change", onMotionChange);

    return () => {
      window.cancelAnimationFrame(frameId);
      observer.disconnect();
      window.removeEventListener("pointermove", onPointerMove);
      document.removeEventListener("pointerleave", onPointerLeave);
      motionQuery.removeEventListener("change", onMotionChange);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      className="pointer-events-none absolute inset-0 h-full w-full"
      aria-hidden="true"
    />
  );
}
