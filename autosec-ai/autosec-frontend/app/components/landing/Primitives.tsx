"use client";

import { useEffect, useRef, useState, useCallback } from "react";
import {
  motion,
  useInView,
  useMotionValue,
  useTransform,
  useSpring,
  useReducedMotion,
} from "framer-motion";

const EASE = [0.22, 1, 0.36, 1] as const;

export function MouseGlow() {
  const [pos, setPos] = useState({ x: -200, y: -200 });
  useEffect(() => {
    const h = (e: MouseEvent) => setPos({ x: e.clientX, y: e.clientY });
    window.addEventListener("mousemove", h, { passive: true });
    return () => window.removeEventListener("mousemove", h);
  }, []);

  return (
    <div
      className="pointer-events-none fixed inset-0 z-0 hidden lg:block"
      aria-hidden="true"
      style={{
        background: `radial-gradient(800px circle at ${pos.x}px ${pos.y}px, rgba(37,99,235,0.04), transparent 40%)`,
        transition: "background 0.2s ease",
      }}
    />
  );
}

export function AnimatedCounter({
  to,
  decimals = 0,
  suffix = "",
  prefix = "",
}: {
  to: number;
  decimals?: number;
  suffix?: string;
  prefix?: string;
}) {
  const [count, setCount] = useState(0);
  const ref = useRef<HTMLSpanElement>(null);
  const inView = useInView(ref, { once: true });
  const reduced = Boolean(useReducedMotion());

  useEffect(() => {
    if (reduced) {
      setCount(to);
      return;
    }
    if (!inView) return;
    let start = 0;
    const duration = 2000;
    const step = 16;
    const totalSteps = duration / step;
    const increment = to / totalSteps;
    const timer = setInterval(() => {
      start += increment;
      if (start >= to) {
        setCount(to);
        clearInterval(timer);
      } else setCount(start);
    }, step);
    return () => clearInterval(timer);
  }, [inView, to, reduced]);

  return (
    <span ref={ref}>
      {prefix}
      {count.toFixed(decimals)}
      {suffix}
    </span>
  );
}

export function LandingSection({
  children,
  className = "",
  id,
  dark = false,
}: {
  children: React.ReactNode;
  className?: string;
  id?: string;
  dark?: boolean;
}) {
  return (
    <section
      id={id}
      className={`relative py-28 md:py-36 ${className}`}
      style={dark ? { background: "rgba(10,14,26,0.4)" } : undefined}
    >
      <div className="w-full max-w-[1440px] mx-auto px-6 lg:px-12 xl:px-16">{children}</div>
    </section>
  );
}

export function SectionHeader({
  label,
  title,
  description,
  align = "center",
}: {
  label: string;
  title: string;
  description?: string;
  align?: "center" | "left";
}) {
  const ref = useRef(null);
  const inView = useInView(ref, { once: true, margin: "-60px" });

  return (
    <div ref={ref} className={align === "center" ? "text-center mb-16 md:mb-20" : "mb-16 md:mb-20"}>
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={inView ? { opacity: 1, y: 0 } : {}}
        transition={{ duration: 0.5, ease: EASE }}
      >
        <span className="badge badge-primary mb-5 inline-flex">{label}</span>
      </motion.div>
      <motion.h2
        initial={{ opacity: 0, y: 20 }}
        animate={inView ? { opacity: 1, y: 0 } : {}}
        transition={{ duration: 0.6, delay: 0.07, ease: EASE }}
        className="font-bold font-display"
        style={{
          fontSize: "clamp(2rem, 4.5vw, 3.2rem)",
          color: "#f1f5f9",
          letterSpacing: "-0.035em",
          lineHeight: 1.1,
          maxWidth: align === "center" ? "700px" : "none",
          margin: align === "center" ? "0 auto" : undefined,
        }}
      >
        {title}
      </motion.h2>
      {description && (
        <motion.p
          initial={{ opacity: 0, y: 16 }}
          animate={inView ? { opacity: 1, y: 0 } : {}}
          transition={{ duration: 0.5, delay: 0.14, ease: EASE }}
          className="text-lg leading-relaxed mt-6"
          style={{
            color: "var(--text-secondary)",
            maxWidth: "600px",
            margin: align === "center" ? "0 auto" : undefined,
          }}
        >
          {description}
        </motion.p>
      )}
    </div>
  );
}

export function Reveal({
  children,
  delay = 0,
  className = "",
  direction = "up",
}: {
  children: React.ReactNode;
  delay?: number;
  className?: string;
  direction?: "up" | "left" | "right";
}) {
  const ref = useRef(null);
  const inView = useInView(ref, { once: true, margin: "-60px" });

  const initial: Record<string, number> = { opacity: 0 };
  const animate: Record<string, number> = { opacity: 1 };

  if (direction === "up") {
    initial.y = 32;
    animate.y = 0;
  }
  if (direction === "left") {
    initial.x = -32;
    animate.x = 0;
  }
  if (direction === "right") {
    initial.x = 32;
    animate.x = 0;
  }

  return (
    <motion.div
      ref={ref}
      initial={initial}
      animate={inView ? animate : initial}
      transition={{ duration: 0.7, delay, ease: EASE }}
      className={className}
    >
      {children}
    </motion.div>
  );
}

export function TiltCard({
  children,
  className = "",
}: {
  children: React.ReactNode;
  className?: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const x = useMotionValue(0);
  const y = useMotionValue(0);
  const rotateX = useSpring(useTransform(y, [-0.5, 0.5], [4, -4]), { stiffness: 300, damping: 30 });
  const rotateY = useSpring(useTransform(x, [-0.5, 0.5], [-4, 4]), { stiffness: 300, damping: 30 });
  const glareX = useMotionValue(50);
  const glareY = useMotionValue(50);
  const glareOpacity = useMotionValue(0);

  const handleMouseMove = useCallback(
    (e: React.MouseEvent) => {
      if (!ref.current) return;
      const rect = ref.current.getBoundingClientRect();
      const px = (e.clientX - rect.left) / rect.width - 0.5;
      const py = (e.clientY - rect.top) / rect.height - 0.5;
      x.set(px);
      y.set(py);
      glareX.set(((e.clientX - rect.left) / rect.width) * 100);
      glareY.set(((e.clientY - rect.top) / rect.height) * 100);
      glareOpacity.set(0.1);
    },
    [x, y, glareX, glareY, glareOpacity],
  );

  const handleMouseLeave = useCallback(() => {
    x.set(0);
    y.set(0);
    glareOpacity.set(0);
  }, [x, y, glareOpacity]);

  return (
    <motion.div
      ref={ref}
      className={`relative ${className}`}
      onMouseMove={handleMouseMove}
      onMouseLeave={handleMouseLeave}
      style={{
        rotateX,
        rotateY,
        transformStyle: "preserve-3d",
      }}
    >
      {children}
      <motion.div
        className="absolute inset-0 rounded-[20px] pointer-events-none z-10"
        style={{
          background: useTransform(
            [glareX, glareY, glareOpacity],
            ([gx, gy, go]) =>
              `radial-gradient(circle at ${gx}% ${gy}%, rgba(255,255,255,${go}), transparent 60%)`,
          ),
        }}
      />
    </motion.div>
  );
}

export function FloatingOrb({
  size = 200,
  color = "rgba(37,99,235,0.15)",
  className = "",
  delay = 0,
}: {
  size?: number | string;
  color?: string;
  className?: string;
  delay?: number;
}) {
  const reduced = Boolean(useReducedMotion());

  return (
    <motion.div
      className={`absolute rounded-full pointer-events-none blur-3xl ${className}`}
      style={{
        width: size,
        height: size,
        background: `radial-gradient(circle, ${color}, transparent 70%)`,
      }}
      animate={
        reduced
          ? undefined
          : {
              y: [0, -20, 0],
              x: [0, 10, 0],
              scale: [1, 1.05, 1],
            }
      }
      transition={{
        duration: 8,
        repeat: reduced ? 0 : Infinity,
        ease: "easeInOut",
        delay,
      }}
    />
  );
}
