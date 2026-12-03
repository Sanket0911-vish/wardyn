"use client";

import { MouseGlow } from "./components/landing/Primitives";
import { Navbar } from "./components/landing/Navbar";
import { Hero } from "./components/landing/Hero";
import { TrustedBy } from "./components/landing/TrustedBy";
import { WhyWardyn } from "./components/landing/WhyWardyn";
import { ProductDemo } from "./components/landing/ProductDemo";
import { Features } from "./components/landing/Features";
import { AIWorkflow } from "./components/landing/AIWorkflow";
import { EnterpriseBenefits } from "./components/landing/EnterpriseBenefits";
import { Testimonials } from "./components/landing/Testimonials";
import { Certifications } from "./components/landing/Certifications";
import { Pricing } from "./components/landing/Pricing";
import { FAQ } from "./components/landing/FAQ";
import { CTA } from "./components/landing/CTA";
import { Footer } from "./components/landing/Footer";

export default function LandingPage() {
  return (
    <div className="landing-dark bg-mesh" style={{ minHeight: "100dvh", background: "#020617" }}>
      <MouseGlow />
      <Navbar />
      <Hero />
      <TrustedBy />
      <WhyWardyn />
      <ProductDemo />
      <Features />
      <AIWorkflow />
      <EnterpriseBenefits />
      <Testimonials />
      <Certifications />
      <Pricing />
      <FAQ />
      <CTA />
      <Footer />
    </div>
  );
}
