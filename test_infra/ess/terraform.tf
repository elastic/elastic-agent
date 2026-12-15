terraform {
  required_version = ">= 1.0.0"

  required_providers {
    ec = {
      source  = "elastic/ec"
      version = ">= 0.10.0"
    }
    random = {
      source  = "hashicorp/random"
      # Pinned to the exact previously-resolved version per HCSEC-2026-64 (HashiCorp
      # CI compromise) — a freeze, not an upgrade; was floating on "~> 3.5" before.
      version = "3.5.1"
    }
  }
}