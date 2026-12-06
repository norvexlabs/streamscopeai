terraform {
  # Ephemeral variables and outputs keep the secret inputs out of every plan and state. The module
  # makes nothing and configures no provider: it decides what a box's install is given, so a root
  # (or a larger deployment) can call it once per box, or behind a count.
  required_version = ">= 1.11.0"
}
