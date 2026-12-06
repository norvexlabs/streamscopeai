output "boxes" {
  description = "Root contract rule 4: box name → its box."
  value = {
    streamscopeai = module.box.box
  }
}
