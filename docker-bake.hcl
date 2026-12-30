group "default" {
  targets = ["rsim", "rsim-collect"]
}

target "_common" {
  context    = "."
  dockerfile = "Containerfile"
  platforms  = ["linux/amd64"]
  output     = ["type=docker"]
}

target "rsim" {
  inherits = ["_common"]
  target   = "rsim"
  tags     = ["rsim:ci"]
}

target "rsim-collect" {
  inherits = ["_common"]
  target   = "rsim-collect"
  tags     = ["rsim-collect:ci"]
}
