function writeFile(rec, path, content)
  local f = io.open(path, "w")
  if f then
    f:write(content)
    f:close()
    return "ok"
  end
  return "error"
end
