
uint str_hash(byte *param_1)

{
  byte *local_20;
  uint local_c;
  
  local_c = 0x1505;
  for (local_20 = param_1; *local_20 != 0; local_20 = local_20 + 1) {
    local_c = (uint)*local_20 + local_c * 0x21;
  }
  return local_c & 0x7fffffff;
}

