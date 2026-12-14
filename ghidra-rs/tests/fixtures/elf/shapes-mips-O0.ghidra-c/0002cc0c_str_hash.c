
uint str_hash(byte *param_1)

{
  uint local_10;
  byte *local_c;
  
  local_10 = 0x1505;
  for (local_c = param_1; *local_c != 0; local_c = local_c + 1) {
    local_10 = local_10 * 0x21 + (uint)*local_c;
  }
  return local_10 & 0x7fffffff;
}

