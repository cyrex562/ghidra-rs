
uint _str_hash(byte *param_1)

{
  uint local_c;
  byte *local_8;
  
  local_c = 0x1505;
  for (local_8 = param_1; *local_8 != 0; local_8 = local_8 + 1) {
    local_c = local_c * 0x21 + (uint)*local_8;
  }
  return local_c & 0x7fffffff;
}

