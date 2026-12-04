
uint FUN_140001300(byte *param_1)

{
  uint local_14;
  byte *local_10;
  
  local_14 = 0x1505;
  for (local_10 = param_1; *local_10 != 0; local_10 = local_10 + 1) {
    local_14 = local_14 * 0x21 + (uint)*local_10;
  }
  return local_14 & 0x7fffffff;
}

