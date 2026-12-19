
uint str_hash(byte *param_1)

{
  uint local_8;
  
  local_8 = 0x1505;
  for (; *param_1 != 0; param_1 = param_1 + 1) {
    local_8 = local_8 * 0x21 + (uint)*param_1;
  }
  return local_8 & 0x7fffffff;
}

