
uint str_hash(byte *param_1)

{
  uint local_1c;
  byte *local_18;
  
  gp = &__global_pointer_;
  local_1c = 0x1505;
  for (local_18 = param_1; *local_18 != 0; local_18 = local_18 + 1) {
    local_1c = local_1c * 0x21 + (uint)*local_18;
  }
  return local_1c & 0x7fffffff;
}

