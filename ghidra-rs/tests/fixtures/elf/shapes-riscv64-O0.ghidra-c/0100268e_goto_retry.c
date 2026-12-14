
long goto_retry(int param_1)

{
  int local_20;
  int local_1c;
  int local_14;
  
  gp = &__global_pointer_;
  local_1c = 0;
  local_20 = 0;
  do {
    local_20 = local_20 + local_1c * 3;
    local_1c = local_1c + 1;
    if (param_1 <= local_20) break;
  } while (local_1c < 0x14);
  if (local_20 < 0x65) {
    local_14 = local_20;
  }
  else {
    local_14 = -local_20;
  }
  return (long)local_14;
}

