
int grid_trace(int param_1)

{
  int local_10;
  int local_c;
  
  local_10 = 0;
  for (local_c = 0; (local_c < param_1 && (local_c < 4)); local_c = local_c + 1) {
    local_10 = local_10 +
               *(int *)(grid + ((long)local_c * 5 + (long)(4 - local_c)) * 4) +
               *(int *)(grid + (long)local_c * 0x18);
  }
  return local_10;
}

