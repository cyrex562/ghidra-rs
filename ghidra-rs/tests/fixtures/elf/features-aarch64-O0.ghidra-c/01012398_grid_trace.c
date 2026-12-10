
int grid_trace(int param_1)

{
  int local_c;
  int local_8;
  
  local_8 = 0;
  for (local_c = 0; local_c < param_1 && local_c < 4; local_c = local_c + 1) {
    local_8 = local_8 + *(int *)(grid + (long)local_c * 4 + (long)local_c * 0x14) +
                        *(int *)(grid + (long)(4 - local_c) * 4 + (long)local_c * 0x14);
  }
  return local_8;
}

