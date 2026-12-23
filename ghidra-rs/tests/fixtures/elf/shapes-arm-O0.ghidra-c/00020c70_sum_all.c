
/* WARNING: Removing unreachable block (ram,0x00020d40) */

int sum_all(int param_1)

{
  int local_28;
  int local_24;
  int *local_1c;
  int local_c [3];
  
  local_24 = 0;
  local_1c = local_c;
  for (local_28 = 0; local_28 < param_1; local_28 = local_28 + 1) {
    local_24 = local_24 + *local_1c;
    local_1c = local_1c + 1;
  }
  return local_24;
}

