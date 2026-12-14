
/* WARNING: Removing unreachable block (ram,0x0002d190) */

int sum_all(int param_1)

{
  undefined1 auStackX_0 [16];
  int local_1c;
  int local_18;
  int *local_10;
  
  local_18 = 0;
  for (local_1c = 0; local_10 = (int *)((int)register0x00000074 + 4), local_1c < param_1;
      local_1c = local_1c + 1) {
    local_18 = local_18 + *local_10;
    register0x00000074 = (BADSPACEBASE *)local_10;
  }
  return local_18;
}

