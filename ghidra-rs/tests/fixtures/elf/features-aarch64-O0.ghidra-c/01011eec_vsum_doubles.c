
undefined1  [16] vsum_doubles(int param_1,long *param_2)

{
  int iVar1;
  undefined1 auVar2 [16];
  double *local_38;
  int local_1c;
  double local_18;
  
  local_18 = 0.0;
  for (local_1c = 0; local_1c < param_1; local_1c = local_1c + 1) {
    iVar1 = *(int *)((long)param_2 + 0x1c);
    if ((iVar1 < 0) && (*(int *)((long)param_2 + 0x1c) = iVar1 + 0x10, iVar1 + 0x10 < 1)) {
      local_38 = (double *)(param_2[2] + (long)iVar1);
    }
    else {
      local_38 = (double *)*param_2;
      *param_2 = (long)(local_38 + 1);
    }
    local_18 = local_18 + *local_38;
  }
  auVar2._8_8_ = 0;
  auVar2._0_8_ = local_18;
  return auVar2;
}

