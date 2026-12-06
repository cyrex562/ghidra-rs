
undefined * apply_small(int param_1,int param_2)

{
  undefined *puVar1;
  
  switch(param_1 % 3) {
  case 0:
    return (undefined *)(ulong)(uint)(int)(short)param_2;
  case 1:
    return (undefined *)(ulong)(uint)(param_2 >> 0x10);
  case 2:
    return (undefined *)(ulong)(uint)((short)param_2 * 100 + (param_2 >> 0x10));
  case -2:
    puVar1 = (undefined *)register_tm_clones();
    return puVar1;
  }
  if (completed_0 == '\0') {
    puVar1 = (undefined *)deregister_tm_clones();
    completed_0 = 1;
    return puVar1;
  }
  return (&small_ops)[param_1 % 3];
}

