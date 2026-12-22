
undefined8 memdbUnfetch(long param_1)

{
  int *piVar1;
  
  piVar1 = (int *)(*(long *)(param_1 + 8) + 0x28);
  *piVar1 = *piVar1 + -1;
  return 0;
}

