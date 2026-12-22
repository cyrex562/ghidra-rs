
undefined8 memdbFetch(long param_1,long param_2,int param_3,long *param_4)

{
  long *plVar1;
  
  plVar1 = *(long **)(param_1 + 8);
  if ((*plVar1 < param_3 + param_2) || ((*(byte *)((long)plVar1 + 0x2c) & 2) != 0)) {
    *param_4 = 0;
    return 0;
  }
  *(int *)(plVar1 + 5) = (int)plVar1[5] + 1;
  *param_4 = plVar1[3] + param_2;
  return 0;
}

