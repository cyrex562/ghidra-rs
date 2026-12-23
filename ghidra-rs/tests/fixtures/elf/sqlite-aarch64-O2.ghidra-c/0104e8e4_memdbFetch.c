
undefined8 memdbFetch(long param_1,long param_2,int param_3,long *param_4)

{
  long *plVar1;
  
  plVar1 = *(long **)(param_1 + 8);
  if ((*plVar1 < param_2 + param_3) || ((*(byte *)((long)plVar1 + 0x2c) >> 1 & 1) != 0)) {
    param_2 = 0;
  }
  else {
    *(int *)(plVar1 + 5) = (int)plVar1[5] + 1;
    param_2 = plVar1[3] + param_2;
  }
  *param_4 = param_2;
  return 0;
}

