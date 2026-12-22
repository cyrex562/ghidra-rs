
undefined8 sqlite3WindowExtraAggFuncDepth(long param_1,char *param_2)

{
  byte bVar1;
  
  if ((*param_2 == -0x59) &&
     (bVar1 = param_2[2],
     *(uint *)(param_1 + 0x20) == (uint)bVar1 || (int)*(uint *)(param_1 + 0x20) < (int)(uint)bVar1))
  {
    param_2[2] = bVar1 + 1;
    return 0;
  }
  return 0;
}

