
void FUN_14004bf10(undefined8 *param_1,longlong param_2)

{
  undefined8 uVar1;
  
  uVar1 = *(undefined8 *)(&DAT_1400685a0 + (ulonglong)*(uint *)(param_2 + 0xc) * 8);
  *param_1 = &DAT_140068588 + *(int *)(&DAT_140068588 + (ulonglong)*(uint *)(param_2 + 0xc) * 4);
  param_1[1] = uVar1;
  return;
}

