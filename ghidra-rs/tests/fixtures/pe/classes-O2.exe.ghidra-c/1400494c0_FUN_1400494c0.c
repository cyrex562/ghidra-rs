
void FUN_1400494c0(undefined8 *param_1,longlong param_2)

{
  undefined8 uVar1;
  
  uVar1 = *(undefined8 *)(&DAT_140065540 + (ulonglong)*(uint *)(param_2 + 0xc) * 8);
  *param_1 = &DAT_140065528 + *(int *)(&DAT_140065528 + (ulonglong)*(uint *)(param_2 + 0xc) * 4);
  param_1[1] = uVar1;
  return;
}

