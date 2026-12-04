
void FUN_14000a6b0(ulonglong *param_1,ulonglong param_2,ulonglong param_3)

{
  byte bVar1;
  ulonglong uVar2;
  
  bVar1 = (byte)*param_1;
  if ((bVar1 & 1) == 0) {
    uVar2 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar2 = param_1[1];
  }
  if (uVar2 <= param_2 && param_2 - uVar2 != 0) {
    FUN_140009750(param_1,param_2 - uVar2,param_3,(ulonglong)bVar1);
    return;
  }
  if ((bVar1 & 1) == 0) {
    *(char *)param_1 = (char)param_2 * '\x02';
    uVar2 = (longlong)param_1 + 1;
  }
  else {
    uVar2 = param_1[2];
    param_1[1] = param_2;
  }
  *(undefined1 *)(uVar2 + param_2) = 0;
  return;
}

