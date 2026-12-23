
void FUN_140023358(ulonglong param_1,ulonglong param_2,longlong *param_3)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  uVar2 = -param_1;
  if (-1 < (longlong)param_1) {
    uVar2 = param_1;
  }
  uVar1 = -param_2;
  if (-1 < (longlong)param_2) {
    uVar1 = param_2;
  }
  uVar3 = (longlong)(param_2 ^ param_1) >> 0x3f;
  uVar2 = FUN_1400233b4(uVar2,uVar1,(ulonglong *)0x0);
  *param_3 = param_1 - ((uVar2 ^ uVar3) - uVar3) * param_2;
  return;
}

