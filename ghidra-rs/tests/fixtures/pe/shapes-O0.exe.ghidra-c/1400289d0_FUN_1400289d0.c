
void FUN_1400289d0(ulonglong param_1,ulonglong param_2,longlong *param_3)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  uVar3 = (longlong)(param_2 ^ param_1) >> 0x3f;
  uVar1 = -param_1;
  if ((longlong)-param_1 < 0) {
    uVar1 = param_1;
  }
  uVar2 = -param_2;
  if ((longlong)-param_2 < 0) {
    uVar2 = param_2;
  }
  uVar1 = FUN_140028a30(uVar1,uVar2,(ulonglong *)0x0);
  *param_3 = param_1 - param_2 * ((uVar1 ^ uVar3) - uVar3);
  return;
}

