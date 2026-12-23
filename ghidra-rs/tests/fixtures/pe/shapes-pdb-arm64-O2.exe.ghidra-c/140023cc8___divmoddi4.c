
long64 __divmoddi4(long64 param_1,long64 param_2,long64 *param_3)

{
  ulong64 uVar1;
  ulong64 uVar2;
  longlong lVar3;
  ulonglong uVar4;
  
  uVar2 = -param_1;
  if (-1 < param_1) {
    uVar2 = param_1;
  }
  uVar1 = -param_2;
  if (-1 < param_2) {
    uVar1 = param_2;
  }
  uVar4 = (param_2 ^ param_1) >> 0x3f;
  uVar2 = __udivmoddi4(uVar2,uVar1,(ulong64 *)0x0);
  lVar3 = (uVar2 ^ uVar4) - uVar4;
  *param_3 = param_1 - lVar3 * param_2;
  return lVar3;
}

