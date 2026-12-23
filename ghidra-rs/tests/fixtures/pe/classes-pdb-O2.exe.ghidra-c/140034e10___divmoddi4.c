
long64 __cdecl __divmoddi4(long64 param_1,long64 param_2,long64 *param_3)

{
  ulong64 uVar1;
  longlong lVar2;
  ulong64 uVar3;
  ulonglong uVar4;
  
  uVar4 = (param_2 ^ param_1) >> 0x3f;
  uVar1 = -param_1;
  if (-param_1 < 0) {
    uVar1 = param_1;
  }
  uVar3 = -param_2;
  if (-param_2 < 0) {
    uVar3 = param_2;
  }
  uVar1 = __udivmoddi4(uVar1,uVar3,(ulong64 *)0x0);
  lVar2 = (uVar1 ^ uVar4) - uVar4;
  *param_3 = param_1 - param_2 * lVar2;
  return lVar2;
}

