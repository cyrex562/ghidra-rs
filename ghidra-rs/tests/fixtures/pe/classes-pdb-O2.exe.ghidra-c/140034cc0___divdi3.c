
long64 __cdecl __divdi3(long64 param_1,long64 param_2)

{
  ulong64 uVar1;
  ulonglong uVar2;
  
  uVar2 = (param_2 ^ param_1) >> 0x3f;
  if (-1 < -param_1) {
    param_1 = -param_1;
  }
  if (-1 < -param_2) {
    param_2 = -param_2;
  }
  uVar1 = __udivmoddi4(param_1,param_2,(ulong64 *)0x0);
  return (uVar1 ^ uVar2) - uVar2;
}

