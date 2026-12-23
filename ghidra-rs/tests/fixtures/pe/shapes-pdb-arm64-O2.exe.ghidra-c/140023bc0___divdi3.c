
long64 __divdi3(long64 param_1,long64 param_2)

{
  ulong64 uVar1;
  ulong64 uVar2;
  ulonglong uVar3;
  
  uVar2 = -param_1;
  if (-1 < param_1) {
    uVar2 = param_1;
  }
  uVar3 = (param_2 ^ param_1) >> 0x3f;
  uVar1 = -param_2;
  if (-1 < param_2) {
    uVar1 = param_2;
  }
  uVar2 = __udivmoddi4(uVar2,uVar1,(ulong64 *)0x0);
  return (uVar2 ^ uVar3) - uVar3;
}

