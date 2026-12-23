
long64 __moddi3(long64 param_1,long64 param_2)

{
  ulong64 uVar1;
  ulong64 uVar2;
  ulonglong local_8;
  
  uVar1 = -param_1;
  if (-1 < param_1) {
    uVar1 = param_1;
  }
  uVar2 = -param_2;
  if (-1 < param_2) {
    uVar2 = param_2;
  }
  __udivmoddi4(uVar1,uVar2,&local_8);
  return (local_8 ^ param_1 >> 0x3f) - (param_1 >> 0x3f);
}

