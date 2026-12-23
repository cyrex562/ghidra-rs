
long64 __cdecl __moddi3(long64 param_1,long64 param_2)

{
  ulong64 uVar1;
  ulonglong local_18;
  
  uVar1 = param_1;
  if (-1 < -param_1) {
    uVar1 = -param_1;
  }
  if (-1 < -param_2) {
    param_2 = -param_2;
  }
  __udivmoddi4(uVar1,param_2,&local_18);
  return (local_18 ^ param_1 >> 0x3f) - (param_1 >> 0x3f);
}

