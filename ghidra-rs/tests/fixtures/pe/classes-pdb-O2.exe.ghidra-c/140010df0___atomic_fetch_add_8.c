
ulong64 __cdecl __atomic_fetch_add_8(ulong64 *param_1,ulong64 param_2,int param_3)

{
  ulong64 uVar1;
  
  LOCK();
  uVar1 = *param_1;
  *param_1 = *param_1 + param_2;
  UNLOCK();
  return uVar1;
}

