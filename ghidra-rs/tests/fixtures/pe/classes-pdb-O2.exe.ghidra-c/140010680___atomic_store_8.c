
<NoType> __cdecl __atomic_store_8(ulong64 *param_1,ulong64 param_2,int param_3)

{
  <NoType> in_AL;
  
  LOCK();
  *param_1 = param_2;
  UNLOCK();
  return in_AL;
}

