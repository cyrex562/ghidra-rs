
<NoType> __cdecl __atomic_store_2(ushort *param_1,ushort param_2,int param_3)

{
  <NoType> in_AL;
  
  LOCK();
  *param_1 = param_2;
  UNLOCK();
  return in_AL;
}

