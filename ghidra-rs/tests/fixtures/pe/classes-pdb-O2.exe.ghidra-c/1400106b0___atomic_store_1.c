
<NoType> __cdecl __atomic_store_1(uchar *param_1,uchar param_2,int param_3)

{
  <NoType> in_AL;
  
  LOCK();
  *param_1 = param_2;
  UNLOCK();
  return in_AL;
}

