
undefined1 __cdecl __atomic_store_4(uint *param_1,uint param_2,int param_3)

{
  LOCK();
  *param_1 = param_2;
  UNLOCK();
  return (char)param_1;
}

