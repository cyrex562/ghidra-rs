
undefined1 __cdecl __atomic_store_2(ushort *param_1,ushort param_2,int param_3)

{
  LOCK();
  *param_1 = param_2;
  UNLOCK();
  return (char)param_1;
}

