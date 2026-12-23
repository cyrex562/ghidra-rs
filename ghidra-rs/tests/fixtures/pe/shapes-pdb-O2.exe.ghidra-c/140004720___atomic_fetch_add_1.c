
uchar __cdecl __atomic_fetch_add_1(uchar *param_1,uchar param_2,int param_3)

{
  uchar uVar1;
  
  LOCK();
  uVar1 = *param_1;
  *param_1 = *param_1 + param_2;
  UNLOCK();
  return uVar1;
}

