
ushort __cdecl __atomic_fetch_sub_2(ushort *param_1,ushort param_2,int param_3)

{
  ushort uVar1;
  
  LOCK();
  uVar1 = *param_1;
  *param_1 = *param_1 - param_2;
  UNLOCK();
  return uVar1;
}

