
uint __cdecl __atomic_fetch_add_4(uint *param_1,uint param_2,int param_3)

{
  uint uVar1;
  
  LOCK();
  uVar1 = *param_1;
  *param_1 = *param_1 + param_2;
  UNLOCK();
  return uVar1;
}

