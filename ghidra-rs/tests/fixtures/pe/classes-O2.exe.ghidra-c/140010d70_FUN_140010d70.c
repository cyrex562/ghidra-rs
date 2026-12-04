
int FUN_140010d70(int *param_1,int param_2)

{
  int iVar1;
  
  LOCK();
  iVar1 = *param_1;
  *param_1 = *param_1 - param_2;
  UNLOCK();
  return iVar1;
}

