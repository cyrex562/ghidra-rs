
bool FUN_1400046a0(int *param_1,int *param_2,int param_3)

{
  int iVar1;
  bool bVar2;
  
  iVar1 = *param_2;
  LOCK();
  bVar2 = iVar1 == *param_1;
  if (bVar2) {
    *param_1 = param_3;
  }
  else {
    iVar1 = *param_1;
  }
  UNLOCK();
  if (!bVar2) {
    *param_2 = iVar1;
  }
  return bVar2;
}

