
bool FUN_1400040b0(longlong *param_1,longlong *param_2,longlong param_3)

{
  longlong lVar1;
  bool bVar2;
  
  lVar1 = *param_2;
  LOCK();
  bVar2 = lVar1 == *param_1;
  if (bVar2) {
    *param_1 = param_3;
  }
  else {
    lVar1 = *param_1;
  }
  UNLOCK();
  if (!bVar2) {
    *param_2 = lVar1;
  }
  return bVar2;
}

