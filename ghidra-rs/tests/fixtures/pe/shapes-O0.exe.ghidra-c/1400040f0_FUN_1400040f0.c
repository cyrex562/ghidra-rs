
bool FUN_1400040f0(short *param_1,short *param_2,short param_3)

{
  short sVar1;
  bool bVar2;
  
  sVar1 = *param_2;
  LOCK();
  bVar2 = sVar1 == *param_1;
  if (bVar2) {
    *param_1 = param_3;
  }
  else {
    sVar1 = *param_1;
  }
  UNLOCK();
  if (!bVar2) {
    *param_2 = sVar1;
  }
  return bVar2;
}

