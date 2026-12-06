
bool FUN_140005070(char *param_1,char *param_2,char param_3)

{
  char cVar1;
  bool bVar2;
  
  cVar1 = *param_2;
  LOCK();
  bVar2 = cVar1 == *param_1;
  if (bVar2) {
    *param_1 = param_3;
  }
  else {
    cVar1 = *param_1;
  }
  UNLOCK();
  if (!bVar2) {
    *param_2 = cVar1;
  }
  return bVar2;
}

