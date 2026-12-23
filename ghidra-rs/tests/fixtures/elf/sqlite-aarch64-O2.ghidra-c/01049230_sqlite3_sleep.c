
long sqlite3_sleep(int param_1)

{
  int iVar1;
  long lVar2;
  
  iVar1 = sqlite3_initialize();
  if (iVar1 == 0) {
    lVar2 = 0;
    if (vfsList != 0) {
      iVar1 = (**(code **)(vfsList + 0x70))(vfsList,param_1 * 1000);
      lVar2 = (long)iVar1 / 1000;
    }
  }
  else {
    lVar2 = 0;
  }
  return lVar2;
}

