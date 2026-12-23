
long sqlite3_soft_heap_limit64(long param_1)

{
  long lVar1;
  long lVar2;
  int iVar3;
  long lVar4;
  
  iVar3 = sqlite3_initialize();
  if (iVar3 == 0) {
    lVar4 = DAT_0111a780;
    if (-1 < param_1) {
      lVar1 = param_1;
      if (DAT_0111a788 <= param_1) {
        lVar1 = DAT_0111a788;
      }
      lVar2 = DAT_0111a788;
      if (param_1 != 0) {
        lVar2 = lVar1;
      }
      if (DAT_0111a788 < 1) {
        lVar2 = param_1;
      }
      DAT_0111a790 = (uint)(0 < lVar2 && lVar2 <= sqlite3Stat);
      DAT_0111a780 = lVar2;
    }
  }
  else {
    lVar4 = -1;
  }
  return lVar4;
}

