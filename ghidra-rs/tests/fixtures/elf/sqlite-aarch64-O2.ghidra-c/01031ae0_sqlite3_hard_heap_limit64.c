
long sqlite3_hard_heap_limit64(long param_1)

{
  long lVar1;
  int iVar2;
  long lVar3;
  
  iVar2 = sqlite3_initialize();
  lVar1 = DAT_0111a788;
  if (iVar2 == 0) {
    lVar3 = DAT_0111a788;
    if (-1 < param_1) {
      if ((param_1 < DAT_0111a780) || (lVar1 = param_1, DAT_0111a780 == 0)) {
        DAT_0111a780 = param_1;
        lVar1 = param_1;
      }
    }
  }
  else {
    lVar3 = -1;
  }
  DAT_0111a788 = lVar1;
  return lVar3;
}

