
int sqlite3_auto_extension(long param_1)

{
  long *plVar1;
  int iVar2;
  uint uVar3;
  long lVar4;
  long *plVar5;
  
  iVar2 = sqlite3_initialize();
  plVar1 = DAT_004db548;
  if (iVar2 == 0) {
    if (sqlite3Autoext == 0) {
      lVar4 = 8;
    }
    else {
      uVar3 = 0;
      plVar5 = DAT_004db548;
      do {
        if (*plVar5 == param_1) {
          if (uVar3 != sqlite3Autoext) {
            return 0;
          }
          break;
        }
        uVar3 = uVar3 + 1;
        plVar5 = plVar5 + 1;
      } while (uVar3 != sqlite3Autoext);
      lVar4 = (ulong)(sqlite3Autoext + 1) * 8;
    }
    iVar2 = sqlite3_initialize();
    if ((iVar2 == 0) && (lVar4 = sqlite3Realloc(plVar1,lVar4), lVar4 != 0)) {
      DAT_004db548 = (long *)lVar4;
      *(long *)(lVar4 + (ulong)sqlite3Autoext * 8) = param_1;
      sqlite3Autoext = sqlite3Autoext + 1;
      return 0;
    }
    iVar2 = 7;
  }
  return iVar2;
}

