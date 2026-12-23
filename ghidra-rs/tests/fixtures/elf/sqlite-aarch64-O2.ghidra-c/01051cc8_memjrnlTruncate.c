
undefined8 memjrnlTruncate(long param_1,long param_2)

{
  bool bVar1;
  long *plVar2;
  int iVar3;
  long *plVar4;
  long lVar5;
  
  if (param_2 < *(long *)(param_1 + 0x18)) {
    if (param_2 == 0) {
      plVar4 = (long *)*(long *)(param_1 + 0x10);
      while (plVar4 != (long *)0x0) {
        lVar5 = *plVar4;
        if (sqlite3Config != 0) {
          iVar3 = (*DAT_01118580)(plVar4);
          sqlite3Stat = sqlite3Stat - iVar3;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(plVar4);
        plVar4 = (long *)lVar5;
      }
      plVar4 = (long *)0x0;
      *(undefined8 *)(param_1 + 0x10) = 0;
    }
    else {
      plVar4 = (long *)(param_1 + 0x10);
      lVar5 = (long)*(int *)(param_1 + 8);
      do {
        plVar4 = (long *)*plVar4;
        if (plVar4 == (long *)0x0) break;
        bVar1 = lVar5 <= param_2;
        lVar5 = lVar5 + *(int *)(param_1 + 8);
      } while (bVar1);
      if (plVar4 != (long *)0x0) {
        plVar2 = (long *)*plVar4;
        while (plVar2 != (long *)0x0) {
          lVar5 = *plVar2;
          if (sqlite3Config != 0) {
            iVar3 = (*DAT_01118580)(plVar2);
            sqlite3Stat = sqlite3Stat - iVar3;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(plVar2);
          plVar2 = (long *)lVar5;
        }
        *plVar4 = 0;
      }
    }
    *(long *)(param_1 + 0x18) = param_2;
    *(long **)(param_1 + 0x20) = plVar4;
    *(undefined8 *)(param_1 + 0x28) = 0;
    *(undefined8 *)(param_1 + 0x30) = 0;
  }
  return 0;
}

