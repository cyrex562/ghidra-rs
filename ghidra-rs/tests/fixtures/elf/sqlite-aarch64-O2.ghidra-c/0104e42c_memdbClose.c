
undefined8 memdbClose(long param_1)

{
  int iVar1;
  bool bVar2;
  int iVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  
  lVar6 = memdb_g_1;
  lVar5 = *(long *)(param_1 + 8);
  if ((*(long *)(lVar5 + 0x40) != 0) && (0 < (int)memdb_g_0)) {
    lVar4 = 0;
    do {
      if (*(long *)(memdb_g_1 + lVar4) == lVar5) {
        if (*(int *)(lVar5 + 0x38) == 1) {
          memdb_g_0 = memdb_g_0 - 1;
          bVar2 = memdb_g_0 == 0;
          *(undefined8 *)(memdb_g_1 + lVar4) = *(undefined8 *)(memdb_g_1 + (ulong)memdb_g_0 * 8);
          if (bVar2) {
            if (sqlite3Config != 0) {
              iVar3 = (*DAT_01118580)(lVar6);
              sqlite3Stat = sqlite3Stat - iVar3;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(lVar6);
            memdb_g_1 = 0;
          }
        }
        break;
      }
      lVar4 = lVar4 + 8;
    } while ((ulong)memdb_g_0 * 8 != lVar4);
  }
  iVar3 = *(int *)(lVar5 + 0x38);
  iVar1 = iVar3 + -1;
  *(int *)(lVar5 + 0x38) = iVar1;
  if (iVar1 == 0 || iVar3 < 1) {
    if (((*(byte *)(lVar5 + 0x2c) & 1) != 0) && (lVar6 = *(long *)(lVar5 + 0x18), lVar6 != 0)) {
      if (sqlite3Config != 0) {
        iVar3 = (*DAT_01118580)(lVar6);
        sqlite3Stat = sqlite3Stat - iVar3;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(lVar6);
    }
    if (sqlite3Config != 0) {
      iVar3 = (*DAT_01118580)(lVar5);
      sqlite3Stat = sqlite3Stat - iVar3;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar5);
  }
  return 0;
}

