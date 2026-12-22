
undefined8 memdbClose(long param_1)

{
  long lVar1;
  long *plVar2;
  int iVar3;
  long lVar4;
  bool bVar5;
  
  lVar1 = *(long *)(param_1 + 8);
  if ((*(long *)(lVar1 + 0x40) != 0) && (0 < memdb_g)) {
    lVar4 = (long)memdb_g;
    plVar2 = DAT_004db5f8;
    do {
      if (*plVar2 == lVar1) {
        iVar3 = *(int *)(lVar1 + 0x38);
        if (iVar3 != 1) goto LAB_004072bb;
        memdb_g = memdb_g + -1;
        bVar5 = memdb_g != 0;
        *plVar2 = DAT_004db5f8[lVar4 + -1];
        if (bVar5) {
          *(undefined4 *)(lVar1 + 0x38) = 0;
          goto LAB_004072a0;
        }
        sqlite3_free();
        DAT_004db5f8 = (long *)0x0;
        iVar3 = *(int *)(lVar1 + 0x38);
        goto LAB_004072bb;
      }
      plVar2 = plVar2 + 1;
    } while (plVar2 != DAT_004db5f8 + lVar4);
  }
  iVar3 = *(int *)(lVar1 + 0x38);
LAB_004072bb:
  *(int *)(lVar1 + 0x38) = iVar3 + -1;
  if (0 < iVar3 + -1) {
    return 0;
  }
LAB_004072a0:
  if ((*(byte *)(lVar1 + 0x2c) & 1) != 0) {
    sqlite3_free(*(undefined8 *)(lVar1 + 0x18));
  }
  sqlite3_free(lVar1);
  return 0;
}

