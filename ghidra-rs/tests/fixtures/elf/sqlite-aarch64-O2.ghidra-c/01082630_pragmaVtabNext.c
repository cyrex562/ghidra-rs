
undefined4 pragmaVtabNext(long param_1)

{
  int iVar1;
  undefined4 uVar2;
  long lVar3;
  
  *(long *)(param_1 + 0x10) = *(long *)(param_1 + 0x10) + 1;
  iVar1 = sqlite3_step(*(undefined8 *)(param_1 + 8));
  if (iVar1 == 100) {
    uVar2 = 0;
  }
  else {
    uVar2 = sqlite3_finalize(*(undefined8 *)(param_1 + 8));
    *(undefined8 *)(param_1 + 8) = 0;
    sqlite3_finalize(0);
    lVar3 = *(long *)(param_1 + 0x18);
    *(undefined8 *)(param_1 + 8) = 0;
    if (lVar3 != 0) {
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(lVar3);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(lVar3);
    }
    lVar3 = *(long *)(param_1 + 0x20);
    *(undefined8 *)(param_1 + 0x18) = 0;
    if (lVar3 != 0) {
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(lVar3);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(lVar3);
    }
    *(undefined8 *)(param_1 + 0x20) = 0;
  }
  return uVar2;
}

