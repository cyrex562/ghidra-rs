
void sqlite3_blob_close(undefined8 *param_1)

{
  undefined8 uVar1;
  long lVar2;
  int iVar3;
  undefined8 uVar4;
  
  if (param_1 == (undefined8 *)0x0) {
    return;
  }
  uVar1 = param_1[3];
  lVar2 = param_1[4];
  if (lVar2 != 0) {
    if (*(long *)(lVar2 + 0x2f8) != 0) {
      measureAllocationSize(lVar2,param_1);
      goto LAB_01040ae4;
    }
    if (param_1 < *(undefined8 **)(lVar2 + 0x1e8)) {
      if (*(undefined8 **)(lVar2 + 0x1d8) <= param_1) {
        uVar4 = *(undefined8 *)(lVar2 + 0x1d0);
        *(undefined8 **)(lVar2 + 0x1d0) = param_1;
        *param_1 = uVar4;
        goto LAB_01040ae4;
      }
      if (*(undefined8 **)(lVar2 + 0x1e0) <= param_1) {
        uVar4 = *(undefined8 *)(lVar2 + 0x1c0);
        *(undefined8 **)(lVar2 + 0x1c0) = param_1;
        *param_1 = uVar4;
        goto LAB_01040ae4;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar3 = (*DAT_01118580)();
    sqlite3Stat = sqlite3Stat - iVar3;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(param_1);
LAB_01040ae4:
  sqlite3_finalize(uVar1);
  return;
}

