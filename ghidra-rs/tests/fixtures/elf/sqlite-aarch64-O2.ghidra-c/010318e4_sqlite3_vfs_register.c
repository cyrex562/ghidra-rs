
void sqlite3_vfs_register(long param_1,int param_2)

{
  int iVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  
  iVar1 = sqlite3_initialize();
  lVar2 = vfsList;
  if (iVar1 != 0) {
    return;
  }
  if (param_1 != 0) {
    if (vfsList == param_1) {
      lVar2 = *(long *)(param_1 + 0x10);
      vfsList = lVar2;
    }
    else {
      if (vfsList == 0) goto LAB_01031964;
      lVar4 = vfsList;
      do {
        lVar3 = lVar4;
        lVar4 = *(long *)(lVar3 + 0x10);
        if (lVar4 == 0) break;
      } while (lVar4 != param_1);
      if (lVar4 == param_1) {
        *(undefined8 *)(lVar3 + 0x10) = *(undefined8 *)(param_1 + 0x10);
      }
    }
  }
  if ((param_2 == 0) && (lVar2 != 0)) {
    *(undefined8 *)(param_1 + 0x10) = *(undefined8 *)(lVar2 + 0x10);
    *(long *)(lVar2 + 0x10) = param_1;
    return;
  }
LAB_01031964:
  *(long *)(param_1 + 0x10) = lVar2;
  vfsList = param_1;
  return;
}

