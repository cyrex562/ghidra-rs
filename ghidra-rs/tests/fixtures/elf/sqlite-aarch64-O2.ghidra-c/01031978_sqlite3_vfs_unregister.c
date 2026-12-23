
void sqlite3_vfs_unregister(long param_1)

{
  int iVar1;
  long lVar2;
  long lVar3;
  
  iVar1 = sqlite3_initialize();
  if ((param_1 != 0) && (iVar1 == 0)) {
    if (vfsList == param_1) {
      vfsList = *(long *)(param_1 + 0x10);
    }
    else {
      lVar3 = vfsList;
      if (vfsList != 0) {
        do {
          lVar2 = lVar3;
          lVar3 = *(long *)(lVar2 + 0x10);
          if (lVar3 == 0) break;
        } while (lVar3 != param_1);
        if (lVar3 == param_1) {
          *(undefined8 *)(lVar2 + 0x10) = *(undefined8 *)(param_1 + 0x10);
        }
      }
    }
  }
  return;
}

