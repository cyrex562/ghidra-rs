
undefined8 unixClose(long param_1)

{
  int *piVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  
  lVar2 = *(long *)(param_1 + 0x10);
  verifyDbFile();
  posixUnlock_constprop_0(param_1,0);
  lVar3 = *(long *)(param_1 + 0x10);
  if (*(int *)(lVar2 + 0x1c) == 0) {
    if (lVar3 == 0) goto LAB_0042d470;
  }
  else {
    lVar2 = *(long *)(param_1 + 0x30);
    *(undefined8 *)(lVar2 + 8) = *(undefined8 *)(lVar3 + 0x28);
    *(long *)(lVar3 + 0x28) = lVar2;
    *(undefined4 *)(param_1 + 0x18) = 0xffffffff;
    *(undefined8 *)(param_1 + 0x30) = 0;
  }
  piVar1 = (int *)(lVar3 + 0x30);
  *piVar1 = *piVar1 + -1;
  if (*piVar1 == 0) {
    closePendingFds(param_1);
    lVar2 = *(long *)(lVar3 + 0x48);
    lVar4 = *(long *)(lVar3 + 0x40);
    if (lVar2 == 0) {
      inodeList = lVar4;
    }
    else {
      *(long *)(lVar2 + 0x40) = lVar4;
    }
    if (lVar4 != 0) {
      *(long *)(lVar4 + 0x48) = lVar2;
    }
    sqlite3_free(lVar3);
  }
LAB_0042d470:
  closeUnixFile_isra_0(param_1);
  return 0;
}

