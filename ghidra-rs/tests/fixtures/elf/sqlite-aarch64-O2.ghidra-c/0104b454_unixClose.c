
undefined8 unixClose(long param_1)

{
  long lVar1;
  long lVar2;
  int iVar3;
  undefined8 uVar4;
  long lVar5;
  long lVar6;
  
  lVar5 = *(long *)(param_1 + 0x10);
  verifyDbFile();
  unixUnlock(param_1,0);
  lVar6 = *(long *)(param_1 + 0x10);
  if (*(int *)(lVar5 + 0x1c) == 0) {
    if (lVar6 == 0) goto LAB_0104b520;
  }
  else {
    lVar5 = *(long *)(param_1 + 0x30);
    uVar4 = *(undefined8 *)(lVar6 + 0x28);
    *(undefined4 *)(param_1 + 0x18) = 0xffffffff;
    *(undefined8 *)(lVar5 + 8) = uVar4;
    *(long *)(lVar6 + 0x28) = lVar5;
    *(undefined8 *)(param_1 + 0x30) = 0;
  }
  iVar3 = *(int *)(lVar6 + 0x30) + -1;
  *(int *)(lVar6 + 0x30) = iVar3;
  if (iVar3 == 0) {
    closePendingFds(param_1);
    lVar5 = *(long *)(lVar6 + 0x40);
    lVar1 = *(long *)(lVar6 + 0x48);
    lVar2 = lVar5;
    if (lVar1 != 0) {
      *(long *)(lVar1 + 0x40) = lVar5;
      lVar2 = inodeList;
    }
    inodeList = lVar2;
    if (lVar5 != 0) {
      *(long *)(lVar5 + 0x48) = lVar1;
    }
    if (sqlite3Config != 0) {
      iVar3 = (*DAT_01118580)(lVar6);
      sqlite3Stat = sqlite3Stat - iVar3;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar6);
  }
LAB_0104b520:
  closeUnixFile(param_1);
  return 0;
}

