
long contextMalloc(long *param_1,long param_2)

{
  int iVar1;
  ushort uVar2;
  long lVar3;
  long lVar4;
  
  lVar4 = *param_1;
  lVar3 = *(long *)(lVar4 + 0x28);
  if (*(int *)(lVar3 + 0x88) < param_2) {
    uVar2 = *(ushort *)(lVar4 + 8);
    *(undefined4 *)((long)param_1 + 0x24) = 0x12;
    iVar1 = *(int *)(lVar3 + 0x88);
    if (((uVar2 & 0x2400) != 0) || (*(int *)(lVar4 + 0x20) != 0)) {
      vdbeMemClear(lVar4);
    }
    *(char **)(lVar4 + 0x10) = "string or blob too big";
    *(undefined4 *)(lVar4 + 0xc) = 0x16;
    *(undefined2 *)(lVar4 + 8) = 0xa02;
    *(undefined8 *)(lVar4 + 0x30) = 0;
    *(undefined1 *)(lVar4 + 10) = 1;
    if (((iVar1 < 0x16) && (*(long *)(lVar4 + 0x28) != 0)) &&
       (lVar3 = *(long *)(*(long *)(lVar4 + 0x28) + 0x158), lVar3 != 0)) {
      *(undefined4 *)(lVar3 + 0x18) = 0x12;
      *(int *)(lVar3 + 0x30) = *(int *)(lVar3 + 0x30) + 1;
      return 0;
    }
  }
  else {
    lVar3 = sqlite3Malloc(param_2);
    if (lVar3 != 0) {
      return lVar3;
    }
    lVar3 = *param_1;
    if ((*(ushort *)(lVar3 + 8) & 0x2400) == 0) {
      *(undefined2 *)(lVar3 + 8) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull();
      lVar3 = *param_1;
    }
    lVar3 = *(long *)(lVar3 + 0x28);
    *(undefined4 *)((long)param_1 + 0x24) = 7;
    if ((*(char *)(lVar3 + 99) == '\0') && (*(char *)(lVar3 + 100) == '\0')) {
      *(undefined1 *)(lVar3 + 99) = 1;
      if (0 < *(int *)(lVar3 + 0xdc)) {
        *(undefined4 *)(lVar3 + 400) = 1;
      }
      *(undefined2 *)(lVar3 + 0x19c) = 0;
      *(int *)(lVar3 + 0x198) = *(int *)(lVar3 + 0x198) + 1;
      if (*(long *)(lVar3 + 0x158) == 0) {
        return 0;
      }
      *(undefined4 *)(*(long *)(lVar3 + 0x158) + 0x18) = 7;
      return 0;
    }
  }
  return 0;
}

