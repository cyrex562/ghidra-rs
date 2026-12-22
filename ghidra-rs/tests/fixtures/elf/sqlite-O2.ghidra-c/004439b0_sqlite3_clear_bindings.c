
undefined8 sqlite3_clear_bindings(long param_1)

{
  long lVar1;
  long lVar2;
  int iVar3;
  long lVar4;
  
  if (0 < *(short *)(param_1 + 0x20)) {
    lVar1 = *(long *)(param_1 + 0x88);
    lVar2 = 0;
    iVar3 = 0;
    do {
      lVar4 = lVar1 + lVar2;
      if (((*(byte *)(lVar4 + 9) & 0x24) != 0) || (*(int *)(lVar4 + 0x20) != 0)) {
        vdbeMemClear();
        lVar1 = *(long *)(param_1 + 0x88);
        lVar4 = lVar1 + lVar2;
      }
      iVar3 = iVar3 + 1;
      lVar2 = lVar2 + 0x38;
      *(undefined2 *)(lVar4 + 8) = 1;
    } while (iVar3 < *(short *)(param_1 + 0x20));
  }
  if (*(int *)(param_1 + 0x11c) != 0) {
    *(byte *)(param_1 + 0xce) = *(byte *)(param_1 + 0xce) & 0xfc | 1;
  }
  return 0;
}

