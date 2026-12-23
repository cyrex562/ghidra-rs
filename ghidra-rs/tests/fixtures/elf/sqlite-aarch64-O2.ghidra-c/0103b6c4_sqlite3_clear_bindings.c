
undefined8 sqlite3_clear_bindings(long param_1)

{
  long lVar1;
  short sVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  
  sVar2 = *(short *)(param_1 + 0x20);
  if (0 < sVar2) {
    lVar3 = *(long *)(param_1 + 0x88);
    lVar4 = 0;
    lVar5 = 0;
    do {
      if (((*(ushort *)(lVar3 + lVar4 + 8) & 0x2400) != 0) || (*(int *)(lVar3 + lVar4 + 0x20) != 0))
      {
        vdbeMemClear();
        lVar3 = *(long *)(param_1 + 0x88);
        sVar2 = *(short *)(param_1 + 0x20);
      }
      lVar5 = lVar5 + 1;
      lVar1 = lVar3 + lVar4;
      lVar4 = lVar4 + 0x38;
      *(undefined2 *)(lVar1 + 8) = 1;
    } while (lVar5 < sVar2);
  }
  if (*(int *)(param_1 + 0x11c) != 0) {
    *(ushort *)(param_1 + 0xce) = *(ushort *)(param_1 + 0xce) & 0xfffc | 1;
  }
  return 0;
}

