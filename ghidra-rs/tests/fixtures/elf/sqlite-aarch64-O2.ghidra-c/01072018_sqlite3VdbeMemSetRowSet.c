
undefined8 sqlite3VdbeMemSetRowSet(long param_1)

{
  uint uVar1;
  undefined8 *puVar2;
  long lVar3;
  
  lVar3 = *(long *)(param_1 + 0x28);
  if (((*(ushort *)(param_1 + 8) & 0x2400) != 0) || (*(int *)(param_1 + 0x20) != 0)) {
    vdbeMemClear(param_1);
  }
  puVar2 = (undefined8 *)sqlite3DbMallocRawNN(lVar3,0x38);
  if (puVar2 == (undefined8 *)0x0) {
    return 7;
  }
  if ((lVar3 != 0) && (puVar2 < *(undefined8 **)(lVar3 + 0x1e8))) {
    if (*(undefined8 **)(lVar3 + 0x1d8) <= puVar2) {
      uVar1 = 0x80;
      goto LAB_010720a0;
    }
    if (*(undefined8 **)(lVar3 + 0x1e0) <= puVar2) {
      uVar1 = (uint)*(ushort *)(lVar3 + 0x19e);
      goto LAB_010720a0;
    }
  }
  uVar1 = (*DAT_01118580)(puVar2);
LAB_010720a0:
  *puVar2 = 0;
  puVar2[1] = lVar3;
  puVar2[2] = 0;
  puVar2[3] = 0;
  *(undefined4 *)((long)puVar2 + 0x34) = 0;
  puVar2[4] = puVar2 + 7;
  puVar2[5] = 0;
  *(undefined2 *)((long)puVar2 + 0x32) = 1;
  *(undefined2 *)(param_1 + 8) = 0x410;
  *(undefined8 **)(param_1 + 0x10) = puVar2;
  *(short *)(puVar2 + 6) = (short)(((long)(int)uVar1 - 0x38U) / 0x18);
  *(code **)(param_1 + 0x30) = sqlite3RowSetDelete;
  return 0;
}

