
undefined8 sqlite3VdbeMemSetRowSet(long param_1)

{
  long lVar1;
  int iVar2;
  undefined8 *puVar3;
  undefined2 uVar4;
  
  lVar1 = *(long *)(param_1 + 0x28);
  if (((*(byte *)(param_1 + 9) & 0x24) != 0) || (*(int *)(param_1 + 0x20) != 0)) {
    vdbeMemClear(param_1);
  }
  puVar3 = (undefined8 *)sqlite3DbMallocRawNN(lVar1,0x38);
  if (puVar3 == (undefined8 *)0x0) {
    return 7;
  }
  if ((lVar1 != 0) && (puVar3 < *(undefined8 **)(lVar1 + 0x1e8))) {
    uVar4 = 3;
    if (*(undefined8 **)(lVar1 + 0x1d8) <= puVar3) goto LAB_00411104;
    if (*(undefined8 **)(lVar1 + 0x1e0) <= puVar3) {
      uVar4 = (undefined2)(((ulong)*(ushort *)(lVar1 + 0x19e) - 0x38) / 0x18);
      goto LAB_00411104;
    }
  }
  iVar2 = (*DAT_004d9198)(puVar3);
  uVar4 = (undefined2)(((long)iVar2 - 0x38U) / 0x18);
LAB_00411104:
  *(undefined2 *)(puVar3 + 6) = uVar4;
  puVar3[4] = puVar3 + 7;
  *(undefined2 *)((long)puVar3 + 0x32) = 1;
  *puVar3 = 0;
  puVar3[1] = lVar1;
  puVar3[2] = 0;
  puVar3[3] = 0;
  puVar3[5] = 0;
  *(undefined4 *)((long)puVar3 + 0x34) = 0;
  *(undefined8 **)(param_1 + 0x10) = puVar3;
  *(undefined2 *)(param_1 + 8) = 0x410;
  *(code **)(param_1 + 0x30) = sqlite3RowSetDelete;
  return 0;
}

