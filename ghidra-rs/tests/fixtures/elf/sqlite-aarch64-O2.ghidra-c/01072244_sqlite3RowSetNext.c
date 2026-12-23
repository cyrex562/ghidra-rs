
undefined8 sqlite3RowSetNext(long param_1,undefined8 *param_2)

{
  long lVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  ushort uVar4;
  
  uVar4 = *(ushort *)(param_1 + 0x32);
  if ((uVar4 >> 1 & 1) == 0) {
    if ((uVar4 & 1) == 0) {
      uVar2 = rowSetEntrySort(*(undefined8 *)(param_1 + 0x10));
      uVar4 = *(ushort *)(param_1 + 0x32);
      *(undefined8 *)(param_1 + 0x10) = uVar2;
    }
    *(ushort *)(param_1 + 0x32) = uVar4 | 3;
  }
  puVar3 = *(undefined8 **)(param_1 + 0x10);
  if (puVar3 == (undefined8 *)0x0) {
    uVar2 = 0;
  }
  else {
    lVar1 = puVar3[1];
    *param_2 = *puVar3;
    *(long *)(param_1 + 0x10) = lVar1;
    if (lVar1 == 0) {
      sqlite3RowSetClear();
    }
    uVar2 = 1;
  }
  return uVar2;
}

