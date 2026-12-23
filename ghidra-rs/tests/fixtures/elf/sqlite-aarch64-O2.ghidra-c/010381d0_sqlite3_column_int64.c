
undefined8 sqlite3_column_int64(long *param_1,uint param_2)

{
  ushort uVar1;
  undefined4 uVar2;
  undefined8 *puVar3;
  long lVar4;
  undefined8 uVar5;
  
  if (param_1 != (long *)0x0) {
    if ((param_1[0x15] != 0) && (param_2 < *(ushort *)(param_1 + 0x19))) {
      puVar3 = (undefined8 *)(param_1[0x15] + (ulong)param_2 * 0x38);
      goto LAB_01038220;
    }
    lVar4 = *param_1;
    *(undefined4 *)(lVar4 + 0x50) = 0x19;
    sqlite3ErrorFinish(lVar4,0x19);
  }
  puVar3 = &columnNullValue_nullMem;
LAB_01038220:
  uVar1 = *(ushort *)(puVar3 + 1);
  if ((uVar1 & 0x24) == 0) {
    if ((uVar1 >> 3 & 1) == 0) {
      if (((uVar1 & 0x12) == 0) || (puVar3[2] == 0)) {
        uVar5 = 0;
      }
      else {
        uVar5 = memIntValue();
      }
    }
    else {
      uVar5 = doubleToInt64(*puVar3);
    }
  }
  else {
    uVar5 = *puVar3;
  }
  if (param_1 != (long *)0x0) {
    if (((int)param_1[7] == 0) && (*(char *)(*param_1 + 99) == '\0')) {
      uVar2 = 0;
    }
    else {
      uVar2 = apiHandleError(*param_1);
    }
    *(undefined4 *)(param_1 + 7) = uVar2;
  }
  return uVar5;
}

