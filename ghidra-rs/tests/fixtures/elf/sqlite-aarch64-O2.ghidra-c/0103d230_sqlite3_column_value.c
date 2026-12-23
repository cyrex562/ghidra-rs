
undefined8 * sqlite3_column_value(long *param_1,uint param_2)

{
  ushort uVar1;
  undefined4 uVar2;
  undefined8 *puVar3;
  long lVar4;
  
  if (param_1 != (long *)0x0) {
    if ((param_1[0x15] != 0) && (param_2 < *(ushort *)(param_1 + 0x19))) {
      puVar3 = (undefined8 *)(param_1[0x15] + (ulong)param_2 * 0x38);
      uVar1 = *(ushort *)(puVar3 + 1);
      goto joined_r0x0103d28c;
    }
    lVar4 = *param_1;
    *(undefined4 *)(lVar4 + 0x50) = 0x19;
    sqlite3ErrorFinish(lVar4,0x19);
  }
  puVar3 = &columnNullValue_nullMem;
  uVar1 = DAT_010085c8;
joined_r0x0103d28c:
  if ((uVar1 >> 0xb & 1) != 0) {
    *(ushort *)(puVar3 + 1) = uVar1 & 0xe7ff | 0x1000;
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
  return puVar3;
}

