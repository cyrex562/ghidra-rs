
undefined8 sqlite3_column_text16(long *param_1,uint param_2)

{
  undefined4 uVar1;
  undefined8 *puVar2;
  long lVar3;
  undefined8 uVar4;
  
  if (param_1 != (long *)0x0) {
    if ((param_1[0x15] != 0) && (param_2 < *(ushort *)(param_1 + 0x19))) {
      puVar2 = (undefined8 *)(param_1[0x15] + (ulong)param_2 * 0x38);
      goto LAB_0103d330;
    }
    lVar3 = *param_1;
    *(undefined4 *)(lVar3 + 0x50) = 0x19;
    sqlite3ErrorFinish(lVar3,0x19);
  }
  puVar2 = &columnNullValue_nullMem;
LAB_0103d330:
  if ((((*(ushort *)(puVar2 + 1) ^ 0xffff) & 0x202) == 0) &&
     (*(char *)((long)puVar2 + 10) == '\x02')) {
    uVar4 = puVar2[2];
  }
  else if ((*(ushort *)(puVar2 + 1) & 1) == 0) {
    uVar4 = valueToText(puVar2,2);
  }
  else {
    uVar4 = 0;
  }
  if (param_1 != (long *)0x0) {
    if (((int)param_1[7] == 0) && (*(char *)(*param_1 + 99) == '\0')) {
      uVar1 = 0;
    }
    else {
      uVar1 = apiHandleError(*param_1);
    }
    *(undefined4 *)(param_1 + 7) = uVar1;
  }
  return uVar4;
}

