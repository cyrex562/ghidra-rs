
undefined8 sqlite3_column_text16(long *param_1,uint param_2)

{
  ushort uVar1;
  undefined4 uVar2;
  undefined8 uVar3;
  long lVar4;
  
  if (param_1 == (long *)0x0) {
    return 0;
  }
  if ((param_1[0x15] == 0) || (*(ushort *)(param_1 + 0x19) <= param_2)) {
    lVar4 = *param_1;
    *(undefined4 *)(lVar4 + 0x50) = 0x19;
    sqlite3ErrorFinish(lVar4,0x19);
LAB_00446c60:
    uVar3 = 0;
  }
  else {
    lVar4 = param_1[0x15] + (long)(int)param_2 * 0x38;
    uVar1 = *(ushort *)(lVar4 + 8);
    if ((~uVar1 & 0x202) == 0) {
      if (*(char *)(lVar4 + 10) == '\x02') {
        uVar3 = *(undefined8 *)(lVar4 + 0x10);
        goto LAB_00446c92;
      }
      uVar3 = 0;
      if ((uVar1 & 1) != 0) goto LAB_00446c92;
    }
    else if ((uVar1 & 1) != 0) goto LAB_00446c60;
    uVar3 = valueToText(lVar4,2);
  }
LAB_00446c92:
  if ((*(char *)(*param_1 + 99) == '\0') && ((int)param_1[7] == 0)) {
    *(undefined4 *)(param_1 + 7) = 0;
    return uVar3;
  }
  uVar2 = apiHandleError();
  *(undefined4 *)(param_1 + 7) = uVar2;
  return uVar3;
}

