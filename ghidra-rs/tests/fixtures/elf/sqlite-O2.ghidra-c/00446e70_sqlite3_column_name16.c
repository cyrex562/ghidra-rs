
undefined8 sqlite3_column_name16(long *param_1,uint param_2)

{
  int *piVar1;
  char cVar2;
  long lVar3;
  long lVar4;
  undefined8 uVar5;
  undefined2 uVar6;
  
  if (*(ushort *)(param_1 + 0x19) <= param_2) {
    return 0;
  }
  lVar3 = *param_1;
  lVar4 = (long)(int)param_2 * 0x38 + param_1[0x14];
  uVar5 = 0;
  if (lVar4 != 0) {
    if (((~*(ushort *)(lVar4 + 8) & 0x202) == 0) && (*(char *)(lVar4 + 10) == '\x02')) {
      uVar5 = *(undefined8 *)(lVar4 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar4 + 8) & 1) != 0) {
        uVar5 = 0;
        cVar2 = *(char *)(lVar3 + 99);
        goto joined_r0x00446ee6;
      }
      uVar5 = valueToText(lVar4,2);
    }
  }
  cVar2 = *(char *)(lVar3 + 99);
joined_r0x00446ee6:
  if (cVar2 == '\0') {
    return uVar5;
  }
  if (*(int *)(lVar3 + 0xdc) == 0) {
    *(undefined1 *)(lVar3 + 99) = 0;
    uVar6 = 0;
    *(undefined4 *)(lVar3 + 400) = 0;
    piVar1 = (int *)(lVar3 + 0x198);
    *piVar1 = *piVar1 + -1;
    if (*piVar1 == 0) {
      uVar6 = *(undefined2 *)(lVar3 + 0x19e);
    }
    *(undefined2 *)(lVar3 + 0x19c) = uVar6;
  }
  return 0;
}

