
undefined8 sqlite3_column_decltype16(long *param_1,uint param_2)

{
  int *piVar1;
  long lVar2;
  undefined8 uVar3;
  undefined2 uVar4;
  long lVar5;
  
  if (*(ushort *)(param_1 + 0x19) <= param_2) {
    return 0;
  }
  lVar2 = *param_1;
  lVar5 = (long)(int)(*(ushort *)(param_1 + 0x19) + param_2) * 0x38 + param_1[0x14];
  if (((~*(ushort *)(lVar5 + 8) & 0x202) == 0) && (*(char *)(lVar5 + 10) == '\x02')) {
    uVar3 = *(undefined8 *)(lVar5 + 0x10);
  }
  else {
    uVar3 = 0;
    if ((*(ushort *)(lVar5 + 8) & 1) == 0) {
      uVar3 = valueToText(lVar5,2);
    }
  }
  if (*(char *)(lVar2 + 99) == '\0') {
    return uVar3;
  }
  if (*(int *)(lVar2 + 0xdc) == 0) {
    *(undefined1 *)(lVar2 + 99) = 0;
    uVar4 = 0;
    *(undefined4 *)(lVar2 + 400) = 0;
    piVar1 = (int *)(lVar2 + 0x198);
    *piVar1 = *piVar1 + -1;
    if (*piVar1 == 0) {
      uVar4 = *(undefined2 *)(lVar2 + 0x19e);
    }
    *(undefined2 *)(lVar2 + 0x19c) = uVar4;
  }
  return 0;
}

