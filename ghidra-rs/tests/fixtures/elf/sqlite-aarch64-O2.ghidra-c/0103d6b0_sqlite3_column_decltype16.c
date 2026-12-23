
undefined8 sqlite3_column_decltype16(long *param_1,uint param_2)

{
  char cVar1;
  int iVar2;
  long lVar3;
  undefined8 uVar4;
  undefined2 uVar5;
  long lVar6;
  
  if (*(ushort *)(param_1 + 0x19) <= param_2) {
    return 0;
  }
  lVar6 = *param_1;
  if (param_1[0x14] != 0) {
    lVar3 = param_1[0x14] + (ulong)(param_2 + *(ushort *)(param_1 + 0x19)) * 0x38;
    if ((((*(ushort *)(lVar3 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar3 + 10) == '\x02')) {
      uVar4 = *(undefined8 *)(lVar3 + 0x10);
      cVar1 = *(char *)(lVar6 + 99);
      goto joined_r0x0103d724;
    }
    if ((*(ushort *)(lVar3 + 8) & 1) == 0) {
      uVar4 = valueToText(lVar3,2);
      cVar1 = *(char *)(lVar6 + 99);
      goto joined_r0x0103d724;
    }
  }
  uVar4 = 0;
  cVar1 = *(char *)(lVar6 + 99);
joined_r0x0103d724:
  if (cVar1 != '\0') {
    if (*(int *)(lVar6 + 0xdc) == 0) {
      *(undefined1 *)(lVar6 + 99) = 0;
      *(undefined4 *)(lVar6 + 400) = 0;
      iVar2 = *(int *)(lVar6 + 0x198) + -1;
      *(int *)(lVar6 + 0x198) = iVar2;
      uVar5 = 0;
      if (iVar2 == 0) {
        uVar5 = *(undefined2 *)(lVar6 + 0x19e);
      }
      uVar4 = 0;
      *(undefined2 *)(lVar6 + 0x19c) = uVar5;
    }
    else {
      uVar4 = 0;
    }
  }
  return uVar4;
}

