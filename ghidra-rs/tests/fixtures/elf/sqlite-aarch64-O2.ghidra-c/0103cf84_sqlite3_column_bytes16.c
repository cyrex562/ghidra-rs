
ulong sqlite3_column_bytes16(long *param_1,uint param_2)

{
  uint uVar1;
  ushort uVar2;
  undefined4 uVar3;
  long lVar4;
  ulong uVar5;
  int *piVar6;
  
  if (param_1 != (long *)0x0) {
    if ((param_1[0x15] != 0) && (param_2 < *(ushort *)(param_1 + 0x19))) {
      piVar6 = (int *)(param_1[0x15] + (ulong)param_2 * 0x38);
      uVar2 = *(ushort *)(piVar6 + 2);
      goto joined_r0x0103cfe0;
    }
    lVar4 = *param_1;
    *(undefined4 *)(lVar4 + 0x50) = 0x19;
    sqlite3ErrorFinish(lVar4,0x19);
  }
  piVar6 = (int *)&columnNullValue_nullMem;
  uVar2 = DAT_010085c8;
joined_r0x0103cfe0:
  if (((uVar2 >> 1 & 1) == 0) || (*(char *)((long)piVar6 + 10) != '\x02')) {
    if ((uVar2 >> 4 & 1) == 0) {
      if ((uVar2 & 1) == 0) {
        uVar5 = valueBytes(piVar6,2);
      }
      else {
        uVar5 = 0;
      }
    }
    else {
      uVar1 = piVar6[3];
      if ((uVar2 >> 0xe & 1) != 0) {
        uVar1 = *piVar6 + uVar1;
      }
      uVar5 = (ulong)uVar1;
    }
  }
  else {
    uVar5 = (ulong)(uint)piVar6[3];
  }
  if (param_1 != (long *)0x0) {
    if (((int)param_1[7] == 0) && (*(char *)(*param_1 + 99) == '\0')) {
      uVar3 = 0;
    }
    else {
      uVar5 = uVar5 & 0xffffffff;
      uVar3 = apiHandleError(*param_1);
    }
    *(undefined4 *)(param_1 + 7) = uVar3;
  }
  return uVar5;
}

