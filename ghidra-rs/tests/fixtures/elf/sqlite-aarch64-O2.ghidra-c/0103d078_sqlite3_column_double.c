
undefined1  [16] sqlite3_column_double(long *param_1,uint param_2)

{
  ushort uVar1;
  undefined4 uVar2;
  ulong *puVar3;
  long lVar4;
  undefined8 uVar5;
  undefined1 auVar6 [16];
  undefined8 uVar7;
  
  if (param_1 != (long *)0x0) {
    if ((param_1[0x15] != 0) && (param_2 < *(ushort *)(param_1 + 0x19))) {
      puVar3 = (ulong *)(param_1[0x15] + (ulong)param_2 * 0x38);
      uVar1 = (ushort)puVar3[1];
      goto joined_r0x0103d0e0;
    }
    lVar4 = *param_1;
    *(undefined4 *)(lVar4 + 0x50) = 0x19;
    sqlite3ErrorFinish(lVar4,0x19);
  }
  puVar3 = &columnNullValue_nullMem;
  uVar1 = DAT_010085c8;
joined_r0x0103d0e0:
  if ((uVar1 >> 3 & 1) == 0) {
    if ((uVar1 & 0x24) == 0) {
      if ((uVar1 & 0x12) == 0) {
        auVar6 = ZEXT816(0);
      }
      else {
        auVar6 = memRealValue();
      }
    }
    else {
      auVar6._8_8_ = 0;
      auVar6._0_8_ = (double)(long)*puVar3;
    }
  }
  else {
    auVar6._8_8_ = 0;
    auVar6._0_8_ = *puVar3;
  }
  if (param_1 != (long *)0x0) {
    uVar7 = auVar6._8_8_;
    uVar5 = auVar6._0_8_;
    if (((int)param_1[7] == 0) && (*(char *)(*param_1 + 99) == '\0')) {
      uVar2 = 0;
    }
    else {
      uVar2 = apiHandleError(uVar5);
      uVar7 = 0;
    }
    auVar6._8_8_ = uVar7;
    auVar6._0_8_ = uVar5;
    *(undefined4 *)(param_1 + 7) = uVar2;
  }
  return auVar6;
}

