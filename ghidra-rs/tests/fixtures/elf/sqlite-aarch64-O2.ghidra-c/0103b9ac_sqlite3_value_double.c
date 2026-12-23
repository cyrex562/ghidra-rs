
undefined1  [16] sqlite3_value_double(ulong *param_1)

{
  ushort uVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  
  uVar1 = (ushort)param_1[1];
  if ((uVar1 >> 3 & 1) != 0) {
    auVar3._0_8_ = *param_1;
    auVar3._8_8_ = 0;
    return auVar3;
  }
  if ((uVar1 & 0x24) != 0) {
    auVar2._0_8_ = (double)(long)*param_1;
    auVar2._8_8_ = 0;
    return auVar2;
  }
  if ((uVar1 & 0x12) == 0) {
    return ZEXT816(0);
  }
  auVar3 = memRealValue();
  return auVar3;
}

