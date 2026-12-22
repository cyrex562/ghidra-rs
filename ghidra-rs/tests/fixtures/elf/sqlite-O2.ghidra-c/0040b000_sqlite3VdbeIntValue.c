
undefined8 sqlite3VdbeIntValue(undefined8 *param_1)

{
  ushort uVar1;
  undefined8 uVar2;
  
  uVar1 = *(ushort *)(param_1 + 1);
  if ((uVar1 & 0x24) != 0) {
    return *param_1;
  }
  if ((uVar1 & 8) != 0) {
    uVar2 = doubleToInt64(*param_1);
    return uVar2;
  }
  if (((uVar1 & 0x12) == 0) || (param_1[2] == 0)) {
    return 0;
  }
  uVar2 = memIntValue_isra_0(*(undefined1 *)((long)param_1 + 10),
                             *(undefined4 *)((long)param_1 + 0xc));
  return uVar2;
}

