
void sqlite3VdbeMemIntegerify_isra_0(undefined8 *param_1)

{
  undefined8 uVar1;
  ushort uVar2;
  
  uVar2 = *(ushort *)(param_1 + 1);
  if ((uVar2 & 0x24) != 0) {
    *(ushort *)(param_1 + 1) = uVar2 & 0x3e40 | 4;
    return;
  }
  if ((uVar2 & 8) == 0) {
    uVar1 = 0;
    if (((uVar2 & 0x12) != 0) && (param_1[2] != 0)) {
      uVar1 = memIntValue_isra_0(*(undefined1 *)((long)param_1 + 10),
                                 *(undefined4 *)((long)param_1 + 0xc));
    }
  }
  else {
    uVar1 = doubleToInt64(*param_1);
  }
  *param_1 = uVar1;
  *(ushort *)(param_1 + 1) = uVar2 & 0x3e40 | 4;
  return;
}

