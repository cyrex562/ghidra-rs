
undefined8 sqlite3VdbeMemCopy(undefined8 *param_1,undefined8 *param_2)

{
  ushort uVar1;
  undefined8 uVar2;
  ushort uVar3;
  
  if ((*(byte *)((long)param_1 + 9) & 0x24) != 0) {
    vdbeMemClearExternAndSetNull();
  }
  uVar2 = param_2[1];
  *param_1 = *param_2;
  param_1[1] = uVar2;
  param_1[2] = param_2[2];
  uVar1 = *(ushort *)(param_1 + 1);
  uVar3 = uVar1 & 0xfbff;
  *(ushort *)(param_1 + 1) = uVar3;
  if (((uVar1 & 0x12) == 0) || ((*(byte *)((long)param_2 + 9) & 8) != 0)) {
    return 0;
  }
  *(ushort *)(param_1 + 1) = uVar3 | 0x1000;
  uVar2 = sqlite3VdbeMemMakeWriteable();
  return uVar2;
}

