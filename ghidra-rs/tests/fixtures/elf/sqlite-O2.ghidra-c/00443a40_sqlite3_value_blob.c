
undefined8 sqlite3_value_blob(long param_1)

{
  ushort uVar1;
  int iVar2;
  undefined8 uVar3;
  
  uVar1 = *(ushort *)(param_1 + 8);
  if ((uVar1 & 0x12) == 0) {
    if ((uVar1 & 1) == 0) {
      uVar3 = valueToText(param_1,1);
      return uVar3;
    }
  }
  else {
    if ((uVar1 & 0x4000) != 0) {
      iVar2 = sqlite3VdbeMemExpandBlob();
      if ((iVar2 == 0) &&
         (*(ushort *)(param_1 + 8) = *(ushort *)(param_1 + 8) | 0x10, *(int *)(param_1 + 0xc) != 0))
      {
        return *(undefined8 *)(param_1 + 0x10);
      }
      return 0;
    }
    *(ushort *)(param_1 + 8) = uVar1 | 0x10;
    if (*(int *)(param_1 + 0xc) != 0) {
      return *(undefined8 *)(param_1 + 0x10);
    }
  }
  return 0;
}

