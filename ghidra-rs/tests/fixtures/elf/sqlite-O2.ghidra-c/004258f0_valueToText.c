
undefined8 valueToText(long param_1,byte param_2)

{
  ushort uVar1;
  int iVar2;
  
  uVar1 = *(ushort *)(param_1 + 8);
  if ((uVar1 & 0x12) == 0) {
    sqlite3VdbeMemStringify(param_1,param_2,0);
  }
  else {
    if ((uVar1 & 0x4000) != 0) {
      iVar2 = sqlite3VdbeMemExpandBlob();
      if (iVar2 != 0) {
        return 0;
      }
      uVar1 = *(ushort *)(param_1 + 8);
    }
    *(ushort *)(param_1 + 8) = uVar1 | 2;
    if (*(byte *)(param_1 + 10) != (param_2 & 0xf7)) {
      sqlite3VdbeMemTranslate(param_1,param_2 & 0xf7);
    }
    if ((((param_2 & 8) != 0) && ((*(byte *)(param_1 + 0x10) & 1) != 0)) &&
       (iVar2 = sqlite3VdbeMemMakeWriteable(param_1), iVar2 != 0)) {
      return 0;
    }
    if ((*(ushort *)(param_1 + 8) & 0x202) == 2) {
      vdbeMemAddTerminator(param_1);
    }
  }
  if (*(byte *)(param_1 + 10) == (param_2 & 0xf7)) {
    return *(undefined8 *)(param_1 + 0x10);
  }
  return 0;
}

