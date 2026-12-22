
undefined8 sqlite3VdbeMemMakeWriteable(long param_1)

{
  ushort uVar1;
  int iVar2;
  
  uVar1 = *(ushort *)(param_1 + 8);
  if ((uVar1 & 0x12) == 0) {
    *(ushort *)(param_1 + 8) = uVar1 & 0xefff;
    return 0;
  }
  if ((((uVar1 & 0x4000) == 0) || (iVar2 = sqlite3VdbeMemExpandBlob(), iVar2 == 0)) &&
     (((*(int *)(param_1 + 0x20) != 0 && (*(long *)(param_1 + 0x10) == *(long *)(param_1 + 0x18)))
      || (iVar2 = vdbeMemAddTerminator(), iVar2 == 0)))) {
    *(ushort *)(param_1 + 8) = *(ushort *)(param_1 + 8) & 0xefff;
    return 0;
  }
  return 7;
}

