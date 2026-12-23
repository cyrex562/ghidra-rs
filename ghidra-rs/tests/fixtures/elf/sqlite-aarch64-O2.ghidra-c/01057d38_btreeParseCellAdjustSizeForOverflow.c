
void btreeParseCellAdjustSizeForOverflow(long param_1,short param_2,long param_3)

{
  ushort uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar1 = *(ushort *)(param_1 + 0x10);
  uVar3 = *(int *)(param_3 + 0x10) - (uint)uVar1;
  uVar2 = *(int *)(*(long *)(param_1 + 0x48) + 0x38) - 4;
  uVar4 = 0;
  if (uVar2 != 0) {
    uVar4 = uVar3 / uVar2;
  }
  uVar2 = (uVar3 - uVar4 * uVar2) + (uint)uVar1;
  uVar3 = (uint)uVar1;
  if ((int)uVar2 <= (int)(uint)*(ushort *)(param_1 + 0xe)) {
    uVar3 = uVar2;
  }
  *(short *)(param_3 + 0x14) = (short)uVar3;
  *(short *)(param_3 + 0x16) = (((short)*(undefined4 *)(param_3 + 8) + (short)uVar3) - param_2) + 4;
  return;
}

