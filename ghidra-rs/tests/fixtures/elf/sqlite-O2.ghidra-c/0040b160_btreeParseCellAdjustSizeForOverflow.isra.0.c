
ulong btreeParseCellAdjustSizeForOverflow_isra_0
                (ushort param_1,uint param_2,long param_3,short param_4,long param_5)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar1 = *(int *)(param_5 + 0x10) - (param_2 & 0xffff);
  uVar2 = *(int *)(param_3 + 0x38) - 4;
  uVar3 = uVar1 % uVar2 + (param_2 & 0xffff);
  if ((int)uVar3 <= (int)(uint)param_1) {
    param_2 = uVar3;
  }
  *(short *)(param_5 + 0x14) = (short)param_2;
  *(short *)(param_5 + 0x16) =
       (((short)param_2 + (short)*(undefined8 *)(param_5 + 8)) - param_4) + 4;
  return (ulong)uVar1 / (ulong)uVar2;
}

