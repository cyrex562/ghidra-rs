
void btreeParseCellPtr(long param_1,byte *param_2,ulong *param_3)

{
  byte bVar1;
  ushort uVar2;
  byte *pbVar3;
  byte *pbVar4;
  byte *pbVar5;
  uint uVar6;
  ulong uVar7;
  
  bVar1 = *param_2;
  uVar6 = (uint)bVar1;
  pbVar5 = param_2;
  if ((char)bVar1 < '\0') {
    uVar6 = bVar1 & 0x7f;
    do {
      pbVar4 = pbVar5 + 1;
      pbVar5 = pbVar5 + 1;
      uVar6 = uVar6 << 7 | *pbVar4 & 0x7f;
      if (-1 < (char)*pbVar4) break;
    } while (pbVar5 < param_2 + 8);
  }
  bVar1 = pbVar5[1];
  uVar7 = (ulong)bVar1;
  pbVar4 = pbVar5 + 1;
  if ((char)bVar1 < '\0') {
    uVar7 = (ulong)(bVar1 & 0x7f);
    do {
      pbVar3 = pbVar4;
      pbVar4 = pbVar3 + 1;
      uVar7 = uVar7 << 7 | (ulong)(pbVar3[1] & 0x7f);
      if (-1 < (char)pbVar3[1]) goto LAB_0040b2f3;
    } while (pbVar5 + 8 != pbVar4);
    uVar7 = uVar7 << 8 | (ulong)pbVar3[2];
    pbVar4 = pbVar3 + 2;
  }
LAB_0040b2f3:
  uVar2 = *(ushort *)(param_1 + 0xe);
  *param_3 = uVar7;
  *(uint *)(param_3 + 2) = uVar6;
  param_3[1] = (ulong)(pbVar4 + 1);
  if (uVar2 < uVar6) {
    btreeParseCellAdjustSizeForOverflow_isra_0
              ((uint)uVar2,*(undefined2 *)(param_1 + 0x10),*(undefined8 *)(param_1 + 0x48),param_2,
               param_3);
    return;
  }
  *(short *)((long)param_3 + 0x14) = (short)uVar6;
  uVar2 = ((short)(pbVar4 + 1) - (short)param_2) + (short)uVar6;
  if (uVar2 < 4) {
    uVar2 = 4;
  }
  *(ushort *)((long)param_3 + 0x16) = uVar2;
  return;
}

