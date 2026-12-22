
void btreeParseCellPtrIndex(long param_1,long param_2,ulong *param_3)

{
  byte *pbVar1;
  byte *pbVar2;
  byte bVar3;
  ushort uVar4;
  byte *pbVar5;
  uint uVar6;
  
  pbVar5 = (byte *)((ulong)*(byte *)(param_1 + 10) + param_2);
  bVar3 = *pbVar5;
  uVar6 = (uint)bVar3;
  if ((char)bVar3 < '\0') {
    pbVar1 = pbVar5 + 8;
    uVar6 = bVar3 & 0x7f;
    do {
      pbVar2 = pbVar5 + 1;
      pbVar5 = pbVar5 + 1;
      uVar6 = uVar6 << 7 | *pbVar2 & 0x7f;
      if (pbVar1 <= pbVar5) break;
    } while ((char)*pbVar2 < '\0');
  }
  *(uint *)(param_3 + 2) = uVar6;
  *param_3 = (ulong)uVar6;
  uVar4 = *(ushort *)(param_1 + 0xe);
  param_3[1] = (ulong)(pbVar5 + 1);
  if (uVar4 < uVar6) {
    btreeParseCellAdjustSizeForOverflow_isra_0
              ((uint)uVar4,*(undefined2 *)(param_1 + 0x10),*(undefined8 *)(param_1 + 0x48),param_2,
               param_3);
    return;
  }
  *(short *)((long)param_3 + 0x14) = (short)uVar6;
  uVar4 = ((short)(pbVar5 + 1) - (short)param_2) + (short)uVar6;
  if (uVar4 < 4) {
    uVar4 = 4;
  }
  *(ushort *)((long)param_3 + 0x16) = uVar4;
  return;
}

