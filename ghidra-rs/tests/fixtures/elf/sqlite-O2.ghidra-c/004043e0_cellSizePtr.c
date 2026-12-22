
uint cellSizePtr(long param_1,long param_2)

{
  byte bVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  byte *pbVar6;
  byte *pbVar5;
  uint uVar7;
  byte *pbVar8;
  
  pbVar8 = (byte *)((ulong)*(byte *)(param_1 + 10) + param_2);
  bVar1 = *pbVar8;
  uVar3 = (uint)bVar1;
  if ((char)bVar1 < '\0') {
    pbVar5 = pbVar8 + 8;
    uVar3 = bVar1 & 0x7f;
    do {
      pbVar6 = pbVar8 + 1;
      pbVar8 = pbVar8 + 1;
      uVar3 = uVar3 << 7 | *pbVar6 & 0x7f;
      if (-1 < (char)*pbVar6) break;
    } while (pbVar8 < pbVar5);
  }
  pbVar5 = pbVar8 + 1;
  if (*(char *)(param_1 + 1) != '\0') {
    pbVar6 = pbVar5;
    do {
      pbVar5 = pbVar6 + 1;
      if (-1 < (char)*pbVar6) break;
      pbVar6 = pbVar5;
    } while (pbVar5 < pbVar8 + 10);
  }
  uVar4 = (int)pbVar5 - (int)param_2;
  if (*(ushort *)(param_1 + 0xe) < uVar3) {
    uVar2 = *(ushort *)(param_1 + 0x10);
    uVar7 = (uVar3 - uVar2) % (*(int *)(*(long *)(param_1 + 0x48) + 0x38) - 4U) + (uint)uVar2;
    uVar3 = (uint)uVar2;
    if (uVar7 <= *(ushort *)(param_1 + 0xe)) {
      uVar3 = uVar7;
    }
    return uVar3 + 4 + (uVar4 & 0xffff);
  }
  uVar3 = uVar3 + uVar4;
  if (uVar3 < 4) {
    uVar3 = 4;
  }
  return uVar3;
}

