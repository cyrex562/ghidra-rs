
byte * sqlite3VdbeAddOpList_constprop_0(long param_1,int param_2,byte *param_3)

{
  byte *pbVar1;
  byte *pbVar2;
  byte bVar3;
  byte bVar4;
  int iVar5;
  byte *pbVar6;
  int iVar7;
  
  iVar5 = *(int *)(param_1 + 0x98);
  iVar7 = iVar5 + param_2;
  if (*(int *)(param_1 + 0x9c) < iVar7) {
    iVar5 = growOpArray_isra_0();
    if (iVar5 != 0) {
      return (byte *)0x0;
    }
    iVar5 = *(int *)(param_1 + 0x98);
    iVar7 = param_2 + iVar5;
  }
  pbVar1 = param_3 + (long)param_2 * 4;
  pbVar2 = (byte *)(*(long *)(param_1 + 0x90) + (long)iVar5 * 0x18);
  pbVar6 = pbVar2;
  do {
    bVar3 = *param_3;
    *pbVar6 = bVar3;
    *(int *)(pbVar6 + 4) = (int)(char)param_3[1];
    bVar4 = param_3[2];
    *(int *)(pbVar6 + 8) = (int)(char)bVar4;
    if (((sqlite3OpcodeProperty[bVar3] & 1) != 0) && ('\0' < (char)bVar4)) {
      *(int *)(pbVar6 + 8) = (char)bVar4 + iVar5;
    }
    bVar3 = param_3[3];
    param_3 = param_3 + 4;
    pbVar6[1] = 0;
    pbVar6[0x10] = 0;
    pbVar6[0x11] = 0;
    pbVar6[0x12] = 0;
    pbVar6[0x13] = 0;
    pbVar6[0x14] = 0;
    pbVar6[0x15] = 0;
    pbVar6[0x16] = 0;
    pbVar6[0x17] = 0;
    *(int *)(pbVar6 + 0xc) = (int)(char)bVar3;
    pbVar6[2] = 0;
    pbVar6[3] = 0;
    pbVar6 = pbVar6 + 0x18;
  } while (pbVar1 != param_3);
  *(int *)(param_1 + 0x98) = iVar7;
  return pbVar2;
}

