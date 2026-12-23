
undefined8 sqlite3HashFind(uint *param_1,byte *param_2)

{
  uint uVar1;
  byte bVar2;
  uint uVar3;
  undefined1 *puVar4;
  uint uVar5;
  ulong uVar6;
  byte *pbVar7;
  byte *pbVar8;
  
  if (*(long *)(param_1 + 4) == 0) {
    uVar5 = param_1[1];
  }
  else {
    bVar2 = *param_2;
    if (bVar2 == 0) {
      uVar5 = 0;
    }
    else {
      uVar5 = 0;
      pbVar7 = param_2;
      do {
        pbVar7 = pbVar7 + 1;
        uVar6 = (ulong)bVar2;
        bVar2 = *pbVar7;
        uVar5 = (uVar5 + (byte)sqlite3UpperToLower[uVar6]) * -0x61c8864f;
      } while (bVar2 != 0);
    }
    uVar1 = *param_1;
    uVar3 = 0;
    if (uVar1 != 0) {
      uVar3 = uVar5 / uVar1;
    }
    param_1 = (uint *)(*(long *)(param_1 + 4) + (ulong)(uVar5 - uVar3 * uVar1) * 0x10);
    uVar5 = *param_1;
  }
  if (uVar5 == 0) {
    return findElementWithHash_nullElement._16_8_;
  }
  puVar4 = (undefined1 *)(param_1 + 2);
LAB_0107bf30:
  puVar4 = *(undefined1 **)puVar4;
  uVar5 = uVar5 - 1;
  pbVar7 = *(byte **)((long)puVar4 + 0x18);
  pbVar8 = param_2;
  do {
    bVar2 = *pbVar7;
    if (bVar2 == *pbVar8) {
      if (bVar2 == 0) goto LAB_0107bf7c;
    }
    else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar8]) break;
    pbVar7 = pbVar7 + 1;
    pbVar8 = pbVar8 + 1;
  } while( true );
  if (uVar5 == 0) {
    puVar4 = findElementWithHash_nullElement;
LAB_0107bf7c:
    return *(undefined8 *)((long)puVar4 + 0x10);
  }
  goto LAB_0107bf30;
}

