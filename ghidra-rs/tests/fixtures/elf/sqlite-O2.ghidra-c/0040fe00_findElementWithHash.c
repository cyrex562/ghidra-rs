
undefined8 * findElementWithHash(uint *param_1,byte *param_2,undefined4 *param_3)

{
  byte bVar1;
  uint uVar2;
  byte *pbVar3;
  long lVar4;
  undefined4 uVar5;
  ulong uVar6;
  uint *puVar7;
  undefined8 *puVar8;
  
  if (*(long *)(param_1 + 4) == 0) {
    puVar8 = *(undefined8 **)(param_1 + 2);
    uVar2 = param_1[1];
    uVar5 = 0;
  }
  else {
    bVar1 = *param_2;
    if (bVar1 == 0) {
      uVar2 = 0;
    }
    else {
      uVar2 = 0;
      pbVar3 = param_2;
      do {
        pbVar3 = pbVar3 + 1;
        uVar6 = (ulong)bVar1;
        bVar1 = *pbVar3;
        uVar2 = (uVar2 + (byte)sqlite3UpperToLower[uVar6]) * -0x61c8864f;
      } while (bVar1 != 0);
    }
    uVar5 = (undefined4)((ulong)uVar2 % (ulong)*param_1);
    puVar7 = (uint *)(*(long *)(param_1 + 4) + ((ulong)uVar2 % (ulong)*param_1) * 0x10);
    puVar8 = *(undefined8 **)(puVar7 + 2);
    uVar2 = *puVar7;
  }
  if (param_3 != (undefined4 *)0x0) {
    *param_3 = uVar5;
  }
  if (uVar2 == 0) {
    return (undefined8 *)nullElement_77;
  }
LAB_0040fe90:
  uVar2 = uVar2 - 1;
  lVar4 = 0;
  do {
    bVar1 = *(byte *)(puVar8[3] + lVar4);
    if (bVar1 == param_2[lVar4]) {
      if (bVar1 == 0) {
        return puVar8;
      }
    }
    else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[param_2[lVar4]]) break;
    lVar4 = lVar4 + 1;
  } while( true );
  puVar8 = (undefined8 *)*puVar8;
  if (uVar2 == 0) {
    return (undefined8 *)nullElement_77;
  }
  goto LAB_0040fe90;
}

