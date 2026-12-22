
long sqlite3FindIndex(long param_1,undefined8 param_2,byte *param_3)

{
  byte bVar1;
  uint uVar2;
  long lVar3;
  long lVar4;
  byte *pbVar5;
  byte *pbVar6;
  long *plVar7;
  uint uVar8;
  uint uVar9;
  
  uVar2 = *(uint *)(param_1 + 0x28);
  if ((int)uVar2 < 1) {
    return 0;
  }
  lVar3 = *(long *)(param_1 + 0x20);
  uVar8 = 0;
  do {
    uVar9 = uVar8;
    if ((int)uVar8 < 2) goto LAB_00416238;
LAB_004161c9:
    plVar7 = (long *)((long)(int)uVar8 * 0x20 + lVar3);
    if (param_3 != (byte *)0x0) {
LAB_004161d8:
      lVar4 = 0;
      do {
        bVar1 = *(byte *)(*plVar7 + lVar4);
        if (bVar1 == param_3[lVar4]) {
          if (bVar1 == 0) break;
        }
        else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[param_3[lVar4]])
        goto LAB_00416248;
        lVar4 = lVar4 + 1;
      } while( true );
    }
LAB_00416202:
    lVar4 = findElementWithHash(plVar7[3] + 0x20,param_2,0);
    if (*(long *)(lVar4 + 0x10) != 0) {
      return *(long *)(lVar4 + 0x10);
    }
    uVar8 = uVar9 + 1;
    if (uVar8 == uVar2) {
      return 0;
    }
  } while( true );
LAB_00416248:
  if (uVar8 == 0) {
    pbVar5 = &DAT_004b709e;
    pbVar6 = param_3;
    do {
      bVar1 = *pbVar5;
      if (bVar1 == *pbVar6) {
        if (bVar1 == 0) goto LAB_00416202;
      }
      else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar6]) break;
      pbVar5 = pbVar5 + 1;
      pbVar6 = pbVar6 + 1;
    } while( true );
  }
  if (uVar9 + 1 == uVar2) {
    return 0;
  }
  uVar9 = uVar9 + 1;
  if (uVar9 == 1) goto LAB_00416238;
  plVar7 = (long *)((long)(int)uVar9 * 0x20 + lVar3);
  uVar8 = uVar9;
  goto LAB_004161d8;
LAB_00416238:
  uVar8 = uVar9 ^ 1;
  goto LAB_004161c9;
}

