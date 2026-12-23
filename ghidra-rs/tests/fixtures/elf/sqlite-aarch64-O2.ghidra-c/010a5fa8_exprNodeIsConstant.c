
undefined8 exprNodeIsConstant(long param_1,byte *param_2)

{
  byte bVar1;
  ushort uVar2;
  uint uVar3;
  byte *pbVar4;
  byte *pbVar5;
  char *pcVar6;
  byte *pbVar7;
  
  uVar2 = *(ushort *)(param_1 + 0x24);
  if ((uVar2 != 2) || ((param_2[4] & 1) == 0)) {
    bVar1 = *param_2;
    uVar3 = (uint)bVar1;
    if (bVar1 < 0xa6) {
      if (uVar3 != 0x3b) {
        if (uVar3 != 0x8c) {
          if (bVar1 != 0x9b) {
            return 0;
          }
          if (uVar2 != 4) {
            if (uVar2 == 5) {
              *param_2 = 0x78;
              return 0;
            }
            return 0;
          }
        }
        goto LAB_010a6088;
      }
      if ((*(uint *)(param_2 + 4) & 0x4000400) == 0) {
        pbVar4 = *(byte **)(param_2 + 8);
        pbVar5 = &DAT_010032e0;
        pbVar7 = pbVar4;
        do {
          bVar1 = *pbVar7;
          if (bVar1 == *pbVar5) {
            if (bVar1 == 0) goto code_r0x010a60f4;
          }
          else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar5]) {
            pcVar6 = "false";
            goto LAB_010a6120;
          }
          pbVar7 = pbVar7 + 1;
          pbVar5 = pbVar5 + 1;
        } while( true );
      }
    }
    else {
      if (0xaa < uVar3) {
        if ((uVar3 != 0xb2) && (uVar3 != 0xaf)) {
          if (uVar3 != 0xab) {
            return 0;
          }
          uVar3 = *(uint *)(param_2 + 4);
          if (((3 < uVar2) || ((uVar3 >> 0x13 & 1) != 0)) && ((uVar3 >> 0x18 & 1) == 0)) {
            if (uVar2 == 5) {
              *(uint *)(param_2 + 4) = uVar3 | 0x40000000;
              return 0;
            }
            return 0;
          }
        }
        goto LAB_010a6088;
      }
      if (2 < uVar3 - 0xa6) {
        return 0;
      }
    }
LAB_010a5fe0:
    if ((param_2[4] >> 3 & 1) == 0) {
      if ((uVar2 == 3) && (*(int *)(param_2 + 0x2c) == *(int *)(param_1 + 0x28))) {
        return 0;
      }
    }
    else if (uVar2 != 2) {
      return 0;
    }
  }
LAB_010a6088:
  *(undefined2 *)(param_1 + 0x24) = 0;
  return 2;
LAB_010a6120:
  bVar1 = *pbVar4;
  if (bVar1 == *pcVar6) {
    if (bVar1 == 0) goto code_r0x010a6134;
  }
  else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[(byte)*pcVar6]) goto LAB_010a5fe0;
  pbVar4 = pbVar4 + 1;
  pcVar6 = pcVar6 + 1;
  goto LAB_010a6120;
code_r0x010a6134:
  uVar3 = 0x20000000;
  goto LAB_010a6138;
code_r0x010a60f4:
  uVar3 = 0x10000000;
LAB_010a6138:
  *param_2 = 0xa9;
  *(uint *)(param_2 + 4) = uVar3 | *(uint *)(param_2 + 4);
  return 1;
}

