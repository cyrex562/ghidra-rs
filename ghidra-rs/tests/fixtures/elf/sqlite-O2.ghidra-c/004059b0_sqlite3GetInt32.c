
undefined8 sqlite3GetInt32(byte *param_1,undefined4 *param_2)

{
  byte bVar1;
  char cVar2;
  ulong uVar3;
  long lVar4;
  byte *pbVar5;
  uint uVar6;
  ulong uVar7;
  int iVar8;
  byte *pbVar9;
  
  bVar1 = *param_1;
  if (bVar1 == 0x2d) {
    iVar8 = 1;
LAB_004059ee:
    param_1 = param_1 + 1;
    bVar1 = *param_1;
    if ((sqlite3CtypeMap[bVar1] & 4) != 0) goto joined_r0x00405a01;
    return 0;
  }
  if (bVar1 == 0x2b) {
    iVar8 = 0;
    goto LAB_004059ee;
  }
  if (bVar1 == 0x30) {
    if ((param_1[1] & 0xdf) == 0x58) {
      uVar3 = (ulong)param_1[2];
      if ((sqlite3CtypeMap[uVar3] & 8) != 0) {
        pbVar5 = param_1 + 2;
        if (param_1[2] == 0x30) {
          do {
            bVar1 = pbVar5[1];
            uVar3 = (ulong)bVar1;
            pbVar5 = pbVar5 + 1;
          } while (bVar1 == 0x30);
          if ((sqlite3CtypeMap[bVar1] & 8) == 0) {
            uVar7 = 0;
            goto LAB_00405a6b;
          }
        }
        pbVar9 = pbVar5 + 1;
        uVar7 = 0;
        while( true ) {
          cVar2 = (char)uVar3;
          uVar3 = (ulong)*pbVar9;
          uVar6 = (int)uVar7 * 0x10 + ((int)cVar2 + ((int)cVar2 >> 6 & 1U) * 9 & 0xf);
          uVar7 = (ulong)uVar6;
          if ((sqlite3CtypeMap[uVar3] & 8) == 0) break;
          pbVar9 = pbVar9 + 1;
          if (pbVar5 + 9 == pbVar9) {
            return 0;
          }
        }
        if ((int)uVar6 < 0) {
          return 0;
        }
        goto LAB_00405a6b;
      }
    }
    iVar8 = 0;
    do {
      param_1 = param_1 + 1;
      bVar1 = *param_1;
joined_r0x00405a01:
    } while (bVar1 == 0x30);
  }
  else {
    iVar8 = 0;
    if ((sqlite3CtypeMap[bVar1] & 4) == 0) {
      return 0;
    }
  }
  lVar4 = 0;
  uVar7 = 0;
  while (pbVar5 = param_1 + lVar4, (int)(char)*pbVar5 - 0x30U < 10) {
    lVar4 = lVar4 + 1;
    uVar7 = (long)(int)((int)(char)*pbVar5 - 0x30U) + uVar7 * 10;
    if (lVar4 == 0xb) {
      return 0;
    }
  }
  if (0x7fffffff < (long)(uVar7 - (long)iVar8)) {
    return 0;
  }
  if (iVar8 != 0) {
    uVar7 = -uVar7;
  }
LAB_00405a6b:
  *param_2 = (int)uVar7;
  return 1;
}

