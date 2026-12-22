
long sqlite3FindTable(long param_1,byte *param_2,byte *param_3)

{
  long lVar1;
  byte bVar2;
  int iVar3;
  long *plVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  long *plVar8;
  byte *pbVar9;
  int iVar10;
  char *pcVar11;
  byte *pbVar12;
  byte *pbVar13;
  
  if (param_3 != (byte *)0x0) {
    iVar3 = *(int *)(param_1 + 0x28);
    if (0 < iVar3) {
      plVar8 = *(long **)(param_1 + 0x20);
      iVar10 = 0;
      plVar4 = plVar8;
LAB_00423d30:
      lVar7 = 0;
      do {
        bVar2 = param_3[lVar7];
        if (bVar2 == *(byte *)(*plVar4 + lVar7)) {
          if (bVar2 == 0) {
            if (iVar3 <= iVar10) break;
            plVar4 = plVar8 + (long)iVar10 * 4;
            goto LAB_00423d6d;
          }
        }
        else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*(byte *)(*plVar4 + lVar7)])
        goto LAB_00423da0;
        lVar7 = lVar7 + 1;
      } while( true );
    }
LAB_00423db0:
    pbVar9 = &DAT_004b709e;
    do {
      bVar2 = *param_3;
      if (bVar2 == *pbVar9) {
        if (bVar2 == 0) goto code_r0x00423de3;
      }
      else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar9]) {
        return 0;
      }
      param_3 = param_3 + 1;
      pbVar9 = pbVar9 + 1;
    } while( true );
  }
  lVar5 = *(long *)(param_1 + 0x20);
  lVar7 = *(long *)(lVar5 + 0x38) + 8;
  lVar6 = findElementWithHash(lVar7,param_2,0);
  lVar6 = *(long *)(lVar6 + 0x10);
  if (lVar6 == 0) {
    lVar1 = *(long *)(lVar5 + 0x18) + 8;
    lVar6 = findElementWithHash(lVar1,param_2,0);
    lVar6 = *(long *)(lVar6 + 0x10);
    if (lVar6 == 0) {
      iVar3 = *(int *)(param_1 + 0x28);
      if (2 < iVar3) {
        plVar8 = (long *)(lVar5 + 0x58);
        do {
          lVar6 = findElementWithHash(*plVar8 + 8,param_2,0);
          if (*(long *)(lVar6 + 0x10) != 0) {
            return *(long *)(lVar6 + 0x10);
          }
          plVar8 = plVar8 + 4;
        } while (plVar8 != (long *)(lVar5 + 0x78 + (ulong)(iVar3 - 3) * 0x20));
      }
      if (param_2 == (byte *)0x0) {
        return 0;
      }
      pbVar9 = param_2 + 7;
      pcVar11 = "sqlite_";
      while ((*param_2 != 0 &&
             (sqlite3UpperToLower[*param_2] == sqlite3UpperToLower[(byte)*pcVar11]))) {
        param_2 = param_2 + 1;
        pcVar11 = pcVar11 + 1;
        if (param_2 == pbVar9) {
LAB_00423f95:
          pbVar13 = (byte *)0x4b7139;
          pbVar12 = pbVar9;
          do {
            bVar2 = *pbVar12;
            if (bVar2 == *pbVar13) {
              if (bVar2 == 0) {
                lVar7 = findElementWithHash(lVar1,"sqlite_master",0);
                return *(long *)(lVar7 + 0x10);
              }
            }
            else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar13]) {
              pbVar12 = (byte *)0x4b7126;
              do {
                bVar2 = *pbVar9;
                if (bVar2 == *pbVar12) {
                  if (bVar2 == 0) {
                    lVar7 = findElementWithHash(lVar7,"sqlite_temp_master",0);
                    return *(long *)(lVar7 + 0x10);
                  }
                }
                else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar12]) {
                  return 0;
                }
                pbVar9 = pbVar9 + 1;
                pbVar12 = pbVar12 + 1;
              } while( true );
            }
            pbVar12 = pbVar12 + 1;
            pbVar13 = pbVar13 + 1;
          } while( true );
        }
      }
      if (sqlite3UpperToLower[*param_2] != sqlite3UpperToLower[(byte)*pcVar11]) {
        return 0;
      }
      goto LAB_00423f95;
    }
  }
  return lVar6;
LAB_00423da0:
  iVar10 = iVar10 + 1;
  plVar4 = plVar4 + 4;
  if (iVar10 == iVar3) goto LAB_00423db0;
  goto LAB_00423d30;
code_r0x00423de3:
  plVar4 = *(long **)(param_1 + 0x20);
  iVar10 = 0;
  plVar8 = plVar4;
LAB_00423d6d:
  lVar7 = plVar4[3];
  lVar5 = findElementWithHash(lVar7 + 8,param_2,0);
  if (*(long *)(lVar5 + 0x10) != 0) {
    return *(long *)(lVar5 + 0x10);
  }
  if (param_2 == (byte *)0x0) {
    return 0;
  }
  pbVar9 = param_2 + 7;
  pcVar11 = "sqlite_";
  do {
    if ((*param_2 == 0) || (sqlite3UpperToLower[*param_2] != sqlite3UpperToLower[(byte)*pcVar11])) {
      if (sqlite3UpperToLower[*param_2] != sqlite3UpperToLower[(byte)*pcVar11]) {
        return 0;
      }
      break;
    }
    param_2 = param_2 + 1;
    pcVar11 = pcVar11 + 1;
  } while (param_2 != pbVar9);
  pbVar12 = (byte *)0x4b7139;
  if (iVar10 != 1) {
    do {
      bVar2 = *pbVar9;
      if (bVar2 == *pbVar12) {
        if (bVar2 == 0) {
          lVar7 = findElementWithHash(lVar7 + 8,"sqlite_master",0);
          return *(long *)(lVar7 + 0x10);
        }
      }
      else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar12]) {
        return 0;
      }
      pbVar9 = pbVar9 + 1;
      pbVar12 = pbVar12 + 1;
    } while( true );
  }
  pbVar13 = (byte *)0x4b7126;
  pbVar12 = pbVar9;
  do {
    bVar2 = *pbVar12;
    if (bVar2 == *pbVar13) {
      if (bVar2 == 0) goto LAB_00424040;
    }
    else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar13]) {
      pbVar13 = (byte *)0x4b7139;
      pbVar12 = pbVar9;
      break;
    }
    pbVar12 = pbVar12 + 1;
    pbVar13 = pbVar13 + 1;
  } while( true );
LAB_0042407c:
  bVar2 = *pbVar12;
  if (bVar2 == *pbVar13) {
    if (bVar2 == 0) goto LAB_00424040;
  }
  else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar13]) {
    pbVar12 = (byte *)0x4b7147;
    goto LAB_004240ab;
  }
  pbVar12 = pbVar12 + 1;
  pbVar13 = pbVar13 + 1;
  goto LAB_0042407c;
LAB_004240ab:
  bVar2 = *pbVar9;
  if (bVar2 == *pbVar12) {
    if (bVar2 == 0) {
LAB_00424040:
      lVar7 = findElementWithHash(plVar8[7] + 8,"sqlite_temp_master",0);
      return *(long *)(lVar7 + 0x10);
    }
  }
  else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar12]) {
    return 0;
  }
  pbVar9 = pbVar9 + 1;
  pbVar12 = pbVar12 + 1;
  goto LAB_004240ab;
}

