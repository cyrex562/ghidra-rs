
long sqlite3TriggersExist
               (long *param_1,undefined8 *param_2,uint param_3,uint *param_4,uint *param_5)

{
  char *pcVar1;
  byte bVar2;
  byte bVar3;
  char cVar4;
  uint uVar5;
  long lVar6;
  long lVar7;
  long lVar8;
  long *plVar9;
  long lVar10;
  ulong uVar11;
  undefined8 uVar12;
  byte *pbVar13;
  ulong uVar14;
  byte *pbVar15;
  long lVar16;
  long lVar17;
  uint uVar18;
  
  if (*(char *)((long)param_1 + 199) == '\0') {
    lVar7 = *param_1;
    lVar8 = *(long *)(*(long *)(lVar7 + 0x20) + 0x38);
    lVar6 = param_2[0xb];
    plVar9 = *(long **)(lVar8 + 0x40);
    lVar16 = lVar6;
    if (plVar9 != (long *)0x0) {
      lVar10 = param_2[0xc];
LAB_010d6528:
      lVar17 = plVar9[2];
      if ((*(long *)(lVar17 + 0x30) == lVar10) &&
         (pbVar15 = *(byte **)(lVar17 + 8), pbVar15 != (byte *)0x0)) {
        pbVar13 = (byte *)*param_2;
        do {
          bVar2 = *pbVar15;
          if (bVar2 == *pbVar13) {
            if (bVar2 == 0) goto code_r0x010d6598;
          }
          else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar13]) break;
          pbVar15 = pbVar15 + 1;
          pbVar13 = pbVar13 + 1;
        } while( true );
      }
      goto LAB_010d6538;
    }
LAB_010d65a8:
    if (lVar16 == 0) {
      uVar18 = 0;
      goto LAB_010d64ac;
    }
    if (((*(byte *)(lVar7 + 0x32) >> 2 & 1) == 0) && (lVar6 != 0)) {
      if (lVar16 == lVar6) goto LAB_010d64a4;
      lVar7 = lVar16;
      do {
        lVar8 = lVar7;
        lVar7 = *(long *)(lVar8 + 0x40);
        if (lVar7 == 0) break;
      } while (lVar7 != lVar6);
      *(undefined8 *)(lVar8 + 0x40) = 0;
    }
    uVar18 = 0;
    pcVar1 = "DELETE";
    if (param_3 != 0x7f) {
      pcVar1 = "UPDATE";
    }
    lVar6 = lVar16;
    do {
      bVar2 = *(byte *)(lVar6 + 0x10);
      if (param_3 == bVar2) {
        if ((param_4 != (uint *)0x0) && (plVar9 = *(long **)(lVar6 + 0x20), plVar9 != (long *)0x0))
        {
          if (0 < (int)*param_4) {
            uVar11 = 0;
            do {
              if (0 < (int)*(uint *)(plVar9 + 1)) {
                uVar14 = 0;
LAB_010d665c:
                pbVar15 = *(byte **)(*plVar9 + uVar14 * 0x10);
                pbVar13 = *(byte **)(param_4 + uVar11 * 6 + 4);
                do {
                  bVar3 = *pbVar15;
                  if (bVar3 == *pbVar13) {
                    if (bVar3 == 0) goto LAB_010d6604;
                  }
                  else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar13])
                  goto LAB_010d669c;
                  pbVar15 = pbVar15 + 1;
                  pbVar13 = pbVar13 + 1;
                } while( true );
              }
LAB_010d66a8:
              uVar11 = uVar11 + 1;
            } while (uVar11 != *param_4);
          }
          goto LAB_010d66b4;
        }
LAB_010d6604:
        uVar5 = (uint)*(byte *)(lVar6 + 0x11);
LAB_010d6608:
        uVar18 = uVar18 | uVar5;
      }
      else {
LAB_010d66b4:
        if (bVar2 == 0x95) {
          cVar4 = *(char *)((long)param_2 + 0x3f);
          *(char *)(lVar6 + 0x10) = (char)param_3;
          uVar5 = 1;
          if (cVar4 == '\x01') {
            if (param_3 != 0x7e) {
              sqlite3ErrorMsg(param_1,"%s RETURNING is not available on virtual tables",pcVar1);
              uVar5 = 1;
            }
          }
          else {
            uVar5 = 2;
          }
          *(char *)(lVar6 + 0x11) = (char)uVar5;
          goto LAB_010d6608;
        }
        if ((((*(char *)(lVar6 + 0x12) != '\0') && (param_3 == 0x80)) && (bVar2 == 0x7e)) &&
           (param_1[0x14] == 0)) goto LAB_010d6604;
      }
      lVar6 = *(long *)(lVar6 + 0x40);
    } while (lVar6 != 0);
  }
  else {
LAB_010d64a4:
    uVar18 = 0;
    lVar16 = 0;
  }
LAB_010d64ac:
  if (param_5 != (uint *)0x0) {
    *param_5 = uVar18;
  }
  lVar6 = 0;
  if (uVar18 != 0) {
    lVar6 = lVar16;
  }
  return lVar6;
code_r0x010d6598:
  if (lVar10 == lVar8) {
LAB_010d6538:
    if ((*(char *)(lVar17 + 0x10) != -0x6b) || (*(long *)(lVar7 + 0x230) != 0)) goto LAB_010d651c;
    uVar12 = *param_2;
    *(long *)(lVar17 + 0x30) = lVar10;
    *(undefined8 *)(lVar17 + 8) = uVar12;
  }
  *(long *)(lVar17 + 0x40) = lVar16;
  lVar16 = lVar17;
LAB_010d651c:
  plVar9 = (long *)*plVar9;
  if (plVar9 == (long *)0x0) goto LAB_010d65a8;
  goto LAB_010d6528;
LAB_010d669c:
  uVar14 = uVar14 + 1;
  if (uVar14 == *(uint *)(plVar9 + 1)) goto LAB_010d66a8;
  goto LAB_010d665c;
}

