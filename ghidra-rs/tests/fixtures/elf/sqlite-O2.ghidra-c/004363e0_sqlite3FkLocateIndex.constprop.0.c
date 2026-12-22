
undefined8
sqlite3FkLocateIndex_constprop_0
          (undefined8 *param_1,long param_2,undefined8 *param_3,long *param_4,undefined8 *param_5)

{
  char cVar1;
  byte bVar2;
  short sVar3;
  ushort uVar4;
  uint uVar5;
  undefined4 uVar6;
  long lVar7;
  long lVar8;
  char *pcVar9;
  undefined4 *puVar10;
  long lVar11;
  undefined8 *puVar12;
  long lVar13;
  long lVar14;
  char *pcVar15;
  char *pcVar16;
  uint uVar17;
  undefined4 *puVar18;
  undefined4 *puVar19;
  uint uVar20;
  long *plVar21;
  
  uVar5 = *(uint *)(param_3 + 5);
  lVar7 = param_3[9];
  if (uVar5 == 1) {
    if (-1 < *(short *)(param_2 + 0x34)) {
      if (lVar7 == 0) {
        return 0;
      }
      lVar11 = 0;
      do {
        bVar2 = *(byte *)(*(long *)((long)*(short *)(param_2 + 0x34) * 0x10 + *(long *)(param_2 + 8)
                                   ) + lVar11);
        if (bVar2 == *(byte *)(lVar7 + lVar11)) {
          if (bVar2 == 0) {
            return 0;
          }
        }
        else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*(byte *)(lVar7 + lVar11)])
        break;
        lVar11 = lVar11 + 1;
      } while( true );
    }
LAB_004364d2:
    lVar11 = *(long *)(param_2 + 0x10);
    puVar10 = (undefined4 *)0x0;
    if (lVar11 == 0) {
      puVar10 = (undefined4 *)0x0;
      if (*(char *)((long)param_1 + 199) != '\0') {
        return 1;
      }
      goto LAB_00436745;
    }
LAB_0043646d:
    do {
      if (((uVar5 == *(ushort *)(lVar11 + 0x5e)) && (*(char *)(lVar11 + 0x62) != '\0')) &&
         (*(long *)(lVar11 + 0x48) == 0)) {
        if (lVar7 != 0) {
          if (uVar5 != 0) {
            lVar8 = *(long *)(lVar11 + 8);
            lVar13 = 0;
LAB_0043654d:
            uVar20 = (uint)lVar13;
            sVar3 = *(short *)(lVar8 + lVar13 * 2);
            if (-1 < sVar3) {
              puVar12 = (undefined8 *)((long)sVar3 * 0x10 + *(long *)(param_2 + 8));
              pcVar9 = (char *)*puVar12;
              uVar4 = *(ushort *)((long)puVar12 + 0xe);
              if ((uVar4 & 0x200) == 0) {
                pcVar16 = "BINARY";
              }
              else {
                cVar1 = *pcVar9;
                pcVar15 = pcVar9;
                while (cVar1 != '\0') {
                  pcVar15 = pcVar15 + 1;
                  cVar1 = *pcVar15;
                }
                pcVar16 = pcVar15;
                if ((uVar4 & 4) != 0) {
                  do {
                    pcVar16 = pcVar15 + 1;
                    if (pcVar15[1] == '\0') break;
                    pcVar15 = pcVar15 + 2;
                    pcVar16 = pcVar15;
                  } while (*pcVar15 != '\0');
                }
                pcVar16 = pcVar16 + 1;
              }
              lVar14 = 0;
              do {
                bVar2 = *(byte *)(*(long *)(*(long *)(lVar11 + 0x40) + lVar13 * 8) + lVar14);
                if (bVar2 == pcVar16[lVar14]) {
                  if (bVar2 == 0) goto code_r0x004365e7;
                }
                else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[(byte)pcVar16[lVar14]])
                break;
                lVar14 = lVar14 + 1;
              } while( true );
            }
LAB_00436699:
            if (uVar5 == uVar20) goto LAB_004364bd;
            goto LAB_00436460;
          }
          goto LAB_004364bd;
        }
        if ((*(byte *)(lVar11 + 99) & 3) == 2) {
          if ((puVar10 != (undefined4 *)0x0) && (uVar5 != 0)) {
            param_3 = param_3 + 8;
            puVar18 = puVar10;
            do {
              uVar6 = *(undefined4 *)param_3;
              puVar19 = puVar18 + 1;
              param_3 = param_3 + 2;
              *puVar18 = uVar6;
              puVar18 = puVar19;
            } while (puVar19 != puVar10 + (int)uVar5);
          }
LAB_004364bd:
          *param_4 = lVar11;
          return 0;
        }
      }
LAB_00436460:
      lVar11 = *(long *)(lVar11 + 0x28);
    } while (lVar11 != 0);
    if (*(char *)((long)param_1 + 199) == '\0') goto LAB_00436745;
  }
  else {
    if (param_5 == (undefined8 *)0x0) goto LAB_004364d2;
    puVar10 = (undefined4 *)sqlite3DbMallocRawNN(*param_1,(long)(int)uVar5 << 2);
    if (puVar10 == (undefined4 *)0x0) {
      return 1;
    }
    *param_5 = puVar10;
    lVar11 = *(long *)(param_2 + 0x10);
    if (lVar11 != 0) goto LAB_0043646d;
    if (*(char *)((long)param_1 + 199) != '\0') goto LAB_0043651e;
LAB_00436745:
    sqlite3ErrorMsg(param_1,"foreign key mismatch - \"%w\" referencing \"%w\"",
                    *(undefined8 *)*param_3,param_3[2]);
  }
  if (puVar10 == (undefined4 *)0x0) {
    return 1;
  }
LAB_0043651e:
  sqlite3DbFreeNN(*param_1,puVar10);
  return 1;
code_r0x004365e7:
  plVar21 = param_3 + 9;
  uVar17 = 0;
LAB_004365f0:
  lVar14 = 0;
  do {
    bVar2 = *(byte *)(*plVar21 + lVar14);
    if (bVar2 == pcVar9[lVar14]) {
      if (bVar2 == 0) {
        if (puVar10 != (undefined4 *)0x0) {
          puVar10[lVar13] = *(undefined4 *)(param_3 + (long)(int)uVar17 * 2 + 8);
        }
        if (uVar5 == uVar17) goto LAB_00436699;
        lVar13 = lVar13 + 1;
        if (lVar13 != (int)uVar5) goto LAB_0043654d;
        uVar20 = uVar20 + 1;
        goto LAB_00436699;
      }
    }
    else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[(byte)pcVar9[lVar14]]) break;
    lVar14 = lVar14 + 1;
  } while( true );
  uVar17 = uVar17 + 1;
  plVar21 = plVar21 + 2;
  if (uVar5 == uVar17) goto LAB_00436699;
  goto LAB_004365f0;
}

