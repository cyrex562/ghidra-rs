
long sqlite3HashInsert(uint *param_1,byte *param_2,long param_3)

{
  uint *puVar1;
  int *piVar2;
  ____u8 puVar3;
  long lVar4;
  byte bVar5;
  uint uVar6;
  code *pcVar7;
  int iVar8;
  long lVar9;
  long *plVar10;
  ____u8 dest;
  long lVar11;
  uint uVar12;
  uint uVar13;
  ulong uVar14;
  long *plVar15;
  long *plVar16;
  long *plVar17;
  byte *pbVar18;
  byte *pbVar19;
  undefined8 *puVar20;
  undefined1 *puVar21;
  
  lVar11 = *(long *)(param_1 + 4);
  if (lVar11 == 0) {
    uVar12 = 0;
    uVar13 = param_1[1];
    puVar1 = param_1;
  }
  else {
    bVar5 = *param_2;
    if (bVar5 == 0) {
      uVar12 = 0;
    }
    else {
      uVar12 = 0;
      pbVar18 = param_2;
      do {
        pbVar18 = pbVar18 + 1;
        uVar14 = (ulong)bVar5;
        bVar5 = *pbVar18;
        uVar12 = (uVar12 + (byte)sqlite3UpperToLower[uVar14]) * -0x61c8864f;
      } while (bVar5 != 0);
    }
    uVar13 = *param_1;
    uVar6 = 0;
    if (uVar13 != 0) {
      uVar6 = uVar12 / uVar13;
    }
    uVar12 = uVar12 - uVar6 * uVar13;
    puVar1 = (uint *)(lVar11 + (ulong)uVar12 * 0x10);
    uVar13 = *puVar1;
  }
  if (uVar13 != 0) {
    puVar21 = (undefined1 *)(puVar1 + 2);
LAB_0107c168:
    puVar21 = *(undefined1 **)puVar21;
    uVar13 = uVar13 - 1;
    pbVar18 = *(byte **)((long)puVar21 + 0x18);
    pbVar19 = param_2;
    do {
      bVar5 = *pbVar18;
      if (bVar5 == *pbVar19) {
        if (bVar5 == 0) goto LAB_0107bffc;
      }
      else if (sqlite3UpperToLower[bVar5] != sqlite3UpperToLower[*pbVar19]) goto LAB_0107c1ac;
      pbVar18 = pbVar18 + 1;
      pbVar19 = pbVar19 + 1;
    } while( true );
  }
  puVar21 = findElementWithHash_nullElement;
LAB_0107bffc:
  lVar9 = *(long *)((long)puVar21 + 0x10);
  if (lVar9 != 0) {
    if (param_3 != 0) {
      *(long *)((long)puVar21 + 0x10) = param_3;
      *(byte **)((long)puVar21 + 0x18) = param_2;
      return lVar9;
    }
    lVar4 = *(long *)puVar21;
    plVar10 = *(long **)((long)puVar21 + 8);
    if (plVar10 == (long *)0x0) {
      *(long *)(param_1 + 2) = lVar4;
    }
    else {
      *plVar10 = lVar4;
    }
    if (lVar4 != 0) {
      *(long **)(lVar4 + 8) = plVar10;
    }
    if (lVar11 != 0) {
      piVar2 = (int *)(lVar11 + (ulong)uVar12 * 0x10);
      if (*(uint **)(piVar2 + 2) == (uint *)puVar21) {
        *(long *)(piVar2 + 2) = lVar4;
      }
      *piVar2 = *piVar2 + -1;
    }
    if (sqlite3Config != 0) {
      iVar8 = (*DAT_01118580)(puVar21);
      sqlite3Stat = sqlite3Stat - iVar8;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar21);
    uVar13 = param_1[1];
    param_1[1] = uVar13 - 1;
    if (uVar13 - 1 != 0) {
      return lVar9;
    }
    plVar10 = *(long **)(param_1 + 2);
    lVar11 = *(long *)(param_1 + 4);
    param_1[2] = 0;
    param_1[3] = 0;
    if (lVar11 != 0) {
      if (sqlite3Config != 0) {
        iVar8 = (*DAT_01118580)(lVar11);
        sqlite3Stat = sqlite3Stat - iVar8;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(lVar11);
    }
    param_1[4] = 0;
    param_1[5] = 0;
    *param_1 = 0;
    while (plVar10 != (long *)0x0) {
      lVar11 = *plVar10;
      if (sqlite3Config != 0) {
        iVar8 = (*DAT_01118580)(plVar10);
        sqlite3Stat = sqlite3Stat - iVar8;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(plVar10);
      plVar10 = (long *)lVar11;
    }
    param_1[1] = 0;
    return lVar9;
  }
  if (param_3 != 0) {
    plVar10 = (long *)sqlite3Malloc(0x20);
    if (plVar10 == (long *)0x0) {
      return param_3;
    }
    uVar13 = param_1[1];
    plVar10[2] = param_3;
    plVar10[3] = (long)param_2;
    uVar13 = uVar13 + 1;
    param_1[1] = uVar13;
    if ((9 < uVar13) && (*param_1 * 2 < uVar13)) {
      uVar13 = uVar13 * 2;
      if (0x3f < uVar13) {
        uVar13 = 0x40;
      }
      if (uVar13 != *param_1) {
        if (sqlite3Hooks_0 != (code *)0x0) {
          (*sqlite3Hooks_0)();
        }
        dest = (____u8)sqlite3Malloc(uVar13 << 4);
        if (sqlite3Hooks_1 != (code *)0x0) {
          (*sqlite3Hooks_1)();
        }
        if (dest != (____u8)0x0) {
          lVar11 = *(long *)(param_1 + 4);
          if (lVar11 != 0) {
            if (sqlite3Config != 0) {
              iVar8 = (*DAT_01118580)(lVar11);
              sqlite3Stat = sqlite3Stat - iVar8;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(lVar11);
          }
          pcVar7 = DAT_01118580;
          *(____u8 *)(param_1 + 4) = dest;
          iVar8 = (*pcVar7)(dest);
          uVar13 = iVar8 >> 4;
          *param_1 = uVar13;
          fastMemset(dest,0,(ulong)uVar13 << 4);
          plVar16 = *(long **)(param_1 + 2);
          param_1[2] = 0;
          param_1[3] = 0;
          if (plVar16 != (long *)0x0) {
            plVar15 = (long *)0x0;
            do {
              pbVar18 = (byte *)plVar16[3];
              bVar5 = *pbVar18;
              if (bVar5 == 0) {
                uVar12 = 0;
              }
              else {
                uVar12 = 0;
                do {
                  uVar14 = (ulong)bVar5;
                  pbVar18 = pbVar18 + 1;
                  bVar5 = *pbVar18;
                  uVar12 = (uVar12 + (byte)sqlite3UpperToLower[uVar14]) * -0x61c8864f;
                } while (bVar5 != 0);
              }
              uVar6 = 0;
              if (uVar13 != 0) {
                uVar6 = uVar12 / uVar13;
              }
              puVar3 = dest + (ulong)(uVar12 - uVar6 * uVar13) * 0x10;
              plVar17 = (long *)*plVar16;
              if (*(int *)puVar3 == 0) {
                puVar3[0] = 1;
                puVar3[1] = 0;
                puVar3[2] = 0;
                puVar3[3] = 0;
                *(long **)(puVar3 + 8) = plVar16;
LAB_0107c2e8:
                *plVar16 = (long)plVar15;
                if (plVar15 != (long *)0x0) {
                  plVar15[1] = (long)plVar16;
                }
                plVar16[1] = 0;
                *(long **)(param_1 + 2) = plVar16;
              }
              else {
                lVar11 = *(long *)(puVar3 + 8);
                *(long **)(puVar3 + 8) = plVar16;
                *(int *)puVar3 = *(int *)puVar3 + 1;
                if (lVar11 == 0) goto LAB_0107c2e8;
                puVar20 = *(undefined8 **)(lVar11 + 8);
                *plVar16 = lVar11;
                plVar16[1] = (long)puVar20;
                if (puVar20 == (undefined8 *)0x0) {
                  *(long **)(param_1 + 2) = plVar16;
                  *(long **)(lVar11 + 8) = plVar16;
                }
                else {
                  *puVar20 = plVar16;
                  *(long **)(lVar11 + 8) = plVar16;
                  plVar16 = plVar15;
                }
              }
              plVar15 = plVar16;
              plVar16 = plVar17;
            } while (plVar17 != (long *)0x0);
          }
          bVar5 = *param_2;
          if (bVar5 == 0) {
            uVar12 = 0;
          }
          else {
            uVar12 = 0;
            do {
              param_2 = param_2 + 1;
              uVar14 = (ulong)bVar5;
              bVar5 = *param_2;
              uVar12 = (uVar12 + (byte)sqlite3UpperToLower[uVar14]) * -0x61c8864f;
            } while (bVar5 != 0);
          }
          uVar13 = *param_1;
          uVar6 = 0;
          if (uVar13 != 0) {
            uVar6 = uVar12 / uVar13;
          }
          uVar12 = uVar12 - uVar6 * uVar13;
        }
      }
    }
    if (*(long *)(param_1 + 4) != 0) {
      piVar2 = (int *)(*(long *)(param_1 + 4) + (ulong)uVar12 * 0x10);
      if (*piVar2 == 0) {
        *(long **)(piVar2 + 2) = plVar10;
        *piVar2 = 1;
      }
      else {
        lVar11 = *(long *)(piVar2 + 2);
        *(long **)(piVar2 + 2) = plVar10;
        *piVar2 = *piVar2 + 1;
        if (lVar11 != 0) {
          plVar16 = *(long **)(lVar11 + 8);
          *plVar10 = lVar11;
          plVar10[1] = (long)plVar16;
          if (plVar16 == (long *)0x0) {
            *(long **)(param_1 + 2) = plVar10;
          }
          else {
            *plVar16 = (long)plVar10;
          }
          *(long **)(lVar11 + 8) = plVar10;
          return 0;
        }
      }
    }
    lVar11 = *(long *)(param_1 + 2);
    *plVar10 = lVar11;
    if (lVar11 != 0) {
      *(long **)(lVar11 + 8) = plVar10;
    }
    plVar10[1] = 0;
    *(long **)(param_1 + 2) = plVar10;
  }
  return 0;
LAB_0107c1ac:
  if (uVar13 == 0) goto code_r0x0107c1b0;
  goto LAB_0107c168;
code_r0x0107c1b0:
  puVar21 = findElementWithHash_nullElement;
  goto LAB_0107bffc;
}

