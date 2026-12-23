
undefined8 fixSelectCb(long param_1,long param_2)

{
  byte bVar1;
  int iVar2;
  ushort uVar3;
  byte *pbVar4;
  uint uVar5;
  ulong uVar6;
  undefined8 *puVar7;
  undefined8 uVar8;
  byte *pbVar9;
  byte *pbVar10;
  long lVar11;
  undefined8 *puVar12;
  uint uVar13;
  int *piVar14;
  int *piVar15;
  long lVar16;
  
  puVar12 = *(undefined8 **)(param_1 + 0x28);
  pbVar4 = (byte *)puVar12[9];
  lVar11 = *(long *)*puVar12;
  if (pbVar4 == (byte *)0x0) {
    uVar13 = 0xffffffff;
    piVar14 = *(int **)(param_2 + 0x28);
  }
  else {
    uVar13 = *(int *)(lVar11 + 0x28) - 1;
    uVar6 = (ulong)uVar13;
    if (*(int *)(lVar11 + 0x28) < 1) {
      piVar14 = *(int **)(param_2 + 0x28);
    }
    else {
      puVar7 = (undefined8 *)(*(long *)(lVar11 + 0x20) + uVar6 * 0x20);
      do {
        pbVar10 = (byte *)*puVar7;
        uVar5 = (uint)uVar6;
        if (pbVar10 != (byte *)0x0) {
          pbVar9 = pbVar4;
          do {
            bVar1 = *pbVar10;
            if (bVar1 == *pbVar9) {
              uVar13 = uVar5;
              if (bVar1 == 0) goto LAB_010b49a0;
            }
            else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar9]) break;
            pbVar10 = pbVar10 + 1;
            pbVar9 = pbVar9 + 1;
          } while( true );
        }
        if (uVar5 == 0) {
          pbVar10 = &DAT_01002ed9;
          pbVar9 = pbVar4;
          do {
            bVar1 = *pbVar10;
            if (bVar1 == *pbVar9) {
              if (bVar1 == 0) {
                uVar13 = 0;
                piVar14 = *(int **)(param_2 + 0x28);
                goto joined_r0x010b4984;
              }
            }
            else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar9]) break;
            pbVar10 = pbVar10 + 1;
            pbVar9 = pbVar9 + 1;
          } while( true );
        }
        uVar6 = (ulong)(uVar5 - 1);
        puVar7 = puVar7 + -4;
        uVar13 = 0xffffffff;
      } while (0 < (int)uVar5);
LAB_010b49a0:
      piVar14 = *(int **)(param_2 + 0x28);
    }
  }
joined_r0x010b4984:
  if (piVar14 != (int *)0x0) {
    if (0 < *piVar14) {
      lVar16 = 0;
      piVar15 = piVar14 + 2;
      do {
        if (*(char *)(puVar12 + 8) == '\0') {
          pbVar4 = *(byte **)(piVar15 + 2);
          if (pbVar4 == (byte *)0x0) {
            uVar3 = *(ushort *)((long)piVar15 + 0x3d);
          }
          else {
            uVar5 = *(int *)(lVar11 + 0x28) - 1;
            uVar6 = (ulong)uVar5;
            if (*(int *)(lVar11 + 0x28) < 1) {
LAB_010b4aa4:
              if (uVar13 != uVar5) {
LAB_010b4ba8:
                sqlite3ErrorMsg(*puVar12,"%s %T cannot reference objects in database %s",puVar12[10]
                                ,puVar12[0xb],pbVar4);
                return 2;
              }
            }
            else {
              puVar7 = (undefined8 *)(*(long *)(lVar11 + 0x20) + uVar6 * 0x20);
              do {
                uVar5 = (uint)uVar6;
                pbVar10 = (byte *)*puVar7;
                if (pbVar10 != (byte *)0x0) {
                  pbVar9 = pbVar4;
                  do {
                    bVar1 = *pbVar10;
                    if (bVar1 == *pbVar9) {
                      if (bVar1 == 0) goto LAB_010b4aa4;
                    }
                    else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar9]) break;
                    pbVar10 = pbVar10 + 1;
                    pbVar9 = pbVar9 + 1;
                  } while( true );
                }
                if (uVar5 == 0) {
                  pbVar10 = &DAT_01002ed9;
                  pbVar9 = pbVar4;
                  do {
                    bVar1 = *pbVar10;
                    if (bVar1 == *pbVar9) {
                      if (bVar1 == 0) {
                        uVar5 = 0;
                        goto LAB_010b4aa4;
                      }
                    }
                    else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar9]) break;
                    pbVar10 = pbVar10 + 1;
                    pbVar9 = pbVar9 + 1;
                  } while( true );
                }
                uVar6 = (ulong)(uVar5 - 1);
                puVar7 = puVar7 + -4;
              } while (0 < (int)uVar5);
              if (uVar13 != 0xffffffff) goto LAB_010b4ba8;
            }
            if (lVar11 == 0) {
LAB_010b4af4:
              if (sqlite3Config != 0) {
                iVar2 = (*DAT_01118580)(pbVar4);
                sqlite3Stat = sqlite3Stat - iVar2;
                DAT_0111a540 = DAT_0111a540 + -1;
              }
              (*DAT_01118570)(pbVar4);
            }
            else if (*(long *)(lVar11 + 0x2f8) == 0) {
              if (*(byte **)(lVar11 + 0x1e8) <= pbVar4) goto LAB_010b4af4;
              if (pbVar4 < *(byte **)(lVar11 + 0x1d8)) {
                if (pbVar4 < *(byte **)(lVar11 + 0x1e0)) goto LAB_010b4af4;
                uVar8 = *(undefined8 *)(lVar11 + 0x1c0);
                *(byte **)(lVar11 + 0x1c0) = pbVar4;
                *(undefined8 *)pbVar4 = uVar8;
              }
              else {
                uVar8 = *(undefined8 *)(lVar11 + 0x1d0);
                *(byte **)(lVar11 + 0x1d0) = pbVar4;
                *(undefined8 *)pbVar4 = uVar8;
              }
            }
            else {
              measureAllocationSize(lVar11,pbVar4);
            }
            piVar15[2] = 0;
            piVar15[3] = 0;
            uVar3 = *(ushort *)((long)piVar15 + 0x3d) | 0x100;
            *(ushort *)((long)piVar15 + 0x3d) = uVar3;
          }
          uVar8 = puVar12[7];
          *(ushort *)((long)piVar15 + 0x3d) = uVar3 | 0x40;
          *(undefined8 *)piVar15 = uVar8;
        }
        if ((*(long *)(piVar14 + 2 + lVar16 * 0x1c + 0x12) != 0) &&
           (iVar2 = walkExpr(puVar12 + 1), iVar2 != 0)) {
          return 2;
        }
        lVar16 = lVar16 + 1;
        piVar15 = piVar15 + 0x1c;
      } while (lVar16 < *piVar14);
    }
    piVar14 = *(int **)(param_2 + 0x68);
    if ((piVar14 != (int *)0x0) && (0 < *piVar14)) {
      lVar11 = 0;
      lVar16 = 0x20;
      do {
        iVar2 = sqlite3WalkSelect(param_1,*(undefined8 *)((long)piVar14 + lVar16));
        if (iVar2 != 0) {
          return 2;
        }
        piVar14 = *(int **)(param_2 + 0x68);
        lVar11 = lVar11 + 1;
        lVar16 = lVar16 + 0x30;
      } while (lVar11 < *piVar14);
    }
  }
  return 0;
}

