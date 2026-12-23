
long sqlite3FindTable(long param_1,byte *param_2,byte *param_3)

{
  uint *puVar1;
  uint uVar2;
  byte bVar3;
  uint uVar4;
  int iVar5;
  uint *puVar6;
  char *pcVar7;
  uint *puVar8;
  undefined1 *puVar9;
  uint uVar10;
  long lVar11;
  ulong uVar12;
  char cVar13;
  byte *pbVar14;
  long lVar15;
  char *pcVar16;
  ulong uVar17;
  byte *pbVar18;
  
  if (param_3 != (byte *)0x0) {
    if (0 < (int)*(uint *)(param_1 + 0x28)) {
      lVar11 = *(long *)(param_1 + 0x20);
      uVar12 = 0;
LAB_01048848:
      pbVar14 = *(byte **)(lVar11 + uVar12 * 0x20);
      pbVar18 = param_3;
      do {
        bVar3 = *pbVar18;
        if (bVar3 == *pbVar14) {
          if (bVar3 == 0) goto LAB_0104898c;
        }
        else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar14]) goto LAB_01048888;
        pbVar18 = pbVar18 + 1;
        pbVar14 = pbVar14 + 1;
      } while( true );
    }
LAB_01048894:
    pbVar18 = &DAT_01002ed9;
    while( true ) {
      uVar10 = (uint)*param_3;
      if (uVar10 == *pbVar18) break;
      if (sqlite3UpperToLower[uVar10] != sqlite3UpperToLower[(uint)*pbVar18]) goto LAB_01048fb8;
LAB_010488a4:
      param_3 = param_3 + 1;
      pbVar18 = pbVar18 + 1;
    }
    if (uVar10 != 0) goto LAB_010488a4;
    lVar11 = *(long *)(param_1 + 0x20);
    uVar12 = 0;
LAB_0104898c:
    lVar15 = *(long *)(lVar11 + (uVar12 & 0xffffffff) * 0x20 + 0x18);
    puVar6 = (uint *)(lVar15 + 8);
    if (*(long *)(lVar15 + 0x18) != 0) {
      bVar3 = *param_2;
      if (bVar3 == 0) {
        uVar10 = 0;
      }
      else {
        uVar10 = 0;
        pbVar18 = param_2;
        do {
          pbVar18 = pbVar18 + 1;
          uVar17 = (ulong)bVar3;
          bVar3 = *pbVar18;
          uVar10 = (uVar10 + (byte)sqlite3UpperToLower[uVar17]) * -0x61c8864f;
        } while (bVar3 != 0);
      }
      uVar2 = *puVar6;
      uVar4 = 0;
      if (uVar2 != 0) {
        uVar4 = uVar10 / uVar2;
      }
      puVar8 = (uint *)(*(long *)(lVar15 + 0x18) + (ulong)(uVar10 - uVar4 * uVar2) * 0x10);
      uVar10 = *puVar8;
      if (uVar10 != 0) goto LAB_01048ab0;
LAB_010489e4:
      puVar9 = findElementWithHash_nullElement;
      goto LAB_010489ec;
    }
    uVar10 = *(uint *)(lVar15 + 0xc);
    puVar8 = puVar6;
    if (uVar10 == 0) goto LAB_010489e4;
LAB_01048ab0:
    puVar9 = (undefined1 *)(puVar8 + 2);
LAB_01048abc:
    puVar9 = *(undefined1 **)puVar9;
    uVar10 = uVar10 - 1;
    pbVar18 = *(byte **)((long)puVar9 + 0x18);
    pbVar14 = param_2;
    do {
      bVar3 = *pbVar18;
      if (bVar3 == *pbVar14) {
        if (bVar3 == 0) goto LAB_010489ec;
      }
      else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar14]) goto LAB_01048b00;
      pbVar18 = pbVar18 + 1;
      pbVar14 = pbVar14 + 1;
    } while( true );
  }
  lVar11 = *(long *)(param_1 + 0x20);
  lVar15 = *(long *)(lVar11 + 0x38);
  puVar8 = (uint *)(lVar15 + 8);
  if (*(long *)(lVar15 + 0x18) == 0) {
    uVar10 = *(uint *)(lVar15 + 0xc);
    puVar6 = puVar8;
  }
  else {
    bVar3 = *param_2;
    if (bVar3 == 0) {
      uVar10 = 0;
    }
    else {
      uVar10 = 0;
      pbVar18 = param_2;
      do {
        pbVar18 = pbVar18 + 1;
        uVar12 = (ulong)bVar3;
        bVar3 = *pbVar18;
        uVar10 = (uVar10 + (byte)sqlite3UpperToLower[uVar12]) * -0x61c8864f;
      } while (bVar3 != 0);
    }
    uVar2 = *puVar8;
    uVar4 = 0;
    if (uVar2 != 0) {
      uVar4 = uVar10 / uVar2;
    }
    puVar6 = (uint *)(*(long *)(lVar15 + 0x18) + (ulong)(uVar10 - uVar4 * uVar2) * 0x10);
    uVar10 = *puVar6;
  }
  if (uVar10 != 0) {
    puVar9 = (undefined1 *)(puVar6 + 2);
LAB_01048b40:
    puVar9 = *(undefined1 **)puVar9;
    uVar10 = uVar10 - 1;
    pbVar18 = *(byte **)((long)puVar9 + 0x18);
    pbVar14 = param_2;
    do {
      bVar3 = *pbVar18;
      if (bVar3 == *pbVar14) {
        if (bVar3 == 0) goto LAB_01048934;
      }
      else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar14]) goto LAB_01048b84;
      pbVar18 = pbVar18 + 1;
      pbVar14 = pbVar14 + 1;
    } while( true );
  }
  puVar9 = findElementWithHash_nullElement;
LAB_01048934:
  lVar15 = *(long *)((long)puVar9 + 0x10);
  if (lVar15 == 0) {
    lVar15 = *(long *)(lVar11 + 0x18);
    puVar6 = (uint *)(lVar15 + 8);
    if (*(long *)(lVar15 + 0x18) == 0) {
      uVar10 = *(uint *)(lVar15 + 0xc);
      puVar1 = puVar6;
    }
    else {
      bVar3 = *param_2;
      if (bVar3 == 0) {
        uVar10 = 0;
      }
      else {
        uVar10 = 0;
        pbVar18 = param_2;
        do {
          pbVar18 = pbVar18 + 1;
          uVar12 = (ulong)bVar3;
          bVar3 = *pbVar18;
          uVar10 = (uVar10 + (byte)sqlite3UpperToLower[uVar12]) * -0x61c8864f;
        } while (bVar3 != 0);
      }
      uVar2 = *puVar6;
      uVar4 = 0;
      if (uVar2 != 0) {
        uVar4 = uVar10 / uVar2;
      }
      puVar1 = (uint *)(*(long *)(lVar15 + 0x18) + (ulong)(uVar10 - uVar4 * uVar2) * 0x10);
      uVar10 = *puVar1;
    }
    if (uVar10 != 0) {
      puVar9 = (undefined1 *)(puVar1 + 2);
LAB_01048da0:
      puVar9 = *(undefined1 **)puVar9;
      uVar10 = uVar10 - 1;
      pbVar18 = *(byte **)((long)puVar9 + 0x18);
      pbVar14 = param_2;
      do {
        bVar3 = *pbVar18;
        if (bVar3 == *pbVar14) {
          if (bVar3 == 0) goto LAB_01048ba8;
        }
        else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar14]) goto LAB_01048de4;
        pbVar18 = pbVar18 + 1;
        pbVar14 = pbVar14 + 1;
      } while( true );
    }
    puVar9 = findElementWithHash_nullElement;
LAB_01048ba8:
    lVar15 = *(long *)((long)puVar9 + 0x10);
    if (lVar15 == 0) {
      if (2 < (int)*(uint *)(param_1 + 0x28)) {
        uVar12 = 2;
        do {
          lVar15 = *(long *)(lVar11 + uVar12 * 0x20 + 0x18);
          puVar1 = (uint *)(lVar15 + 8);
          if (*(long *)(lVar15 + 0x18) == 0) {
            uVar10 = *(uint *)(lVar15 + 0xc);
          }
          else {
            bVar3 = *param_2;
            if (bVar3 == 0) {
              uVar10 = 0;
            }
            else {
              uVar10 = 0;
              pbVar18 = param_2;
              do {
                pbVar18 = pbVar18 + 1;
                uVar17 = (ulong)bVar3;
                bVar3 = *pbVar18;
                uVar10 = (uVar10 + (byte)sqlite3UpperToLower[uVar17]) * -0x61c8864f;
              } while (bVar3 != 0);
            }
            uVar2 = *puVar1;
            uVar4 = 0;
            if (uVar2 != 0) {
              uVar4 = uVar10 / uVar2;
            }
            puVar1 = (uint *)(*(long *)(lVar15 + 0x18) + (ulong)(uVar10 - uVar4 * uVar2) * 0x10);
            uVar10 = *puVar1;
          }
          if (uVar10 != 0) {
            puVar9 = (undefined1 *)(puVar1 + 2);
LAB_01048c48:
            puVar9 = *(undefined1 **)puVar9;
            uVar10 = uVar10 - 1;
            pbVar18 = *(byte **)((long)puVar9 + 0x18);
            pbVar14 = param_2;
            do {
              bVar3 = *pbVar18;
              if (bVar3 == *pbVar14) {
                if (bVar3 == 0) goto LAB_01048c94;
              }
              else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar14])
              goto LAB_01048c8c;
              pbVar18 = pbVar18 + 1;
              pbVar14 = pbVar14 + 1;
            } while( true );
          }
LAB_01048c90:
          puVar9 = findElementWithHash_nullElement;
LAB_01048c94:
          if (*(long *)((long)puVar9 + 0x10) != 0) {
            return *(long *)((long)puVar9 + 0x10);
          }
          uVar12 = uVar12 + 1;
        } while (uVar12 != *(uint *)(param_1 + 0x28));
      }
      iVar5 = sqlite3_strnicmp(param_2,"sqlite_",7);
      if (iVar5 == 0) {
        param_2 = param_2 + 7;
        pbVar14 = (byte *)0x1004330;
        pbVar18 = param_2;
        do {
          uVar10 = (uint)*pbVar18;
          if (uVar10 == *pbVar14) {
            if (uVar10 == 0) {
              pcVar7 = "sqlite_master";
              goto LAB_01049008;
            }
          }
          else if (sqlite3UpperToLower[uVar10] != sqlite3UpperToLower[(uint)*pbVar14])
          goto code_r0x01048d10;
          pbVar18 = pbVar18 + 1;
          pbVar14 = pbVar14 + 1;
        } while( true );
      }
LAB_01048fb8:
      lVar15 = 0;
    }
  }
  return lVar15;
LAB_01048888:
  uVar12 = uVar12 + 1;
  if (uVar12 == *(uint *)(param_1 + 0x28)) goto LAB_01048894;
  goto LAB_01048848;
LAB_01048b00:
  if (uVar10 == 0) goto code_r0x01048b04;
  goto LAB_01048abc;
code_r0x01048b04:
  puVar9 = findElementWithHash_nullElement;
LAB_010489ec:
  if (*(long *)((long)puVar9 + 0x10) != 0) {
    return *(long *)((long)puVar9 + 0x10);
  }
  if (param_2 != (byte *)0x0) {
    bVar3 = *param_2;
    if (bVar3 == 0) {
      cVar13 = '\0';
      pcVar7 = "sqlite_";
    }
    else {
      if ((bVar3 & 0xdf) == 0x53) {
        bVar3 = param_2[1];
        if (bVar3 == 0) {
          cVar13 = '\0';
          pcVar7 = "qlite_";
          goto LAB_01048eb0;
        }
        if ((bVar3 & 0xdf) == 0x51) {
          bVar3 = param_2[2];
          if (bVar3 == 0) {
            cVar13 = '\0';
            pcVar7 = "lite_";
            goto LAB_01048eb0;
          }
          if ((bVar3 & 0xdf) == 0x4c) {
            bVar3 = param_2[3];
            if (bVar3 == 0) {
              cVar13 = '\0';
              pcVar7 = "ite_";
              goto LAB_01048eb0;
            }
            if ((bVar3 & 0xdf) == 0x49) {
              bVar3 = param_2[4];
              if (bVar3 == 0) {
                cVar13 = '\0';
                pcVar7 = "te_";
                goto LAB_01048eb0;
              }
              if ((bVar3 & 0xdf) == 0x54) {
                bVar3 = param_2[5];
                if (bVar3 == 0) {
                  cVar13 = '\0';
                  pcVar7 = "e_";
                  goto LAB_01048eb0;
                }
                if ((bVar3 & 0xdf) == 0x45) {
                  bVar3 = param_2[6];
                  if (bVar3 == 0) {
                    cVar13 = '\0';
                    pcVar7 = "_";
                    goto LAB_01048eb0;
                  }
                  if (bVar3 == 0x5f) goto LAB_01048ec0;
                  pcVar16 = sqlite3UpperToLower + bVar3;
                  pcVar7 = "_";
                }
                else {
                  pcVar16 = sqlite3UpperToLower + bVar3;
                  pcVar7 = "e_";
                }
              }
              else {
                pcVar16 = sqlite3UpperToLower + bVar3;
                pcVar7 = "te_";
              }
            }
            else {
              pcVar16 = sqlite3UpperToLower + bVar3;
              pcVar7 = "ite_";
            }
          }
          else {
            pcVar16 = sqlite3UpperToLower + bVar3;
            pcVar7 = "lite_";
          }
        }
        else {
          pcVar16 = sqlite3UpperToLower + bVar3;
          pcVar7 = "qlite_";
        }
      }
      else {
        pcVar16 = sqlite3UpperToLower + bVar3;
        pcVar7 = "sqlite_";
      }
      cVar13 = *pcVar16;
    }
LAB_01048eb0:
    if (cVar13 == sqlite3UpperToLower[(byte)*pcVar7]) {
LAB_01048ec0:
      param_2 = param_2 + 7;
      if ((int)uVar12 != 1) {
        pbVar18 = (byte *)0x1004330;
        do {
          uVar10 = (uint)*param_2;
          if (uVar10 == *pbVar18) {
            if (uVar10 == 0) {
              pcVar7 = "sqlite_master";
              goto LAB_01049008;
            }
          }
          else if (sqlite3UpperToLower[uVar10] != sqlite3UpperToLower[(uint)*pbVar18])
          goto LAB_01048fb8;
          param_2 = param_2 + 1;
          pbVar18 = pbVar18 + 1;
        } while( true );
      }
      pbVar14 = (byte *)0x100431d;
      pbVar18 = param_2;
      do {
        uVar10 = (uint)*pbVar18;
        if (uVar10 == *pbVar14) {
          if (uVar10 == 0) goto LAB_01048fd0;
        }
        else if (sqlite3UpperToLower[uVar10] != sqlite3UpperToLower[(uint)*pbVar14])
        goto code_r0x01048f08;
        pbVar18 = pbVar18 + 1;
        pbVar14 = pbVar14 + 1;
      } while( true );
    }
  }
  goto LAB_01048fb8;
code_r0x01048f08:
  pbVar14 = (byte *)0x1004330;
  pbVar18 = param_2;
  do {
    uVar10 = (uint)*pbVar18;
    if (uVar10 == *pbVar14) {
      if (uVar10 == 0) goto LAB_01048fd0;
    }
    else if (sqlite3UpperToLower[uVar10] != sqlite3UpperToLower[(uint)*pbVar14]) break;
    pbVar18 = pbVar18 + 1;
    pbVar14 = pbVar14 + 1;
  } while( true );
  pbVar18 = (byte *)0x1002912;
  do {
    uVar10 = (uint)*param_2;
    if (uVar10 == *pbVar18) {
      if (uVar10 == 0) break;
    }
    else if (sqlite3UpperToLower[uVar10] != sqlite3UpperToLower[(uint)*pbVar18]) goto LAB_01048fb8;
    param_2 = param_2 + 1;
    pbVar18 = pbVar18 + 1;
  } while( true );
LAB_01048fd0:
  lVar11 = *(long *)(lVar11 + 0x38);
  puVar6 = (uint *)(lVar11 + 8);
  if (*(long *)(lVar11 + 0x18) == 0) {
    puVar8 = (uint *)(lVar11 + 0xc);
  }
  else {
    uVar10 = *puVar6;
    uVar2 = 0;
    if (uVar10 != 0) {
      uVar2 = 0x55f9aa32 / uVar10;
    }
    puVar6 = (uint *)(*(long *)(lVar11 + 0x18) + (ulong)(0x55f9aa32 - uVar2 * uVar10) * 0x10);
    puVar8 = puVar6;
  }
  uVar10 = *puVar8;
  if (uVar10 == 0) {
    return findElementWithHash_nullElement._16_8_;
  }
  puVar9 = (undefined1 *)(puVar6 + 2);
LAB_01049038:
  puVar9 = *(undefined1 **)puVar9;
  uVar10 = uVar10 - 1;
  pcVar7 = "sqlite_temp_master";
  pbVar18 = *(byte **)((long)puVar9 + 0x18);
  do {
    bVar3 = *pbVar18;
    if (bVar3 == *pcVar7) {
      if (bVar3 == 0) goto LAB_01049084;
    }
    else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[(byte)*pcVar7]) break;
    pbVar18 = pbVar18 + 1;
    pcVar7 = pcVar7 + 1;
  } while( true );
  if (uVar10 == 0) {
    puVar9 = findElementWithHash_nullElement;
LAB_01049084:
    return *(long *)((long)puVar9 + 0x10);
  }
  goto LAB_01049038;
LAB_01048b84:
  if (uVar10 == 0) goto code_r0x01048b88;
  goto LAB_01048b40;
code_r0x01048b88:
  puVar9 = findElementWithHash_nullElement;
  goto LAB_01048934;
LAB_01048de4:
  if (uVar10 == 0) goto code_r0x01048de8;
  goto LAB_01048da0;
code_r0x01048de8:
  puVar9 = findElementWithHash_nullElement;
  goto LAB_01048ba8;
LAB_01048c8c:
  if (uVar10 == 0) goto LAB_01048c90;
  goto LAB_01048c48;
code_r0x01048d10:
  pbVar18 = (byte *)0x100431d;
  do {
    uVar10 = (uint)*param_2;
    if (uVar10 == *pbVar18) {
      if (uVar10 == 0) {
        pcVar7 = "sqlite_temp_master";
        puVar6 = puVar8;
LAB_01049008:
        lVar11 = sqlite3HashFind(puVar6,pcVar7);
        return lVar11;
      }
    }
    else if (sqlite3UpperToLower[uVar10] != sqlite3UpperToLower[(uint)*pbVar18]) goto LAB_01048fb8;
    param_2 = param_2 + 1;
    pbVar18 = pbVar18 + 1;
  } while( true );
}

