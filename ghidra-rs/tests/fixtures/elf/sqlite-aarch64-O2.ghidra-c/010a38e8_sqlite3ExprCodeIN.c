
void sqlite3ExprCodeIN(long *param_1,long param_2,int param_3,int param_4)

{
  byte bVar1;
  uint uVar2;
  int iVar3;
  undefined1 uVar4;
  char cVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  byte *pbVar9;
  ____u8 dest;
  long lVar10;
  ulong uVar11;
  undefined8 uVar12;
  char *pcVar13;
  int iVar14;
  undefined4 uVar15;
  char *pcVar16;
  ulong uVar17;
  byte *pbVar18;
  char cVar19;
  ushort uVar20;
  int iVar21;
  uint uVar22;
  ulong uVar23;
  undefined4 *puVar24;
  long lVar25;
  undefined8 *puVar26;
  undefined1 *puVar27;
  byte bVar28;
  byte *pbVar29;
  int iVar30;
  ulong uVar31;
  long *plVar32;
  int iVar33;
  ____u8 puVar34;
  int *piVar35;
  char *pcVar36;
  int local_70;
  undefined4 local_6c;
  undefined4 local_68;
  int local_64;
  
  uVar4 = *(undefined1 *)((long)param_1 + 0x23);
  pcVar36 = *(char **)(param_2 + 0x10);
  local_64 = 0;
  local_6c = 0;
  iVar6 = sqlite3ExprCheckIN();
  if (iVar6 != 0) {
    return;
  }
  pbVar9 = (byte *)exprINAffinity(param_1,param_2);
  pcVar16 = *(char **)(param_2 + 0x10);
  cVar5 = *pcVar16;
  if (cVar5 == -0x51) {
    cVar5 = pcVar16[2];
  }
  if (cVar5 == -0x50) {
LAB_010a3988:
    uVar23 = (ulong)**(uint **)(pcVar16 + 0x20);
  }
  else {
    if (cVar5 == -0x77) {
      pcVar16 = *(char **)(pcVar16 + 0x20);
      goto LAB_010a3988;
    }
    uVar23 = 1;
  }
  iVar6 = (int)uVar23;
  lVar10 = (long)iVar6 + (long)iVar6 * 4;
  if (*param_1 == 0) {
    dest = (____u8)sqlite3Malloc(lVar10 + 1);
  }
  else {
    dest = (____u8)sqlite3DbMallocRawNN(*param_1,lVar10 + 1);
  }
  if (dest != (____u8)0x0) {
    fastMemset(dest,0,lVar10 + 1);
  }
  lVar10 = *param_1;
  if (*(char *)(lVar10 + 99) == '\0') {
    piVar35 = &local_64;
    plVar32 = (long *)param_1[2];
    if (param_3 == param_4) {
      piVar35 = (int *)0x0;
    }
    iVar7 = sqlite3FindInIndex(param_1,param_2,3,piVar35,dest,&local_6c);
    cVar5 = *pcVar36;
    *(undefined1 *)((long)param_1 + 0x23) = 0;
    cVar19 = cVar5;
    if (cVar5 == -0x51) {
      cVar19 = pcVar36[2];
    }
    pcVar16 = pcVar36;
    if (cVar19 == -0x50) {
LAB_010a3a38:
      uVar22 = **(uint **)(pcVar16 + 0x20);
      uVar31 = (ulong)uVar22;
      if (uVar22 == 1) goto LAB_010a3a48;
      local_68 = 0;
      if (cVar5 == -0x77) {
        uVar11 = sqlite3CodeSubselect(param_1,pcVar36);
        goto LAB_010a3a58;
      }
      uVar2 = (int)param_1[7] + 1;
      uVar11 = (ulong)uVar2;
      *(uint *)(param_1 + 7) = (int)param_1[7] + uVar22;
      if (0 < (int)uVar22) {
        lVar10 = 8;
        do {
          sqlite3ExprCodeFactorable
                    (param_1,*(undefined8 *)(*(long *)(pcVar36 + 0x20) + lVar10),uVar11);
          uVar31 = uVar31 - 1;
          uVar11 = (ulong)((int)uVar11 + 1);
          lVar10 = lVar10 + 0x18;
        } while (uVar31 != 0);
        uVar11 = (ulong)uVar2;
      }
    }
    else {
      if (cVar19 == -0x77) {
        pcVar16 = *(char **)(pcVar36 + 0x20);
        goto LAB_010a3a38;
      }
LAB_010a3a48:
      uVar11 = sqlite3ExprCodeTemp(param_1,pcVar36,&local_68);
LAB_010a3a58:
      uVar11 = uVar11 & 0xffffffff;
    }
    *(undefined1 *)((long)param_1 + 0x23) = uVar4;
    iVar30 = (int)uVar11;
    uVar31 = uVar11;
    if (iVar6 < 1) {
      uVar17 = 0;
LAB_010a3abc:
      if ((int)uVar17 != iVar6) {
        if (iVar6 == 1) {
          if (*(char *)((long)param_1 + 0x1f) == '\0') {
            uVar22 = (int)param_1[7] + 1;
            uVar31 = (ulong)uVar22;
            *(uint *)(param_1 + 7) = uVar22;
          }
          else {
            bVar1 = *(char *)((long)param_1 + 0x1f) - 1;
            *(byte *)((long)param_1 + 0x1f) = bVar1;
            uVar31 = (ulong)*(uint *)((long)param_1 + (ulong)bVar1 * 4 + 200);
          }
        }
        else {
          if ((int)param_1[5] < iVar6) {
            uVar22 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = (int)param_1[7] + iVar6;
          }
          else {
            uVar22 = *(uint *)((long)param_1 + 0x2c);
            *(int *)(param_1 + 5) = (int)param_1[5] - iVar6;
            *(uint *)((long)param_1 + 0x2c) = uVar22 + iVar6;
          }
          uVar31 = (ulong)uVar22;
          if (iVar6 < 1) goto LAB_010a3c20;
        }
        uVar17 = uVar23;
        puVar34 = dest;
        do {
          iVar8 = (int)plVar32[0x13];
          iVar14 = *(int *)puVar34 + (int)uVar31;
          if (iVar8 < *(int *)((long)plVar32 + 0x9c)) {
            puVar24 = (undefined4 *)(plVar32[0x12] + (long)iVar8 * 0x18);
            *(int *)(plVar32 + 0x13) = iVar8 + 1;
            *puVar24 = 0x4e;
            puVar24[1] = (int)uVar11;
            puVar24[2] = iVar14;
            puVar24[3] = 0;
            *(undefined8 *)(puVar24 + 4) = 0;
          }
          else {
            growOp3(plVar32,0x4e,uVar11,iVar14,0);
          }
          uVar17 = uVar17 - 1;
          uVar11 = (ulong)((int)uVar11 + 1);
          puVar34 = puVar34 + 4;
        } while (uVar17 != 0);
      }
    }
    else {
      uVar17 = 0;
      do {
        if (uVar17 != *(uint *)(dest + uVar17 * 4)) goto LAB_010a3abc;
        uVar17 = uVar17 + 1;
      } while (uVar23 != uVar17);
    }
LAB_010a3c20:
    iVar14 = (int)uVar31;
    if (iVar7 == 5) {
      iVar6 = *(int *)((long)param_1 + 0x44);
      uVar12 = *(undefined8 *)(param_2 + 0x10);
      *(int *)((long)param_1 + 0x44) = iVar6 + -1;
      piVar35 = *(int **)(param_2 + 0x20);
      uVar12 = sqlite3ExprCollSeq(param_1,uVar12);
      if (param_3 == param_4) {
        iVar7 = 0;
      }
      else {
        if (*(char *)((long)param_1 + 0x1f) == '\0') {
          iVar7 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = iVar7;
        }
        else {
          bVar1 = *(char *)((long)param_1 + 0x1f) - 1;
          *(byte *)((long)param_1 + 0x1f) = bVar1;
          iVar7 = *(int *)((long)param_1 + (ulong)bVar1 * 4 + 200);
        }
        iVar8 = (int)plVar32[0x13];
        if (iVar8 < *(int *)((long)plVar32 + 0x9c)) {
          puVar24 = (undefined4 *)(plVar32[0x12] + (long)iVar8 * 0x18);
          *(int *)(plVar32 + 0x13) = iVar8 + 1;
          *puVar24 = 0x66;
          puVar24[1] = iVar14;
          puVar24[2] = iVar14;
          puVar24[3] = iVar7;
          *(undefined8 *)(puVar24 + 4) = 0;
        }
        else {
          growOp3(plVar32,0x66,uVar31,uVar31,iVar7);
        }
      }
      if (0 < *piVar35) {
        lVar10 = 0;
        do {
          pbVar18 = (byte *)(piVar35 + lVar10 * 6 + 2);
          iVar8 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)pbVar18,&local_70);
          if (iVar7 != 0) {
            while( true ) {
              pbVar18 = *(byte **)pbVar18;
              bVar1 = *pbVar18;
              if (1 < bVar1 - 0xac) break;
              pbVar18 = pbVar18 + 0x10;
            }
            if (bVar1 == 0xaf) {
              bVar1 = pbVar18[2];
            }
            uVar22 = (uint)bVar1;
            if (((2 < uVar22 - 0x98) && (uVar22 != 0x74)) &&
               (((uVar22 != 0xa6 ||
                 (((pbVar18[6] >> 4 & 1) != 0 || (*(long *)(pbVar18 + 0x40) == 0)))) ||
                ((-1 < (long)*(short *)(pbVar18 + 0x30) &&
                 ((lVar25 = *(long *)(*(long *)(pbVar18 + 0x40) + 8), lVar25 != 0 &&
                  ((*(byte *)(lVar25 + (long)*(short *)(pbVar18 + 0x30) * 0x10 + 8) & 0xf) == 0)))))
                ))) {
              iVar21 = (int)plVar32[0x13];
              if (iVar21 < *(int *)((long)plVar32 + 0x9c)) {
                puVar24 = (undefined4 *)(plVar32[0x12] + (long)iVar21 * 0x18);
                *(int *)(plVar32 + 0x13) = iVar21 + 1;
                *puVar24 = 0x66;
                puVar24[1] = iVar7;
                puVar24[2] = iVar8;
                puVar24[3] = iVar7;
                *(undefined8 *)(puVar24 + 4) = 0;
              }
              else {
                growOp3(plVar32,0x66,iVar7,iVar8,iVar7);
              }
            }
          }
          if ((local_70 != 0) && (bVar1 = *(byte *)((long)param_1 + 0x1f), bVar1 < 8)) {
            *(byte *)((long)param_1 + 0x1f) = bVar1 + 1;
            *(int *)((long)param_1 + (ulong)bVar1 * 4 + 200) = local_70;
          }
          if ((param_3 == param_4) && ((long)*piVar35 + -1 <= lVar10)) {
            uVar15 = 0x32;
            if (iVar14 != iVar8) {
              uVar15 = 0x34;
            }
            sqlite3VdbeAddOp4(plVar32,uVar15,iVar14,param_3,iVar8,uVar12,0xfffffffe);
            uVar22 = *(uint *)(plVar32 + 0x13);
            if (0 < (int)uVar22) {
              uVar20 = *pbVar9 | 0x10;
              goto LAB_010a3f14;
            }
          }
          else {
            uVar15 = 0x33;
            if (iVar14 != iVar8) {
              uVar15 = 0x35;
            }
            sqlite3VdbeAddOp4(plVar32,uVar15,iVar14,iVar6 + -1,iVar8,uVar12,0xfffffffe);
            uVar22 = *(uint *)(plVar32 + 0x13);
            if (0 < (int)uVar22) {
              uVar20 = (ushort)*pbVar9;
LAB_010a3f14:
              *(ushort *)(plVar32[0x12] + (ulong)uVar22 * 0x18 + -0x16) = uVar20;
            }
          }
          lVar10 = lVar10 + 1;
        } while (lVar10 < *piVar35);
      }
      if (iVar7 != 0) {
        iVar8 = (int)plVar32[0x13];
        if (iVar8 < *(int *)((long)plVar32 + 0x9c)) {
          puVar24 = (undefined4 *)(plVar32[0x12] + (long)iVar8 * 0x18);
          *(int *)(plVar32 + 0x13) = iVar8 + 1;
          *puVar24 = 0x32;
          puVar24[1] = iVar7;
          puVar24[2] = param_4;
          puVar24[3] = 0;
          *(undefined8 *)(puVar24 + 4) = 0;
        }
        else {
          growOp3(plVar32,0x32,iVar7,param_4,0);
        }
        iVar8 = (int)plVar32[0x13];
        if (iVar8 < *(int *)((long)plVar32 + 0x9c)) {
          puVar26 = (undefined8 *)(plVar32[0x12] + (long)iVar8 * 0x18);
          *(int *)(plVar32 + 0x13) = iVar8 + 1;
          *puVar26 = 0xb;
          *(int *)(puVar26 + 1) = param_3;
          *(undefined4 *)((long)puVar26 + 0xc) = 0;
          puVar26[2] = 0;
        }
        else {
          growOp3(plVar32,0xb,0,param_3,0);
        }
      }
      lVar10 = plVar32[3];
      if (*(int *)(lVar10 + 0x44) + *(int *)(lVar10 + 0x48) < 0) {
        resizeResolveLabel(lVar10,plVar32);
      }
      else {
        *(int *)(*(long *)(lVar10 + 0x50) + (long)-iVar6 * 4) = (int)plVar32[0x13];
      }
      if (iVar7 != 0) {
        bVar1 = *(byte *)((long)param_1 + 0x1f);
        if (bVar1 < 8) {
          *(byte *)((long)param_1 + 0x1f) = bVar1 + 1;
          *(int *)((long)param_1 + (ulong)bVar1 * 4 + 200) = iVar7;
        }
      }
    }
    else {
      if (param_3 == param_4) {
        iVar21 = 0;
        iVar8 = (int)param_1[6];
        iVar33 = param_3;
      }
      else {
        iVar21 = *(int *)((long)param_1 + 0x44) + -1;
        *(int *)((long)param_1 + 0x44) = iVar21;
        iVar8 = (int)param_1[6];
        iVar33 = iVar21;
      }
      if (iVar8 == 0) {
        if (0 < iVar6) {
          uVar11 = 0;
          do {
            pbVar18 = *(byte **)(param_2 + 0x10);
            bVar1 = *pbVar18;
            bVar28 = bVar1;
            if (bVar1 == 0xaf) {
              bVar28 = pbVar18[2];
            }
            pbVar29 = pbVar18;
            if (bVar28 == 0xb0) {
LAB_010a3d34:
              if (1 < **(int **)(pbVar29 + 0x20)) {
                if ((bVar1 == 0x89) || (pbVar18[2] == 0x89)) {
                  pbVar18 = *(byte **)(pbVar18 + 0x20);
                }
                pbVar18 = *(byte **)(*(long *)(pbVar18 + 0x20) + uVar11 * 0x18 + 8);
              }
            }
            else if (bVar28 == 0x89) {
              pbVar29 = *(byte **)(pbVar18 + 0x20);
              goto LAB_010a3d34;
            }
            lVar10 = *param_1;
            if (*(char *)(lVar10 + 99) != '\0') goto LAB_010a450c;
            while( true ) {
              bVar1 = *pbVar18;
              if (1 < bVar1 - 0xac) break;
              pbVar18 = *(byte **)(pbVar18 + 0x10);
            }
            if (bVar1 == 0xaf) {
              bVar1 = pbVar18[2];
            }
            uVar22 = (uint)bVar1;
            if (((2 < uVar22 - 0x98) && (uVar22 != 0x74)) &&
               (((uVar22 != 0xa6 ||
                 (((pbVar18[6] >> 4 & 1) != 0 || (*(long *)(pbVar18 + 0x40) == 0)))) ||
                ((-1 < (long)*(short *)(pbVar18 + 0x30) &&
                 ((lVar10 = *(long *)(*(long *)(pbVar18 + 0x40) + 8), lVar10 != 0 &&
                  ((*(byte *)(lVar10 + (long)*(short *)(pbVar18 + 0x30) * 0x10 + 8) & 0xf) == 0)))))
                ))) {
              iVar8 = (int)plVar32[0x13];
              if (iVar8 < *(int *)((long)plVar32 + 0x9c)) {
                puVar24 = (undefined4 *)(plVar32[0x12] + (long)iVar8 * 0x18);
                *(int *)(plVar32 + 0x13) = iVar8 + 1;
                *puVar24 = 0x32;
                puVar24[1] = (int)uVar11 + iVar14;
                puVar24[2] = iVar33;
                puVar24[3] = 0;
                *(undefined8 *)(puVar24 + 4) = 0;
              }
              else {
                growOp3(plVar32,0x32,uVar11 + uVar31,iVar33,0);
              }
            }
            uVar11 = uVar11 + 1;
          } while (uVar11 != uVar23);
        }
        uVar15 = local_6c;
        if (iVar7 == 1) {
          sqlite3VdbeAddOp3(plVar32,0x20,local_6c,param_3);
          iVar7 = sqlite3VdbeAddOp0(plVar32,0xb);
        }
        else {
          sqlite3VdbeAddOp4(plVar32,0x5e,uVar31,uVar23,0,pbVar9,uVar23);
          uVar15 = local_6c;
          if (param_3 == param_4) {
            sqlite3VdbeAddOp4Int(plVar32,0x1e,local_6c,param_3,uVar31,uVar23);
            goto LAB_010a44dc;
          }
          iVar7 = sqlite3VdbeAddOp4Int(plVar32,0x1f,local_6c,0,uVar31,uVar23);
        }
        if ((iVar6 == 1) && (local_64 != 0)) {
          sqlite3VdbeAddOp2(plVar32,0x33,local_64,param_3);
        }
        if (param_3 == param_4) {
          sqlite3VdbeGoto(plVar32,param_3);
        }
        if (iVar21 != 0) {
          sqlite3VdbeResolveLabel(plVar32);
        }
        iVar8 = sqlite3VdbeAddOp2(plVar32,0x26,uVar15,param_3);
        if (iVar6 < 2) {
          iVar21 = param_3;
          if (0 < iVar6) goto LAB_010a42a0;
LAB_010a448c:
          sqlite3VdbeAddOp2(plVar32,0xb,0,param_4);
        }
        else {
          iVar21 = *(int *)((long)param_1 + 0x44) + -1;
          *(int *)((long)param_1 + 0x44) = iVar21;
LAB_010a42a0:
          uVar11 = 0;
          lVar10 = 8;
          do {
            if (*(char *)((long)param_1 + 0x1f) == '\0') {
              iVar33 = (int)param_1[7] + 1;
              *(int *)(param_1 + 7) = iVar33;
            }
            else {
              bVar1 = *(char *)((long)param_1 + 0x1f) - 1;
              *(byte *)((long)param_1 + 0x1f) = bVar1;
              iVar33 = *(int *)((long)param_1 + (ulong)bVar1 * 4 + 200);
            }
            cVar5 = *pcVar36;
            cVar19 = cVar5;
            if (cVar5 == -0x51) {
              cVar19 = pcVar36[2];
            }
            pcVar16 = pcVar36;
            pcVar13 = pcVar36;
            if (cVar19 == -0x50) {
LAB_010a432c:
              if (1 < **(int **)(pcVar16 + 0x20)) {
                if ((cVar5 == -0x77) || (pcVar16 = pcVar36, pcVar36[2] == -0x77)) {
                  pcVar16 = *(char **)(pcVar36 + 0x20);
                }
                pcVar13 = *(char **)(*(long *)(pcVar16 + 0x20) + lVar10);
              }
            }
            else if (cVar19 == -0x77) {
              pcVar16 = *(char **)(pcVar36 + 0x20);
              goto LAB_010a432c;
            }
            uVar12 = sqlite3ExprCollSeq(param_1,pcVar13);
            iVar3 = (int)plVar32[0x13];
            if (iVar3 < *(int *)((long)plVar32 + 0x9c)) {
              puVar24 = (undefined4 *)(plVar32[0x12] + (long)iVar3 * 0x18);
              *(int *)(plVar32 + 0x13) = iVar3 + 1;
              *puVar24 = 0x5c;
              puVar24[1] = uVar15;
              puVar24[2] = (int)uVar11;
              puVar24[3] = iVar33;
              *(undefined8 *)(puVar24 + 4) = 0;
            }
            else {
              growOp3(plVar32,0x5c,uVar15,uVar11 & 0xffffffff,iVar33);
            }
            sqlite3VdbeAddOp4(plVar32,0x34,uVar31,iVar21,iVar33,uVar12,0xfffffffe);
            if ((iVar33 != 0) && (bVar1 = *(byte *)((long)param_1 + 0x1f), bVar1 < 8)) {
              *(byte *)((long)param_1 + 0x1f) = bVar1 + 1;
              *(int *)((long)param_1 + (ulong)bVar1 * 4 + 200) = iVar33;
            }
            uVar11 = uVar11 + 1;
            uVar31 = (ulong)((int)uVar31 + 1);
            lVar10 = lVar10 + 0x18;
          } while (uVar23 != uVar11);
          sqlite3VdbeAddOp2(plVar32,0xb,0,param_4);
          if (1 < iVar6) {
            sqlite3VdbeResolveLabel(plVar32,iVar21);
            sqlite3VdbeAddOp2(plVar32,5,uVar15,iVar8 + 1);
            param_4 = param_3;
            goto LAB_010a448c;
          }
        }
        if (*(char *)(*plVar32 + 99) == '\0') {
          iVar6 = (int)plVar32[0x13] + -1;
          if (-1 < iVar7) {
            iVar6 = iVar7;
          }
          puVar27 = (undefined1 *)(plVar32[0x12] + (long)iVar6 * 0x18);
        }
        else {
          puVar27 = &sqlite3VdbeGetOp_dummy;
        }
        *(int *)(puVar27 + 8) = (int)plVar32[0x13];
      }
    }
LAB_010a44dc:
    if ((iVar14 != iVar30) && (iVar14 != 0)) {
      bVar1 = *(byte *)((long)param_1 + 0x1f);
      if (bVar1 < 8) {
        *(byte *)((long)param_1 + 0x1f) = bVar1 + 1;
        *(int *)((long)param_1 + (ulong)bVar1 * 4 + 200) = iVar14;
      }
    }
    lVar10 = *param_1;
  }
LAB_010a450c:
  if (dest != (____u8)0x0) {
    if (lVar10 == 0) {
LAB_010a454c:
      if (sqlite3Config != 0) {
        iVar6 = (*DAT_01118580)(dest);
        sqlite3Stat = sqlite3Stat - iVar6;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(dest);
    }
    else if (*(long *)(lVar10 + 0x2f8) == 0) {
      if (*(____u8 *)(lVar10 + 0x1e8) <= dest) goto LAB_010a454c;
      if (dest < *(____u8 *)(lVar10 + 0x1d8)) {
        if (dest < *(____u8 *)(lVar10 + 0x1e0)) goto LAB_010a454c;
        uVar12 = *(undefined8 *)(lVar10 + 0x1c0);
        *(____u8 *)(lVar10 + 0x1c0) = dest;
        *(undefined8 *)dest = uVar12;
      }
      else {
        uVar12 = *(undefined8 *)(lVar10 + 0x1d0);
        *(____u8 *)(lVar10 + 0x1d0) = dest;
        *(undefined8 *)dest = uVar12;
      }
    }
    else {
      measureAllocationSize(lVar10,dest);
    }
  }
  if (pbVar9 == (byte *)0x0) {
    return;
  }
  lVar10 = *param_1;
  if (lVar10 != 0) {
    if (*(long *)(lVar10 + 0x2f8) != 0) {
      measureAllocationSize(lVar10,pbVar9);
      return;
    }
    if (pbVar9 < *(byte **)(lVar10 + 0x1e8)) {
      if (pbVar9 < *(byte **)(lVar10 + 0x1d8)) {
        if (pbVar9 < *(byte **)(lVar10 + 0x1e0)) goto LAB_010a45dc;
        uVar12 = *(undefined8 *)(lVar10 + 0x1c0);
        *(byte **)(lVar10 + 0x1c0) = pbVar9;
      }
      else {
        uVar12 = *(undefined8 *)(lVar10 + 0x1d0);
        *(byte **)(lVar10 + 0x1d0) = pbVar9;
      }
      *(undefined8 *)pbVar9 = uVar12;
      return;
    }
  }
LAB_010a45dc:
  if (sqlite3Config != 0) {
    iVar6 = (*DAT_01118580)(pbVar9);
    sqlite3Stat = sqlite3Stat - iVar6;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(pbVar9);
  return;
}

