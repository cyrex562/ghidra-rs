
void sqlite3WhereEnd(long *param_1)

{
  bool bVar1;
  int iVar2;
  long *plVar3;
  long lVar4;
  uint uVar5;
  byte bVar6;
  char cVar7;
  ushort uVar8;
  long lVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  long lVar13;
  int *piVar14;
  undefined8 uVar15;
  undefined4 uVar16;
  long *plVar17;
  char *pcVar18;
  undefined4 uVar19;
  undefined1 *puVar20;
  char *pcVar21;
  uint uVar22;
  ushort *puVar23;
  ulong uVar24;
  long lVar25;
  undefined4 *puVar26;
  undefined1 uVar27;
  undefined8 *puVar28;
  long *plVar29;
  uint uVar30;
  long lVar31;
  long *plVar32;
  long lVar33;
  int iVar34;
  
  plVar3 = (long *)*param_1;
  lVar4 = param_1[1];
  plVar32 = (long *)plVar3[2];
  lVar25 = *plVar3;
  lVar9 = plVar32[0x13];
  if ((ulong)*(byte *)(param_1 + 8) != 0) {
    uVar24 = (ulong)*(byte *)(param_1 + 8);
    do {
      plVar29 = param_1 + (uVar24 - 1) * 0xc + 0x6b;
      lVar33 = plVar29[10];
      if (*(char *)((long)plVar29 + 0x35) == -0x4d) {
        lVar13 = plVar32[3];
        if (*(int *)(lVar13 + 0x44) + *(int *)(lVar13 + 0x48) < 0) {
          resizeResolveLabel(lVar13,plVar32);
          bVar6 = *(byte *)(lVar33 + 0x29);
        }
        else {
          *(int *)(*(long *)(lVar13 + 0x50) + (long)(int)~*(uint *)(plVar29 + 3) * 4) =
               (int)plVar32[0x13];
          bVar6 = *(byte *)(lVar33 + 0x29);
        }
      }
      else {
        if ((((*(char *)((long)param_1 + 0x43) == '\x02') && (uVar24 == *(byte *)(param_1 + 8))) &&
            ((*(byte *)(lVar33 + 0x29) >> 1 & 1) != 0)) &&
           ((*(ushort *)(*(long *)(lVar33 + 0x20) + 99) >> 7 & 1) != 0)) {
          uVar8 = *(ushort *)(lVar33 + 0x1e);
          uVar30 = (uint)uVar8;
          if ((uVar8 == 0) ||
             (*(short *)(*(long *)(*(long *)(lVar33 + 0x20) + 0x10) + (ulong)(uint)uVar8 * 2) < 0x24
             )) goto LAB_010beb80;
          iVar12 = 0;
          iVar11 = (int)plVar3[7] + 1;
          iVar34 = iVar11;
          do {
            iVar2 = (int)plVar32[0x13];
            lVar13 = plVar29[1];
            if (iVar2 < *(int *)((long)plVar32 + 0x9c)) {
              puVar26 = (undefined4 *)(plVar32[0x12] + (long)iVar2 * 0x18);
              *(int *)(plVar32 + 0x13) = iVar2 + 1;
              *puVar26 = 0x5c;
              puVar26[1] = (int)lVar13;
              puVar26[2] = iVar12;
              puVar26[3] = iVar34;
              *(undefined8 *)(puVar26 + 4) = 0;
            }
            else {
              growOp3(plVar32,0x5c,(int)lVar13,iVar12,iVar34);
            }
            uVar30 = uVar30 - 1;
            iVar12 = iVar12 + 1;
            iVar34 = iVar34 + 1;
          } while (uVar30 != 0);
          iVar12 = (int)plVar32[0x13];
          iVar34 = *(int *)((long)plVar32 + 0x9c);
          lVar13 = plVar29[1];
          uVar27 = 0x17;
          if (*(char *)((long)plVar29 + 0x35) != '\x04') {
            uVar27 = 0x1a;
          }
          *(uint *)(plVar3 + 7) = (uint)uVar8 + (int)plVar3[7] + 1;
          if (iVar12 < iVar34) {
            puVar20 = (undefined1 *)(plVar32[0x12] + (long)iVar12 * 0x18);
            *(int *)(plVar32 + 0x13) = iVar12 + 1;
            *puVar20 = uVar27;
            *(undefined2 *)(puVar20 + 2) = 0;
            *(int *)(puVar20 + 4) = (int)lVar13;
            *(undefined4 *)(puVar20 + 8) = 0;
            *(int *)(puVar20 + 0xc) = iVar11;
            *(undefined8 *)(puVar20 + 0x10) = 0;
            puVar20[1] = 0;
          }
          else {
            iVar12 = growOp3(plVar32,uVar27,(int)lVar13,0,iVar11);
          }
          if (*(char *)(*plVar32 + 99) == '\0') {
            lVar13 = plVar32[0x12] + (long)iVar12 * 0x18;
            *(undefined1 *)(lVar13 + 1) = 0xfd;
            *(uint *)(lVar13 + 0x10) = (uint)uVar8;
          }
          iVar11 = (int)plVar32[0x13];
          uVar19 = *(undefined4 *)((long)plVar29 + 0x3c);
          if (iVar11 < *(int *)((long)plVar32 + 0x9c)) {
            puVar28 = (undefined8 *)(plVar32[0x12] + (long)iVar11 * 0x18);
            *(int *)(plVar32 + 0x13) = iVar11 + 1;
            *puVar28 = 0x10000000b;
            *(undefined4 *)(puVar28 + 1) = uVar19;
            *(undefined4 *)((long)puVar28 + 0xc) = 0;
            puVar28[2] = 0;
          }
          else {
            growOp3(plVar32,0xb,1,uVar19,0);
          }
        }
        else {
LAB_010beb80:
          iVar12 = 0;
        }
        lVar13 = plVar32[3];
        if (*(int *)(lVar13 + 0x44) + *(int *)(lVar13 + 0x48) < 0) {
          resizeResolveLabel(lVar13,plVar32);
          iVar11 = (int)plVar32[0x13];
        }
        else {
          iVar11 = (int)plVar32[0x13];
          *(int *)(*(long *)(lVar13 + 0x50) + (long)(int)~*(uint *)(plVar29 + 3) * 4) = iVar11;
        }
        uVar27 = *(undefined1 *)((long)plVar29 + 0x35);
        bVar6 = *(byte *)((long)plVar29 + 0x36);
        lVar13 = plVar29[7];
        uVar19 = *(undefined4 *)((long)plVar29 + 0x3c);
        if (iVar11 < *(int *)((long)plVar32 + 0x9c)) {
          puVar20 = (undefined1 *)(plVar32[0x12] + (long)iVar11 * 0x18);
          *(int *)(plVar32 + 0x13) = iVar11 + 1;
          *puVar20 = uVar27;
          *(undefined2 *)(puVar20 + 2) = 0;
          *(int *)(puVar20 + 4) = (int)lVar13;
          *(undefined4 *)(puVar20 + 8) = uVar19;
          *(uint *)(puVar20 + 0xc) = (uint)bVar6;
          *(undefined8 *)(puVar20 + 0x10) = 0;
          puVar20[1] = 0;
        }
        else {
          growOp3(plVar32);
        }
        uVar30 = *(uint *)(plVar32 + 0x13);
        if (0 < (int)uVar30) {
          *(ushort *)(plVar32[0x12] + (ulong)uVar30 * 0x18 + -0x16) =
               (ushort)*(byte *)((long)plVar29 + 0x37);
        }
        if (*(int *)((long)plVar29 + 0x24) != 0) {
          lVar13 = plVar32[3];
          if (*(int *)(lVar13 + 0x44) + *(int *)(lVar13 + 0x48) < 0) {
            resizeResolveLabel(lVar13,plVar32);
          }
          else {
            *(uint *)(*(long *)(lVar13 + 0x50) + (long)(int)~*(uint *)(plVar29 + 5) * 4) = uVar30;
          }
          iVar11 = (int)plVar32[0x13];
          uVar19 = *(undefined4 *)((long)plVar29 + 0x24);
          iVar34 = *(int *)((long)plVar29 + 0x3c) + -1;
          if (iVar11 < *(int *)((long)plVar32 + 0x9c)) {
            puVar26 = (undefined4 *)(plVar32[0x12] + (long)iVar11 * 0x18);
            *(int *)(plVar32 + 0x13) = iVar11 + 1;
            *puVar26 = 0x3c;
            puVar26[1] = uVar19;
            puVar26[2] = iVar34;
            puVar26[3] = 0;
            *(undefined8 *)(puVar26 + 4) = 0;
          }
          else {
            growOp3(plVar32,0x3c,uVar19,iVar34,0);
          }
        }
        if (iVar12 == 0) {
          bVar6 = *(byte *)(lVar33 + 0x29);
        }
        else {
          puVar20 = &sqlite3VdbeGetOp_dummy;
          if (*(char *)(*plVar32 + 99) == '\0') {
            iVar11 = (int)plVar32[0x13] + -1;
            if (-1 < iVar12) {
              iVar11 = iVar12;
            }
            puVar20 = (undefined1 *)(plVar32[0x12] + (long)iVar11 * 0x18);
          }
          *(int *)(puVar20 + 8) = (int)plVar32[0x13];
          bVar6 = *(byte *)(lVar33 + 0x29);
        }
      }
      if (((bVar6 >> 3 & 1) != 0) && (0 < (int)plVar29[8])) {
        lVar13 = plVar32[3];
        if (*(int *)(lVar13 + 0x44) + *(int *)(lVar13 + 0x48) < 0) {
          resizeResolveLabel(lVar13,plVar32);
        }
        else {
          *(int *)(*(long *)(lVar13 + 0x50) + (long)(int)~*(uint *)(plVar29 + 2) * 4) =
               (int)plVar32[0x13];
        }
        uVar30 = *(uint *)(plVar29 + 8);
        if (0 < (int)uVar30) {
          iVar11 = (int)plVar32[0x13];
          iVar12 = uVar30 + 1;
          cVar7 = *(char *)(*plVar32 + 99);
          piVar14 = (int *)(plVar29[9] + (ulong)uVar30 * 0x14 + -8);
          do {
            puVar20 = &sqlite3VdbeGetOp_dummy;
            if (cVar7 == '\0') {
              iVar34 = iVar11 + -1;
              if (-2 < piVar14[-2]) {
                iVar34 = piVar14[-2] + 1;
              }
              puVar20 = (undefined1 *)(plVar32[0x12] + (long)iVar34 * 0x18);
            }
            iVar34 = piVar14[1];
            *(int *)(puVar20 + 8) = iVar11;
            if ((char)iVar34 != -0x4d) {
              if (*piVar14 != 0) {
                uVar30 = *(uint *)(lVar33 + 0x28) & 0x40400;
                if ((int)*plVar29 != 0) {
                  iVar2 = piVar14[-3];
                  iVar34 = iVar11;
                  if (uVar30 == 0x40000) {
                    iVar34 = iVar11 + 1;
                  }
                  if (iVar11 < *(int *)((long)plVar32 + 0x9c)) {
                    puVar26 = (undefined4 *)(plVar32[0x12] + (long)iVar11 * 0x18);
                    *(int *)(plVar32 + 0x13) = iVar11 + 1;
                    *puVar26 = 0x1b;
                    puVar26[1] = iVar2;
                    puVar26[2] = iVar34 + 2;
                    puVar26[3] = 0;
                    *(undefined8 *)(puVar26 + 4) = 0;
                  }
                  else {
                    growOp3(plVar32,0x1b,iVar2,iVar34 + 2,0);
                  }
                }
                iVar11 = (int)plVar32[0x13];
                if (uVar30 == 0x40000) {
                  lVar13 = plVar29[1];
                  iVar34 = piVar14[-1];
                  iVar2 = *piVar14;
                  if (iVar11 < *(int *)((long)plVar32 + 0x9c)) {
                    puVar26 = (undefined4 *)(plVar32[0x12] + (long)iVar11 * 0x18);
                    *(int *)(plVar32 + 0x13) = iVar11 + 1;
                    *puVar26 = 0x1c;
                    puVar26[1] = (int)lVar13;
                    puVar26[2] = iVar11 + 2;
                    puVar26[3] = iVar34;
                    *(undefined8 *)(puVar26 + 4) = 0;
                  }
                  else {
                    iVar11 = growOp3(plVar32,0x1c);
                  }
                  if (*(char *)(*plVar32 + 99) == '\0') {
                    lVar13 = plVar32[0x12] + (long)iVar11 * 0x18;
                    *(int *)(lVar13 + 0x10) = iVar2;
                    lVar31 = *plVar32;
                    iVar11 = (int)plVar32[0x13];
                    *(undefined1 *)(lVar13 + 1) = 0xfd;
                    if (*(char *)(lVar31 + 99) == '\0') {
                      iVar34 = iVar11 + -1;
                      if (-2 < piVar14[-2]) {
                        iVar34 = piVar14[-2] + 1;
                      }
                      puVar20 = (undefined1 *)(plVar32[0x12] + (long)iVar34 * 0x18);
                    }
                    else {
                      puVar20 = &sqlite3VdbeGetOp_dummy;
                    }
                  }
                  else {
                    iVar11 = (int)plVar32[0x13];
                    puVar20 = &sqlite3VdbeGetOp_dummy;
                  }
                  *(int *)(puVar20 + 8) = iVar11;
                }
              }
              iVar10 = piVar14[1];
              iVar34 = piVar14[-3];
              iVar2 = piVar14[-2];
              if (iVar11 < *(int *)((long)plVar32 + 0x9c)) {
                puVar20 = (undefined1 *)(plVar32[0x12] + (long)iVar11 * 0x18);
                *(int *)(plVar32 + 0x13) = iVar11 + 1;
                *puVar20 = (char)iVar10;
                *(undefined2 *)(puVar20 + 2) = 0;
                *(int *)(puVar20 + 4) = iVar34;
                *(int *)(puVar20 + 8) = iVar2;
                *(undefined4 *)(puVar20 + 0xc) = 0;
                *(undefined8 *)(puVar20 + 0x10) = 0;
                puVar20[1] = 0;
              }
              else {
                growOp3(plVar32);
              }
            }
            iVar11 = (int)plVar32[0x13];
            puVar20 = &sqlite3VdbeGetOp_dummy;
            cVar7 = *(char *)(*plVar32 + 99);
            if (cVar7 == '\0') {
              iVar34 = iVar11;
              if (0 < piVar14[-2]) {
                iVar34 = piVar14[-2];
              }
              puVar20 = (undefined1 *)(plVar32[0x12] + (long)iVar34 * 0x18 + -0x18);
            }
            iVar12 = iVar12 + -1;
            piVar14 = piVar14 + -5;
            *(int *)(puVar20 + 8) = iVar11;
          } while (1 < iVar12);
        }
      }
      lVar13 = plVar32[3];
      if (*(int *)(lVar13 + 0x44) + *(int *)(lVar13 + 0x48) < 0) {
        resizeResolveLabel(lVar13,plVar32);
        iVar12 = *(int *)((long)plVar29 + 0x14);
        if (iVar12 != 0) goto LAB_010beff0;
LAB_010befd4:
        iVar12 = (int)plVar29[6];
        if (iVar12 == 0) goto LAB_010bf0c0;
LAB_010bf088:
        iVar11 = (int)plVar32[0x13];
        uVar30 = *(uint *)((long)plVar29 + 0x2c) >> 1;
        if (iVar11 < *(int *)((long)plVar32 + 0x9c)) {
          puVar26 = (undefined4 *)(plVar32[0x12] + (long)iVar11 * 0x18);
          *(int *)(plVar32 + 0x13) = iVar11 + 1;
          *puVar26 = 0x3c;
          puVar26[1] = uVar30;
          puVar26[2] = iVar12;
          puVar26[3] = 0;
          *(undefined8 *)(puVar26 + 4) = 0;
          goto LAB_010bf0c0;
        }
        growOp3(plVar32,0x3c,uVar30,iVar12,0);
        iVar12 = (int)*plVar29;
      }
      else {
        *(int *)(*(long *)(lVar13 + 0x50) + (long)(int)~*(uint *)((long)plVar29 + 0xc) * 4) =
             (int)plVar32[0x13];
        iVar12 = *(int *)((long)plVar29 + 0x14);
        if (iVar12 == 0) goto LAB_010befd4;
LAB_010beff0:
        iVar11 = (int)plVar32[0x13];
        if (iVar11 < *(int *)((long)plVar32 + 0x9c)) {
          puVar28 = (undefined8 *)(plVar32[0x12] + (long)iVar11 * 0x18);
          *(int *)(plVar32 + 0x13) = iVar11 + 1;
          *puVar28 = 0xb;
          *(int *)(puVar28 + 1) = iVar12;
          *(undefined4 *)((long)puVar28 + 0xc) = 0;
          puVar28[2] = 0;
        }
        else {
          growOp3(plVar32,0xb,0,iVar12,0);
        }
        iVar12 = (int)plVar32[0x13];
        if (*(char *)(*plVar32 + 99) == '\0') {
          iVar34 = *(int *)((long)plVar29 + 0x14);
          iVar11 = iVar12 + -1;
          if (-1 < iVar34) {
            iVar11 = iVar34;
          }
          iVar2 = iVar12 + -1;
          if (1 < iVar34) {
            iVar2 = iVar34 + -2;
          }
          puVar20 = (undefined1 *)(plVar32[0x12] + (long)iVar2 * 0x18);
          *(int *)(plVar32[0x12] + (long)iVar11 * 0x18 + 8) = iVar12;
        }
        else {
          puVar20 = &sqlite3VdbeGetOp_dummy;
          DAT_0111a8a0 = iVar12;
        }
        *(int *)(puVar20 + 8) = iVar12;
        iVar12 = (int)plVar29[6];
        if (iVar12 != 0) goto LAB_010bf088;
LAB_010bf0c0:
        iVar12 = (int)*plVar29;
      }
      if (iVar12 != 0) {
        iVar11 = (int)plVar32[0x13];
        uVar30 = *(uint *)(lVar33 + 0x28);
        if (iVar11 < *(int *)((long)plVar32 + 0x9c)) {
          puVar26 = (undefined4 *)(plVar32[0x12] + (long)iVar11 * 0x18);
          *(int *)(plVar32 + 0x13) = iVar11 + 1;
          *puVar26 = 0x31;
          puVar26[1] = iVar12;
          *(undefined8 *)(puVar26 + 2) = 0;
          *(undefined8 *)(puVar26 + 4) = 0;
          if ((uVar30 >> 6 & 1) != 0) goto joined_r0x010bf174;
LAB_010bf144:
          iVar12 = (int)plVar32[0x13];
          uVar19 = *(undefined4 *)((long)plVar29 + 4);
          if (iVar12 < *(int *)((long)plVar32 + 0x9c)) {
            puVar26 = (undefined4 *)(plVar32[0x12] + (long)iVar12 * 0x18);
            *(int *)(plVar32 + 0x13) = iVar12 + 1;
            *puVar26 = 0x86;
            puVar26[1] = uVar19;
            *(undefined8 *)(puVar26 + 2) = 0;
            *(undefined8 *)(puVar26 + 4) = 0;
            goto joined_r0x010bf174;
          }
          growOp3(plVar32,0x86,uVar19,0,0);
          if ((uVar30 >> 9 & 1) == 0) goto LAB_010bf118;
LAB_010bf194:
          if ((uVar30 >> 0xd & 1) != 0) {
LAB_010bf198:
            lVar33 = plVar29[8];
            if (*(long *)(lVar33 + 0x30) == 0) {
              iVar12 = -0x8000;
            }
            else {
              iVar12 = -1;
              plVar17 = (long *)(*(long *)(lVar25 + 0x20) + 0x18);
              do {
                lVar13 = *plVar17;
                iVar12 = iVar12 + 1;
                plVar17 = plVar17 + 4;
              } while (lVar13 != *(long *)(lVar33 + 0x30));
            }
            iVar34 = (int)plVar32[0x13];
            lVar13 = plVar29[1];
            uVar19 = *(undefined4 *)(lVar33 + 0x58);
            if (iVar34 < *(int *)((long)plVar32 + 0x9c)) {
              puVar26 = (undefined4 *)(plVar32[0x12] + (long)iVar34 * 0x18);
              *(int *)(plVar32 + 0x13) = iVar34 + 1;
              *puVar26 = 99;
              puVar26[1] = (int)lVar13;
              puVar26[2] = uVar19;
              puVar26[3] = iVar12;
              *(undefined8 *)(puVar26 + 4) = 0;
            }
            else {
              growOp3(plVar32,99);
            }
            plVar17 = (long *)plVar3[2];
            piVar14 = (int *)sqlite3KeyInfoOfIndex(plVar3,lVar33);
            if (piVar14 != (int *)0x0) {
              if (*(char *)(*plVar17 + 99) == '\0') {
                lVar33 = plVar17[0x12] + (long)(int)plVar17[0x13] * 0x18;
                *(undefined1 *)(lVar33 + -0x17) = 0xf7;
                *(int **)(lVar33 + -8) = piVar14;
              }
              else if ((*(long *)(*plVar17 + 0x2f8) == 0) &&
                      (iVar12 = *piVar14, *piVar14 = iVar12 + -1, iVar12 + -1 == 0)) {
                lVar33 = *(long *)(piVar14 + 4);
                if (lVar33 == 0) {
LAB_010bf4a8:
                  if (sqlite3Config != 0) {
                    iVar12 = (*DAT_01118580)();
                    sqlite3Stat = sqlite3Stat - iVar12;
                    DAT_0111a540 = DAT_0111a540 + -1;
                  }
                  (*DAT_01118570)(piVar14);
                }
                else if (*(long *)(lVar33 + 0x2f8) == 0) {
                  if (*(int **)(lVar33 + 0x1e8) <= piVar14) goto LAB_010bf4a8;
                  if (piVar14 < *(int **)(lVar33 + 0x1d8)) {
                    if (piVar14 < *(int **)(lVar33 + 0x1e0)) goto LAB_010bf4a8;
                    uVar15 = *(undefined8 *)(lVar33 + 0x1c0);
                    *(int **)(lVar33 + 0x1c0) = piVar14;
                    *(undefined8 *)piVar14 = uVar15;
                  }
                  else {
                    uVar15 = *(undefined8 *)(lVar33 + 0x1d0);
                    *(int **)(lVar33 + 0x1d0) = piVar14;
                    *(undefined8 *)piVar14 = uVar15;
                  }
                }
                else {
                  measureAllocationSize(lVar33,piVar14);
                }
              }
            }
          }
          iVar12 = (int)plVar32[0x13];
          lVar33 = plVar29[1];
          if (iVar12 < *(int *)((long)plVar32 + 0x9c)) {
            puVar26 = (undefined4 *)(plVar32[0x12] + (long)iVar12 * 0x18);
            *(int *)(plVar32 + 0x13) = iVar12 + 1;
            *puVar26 = 0x86;
            puVar26[1] = (int)lVar33;
            *(undefined8 *)(puVar26 + 2) = 0;
            *(undefined8 *)(puVar26 + 4) = 0;
          }
          else {
            growOp3(plVar32,0x86,(int)lVar33,0,0);
          }
        }
        else {
          iVar11 = growOp3(plVar32,0x31,iVar12,0,0);
          if ((uVar30 >> 6 & 1) == 0) goto LAB_010bf144;
joined_r0x010bf174:
          if ((uVar30 >> 9 & 1) != 0) goto LAB_010bf194;
LAB_010bf118:
          if (((uVar30 >> 0xd & 1) != 0) && (plVar29[8] != 0)) goto LAB_010bf198;
        }
        if (*(char *)((long)plVar29 + 0x35) == 'B') {
          iVar12 = (int)plVar32[0x13];
          uVar16 = (undefined4)plVar29[7];
          uVar19 = *(undefined4 *)((long)plVar29 + 0x1c);
          if (iVar12 < *(int *)((long)plVar32 + 0x9c)) {
            puVar28 = (undefined8 *)(plVar32[0x12] + (long)iVar12 * 0x18);
            *(int *)(plVar32 + 0x13) = iVar12 + 1;
            *(undefined4 *)puVar28 = 0xc;
            *(undefined4 *)((long)puVar28 + 4) = uVar16;
            goto LAB_010bf338;
          }
          uVar15 = 0xc;
LAB_010bf35c:
          growOp3(plVar32,uVar15,uVar16,uVar19,0);
        }
        else {
          iVar12 = (int)plVar32[0x13];
          uVar19 = *(undefined4 *)((long)plVar29 + 0x1c);
          if (*(int *)((long)plVar32 + 0x9c) <= iVar12) {
            uVar15 = 0xb;
            uVar16 = 0;
            goto LAB_010bf35c;
          }
          puVar28 = (undefined8 *)(plVar32[0x12] + (long)iVar12 * 0x18);
          *(int *)(plVar32 + 0x13) = iVar12 + 1;
          *puVar28 = 0xb;
LAB_010bf338:
          *(undefined4 *)(puVar28 + 1) = uVar19;
          *(undefined4 *)((long)puVar28 + 0xc) = 0;
          puVar28[2] = 0;
        }
        puVar20 = &sqlite3VdbeGetOp_dummy;
        if (*(char *)(*plVar32 + 99) == '\0') {
          iVar12 = (int)plVar32[0x13] + -1;
          if (-1 < iVar11) {
            iVar12 = iVar11;
          }
          puVar20 = (undefined1 *)(plVar32[0x12] + (long)iVar12 * 0x18);
        }
        *(int *)(puVar20 + 8) = (int)plVar32[0x13];
      }
      bVar1 = 1 < (long)uVar24;
      uVar24 = uVar24 - 1;
    } while (bVar1);
  }
  lVar33 = plVar32[3];
  if (*(int *)(lVar33 + 0x44) + *(int *)(lVar33 + 0x48) < 0) {
    resizeResolveLabel(lVar33,plVar32);
  }
  else {
    *(int *)(*(long *)(lVar33 + 0x50) + (long)(int)~*(uint *)((long)param_1 + 0x34) * 4) =
         (int)plVar32[0x13];
  }
  bVar6 = *(byte *)(param_1 + 8);
  if (bVar6 != 0) {
    uVar30 = 0;
    plVar29 = param_1 + 0x6b;
    do {
      lVar33 = lVar4 + 8 + (ulong)*(byte *)((long)plVar29 + 0x34) * 0x70;
      if ((*(ushort *)(lVar33 + 0x3d) >> 4 & 1) == 0) {
        lVar33 = *(long *)(lVar33 + 0x20);
        uVar5 = *(uint *)(plVar29[10] + 0x28);
        if ((uVar5 & 0x240) == 0) {
          if ((uVar5 >> 0xd & 1) == 0) goto LAB_010bf598;
          lVar13 = plVar29[8];
        }
        else {
          lVar13 = *(long *)(plVar29[10] + 0x20);
        }
        if ((lVar13 != 0) && (*(char *)(lVar25 + 99) == '\0')) {
          iVar12 = (int)lVar9;
          if ((*(char *)((long)param_1 + 0x42) != '\0') &&
             (-1 < *(char *)(*(long *)(lVar13 + 0x18) + 0x30))) {
            iVar12 = *(int *)((long)param_1 + 0x4c);
          }
          iVar11 = (int)plVar29[4] + 1;
          iVar34 = iVar11;
          if ((int)plVar29[4] < -1) {
            iVar34 = (int)plVar32[0x13] + -1;
          }
          pcVar18 = &sqlite3VdbeGetOp_dummy;
          if (*(char *)(*plVar32 + 99) == '\0') {
            pcVar18 = (char *)(plVar32[0x12] + (long)iVar34 * 0x18);
          }
          iVar34 = *(int *)((long)plVar29 + 4);
          pcVar21 = pcVar18 + (long)(iVar12 - iVar11) * 0x18;
          do {
            if (*(int *)(pcVar18 + 4) == iVar34) {
              cVar7 = *pcVar18;
              if (cVar7 == '\x16') {
                uVar19 = (undefined4)plVar29[1];
              }
              else {
                if (cVar7 != -0x7b) {
                  if (cVar7 == '\\') {
                    uVar5 = *(uint *)(pcVar18 + 8);
                    if ((*(uint *)(lVar33 + 0x30) >> 7 & 1) == 0) {
                      uVar22 = (uint)(short)uVar5;
                      if (((uVar5 >> 0xf & 1) == 0) && ((*(uint *)(lVar33 + 0x30) >> 5 & 1) != 0)) {
                        lVar31 = -1;
                        puVar23 = (ushort *)(*(long *)(lVar33 + 8) + 0xe);
                        uVar22 = uVar5;
                        do {
                          lVar31 = lVar31 + 1;
                          uVar22 = (*puVar23 >> 5 & 1) + uVar22;
                          puVar23 = puVar23 + 8;
                        } while (lVar31 < (short)uVar22);
                      }
                    }
                    else {
                      plVar17 = (long *)(lVar33 + 0x10);
                      do {
                        lVar31 = *plVar17;
                        plVar17 = (long *)(lVar31 + 0x28);
                      } while ((*(ushort *)(lVar31 + 99) & 3) != 2);
                      uVar22 = (uint)*(ushort *)(*(long *)(lVar31 + 8) + (long)(int)uVar5 * 2);
                    }
                    if ((ulong)*(ushort *)(lVar13 + 0x60) != 0) {
                      uVar24 = 0;
                      do {
                        if ((uint)*(ushort *)(*(long *)(lVar13 + 8) + uVar24 * 2) ==
                            (uVar22 & 0xffff)) {
                          if (((uint)uVar24 >> 0xf & 1) == 0) {
                            *(int *)(pcVar18 + 4) = (int)plVar29[1];
                            *(uint *)(pcVar18 + 8) = (uint)uVar24 & 0x7fff;
                          }
                          break;
                        }
                        uVar24 = uVar24 + 1;
                      } while (*(ushort *)(lVar13 + 0x60) != uVar24);
                    }
                  }
                  goto LAB_010bf708;
                }
                uVar19 = (undefined4)plVar29[1];
                *pcVar18 = -0x74;
              }
              *(undefined4 *)(pcVar18 + 4) = uVar19;
            }
LAB_010bf708:
            pcVar18 = pcVar18 + 0x18;
          } while (pcVar18 < pcVar21);
        }
      }
      else {
        iVar12 = (int)plVar29[4];
        plVar17 = (long *)plVar3[2];
        iVar11 = iVar12;
        if (iVar12 < 0) {
          iVar11 = (int)plVar17[0x13] + -1;
        }
        puVar20 = &sqlite3VdbeGetOp_dummy;
        if (*(char *)(*plVar17 + 99) == '\0') {
          puVar20 = (undefined1 *)(plVar17[0x12] + (long)iVar11 * 0x18);
        }
        if ((*(char *)(*plVar3 + 99) == '\0') &&
           (iVar11 = (int)plVar17[0x13] - iVar12, iVar11 != 0 && iVar12 <= (int)plVar17[0x13])) {
          iVar12 = *(int *)((long)plVar29 + 4);
          iVar34 = *(int *)(lVar33 + 0x38);
          piVar14 = (int *)(puVar20 + 8);
          do {
            if (piVar14[-1] == iVar12) {
              if ((char)piVar14[-2] == -0x7b) {
                *(undefined1 *)(piVar14 + -2) = 0x7c;
                piVar14[-1] = 0;
              }
              else if ((char)piVar14[-2] == '\\') {
                iVar2 = piVar14[1];
                *(undefined1 *)(piVar14 + -2) = 0x4e;
                piVar14[1] = 0;
                piVar14[-1] = *piVar14 + iVar34;
                *piVar14 = iVar2;
              }
            }
            iVar11 = iVar11 + -1;
            piVar14 = piVar14 + 6;
          } while (iVar11 != 0);
        }
      }
LAB_010bf598:
      uVar30 = uVar30 + 1;
      plVar29 = plVar29 + 0xc;
    } while (uVar30 != bVar6);
  }
  if (param_1[0xb] != 0) {
    whereUndoExprMods(param_1);
  }
  *(int *)(plVar3 + 0x17) = (int)param_1[7];
  whereInfoFree(lVar25,param_1);
  return;
}

