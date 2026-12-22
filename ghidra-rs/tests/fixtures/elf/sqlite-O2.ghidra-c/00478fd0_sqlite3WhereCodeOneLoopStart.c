
ulong sqlite3WhereCodeOneLoopStart
                (long *param_1,long *param_2,long *param_3,int param_4,int *param_5,ulong param_6)

{
  short *psVar1;
  byte bVar2;
  ushort uVar3;
  ushort uVar4;
  undefined2 uVar5;
  long lVar6;
  undefined1 (*pauVar7) [16];
  code *pcVar8;
  ushort uVar9;
  char cVar10;
  byte bVar11;
  byte bVar12;
  ushort uVar13;
  short sVar14;
  int iVar15;
  undefined4 uVar16;
  int iVar17;
  uint uVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  ulong uVar22;
  long *plVar23;
  long *plVar24;
  long lVar25;
  long *plVar26;
  long lVar27;
  long lVar28;
  long lVar29;
  undefined8 *puVar30;
  char *pcVar31;
  undefined8 *puVar32;
  byte *pbVar33;
  int *piVar34;
  long lVar35;
  bool bVar36;
  uint uVar37;
  undefined1 *puVar38;
  undefined1 uVar39;
  ushort uVar40;
  int iVar41;
  long lVar42;
  long lVar43;
  uint *puVar44;
  uint *puVar45;
  uint uVar46;
  int iVar47;
  undefined8 uVar48;
  char *pcVar49;
  uint uVar51;
  uint uVar50;
  int iVar52;
  long lVar53;
  int iVar54;
  undefined8 *puVar55;
  long lVar56;
  int iVar57;
  int iVar58;
  ulong uVar59;
  ulong uVar60;
  long in_FS_OFFSET;
  bool bVar61;
  ulong local_1d0;
  long *local_1b8;
  long local_1b0;
  long *local_190;
  uint *local_188;
  long local_168;
  long *local_160;
  long local_130;
  uint local_128;
  long local_f8;
  undefined8 local_f0;
  undefined4 local_e8;
  int local_e4;
  long *local_e0;
  undefined8 local_d8;
  undefined1 local_c8 [16];
  undefined1 local_b8 [16];
  undefined8 local_a8;
  long *local_a0;
  undefined1 local_98 [16];
  undefined1 local_88 [16];
  undefined8 local_78;
  undefined1 *puStack_70;
  undefined8 local_68;
  undefined8 uStack_60;
  undefined8 local_58;
  undefined4 local_44;
  long local_40;
  
  lVar6 = param_3[1];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar28 = *param_1;
  lVar43 = *(long *)(param_5 + 0x14);
  bVar12 = *(byte *)(param_5 + 0xd);
  uVar22 = (ulong)bVar12;
  iVar57 = *(int *)(lVar6 + 0x48 + uVar22 * 0x70);
  if (0 < *(int *)((long)param_3 + 0x254)) {
    uVar60 = 0;
    do {
      if (iVar57 == *(int *)((long)param_3 + uVar60 * 4 + 600)) {
        uVar60 = param_6 & ~(1L << (uVar60 & 0x3f));
        goto LAB_00479082;
      }
      uVar60 = uVar60 + 1;
    } while ((long)*(int *)((long)param_3 + 0x254) != uVar60);
  }
  uVar60 = param_6;
LAB_00479082:
  uVar59 = param_3[0xc];
  *(ulong *)(param_5 + 0x16) = uVar60;
  iVar41 = *(int *)((long)param_1 + 0x44) + -1;
  iVar15 = *(int *)((long)param_1 + 0x44) + -2;
  *(ulong *)(param_5 + 3) = CONCAT44(iVar41,iVar41);
  *(int *)((long)param_1 + 0x44) = iVar15;
  param_5[6] = iVar15;
  if ((bVar12 != 0) && ((*(byte *)(lVar6 + 0x44 + uVar22 * 0x70) & 8) != 0)) {
    iVar19 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar19;
    *param_5 = iVar19;
    sqlite3VdbeAddOp3(param_2,0x46,0);
  }
  if (param_4 == 0) {
    iVar19 = 0;
  }
  else {
    plVar26 = param_3 + (long)param_4 * 0xc + 0x6b;
    iVar19 = param_4;
    do {
      if ((int)*plVar26 != 0) break;
      plVar26 = plVar26 + -0xc;
      iVar19 = iVar19 + -1;
    } while (iVar19 != 0);
  }
  lVar42 = uVar22 * 0x70 + lVar6;
  bVar12 = *(byte *)(lVar42 + 0x45);
  if ((bVar12 & 0x10) == 0) {
    uVar59 = uVar59 >> ((byte)param_4 & 0x3f);
    local_1d0 = uVar59 & 1;
    uVar18 = *(uint *)(lVar43 + 0x28);
    if ((uVar18 & 0x400) != 0) {
      uVar40 = *(ushort *)(lVar43 + 0x2c);
      iVar41 = uVar40 + 2;
      if ((int)param_1[5] < iVar41) {
        iVar19 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar41 + (int)param_1[7];
      }
      else {
        iVar19 = *(int *)((long)param_1 + 0x2c);
        *(int *)(param_1 + 5) = (int)param_1[5] - iVar41;
        *(int *)((long)param_1 + 0x2c) = iVar41 + iVar19;
      }
      local_1b0._0_4_ = param_5[3];
      uVar18 = (uint)uVar40;
      if (uVar18 != 0) {
        uVar60 = 0;
        do {
          while (plVar26 = *(long **)(*(long *)(lVar43 + 0x38) + uVar60 * 8), plVar26 == (long *)0x0
                ) {
LAB_00479341:
            uVar60 = uVar60 + 1;
            if ((int)uVar18 <= (int)uVar60) goto LAB_00479386;
          }
          iVar41 = (int)uVar60;
          if ((*(byte *)((long)plVar26 + 0x14) & 1) != 0) {
            codeEqualityTerm(param_1,plVar26,param_5,uVar60 & 0xffffffff,uVar59 & 1);
            local_1b0._0_4_ = param_5[4];
            goto LAB_00479341;
          }
          uVar60 = uVar60 + 1;
          codeExprOrVector(param_1,*(undefined8 *)(*plVar26 + 0x18),iVar19 + 2 + iVar41,1);
        } while ((int)uVar60 < (int)uVar18);
      }
LAB_00479386:
      sqlite3VdbeAddOp3(param_2,0x46,*(undefined4 *)(lVar43 + 0x18),iVar19,0);
      sqlite3VdbeAddOp3(param_2,0x46,uVar18,iVar19 + 1,0);
      sqlite3VdbeAddOp4(param_2,9,iVar57,(int)local_1b0,iVar19,*(undefined8 *)(lVar43 + 0x20),
                        -(uint)(*(char *)(lVar43 + 0x1c) == '\0') | 0xfffffff9);
      *(undefined1 *)(lVar43 + 0x1c) = 0;
      if (*(char *)(lVar28 + 99) != '\0') {
        *(undefined8 *)(lVar43 + 0x20) = 0;
      }
      param_5[0xe] = iVar57;
      iVar41 = 0;
      *(byte *)((long)param_5 + 0x35) = (-(*(char *)((long)param_3 + 0x42) == '\0') & 0x8bU) + 0xb3;
      param_5[0xf] = (int)param_2[0x13];
      if ((*(byte *)(lVar43 + 0x29) & 8) != 0) {
        iVar41 = param_5[0x10];
      }
      uVar37 = (uint)uVar40;
      if (uVar18 != 0) {
        lVar42 = (ulong)uVar40 * 8;
        lVar27 = *(long *)(lVar43 + 0x38);
        do {
          lVar42 = lVar42 + -8;
          plVar26 = *(long **)(lVar27 + lVar42);
          bVar12 = *(byte *)((long)plVar26 + 0x14);
          uVar18 = uVar37;
          while (uVar37 = uVar18 - 1, (bVar12 & 1) == 0) {
            if ((int)uVar37 < 0x10) {
              if ((*(ushort *)(lVar43 + 0x1e) >> (uVar37 & 0x1f) & 1) == 0) goto LAB_004795f0;
              goto LAB_0047a523;
            }
            lVar42 = lVar42 + -8;
            plVar26 = *(long **)(lVar27 + lVar42);
            uVar18 = uVar37;
            bVar12 = *(byte *)((long)plVar26 + 0x14);
          }
          iVar41 = iVar41 + -1;
          if (((int)uVar37 < 0x10) && ((*(ushort *)(lVar43 + 0x1e) >> (uVar37 & 0x1f) & 1) != 0)) {
LAB_0047a523:
            disableTerm(param_5);
          }
          else {
            pcVar49 = *(char **)(*plVar26 + 0x10);
            cVar10 = *pcVar49;
            if (cVar10 == -0x51) {
              cVar10 = pcVar49[2];
            }
            if (cVar10 == -0x50) {
              iVar17 = **(int **)(pcVar49 + 0x20);
LAB_0047a552:
              if (iVar17 != 1) goto LAB_004795f0;
            }
            else if (cVar10 == -0x77) {
              iVar17 = **(int **)(*(long *)(pcVar49 + 0x20) + 0x20);
              goto LAB_0047a552;
            }
            if (*(char *)(lVar28 + 99) == '\0') {
              iVar17 = *(int *)(*(long *)(param_5 + 0x12) + (long)iVar41 * 0x14 + 4);
              if (iVar17 < 0) {
                iVar17 = (int)param_2[0x13] + -1;
              }
              puVar38 = &dummy_68;
              if (*(char *)(*param_2 + 99) == '\0') {
                puVar38 = (undefined1 *)(param_2[0x12] + (long)iVar17 * 0x18);
              }
              sqlite3VdbeAddOp3(param_2,*puVar38,*(undefined4 *)(puVar38 + 4),
                                *(undefined4 *)(puVar38 + 8),*(undefined4 *)(puVar38 + 0xc));
            }
            lVar27 = sqlite3PExpr(param_1,0x35,0,0);
            if (lVar27 != 0) {
              *(undefined8 *)(lVar27 + 0x10) = *(undefined8 *)(*plVar26 + 0x10);
              local_98._0_12_ = ZEXT812(0);
              lVar35 = sqlite3ExprAlloc(lVar28,0xaf,local_98);
              *(long *)(lVar27 + 0x18) = lVar35;
              if (lVar35 != 0) {
                *(uint *)(lVar35 + 0x2c) = uVar18 + 1 + iVar19;
                sqlite3ExprIfFalse(param_1,lVar27,param_5[6]);
              }
              *(undefined8 *)(lVar27 + 0x10) = 0;
              sqlite3ExprDeleteNN(lVar28);
            }
          }
LAB_004795f0:
          if (uVar37 == 0) break;
          lVar27 = *(long *)(lVar43 + 0x38);
        } while( true );
      }
      goto LAB_0047968f;
    }
    uVar16 = *(undefined4 *)((long)param_3 + (long)iVar19 * 0x60 + 0x364);
    if ((uVar18 & 0x100) != 0) {
      if ((uVar18 & 5) != 0) {
        iVar41 = (int)param_1[7] + 1;
        uVar48 = **(undefined8 **)(lVar43 + 0x38);
        *(int *)(param_1 + 7) = iVar41;
        iVar19 = codeEqualityTerm(param_1,uVar48,param_5,0,uVar59 & 1,iVar41);
        if ((iVar41 != iVar19) && (iVar41 != 0)) {
          bVar12 = *(byte *)((long)param_1 + 0x1f);
          if (bVar12 < 8) {
            *(byte *)((long)param_1 + 0x1f) = bVar12 + 1;
            *(int *)((long)param_1 + (ulong)bVar12 * 4 + 200) = iVar41;
          }
        }
        sqlite3VdbeAddOp3(param_2,0x20,iVar57,param_5[4]);
        *(undefined1 *)((long)param_5 + 0x35) = 0xb3;
        goto LAB_0047968f;
      }
      if ((uVar18 & 2) == 0) goto LAB_00479be6;
      if ((uVar18 & 0x20) == 0) {
        if ((uVar18 & 0x10) != 0) {
          puVar32 = (undefined8 *)0x0;
          puVar30 = (undefined8 *)**(undefined8 **)(lVar43 + 0x38);
          if ((uint)local_1d0 != 0) goto LAB_0047bdb0;
LAB_0047bdeb:
          uVar48 = 0x26;
          puVar32 = puVar30;
          goto LAB_0047919d;
        }
        if ((uint)local_1d0 == 0) {
          sqlite3VdbeAddOp3(param_2,0x26,iVar57);
        }
        else {
          sqlite3VdbeAddOp3(param_2,0x22,iVar57);
        }
      }
      else {
        puVar32 = (undefined8 *)**(undefined8 **)(lVar43 + 0x38);
        if ((uVar18 & 0x10) == 0) {
          puVar30 = (undefined8 *)0x0;
          if ((uint)local_1d0 == 0) goto LAB_0047b78e;
          uVar48 = 0x22;
LAB_0047919d:
          sqlite3VdbeAddOp3(param_2,uVar48,iVar57);
        }
        else {
          puVar30 = (undefined8 *)(*(undefined8 **)(lVar43 + 0x38))[1];
          if ((uint)local_1d0 == 0) {
LAB_0047b78e:
            bVar61 = puVar32 == (undefined8 *)0x0;
            puVar55 = puVar32;
            puVar32 = puVar30;
            if (bVar61) goto LAB_0047bdeb;
          }
          else {
LAB_0047bdb0:
            puVar55 = puVar30;
            if (puVar30 == (undefined8 *)0x0) {
              uVar48 = 0x22;
              goto LAB_0047919d;
            }
          }
          local_44 = 0x1917181a;
          pbVar33 = (byte *)*puVar55;
          pcVar49 = *(char **)(pbVar33 + 0x18);
          cVar10 = *pcVar49;
          if (cVar10 == -0x51) {
            cVar10 = pcVar49[2];
          }
          if (cVar10 == -0x50) {
            iVar19 = **(int **)(pcVar49 + 0x20);
LAB_0047bf40:
            if (iVar19 < 2) goto LAB_0047b7c5;
            if (*(char *)((long)param_1 + 0x1f) == '\0') {
              iVar19 = (int)param_1[7] + 1;
              *(int *)(param_1 + 7) = iVar19;
            }
            else {
              bVar12 = *(char *)((long)param_1 + 0x1f) - 1;
              *(byte *)((long)param_1 + 0x1f) = bVar12;
              iVar19 = *(int *)((long)param_1 + (ulong)bVar12 * 4 + 200);
            }
            codeExprOrVector(param_1,pcVar49,iVar19,1);
            uVar39 = *(undefined1 *)((long)&local_44 + (ulong)(*pbVar33 - 0x37 & 2 | 1));
          }
          else {
            if (cVar10 == -0x77) {
              iVar19 = **(int **)(*(long *)(pcVar49 + 0x20) + 0x20);
              goto LAB_0047bf40;
            }
LAB_0047b7c5:
            sqlite3ExprCodeTemp(param_1,pcVar49,local_98);
            disableTerm(param_5,puVar55);
            uVar39 = *(undefined1 *)((long)&local_44 + (long)(int)(*pbVar33 - 0x36));
            iVar19 = local_98._0_4_;
          }
          sqlite3VdbeAddOp3(param_2,uVar39,iVar57,iVar41);
          if (iVar19 != 0) {
            bVar12 = *(byte *)((long)param_1 + 0x1f);
            if (bVar12 < 8) {
              *(byte *)((long)param_1 + 0x1f) = bVar12 + 1;
              *(int *)((long)param_1 + (ulong)bVar12 * 4 + 200) = iVar19;
            }
          }
        }
        if (puVar32 != (undefined8 *)0x0) {
          pcVar49 = (char *)*puVar32;
          iVar19 = (int)param_1[7] + 1;
          uVar48 = *(undefined8 *)(pcVar49 + 0x18);
          *(int *)(param_1 + 7) = iVar19;
          codeExprOrVector(param_1,uVar48,iVar19,1);
          pcVar31 = *(char **)(pcVar49 + 0x18);
          cVar10 = *pcVar31;
          if (cVar10 == -0x51) {
            cVar10 = pcVar31[2];
          }
          if (cVar10 == -0x50) {
LAB_0047b8f9:
            if (**(int **)(pcVar31 + 0x20) < 2) goto LAB_00479208;
            uVar16 = (undefined4)param_2[0x13];
            if ((uint)local_1d0 == 0) {
              uVar39 = 5;
              uVar48 = 0x36;
            }
            else {
              uVar39 = 4;
              uVar48 = 0x38;
            }
          }
          else {
            if (cVar10 == -0x77) {
              pcVar31 = *(char **)(pcVar31 + 0x20);
              goto LAB_0047b8f9;
            }
LAB_00479208:
            if ((*pcVar49 - 0x36U & 0xfd) == 0) {
              if ((uint)local_1d0 != 0) {
                disableTerm(param_5,puVar32);
                uVar48 = 0x37;
                uVar16 = (undefined4)param_2[0x13];
                goto LAB_0047c362;
              }
              disableTerm(param_5,puVar32);
              uVar48 = 0x39;
              uVar16 = (undefined4)param_2[0x13];
            }
            else {
              if ((uint)local_1d0 != 0) {
                disableTerm(param_5,puVar32);
                uVar48 = 0x38;
                uVar16 = (undefined4)param_2[0x13];
LAB_0047c362:
                uVar39 = 4;
                goto LAB_00479244;
              }
              disableTerm(param_5,puVar32);
              uVar48 = 0x36;
              uVar16 = (undefined4)param_2[0x13];
            }
            uVar39 = 5;
          }
LAB_00479244:
          *(undefined1 *)((long)param_5 + 0x35) = uVar39;
          *(ulong *)(param_5 + 0xe) = CONCAT44(uVar16,iVar57);
          iVar17 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = iVar17;
          sqlite3VdbeAddOp3(param_2,0x85,iVar57,iVar17,0);
          sqlite3VdbeAddOp3(param_2,uVar48,iVar19,iVar41);
          if (0 < (int)param_2[0x13]) {
            *(undefined2 *)(param_2[0x12] + ((long)(int)param_2[0x13] * 3 + -3) * 8 + 2) = 0x53;
          }
          goto LAB_0047968f;
        }
      }
      uVar48 = CONCAT44((int)param_2[0x13],iVar57);
      if ((uint)local_1d0 == 0) {
        *(undefined1 *)((long)param_5 + 0x35) = 5;
        *(undefined8 *)(param_5 + 0xe) = uVar48;
      }
      else {
        *(undefined1 *)((long)param_5 + 0x35) = 4;
        *(undefined8 *)(param_5 + 0xe) = uVar48;
      }
      goto LAB_0047968f;
    }
LAB_00479be6:
    if ((uVar18 & 0x200) == 0) {
      if ((uVar18 & 0x2000) == 0) {
        if ((bVar12 & 0x20) == 0) {
          uVar39 = *(undefined1 *)((long)&aStep_48 + (long)(int)(uint)local_1d0);
          param_5[0xe] = iVar57;
          *(undefined1 *)((long)param_5 + 0x35) = uVar39;
          uVar39 = *(undefined1 *)((long)&aStart_47 + (long)(int)(uint)local_1d0);
          iVar41 = (int)param_2[0x13];
          lVar28 = (long)iVar41;
          if (iVar41 < *(int *)((long)param_2 + 0x9c)) {
            iVar41 = iVar41 + 1;
            lVar43 = param_2[0x12];
            *(int *)(param_2 + 0x13) = iVar41;
            *(undefined1 *)(lVar43 + lVar28 * 0x18) = uVar39;
            *(undefined2 *)(lVar43 + 2 + lVar28 * 0x18) = 0;
            *(undefined4 *)(lVar43 + 0xc + lVar28 * 0x18) = 0;
            *(undefined8 *)(lVar43 + 0x10 + lVar28 * 0x18) = 0;
            *(undefined1 *)(lVar43 + 1 + lVar28 * 0x18) = 0;
            *(ulong *)(lVar43 + 4 + lVar28 * 0x18) = CONCAT44(uVar16,iVar57);
          }
          else {
            iVar41 = growOp3(param_2,uVar39,iVar57);
            iVar41 = iVar41 + 1;
          }
          param_5[0xf] = iVar41;
          *(undefined1 *)((long)param_5 + 0x37) = 1;
        }
        else {
          *(undefined1 *)((long)param_5 + 0x35) = 0xb3;
        }
        goto LAB_0047968f;
      }
      uVar60 = *(ulong *)((long)param_1 + 0x34);
      iVar41 = *(int *)((long)param_1 + 0x44);
      iVar19 = (int)(uVar60 >> 0x20) + 1;
      *(int *)((long)param_1 + 0x44) = iVar41 + -1;
      *(ulong *)((long)param_1 + 0x34) = CONCAT44(iVar19,(int)uVar60 + 1);
      lVar42 = *(long *)(lVar6 + 0x28 + uVar22 * 0x70);
      plVar26 = (long *)**(long **)(lVar43 + 0x38);
      lVar43 = plVar26[4];
      *(undefined1 *)((long)param_5 + 0x35) = 0x42;
      param_5[0xe] = iVar19;
      if (*(byte *)(param_3 + 8) < 2) {
        local_188 = (uint *)param_3[1];
      }
      else {
        uVar18 = (uint)*(byte *)(param_3 + 8) - param_4;
        if (lVar28 == 0) {
          local_188 = (uint *)sqlite3Malloc((long)(int)(uVar18 - 1) * 0x70 + 0x78);
        }
        else {
          local_188 = (uint *)sqlite3DbMallocRawNN();
        }
        if (local_188 == (uint *)0x0) goto LAB_004798ef;
        local_188[1] = uVar18 & 0xff;
        *local_188 = uVar18 & 0xff;
        puVar32 = (undefined8 *)(lVar6 + 8 + uVar22 * 0x70);
        uVar48 = puVar32[1];
        *(undefined8 *)(local_188 + 2) = *puVar32;
        *(undefined8 *)(local_188 + 4) = uVar48;
        uVar48 = puVar32[3];
        *(undefined8 *)(local_188 + 6) = puVar32[2];
        *(undefined8 *)(local_188 + 8) = uVar48;
        uVar48 = puVar32[5];
        *(undefined8 *)(local_188 + 10) = puVar32[4];
        *(undefined8 *)(local_188 + 0xc) = uVar48;
        uVar48 = puVar32[7];
        *(undefined8 *)(local_188 + 0xe) = puVar32[6];
        *(undefined8 *)(local_188 + 0x10) = uVar48;
        uVar48 = puVar32[9];
        *(undefined8 *)(local_188 + 0x12) = puVar32[8];
        *(undefined8 *)(local_188 + 0x14) = uVar48;
        uVar48 = puVar32[0xb];
        *(undefined8 *)(local_188 + 0x16) = puVar32[10];
        *(undefined8 *)(local_188 + 0x18) = uVar48;
        uVar48 = puVar32[0xd];
        *(undefined8 *)(local_188 + 0x1a) = puVar32[0xc];
        *(undefined8 *)(local_188 + 0x1c) = uVar48;
        if (0 < (int)(uVar18 - 1)) {
          lVar27 = param_3[1];
          pbVar33 = (byte *)(param_5 + 0x25);
          puVar44 = local_188 + 0x1e;
          do {
            bVar12 = *pbVar33;
            puVar45 = puVar44 + 0x1c;
            pbVar33 = pbVar33 + 0x60;
            puVar32 = (undefined8 *)((ulong)bVar12 * 0x70 + lVar27 + 8);
            uVar48 = puVar32[1];
            *(undefined8 *)puVar44 = *puVar32;
            *(undefined8 *)(puVar44 + 2) = uVar48;
            uVar48 = puVar32[3];
            *(undefined8 *)(puVar44 + 4) = puVar32[2];
            *(undefined8 *)(puVar44 + 6) = uVar48;
            uVar48 = puVar32[5];
            *(undefined8 *)(puVar44 + 8) = puVar32[4];
            *(undefined8 *)(puVar44 + 10) = uVar48;
            uVar48 = puVar32[7];
            *(undefined8 *)(puVar44 + 0xc) = puVar32[6];
            *(undefined8 *)(puVar44 + 0xe) = uVar48;
            uVar48 = puVar32[9];
            *(undefined8 *)(puVar44 + 0x10) = puVar32[8];
            *(undefined8 *)(puVar44 + 0x12) = uVar48;
            uVar48 = puVar32[0xb];
            *(undefined8 *)(puVar44 + 0x14) = puVar32[10];
            *(undefined8 *)(puVar44 + 0x16) = uVar48;
            uVar48 = puVar32[0xd];
            *(undefined8 *)(puVar44 + 0x18) = puVar32[0xc];
            *(undefined8 *)(puVar44 + 0x1a) = uVar48;
            puVar44 = puVar45;
          } while (puVar45 != local_188 + (ulong)(uVar18 - 2) * 0x1c + 0x3a);
        }
      }
      if ((*(byte *)((long)param_3 + 0x3c) & 0x10) == 0) {
        if ((*(byte *)(lVar42 + 0x30) & 0x80) == 0) {
          iVar17 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = iVar17;
          sqlite3VdbeAddOp3(param_2,0x49,0,iVar17);
        }
        else {
          lVar27 = *(long *)(lVar42 + 0x10);
          while( true ) {
            if (lVar27 == 0) {
              *(int *)((long)param_1 + 0x34) = *(int *)((long)param_1 + 0x34) + 1;
                    /* WARNING: Does not return */
              pcVar8 = (code *)invalidInstructionException();
              (*pcVar8)();
            }
            if ((*(byte *)(lVar27 + 99) & 3) == 2) break;
            lVar27 = *(long *)(lVar27 + 0x28);
          }
          uVar5 = *(undefined2 *)(lVar27 + 0x5e);
          iVar17 = *(int *)((long)param_1 + 0x34);
          *(int *)((long)param_1 + 0x34) = iVar17 + 1;
          sqlite3VdbeAddOp3(param_2,0x73,iVar17,uVar5);
          sqlite3VdbeSetP4KeyInfo(param_1,lVar27);
        }
        iVar47 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar47;
      }
      else {
        iVar47 = 0;
        iVar17 = 0;
      }
      iVar54 = (int)param_2[0x13];
      if (iVar54 < *(int *)((long)param_2 + 0x9c)) {
        *(int *)(param_2 + 0x13) = iVar54 + 1;
        lVar35 = (long)iVar54;
        lVar27 = param_2[0x12];
        *(undefined4 *)(lVar27 + 0xc + lVar35 * 0x18) = 0;
        *(int *)(lVar27 + 8 + lVar35 * 0x18) = iVar19;
        *(undefined8 *)(lVar27 + 0x10 + lVar35 * 0x18) = 0;
        *(undefined8 *)(lVar27 + lVar35 * 0x18) = 0x46;
      }
      else {
        iVar54 = growOp3(param_2,0x46,0,iVar19);
      }
      lVar27 = 0;
      if (*(int *)((long)param_3 + 0x7c) < 2) {
LAB_0047b64a:
        lVar27 = 0;
      }
      else {
        lVar35 = 0;
        do {
          plVar24 = (long *)(lVar27 * 0x38 + param_3[0x11]);
          if (((plVar24 != plVar26) && ((*(byte *)((long)plVar24 + 0x12) & 6) == 0)) &&
             ((*(ushort *)((long)plVar24 + 0x14) & 0x1fff) != 0)) {
            uVar48 = 0;
            if (*plVar24 != 0) {
              uVar48 = exprDup(lVar28,*plVar24,0,0);
            }
            lVar35 = sqlite3ExprAnd(param_1,lVar35,uVar48);
          }
          lVar27 = lVar27 + 1;
        } while ((int)lVar27 < *(int *)((long)param_3 + 0x7c));
        if (lVar35 == 0) goto LAB_0047b64a;
        lVar27 = sqlite3PExpr(param_1,0x1002c,0,lVar35);
      }
      sqlite3VdbeExplain(param_1,1,"MULTI-INDEX OR");
      if (*(int *)(lVar43 + 0x14) < 1) {
        iVar19 = (int)param_1[0x23];
        if (iVar19 != 0) {
          bVar12 = 0;
          plVar26 = (long *)param_1[2];
          local_168 = 0;
          goto LAB_0047b145;
        }
        *(undefined4 *)(param_1 + 0x23) = 0;
        param_5[0x10] = 0;
        param_5[0x11] = 0;
        bVar12 = 0;
      }
      else {
        lVar35 = 0;
        bVar12 = 0;
        local_168 = 0;
        do {
          plVar26 = (long *)(lVar35 * 0x38 + *(long *)(lVar43 + 0x20));
          if ((*(int *)((long)plVar26 + 0x1c) == iVar57) ||
             ((*(byte *)((long)plVar26 + 0x15) & 4) != 0)) {
            if (*plVar26 == 0) {
              lVar29 = 0;
              if (*(char *)(lVar28 + 99) == '\0') goto LAB_00479f77;
            }
            else {
              lVar29 = exprDup(lVar28,*plVar26,0,0);
              if (*(char *)(lVar28 + 99) == '\0') {
LAB_00479f77:
                iVar52 = (int)lVar35;
                lVar25 = lVar29;
                if (lVar27 != 0) {
                  *(long *)(lVar27 + 0x10) = lVar29;
                  lVar25 = lVar27;
                }
                sqlite3VdbeExplain(param_1,1,"INDEX %d",iVar52 + 1);
                lVar25 = sqlite3WhereBegin(param_1,local_188,lVar25,0,0,0x20,uVar60 & 0xffffffff);
                if (lVar25 != 0) {
                  sqlite3WhereExplainOneScan_isra_0(param_1,local_188,lVar25 + 0x358,0);
                  if ((*(byte *)((long)param_3 + 0x3c) & 0x10) == 0) {
                    iVar21 = -1;
                    if (*(int *)(lVar43 + 0x14) + -1 != iVar52) {
                      iVar21 = iVar52;
                    }
                    if ((*(byte *)(lVar42 + 0x30) & 0x80) == 0) {
                      sqlite3VdbeAddOp3(param_2,0x85,iVar57,iVar47,0);
                      iVar20 = sqlite3VdbeAddOp4Int(param_2,0x2e,iVar17,0,iVar47,iVar21);
                    }
                    else {
                      lVar53 = *(long *)(lVar42 + 0x10);
                      while( true ) {
                        if (lVar53 == 0) {
                    /* WARNING: Does not return */
                          pcVar8 = (code *)invalidInstructionException();
                          (*pcVar8)();
                        }
                        if ((*(byte *)(lVar53 + 99) & 3) == 2) break;
                        lVar53 = *(long *)(lVar53 + 0x28);
                      }
                      uVar37 = (uint)*(ushort *)(lVar53 + 0x5e);
                      uVar18 = (uint)*(ushort *)(lVar53 + 0x5e);
                      iVar52 = sqlite3GetTempRange(param_1);
                      if (uVar37 != 0) {
                        lVar56 = 0;
                        iVar20 = iVar52;
                        do {
                          iVar58 = iVar20 + 1;
                          psVar1 = (short *)(*(long *)(lVar53 + 8) + lVar56);
                          lVar56 = lVar56 + 2;
                          sqlite3ExprCodeGetColumnOfTable(param_2,lVar42,iVar57,(int)*psVar1,iVar20)
                          ;
                          iVar20 = iVar58;
                        } while (iVar58 != iVar52 + uVar37);
                      }
                      if (iVar21 == 0) {
                        sqlite3VdbeAddOp3(param_2,0x5f,iVar52,uVar18,iVar47);
                        sqlite3VdbeAddOp4Int(param_2,0x88,iVar17,iVar47,iVar52,uVar18);
                        iVar20 = 0;
                      }
                      else {
                        iVar20 = sqlite3VdbeAddOp4Int(param_2,0x1f,iVar17,0,iVar52,uVar18);
                        if (iVar21 != -1) {
                          sqlite3VdbeAddOp3(param_2,0x5f,iVar52,uVar18,iVar47);
                          sqlite3VdbeAddOp4Int(param_2,0x88,iVar17,iVar47,iVar52,uVar18);
                          if (0 < (int)param_2[0x13]) {
                            *(undefined2 *)
                             (param_2[0x12] + ((long)(int)param_2[0x13] * 3 + -3) * 8 + 2) = 0x10;
                          }
                        }
                      }
                      if (uVar18 == 1) {
                        if (iVar52 != 0) {
                          bVar2 = *(byte *)((long)param_1 + 0x1f);
                          if (bVar2 < 8) {
                            *(byte *)((long)param_1 + 0x1f) = bVar2 + 1;
                            *(int *)((long)param_1 + (ulong)bVar2 * 4 + 200) = iVar52;
                          }
                        }
                      }
                      else if ((int)param_1[5] < (int)uVar18) {
                        *(uint *)(param_1 + 5) = uVar18;
                        *(int *)((long)param_1 + 0x2c) = iVar52;
                      }
                    }
                    sqlite3VdbeAddOp3(param_2,0xc,iVar19);
                    if (iVar20 != 0) {
                      if (iVar20 < 0) {
                        iVar20 = (int)param_2[0x13] + -1;
                      }
                      puVar38 = &dummy_68;
                      if (*(char *)(*param_2 + 99) == '\0') {
                        puVar38 = (undefined1 *)(param_2[0x12] + (long)iVar20 * 0x18);
                      }
                      *(int *)(puVar38 + 8) = (int)param_2[0x13];
                    }
                  }
                  else {
                    sqlite3VdbeAddOp3(param_2,0xc,iVar19);
                  }
                  bVar12 = bVar12 | *(byte *)(lVar25 + 0x44) >> 1 & 1;
                  if (((*(byte *)(*(long *)(lVar25 + 0x3a8) + 0x29) & 2) == 0) ||
                     ((lVar53 = *(long *)(*(long *)(lVar25 + 0x3a8) + 0x20), lVar35 != 0 &&
                      (local_168 != lVar53)))) {
                    local_168 = 0;
                  }
                  else {
                    local_168 = lVar53;
                    if (((*(byte *)(lVar42 + 0x30) & 0x80) != 0) &&
                       (local_168 = 0, (*(byte *)(lVar53 + 99) & 3) != 2)) {
                      local_168 = lVar53;
                    }
                  }
                  if ((*(byte *)(lVar25 + 0x44) & 1) != 0) {
                    *(byte *)((long)param_3 + 0x44) = *(byte *)((long)param_3 + 0x44) | 1;
                  }
                  sqlite3WhereEnd(lVar25);
                  iVar52 = (int)param_1[0x23];
                  uVar16 = 0;
                  if (iVar52 != 0) {
                    plVar26 = (long *)param_1[2];
                    if (iVar52 < 0) {
                      iVar52 = (int)plVar26[0x13] + -1;
                    }
                    puVar38 = &dummy_68;
                    if (*(char *)(*plVar26 + 99) == '\0') {
                      puVar38 = (undefined1 *)(plVar26[0x12] + (long)iVar52 * 0x18);
                    }
                    uVar16 = *(undefined4 *)(puVar38 + 8);
                  }
                  *(undefined4 *)(param_1 + 0x23) = uVar16;
                }
              }
              if (lVar29 != 0) {
                sqlite3ExprDeleteNN(lVar28,lVar29);
              }
            }
          }
          lVar35 = lVar35 + 1;
        } while ((int)lVar35 < *(int *)(lVar43 + 0x14));
        iVar19 = (int)param_1[0x23];
        uVar16 = 0;
        if (iVar19 != 0) {
          plVar26 = (long *)param_1[2];
LAB_0047b145:
          if (iVar19 < 0) {
            iVar19 = (int)plVar26[0x13] + -1;
          }
          puVar38 = &dummy_68;
          if (*(char *)(*plVar26 + 99) == '\0') {
            puVar38 = (undefined1 *)(plVar26[0x12] + (long)iVar19 * 0x18);
          }
          uVar16 = *(undefined4 *)(puVar38 + 8);
        }
        *(undefined4 *)(param_1 + 0x23) = uVar16;
        *(long *)(param_5 + 0x10) = local_168;
        if (local_168 != 0) {
          param_5[2] = (int)uVar60;
        }
      }
      if (lVar27 != 0) {
        *(undefined8 *)(lVar27 + 0x10) = 0;
        sqlite3ExprDeleteNN(lVar28,lVar27);
      }
      if (iVar54 < 0) {
        iVar54 = (int)param_2[0x13] + -1;
      }
      puVar38 = &dummy_68;
      if (*(char *)(*param_2 + 99) == '\0') {
        puVar38 = (undefined1 *)(param_2[0x12] + (long)iVar54 * 0x18);
      }
      *(int *)(puVar38 + 4) = (int)param_2[0x13];
      sqlite3VdbeGoto_isra_0(param_2);
      lVar43 = param_2[3];
      if (*(int *)(lVar43 + 0x44) + *(int *)(lVar43 + 0x48) < 0) {
        resizeResolveLabel();
      }
      else {
        *(int *)(*(long *)(lVar43 + 0x50) + (long)-iVar41 * 4) = (int)param_2[0x13];
      }
      if ((1 < *(byte *)(param_3 + 8)) && (local_188 != (uint *)0x0)) {
        sqlite3DbFreeNN(lVar28);
      }
      if (bVar12 == 0) {
        disableTerm(param_5);
      }
      goto LAB_0047968f;
    }
    uVar40 = *(ushort *)(lVar43 + 0x1c);
    uVar3 = *(ushort *)(lVar43 + 0x18);
    uVar4 = *(ushort *)(lVar43 + 0x1a);
    local_1b0 = *(long *)(lVar43 + 0x20);
    iVar41 = param_5[2];
    uVar37 = (uint)uVar3;
    if ((uVar18 & 0x20) == 0) {
      if ((uVar18 & 0x10) != 0) {
        uVar51 = 0;
        local_160 = (long *)0x0;
        lVar42 = *(long *)(lVar43 + 0x38);
        goto LAB_0047a1fa;
      }
      bVar61 = false;
      uVar50 = 0;
      local_160 = (long *)0x0;
      local_190 = (long *)0x0;
LAB_0047a744:
      iVar19 = 0;
      if ((uVar18 & 0x80030) == 0x80000) {
        iVar17 = *param_5;
        iVar19 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar19;
        param_5[9] = iVar19;
        if (iVar17 != 0) {
          sqlite3VdbeAddOp3(param_2,0x46,0,iVar19,0);
        }
        bVar61 = true;
        uVar50 = 1;
        iVar17 = *(int *)((long)param_1 + 0x44) + -1;
        *(int *)((long)param_1 + 0x44) = iVar17;
        param_5[10] = iVar17;
      }
    }
    else {
      lVar42 = *(long *)(lVar43 + 0x38);
      uVar50 = (uint)uVar4;
      uVar51 = (uint)uVar4;
      local_160 = *(long **)(lVar42 + (ulong)uVar3 * 8);
      uVar37 = uVar3 + 1;
      if ((uVar18 & 0x10) != 0) {
LAB_0047a1fa:
        local_190 = *(long **)(lVar42 + (long)(int)uVar37 * 8);
        uVar50 = uVar51;
        if (uVar51 < uVar40) {
          uVar50 = (uint)uVar40;
        }
        if ((*(byte *)((long)local_190 + 0x13) & 1) == 0) {
          if (local_160 != (long *)0x0) {
            bVar61 = false;
            iVar19 = 0;
            goto LAB_0047a241;
          }
        }
        else {
          iVar19 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = iVar19;
          param_5[0xb] = iVar19;
          sqlite3VdbeAddOp3(param_2,0x46,1,iVar19,0);
          bVar61 = false;
          param_5[0xc] = (int)param_2[0x13];
          iVar19 = param_5[0xb];
          param_5[0xb] = iVar19 * 2;
          param_5[0xb] = *(char *)(*(long *)(local_1b0 + 0x38) + (ulong)uVar3) == '\x01' ^
                         (uint)local_1d0 | iVar19 * 2;
          uVar18 = *(uint *)(lVar43 + 0x28);
          if (local_160 != (long *)0x0) goto LAB_0047a744;
        }
        sVar14 = *(short *)(*(long *)(local_1b0 + 8) + (ulong)uVar3 * 2);
        if (sVar14 < 0) {
          local_160 = (long *)0x0;
          bVar61 = sVar14 == -2;
        }
        else {
          local_160 = (long *)0x0;
          bVar61 = (*(byte *)((long)sVar14 * 0x10 + *(long *)(*(long *)(local_1b0 + 0x18) + 8) + 8)
                   & 0xf) == 0;
        }
        goto LAB_0047a744;
      }
      bVar61 = false;
      local_190 = (long *)0x0;
      iVar19 = 0;
    }
LAB_0047a241:
    plVar26 = local_190;
    plVar24 = local_160;
    uVar13 = uVar40;
    uVar9 = uVar4;
    bVar2 = bVar12 & 0x10;
    bVar36 = bVar61;
    if (uVar3 < *(ushort *)(local_1b0 + 0x60)) {
      uVar13 = uVar4 & 0xff;
      bVar36 = false;
      plVar26 = local_160;
      plVar24 = local_190;
      uVar9 = uVar40;
      bVar2 = bVar61;
      if ((*(char *)(*(long *)(local_1b0 + 0x38) + (ulong)uVar3) == '\0') != (uint)local_1d0) {
        plVar26 = local_190;
        plVar24 = local_160;
        uVar13 = uVar40;
        uVar9 = uVar4;
        bVar2 = bVar12 & 0x10;
        bVar36 = bVar61;
      }
    }
    local_160 = plVar24;
    local_190 = plVar26;
    if ((param_4 != 0) && ((*(byte *)(lVar43 + 0x2a) & 0x10) != 0)) {
      sqlite3VdbeAddOp3(param_2,0x86,iVar41,0,0);
    }
    lVar42 = *(long *)(param_5 + 0x14);
    uVar48 = *(undefined8 *)(lVar42 + 0x20);
    plVar26 = (long *)param_1[2];
    uVar40 = *(ushort *)(lVar42 + 0x2e);
    uVar18 = (uint)*(ushort *)(lVar42 + 0x18);
    iVar17 = (int)param_1[7] + 1;
    *(uint *)(param_1 + 7) = (int)param_1[7] + uVar18 + uVar50;
    uVar48 = sqlite3IndexAffinityStr(*param_1,uVar48);
    lVar27 = sqlite3DbStrDup(*param_1,uVar48);
    uVar37 = (uint)uVar40;
    if (uVar40 != 0) {
      iVar47 = param_5[2];
      sqlite3VdbeAddOp3(plVar26,0x49,0,iVar17,(uVar37 - 1) + iVar17);
      sqlite3VdbeAddOp3(plVar26,(-((uint)local_1d0 == 0) & 4U) + 0x22,iVar47,0,0);
      iVar54 = (int)plVar26[0x13];
      if (iVar54 < *(int *)((long)plVar26 + 0x9c)) {
        *(int *)(plVar26 + 0x13) = iVar54 + 1;
        lVar29 = (long)iVar54;
        lVar35 = plVar26[0x12];
        *(undefined8 *)(lVar35 + lVar29 * 0x18) = 0xb;
        *(undefined8 *)(lVar35 + 8 + lVar29 * 0x18) = 0;
        *(undefined8 *)(lVar35 + 0x10 + lVar29 * 0x18) = 0;
      }
      else {
        iVar54 = growOp3(plVar26,0xb,0,0,0);
      }
      iVar52 = sqlite3VdbeAddOp4Int
                         (plVar26,(-((uint)local_1d0 == 0) & 3U) + 0x17,iVar47,0,iVar17,uVar37);
      param_5[5] = iVar52;
      if (iVar54 < 0) {
        iVar54 = (int)plVar26[0x13] + -1;
      }
      puVar38 = &dummy_68;
      if (*(char *)(*plVar26 + 99) == '\0') {
        puVar38 = (undefined1 *)(plVar26[0x12] + (long)iVar54 * 0x18);
      }
      *(int *)(puVar38 + 8) = (int)plVar26[0x13];
      uVar51 = 0;
      do {
        uVar46 = uVar51 + 1;
        sqlite3VdbeAddOp3(plVar26,0x5c,iVar47,uVar51,iVar17 + uVar51);
        uVar51 = uVar46;
      } while (uVar46 != uVar37);
    }
    uVar60 = (ulong)uVar40;
    if (uVar37 < uVar18) {
      do {
        iVar54 = iVar17 + (int)uVar60;
        plVar24 = *(long **)(*(long *)(lVar42 + 0x38) + uVar60 * 8);
        iVar47 = codeEqualityTerm(param_1,plVar24,param_5,uVar60 & 0xffffffff,uVar59 & 1,iVar54);
        if (iVar54 != iVar47) {
          if (uVar18 + uVar50 == 1) {
            if (iVar17 != 0) {
              bVar12 = *(byte *)((long)param_1 + 0x1f);
              if (bVar12 < 8) {
                *(byte *)((long)param_1 + 0x1f) = bVar12 + 1;
                *(int *)((long)param_1 + (ulong)bVar12 * 4 + 200) = iVar17;
              }
            }
            iVar17 = iVar47;
          }
          else {
            sqlite3VdbeAddOp3(plVar26,0x4e,iVar47,iVar54,0);
          }
        }
        if ((*(ushort *)((long)plVar24 + 0x14) & 1) == 0) {
          if ((*(ushort *)((long)plVar24 + 0x14) & 0x100) == 0) {
            uVar48 = *(undefined8 *)(*plVar24 + 0x18);
            if (((*(byte *)((long)plVar24 + 0x13) & 8) == 0) &&
               (iVar47 = sqlite3ExprCanBeNull(uVar48), iVar47 != 0)) {
              sqlite3VdbeAddOp3(plVar26,0x32,iVar17 + (int)uVar60,param_5[3],0);
            }
            if ((*(char *)(*param_1 + 99) == '\0') && ((int)param_1[6] == 0)) {
              bVar12 = *(byte *)(lVar27 + uVar60);
              iVar47 = (int)(char)bVar12;
              bVar11 = sqlite3ExprAffinity(uVar48);
              if (((char)bVar11 < 'A') || ((char)bVar12 < 'A')) {
                bVar12 = bVar12 | 0x40;
                if ('@' < (char)bVar11) {
                  bVar12 = bVar11;
                }
                if (bVar12 == 0x41) goto LAB_0047a4df;
              }
              else if (((char)bVar11 < 'C') && ((char)bVar12 < 'C')) {
LAB_0047a4df:
                iVar47 = 0x41;
                *(undefined1 *)(lVar27 + uVar60) = 0x41;
              }
              iVar47 = sqlite3ExprNeedsNoAffinityChange(uVar48,iVar47);
              if (iVar47 != 0) goto LAB_0047a3e2;
            }
          }
        }
        else if (((*(byte *)(*plVar24 + 5) & 8) != 0) && (lVar27 != 0)) {
LAB_0047a3e2:
          *(undefined1 *)(lVar27 + uVar60) = 0x41;
        }
        uVar60 = uVar60 + 1;
      } while ((int)uVar60 < (int)uVar18);
    }
    uVar18 = (uint)uVar3;
    if ((uVar13 == 0) || (lVar27 == 0)) {
      local_130 = 0;
    }
    else {
      local_130 = sqlite3DbStrDup(lVar28,(ulong)uVar3 + lVar27);
    }
    uVar37 = uVar18;
    if (iVar19 == 0) {
      iVar47 = param_5[4];
      if (local_160 != (long *)0x0) goto LAB_0047a9b6;
      if (local_190 == (long *)0x0) {
        local_168._0_4_ = 1;
        if (bVar36 == false) goto LAB_0047b09e;
LAB_0047be0e:
        sqlite3VdbeAddOp3(param_2,0x49,0,uVar18 + iVar17);
        local_128 = uVar18 + 1;
        local_160._0_4_ = 1;
        iVar52 = 0;
        uVar51 = uVar18;
        goto LAB_0047ab06;
      }
      local_168._0_4_ = (uint)((*(byte *)((long)local_190 + 0x14) & 0x28) != 0);
      if (bVar36 != false) goto LAB_0047be0e;
LAB_0047b09e:
      codeApplyAffinity_isra_0(param_1[2],iVar17,uVar18,lVar27);
      if ((*(ushort *)(lVar43 + 0x2e) == 0) || (*(ushort *)(lVar43 + 0x2e) != uVar18)) {
        local_160._0_4_ = 0;
        iVar52 = 1;
        iVar54 = (uint)(uVar3 != 0) * 4 + 2;
        local_128 = uVar18;
        goto LAB_0047ab55;
      }
      local_160._0_4_ = 0;
      if (local_190 != (long *)0x0) goto LAB_0047bfdc;
      iVar54 = 0;
joined_r0x0047c341:
      if (bVar2 == 0) goto LAB_0047aced;
LAB_0047af5c:
      sqlite3VdbeAddOp3(param_2,0x49,0,uVar18 + iVar17);
      local_168._0_4_ = 0;
LAB_0047af82:
      uVar37 = uVar18 + 1;
      if (lVar27 != 0) goto LAB_0047acf8;
      if (local_130 != 0) {
        sqlite3DbFreeNN(lVar28,local_130);
        if (param_5[0xf] != 0) goto LAB_0047afbd;
        goto LAB_0047ad2d;
      }
      if (param_5[0xf] == 0) {
        param_5[0xf] = (int)param_2[0x13];
      }
LAB_0047afbd:
      uVar51 = uVar37;
      iVar52 = (uint)local_168 + (uint)local_1d0 * 2;
      if (iVar19 != 0) {
        sqlite3VdbeAddOp3(param_2,0x14,iVar19,(int)param_2[0x13] + 3,0);
        sqlite3VdbeAddOp4Int
                  (param_2,*(undefined1 *)((long)&aEndOp_49 + (long)iVar52),iVar41,iVar47,iVar17,
                   uVar51);
        if (iVar54 != 0) goto LAB_0047b016;
        goto LAB_0047b663;
      }
      sqlite3VdbeAddOp4Int
                (param_2,*(undefined1 *)((long)&aEndOp_49 + (long)iVar52),iVar41,iVar47,iVar17,
                 uVar51);
      if (iVar54 != 0) {
LAB_0047b016:
        if (iVar54 < 0) {
          iVar54 = (int)param_2[0x13] + -1;
        }
        puVar38 = &dummy_68;
        if (*(char *)(*param_2 + 99) == '\0') {
          puVar38 = (undefined1 *)(param_2[0x12] + (long)iVar54 * 0x18);
        }
        *(int *)(puVar38 + 8) = (int)param_2[0x13];
        goto LAB_0047ad44;
      }
    }
    else {
      iVar47 = param_5[10];
      if (local_160 == (long *)0x0) {
        if (local_190 == (long *)0x0) {
          local_168._0_4_ = 1;
        }
        else {
          local_168._0_4_ = (uint)((*(byte *)((long)local_190 + 0x14) & 0x28) != 0);
        }
        if (bVar36 != false) goto LAB_0047be0e;
        sqlite3VdbeAddOp3(param_2,0x49,0,uVar18 + iVar17);
        local_128 = uVar18 + 1;
        codeApplyAffinity_isra_0(param_1[2],iVar17,local_128,lVar27);
        if ((*(ushort *)(lVar43 + 0x2e) != local_128) || (*(ushort *)(lVar43 + 0x2e) == 0)) {
          iVar52 = 1;
          iVar54 = 6;
          local_160._0_4_ = 0;
          goto LAB_0047b5ee;
        }
        local_160._0_4_ = 0;
        if (local_190 == (long *)0x0) {
          if (bVar2 != 0) {
            iVar54 = 0;
            goto LAB_0047af82;
          }
          goto LAB_0047c416;
        }
LAB_0047bfdc:
        iVar54 = 0;
        pcVar49 = *(char **)(*local_190 + 0x18);
LAB_0047abe3:
        iVar52 = uVar18 + iVar17;
        codeExprOrVector(param_1,pcVar49,iVar52,uVar13);
        uVar40 = *(ushort *)((long)local_190 + 0x12);
        if ((uVar40 & 0x100) != 0) {
          uVar37 = param_5[0xb];
          puVar38 = &dummy_68;
          if (*(char *)(*param_2 + 99) == '\0') {
            puVar38 = (undefined1 *)(param_2[0x12] + (long)((int)param_2[0x13] + -1) * 0x18);
          }
          *(ushort *)(puVar38 + 2) = (ushort)uVar37 & 1;
          *(uint *)(puVar38 + 0xc) = uVar37 >> 1;
        }
        if (((uVar40 & 0x80) == 0) && (iVar21 = sqlite3ExprCanBeNull(pcVar49), iVar21 != 0)) {
          sqlite3VdbeAddOp3(param_2,0x32,iVar52,iVar47);
        }
        if (local_130 != 0) {
          updateRangeAffinityStr(pcVar49,uVar13,local_130);
          codeApplyAffinity_isra_0(param_1[2],iVar52,uVar13,local_130);
        }
        cVar10 = *pcVar49;
        if (cVar10 == -0x51) {
          cVar10 = pcVar49[2];
        }
        uVar37 = uVar13 + uVar18;
        if (cVar10 == -0x50) {
          iVar52 = **(int **)(pcVar49 + 0x20);
LAB_0047bd45:
          if (1 < iVar52) {
            local_168._0_4_ = 1;
            goto LAB_0047aced;
          }
        }
        else if (cVar10 == -0x77) {
          iVar52 = **(int **)(*(long *)(pcVar49 + 0x20) + 0x20);
          goto LAB_0047bd45;
        }
        disableTerm(param_5,local_190);
      }
      else {
LAB_0047a9b6:
        if ((*(byte *)((long)local_160 + 0x14) & 0x28) == 0) {
          if (local_190 != (long *)0x0) {
            iVar52 = 0;
            goto LAB_0047a9df;
          }
          local_168._0_4_ = 1;
          iVar52 = 0;
        }
        else {
          iVar52 = 1;
          if (local_190 == (long *)0x0) {
            local_168._0_4_ = 1;
          }
          else {
LAB_0047a9df:
            local_168._0_4_ = (uint)((*(byte *)((long)local_190 + 0x14) & 0x28) != 0);
          }
        }
        pcVar49 = *(char **)(*local_160 + 0x18);
        codeExprOrVector(param_1,pcVar49,uVar18 + iVar17,uVar9);
        uVar40 = *(ushort *)((long)local_160 + 0x12);
        if ((uVar40 & 0x100) != 0) {
          uVar51 = param_5[0xb];
          puVar38 = &dummy_68;
          if (*(char *)(*param_2 + 99) == '\0') {
            puVar38 = (undefined1 *)(param_2[0x12] + (long)((int)param_2[0x13] + -1) * 0x18);
          }
          *(ushort *)(puVar38 + 2) = (ushort)uVar51 & 1;
          *(uint *)(puVar38 + 0xc) = uVar51 >> 1;
        }
        if (((uVar40 & 0x80) == 0) && (iVar54 = sqlite3ExprCanBeNull(pcVar49), iVar54 != 0)) {
          sqlite3VdbeAddOp3(param_2,0x32,uVar18 + iVar17,iVar47);
        }
        if (lVar27 != 0) {
          updateRangeAffinityStr(pcVar49,(uint)uVar9,(ulong)uVar3 + lVar27);
        }
        local_128 = uVar9 + uVar18;
        cVar10 = *pcVar49;
        if (cVar10 == -0x51) {
          cVar10 = pcVar49[2];
        }
        uVar51 = local_128;
        if (cVar10 == -0x50) {
          iVar54 = **(int **)(pcVar49 + 0x20);
LAB_0047bffb:
          if (1 < iVar54) {
            local_160._0_4_ = 0;
            iVar52 = 1;
            goto LAB_0047ab06;
          }
        }
        else if (cVar10 == -0x77) {
          iVar54 = **(int **)(*(long *)(pcVar49 + 0x20) + 0x20);
          goto LAB_0047bffb;
        }
        disableTerm(param_5,local_160);
        local_160._0_4_ = 0;
LAB_0047ab06:
        codeApplyAffinity_isra_0(param_1[2],iVar17,uVar51,lVar27);
        if ((*(ushort *)(lVar43 + 0x2e) == 0) || (*(ushort *)(lVar43 + 0x2e) != local_128)) {
          iVar54 = iVar52 * 2 + 4;
          if (iVar19 != 0) {
LAB_0047b5ee:
            sqlite3VdbeAddOp3(param_2,0x46,1,iVar19,0);
          }
LAB_0047ab55:
          cVar10 = *(char *)((long)&aStartOp_50 + (long)(int)((uint)local_1d0 + iVar54));
          if (((*(byte *)(lVar43 + 0x2a) & 0x10) == 0) || (cVar10 != '\x19')) {
            iVar54 = 0;
          }
          else {
            iVar21 = (**(short **)(local_1b0 + 0x10) + 9) / 10;
            iVar54 = (int)param_2[0x13];
            if (iVar54 < *(int *)((long)param_2 + 0x9c)) {
              *(int *)(param_2 + 0x13) = iVar54 + 1;
              lVar35 = (long)iVar54;
              lVar42 = param_2[0x12];
              *(int *)(lVar42 + 4 + lVar35 * 0x18) = iVar21;
              *(undefined8 *)(lVar42 + 8 + lVar35 * 0x18) = 0;
              *(undefined8 *)(lVar42 + 0x10 + lVar35 * 0x18) = 0;
              *(undefined4 *)(lVar42 + lVar35 * 0x18) = 0x7a;
            }
            else {
              iVar54 = growOp3(param_2,0x7a,iVar21,0,0);
              cVar10 = '\x19';
            }
          }
          sqlite3VdbeAddOp4Int(param_2,cVar10,iVar41,iVar47,iVar17,local_128);
          if (iVar19 == 0) {
            if (local_190 == (long *)0x0) goto joined_r0x0047c341;
          }
          else {
            sqlite3VdbeAddOp3(param_2,0xb,0,(int)param_2[0x13] + 2,0);
            sqlite3VdbeAddOp4Int
                      (param_2,*(undefined1 *)
                                ((long)&aStartOp_50 +
                                (long)(int)((uint)local_1d0 + 2 + (uint)(1 < local_128) * 4)),iVar41
                       ,iVar47,iVar17,local_128 - iVar52);
            if (local_190 == (long *)0x0) {
              if (bVar2 != 0) goto LAB_0047af82;
              goto LAB_0047aced;
            }
          }
          pcVar49 = *(char **)(*local_190 + 0x18);
          if (iVar54 != 0) {
            param_5[0xf] = (int)param_2[0x13];
          }
          goto LAB_0047abe3;
        }
        if (local_190 != (long *)0x0) goto LAB_0047bfdc;
        if (bVar2 != 0) {
          iVar54 = 0;
          if (iVar19 == 0) goto LAB_0047af5c;
          goto LAB_0047af82;
        }
LAB_0047c416:
        iVar54 = 0;
      }
LAB_0047aced:
      if (lVar27 != 0) {
LAB_0047acf8:
        sqlite3DbFreeNN(lVar28,lVar27);
      }
      if (local_130 != 0) {
        sqlite3DbFreeNN(lVar28,local_130);
      }
      if (param_5[0xf] == 0) {
LAB_0047ad2d:
        param_5[0xf] = (int)param_2[0x13];
      }
      uVar51 = 0;
      if (uVar37 != 0) goto LAB_0047afbd;
LAB_0047ad44:
      if (iVar19 != 0) {
LAB_0047b663:
        sqlite3VdbeAddOp3(param_2,0x12,iVar19,(int)param_2[0x13] + 2,0);
        sqlite3VdbeAddOp4Int
                  (param_2,*(undefined1 *)
                            ((long)&aEndOp_49 + (long)(int)((uint)local_1d0 * 2 + (int)local_160)),
                   iVar41,iVar47,iVar17,(int)local_160 + uVar51);
      }
    }
    uVar37 = *(uint *)(lVar43 + 0x28);
    if ((uVar37 & 0x40000) != 0) {
      sqlite3VdbeAddOp3(param_2,0x7b,iVar41,uVar18);
      uVar37 = *(uint *)(lVar43 + 0x28);
    }
    if (((uVar37 & 0x40) == 0) || ((*(byte *)((long)param_3 + 0x3c) & 0x20) != 0)) {
      if ((*(byte *)(*(long *)(local_1b0 + 0x18) + 0x30) & 0x80) == 0) {
        puVar32 = (undefined8 *)*param_3;
        uVar48 = puVar32[2];
        *(byte *)((long)param_3 + 0x44) = *(byte *)((long)param_3 + 0x44) | 1;
        sqlite3VdbeAddOp3(uVar48,0x8b,iVar41,0);
        if ((*(byte *)((long)param_3 + 0x3c) & 0x20) != 0) {
          puVar30 = (undefined8 *)puVar32[0x14];
          if ((undefined8 *)puVar32[0x14] == (undefined8 *)0x0) {
            puVar30 = puVar32;
          }
          if (*(int *)(puVar30 + 0xe) == 0) {
            lVar28 = *(long *)(local_1b0 + 0x18);
            piVar34 = (int *)sqlite3DbMallocZero(*puVar32,(long)(*(short *)(lVar28 + 0x36) + 1) << 2
                                                );
            if (piVar34 != (int *)0x0) {
              *piVar34 = (int)*(short *)(lVar28 + 0x36);
              uVar40 = *(ushort *)(local_1b0 + 0x60);
              if (1 < uVar40) {
                uVar60 = 1;
                lVar42 = *(long *)(local_1b0 + 8);
                do {
                  sVar14 = *(short *)(lVar42 + -2 + uVar60 * 2);
                  if ((*(byte *)(lVar28 + 0x30) & 0x20) == 0) {
                    if (-1 < sVar14) goto LAB_0047c181;
                  }
                  else if (-1 < sVar14) {
                    sVar14 = sqlite3TableColumnToStorage_part_0(lVar28,(int)sVar14);
LAB_0047c181:
                    piVar34[(long)sVar14 + 1] = (int)uVar60;
                  }
                  uVar60 = uVar60 + 1;
                } while (uVar60 != uVar40);
              }
              sqlite3VdbeChangeP4(uVar48,0xffffffff,piVar34,0xfffffff1);
            }
            goto LAB_0047aecb;
          }
          if (*param_5 == 0) goto LAB_0047aee1;
          goto LAB_0047b75f;
        }
        bVar61 = false;
        goto LAB_0047ad78;
      }
      if (iVar57 != iVar41) {
        lVar28 = *(long *)(*(long *)(local_1b0 + 0x18) + 0x10);
        while( true ) {
          if (lVar28 == 0) {
                    /* WARNING: Does not return */
            pcVar8 = (code *)invalidInstructionException();
            (*pcVar8)();
          }
          if ((*(byte *)(lVar28 + 99) & 3) == 2) break;
          lVar28 = *(long *)(lVar28 + 0x28);
        }
        uVar18 = (uint)*(ushort *)(lVar28 + 0x5e);
        iVar19 = sqlite3GetTempRange(param_1,*(ushort *)(lVar28 + 0x5e));
        if (uVar18 != 0) {
          lVar42 = 0;
          do {
            if (*(ushort *)(local_1b0 + 0x60) != 0) {
              lVar27 = 0;
              do {
                if (*(short *)(*(long *)(lVar28 + 8) + lVar42 * 2) ==
                    *(short *)(*(long *)(local_1b0 + 8) + lVar27 * 2)) {
                  iVar17 = (int)(short)lVar27;
                  goto LAB_0047ae85;
                }
                lVar27 = lVar27 + 1;
              } while ((int)lVar27 < (int)(uint)*(ushort *)(local_1b0 + 0x60));
            }
            iVar17 = -1;
LAB_0047ae85:
            iVar47 = (int)lVar42;
            lVar42 = lVar42 + 1;
            sqlite3VdbeAddOp3(param_2,0x5c,iVar41,iVar17,iVar19 + iVar47);
          } while ((int)lVar42 < (int)(uint)*(ushort *)(lVar28 + 0x5e));
        }
        sqlite3VdbeAddOp4Int(param_2,0x1e,iVar57,iVar15);
      }
LAB_0047aecb:
      if (*param_5 == 0) {
        bVar61 = false;
        if ((*(byte *)((long)param_3 + 0x3c) & 0x20) == 0) goto LAB_0047ba72;
LAB_0047aee1:
        bVar61 = false;
        goto LAB_0047aee4;
      }
LAB_0047b75f:
      bVar61 = false;
    }
    else {
      bVar61 = true;
LAB_0047ad78:
      if (*param_5 == 0) {
LAB_0047ba72:
        if ((*(long *)(local_1b0 + 0x50) != 0) || ((*(byte *)(local_1b0 + 100) & 4) != 0)) {
          local_a0 = &local_f8;
          lVar28 = *(long *)(local_1b0 + 0x18);
          local_c8 = (undefined1  [16])0x0;
          local_b8 = (undefined1  [16])0x0;
          local_a8 = 0;
          local_d8 = *(undefined8 *)*param_3;
          local_f0 = CONCAT44(iVar41,iVar57);
          local_e0 = param_3;
          if (*(short *)(local_1b0 + 0x60) != 0) {
            local_1b8 = (long *)(*(long *)(local_1b0 + 0x50) + 8);
            lVar42 = 0;
            do {
              sVar14 = *(short *)(*(long *)(local_1b0 + 8) + lVar42 * 2);
              if (sVar14 == -2) {
                local_f8 = *local_1b8;
                local_78._0_6_ = CONCAT24(1,(undefined4)local_78);
                puStack_70 = (undefined1 *)((ulong)puStack_70 & 0xffffffff00000000);
                local_98._8_8_ = exprNodeIsConstant;
                local_88._0_8_ = sqlite3SelectWalkFail;
                if (local_f8 != 0) {
                  walkExpr(local_98);
                  if (local_78._4_2_ == 0) {
                    local_c8._8_8_ = whereIndexExprTransNode;
                    goto LAB_0047bb93;
                  }
                }
              }
              else if (-1 < sVar14) {
                puVar32 = (undefined8 *)((long)sVar14 * 0x10 + *(long *)(lVar28 + 8));
                uVar40 = *(ushort *)((long)puVar32 + 0xe);
                if ((uVar40 & 0x20) != 0) {
                  if ((uVar40 & 0x200) != 0) {
                    pbVar33 = (byte *)*puVar32;
                    bVar12 = *pbVar33;
                    while (bVar12 != 0) {
                      pbVar33 = pbVar33 + 1;
                      bVar12 = *pbVar33;
                    }
                    if ((uVar40 & 4) != 0) {
                      do {
                        pbVar33 = pbVar33 + 1;
                      } while (*pbVar33 != 0);
                    }
                    pcVar49 = "BINARY";
                    do {
                      pbVar33 = pbVar33 + 1;
                      bVar12 = *pbVar33;
                      if (bVar12 == *pcVar49) {
                        if (bVar12 == 0) break;
                      }
                      else if (sqlite3UpperToLower[bVar12] != sqlite3UpperToLower[(byte)*pcVar49])
                      goto LAB_0047bc43;
                      pcVar49 = pcVar49 + 1;
                    } while( true );
                  }
                  local_c8._8_8_ = whereIndexExprTransColumn;
                  local_e4 = (int)sVar14;
LAB_0047bb93:
                  local_e8 = (undefined4)lVar42;
                  if (param_3[4] != 0) {
                    walkExpr(local_c8);
                  }
                  piVar34 = (int *)param_3[2];
                  if ((piVar34 != (int *)0x0) && (iVar19 = *piVar34, 0 < iVar19)) {
                    plVar26 = (long *)(piVar34 + 2);
                    do {
                      if ((*plVar26 != 0) && (iVar17 = walkExpr(local_c8), iVar17 != 0)) break;
                      plVar26 = plVar26 + 3;
                    } while (plVar26 != (long *)(piVar34 + (ulong)(iVar19 - 1) * 6 + 8));
                  }
                  piVar34 = (int *)param_3[3];
                  if ((piVar34 != (int *)0x0) && (iVar19 = *piVar34, 0 < iVar19)) {
                    plVar26 = (long *)(piVar34 + 2);
                    do {
                      if ((*plVar26 != 0) && (iVar17 = walkExpr(local_c8), iVar17 != 0)) break;
                      plVar26 = plVar26 + 3;
                    } while (plVar26 != (long *)(piVar34 + (ulong)(iVar19 - 1) * 6 + 8));
                  }
                }
              }
LAB_0047bc43:
              lVar42 = lVar42 + 1;
              local_1b8 = local_1b8 + 3;
            } while ((int)lVar42 < (int)(uint)*(ushort *)(local_1b0 + 0x60));
          }
        }
LAB_0047aee4:
        if (*(long *)(local_1b0 + 0x48) != 0) {
          whereApplyPartialIndexConstraints(*(long *)(local_1b0 + 0x48),iVar57,param_3 + 0xd);
        }
      }
    }
    uVar18 = *(uint *)(lVar43 + 0x28);
    param_5[0xe] = iVar41;
    cVar10 = -0x4d;
    if ((uVar18 & 0x1000) == 0) {
      cVar10 = '\x05' - (char)local_1d0;
    }
    *(char *)((long)param_5 + 0x35) = cVar10;
    *(byte *)((long)param_5 + 0x36) = (byte)(uVar18 >> 0x10) & 1;
    if ((uVar18 & 0xf) == 0) {
      *(undefined1 *)((long)param_5 + 0x37) = 1;
    }
    iVar41 = 1;
    if (bVar61) goto LAB_0047968f;
  }
  else {
    uVar16 = *(undefined4 *)(lVar42 + 0x3c);
    sqlite3VdbeAddOp3(param_2,0xd,uVar16,0);
    iVar19 = (int)param_2[0x13];
    if (iVar19 < *(int *)((long)param_2 + 0x9c)) {
      *(int *)(param_2 + 0x13) = iVar19 + 1;
      lVar43 = (long)iVar19;
      lVar28 = param_2[0x12];
      *(undefined4 *)(lVar28 + 0xc + lVar43 * 0x18) = 0;
      *(undefined8 *)(lVar28 + 0x10 + lVar43 * 0x18) = 0;
      *(undefined4 *)(lVar28 + lVar43 * 0x18) = 0xe;
      *(ulong *)(lVar28 + 4 + lVar43 * 0x18) = CONCAT44(iVar41,uVar16);
    }
    else {
      iVar19 = growOp3(param_2,0xe,uVar16,iVar41);
    }
    param_5[0xf] = iVar19;
    *(undefined1 *)((long)param_5 + 0x35) = 0xb;
LAB_0047968f:
    local_1b0 = 0;
    iVar41 = 2;
  }
  uVar18 = *(uint *)((long)param_3 + 0x7c);
  if (0 < (int)uVar18) {
LAB_004796c0:
    plVar26 = (long *)param_3[0x11];
    plVar24 = plVar26 + (ulong)uVar18 * 7;
    iVar19 = 0;
LAB_004797f8:
    do {
      uVar40 = *(ushort *)((long)plVar26 + 0x12);
      if ((uVar40 & 6) == 0) {
        if ((plVar26[6] & *(ulong *)(param_5 + 0x16)) == 0) {
          lVar28 = *plVar26;
          if ((*(byte *)(lVar6 + 0x44 + uVar22 * 0x70) & 8) == 0) {
            if (iVar41 == 1) {
              local_78 = 0;
              local_c8._8_4_ = param_5[1];
              local_88 = (undefined1  [16])0x0;
              local_c8._0_8_ = local_1b0;
              local_98 = ZEXT816(0x407a00) << 0x40;
              if (lVar28 != 0) {
LAB_004799af:
                puStack_70 = local_c8;
                local_78 = 0;
                local_88 = (undefined1  [16])0x0;
                walkExpr(local_98);
                if (local_78._4_2_ != 0) {
                  iVar19 = 2;
                  goto LAB_004797eb;
                }
              }
              uVar40 = *(ushort *)((long)plVar26 + 0x12);
joined_r0x00479704:
              if ((uVar40 & 0x1000) != 0) {
                iVar17 = 3;
                if (iVar19 != 0) {
                  iVar17 = iVar19;
                }
                plVar26 = plVar26 + 7;
                iVar19 = iVar17;
                if (plVar26 == plVar24) break;
                goto LAB_004797f8;
              }
            }
            else {
LAB_004796fc:
              if (iVar41 != 3) goto joined_r0x00479704;
            }
            if (((uVar40 & 0x200) == 0) || (uVar18 = param_5[0xb], uVar18 == 0)) {
              sqlite3ExprIfFalse(param_1,lVar28,iVar15,0x10);
            }
            else {
              iVar17 = (int)param_2[0x13];
              iVar47 = (-(uint)((uVar18 & 1) == 0) & 0xfffffffe) + 0x14;
              if (iVar17 < *(int *)((long)param_2 + 0x9c)) {
                *(int *)(param_2 + 0x13) = iVar17 + 1;
                lVar42 = (long)iVar17;
                lVar43 = param_2[0x12];
                *(char *)(lVar43 + lVar42 * 0x18) = (char)iVar47;
                *(undefined2 *)(lVar43 + 2 + lVar42 * 0x18) = 0;
                *(uint *)(lVar43 + 4 + lVar42 * 0x18) = uVar18 >> 1;
                *(undefined8 *)(lVar43 + 8 + lVar42 * 0x18) = 0;
                *(undefined8 *)(lVar43 + 0x10 + lVar42 * 0x18) = 0;
                *(undefined1 *)(lVar43 + 1 + lVar42 * 0x18) = 0;
              }
              else {
                iVar17 = growOp3(param_2,iVar47,uVar18 >> 1,0);
              }
              sqlite3ExprIfFalse(param_1,lVar28,iVar15,0x10);
              if (iVar17 != 0) {
                if (iVar17 < 0) {
                  iVar17 = (int)param_2[0x13] + -1;
                }
                puVar38 = &dummy_68;
                if (*(char *)(*param_2 + 99) == '\0') {
                  puVar38 = (undefined1 *)(param_2[0x12] + (long)iVar17 * 0x18);
                }
                *(int *)(puVar38 + 8) = (int)param_2[0x13];
              }
            }
            *(ushort *)((long)plVar26 + 0x12) = *(ushort *)((long)plVar26 + 0x12) | 4;
          }
          else if ((*(byte *)(lVar28 + 4) & 1) != 0) {
            if (iVar41 == 1) {
              local_c8._8_4_ = param_5[1];
              local_c8._0_8_ = local_1b0;
              local_98 = ZEXT816(0x407a00) << 0x40;
              goto LAB_004799af;
            }
            goto LAB_004796fc;
          }
        }
        else {
          *(byte *)((long)param_3 + 0x44) = *(byte *)((long)param_3 + 0x44) | 2;
        }
      }
LAB_004797eb:
      plVar26 = plVar26 + 7;
      iVar17 = iVar19;
    } while (plVar26 != plVar24);
    iVar41 = iVar17;
    if (iVar41 != 0) goto code_r0x004798cf;
    plVar26 = (long *)param_3[0x11];
    if (0 < (int)*(uint *)((long)param_3 + 0x7c)) {
      plVar24 = plVar26 + (ulong)*(uint *)((long)param_3 + 0x7c) * 7;
      do {
        if (((((*(byte *)((long)plVar26 + 0x12) & 6) == 0) &&
             ((*(ushort *)((long)plVar26 + 0x14) & 0x82) != 0)) &&
            ((*(ushort *)((long)plVar26 + 0x14) & 0x800) != 0)) &&
           ((*(int *)((long)plVar26 + 0x1c) == iVar57 &&
            ((*(byte *)(lVar6 + 0x44 + uVar22 * 0x70) & 8) == 0)))) {
          lVar28 = *plVar26;
          plVar23 = (long *)sqlite3WhereFindTerm
                                      (param_3 + 0xd,iVar57,(int)plVar26[4],param_6,0x83,0);
          if (((plVar23 != (long *)0x0) && ((*(byte *)((long)plVar23 + 0x12) & 4) == 0)) &&
             (((pauVar7 = (undefined1 (*) [16])*plVar23, (*(byte *)((long)plVar23 + 0x14) & 1) == 0
               || (((*pauVar7)[5] & 8) == 0)) || (**(int **)(*(long *)pauVar7[2] + 0x20) < 2)))) {
            local_98 = *pauVar7;
            local_78 = *(undefined8 *)pauVar7[2];
            puStack_70 = *(undefined1 **)(pauVar7[2] + 8);
            local_68 = *(undefined8 *)pauVar7[3];
            uStack_60 = *(undefined8 *)(pauVar7[3] + 8);
            local_58 = *(undefined8 *)pauVar7[4];
            local_88._8_8_ = SUB168(pauVar7[1],8);
            local_88._0_8_ = *(undefined8 *)(lVar28 + 0x10);
            sqlite3ExprIfFalse(param_1,local_98,iVar15,0x10);
            *(ushort *)((long)plVar23 + 0x12) = *(ushort *)((long)plVar23 + 0x12) | 4;
          }
        }
        plVar26 = plVar26 + 7;
      } while (plVar26 != plVar24);
      iVar57 = *param_5;
      goto joined_r0x00479b47;
    }
  }
LAB_004798e1:
  iVar57 = *param_5;
joined_r0x00479b47:
  if (iVar57 != 0) {
    param_5[7] = (int)param_2[0x13];
    sqlite3VdbeAddOp3(param_2,0x46,1,iVar57,0);
    if (0 < *(int *)((long)param_3 + 0x7c)) {
      puVar32 = (undefined8 *)param_3[0x11];
      iVar57 = 0;
      do {
        if (((*(byte *)((long)puVar32 + 0x12) & 6) == 0) &&
           ((puVar32[6] & *(ulong *)(param_5 + 0x16)) == 0)) {
          sqlite3ExprIfFalse(param_1,*puVar32,iVar15,0x10);
          *(ushort *)((long)puVar32 + 0x12) = *(ushort *)((long)puVar32 + 0x12) | 4;
        }
        iVar57 = iVar57 + 1;
        puVar32 = puVar32 + 7;
      } while (iVar57 < *(int *)((long)param_3 + 0x7c));
    }
  }
  param_6 = *(ulong *)(param_5 + 0x16);
LAB_004798ef:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return param_6;
code_r0x004798cf:
  uVar18 = *(uint *)((long)param_3 + 0x7c);
  if ((int)uVar18 < 1) goto LAB_004798e1;
  goto LAB_004796c0;
}

