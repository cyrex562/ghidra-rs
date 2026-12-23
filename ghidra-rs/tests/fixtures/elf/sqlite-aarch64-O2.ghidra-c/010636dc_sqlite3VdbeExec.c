
/* WARNING: Type propagation algorithm not settling */

uint sqlite3VdbeExec(long *param_1)

{
  undefined1 (*pauVar1) [16];
  ____u8 puVar2;
  undefined1 (*pauVar3) [16];
  int iVar4;
  char cVar5;
  u8 uVar6;
  byte bVar7;
  uint3 uVar8;
  bool bVar9;
  bool bVar10;
  short sVar11;
  int iVar12;
  uint uVar13;
  int iVar14;
  int iVar15;
  compiler_rt_comparef_Order cVar16;
  int iVar17;
  undefined8 uVar18;
  ulong *puVar19;
  char *pcVar20;
  undefined4 *puVar21;
  double *pdVar22;
  ulong uVar23;
  undefined4 *puVar24;
  char *pcVar25;
  byte bVar26;
  byte bVar27;
  u8 uVar28;
  ushort uVar29;
  ushort uVar30;
  uint uVar31;
  f64 fVar32;
  long lVar33;
  long *plVar34;
  byte *pbVar35;
  ushort *puVar36;
  long lVar37;
  uint uVar38;
  undefined4 uVar39;
  undefined8 *puVar40;
  undefined1 (*pauVar41) [16];
  double dVar42;
  ulong uVar43;
  long *plVar44;
  uint *puVar45;
  code *pcVar46;
  long lVar47;
  ushort uVar48;
  long lVar49;
  undefined1 *puVar50;
  long lVar51;
  undefined2 uVar52;
  uint uVar53;
  undefined8 *puVar54;
  uint uVar55;
  uint uVar56;
  undefined8 *puVar57;
  byte *pbVar58;
  byte *pbVar59;
  ulong uVar60;
  ulong uVar61;
  undefined1 uVar62;
  ____u8 puVar63;
  ____u8 puVar64;
  f64 *pfVar65;
  ____const_u8 src;
  double *pdVar66;
  uint uVar67;
  ____u8 puVar68;
  int *piVar69;
  ____u8 puVar70;
  long *plVar71;
  c_char *pcVar72;
  ulong *puVar73;
  usize uVar74;
  ulong *puVar75;
  double *pdVar76;
  ulong uVar77;
  f64 fVar78;
  ulong uVar79;
  uint *puVar80;
  ____u8 puVar81;
  byte *pbVar82;
  uint *puVar83;
  undefined4 uVar84;
  uint uVar85;
  double dVar86;
  undefined1 auVar87 [16];
  undefined1 auVar88 [16];
  undefined1 auVar89 [16];
  undefined1 auVar90 [16];
  undefined1 auVar91 [16];
  undefined1 auVar92 [16];
  undefined1 auVar93 [16];
  undefined1 auVar94 [16];
  undefined1 auVar95 [16];
  undefined1 auVar96 [16];
  f128 a;
  f128 b;
  undefined1 auVar97 [16];
  undefined1 auVar98 [16];
  undefined1 auVar99 [16];
  undefined1 auVar100 [16];
  undefined1 auVar101 [16];
  undefined8 uVar102;
  ____u8 local_1f8;
  double local_1f0;
  ushort local_1d0;
  int local_1bc;
  uint local_1b0;
  undefined4 uStack_1ac;
  uint local_174;
  byte *local_170;
  int local_168;
  undefined4 local_164;
  ulong local_160;
  double local_158;
  ____u8 puStack_150;
  undefined2 local_148;
  char local_146;
  undefined8 local_f0;
  undefined8 uStack_e8;
  undefined8 local_e0;
  undefined8 uStack_d8;
  undefined8 local_d0;
  ____u8 local_c8;
  undefined8 uStack_c0;
  long local_b8;
  double *local_b0;
  undefined8 local_a8;
  uint local_a0;
  undefined2 local_9c;
  undefined8 *local_98;
  ____u8 local_90;
  
  puVar81 = (____u8)*param_1;
  uVar13 = *(uint *)((long)param_1 + 0xd4);
  local_170 = (byte *)param_1[0x12];
  puVar64 = (____u8)param_1[0xe];
  uVar28 = puVar81[0x60];
  if (uVar13 != 0) {
    uVar31 = *(uint *)(puVar81 + 0x28);
    if (0 < (int)uVar31) {
      lVar49 = *(long *)(puVar81 + 0x20);
      if (((uVar13 & 1) != 0) &&
         (puVar54 = *(undefined8 **)(lVar49 + 8), puVar54 != (undefined8 *)0x0)) {
        *(undefined8 *)(puVar54[1] + 8) = *puVar54;
      }
      if (2 < uVar31) {
        puVar54 = (undefined8 *)(lVar49 + 0x48);
        uVar61 = 2;
        do {
          if (((uVar13 >> (ulong)((uint)uVar61 & 0x1f) & 1) != 0) &&
             (puVar57 = (undefined8 *)*puVar54, puVar57 != (undefined8 *)0x0)) {
            *(undefined8 *)(puVar57[1] + 8) = *puVar57;
          }
          uVar61 = uVar61 + 1;
          puVar54 = puVar54 + 4;
        } while (uVar31 != uVar61);
      }
    }
  }
  if (*(long *)(puVar81 + 0x200) == 0) {
    uVar61 = 0xffffffffffffffff;
  }
  else {
    uVar13 = *(uint *)(puVar81 + 0x210);
    uVar31 = 0;
    if (uVar13 != 0) {
      uVar31 = *(uint *)(param_1 + 0x1d) / uVar13;
    }
    uVar61 = (ulong)(uVar13 + (uVar31 * uVar13 - *(uint *)(param_1 + 0x1d)));
  }
  pbVar82 = local_170;
  if ((int)param_1[7] == 7) {
    uVar77 = 0;
    local_174 = 0;
    goto LAB_01063788;
  }
  *(undefined4 *)(param_1 + 7) = 0;
  param_1[10] = 0;
  param_1[0x15] = 0;
  puVar81[0x288] = 0;
  puVar81[0x289] = 0;
  puVar81[0x28a] = 0;
  puVar81[0x28b] = 0;
  if (*(int *)(puVar81 + 400) != 0) {
    uVar77 = 0;
    local_174 = 0;
    uVar13 = 9;
    goto LAB_0106cf98;
  }
  uVar77 = 0;
  uVar13 = 0;
  puVar2 = (____u8)(param_1 + 0x16);
  pbVar82 = local_170 + (long)*(int *)((long)param_1 + 0x34) * 0x18;
  pauVar3 = (undefined1 (*) [16])(puVar81 + 0x2e8);
  local_1bc = 0;
  local_174 = 0;
LAB_010638a8:
  puVar70 = local_e0;
  bVar27 = *pbVar82;
  uVar79 = (ulong)bVar27;
  uVar77 = uVar77 + 1;
  switch(uVar79) {
  case 0:
    iVar17 = *(int *)(pbVar82 + 4);
    pcVar72 = *(c_char **)(pbVar82 + 0x10);
    if (iVar17 != 0) {
      puVar54 = *(undefined8 **)(puVar81 + 0x2d0);
      if (puVar54 != (undefined8 *)0x0) {
        uVar31 = 0;
LAB_010647c0:
        pbVar35 = (byte *)*puVar54;
        pbVar58 = pcVar72;
        do {
          bVar27 = *pbVar35;
          if (bVar27 == *pbVar58) {
            if (bVar27 == 0) {
              if ((iVar17 == 1) && (0 < *(int *)(puVar81 + 0xd8))) {
                sqlite3VdbeError(param_1,"cannot release savepoint - SQL statements in progress");
                uVar13 = 5;
                goto LAB_0106cf98;
              }
              if (puVar54[3] == 0) {
                bVar10 = puVar81[0x69] != 0;
                if ((iVar17 == 1) && (puVar81[0x69] != 0)) {
                  if (0 < *(long *)(*param_1 + 0x2f0) + *(long *)(*param_1 + 0x2e8)) {
                    *(undefined4 *)(param_1 + 7) = 0x313;
                    *(undefined1 *)((long)param_1 + 0xca) = 2;
                    sqlite3VdbeError(param_1,"FOREIGN KEY constraint failed");
                    uVar13 = 1;
                    goto LAB_0106d1ec;
                  }
                  puVar81[0x61] = 1;
                  iVar12 = sqlite3VdbeHalt(param_1);
                  if (iVar12 == 5) {
                    uVar13 = 5;
                    *(int *)((long)param_1 + 0x34) =
                         (int)((ulong)((long)pbVar82 - (long)local_170) >> 3) * -0x55555555;
                    puVar81[0x61] = 0;
                    *(undefined4 *)(param_1 + 7) = 5;
                    goto LAB_0106d1ec;
                  }
                  uVar13 = *(uint *)(param_1 + 7);
                  if (uVar13 == 0) {
                    puVar81[0x69] = 0;
                    bVar10 = true;
                    goto LAB_01069720;
                  }
                  puVar81[0x61] = 0;
                  goto LAB_0106cf98;
                }
              }
              else {
                bVar10 = false;
              }
              iVar12 = *(int *)(puVar81 + 0x28);
              uVar31 = *(int *)(puVar81 + 0x2e0) + ~uVar31;
              if (iVar17 != 2) {
                uVar85 = 0;
                goto LAB_01069520;
              }
              uVar85 = *(uint *)(puVar81 + 0x2c) & 1;
              if (iVar12 < 1) goto LAB_01069564;
              lVar49 = 0;
              lVar47 = 8;
              goto LAB_010671dc;
            }
          }
          else if (sqlite3UpperToLower[bVar27] != sqlite3UpperToLower[*pbVar58]) goto LAB_01064804;
          pbVar35 = pbVar35 + 1;
          pbVar58 = pbVar58 + 1;
        } while( true );
      }
LAB_0106c758:
      sqlite3VdbeError(param_1,"no such savepoint: %s",pcVar72);
      uVar13 = 1;
      goto LAB_0106cf98;
    }
    if (0 < *(int *)(puVar81 + 0xd8)) {
      sqlite3VdbeError(param_1,"cannot open savepoint - SQL statements in progress");
      uVar13 = 5;
      goto LAB_0106cf98;
    }
    if (pcVar72 == (c_char *)0x0) {
      uVar31 = 0;
    }
    else {
      uVar74 = strlen(pcVar72);
      uVar31 = (uint)uVar74 & 0x3fffffff;
    }
    uVar13 = sqlite3VtabSavepoint(puVar81,0,*(int *)(puVar81 + 0x2e0) + *(int *)(puVar81 + 0x2e4));
    if (uVar13 != 0) goto LAB_0106cf98;
    plVar44 = (long *)sqlite3DbMallocRawNN(puVar81,uVar31 + 0x21);
    if (plVar44 == (long *)0x0) {
      uVar13 = 0;
      goto LAB_0106bb68;
    }
    *plVar44 = (long)(plVar44 + 4);
    memcpyFast((____u8)(plVar44 + 4),pcVar72,(ulong)(uVar31 + 1));
    if (puVar81[0x61] == 0) {
      *(int *)(puVar81 + 0x2e0) = *(int *)(puVar81 + 0x2e0) + 1;
    }
    else {
      puVar81[0x61] = 0;
      puVar81[0x69] = 1;
    }
    uVar13 = 0;
    pbVar82 = pbVar82 + 0x18;
    plVar44[3] = *(long *)(puVar81 + 0x2d0);
    *(long **)(puVar81 + 0x2d0) = plVar44;
    auVar87 = *pauVar3;
    plVar44[2] = auVar87._8_8_;
    plVar44[1] = auVar87._0_8_;
    goto LAB_010638a8;
  case 1:
    goto switchD_010638c4_caseD_1;
  case 2:
    local_f0 = (____u8)((ulong)local_f0._4_4_ << 0x20);
    if ((*(int *)(pbVar82 + 8) != 0) && ((*(ulong *)(puVar81 + 0x30) & 0x200100000) != 0)) {
      uVar13 = 0xb;
      if ((*(ulong *)(puVar81 + 0x30) & 0x100000) != 0) {
        uVar13 = 8;
      }
      goto LAB_0106cf98;
    }
    lVar49 = *(long *)(*(long *)(puVar81 + 0x20) + (long)*(int *)(pbVar82 + 4) * 0x20 + 8);
    if (lVar49 == 0) {
LAB_01064df0:
      if (uVar13 != 0) goto LAB_0106cf98;
    }
    else {
      uVar13 = sqlite3BtreeBeginTrans(lVar49,*(int *)(pbVar82 + 8),&local_f0);
      if (uVar13 != 0) {
        if ((uVar13 & 0xff) == 5) {
          *(int *)((long)param_1 + 0x34) =
               (int)((ulong)((long)pbVar82 - (long)local_170) >> 3) * -0x55555555;
          *(uint *)(param_1 + 7) = uVar13;
          goto LAB_0106d1ec;
        }
        goto LAB_0106cf98;
      }
      if ((((*(ushort *)((long)param_1 + 0xce) >> 6 & 1) != 0) && (*(int *)(pbVar82 + 8) != 0)) &&
         ((puVar81[0x61] == 0 || (1 < *(int *)(puVar81 + 0xd4))))) {
        iVar17 = (int)param_1[9];
        if (iVar17 == 0) {
          iVar17 = *(int *)(puVar81 + 0x2e4);
          *(int *)(puVar81 + 0x2e4) = iVar17 + 1;
          iVar17 = *(int *)(puVar81 + 0x2e0) + iVar17 + 1;
          *(int *)(param_1 + 9) = iVar17;
        }
        uVar13 = sqlite3VtabSavepoint(puVar81,0,iVar17 + -1);
        if (uVar13 == 0) {
          uVar13 = sqlite3BtreeBeginStmt(lVar49,(int)param_1[9]);
        }
        auVar87 = *pauVar3;
        param_1[0xd] = auVar87._8_8_;
        param_1[0xc] = auVar87._0_8_;
        goto LAB_01064df0;
      }
    }
    if (*(short *)(pbVar82 + 2) != 0) {
      iVar17 = (int)local_f0;
      if (((int)local_f0 == *(int *)(pbVar82 + 0xc)) &&
         (*(int *)(*(long *)(*(long *)(puVar81 + 0x20) + (long)*(int *)(pbVar82 + 4) * 0x20 + 0x18)
                  + 4) == *(int *)(pbVar82 + 0x10))) goto LAB_01067ad4;
      sqlite3DbFree(puVar81,*(undefined8 *)puVar2);
      uVar18 = sqlite3DbStrDup(puVar81,"database schema has changed");
      *(undefined8 *)puVar2 = uVar18;
      if (**(int **)(*(long *)(puVar81 + 0x20) + (long)*(int *)(pbVar82 + 4) * 0x20 + 0x18) !=
          iVar17) {
        sqlite3ResetOneSchema(puVar81);
      }
      uVar13 = 0x11;
      *(ushort *)((long)param_1 + 0xce) = *(ushort *)((long)param_1 + 0xce) & 0xfffc | 1;
      goto LAB_0106cf98;
    }
    goto LAB_01067ad4;
  case 3:
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    lVar47 = *(long *)(lVar49 + 0x30);
    if (*(char *)(lVar47 + 0x58) == '\0') {
      puVar54 = *(undefined8 **)(lVar47 + 0x38);
      *(undefined8 *)(lVar47 + 0x38) = puVar54[1];
      puVar54[1] = 0;
      if (*(long *)(lVar47 + 0x40) == 0) {
        do {
          puVar57 = (undefined8 *)puVar54[1];
          if (*(long *)(puVar81 + 0x2f8) == 0) {
            if (puVar54 < *(undefined8 **)(puVar81 + 0x1e8)) {
              if (puVar54 < *(undefined8 **)(puVar81 + 0x1d8)) {
                if (puVar54 < *(undefined8 **)(puVar81 + 0x1e0)) goto LAB_01067d64;
                *puVar54 = *(undefined8 *)(puVar81 + 0x1c0);
                *(undefined8 **)(puVar81 + 0x1c0) = puVar54;
              }
              else {
                *puVar54 = *(undefined8 *)(puVar81 + 0x1d0);
                *(undefined8 **)(puVar81 + 0x1d0) = puVar54;
              }
            }
            else {
LAB_01067d64:
              if (sqlite3Config != 0) {
                iVar17 = (*DAT_01118580)(puVar54);
                sqlite3Stat = sqlite3Stat - iVar17;
                DAT_0111a540 = DAT_0111a540 + -1;
              }
              (*DAT_01118570)(puVar54);
            }
          }
          else {
            measureAllocationSize(puVar81);
          }
          puVar54 = puVar57;
        } while (puVar57 != (undefined8 *)0x0);
      }
      if (*(long *)(lVar47 + 0x38) != 0) {
        *(undefined4 *)(lVar49 + 0x20) = 0;
        goto LAB_01063c14;
      }
    }
    else {
      local_f0 = (____u8)((ulong)local_f0._4_4_ << 0x20);
      uVar13 = vdbeMergeEngineStep(*(undefined8 *)(lVar47 + 0x18),&local_f0);
      if (uVar13 != 0 || (int)local_f0 == 0) goto LAB_01063c04;
    }
    *(undefined4 *)(lVar49 + 0x20) = 0;
    goto LAB_01067de8;
  case 4:
  case 5:
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    uVar13 = (**(code **)(pbVar82 + 0x10))
                       (*(undefined8 *)(lVar49 + 0x30),*(undefined4 *)(pbVar82 + 0xc));
LAB_01063c04:
    *(undefined4 *)(lVar49 + 0x20) = 0;
    if (uVar13 == 0x65) {
LAB_01067de8:
      uVar13 = 0;
      *(undefined1 *)(lVar49 + 2) = 1;
      goto LAB_0106994c;
    }
    if (uVar13 == 0) {
LAB_01063c14:
      *(undefined1 *)(lVar49 + 2) = 0;
      uVar13 = 0;
      *(int *)((long)param_1 + (ulong)*(ushort *)(pbVar82 + 2) * 4 + 0xd8) =
           *(int *)((long)param_1 + (ulong)*(ushort *)(pbVar82 + 2) * 4 + 0xd8) + 1;
      goto switchD_010638c4_caseD_b;
    }
    goto LAB_0106cf98;
  case 6:
    uStack_e8 = (____u8)CONCAT44(uStack_e8._4_4_,0xffffffff);
    local_f0 = (____u8)0xffffffff00000000;
    uVar13 = sqlite3Checkpoint(puVar81,*(undefined4 *)(pbVar82 + 4),*(undefined4 *)(pbVar82 + 8),
                               (ulong)&local_f0 | 4,&uStack_e8);
    if (uVar13 == 5) {
      lVar49 = 1;
      local_f0 = (____u8)CONCAT44(local_f0._4_4_,1);
    }
    else {
      if (uVar13 != 0) goto LAB_0106cf98;
      lVar49 = (long)(int)local_f0;
    }
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38;
    if ((*(ushort *)(puVar70 + 8) & 0x2400) == 0) {
      *(long *)puVar70 = lVar49;
      puVar70[8] = 4;
      puVar70[9] = 0;
    }
    else {
      vdbeReleaseAndSetInt64(puVar70);
    }
    if ((*(ushort *)(puVar70 + 0x40) & 0x2400) == 0) {
      *(long *)(puVar70 + 0x38) = (long)(int)local_f0._4_4_;
      puVar70[0x40] = 4;
      puVar70[0x41] = 0;
    }
    else {
      vdbeReleaseAndSetInt64(puVar70 + 0x38);
    }
    if ((*(ushort *)(puVar70 + 0x78) & 0x2400) == 0) {
      *(long *)(puVar70 + 0x70) = (long)(int)uStack_e8;
      puVar70[0x78] = 4;
      puVar70[0x79] = 0;
    }
    else {
      vdbeReleaseAndSetInt64(puVar70 + 0x70);
    }
    goto LAB_0106c3e0;
  case 7:
    lVar49 = param_1[0xe] + (long)*(int *)(pbVar82 + 8) * 0x38;
    if ((*(ushort *)(lVar49 + 8) & 0x2400) == 0) {
      *(undefined2 *)(lVar49 + 8) = 4;
    }
    else {
      out2PrereleaseWithClear(lVar49);
    }
    lVar33 = *(long *)(*(long *)(puVar81 + 0x20) + (long)*(int *)(pbVar82 + 4) * 0x20 + 8);
    lVar47 = **(long **)(lVar33 + 8);
    bVar27 = *(byte *)(lVar47 + 9);
    uVar31 = (uint)bVar27;
    if (*(uint *)(pbVar82 + 0xc) != 0xffffffff) {
      uVar31 = *(uint *)(pbVar82 + 0xc);
    }
    if ((2 < *(byte *)(lVar47 + 0x15)) ||
       ((**(long **)(lVar47 + 0x50) != 0 && (0 < *(long *)(lVar47 + 0x60))))) {
      uVar31 = (uint)bVar27;
    }
    if (*(char *)(lVar47 + 0x13) == '\0') {
      if (uVar31 != 5) goto LAB_01067ebc;
      pcVar72 = *(c_char **)(lVar47 + 0xd0);
      if (pcVar72 != (c_char *)0x0) goto LAB_01067e9c;
LAB_01067ec4:
      uVar31 = (uint)bVar27;
    }
    else {
      if (uVar31 == 5) {
        pcVar72 = (c_char *)((long)&sqlite3PagerFilename_zFake + 4);
LAB_01067e9c:
        uVar74 = strlen(pcVar72);
        if ((((uVar74 & 0x3fffffff) == 0) || (*(char *)(lVar47 + 0x11) != '\0')) ||
           ((*(char *)(lVar47 + 8) == '\0' &&
            ((*(int *)**(undefined8 **)(lVar47 + 0x48) < 2 ||
             (*(long *)((int *)**(undefined8 **)(lVar47 + 0x48) + 0x1a) == 0))))))
        goto LAB_01067ec4;
        uVar31 = 5;
      }
LAB_01067ebc:
      uVar85 = (uint)bVar27;
      if (uVar31 == uVar85) goto LAB_01067ec4;
      if ((uVar85 != 5) && (uVar31 != 5)) goto LAB_01067ec8;
      if ((puVar81[0x61] == 0) || (1 < *(int *)(puVar81 + 0xd4))) {
        pcVar25 = "into";
        if (uVar31 != 5) {
          pcVar25 = "out of";
        }
        sqlite3VdbeError(param_1,"cannot change %s wal mode from within a transaction",pcVar25);
        goto LAB_0106cdf0;
      }
      if (uVar85 == 5) {
        uVar13 = sqlite3PagerCloseWal(lVar47,puVar81);
        if (uVar13 == 0) {
          sqlite3PagerSetJournalMode(lVar47,uVar31);
          goto LAB_0106b7c8;
        }
      }
      else {
        if (uVar85 == 4) {
          sqlite3PagerSetJournalMode(lVar47,2);
        }
        if (uVar13 == 0) {
LAB_0106b7c8:
          uVar84 = 1;
          if (uVar31 == 5) {
            uVar84 = 2;
          }
          uVar13 = sqlite3BtreeSetVersion(lVar33,uVar84);
        }
      }
    }
LAB_01067ec8:
    if (uVar13 != 0) {
      uVar31 = (uint)bVar27;
    }
    uVar31 = sqlite3PagerSetJournalMode(lVar47,uVar31);
    *(undefined2 *)(lVar49 + 8) = 0xa02;
    if (uVar31 == 6) {
      uVar31 = 0;
      *(undefined8 *)(lVar49 + 0x10) = 0;
    }
    else {
      pcVar72 = (&sqlite3JournalModename_azModeName)[uVar31];
      *(c_char **)(lVar49 + 0x10) = pcVar72;
      uVar74 = strlen(pcVar72);
      uVar31 = (uint)uVar74 & 0x3fffffff;
    }
    *(uint *)(lVar49 + 0xc) = uVar31;
    *(undefined1 *)(lVar49 + 10) = 1;
    if (uVar28 != 1) {
      sqlite3VdbeMemTranslate(lVar49);
    }
    if (uVar13 != 0) goto LAB_0106cf98;
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 8:
    puVar70 = (____u8)0x0;
    if (*(int *)(pbVar82 + 8) != 0) {
      puVar70 = puVar64 + (long)*(int *)(pbVar82 + 8) * 0x38;
    }
    uVar13 = sqlite3RunVacuum(param_1 + 0x16,puVar81,*(undefined4 *)(pbVar82 + 4),puVar70);
    goto joined_r0x01064e64;
  case 9:
    lVar49 = param_1[0xf];
    iVar17 = *(int *)(pbVar82 + 0xc);
    lVar33 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    puVar54 = *(undefined8 **)(lVar33 + 0x30);
    puVar19 = (ulong *)(puVar64 + (long)iVar17 * 0x38 + 0x38);
    uVar79 = *puVar19;
    plVar44 = (long *)*puVar54;
    uVar84 = *(undefined4 *)(puVar64 + (long)iVar17 * 0x38);
    lVar47 = *plVar44;
    if (0 < (int)uVar79) {
      uVar23 = uVar79 & 0x7fffffff;
      if (uVar23 < 4) {
        uVar79 = 0;
      }
      else {
        puVar57 = (undefined8 *)(lVar49 + 0x10);
        uVar43 = uVar79 & 0x7ffffffc;
        uVar79 = uVar79 & 0x7ffffffc;
        lVar51 = 0;
        lVar37 = 1;
        do {
          uVar43 = uVar43 - 4;
          puVar57[-1] = puVar19 + lVar37 * 7 + 7;
          puVar57[-2] = puVar19 + lVar51 * 7 + 7;
          puVar57[1] = puVar19 + lVar37 * 7 + 0x15;
          *puVar57 = puVar19 + lVar51 * 7 + 0x15;
          puVar57 = puVar57 + 4;
          lVar51 = lVar51 + 4;
          lVar37 = lVar37 + 4;
        } while (uVar43 != 0);
        if (uVar23 == uVar79) goto LAB_01068f74;
      }
      lVar51 = uVar23 - uVar79;
      puVar70 = puVar64 + (long)iVar17 * 0x38 + uVar79 * 0x38 + 0x70;
      puVar57 = (undefined8 *)(lVar49 + uVar79 * 8);
      do {
        lVar51 = lVar51 + -1;
        *puVar57 = puVar70;
        puVar70 = puVar70 + 0x38;
        puVar57 = puVar57 + 1;
      } while (lVar51 != 0);
    }
LAB_01068f74:
    uVar13 = (**(code **)(lVar47 + 0x40))(puVar54,uVar84,*(undefined8 *)(pbVar82 + 0x10));
    sqlite3VtabImportErrmsg(param_1,plVar44);
    if (uVar13 == 0) {
      iVar17 = (**(code **)(lVar47 + 0x50))(puVar54);
      *(undefined1 *)(lVar33 + 2) = 0;
      goto joined_r0x0106a108;
    }
    goto LAB_0106cf98;
  case 10:
    local_f0 = (____u8)0x0;
    if (puVar81[99] != 0) goto LAB_01063788;
    plVar44 = *(long **)(*(long *)(pbVar82 + 0x10) + 0x10);
    if ((plVar44 == (long *)0x0) || (*plVar44 == 0)) goto LAB_0106c5ac;
    pcVar46 = *(code **)(*plVar44 + 0x68);
    if (pcVar46 != (code *)0x0) {
      uVar13 = *(uint *)(pbVar82 + 8);
      uVar79 = (ulong)uVar13;
      uVar6 = puVar81[0x68];
      lVar49 = param_1[0xf];
      if (0 < (int)uVar13) {
        puVar70 = puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38;
        if (uVar13 < 4) {
          uVar43 = 0;
          puVar63 = puVar70;
        }
        else {
          uVar43 = uVar79 & 0x7ffffffc;
          puVar54 = (undefined8 *)(lVar49 + 0x10);
          puVar63 = puVar70 + uVar43 * 0x38;
          uVar23 = uVar79 & 0x7ffffffc;
          do {
            uVar23 = uVar23 - 4;
            puVar54[-1] = puVar70 + 0x38;
            puVar54[-2] = puVar70;
            puVar54[1] = puVar70 + 0xa8;
            *puVar54 = puVar70 + 0x70;
            puVar54 = puVar54 + 4;
            puVar70 = puVar70 + 0xe0;
          } while (uVar23 != 0);
          if (uVar43 == uVar79) goto LAB_01069ca0;
        }
        lVar47 = uVar79 - uVar43;
        puVar54 = (undefined8 *)(lVar49 + uVar43 * 8);
        do {
          lVar47 = lVar47 + -1;
          *puVar54 = puVar63;
          puVar63 = puVar63 + 0x38;
          puVar54 = puVar54 + 1;
        } while (lVar47 != 0);
      }
LAB_01069ca0:
      puVar81[0x68] = pbVar82[2];
      uVar13 = (*pcVar46)(plVar44,uVar79,lVar49,&local_f0);
      puVar81[0x68] = uVar6;
      sqlite3VtabImportErrmsg(param_1,plVar44);
      if (uVar13 == 0) {
        if (*(int *)(pbVar82 + 4) != 0) {
          *(____u8 *)(puVar81 + 0x38) = local_f0;
        }
        uVar13 = 0;
        param_1[8] = param_1[8] + 1;
      }
      else {
        if (((uVar13 & 0xff) != 0x13) || (*(char *)(*(long *)(pbVar82 + 0x10) + 0x1c) == '\0')) {
          param_1[8] = param_1[8] + 1;
          goto LAB_0106cf98;
        }
        sVar11 = *(short *)(pbVar82 + 2);
        if (sVar11 != 4) {
          if (sVar11 == 5) {
            sVar11 = 2;
          }
          *(char *)((long)param_1 + 0xca) = (char)sVar11;
          goto LAB_0106cf98;
        }
        uVar13 = 0;
      }
    }
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0xb:
    goto switchD_010638c4_caseD_b;
  case 0xc:
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38;
    puVar70[8] = 4;
    puVar70[9] = 0;
    *(long *)puVar70 = (long)((int)((ulong)((long)pbVar82 - (long)local_170) >> 3) * -0x55555555);
    goto LAB_0106b36c;
  case 0xd:
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38;
    *(long *)puVar70 = (long)*(int *)(pbVar82 + 0xc) + -1;
    puVar70[8] = 4;
    puVar70[9] = 0;
    iVar17 = *(int *)(pbVar82 + 8);
    goto joined_r0x0106a108;
  case 0xe:
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38;
    iVar17 = *(int *)puVar70;
    puVar70[8] = 4;
    puVar70[9] = 0;
    *(long *)puVar70 = (long)((int)((ulong)((long)pbVar82 - (long)local_170) >> 3) * -0x55555555);
    pbVar82 = local_170 + (long)iVar17 * 0x18 + 0x18;
    goto LAB_010638a8;
  case 0xf:
    puVar19 = (ulong *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38);
    uVar29 = (ushort)puVar19[1];
    if ((uVar29 >> 2 & 1) == 0) {
      applyAffinity(puVar19,0x43,uVar28);
      uVar29 = (ushort)puVar19[1];
      if ((uVar29 >> 2 & 1) == 0) {
        if (*(int *)(pbVar82 + 8) != 0) {
          goto LAB_0106b36c;
        }
        uVar13 = 0x14;
        goto LAB_0106cf98;
      }
    }
    uVar29 = uVar29 & 0x3e40 | 4;
LAB_01066d00:
    *(ushort *)(puVar19 + 1) = uVar29;
    goto LAB_010674a8;
  case 0x10:
    if (local_1bc < 0) {
      iVar17 = *(int *)(pbVar82 + 4);
    }
    else {
      if (local_1bc == 0) goto LAB_01066188;
      iVar17 = *(int *)(pbVar82 + 0xc);
    }
    goto LAB_0106b370;
  case 0x11:
    if (param_1[0x21] != 0) {
      lVar49 = *(long *)(param_1[0x21] + 0x30);
      uVar23 = ((long)pbVar82 - param_1[0x12] >> 3) * -0x5555555555555555;
      uVar79 = uVar23 >> 3 & 0x1fffffff;
      uVar31 = 1 << (ulong)((uint)uVar23 & 7);
      bVar27 = *(byte *)(lVar49 + uVar79);
      if ((uVar31 & bVar27) != 0) goto LAB_0106b36c;
      *(byte *)(lVar49 + uVar79) = bVar27 | (byte)uVar31;
      *(undefined4 *)(pbVar82 + 4) = *(undefined4 *)(param_1[0x12] + 4);
      pbVar82 = pbVar82 + 0x18;
      goto LAB_010638a8;
    }
    iVar17 = *(int *)(param_1[0x12] + 4);
    if (iVar17 != *(int *)(pbVar82 + 4)) {
      *(int *)(pbVar82 + 4) = iVar17;
      pbVar82 = pbVar82 + 0x18;
      goto LAB_010638a8;
    }
    goto LAB_0106b36c;
  case 0x12:
    pdVar22 = (double *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38);
    uVar29 = *(ushort *)(pdVar22 + 1);
    if ((uVar29 & 0x24) == 0) {
      if ((uVar29 & 1) != 0) {
LAB_01068c2c:
        iVar17 = *(int *)(pbVar82 + 0xc);
        goto joined_r0x0106a108;
      }
      if ((uVar29 >> 3 & 1) == 0) {
        if ((uVar29 & 0x12) == 0) {
          dVar42 = 0.0;
        }
        else {
          auVar87 = memRealValue();
          dVar42 = auVar87._0_8_;
        }
      }
      else {
        dVar42 = *pdVar22;
      }
      bVar10 = false;
      if (!NAN(dVar42)) {
        bVar10 = dVar42 == 0.0;
      }
    }
    else {
      bVar10 = *pdVar22 == 0.0;
    }
    if (!bVar10) goto LAB_0106b36c;
    break;
  case 0x13:
    puVar19 = (ulong *)(puVar64 + (long)*(int *)(pbVar82 + 8) * 0x38);
    if ((*(ushort *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38 + 8) & 1) == 0) {
      iVar17 = sqlite3VdbeBooleanValue(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38,0);
      if ((puVar19[1] & 0x2400) == 0) {
        *puVar19 = (ulong)(iVar17 == 0);
        uVar29 = 4;
        goto LAB_01066d00;
      }
      vdbeReleaseAndSetInt64(puVar19);
    }
    else {
      if ((puVar19[1] & 0x2400) == 0) {
        uVar29 = 1;
        goto LAB_01066d00;
      }
      vdbeMemClearExternAndSetNull(puVar19);
    }
LAB_010674a8:
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x14:
    pdVar22 = (double *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38);
    uVar29 = *(ushort *)(pdVar22 + 1);
    if ((uVar29 & 0x24) != 0) {
      dVar42 = *pdVar22;
      goto joined_r0x01066680;
    }
    if ((uVar29 & 1) != 0) goto LAB_01068c2c;
    if ((uVar29 >> 3 & 1) == 0) {
      if ((uVar29 & 0x12) == 0) goto LAB_0106b36c;
      auVar87 = memRealValue();
      dVar42 = auVar87._0_8_;
    }
    else {
      dVar42 = *pdVar22;
    }
    if (dVar42 == 0.0) goto LAB_0106b36c;
    break;
  case 0x15:
    if (((*(ushort *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38 + 8) & 1) != 0) ||
       (*(uint *)(pbVar82 + 0xc) ==
        (uint)(byte)sqlite3_value_type_aType
                    [(ulong)*(ushort *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38 + 8) & 0x3e]))
    goto LAB_0106b36c;
    break;
  case 0x16:
    if (*(char *)(*(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8) + 2) != '\0') {
      iVar17 = *(int *)(pbVar82 + 0xc);
      if ((*(ushort *)(puVar64 + (long)iVar17 * 0x38 + 8) & 0x2400) == 0) {
        (puVar64 + (long)iVar17 * 0x38 + 8)[0] = 1;
        (puVar64 + (long)iVar17 * 0x38 + 8)[1] = 0;
      }
      else {
        vdbeMemClearExternAndSetNull();
      }
      goto LAB_0106b36c;
    }
    break;
  case 0x17:
  case 0x18:
  case 0x19:
  case 0x1a:
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    *(undefined2 *)(lVar49 + 2) = 0;
    *(undefined4 *)(lVar49 + 0x20) = 0;
    uVar31 = (uint)bVar27;
    if (*(char *)(lVar49 + 4) == '\0') {
      local_f0 = *(____u8 *)(lVar49 + 0x38);
      uVar62 = 1;
      if ((bVar27 & 1) == 0) {
        uVar62 = 0xff;
      }
      bVar26 = *(byte *)(*(long *)(lVar49 + 0x30) + 3);
      local_e0._0_3_ = CONCAT12(uVar62,(short)*(undefined4 *)(pbVar82 + 0x10));
      uVar18 = local_e0;
      local_e0._7_1_ = SUB81(puVar70,7);
      local_e0._0_7_ = (uint7)(uint6)uVar18;
      uStack_e8 = puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38;
      uVar13 = sqlite3BtreeIndexMoveto(*(long *)(lVar49 + 0x30),&local_f0,&local_160);
      if (uVar13 == 0) {
        bVar27 = bVar26 >> 1 & 1;
        if (((bVar26 >> 1 & 1) == 0) || (local_e0._6_1_ != '\0')) goto LAB_0106b25c;
        bVar27 = 1;
        uVar13 = (uint)local_160;
LAB_0106b33c:
        if (uVar13 == 0) goto LAB_0106b388;
        goto LAB_0106b368;
      }
      goto LAB_0106cf98;
    }
    pfVar65 = (f64 *)(puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38);
    uVar29 = *(ushort *)(pfVar65 + 1);
    uVar85 = (uint)uVar29;
    if ((uVar85 & 0x2e) == 2) {
      uVar6 = *(____u8)((long)pfVar65 + 10);
      fVar78 = pfVar65[2];
      uVar84 = *(undefined4 *)((long)pfVar65 + 0xc);
      iVar17 = sqlite3AtoF(fVar78,&local_158,uVar84,uVar6);
      dVar42 = local_158;
      if (0 < iVar17) {
        if (iVar17 == 1) {
          fVar32 = (f64)(long)local_158;
          if ((local_158 == 0.0) ||
             ((0xffe < (long)fVar32 + 0xfff8000000000000U >> 0x34 &&
              (local_158 == (double)(long)fVar32)))) {
            *pfVar65 = fVar32;
            uVar30 = 4;
          }
          else {
            iVar17 = sqlite3Atoi64(fVar78,pfVar65,uVar84,uVar6);
            if (iVar17 != 0) goto LAB_0106b0e8;
            uVar30 = 4;
          }
        }
        else {
LAB_0106b0e8:
          uVar30 = 8;
          *pfVar65 = (f64)dVar42;
        }
        *(ushort *)(pfVar65 + 1) = *(ushort *)(pfVar65 + 1) & 0xfffd | uVar30;
      }
      uVar85 = (uint)*(ushort *)(pfVar65 + 1);
    }
    if ((uVar85 & 0x24) == 0) {
      if ((uVar85 >> 3 & 1) == 0) {
        if (((uVar85 & 0x12) == 0) || (pfVar65[2] == 0.0)) {
          fVar78 = 0.0;
        }
        else {
          fVar78 = (f64)memIntValue(pfVar65);
          uVar85 = (uint)*(ushort *)(pfVar65 + 1);
        }
      }
      else {
        auVar96._0_8_ = *pfVar65;
        auVar96._8_8_ = 0;
        fVar78 = (f64)doubleToInt64(auVar96);
      }
    }
    else {
      fVar78 = *pfVar65;
    }
    *(ushort *)(pfVar65 + 1) = uVar29;
    if ((uVar85 & 0x24) == 0) {
      if ((uVar85 >> 3 & 1) == 0) {
        if ((0x18 < uVar79) || ((uVar85 & 1) != 0)) goto LAB_0106b36c;
        uVar13 = sqlite3BtreeLast(*(undefined8 *)(lVar49 + 0x30),&local_160);
        if (uVar13 == 0) {
          bVar27 = 0;
          uVar13 = (uint)local_160;
          goto LAB_0106b33c;
        }
        goto LAB_0106cf98;
      }
      fVar32 = *pfVar65;
      a = __floatditf((i64)fVar78);
      b = __extenddftf2(fVar32);
      cVar16 = __getf2(a,b);
      if (cVar16 < gt) {
        cVar16 = __cmptf2(a,b);
        uVar31 = (bVar27 & cVar16 < eq) + uVar31;
      }
      else {
        uVar31 = (uVar31 + (uVar31 & 1)) - 1;
      }
      uVar79 = (ulong)uVar31;
    }
    uVar13 = sqlite3BtreeTableMoveto(*(undefined8 *)(lVar49 + 0x30),fVar78,0,&local_160);
    bVar27 = 0;
    *(f64 *)(lVar49 + 0x50) = fVar78;
    if (uVar13 != 0) goto LAB_0106cf98;
LAB_0106b25c:
    uVar13 = (uint)uVar79;
    if (uVar13 < 0x19) {
      if (((int)(uint)local_160 < 1) && ((uVar13 != 0x17 || ((uint)local_160 != 0)))) {
        uVar13 = (uint)**(byte **)(lVar49 + 0x30);
        goto LAB_0106b33c;
      }
      pcVar25 = *(char **)(lVar49 + 0x30);
      pcVar25[0x46] = '\0';
      pcVar25[0x47] = '\0';
      pcVar25[1] = pcVar25[1] & 0xf1;
      if (((*pcVar25 == '\0') && (*(short *)(pcVar25 + 0x56) != 0)) &&
         (*(char *)(*(long *)(pcVar25 + 0x88) + 8) != '\0')) {
        *(short *)(pcVar25 + 0x56) = *(short *)(pcVar25 + 0x56) + -1;
      }
      else {
        uVar13 = btreePrevious();
        if (uVar13 != 0) goto LAB_0106b35c;
      }
    }
    else {
      if ((-1 < (int)(uint)local_160) && ((uVar13 != 0x1a || ((uint)local_160 != 0))))
      goto LAB_0106b388;
      pcVar25 = *(char **)(lVar49 + 0x30);
      pcVar25[0x46] = '\0';
      pcVar25[0x47] = '\0';
      pcVar25[1] = pcVar25[1] & 0xf9;
      if (*pcVar25 == '\0') {
        sVar11 = *(short *)(pcVar25 + 0x56);
        uVar29 = sVar11 + 1;
        *(ushort *)(pcVar25 + 0x56) = uVar29;
        if (*(ushort *)(*(long *)(pcVar25 + 0x88) + 0x18) <= uVar29) {
          *(short *)(pcVar25 + 0x56) = sVar11;
          goto LAB_0106b34c;
        }
        if (*(char *)(*(long *)(pcVar25 + 0x88) + 8) != '\0') goto LAB_0106b388;
        uVar13 = moveToLeftmost();
      }
      else {
LAB_0106b34c:
        uVar13 = btreeNext();
      }
      if (uVar13 != 0) {
LAB_0106b35c:
        if (uVar13 == 0x65) goto LAB_0106b368;
        goto LAB_0106cf98;
      }
    }
LAB_0106b388:
    lVar49 = 0;
    if (bVar27 != 0) {
      lVar49 = 0x18;
    }
    uVar13 = 0;
    pbVar82 = pbVar82 + lVar49 + 0x18;
    goto LAB_010638a8;
  case 0x1b:
    if (*(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8) == 0)
    goto switchD_010638c4_caseD_b;
    break;
  case 0x1c:
    if ((int)(uint)*(ushort *)(*(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8) + 6) <
        *(int *)(pbVar82 + 0x10)) goto switchD_010638c4_caseD_1d;
    break;
  case 0x1d:
  case 0x1e:
  case 0x1f:
switchD_010638c4_caseD_1d:
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38;
    if (*(int *)(pbVar82 + 0x10) < 1) {
      if (((*(ushort *)(puVar70 + 8) >> 0xe & 1) != 0) &&
         (iVar17 = sqlite3VdbeMemExpandBlob(puVar70), iVar17 != 0)) goto LAB_01063788;
      lVar33 = *(long *)(lVar49 + 0x38);
      lVar47 = (ulong)*(ushort *)(lVar33 + 6) * 0x38;
      if (*(long *)(lVar33 + 0x10) == 0) {
        plVar44 = (long *)sqlite3Malloc(lVar47 + 0x50);
      }
      else {
        plVar44 = (long *)sqlite3DbMallocRawNN(*(long *)(lVar33 + 0x10),lVar47 + 0x50);
      }
      if (plVar44 == (long *)0x0) goto LAB_01063788;
      *plVar44 = lVar33;
      plVar44[1] = (long)(plVar44 + 3);
      *(short *)(plVar44 + 2) = *(short *)(lVar33 + 6) + 1;
      sqlite3VdbeRecordUnpack
                (*(undefined8 *)(lVar49 + 0x38),*(undefined4 *)(puVar70 + 0xc),
                 *(undefined8 *)(puVar70 + 0x10),plVar44);
      uVar79 = (ulong)*pbVar82;
      plVar34 = plVar44;
    }
    else {
      local_e0 = (____u8)CONCAT62(local_e0._2_6_,(short)*(int *)(pbVar82 + 0x10));
      plVar44 = &local_f0;
      local_f0 = *(____u8 *)(lVar49 + 0x38);
      uStack_e8 = puVar70;
      plVar34 = (long *)0x0;
    }
    *(undefined1 *)((long)plVar44 + 0x12) = 0;
    if ((uVar79 == 0x1d) && (uVar79 = (ulong)*(ushort *)(plVar44 + 2), uVar79 != 0)) {
      puVar36 = (ushort *)(plVar44[1] + 8);
      do {
        uVar79 = uVar79 - 1;
        bVar10 = (*puVar36 & 1) == 0;
        if ((*puVar36 & 1) != 0) break;
        puVar36 = puVar36 + 0x1c;
      } while (uVar79 != 0);
    }
    else {
      bVar10 = true;
    }
    uVar13 = sqlite3BtreeIndexMoveto(*(undefined8 *)(lVar49 + 0x30),plVar44,&local_158);
    if (plVar34 != (long *)0x0) {
      if (*(long *)(puVar81 + 0x2f8) == 0) {
        if (plVar34 < *(long **)(puVar81 + 0x1e8)) {
          if (plVar34 < *(long **)(puVar81 + 0x1d8)) {
            if (plVar34 < *(long **)(puVar81 + 0x1e0)) goto LAB_01067848;
            *plVar34 = *(long *)(puVar81 + 0x1c0);
            *(long **)(puVar81 + 0x1c0) = plVar34;
          }
          else {
            *plVar34 = *(long *)(puVar81 + 0x1d0);
            *(long **)(puVar81 + 0x1d0) = plVar34;
          }
        }
        else {
LAB_01067848:
          if (sqlite3Config != 0) {
            iVar17 = (*DAT_01118580)(plVar34);
            sqlite3Stat = sqlite3Stat - iVar17;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(plVar34);
        }
      }
      else {
        measureAllocationSize(puVar81,plVar34);
      }
    }
    if (uVar13 != 0) goto LAB_0106cf98;
    *(undefined1 *)(lVar49 + 3) = 0;
    *(undefined4 *)(lVar49 + 0x20) = 0;
    *(int *)(lVar49 + 0x24) = local_158._0_4_;
    *(bool *)(lVar49 + 2) = local_158._0_4_ != 0;
    if (*pbVar82 == 0x1f) {
      if (local_158._0_4_ != 0) goto LAB_0106a908;
    }
    else {
      bVar9 = false;
      if (local_158._0_4_ == 0) {
        bVar9 = bVar10;
      }
      if (bVar9) {
        if (*pbVar82 == 0x1c) {
          *(short *)(lVar49 + 6) = (short)*(undefined4 *)(pbVar82 + 0x10);
        }
LAB_0106a908:
        uVar13 = 0;
        pbVar82 = pbVar82 + 0x18;
        goto LAB_010638a8;
      }
    }
LAB_0106b368:
    uVar13 = 0;
    goto LAB_0106b36c;
  case 0x20:
    iVar17 = *(int *)(pbVar82 + 0xc);
    pauVar41 = (undefined1 (*) [16])(puVar64 + (long)iVar17 * 0x38);
    if ((*(ushort *)(*pauVar41 + 8) & 0x24) != 0) goto LAB_01064e88;
    uStack_c0 = *(undefined8 *)pauVar41[3];
    uStack_d8 = *(____u8 *)(pauVar41[1] + 8);
    local_e0 = *(____u8 *)pauVar41[1];
    local_c8 = SUB168(pauVar41[2],8);
    local_d0 = SUB168(pauVar41[2],0);
    uStack_e8 = SUB168(*pauVar41,8);
    local_f0 = SUB168(*pauVar41,0);
    applyAffinity(&local_f0,0x43,uVar28);
    if (((ushort)uStack_e8 >> 2 & 1) == 0) goto LAB_0106b36c;
    puVar70 = local_f0;
    goto LAB_01064e98;
  case 0x21:
    iVar17 = *(int *)(pbVar82 + 0xc);
LAB_01064e88:
    puVar70 = *(____u8 *)(puVar64 + (long)iVar17 * 0x38);
LAB_01064e98:
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    local_168 = 0;
    uVar13 = sqlite3BtreeTableMoveto(*(undefined8 *)(lVar49 + 0x30),puVar70,0,&local_168);
    *(____u8 *)(lVar49 + 0x50) = puVar70;
    *(undefined2 *)(lVar49 + 2) = 0;
    *(undefined4 *)(lVar49 + 0x20) = 0;
    *(int *)(lVar49 + 0x24) = local_168;
    if (local_168 != 0) {
      if (*(int *)(pbVar82 + 8) != 0) {
        goto LAB_0106b36c;
      }
      uVar84 = 0x1665a;
LAB_0106cb9c:
      uVar13 = 0xb;
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar84,&DAT_01004379);
      goto LAB_0106cf98;
    }
    if (uVar13 != 0) goto LAB_0106cf98;
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x22:
  case 0x87:
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    pcVar25 = *(char **)(lVar49 + 0x30);
    if (uVar79 != 0x87) {
      if ((*pcVar25 != '\0') || (((byte)pcVar25[1] >> 3 & 1) == 0)) goto LAB_01066c00;
LAB_01066c2c:
      *(undefined2 *)(lVar49 + 2) = 0;
      *(undefined4 *)(lVar49 + 0x20) = 0;
      goto LAB_01067ad4;
    }
    *(undefined4 *)(lVar49 + 0x24) = 0xffffffff;
    if (*pcVar25 != '\0') {
LAB_01066c00:
      uVar13 = moveToRoot(pcVar25);
      if (uVar13 == 0x10) {
        *(undefined4 *)(lVar49 + 0x20) = 0;
        *(undefined2 *)(lVar49 + 2) = 1;
        uVar13 = 0;
        if (0 < *(int *)(pbVar82 + 8)) goto LAB_0106b36c;
        break;
      }
      if (uVar13 == 0) {
        uVar13 = moveToRightmost(pcVar25);
        if (uVar13 == 0) {
          pcVar25[1] = pcVar25[1] | 8;
          goto LAB_01066c2c;
        }
        pcVar25[1] = pcVar25[1] & 0xf7;
      }
      *(undefined2 *)(lVar49 + 2) = 0;
      *(undefined4 *)(lVar49 + 0x20) = 0;
      goto LAB_0106cf98;
    }
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x23:
    uVar18 = *(undefined8 *)(*(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8) + 0x30);
    uVar13 = moveToRoot(uVar18);
    if (uVar13 == 0x10) goto LAB_0106b368;
    if ((uVar13 == 0) && (uVar13 = moveToLeftmost(uVar18), uVar13 == 0)) {
      lVar49 = sqlite3BtreeRowCountEst(uVar18);
      if (-1 < lVar49) {
        sVar11 = sqlite3LogEst();
        iVar14 = *(int *)(pbVar82 + 0xc);
        iVar17 = (int)sVar11;
        bVar9 = SBORROW4(iVar14,iVar17);
        iVar12 = iVar14 - iVar17;
        bVar10 = iVar14 == iVar17;
        goto LAB_01064458;
      }
      goto LAB_0106c3e0;
    }
    goto LAB_0106cf98;
  case 0x24:
  case 0x25:
    *(int *)(param_1 + 0x1c) = (int)param_1[0x1c] + 1;
  case 0x26:
    pcVar25 = *(char **)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    lVar49 = *(long *)(pcVar25 + 0x30);
    if (*pcVar25 == '\x01') {
      if (*(char *)(lVar49 + 0x58) == '\0') {
        if (*(long *)(lVar49 + 0x38) == 0) {
          uVar13 = 0;
          pcVar25[2] = '\x01';
          goto LAB_0106b36c;
        }
        uVar13 = vdbeSorterSort(lVar49 + 0x60);
        bVar10 = false;
      }
      else {
        uVar13 = vdbeSorterFlushPMA();
        if (uVar13 != 0) goto LAB_0106cf98;
        if (*(char *)(lVar49 + 0x5b) == '\0') {
          puVar70 = (____u8)0x0;
        }
        else {
          uVar79 = 0;
          puVar70 = (____u8)0x0;
          do {
            local_f0 = (____u8)0x0;
            lVar47 = lVar49 + 0x60 + uVar79 * 0x68;
            iVar17 = *(int *)(lVar47 + 0x38);
            if (iVar17 < 0x11) {
              local_158 = 0.0;
              uVar13 = vdbeMergeEngineLevel0(lVar47,(long)iVar17,&local_158,&local_f0);
LAB_010640cc:
              puVar63 = local_f0;
              if (uVar13 != 0) {
LAB_0106c4cc:
                vdbeMergeEngineFree(puVar63);
                vdbeMergeEngineFree(puVar70);
                goto LAB_0106cf98;
              }
            }
            else {
              iVar12 = -1;
              lVar33 = 0x10;
              uVar13 = 0;
              do {
                uVar31 = uVar13;
                lVar33 = lVar33 * 0x10;
                iVar12 = iVar12 + 1;
                uVar13 = uVar31 + 1;
              } while (lVar33 < iVar17);
              local_158 = 0.0;
              if (((DAT_011186d8 != (code *)0x0) && (iVar17 = (*DAT_011186d8)(100), iVar17 != 0)) ||
                 (puVar63 = (____u8)sqlite3Malloc(0x560), puVar63 == (____u8)0x0)) {
                uVar13 = 7;
                puVar63 = (____u8)0x0;
                goto LAB_0106c4cc;
              }
              fastMemset(puVar63 + 4,0,0x55c);
              puVar63[0] = 0x10;
              puVar63[1] = 0;
              puVar63[2] = 0;
              puVar63[3] = 0;
              *(____u8 *)(puVar63 + 0x10) = puVar63 + 0x520;
              *(____u8 *)(puVar63 + 0x18) = puVar63 + 0x20;
              iVar17 = *(int *)(lVar47 + 0x38);
              local_f0 = puVar63;
              if (0 < iVar17) {
                uVar85 = 0;
                iVar14 = 0;
                uVar67 = uVar31;
                if (uVar31 < 2) {
                  uVar67 = 1;
                }
                do {
                  iVar17 = iVar17 - iVar14;
                  if (0xf < iVar17) {
                    iVar17 = 0x10;
                  }
                  local_160 = 0;
                  uVar13 = vdbeMergeEngineLevel0(lVar47,iVar17,&local_158,&local_160);
                  uVar23 = local_160;
                  if (uVar13 != 0) goto LAB_0106c4cc;
                  puVar68 = puVar63;
                  if (((DAT_011186d8 == (code *)0x0) || (iVar17 = (*DAT_011186d8)(100), iVar17 == 0)
                      ) && (plVar44 = (long *)sqlite3Malloc(0x48), plVar44 != (long *)0x0)) {
                    plVar44[8] = 0;
                    *plVar44 = lVar47;
                    plVar44[1] = uVar23;
                    plVar44[5] = 0;
                    plVar44[4] = 0;
                    plVar44[7] = 0;
                    plVar44[6] = 0;
                    plVar44[3] = 0;
                    plVar44[2] = 0;
                    iVar17 = *(int *)(*(long *)(lVar47 + 0x10) + 8) + 9;
                    iVar15 = *(int *)(*(long *)(lVar47 + 0x10) + 4) / 2;
                    if (iVar17 <= iVar15) {
                      iVar17 = iVar15;
                    }
                    *(int *)(plVar44 + 3) = iVar17;
                    *(long *)(lVar47 + 0x60) = *(long *)(lVar47 + 0x60) + (long)iVar17;
                    if (iVar12 != 0) {
                      uVar13 = 0;
                      bVar10 = true;
                      goto LAB_01063eb4;
                    }
LAB_0106404c:
                    uVar13 = 0;
                    *(long **)(*(long *)(puVar68 + 0x18) + (ulong)(uVar85 & 0xf) * 0x50 + 0x48) =
                         plVar44;
                  }
                  else {
                    vdbeMergeEngineFree(uVar23);
                    uVar13 = 7;
                    if (iVar12 == 0) goto LAB_0106c4cc;
                    bVar10 = false;
                    plVar44 = (long *)0x0;
LAB_01063eb4:
                    iVar17 = 1;
                    uVar38 = uVar31;
                    do {
                      iVar17 = iVar17 << 4;
                      uVar38 = uVar38 - 1;
                    } while (uVar38 != 0);
                    uVar38 = uVar67;
                    if (bVar10) {
                      do {
                        uVar13 = 0;
                        if (iVar17 != 0) {
                          uVar13 = (int)uVar85 / iVar17;
                        }
                        uVar53 = uVar13 & 0xf;
                        if (-1 < (int)-uVar13) {
                          uVar53 = -(-uVar13 & 0xf);
                        }
                        lVar33 = *(long *)(puVar68 + 0x18) + (long)(int)uVar53 * 0x50;
                        if (*(long *)(lVar33 + 0x48) == 0) {
                          if (((DAT_011186d8 == (code *)0x0) ||
                              (iVar15 = (*DAT_011186d8)(100), iVar15 == 0)) &&
                             (puVar68 = (____u8)sqlite3Malloc(0x560), puVar68 != (____u8)0x0)) {
                            fastMemset(puVar68 + 4,0,0x55c);
                            puVar68[0] = 0x10;
                            puVar68[1] = 0;
                            puVar68[2] = 0;
                            puVar68[3] = 0;
                            *(____u8 *)(puVar68 + 0x10) = puVar68 + 0x520;
                            *(____u8 *)(puVar68 + 0x18) = puVar68 + 0x20;
                            if (((DAT_011186d8 == (code *)0x0) ||
                                (iVar15 = (*DAT_011186d8)(100), iVar15 == 0)) &&
                               (plVar34 = (long *)sqlite3Malloc(0x48), plVar34 != (long *)0x0)) {
                              plVar34[8] = 0;
                              plVar34[5] = 0;
                              plVar34[4] = 0;
                              plVar34[7] = 0;
                              plVar34[6] = 0;
                              plVar34[3] = 0;
                              plVar34[2] = 0;
                              *(long **)(lVar33 + 0x48) = plVar34;
                              *plVar34 = lVar47;
                              plVar34[1] = (long)puVar68;
                              iVar15 = *(int *)(*(long *)(lVar47 + 0x10) + 8) + 9;
                              iVar4 = *(int *)(*(long *)(lVar47 + 0x10) + 4) / 2;
                              if (iVar15 <= iVar4) {
                                iVar15 = iVar4;
                              }
                              *(int *)(plVar34 + 3) = iVar15;
                              *(long *)(lVar47 + 0x60) = *(long *)(lVar47 + 0x60) + (long)iVar15;
                              goto LAB_01063f44;
                            }
                            *(undefined8 *)(lVar33 + 0x48) = 0;
                            vdbeMergeEngineFree(puVar68);
                          }
                          uVar13 = 7;
                          goto joined_r0x01064084;
                        }
                        puVar68 = *(____u8 *)(*(long *)(lVar33 + 0x48) + 8);
LAB_01063f44:
                        uVar38 = uVar38 - 1;
                        iVar17 = iVar17 >> 4;
                      } while (uVar38 != 0);
                      goto LAB_0106404c;
                    }
joined_r0x01064084:
                    if (plVar44 != (long *)0x0) {
                      vdbeMergeEngineFree(plVar44[1]);
                      if (sqlite3Config != 0) {
                        iVar17 = (*DAT_01118580)(plVar44);
                        sqlite3Stat = sqlite3Stat - iVar17;
                        DAT_0111a540 = DAT_0111a540 + -1;
                      }
                      (*DAT_01118570)(plVar44);
                    }
                  }
                  if (uVar13 != 0) break;
                  iVar17 = *(int *)(lVar47 + 0x38);
                  iVar14 = iVar14 + 0x10;
                  uVar85 = uVar85 + 1;
                } while (iVar14 < iVar17);
                goto LAB_010640cc;
              }
            }
            uVar79 = uVar79 + 1;
            puVar70 = local_f0;
          } while (uVar79 < *(byte *)(lVar49 + 0x5b));
        }
        uVar13 = vdbeMergeEngineInit(lVar49 + 0x60);
        bVar10 = false;
        *(____u8 *)(lVar49 + 0x18) = puVar70;
      }
    }
    else {
      uVar13 = moveToRoot();
      if (uVar13 == 0x10) {
        uVar13 = 0;
LAB_0106760c:
        bVar10 = true;
      }
      else {
        if (uVar13 != 0) goto LAB_0106760c;
        uVar13 = moveToLeftmost(lVar49);
        bVar10 = false;
      }
      pcVar25[3] = '\0';
      pcVar25[0x20] = '\0';
      pcVar25[0x21] = '\0';
      pcVar25[0x22] = '\0';
      pcVar25[0x23] = '\0';
    }
    if (uVar13 != 0) goto LAB_0106cf98;
    pcVar25[2] = bVar10;
    if (bVar10) goto LAB_0106b36c;
    break;
  case 0x27:
  case 0x28:
  case 0x29:
  case 0x2a:
    local_146 = -(uVar79 < 0x29);
    lVar47 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    local_148 = (undefined2)*(undefined4 *)(pbVar82 + 0x10);
    puStack_150 = puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38;
    lVar49 = *(long *)(lVar47 + 0x30);
    local_158 = *(double *)(lVar47 + 0x38);
    getCellInfo(lVar49);
    uVar13 = *(uint *)(lVar49 + 0x40);
    if ((int)uVar13 < 1) {
      uVar84 = 0x16b42;
LAB_0106c528:
      pcVar25 = "database corruption";
      uVar18 = 0xb;
      uVar13 = 0xb;
LAB_0106c52c:
      sqlite3_log(uVar18,"%s at line %d of [%.10s]",pcVar25,uVar84,&DAT_01004379);
      goto LAB_0106cf98;
    }
    local_e0 = *(____u8 *)(lVar49 + 0x38);
    uStack_e8 = (____u8)((ulong)uStack_e8 & 0xffffffffffff0000);
    local_d0 = local_d0 & 0xffffffff00000000;
    uVar85 = *(int *)(*(long *)(lVar49 + 0x88) + 0x58) - (int)local_e0;
    uVar31 = uVar85 & ((int)uVar85 >> 0x1f ^ 0xffffffffU);
    if ((int)(uint)*(ushort *)(lVar49 + 0x44) <= (int)uVar85) {
      uVar31 = (uint)*(ushort *)(lVar49 + 0x44);
    }
    if (uVar31 < uVar13) {
      local_c8 = puVar81;
      uVar13 = sqlite3VdbeMemFromBtree(lVar49,0,uVar13,&local_f0);
      if (uVar13 != 0) goto LAB_0106cf98;
      uVar13 = uStack_e8._4_4_;
    }
    else {
      uStack_e8 = (____u8)CONCAT44(uVar13,(int)uStack_e8);
      uStack_e8 = (____u8)CONCAT62(uStack_e8._2_6_,0x1010);
      local_c8 = puVar81;
    }
    iVar17 = sqlite3VdbeRecordCompareWithSkip(uVar13,local_e0,&local_158,0);
    if (((ulong)uStack_e8 & 0x2400) != 0 || (int)local_d0 != 0) {
      vdbeMemClear(&local_f0);
    }
    iVar12 = -iVar17;
    if ((*pbVar82 & 1) == 0) {
      iVar12 = iVar17 + 1;
    }
    bVar10 = iVar12 == 0;
    bVar9 = false;
LAB_01064458:
    uVar13 = 0;
    if (!bVar10 && iVar12 < 0 == bVar9) goto LAB_0106b36c;
    break;
  case 0x2b:
  case 0x2c:
    pdVar22 = (double *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38);
    uVar29 = *(ushort *)(pdVar22 + 1);
    if ((uVar29 & 0x24) == 0) {
      if ((uVar29 & 1) == 0) {
        if ((uVar29 >> 3 & 1) == 0) {
          if ((uVar29 & 0x12) == 0) {
            dVar42 = 0.0;
          }
          else {
            auVar87 = memRealValue();
            dVar42 = auVar87._0_8_;
          }
        }
        else {
          dVar42 = *pdVar22;
        }
        bVar10 = false;
        if (!NAN(dVar42)) {
          bVar10 = dVar42 == 0.0;
        }
        goto LAB_0106b4bc;
      }
      uVar79 = 2;
    }
    else {
      bVar10 = *pdVar22 == 0.0;
LAB_0106b4bc:
      uVar79 = (ulong)!bVar10;
    }
    pdVar22 = (double *)(puVar64 + (long)*(int *)(pbVar82 + 8) * 0x38);
    uVar29 = *(ushort *)(pdVar22 + 1);
    if ((uVar29 & 0x24) == 0) {
      if ((uVar29 & 1) == 0) {
        if ((uVar29 >> 3 & 1) == 0) {
          if ((uVar29 & 0x12) == 0) {
            dVar42 = 0.0;
          }
          else {
            auVar87 = memRealValue();
            dVar42 = auVar87._0_8_;
          }
        }
        else {
          dVar42 = *pdVar22;
        }
        bVar10 = false;
        if (!NAN(dVar42)) {
          bVar10 = dVar42 == 0.0;
        }
        goto LAB_0106b51c;
      }
      uVar23 = 2;
    }
    else {
      bVar10 = *pdVar22 == 0.0;
LAB_0106b51c:
      uVar23 = (ulong)!bVar10;
    }
    puVar50 = sqlite3VdbeExec_and_logic;
    if (*pbVar82 != 0x2c) {
      puVar50 = sqlite3VdbeExec_or_logic;
    }
    puVar19 = (ulong *)(puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38);
    if ((ulong)(byte)puVar50[uVar79 * 3 + uVar23] == 2) {
      uVar29 = (ushort)puVar19[1] & 0x3e40 | 1;
    }
    else {
      *puVar19 = (ulong)(byte)puVar50[uVar79 * 3 + uVar23];
      uVar29 = (ushort)puVar19[1] & 0x3e40 | 4;
    }
    *(ushort *)(puVar19 + 1) = uVar29;
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x2d:
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38;
    uVar29 = *(ushort *)(puVar70 + 8);
    if ((uVar29 >> 4 & 1) != 0) {
      iVar17 = sqlite3RowSetNext(*(undefined8 *)(puVar70 + 0x10),&local_f0);
      if (iVar17 != 0) {
        puVar70 = puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38;
        if ((*(ushort *)(puVar70 + 8) & 0x2400) == 0) {
          *(____u8 *)puVar70 = local_f0;
          puVar70[8] = 4;
          puVar70[9] = 0;
        }
        else {
          vdbeReleaseAndSetInt64();
        }
        goto LAB_0106994c;
      }
      uVar29 = *(ushort *)(puVar70 + 8);
    }
    if ((uVar29 & 0x2400) == 0) {
      puVar70[8] = 1;
      puVar70[9] = 0;
    }
    else {
      vdbeMemClearExternAndSetNull(puVar70);
    }
switchD_010638c4_caseD_b:
    pbVar82 = local_170 + (long)*(int *)(pbVar82 + 8) * 0x18 + -0x18;
    goto LAB_0106994c;
  case 0x2e:
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38;
    iVar17 = *(int *)(pbVar82 + 0xc);
    iVar12 = *(int *)(pbVar82 + 0x10);
    if (((*(ushort *)(puVar70 + 8) >> 4 & 1) == 0) &&
       (iVar14 = sqlite3VdbeMemSetRowSet(puVar70), iVar14 != 0)) goto LAB_01063788;
    if (iVar12 != 0) {
      iVar14 = sqlite3RowSetTest(*(undefined8 *)(puVar70 + 0x10),iVar12,
                                 *(undefined8 *)(puVar64 + (long)iVar17 * 0x38));
      if (iVar14 != 0) goto LAB_0106b36c;
      if (iVar12 < 0) goto LAB_0106706c;
    }
    sqlite3RowSetInsert(*(undefined8 *)(puVar70 + 0x10),
                        *(undefined8 *)(puVar64 + (long)iVar17 * 0x38));
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x2f:
    puVar54 = *(undefined8 **)(pbVar82 + 0x10);
    if ((*(short *)(pbVar82 + 2) != 0) && (lVar49 = param_1[0x21], lVar49 != 0)) {
      do {
        if (*(long *)(lVar49 + 0x38) == puVar54[4]) {
          pbVar82 = pbVar82 + 0x18;
          goto LAB_010638a8;
        }
        lVar49 = *(long *)(lVar49 + 8);
      } while (lVar49 != 0);
    }
    if ((int)param_1[0x23] < *(int *)(puVar81 + 0xb0)) {
      puVar64 = puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38;
      if ((*(ushort *)(puVar64 + 8) >> 4 & 1) == 0) {
        iVar12 = *(int *)(puVar54 + 2);
        iVar17 = iVar12 + *(int *)((long)puVar54 + 0xc);
        if (iVar12 == 0) {
          iVar17 = iVar17 + 1;
        }
        iVar14 = *(int *)(puVar54 + 1) + 7;
        iVar15 = *(int *)(puVar54 + 1) + 0xe;
        if (-1 < iVar14) {
          iVar15 = iVar14;
        }
        iVar12 = iVar12 * 8 + (iVar15 >> 3) + iVar17 * 0x38 + 0x78;
        puVar70 = (____u8)sqlite3DbMallocRawNN(puVar81,(long)iVar12);
        if (puVar70 == (____u8)0x0) goto LAB_01063788;
        fastMemset(puVar70,0,(long)iVar12);
        if (((*(ushort *)(puVar64 + 8) & 0x2400) != 0) || (*(int *)(puVar64 + 0x20) != 0)) {
          vdbeMemClear(puVar64);
        }
        puVar64[8] = 0x10;
        puVar64[9] = 4;
        *(code **)(puVar64 + 0x30) = sqlite3VdbeFrameMemDel;
        *(____u8 *)(puVar64 + 0x10) = puVar70;
        *(int *)(puVar64 + 0xc) = iVar12;
        *(long **)puVar70 = param_1;
        *(int *)(puVar70 + 0x60) = iVar17;
        uVar31 = *(uint *)(puVar54 + 2);
        *(uint *)(puVar70 + 100) = uVar31;
        *(int *)(puVar70 + 0x54) =
             (int)((ulong)((long)pbVar82 - (long)local_170) >> 3) * -0x55555555;
        *(long *)(puVar70 + 0x20) = param_1[0xe];
        *(int *)(puVar70 + 0x5c) = (int)param_1[5];
        *(long *)(puVar70 + 0x28) = param_1[0x10];
        *(undefined4 *)(puVar70 + 0x50) = *(undefined4 *)((long)param_1 + 0x2c);
        *(long *)(puVar70 + 0x10) = param_1[0x12];
        *(int *)(puVar70 + 0x58) = (int)param_1[0x13];
        *(undefined8 *)(puVar70 + 0x38) = puVar54[4];
        uVar85 = uVar31;
        if (iVar17 != 0) {
          uVar79 = (long)iVar17 * 0x38 - 0x38;
          puVar64 = puVar70 + 0x78;
          if (0x37 < uVar79) {
            uVar79 = uVar79 / 0x38 + 1;
            uVar23 = uVar79 & 0xffffffffffffffe;
            puVar64 = puVar70 + (uVar79 & 0xffffffffffffffe) * 0x38 + 0x78;
            puVar63 = puVar70 + 0xd8;
            do {
              uVar23 = uVar23 - 2;
              *(____u8 *)(puVar63 + -0x38) = puVar81;
              puVar63[-0x58] = 0x80;
              puVar63[-0x57] = 0;
              puVar63[-0x20] = 0x80;
              puVar63[-0x1f] = 0;
              *(____u8 *)puVar63 = puVar81;
              puVar63 = puVar63 + 0x70;
            } while (uVar23 != 0);
            if (uVar79 == (uVar79 & 0xffffffffffffffe)) goto LAB_01069f9c;
          }
          do {
            *(____u8 *)(puVar64 + 0x28) = puVar81;
            puVar64[8] = 0x80;
            puVar64[9] = 0;
            puVar64 = puVar64 + 0x38;
          } while (puVar64 != puVar70 + (long)iVar17 * 0x38 + 0x78);
        }
      }
      else {
        puVar70 = *(____u8 *)(puVar64 + 0x10);
        uVar31 = *(uint *)(puVar54 + 2);
        iVar17 = *(int *)(puVar70 + 0x60);
        uVar85 = (uint)*(ushort *)(puVar70 + 100);
      }
LAB_01069f9c:
      *(int *)(param_1 + 0x23) = (int)param_1[0x23] + 1;
      *(long *)(puVar70 + 8) = param_1[0x21];
      puVar64 = puVar70 + 0x78;
      *(undefined8 *)(puVar70 + 0x40) = *(undefined8 *)(puVar81 + 0x38);
      *(long *)(puVar70 + 0x68) = param_1[8];
      *(undefined8 *)(puVar70 + 0x70) = *(undefined8 *)(*param_1 + 0x78);
      *(long *)(puVar70 + 0x48) = param_1[0x25];
      puVar63 = puVar64 + (long)iVar17 * 0x38;
      param_1[0x25] = 0;
      *(int *)(param_1 + 5) = iVar17;
      *(uint *)((long)param_1 + 0x2c) = uVar85 & 0xffff;
      param_1[8] = 0;
      param_1[0x21] = (long)puVar70;
      param_1[0xe] = (long)puVar64;
      param_1[0x10] = (long)puVar63;
      *(____u8 *)(puVar70 + 0x30) = puVar63 + (long)(int)uVar31 * 8;
      uVar85 = *(int *)(puVar54 + 1) + 7;
      uVar67 = *(int *)(puVar54 + 1) + 0xe;
      if (-1 < (int)uVar85) {
        uVar67 = uVar85;
      }
      fastMemset(puVar63 + (long)(int)uVar31 * 8,0,(long)((ulong)uVar67 << 0x20) >> 0x23);
      local_170 = (byte *)*puVar54;
      param_1[0x12] = (long)local_170;
      pbVar82 = local_170 + -0x18;
      *(undefined4 *)(param_1 + 0x13) = *(undefined4 *)(puVar54 + 1);
      goto LAB_0106994c;
    }
    sqlite3VdbeError(param_1,"too many levels of trigger recursion");
    uVar13 = 1;
    goto LAB_0106cf98;
  case 0x30:
    if (*(int *)(pbVar82 + 4) == 0) {
      lVar49 = param_1[0xb];
    }
    else {
      lVar49 = *(long *)*pauVar3;
    }
    if (lVar49 == 0) {
      dVar42 = *(double *)(puVar81 + 0x2f0);
      goto joined_r0x01066680;
    }
    break;
  case 0x31:
    lVar49 = *(long *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38);
    if (0 < lVar49) {
      *(long *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38) = lVar49 - *(int *)(pbVar82 + 0xc);
      goto LAB_0106b36c;
    }
    break;
  case 0x32:
    uVar30 = *(ushort *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38 + 8);
joined_r0x0106451c:
    if ((uVar30 & 1) != 0) goto LAB_0106b36c;
    break;
  case 0x33:
    if ((*(ushort *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38 + 8) & 1) == 0) goto LAB_0106b36c;
    break;
  case 0x34:
  case 0x35:
  case 0x36:
  case 0x37:
  case 0x38:
  case 0x39:
    iVar17 = *(int *)(pbVar82 + 4);
    iVar12 = *(int *)(pbVar82 + 0xc);
    puVar70 = puVar64 + (long)iVar17 * 0x38;
    puVar63 = puVar64 + (long)iVar12 * 0x38;
    local_1d0 = *(ushort *)(puVar70 + 8);
    uVar29 = *(ushort *)(puVar63 + 8);
    uVar31 = (uint)uVar29;
    if (((uVar29 & local_1d0) >> 2 & 1) == 0) {
      uVar30 = *(ushort *)(pbVar82 + 2);
      if (((uVar29 | local_1d0) & 1) == 0) {
        if ((uVar30 & 0x47) < 0x43) {
          if ((uVar30 & 0x47) == 0x42) {
            uVar85 = uVar31;
            if (((local_1d0 >> 1 & 1) == 0) && ((local_1d0 & 0x2c) != 0)) {
              sqlite3VdbeMemStringify(puVar70,uVar28,1);
              uVar85 = *(ushort *)(puVar70 + 8) & 0x3e40 | local_1d0 & 0xc1bd;
              local_1d0 = (ushort)uVar85;
              uVar85 = uVar85 | 2;
              if (iVar17 != iVar12) {
                uVar85 = uVar31;
              }
            }
            uVar29 = (ushort)uVar85;
            if (((uVar85 >> 1 & 1) == 0) && ((uVar85 & 0x2c) != 0)) {
              sqlite3VdbeMemStringify(puVar63,uVar28,1);
              uVar29 = *(ushort *)(puVar63 + 8) & 0x3e40 | uVar29 & 0xc1bd;
            }
          }
        }
        else if (((uVar29 | local_1d0) >> 1 & 1) != 0) {
          if ((local_1d0 & 0x2e) == 2) {
            applyNumericAffinity(puVar70,0);
            uVar31 = (uint)*(ushort *)(puVar63 + 8);
          }
          uVar29 = (ushort)uVar31;
          if ((uVar31 & 0x2e) == 2) {
            applyNumericAffinity(puVar63,0);
          }
        }
        local_1bc = sqlite3MemCompare(puVar63,puVar70,*(undefined8 *)(pbVar82 + 0x10));
        uVar79 = (ulong)*pbVar82;
        if (local_1bc < 0) {
LAB_01069a58:
          lVar49 = 0x100744c;
        }
        else {
          if (local_1bc == 0) goto LAB_01068d90;
LAB_01068c80:
          lVar49 = 0x1007458;
        }
      }
      else {
        if ((uVar30 >> 7 & 1) == 0) {
          local_1bc = 1;
          uVar30 = uVar30 >> 4;
          goto joined_r0x0106451c;
        }
        if (((uVar29 >> 8 & 1) != 0) || ((uVar29 & local_1d0 & 1) == 0)) {
          if ((uVar29 & 1) == 0) {
            local_1bc = 1;
            goto LAB_01068c80;
          }
          local_1bc = -1;
          goto LAB_01069a58;
        }
LAB_01068d90:
        local_1bc = 0;
        lVar49 = 0x1007452;
      }
      cVar5 = *(char *)(lVar49 + uVar79);
      *(ushort *)(puVar63 + 8) = uVar29;
      *(ushort *)(puVar70 + 8) = local_1d0;
    }
    else if (*(long *)puVar70 < *(long *)puVar63) {
      cVar5 = sqlite3UpperToLower[uVar79 + 0xd8];
      local_1bc = 1;
    }
    else if (*(long *)puVar63 < *(long *)puVar70) {
      cVar5 = sqlite3UpperToLower[uVar79 + 0xcc];
      local_1bc = -1;
    }
    else {
      cVar5 = sqlite3UpperToLower[uVar79 + 0xd2];
      local_1bc = 0;
    }
    if (cVar5 != '\0') goto LAB_0106b36c;
    break;
  case 0x3a:
    if (local_1bc == 0) {
LAB_01066188:
      local_1bc = 0;
      goto LAB_0106b36c;
    }
    break;
  case 0x3b:
    lVar49 = *(long *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38);
    if (lVar49 != 0) {
      if (0 < lVar49) {
        *(long *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38) = lVar49 + -1;
      }
      goto LAB_0106b36c;
    }
    break;
  case 0x3c:
    dVar42 = *(double *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38);
    if (dVar42 != -0.0) {
      dVar42 = (double)((long)dVar42 + -1);
      *(double *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38) = dVar42;
      goto joined_r0x01066680;
    }
    break;
  case 0x3d:
    puVar54 = *(undefined8 **)(*(long *)(puVar81 + 0x20) + (long)*(int *)(pbVar82 + 4) * 0x20 + 8);
    lVar49 = puVar54[1];
    *(undefined8 *)(lVar49 + 8) = *puVar54;
    if (*(char *)(lVar49 + 0x21) == '\0') goto LAB_0106b368;
    uVar31 = *(uint *)(lVar49 + 0x40);
    uVar13 = *(uint *)(lVar49 + 0x38) / 5;
    if (uVar31 < 2) {
      iVar17 = 0;
      uVar38 = 0;
      if (*(uint *)(lVar49 + 0x34) != 0) {
        uVar38 = sqlite3PendingByte / *(uint *)(lVar49 + 0x34);
      }
    }
    else {
      uVar85 = uVar13 + 1;
      uVar67 = 0;
      if (uVar85 != 0) {
        uVar67 = (uVar31 - 2) / uVar85;
      }
      uVar38 = 0;
      if (*(uint *)(lVar49 + 0x34) != 0) {
        uVar38 = sqlite3PendingByte / *(uint *)(lVar49 + 0x34);
      }
      iVar17 = 2;
      if (uVar67 * uVar85 + 1 == uVar38) {
        iVar17 = 3;
      }
      iVar17 = iVar17 + uVar67 * uVar85;
    }
    uVar13 = uVar13 + 1;
    uVar53 = *(uint *)(lVar49 + 0x38) / 5;
    uVar85 = *(uint *)(*(long *)(*(long *)(lVar49 + 0x18) + 0x50) + 0x24);
    uVar85 = (uVar85 & 0xff00ff00) >> 8 | (uVar85 & 0xff00ff) << 8;
    uVar85 = uVar85 >> 0x10 | uVar85 << 0x10;
    uVar67 = 0;
    if (uVar53 != 0) {
      uVar67 = ((uVar53 - uVar31) + uVar85 + iVar17) / uVar53;
    }
    uVar53 = uVar38 + 1;
    uVar67 = (uVar31 - uVar85) - uVar67;
    uVar67 = uVar67 - (uVar53 < uVar31 && uVar67 < uVar53);
    do {
      uVar55 = uVar67;
      if (uVar55 < 2) {
        uVar56 = 0;
      }
      else {
        uVar67 = 0;
        if (uVar13 != 0) {
          uVar67 = (uVar55 - 2) / uVar13;
        }
        iVar17 = 2;
        if (uVar67 * uVar13 + 1 == uVar38) {
          iVar17 = 3;
        }
        uVar56 = iVar17 + uVar67 * uVar13;
      }
      uVar67 = uVar55 - 1;
    } while ((uVar55 == uVar56) || (uVar55 == uVar53));
    if ((uVar85 < uVar31) && (uVar55 <= uVar31)) {
      if (uVar85 == 0) goto LAB_0106b368;
      if (*(long *)(lVar49 + 0x10) == 0) {
LAB_010690b8:
        uVar13 = incrVacuumStep(lVar49,uVar55,uVar31,0);
        if (uVar13 == 0) {
          lVar47 = *(long *)(*(long *)(lVar49 + 0x18) + 0x70);
          lVar33 = *(long *)(lVar47 + 0x28);
          if (((*(ushort *)(lVar47 + 0x34) >> 2 & 1) == 0) ||
             (*(uint *)(lVar33 + 0x20) < *(uint *)(lVar47 + 0x30))) {
            uVar13 = *(uint *)(lVar33 + 0x30);
            if (uVar13 == 0) {
              if (*(uint *)(lVar33 + 0xc0) < *(uint *)(lVar33 + 0xb8)) {
                uVar13 = pagerWriteLargeSector();
              }
              else {
                uVar13 = pager_write();
              }
            }
          }
          else if (*(int *)(lVar33 + 0x80) == 0) {
            uVar13 = 0;
          }
          else {
            uVar13 = subjournalPageIfRequired();
          }
          uVar84 = *(undefined4 *)(lVar49 + 0x40);
          auVar97._4_4_ = uVar84;
          auVar97._0_4_ = uVar84;
          auVar97._8_4_ = uVar84;
          auVar97._12_4_ = uVar84;
          auVar101._8_8_ = 0xfffffff8;
          auVar101._0_8_ = 0xfffffff0ffffffe8;
          auVar87 = NEON_ushl(auVar97,auVar101,4);
          *(uint *)(*(long *)(*(long *)(lVar49 + 0x18) + 0x50) + 0x1c) =
               CONCAT13(auVar87[0xc],CONCAT12(auVar87[8],CONCAT11(auVar87[4],auVar87[0])));
        }
      }
      else {
        uVar13 = saveCursorsOnList(*(long *)(lVar49 + 0x10),0,0);
        if (uVar13 == 0) {
          for (lVar47 = *(long *)(lVar49 + 0x10); lVar47 != 0; lVar47 = *(long *)(lVar47 + 0x28)) {
            *(byte *)(lVar47 + 1) = *(byte *)(lVar47 + 1) & 0xfb;
          }
          goto LAB_010690b8;
        }
      }
      if (uVar13 == 0x65) goto LAB_0106b368;
      goto joined_r0x01064e64;
    }
    uVar84 = 0x10f74;
    goto LAB_0106cb9c;
  case 0x3e:
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    if (*(char *)(lVar49 + 2) == '\0') {
      plVar44 = (long *)**(undefined8 **)(lVar49 + 0x30);
      lVar47 = *plVar44;
      uVar13 = (**(code **)(lVar47 + 0x48))();
      sqlite3VtabImportErrmsg(param_1,plVar44);
      if (uVar13 == 0) {
        iVar17 = (**(code **)(lVar47 + 0x50))(*(undefined8 *)(lVar49 + 0x30));
        uVar13 = 0;
        if (iVar17 == 0) goto switchD_010638c4_caseD_b;
        goto LAB_0106994c;
      }
      goto LAB_0106cf98;
    }
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x3f:
  case 0xb0:
    if ((((puVar81[0x6a] & 0x41) != 0) && (*(char *)((long)param_1 + 0xcd) == '\0')) &&
       ((lVar49 = *(long *)(pbVar82 + 0x10), lVar49 != 0 || (lVar49 = param_1[0x1f], lVar49 != 0))))
    {
      if ((puVar81[0x6a] >> 6 & 1) == 0) {
        if (*(int *)(puVar81 + 0xdc) < 2) {
          (**(code **)(puVar81 + 0xf0))(1,*(undefined8 *)(puVar81 + 0xf8),param_1);
        }
        else {
          uVar18 = sqlite3MPrintf(puVar81,"-- %s",lVar49);
          (**(code **)(puVar81 + 0xf0))(1,*(undefined8 *)(puVar81 + 0xf8),param_1,uVar18);
          sqlite3DbFree(puVar81,uVar18);
        }
      }
      else {
        uVar18 = sqlite3VdbeExpandSql(param_1,lVar49);
        (**(code **)(puVar81 + 0xf0))(*(undefined8 *)(puVar81 + 0xf8),uVar18);
        sqlite3_free(uVar18);
      }
    }
    iVar17 = *(int *)(pbVar82 + 4);
    if (DAT_011186e4 <= iVar17) {
      if (*pbVar82 == 0xb0) break;
      if (1 < (int)*(uint *)(param_1 + 0x13)) {
        lVar49 = (ulong)*(uint *)(param_1 + 0x13) - 1;
        puVar21 = (undefined4 *)(param_1[0x12] + 0x1c);
        do {
          if (*(char *)(puVar21 + -1) == '\x11') {
            *puVar21 = 0;
          }
          lVar49 = lVar49 + -1;
          puVar21 = puVar21 + 6;
        } while (lVar49 != 0);
      }
      iVar17 = 0;
      pbVar82[4] = 0;
      pbVar82[5] = 0;
      pbVar82[6] = 0;
      pbVar82[7] = 0;
    }
    *(int *)(pbVar82 + 4) = iVar17 + 1;
    *(int *)(param_1 + 0x1e) = (int)param_1[0x1e] + 1;
    goto LAB_0106b36c;
  case 0x40:
  case 0x41:
    puVar54 = *(undefined8 **)(pbVar82 + 0x10);
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38;
    if ((____u8)*puVar54 == puVar70) {
      uVar79 = (ulong)*(byte *)((long)puVar54 + 0x29);
    }
    else {
      bVar27 = *(byte *)((long)puVar54 + 0x29);
      uVar79 = (ulong)bVar27;
      puVar54[3] = param_1;
      *puVar54 = puVar70;
      if (bVar27 != 0) {
        iVar17 = *(int *)(pbVar82 + 8);
        if (bVar27 < 4) {
          uVar23 = uVar79;
        }
        else {
          uVar23 = uVar79 & 3;
          puVar57 = puVar54 + uVar79 + 4;
          uVar60 = uVar79 & 0xfc;
          uVar43 = uVar79;
          do {
            uVar60 = uVar60 - 4;
            lVar49 = uVar43 * 0x38;
            uVar43 = uVar43 - 4;
            lVar47 = lVar49 + (long)iVar17 * 0x38;
            lVar49 = lVar49 + (long)iVar17 * 0x38;
            auVar99._0_8_ = puVar64 + lVar47 + -0x38;
            auVar99._8_8_ = puVar64 + lVar49 + -0x70;
            auVar88._0_8_ = puVar64 + lVar47 + -0xa8;
            auVar88._8_8_ = puVar64 + lVar49 + -0xe0;
            auVar98 = NEON_ext(auVar99,auVar99,8,1);
            auVar87 = NEON_ext(auVar88,auVar88,8,1);
            puVar57[-1] = auVar87._8_8_;
            puVar57[-2] = auVar87._0_8_;
            puVar57[1] = auVar98._8_8_;
            *puVar57 = auVar98._0_8_;
            puVar57 = puVar57 + -4;
          } while (uVar60 != 0);
          if ((uVar79 & 0xfc) == uVar79) goto LAB_01067c5c;
        }
        puVar63 = puVar64 + (long)iVar17 * 0x38 + uVar23 * 0x38;
        uVar43 = uVar23 + 1;
        puVar57 = puVar54 + uVar23 + 5;
        do {
          puVar63 = puVar63 + -0x38;
          uVar43 = uVar43 - 1;
          *puVar57 = puVar63;
          puVar57 = puVar57 + -1;
        } while (1 < uVar43);
      }
    }
LAB_01067c5c:
    *(ushort *)(puVar70 + 8) = *(ushort *)(puVar70 + 8) & 0x3e40 | 1;
    (**(code **)(puVar54[1] + 0x18))(puVar54,uVar79,puVar54 + 6);
    uVar31 = uVar13;
    if (*(int *)((long)puVar54 + 0x24) != 0) {
      if (0 < *(int *)((long)puVar54 + 0x24)) {
        if ((((*(ushort *)(puVar70 + 8) ^ 0xffff) & 0x202) == 0) && (puVar70[10] == 1)) {
          uVar18 = *(undefined8 *)(puVar70 + 0x10);
        }
        else if ((*(ushort *)(puVar70 + 8) & 1) == 0) {
          uVar18 = valueToText(puVar70,1);
        }
        else {
          uVar18 = 0;
        }
        sqlite3VdbeError(param_1,"%s",uVar18);
        uVar13 = *(uint *)((long)puVar54 + 0x24);
      }
      sqlite3VdbeDeleteAuxData
                (puVar81,param_1 + 0x25,*(undefined4 *)(puVar54 + 4),*(undefined4 *)(pbVar82 + 4));
      *(undefined4 *)((long)puVar54 + 0x24) = 0;
      uVar31 = 0;
      if (uVar13 != 0) goto LAB_0106cf98;
    }
    uVar13 = uVar31;
    uVar29 = *(ushort *)(puVar70 + 8);
    uVar31 = (uint)uVar29;
    if ((uVar29 & 0x12) == 0) goto LAB_010691d4;
    if (((uVar29 >> 1 & 1) != 0) && (uVar28 != puVar70[10])) {
      sqlite3VdbeMemTranslate(puVar70);
      uVar31 = (uint)*(ushort *)(puVar70 + 8);
    }
    if ((uVar31 & 0x12) == 0) {
      pbVar82 = pbVar82 + 0x18;
    }
    else {
      iVar17 = *(int *)(puVar70 + 0xc);
      if ((uVar31 >> 0xe & 1) != 0) {
        iVar17 = *(int *)puVar70 + iVar17;
      }
      if (*(int *)(*(long *)(puVar70 + 0x28) + 0x88) < iVar17) {
LAB_0106cd10:
        sqlite3VdbeError(param_1,"string or blob too big");
        uVar13 = 0x12;
        goto LAB_0106cf98;
      }
      pbVar82 = pbVar82 + 0x18;
    }
    goto LAB_010638a8;
  case 0x42:
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38;
    pbVar82 = local_170 + *(long *)puVar70 * 0x18;
    puVar70[8] = 0x80;
    puVar70[9] = 0;
    break;
  case 0x43:
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38;
    pbVar82 = local_170 + (long)*(int *)(local_170 + *(long *)puVar70 * 0x18 + 8) * 0x18;
    puVar70[8] = 0x80;
    puVar70[9] = 0;
    goto LAB_010638a8;
  case 0x44:
    if ((*(ushort *)(puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38 + 8) & 1) != 0)
    goto switchD_010638c4_caseD_45;
    break;
  case 0x45:
switchD_010638c4_caseD_45:
    if (*(int *)(pbVar82 + 4) == 0) {
      if (param_1[0x21] != 0) {
        param_1[0x21] = *(long *)(param_1[0x21] + 8);
        *(int *)(param_1 + 0x23) = (int)param_1[0x23] + -1;
        lVar49 = param_1[8];
        *(long *)(puVar81 + 0x78) = lVar49;
        *(long *)(puVar81 + 0x80) = *(long *)(puVar81 + 0x80) + lVar49;
        iVar17 = sqlite3VdbeFrameRestore();
        local_170 = (byte *)param_1[0x12];
        if (*(int *)(pbVar82 + 8) == 4) {
          iVar17 = *(int *)(local_170 + (long)iVar17 * 0x18 + 8) + -1;
        }
        puVar64 = (____u8)param_1[0xe];
        pbVar82 = local_170 + (long)iVar17 * 0x18 + 0x18;
        goto LAB_010638a8;
      }
      *(undefined4 *)(param_1 + 7) = 0;
      *(char *)((long)param_1 + 0xca) = (char)*(undefined4 *)(pbVar82 + 8);
      *(int *)((long)param_1 + 0x34) =
           (int)((ulong)((long)pbVar82 - (long)local_170) >> 3) * -0x55555555;
    }
    else {
      *(int *)(param_1 + 7) = *(int *)(pbVar82 + 4);
      *(char *)((long)param_1 + 0xca) = (char)*(undefined4 *)(pbVar82 + 8);
      iVar17 = (int)((ulong)((long)pbVar82 - (long)local_170) >> 3) * -0x55555555;
      *(int *)((long)param_1 + 0x34) = iVar17;
      if (*(ushort *)(pbVar82 + 2) == 0) {
        sqlite3VdbeError(param_1,"%s",*(undefined8 *)(pbVar82 + 0x10));
        lVar49 = param_1[0x16];
      }
      else {
        sqlite3VdbeError(param_1,"%s constraint failed",
                         sqlite3VdbeExec_azType_rel +
                         *(int *)(sqlite3VdbeExec_azType_rel +
                                 (ulong)(*(ushort *)(pbVar82 + 2) - 1) * 4));
        lVar49 = param_1[0x16];
        if (*(long *)(pbVar82 + 0x10) != 0) {
          lVar49 = sqlite3MPrintf(puVar81,"%z: %s",lVar49);
          *(long *)puVar2 = lVar49;
        }
      }
      sqlite3_log(*(undefined4 *)(pbVar82 + 4),"abort at %d in [%s]: %s",iVar17,param_1[0x1f],lVar49
                 );
    }
    iVar17 = sqlite3VdbeHalt(param_1);
    if (iVar17 == 5) {
      uVar13 = 5;
      *(undefined4 *)(param_1 + 7) = 5;
      goto LAB_0106d1ec;
    }
    goto LAB_0106cec8;
  case 0x46:
    plVar44 = (long *)(param_1[0xe] + (long)*(int *)(pbVar82 + 8) * 0x38);
    if ((*(ushort *)(plVar44 + 1) & 0x2400) == 0) {
      *(undefined2 *)(plVar44 + 1) = 4;
    }
    else {
      plVar44 = (long *)out2PrereleaseWithClear();
    }
    pbVar35 = pbVar82 + 4;
    pbVar82 = pbVar82 + 0x18;
    *plVar44 = (long)*(int *)pbVar35;
    goto LAB_010638a8;
  case 0x47:
    puVar54 = (undefined8 *)(param_1[0xe] + (long)*(int *)(pbVar82 + 8) * 0x38);
    if ((*(ushort *)(puVar54 + 1) & 0x2400) == 0) {
      *(undefined2 *)(puVar54 + 1) = 4;
    }
    else {
      puVar54 = (undefined8 *)out2PrereleaseWithClear();
    }
    pbVar35 = pbVar82 + 0x10;
    pbVar82 = pbVar82 + 0x18;
    *puVar54 = **(undefined8 **)pbVar35;
    goto LAB_010638a8;
  case 0x48:
    goto switchD_010638c4_caseD_48;
  case 0x49:
    iVar17 = *(int *)(pbVar82 + 8);
    lVar47 = param_1[0xe];
    lVar49 = lVar47 + (long)iVar17 * 0x38;
    if ((*(ushort *)(lVar49 + 8) & 0x2400) == 0) {
      *(undefined2 *)(lVar49 + 8) = 4;
      iVar12 = iVar17;
    }
    else {
      lVar49 = out2PrereleaseWithClear();
      iVar12 = *(int *)(pbVar82 + 8);
    }
    iVar14 = *(int *)(pbVar82 + 4);
    iVar15 = *(int *)(pbVar82 + 0xc);
    *(undefined4 *)(lVar49 + 0xc) = 0;
    uVar52 = 0x101;
    if (iVar14 == 0) {
      uVar52 = 1;
    }
    *(undefined2 *)(lVar49 + 8) = uVar52;
    if (0 < iVar15 - iVar12) {
      iVar12 = (iVar15 - iVar12) + 1;
      lVar49 = lVar47 + (long)iVar17 * 0x38;
      do {
        if ((*(ushort *)(lVar49 + 0x40) & 0x2400) == 0) {
          *(undefined2 *)(lVar49 + 0x40) = 1;
        }
        else {
          vdbeMemClearExternAndSetNull(lVar49 + 0x38);
        }
        iVar12 = iVar12 + -1;
        *(undefined2 *)(lVar49 + 0x40) = uVar52;
        *(undefined4 *)(lVar49 + 0x44) = 0;
        lVar49 = lVar49 + 0x38;
      } while (1 < iVar12);
    }
    goto LAB_0106a850;
  case 0x4a:
    pbVar35 = pbVar82 + 4;
    pbVar82 = pbVar82 + 0x18;
    *(ushort *)(puVar64 + (long)*(int *)pbVar35 * 0x38 + 8) =
         *(ushort *)(puVar64 + (long)*(int *)pbVar35 * 0x38 + 8) & 0xff40 | 1;
    goto LAB_010638a8;
  case 0x4b:
    lVar49 = param_1[0xe] + (long)*(int *)(pbVar82 + 8) * 0x38;
    if ((*(ushort *)(lVar49 + 8) & 0x2400) == 0) {
      *(undefined2 *)(lVar49 + 8) = 4;
    }
    else {
      out2PrereleaseWithClear(lVar49);
    }
    sqlite3VdbeMemSetStr(lVar49,*(undefined8 *)(pbVar82 + 0x10),(long)*(int *)(pbVar82 + 4),0,0);
    *(u8 *)(lVar49 + 10) = uVar28;
    goto LAB_0106a850;
  case 0x4c:
    lVar49 = param_1[0x11] + (long)*(int *)(pbVar82 + 4) * 0x38;
    if ((*(ushort *)(lVar49 + -0x30) & 0x12) != 0) {
      iVar17 = *(int *)(lVar49 + -0x2c);
      if ((*(ushort *)(lVar49 + -0x30) >> 0xe & 1) != 0) {
        iVar17 = *(int *)*(undefined1 (*) [16])(lVar49 + -0x38) + iVar17;
      }
      if (*(int *)(*(long *)(lVar49 + -0x10) + 0x88) < iVar17) goto LAB_0106cd10;
    }
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 8) * 0x38;
    if ((*(ushort *)(puVar70 + 8) & 0x2400) != 0) {
      vdbeMemClearExternAndSetNull(puVar70);
    }
    auVar87 = *(undefined1 (*) [16])(lVar49 + -0x38);
    uVar18 = *(undefined8 *)(lVar49 + -0x28);
    *(long *)(puVar70 + 8) = auVar87._8_8_;
    *(long *)puVar70 = auVar87._0_8_;
    *(undefined8 *)(puVar70 + 0x10) = uVar18;
    *(ushort *)(puVar70 + 8) = *(ushort *)(puVar70 + 8) & 0xe3ff | 0x840;
    goto LAB_0106a850;
  case 0x4d:
    iVar17 = *(int *)(pbVar82 + 0xc);
    lVar49 = (long)*(int *)(pbVar82 + 8) * 0x38;
    lVar47 = (long)*(int *)(pbVar82 + 4) * 0x38;
    do {
      puVar70 = puVar64 + lVar49;
      if (((*(ushort *)(puVar70 + 8) & 0x2400) != 0) || (*(int *)(puVar70 + 0x20) != 0)) {
        vdbeMemClear(puVar64 + lVar49);
      }
      pauVar41 = (undefined1 (*) [16])(puVar64 + lVar47);
      uVar102 = *(undefined8 *)(pauVar41[1] + 8);
      uVar18 = *(undefined8 *)pauVar41[1];
      auVar87 = pauVar41[2];
      auVar98 = *pauVar41;
      *(undefined8 *)(puVar70 + 0x30) = *(undefined8 *)pauVar41[3];
      *(undefined8 *)(puVar70 + 0x18) = uVar102;
      *(undefined8 *)(puVar70 + 0x10) = uVar18;
      *(long *)(puVar70 + 0x28) = auVar87._8_8_;
      *(long *)(puVar70 + 0x20) = auVar87._0_8_;
      *(long *)(puVar70 + 8) = auVar98._8_8_;
      *(long *)puVar70 = auVar98._0_8_;
      (puVar64 + lVar47 + 8)[0] = 1;
      (puVar64 + lVar47 + 8)[1] = 0;
      puVar63 = puVar64 + lVar47 + 0x20;
      puVar63[0] = 0;
      puVar63[1] = 0;
      puVar63[2] = 0;
      puVar63[3] = 0;
      if (((*(ushort *)(puVar70 + 8) >> 0xc & 1) != 0) &&
         (iVar12 = sqlite3VdbeMemMakeWriteable(puVar64 + lVar49), iVar12 != 0)) goto LAB_01063788;
      iVar17 = iVar17 + -1;
      lVar49 = lVar49 + 0x38;
      lVar47 = lVar47 + 0x38;
    } while (iVar17 != 0);
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x4e:
    iVar17 = *(int *)(pbVar82 + 0xc);
    lVar49 = (long)*(int *)(pbVar82 + 8) * 0x38;
    lVar47 = (long)*(int *)(pbVar82 + 4) * 0x38;
    while( true ) {
      puVar70 = puVar64 + lVar49;
      pauVar41 = (undefined1 (*) [16])(puVar64 + lVar47);
      if ((*(ushort *)(puVar70 + 8) & 0x2400) == 0) {
        auVar87 = *pauVar41;
        *(undefined8 *)(puVar70 + 0x10) = *(undefined8 *)pauVar41[1];
        *(long *)(puVar70 + 8) = auVar87._8_8_;
        *(long *)puVar70 = auVar87._0_8_;
        uVar31 = (uint)*(ushort *)(puVar70 + 8);
        if ((*(ushort *)(*pauVar41 + 8) >> 0xb & 1) == 0) {
          uVar31 = *(ushort *)(puVar70 + 8) & 0xffffe3ff | 0x1000;
          *(short *)(puVar70 + 8) = (short)uVar31;
        }
      }
      else {
        vdbeClrCopy(puVar64 + lVar49,puVar64 + lVar47,0x1000);
        uVar31 = (uint)*(ushort *)(puVar70 + 8);
      }
      if (((uVar31 >> 0xc & 1) != 0) &&
         (iVar12 = sqlite3VdbeMemMakeWriteable(puVar64 + lVar49), iVar12 != 0)) goto LAB_01063788;
      if (iVar17 == 0) break;
      iVar17 = iVar17 + -1;
      lVar49 = lVar49 + 0x38;
      lVar47 = lVar47 + 0x38;
    }
LAB_0106706c:
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x4f:
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 8) * 0x38;
    pauVar41 = (undefined1 (*) [16])(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38);
    if ((*(ushort *)(puVar70 + 8) & 0x2400) != 0) goto LAB_01065e8c;
LAB_010684dc:
    auVar87 = *pauVar41;
    *(undefined8 *)(puVar70 + 0x10) = *(undefined8 *)pauVar41[1];
    *(long *)(puVar70 + 8) = auVar87._8_8_;
    *(long *)puVar70 = auVar87._0_8_;
    if (((byte)(*pauVar41)[9] >> 3 & 1) == 0) {
      pbVar82 = pbVar82 + 0x18;
      *(ushort *)(puVar70 + 8) = *(ushort *)(puVar70 + 8) & 0xe3ff | 0x1000;
      goto LAB_010638a8;
    }
    break;
  case 0x50:
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 8) * 0x38;
    if ((*(ushort *)(puVar70 + 8) & 0x2400) == 0) {
      *(undefined8 *)puVar70 = *(undefined8 *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38);
      goto LAB_01068e98;
    }
    vdbeReleaseAndSetInt64();
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x51:
    if (param_1[0xb] < 1) goto switchD_010638c4_caseD_52;
    *(undefined4 *)(param_1 + 7) = 0x313;
    *(undefined1 *)((long)param_1 + 0xca) = 2;
    sqlite3VdbeError(param_1,"FOREIGN KEY constraint failed");
LAB_0106cdf0:
    uVar13 = 1;
    goto LAB_0106cf98;
  case 0x52:
switchD_010638c4_caseD_52:
    *(uint *)(param_1 + 6) = (*(uint *)(param_1 + 6) | 1) + 2;
    puVar64 = puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38;
    param_1[0x15] = (long)puVar64;
    if (*(int *)(pbVar82 + 8) < 1) goto LAB_0106c8d8;
    lVar49 = 0;
    goto LAB_0106c8a8;
  case 0x53:
    iVar17 = *(int *)(pbVar82 + 4);
    if (iVar17 != 0) goto LAB_01065ff0;
    break;
  case 0x54:
    puVar19 = (ulong *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38);
    uVar29 = (ushort)puVar19[1];
    if ((uVar29 & 0x24) == 0) {
      if ((uVar29 >> 3 & 1) == 0) {
        if (((uVar29 & 0x12) == 0) || (puVar19[2] == 0)) {
          uVar79 = 0;
        }
        else {
          uVar79 = memIntValue(puVar19);
          uVar29 = (ushort)puVar19[1];
        }
      }
      else {
        auVar93._0_8_ = *puVar19;
        auVar93._8_8_ = 0;
        uVar79 = doubleToInt64(auVar93);
      }
    }
    else {
      uVar79 = *puVar19;
    }
    *puVar19 = uVar79;
    *(ushort *)(puVar19 + 1) = uVar29 & 0x3e40 | 4;
    *puVar19 = uVar79 + (long)*(int *)(pbVar82 + 8);
    goto LAB_0106a850;
  case 0x55:
    if ((*(ushort *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38 + 8) & 0x24) != 0) {
      sqlite3VdbeMemRealify();
      pbVar82 = pbVar82 + 0x18;
      goto LAB_010638a8;
    }
    break;
  case 0x56:
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38;
    if ((((*(ushort *)(puVar70 + 8) >> 0xe & 1) == 0) ||
        (uVar13 = sqlite3VdbeMemExpandBlob(puVar70), uVar13 == 0)) &&
       (uVar13 = sqlite3VdbeMemCast(puVar70,*(undefined4 *)(pbVar82 + 8),uVar28), uVar13 == 0))
    goto LAB_0106c3e0;
    goto LAB_0106cf98;
  case 0x58:
    if ((*(ushort *)(pbVar82 + 2) & 1) == 0) {
      lVar49 = 0;
    }
    else {
      lVar49 = *(long *)(pbVar82 + -8) + 4;
    }
    uVar31 = *(uint *)(pbVar82 + 0xc);
    if ((int)uVar31 < 1) {
      pbVar82 = pbVar82 + 0x18;
    }
    else {
      iVar17 = *(int *)(pbVar82 + 4);
      iVar12 = *(int *)(pbVar82 + 8);
      lVar47 = *(long *)(pbVar82 + 0x10);
      uVar79 = 0;
      do {
        if (lVar49 == 0) {
          iVar14 = (int)uVar79;
        }
        else {
          iVar14 = *(int *)(lVar49 + uVar79 * 4);
        }
        bVar27 = *(byte *)(*(long *)(lVar47 + 0x18) + uVar79);
        iVar15 = sqlite3MemCompare(puVar64 + (ulong)(uint)(iVar14 + iVar17) * 0x38,
                                   puVar64 + (ulong)(uint)(iVar14 + iVar12) * 0x38,
                                   *(undefined8 *)(lVar47 + 0x20 + uVar79 * 8));
        if (iVar15 != 0) {
          if (((*(byte *)(*(long *)(lVar47 + 0x18) + uVar79) >> 1 & 1) != 0) &&
             (((*(ushort *)(puVar64 + (ulong)(uint)(iVar14 + iVar17) * 0x38 + 8) & 1) != 0 ||
              ((*(ushort *)(puVar64 + (ulong)(uint)(iVar14 + iVar12) * 0x38 + 8) & 1) != 0)))) {
            iVar15 = -iVar15;
          }
          local_1bc = -iVar15;
          if ((bVar27 & 1) == 0) {
            local_1bc = iVar15;
          }
          pbVar82 = pbVar82 + 0x18;
          goto LAB_010638a8;
        }
        uVar79 = uVar79 + 1;
      } while (uVar31 != uVar79);
      local_1bc = 0;
      pbVar82 = pbVar82 + 0x18;
    }
    goto LAB_010638a8;
  case 0x59:
    pdVar22 = (double *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38);
    iVar17 = *(int *)(pbVar82 + 8);
    uVar29 = *(ushort *)(pdVar22 + 1);
    if ((uVar29 & 0x24) == 0) {
      if ((uVar29 & 1) == 0) {
        if ((uVar29 >> 3 & 1) == 0) {
          if ((uVar29 & 0x12) == 0) {
            dVar42 = 0.0;
          }
          else {
            auVar87 = memRealValue();
            dVar42 = auVar87._0_8_;
          }
        }
        else {
          dVar42 = *pdVar22;
        }
        bVar10 = false;
        if (!NAN(dVar42)) {
          bVar10 = dVar42 == 0.0;
        }
        goto LAB_0106bbe4;
      }
      uVar31 = *(uint *)(pbVar82 + 0xc);
    }
    else {
      bVar10 = *pdVar22 == 0.0;
LAB_0106bbe4:
      uVar31 = (uint)!bVar10;
    }
    puVar70 = puVar64 + (long)iVar17 * 0x38;
    if ((*(ushort *)(puVar70 + 8) & 0x2400) == 0) {
      *(long *)puVar70 = (long)(int)(*(uint *)(pbVar82 + 0x10) ^ uVar31);
      puVar70[8] = 4;
      puVar70[9] = 0;
      pbVar82 = pbVar82 + 0x18;
    }
    else {
      vdbeReleaseAndSetInt64();
      pbVar82 = pbVar82 + 0x18;
    }
    goto LAB_010638a8;
  case 0x5a:
    if (((*(ushort *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38 + 8) & 1) == 0) &&
       ((*(ushort *)(puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38 + 8) & 1) == 0)) {
      iVar17 = *(int *)(pbVar82 + 8);
LAB_01065ff0:
      puVar70 = puVar64 + (long)iVar17 * 0x38;
      if ((*(ushort *)(puVar70 + 8) & 0x2400) == 0) {
        puVar70[0] = 0;
        puVar70[1] = 0;
        puVar70[2] = 0;
        puVar70[3] = 0;
        puVar70[4] = 0;
        puVar70[5] = 0;
        puVar70[6] = 0;
        puVar70[7] = 0;
LAB_01068e98:
        pbVar82 = pbVar82 + 0x18;
        puVar70[8] = 4;
        puVar70[9] = 0;
      }
      else {
        vdbeReleaseAndSetInt64(puVar70,0);
        pbVar82 = pbVar82 + 0x18;
      }
    }
    else {
      iVar17 = *(int *)(pbVar82 + 8);
      if ((*(ushort *)(puVar64 + (long)iVar17 * 0x38 + 8) & 0x2400) == 0) {
        pbVar82 = pbVar82 + 0x18;
        (puVar64 + (long)iVar17 * 0x38 + 8)[0] = 1;
        (puVar64 + (long)iVar17 * 0x38 + 8)[1] = 0;
      }
      else {
        vdbeMemClearExternAndSetNull();
        pbVar82 = pbVar82 + 0x18;
      }
    }
    goto LAB_010638a8;
  case 0x5c:
    uVar31 = *(uint *)(pbVar82 + 8);
    pcVar25 = *(char **)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    if (pcVar25[3] == '\0') {
      if (**(char **)(pcVar25 + 0x30) != '\0') {
        uVar13 = handleMovedCursor(pcVar25);
        goto LAB_01068998;
      }
    }
    else if (((*(long *)(pcVar25 + 0x18) == 0) ||
             (iVar17 = *(int *)(*(long *)(pcVar25 + 0x18) + (ulong)(uVar31 + 1) * 4), iVar17 == 0))
            || (pcVar25[2] != '\0')) {
      uVar13 = sqlite3VdbeFinishMoveto(pcVar25);
LAB_01068998:
      if (uVar13 != 0) goto LAB_0106cf98;
    }
    else {
      pcVar25 = *(char **)(pcVar25 + 0x28);
      uVar31 = iVar17 - 1;
    }
    iVar17 = (int)param_1[6];
    puVar80 = *(uint **)(pcVar25 + 0x58);
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38;
    if (*(int *)(pcVar25 + 0x20) != iVar17) {
      if (pcVar25[2] == '\0') {
        lVar49 = *(long *)(pcVar25 + 0x30);
        getCellInfo(lVar49);
        uVar85 = *(uint *)(lVar49 + 0x40);
        *(uint *)(pcVar25 + 0x68) = uVar85;
        pcVar20 = *(char **)(lVar49 + 0x38);
        uVar29 = *(ushort *)(lVar49 + 0x44);
        iVar17 = *(int *)(*(long *)(lVar49 + 0x88) + 0x58);
        *(char **)(pcVar25 + 0x60) = pcVar20;
        uVar67 = iVar17 - (int)pcVar20;
        uVar13 = uVar67 & ((int)uVar67 >> 0x1f ^ 0xffffffffU);
        if ((int)(uint)uVar29 <= (int)uVar67) {
          uVar13 = (uint)uVar29;
        }
        *(uint *)(pcVar25 + 0x6c) = uVar13;
        if (*(uint *)(puVar81 + 0x88) < uVar85) goto LAB_0106cd10;
        iVar17 = (int)param_1[6];
LAB_01069bf0:
        *(int *)(pcVar25 + 0x20) = iVar17;
        if (*pcVar20 < 0) {
          uVar13 = sqlite3GetVarint32(pcVar20,puVar80);
          uVar13 = uVar13 & 0xff;
        }
        else {
          *puVar80 = (int)*pcVar20;
          uVar13 = 1;
        }
        *(uint *)(pcVar25 + 0x40) = uVar13;
        pcVar25[0x4a] = '\0';
        pcVar25[0x4b] = '\0';
        uVar85 = *puVar80;
        if (uVar85 <= *(uint *)(pcVar25 + 0x6c)) {
          puVar63 = *(____u8 *)(pcVar25 + 0x60);
          uVar79 = 0;
          goto LAB_0106a558;
        }
        pcVar25[0x60] = '\0';
        pcVar25[0x61] = '\0';
        pcVar25[0x62] = '\0';
        pcVar25[99] = '\0';
        pcVar25[100] = '\0';
        pcVar25[0x65] = '\0';
        pcVar25[0x66] = '\0';
        pcVar25[0x67] = '\0';
        pcVar25[0x6c] = '\0';
        pcVar25[0x6d] = '\0';
        pcVar25[0x6e] = '\0';
        pcVar25[0x6f] = '\0';
        if ((*puVar80 < 0x18004) && (*puVar80 <= *(uint *)(pcVar25 + 0x68))) {
          uVar79 = 0;
          goto LAB_0106a4dc;
        }
LAB_0106a6ec:
        if ((int)*(uint *)(local_170 + 0xc) < 1) {
          uVar84 = 0x15dfb;
          goto LAB_0106c528;
        }
        uVar13 = 0;
        pbVar82 = local_170 + (ulong)*(uint *)(local_170 + 0xc) * 0x18;
      }
      else {
        if (*pcVar25 == '\x03') {
          uVar84 = *(undefined4 *)(puVar64 + (long)*(int *)(pcVar25 + 0x24) * 0x38 + 0xc);
          *(undefined4 *)(pcVar25 + 0x68) = uVar84;
          *(undefined4 *)(pcVar25 + 0x6c) = uVar84;
          pcVar20 = *(char **)(puVar64 + (long)*(int *)(pcVar25 + 0x24) * 0x38 + 0x10);
          *(char **)(pcVar25 + 0x60) = pcVar20;
          goto LAB_01069bf0;
        }
        uVar29 = *(ushort *)(puVar70 + 8);
joined_r0x01069e58:
        if ((uVar29 & 0x2400) == 0) {
          pbVar82 = pbVar82 + 0x18;
          puVar70[8] = 1;
          puVar70[9] = 0;
          uVar13 = 0;
        }
        else {
          vdbeMemClearExternAndSetNull(puVar70);
          uVar13 = 0;
          pbVar82 = pbVar82 + 0x18;
        }
      }
      goto LAB_010638a8;
    }
    uVar79 = (ulong)*(ushort *)(pcVar25 + 0x4a);
    if (uVar31 < *(ushort *)(pcVar25 + 0x4a)) {
      dVar42 = (double)(ulong)*(uint *)(pcVar25 + (ulong)uVar31 * 4 + 0x70);
LAB_0106b604:
      if ((*(ushort *)(puVar70 + 8) & 0x2400) != 0) {
        vdbeMemClearExternAndSetNull(puVar70);
      }
      puVar80 = puVar80 + uVar31;
      uVar31 = SUB84(dVar42,0);
      if (*(uint *)(pcVar25 + 0x6c) < puVar80[1]) {
        puVar70[10] = uVar28;
        if (((*(ushort *)(pbVar82 + 2) & 0xc0) == 0) ||
           ((((ulong)dVar42 & 1) != 0 || uVar31 < 0xc && ((*(ushort *)(pbVar82 + 2) >> 7 & 1) == 0))
           )) {
          if (uVar31 < 0x80) {
            uVar13 = (uint)(byte)sqlite3SmallTypeSizes[(ulong)dVar42 & 0xffffffff];
            if (sqlite3SmallTypeSizes[(ulong)dVar42 & 0xffffffff] == 0) goto LAB_0106b788;
          }
          else {
            uVar13 = uVar31 - 0xc >> 1;
          }
          uVar13 = sqlite3VdbeMemFromBtree(*(undefined8 *)(pcVar25 + 0x30),*puVar80,uVar13,puVar70);
          if (uVar13 != 0) goto LAB_0106cf98;
          sqlite3VdbeSerialGet(*(undefined8 *)(puVar70 + 0x10),(ulong)dVar42 & 0xffffffff,puVar70);
          *(ushort *)(puVar70 + 8) = *(ushort *)(puVar70 + 8) & 0xefff;
        }
        else {
LAB_0106b788:
          sqlite3VdbeSerialGet(sqlite3CtypeMap,(ulong)dVar42 & 0xffffffff,puVar70);
        }
      }
      else {
        lVar49 = *(long *)(pcVar25 + 0x60);
        uVar13 = *puVar80;
        if (0xb < uVar31) {
          uVar85 = uVar31 - 0xc >> 1;
          uVar79 = (ulong)uVar85;
          puVar70[10] = uVar28;
          *(uint *)(puVar70 + 0xc) = uVar85;
          if (*(int *)(puVar70 + 0x20) < (int)(uVar85 + 2)) {
            puVar70[8] = 1;
            puVar70[9] = 0;
            iVar17 = sqlite3VdbeMemGrow(puVar70,uVar85 + 2,0);
            if (iVar17 != 0) goto LAB_01063788;
            puVar63 = *(____u8 *)(puVar70 + 0x10);
          }
          else {
            puVar63 = *(____u8 *)(puVar70 + 0x18);
            *(____u8 *)(puVar70 + 0x10) = puVar63;
          }
          memcpyFast(puVar63,(____const_u8)(lVar49 + (ulong)uVar13),uVar79);
          uVar13 = 0;
          *(undefined1 *)(*(long *)(puVar70 + 0x10) + uVar79) = 0;
          *(undefined1 *)(*(long *)(puVar70 + 0x10) + uVar79 + 1) = 0;
          *(undefined2 *)(puVar70 + 8) =
               *(undefined2 *)(&sqlite3VdbeExec_aFlag + (ulong)(uVar31 & 1) * 2);
          pbVar82 = pbVar82 + 0x18;
          goto LAB_010638a8;
        }
        sqlite3VdbeSerialGet(lVar49 + (ulong)uVar13,(ulong)dVar42 & 0xffffffff);
      }
    }
    else {
LAB_0106a4dc:
      uVar13 = *(uint *)(pcVar25 + 0x40);
      uVar85 = *puVar80;
      if (uVar13 < uVar85) {
        puVar63 = *(____u8 *)(pcVar25 + 0x60);
        if (*(____u8 *)(pcVar25 + 0x60) == (____u8)0x0) {
          uStack_c0 = 0;
          uStack_d8 = (____u8)0x0;
          local_e0 = (____u8)0x0;
          local_c8 = (____u8)0x0;
          local_d0 = 0;
          uStack_e8 = (____u8)0x0;
          local_f0 = (____u8)0x0;
          uVar13 = sqlite3VdbeMemFromBtreeZeroOffset
                             (*(undefined8 *)(pcVar25 + 0x30),*puVar80,&local_f0);
          if (uVar13 != 0) goto LAB_0106cf98;
          uVar79 = (ulong)*(ushort *)(pcVar25 + 0x4a);
          uVar13 = *(uint *)(pcVar25 + 0x40);
          uVar85 = *puVar80;
          puVar63 = local_e0;
        }
LAB_0106a558:
        uVar23 = (ulong)puVar80[uVar79];
        pbVar35 = puVar63 + uVar13;
        pbVar58 = puVar63 + uVar85;
        do {
          bVar27 = *pbVar35;
          uVar13 = (uint)bVar27;
          dVar42 = (double)(ulong)uVar13;
          *(uint *)(pcVar25 + uVar79 * 4 + 0x70) = uVar13;
          if ((char)bVar27 < '\0') {
            bVar27 = pbVar35[1];
            if ((char)bVar27 < '\0') {
              if (-1 < (char)pbVar35[2]) {
                uVar43 = 3;
                dVar42 = (double)(ulong)((*pbVar35 & 0x7f) << 0xe | (bVar27 & 0x7f) << 7 |
                                        (int)(char)pbVar35[2]);
                goto LAB_0106a5f8;
              }
              uVar43 = sqlite3GetVarint(pbVar35,&local_158);
              dVar42 = local_158;
              if ((ulong)local_158 >> 0x20 == 0) goto LAB_0106a5f8;
              pbVar35 = pbVar35 + (uVar43 & 0xff);
              dVar42 = 2.12199579047121e-314;
              pcVar20 = pcVar25 + uVar79 * 4 + 0x70;
              pcVar20[0] = -1;
              pcVar20[1] = -1;
              pcVar20[2] = -1;
              pcVar20[3] = -1;
LAB_0106a608:
              uVar13 = SUB84(dVar42,0) - 0xcU >> 1;
            }
            else {
              uVar43 = 2;
              dVar42 = (double)(ulong)((*pbVar35 & 0x7f) << 7 | (uint)bVar27);
LAB_0106a5f8:
              pbVar35 = pbVar35 + (uVar43 & 0xff);
              *(uint *)(pcVar25 + uVar79 * 4 + 0x70) = SUB84(dVar42,0);
              if (0x7f < SUB84(dVar42,0)) goto LAB_0106a608;
              uVar13 = (uint)(byte)sqlite3SmallTypeSizes[(ulong)dVar42 & 0xffffffff];
            }
            uVar43 = (ulong)uVar13;
          }
          else {
            pbVar35 = pbVar35 + 1;
            uVar43 = (ulong)(byte)sqlite3SmallTypeSizes[uVar13];
          }
          uVar23 = uVar43 + uVar23;
          uVar43 = uVar79 + 1;
          puVar80[uVar79 + 1] = (uint)uVar23;
        } while ((uVar79 < uVar31) && (uVar79 = uVar43, pbVar35 < pbVar58));
        uVar79 = (ulong)((uint)uVar43 & 0xffff);
        if (pbVar35 < pbVar58) {
          if (*(uint *)(pcVar25 + 0x68) < uVar23) goto LAB_0106a6a8;
        }
        else if ((pbVar58 < pbVar35) || (uVar23 != *(uint *)(pcVar25 + 0x68))) {
LAB_0106a6a8:
          if (*puVar80 != 0) {
            if ((*(long *)(pcVar25 + 0x60) == 0) &&
               (((ulong)uStack_e8 & 0x2400) != 0 || (int)local_d0 != 0)) {
              vdbeMemClear(&local_f0);
            }
            goto LAB_0106a6ec;
          }
          uVar79 = 0;
          pbVar35 = pbVar58;
        }
        *(short *)(pcVar25 + 0x4a) = (short)uVar79;
        *(int *)(pcVar25 + 0x40) = (int)pbVar35 - (int)puVar63;
        if ((*(long *)(pcVar25 + 0x60) == 0) &&
           (((ulong)uStack_e8 & 0x2400) != 0 || (int)local_d0 != 0)) {
          vdbeMemClear(&local_f0);
          uVar79 = (ulong)*(ushort *)(pcVar25 + 0x4a);
        }
      }
      else {
        dVar42 = 0.0;
      }
      if (uVar31 < (uint)uVar79) goto LAB_0106b604;
      if (pbVar82[1] != 0xf5) {
        uVar29 = *(ushort *)(puVar70 + 8);
        goto joined_r0x01069e58;
      }
      sqlite3VdbeMemShallowCopy(puVar70,*(undefined8 *)(pbVar82 + 0x10),0x800);
    }
    uVar13 = 0;
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x5d:
    puVar54 = *(undefined8 **)(pbVar82 + 0x10);
    sVar11 = *(short *)((long)puVar54 + 0x36);
    if (0 < sVar11) {
      lVar49 = 0;
      pdVar22 = (double *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38);
      pbVar35 = (byte *)(puVar54[1] + 8);
      do {
        if ((*(ushort *)(pbVar35 + 6) & 0x60) == 0) {
LAB_01065294:
          applyAffinity(pdVar22,pbVar35[1],uVar28);
          uVar29 = *(ushort *)(pdVar22 + 1);
          if ((uVar29 & 1) != 0) goto LAB_01065264;
          bVar27 = *pbVar35 >> 4;
          uVar31 = (uint)bVar27;
          if (bVar27 < 5) {
            if (uVar31 - 3 < 2) {
              uVar30 = uVar29 >> 2;
            }
            else {
              if (uVar31 != 2) goto LAB_01065264;
              uVar30 = uVar29 >> 4;
            }
joined_r0x01065260:
            if ((uVar30 & 1) == 0) {
              sqlite3VdbeError(param_1,"cannot store %s value in %s column %s.%s",
                               *(undefined8 *)
                                (&DAT_01106f48 +
                                (ulong)(byte)sqlite3_value_type_aType[(ulong)uVar29 & 0x3f] * 8),
                               (&PTR_DAT_011189f0)[bVar27],*puVar54,*(undefined8 *)(pbVar35 + -8));
              uVar13 = 0xc13;
              goto LAB_0106cf98;
            }
          }
          else if (uVar31 == 5) {
            if ((uVar29 >> 2 & 1) == 0) {
              uVar30 = uVar29 >> 3;
              goto joined_r0x01065260;
            }
            if ((long)*pdVar22 + 0x800000000000U >> 0x30 == 0) {
              uVar30 = 0x20;
              uVar48 = 0xffdb;
            }
            else {
              uVar30 = 8;
              uVar48 = 0xfff3;
              *pdVar22 = (double)(long)*pdVar22;
            }
            *(ushort *)(pdVar22 + 1) = uVar48 & uVar29 | uVar30;
          }
          else if (uVar31 == 6) {
            uVar30 = uVar29 >> 1;
            goto joined_r0x01065260;
          }
LAB_01065264:
          sVar11 = *(short *)((long)puVar54 + 0x36);
LAB_01065268:
          pdVar22 = pdVar22 + 7;
        }
        else if ((*(ushort *)(pbVar35 + 6) >> 5 & 1) == 0) {
          if (*(int *)(pbVar82 + 0xc) == 0) goto LAB_01065294;
          goto LAB_01065268;
        }
        lVar49 = lVar49 + 1;
        pbVar35 = pbVar35 + 0x10;
      } while (lVar49 < sVar11);
      goto LAB_0106af68;
    }
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x5e:
    pdVar22 = (double *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38);
    cVar5 = **(char **)(pbVar82 + 0x10);
    pcVar25 = *(char **)(pbVar82 + 0x10);
    do {
      applyAffinity(pdVar22,cVar5,uVar28);
      if ((*pcVar25 == 'E') && ((*(ushort *)(pdVar22 + 1) >> 2 & 1) != 0)) {
        if ((long)*pdVar22 + 0x800000000000U >> 0x30 == 0) {
          uVar29 = 0x20;
          uVar30 = 0xffdb;
        }
        else {
          uVar29 = 8;
          uVar30 = 0xfff3;
          *pdVar22 = (double)(long)*pdVar22;
        }
        *(ushort *)(pdVar22 + 1) = uVar30 & *(ushort *)(pdVar22 + 1) | uVar29;
      }
      cVar5 = pcVar25[1];
      pdVar22 = pdVar22 + 7;
      pcVar25 = pcVar25 + 1;
    } while (cVar5 != '\0');
    goto LAB_0106a850;
  case 0x5f:
    iVar17 = *(int *)(pbVar82 + 8);
    pcVar25 = *(char **)(pbVar82 + 0x10);
    pdVar22 = (double *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38);
    bVar27 = *(byte *)((long)param_1 + 0xcb);
    iVar12 = *(int *)(pbVar82 + 0xc);
    if (pcVar25 != (char *)0x0) {
      cVar5 = *pcVar25;
      pdVar76 = pdVar22;
      do {
        applyAffinity(pdVar76,cVar5,uVar28);
        if ((*pcVar25 == 'E') && ((*(ushort *)(pdVar76 + 1) >> 2 & 1) != 0)) {
          *(ushort *)(pdVar76 + 1) = *(ushort *)(pdVar76 + 1) & 0xfffb | 0x20;
        }
        cVar5 = pcVar25[1];
        pdVar76 = pdVar76 + 7;
        pcVar25 = pcVar25 + 1;
      } while (cVar5 != '\0');
    }
    puVar70 = puVar64 + (long)iVar12 * 0x38;
    lVar47 = 0;
    lVar49 = 0;
    pdVar66 = pdVar22 + (long)iVar17 * 7 + -7;
    pdVar76 = pdVar66;
    uVar31 = 0;
    do {
      uVar29 = *(ushort *)(pdVar76 + 1);
      if ((uVar29 & 1) == 0) {
        if ((uVar29 & 0x24) != 0) {
          dVar42 = *pdVar76;
          uVar67 = uVar31 + 1;
          uVar79 = (ulong)dVar42 ^ (long)dVar42 >> 0x3f;
          if (uVar79 < 0x80) {
            if (((ulong)dVar42 < 2) && (3 < bVar27)) {
              uVar85 = SUB84(dVar42,0) | 8;
            }
            else {
              uVar85 = 1;
              lVar49 = lVar49 + 1;
            }
          }
          else if (uVar79 >> 0xf == 0) {
            uVar85 = 2;
            lVar49 = lVar49 + 2;
          }
          else if (uVar79 >> 0x17 == 0) {
            uVar85 = 3;
            lVar49 = lVar49 + 3;
          }
          else if (uVar79 >> 0x1f == 0) {
            uVar85 = 4;
            lVar49 = lVar49 + 4;
          }
          else if (uVar79 >> 0x2f == 0) {
            uVar85 = 5;
            lVar49 = lVar49 + 6;
          }
          else {
            lVar49 = lVar49 + 8;
            if ((uVar29 >> 5 & 1) != 0) {
              *(ushort *)(pdVar76 + 1) = uVar29 & 0xffdf | 8;
              puVar63 = (____u8)((long)pdVar76 + 0x24);
              puVar63[0] = 7;
              puVar63[1] = 0;
              puVar63[2] = 0;
              puVar63[3] = 0;
              *pdVar76 = (double)(long)dVar42;
              goto LAB_01066978;
            }
            uVar85 = 6;
          }
          goto LAB_01066974;
        }
        if ((uVar29 >> 3 & 1) != 0) {
          uVar85 = 7;
          lVar49 = lVar49 + 8;
          goto LAB_01066974;
        }
        uVar38 = *(uint *)((long)pdVar76 + 0xc);
        uVar85 = (uVar29 >> 1 & 1 | uVar38 << 1) + 0xc;
        if ((uVar29 >> 0xe & 1) != 0) {
          iVar17 = *(int *)pdVar76;
          uVar85 = uVar85 + iVar17 * 2;
          if (lVar49 == 0) {
            lVar47 = lVar47 + iVar17;
          }
          else {
            uVar67 = iVar17 + uVar38;
            if ((int)uVar67 < 1) {
              if ((uVar29 >> 4 & 1) == 0) {
                uVar38 = uVar67;
                goto LAB_01066af8;
              }
              uVar67 = 1;
            }
            iVar17 = sqlite3VdbeMemGrow(pdVar76,uVar67,1);
            if (iVar17 != 0) goto LAB_01063788;
            fastMemset((____u8)((long)pdVar76[2] + (long)*(int *)((long)pdVar76 + 0xc)),0,
                       (long)*(int *)pdVar76);
            *(int *)((long)pdVar76 + 0xc) = *(int *)((long)pdVar76 + 0xc) + *(int *)pdVar76;
            *(ushort *)(pdVar76 + 1) = *(ushort *)(pdVar76 + 1) & 0xbdff;
            uVar38 = *(int *)pdVar76 + uVar38;
          }
        }
LAB_01066af8:
        uVar79 = (ulong)uVar85;
        uVar67 = uVar31;
        do {
          uVar79 = uVar79 >> 7;
          uVar67 = uVar67 + 1;
        } while (uVar79 != 0);
        lVar49 = lVar49 + (ulong)uVar38;
        *(uint *)((long)pdVar76 + 0x24) = uVar85;
      }
      else {
        uVar85 = (int)((uint)uVar29 << 0x11) >> 0x1f & 10;
LAB_01066974:
        uVar67 = uVar31 + 1;
        *(uint *)((long)pdVar76 + 0x24) = uVar85;
      }
LAB_01066978:
      bVar10 = pdVar76 != pdVar22;
      pdVar76 = pdVar76 + -7;
      uVar31 = uVar67;
    } while (bVar10);
    if ((int)uVar67 < 0x7f) {
      uVar67 = uVar67 + 1;
    }
    else {
      uVar31 = 0;
      uVar79 = (ulong)uVar67;
      do {
        uVar79 = uVar79 >> 7;
        uVar31 = uVar31 + 1;
      } while (uVar79 != 0);
      uVar79 = (ulong)(uVar67 + uVar31);
      uVar85 = 0;
      do {
        uVar79 = uVar79 >> 7;
        uVar85 = uVar85 + 1;
      } while (uVar79 != 0);
      if (uVar31 < uVar85) {
        uVar67 = uVar67 + 1;
      }
      uVar67 = uVar67 + uVar31;
    }
    lVar33 = (long)(int)uVar67;
    uVar79 = lVar49 + lVar33;
    if ((long)*(int *)(puVar70 + 0x20) < (long)(uVar79 + lVar47)) {
      if ((long)*(int *)(puVar81 + 0x88) < (long)(uVar79 + lVar47)) goto LAB_0106cd10;
      iVar17 = sqlite3VdbeMemClearAndResize(puVar70,uVar79 & 0xffffffff);
      if (iVar17 != 0) goto LAB_01063788;
    }
    else {
      *(undefined8 *)(puVar70 + 0x10) = *(undefined8 *)(puVar70 + 0x18);
    }
    *(int *)(puVar70 + 0xc) = (int)uVar79;
    puVar70[8] = 0x10;
    puVar70[9] = 0;
    if (lVar47 != 0) {
      *(int *)puVar70 = (int)lVar47;
      puVar70[8] = 0x10;
      puVar70[9] = 0x40;
    }
    puVar50 = *(undefined1 **)(puVar70 + 0x10);
    if (uVar67 < 0x80) {
      *puVar50 = (char)uVar67;
      uVar79 = 1;
    }
    else {
      uVar31 = sqlite3PutVarint(puVar50,lVar33);
      uVar79 = (ulong)(uVar31 & 0xff);
    }
    puVar70 = puVar50 + lVar33;
    pbVar35 = puVar50 + uVar79;
    do {
      uVar31 = *(uint *)((long)pdVar22 + 0x24);
      if (uVar31 < 0x80) {
        pbVar58 = pbVar35 + 1;
        *pbVar35 = (byte)uVar31;
        if (uVar31 - 1 < 7) {
          uVar79 = (ulong)(byte)sqlite3SmallTypeSizes[uVar31];
          dVar42 = *pdVar22;
          uVar31 = (uint)(byte)sqlite3SmallTypeSizes[uVar31];
          puVar63 = puVar70 + (uVar31 - 1);
          do {
            *puVar63 = SUB81(dVar42,0);
            dVar42 = (double)((ulong)dVar42 >> 8);
            uVar31 = uVar31 - 1;
            puVar63 = puVar63 + -1;
          } while (uVar31 != 0);
        }
        else {
          if (0xb < uVar31) {
            uVar31 = *(uint *)((long)pdVar22 + 0xc);
            goto joined_r0x010679a8;
          }
          uVar79 = 0;
        }
      }
      else {
        if (uVar31 >> 0xe == 0) {
          pbVar35[1] = (byte)uVar31 & 0x7f;
          *pbVar35 = (byte)(uVar31 >> 7) | 0x80;
          uVar79 = 2;
        }
        else {
          uVar31 = putVarint64(pbVar35);
          uVar79 = (ulong)(uVar31 & 0xff);
        }
        pbVar58 = pbVar35 + uVar79;
        uVar31 = *(uint *)((long)pdVar22 + 0xc);
joined_r0x010679a8:
        uVar79 = (ulong)uVar31;
        if (uVar31 != 0) {
          memcpyFast(puVar70,(____const_u8)pdVar22[2],uVar79);
        }
      }
      pdVar22 = pdVar22 + 7;
      puVar70 = puVar70 + uVar79;
      pbVar35 = pbVar58;
    } while (pdVar22 <= pdVar66);
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x60:
    uVar18 = *(undefined8 *)(*(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8) + 0x30);
    if (*(int *)(pbVar82 + 0xc) == 0) {
      local_f0 = (____u8)0x0;
      uVar13 = sqlite3BtreeCount(puVar81,uVar18,&local_f0);
      if (uVar13 != 0) goto LAB_0106cf98;
    }
    else {
      local_f0 = (____u8)sqlite3BtreeRowCountEst(uVar18);
    }
    puVar54 = (undefined8 *)(param_1[0xe] + (long)*(int *)(pbVar82 + 8) * 0x38);
    if ((*(ushort *)(puVar54 + 1) & 0x2400) == 0) {
      *(undefined2 *)(puVar54 + 1) = 4;
    }
    else {
      puVar54 = (undefined8 *)out2PrereleaseWithClear();
    }
    *puVar54 = local_f0;
    goto LAB_0106994c;
  case 0x61:
    iVar17 = *(int *)(pbVar82 + 0xc);
    plVar34 = *(long **)(*(long *)(puVar81 + 0x20) + (long)*(int *)(pbVar82 + 4) * 0x20 + 8);
    plVar44 = (long *)plVar34[1];
    plVar44[1] = *plVar34;
    if (iVar17 == 0xf) {
      uVar31 = *(int *)((long)plVar34 + 0x1c) + *(int *)(*plVar44 + 0x84);
    }
    else {
      uVar31 = *(uint *)(*(long *)(plVar44[3] + 0x50) + (long)iVar17 * 4 + 0x24);
      uVar31 = (uVar31 & 0xff00ff00) >> 8 | (uVar31 & 0xff00ff) << 8;
      uVar31 = uVar31 >> 0x10 | uVar31 << 0x10;
    }
    plVar44 = (long *)(param_1[0xe] + (long)*(int *)(pbVar82 + 8) * 0x38);
    if ((*(ushort *)(plVar44 + 1) & 0x2400) == 0) {
      *(undefined2 *)(plVar44 + 1) = 4;
    }
    else {
      plVar44 = (long *)out2PrereleaseWithClear();
    }
    pbVar82 = pbVar82 + 0x18;
    *plVar44 = (long)(int)uVar31;
    goto LAB_010638a8;
  case 0x62:
    lVar49 = *(long *)(puVar81 + 0x20) + (long)*(int *)(pbVar82 + 4) * 0x20;
    uVar13 = sqlite3BtreeUpdateMeta
                       (*(undefined8 *)(lVar49 + 8),*(undefined4 *)(pbVar82 + 8),
                        *(undefined4 *)(pbVar82 + 0xc));
    if (*(int *)(pbVar82 + 8) == 2) {
      *(char *)(*(long *)(lVar49 + 0x18) + 0x70) = (char)*(undefined4 *)(pbVar82 + 0xc);
    }
    else if (*(int *)(pbVar82 + 8) == 1) {
      **(int **)(lVar49 + 0x18) = *(int *)(pbVar82 + 0xc) - (uint)*(ushort *)(pbVar82 + 2);
      *(uint *)(puVar81 + 0x2c) = *(uint *)(puVar81 + 0x2c) | 1;
    }
    if (*(int *)(pbVar82 + 4) == 1) {
      for (lVar49 = *(long *)(puVar81 + 8); lVar49 != 0; lVar49 = *(long *)(lVar49 + 0x10)) {
        *(ushort *)(lVar49 + 0xce) = *(ushort *)(lVar49 + 0xce) & 0xfffc | 1;
      }
      *(ushort *)((long)param_1 + 0xce) = *(ushort *)((long)param_1 + 0xce) & 0xfffc;
    }
    goto joined_r0x01064e64;
  case 99:
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    if ((lVar49 == 0) || (*(int *)(lVar49 + 0x44) != *(int *)(pbVar82 + 8)))
    goto switchD_010638c4_caseD_64;
    sqlite3BtreeClearCursor(*(undefined8 *)(lVar49 + 0x30));
    goto LAB_01069f54;
  case 100:
  case 0x65:
switchD_010638c4_caseD_64:
    if ((*(ushort *)((long)param_1 + 0xce) & 3) != 1) {
      iVar17 = *(int *)(pbVar82 + 0xc);
      uVar29 = *(ushort *)(pbVar82 + 2);
      lVar49 = *(long *)(puVar81 + 0x20) + (long)iVar17 * 0x20;
      uVar13 = *(uint *)(pbVar82 + 8);
      puVar54 = *(undefined8 **)(lVar49 + 8);
      if (uVar79 == 0x65) {
        bVar27 = *(byte *)(*(long *)(lVar49 + 0x18) + 0x70);
        uVar30 = uVar29 & 8 | 4;
        if (bVar27 < *(byte *)((long)param_1 + 0xcb)) {
          *(byte *)((long)param_1 + 0xcb) = bVar27;
        }
      }
      else {
        uVar30 = 0;
      }
      uVar79 = (ulong)uVar13;
      if ((uVar29 >> 4 & 1) != 0) {
        puVar19 = (ulong *)(puVar64 + (ulong)uVar13 * 0x38);
        uVar29 = (ushort)puVar19[1];
        if ((uVar29 & 0x24) == 0) {
          if ((uVar29 >> 3 & 1) == 0) {
            if (((uVar29 & 0x12) == 0) || (puVar19[2] == 0)) {
              uVar79 = 0;
            }
            else {
              uVar79 = memIntValue(puVar19);
              uVar29 = (ushort)puVar19[1];
            }
          }
          else {
            auVar90._0_8_ = *puVar19;
            auVar90._8_8_ = 0;
            uVar79 = doubleToInt64(auVar90);
          }
        }
        else {
          uVar79 = *puVar19;
        }
        *puVar19 = uVar79;
        *(ushort *)(puVar19 + 1) = uVar29 & 0x3e40 | 4;
      }
      if (pbVar82[1] == 0xfd) {
        uVar13 = *(uint *)(pbVar82 + 0x10);
        lVar47 = 0;
      }
      else if (pbVar82[1] == 0xf7) {
        lVar47 = *(long *)(pbVar82 + 0x10);
        uVar13 = (uint)*(ushort *)(lVar47 + 8);
      }
      else {
        lVar47 = 0;
        uVar13 = 0;
      }
      lVar49 = allocateCursor(param_1,*(undefined4 *)(pbVar82 + 4),uVar13,(long)iVar17,0);
      if (lVar49 != 0) {
        *(int *)(lVar49 + 0x44) = (int)uVar79;
        *(undefined1 *)(lVar49 + 2) = 1;
        uVar18 = *(undefined8 *)(lVar49 + 0x30);
        *(byte *)(lVar49 + 5) = *(byte *)(lVar49 + 5) | 4;
        if (*(char *)((long)puVar54 + 0x11) != '\0') {
          *(undefined8 *)(puVar54[1] + 8) = *puVar54;
        }
        uVar13 = btreeCursor(puVar54,uVar79 & 0xffffffff,uVar30,lVar47,uVar18);
        *(long *)(lVar49 + 0x38) = lVar47;
        *(bool *)(lVar49 + 4) = pbVar82[1] != 0xf7;
LAB_01069f54:
        *(byte *)(*(long *)(lVar49 + 0x30) + 3) = pbVar82[2] & 3;
        goto joined_r0x01064e64;
      }
      goto LAB_01063788;
    }
    uVar13 = 0x204;
    goto LAB_0106cf98;
  case 0x66:
  case 0x67:
  case 0x68:
  case 0x69:
    puVar75 = (ulong *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38);
    puVar19 = (ulong *)(puVar64 + (long)*(int *)(pbVar82 + 8) * 0x38);
    uVar30 = (ushort)puVar75[1];
    uVar31 = (uint)uVar30;
    puVar73 = (ulong *)(puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38);
    uVar29 = (ushort)puVar19[1];
    if (((uVar29 | uVar30) & 1) == 0) {
      if ((uVar29 & 0x24) == 0) {
        if ((uVar29 >> 3 & 1) == 0) {
          if (((uVar29 & 0x12) == 0) || (puVar19[2] == 0)) {
            uVar79 = 0;
            goto LAB_010695dc;
          }
          uVar79 = memIntValue();
          uVar30 = (ushort)puVar75[1];
        }
        else {
          auVar89._0_8_ = *puVar19;
          auVar89._8_8_ = 0;
          uVar79 = doubleToInt64(auVar89);
        }
        uVar31 = (uint)uVar30;
      }
      else {
        uVar79 = *puVar19;
      }
LAB_010695dc:
      if ((uVar31 & 0x24) == 0) {
        if ((uVar31 >> 3 & 1) == 0) {
          if ((uVar31 & 0x12) == 0) {
            uVar23 = 0;
          }
          else if (puVar75[2] == 0) {
            uVar23 = 0;
          }
          else {
            uVar23 = memIntValue(puVar75);
          }
        }
        else {
          auVar91._0_8_ = *puVar75;
          auVar91._8_8_ = 0;
          uVar23 = doubleToInt64(auVar91);
        }
      }
      else {
        uVar23 = *puVar75;
      }
      bVar27 = *pbVar82;
      if (bVar27 == 0x67) {
        uVar79 = uVar23 | uVar79;
      }
      else if (bVar27 == 0x66) {
        uVar79 = uVar23 & uVar79;
      }
      else if (uVar23 != 0) {
        uVar43 = 0x40;
        if (-0x40 < (long)uVar23) {
          uVar43 = -uVar23;
        }
        bVar26 = 0xd1 - bVar27;
        if (-1 < (long)uVar23) {
          uVar43 = uVar23;
          bVar26 = bVar27;
        }
        if ((long)uVar43 < 0x40) {
          if (bVar26 == 0x68) {
            uVar79 = uVar79 << (uVar43 & 0x3f);
          }
          else {
            uVar23 = uVar79 >> (uVar43 & 0x3f);
            bVar10 = (long)uVar79 < 0;
            uVar79 = uVar23;
            if (bVar10) {
              uVar79 = -1L << (-uVar43 & 0x3f) | uVar23;
            }
          }
        }
        else {
          uVar79 = -(ulong)((long)uVar79 < 0 && bVar26 != 0x68);
        }
      }
      *puVar73 = uVar79;
      *(ushort *)(puVar73 + 1) = (ushort)puVar73[1] & 0x3e40 | 4;
      goto LAB_0106bb68;
    }
    if ((puVar73[1] & 0x2400) == 0) {
      pbVar82 = pbVar82 + 0x18;
      *(undefined2 *)(puVar73 + 1) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull(puVar73);
      pbVar82 = pbVar82 + 0x18;
    }
    goto LAB_010638a8;
  case 0x6a:
  case 0x6b:
  case 0x6c:
  case 0x6d:
  case 0x6e:
    pdVar22 = (double *)(puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38);
    uVar29 = *(ushort *)(pdVar22 + 1);
    uVar31 = uVar29 & 0x2c;
    if ((uVar29 & 0x2c) == 0) {
      if ((uVar29 & 0x12) == 0) {
        uVar31 = 0;
      }
      else {
        uVar31 = computeNumericType(pdVar22);
      }
    }
    pdVar76 = (double *)(puVar64 + (long)*(int *)(pbVar82 + 8) * 0x38);
    uVar29 = *(ushort *)(pdVar76 + 1);
    uVar85 = uVar29 & 0x2c;
    if ((uVar29 & 0x2c) == 0) {
      if ((uVar29 & 0x12) == 0) {
        uVar85 = 0;
      }
      else {
        uVar85 = computeNumericType(pdVar76);
      }
    }
    pdVar66 = (double *)(puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38);
    if (((uVar31 & uVar85) >> 2 & 1) == 0) {
      if (((*(ushort *)(pdVar76 + 1) | *(ushort *)(pdVar22 + 1)) & 1) == 0) goto LAB_010670fc;
LAB_01067b5c:
      if (((ulong)pdVar66[1] & 0x2400) == 0) {
        *(undefined2 *)(pdVar66 + 1) = 1;
      }
      else {
        vdbeMemClearExternAndSetNull(pdVar66);
      }
    }
    else {
      local_f0 = (____u8)*pdVar76;
      dVar42 = *pdVar22;
      bVar27 = *pbVar82;
      if (0x6b < bVar27) {
        if (bVar27 == 0x6c) {
          iVar17 = sqlite3MulInt64(&local_f0);
          if (iVar17 != 0) goto LAB_010670fc;
        }
        else {
          if (bVar27 == 0x6d) {
            if (dVar42 == 0.0) goto LAB_01067b5c;
            if ((dVar42 == -NAN) && (local_f0 == (____u8)0x8000000000000000)) goto LAB_010670fc;
            puVar70 = (____u8)0x0;
            if (dVar42 != 0.0) {
              puVar70 = (____u8)((long)local_f0 / (long)dVar42);
            }
          }
          else {
LAB_010670bc:
            if (dVar42 == 0.0) goto LAB_01067b5c;
            if (dVar42 == -NAN) {
              dVar42 = 4.94065645841247e-324;
            }
            lVar49 = 0;
            if (dVar42 != 0.0) {
              lVar49 = (long)local_f0 / (long)dVar42;
            }
            puVar70 = local_f0 + -(lVar49 * (long)dVar42);
          }
LAB_01069480:
          local_f0 = puVar70;
        }
LAB_01069484:
        *pdVar66 = (double)local_f0;
        *(ushort *)(pdVar66 + 1) = *(ushort *)(pdVar66 + 1) & 0x3e40 | 4;
        goto LAB_0106bb68;
      }
      if (bVar27 == 0x6a) {
        if ((long)dVar42 < 0) {
          if ((-1 < (long)local_f0) ||
             (-0x7fffffffffffffff - (long)local_f0 <= (long)((long)dVar42 + 1U))) goto LAB_0106947c;
        }
        else if (((long)local_f0 < 1) || ((ulong)dVar42 <= ((ulong)local_f0 ^ 0x7fffffffffffffff)))
        {
LAB_0106947c:
          puVar70 = local_f0 + (long)dVar42;
          goto LAB_01069480;
        }
      }
      else {
        if (bVar27 != 0x6b) goto LAB_010670bc;
        iVar17 = sqlite3SubInt64(&local_f0);
        if (iVar17 == 0) goto LAB_01069484;
      }
LAB_010670fc:
      uVar29 = *(ushort *)(pdVar22 + 1);
      if ((uVar29 >> 3 & 1) == 0) {
        if ((uVar29 & 0x24) == 0) {
          if ((uVar29 & 0x12) == 0) {
            dVar42 = 0.0;
          }
          else {
            dVar42 = (double)memRealValue(pdVar22);
          }
        }
        else {
          dVar42 = (double)(long)*pdVar22;
        }
      }
      else {
        dVar42 = *pdVar22;
      }
      uVar29 = *(ushort *)(pdVar76 + 1);
      if ((uVar29 >> 3 & 1) == 0) {
        if ((uVar29 & 0x24) == 0) {
          if ((uVar29 & 0x12) == 0) {
            dVar86 = 0.0;
          }
          else {
            auVar87 = memRealValue(pdVar76);
            dVar86 = auVar87._0_8_;
          }
        }
        else {
          dVar86 = (double)(long)*pdVar76;
        }
      }
      else {
        dVar86 = *pdVar76;
      }
      bVar27 = *pbVar82;
      if (bVar27 < 0x6c) {
        if (bVar27 == 0x6a) {
          dVar86 = dVar42 + dVar86;
        }
        else {
          if (bVar27 != 0x6b) goto LAB_01067af8;
          dVar86 = dVar86 - dVar42;
        }
LAB_01067b38:
        if (NAN(dVar86)) goto LAB_01067b5c;
      }
      else {
        if (bVar27 == 0x6c) {
          dVar86 = dVar42 * dVar86;
          goto LAB_01067b38;
        }
        if (bVar27 == 0x6d) {
          if (dVar42 == 0.0) goto LAB_01067b5c;
          dVar86 = dVar86 / dVar42;
          goto LAB_01067b38;
        }
LAB_01067af8:
        lVar49 = sqlite3VdbeIntValue(pdVar22);
        local_f0 = (____u8)sqlite3VdbeIntValue(pdVar76);
        if (lVar49 == 0) goto LAB_01067b5c;
        if (lVar49 == -1) {
          lVar49 = 1;
        }
        lVar47 = 0;
        if (lVar49 != 0) {
          lVar47 = (long)local_f0 / lVar49;
        }
        dVar86 = (double)((long)local_f0 - lVar47 * lVar49);
      }
      *pdVar66 = dVar86;
      *(ushort *)(pdVar66 + 1) = *(ushort *)(pdVar66 + 1) & 0x3e40 | 8;
    }
    goto LAB_0106bb68;
  case 0x6f:
    iVar17 = *(int *)(pbVar82 + 8);
    iVar12 = *(int *)(pbVar82 + 0xc);
    puVar63 = puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38;
    puVar68 = puVar64 + (long)iVar17 * 0x38;
    puVar70 = puVar64 + (long)iVar12 * 0x38;
    uVar29 = *(ushort *)(puVar63 + 8);
    uVar30 = *(ushort *)(puVar68 + 8);
    if (((uVar30 | uVar29) & 1) != 0) {
      if ((*(ushort *)(puVar70 + 8) & 0x2400) == 0) {
        puVar70[8] = 1;
        puVar70[9] = 0;
      }
      else {
        vdbeMemClearExternAndSetNull(puVar70);
      }
      goto LAB_0106bb68;
    }
    if ((uVar29 & 0x12) == 0) {
      iVar14 = sqlite3VdbeMemStringify(puVar63,uVar28,0);
joined_r0x01069a08:
      if (iVar14 != 0) goto LAB_01063788;
      uVar30 = *(ushort *)(puVar68 + 8);
      uVar29 = *(ushort *)(puVar63 + 8) & 0xfffd;
    }
    else if ((uVar29 >> 0xe & 1) != 0) {
      iVar14 = sqlite3VdbeMemExpandBlob(puVar63);
      goto joined_r0x01069a08;
    }
    if ((uVar30 & 0x12) == 0) {
      iVar14 = sqlite3VdbeMemStringify(puVar68,uVar28,0);
joined_r0x01069aa8:
      if (iVar14 != 0) goto LAB_01063788;
      uVar30 = *(ushort *)(puVar68 + 8) & 0xfffd;
    }
    else if ((uVar30 >> 0xe & 1) != 0) {
      iVar14 = sqlite3VdbeMemExpandBlob(puVar68);
      goto joined_r0x01069aa8;
    }
    lVar49 = (long)*(int *)(puVar68 + 0xc) + (long)*(int *)(puVar63 + 0xc);
    iVar14 = (int)lVar49;
    if (*(int *)(puVar81 + 0x88) < iVar14) goto LAB_0106cd10;
    iVar15 = sqlite3VdbeMemGrow(puVar70,iVar14 + 3,iVar12 == iVar17);
    if (iVar15 != 0) goto LAB_01063788;
    *(ushort *)(puVar70 + 8) = *(ushort *)(puVar70 + 8) & 0x3e40 | 2;
    if (iVar12 != iVar17) {
      memcpyFast(*(____u8 *)(puVar70 + 0x10),*(____const_u8 *)(puVar68 + 0x10),
                 (long)*(int *)(puVar68 + 0xc));
      *(ushort *)(puVar68 + 8) = uVar30;
    }
    memcpyFast((____u8)(*(long *)(puVar70 + 0x10) + (long)*(int *)(puVar68 + 0xc)),
               *(____const_u8 *)(puVar63 + 0x10),(long)*(int *)(puVar63 + 0xc));
    lVar47 = *(long *)(puVar70 + 0x10);
    *(ushort *)(puVar63 + 8) = uVar29;
    *(undefined1 *)(lVar47 + lVar49) = 0;
    pbVar82 = pbVar82 + 0x18;
    *(undefined1 *)(*(long *)(puVar70 + 0x10) + lVar49 + 1) = 0;
    *(undefined1 *)(*(long *)(puVar70 + 0x10) + lVar49 + 2) = 0;
    *(int *)(puVar70 + 0xc) = iVar14;
    *(ushort *)(puVar70 + 8) = *(ushort *)(puVar70 + 8) | 0x200;
    puVar70[10] = uVar28;
    goto LAB_010638a8;
  case 0x70:
    lVar47 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 8) * 8);
    lVar49 = allocateCursor(param_1,*(undefined4 *)(pbVar82 + 4),(long)*(short *)(lVar47 + 0x48),
                            0xffffffff,0);
    if (lVar49 == 0) goto LAB_01063788;
    bVar27 = *(byte *)(lVar49 + 5);
    *(undefined1 *)(lVar49 + 2) = 1;
    *(byte *)(lVar49 + 5) = bVar27 | 1;
    *(undefined8 *)(lVar49 + 0x38) = *(undefined8 *)(lVar47 + 0x38);
    *(undefined1 *)(lVar49 + 4) = *(undefined1 *)(lVar47 + 4);
    *(undefined4 *)(lVar49 + 0x44) = *(undefined4 *)(lVar47 + 0x44);
    bVar27 = bVar27 & 0xf8 | bVar27 & 3 | 1 | (*(byte *)(lVar47 + 5) >> 2 & 1) << 2;
    *(byte *)(lVar49 + 5) = bVar27;
    uVar18 = *(undefined8 *)(lVar47 + 8);
    *(byte *)(lVar49 + 5) = bVar27 | 8;
    *(undefined8 *)(lVar49 + 8) = uVar18;
    *(byte *)(lVar47 + 5) = *(byte *)(lVar47 + 5) | 8;
    puVar54 = *(undefined8 **)(lVar49 + 8);
    uVar18 = *(undefined8 *)(lVar49 + 0x30);
    uVar102 = *(undefined8 *)(lVar49 + 0x38);
    uVar84 = *(undefined4 *)(lVar49 + 0x44);
    if (*(char *)((long)puVar54 + 0x11) != '\0') {
      *(undefined8 *)(puVar54[1] + 8) = *puVar54;
    }
    uVar13 = btreeCursor(puVar54,uVar84,4,uVar102,uVar18);
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x71:
    iVar17 = *(int *)(pbVar82 + 4);
    puVar19 = (ulong *)(puVar64 + (long)*(int *)(pbVar82 + 8) * 0x38);
    if ((puVar19[1] & 0x2400) == 0) {
      *(undefined2 *)(puVar19 + 1) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull(puVar19);
    }
    if ((*(ushort *)(puVar64 + (long)iVar17 * 0x38 + 8) & 1) == 0) {
      *(undefined2 *)(puVar19 + 1) = 4;
      uVar79 = sqlite3VdbeIntValue();
      *puVar19 = ~uVar79;
    }
    goto LAB_0106a850;
  case 0x72:
  case 0x73:
    uVar13 = *(uint *)(pbVar82 + 0xc);
    if (0 < (int)uVar13) {
      puVar70 = puVar64 + (ulong)uVar13 * 0x38 + 0xc;
      puVar70[0] = 0;
      puVar70[1] = 0;
      puVar70[2] = 0;
      puVar70[3] = 0;
      *(char **)(puVar64 + (ulong)uVar13 * 0x38 + 0x10) = "";
    }
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    if (((lVar49 == 0) || ((*(byte *)(lVar49 + 5) >> 3 & 1) != 0)) ||
       ((int)*(short *)(lVar49 + 0x48) < *(int *)(pbVar82 + 8))) {
      lVar49 = allocateCursor(param_1,(long)*(int *)(pbVar82 + 4),*(undefined4 *)(pbVar82 + 8),
                              0xffffffff,0);
      if (lVar49 == 0) goto LAB_01063788;
      *(byte *)(lVar49 + 5) = *(byte *)(lVar49 + 5) | 1;
      uVar13 = sqlite3BtreeOpen(*(undefined8 *)puVar81,0,puVar81,lVar49 + 8,
                                *(ushort *)(pbVar82 + 2) | 5,0x41e);
      if (uVar13 != 0) goto LAB_0106cf98;
      uVar13 = sqlite3BtreeBeginTrans(*(undefined8 *)(lVar49 + 8),1,0);
      if (uVar13 == 0) {
        lVar47 = *(long *)(pbVar82 + 0x10);
        *(long *)(lVar49 + 0x38) = lVar47;
        if (lVar47 == 0) {
          puVar54 = *(undefined8 **)(lVar49 + 8);
          uVar18 = *(undefined8 *)(lVar49 + 0x30);
          *(undefined4 *)(lVar49 + 0x44) = 1;
          if (*(char *)((long)puVar54 + 0x11) != '\0') {
            *(undefined8 *)(puVar54[1] + 8) = *puVar54;
          }
          uVar62 = 1;
          uVar13 = btreeCursor(puVar54,1,4,0,uVar18);
        }
        else {
          uVar13 = sqlite3BtreeCreateTable
                             (*(undefined8 *)(lVar49 + 8),lVar49 + 0x44,*(ushort *)(pbVar82 + 2) | 2
                             );
          if (uVar13 == 0) {
            puVar54 = *(undefined8 **)(lVar49 + 8);
            uVar84 = *(undefined4 *)(lVar49 + 0x44);
            uVar18 = *(undefined8 *)(lVar49 + 0x30);
            if (*(char *)((long)puVar54 + 0x11) != '\0') {
              *(undefined8 *)(puVar54[1] + 8) = *puVar54;
            }
            uVar13 = btreeCursor(puVar54,uVar84,4,lVar47,uVar18);
          }
          uVar62 = 0;
        }
        *(undefined1 *)(lVar49 + 4) = uVar62;
      }
      bVar27 = 0;
      if (*(short *)(pbVar82 + 2) != 8) {
        bVar27 = 4;
      }
      *(byte *)(lVar49 + 5) = *(byte *)(lVar49 + 5) & 0xfb | bVar27;
      if (uVar13 != 0) {
        sqlite3BtreeClose(*(undefined8 *)(lVar49 + 8));
        goto LAB_0106cf98;
      }
    }
    else {
      *(undefined8 *)(lVar49 + 0x10) = 0;
      *(undefined4 *)(lVar49 + 0x20) = 0;
      uVar13 = sqlite3BtreeClearTable(*(undefined8 *)(lVar49 + 8),*(undefined4 *)(lVar49 + 0x44),0);
      if (uVar13 != 0) goto LAB_0106cf98;
    }
    uVar13 = 0;
    pbVar82 = pbVar82 + 0x18;
    *(undefined1 *)(lVar49 + 2) = 1;
    goto LAB_010638a8;
  case 0x74:
    lVar49 = param_1[0xe] + (long)*(int *)(pbVar82 + 8) * 0x38;
    if ((*(ushort *)(lVar49 + 8) & 0x2400) == 0) {
      *(undefined2 *)(lVar49 + 8) = 4;
    }
    else {
      out2PrereleaseWithClear(lVar49);
    }
    pcVar72 = *(c_char **)(pbVar82 + 0x10);
    if (pcVar72 == (c_char *)0x0) {
      uVar31 = 0;
    }
    else {
      uVar74 = strlen(pcVar72);
      uVar31 = (uint)uVar74 & 0x3fffffff;
    }
    *(uint *)(pbVar82 + 4) = uVar31;
    if (uVar28 != 1) {
      iVar17 = sqlite3VdbeMemSetStr(lVar49,pcVar72,0xffffffffffffffff,1,0);
      if (iVar17 != 0) goto LAB_0106cd10;
      uVar29 = *(ushort *)(lVar49 + 8);
      if (((uVar29 >> 1 & 1) != 0) && (uVar28 != *(u8 *)(lVar49 + 10))) {
        iVar17 = sqlite3VdbeMemTranslate(lVar49);
        if (iVar17 != 0) goto LAB_01063788;
        uVar29 = *(ushort *)(lVar49 + 8);
      }
      *(undefined4 *)(lVar49 + 0x20) = 0;
      *(ushort *)(lVar49 + 8) = uVar29 | 0x800;
      if (pbVar82[1] == 0xf9) {
        sqlite3DbFree(puVar81,*(undefined8 *)(pbVar82 + 0x10));
      }
      uVar13 = 0;
      pbVar82[1] = 0xf9;
      *(undefined8 *)(pbVar82 + 0x10) = *(undefined8 *)(lVar49 + 0x10);
      uVar31 = *(uint *)(lVar49 + 0xc);
      *(uint *)(pbVar82 + 4) = uVar31;
    }
    if (*(int *)(puVar81 + 0x88) < (int)uVar31) goto LAB_0106cd10;
    *pbVar82 = 0x48;
switchD_010638c4_caseD_48:
    lVar49 = param_1[0xe] + (long)*(int *)(pbVar82 + 8) * 0x38;
    if ((*(ushort *)(lVar49 + 8) & 0x2400) == 0) {
      *(undefined2 *)(lVar49 + 8) = 4;
    }
    else {
      lVar49 = out2PrereleaseWithClear();
    }
    *(undefined2 *)(lVar49 + 8) = 0xa02;
    *(undefined8 *)(lVar49 + 0x10) = *(undefined8 *)(pbVar82 + 0x10);
    uVar84 = *(undefined4 *)(pbVar82 + 4);
    *(u8 *)(lVar49 + 10) = uVar28;
    *(undefined4 *)(lVar49 + 0xc) = uVar84;
    if ((0 < (int)*(uint *)(pbVar82 + 0xc)) &&
       (*(ulong *)(puVar64 + (ulong)*(uint *)(pbVar82 + 0xc) * 0x38) ==
        (ulong)*(ushort *)(pbVar82 + 2))) {
      pbVar82 = pbVar82 + 0x18;
      *(undefined2 *)(lVar49 + 8) = 0xa10;
      goto LAB_010638a8;
    }
    break;
  case 0x75:
    lVar49 = allocateCursor(param_1,*(undefined4 *)(pbVar82 + 4),*(undefined4 *)(pbVar82 + 8),
                            0xffffffff,1);
    if (lVar49 == 0) goto LAB_01063788;
    lVar47 = *(long *)(pbVar82 + 0x10);
    *(long *)(lVar49 + 0x38) = lVar47;
    iVar17 = *(int *)(pbVar82 + 0xc);
    lVar47 = (ulong)*(ushort *)(lVar47 + 6) * 8;
    puVar70 = (____u8)sqlite3DbMallocRawNN(puVar81,lVar47 + 0xe8);
    if (puVar70 == (____u8)0x0) {
      *(undefined8 *)(lVar49 + 0x30) = 0;
      uVar13 = 7;
      goto LAB_0106cf98;
    }
    fastMemset(puVar70,0,lVar47 + 0xe8);
    *(____u8 *)(lVar49 + 0x30) = puVar70;
    puVar54 = *(undefined8 **)(*(long *)(puVar81 + 0x20) + 8);
    *(____u8 *)(puVar70 + 0x28) = puVar70 + 200;
    memcpyFast(puVar70 + 200,*(____const_u8 *)(lVar49 + 0x38),(ulong)((int)lVar47 + 0x20));
    puVar70[0xd8] = 0;
    puVar70[0xd9] = 0;
    puVar70[0xda] = 0;
    puVar70[0xdb] = 0;
    puVar70[0xdc] = 0;
    puVar70[0xdd] = 0;
    puVar70[0xde] = 0;
    puVar70[0xdf] = 0;
    if (iVar17 != 0) {
      *(short *)(puVar70 + 0xce) = (short)iVar17;
    }
    lVar49 = puVar54[1];
    *(undefined8 *)(lVar49 + 8) = *puVar54;
    iVar17 = *(int *)(lVar49 + 0x34);
    puVar70[0x5b] = 1;
    puVar70[0x59] = 0;
    puVar70[0x5a] = 0xff;
    *(____u8 *)(puVar70 + 0x20) = puVar81;
    *(int *)(puVar70 + 0xc) = iVar17;
    *(____u8 *)(puVar70 + 0x70) = puVar70;
    if (puVar81[0x62] == 2) {
      uVar13 = 0;
    }
    else {
      iVar12 = DAT_01118698 * iVar17;
      *(int *)puVar70 = iVar12;
      iVar14 = *(int *)(*(long *)(*(long *)(puVar81 + 0x20) + 0x18) + 0x74);
      lVar49 = -0x400;
      if (-1 < iVar14) {
        lVar49 = (long)iVar17;
      }
      lVar49 = lVar49 * iVar14;
      if (0x1fffffff < lVar49) {
        lVar49 = 0x20000000;
      }
      if (iVar12 <= (int)lVar49) {
        iVar12 = (int)lVar49;
      }
      *(int *)(puVar70 + 4) = iVar12;
      if (DAT_01118550 == '\0') {
        *(int *)(puVar70 + 0x54) = iVar17;
        lVar49 = sqlite3Malloc();
        *(long *)(puVar70 + 0x40) = lVar49;
        uVar13 = 7;
        if (lVar49 != 0) {
          uVar13 = 0;
        }
      }
      else {
        uVar13 = 0;
      }
    }
    if ((*(ushort *)(puVar70 + 0xd0) < 0xd) &&
       (((*(long *)(puVar70 + 0xe8) == 0 || (*(long *)(puVar70 + 0xe8) == *(long *)(puVar81 + 0x10))
         ) && ((**(byte **)(puVar70 + 0xe0) >> 1 & 1) == 0)))) {
      puVar70[0x5c] = 3;
    }
    if (uVar13 != 0) goto LAB_0106cf98;
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x76:
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    dVar42 = *(double *)(lVar49 + 0x10);
    *(long *)(lVar49 + 0x10) = (long)dVar42 + 1;
joined_r0x01066680:
    if (dVar42 == 0.0) goto LAB_0106b36c;
    break;
  case 0x77:
    lVar49 = allocateCursor(param_1,*(undefined4 *)(pbVar82 + 4),*(undefined4 *)(pbVar82 + 0xc),
                            0xffffffff,3);
    if (lVar49 == 0) goto LAB_01063788;
    *(undefined1 *)(lVar49 + 2) = 1;
    uVar84 = *(undefined4 *)(pbVar82 + 8);
    *(undefined1 *)(lVar49 + 4) = 1;
    pbVar82 = pbVar82 + 0x18;
    *(undefined4 *)(lVar49 + 0x24) = uVar84;
    *(undefined1 **)(lVar49 + 0x30) = &sqlite3BtreeFakeValidCursor_fakeCursor;
    goto LAB_010638a8;
  case 0x78:
    sqlite3VdbeFreeCursor(param_1,*(undefined8 *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8));
    pbVar35 = pbVar82 + 4;
    pbVar82 = pbVar82 + 0x18;
    *(undefined8 *)(param_1[0x10] + (long)*(int *)pbVar35 * 8) = 0;
    goto LAB_010638a8;
  case 0x7a:
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 0x1c) * 8);
    if (**(char **)(lVar49 + 0x30) != '\0') {
LAB_0106495c:
      pbVar82 = pbVar82 + 0x18;
      goto LAB_010638a8;
    }
    local_158 = *(double *)(lVar49 + 0x38);
    iVar17 = *(int *)(pbVar82 + 4) + 1;
    local_148 = (undefined2)*(undefined4 *)(pbVar82 + 0x28);
    puStack_150 = puVar64 + (long)*(int *)(pbVar82 + 0x24) * 0x38;
    local_146 = '\0';
    do {
      lVar47 = *(long *)(lVar49 + 0x30);
      getCellInfo(lVar47);
      uVar13 = *(uint *)(lVar47 + 0x40);
      if ((int)uVar13 < 1) {
        uVar13 = 0xb;
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x148cf,&DAT_01004379);
        goto LAB_0106cf98;
      }
      local_e0 = *(____u8 *)(lVar47 + 0x38);
      uStack_e8 = (____u8)((ulong)uStack_e8 & 0xffffffffffff0000);
      local_d0 = local_d0 & 0xffffffff00000000;
      uVar85 = *(int *)(*(long *)(lVar47 + 0x88) + 0x58) - (int)local_e0;
      uVar31 = uVar85 & ((int)uVar85 >> 0x1f ^ 0xffffffffU);
      if ((int)(uint)*(ushort *)(lVar47 + 0x44) <= (int)uVar85) {
        uVar31 = (uint)*(ushort *)(lVar47 + 0x44);
      }
      if (uVar31 < uVar13) {
        local_c8 = puVar81;
        uVar13 = sqlite3VdbeMemFromBtree(lVar47,0,uVar13,&local_f0);
        if (uVar13 != 0) goto LAB_0106cf98;
        uVar13 = uStack_e8._4_4_;
      }
      else {
        uStack_e8 = (____u8)CONCAT44(uVar13,(int)uStack_e8);
        uStack_e8 = (____u8)CONCAT62(uStack_e8._2_6_,0x1010);
        local_c8 = puVar81;
      }
      iVar12 = sqlite3VdbeRecordCompareWithSkip(uVar13,local_e0,&local_158,0);
      if (((ulong)uStack_e8 & 0x2400) != 0 || (int)local_d0 != 0) {
        vdbeMemClear(&local_f0);
      }
      pbVar35 = pbVar82 + 0x18;
      if ((0 < iVar12) || (pbVar35 = pbVar82, iVar12 == 0)) goto LAB_0106b7ec;
      iVar17 = iVar17 + -1;
      if (iVar17 < 1) {
        uVar13 = 0;
        goto LAB_0106495c;
      }
      pcVar25 = *(char **)(lVar49 + 0x30);
      pcVar25[0x46] = '\0';
      pcVar25[0x47] = '\0';
      pcVar25[1] = pcVar25[1] & 0xf9;
      if (*pcVar25 == '\0') {
        sVar11 = *(short *)(pcVar25 + 0x56);
        uVar29 = sVar11 + 1;
        *(ushort *)(pcVar25 + 0x56) = uVar29;
        if (uVar29 < *(ushort *)(*(long *)(pcVar25 + 0x88) + 0x18)) {
          if (*(char *)(*(long *)(pcVar25 + 0x88) + 8) == '\0') {
            uVar13 = moveToLeftmost();
          }
          else {
            uVar13 = 0;
          }
        }
        else {
          *(short *)(pcVar25 + 0x56) = sVar11;
          uVar13 = btreeNext();
        }
      }
      else {
        uVar13 = btreeNext();
      }
    } while (uVar13 == 0);
    pbVar35 = pbVar82 + 0x18;
    if (uVar13 != 0x65) goto LAB_0106cf98;
LAB_0106b7ec:
    uVar13 = 0;
    pbVar82 = pbVar35;
LAB_0106b36c:
    iVar17 = *(int *)(pbVar82 + 8);
LAB_0106b370:
    pbVar82 = local_170 + (long)iVar17 * 0x18;
    goto LAB_010638a8;
  case 0x7b:
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    if ((int)(uint)*(ushort *)(lVar49 + 6) < *(int *)(pbVar82 + 8)) {
      *(short *)(lVar49 + 6) = (short)*(int *)(pbVar82 + 8);
      pbVar82 = pbVar82 + 0x18;
      goto LAB_010638a8;
    }
    if (*(int *)(pbVar82 + 0xc) < (int)(uint)*(ushort *)(lVar49 + 6)) {
      *(short *)(lVar49 + 6) = (short)*(int *)(pbVar82 + 0xc);
      pbVar82 = pbVar82 + 0x18;
      goto LAB_010638a8;
    }
    break;
  case 0x7c:
    plVar44 = (long *)(param_1[0xe] + (long)*(int *)(pbVar82 + 8) * 0x38);
    if ((*(ushort *)(plVar44 + 1) & 0x2400) == 0) {
      *(undefined2 *)(plVar44 + 1) = 4;
    }
    else {
      plVar44 = (long *)out2PrereleaseWithClear();
    }
    pbVar35 = pbVar82 + 4;
    pbVar82 = pbVar82 + 0x18;
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)pbVar35 * 8);
    lVar47 = *(long *)(lVar49 + 0x10);
    *(long *)(lVar49 + 0x10) = lVar47 + 1;
    *plVar44 = lVar47;
    goto LAB_010638a8;
  case 0x7d:
    local_f0 = (____u8)0x0;
    puVar54 = (undefined8 *)(param_1[0xe] + (long)*(int *)(pbVar82 + 8) * 0x38);
    local_158 = (double)((ulong)local_158 & 0xffffffff00000000);
    if ((*(byte *)((long)puVar54 + 9) & 0x24) == 0) {
      *(undefined2 *)(puVar54 + 1) = 4;
    }
    else {
      out2PrereleaseWithClear(puVar54);
    }
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    if ((*(byte *)(lVar49 + 5) >> 1 & 1) == 0) {
      uVar13 = sqlite3BtreeLast(*(undefined8 *)(lVar49 + 0x30),&local_158);
      if (uVar13 != 0) goto LAB_0106cf98;
      if (local_158._0_4_ == 0) {
        lVar47 = *(long *)(lVar49 + 0x30);
        getCellInfo(lVar47);
        local_f0 = *(____u8 *)(lVar47 + 0x30);
        uVar13 = 0;
        if (local_f0 == (____u8)0x7fffffffffffffff) {
          *(byte *)(lVar49 + 5) = *(byte *)(lVar49 + 5) | 2;
          goto LAB_0106ae90;
        }
        local_f0 = local_f0 + 1;
      }
      else {
        local_f0 = (____u8)0x1;
      }
      uVar13 = 0;
    }
LAB_0106ae90:
    if (*(int *)(pbVar82 + 0xc) != 0) {
      lVar47 = param_1[0x21];
      puVar70 = puVar64;
      if (param_1[0x21] != 0) {
        do {
          lVar33 = lVar47;
          lVar47 = *(long *)(lVar33 + 8);
        } while (lVar47 != 0);
        puVar70 = *(____u8 *)(lVar33 + 0x20);
      }
      puVar70 = puVar70 + (long)*(int *)(pbVar82 + 0xc) * 0x38;
      sqlite3VdbeMemIntegerify(puVar70);
      lVar47 = *(long *)puVar70;
      if ((lVar47 == 0x7fffffffffffffff) || ((*(byte *)(lVar49 + 5) >> 1 & 1) != 0)) {
        uVar13 = 0xd;
        goto LAB_0106cf98;
      }
      if ((long)local_f0 <= lVar47) {
        local_f0 = (____u8)(lVar47 + 1);
      }
      *(____u8 *)puVar70 = local_f0;
    }
    if ((*(byte *)(lVar49 + 5) >> 1 & 1) == 0) {
      puVar70 = local_f0;
    }
    else {
      uVar13 = 0;
      do {
        sqlite3_randomness(8,&local_f0);
        puVar70 = (____u8)(((ulong)local_f0 & 0x3fffffffffffffff) + 1);
        local_f0 = puVar70;
        uVar31 = sqlite3BtreeTableMoveto(*(undefined8 *)(lVar49 + 0x30),puVar70,0,&local_158);
        if ((uVar31 != 0) || (local_158._0_4_ != 0)) break;
        bVar10 = uVar13 < 99;
        uVar13 = uVar13 + 1;
      } while (bVar10);
      if ((uVar31 != 0) || (local_158._0_4_ == 0)) {
        uVar13 = 0xd;
        if (uVar31 != 0) {
          uVar13 = uVar31;
        }
        goto LAB_0106cf98;
      }
      uVar13 = 0;
    }
    *(undefined1 *)(lVar49 + 3) = 0;
    *(undefined4 *)(lVar49 + 0x20) = 0;
    *puVar54 = puVar70;
    goto LAB_0106af68;
  case 0x7e:
    iVar17 = *(int *)(pbVar82 + 8);
    puVar70 = *(____u8 *)(puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38);
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    if ((pbVar82[1] == 0xfa) && (*(long *)(puVar81 + 0x138) != 0)) {
      puVar54 = *(undefined8 **)(pbVar82 + 0x10);
      uVar18 = *(undefined8 *)(*(long *)(puVar81 + 0x20) + (long)*(char *)(lVar49 + 1) * 0x20);
      local_1b0 = (uint)uVar18;
      uStack_1ac = (undefined4)((ulong)uVar18 >> 0x20);
    }
    else {
      puVar54 = (undefined8 *)0x0;
      local_1b0 = 0;
      uStack_1ac = 0;
    }
    uVar29 = *(ushort *)(pbVar82 + 2);
    if ((uVar29 & 1) != 0) {
      param_1[8] = param_1[8] + 1;
    }
    if ((uVar29 >> 5 & 1) != 0) {
      *(____u8 *)(puVar81 + 0x38) = puVar70;
    }
    puVar63 = puVar64 + (long)iVar17 * 0x38;
    local_e0 = *(____u8 *)(puVar63 + 0x10);
    local_d0 = CONCAT44(*(undefined4 *)(puVar63 + 0xc),(int)local_d0);
    if ((uVar29 >> 4 & 1) == 0) {
      uVar84 = 0;
    }
    else {
      uVar84 = *(undefined4 *)(lVar49 + 0x24);
    }
    if ((*(ushort *)(puVar63 + 8) >> 0xe & 1) == 0) {
      uVar39 = 0;
    }
    else {
      uVar39 = *(undefined4 *)puVar63;
    }
    local_c8 = (____u8)CONCAT44(local_c8._4_4_,uVar39);
    local_f0 = (____u8)0x0;
    uStack_e8 = puVar70;
    uVar13 = sqlite3BtreeInsert(*(undefined8 *)(lVar49 + 0x30),&local_f0,uVar29 & 0x8a,uVar84);
    *(undefined1 *)(lVar49 + 3) = 0;
    *(undefined4 *)(lVar49 + 0x20) = 0;
    if (uVar13 == 0) {
      if (puVar54 != (undefined8 *)0x0) {
        uVar84 = 0x12;
        if ((*(ushort *)(pbVar82 + 2) & 4) != 0) {
          uVar84 = 0x17;
        }
        (**(code **)(puVar81 + 0x138))
                  (*(undefined8 *)(puVar81 + 0x130),uVar84,CONCAT44(uStack_1ac,local_1b0),*puVar54,
                   puVar70);
      }
      goto LAB_010683c8;
    }
    goto LAB_0106cf98;
  case 0x7f:
    if (*(int *)(pbVar82 + 0xc) == 0) {
      uVar79 = 0;
    }
    else {
      uVar79 = *(ulong *)(puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38);
    }
    local_160 = local_160 & 0xffffffff00000000;
    lVar47 = *(long *)(*(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8) + 0x30);
    lVar33 = *(long *)(*(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 8) * 8) + 0x30);
    lVar49 = *(long *)(lVar47 + 0x20);
    pbVar35 = *(byte **)(lVar49 + 0x88);
    getCellInfo(lVar33);
    uVar13 = *(uint *)(lVar33 + 0x40);
    if (uVar13 < 0x80) {
      *pbVar35 = (byte)uVar13;
      uVar23 = 1;
    }
    else if (uVar13 >> 0xe == 0) {
      pbVar35[1] = (byte)uVar13 & 0x7f;
      *pbVar35 = (byte)(uVar13 >> 7) | 0x80;
      uVar23 = 2;
    }
    else {
      uVar13 = putVarint64(pbVar35);
      uVar23 = (ulong)(uVar13 & 0xff);
    }
    puVar70 = pbVar35 + uVar23;
    if (*(long *)(lVar47 + 0x80) == 0) {
      if (uVar79 < 0x80) {
        *puVar70 = (byte)uVar79;
        lVar51 = 1;
      }
      else if (uVar79 >> 0xe == 0) {
        puVar70[1] = (byte)uVar79 & 0x7f;
        *puVar70 = (byte)((uint)uVar79 >> 7) | 0x80;
        lVar51 = 2;
      }
      else {
        iVar17 = putVarint64(puVar70,uVar79);
        lVar51 = (long)iVar17;
      }
      puVar70 = puVar70 + lVar51;
    }
    uVar29 = *(ushort *)(lVar33 + 0x44);
    uVar79 = (ulong)uVar29;
    puVar83 = *(uint **)(lVar33 + 0x38);
    puVar45 = *(uint **)(*(long *)(lVar33 + 0x88) + 0x58);
    puVar80 = (uint *)((long)puVar83 + uVar79);
    if (puVar45 < puVar80) {
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x123c6,&DAT_01004379);
LAB_0106c9d4:
      uVar13 = 0xb;
      goto LAB_0106cf98;
    }
    lVar47 = *(long *)(lVar47 + 0x88);
    local_1b0 = *(uint *)(lVar33 + 0x40);
    uVar30 = *(ushort *)(lVar47 + 0xe);
    iVar17 = (int)puVar70;
    if ((local_1b0 == uVar29) && ((uint)uVar29 < (uint)uVar30)) {
      memcpyFast(puVar70,(____const_u8)puVar83,uVar79);
      uVar13 = 0;
      pbVar82 = pbVar82 + 0x18;
      *(uint *)(lVar49 + 0x90) = ((uint)uVar29 + iVar17) - *(int *)(lVar49 + 0x88);
      goto LAB_010638a8;
    }
    lVar51 = **(long **)(lVar33 + 0x20);
    local_f0 = (____u8)0x0;
    if (local_1b0 < uVar30 || local_1b0 == uVar30) {
      local_1f8 = (____u8)0x0;
      *(uint *)(lVar49 + 0x90) = local_1b0 + (iVar17 - *(int *)(lVar49 + 0x88));
      uVar31 = local_1b0;
    }
    else {
      uVar48 = *(ushort *)(lVar47 + 0x10);
      uVar13 = *(int *)(*(long *)(lVar47 + 0x48) + 0x38) - 4;
      iVar12 = 0;
      if ((ulong)uVar13 != 0) {
        iVar12 = (int)((long)((ulong)local_1b0 - (ulong)uVar48) / (long)(ulong)uVar13);
      }
      uVar13 = ((int)((ulong)local_1b0 - (ulong)uVar48) - iVar12 * uVar13) + (uint)uVar48;
      uVar31 = (uint)uVar48;
      if ((int)uVar13 <= (int)(uint)uVar30) {
        uVar31 = uVar13;
      }
      iVar17 = uVar31 + (iVar17 - *(int *)(lVar49 + 0x88));
      *(int *)(lVar49 + 0x90) = iVar17;
      if (uVar31 < local_1b0) {
        local_1f8 = puVar70 + uVar31;
        *(int *)(lVar49 + 0x90) = iVar17 + 4;
      }
      else {
        local_1f8 = (____u8)0x0;
      }
    }
    if (uVar29 < local_1b0) {
      if (puVar45 < puVar80 + 1) {
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x123dd,&DAT_01004379);
        goto LAB_0106c9d4;
      }
      uVar13 = (*puVar80 & 0xff00ff00) >> 8 | (*puVar80 & 0xff00ff) << 8;
      uVar85 = uVar13 >> 0x10 | uVar13 << 0x10;
    }
    else {
      uVar85 = 0;
    }
    local_1f0 = 0.0;
    do {
      local_1b0 = local_1b0 - uVar31;
      uVar13 = (uint)uVar79;
      while( true ) {
        if (uVar13 != 0) {
          uVar67 = (uint)uVar79;
          uVar13 = uVar31;
          if (uVar67 <= uVar31) {
            uVar13 = uVar67;
          }
          uVar74 = (usize)(int)uVar13;
          memcpyFast(puVar70,(____const_u8)puVar83,uVar74);
          uVar31 = uVar31 - uVar13;
          uVar79 = (ulong)(uVar67 - uVar13);
          puVar70 = puVar70 + uVar74;
          puVar83 = (uint *)((long)puVar83 + uVar74);
        }
        if (uVar31 == 0) break;
        if (local_f0 != (____u8)0x0) {
          if ((*(ushort *)(local_f0 + 0x34) >> 5 & 1) == 0) {
            sqlite3PcacheRelease();
          }
          else {
            lVar47 = *(long *)(local_f0 + 0x28);
            *(int *)(lVar47 + 0x98) = *(int *)(lVar47 + 0x98) + -1;
            *(undefined8 *)(local_f0 + 0x20) = *(undefined8 *)(lVar47 + 0xa8);
            *(____u8 *)(lVar47 + 0xa8) = local_f0;
            (**(code **)(**(long **)(lVar47 + 0x48) + 0x90))
                      (*(long **)(lVar47 + 0x48),
                       *(long *)(lVar47 + 0xc0) * (ulong)(*(int *)(local_f0 + 0x30) - 1),
                       *(undefined8 *)(local_f0 + 8));
          }
        }
        local_f0 = (____u8)0x0;
        uVar13 = (**(code **)(lVar51 + 0x108))(lVar51,uVar85,&local_f0,2);
        local_160 = CONCAT44(local_160._4_4_,uVar13);
        if (uVar13 != 0) goto LAB_0106ad90;
        puVar83 = *(uint **)(local_f0 + 8) + 1;
        uVar13 = **(uint **)(local_f0 + 8);
        uVar13 = (uVar13 & 0xff00ff00) >> 8 | (uVar13 & 0xff00ff) << 8;
        uVar85 = uVar13 >> 0x10 | uVar13 << 0x10;
        uVar13 = *(int *)(*(long *)(lVar33 + 0x20) + 0x38) - 4;
        uVar79 = (ulong)uVar13;
      }
      uVar13 = (uint)local_160;
      if ((((uint)local_160 == 0) && (local_1b0 != 0)) && (local_1f8 != (____u8)0x0)) {
        local_158 = 0.0;
        uVar84 = allocateBtreePage(lVar49,&local_158,&local_164,0,0);
        auVar95._4_4_ = local_164;
        auVar95._0_4_ = local_164;
        auVar95._8_4_ = local_164;
        auVar95._12_4_ = local_164;
        local_160 = CONCAT44(local_160._4_4_,uVar84);
        auVar100._8_8_ = 0xfffffff8;
        auVar100._0_8_ = 0xfffffff0ffffffe8;
        auVar87 = NEON_ushl(auVar95,auVar100,4);
        *(uint *)local_1f8 =
             CONCAT13(auVar87[0xc],CONCAT12(auVar87[8],CONCAT11(auVar87[4],auVar87[0])));
        if ((*(char *)(lVar49 + 0x21) == '\0') || (local_1f0 == 0.0)) {
          if (local_1f0 != 0.0) goto LAB_0106acf0;
        }
        else {
          ptrmapPut(lVar49,local_164,4,*(undefined4 *)((long)local_1f0 + 4),&local_160);
LAB_0106acf0:
          lVar47 = *(long *)((long)local_1f0 + 0x70);
          if ((*(ushort *)(lVar47 + 0x34) >> 5 & 1) == 0) {
            sqlite3PcacheRelease();
          }
          else {
            lVar37 = *(long *)(lVar47 + 0x28);
            *(int *)(lVar37 + 0x98) = *(int *)(lVar37 + 0x98) + -1;
            *(undefined8 *)(lVar47 + 0x20) = *(undefined8 *)(lVar37 + 0xa8);
            *(long *)(lVar37 + 0xa8) = lVar47;
            (**(code **)(**(long **)(lVar37 + 0x48) + 0x90))
                      (*(long **)(lVar37 + 0x48),
                       *(long *)(lVar37 + 0xc0) * (ulong)(*(int *)(lVar47 + 0x30) - 1),
                       *(undefined8 *)(lVar47 + 8));
          }
        }
        local_1f0 = local_158;
        if (local_158 == 0.0) {
          uVar31 = 0;
        }
        else {
          local_1f8 = *(____u8 *)((long)local_158 + 0x50);
          puVar70 = local_1f8 + 4;
          local_1f8[0] = 0;
          local_1f8[1] = 0;
          local_1f8[2] = 0;
          local_1f8[3] = 0;
          uVar31 = *(int *)(lVar49 + 0x38) - 4;
          if (local_1b0 <= uVar31) {
            uVar31 = local_1b0;
          }
        }
        uVar13 = (uint)local_160;
      }
    } while ((local_1b0 != 0) && (uVar13 == 0));
LAB_0106ad90:
    if (local_1f0 != 0.0) {
      lVar49 = *(long *)((long)local_1f0 + 0x70);
      if ((*(ushort *)(lVar49 + 0x34) >> 5 & 1) == 0) {
        sqlite3PcacheRelease();
      }
      else {
        lVar47 = *(long *)(lVar49 + 0x28);
        *(int *)(lVar47 + 0x98) = *(int *)(lVar47 + 0x98) + -1;
        *(undefined8 *)(lVar49 + 0x20) = *(undefined8 *)(lVar47 + 0xa8);
        *(long *)(lVar47 + 0xa8) = lVar49;
        (**(code **)(**(long **)(lVar47 + 0x48) + 0x90))
                  (*(long **)(lVar47 + 0x48),
                   *(long *)(lVar47 + 0xc0) * (ulong)(*(int *)(lVar49 + 0x30) - 1),
                   *(undefined8 *)(lVar49 + 8));
      }
    }
    if (local_f0 == (____u8)0x0) goto joined_r0x01064e64;
    if ((*(ushort *)(local_f0 + 0x34) >> 5 & 1) != 0) {
      lVar49 = *(long *)(local_f0 + 0x28);
      *(int *)(lVar49 + 0x98) = *(int *)(lVar49 + 0x98) + -1;
      *(undefined8 *)(local_f0 + 0x20) = *(undefined8 *)(lVar49 + 0xa8);
      *(____u8 *)(lVar49 + 0xa8) = local_f0;
      (**(code **)(**(long **)(lVar49 + 0x48) + 0x90))
                (*(long **)(lVar49 + 0x48),
                 *(long *)(lVar49 + 0xc0) * (ulong)(*(int *)(local_f0 + 0x30) - 1),
                 *(undefined8 *)(local_f0 + 8));
      if (uVar13 == 0) break;
      goto LAB_0106cf98;
    }
    sqlite3PcacheRelease();
    goto joined_r0x01064e64;
  case 0x80:
    uVar31 = *(uint *)(pbVar82 + 8);
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    if ((pbVar82[1] == 0xfa) && (*(long *)(puVar81 + 0x138) != 0)) {
      puVar54 = *(undefined8 **)(pbVar82 + 0x10);
      uVar18 = *(undefined8 *)(*(long *)(puVar81 + 0x20) + (long)*(char *)(lVar49 + 1) * 0x20);
      if (((*(ushort *)(pbVar82 + 2) >> 1 & 1) != 0) && (*(char *)(lVar49 + 4) != '\0')) {
        lVar47 = *(long *)(lVar49 + 0x30);
        getCellInfo();
        *(undefined8 *)(lVar49 + 0x50) = *(undefined8 *)(lVar47 + 0x30);
      }
    }
    else {
      puVar54 = (undefined8 *)0x0;
      uVar18 = 0;
    }
    uVar13 = sqlite3BtreeDelete(*(undefined8 *)(lVar49 + 0x30),pbVar82[2]);
    *(undefined8 *)(lVar49 + 0x20) = 0;
    if (uVar13 == 0) {
      if ((uVar31 & 1) != 0) {
        uVar13 = 0;
        param_1[8] = param_1[8] + 1;
        if ((*(code **)(puVar81 + 0x138) == (code *)0x0) || (puVar54 == (undefined8 *)0x0))
        goto LAB_0106af68;
        if (-1 < *(char *)(puVar54 + 6)) {
          (**(code **)(puVar81 + 0x138))
                    (*(undefined8 *)(puVar81 + 0x130),9,uVar18,*puVar54,
                     *(undefined8 *)(lVar49 + 0x50));
        }
      }
      uVar13 = 0;
      goto LAB_0106af68;
    }
    goto LAB_0106cf98;
  case 0x81:
    lVar49 = param_1[8];
    pbVar82 = pbVar82 + 0x18;
    *(long *)(puVar81 + 0x78) = lVar49;
    *(long *)(puVar81 + 0x80) = *(long *)(puVar81 + 0x80) + lVar49;
    param_1[8] = 0;
    goto LAB_010638a8;
  case 0x82:
    iVar17 = *(int *)(pbVar82 + 0xc);
    uVar13 = *(uint *)(pbVar82 + 0x10);
    uVar79 = (ulong)uVar13;
    lVar47 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    lVar49 = *(long *)(lVar47 + 0x30);
    lVar47 = *(long *)(lVar47 + 0x38);
    plVar44 = *(long **)(lVar49 + 0x30);
    if (plVar44 == (long *)0x0) {
      lVar33 = (ulong)*(ushort *)(lVar47 + 6) * 0x38;
      if (*(long *)(lVar47 + 0x10) == 0) {
        plVar44 = (long *)sqlite3Malloc(lVar33 + 0x50);
      }
      else {
        plVar44 = (long *)sqlite3DbMallocRawNN(*(long *)(lVar47 + 0x10),lVar33 + 0x50);
      }
      if (plVar44 == (long *)0x0) {
        *(undefined8 *)(lVar49 + 0x30) = 0;
        goto LAB_0106cdb8;
      }
      *plVar44 = lVar47;
      plVar44[1] = (long)(plVar44 + 3);
      *(long **)(lVar49 + 0x30) = plVar44;
      *(short *)(plVar44 + 2) = (short)uVar13;
    }
    if (*(char *)(lVar49 + 0x58) == '\0') {
      puVar21 = *(undefined4 **)(lVar49 + 0x38);
      puVar24 = puVar21 + 4;
    }
    else {
      lVar49 = *(long *)(*(long *)(lVar49 + 0x18) + 0x18) +
               (long)*(int *)(*(long *)(*(long *)(lVar49 + 0x18) + 0x10) + 4) * 0x50;
      puVar24 = *(undefined4 **)(lVar49 + 0x28);
      puVar21 = (undefined4 *)(lVar49 + 0x14);
    }
    sqlite3VdbeRecordUnpack(lVar47,*puVar21,puVar24,plVar44);
    if (0 < (int)uVar13) {
      puVar36 = (ushort *)(plVar44[1] + 8);
      do {
        if ((*puVar36 & 1) != 0) {
          uVar13 = 0;
          goto LAB_0106b36c;
        }
        uVar79 = uVar79 - 1;
        puVar36 = puVar36 + 0x1c;
      } while (uVar79 != 0);
    }
    iVar17 = sqlite3VdbeRecordCompareWithSkip
                       (*(undefined4 *)(puVar64 + (long)iVar17 * 0x38 + 0xc),
                        *(undefined8 *)(puVar64 + (long)iVar17 * 0x38 + 0x10),plVar44,0);
    uVar13 = 0;
joined_r0x0106a108:
    if (iVar17 != 0) goto LAB_0106b36c;
    break;
  case 0x83:
    lVar49 = *(long *)(*(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8) + 0x30);
    if (*(char *)(lVar49 + 0x58) == '\0') {
      piVar69 = *(int **)(lVar49 + 0x38);
      src = (____const_u8)(piVar69 + 4);
    }
    else {
      lVar49 = *(long *)(*(long *)(lVar49 + 0x18) + 0x18) +
               (long)*(int *)(*(long *)(*(long *)(lVar49 + 0x18) + 0x10) + 4) * 0x50;
      src = *(____const_u8 *)(lVar49 + 0x28);
      piVar69 = (int *)(lVar49 + 0x14);
    }
    iVar17 = *piVar69;
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 8) * 0x38;
    if (*(int *)(puVar70 + 0x20) < iVar17) {
      iVar12 = sqlite3VdbeMemGrow(puVar70,iVar17,0);
      if (iVar12 != 0) {
        uVar13 = 7;
        goto LAB_0106cf98;
      }
      puVar63 = *(____u8 *)(puVar70 + 0x10);
      uVar29 = *(ushort *)(puVar70 + 8) & 0x3e40 | 0x10;
    }
    else {
      puVar63 = *(____u8 *)(puVar70 + 0x18);
      uVar29 = 0x10;
      *(____u8 *)(puVar70 + 0x10) = puVar63;
    }
    *(int *)(puVar70 + 0xc) = iVar17;
    *(ushort *)(puVar70 + 8) = uVar29;
    memcpyFast(puVar63,src,(long)iVar17);
    *(undefined4 *)(*(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 0xc) * 8) + 0x20) = 0;
LAB_010683c8:
    uVar13 = 0;
LAB_0106af68:
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x84:
    lVar49 = param_1[0xe] + (long)*(int *)(pbVar82 + 8) * 0x38;
    if ((*(ushort *)(lVar49 + 8) & 0x2400) == 0) {
      *(undefined2 *)(lVar49 + 8) = 4;
    }
    else {
      out2PrereleaseWithClear(lVar49);
    }
    lVar47 = *(long *)(*(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8) + 0x30);
    getCellInfo(lVar47);
    uVar13 = *(uint *)(lVar47 + 0x40);
    if (*(uint *)(puVar81 + 0x88) < uVar13) goto LAB_0106cd10;
    uVar18 = *(undefined8 *)(lVar47 + 0x38);
    uVar29 = *(ushort *)(lVar47 + 0x44);
    iVar17 = *(int *)(*(long *)(lVar47 + 0x88) + 0x58);
    *(undefined8 *)(lVar49 + 0x10) = uVar18;
    uVar85 = iVar17 - (int)uVar18;
    uVar31 = uVar85 & ((int)uVar85 >> 0x1f ^ 0xffffffffU);
    if ((int)(uint)uVar29 <= (int)uVar85) {
      uVar31 = (uint)uVar29;
    }
    if (uVar31 < uVar13) {
      uVar13 = sqlite3VdbeMemFromBtree(lVar47,0,uVar13,lVar49);
      if (uVar13 != 0) goto LAB_0106cf98;
    }
    else {
      *(undefined2 *)(lVar49 + 8) = 0x1010;
      *(uint *)(lVar49 + 0xc) = uVar13;
    }
    if (((*(int *)(pbVar82 + 0xc) != 0) || ((*(ushort *)(lVar49 + 8) >> 0xc & 1) == 0)) ||
       (iVar17 = sqlite3VdbeMemMakeWriteable(lVar49), iVar17 == 0)) goto LAB_0106c3e0;
    goto LAB_01063788;
  case 0x85:
    puVar54 = (undefined8 *)(param_1[0xe] + (long)*(int *)(pbVar82 + 8) * 0x38);
    if ((*(ushort *)(puVar54 + 1) & 0x2400) == 0) {
      *(undefined2 *)(puVar54 + 1) = 4;
    }
    else {
      out2PrereleaseWithClear(puVar54);
    }
    pcVar25 = *(char **)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    if (pcVar25[2] == '\0') {
      if (pcVar25[3] == '\0') {
        pcVar20 = *(char **)(pcVar25 + 0x30);
        if (*pcVar25 == '\x02') {
          plVar44 = *(long **)pcVar20;
          pcVar25 = (char *)&local_f0;
          uVar13 = (**(code **)(*plVar44 + 0x60))(pcVar20,&local_f0);
          sqlite3VtabImportErrmsg(param_1,plVar44);
          if (uVar13 != 0) goto LAB_0106cf98;
          uVar13 = 0;
        }
        else {
          if (*pcVar20 != '\0') {
            uVar13 = handleMovedCursor(pcVar25);
            if (uVar13 != 0) goto LAB_0106cf98;
            if (pcVar25[2] != '\0') {
              uVar13 = 0;
              goto LAB_01068abc;
            }
            pcVar20 = *(char **)(pcVar25 + 0x30);
          }
          getCellInfo();
          uVar13 = 0;
          pcVar25 = pcVar20 + 0x30;
        }
      }
      else {
        pcVar25 = pcVar25 + 0x50;
      }
      pbVar82 = pbVar82 + 0x18;
      *puVar54 = *(undefined8 *)pcVar25;
    }
    else {
LAB_01068abc:
      *(undefined2 *)(puVar54 + 1) = 1;
LAB_010691d4:
      pbVar82 = pbVar82 + 0x18;
    }
    goto LAB_010638a8;
  case 0x86:
    pcVar25 = *(char **)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    pcVar25[2] = '\x01';
    pcVar25[0x20] = '\0';
    pcVar25[0x21] = '\0';
    pcVar25[0x22] = '\0';
    pcVar25[0x23] = '\0';
    if (*pcVar25 == '\0') {
      sqlite3BtreeClearCursor(*(undefined8 *)(pcVar25 + 0x30));
      pbVar82 = pbVar82 + 0x18;
      goto LAB_010638a8;
    }
    break;
  case 0x88:
    iVar17 = *(int *)(pbVar82 + 8);
    uVar29 = *(ushort *)(pbVar82 + 2);
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    if ((uVar29 & 1) != 0) {
      param_1[8] = param_1[8] + 1;
    }
    puVar70 = puVar64 + (long)iVar17 * 0x38;
    if ((*(ushort *)(puVar70 + 8) >> 0xe & 1) != 0) {
      uVar13 = sqlite3VdbeMemExpandBlob(puVar70);
      if (uVar13 != 0) goto LAB_0106cf98;
      uVar29 = *(ushort *)(pbVar82 + 2);
    }
    uStack_e8 = (____u8)(long)*(int *)(puVar70 + 0xc);
    uStack_d8 = puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38;
    local_f0 = *(____u8 *)(puVar70 + 0x10);
    local_d0 = CONCAT62(local_d0._2_6_,(short)*(undefined4 *)(pbVar82 + 0x10));
    if ((uVar29 >> 4 & 1) == 0) {
      uVar84 = 0;
    }
    else {
      uVar84 = *(undefined4 *)(lVar49 + 0x24);
    }
    uVar13 = sqlite3BtreeInsert(*(undefined8 *)(lVar49 + 0x30),&local_f0,uVar29 & 0x8a,uVar84);
    *(undefined4 *)(lVar49 + 0x20) = 0;
    if (uVar13 != 0) goto LAB_0106cf98;
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x89:
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 8) * 0x38;
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    if (((*(ushort *)(puVar70 + 8) >> 0xe & 1) != 0) &&
       (uVar13 = sqlite3VdbeMemExpandBlob(puVar70), uVar13 != 0)) goto LAB_0106cf98;
    lVar47 = *(long *)(puVar70 + 0x10);
    piVar69 = *(int **)(lVar49 + 0x30);
    bVar27 = *(byte *)(lVar47 + 1);
    uVar13 = (uint)bVar27;
    if ((char)bVar27 < '\0') {
      bVar27 = *(byte *)(lVar47 + 2);
      if ((char)bVar27 < '\0') {
        if (*(char *)(lVar47 + 3) < 0) {
          sqlite3GetVarint((byte *)(lVar47 + 1),&local_f0);
          uVar13 = (uint)local_f0;
          if ((ulong)local_f0 >> 0x20 != 0) {
            uVar13 = 0xffffffff;
          }
        }
        else {
          uVar13 = (uVar13 & 0x7f) << 0xe | (bVar27 & 0x7f) << 7 | (int)*(char *)(lVar47 + 3);
        }
      }
      else {
        uVar13 = (uVar13 & 0x7f) << 7 | (uint)bVar27;
      }
    }
    if (uVar13 == 7 || 8 < uVar13 - 1) {
      if (((int)uVar13 < 0xb) || ((uVar13 & 1) == 0)) {
        *(undefined1 *)(piVar69 + 0x17) = 0;
      }
      else {
        *(byte *)(piVar69 + 0x17) = *(byte *)(piVar69 + 0x17) & 2;
      }
    }
    else {
      *(byte *)(piVar69 + 0x17) = *(byte *)(piVar69 + 0x17) & 1;
    }
    iVar12 = *(int *)(puVar70 + 0xc);
    uVar79 = (ulong)iVar12;
    iVar17 = iVar12;
    do {
      uVar79 = uVar79 >> 7;
      iVar17 = iVar17 + 1;
    } while (uVar79 != 0);
    iVar15 = piVar69[1];
    iVar14 = iVar12 + 0x10;
    if (iVar15 == 0) {
LAB_0106ba48:
      uVar13 = 0;
    }
    else {
      if (*(long *)(piVar69 + 0x10) == 0) {
        if ((piVar69[0x12] <= iVar15) && ((piVar69[0x12] <= *piVar69 || (DAT_0111a790 == 0))))
        goto LAB_0106ba48;
      }
      else {
        uVar13 = 0;
        if ((piVar69[0x14] == 0) || (piVar69[0x14] + iVar14 <= iVar15)) goto LAB_0106ba4c;
      }
      uVar13 = vdbeSorterFlushPMA(piVar69);
      piVar69[0x12] = 0;
      piVar69[0x14] = 0;
    }
LAB_0106ba4c:
    piVar69[0x12] = piVar69[0x12] + iVar17;
    if (piVar69[2] < iVar17) {
      piVar69[2] = iVar17;
    }
    lVar49 = *(long *)(piVar69 + 0x10);
    if (lVar49 == 0) {
      puVar21 = (undefined4 *)sqlite3Malloc((long)iVar14);
      if (puVar21 == (undefined4 *)0x0) {
LAB_0106cb48:
        uVar13 = 7;
        goto LAB_0106cf98;
      }
      *(undefined8 *)(puVar21 + 2) = *(undefined8 *)(piVar69 + 0xe);
    }
    else {
      iVar17 = piVar69[0x14];
      lVar47 = *(long *)(piVar69 + 0xe);
      lVar33 = (long)piVar69[0x15];
      if (piVar69[0x15] < iVar17 + iVar14) {
        lVar51 = (long)(iVar17 + iVar14);
        do {
          lVar33 = lVar33 * 2;
        } while (lVar33 < lVar51);
        uVar31 = (int)lVar47 - (int)lVar49;
        if (lVar47 == 0) {
          uVar31 = 0xffffffff;
        }
        if (piVar69[1] <= lVar33) {
          lVar33 = (long)piVar69[1];
        }
        if (lVar33 <= lVar51) {
          lVar33 = lVar51;
        }
        lVar49 = sqlite3Realloc(lVar49,lVar33);
        if (lVar49 == 0) goto LAB_0106cb48;
        if ((int)uVar31 < 0) {
          lVar47 = *(long *)(piVar69 + 0xe);
        }
        else {
          lVar47 = lVar49 + (ulong)uVar31;
          *(long *)(piVar69 + 0xe) = lVar47;
        }
        iVar17 = piVar69[0x14];
        *(long *)(piVar69 + 0x10) = lVar49;
        piVar69[0x15] = (int)lVar33;
      }
      puVar21 = (undefined4 *)(lVar49 + iVar17);
      piVar69[0x14] = iVar17 + (iVar12 + 0x17U & 0xfffffff8);
      if (lVar47 != 0) {
        puVar21[2] = (int)lVar47 - (int)lVar49;
      }
    }
    memcpyFast((____u8)(puVar21 + 4),*(____const_u8 *)(puVar70 + 0x10),(long)*(int *)(puVar70 + 0xc)
              );
    *puVar21 = *(undefined4 *)(puVar70 + 0xc);
    *(undefined4 **)(piVar69 + 0xe) = puVar21;
    if (uVar13 != 0) goto LAB_0106cf98;
LAB_0106bb68:
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x8a:
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    local_e0 = (____u8)(CONCAT62(local_e0._2_6_,(short)*(undefined4 *)(pbVar82 + 0xc)) &
                       0xffffffffff00ffff);
    uStack_e8 = puVar64 + (long)*(int *)(pbVar82 + 8) * 0x38;
    uVar18 = *(undefined8 *)(lVar49 + 0x30);
    local_f0 = *(____u8 *)(lVar49 + 0x38);
    uVar13 = sqlite3BtreeIndexMoveto(uVar18,&local_f0,&local_158);
    if (uVar13 != 0) goto LAB_0106cf98;
    if (local_158._0_4_ == 0) {
      uVar13 = sqlite3BtreeDelete(uVar18,4);
      if (uVar13 != 0) goto LAB_0106cf98;
    }
    else if ((*(short *)(pbVar82 + 2) != 0) && ((*(ulong *)(puVar81 + 0x30) & 0x10000001) != 1)) {
      pcVar25 = "index corruption";
      uVar84 = 0x16a76;
      uVar18 = 0x30b;
      uVar13 = 0x30b;
      goto LAB_0106c52c;
    }
    *(undefined8 *)(lVar49 + 0x20) = 0;
    uVar13 = 0;
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x8b:
  case 0x8c:
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    if ((**(char **)(lVar49 + 0x30) != '\0') && (uVar13 = handleMovedCursor(lVar49), uVar13 != 0))
    goto LAB_0106cf98;
    if (*(char *)(lVar49 + 2) == '\0') {
      local_f0 = (____u8)0x0;
      uVar13 = sqlite3VdbeIdxRowid(puVar81,*(undefined8 *)(lVar49 + 0x30),&local_f0);
      if (uVar13 != 0) goto LAB_0106cf98;
      if (*pbVar82 == 0x8b) {
        lVar47 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 0xc) * 8);
        *(undefined2 *)(lVar47 + 2) = 0x100;
        *(____u8 *)(lVar47 + 0x50) = local_f0;
        uVar18 = *(undefined8 *)(pbVar82 + 0x10);
        *(long *)(lVar47 + 0x28) = lVar49;
        uVar13 = 0;
        pbVar82 = pbVar82 + 0x18;
        *(undefined8 *)(lVar47 + 0x18) = uVar18;
      }
      else {
        puVar54 = (undefined8 *)(param_1[0xe] + (long)*(int *)(pbVar82 + 8) * 0x38);
        if ((*(ushort *)(puVar54 + 1) & 0x2400) == 0) {
          *(undefined2 *)(puVar54 + 1) = 4;
        }
        else {
          puVar54 = (undefined8 *)out2PrereleaseWithClear();
        }
        uVar13 = 0;
        pbVar82 = pbVar82 + 0x18;
        *puVar54 = local_f0;
      }
    }
    else {
      iVar17 = *(int *)(pbVar82 + 8);
      if ((*(ushort *)(puVar64 + (long)iVar17 * 0x38 + 8) & 0x2400) == 0) {
        uVar13 = 0;
        pbVar82 = pbVar82 + 0x18;
        (puVar64 + (long)iVar17 * 0x38 + 8)[0] = 1;
        (puVar64 + (long)iVar17 * 0x38 + 8)[1] = 0;
      }
      else {
        vdbeMemClearExternAndSetNull();
        uVar13 = 0;
        pbVar82 = pbVar82 + 0x18;
      }
    }
    goto LAB_010638a8;
  case 0x8d:
    if (*(char *)(*(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8) + 3) != '\0') {
      uVar13 = sqlite3VdbeFinishMoveto();
      goto joined_r0x01064e64;
    }
    break;
  case 0x8e:
    plVar44 = (long *)(param_1[0xe] + (long)*(int *)(pbVar82 + 8) * 0x38);
    if ((*(ushort *)(plVar44 + 1) & 0x2400) == 0) {
      *(undefined2 *)(plVar44 + 1) = 4;
    }
    else {
      out2PrereleaseWithClear(plVar44);
    }
    *(undefined2 *)(plVar44 + 1) = 1;
    if (*(int *)(puVar81 + 0xe0) + 1 < *(int *)(puVar81 + 0xd4)) {
      uVar13 = 6;
      *(undefined1 *)((long)param_1 + 0xca) = 2;
      goto LAB_0106cf98;
    }
    iVar17 = *(int *)(pbVar82 + 0xc);
    uVar31 = *(uint *)(pbVar82 + 4);
    plVar71 = *(long **)(*(long *)(puVar81 + 0x20) + (long)iVar17 * 0x20 + 8);
    plVar34 = (long *)plVar71[1];
    plVar34[1] = *plVar71;
    if (*(uint *)(plVar34 + 8) < uVar31) {
      uVar13 = 0xb;
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x125fa,&DAT_01004379);
    }
    else {
      uVar13 = sqlite3BtreeClearTable(plVar71,uVar31,0);
      if ((uVar13 == 0) &&
         (uVar13 = (**(code **)(*plVar34 + 0x108))(*plVar34,uVar31,&local_f0,0), uVar13 == 0)) {
        lVar49 = *(long *)(local_f0 + 0x10);
        if (uVar31 != *(uint *)(lVar49 + 4)) {
          uVar18 = *(undefined8 *)(local_f0 + 8);
          *(____u8 *)(lVar49 + 0x70) = local_f0;
          *(uint *)(lVar49 + 4) = uVar31;
          uVar62 = 100;
          if (uVar31 != 1) {
            uVar62 = 0;
          }
          *(long **)(lVar49 + 0x48) = plVar34;
          *(undefined8 *)(lVar49 + 0x50) = uVar18;
          *(undefined1 *)(lVar49 + 9) = uVar62;
        }
        if (*(char *)((long)plVar34 + 0x21) == '\0') {
          uVar13 = freePage2(*(undefined8 *)(lVar49 + 0x48),lVar49,*(undefined4 *)(lVar49 + 4));
          lVar49 = *(long *)(lVar49 + 0x70);
          if ((*(ushort *)(lVar49 + 0x34) >> 5 & 1) == 0) {
            sqlite3PcacheRelease(lVar49);
          }
          else {
            lVar47 = *(long *)(lVar49 + 0x28);
            *(int *)(lVar47 + 0x98) = *(int *)(lVar47 + 0x98) + -1;
            *(undefined8 *)(lVar49 + 0x20) = *(undefined8 *)(lVar47 + 0xa8);
            *(long *)(lVar47 + 0xa8) = lVar49;
            (**(code **)(**(long **)(lVar47 + 0x48) + 0x90))
                      (*(long **)(lVar47 + 0x48),
                       *(long *)(lVar47 + 0xc0) * (ulong)(*(int *)(lVar49 + 0x30) - 1),
                       *(undefined8 *)(lVar49 + 8));
          }
          uVar67 = 0;
LAB_0106a39c:
          *(undefined2 *)(plVar44 + 1) = 4;
          *plVar44 = (long)(int)uVar67;
          if (uVar13 != 0) goto LAB_0106cf98;
          if (uVar67 != 0) {
            sqlite3RootPageMoved(puVar81,iVar17,uVar67,*(undefined4 *)(pbVar82 + 4));
            local_174 = iVar17 + 1;
          }
          uVar13 = 0;
          pbVar82 = pbVar82 + 0x18;
          goto LAB_010638a8;
        }
        lVar47 = plVar71[1];
        *(long *)(lVar47 + 8) = *plVar71;
        lVar47 = *(long *)(*(long *)(lVar47 + 0x18) + 0x50);
        bVar27 = *(byte *)(lVar47 + 0x35);
        uVar85 = (uint)*(byte *)(lVar47 + 0x34) * 0x1000000;
        bVar26 = *(byte *)(lVar47 + 0x36);
        bVar7 = *(byte *)(lVar47 + 0x37);
        uVar67 = uVar85 | (uint)bVar27 << 0x10 | (uint)bVar26 << 8 | (uint)bVar7;
        if (uVar31 == uVar67) {
          uVar13 = freePage2(*(undefined8 *)(lVar49 + 0x48),lVar49,*(undefined4 *)(lVar49 + 4));
          lVar49 = *(long *)(lVar49 + 0x70);
          if ((*(ushort *)(lVar49 + 0x34) >> 5 & 1) == 0) {
            sqlite3PcacheRelease(lVar49);
          }
          else {
            lVar47 = *(long *)(lVar49 + 0x28);
            *(int *)(lVar47 + 0x98) = *(int *)(lVar47 + 0x98) + -1;
            *(undefined8 *)(lVar49 + 0x20) = *(undefined8 *)(lVar47 + 0xa8);
            *(long *)(lVar47 + 0xa8) = lVar49;
            (**(code **)(**(long **)(lVar47 + 0x48) + 0x90))
                      (*(long **)(lVar47 + 0x48),
                       *(long *)(lVar47 + 0xc0) * (ulong)(*(int *)(lVar49 + 0x30) - 1),
                       *(undefined8 *)(lVar49 + 8));
          }
          uVar67 = 0;
joined_r0x0106a2d4:
          if (uVar13 == 0) {
            uVar13 = 0;
            if (*(uint *)((long)plVar34 + 0x34) != 0) {
              uVar13 = sqlite3PendingByte / *(uint *)((long)plVar34 + 0x34);
            }
            uVar31 = uVar85 + (uint)bVar27 * 0x10000 + (uint)CONCAT11(bVar26,bVar7);
            do {
              while( true ) {
                do {
                  uVar85 = uVar31;
                  uVar31 = uVar85 - 1;
                } while ((-2 - uVar13) + uVar31 == -1);
                if (uVar31 < 2) break;
                uVar38 = *(uint *)(plVar34 + 7) / 5 + 1;
                uVar53 = 0;
                if (uVar38 != 0) {
                  uVar53 = (uVar85 - 3) / uVar38;
                }
                iVar12 = 2;
                if (uVar53 * uVar38 + 1 == uVar13) {
                  iVar12 = 3;
                }
                if (uVar31 != iVar12 + uVar53 * uVar38) goto LAB_0106a380;
              }
            } while (uVar31 == 0);
LAB_0106a380:
            uVar13 = sqlite3BtreeUpdateMeta(plVar71,4);
            goto LAB_0106a39c;
          }
        }
        else {
          lVar49 = *(long *)(lVar49 + 0x70);
          if ((*(ushort *)(lVar49 + 0x34) >> 5 & 1) == 0) {
            sqlite3PcacheRelease();
          }
          else {
            lVar47 = *(long *)(lVar49 + 0x28);
            *(int *)(lVar47 + 0x98) = *(int *)(lVar47 + 0x98) + -1;
            *(undefined8 *)(lVar49 + 0x20) = *(undefined8 *)(lVar47 + 0xa8);
            *(long *)(lVar47 + 0xa8) = lVar49;
            (**(code **)(**(long **)(lVar47 + 0x48) + 0x90))
                      (*(long **)(lVar47 + 0x48),
                       *(long *)(lVar47 + 0xc0) * (ulong)(*(int *)(lVar49 + 0x30) - 1),
                       *(undefined8 *)(lVar49 + 8));
          }
          uVar13 = (**(code **)(*plVar34 + 0x108))(*plVar34,uVar67,&local_f0,0);
          if (uVar13 == 0) {
            lVar49 = *(long *)(local_f0 + 0x10);
            if (uVar67 != *(uint *)(lVar49 + 4)) {
              uVar18 = *(undefined8 *)(local_f0 + 8);
              *(____u8 *)(lVar49 + 0x70) = local_f0;
              *(uint *)(lVar49 + 4) = uVar67;
              uVar62 = 100;
              if (uVar67 != 1) {
                uVar62 = 0;
              }
              *(long **)(lVar49 + 0x48) = plVar34;
              *(undefined8 *)(lVar49 + 0x50) = uVar18;
              *(undefined1 *)(lVar49 + 9) = uVar62;
            }
            uVar13 = relocatePage(plVar34,lVar49,1,0,uVar31,0);
            releasePage(lVar49);
            if (uVar13 == 0) {
              local_158 = 0.0;
              uVar13 = btreeGetPage(plVar34,uVar67,&local_158,0);
              dVar42 = local_158;
              if (uVar13 == 0) {
                uVar13 = freePage2(*(undefined8 *)((long)local_158 + 0x48),local_158,
                                   *(undefined4 *)((long)local_158 + 4));
                releasePage(dVar42);
                goto joined_r0x0106a2d4;
              }
              releasePage(local_158);
            }
          }
        }
      }
    }
    *plVar44 = 0;
    *(undefined2 *)(plVar44 + 1) = 4;
    goto LAB_0106cf98;
  case 0x8f:
    local_f0 = (____u8)0x0;
    uVar13 = sqlite3BtreeClearTable
                       (*(undefined8 *)
                         (*(long *)(puVar81 + 0x20) + (long)*(int *)(pbVar82 + 8) * 0x20 + 8),
                        *(undefined4 *)(pbVar82 + 4),&local_f0);
    uVar31 = *(uint *)(pbVar82 + 0xc);
    if ((uVar31 != 0) && (param_1[8] = (long)(local_f0 + param_1[8]), 0 < (int)uVar31)) {
      *(____u8 *)(puVar64 + (ulong)uVar31 * 0x38) =
           local_f0 + *(long *)(puVar64 + (ulong)uVar31 * 0x38);
    }
    goto joined_r0x01064e64;
  case 0x90:
    pcVar25 = *(char **)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    lVar49 = *(long *)(pcVar25 + 0x30);
    if (*pcVar25 != '\x01') {
      uVar13 = sqlite3BtreeClearTable(*(undefined8 *)(lVar49 + 8),*(undefined4 *)(lVar49 + 0x50),0);
      goto joined_r0x01064e64;
    }
    sqlite3VdbeSorterReset(puVar81);
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x91:
    puVar19 = (ulong *)(param_1[0xe] + (long)*(int *)(pbVar82 + 8) * 0x38);
    if ((puVar19[1] & 0x2400) == 0) {
      *(undefined2 *)(puVar19 + 1) = 4;
    }
    else {
      out2PrereleaseWithClear(puVar19);
    }
    local_f0 = (____u8)((ulong)local_f0 & 0xffffffff00000000);
    uVar13 = sqlite3BtreeCreateTable
                       (*(undefined8 *)
                         (*(long *)(puVar81 + 0x20) + (long)*(int *)(pbVar82 + 4) * 0x20 + 8),
                        &local_f0,*(undefined4 *)(pbVar82 + 0xc));
    if (uVar13 == 0) {
      *puVar19 = (ulong)local_f0 & 0xffffffff;
      goto LAB_0106c3e0;
    }
    goto LAB_0106cf98;
  case 0x92:
    puVar81[0x6c] = puVar81[0x6c] + 1;
    uVar13 = sqlite3_exec(puVar81,*(undefined8 *)(pbVar82 + 0x10),0,0,0);
    puVar81[0x6c] = puVar81[0x6c] - 1;
    goto joined_r0x01064e64;
  case 0x93:
    iVar17 = *(int *)(pbVar82 + 4);
    if (*(long *)(pbVar82 + 0x10) == 0) {
      sqlite3SchemaClear(*(undefined8 *)(*(long *)(puVar81 + 0x20) + (long)iVar17 * 0x20 + 0x18));
      *(uint *)(puVar81 + 0x2c) = *(uint *)(puVar81 + 0x2c) & 0xffffffef;
      uVar13 = sqlite3InitOne(puVar81,iVar17,param_1 + 0x16,*(undefined2 *)(pbVar82 + 2));
      *(uint *)(puVar81 + 0x2c) = *(uint *)(puVar81 + 0x2c) | 1;
      *(ushort *)((long)param_1 + 0xce) = *(ushort *)((long)param_1 + 0xce) & 0xfffc;
    }
    else {
      local_e0 = (____u8)CONCAT44(local_e0._4_4_,iVar17);
      puVar54 = (undefined8 *)(*(long *)(puVar81 + 0x20) + (long)iVar17 * 0x20);
      uStack_d8 = (____u8)((ulong)uStack_d8 & 0xffffffff00000000);
      local_d0 = CONCAT44(local_d0._4_4_,*(undefined4 *)(*(long *)(puVar54[1] + 8) + 0x40));
      local_f0 = puVar81;
      uStack_e8 = puVar2;
      lVar49 = sqlite3MPrintf(puVar81,"SELECT*FROM\"%w\".%s WHERE %s ORDER BY rowid",*puVar54,
                              "sqlite_master",*(undefined8 *)(pbVar82 + 0x10));
      if (lVar49 == 0) {
        sqlite3ResetAllSchemasOfConnection(puVar81);
        goto LAB_01063788;
      }
      puVar81[0xc5] = 1;
      local_e0 = (____u8)((ulong)local_e0 & 0xffffffff);
      uStack_d8 = (____u8)((ulong)uStack_d8 & 0xffffffff);
      uVar31 = sqlite3_exec(puVar81,lVar49,sqlite3InitCallback,&local_f0,0);
      uVar13 = local_e0._4_4_;
      if (uVar31 != 0) {
        uVar13 = uVar31;
      }
      if (uVar13 == 0 && uStack_d8._4_4_ == 0) {
        uVar13 = 0xb;
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x16c3e,&DAT_01004379);
      }
      sqlite3DbFreeNN(puVar81,lVar49);
      puVar81[0xc5] = 0;
    }
    if (uVar13 != 0) {
      sqlite3ResetAllSchemasOfConnection(puVar81);
      if (uVar13 != 7) goto LAB_0106cf98;
      goto LAB_01063788;
    }
    break;
  case 0x94:
    uVar13 = sqlite3AnalysisLoad(puVar81,*(undefined4 *)(pbVar82 + 4));
    goto joined_r0x01064e64;
  case 0x95:
    lVar49 = sqlite3HashInsert(*(long *)(*(long *)(puVar81 + 0x20) +
                                         (long)*(int *)(pbVar82 + 4) * 0x20 + 0x18) + 8,
                               *(undefined8 *)(pbVar82 + 0x10),0);
    if ((lVar49 != 0) &&
       ((*(long *)(puVar81 + 0x2f8) != 0 ||
        (iVar17 = *(int *)(lVar49 + 0x2c) + -1, *(int *)(lVar49 + 0x2c) = iVar17, iVar17 == 0)))) {
      deleteTable(puVar81);
    }
    goto LAB_010694b4;
  case 0x96:
    lVar49 = sqlite3HashInsert(*(long *)(*(long *)(puVar81 + 0x20) +
                                         (long)*(int *)(pbVar82 + 4) * 0x20 + 0x18) + 0x20,
                               *(undefined8 *)(pbVar82 + 0x10),0);
    if (lVar49 != 0) {
      lVar47 = *(long *)(*(long *)(lVar49 + 0x18) + 0x10);
      if (lVar47 == lVar49) {
        *(undefined8 *)(*(long *)(lVar49 + 0x18) + 0x10) = *(undefined8 *)(lVar49 + 0x28);
      }
      else {
        do {
          lVar33 = lVar47;
          if (lVar33 == 0) goto LAB_010694ac;
          lVar47 = *(long *)(lVar33 + 0x28);
        } while (*(long *)(lVar33 + 0x28) != lVar49);
        *(undefined8 *)(lVar33 + 0x28) = *(undefined8 *)(lVar49 + 0x28);
      }
LAB_010694ac:
      sqlite3FreeIndex(puVar81);
    }
LAB_010694b4:
    pbVar82 = pbVar82 + 0x18;
    *(uint *)(puVar81 + 0x2c) = *(uint *)(puVar81 + 0x2c) | 1;
    goto LAB_010638a8;
  case 0x97:
    lVar49 = sqlite3HashInsert(*(long *)(*(long *)(puVar81 + 0x20) +
                                         (long)*(int *)(pbVar82 + 4) * 0x20 + 0x18) + 0x38,
                               *(undefined8 *)(pbVar82 + 0x10),0);
    if (lVar49 != 0) {
      lVar47 = *(long *)(lVar49 + 0x30);
      if (*(long *)(lVar49 + 0x28) == lVar47) {
        pbVar35 = *(byte **)(lVar49 + 8);
        puVar80 = (uint *)(lVar47 + 8);
        if (*(long *)(lVar47 + 0x18) == 0) {
          puVar83 = (uint *)(lVar47 + 0xc);
        }
        else {
          bVar27 = *pbVar35;
          if (bVar27 == 0) {
            uVar31 = 0;
          }
          else {
            uVar31 = 0;
            pbVar58 = pbVar35;
            do {
              pbVar58 = pbVar58 + 1;
              uVar31 = (uVar31 + (byte)sqlite3UpperToLower[bVar27]) * -0x61c8864f;
              bVar27 = *pbVar58;
            } while (bVar27 != 0);
          }
          uVar85 = *puVar80;
          uVar67 = 0;
          if (uVar85 != 0) {
            uVar67 = uVar31 / uVar85;
          }
          puVar80 = (uint *)(*(long *)(lVar47 + 0x18) + (ulong)(uVar31 - uVar67 * uVar85) * 0x10);
          puVar83 = puVar80;
        }
        uVar31 = *puVar83;
        if (uVar31 != 0) {
          puVar50 = (undefined1 *)(puVar80 + 2);
LAB_0106b874:
          puVar50 = *(undefined1 **)puVar50;
          uVar31 = uVar31 - 1;
          pbVar58 = *(byte **)((long)puVar50 + 0x18);
          pbVar59 = pbVar35;
          do {
            bVar27 = *pbVar58;
            if (bVar27 == *pbVar59) {
              if (bVar27 == 0) goto LAB_0106b8c4;
            }
            else if (sqlite3UpperToLower[bVar27] != sqlite3UpperToLower[*pbVar59])
            goto LAB_0106b8b8;
            pbVar58 = pbVar58 + 1;
            pbVar59 = pbVar59 + 1;
          } while( true );
        }
LAB_0106b8bc:
        puVar50 = findElementWithHash_nullElement;
LAB_0106b8c4:
        if (*(long *)((long)puVar50 + 0x10) != 0) {
          plVar44 = (long *)(*(long *)((long)puVar50 + 0x10) + 0x58);
          lVar47 = *plVar44;
          if (lVar47 != 0) {
            if (lVar47 != lVar49) {
              do {
                lVar33 = lVar47;
                lVar47 = *(long *)(lVar33 + 0x40);
                if (lVar47 == 0) goto LAB_01066248;
              } while (lVar47 != lVar49);
              plVar44 = (long *)(lVar33 + 0x40);
            }
            *plVar44 = *(long *)(lVar47 + 0x40);
          }
        }
      }
LAB_01066248:
      sqlite3DeleteTrigger(puVar81);
      goto LAB_010694b4;
    }
    break;
  case 0x98:
    puVar54 = (undefined8 *)(param_1[0xe] + (long)*(int *)(pbVar82 + 8) * 0x38);
    if ((*(ushort *)(puVar54 + 1) & 0x2400) == 0) {
      *(undefined2 *)(puVar54 + 1) = 4;
    }
    else {
      puVar54 = (undefined8 *)out2PrereleaseWithClear();
    }
    *(undefined2 *)(puVar54 + 1) = 8;
    pbVar35 = pbVar82 + 0x10;
    pbVar82 = pbVar82 + 0x18;
    *puVar54 = **(undefined8 **)pbVar35;
    goto LAB_010638a8;
  case 0x99:
    lVar49 = *(long *)(pbVar82 + 0x10);
    iVar17 = *(int *)(lVar49 + 4);
    if (iVar17 == 0) {
      bVar10 = *(int *)(lVar49 + 8) != 1;
    }
    else {
      bVar10 = false;
    }
    iVar14 = *(int *)(pbVar82 + 4);
    uVar31 = *(uint *)(pbVar82 + 8);
    uVar79 = (ulong)uVar31;
    puVar54 = *(undefined8 **)
               (*(long *)(puVar81 + 0x20) + (ulong)*(ushort *)(pbVar82 + 2) * 0x20 + 8);
    puVar70 = (____u8)puVar54[1];
    puVar63 = puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38;
    iVar12 = *(int *)puVar63;
    uVar18 = *(undefined8 *)(*(long *)(puVar70 + 8) + 0x30);
    *(undefined8 *)(puVar70 + 8) = *puVar54;
    local_90 = puVar81;
    local_f0 = puVar70;
    uVar85 = *(uint *)(puVar70 + 0x40);
    local_98 = (undefined8 *)0x0;
    uStack_d8 = (____u8)CONCAT44(iVar12 + 1,uVar85);
    uStack_e8 = *(____u8 *)puVar70;
    local_e0 = (____u8)0x0;
    local_c8 = (____u8)0x0;
    uStack_c0 = 0;
    local_d0 = 0;
    local_b8 = 0;
    local_b0 = &local_158;
    local_a8 = 0x3b9aca0000000064;
    local_a0 = 0;
    local_9c = 0x100;
    if (uVar85 == 0) {
LAB_0106bf08:
      puVar54 = local_98;
      if (local_98 != (undefined8 *)0x0) {
        if ((local_98 < (ulong)pcache1_g._104_8_) || ((ulong)pcache1_g._112_8_ <= local_98)) {
          iVar17 = (*DAT_01118580)(local_98);
          DAT_0111a508 = DAT_0111a508 - iVar17;
          if (sqlite3Config != 0) {
            iVar17 = (*DAT_01118580)(puVar54);
            sqlite3Stat = sqlite3Stat - iVar17;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(puVar54);
        }
        else {
          DAT_0111a500 = DAT_0111a500 + -1;
          *local_98 = pcache1_g._128_8_;
          pcache1_g._128_8_ = local_98;
          pcache1_g._136_4_ = pcache1_g._136_4_ + 1;
          pcache1_g._140_4_ = ZEXT14((int)pcache1_g._136_4_ < (int)pcache1_g._100_4_);
        }
      }
    }
    else {
      puVar68 = (____u8)sqlite3Malloc((ulong)(uVar85 >> 3) + 1);
      if (puVar68 == (____u8)0x0) {
        local_e0 = (____u8)0x0;
        local_d0 = CONCAT44(1,(int)local_d0);
        goto LAB_0106bf08;
      }
      fastMemset(puVar68,0,(ulong)(uVar85 >> 3) + 1);
      local_e0 = puVar68;
      local_98 = (undefined8 *)pcache1Alloc(*(int *)(puVar70 + 0x34));
      if (local_98 != (undefined8 *)0x0) {
        uVar85 = 0;
        if (*(uint *)(puVar70 + 0x34) != 0) {
          uVar85 = sqlite3PendingByte / *(uint *)(puVar70 + 0x34);
        }
        uVar85 = uVar85 + 1;
        if (uVar85 <= (uint)uStack_d8) {
          local_e0[uVar85 >> 3] = local_e0[uVar85 >> 3] | (byte)(1 << (ulong)(uVar85 & 7));
        }
        if (!bVar10) {
          local_c8 = (____u8)0x1005ff8;
          uVar85 = *(uint *)(*(long *)(*(long *)(puVar70 + 0x18) + 0x50) + 0x20);
          uVar67 = *(uint *)(*(long *)(*(long *)(puVar70 + 0x18) + 0x50) + 0x24);
          uVar85 = (uVar85 & 0xff00ff00) >> 8 | (uVar85 & 0xff00ff) << 8;
          uVar67 = (uVar67 & 0xff00ff00) >> 8 | (uVar67 & 0xff00ff) << 8;
          checkList(&local_f0,1,uVar85 >> 0x10 | uVar85 << 0x10,uVar67 >> 0x10 | uVar67 << 0x10);
          local_c8 = (____u8)0x0;
        }
        if (iVar17 != 0) {
          if (puVar70[0x21] == 0) {
            uVar84 = *(undefined4 *)(*(long *)(*(long *)(puVar70 + 0x18) + 0x50) + 0x40);
            uVar8 = CONCAT12((char)((uint)uVar84 >> 8),(ushort)(byte)uVar84) |
                    (uint3)(CONCAT16((char)((uint)uVar84 >> 0x18),
                                     (uint6)(byte)((uint)uVar84 >> 0x10) << 0x20) >> 0x20);
            if ((uVar8 & 0xff) != 0 || uVar8 >> 0x10 != 0) {
              checkAppendMsg(&local_f0,"incremental_vacuum enabled with a max rootpage of zero");
            }
          }
          else {
            if ((int)uVar31 < 1) {
              uVar85 = 0;
            }
            else {
              if (uVar31 < 8) {
                uVar43 = 0;
                uVar85 = 0;
              }
              else {
                auVar87 = ZEXT816(0);
                auVar98 = ZEXT816(0);
                uVar43 = uVar79 & 0x7ffffff8;
                pauVar41 = (undefined1 (*) [16])(lVar49 + 0x14);
                uVar23 = uVar79 & 0x7ffffff8;
                do {
                  pauVar1 = pauVar41 + -1;
                  auVar92 = *pauVar41;
                  uVar23 = uVar23 - 8;
                  pauVar41 = pauVar41 + 2;
                  auVar87 = NEON_umax(auVar87,*pauVar1,4);
                  auVar98 = NEON_umax(auVar98,auVar92,4);
                } while (uVar23 != 0);
                auVar87 = NEON_umax(auVar87,auVar98,4);
                uVar85 = NEON_umaxv(auVar87,4);
                if (uVar43 == uVar79) goto LAB_0106bca8;
              }
              puVar80 = (uint *)(lVar49 + uVar43 * 4);
              lVar47 = uVar79 - uVar43;
              do {
                puVar80 = puVar80 + 1;
                if (uVar85 <= *puVar80) {
                  uVar85 = *puVar80;
                }
                lVar47 = lVar47 + -1;
              } while (lVar47 != 0);
            }
LAB_0106bca8:
            uVar67 = *(uint *)(*(long *)(*(long *)(puVar70 + 0x18) + 0x50) + 0x34);
            uVar67 = (uVar67 & 0xff00ff00) >> 8 | (uVar67 & 0xff00ff) << 8;
            if (uVar85 != (uVar67 >> 0x10 | uVar67 << 0x10)) {
              checkAppendMsg(&local_f0,"max rootpage (%d) disagrees with header (%d)");
            }
          }
        }
        lVar47 = *(long *)(puVar70 + 8);
        *(ulong *)(lVar47 + 0x30) = *(ulong *)(lVar47 + 0x30) & 0xffffffffffdfffff;
        iVar12 = uStack_d8._4_4_;
        if ((0 < (int)uVar31) && (uStack_d8._4_4_ != 0)) {
          uVar23 = 1;
          do {
            iVar15 = *(int *)(lVar49 + uVar23 * 4);
            if (iVar15 != 0) {
              if (((iVar17 != 0) && (iVar15 != 1)) && (puVar70[0x21] != 0)) {
                iVar12 = ptrmapGet(local_f0,iVar15,&local_164,&local_160);
                if (iVar12 == 0) {
                  if (((char)local_164 != '\x01') || ((uint)local_160 != 0)) {
                    checkAppendMsg(&local_f0,"Bad ptr map entry key=%d expected=(%d,%d) got=(%d,%d)"
                                   ,iVar15,1,0);
                  }
                }
                else {
                  if ((iVar12 == 0xc0a) || (iVar12 == 7)) {
                    local_d0 = CONCAT44(1,(int)local_d0);
                  }
                  checkAppendMsg(&local_f0,"Failed to read ptrmap key=%d",iVar15);
                }
                iVar15 = *(int *)(lVar49 + uVar23 * 4);
              }
              checkTreePage(&local_f0,iVar15,&local_160,0x7fffffffffffffff);
              iVar12 = uStack_d8._4_4_;
            }
          } while ((uVar23 < uVar79) && (uVar23 = uVar23 + 1, iVar12 != 0));
          lVar47 = *(long *)(puVar70 + 8);
        }
        *(undefined8 *)(lVar47 + 0x30) = uVar18;
        if (((iVar17 != 0) && ((uint)uStack_d8 != 0)) && (iVar12 != 0)) {
          uVar31 = 0xffffffff;
          do {
            uVar85 = uVar31 + 2;
            uVar67 = 1 << (ulong)(uVar85 & 7);
            if ((uVar67 & local_e0[uVar85 >> 3]) == 0) {
              if (uVar85 < 2) {
                uVar38 = 0;
              }
              else {
                uVar38 = 0;
                if (*(uint *)(puVar70 + 0x34) != 0) {
                  uVar38 = sqlite3PendingByte / *(uint *)(puVar70 + 0x34);
                }
                uVar53 = *(uint *)(puVar70 + 0x38) / 5 + 1;
                uVar55 = 0;
                if (uVar53 != 0) {
                  uVar55 = uVar31 / uVar53;
                }
                iVar17 = 2;
                if (uVar55 * uVar53 + 1 == uVar38) {
                  iVar17 = 3;
                }
                uVar38 = iVar17 + uVar55 * uVar53;
              }
              if (((uVar85 != uVar38) || (puVar70[0x21] == 0)) &&
                 (checkAppendMsg(&local_f0,"Page %d is never used",uVar31 + 2),
                 (uVar67 & local_e0[uVar85 >> 3]) != 0)) goto LAB_0106be7c;
            }
            else {
LAB_0106be7c:
              if (uVar85 < 2) {
                uVar67 = 0;
              }
              else {
                uVar67 = 0;
                if (*(uint *)(puVar70 + 0x34) != 0) {
                  uVar67 = sqlite3PendingByte / *(uint *)(puVar70 + 0x34);
                }
                uVar38 = *(uint *)(puVar70 + 0x38) / 5 + 1;
                uVar53 = 0;
                if (uVar38 != 0) {
                  uVar53 = uVar31 / uVar38;
                }
                iVar17 = 2;
                if (uVar53 * uVar38 + 1 == uVar67) {
                  iVar17 = 3;
                }
                uVar67 = iVar17 + uVar53 * uVar38;
              }
              if ((uVar85 == uVar67) && (puVar70[0x21] != 0)) {
                checkAppendMsg(&local_f0,"Pointer map page %d is referenced",uVar31 + 2);
              }
            }
            if ((uint)uStack_d8 < uVar31 + 3) break;
            uVar31 = uVar31 + 1;
          } while (uStack_d8._4_4_ != 0);
        }
        goto LAB_0106bf08;
      }
      local_d0 = CONCAT44(1,(int)local_d0);
    }
    puVar70 = local_e0;
    if (local_e0 != (____u8)0x0) {
      if (sqlite3Config != 0) {
        iVar17 = (*DAT_01118580)(local_e0);
        sqlite3Stat = sqlite3Stat - iVar17;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar70);
    }
    pdVar22 = local_b0;
    lVar49 = local_b8;
    if (local_d0._4_4_ == 0) {
      iVar17 = (int)local_d0;
    }
    else {
      if ((local_9c._1_1_ >> 2 & 1) != 0) {
        if (local_b0 != (double *)0x0) {
          if (local_b8 == 0) {
LAB_0106c0a4:
            if (sqlite3Config != 0) {
              iVar17 = (*DAT_01118580)(local_b0);
              sqlite3Stat = sqlite3Stat - iVar17;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(pdVar22);
          }
          else if (*(long *)(local_b8 + 0x2f8) == 0) {
            if (*(double **)(local_b8 + 0x1e8) <= local_b0) goto LAB_0106c0a4;
            if (local_b0 < *(double **)(local_b8 + 0x1d8)) {
              if (local_b0 < *(double **)(local_b8 + 0x1e0)) goto LAB_0106c0a4;
              *local_b0 = *(double *)(local_b8 + 0x1c0);
              *(double **)(lVar49 + 0x1c0) = local_b0;
            }
            else {
              *local_b0 = *(double *)(local_b8 + 0x1d0);
              *(double **)(lVar49 + 0x1d0) = local_b0;
            }
          }
          else {
            measureAllocationSize(local_b8,local_b0);
          }
        }
        local_9c = local_9c & 0xfbff;
      }
      local_a8 = local_a8 & 0xffffffff00000000;
      local_a0 = 0;
      iVar17 = (int)local_d0 + 1;
      local_b0 = (double *)0x0;
      local_d0 = CONCAT44(local_d0._4_4_,iVar17);
    }
    pdVar22 = local_b0;
    lVar49 = local_b8;
    if (iVar17 == 0) {
      if (((local_9c._1_1_ >> 2 & 1) != 0) && (local_b0 != (double *)0x0)) {
        if (local_b8 == 0) {
LAB_0106c1bc:
          if (sqlite3Config != 0) {
            iVar12 = (*DAT_01118580)(local_b0);
            sqlite3Stat = sqlite3Stat - iVar12;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(pdVar22);
        }
        else if (*(long *)(local_b8 + 0x2f8) == 0) {
          if (*(double **)(local_b8 + 0x1e8) <= local_b0) goto LAB_0106c1bc;
          if (local_b0 < *(double **)(local_b8 + 0x1d8)) {
            if (local_b0 < *(double **)(local_b8 + 0x1e0)) goto LAB_0106c1bc;
            *local_b0 = *(double *)(local_b8 + 0x1c0);
            *(double **)(lVar49 + 0x1c0) = local_b0;
          }
          else {
            *local_b0 = *(double *)(local_b8 + 0x1d0);
            *(double **)(lVar49 + 0x1d0) = local_b0;
          }
        }
        else {
          measureAllocationSize(local_b8,local_b0);
        }
      }
      local_b0 = (double *)0x0;
LAB_0106c210:
      pdVar22 = local_b0;
    }
    else {
      if (local_b0 == (double *)0x0) goto LAB_0106c210;
      *(undefined1 *)((long)local_b0 + (ulong)local_a0) = 0;
      if ((local_a8._4_4_ == 0) || ((local_9c._1_1_ >> 2 & 1) != 0)) goto LAB_0106c210;
      pdVar22 = (double *)strAccumFinishRealloc(&local_b8);
    }
    puVar70 = puVar64 + (long)iVar14 * 0x38;
    if ((*(ushort *)(puVar70 + 8) & 0x2400) == 0) {
      puVar70[8] = 1;
      puVar70[9] = 0;
    }
    else {
      vdbeMemClearExternAndSetNull(puVar70);
    }
    if (iVar17 != 0) {
      if (pdVar22 == (double *)0x0) goto LAB_01063788;
      *(long *)puVar63 = *(long *)puVar63 - (long)(iVar17 + -1);
      sqlite3VdbeMemSetStr(puVar70,pdVar22,0xffffffffffffffff,1,sqlite3_free);
    }
    if (((*(ushort *)(puVar70 + 8) >> 1 & 1) != 0) && (uVar28 != puVar70[10])) {
      sqlite3VdbeMemTranslate(puVar70);
    }
LAB_0106994c:
    if (*(int *)(puVar81 + 400) != 0) {
      uVar13 = 9;
      goto LAB_0106cf98;
    }
    while ((uVar61 <= uVar77 && (*(code **)(puVar81 + 0x200) != (code *)0x0))) {
      uVar61 = uVar61 + *(uint *)(puVar81 + 0x210);
      iVar17 = (**(code **)(puVar81 + 0x200))(*(undefined8 *)(puVar81 + 0x208));
      if (iVar17 != 0) {
        uVar13 = 9;
        uVar61 = 0xffffffffffffffff;
        goto LAB_0106cf98;
      }
    }
    break;
  case 0x9a:
    iVar17 = *(int *)(pbVar82 + 8);
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38;
    if (((*(ushort *)(puVar70 + 8) >> 4 & 1) == 0) &&
       (iVar12 = sqlite3VdbeMemSetRowSet(puVar70), iVar12 != 0)) goto LAB_01063788;
    sqlite3RowSetInsert(*(undefined8 *)(puVar70 + 0x10),
                        *(undefined8 *)(puVar64 + (long)iVar17 * 0x38));
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x9b:
    puVar70 = (____u8)(param_1[0xe] + (long)*(int *)(pbVar82 + 8) * 0x38);
    if ((*(ushort *)(puVar70 + 8) & 0x2400) == 0) {
      puVar70[8] = 4;
      puVar70[9] = 0;
      bVar10 = true;
    }
    else {
      puVar70 = (____u8)out2PrereleaseWithClear();
      bVar10 = (*(ushort *)(puVar70 + 8) & 0x2400) == 0;
    }
    lVar49 = param_1[0x21];
    pauVar41 = (undefined1 (*) [16])
               (*(long *)(lVar49 + 0x20) +
               (long)(*(int *)(*(long *)(lVar49 + 0x10) + (long)*(int *)(lVar49 + 0x54) * 0x18 + 4)
                     + *(int *)(pbVar82 + 4)) * 0x38);
    if (bVar10) goto LAB_010684dc;
LAB_01065e8c:
    vdbeClrCopy(puVar70,pauVar41,0x1000);
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x9c:
    if ((puVar81[0x32] >> 3 & 1) == 0) {
      pbVar35 = pbVar82 + 8;
      if (*(int *)(pbVar82 + 4) == 0) {
        pbVar82 = pbVar82 + 0x18;
        param_1[0xb] = param_1[0xb] + (long)*(int *)pbVar35;
      }
      else {
        pbVar82 = pbVar82 + 0x18;
        *(long *)*pauVar3 = *(long *)*pauVar3 + (long)*(int *)pbVar35;
      }
    }
    else {
      pbVar35 = pbVar82 + 8;
      pbVar82 = pbVar82 + 0x18;
      *(long *)(puVar81 + 0x2f0) = *(long *)(puVar81 + 0x2f0) + (long)*(int *)pbVar35;
    }
    goto LAB_010638a8;
  case 0x9d:
    lVar49 = param_1[0x21];
    puVar70 = puVar64;
    if (param_1[0x21] != 0) {
      do {
        lVar47 = lVar49;
        lVar49 = *(long *)(lVar47 + 8);
      } while (lVar49 != 0);
      puVar70 = *(____u8 *)(lVar47 + 0x20);
    }
    puVar19 = (ulong *)(puVar70 + (long)*(int *)(pbVar82 + 4) * 0x38);
    uVar29 = (ushort)puVar19[1];
    if ((uVar29 & 0x24) == 0) {
      if ((uVar29 >> 3 & 1) == 0) {
        if (((uVar29 & 0x12) == 0) || (puVar19[2] == 0)) {
          uVar79 = 0;
        }
        else {
          uVar79 = memIntValue(puVar19);
          uVar29 = (ushort)puVar19[1];
        }
      }
      else {
        auVar92._0_8_ = *puVar19;
        auVar92._8_8_ = 0;
        uVar79 = doubleToInt64(auVar92);
      }
    }
    else {
      uVar79 = *puVar19;
    }
    *puVar19 = uVar79;
    *(ushort *)(puVar19 + 1) = uVar29 & 0x3e40 | 4;
    puVar73 = (ulong *)(puVar64 + (long)*(int *)(pbVar82 + 8) * 0x38);
    uVar29 = (ushort)puVar73[1];
    if ((uVar29 & 0x24) == 0) {
      if ((uVar29 >> 3 & 1) == 0) {
        if (((uVar29 & 0x12) == 0) || (puVar73[2] == 0)) {
          uVar79 = 0;
        }
        else {
          uVar79 = memIntValue(puVar73);
          uVar29 = (ushort)puVar73[1];
        }
      }
      else {
        auVar94._0_8_ = *puVar73;
        auVar94._8_8_ = 0;
        uVar79 = doubleToInt64(auVar94);
      }
    }
    else {
      uVar79 = *puVar73;
    }
    *puVar73 = uVar79;
    *(ushort *)(puVar73 + 1) = uVar29 & 0x3e40 | 4;
    if ((long)*puVar19 < (long)uVar79) {
      *puVar19 = uVar79;
    }
LAB_0106a850:
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x9e:
    iVar17 = *(int *)(pbVar82 + 4);
    iVar12 = *(int *)(pbVar82 + 0xc);
    plVar44 = (long *)(param_1[0xe] + (long)*(int *)(pbVar82 + 8) * 0x38);
    if ((*(ushort *)(plVar44 + 1) & 0x2400) == 0) {
      *(undefined2 *)(plVar44 + 1) = 4;
    }
    else {
      plVar44 = (long *)out2PrereleaseWithClear();
    }
    uVar79 = *(ulong *)(puVar64 + (long)iVar17 * 0x38);
    if ((long)uVar79 < 1) {
      lVar49 = -1;
    }
    else {
      uVar23 = *(ulong *)(puVar64 + (long)iVar12 * 0x38);
      lVar49 = (uVar23 & ((long)uVar23 >> 0x3f ^ 0xffffffffffffffffU)) + uVar79;
      if ((long)(uVar79 ^ 0x7fffffffffffffff) < (long)uVar23) {
        lVar49 = -1;
      }
    }
    *plVar44 = lVar49;
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0x9f:
  case 0xa0:
    uVar29 = *(ushort *)(pbVar82 + 2);
    uVar79 = (ulong)uVar29;
    plVar44 = (long *)sqlite3DbMallocRawNN(puVar81,uVar79 * 8 + 0x68);
    if (plVar44 != (long *)0x0) {
      plVar44[2] = 0;
      *(undefined2 *)(plVar44 + uVar79 + 7) = 1;
      plVar44[uVar79 + 0xb] = (long)puVar81;
      *plVar44 = (long)(plVar44 + uVar79 + 6);
      *(undefined4 *)(plVar44 + uVar79 + 10) = 0;
      lVar49 = *(long *)(pbVar82 + 0x10);
      *(char *)((long)plVar44 + 0x29) = (char)uVar29;
      plVar44[3] = (long)param_1;
      plVar44[1] = lVar49;
      *(undefined1 *)(plVar44 + 5) = 0;
      *(int *)(plVar44 + 4) = (int)((ulong)((long)pbVar82 - (long)local_170) >> 3) * -0x55555555;
      *(undefined4 *)((long)plVar44 + 0x24) = 0;
      *(long **)(pbVar82 + 0x10) = plVar44;
      pbVar82[0] = 0xa1;
      pbVar82[1] = 0xf0;
      goto LAB_01065e2c;
    }
    goto LAB_01063788;
  case 0xa1:
    plVar44 = *(long **)(pbVar82 + 0x10);
LAB_01065e2c:
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38;
    if ((____u8)plVar44[2] == puVar70) {
      uVar79 = (ulong)*(byte *)((long)plVar44 + 0x29);
    }
    else {
      bVar27 = *(byte *)((long)plVar44 + 0x29);
      uVar79 = (ulong)bVar27;
      plVar44[2] = (long)puVar70;
      if (bVar27 != 0) {
        iVar17 = *(int *)(pbVar82 + 8);
        if (bVar27 < 4) {
          uVar23 = uVar79;
        }
        else {
          uVar23 = uVar79 & 3;
          plVar34 = plVar44 + uVar79 + 4;
          uVar60 = uVar79 & 0xfc;
          uVar43 = uVar79;
          do {
            uVar60 = uVar60 - 4;
            lVar49 = uVar43 * 0x38;
            uVar43 = uVar43 - 4;
            lVar47 = lVar49 + (long)iVar17 * 0x38;
            lVar49 = lVar49 + (long)iVar17 * 0x38;
            auVar98._0_8_ = puVar64 + lVar47 + -0x38;
            auVar98._8_8_ = puVar64 + lVar49 + -0x70;
            auVar87._0_8_ = puVar64 + lVar47 + -0xa8;
            auVar87._8_8_ = puVar64 + lVar49 + -0xe0;
            auVar98 = NEON_ext(auVar98,auVar98,8,1);
            auVar87 = NEON_ext(auVar87,auVar87,8,1);
            plVar34[-1] = auVar87._8_8_;
            plVar34[-2] = auVar87._0_8_;
            plVar34[1] = auVar98._8_8_;
            *plVar34 = auVar98._0_8_;
            plVar34 = plVar34 + -4;
          } while (uVar60 != 0);
          if ((uVar79 & 0xfc) == uVar79) goto LAB_010672b4;
        }
        puVar63 = puVar64 + (long)iVar17 * 0x38 + uVar23 * 0x38;
        uVar43 = uVar23 + 1;
        plVar34 = plVar44 + uVar23 + 5;
        do {
          puVar63 = puVar63 + -0x38;
          uVar43 = uVar43 - 1;
          *plVar34 = (long)puVar63;
          plVar34 = plVar34 + -1;
        } while (1 < uVar43);
      }
    }
LAB_010672b4:
    *(int *)(puVar70 + 0xc) = *(int *)(puVar70 + 0xc) + 1;
    lVar49 = 0x18;
    if (*(int *)(pbVar82 + 4) != 0) {
      lVar49 = 0x30;
    }
    (**(code **)(plVar44[1] + lVar49))(plVar44,uVar79,plVar44 + 6);
    if (*(int *)((long)plVar44 + 0x24) == 0) {
      pbVar82 = pbVar82 + 0x18;
    }
    else {
      if (0 < *(int *)((long)plVar44 + 0x24)) {
        lVar49 = *plVar44;
        if (lVar49 == 0) {
LAB_0106736c:
          uVar18 = 0;
        }
        else if ((((*(ushort *)(lVar49 + 8) ^ 0xffff) & 0x202) == 0) &&
                (*(char *)(lVar49 + 10) == '\x01')) {
          uVar18 = *(undefined8 *)(lVar49 + 0x10);
        }
        else {
          if ((*(ushort *)(lVar49 + 8) & 1) != 0) goto LAB_0106736c;
          uVar18 = valueToText(lVar49,1);
        }
        sqlite3VdbeError(param_1,"%s",uVar18);
        uVar13 = *(uint *)((long)plVar44 + 0x24);
      }
      if ((char)plVar44[5] != '\0') {
        if (*(int *)(pbVar82 + -0x14) != 0) {
          puVar70 = puVar64 + (long)*(int *)(pbVar82 + -0x14) * 0x38;
          if ((*(ushort *)(puVar70 + 8) & 0x2400) == 0) {
            puVar70[0] = 1;
            puVar70[1] = 0;
            puVar70[2] = 0;
            puVar70[3] = 0;
            puVar70[4] = 0;
            puVar70[5] = 0;
            puVar70[6] = 0;
            puVar70[7] = 0;
            puVar70[8] = 4;
            puVar70[9] = 0;
          }
          else {
            vdbeReleaseAndSetInt64(puVar70,1);
          }
        }
        *(undefined1 *)(plVar44 + 5) = 0;
      }
      lVar49 = *plVar44;
      if (((*(ushort *)(lVar49 + 8) & 0x2400) != 0) || (*(int *)(lVar49 + 0x20) != 0)) {
        vdbeMemClear();
        lVar49 = *plVar44;
      }
      *(undefined2 *)(lVar49 + 8) = 1;
      *(undefined4 *)((long)plVar44 + 0x24) = 0;
      if (uVar13 != 0) goto LAB_0106cf98;
      pbVar82 = pbVar82 + 0x18;
    }
    goto LAB_010638a8;
  case 0xa2:
  case 0xa3:
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38;
    if (*(int *)(pbVar82 + 0xc) == 0) {
      uVar13 = sqlite3VdbeMemFinalize(puVar70,*(undefined8 *)(pbVar82 + 0x10));
    }
    else {
      puVar63 = *(____u8 *)(pbVar82 + 0x10);
      puVar68 = puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38;
      uStack_c0 = 0;
      local_c8 = (____u8)0x0;
      local_d0 = 0;
      uStack_d8 = (____u8)0x0;
      if ((*(ushort *)(puVar68 + 8) & 0x2400) == 0) {
        puVar68[8] = 1;
        puVar68[9] = 0;
      }
      else {
        vdbeMemClearExternAndSetNull(puVar68);
      }
      local_f0 = puVar68;
      uStack_e8 = puVar63;
      local_e0 = puVar70;
      (**(code **)(puVar63 + 0x28))(&local_f0);
      puVar70 = puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38;
      uVar13 = local_d0._4_4_;
    }
    if (uVar13 != 0) {
      if (puVar70 == (____u8)0x0) {
LAB_0106cad0:
        uVar18 = 0;
      }
      else if ((((*(ushort *)(puVar70 + 8) ^ 0xffff) & 0x202) == 0) && (puVar70[10] == 1)) {
        uVar18 = *(undefined8 *)(puVar70 + 0x10);
      }
      else {
        if ((*(ushort *)(puVar70 + 8) & 1) != 0) goto LAB_0106cad0;
        uVar18 = valueToText(puVar70,1);
      }
      sqlite3VdbeError(param_1,"%s",uVar18);
      goto LAB_0106cf98;
    }
    uVar13 = (uint)*(ushort *)(puVar70 + 8);
    if (((*(ushort *)(puVar70 + 8) >> 1 & 1) != 0) && (uVar28 != puVar70[10])) {
      sqlite3VdbeMemTranslate(puVar70);
      uVar13 = (uint)*(ushort *)(puVar70 + 8);
    }
    if ((uVar13 & 0x12) != 0) {
      iVar17 = *(int *)(puVar70 + 0xc);
      if ((uVar13 >> 0xe & 1) != 0) {
        iVar17 = *(int *)puVar70 + iVar17;
      }
      if (*(int *)(*(long *)(puVar70 + 0x28) + 0x88) < iVar17) goto LAB_0106cd10;
      uVar13 = 0;
      goto LAB_010691d4;
    }
LAB_01067ad4:
    uVar13 = 0;
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0xa4:
    if (*(int *)(pbVar82 + 4) != 0) {
      pbVar35 = pbVar82 + 8;
      pbVar82 = pbVar82 + 0x18;
      *(ushort *)((long)param_1 + 0xce) =
           *(ushort *)((long)param_1 + 0xce) & 0xfffc | *(short *)pbVar35 + 1U & 3;
      goto LAB_010638a8;
    }
    lVar49 = *(long *)(puVar81 + 8);
    if (lVar49 != 0) {
      sVar11 = *(short *)(pbVar82 + 8);
      do {
        *(ushort *)(lVar49 + 0xce) = *(ushort *)(lVar49 + 0xce) & 0xfffc | sVar11 + 1U & 3;
        lVar49 = *(long *)(lVar49 + 0x10);
      } while (lVar49 != 0);
    }
    break;
  case 0xa5:
    pbVar35 = pbVar82 + 4;
    pbVar82 = pbVar82 + 0x18;
    lVar49 = *(long *)(*(long *)(param_1[0x10] + (long)*(int *)pbVar35 * 8) + 0x30);
    *(byte *)(lVar49 + 1) = *(byte *)(lVar49 + 1) | 0x40;
    goto LAB_010638a8;
  case 0xa6:
    pbVar35 = pbVar82 + 4;
    pbVar82 = pbVar82 + 0x18;
    lVar49 = *(long *)(*(long *)(param_1[0x10] + (long)*(int *)pbVar35 * 8) + 0x30);
    *(byte *)(lVar49 + 1) = *(byte *)(lVar49 + 1) & 0xbf;
    goto LAB_010638a8;
  case 0xa7:
    bVar27 = pbVar82[0xc];
    if ((bVar27 != 0) || ((puVar81[0x31] >> 2 & 1) == 0)) {
      puVar54 = *(undefined8 **)(*(long *)(puVar81 + 0x20) + (long)*(int *)(pbVar82 + 4) * 0x20 + 8)
      ;
      if (*(char *)((long)puVar54 + 0x11) == '\0') {
        uVar13 = 0;
        pbVar82 = pbVar82 + 0x18;
      }
      else {
        lVar49 = puVar54[1];
        iVar17 = *(int *)(pbVar82 + 8);
        *(undefined8 *)(lVar49 + 8) = *puVar54;
        if ((*(undefined8 **)(lVar49 + 0x80) != puVar54) &&
           ((*(ushort *)(lVar49 + 0x28) >> 6 & 1) != 0)) {
LAB_0106c5f4:
          sqlite3VdbeError(param_1,"database table is locked: %s",*(undefined8 *)(pbVar82 + 0x10));
          uVar13 = 0x106;
          goto LAB_0106cf98;
        }
        puVar57 = *(undefined8 **)(lVar49 + 0x78);
        if (puVar57 != (undefined8 *)0x0) {
          puVar40 = puVar57;
          do {
            if ((((undefined8 *)*puVar40 != puVar54) && (*(int *)(puVar40 + 1) == iVar17)) &&
               (*(char *)((long)puVar40 + 0xc) != (byte)(bVar27 + 1))) {
              if (bVar27 == 1) {
                *(ushort *)(lVar49 + 0x28) = *(ushort *)(lVar49 + 0x28) | 0x80;
              }
              goto LAB_0106c5f4;
            }
            puVar40 = (undefined8 *)puVar40[2];
          } while (puVar40 != (undefined8 *)0x0);
          do {
            if ((*(int *)(puVar57 + 1) == iVar17) && ((undefined8 *)*puVar57 == puVar54)) {
              bVar26 = *(byte *)((long)puVar57 + 0xc);
              goto LAB_01068dcc;
            }
            puVar57 = (undefined8 *)puVar57[2];
          } while (puVar57 != (undefined8 *)0x0);
        }
        puVar57 = (undefined8 *)sqlite3Malloc(0x18);
        if (puVar57 == (undefined8 *)0x0) {
LAB_0106cdb8:
          uVar13 = 7;
          goto LAB_0106cf98;
        }
        *(undefined4 *)((long)puVar57 + 0x14) = 0;
        bVar26 = 0;
        *(undefined8 *)((long)puVar57 + 0xc) = 0;
        *(int *)(puVar57 + 1) = iVar17;
        *puVar57 = puVar54;
        puVar57[2] = *(undefined8 *)(lVar49 + 0x78);
        *(undefined8 **)(lVar49 + 0x78) = puVar57;
LAB_01068dcc:
        uVar13 = 0;
        if (bVar26 < (byte)(bVar27 + 1)) {
          *(byte *)((long)puVar57 + 0xc) = bVar27 + 1;
          pbVar82 = pbVar82 + 0x18;
        }
        else {
          pbVar82 = pbVar82 + 0x18;
        }
      }
      goto LAB_010638a8;
    }
    break;
  case 0xa8:
    uVar13 = *(uint *)(puVar81 + 0x214);
    uVar79 = (ulong)uVar13;
    lVar49 = *(long *)(pbVar82 + 0x10);
    if (((int)uVar13 < 1) || (*(long *)(puVar81 + 0x238) != 0)) {
      if (lVar49 == 0) goto LAB_0106c3e0;
      plVar44 = *(long **)(lVar49 + 0x10);
      lVar47 = *plVar44;
      pcVar46 = *(code **)(lVar47 + 0x70);
      if (pcVar46 != (code *)0x0) {
        if (0 < (int)uVar13) {
          plVar34 = *(long **)(puVar81 + 0x238);
          do {
            if (*plVar34 == lVar49) {
              uVar13 = 0;
              goto LAB_0106c364;
            }
            uVar79 = uVar79 - 1;
            plVar34 = plVar34 + 1;
          } while (uVar79 != 0);
        }
        lVar33 = (long)(int)uVar13;
        if (uVar13 * -0x33333333 + 0x19999999 < 0x33333333) {
          uVar23 = *(ulong *)(puVar81 + 0x238);
          uVar79 = lVar33 * 8 + 0x28;
          if (uVar23 == 0) {
            uVar23 = sqlite3DbMallocRawNN(puVar81,uVar79);
LAB_0106c330:
            if (uVar23 == 0) {
              uVar13 = 7;
              goto LAB_0106c364;
            }
            lVar33 = (long)*(int *)(puVar81 + 0x214);
          }
          else {
            if (*(ulong *)(puVar81 + 0x1e8) <= uVar23) {
LAB_0106c328:
              uVar23 = dbReallocFinish(puVar81);
              goto LAB_0106c330;
            }
            if (uVar23 < *(ulong *)(puVar81 + 0x1d8)) {
              if ((uVar23 < *(ulong *)(puVar81 + 0x1e0)) || (*(ushort *)(puVar81 + 0x19e) < uVar79))
              goto LAB_0106c328;
            }
            else if (0x80 < uVar79) goto LAB_0106c328;
          }
          puVar54 = (undefined8 *)(uVar23 + lVar33 * 8);
          puVar54[4] = 0;
          puVar54[1] = 0;
          *puVar54 = 0;
          puVar54[3] = 0;
          puVar54[2] = 0;
          *(ulong *)(puVar81 + 0x238) = uVar23;
          pcVar46 = *(code **)(lVar47 + 0x70);
          plVar44 = *(long **)(lVar49 + 0x10);
        }
        uVar13 = (*pcVar46)(plVar44);
        if (uVar13 != 0) goto LAB_0106c364;
        iVar14 = *(int *)(puVar81 + 0x214);
        iVar17 = *(int *)(puVar81 + 0x2e0);
        *(int *)(puVar81 + 0x214) = iVar14 + 1;
        iVar12 = *(int *)(puVar81 + 0x2e4);
        *(long *)(*(long *)(puVar81 + 0x238) + (long)iVar14 * 8) = lVar49;
        iVar17 = iVar17 + iVar12;
        *(int *)(lVar49 + 0x18) = *(int *)(lVar49 + 0x18) + 1;
        if ((iVar17 != 0) && (pcVar46 = *(code **)(lVar47 + 0xa0), pcVar46 != (code *)0x0)) {
          *(int *)(lVar49 + 0x20) = iVar17;
          uVar13 = (*pcVar46)(*(undefined8 *)(lVar49 + 0x10),iVar17 + -1);
          goto LAB_0106c3d0;
        }
      }
      uVar13 = 0;
LAB_0106c3d0:
      sqlite3VtabImportErrmsg(param_1,*(undefined8 *)(lVar49 + 0x10));
    }
    else {
      uVar13 = 6;
LAB_0106c364:
      if (lVar49 != 0) goto LAB_0106c3d0;
    }
    if (uVar13 != 0) goto LAB_0106cf98;
LAB_0106c3e0:
    uVar13 = 0;
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0xa9:
    uStack_d8 = (____u8)0x0;
    local_d0 = 0;
    local_c8 = puVar81;
    uStack_c0 = 0;
    pauVar41 = (undefined1 (*) [16])(puVar64 + (long)*(int *)(pbVar82 + 8) * 0x38);
    auVar87 = *pauVar41;
    local_f0 = auVar87._0_8_;
    uStack_e8._0_2_ = auVar87._8_2_;
    local_e0 = *(____u8 *)pauVar41[1];
    uVar79 = (ulong)((ushort)uStack_e8 & 0xfffffbff);
    uVar29 = (ushort)uStack_e8 & 0x12;
    uVar52 = (undefined2)((ushort)uStack_e8 & 0xfffffbff);
    uStack_e8._2_6_ = auVar87._10_6_;
    uStack_e8 = (____u8)CONCAT62(uStack_e8._2_6_,uVar52);
    if ((uVar29 == 0) || ((*(ushort *)(*pauVar41 + 8) >> 0xb & 1) != 0)) {
      uVar13 = 0;
    }
    else {
      uStack_e8 = (____u8)(CONCAT62(uStack_e8._2_6_,uVar52) | 0x1000);
      uVar13 = sqlite3VdbeMemMakeWriteable(&local_f0);
      uVar79 = (ulong)uStack_e8 & 0xffff;
    }
    if (((((uint)uVar79 ^ 0xffffffff) & 0x202) == 0) && (uStack_e8._2_1_ == '\x01')) {
      puVar70 = local_e0;
LAB_010674cc:
      if (puVar70 != (____u8)0x0) {
        uVar13 = sqlite3VtabCallCreate(puVar81,*(undefined4 *)(pbVar82 + 4),puVar70,param_1 + 0x16);
      }
    }
    else if ((uVar79 & 1) == 0) {
      puVar70 = (____u8)valueToText(&local_f0,1);
      goto LAB_010674cc;
    }
    if (((ulong)uStack_e8 & 0x2400) != 0 || (int)local_d0 != 0) {
      vdbeMemClear(&local_f0);
    }
joined_r0x01064e64:
    if (uVar13 != 0) goto LAB_0106cf98;
    break;
  case 0xaa:
    iVar17 = *(int *)(puVar81 + 0xe0);
    *(int *)(puVar81 + 0xe0) = iVar17 + 1;
    lVar49 = sqlite3FindTable(puVar81,*(undefined8 *)(pbVar82 + 0x10),
                              *(undefined8 *)
                               (*(long *)(puVar81 + 0x20) + (long)*(int *)(pbVar82 + 4) * 0x20));
    if (((lVar49 == 0) || (*(char *)(lVar49 + 0x3f) != '\x01')) ||
       (puVar54 = *(undefined8 **)(lVar49 + 0x50), puVar54 == (undefined8 *)0x0)) {
      *(int *)(puVar81 + 0xe0) = iVar17;
      uVar13 = 0;
      pbVar82 = pbVar82 + 0x18;
    }
    else {
      puVar57 = puVar54;
      do {
        if (0 < *(int *)(puVar57[2] + 8)) {
          *(int *)(puVar81 + 0xe0) = iVar17;
          uVar13 = 6;
          goto LAB_0106cf98;
        }
        puVar57 = (undefined8 *)puVar57[5];
      } while (puVar57 != (undefined8 *)0x0);
      puVar57 = (undefined8 *)0x0;
      *(undefined8 *)(lVar49 + 0x50) = 0;
      do {
        puVar70 = (____u8)*puVar54;
        puVar40 = (undefined8 *)puVar54[5];
        if (puVar70 == puVar81) {
          uVar18 = 0;
          *(undefined8 **)(lVar49 + 0x50) = puVar54;
          puVar57 = puVar54;
        }
        else {
          uVar18 = *(undefined8 *)(puVar70 + 0x240);
          *(undefined8 **)(puVar70 + 0x240) = puVar54;
        }
        puVar54[5] = uVar18;
        puVar54 = puVar40;
      } while (puVar40 != (undefined8 *)0x0);
      pcVar46 = *(code **)(*(long *)puVar57[1] + 0x28);
      if (pcVar46 == (code *)0x0) {
        pcVar46 = *(code **)(*(long *)puVar57[1] + 0x20);
      }
      *(int *)(lVar49 + 0x2c) = *(int *)(lVar49 + 0x2c) + 1;
      uVar13 = (*pcVar46)(puVar57[2]);
      if (uVar13 == 0) {
        puVar57[2] = 0;
        *(undefined8 *)(lVar49 + 0x50) = 0;
        sqlite3VtabUnlock(puVar57);
      }
      if ((*(long *)(puVar81 + 0x2f8) != 0) ||
         (iVar17 = *(int *)(lVar49 + 0x2c) + -1, *(int *)(lVar49 + 0x2c) = iVar17, iVar17 == 0)) {
        deleteTable(puVar81,lVar49);
      }
      *(int *)(puVar81 + 0xe0) = *(int *)(puVar81 + 0xe0) + -1;
      if (uVar13 != 0) goto LAB_0106cf98;
      pbVar82 = pbVar82 + 0x18;
    }
    goto LAB_010638a8;
  case 0xab:
    local_f0 = (____u8)0x0;
    plVar44 = *(long **)(*(long *)(pbVar82 + 0x10) + 0x10);
    if (plVar44 == (long *)0x0) {
LAB_0106c5ac:
      local_f0 = (____u8)0x0;
      uVar13 = 6;
      goto LAB_0106cf98;
    }
    lVar49 = *plVar44;
    if (lVar49 == 0) {
      uVar13 = 6;
      goto LAB_0106cf98;
    }
    uVar13 = (**(code **)(lVar49 + 0x30))(plVar44,&local_f0);
    sqlite3VtabImportErrmsg(param_1,plVar44);
    if (uVar13 != 0) goto LAB_0106cf98;
    *(long **)local_f0 = plVar44;
    lVar47 = allocateCursor(param_1,*(undefined4 *)(pbVar82 + 4),0,0xffffffff,2);
    if (lVar47 == 0) {
      (**(code **)(lVar49 + 0x38))(local_f0);
      goto LAB_01063788;
    }
    uVar13 = 0;
    pbVar82 = pbVar82 + 0x18;
    *(____u8 *)(lVar47 + 0x30) = local_f0;
    *(int *)(plVar44 + 1) = (int)plVar44[1] + 1;
    goto LAB_010638a8;
  case 0xac:
    lVar49 = *(long *)(param_1[0x10] + (long)*(int *)(pbVar82 + 4) * 8);
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 0xc) * 0x38;
    if (*(char *)(lVar49 + 2) == '\0') {
      plVar44 = (long *)**(undefined8 **)(lVar49 + 0x30);
      lVar47 = *plVar44;
      local_e0 = (____u8)0x0;
      uStack_e8 = (____u8)0x0;
      local_d0 = 0;
      uStack_d8 = (____u8)0x0;
      uStack_c0 = 0;
      local_c8 = (____u8)0x0;
      local_f0 = puVar70;
      if ((pbVar82[2] & 1) == 0) {
        uVar29 = *(ushort *)(puVar70 + 8) & 0x3e40 | 1;
      }
      else {
        if ((*(ushort *)(puVar70 + 8) & 0x2400) == 0) {
          puVar70[8] = 1;
          puVar70[9] = 0;
        }
        else {
          vdbeMemClearExternAndSetNull(puVar70);
        }
        uVar29 = 0x4001;
        puVar70[0] = 0;
        puVar70[1] = 0;
        puVar70[2] = 0;
        puVar70[3] = 0;
      }
      *(ushort *)(puVar70 + 8) = uVar29;
      uVar13 = (**(code **)(lVar47 + 0x58))
                         (*(undefined8 *)(lVar49 + 0x30),&local_f0,*(undefined4 *)(pbVar82 + 8));
      sqlite3VtabImportErrmsg(param_1,plVar44);
      if (0 < (int)local_d0._4_4_) {
        uVar18 = sqlite3_value_text(puVar70);
        sqlite3VdbeError(param_1,"%s",uVar18);
        uVar13 = local_d0._4_4_;
      }
      uVar31 = (uint)*(ushort *)(puVar70 + 8);
      if (((*(ushort *)(puVar70 + 8) >> 1 & 1) != 0) && (uVar28 != puVar70[10])) {
        sqlite3VdbeMemTranslate(puVar70,uVar28);
        uVar31 = (uint)*(ushort *)(puVar70 + 8);
      }
      if ((uVar31 & 0x12) != 0) {
        iVar17 = *(int *)(puVar70 + 0xc);
        if ((uVar31 >> 0xe & 1) != 0) {
          iVar17 = *(int *)puVar70 + iVar17;
        }
        if (*(int *)(*(long *)(puVar70 + 0x28) + 0x88) < iVar17) goto LAB_0106cd10;
      }
      if (uVar13 != 0) goto LAB_0106cf98;
      pbVar82 = pbVar82 + 0x18;
    }
    else if ((*(ushort *)(puVar70 + 8) & 0x2400) == 0) {
      pbVar82 = pbVar82 + 0x18;
      puVar70[8] = 1;
      puVar70[9] = 0;
    }
    else {
      vdbeMemClearExternAndSetNull(puVar70);
      pbVar82 = pbVar82 + 0x18;
    }
    goto LAB_010638a8;
  case 0xad:
    uVar79 = *(ulong *)(puVar81 + 0x30);
    *(ulong *)(puVar81 + 0x30) = uVar79 | 0x4000000;
    puVar70 = puVar64 + (long)*(int *)(pbVar82 + 4) * 0x38;
    plVar44 = *(long **)(*(long *)(pbVar82 + 0x10) + 0x10);
    if ((((*(ushort *)(puVar70 + 8) >> 1 & 1) != 0) && (puVar70[10] != 1)) &&
       (uVar13 = sqlite3VdbeMemTranslate(puVar70,1), uVar13 != 0)) goto LAB_0106cf98;
    uVar13 = (**(code **)(*plVar44 + 0x98))(plVar44,*(undefined8 *)(puVar70 + 0x10));
    if (((uint)uVar79 >> 0x1a & 1) == 0) {
      *(ulong *)(puVar81 + 0x30) = *(ulong *)(puVar81 + 0x30) & 0xfffffffffbffffff;
    }
    sqlite3VtabImportErrmsg(param_1,plVar44);
    *(ushort *)((long)param_1 + 0xce) = *(ushort *)((long)param_1 + 0xce) & 0xfffc;
    if (uVar13 != 0) goto LAB_0106cf98;
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  case 0xae:
    puVar19 = (ulong *)(param_1[0xe] + (long)*(int *)(pbVar82 + 8) * 0x38);
    if ((puVar19[1] & 0x2400) == 0) {
      *(undefined2 *)(puVar19 + 1) = 4;
    }
    else {
      puVar19 = (ulong *)out2PrereleaseWithClear();
    }
    pbVar35 = pbVar82 + 4;
    pbVar82 = pbVar82 + 0x18;
    *puVar19 = (ulong)*(uint *)(*(long *)(*(long *)(*(long *)(puVar81 + 0x20) +
                                                    (long)*(int *)pbVar35 * 0x20 + 8) + 8) + 0x40);
    goto LAB_010638a8;
  case 0xaf:
    goto switchD_010638c4_caseD_af;
  }
  pbVar82 = pbVar82 + 0x18;
  goto LAB_010638a8;
switchD_010638c4_caseD_af:
  puVar19 = (ulong *)(param_1[0xe] + (long)*(int *)(pbVar82 + 8) * 0x38);
  if ((puVar19[1] & 0x2400) == 0) {
    *(undefined2 *)(puVar19 + 1) = 4;
  }
  else {
    puVar19 = (ulong *)out2PrereleaseWithClear();
  }
  uVar31 = *(uint *)(pbVar82 + 0xc);
  plVar44 = *(long **)(*(long *)(puVar81 + 0x20) + (long)*(int *)(pbVar82 + 4) * 0x20 + 8);
  if (uVar31 == 0) {
    plVar34 = (long *)plVar44[1];
    plVar34[1] = *plVar44;
    uVar85 = *(uint *)(*plVar34 + 0xbc);
  }
  else {
    plVar34 = (long *)plVar44[1];
    plVar34[1] = *plVar44;
    uVar85 = *(uint *)(plVar34 + 8);
    if (*(uint *)(plVar34 + 8) <= uVar31) {
      uVar85 = uVar31;
    }
    *(uint *)(*plVar34 + 0xbc) = uVar85;
  }
  pbVar82 = pbVar82 + 0x18;
  *puVar19 = (ulong)uVar85;
  goto LAB_010638a8;
LAB_0106b8b8:
  if (uVar31 == 0) goto LAB_0106b8bc;
  goto LAB_0106b874;
  while( true ) {
    if ((uVar29 & 0x202) == 2) {
      vdbeMemAddTerminator(puVar64);
    }
    lVar49 = lVar49 + 1;
    puVar64 = puVar64 + 0x38;
    if (*(int *)(pbVar82 + 8) <= lVar49) break;
LAB_0106c8a8:
    uVar29 = *(ushort *)(puVar64 + 8);
    if ((uVar29 >> 0xc & 1) != 0) {
      iVar17 = sqlite3VdbeMemMakeWriteable(puVar64);
      if (iVar17 != 0) goto LAB_01063788;
      uVar29 = *(ushort *)(puVar64 + 8);
    }
  }
LAB_0106c8d8:
  if (puVar81[99] == 0) {
    if ((puVar81[0x6a] >> 2 & 1) != 0) {
      (**(code **)(puVar81 + 0xf0))(4,*(undefined8 *)(puVar81 + 0xf8),param_1,0);
    }
    uVar13 = 100;
    *(int *)((long)param_1 + 0x34) =
         (int)((ulong)((long)pbVar82 - (long)local_170) >> 3) * -0x55555555 + 1;
    goto LAB_0106d1ec;
  }
LAB_01063788:
  if ((puVar81[99] == 0) && (puVar81[100] == 0)) {
    puVar81[99] = 1;
    if (0 < *(int *)(puVar81 + 0xdc)) {
      puVar81[400] = 1;
      puVar81[0x191] = 0;
      puVar81[0x192] = 0;
      puVar81[0x193] = 0;
    }
    puVar81[0x19c] = 0;
    puVar81[0x19d] = 0;
    *(int *)(puVar81 + 0x198) = *(int *)(puVar81 + 0x198) + 1;
    if (*(long *)(puVar81 + 0x158) != 0) {
      *(undefined4 *)(*(long *)(puVar81 + 0x158) + 0x18) = 7;
    }
  }
  sqlite3VdbeError(param_1,"out of memory");
  uVar13 = 7;
LAB_0106cf98:
  do {
    uVar31 = 7;
    if ((puVar81[99] == 0) && (uVar31 = uVar13, uVar13 == 0x210a)) {
      uVar31 = 0xb;
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1736c,&DAT_01004379);
    }
    if ((param_1[0x16] == 0) && (uVar31 != 0xc0a)) {
      pcVar25 = "abort due to ROLLBACK";
      if (uVar31 != 0x204) {
        if (uVar31 == 0x65) {
          pcVar25 = "no more rows available";
        }
        else if (uVar31 == 100) {
          pcVar25 = "another row available";
        }
        else {
          uVar13 = uVar31 & 0xff;
          pcVar25 = "unknown error";
          if ((uVar13 < 0x1d) && ((1L << ((ulong)uVar13 & 0x3f) & 0x1410004U) == 0)) {
            pcVar25 = (&sqlite3ErrStr_aMsg)[uVar13];
          }
        }
      }
      sqlite3VdbeError(param_1,"%s",pcVar25);
    }
    *(uint *)(param_1 + 7) = uVar31;
    if ((uVar31 != 0xc0a) && ((uVar31 & 0xfb) == 10)) {
      iVar17 = 0;
      pcVar46 = *(code **)(*(long *)puVar81 + 0x80);
      if (pcVar46 != (code *)0x0) {
        iVar17 = (*pcVar46)(*(long *)puVar81,0,0);
      }
      *(int *)(puVar81 + 0x58) = iVar17;
    }
    sqlite3_log(uVar31,"statement aborts at %d: [%s] %s",
                (int)((ulong)((long)pbVar82 - (long)local_170) >> 3) * -0x55555555,param_1[0x1f],
                param_1[0x16]);
    sqlite3VdbeHalt(param_1);
    if (uVar31 == 0xb) {
      if (puVar81[0x61] == 0) {
        *(ulong *)(puVar81 + 0x30) = *(ulong *)(puVar81 + 0x30) | 0x200000000;
      }
    }
    else if (((uVar31 == 0xc0a) && (puVar81[99] == 0)) && (puVar81[100] == 0)) {
      puVar81[99] = 1;
      if (0 < *(int *)(puVar81 + 0xdc)) {
        puVar81[400] = 1;
        puVar81[0x191] = 0;
        puVar81[0x192] = 0;
        puVar81[0x193] = 0;
      }
      puVar81[0x19c] = 0;
      puVar81[0x19d] = 0;
      *(int *)(puVar81 + 0x198) = *(int *)(puVar81 + 0x198) + 1;
      if (*(long *)(puVar81 + 0x158) != 0) {
        *(undefined4 *)(*(long *)(puVar81 + 0x158) + 0x18) = 7;
      }
    }
    uVar13 = 1;
    if ((local_174 & 0xff) == 0) {
      local_174 = 0;
    }
    else {
      lVar47 = *(long *)(puVar81 + 0x20);
      lVar49 = *(long *)(lVar47 + (ulong)((local_174 & 0xff) - 1) * 0x20 + 0x18);
      *(ushort *)(lVar49 + 0x72) = *(ushort *)(lVar49 + 0x72) | 8;
      lVar49 = *(long *)(lVar47 + 0x38);
      *(ushort *)(lVar49 + 0x72) = *(ushort *)(lVar49 + 0x72) | 8;
      *(uint *)(puVar81 + 0x2c) = *(uint *)(puVar81 + 0x2c) & 0xffffffef;
      if ((*(int *)(puVar81 + 0x48) == 0) && (iVar17 = *(int *)(puVar81 + 0x28), 0 < iVar17)) {
        lVar49 = 0;
        lVar47 = 0x18;
        do {
          if ((*(ushort *)(*(long *)(*(long *)(puVar81 + 0x20) + lVar47) + 0x72) >> 3 & 1) != 0) {
            sqlite3SchemaClear();
            iVar17 = *(int *)(puVar81 + 0x28);
          }
          lVar49 = lVar49 + 1;
          lVar47 = lVar47 + 0x20;
        } while (lVar49 < iVar17);
LAB_0106cf14:
        uVar13 = 1;
      }
    }
LAB_0106d1ec:
    do {
      if ((uVar77 < uVar61) || (*(code **)(puVar81 + 0x200) == (code *)0x0)) {
        *(int *)(param_1 + 0x1d) = (int)param_1[0x1d] + (int)uVar77;
        return uVar13;
      }
      uVar61 = uVar61 + *(uint *)(puVar81 + 0x210);
      iVar17 = (**(code **)(puVar81 + 0x200))(*(undefined8 *)(puVar81 + 0x208));
    } while (iVar17 == 0);
    uVar13 = 9;
    uVar61 = 0xffffffffffffffff;
  } while( true );
switchD_010638c4_caseD_1:
  uVar31 = *(uint *)(pbVar82 + 4);
  if (uVar31 == puVar81[0x61]) {
    pcVar20 = "cannot commit - no transaction is active";
    if (*(int *)(pbVar82 + 8) != 0) {
      pcVar20 = "cannot rollback - no transaction is active";
    }
    uVar13 = 1;
    pcVar25 = "cannot start a transaction within a transaction";
    if (uVar31 != 0) {
      pcVar25 = pcVar20;
    }
  }
  else {
    if (*(int *)(pbVar82 + 8) != 0) {
      sqlite3RollbackAll(puVar81,0x204);
      uVar28 = 1;
LAB_0106cca0:
      puVar81[0x61] = uVar28;
      iVar17 = sqlite3VdbeHalt(param_1);
      if (iVar17 == 5) {
        uVar13 = 5;
        *(int *)((long)param_1 + 0x34) =
             (int)((ulong)((long)pbVar82 - (long)local_170) >> 3) * -0x55555555;
        puVar81[0x61] = 1 - (u8)uVar31;
        *(undefined4 *)(param_1 + 7) = 5;
        goto LAB_0106d1ec;
      }
      sqlite3CloseSavepoints(puVar81);
LAB_0106cec8:
      uVar13 = 0x65;
      if ((int)param_1[7] == 0) goto LAB_0106d1ec;
      uVar13 = 1;
      goto LAB_0106d1ec;
    }
    if ((uVar31 == 0) || (*(int *)(puVar81 + 0xd8) < 1)) {
      uVar28 = (u8)uVar31;
      if (0 < *(long *)(*param_1 + 0x2f0) + *(long *)(*param_1 + 0x2e8)) {
        *(undefined4 *)(param_1 + 7) = 0x313;
        *(undefined1 *)((long)param_1 + 0xca) = 2;
        sqlite3VdbeError(param_1,"FOREIGN KEY constraint failed");
        goto LAB_0106cf14;
      }
      goto LAB_0106cca0;
    }
    uVar13 = 5;
    pcVar25 = "cannot commit transaction - SQL statements in progress";
  }
  sqlite3VdbeError(param_1,pcVar25);
  goto LAB_0106cf98;
  while( true ) {
    iVar12 = *(int *)(puVar81 + 0x28);
    lVar49 = lVar49 + 1;
    lVar47 = lVar47 + 0x20;
    if (iVar12 <= lVar49) break;
LAB_010671dc:
    uVar13 = sqlite3BtreeTripAllCursors
                       (*(undefined8 *)(*(long *)(puVar81 + 0x20) + lVar47),0x204,uVar85 ^ 1);
    if (uVar13 != 0) goto LAB_0106cf98;
  }
  uVar13 = 0;
LAB_01069520:
  if (0 < iVar12) {
    lVar49 = 0;
    lVar47 = 8;
    do {
      uVar13 = sqlite3BtreeSavepoint
                         (*(undefined8 *)(*(long *)(puVar81 + 0x20) + lVar47),iVar17,uVar31);
      if (uVar13 != 0) goto LAB_0106cf98;
      lVar49 = lVar49 + 1;
      lVar47 = lVar47 + 0x20;
    } while (lVar49 < *(int *)(puVar81 + 0x28));
    uVar13 = 0;
  }
LAB_01069564:
  if (uVar85 != 0) {
    for (lVar49 = *(long *)(puVar81 + 8); lVar49 != 0; lVar49 = *(long *)(lVar49 + 0x10)) {
      *(ushort *)(lVar49 + 0xce) = *(ushort *)(lVar49 + 0xce) & 0xfffc | 1;
    }
    sqlite3ResetAllSchemasOfConnection(puVar81);
    *(uint *)(puVar81 + 0x2c) = *(uint *)(puVar81 + 0x2c) | 1;
  }
  if (uVar13 != 0) goto LAB_0106cf98;
LAB_01069720:
  puVar57 = *(undefined8 **)(puVar81 + 0x2d0);
  while (puVar57 != puVar54) {
    *(undefined8 *)(puVar81 + 0x2d0) = puVar57[3];
    if (*(long *)(puVar81 + 0x2f8) == 0) {
      if (puVar57 < *(undefined8 **)(puVar81 + 0x1e8)) {
        if (puVar57 < *(undefined8 **)(puVar81 + 0x1d8)) {
          if (puVar57 < *(undefined8 **)(puVar81 + 0x1e0)) goto LAB_010697bc;
          *puVar57 = *(undefined8 *)(puVar81 + 0x1c0);
          *(undefined8 **)(puVar81 + 0x1c0) = puVar57;
        }
        else {
          *puVar57 = *(undefined8 *)(puVar81 + 0x1d0);
          *(undefined8 **)(puVar81 + 0x1d0) = puVar57;
        }
      }
      else {
LAB_010697bc:
        if (sqlite3Config != 0) {
          iVar12 = (*DAT_01118580)(puVar57);
          sqlite3Stat = sqlite3Stat - iVar12;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar57);
      }
    }
    else {
      measureAllocationSize(puVar81);
    }
    puVar57 = *(undefined8 **)(puVar81 + 0x2d0);
    *(int *)(puVar81 + 0x2e0) = *(int *)(puVar81 + 0x2e0) + -1;
  }
  if (iVar17 == 1) {
    *(undefined8 *)(puVar81 + 0x2d0) = puVar54[3];
    sqlite3DbFree(puVar81,puVar54);
    if (!bVar10) {
      *(int *)(puVar81 + 0x2e0) = *(int *)(puVar81 + 0x2e0) + -1;
      goto LAB_010698dc;
    }
  }
  else {
    auVar87 = *(undefined1 (*) [16])(puVar54 + 1);
    *(long *)(puVar81 + 0x2f0) = auVar87._8_8_;
    *(long *)*pauVar3 = auVar87._0_8_;
  }
  bVar9 = false;
  if (iVar17 != 2) {
    bVar9 = bVar10;
  }
  if (bVar9) {
    uVar13 = 0;
    pbVar82 = pbVar82 + 0x18;
    goto LAB_010638a8;
  }
LAB_010698dc:
  uVar13 = sqlite3VtabSavepoint(puVar81,iVar17,uVar31);
  if (uVar13 != 0) goto LAB_0106cf98;
  pbVar82 = pbVar82 + 0x18;
  goto LAB_010638a8;
LAB_01064804:
  puVar54 = (undefined8 *)puVar54[3];
  uVar31 = uVar31 + 1;
  if (puVar54 == (undefined8 *)0x0) goto LAB_0106c758;
  goto LAB_010647c0;
}

