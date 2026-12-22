
/* WARNING: Type propagation algorithm not settling */

ulong sqlite3VdbeExec(ulong *param_1)

{
  undefined4 uVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  uint *puVar4;
  long *plVar5;
  ulong *puVar6;
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  undefined1 auVar23 [12];
  undefined1 auVar24 [14];
  char cVar25;
  undefined1 uVar26;
  ushort uVar27;
  int iVar28;
  uint uVar29;
  int iVar30;
  uint uVar31;
  int iVar32;
  int iVar33;
  uint uVar34;
  undefined1 *puVar35;
  long lVar36;
  size_t sVar37;
  ulong *puVar38;
  undefined1 (*pauVar39) [16];
  ulong uVar40;
  long lVar41;
  undefined8 *puVar42;
  undefined8 *puVar43;
  undefined8 *puVar44;
  ulong uVar45;
  long lVar46;
  byte *pbVar47;
  code *pcVar48;
  ulong uVar49;
  undefined8 uVar50;
  ulong uVar51;
  long *plVar52;
  byte bVar53;
  int iVar54;
  ushort uVar55;
  undefined4 *puVar56;
  long lVar57;
  char *pcVar58;
  double dVar59;
  double *pdVar60;
  int *piVar61;
  long *plVar62;
  ulong *puVar63;
  double *pdVar64;
  double *pdVar65;
  undefined1 *puVar66;
  int iVar67;
  byte *pbVar68;
  undefined8 *puVar69;
  int *piVar70;
  void *pvVar71;
  char *pcVar72;
  uint uVar73;
  ulong uVar74;
  ushort uVar75;
  short sVar76;
  byte *pbVar77;
  byte bVar78;
  ushort uVar79;
  long in_FS_OFFSET;
  bool bVar80;
  double dVar81;
  double dVar82;
  ulong local_190;
  byte *local_188;
  undefined8 *local_180;
  byte *local_178;
  ulong local_170;
  int local_160;
  ushort local_158;
  byte local_10e;
  uint local_100;
  uint local_fc;
  ulong local_f8;
  undefined8 uStack_f0;
  undefined8 local_e8;
  int local_d8;
  undefined8 *local_d0;
  undefined1 local_b8 [9];
  byte bStack_af;
  undefined2 uStack_ae;
  uint uStack_ac;
  undefined1 local_a8 [12];
  int iStack_9c;
  undefined1 local_98 [16];
  undefined8 local_88;
  undefined8 local_78;
  undefined4 uStack_70;
  int iStack_6c;
  int *piStack_68;
  undefined8 uStack_60;
  undefined4 uStack_58;
  uint uStack_54;
  undefined8 local_50;
  undefined8 uStack_48;
  long local_40;
  
  local_170 = 0xffffffffffffffff;
  puVar2 = (undefined8 *)*param_1;
  local_188 = (byte *)param_1[0x12];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  cVar25 = *(char *)(puVar2 + 0xc);
  local_180 = (undefined8 *)param_1[0xe];
  sqlite3VdbeEnter_isra_0(puVar2,*(undefined4 *)((long)param_1 + 0xd4));
  if (puVar2[0x40] != 0) {
    local_170 = (ulong)(*(uint *)(puVar2 + 0x42) - (uint)param_1[0x1d] % *(uint *)(puVar2 + 0x42));
  }
  local_178 = local_188;
  if ((int)param_1[7] == 7) {
    local_190 = 0;
    local_190._0_4_ = 0;
    uVar45 = 0;
    local_10e = 0;
    uVar40 = local_190;
    goto LAB_0048660c;
  }
  *(undefined4 *)(param_1 + 7) = 0;
  param_1[10] = 0;
  param_1[0x15] = 0;
  *(undefined4 *)(puVar2 + 0x51) = 0;
  if (*(int *)(puVar2 + 0x32) == 0) {
    local_190 = 0;
    iVar28 = 0;
    local_10e = 0;
    uVar74 = 0;
    local_188 = local_188 + (long)*(int *)((long)param_1 + 0x34) * 0x18;
LAB_00486380:
    auVar16 = local_98;
    auVar14 = _local_a8;
    uVar50 = local_a8._0_8_;
    uVar31 = (uint)uVar74;
    bVar78 = *local_188;
    uVar40 = local_190 + 1;
    uVar45 = uVar74;
    local_190 = uVar40;
    if (0xb0 < bVar78) goto switchD_004863a7_caseD_57;
    uVar51 = (ulong)bVar78;
    auVar23 = stack0xffffffffffffff4c;
    auVar24 = stack0xffffffffffffff5a;
    local_190._0_4_ = (int)uVar40;
    uVar3 = stack0xffffffffffffff60;
    iVar32 = (int)local_190;
    switch(uVar51) {
    case 0:
      iVar30 = *(int *)(local_188 + 4);
      pcVar58 = *(char **)(local_188 + 0x10);
      if (iVar30 != 0) {
        plVar52 = (long *)puVar2[0x5a];
        if (plVar52 != (long *)0x0) {
          uVar29 = 0;
          plVar62 = plVar52;
LAB_0048c660:
          lVar46 = 0;
          do {
            bVar78 = *(byte *)(*plVar62 + lVar46);
            if (bVar78 == pcVar58[lVar46]) {
              if (bVar78 == 0) {
                if ((0 < *(int *)(puVar2 + 0x1b)) && (iVar30 == 1)) {
                  pcVar58 = "cannot release savepoint - SQL statements in progress";
                  goto LAB_0048f0b7;
                }
                bVar80 = false;
                if (((plVar62[3] == 0) && (*(char *)((long)puVar2 + 0x69) != '\0')) &&
                   (bVar80 = true, iVar30 == 1)) {
                  if (0 < *(long *)(*param_1 + 0x2e8) + *(long *)(*param_1 + 0x2f0)) {
                    *(undefined4 *)(param_1 + 7) = 0x313;
                    *(undefined1 *)((long)param_1 + 0xca) = 2;
                    sqlite3VdbeError(param_1,"FOREIGN KEY constraint failed");
                    uVar74 = 1;
                    goto LAB_00486556;
                  }
                  *(undefined1 *)((long)puVar2 + 0x61) = 1;
                  iVar33 = sqlite3VdbeHalt(param_1);
                  if (iVar33 == 5) {
                    *(int *)((long)param_1 + 0x34) =
                         (int)((long)local_188 - (long)local_178 >> 3) * -0x55555555;
                    *(undefined1 *)((long)puVar2 + 0x61) = 0;
                    *(undefined4 *)(param_1 + 7) = 5;
                    uVar74 = 5;
                    goto LAB_00486556;
                  }
                  uVar74 = (ulong)(uint)param_1[7];
                  if ((uint)param_1[7] != 0) {
                    *(undefined1 *)((long)puVar2 + 0x61) = 0;
                    cVar25 = *(char *)((long)puVar2 + 99);
                    goto LAB_00486f49;
                  }
                  plVar52 = (long *)puVar2[0x5a];
                  *(undefined1 *)((long)puVar2 + 0x69) = 0;
                  if (plVar62 != plVar52) goto LAB_0048e0b0;
                  puVar2[0x5a] = plVar62[3];
                  sqlite3DbFreeNN(puVar2,plVar62);
                  goto LAB_0048ad70;
                }
                uVar29 = ~uVar29 + *(int *)(puVar2 + 0x5c);
                if (iVar30 != 2) {
                  uVar34 = 0;
                  if (0 < *(int *)(puVar2 + 5)) goto LAB_0048c6f5;
                  goto LAB_0048e0a6;
                }
                uVar73 = *(uint *)((long)puVar2 + 0x2c);
                if (0 < *(int *)(puVar2 + 5)) {
                  uVar34 = uVar73 & 1;
                  lVar46 = 0;
                  goto LAB_0048e4a0;
                }
                if ((uVar73 & 1) != 0) goto LAB_0048f70a;
                if (uVar31 != 0) goto LAB_00486f40;
                if (plVar52 != plVar62) goto LAB_0048e0b0;
                goto LAB_0048e0e2;
              }
            }
            else if (sqlite3UpperToLower[bVar78] != sqlite3UpperToLower[(byte)pcVar58[lVar46]])
            goto LAB_0048c85b;
            lVar46 = lVar46 + 1;
          } while( true );
        }
LAB_0048c86c:
        pcVar72 = "no such savepoint: %s";
LAB_0048c886:
        sqlite3VdbeError(param_1,pcVar72,pcVar58);
LAB_0048c890:
        uVar74 = 1;
        uVar45 = (ulong)(uint)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
        goto LAB_004863d2;
      }
      if (0 < *(int *)(puVar2 + 0x1b)) {
        pcVar58 = "cannot open savepoint - SQL statements in progress";
LAB_0048f0b7:
        sqlite3VdbeError(param_1,pcVar58);
        uVar74 = 5;
        uVar45 = (ulong)(uint)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
        goto LAB_004863d2;
      }
      uVar31 = 0;
      if (pcVar58 != (char *)0x0) {
        sVar37 = strlen(pcVar58);
        uVar31 = (uint)sVar37 & 0x3fffffff;
      }
      uVar29 = sqlite3VtabSavepoint
                         (puVar2,0,*(int *)(puVar2 + 0x5c) + *(int *)((long)puVar2 + 0x2e4));
      uVar74 = (ulong)uVar29;
      if (uVar29 == 0) {
        puVar69 = (undefined8 *)sqlite3DbMallocRawNN(puVar2,uVar31 + 0x21);
        if (puVar69 == (undefined8 *)0x0) goto LAB_00486be0;
        *puVar69 = puVar69 + 4;
        memcpy(puVar69 + 4,pcVar58,(long)(int)(uVar31 + 1));
        if (*(char *)((long)puVar2 + 0x61) == '\0') {
          *(int *)(puVar2 + 0x5c) = *(int *)(puVar2 + 0x5c) + 1;
        }
        else {
          *(undefined1 *)((long)puVar2 + 0x61) = 0;
          *(undefined1 *)((long)puVar2 + 0x69) = 1;
        }
        uVar50 = puVar2[0x5d];
        uVar3 = puVar2[0x5e];
        puVar69[3] = puVar2[0x5a];
        puVar2[0x5a] = puVar69;
        puVar69[1] = uVar50;
        puVar69[2] = uVar3;
        uVar45 = 0;
        break;
      }
      goto LAB_00486f40;
    case 1:
      uVar31 = *(uint *)(local_188 + 4);
      if (*(byte *)((long)puVar2 + 0x61) != uVar31) {
        if (*(int *)(local_188 + 8) == 0) {
          if ((uVar31 != 0) && (0 < *(int *)(puVar2 + 0x1b))) {
            sqlite3VdbeError(param_1,"cannot commit transaction - SQL statements in progress");
            uVar74 = 5;
            uVar45 = (ulong)(uint)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
            goto LAB_004863d2;
          }
          uVar29 = uVar31;
          if (0 < *(long *)(*param_1 + 0x2e8) + *(long *)(*param_1 + 0x2f0)) {
            *(undefined4 *)(param_1 + 7) = 0x313;
            *(undefined1 *)((long)param_1 + 0xca) = 2;
            sqlite3VdbeError(param_1,"FOREIGN KEY constraint failed");
            uVar74 = 1;
            goto LAB_00486556;
          }
        }
        else {
          sqlite3RollbackAll(puVar2,0x204);
          uVar29 = (uint)bVar78;
        }
        *(char *)((long)puVar2 + 0x61) = (char)uVar29;
        iVar28 = sqlite3VdbeHalt(param_1);
        if (iVar28 == 5) {
          *(int *)((long)param_1 + 0x34) =
               (int)((long)local_188 - (long)local_178 >> 3) * -0x55555555;
          *(char *)((long)puVar2 + 0x61) = '\x01' - (char)uVar31;
          *(undefined4 *)(param_1 + 7) = 5;
          uVar74 = 5;
          goto LAB_00486556;
        }
        sqlite3CloseSavepoints(puVar2);
        goto LAB_00487a87;
      }
      pcVar58 = "cannot start a transaction within a transaction";
      if ((*(byte *)((long)puVar2 + 0x61) != 0) &&
         (pcVar58 = "cannot commit - no transaction is active", *(int *)(local_188 + 8) != 0)) {
        pcVar58 = "cannot rollback - no transaction is active";
      }
      sqlite3VdbeError(param_1,pcVar58);
      uVar74 = 1;
      uVar45 = (ulong)(uint)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
      goto LAB_004863d2;
    case 2:
      auVar9._12_4_ = 0;
      auVar9._0_12_ = auVar23;
      _local_b8 = auVar9 << 0x20;
      if ((*(int *)(local_188 + 8) != 0) && ((puVar2[6] & 0x200100000) != 0)) {
        uVar74 = (ulong)((-(uint)((puVar2[6] & 0x100000) == 0) & 3) + 8);
        goto LAB_00486f40;
      }
      plVar52 = *(long **)((long)*(int *)(local_188 + 4) * 0x20 + puVar2[4] + 8);
      if (plVar52 == (long *)0x0) {
LAB_0048bcd1:
        if ((int)uVar74 != 0) goto LAB_00486f40;
      }
      else {
        uVar31 = sqlite3BtreeBeginTrans(plVar52,*(int *)(local_188 + 8),local_b8);
        uVar74 = (ulong)uVar31;
        if (uVar31 != 0) {
          if ((char)uVar31 == '\x05') {
            *(uint *)(param_1 + 7) = uVar31;
            *(int *)((long)param_1 + 0x34) =
                 (int)((long)local_188 - (long)local_178 >> 3) * -0x55555555;
            goto LAB_00486556;
          }
          goto LAB_00486f40;
        }
        if ((((*(byte *)((long)param_1 + 0xce) & 0x40) != 0) && (*(int *)(local_188 + 8) != 0)) &&
           ((*(char *)((long)puVar2 + 0x61) == '\0' || (1 < *(int *)((long)puVar2 + 0xd4))))) {
          iVar30 = (int)param_1[9];
          if (iVar30 == 0) {
            iVar30 = *(int *)((long)puVar2 + 0x2e4) + 1;
            *(int *)((long)puVar2 + 0x2e4) = iVar30;
            iVar30 = iVar30 + *(int *)(puVar2 + 0x5c);
            *(int *)(param_1 + 9) = iVar30;
          }
          uVar31 = sqlite3VtabSavepoint(puVar2,0,iVar30 + -1);
          uVar74 = (ulong)uVar31;
          if (uVar31 != 0) {
            uVar45 = puVar2[0x5e];
            param_1[0xc] = puVar2[0x5d];
            param_1[0xd] = uVar45;
            goto LAB_00486f40;
          }
          uVar45 = param_1[9];
          lVar46 = *(long *)plVar52[1];
          ((long *)plVar52[1])[1] = *plVar52;
          if ((*(int *)(lVar46 + 0x80) < (int)uVar45) && (*(char *)(lVar46 + 10) != '\0')) {
            uVar31 = pagerOpenSavepoint();
            uVar45 = puVar2[0x5e];
            uVar74 = (ulong)uVar31;
            param_1[0xc] = puVar2[0x5d];
            param_1[0xd] = uVar45;
            goto LAB_0048bcd1;
          }
          uVar45 = puVar2[0x5e];
          param_1[0xc] = puVar2[0x5d];
          param_1[0xd] = uVar45;
        }
      }
      if (*(short *)(local_188 + 2) != 0) {
        uVar1 = local_b8._0_4_;
        if ((*(int *)(local_188 + 0xc) != local_b8._0_4_) ||
           (*(int *)(*(long *)((long)*(int *)(local_188 + 4) * 0x20 + puVar2[4] + 0x18) + 4) !=
            *(int *)(local_188 + 0x10))) {
          if (param_1[0x16] != 0) {
            sqlite3DbFreeNN(puVar2);
          }
          uVar45 = sqlite3DbStrDup(puVar2,"database schema has changed");
          param_1[0x16] = uVar45;
          if (uVar1 != **(int **)((long)*(int *)(local_188 + 4) * 0x20 + puVar2[4] + 0x18)) {
            sqlite3ResetOneSchema(puVar2,(long)*(int *)(local_188 + 4));
          }
          uVar74 = 0x11;
          *(byte *)((long)param_1 + 0xce) = *(byte *)((long)param_1 + 0xce) & 0xfc | 1;
          goto LAB_00486f40;
        }
      }
      uVar45 = 0;
      break;
    case 3:
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      lVar41 = *(long *)(lVar46 + 0x30);
      if (*(char *)(lVar41 + 0x58) == '\0') {
        lVar57 = *(long *)(lVar41 + 0x38);
        lVar36 = *(long *)(lVar57 + 8);
        *(long *)(lVar41 + 0x38) = lVar36;
        *(undefined8 *)(lVar57 + 8) = 0;
        if (*(long *)(lVar41 + 0x40) == 0) {
          sqlite3DbFreeNN();
          lVar36 = *(long *)(lVar41 + 0x38);
        }
        if (lVar36 == 0) {
LAB_0048c402:
          *(undefined4 *)(lVar46 + 0x20) = 0;
          goto LAB_00486c28;
        }
      }
      else {
        auVar21._12_4_ = 0;
        auVar21._0_12_ = auVar23;
        _local_b8 = auVar21 << 0x20;
        uVar31 = vdbeMergeEngineStep(*(undefined8 *)(lVar41 + 0x18),local_b8);
        if (uVar31 != 0) {
          *(undefined4 *)(lVar46 + 0x20) = 0;
          goto LAB_00486c1e;
        }
        if (local_b8._0_4_ != 0) goto LAB_0048c402;
      }
      *(undefined4 *)(lVar46 + 0x20) = 0;
LAB_004876b0:
      *(undefined1 *)(lVar46 + 2) = 0;
      piVar61 = (int *)((long)param_1 + (ulong)*(ushort *)(local_188 + 2) * 4 + 0xd8);
      *piVar61 = *piVar61 + 1;
LAB_004876c6:
      uVar31 = 0;
      goto switchD_004863a7_caseD_b;
    case 4:
    case 5:
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      uVar31 = (**(code **)(local_188 + 0x10))
                         (*(undefined8 *)(lVar46 + 0x30),*(undefined4 *)(local_188 + 0xc));
      *(undefined4 *)(lVar46 + 0x20) = 0;
      if (uVar31 == 0) goto LAB_004876b0;
LAB_00486c1e:
      uVar74 = (ulong)uVar31;
      if (uVar31 == 0x65) {
LAB_00486c28:
        *(undefined1 *)(lVar46 + 2) = 1;
        uVar31 = 0;
        goto LAB_00486c30;
      }
      goto LAB_00486f40;
    case 6:
      uStack_70 = 0xffffffff;
      local_78._0_4_ = 0;
      local_78._4_4_ = 0xffffffff;
      uVar31 = sqlite3Checkpoint(puVar2,*(undefined4 *)(local_188 + 4),
                                 *(undefined4 *)(local_188 + 8));
      uVar74 = (ulong)uVar31;
      if (uVar31 != 0) {
        if (uVar31 != 5) goto LAB_00486f40;
        local_78._0_4_ = 1;
      }
      piVar61 = (int *)&local_78;
      plVar52 = local_180 + (long)*(int *)(local_188 + 0xc) * 7;
      do {
        if ((*(byte *)((long)plVar52 + 9) & 0x24) == 0) {
          *plVar52 = (long)*piVar61;
          *(undefined2 *)(plVar52 + 1) = 4;
        }
        else {
          vdbeReleaseAndSetInt64();
        }
        piVar61 = piVar61 + 1;
        plVar52 = plVar52 + 7;
      } while (&iStack_6c != piVar61);
      goto LAB_0048ad70;
    case 7:
      lVar46 = (long)*(int *)(local_188 + 8) * 0x38 + param_1[0xe];
      if ((*(byte *)(lVar46 + 9) & 0x24) == 0) {
        *(undefined2 *)(lVar46 + 8) = 4;
      }
      else {
        lVar46 = out2PrereleaseWithClear(lVar46);
      }
      lVar41 = *(long *)((long)*(int *)(local_188 + 4) * 0x20 + puVar2[4] + 8);
      plVar52 = (long *)**(long **)(lVar41 + 8);
      bVar78 = *(byte *)((long)plVar52 + 9);
      uVar34 = (uint)bVar78;
      uVar29 = *(uint *)(local_188 + 0xc);
      if (*(uint *)(local_188 + 0xc) == 0xffffffff) {
        uVar29 = uVar34;
      }
      if ((*(byte *)((long)plVar52 + 0x15) < 3) &&
         ((*(long *)plVar52[10] == 0 || (plVar52[0xc] < 1)))) {
        if (*(char *)((long)plVar52 + 0x13) == '\0') {
          if (uVar29 == 5) goto LAB_0048ca6c;
        }
        else if (uVar29 == 5) goto LAB_0048d5f7;
        uVar34 = uVar29;
        if ((uVar29 == bVar78) || (bVar78 != 5)) goto LAB_00487e9e;
        if ((*(char *)((long)puVar2 + 0x61) == '\0') || (1 < *(int *)((long)puVar2 + 0xd4))) {
          pcVar58 = "out of";
LAB_0048f2d9:
          pcVar72 = "cannot change %s wal mode from within a transaction";
          goto LAB_0048c886;
        }
        if (plVar52[0x24] == 0) {
          auVar22._12_4_ = 0;
          auVar22._0_12_ = stack0xffffffffffffff4c;
          _local_b8 = auVar22 << 0x20;
          uVar31 = pagerLockDb(plVar52,1);
          uVar73 = 5;
          if (uVar31 == 0) {
            uVar31 = (**(code **)(*plVar52 + 0x38))(*plVar52,plVar52[0x25],0);
            if (uVar31 == 0) {
              if (local_b8._0_4_ != 0) {
                uVar31 = pagerOpenWal(plVar52);
                if (uVar31 != 0) goto LAB_00487ea5;
              }
              if (plVar52[0x24] != 0) goto LAB_0048d089;
              goto LAB_0048ef42;
            }
          }
        }
        else {
LAB_0048d089:
          uVar73 = 5;
          uVar31 = pagerLockDb(plVar52,4);
          if (uVar31 == 0) {
            uVar31 = sqlite3WalClose(plVar52[0x24],puVar2,*(undefined1 *)((long)plVar52 + 0xf));
            plVar52[0x24] = 0;
            pagerFixMaplimit(plVar52);
            if (uVar31 == 0) {
LAB_0048ef42:
              sqlite3PagerSetJournalMode(plVar52,uVar29);
              uVar50 = 1;
              goto LAB_0048cb0b;
            }
            if ((char)plVar52[1] != '\0') goto LAB_00487ea5;
          }
          pagerUnlockDb(plVar52,1);
        }
      }
      else {
        if ((*(char *)((long)plVar52 + 0x13) == '\0') && (bVar78 == 5)) {
LAB_0048ca6c:
          if ((char *)plVar52[0x1a] != (char *)0x0) {
            sVar37 = strlen((char *)plVar52[0x1a]);
            if ((((sVar37 & 0x3fffffff) != 0) && (*(char *)((long)plVar52 + 0x11) == '\0')) &&
               (((char)plVar52[1] != '\0' ||
                ((1 < **(int **)plVar52[9] && (*(long *)(*(int **)plVar52[9] + 0x1a) != 0)))))) {
              if (bVar78 == 5) {
                uVar34 = 5;
                goto LAB_00487e9e;
              }
              if ((*(char *)((long)puVar2 + 0x61) == '\0') || (1 < *(int *)((long)puVar2 + 0xd4))) {
                pcVar58 = "into";
                goto LAB_0048f2d9;
              }
              if (bVar78 == 4) {
                sqlite3PagerSetJournalMode(plVar52,2);
              }
              uVar73 = (uint)bVar78;
              if (uVar31 != 0) goto LAB_00487ea5;
              uVar34 = 5;
              uVar50 = 2;
LAB_0048cb0b:
              uVar31 = sqlite3BtreeSetVersion(lVar41,uVar50);
              goto LAB_00487e9e;
            }
          }
LAB_0048d5f7:
          uVar34 = (uint)bVar78;
        }
LAB_00487e9e:
        uVar73 = (uint)bVar78;
        if (uVar31 == 0) {
          uVar73 = uVar34;
        }
      }
LAB_00487ea5:
      iVar30 = sqlite3PagerSetJournalMode(plVar52,uVar73);
      *(undefined2 *)(lVar46 + 8) = 0xa02;
      if (iVar30 == 6) {
        *(undefined8 *)(lVar46 + 0x10) = 0;
LAB_0048e323:
        uVar29 = 0;
      }
      else {
        pcVar58 = (&azModeName_37)[iVar30];
        *(char **)(lVar46 + 0x10) = pcVar58;
        if (pcVar58 == (char *)0x0) goto LAB_0048e323;
        sVar37 = strlen(pcVar58);
        uVar29 = (uint)sVar37 & 0x3fffffff;
      }
      uVar74 = (ulong)uVar31;
      *(uint *)(lVar46 + 0xc) = uVar29;
      *(undefined1 *)(lVar46 + 10) = 1;
      if (cVar25 != '\x01') {
        sqlite3VdbeMemTranslate();
        uVar74 = (ulong)uVar31;
      }
      goto LAB_00487df5;
    case 8:
      uVar31 = sqlite3RunVacuum(param_1 + 0x16,puVar2,*(undefined4 *)(local_188 + 4));
      uVar74 = (ulong)uVar31;
      goto LAB_00487df5;
    case 9:
      puVar69 = (undefined8 *)param_1[0xf];
      puVar42 = local_180 + (long)*(int *)(local_188 + 0xc) * 7;
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      uVar1 = *(undefined4 *)puVar42;
      plVar52 = *(long **)(lVar46 + 0x30);
      plVar62 = (long *)*plVar52;
      lVar41 = *plVar62;
      if (0 < (int)puVar42[7]) {
        puVar43 = puVar42 + 0xe;
        puVar42 = puVar69 + (ulong)((int)puVar42[7] - 1) + 1;
        do {
          *puVar69 = puVar43;
          puVar69 = puVar69 + 1;
          puVar43 = puVar43 + 7;
        } while (puVar42 != puVar69);
      }
      uVar31 = (**(code **)(lVar41 + 0x40))(plVar52,uVar1,*(undefined8 *)(local_188 + 0x10));
      lVar57 = plVar62[2];
      if (lVar57 != 0) {
        uVar45 = *param_1;
        if (param_1[0x16] != 0) {
          sqlite3DbFreeNN(uVar45,param_1[0x16]);
          lVar57 = plVar62[2];
        }
        uVar45 = sqlite3DbStrDup(uVar45,lVar57);
        lVar57 = plVar62[2];
        param_1[0x16] = uVar45;
        sqlite3_free(lVar57);
        plVar62[2] = 0;
      }
      uVar74 = (ulong)uVar31;
      if (uVar31 == 0) {
        iVar32 = (**(code **)(lVar41 + 0x50))();
        *(undefined1 *)(lVar46 + 2) = 0;
        uVar45 = 0;
        if (iVar32 != 0) goto LAB_004865c0;
        goto LAB_00486be0;
      }
      goto LAB_00486f40;
    case 10:
      auVar15._8_8_ = 0;
      auVar15._0_8_ = stack0xffffffffffffff50;
      _local_b8 = auVar15 << 0x40;
      if (*(char *)((long)puVar2 + 99) != '\0') goto LAB_0048814e;
      plVar52 = *(long **)(*(long *)(local_188 + 0x10) + 0x10);
      if ((plVar52 == (long *)0x0) || (lVar46 = *plVar52, lVar46 == 0)) {
        uVar74 = 6;
        cVar25 = '\0';
        goto LAB_00486f49;
      }
      pcVar48 = *(code **)(lVar46 + 0x68);
      if (pcVar48 != (code *)0x0) {
        uVar26 = *(undefined1 *)(puVar2 + 0xd);
        puVar69 = (undefined8 *)param_1[0xf];
        if (0 < *(int *)(local_188 + 8)) {
          puVar42 = puVar69 + *(int *)(local_188 + 8);
          puVar43 = local_180 + (long)*(int *)(local_188 + 0xc) * 7;
          do {
            *puVar69 = puVar43;
            puVar69 = puVar69 + 1;
            puVar43 = puVar43 + 7;
          } while (puVar42 != puVar69);
          pcVar48 = *(code **)(lVar46 + 0x68);
        }
        *(char *)(puVar2 + 0xd) = (char)*(undefined2 *)(local_188 + 2);
        uVar31 = (*pcVar48)();
        *(undefined1 *)(puVar2 + 0xd) = uVar26;
        lVar46 = plVar52[2];
        if (lVar46 != 0) {
          uVar45 = *param_1;
          if (param_1[0x16] != 0) {
            sqlite3DbFreeNN(uVar45,param_1[0x16]);
            lVar46 = plVar52[2];
          }
          uVar45 = sqlite3DbStrDup(uVar45,lVar46);
          param_1[0x16] = uVar45;
          sqlite3_free();
          plVar52[2] = 0;
        }
        uVar74 = (ulong)uVar31;
        if (uVar31 == 0) {
          uVar40 = param_1[8];
          if (*(int *)(local_188 + 4) == 0) {
            param_1[8] = uVar40 + 1;
          }
          else {
            puVar2[7] = local_b8._0_8_;
            param_1[8] = uVar40 + 1;
          }
        }
        else {
          if (((char)uVar31 != '\x13') || (*(char *)(*(long *)(local_188 + 0x10) + 0x1c) == '\0')) {
            param_1[8] = param_1[8] + 1;
            cVar25 = *(char *)((long)puVar2 + 99);
            goto LAB_00486f49;
          }
          sVar76 = *(short *)(local_188 + 2);
          if (sVar76 != 4) {
            if (sVar76 == 5) {
              sVar76 = 2;
            }
            *(char *)((long)param_1 + 0xca) = (char)sVar76;
            cVar25 = *(char *)((long)puVar2 + 99);
            goto LAB_00486f49;
          }
        }
        uVar45 = 0;
      }
      break;
    case 0xb:
      goto switchD_004863a7_caseD_b;
    case 0xc:
      iVar32 = *(int *)(local_188 + 4);
      *(undefined2 *)(local_180 + (long)iVar32 * 7 + 1) = 4;
      local_180[(long)iVar32 * 7] =
           (long)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
      goto LAB_004865c0;
    case 0xd:
      iVar32 = *(int *)(local_188 + 0xc);
      iVar30 = *(int *)(local_188 + 4);
      *(undefined2 *)(local_180 + (long)iVar30 * 7 + 1) = 4;
      local_180[(long)iVar30 * 7] = (long)(iVar32 + -1);
      iVar32 = *(int *)(local_188 + 8);
      iVar30 = iVar32;
joined_r0x00486d05:
      lVar46 = (long)iVar32;
      uVar45 = uVar74;
      if (iVar30 != 0) goto LAB_004865c4;
      break;
    case 0xe:
      plVar52 = local_180 + (long)*(int *)(local_188 + 4) * 7;
      *(undefined2 *)(plVar52 + 1) = 4;
      lVar46 = *plVar52;
      *plVar52 = (long)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
      local_188 = local_178 + (long)(int)lVar46 * 0x18;
      break;
    case 0xf:
      puVar69 = local_180 + (long)*(int *)(local_188 + 4) * 7;
      uVar55 = *(ushort *)(puVar69 + 1);
      if ((uVar55 & 4) == 0) {
        applyAffinity(puVar69,0x43,cVar25);
        uVar55 = *(ushort *)(puVar69 + 1);
        uVar74 = uVar74 & 0xffffffff;
        if ((uVar55 & 4) == 0) {
          lVar46 = (long)*(int *)(local_188 + 8);
          if (*(int *)(local_188 + 8) != 0) goto LAB_004865c4;
          uVar45 = (ulong)(uint)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
          if (*(char *)((long)puVar2 + 99) != '\0') goto LAB_004864bc;
          uVar74 = 0x14;
          iVar28 = 0x14;
          uVar51 = param_1[0x16];
          goto joined_r0x0048ec6e;
        }
      }
      *(ushort *)(puVar69 + 1) = uVar55 & 0x3e40 | 4;
      uVar45 = uVar74;
      break;
    case 0x10:
      if (iVar28 < 0) {
        local_188 = local_178 + ((long)*(int *)(local_188 + 4) * 3 + -3) * 8;
      }
      else if (iVar28 == 0) {
        local_188 = local_178 + ((long)*(int *)(local_188 + 8) * 3 + -3) * 8;
      }
      else {
        local_188 = local_178 + ((long)*(int *)(local_188 + 0xc) * 3 + -3) * 8;
      }
      break;
    case 0x11:
      if (param_1[0x21] == 0) {
        iVar32 = *(int *)(param_1[0x12] + 4);
        if (iVar32 != *(int *)(local_188 + 4)) goto LAB_0048a537;
      }
      else {
        uVar31 = (int)((long)((long)local_188 - param_1[0x12]) >> 3) * -0x55555555;
        uVar29 = uVar31 & 7;
        pbVar77 = (byte *)((ulong)(uVar31 >> 3) + *(long *)(param_1[0x21] + 0x30));
        bVar78 = *pbVar77;
        if ((bVar78 >> uVar29 & 1) == 0) {
          *pbVar77 = bVar78 | (byte)(1 << (sbyte)uVar29);
          iVar32 = *(int *)(param_1[0x12] + 4);
LAB_0048a537:
          *(int *)(local_188 + 4) = iVar32;
          break;
        }
      }
LAB_004865c0:
      lVar46 = (long)*(int *)(local_188 + 8);
      uVar74 = uVar45;
LAB_004865c4:
      local_188 = local_178 + (lVar46 * 3 + -3) * 8;
      uVar45 = uVar74;
      break;
    case 0x12:
      iVar32 = sqlite3VdbeBooleanValue
                         (local_180 + (long)*(int *)(local_188 + 4) * 7,
                          *(undefined4 *)(local_188 + 0xc));
      uVar45 = uVar74 & 0xffffffff;
      if (iVar32 != 0) goto LAB_004865c0;
      break;
    case 0x13:
      puVar38 = local_180 + (long)*(int *)(local_188 + 8) * 7;
      if ((*(byte *)(local_180 + (long)*(int *)(local_188 + 4) * 7 + 1) & 1) == 0) {
        iVar32 = sqlite3VdbeBooleanValue(local_180 + (long)*(int *)(local_188 + 4) * 7,0);
        if ((*(byte *)((long)puVar38 + 9) & 0x24) == 0) {
          *puVar38 = (ulong)(iVar32 == 0);
          *(undefined2 *)(puVar38 + 1) = 4;
          uVar45 = uVar74 & 0xffffffff;
        }
        else {
          vdbeReleaseAndSetInt64();
          uVar45 = uVar74 & 0xffffffff;
        }
      }
      else if ((*(byte *)((long)puVar38 + 9) & 0x24) == 0) {
        *(undefined2 *)(puVar38 + 1) = 1;
      }
      else {
        vdbeMemClearExternAndSetNull();
        uVar45 = uVar74 & 0xffffffff;
      }
      break;
    case 0x14:
      iVar32 = sqlite3VdbeBooleanValue
                         (local_180 + (long)*(int *)(local_188 + 4) * 7,
                          *(int *)(local_188 + 0xc) == 0);
      uVar74 = uVar74 & 0xffffffff;
      goto joined_r0x004898be;
    case 0x15:
      if (((*(ushort *)(local_180 + (long)*(int *)(local_188 + 4) * 7 + 1) & 1) != 0) ||
         (*(uint *)(local_188 + 0xc) ==
          (uint)(byte)aType_70[*(ushort *)(local_180 + (long)*(int *)(local_188 + 4) * 7 + 1) & 0x3f
                              ])) goto LAB_004865c0;
      break;
    case 0x16:
      if (*(char *)(*(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8) + 2) != '\0') {
        if ((*(byte *)((long)local_180 + (long)*(int *)(local_188 + 0xc) * 0x38 + 9) & 0x24) == 0) {
          lVar46 = (long)*(int *)(local_188 + 8);
          *(undefined2 *)(local_180 + (long)*(int *)(local_188 + 0xc) * 7 + 1) = 1;
        }
        else {
          vdbeMemClearExternAndSetNull();
          lVar46 = (long)*(int *)(local_188 + 8);
          uVar74 = uVar74 & 0xffffffff;
        }
        goto LAB_004865c4;
      }
      break;
    case 0x17:
    case 0x18:
    case 0x19:
    case 0x1a:
      uVar31 = (uint)bVar78;
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      *(undefined2 *)(lVar46 + 2) = 0;
      iVar30 = *(int *)(local_188 + 0xc);
      *(undefined4 *)(lVar46 + 0x20) = 0;
      pdVar64 = (double *)(local_180 + (long)iVar30 * 7);
      if (*(char *)(lVar46 + 4) == '\0') {
        bVar53 = *(byte *)(*(long *)(lVar46 + 0x30) + 3);
        local_a8._0_2_ = (short)*(undefined4 *)(local_188 + 0x10);
        _local_a8 = CONCAT142(auVar24,local_a8._0_2_);
        auVar16 = _local_a8;
        stack0xffffffffffffff50 = (ulong)pdVar64;
        local_b8._0_8_ = *(undefined8 *)(lVar46 + 0x38);
        stack0xffffffffffffff5f = auVar14._7_9_;
        local_a8._0_6_ = auVar16._0_6_;
        local_a8[6] = 0;
        local_a8[2] = (-((bVar78 - 0x17 & 1) == 0) & 2U) - 1;
        uVar29 = sqlite3BtreeIndexMoveto(*(long *)(lVar46 + 0x30),local_b8,&local_f8);
        uVar74 = (ulong)uVar29;
        if (uVar29 != 0) goto LAB_00486f40;
        bVar80 = false;
        if ((bVar53 & 2) == 0) {
LAB_00486aa7:
          if ((int)uVar31 < 0x19) {
            pcVar58 = *(char **)(lVar46 + 0x30);
            if (((int)(uint)local_f8 < 1) && (((uint)local_f8 != 0 || (uVar31 != 0x17)))) {
              if (*pcVar58 != '\0') goto LAB_0048baa5;
            }
            else {
              pcVar58[1] = pcVar58[1] & 0xf1;
              pcVar58[0x46] = '\0';
              pcVar58[0x47] = '\0';
              if (((*pcVar58 != '\0') || (*(short *)(pcVar58 + 0x56) == 0)) ||
                 (*(char *)(*(long *)(pcVar58 + 0x88) + 8) == '\0')) {
                uVar31 = btreePrevious_constprop_0();
                goto joined_r0x0048de0a;
              }
              *(short *)(pcVar58 + 0x56) = *(short *)(pcVar58 + 0x56) + -1;
            }
          }
          else if (((int)(uint)local_f8 < 0) || (((uint)local_f8 == 0 && (uVar31 == 0x1a)))) {
            uVar31 = sqlite3BtreeNext(*(undefined8 *)(lVar46 + 0x30),0);
joined_r0x0048de0a:
            if (uVar31 != 0) {
              if (uVar31 != 0x65) goto LAB_0048daee;
              goto LAB_0048baa5;
            }
          }
          if (!bVar80) goto LAB_00486ad3;
        }
        else {
          bVar80 = true;
          if (local_a8[6] != '\0') goto LAB_00486aa7;
          if ((uint)local_f8 != 0) {
LAB_0048baa5:
            uVar45 = 0;
            goto LAB_004865c0;
          }
        }
        local_188 = local_188 + 0x18;
      }
      else {
        uVar55 = *(ushort *)(pdVar64 + 1);
        if ((uVar55 & 0x2e) == 2) {
          applyNumericAffinity(pdVar64,0);
        }
        lVar41 = sqlite3VdbeIntValue();
        dVar82 = pdVar64[1];
        *(ushort *)(pdVar64 + 1) = uVar55;
        if (((ulong)dVar82 & 0x24) != 0) {
LAB_0048cf62:
          uVar29 = sqlite3BtreeTableMoveto(*(undefined8 *)(lVar46 + 0x30),lVar41,0);
          uVar74 = (ulong)uVar29;
          *(long *)(lVar46 + 0x50) = lVar41;
          bVar80 = false;
          if (uVar29 == 0) goto LAB_00486aa7;
          goto LAB_00486f40;
        }
        uVar29 = (uint)bVar78;
        if (((ulong)dVar82 & 8) != 0) {
          if ((double)lVar41 < *pdVar64) {
            uVar31 = uVar29 + (bVar78 & 1);
          }
          else {
            uVar31 = uVar29 - ((bVar78 & 1) == 0);
            if ((double)lVar41 <= *pdVar64) {
              uVar31 = uVar29;
            }
          }
          goto LAB_0048cf62;
        }
        uVar45 = uVar74 & 0xffffffff;
        if ((uVar29 != 0x18 && 0x17 < bVar78) || (((ulong)dVar82 & 1) != 0)) goto LAB_004865c0;
        uVar31 = sqlite3BtreeLast(*(undefined8 *)(lVar46 + 0x30),&local_f8);
        uVar74 = (ulong)uVar31;
        if (uVar31 != 0) goto LAB_00486f40;
        if ((uint)local_f8 != 0) goto LAB_0048baa5;
      }
LAB_00486ad3:
      uVar45 = 0;
      break;
    case 0x1b:
      if (*(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8) == 0)
      goto switchD_004863a7_caseD_b;
      break;
    case 0x1c:
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      if ((int)(uint)*(ushort *)(lVar46 + 6) < *(int *)(local_188 + 0x10)) {
        local_a8[2] = 0;
        local_a8._0_2_ = (ushort)*(int *)(local_188 + 0x10);
        stack0xffffffffffffff50 = (ulong)(local_180 + (long)*(int *)(local_188 + 0xc) * 7);
        local_b8._0_8_ = *(undefined8 *)(lVar46 + 0x38);
LAB_00489f33:
        bVar80 = false;
        uVar31 = sqlite3BtreeIndexMoveto(*(undefined8 *)(lVar46 + 0x30),local_b8,&local_f8);
        uVar74 = (ulong)uVar31;
        goto LAB_00486b92;
      }
      break;
    case 0x1d:
    case 0x1e:
    case 0x1f:
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      puVar69 = local_180 + (long)*(int *)(local_188 + 0xc) * 7;
      uVar31 = *(uint *)(local_188 + 0x10);
      if ((int)uVar31 < 1) {
        if ((*(byte *)((long)puVar69 + 9) & 0x40) != 0) {
          iVar30 = sqlite3VdbeMemExpandBlob(puVar69);
          if (iVar30 != 0) goto LAB_0048814e;
        }
        puVar35 = (undefined1 *)sqlite3VdbeAllocUnpackedRecord(*(undefined8 *)(lVar46 + 0x38));
        if (puVar35 == (undefined1 *)0x0) goto LAB_0048814e;
        sqlite3VdbeRecordUnpack
                  (*(undefined8 *)(lVar46 + 0x38),*(undefined4 *)((long)puVar69 + 0xc),puVar69[2]);
        puVar35[0x12] = 0;
        if (*local_188 == 0x1d) {
          uVar29 = (uint)*(ushort *)(puVar35 + 0x10);
          puVar66 = puVar35;
          goto LAB_0048bee0;
        }
        bVar80 = false;
        uVar31 = sqlite3BtreeIndexMoveto(*(undefined8 *)(lVar46 + 0x30),puVar35,&local_f8);
      }
      else {
        uVar29 = uVar31 & 0xffff;
        local_a8[2] = 0;
        local_a8._0_2_ = (ushort)uVar31;
        stack0xffffffffffffff50 = (ulong)puVar69;
        local_b8._0_8_ = *(undefined8 *)(lVar46 + 0x38);
        if (bVar78 != 0x1d) goto LAB_00489f33;
        puVar66 = local_b8;
        puVar35 = (undefined1 *)0x0;
LAB_0048bee0:
        if ((short)uVar29 != 0) {
          pbVar77 = (byte *)(*(long *)(puVar66 + 8) + 8);
          do {
            if ((*pbVar77 & 1) != 0) {
              bVar80 = true;
              goto LAB_0048bf18;
            }
            pbVar77 = pbVar77 + 0x38;
          } while ((byte *)(*(long *)(puVar66 + 8) + 0x40 + (ulong)(uVar29 - 1) * 0x38) != pbVar77);
        }
        bVar80 = false;
LAB_0048bf18:
        uVar31 = sqlite3BtreeIndexMoveto(*(undefined8 *)(lVar46 + 0x30),puVar66,&local_f8);
        uVar74 = (ulong)uVar31;
        if (puVar35 == (undefined1 *)0x0) goto LAB_00486b92;
      }
      sqlite3DbFreeNN(puVar2,puVar35);
      uVar74 = (ulong)uVar31;
LAB_00486b92:
      if ((int)uVar74 == 0) {
        *(undefined1 *)(lVar46 + 3) = 0;
        *(undefined4 *)(lVar46 + 0x20) = 0;
        *(uint *)(lVar46 + 0x24) = (uint)local_f8;
        *(bool *)(lVar46 + 2) = (uint)local_f8 != 0;
        uVar45 = uVar74;
        if (*local_188 == 0x1f) {
          if ((uint)local_f8 == 0) goto LAB_004865c0;
        }
        else {
          if ((uint)local_f8 != 0 || bVar80) goto LAB_004865c0;
          if (*local_188 == 0x1c) {
            *(short *)(lVar46 + 6) = (short)*(undefined4 *)(local_188 + 0x10);
          }
        }
        goto LAB_00486be0;
      }
      goto LAB_00486f40;
    case 0x20:
      pauVar39 = (undefined1 (*) [16])(local_180 + (long)*(int *)(local_188 + 0xc) * 7);
      if ((*(byte *)((long)*pauVar39 + 8) & 0x24) != 0) goto LAB_00487bbe;
      _local_b8 = *pauVar39;
      _local_a8 = pauVar39[1];
      local_98 = pauVar39[2];
      local_88 = *(undefined8 *)pauVar39[3];
      applyAffinity(local_b8,0x43,cVar25);
      if ((local_b8[8] & 4) == 0) {
        lVar46 = (long)*(int *)(local_188 + 8);
        uVar74 = uVar74 & 0xffffffff;
        goto LAB_004865c4;
      }
      uVar50 = local_b8._0_8_;
      goto LAB_00487bc9;
    case 0x21:
      pauVar39 = (undefined1 (*) [16])(local_180 + (long)*(int *)(local_188 + 0xc) * 7);
LAB_00487bbe:
      uVar50 = *(undefined8 *)*pauVar39;
LAB_00487bc9:
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      auVar10._12_4_ = 0;
      auVar10._0_12_ = stack0xffffffffffffff4c;
      _local_b8 = auVar10 << 0x20;
      uVar31 = sqlite3BtreeTableMoveto(*(undefined8 *)(lVar46 + 0x30),uVar50,0);
      *(undefined4 *)(lVar46 + 0x20) = 0;
      *(undefined2 *)(lVar46 + 2) = 0;
      uVar74 = (ulong)uVar31;
      *(undefined8 *)(lVar46 + 0x50) = uVar50;
      *(undefined4 *)(lVar46 + 0x24) = local_b8._0_4_;
      if (local_b8._0_4_ == 0) {
LAB_00487cb3:
        if ((int)uVar74 == 0) {
LAB_00487cbc:
          uVar45 = 0;
          break;
        }
      }
      else {
        lVar46 = (long)*(int *)(local_188 + 8);
        if (*(int *)(local_188 + 8) != 0) goto LAB_004865c4;
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1665a,
                    "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
        uVar74 = 0xb;
      }
      goto LAB_00486f40;
    case 0x22:
    case 0x87:
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      auVar8._12_4_ = 0;
      auVar8._0_12_ = auVar23;
      _local_b8 = auVar8 << 0x20;
      if ((bVar78 != 0x87) ||
         (*(undefined4 *)(lVar46 + 0x24) = 0xffffffff, **(char **)(lVar46 + 0x30) != '\0')) {
        uVar31 = sqlite3BtreeLast(*(char **)(lVar46 + 0x30),local_b8);
        *(undefined1 *)(lVar46 + 3) = 0;
        *(undefined4 *)(lVar46 + 0x20) = 0;
        uVar74 = (ulong)uVar31;
        *(char *)(lVar46 + 2) = local_b8[0];
        if (uVar31 != 0) goto LAB_00486f40;
        iVar32 = *(int *)(local_188 + 8);
        uVar45 = uVar74;
        iVar30 = local_b8._0_4_;
        if (0 < iVar32) goto joined_r0x00486d05;
      }
      break;
    case 0x23:
      pcVar58 = *(char **)(*(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8) + 0x30);
      uVar31 = moveToRoot();
      uVar74 = (ulong)uVar31;
      if (uVar31 == 0) {
        uVar31 = moveToLeftmost();
        uVar74 = (ulong)uVar31;
        if (uVar31 == 0) {
          if ((*pcVar58 == '\0') && (*(char *)(*(long *)(pcVar58 + 0x88) + 8) != '\0')) {
            uVar40 = (ulong)*(ushort *)(*(long *)(pcVar58 + 0x88) + 0x18);
            if ('\0' < pcVar58[0x54]) {
              plVar52 = (long *)(pcVar58 + 0x90);
              do {
                lVar46 = *plVar52;
                plVar52 = plVar52 + 1;
                uVar40 = uVar40 * *(ushort *)(lVar46 + 0x18);
              } while ((long *)(pcVar58 + (ulong)((int)pcVar58[0x54] - 1) * 8 + 0x98) != plVar52);
              if ((long)uVar40 < 0) goto LAB_0048ad70;
            }
            sVar76 = sqlite3LogEst();
            uVar45 = uVar74;
            if ((int)sVar76 < *(int *)(local_188 + 0xc)) goto LAB_004865c0;
            goto LAB_0048ad70;
          }
          goto LAB_00486be0;
        }
      }
      else if (uVar31 == 0x10) goto LAB_004869d0;
      goto LAB_00486f40;
    case 0x24:
    case 0x25:
      *(int *)(param_1 + 0x1c) = (int)param_1[0x1c] + 1;
    case 0x26:
      pcVar58 = *(char **)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      if (*pcVar58 == '\x01') {
        lVar46 = *(long *)(pcVar58 + 0x30);
        if (*(char *)(lVar46 + 0x58) == '\0') {
          if (*(long *)(lVar46 + 0x38) == 0) {
            pcVar58[2] = '\x01';
LAB_004869d0:
            lVar46 = (long)*(int *)(local_188 + 8);
            uVar74 = 0;
            goto LAB_004865c4;
          }
          uVar31 = vdbeSorterSort(lVar46 + 0x60,lVar46 + 0x38);
          uVar74 = (ulong)uVar31;
          if (uVar31 != 0) {
            uVar45 = (ulong)(uint)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
            if (*(char *)((long)puVar2 + 99) != '\0') goto LAB_004864bc;
            goto LAB_0048ed16;
          }
          pcVar58[2] = '\0';
          uVar45 = uVar74;
          break;
        }
        *(undefined1 *)(lVar46 + 0x58) = 1;
        uVar31 = vdbeSorterListToPMA(lVar46 + 0x60,lVar46 + 0x38);
        uVar74 = (ulong)uVar31;
        if (uVar31 == 0) {
          uVar31 = vdbeSorterMergeTreeBuild(lVar46,local_b8);
          uVar50 = local_b8._0_8_;
          if (uVar31 == 0) {
            uVar31 = vdbeMergeEngineInit_constprop_0(lVar46 + 0x60,local_b8._0_8_);
            *(undefined8 *)(lVar46 + 0x18) = uVar50;
            if (uVar31 == 0) goto LAB_0048bd38;
            sqlite3_free(0);
            cVar25 = *(char *)((long)puVar2 + 99);
            uVar74 = (ulong)uVar31;
          }
          else if ((int *)local_b8._0_8_ == (int *)0x0) {
            sqlite3_free(0);
            cVar25 = *(char *)((long)puVar2 + 99);
            uVar74 = (ulong)uVar31;
          }
          else {
            if (0 < *(int *)local_b8._0_8_) {
              lVar46 = 0;
              do {
                lVar41 = lVar46 + 1;
                vdbePmaReaderClear(lVar46 * 0x50 + *(long *)(uVar50 + 0x18));
                lVar46 = lVar41;
              } while ((int)lVar41 < *(int *)uVar50);
            }
            sqlite3_free(uVar50);
            cVar25 = *(char *)((long)puVar2 + 99);
            uVar74 = (ulong)uVar31;
          }
          goto LAB_00486f49;
        }
      }
      else {
        uVar31 = moveToRoot();
        uVar74 = (ulong)uVar31;
        if (uVar31 != 0) {
          if (uVar31 == 0x10) {
            pcVar58[0x20] = '\0';
            pcVar58[0x21] = '\0';
            pcVar58[0x22] = '\0';
            pcVar58[0x23] = '\0';
            uVar74 = 0;
            pcVar58[2] = '\x01';
            pcVar58[3] = '\0';
            lVar46 = (long)*(int *)(local_188 + 8);
            goto LAB_004865c4;
          }
          pcVar58[3] = '\0';
          pcVar58[0x20] = '\0';
          pcVar58[0x21] = '\0';
          pcVar58[0x22] = '\0';
          pcVar58[0x23] = '\0';
          cVar25 = *(char *)((long)puVar2 + 99);
          goto LAB_00486f49;
        }
        uVar31 = moveToLeftmost();
        pcVar58[3] = '\0';
        pcVar58[0x20] = '\0';
        pcVar58[0x21] = '\0';
        pcVar58[0x22] = '\0';
        pcVar58[0x23] = '\0';
        uVar74 = (ulong)uVar31;
        if (uVar31 == 0) {
LAB_0048bd38:
          pcVar58[2] = '\0';
          goto LAB_0048ad70;
        }
      }
      goto LAB_00486f40;
    case 0x27:
    case 0x28:
    case 0x29:
    case 0x2a:
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      local_f8 = *(ulong *)(lVar46 + 0x38);
      local_e8._0_3_ = CONCAT12(-(bVar78 < 0x29),(short)*(undefined4 *)(local_188 + 0x10));
      uStack_f0 = local_180 + (long)*(int *)(local_188 + 0xc) * 7;
      lVar46 = *(long *)(lVar46 + 0x30);
      getCellInfo(lVar46);
      uVar31 = *(uint *)(lVar46 + 0x40);
      uVar45 = (ulong)uVar31;
      if (uVar45 - 1 < 0x7fffffff) {
        uVar50 = *(undefined8 *)(lVar46 + 0x38);
        uVar3 = local_b8._0_8_;
        stack0xffffffffffffff50 = 0;
        local_98._8_8_ = puVar2;
        auVar7._12_4_ = 0;
        auVar7._0_12_ = local_98._4_12_;
        local_98 = auVar7 << 0x20;
        uVar29 = (int)*(undefined8 *)(*(long *)(lVar46 + 0x88) + 0x58) - (int)uVar50;
        if ((int)uVar29 < 0) {
          uVar29 = 0;
        }
        local_a8._0_8_ = uVar50;
        if ((int)(uint)*(ushort *)(lVar46 + 0x44) < (int)uVar29) {
          uVar29 = (uint)*(ushort *)(lVar46 + 0x44);
        }
        if (uVar29 < uVar31) {
          uVar31 = sqlite3VdbeMemFromBtree(lVar46,0,uVar31);
          uVar74 = (ulong)uVar31;
          if (uVar31 != 0) goto LAB_00486f40;
          uVar45 = (ulong)uStack_ac;
          uVar50 = local_a8._0_8_;
        }
        else {
          uStack_ac = uVar31;
          stack0xffffffffffffff50 = 0x1010;
          _local_b8 = CONCAT28(stack0xffffffffffffff50,uVar3);
        }
        iVar32 = sqlite3VdbeRecordCompareWithSkip(uVar45,uVar50,&local_f8);
        if (((bStack_af & 0x24) != 0) || (local_98._0_4_ != 0)) {
          vdbeMemClear();
        }
        iVar30 = iVar32 + 1;
        if ((*local_188 & 1) != 0) {
          iVar30 = -iVar32;
        }
        if (0 < iVar30) goto LAB_004869d0;
        goto LAB_0048ad70;
      }
      uVar50 = 0x16b42;
LAB_0048ca32:
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar50,
                  "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
      uVar74 = 0xb;
      goto LAB_00486f40;
    case 0x2b:
    case 0x2c:
      iVar32 = sqlite3VdbeBooleanValue(local_180 + (long)*(int *)(local_188 + 4) * 7,2);
      iVar30 = sqlite3VdbeBooleanValue(local_180 + (long)*(int *)(local_188 + 8) * 7,2);
      iVar30 = iVar32 * 3 + iVar30;
      if (bVar78 == 0x2c) {
        bVar78 = and_logic_23[iVar30];
      }
      else {
        bVar78 = or_logic_22[iVar30];
      }
      puVar38 = local_180 + (long)*(int *)(local_188 + 0xc) * 7;
      uVar55 = (ushort)puVar38[1] & 0x3e40;
      uVar45 = uVar74 & 0xffffffff;
      if (bVar78 == 2) {
        *(ushort *)(puVar38 + 1) = uVar55 | 1;
      }
      else {
        *puVar38 = (ulong)bVar78;
        *(ushort *)(puVar38 + 1) = uVar55 | 4;
      }
      break;
    case 0x2d:
      iVar30 = *(int *)(local_188 + 4);
      uVar55 = *(ushort *)(local_180 + (long)iVar30 * 7 + 1);
      if ((uVar55 & 0x10) != 0) {
        puVar69 = (undefined8 *)local_180[(long)iVar30 * 7 + 2];
        uVar79 = *(ushort *)((long)puVar69 + 0x32);
        puVar42 = (undefined8 *)puVar69[2];
        if ((uVar79 & 2) == 0) {
          if ((uVar79 & 1) == 0) {
            puVar42 = (undefined8 *)rowSetEntrySort();
            puVar69[2] = puVar42;
          }
          *(ushort *)((long)puVar69 + 0x32) = uVar79 | 3;
        }
        if (puVar42 != (undefined8 *)0x0) {
          lVar46 = puVar42[1];
          uVar50 = *puVar42;
          puVar69[2] = lVar46;
          if (lVar46 == 0) {
            puVar42 = (undefined8 *)*puVar69;
            while (puVar42 != (undefined8 *)0x0) {
              puVar43 = (undefined8 *)*puVar42;
              sqlite3DbFreeNN(puVar69[1],puVar42);
              puVar42 = puVar43;
            }
            *puVar69 = 0;
            puVar69[5] = 0;
            *(undefined4 *)(puVar69 + 6) = 0x10000;
            *(undefined1 (*) [16])(puVar69 + 2) = (undefined1  [16])0x0;
          }
          puVar69 = local_180 + (long)*(int *)(local_188 + 0xc) * 7;
          if ((*(byte *)((long)puVar69 + 9) & 0x24) == 0) {
            *puVar69 = uVar50;
            *(undefined2 *)(puVar69 + 1) = 4;
          }
          else {
            vdbeReleaseAndSetInt64(puVar69,uVar50);
          }
          goto LAB_00486c30;
        }
      }
      if ((uVar55 & 0x2400) == 0) {
        *(undefined2 *)(local_180 + (long)iVar30 * 7 + 1) = 1;
      }
      else {
        vdbeMemClearExternAndSetNull();
      }
switchD_004863a7_caseD_b:
      local_188 = local_178 + ((long)*(int *)(local_188 + 8) * 3 + -3) * 8;
      goto LAB_00486c30;
    case 0x2e:
      iVar32 = *(int *)(local_188 + 0xc);
      iVar30 = *(int *)(local_188 + 0x10);
      puVar69 = local_180 + (long)*(int *)(local_188 + 4) * 7;
      if ((*(byte *)(puVar69 + 1) & 0x10) == 0) {
        iVar33 = sqlite3VdbeMemSetRowSet(puVar69);
        if (iVar33 != 0) goto LAB_0048814e;
      }
      if (iVar30 != 0) {
        iVar33 = sqlite3RowSetTest(puVar69[2],iVar30,local_180[(long)iVar32 * 7]);
        uVar45 = uVar74 & 0xffffffff;
        if (iVar33 != 0) goto LAB_004865c0;
        if (iVar30 < 0) break;
      }
      sqlite3RowSetInsert(puVar69[2],local_180[(long)iVar32 * 7]);
      uVar45 = uVar74 & 0xffffffff;
      break;
    case 0x2f:
      puVar69 = *(undefined8 **)(local_188 + 0x10);
      if ((*(short *)(local_188 + 2) != 0) && (uVar74 = param_1[0x21], uVar74 != 0)) {
        do {
          if (*(long *)(uVar74 + 0x38) == puVar69[4]) goto switchD_004863a7_caseD_57;
          uVar74 = *(ulong *)(uVar74 + 8);
        } while (uVar74 != 0);
      }
      iVar30 = (int)param_1[0x23];
      if (*(int *)(puVar2 + 0x16) <= iVar30) {
        sqlite3VdbeError(param_1,"too many levels of trigger recursion");
        goto LAB_0048c890;
      }
      local_180 = local_180 + (long)*(int *)(local_188 + 0xc) * 7;
      iVar33 = *(int *)(puVar69 + 2);
      lVar46 = (long)iVar33;
      if ((*(byte *)(local_180 + 1) & 0x10) == 0) {
        iVar67 = iVar33 + *(int *)((long)puVar69 + 0xc) + (uint)(iVar33 == 0);
        iVar54 = *(int *)(puVar69 + 1) + 7;
        iVar30 = *(int *)(puVar69 + 1) + 0xe;
        if (-1 < iVar54) {
          iVar30 = iVar54;
        }
        iVar30 = (iVar30 >> 3) + 0x78 + (iVar33 + iVar67 * 7) * 8;
        puVar42 = (undefined8 *)sqlite3DbMallocZero(puVar2,(long)iVar30);
        if (puVar42 == (undefined8 *)0x0) goto LAB_0048814e;
        if (((*(byte *)((long)local_180 + 9) & 0x24) != 0) || (*(int *)(local_180 + 4) != 0)) {
          vdbeMemClear(local_180);
        }
        *(int *)((long)local_180 + 0xc) = iVar30;
        uVar29 = *(uint *)(puVar69 + 2);
        *(undefined2 *)(local_180 + 1) = 0x410;
        lVar41 = (long)iVar67 * 0x38;
        local_180[6] = sqlite3VdbeFrameMemDel;
        uVar45 = param_1[0xe];
        local_180[2] = puVar42;
        *puVar42 = param_1;
        puVar42[4] = uVar45;
        uVar45 = param_1[0x10];
        puVar42[0xc] = CONCAT44(uVar29,iVar67);
        uVar74 = param_1[5];
        uVar1 = *(undefined4 *)((long)param_1 + 0x2c);
        uVar51 = param_1[0x13];
        puVar42[5] = uVar45;
        puVar42[2] = param_1[0x12];
        puVar42[7] = puVar69[4];
        local_180 = puVar42 + 0xf;
        puVar42[10] = CONCAT44((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555,uVar1);
        puVar42[0xb] = CONCAT44((int)uVar74,(int)uVar51);
        puVar43 = local_180;
        if (lVar41 == 0) {
          iVar30 = (int)param_1[0x23];
          lVar46 = (long)(int)uVar29;
        }
        else {
          do {
            puVar43[5] = puVar2;
            puVar44 = puVar43 + 7;
            *(undefined2 *)(puVar43 + 1) = 0x80;
            puVar43 = puVar44;
          } while (puVar42 + (long)iVar67 * 7 + 0xf != puVar44);
          iVar30 = (int)param_1[0x23];
          lVar46 = (long)(int)uVar29;
        }
      }
      else {
        puVar42 = (undefined8 *)local_180[2];
        iVar67 = *(int *)(puVar42 + 0xc);
        local_180 = puVar42 + 0xf;
        uVar29 = *(uint *)((long)puVar42 + 100);
        lVar41 = (long)iVar67 * 0x38;
      }
      *(int *)(param_1 + 0x23) = iVar30 + 1;
      uVar45 = param_1[8];
      puVar42[1] = param_1[0x21];
      puVar42[8] = puVar2[7];
      uVar50 = *(undefined8 *)(*param_1 + 0x78);
      uVar74 = param_1[0x25];
      puVar42[0xd] = uVar45;
      puVar42[0xe] = uVar50;
      puVar42[9] = uVar74;
      param_1[0xe] = (ulong)local_180;
      pvVar71 = (void *)(lVar41 + (long)local_180 + lVar46 * 8);
      iVar30 = *(int *)(puVar69 + 1);
      *(uint *)((long)param_1 + 0x2c) = uVar29 & 0xffff;
      iVar33 = iVar30 + 7;
      param_1[0x10] = lVar41 + (long)local_180;
      iVar30 = iVar30 + 0xe;
      if (-1 < iVar33) {
        iVar30 = iVar33;
      }
      param_1[0x21] = (ulong)puVar42;
      param_1[0x25] = 0;
      param_1[8] = 0;
      *(int *)(param_1 + 5) = iVar67;
      puVar42[6] = pvVar71;
      memset(pvVar71,0,(long)(iVar30 >> 3));
      local_178 = (byte *)*puVar69;
      uVar1 = *(undefined4 *)(puVar69 + 1);
      local_188 = local_178 + -0x18;
      param_1[0x12] = (ulong)local_178;
      *(undefined4 *)(param_1 + 0x13) = uVar1;
      goto LAB_00486c30;
    case 0x30:
      if (*(int *)(local_188 + 4) == 0) {
        uVar40 = param_1[0xb];
      }
      else {
        uVar40 = puVar2[0x5d];
      }
      if (uVar40 == 0) {
        lVar41 = puVar2[0x5e];
        goto joined_r0x004887d6;
      }
      break;
    case 0x31:
      lVar46 = local_180[(long)*(int *)(local_188 + 4) * 7];
      if (0 < lVar46) {
        local_180[(long)*(int *)(local_188 + 4) * 7] = lVar46 - *(int *)(local_188 + 0xc);
        lVar46 = (long)*(int *)(local_188 + 8);
        goto LAB_004865c4;
      }
      break;
    case 0x32:
      bVar78 = *(byte *)(local_180 + (long)*(int *)(local_188 + 4) * 7 + 1) & 1;
      goto joined_r0x0048de3b;
    case 0x33:
      if ((*(byte *)(local_180 + (long)*(int *)(local_188 + 4) * 7 + 1) & 1) == 0)
      goto LAB_004865c0;
      break;
    default:
      iVar28 = *(int *)(local_188 + 4);
      iVar32 = *(int *)(local_188 + 0xc);
      plVar52 = local_180 + (long)iVar28 * 7;
      uVar55 = *(ushort *)(plVar52 + 1);
      plVar62 = local_180 + (long)iVar32 * 7;
      uVar79 = *(ushort *)(plVar62 + 1);
      if ((uVar55 & uVar79 & 4) == 0) {
        uVar75 = *(ushort *)(local_188 + 2);
        if (((uVar55 | uVar79) & 1) == 0) {
          bVar78 = (byte)uVar75 & 0x47;
          if (bVar78 < 0x43) {
            if (bVar78 == 0x42) {
              if (((uVar55 & 2) == 0) && ((uVar55 & 0x2c) != 0)) {
                sqlite3VdbeMemStringify(plVar52,cVar25,1);
                uVar55 = *(ushort *)(plVar52 + 1) & 0x3e40 | uVar55 & 0xc1bf;
                if ((long)iVar28 * 0x38 == (long)iVar32 * 0x38) {
                  uVar79 = uVar55 | 2;
                  goto LAB_0048d1db;
                }
              }
              if (((uVar79 & 2) == 0) && ((uVar79 & 0x2c) != 0)) {
                sqlite3VdbeMemStringify(plVar62,cVar25,1);
                uVar79 = uVar79 & 0xc1bf | *(ushort *)(plVar62 + 1) & 0x3e40;
              }
            }
          }
          else if (((uVar55 | uVar79) & 2) != 0) {
            if ((uVar55 & 0x2e) == 2) {
              applyNumericAffinity(plVar52,0);
              uVar79 = *(ushort *)(plVar62 + 1);
            }
            if ((uVar79 & 0x2e) == 2) {
              applyNumericAffinity(plVar62,0);
            }
          }
LAB_0048d1db:
          iVar28 = sqlite3MemCompare(plVar62,plVar52,*(undefined8 *)(local_188 + 0x10));
          uVar74 = uVar74 & 0xffffffff;
          uVar51 = (ulong)*local_188;
          if (iVar28 < 0) {
LAB_0048dc90:
            bVar78 = sqlite3UpperToLower[uVar51 + 0xcc];
          }
          else {
            if (iVar28 == 0) goto LAB_0048d219;
LAB_0048669f:
            bVar78 = sqlite3UpperToLower[uVar51 + 0xd8];
          }
        }
        else {
          if ((uVar75 & 0x80) == 0) {
            iVar28 = 1;
            if ((uVar75 & 0x10) != 0) goto LAB_004865c0;
            break;
          }
          if (((uVar55 & uVar79 & 1) == 0) || ((uVar79 & 0x100) != 0)) {
            if ((uVar79 & 1) == 0) {
              iVar28 = 1;
              goto LAB_0048669f;
            }
            iVar28 = -1;
            goto LAB_0048dc90;
          }
LAB_0048d219:
          iVar28 = 0;
          bVar78 = sqlite3UpperToLower[uVar51 + 0xd2];
        }
        *(ushort *)(plVar62 + 1) = uVar79;
        *(ushort *)(plVar52 + 1) = uVar55;
      }
      else if (*plVar52 < *plVar62) {
        iVar28 = 1;
        bVar78 = sqlite3UpperToLower[uVar51 + 0xd8];
      }
      else if (*plVar62 < *plVar52) {
        iVar28 = -1;
        bVar78 = sqlite3UpperToLower[uVar51 + 0xcc];
      }
      else {
        iVar28 = 0;
        bVar78 = sqlite3UpperToLower[uVar51 + 0xd2];
      }
joined_r0x0048de3b:
      uVar45 = uVar74;
      if (bVar78 != 0) goto LAB_004865c0;
      break;
    case 0x3a:
      iVar32 = iVar28;
joined_r0x004898be:
      uVar45 = uVar74;
      if (iVar32 == 0) goto LAB_004865c0;
      break;
    case 0x3b:
      lVar41 = local_180[(long)*(int *)(local_188 + 4) * 7];
      if (lVar41 != 0) {
        lVar46 = (long)*(int *)(local_188 + 8);
        if (0 < lVar41) {
          local_180[(long)*(int *)(local_188 + 4) * 7] = lVar41 + -1;
        }
        goto LAB_004865c4;
      }
      break;
    case 0x3c:
      lVar41 = local_180[(long)*(int *)(local_188 + 4) * 7];
      if (lVar41 != -0x8000000000000000) {
        lVar41 = lVar41 + -1;
        local_180[(long)*(int *)(local_188 + 4) * 7] = lVar41;
        goto joined_r0x004887d6;
      }
      break;
    case 0x3d:
      puVar69 = *(undefined8 **)((long)*(int *)(local_188 + 4) * 0x20 + puVar2[4] + 8);
      lVar46 = puVar69[1];
      *(undefined8 *)(lVar46 + 8) = *puVar69;
      if (*(char *)(lVar46 + 0x21) == '\0') goto LAB_004869d0;
      uVar31 = *(uint *)(lVar46 + 0x40);
      uVar29 = *(uint *)(*(long *)(*(long *)(lVar46 + 0x18) + 0x50) + 0x24);
      uVar34 = finalDbSize(lVar46,uVar31);
      if ((uVar31 < uVar34) ||
         (uVar31 <= (uVar29 >> 0x18 | (uVar29 & 0xff0000) >> 8 | (uVar29 & 0xff00) << 8 |
                    uVar29 << 0x18))) {
        uVar50 = 0x10f74;
        goto LAB_0048d6bc;
      }
      if (uVar29 == 0) goto LAB_004869d0;
      if (*(long *)(lVar46 + 0x10) == 0) {
LAB_0048e275:
        for (lVar41 = *(long *)(lVar46 + 0x10); lVar41 != 0; lVar41 = *(long *)(lVar41 + 0x28)) {
          *(byte *)(lVar41 + 1) = *(byte *)(lVar41 + 1) & 0xfb;
        }
        uVar31 = incrVacuumStep(lVar46,uVar34,uVar31);
        uVar74 = (ulong)uVar31;
        if (uVar31 == 0) {
          uVar29 = sqlite3PagerWrite();
          uVar74 = (ulong)uVar29;
          uVar31 = *(uint *)(lVar46 + 0x40);
          *(uint *)(*(long *)(*(long *)(lVar46 + 0x18) + 0x50) + 0x1c) =
               uVar31 >> 0x18 | (uVar31 & 0xff0000) >> 8 | (uVar31 & 0xff00) << 8 | uVar31 << 0x18;
          if (uVar29 == 0) goto LAB_0048ad70;
        }
      }
      else {
        uVar29 = saveCursorsOnList(*(long *)(lVar46 + 0x10),0,0);
        uVar74 = (ulong)uVar29;
        if (uVar29 == 0) goto LAB_0048e275;
      }
      if ((int)uVar74 == 0x65) goto LAB_004869d0;
      goto LAB_00486f40;
    case 0x3e:
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      if (*(char *)(lVar46 + 2) == '\0') {
        plVar52 = (long *)**(long **)(lVar46 + 0x30);
        lVar46 = *plVar52;
        uVar31 = (**(code **)(lVar46 + 0x48))();
        lVar41 = plVar52[2];
        if (lVar41 != 0) {
          uVar45 = *param_1;
          if (param_1[0x16] != 0) {
            sqlite3DbFreeNN(uVar45,param_1[0x16]);
            lVar41 = plVar52[2];
          }
          uVar45 = sqlite3DbStrDup(uVar45,lVar41);
          lVar41 = plVar52[2];
          param_1[0x16] = uVar45;
          sqlite3_free(lVar41);
          plVar52[2] = 0;
        }
        uVar74 = (ulong)uVar31;
        if (uVar31 == 0) {
          iVar30 = (**(code **)(lVar46 + 0x50))();
          uVar31 = 0;
          if (iVar30 != 0) goto LAB_00486c30;
          goto LAB_004876c6;
        }
        goto LAB_00486f40;
      }
      break;
    case 0x3f:
    case 0xb0:
      if ((((*(byte *)((long)puVar2 + 0x6a) & 0x41) != 0) &&
          (*(char *)((long)param_1 + 0xcd) == '\0')) &&
         ((uVar40 = *(ulong *)(local_188 + 0x10), uVar40 != 0 ||
          (uVar40 = param_1[0x1f], uVar40 != 0)))) {
        if ((*(byte *)((long)puVar2 + 0x6a) & 0x40) == 0) {
          if (*(int *)((long)puVar2 + 0xdc) < 2) {
            (*(code *)puVar2[0x1e])(1,puVar2[0x1f],param_1);
            uVar45 = uVar74 & 0xffffffff;
          }
          else {
            lVar46 = sqlite3MPrintf(puVar2,"-- %s");
            (*(code *)puVar2[0x1e])(1,puVar2[0x1f],param_1);
            uVar45 = uVar74 & 0xffffffff;
            if (lVar46 != 0) {
              sqlite3DbFreeNN(puVar2,lVar46);
              uVar45 = uVar74 & 0xffffffff;
            }
          }
        }
        else {
          uVar50 = sqlite3VdbeExpandSql(param_1,uVar40);
          (*(code *)puVar2[0x1e])(puVar2[0x1f],uVar50);
          sqlite3_free();
          uVar45 = uVar74 & 0xffffffff;
        }
      }
      if (*(int *)(local_188 + 4) < DAT_004d92fc) {
        iVar32 = *(int *)(local_188 + 4) + 1;
      }
      else {
        if (*local_188 == 0xb0) break;
        uVar40 = param_1[0x13];
        if (1 < (int)uVar40) {
          uVar74 = param_1[0x12];
          pcVar58 = (char *)(uVar74 + 0x18);
          do {
            if (*pcVar58 == '\x11') {
              pcVar58[4] = '\0';
              pcVar58[5] = '\0';
              pcVar58[6] = '\0';
              pcVar58[7] = '\0';
            }
            pcVar58 = pcVar58 + 0x18;
          } while ((char *)(uVar74 + 0x30 + (ulong)((int)uVar40 - 2) * 0x18) != pcVar58);
        }
        iVar32 = 1;
      }
      *(int *)(local_188 + 4) = iVar32;
      *(int *)(param_1 + 0x1e) = (int)param_1[0x1e] + 1;
      lVar46 = (long)*(int *)(local_188 + 8);
      uVar74 = uVar45;
      goto LAB_004865c4;
    case 0x40:
    case 0x41:
      puVar69 = *(undefined8 **)(local_188 + 0x10);
      bVar78 = *(byte *)((long)puVar69 + 0x29);
      piVar61 = (int *)(local_180 + (long)*(int *)(local_188 + 0xc) * 7);
      if ((int *)*puVar69 != piVar61) {
        *puVar69 = piVar61;
        puVar69[3] = param_1;
        if (bVar78 != 0) {
          lVar46 = (long)(int)(bVar78 - 1);
          puVar42 = local_180 + ((ulong)bVar78 + (long)*(int *)(local_188 + 8)) * 7 + -7;
          do {
            puVar69[lVar46 + 6] = puVar42;
            lVar46 = lVar46 + -1;
            puVar42 = puVar42 + -7;
          } while ((int)lVar46 != -1);
        }
      }
      *(ushort *)(piVar61 + 2) = *(ushort *)(piVar61 + 2) & 0x3e40 | 1;
      (**(code **)(puVar69[1] + 0x18))(puVar69,(ulong)bVar78,puVar69 + 6);
      uVar74 = uVar74 & 0xffffffff;
      if (*(int *)((long)puVar69 + 0x24) != 0) {
        if (0 < *(int *)((long)puVar69 + 0x24)) {
          if (((~*(ushort *)(piVar61 + 2) & 0x202) == 0) &&
             (*(char *)((long)piVar61 + 10) == '\x01')) {
            uVar50 = *(undefined8 *)(piVar61 + 4);
          }
          else {
            uVar50 = 0;
            if ((*(ushort *)(piVar61 + 2) & 1) == 0) {
              uVar50 = valueToText(piVar61,1,0);
            }
          }
          sqlite3VdbeError(param_1,&DAT_004b7643,uVar50);
          uVar31 = *(uint *)((long)puVar69 + 0x24);
        }
        sqlite3VdbeDeleteAuxData(puVar2,param_1 + 0x25,*(undefined4 *)(puVar69 + 4));
        uVar74 = (ulong)uVar31;
        *(undefined4 *)((long)puVar69 + 0x24) = 0;
        if (uVar31 != 0) goto LAB_00486f40;
      }
      uVar55 = *(ushort *)(piVar61 + 2);
      uVar45 = uVar74;
      if ((uVar55 & 0x12) != 0) {
        if (((uVar55 & 2) != 0) && (*(char *)((long)piVar61 + 10) != cVar25)) {
          sqlite3VdbeMemTranslate();
          uVar55 = *(ushort *)(piVar61 + 2);
          if ((uVar55 & 0x12) == 0) break;
        }
        iVar30 = piVar61[3];
        if ((uVar55 & 0x4000) != 0) {
          iVar30 = iVar30 + *piVar61;
        }
        if (*(int *)(*(long *)(piVar61 + 10) + 0x88) < iVar30) goto LAB_0048707c;
      }
      break;
    case 0x42:
      iVar32 = *(int *)(local_188 + 4);
      *(undefined2 *)(local_180 + (long)iVar32 * 7 + 1) = 0x80;
      local_188 = local_178 + local_180[(long)iVar32 * 7] * 0x18;
      break;
    case 0x43:
      iVar32 = *(int *)(local_178 + local_180[(long)*(int *)(local_188 + 4) * 7] * 0x18 + 8);
      *(undefined2 *)(local_180 + (long)*(int *)(local_188 + 4) * 7 + 1) = 0x80;
      local_188 = local_178 + ((long)iVar32 * 3 + -3) * 8;
      break;
    case 0x44:
      if ((*(byte *)(local_180 + (long)*(int *)(local_188 + 0xc) * 7 + 1) & 1) != 0)
      goto switchD_004863a7_caseD_45;
      break;
    case 0x45:
switchD_004863a7_caseD_45:
      if (*(int *)(local_188 + 4) == 0) {
        if (param_1[0x21] != 0) {
          uVar40 = *(ulong *)(param_1[0x21] + 8);
          lVar46 = puVar2[0x10];
          *(int *)(param_1 + 0x23) = (int)param_1[0x23] + -1;
          param_1[0x21] = uVar40;
          uVar40 = param_1[8];
          puVar2[0xf] = uVar40;
          puVar2[0x10] = lVar46 + uVar40;
          iVar32 = sqlite3VdbeFrameRestore();
          local_178 = (byte *)param_1[0x12];
          if (*(int *)(local_188 + 8) == 4) {
            iVar32 = *(int *)(local_178 + (long)iVar32 * 0x18 + 8) + -1;
          }
          local_180 = (undefined8 *)param_1[0xe];
          local_188 = local_178 + (long)iVar32 * 0x18;
          uVar45 = uVar74 & 0xffffffff;
          break;
        }
        *(char *)((long)param_1 + 0xca) = (char)*(undefined4 *)(local_188 + 8);
        *(undefined4 *)(param_1 + 7) = 0;
        *(int *)((long)param_1 + 0x34) = (int)((long)local_188 - (long)local_178 >> 3) * -0x55555555
        ;
      }
      else {
        *(int *)(param_1 + 7) = *(int *)(local_188 + 4);
        iVar28 = (int)((long)local_188 - (long)local_178 >> 3) * -0x55555555;
        *(char *)((long)param_1 + 0xca) = (char)*(undefined4 *)(local_188 + 8);
        uVar55 = *(ushort *)(local_188 + 2);
        *(int *)((long)param_1 + 0x34) = iVar28;
        if (uVar55 == 0) {
          sqlite3VdbeError(param_1,&DAT_004b7643,*(undefined8 *)(local_188 + 0x10));
        }
        else {
          sqlite3VdbeError(param_1,"%s constraint failed",(&azType_24)[(int)(uVar55 - 1)]);
          if (*(long *)(local_188 + 0x10) != 0) {
            uVar45 = sqlite3MPrintf(puVar2,"%z: %s",param_1[0x16]);
            param_1[0x16] = uVar45;
          }
        }
        sqlite3_log(*(undefined4 *)(local_188 + 4),"abort at %d in [%s]: %s",iVar28,param_1[0x1f],
                    param_1[0x16]);
      }
      iVar28 = sqlite3VdbeHalt(param_1);
      if (iVar28 == 5) {
        uVar74 = 5;
        *(undefined4 *)(param_1 + 7) = 5;
        goto LAB_00486556;
      }
LAB_00487a87:
      uVar74 = (ulong)((-(uint)((int)param_1[7] == 0) & 100) + 1);
      goto LAB_00486556;
    case 0x46:
      plVar52 = (long *)((long)*(int *)(local_188 + 8) * 0x38 + param_1[0xe]);
      if ((*(byte *)((long)plVar52 + 9) & 0x24) == 0) {
        *(undefined2 *)(plVar52 + 1) = 4;
      }
      else {
        plVar52 = (long *)out2PrereleaseWithClear();
        uVar74 = uVar74 & 0xffffffff;
      }
      *plVar52 = (long)*(int *)(local_188 + 4);
      uVar45 = uVar74;
      break;
    case 0x47:
      puVar69 = (undefined8 *)((long)*(int *)(local_188 + 8) * 0x38 + param_1[0xe]);
      if ((*(byte *)((long)puVar69 + 9) & 0x24) == 0) {
        *(undefined2 *)(puVar69 + 1) = 4;
      }
      else {
        puVar69 = (undefined8 *)out2PrereleaseWithClear();
        uVar74 = uVar74 & 0xffffffff;
      }
      *puVar69 = **(undefined8 **)(local_188 + 0x10);
      uVar45 = uVar74;
      break;
    case 0x48:
switchD_004863a7_caseD_48:
      lVar46 = (long)*(int *)(local_188 + 8) * 0x38 + param_1[0xe];
      if ((*(byte *)(lVar46 + 9) & 0x24) == 0) {
        *(undefined2 *)(lVar46 + 8) = 4;
      }
      else {
        lVar46 = out2PrereleaseWithClear();
        uVar74 = uVar74 & 0xffffffff;
      }
      *(undefined2 *)(lVar46 + 8) = 0xa02;
      *(undefined8 *)(lVar46 + 0x10) = *(undefined8 *)(local_188 + 0x10);
      *(undefined4 *)(lVar46 + 0xc) = *(undefined4 *)(local_188 + 4);
      *(char *)(lVar46 + 10) = cVar25;
      uVar45 = uVar74;
      if ((0 < *(int *)(local_188 + 0xc)) &&
         (local_180[(long)*(int *)(local_188 + 0xc) * 7] == (ulong)*(ushort *)(local_188 + 2))) {
        *(undefined2 *)(lVar46 + 8) = 0xa10;
      }
      break;
    case 0x49:
      iVar32 = *(int *)(local_188 + 8);
      lVar46 = (long)iVar32 * 0x38 + param_1[0xe];
      if ((*(byte *)(lVar46 + 9) & 0x24) == 0) {
        *(undefined2 *)(lVar46 + 8) = 4;
      }
      else {
        lVar46 = out2PrereleaseWithClear();
        iVar32 = *(int *)(local_188 + 8);
        uVar74 = uVar74 & 0xffffffff;
      }
      iVar30 = *(int *)(local_188 + 0xc);
      iVar33 = *(int *)(local_188 + 4);
      *(undefined4 *)(lVar46 + 0xc) = 0;
      sVar76 = (short)(-(uint)(iVar33 == 0) >> 8) * 0x100 + 0x101;
      *(short *)(lVar46 + 8) = sVar76;
      uVar45 = uVar74;
      if (0 < iVar30 - iVar32) {
        lVar41 = lVar46;
        do {
          lVar57 = lVar41 + 0x38;
          if ((*(byte *)(lVar41 + 0x41) & 0x24) != 0) {
            vdbeMemClearExternAndSetNull();
          }
          *(short *)(lVar41 + 0x40) = sVar76;
          *(undefined4 *)(lVar41 + 0x44) = 0;
          lVar41 = lVar57;
        } while (lVar57 != (ulong)(uint)(iVar30 - iVar32) * 0x38 + lVar46);
        uVar45 = uVar74 & 0xffffffff;
      }
      break;
    case 0x4a:
      *(ushort *)(local_180 + (long)*(int *)(local_188 + 4) * 7 + 1) =
           *(ushort *)(local_180 + (long)*(int *)(local_188 + 4) * 7 + 1) & 0xff40 | 1;
      break;
    case 0x4b:
      lVar46 = (long)*(int *)(local_188 + 8) * 0x38 + param_1[0xe];
      if ((*(byte *)(lVar46 + 9) & 0x24) == 0) {
        *(undefined2 *)(lVar46 + 8) = 4;
      }
      else {
        lVar46 = out2PrereleaseWithClear(lVar46);
      }
      sqlite3VdbeMemSetStr(lVar46,*(undefined8 *)(local_188 + 0x10),(long)*(int *)(local_188 + 4));
      *(char *)(lVar46 + 10) = cVar25;
      uVar45 = uVar74 & 0xffffffff;
      break;
    case 0x4c:
      piVar61 = (int *)(((long)*(int *)(local_188 + 4) + -1) * 0x38 + param_1[0x11]);
      if ((*(ushort *)(piVar61 + 2) & 0x12) != 0) {
        iVar30 = piVar61[3];
        if ((*(ushort *)(piVar61 + 2) & 0x4000) != 0) {
          iVar30 = iVar30 + *piVar61;
        }
        if (*(int *)(*(long *)(piVar61 + 10) + 0x88) < iVar30) goto LAB_0048707c;
      }
      puVar69 = local_180 + (long)*(int *)(local_188 + 8) * 7;
      if ((*(byte *)((long)puVar69 + 9) & 0x24) != 0) {
        vdbeMemClearExternAndSetNull();
        uVar74 = uVar74 & 0xffffffff;
      }
      uVar50 = *(undefined8 *)(piVar61 + 2);
      *puVar69 = *(undefined8 *)piVar61;
      puVar69[1] = uVar50;
      puVar69[2] = *(undefined8 *)(piVar61 + 4);
      *(ushort *)(puVar69 + 1) = *(ushort *)(puVar69 + 1) & 0xebff | 0x840;
      uVar45 = uVar74;
      break;
    case 0x4d:
      puVar43 = local_180 + (long)*(int *)(local_188 + 4) * 7;
      puVar42 = local_180 + (long)*(int *)(local_188 + 8) * 7;
      puVar69 = puVar42 + ((ulong)(*(int *)(local_188 + 0xc) - 1) + 1) * 7;
      do {
        if (((*(byte *)((long)puVar42 + 9) & 0x24) != 0) || (*(int *)(puVar42 + 4) != 0)) {
          vdbeMemClear();
        }
        uVar50 = puVar43[1];
        *puVar42 = *puVar43;
        puVar42[1] = uVar50;
        uVar50 = puVar43[3];
        puVar42[2] = puVar43[2];
        puVar42[3] = uVar50;
        uVar50 = puVar43[5];
        puVar42[4] = puVar43[4];
        puVar42[5] = uVar50;
        puVar42[6] = puVar43[6];
        *(undefined2 *)(puVar43 + 1) = 1;
        *(undefined4 *)(puVar43 + 4) = 0;
        if ((*(byte *)((long)puVar42 + 9) & 0x10) != 0) {
          iVar32 = sqlite3VdbeMemMakeWriteable();
          if (iVar32 != 0) goto LAB_0048814e;
        }
        puVar42 = puVar42 + 7;
        puVar43 = puVar43 + 7;
      } while (puVar42 != puVar69);
      uVar45 = uVar74 & 0xffffffff;
      break;
    case 0x4e:
      puVar43 = local_180 + (long)*(int *)(local_188 + 4) * 7;
      puVar42 = local_180 + (long)*(int *)(local_188 + 8) * 7;
      puVar69 = puVar43 + (ulong)*(uint *)(local_188 + 0xc) * 7;
      while( true ) {
        sqlite3VdbeMemShallowCopy(puVar42,puVar43,0x1000);
        if ((*(byte *)((long)puVar42 + 9) & 0x10) != 0) {
          iVar32 = sqlite3VdbeMemMakeWriteable();
          if (iVar32 != 0) goto LAB_0048814e;
        }
        if (puVar43 == puVar69) break;
        puVar42 = puVar42 + 7;
        puVar43 = puVar43 + 7;
      }
      uVar45 = uVar74 & 0xffffffff;
      break;
    case 0x4f:
      sqlite3VdbeMemShallowCopy
                (local_180 + (long)*(int *)(local_188 + 8) * 7,
                 local_180 + (long)*(int *)(local_188 + 4) * 7,0x1000);
      uVar45 = uVar74 & 0xffffffff;
      break;
    case 0x50:
      puVar69 = local_180 + (long)*(int *)(local_188 + 8) * 7;
      if ((*(byte *)((long)puVar69 + 9) & 0x24) == 0) {
        *puVar69 = local_180[(long)*(int *)(local_188 + 4) * 7];
        *(undefined2 *)(puVar69 + 1) = 4;
      }
      else {
        vdbeReleaseAndSetInt64();
        uVar45 = uVar74 & 0xffffffff;
      }
      break;
    case 0x51:
      if ((long)param_1[0xb] < 1) goto LAB_0048915a;
      *(undefined4 *)(param_1 + 7) = 0x313;
      *(undefined1 *)((long)param_1 + 0xca) = 2;
      uVar45 = (ulong)(uint)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
      sqlite3VdbeError(param_1,"FOREIGN KEY constraint failed");
      uVar74 = 1;
      goto LAB_004863d2;
    case 0x52:
LAB_0048915a:
      iVar30 = 0;
      iVar28 = *(int *)(local_188 + 8);
      *(uint *)(param_1 + 6) = (int)param_1[6] + 2U | 1;
      local_180 = local_180 + (long)*(int *)(local_188 + 4) * 7;
      param_1[0x15] = (ulong)local_180;
      if (0 < iVar28) goto LAB_004891a2;
      goto LAB_0048b6a8;
    case 0x53:
      if (*(int *)(local_188 + 4) != 0) {
        puVar69 = local_180 + (long)*(int *)(local_188 + 4) * 7;
        if ((*(byte *)((long)puVar69 + 9) & 0x24) == 0) {
          *puVar69 = 0;
          *(undefined2 *)(puVar69 + 1) = 4;
        }
        else {
          vdbeReleaseAndSetInt64(puVar69,0);
          uVar45 = uVar74 & 0xffffffff;
        }
      }
      break;
    case 0x54:
      iVar32 = *(int *)(local_188 + 4);
      sqlite3VdbeMemIntegerify_isra_0();
      local_180[(long)iVar32 * 7] = local_180[(long)iVar32 * 7] + (long)*(int *)(local_188 + 8);
      uVar45 = uVar74 & 0xffffffff;
      break;
    case 0x55:
      pdVar64 = (double *)(local_180 + (long)*(int *)(local_188 + 4) * 7);
      uVar55 = *(ushort *)(pdVar64 + 1);
      if ((uVar55 & 0x24) != 0) {
        dVar82 = *pdVar64;
        if ((uVar55 & 8) == 0) {
          dVar82 = (double)(long)dVar82;
        }
        *pdVar64 = dVar82;
        *(ushort *)(pdVar64 + 1) = uVar55 & 0x3e40 | 8;
      }
      break;
    case 0x56:
      puVar69 = local_180 + (long)*(int *)(local_188 + 4) * 7;
      if ((*(byte *)((long)puVar69 + 9) & 0x40) != 0) {
        iVar30 = sqlite3VdbeMemExpandBlob(puVar69);
        if (iVar30 != 0) goto LAB_004892a2;
      }
      uVar31 = sqlite3VdbeMemCast(puVar69,local_188[8],cVar25);
      uVar45 = (ulong)uVar31;
      if (uVar31 != 0) {
LAB_004892a2:
        uVar45 = (ulong)(uint)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
        if (*(char *)((long)puVar2 + 99) != '\0') goto LAB_004864bc;
        uVar74 = 7;
        iVar28 = 7;
        uVar51 = param_1[0x16];
        goto joined_r0x0048ec6e;
      }
      break;
    case 0x57:
    case 0x5b:
    case 0x79:
      break;
    case 0x58:
      lVar46 = 0;
      if ((local_188[2] & 1) != 0) {
        lVar46 = *(long *)(local_188 + -8) + 4;
      }
      iVar32 = *(int *)(local_188 + 0xc);
      if (0 < iVar32) {
        iVar28 = *(int *)(local_188 + 4);
        lVar41 = *(long *)(local_188 + 0x10);
        iVar30 = *(int *)(local_188 + 8);
        lVar57 = 0;
        do {
          iVar33 = (int)lVar57;
          if (lVar46 != 0) {
            iVar33 = *(int *)(lVar46 + lVar57 * 4);
          }
          bVar78 = *(byte *)(*(long *)(lVar41 + 0x18) + lVar57);
          local_160 = sqlite3MemCompare(local_180 + (ulong)(uint)(iVar33 + iVar28) * 7,
                                        local_180 + (ulong)(uint)(iVar33 + iVar30) * 7,
                                        *(undefined8 *)(lVar41 + 0x20 + lVar57 * 8));
          if (local_160 != 0) {
            if (((*(byte *)(*(long *)(lVar41 + 0x18) + lVar57) & 2) != 0) &&
               (((*(byte *)(local_180 + (ulong)(uint)(iVar33 + iVar28) * 7 + 1) & 1) != 0 ||
                ((*(byte *)(local_180 + (ulong)(uint)(iVar33 + iVar30) * 7 + 1) & 1) != 0)))) {
              local_160 = -local_160;
            }
            iVar28 = -local_160;
            if ((bVar78 & 1) == 0) {
              iVar28 = local_160;
            }
            uVar45 = uVar74 & 0xffffffff;
            goto switchD_004863a7_caseD_57;
          }
          lVar57 = lVar57 + 1;
        } while (iVar32 != lVar57);
        iVar28 = 0;
        uVar45 = uVar74 & 0xffffffff;
      }
      break;
    case 0x59:
      uVar31 = sqlite3VdbeBooleanValue
                         (local_180 + (long)*(int *)(local_188 + 4) * 7,
                          *(undefined4 *)(local_188 + 0xc));
      plVar52 = local_180 + (long)*(int *)(local_188 + 8) * 7;
      if ((*(byte *)((long)plVar52 + 9) & 0x24) == 0) {
        *plVar52 = (long)(int)(uVar31 ^ *(uint *)(local_188 + 0x10));
        *(undefined2 *)(plVar52 + 1) = 4;
        uVar45 = uVar74 & 0xffffffff;
      }
      else {
        vdbeReleaseAndSetInt64();
        uVar45 = uVar74 & 0xffffffff;
      }
      break;
    case 0x5a:
      if (((*(byte *)(local_180 + (long)*(int *)(local_188 + 4) * 7 + 1) & 1) == 0) &&
         ((*(byte *)(local_180 + (long)*(int *)(local_188 + 0xc) * 7 + 1) & 1) == 0)) {
        puVar69 = local_180 + (long)*(int *)(local_188 + 8) * 7;
        if ((*(byte *)((long)puVar69 + 9) & 0x24) == 0) {
          *puVar69 = 0;
          *(undefined2 *)(puVar69 + 1) = 4;
        }
        else {
          vdbeReleaseAndSetInt64(puVar69,0);
          uVar45 = uVar74 & 0xffffffff;
        }
      }
      else if ((*(byte *)((long)local_180 + (long)*(int *)(local_188 + 8) * 0x38 + 9) & 0x24) == 0)
      {
        *(undefined2 *)(local_180 + (long)*(int *)(local_188 + 8) * 7 + 1) = 1;
      }
      else {
        vdbeMemClearExternAndSetNull();
        uVar45 = uVar74 & 0xffffffff;
      }
      break;
    case 0x5c:
      uVar31 = *(uint *)(local_188 + 8);
      pcVar58 = *(char **)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      if (pcVar58[3] == '\0') {
        if (**(char **)(pcVar58 + 0x30) != '\0') {
          uVar29 = handleMovedCursor();
          goto LAB_0048cd7b;
        }
      }
      else if (((*(long *)(pcVar58 + 0x18) == 0) ||
               (iVar30 = *(int *)(*(long *)(pcVar58 + 0x18) + (ulong)(uVar31 + 1) * 4), iVar30 == 0)
               ) || (pcVar58[2] != '\0')) {
        uVar29 = sqlite3VdbeFinishMoveto();
LAB_0048cd7b:
        uVar74 = (ulong)uVar29;
        if (uVar29 != 0) goto LAB_00486f40;
      }
      else {
        uVar31 = iVar30 - 1;
        pcVar58 = *(char **)(pcVar58 + 0x28);
      }
      puVar4 = *(uint **)(pcVar58 + 0x58);
      iVar30 = (int)param_1[6];
      puVar69 = local_180 + (long)*(int *)(local_188 + 0xc) * 7;
      if (*(int *)(pcVar58 + 0x20) == iVar30) {
        if (*(ushort *)(pcVar58 + 0x4a) <= uVar31) {
          uVar45 = (ulong)*(uint *)(pcVar58 + 0x40);
          uVar74 = (ulong)*puVar4;
          if (*puVar4 <= *(uint *)(pcVar58 + 0x40)) goto LAB_00488e88;
          pbVar77 = *(byte **)(pcVar58 + 0x60);
          if (pbVar77 != (byte *)0x0) {
            uVar34 = (uint)*(ushort *)(pcVar58 + 0x4a);
            uVar29 = puVar4[*(ushort *)(pcVar58 + 0x4a)];
            goto LAB_0048e58e;
          }
LAB_0048f22a:
          local_88 = 0;
          _local_b8 = (undefined1  [16])0x0;
          local_98 = (undefined1  [16])0x0;
          lVar46 = *(long *)(pcVar58 + 0x30);
          uVar29 = *puVar4;
          uVar34 = (int)*(undefined8 *)(*(long *)(lVar46 + 0x88) + 0x58) -
                   (int)*(ulong *)(lVar46 + 0x38);
          if ((int)uVar34 < 0) {
            uVar34 = 0;
          }
          stack0xffffffffffffff60 = 0;
          local_a8._0_8_ = *(ulong *)(lVar46 + 0x38);
          if ((int)(uint)*(ushort *)(lVar46 + 0x44) < (int)uVar34) {
            uVar34 = (uint)*(ushort *)(lVar46 + 0x44);
          }
          if (uVar34 < uVar29) {
            uVar29 = sqlite3VdbeMemFromBtree(lVar46,0,uVar29,local_b8);
            uVar74 = (ulong)uVar29;
            if (uVar29 != 0) goto LAB_00486f40;
          }
          else {
            _local_b8 = (unkuint10)0x1010 << 0x40;
            uStack_ae = 0;
            uStack_ac = uVar29;
          }
          uVar74 = (ulong)*puVar4;
          uVar29 = puVar4[*(ushort *)(pcVar58 + 0x4a)];
          uVar34 = (uint)*(ushort *)(pcVar58 + 0x4a);
          uVar45 = (ulong)*(uint *)(pcVar58 + 0x40);
          pbVar77 = (byte *)local_a8._0_8_;
          goto LAB_0048e58e;
        }
        uVar29 = *(uint *)(pcVar58 + (ulong)uVar31 * 4 + 0x70);
LAB_0048cfaf:
        uVar45 = (ulong)uVar29;
        if ((*(byte *)((long)puVar69 + 9) & 0x24) != 0) {
          vdbeMemClearExternAndSetNull(puVar69);
        }
        if (*(uint *)(pcVar58 + 0x6c) < puVar4[uVar31 + 1]) {
          *(char *)((long)puVar69 + 10) = cVar25;
          uVar55 = *(ushort *)(local_188 + 2);
          if ((uVar55 & 0xc0) == 0) {
LAB_0048d4d4:
            if (uVar29 < 0x80) {
LAB_0048d845:
              uVar29 = (uint)(byte)(&sqlite3SmallTypeSizes)[uVar45];
              if ((&sqlite3SmallTypeSizes)[uVar45] == 0) goto LAB_0048d85b;
            }
            else {
              uVar29 = (uVar29 >> 1) - 6;
            }
            uVar31 = sqlite3VdbeMemFromBtree(*(undefined8 *)(pcVar58 + 0x30),puVar4[uVar31],uVar29);
            uVar74 = (ulong)uVar31;
            if (uVar31 != 0) goto LAB_00486f40;
            sqlite3VdbeSerialGet(puVar69[2],uVar45,puVar69);
            *(ushort *)(puVar69 + 1) = *(ushort *)(puVar69 + 1) & 0xefff;
          }
          else {
            if (uVar29 < 0xc) {
              if ((uVar55 & 0x80) == 0) goto LAB_0048d845;
            }
            else if (((uVar29 & 1) != 0) && ((uVar55 & 0x80) == 0)) goto LAB_0048d4d4;
LAB_0048d85b:
            sqlite3VdbeSerialGet(sqlite3CtypeMap,uVar45,puVar69);
          }
        }
        else {
          uVar31 = puVar4[uVar31];
          lVar46 = *(long *)(pcVar58 + 0x60);
          if (uVar29 < 0xc) {
            sqlite3VdbeSerialGet((void *)((ulong)uVar31 + lVar46),uVar45,puVar69);
          }
          else {
            uVar34 = uVar29 >> 1;
            uVar45 = (ulong)(uVar34 - 6);
            *(char *)((long)puVar69 + 10) = cVar25;
            *(uint *)((long)puVar69 + 0xc) = uVar34 - 6;
            if ((int)(uVar34 - 5) < *(int *)(puVar69 + 4)) {
              pvVar71 = (void *)puVar69[3];
              puVar69[2] = pvVar71;
            }
            else {
              *(undefined2 *)(puVar69 + 1) = 1;
              iVar32 = sqlite3VdbeMemGrow(puVar69,uVar34 - 4,0);
              if (iVar32 != 0) goto LAB_0048814e;
              pvVar71 = (void *)puVar69[2];
            }
            memcpy(pvVar71,(void *)((ulong)uVar31 + lVar46),uVar45);
            *(undefined1 *)(puVar69[2] + uVar45) = 0;
            *(undefined1 *)(puVar69[2] + 1 + uVar45) = 0;
            *(undefined2 *)(puVar69 + 1) =
                 *(undefined2 *)((long)&aFlag_21 + (ulong)(uVar29 & 1) * 2);
          }
        }
      }
      else {
        if (pcVar58[2] == '\0') {
          lVar46 = *(long *)(pcVar58 + 0x30);
          getCellInfo(lVar46);
          pbVar77 = *(byte **)(lVar46 + 0x38);
          uVar29 = *(uint *)(lVar46 + 0x40);
          uVar34 = (int)*(undefined8 *)(*(long *)(lVar46 + 0x88) + 0x58) - (int)pbVar77;
          if ((int)uVar34 < 0) {
            uVar34 = 0;
          }
          uVar55 = *(ushort *)(lVar46 + 0x44);
          *(byte **)(pcVar58 + 0x60) = pbVar77;
          if ((int)(uint)uVar55 < (int)uVar34) {
            uVar34 = (uint)uVar55;
          }
          *(ulong *)(pcVar58 + 0x68) = CONCAT44(uVar34,uVar29);
          if (*(uint *)(puVar2 + 0x11) < uVar29) goto LAB_0048707c;
          iVar30 = (int)param_1[6];
LAB_00488e2d:
          *(int *)(pcVar58 + 0x20) = iVar30;
          if ((char)*pbVar77 < '\0') {
            uVar45 = sqlite3GetVarint32();
            uVar45 = uVar45 & 0xff;
          }
          else {
            *puVar4 = (uint)*pbVar77;
            uVar45 = 1;
          }
          *(uint *)(pcVar58 + 0x40) = (uint)uVar45;
          uVar29 = *puVar4;
          pcVar58[0x4a] = '\0';
          pcVar58[0x4b] = '\0';
          if (*(uint *)(pcVar58 + 0x6c) < uVar29) {
            pcVar58[0x6c] = '\0';
            pcVar58[0x6d] = '\0';
            pcVar58[0x6e] = '\0';
            pcVar58[0x6f] = '\0';
            uVar29 = *puVar4;
            pcVar58[0x60] = '\0';
            pcVar58[0x61] = '\0';
            pcVar58[0x62] = '\0';
            pcVar58[99] = '\0';
            pcVar58[100] = '\0';
            pcVar58[0x65] = '\0';
            pcVar58[0x66] = '\0';
            pcVar58[0x67] = '\0';
            if ((uVar29 < 0x18004) && (uVar29 <= *(uint *)(pcVar58 + 0x68))) {
              if ((uint)uVar45 < uVar29) goto LAB_0048f22a;
              goto LAB_00488e88;
            }
LAB_0048d153:
            if (*(int *)(local_178 + 0xc) < 1) {
              uVar50 = 0x15dfb;
              goto LAB_0048ca32;
            }
            local_188 = local_178 + ((long)*(int *)(local_178 + 0xc) * 3 + -3) * 8;
            goto LAB_00488ea6;
          }
          uVar74 = (ulong)uVar29;
          uVar34 = 0;
LAB_0048e58e:
          uVar51 = (ulong)uVar29;
          pbVar68 = pbVar77 + uVar74;
          pcVar72 = pcVar58 + (long)(int)uVar34 * 4;
          pbVar47 = pbVar77 + uVar45;
          uVar45 = (ulong)(uVar34 + 1);
          while( true ) {
            bVar78 = *pbVar47;
            local_f8 = CONCAT44(local_f8._4_4_,(uint)bVar78);
            *(uint *)(pcVar72 + 0x70) = (uint)bVar78;
            if (bVar78 < 0x80) {
              uVar49 = (ulong)(byte)(&sqlite3SmallTypeSizes)[bVar78];
              pbVar47 = pbVar47 + 1;
            }
            else {
              bVar78 = sqlite3GetVarint32(pbVar47,&local_f8);
              pbVar47 = pbVar47 + bVar78;
              *(uint *)(pcVar72 + 0x70) = (uint)local_f8;
              if ((uint)local_f8 < 0x80) {
                uVar49 = (ulong)(byte)(&sqlite3SmallTypeSizes)[local_f8 & 0xffffffff];
              }
              else {
                uVar49 = (ulong)(((uint)local_f8 >> 1) - 6);
              }
            }
            uVar51 = uVar51 + uVar49;
            puVar4[((long)(int)uVar34 + uVar45 + 1) - (ulong)(uVar34 + 1)] = (uint)uVar51;
            pcVar72 = pcVar72 + 4;
            if (uVar31 < (uint)uVar45) break;
            if (pbVar68 <= pbVar47) goto LAB_0048e6a5;
            uVar45 = uVar45 + 1;
          }
          if (pbVar47 < pbVar68) {
            if (uVar51 <= *(uint *)(pcVar58 + 0x68)) goto LAB_0048e762;
            goto LAB_0048e6b6;
          }
LAB_0048e6a5:
          if ((pbVar68 < pbVar47) || (*(uint *)(pcVar58 + 0x68) != uVar51)) {
LAB_0048e6b6:
            if (*puVar4 != 0) {
              if (*(long *)(pcVar58 + 0x60) == 0) {
                sqlite3VdbeMemRelease();
              }
              goto LAB_0048d153;
            }
            *(int *)(pcVar58 + 0x40) = (int)uVar74;
            pcVar58[0x4a] = '\0';
            pcVar58[0x4b] = '\0';
            if ((*(long *)(pcVar58 + 0x60) != 0) ||
               (((bStack_af & 0x24) == 0 && (local_98._0_4_ == 0)))) goto LAB_00488e88;
LAB_0048e6ee:
            vdbeMemClear();
            uVar45 = (ulong)*(ushort *)(pcVar58 + 0x4a);
          }
          else {
LAB_0048e762:
            *(short *)(pcVar58 + 0x4a) = (short)uVar45;
            *(int *)(pcVar58 + 0x40) = (int)pbVar47 - (int)pbVar77;
            if ((*(long *)(pcVar58 + 0x60) == 0) &&
               (((bStack_af & 0x24) != 0 || (local_98._0_4_ != 0)))) goto LAB_0048e6ee;
          }
          if (uVar31 < ((uint)uVar45 & 0xffff)) {
            uVar29 = (uint)local_f8;
            goto LAB_0048cfaf;
          }
LAB_00488e88:
          if (local_188[1] == 0xf5) {
            sqlite3VdbeMemShallowCopy(puVar69,*(undefined8 *)(local_188 + 0x10),0x800);
            goto LAB_00488ea6;
          }
        }
        else if (*pcVar58 == '\x03') {
          pbVar77 = (byte *)local_180[(long)*(int *)(pcVar58 + 0x24) * 7 + 2];
          uVar1 = *(undefined4 *)((long)local_180 + (long)*(int *)(pcVar58 + 0x24) * 0x38 + 0xc);
          *(byte **)(pcVar58 + 0x60) = pbVar77;
          *(ulong *)(pcVar58 + 0x68) = CONCAT44(uVar1,uVar1);
          goto LAB_00488e2d;
        }
        if ((*(byte *)((long)puVar69 + 9) & 0x24) == 0) {
          *(undefined2 *)(puVar69 + 1) = 1;
        }
        else {
          vdbeMemClearExternAndSetNull();
        }
      }
LAB_00488ea6:
      uVar45 = 0;
      break;
    case 0x5d:
      puVar69 = *(undefined8 **)(local_188 + 0x10);
      if (0 < *(short *)((long)puVar69 + 0x36)) {
        iVar30 = 0;
        puVar42 = (undefined8 *)puVar69[1];
        pdVar64 = (double *)(local_180 + (long)*(int *)(local_188 + 4) * 7);
        do {
          if ((*(ushort *)((long)puVar42 + 0xe) & 0x60) == 0) {
LAB_00488d42:
            applyAffinity(pdVar64,(int)*(char *)((long)puVar42 + 9),cVar25);
            uVar55 = *(ushort *)(pdVar64 + 1);
            if ((uVar55 & 1) == 0) {
              bVar78 = *(byte *)(puVar42 + 1) >> 4;
              if (bVar78 == 5) {
                if ((uVar55 & 4) == 0) {
                  if ((uVar55 & 8) == 0) {
                    iVar28 = 4;
                    goto LAB_0048b4eb;
                  }
                }
                else if ((long)*pdVar64 + 0x800000000000U < 0x1000000000000) {
                  *(ushort *)(pdVar64 + 1) = uVar55 & 0xfffb | 0x20;
                }
                else {
                  *(ushort *)(pdVar64 + 1) = uVar55 & 0xfffb | 8;
                  *pdVar64 = (double)(long)*pdVar64;
                }
              }
              else if (bVar78 < 6) {
                if (bVar78 == 2) {
                  if ((uVar55 & 0x10) == 0) {
                    iVar28 = 1;
                    goto LAB_0048b4eb;
                  }
                }
                else if (((bVar78 + 0xd & 0xf) < 2) && ((uVar55 & 4) == 0)) {
                  iVar28 = bVar78 - 1;
LAB_0048b4eb:
                  sqlite3VdbeError(param_1,"cannot store %s value in %s column %s.%s",
                                   (&azTypes_20)[(int)((byte)aType_70[uVar55 & 0x3f] - 1)],
                                   (&sqlite3StdType)[iVar28],*puVar69,*puVar42);
                  uVar74 = 0xc13;
                  uVar45 = (ulong)(uint)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555
                                        );
                  goto LAB_004863d2;
                }
              }
              else if ((bVar78 == 6) && ((uVar55 & 2) == 0)) {
                iVar28 = 5;
                goto LAB_0048b4eb;
              }
            }
LAB_00488d10:
            pdVar64 = pdVar64 + 7;
          }
          else if ((*(ushort *)((long)puVar42 + 0xe) & 0x20) == 0) {
            if (*(int *)(local_188 + 0xc) == 0) goto LAB_00488d42;
            goto LAB_00488d10;
          }
          iVar30 = iVar30 + 1;
          puVar42 = puVar42 + 2;
        } while (iVar30 < *(short *)((long)puVar69 + 0x36));
        uVar45 = uVar74 & 0xffffffff;
      }
      break;
    case 0x5e:
      pcVar58 = *(char **)(local_188 + 0x10);
      pdVar64 = (double *)(local_180 + (long)*(int *)(local_188 + 4) * 7);
      while( true ) {
        applyAffinity(pdVar64,(int)*pcVar58,cVar25);
        if ((*pcVar58 == 'E') && ((*(ushort *)(pdVar64 + 1) & 4) != 0)) {
          uVar55 = *(ushort *)(pdVar64 + 1) & 0xfffb;
          if ((long)*pdVar64 + 0x800000000000U < 0x1000000000000) {
            *(ushort *)(pdVar64 + 1) = uVar55 | 0x20;
          }
          else {
            *(ushort *)(pdVar64 + 1) = uVar55 | 8;
            *pdVar64 = (double)(long)*pdVar64;
          }
        }
        pcVar58 = pcVar58 + 1;
        if (*pcVar58 == '\0') break;
        pdVar64 = pdVar64 + 7;
      }
      uVar45 = uVar74 & 0xffffffff;
      break;
    case 0x5f:
      pcVar58 = *(char **)(local_188 + 0x10);
      iVar30 = *(int *)(local_188 + 0xc);
      pdVar65 = (double *)(local_180 + (long)*(int *)(local_188 + 4) * 7);
      pdVar64 = pdVar65 + ((long)*(int *)(local_188 + 8) + -1) * 7;
      bVar78 = *(byte *)((long)param_1 + 0xcb);
      pdVar60 = pdVar65;
      if (pcVar58 != (char *)0x0) {
        do {
          applyAffinity(pdVar60,(int)*pcVar58,cVar25);
          if ((*pcVar58 == 'E') && ((*(ushort *)(pdVar60 + 1) & 4) != 0)) {
            *(ushort *)(pdVar60 + 1) = *(ushort *)(pdVar60 + 1) & 0xfffb | 0x20;
          }
          pcVar58 = pcVar58 + 1;
          pdVar60 = pdVar60 + 7;
        } while (*pcVar58 != '\0');
        uVar74 = uVar74 & 0xffffffff;
      }
      lVar46 = 0;
      iVar33 = 0;
      lVar41 = 0;
      pdVar60 = pdVar64;
      do {
        uVar55 = *(ushort *)(pdVar60 + 1);
        if ((uVar55 & 1) == 0) {
          if ((uVar55 & 0x24) == 0) {
            if ((uVar55 & 8) == 0) {
              uVar31 = *(uint *)((long)pdVar60 + 0xc);
              uVar51 = (ulong)uVar31;
              uVar29 = (uVar55 >> 1 & 1) + 0xc + uVar31 * 2;
              uVar45 = (ulong)uVar29;
              if ((uVar55 & 0x4000) != 0) {
                uVar45 = (ulong)(uVar29 + *(int *)pdVar60 * 2);
                if (lVar41 == 0) {
                  lVar46 = lVar46 + *(int *)pdVar60;
                }
                else {
                  iVar67 = sqlite3VdbeMemExpandBlob(pdVar60);
                  uVar74 = uVar74 & 0xffffffff;
                  if (iVar67 != 0) goto LAB_0048814e;
                  uVar51 = (ulong)(uVar31 + *(int *)pdVar60);
                }
              }
              uVar31 = (uint)uVar45;
              lVar41 = lVar41 + uVar51;
              iVar67 = 1;
              while (uVar45 = uVar45 >> 7, uVar45 != 0) {
                iVar67 = iVar67 + 1;
              }
              iVar33 = iVar33 + iVar67;
            }
            else {
              iVar33 = iVar33 + 1;
              lVar41 = lVar41 + 8;
              uVar31 = 7;
            }
          }
          else {
            dVar82 = *pdVar60;
            iVar33 = iVar33 + 1;
            if ((long)dVar82 < 0) {
              dVar81 = (double)~(ulong)dVar82;
              if (0x7f < (long)dVar81) goto LAB_0048b62a;
LAB_0048b641:
              lVar41 = lVar41 + 1;
              uVar31 = 1;
            }
            else {
              dVar81 = dVar82;
              if ((long)dVar82 < 0x80) {
                if ((1 < (ulong)dVar82) || (bVar78 < 4)) goto LAB_0048b641;
                uVar31 = SUB84(dVar82,0) + 8;
              }
              else {
LAB_0048b62a:
                if ((ulong)dVar81 < 0x8000) {
                  lVar41 = lVar41 + 2;
                  uVar31 = 2;
                }
                else if ((ulong)dVar81 < 0x800000) {
                  lVar41 = lVar41 + 3;
                  uVar31 = 3;
                }
                else if ((ulong)dVar81 < 0x80000000) {
                  lVar41 = lVar41 + 4;
                  uVar31 = 4;
                }
                else if ((ulong)dVar81 >> 0x2f == 0) {
                  lVar41 = lVar41 + 6;
                  uVar31 = 5;
                }
                else {
                  lVar41 = lVar41 + 8;
                  uVar31 = 6;
                  if ((uVar55 & 0x20) != 0) {
                    uVar31 = 7;
                    *pdVar60 = (double)(long)dVar82;
                    *(ushort *)(pdVar60 + 1) = uVar55 & 0xffdf | 8;
                  }
                }
              }
            }
          }
        }
        else {
          iVar33 = iVar33 + 1;
          uVar31 = -(uint)((uVar55 & 0x4000) != 0) & 10;
        }
        *(uint *)((long)pdVar60 + 0x24) = uVar31;
        if (pdVar60 == pdVar65) goto LAB_0048b74c;
        pdVar60 = pdVar60 + -7;
      } while( true );
    case 0x60:
      pcVar58 = *(char **)(*(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8) + 0x30);
      if (*(int *)(local_188 + 0xc) == 0) {
        auVar20._8_8_ = 0;
        auVar20._0_8_ = stack0xffffffffffffff50;
        _local_b8 = auVar20 << 0x40;
        uVar31 = sqlite3BtreeCount(puVar2,pcVar58,local_b8);
        uVar74 = (ulong)uVar31;
        if (uVar31 != 0) goto LAB_00486f40;
        uVar31 = 0;
        uVar45 = local_b8._0_8_;
      }
      else if ((*pcVar58 == '\0') && (*(char *)(*(long *)(pcVar58 + 0x88) + 8) != '\0')) {
        uVar45 = (ulong)*(ushort *)(*(long *)(pcVar58 + 0x88) + 0x18);
        if ('\0' < pcVar58[0x54]) {
          plVar52 = (long *)(pcVar58 + 0x90);
          do {
            lVar46 = *plVar52;
            plVar52 = plVar52 + 1;
            uVar45 = uVar45 * *(ushort *)(lVar46 + 0x18);
          } while ((long *)(pcVar58 + (ulong)((int)pcVar58[0x54] - 1) * 8 + 0x98) != plVar52);
        }
      }
      else {
        uVar45 = 0xffffffffffffffff;
      }
      puVar38 = (ulong *)((long)*(int *)(local_188 + 8) * 0x38 + param_1[0xe]);
      if ((*(byte *)((long)puVar38 + 9) & 0x24) == 0) {
        *(undefined2 *)(puVar38 + 1) = 4;
      }
      else {
        puVar38 = (ulong *)out2PrereleaseWithClear();
      }
      *puVar38 = uVar45;
      goto LAB_00486c30;
    case 0x61:
      iVar32 = *(int *)(local_188 + 0xc);
      plVar52 = *(long **)((long)*(int *)(local_188 + 4) * 0x20 + puVar2[4] + 8);
      plVar62 = (long *)plVar52[1];
      plVar62[1] = *plVar52;
      if (iVar32 == 0xf) {
        uVar31 = *(int *)((long)plVar52 + 0x1c) + *(int *)(*plVar62 + 0x84);
      }
      else {
        uVar31 = *(uint *)(*(long *)(plVar62[3] + 0x50) + (long)(iVar32 * 4 + 0x24));
        uVar31 = uVar31 >> 0x18 | (uVar31 & 0xff0000) >> 8 | (uVar31 & 0xff00) << 8 | uVar31 << 0x18
        ;
      }
      plVar52 = (long *)((long)*(int *)(local_188 + 8) * 0x38 + param_1[0xe]);
      if ((*(byte *)((long)plVar52 + 9) & 0x24) == 0) {
        *(undefined2 *)(plVar52 + 1) = 4;
      }
      else {
        plVar52 = (long *)out2PrereleaseWithClear();
        uVar74 = uVar74 & 0xffffffff;
      }
      *plVar52 = (long)(int)uVar31;
      uVar45 = uVar74;
      break;
    case 0x62:
      lVar46 = (long)*(int *)(local_188 + 4) * 0x20 + puVar2[4];
      uVar31 = sqlite3BtreeUpdateMeta_isra_0
                         (**(undefined8 **)(lVar46 + 8),(*(undefined8 **)(lVar46 + 8))[1],
                          *(undefined4 *)(local_188 + 8));
      uVar74 = (ulong)uVar31;
      if (*(int *)(local_188 + 8) == 1) {
        **(int **)(lVar46 + 0x18) = *(int *)(local_188 + 0xc) - (uint)*(ushort *)(local_188 + 2);
        *(uint *)((long)puVar2 + 0x2cU) = *(uint *)((long)puVar2 + 0x2cU) | 1;
      }
      else if (*(int *)(local_188 + 8) == 2) {
        *(char *)(*(long *)(lVar46 + 0x18) + 0x70) = (char)*(undefined4 *)(local_188 + 0xc);
      }
      if (*(int *)(local_188 + 4) == 1) {
        for (lVar46 = puVar2[1]; lVar46 != 0; lVar46 = *(long *)(lVar46 + 0x10)) {
          *(byte *)(lVar46 + 0xce) = *(byte *)(lVar46 + 0xce) & 0xfc | 1;
        }
        *(byte *)((long)param_1 + 0xce) = *(byte *)((long)param_1 + 0xce) & 0xfc;
      }
LAB_00488bc1:
      if ((int)uVar74 == 0) goto LAB_00486be0;
      goto LAB_00486f40;
    case 99:
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      if ((lVar46 == 0) || (*(int *)(lVar46 + 0x44) != *(int *)(local_188 + 8))) {
        if ((*(byte *)((long)param_1 + 0xce) & 3) == 1) goto LAB_0048ec31;
        uVar45 = (ulong)*(int *)(local_188 + 0xc);
        uVar79 = 0;
        uVar74 = (ulong)*(uint *)(local_188 + 8);
        uVar55 = *(ushort *)(local_188 + 2);
        puVar69 = *(undefined8 **)(uVar45 * 0x20 + puVar2[4] + 8);
LAB_00486e90:
        if ((uVar55 & 0x10) != 0) {
          sqlite3VdbeMemIntegerify_isra_0(local_180 + uVar74 * 7);
          uVar74 = (ulong)*(uint *)(local_180 + uVar74 * 7);
        }
        if (local_188[1] == 0xf7) {
          lVar41 = *(long *)(local_188 + 0x10);
          uVar31 = (uint)*(ushort *)(lVar41 + 8);
        }
        else {
          lVar41 = 0;
          uVar31 = 0;
          if (local_188[1] == 0xfd) {
            uVar31 = *(uint *)(local_188 + 0x10);
          }
        }
        lVar46 = allocateCursor(param_1,*(undefined4 *)(local_188 + 4),uVar31,uVar45 & 0xffffffff,0)
        ;
        if (lVar46 == 0) goto LAB_0048814e;
        *(byte *)(lVar46 + 5) = *(byte *)(lVar46 + 5) | 4;
        *(undefined1 *)(lVar46 + 2) = 1;
        *(int *)(lVar46 + 0x44) = (int)uVar74;
        if (*(char *)((long)puVar69 + 0x11) != '\0') {
          *(undefined8 *)(puVar69[1] + 8) = *puVar69;
        }
        uVar31 = btreeCursor(puVar69,uVar74,uVar79);
        *(long *)(lVar46 + 0x38) = lVar41;
        *(bool *)(lVar46 + 4) = local_188[1] != 0xf7;
      }
      else {
        puVar66 = *(undefined1 **)(lVar46 + 0x30);
        sqlite3_free();
        *puVar66 = 1;
        *(undefined8 *)(puVar66 + 0x18) = 0;
      }
      *(byte *)(*(long *)(lVar46 + 0x30) + 3) = (byte)*(undefined2 *)(local_188 + 2) & 3;
      goto joined_r0x00489c96;
    case 100:
    case 0x65:
      if ((*(byte *)((long)param_1 + 0xce) & 3) != 1) {
        uVar45 = (ulong)*(int *)(local_188 + 0xc);
        uVar79 = 0;
        uVar74 = (ulong)*(uint *)(local_188 + 8);
        uVar55 = *(ushort *)(local_188 + 2);
        lVar46 = uVar45 * 0x20 + puVar2[4];
        puVar69 = *(undefined8 **)(lVar46 + 8);
        if (bVar78 == 0x65) {
          bVar78 = *(byte *)(*(long *)(lVar46 + 0x18) + 0x70);
          uVar79 = uVar55 & 8 | 4;
          if (bVar78 < *(byte *)((long)param_1 + 0xcb)) {
            *(byte *)((long)param_1 + 0xcb) = bVar78;
          }
        }
        goto LAB_00486e90;
      }
LAB_0048ec31:
      uVar45 = (ulong)(uint)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
      if (*(char *)((long)puVar2 + 99) != '\0') goto LAB_004864bc;
      uVar74 = 0x204;
      iVar28 = 0x204;
      uVar51 = param_1[0x16];
joined_r0x0048ec6e:
      if (uVar51 == 0) goto LAB_0048ec74;
      goto LAB_004863ea;
    case 0x66:
    case 0x67:
    case 0x68:
    case 0x69:
      puVar38 = local_180 + (long)*(int *)(local_188 + 0xc) * 7;
      if (((*(ushort *)(local_180 + (long)*(int *)(local_188 + 4) * 7 + 1) |
           *(ushort *)(local_180 + (long)*(int *)(local_188 + 8) * 7 + 1)) & 1) == 0) {
        uVar40 = sqlite3VdbeIntValue();
        uVar45 = sqlite3VdbeIntValue();
        if (bVar78 == 0x66) {
          uVar51 = uVar40 & uVar45;
        }
        else if (bVar78 == 0x67) {
          uVar51 = uVar40 | uVar45;
        }
        else {
          uVar51 = uVar40;
          if (uVar45 != 0) {
            if ((long)uVar45 < 0) {
              bVar78 = -bVar78 - 0x2f;
              if (-0x40 < (long)uVar45) {
                uVar45 = -uVar45;
                goto LAB_0048ea89;
              }
            }
            else if ((long)uVar45 < 0x40) {
LAB_0048ea89:
              bVar53 = (byte)uVar45;
              if (bVar78 == 0x68) {
                uVar51 = uVar40 << (bVar53 & 0x3f);
              }
              else {
                uVar51 = uVar40 >> (bVar53 & 0x3f);
                if ((long)uVar40 < 0) {
                  uVar51 = uVar51 | -1L << (-bVar53 & 0x3f);
                }
              }
              goto LAB_00486886;
            }
            uVar51 = ((ulong)(bVar78 == 0x68) | ~uVar40 >> 0x3f) - 1;
          }
        }
LAB_00486886:
        *puVar38 = uVar51;
        *(ushort *)(puVar38 + 1) = (ushort)puVar38[1] & 0x3e40 | 4;
        uVar45 = uVar74 & 0xffffffff;
      }
      else if ((*(byte *)((long)puVar38 + 9) & 0x24) == 0) {
        *(undefined2 *)(puVar38 + 1) = 1;
      }
      else {
        vdbeMemClearExternAndSetNull();
        uVar45 = uVar74 & 0xffffffff;
      }
      break;
    case 0x6a:
    case 0x6b:
    case 0x6c:
    case 0x6d:
    case 0x6e:
      pdVar64 = (double *)(local_180 + (long)*(int *)(local_188 + 4) * 7);
      uVar55 = *(ushort *)(pdVar64 + 1);
      uVar79 = uVar55 & 0x2c;
      if (uVar79 == 0) {
        if ((uVar55 & 0x12) != 0) {
          uVar79 = computeNumericType();
          uVar74 = uVar74 & 0xffffffff;
          goto LAB_0048bf6f;
        }
        pdVar60 = (double *)(local_180 + (long)*(int *)(local_188 + 8) * 7);
        uVar75 = *(ushort *)(pdVar60 + 1);
        uVar79 = 0;
        if ((uVar75 & 0x2c) == 0) goto LAB_00486710;
        pdVar65 = (double *)(local_180 + (long)*(int *)(local_188 + 0xc) * 7);
        if (((uVar75 | uVar55) & 1) != 0) goto LAB_0048ccd2;
LAB_0048674a:
        if ((uVar55 & 0x24) == 0) {
          dVar82 = 0.0;
          if ((uVar55 & 0x12) != 0) {
            dVar82 = (double)memRealValue_isra_0(*(undefined1 *)((long)pdVar64 + 10),
                                                 *(undefined4 *)((long)pdVar64 + 0xc),pdVar64[2]);
            uVar74 = uVar74 & 0xffffffff;
          }
        }
        else {
          dVar82 = (double)(long)*pdVar64;
        }
LAB_00486760:
        if ((uVar75 & 8) == 0) {
          if ((uVar75 & 0x24) == 0) {
            dVar81 = 0.0;
            if ((uVar75 & 0x12) != 0) {
              dVar81 = (double)memRealValue_isra_0(*(undefined1 *)((long)pdVar60 + 10),
                                                   *(undefined4 *)((long)pdVar60 + 0xc),pdVar60[2]);
              uVar74 = uVar74 & 0xffffffff;
            }
          }
          else {
            dVar81 = (double)(long)*pdVar60;
          }
        }
        else {
          dVar81 = *pdVar60;
        }
        bVar78 = *local_188;
        if (bVar78 == 0x6c) {
          dVar81 = dVar81 * dVar82;
          uVar40 = (ulong)dVar81 & 0x7ff0000000000000;
LAB_004867bb:
          if ((uVar40 == 0x7ff0000000000000) && (((ulong)dVar81 & 0xfffffffffffff) != 0))
          goto LAB_0048ccd2;
        }
        else {
          if (bVar78 < 0x6d) {
            if (bVar78 == 0x6a) {
              dVar81 = dVar81 + dVar82;
              uVar40 = (ulong)dVar81 & 0x7ff0000000000000;
            }
            else {
              if (bVar78 != 0x6b) goto LAB_0048e1fb;
              dVar81 = dVar81 - dVar82;
              uVar40 = (ulong)dVar81 & 0x7ff0000000000000;
            }
            goto LAB_004867bb;
          }
          if (bVar78 == 0x6d) {
            if (dVar82 == 0.0) goto LAB_0048ccd2;
            dVar81 = dVar81 / dVar82;
            uVar40 = (ulong)dVar81 & 0x7ff0000000000000;
            goto LAB_004867bb;
          }
LAB_0048e1fb:
          lVar46 = sqlite3VdbeIntValue(pdVar64);
          lVar41 = sqlite3VdbeIntValue();
          uVar74 = uVar74 & 0xffffffff;
          if (lVar46 == 0) goto LAB_0048ccd2;
          if (lVar46 != -1) {
            dVar81 = (double)(lVar41 % lVar46);
            uVar40 = (ulong)dVar81 & 0x7ff0000000000000;
            goto LAB_004867bb;
          }
          dVar81 = 0.0;
        }
        *pdVar65 = dVar81;
        *(ushort *)(pdVar65 + 1) = *(ushort *)(pdVar65 + 1) & 0x3e40 | 8;
        uVar45 = uVar74;
      }
      else {
LAB_0048bf6f:
        pdVar60 = (double *)(local_180 + (long)*(int *)(local_188 + 8) * 7);
        uVar75 = *(ushort *)(pdVar60 + 1);
        uVar27 = uVar75 & 0x2c;
        if (uVar27 != 0) {
LAB_0048bf8e:
          pdVar65 = (double *)(local_180 + (long)*(int *)(local_188 + 0xc) * 7);
          uVar55 = *(ushort *)(pdVar64 + 1);
          if ((uVar27 & uVar79 & 4) == 0) {
            uVar79 = uVar55 | uVar75;
            goto LAB_00486739;
          }
          bVar78 = *local_188;
          dVar82 = *pdVar64;
          dVar81 = *pdVar60;
          if (bVar78 == 0x6c) {
            dVar59 = (double)((long)dVar81 * (long)dVar82);
            if (SEXT816((long)dVar59) == SEXT816((long)dVar81) * SEXT816((long)dVar82))
            goto LAB_0048bfea;
          }
          else if (bVar78 < 0x6d) {
            if (bVar78 == 0x6a) {
              bVar80 = SCARRY8((long)dVar81,(long)dVar82);
            }
            else {
              if (bVar78 != 0x6b) goto LAB_0048dfb0;
              bVar80 = SBORROW8((long)dVar81,(long)dVar82);
              dVar82 = (double)-(long)dVar82;
            }
            dVar59 = (double)((long)dVar81 + (long)dVar82);
            if (!bVar80) goto LAB_0048bfea;
          }
          else {
            if (bVar78 != 0x6d) {
LAB_0048dfb0:
              if (dVar82 == 0.0) goto LAB_0048ccd2;
              dVar59 = 0.0;
              if (dVar82 != -NAN) {
                dVar59 = (double)((long)dVar81 % (long)dVar82);
              }
LAB_0048bfea:
              *pdVar65 = dVar59;
              *(ushort *)(pdVar65 + 1) = *(ushort *)(pdVar65 + 1) & 0x3e40 | 4;
              uVar45 = uVar74;
              break;
            }
            if (dVar82 == 0.0) goto LAB_0048ccd2;
            if ((dVar82 != -NAN) || (dVar81 != -0.0)) {
              dVar59 = (double)((long)dVar81 / (long)dVar82);
              goto LAB_0048bfea;
            }
          }
LAB_00486741:
          if ((uVar55 & 8) == 0) goto LAB_0048674a;
          dVar82 = *pdVar64;
          goto LAB_00486760;
        }
LAB_00486710:
        if ((uVar75 & 0x12) != 0) {
          uVar27 = computeNumericType();
          uVar75 = *(ushort *)(pdVar60 + 1);
          uVar74 = uVar74 & 0xffffffff;
          goto LAB_0048bf8e;
        }
        uVar75 = *(ushort *)(pdVar60 + 1);
        uVar55 = *(ushort *)(pdVar64 + 1);
        pdVar65 = (double *)(local_180 + (long)*(int *)(local_188 + 0xc) * 7);
        uVar79 = uVar75 | uVar55;
LAB_00486739:
        if ((uVar79 & 1) == 0) goto LAB_00486741;
LAB_0048ccd2:
        if ((*(byte *)((long)pdVar65 + 9) & 0x24) == 0) {
          *(undefined2 *)(pdVar65 + 1) = 1;
          uVar45 = uVar74;
        }
        else {
          vdbeMemClearExternAndSetNull();
          uVar45 = uVar74 & 0xffffffff;
        }
      }
      break;
    case 0x6f:
      puVar69 = local_180 + (long)*(int *)(local_188 + 4) * 7;
      uVar55 = *(ushort *)(puVar69 + 1);
      lVar41 = (long)*(int *)(local_188 + 8) * 0x38;
      lVar46 = (long)*(int *)(local_188 + 0xc) * 0x38;
      puVar42 = local_180 + (long)*(int *)(local_188 + 8) * 7;
      uVar79 = *(ushort *)(puVar42 + 1);
      puVar43 = local_180 + (long)*(int *)(local_188 + 0xc) * 7;
      if (((uVar79 | uVar55) & 1) == 0) {
        if ((uVar55 & 0x12) == 0) {
          iVar30 = sqlite3VdbeMemStringify(puVar69,cVar25,0);
LAB_0048d62d:
          if (iVar30 != 0) goto LAB_0048814e;
          uVar79 = *(ushort *)(puVar42 + 1);
          uVar55 = *(ushort *)(puVar69 + 1) & 0xfffd;
        }
        else if ((uVar55 & 0x4000) != 0) {
          iVar30 = sqlite3VdbeMemExpandBlob(puVar69);
          goto LAB_0048d62d;
        }
        if ((uVar79 & 0x12) == 0) {
          iVar30 = sqlite3VdbeMemStringify(puVar42,cVar25,0);
LAB_0048d540:
          if (iVar30 != 0) goto LAB_0048814e;
          uVar79 = *(ushort *)(puVar42 + 1) & 0xfffd;
        }
        else if ((uVar79 & 0x4000) != 0) {
          iVar30 = sqlite3VdbeMemExpandBlob(puVar42);
          goto LAB_0048d540;
        }
        iVar30 = *(int *)((long)puVar42 + 0xc) + *(int *)((long)puVar69 + 0xc);
        if (*(int *)(puVar2 + 0x11) < iVar30) goto LAB_0048707c;
        iVar32 = sqlite3VdbeMemGrow(puVar43,iVar30 + 3,lVar41 == lVar46);
        if (iVar32 != 0) goto LAB_0048814e;
        *(ushort *)(puVar43 + 1) = *(ushort *)(puVar43 + 1) & 0x3e40 | 2;
        if (lVar41 != lVar46) {
          memcpy((void *)puVar43[2],(void *)puVar42[2],(long)*(int *)((long)puVar42 + 0xc));
          *(ushort *)(puVar42 + 1) = uVar79;
        }
        memcpy((void *)((long)*(int *)((long)puVar42 + 0xc) + puVar43[2]),(void *)puVar69[2],
               (long)*(int *)((long)puVar69 + 0xc));
        lVar41 = (long)iVar30;
        lVar46 = puVar43[2];
        *(ushort *)(puVar69 + 1) = uVar55;
        *(undefined1 *)(lVar46 + lVar41) = 0;
        *(undefined1 *)(puVar43[2] + 1 + lVar41) = 0;
        *(undefined1 *)(puVar43[2] + 2 + lVar41) = 0;
        *(int *)((long)puVar43 + 0xc) = iVar30;
        *(ushort *)(puVar43 + 1) = *(ushort *)(puVar43 + 1) | 0x200;
        *(char *)((long)puVar43 + 10) = cVar25;
        uVar45 = uVar74 & 0xffffffff;
      }
      else if ((*(byte *)((long)puVar43 + 9) & 0x24) == 0) {
        *(undefined2 *)(puVar43 + 1) = 1;
      }
      else {
        vdbeMemClearExternAndSetNull();
        uVar45 = uVar74 & 0xffffffff;
      }
      break;
    case 0x70:
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 8) * 8);
      lVar41 = allocateCursor(param_1,*(undefined4 *)(local_188 + 4),(int)*(short *)(lVar46 + 0x48),
                              0xffffffff,0);
      if (lVar41 == 0) goto LAB_0048814e;
      *(undefined1 *)(lVar41 + 2) = 1;
      *(undefined8 *)(lVar41 + 0x38) = *(undefined8 *)(lVar46 + 0x38);
      *(undefined1 *)(lVar41 + 4) = *(undefined1 *)(lVar46 + 4);
      uVar1 = *(undefined4 *)(lVar46 + 0x44);
      puVar69 = *(undefined8 **)(lVar46 + 8);
      *(undefined4 *)(lVar41 + 0x44) = uVar1;
      bVar78 = *(byte *)(lVar46 + 5);
      *(undefined8 **)(lVar41 + 8) = puVar69;
      *(byte *)(lVar41 + 5) = bVar78 & 4 | 9 | *(byte *)(lVar41 + 5) & 0xf2;
      *(byte *)(lVar46 + 5) = *(byte *)(lVar46 + 5) | 8;
      if (*(char *)((long)puVar69 + 0x11) == '\0') {
        uVar31 = btreeCursor(puVar69,uVar1,4);
        uVar45 = (ulong)uVar31;
      }
      else {
        *(undefined8 *)(puVar69[1] + 8) = *puVar69;
        uVar31 = btreeCursor(puVar69,uVar1,4);
        uVar45 = (ulong)uVar31;
      }
      break;
    case 0x71:
      iVar32 = *(int *)(local_188 + 4);
      puVar38 = local_180 + (long)*(int *)(local_188 + 8) * 7;
      if ((*(byte *)((long)puVar38 + 9) & 0x24) == 0) {
        *(undefined2 *)(puVar38 + 1) = 1;
      }
      else {
        vdbeMemClearExternAndSetNull();
        uVar74 = uVar74 & 0xffffffff;
      }
      uVar45 = uVar74;
      if ((*(byte *)(local_180 + (long)iVar32 * 7 + 1) & 1) == 0) {
        *(undefined2 *)(puVar38 + 1) = 4;
        uVar40 = sqlite3VdbeIntValue();
        *puVar38 = ~uVar40;
        uVar45 = uVar74 & 0xffffffff;
      }
      break;
    case 0x72:
    case 0x73:
      iVar30 = *(int *)(local_188 + 0xc);
      if (0 < iVar30) {
        *(undefined4 *)((long)local_180 + (long)iVar30 * 0x38 + 0xc) = 0;
        local_180[(long)iVar30 * 7 + 2] = "";
      }
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      if (((lVar46 == 0) || ((*(byte *)(lVar46 + 5) & 8) != 0)) ||
         ((int)*(short *)(lVar46 + 0x48) < *(int *)(local_188 + 8))) {
        lVar46 = allocateCursor(param_1,(long)*(int *)(local_188 + 4),*(undefined4 *)(local_188 + 8)
                                ,0xffffffff,0);
        if (lVar46 == 0) goto LAB_0048814e;
        *(byte *)(lVar46 + 5) = *(byte *)(lVar46 + 5) | 1;
        uVar31 = sqlite3BtreeOpen(*puVar2,0,puVar2,lVar46 + 8,*(ushort *)(local_188 + 2) | 5);
        uVar74 = (ulong)uVar31;
        if (uVar31 == 0) {
          uVar31 = sqlite3BtreeBeginTrans(*(undefined8 *)(lVar46 + 8),1,0);
          if (uVar31 == 0) {
            lVar41 = *(long *)(local_188 + 0x10);
            puVar69 = *(undefined8 **)(lVar46 + 8);
            *(long *)(lVar46 + 0x38) = lVar41;
            if (lVar41 == 0) {
              *(undefined4 *)(lVar46 + 0x44) = 1;
              if (*(char *)((long)puVar69 + 0x11) != '\0') {
                *(undefined8 *)(puVar69[1] + 8) = *puVar69;
              }
              uVar31 = btreeCursor(puVar69,1,4);
              uVar26 = 1;
            }
            else {
              uVar55 = *(ushort *)(local_188 + 2);
              *(undefined8 *)(puVar69[1] + 8) = *puVar69;
              uVar31 = btreeCreateTable(puVar69,lVar46 + 0x44,uVar55 | 2);
              if (uVar31 != 0) {
                *(ushort *)(lVar46 + 4) =
                     (ushort)(*(short *)(local_188 + 2) != 8) << 10 |
                     *(ushort *)(lVar46 + 4) & 0xfb00;
                goto LAB_00486e02;
              }
              puVar69 = *(undefined8 **)(lVar46 + 8);
              uVar1 = *(undefined4 *)(lVar46 + 0x44);
              if (*(char *)((long)puVar69 + 0x11) == '\0') {
                uVar31 = btreeCursor(puVar69,uVar1,4);
                uVar26 = 0;
              }
              else {
                *(undefined8 *)(puVar69[1] + 8) = *puVar69;
                uVar31 = btreeCursor(puVar69,uVar1,4);
                uVar26 = 0;
              }
            }
            *(undefined1 *)(lVar46 + 4) = uVar26;
            *(byte *)(lVar46 + 5) =
                 *(byte *)(lVar46 + 5) & 0xfb | (*(short *)(local_188 + 2) != 8) << 2;
            if (uVar31 == 0) goto LAB_0048dc6f;
          }
          else {
            *(byte *)(lVar46 + 5) =
                 *(byte *)(lVar46 + 5) & 0xfb | (*(short *)(local_188 + 2) != 8) << 2;
          }
LAB_00486e02:
          sqlite3BtreeClose_isra_0(*(undefined8 *)(lVar46 + 8));
          cVar25 = *(char *)((long)puVar2 + 99);
          uVar74 = (ulong)uVar31;
          goto LAB_00486f49;
        }
        goto LAB_00486f40;
      }
      *(undefined4 *)(lVar46 + 0x20) = 0;
      *(undefined8 *)(lVar46 + 0x10) = 0;
      uVar31 = sqlite3BtreeClearTable(*(undefined8 *)(lVar46 + 8),*(undefined4 *)(lVar46 + 0x44),0);
      uVar74 = (ulong)uVar31;
      if (uVar31 != 0) goto LAB_00486f40;
LAB_0048dc6f:
      *(undefined1 *)(lVar46 + 2) = 1;
      uVar45 = 0;
      break;
    case 0x74:
      lVar46 = (long)*(int *)(local_188 + 8) * 0x38 + param_1[0xe];
      if ((*(byte *)(lVar46 + 9) & 0x24) == 0) {
        *(undefined2 *)(lVar46 + 8) = 4;
      }
      else {
        lVar46 = out2PrereleaseWithClear(lVar46);
        uVar74 = uVar74 & 0xffffffff;
      }
      pcVar58 = *(char **)(local_188 + 0x10);
      if (pcVar58 == (char *)0x0) {
        uVar31 = 0;
      }
      else {
        sVar37 = strlen(pcVar58);
        uVar74 = uVar74 & 0xffffffff;
        uVar31 = (uint)sVar37 & 0x3fffffff;
      }
      *(uint *)(local_188 + 4) = uVar31;
      if (cVar25 != '\x01') {
        iVar30 = sqlite3VdbeMemSetStr(lVar46,pcVar58,0xffffffffffffffff);
        if (iVar30 != 0) goto LAB_0048707c;
        uVar55 = *(ushort *)(lVar46 + 8);
        if (((uVar55 & 2) != 0) && (*(char *)(lVar46 + 10) != cVar25)) {
          iVar30 = sqlite3VdbeMemTranslate(lVar46,cVar25);
          if (iVar30 != 0) goto LAB_0048814e;
          uVar55 = *(ushort *)(lVar46 + 8);
        }
        uVar74 = 0;
        *(undefined4 *)(lVar46 + 0x20) = 0;
        *(ushort *)(lVar46 + 8) = uVar55 | 0x800;
        if ((local_188[1] == 0xf9) && (*(long *)(local_188 + 0x10) != 0)) {
          sqlite3DbFreeNN(puVar2);
        }
        local_188[1] = 0xf9;
        *(undefined8 *)(local_188 + 0x10) = *(undefined8 *)(lVar46 + 0x10);
        uVar31 = *(uint *)(lVar46 + 0xc);
        *(uint *)(local_188 + 4) = uVar31;
      }
      if ((int)uVar31 <= *(int *)(puVar2 + 0x11)) {
        *local_188 = 0x48;
        goto switchD_004863a7_caseD_48;
      }
      goto LAB_0048707c;
    case 0x75:
      lVar46 = allocateCursor(param_1,*(undefined4 *)(local_188 + 4),*(undefined4 *)(local_188 + 8))
      ;
      if (lVar46 == 0) goto LAB_0048814e;
      uVar1 = *(undefined4 *)(local_188 + 0xc);
      *(undefined8 *)(lVar46 + 0x38) = *(undefined8 *)(local_188 + 0x10);
      uVar31 = sqlite3VdbeSorterInit(puVar2,uVar1,lVar46);
      uVar45 = (ulong)uVar31;
      if (uVar31 != 0) goto LAB_004892a2;
      break;
    case 0x76:
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      lVar41 = *(long *)(lVar46 + 0x10);
      *(long *)(lVar46 + 0x10) = lVar41 + 1;
joined_r0x004887d6:
      if (lVar41 == 0) goto LAB_004865c0;
      break;
    case 0x77:
      lVar46 = allocateCursor(param_1,*(undefined4 *)(local_188 + 4),
                              *(undefined4 *)(local_188 + 0xc),0xffffffff);
      if (lVar46 == 0) goto LAB_0048814e;
      *(undefined1 *)(lVar46 + 2) = 1;
      uVar1 = *(undefined4 *)(local_188 + 8);
      *(undefined1 *)(lVar46 + 4) = 1;
      *(undefined4 *)(lVar46 + 0x24) = uVar1;
      *(undefined1 **)(lVar46 + 0x30) = &fakeCursor_19;
      uVar45 = uVar74 & 0xffffffff;
      break;
    case 0x78:
      sqlite3VdbeFreeCursor
                (param_1,*(undefined8 *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8));
      *(undefined8 *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8) = 0;
      uVar45 = uVar74 & 0xffffffff;
      break;
    case 0x7a:
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 0x1c) * 8);
      pcVar58 = *(char **)(lVar46 + 0x30);
      if (*pcVar58 == '\0') {
        local_f8 = *(ulong *)(lVar46 + 0x38);
        iVar30 = *(int *)(local_188 + 4);
        local_e8 = (byte *)(CONCAT62((int6)((ulong)local_e8 >> 0x10),
                                     (short)*(undefined4 *)(local_188 + 0x28)) & 0xffffffffff00ffff)
        ;
        uStack_f0 = local_180 + (long)*(int *)(local_188 + 0x24) * 7;
        while( true ) {
          getCellInfo(pcVar58);
          uVar31 = *(uint *)(pcVar58 + 0x40);
          uVar45 = (ulong)uVar31;
          if (0x7ffffffe < uVar45 - 1) {
            uVar50 = 0x148cf;
            goto LAB_0048ca32;
          }
          uVar50 = *(undefined8 *)(pcVar58 + 0x38);
          local_98._8_8_ = puVar2;
          uVar3 = local_b8._0_8_;
          stack0xffffffffffffff50 = 0;
          auVar12._12_4_ = 0;
          auVar12._0_12_ = local_98._4_12_;
          local_98 = auVar12 << 0x20;
          uVar29 = (int)*(undefined8 *)(*(long *)(pcVar58 + 0x88) + 0x58) - (int)uVar50;
          if ((int)uVar29 < 0) {
            uVar29 = 0;
          }
          local_a8._0_8_ = uVar50;
          if ((int)(uint)*(ushort *)(pcVar58 + 0x44) < (int)uVar29) {
            uVar29 = (uint)*(ushort *)(pcVar58 + 0x44);
          }
          if (uVar29 < uVar31) {
            uVar31 = sqlite3VdbeMemFromBtree(pcVar58,0,uVar31);
            uVar74 = (ulong)uVar31;
            if (uVar31 != 0) goto LAB_00486f40;
            uVar45 = (ulong)uStack_ac;
            uVar50 = local_a8._0_8_;
          }
          else {
            uStack_ac = uVar31;
            stack0xffffffffffffff50 = 0x1010;
            _local_b8 = CONCAT28(stack0xffffffffffffff50,uVar3);
          }
          iVar33 = sqlite3VdbeRecordCompareWithSkip(uVar45,uVar50,&local_f8);
          if (((bStack_af & 0x24) != 0) || (local_98._0_4_ != 0)) {
            vdbeMemClear();
          }
          if (0 < iVar33) goto LAB_0048e08e;
          if (iVar33 == 0) goto LAB_004869d0;
          if (iVar30 < 1) {
            uVar45 = 0;
            goto switchD_004863a7_caseD_57;
          }
          uVar31 = sqlite3BtreeNext(*(undefined8 *)(lVar46 + 0x30),0);
          uVar74 = (ulong)uVar31;
          if (uVar31 != 0) break;
          pcVar58 = *(char **)(lVar46 + 0x30);
          iVar30 = iVar30 + -1;
        }
        if (uVar31 == 0x65) {
LAB_0048e08e:
          local_188 = local_188 + 0x18;
          goto LAB_004869d0;
        }
        goto LAB_00486f40;
      }
      break;
    case 0x7b:
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      if ((int)(uint)*(ushort *)(lVar46 + 6) < *(int *)(local_188 + 8)) {
        *(short *)(lVar46 + 6) = (short)*(int *)(local_188 + 8);
      }
      else if (*(int *)(local_188 + 0xc) < (int)(uint)*(ushort *)(lVar46 + 6)) {
        *(short *)(lVar46 + 6) = (short)*(int *)(local_188 + 0xc);
      }
      break;
    case 0x7c:
      plVar52 = (long *)((long)*(int *)(local_188 + 8) * 0x38 + param_1[0xe]);
      if ((*(byte *)((long)plVar52 + 9) & 0x24) == 0) {
        *(undefined2 *)(plVar52 + 1) = 4;
      }
      else {
        plVar52 = (long *)out2PrereleaseWithClear();
        uVar74 = uVar74 & 0xffffffff;
      }
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      lVar41 = *(long *)(lVar46 + 0x10);
      *(long *)(lVar46 + 0x10) = lVar41 + 1;
      *plVar52 = lVar41;
      uVar45 = uVar74;
      break;
    case 0x7d:
      local_f8 = local_f8 & 0xffffffff00000000;
      auVar13._8_8_ = 0;
      auVar13._0_8_ = stack0xffffffffffffff50;
      _local_b8 = auVar13 << 0x40;
      plVar52 = (long *)((long)*(int *)(local_188 + 8) * 0x38 + param_1[0xe]);
      if ((*(byte *)((long)plVar52 + 9) & 0x24) == 0) {
        *(undefined2 *)(plVar52 + 1) = 4;
      }
      else {
        plVar52 = (long *)out2PrereleaseWithClear(plVar52);
      }
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      if ((*(byte *)(lVar46 + 5) & 2) == 0) {
        uVar31 = sqlite3BtreeLast(*(undefined8 *)(lVar46 + 0x30),&local_f8);
        if (uVar31 != 0) {
LAB_0048daee:
          uVar74 = (ulong)uVar31;
          goto LAB_00486f40;
        }
        if ((uint)local_f8 == 0) {
          lVar41 = *(long *)(lVar46 + 0x30);
          getCellInfo();
          lVar41 = *(long *)(lVar41 + 0x30);
          local_b8._0_8_ = lVar41;
          if (lVar41 == 0x7fffffffffffffff) {
            *(byte *)(lVar46 + 5) = *(byte *)(lVar46 + 5) | 2;
          }
          else {
            local_b8._0_8_ = lVar41 + 1;
          }
        }
        else {
          local_b8._0_8_ = 1;
        }
        iVar30 = *(int *)(local_188 + 0xc);
        if (iVar30 != 0) {
          uVar31 = 0;
          goto LAB_004886d7;
        }
        if ((*(byte *)(lVar46 + 5) & 2) != 0) goto LAB_0048d256;
        uVar45 = 0;
        lVar41 = local_b8._0_8_;
      }
      else {
        iVar30 = *(int *)(local_188 + 0xc);
        if (iVar30 == 0) {
LAB_0048d256:
          iVar30 = 100;
          while( true ) {
            iVar33 = sqlite3_initialize();
            if (iVar33 == 0) {
              sqlite3_randomness_part_0(8,local_b8);
            }
            lVar41 = (local_b8._0_8_ & 0x3fffffffffffffff) + 1;
            local_b8._0_8_ = lVar41;
            uVar31 = sqlite3BtreeTableMoveto(*(undefined8 *)(lVar46 + 0x30),lVar41,0,&local_f8);
            if (uVar31 != 0) {
              uVar74 = (ulong)uVar31;
              goto LAB_00486f40;
            }
            if ((uint)local_f8 != 0) break;
            iVar30 = iVar30 + -1;
            if (iVar30 == 0) goto LAB_0048e944;
          }
          uVar45 = 0;
        }
        else {
LAB_004886d7:
          uVar45 = param_1[0x21];
          puVar69 = local_180;
          if (param_1[0x21] != 0) {
            do {
              uVar74 = uVar45;
              uVar45 = *(ulong *)(uVar74 + 8);
            } while (uVar45 != 0);
            puVar69 = *(undefined8 **)(uVar74 + 0x20);
          }
          sqlite3VdbeMemIntegerify_isra_0();
          lVar57 = puVar69[(long)iVar30 * 7];
          if ((lVar57 == 0x7fffffffffffffff) || ((*(byte *)(lVar46 + 5) & 2) != 0)) {
LAB_0048e944:
            uVar74 = 0xd;
            goto LAB_00486f40;
          }
          uVar45 = (ulong)uVar31;
          lVar41 = local_b8._0_8_;
          if ((long)local_b8._0_8_ <= lVar57) {
            lVar41 = lVar57 + 1;
          }
          puVar69[(long)iVar30 * 7] = lVar41;
        }
      }
      *(undefined1 *)(lVar46 + 3) = 0;
      *(undefined4 *)(lVar46 + 0x20) = 0;
      *plVar52 = lVar41;
      break;
    case 0x7e:
      lVar41 = 0;
      uVar50 = 0;
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      puVar69 = local_180 + (long)*(int *)(local_188 + 8) * 7;
      uVar45 = local_180[(long)*(int *)(local_188 + 0xc) * 7];
      if ((local_188[1] == 0xfa) && (puVar2[0x27] != 0)) {
        lVar41 = *(long *)(local_188 + 0x10);
        uVar50 = *(undefined8 *)((long)*(char *)(lVar46 + 1) * 0x20 + puVar2[4]);
      }
      uVar55 = *(ushort *)(local_188 + 2);
      if ((uVar55 & 1) != 0) {
        param_1[8] = param_1[8] + 1;
      }
      if ((uVar55 & 0x20) != 0) {
        puVar2[7] = uVar45;
      }
      local_a8._0_8_ = puVar69[2];
      _local_a8 = CONCAT88(uVar3,local_a8._0_8_);
      local_98._4_4_ = *(undefined4 *)((long)puVar69 + 0xc);
      local_98._8_4_ = 0;
      if ((*(byte *)((long)puVar69 + 9) & 0x40) != 0) {
        local_98._8_4_ = *(undefined4 *)puVar69;
      }
      local_98._12_4_ = auVar16._12_4_;
      auVar11._8_8_ = 0;
      auVar11._0_8_ = uVar45;
      _local_b8 = auVar11 << 0x40;
      uVar31 = sqlite3BtreeInsert(*(undefined8 *)(lVar46 + 0x30),local_b8,uVar55 & 0x8a);
      *(undefined1 *)(lVar46 + 3) = 0;
      *(undefined4 *)(lVar46 + 0x20) = 0;
      uVar74 = (ulong)uVar31;
      if (uVar31 == 0) {
        if (lVar41 != 0) {
          (*(code *)puVar2[0x27])
                    (puVar2[0x26],
                     (-(uint)((*(ushort *)(local_188 + 2) & 4) == 0) & 0xfffffffb) + 0x17,uVar50);
        }
        goto LAB_00486be0;
      }
      goto LAB_00486f40;
    case 0x7f:
      uVar50 = 0;
      if (*(int *)(local_188 + 0xc) != 0) {
        uVar50 = local_180[(long)*(int *)(local_188 + 0xc) * 7];
      }
      uVar31 = sqlite3BtreeTransferRow
                         (*(undefined8 *)
                           (*(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8) + 0x30),
                          *(undefined8 *)
                           (*(long *)(param_1[0x10] + (long)*(int *)(local_188 + 8) * 8) + 0x30),
                          uVar50);
      uVar74 = (ulong)uVar31;
      goto LAB_00487cb3;
    case 0x80:
      lVar41 = 0;
      uVar50 = 0;
      uVar31 = *(uint *)(local_188 + 8);
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      uVar26 = (undefined1)*(ushort *)(local_188 + 2);
      if ((local_188[1] == 0xfa) && (puVar2[0x27] != 0)) {
        lVar41 = *(long *)(local_188 + 0x10);
        uVar50 = *(undefined8 *)((long)*(char *)(lVar46 + 1) * 0x20 + puVar2[4]);
        if (((*(ushort *)(local_188 + 2) & 2) != 0) && (*(char *)(lVar46 + 4) != '\0')) {
          lVar57 = *(long *)(lVar46 + 0x30);
          getCellInfo(lVar57);
          *(undefined8 *)(lVar46 + 0x50) = *(undefined8 *)(lVar57 + 0x30);
          uVar26 = (undefined1)*(undefined2 *)(local_188 + 2);
        }
      }
      uVar29 = sqlite3BtreeDelete(*(undefined8 *)(lVar46 + 0x30),uVar26);
      *(undefined8 *)(lVar46 + 0x20) = 0;
      uVar74 = (ulong)uVar29;
      if (uVar29 == 0) {
        if ((uVar31 & 1) != 0) {
          param_1[8] = param_1[8] + 1;
          if ((((code *)puVar2[0x27] != (code *)0x0) && (lVar41 != 0)) &&
             ((*(byte *)(lVar41 + 0x30) & 0x80) == 0)) {
            (*(code *)puVar2[0x27])(puVar2[0x26],9,uVar50);
            goto LAB_0048b3aa;
          }
        }
        goto LAB_00486be0;
      }
      goto LAB_00486f40;
    case 0x81:
      uVar40 = param_1[8];
      puVar2[0xf] = uVar40;
      puVar2[0x10] = puVar2[0x10] + uVar40;
      param_1[8] = 0;
      break;
    case 0x82:
      iVar30 = *(int *)(local_188 + 0xc);
      iVar33 = *(int *)(local_188 + 0x10);
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      lVar41 = *(long *)(lVar46 + 0x30);
      uVar50 = *(undefined8 *)(lVar46 + 0x38);
      lVar46 = *(long *)(lVar41 + 0x30);
      if (lVar46 == 0) {
        lVar46 = sqlite3VdbeAllocUnpackedRecord();
        *(long *)(lVar41 + 0x30) = lVar46;
        if (lVar46 == 0) goto LAB_004892a2;
        *(short *)(lVar46 + 0x10) = (short)iVar33;
      }
      if (*(char *)(lVar41 + 0x58) == '\0') {
        uVar1 = **(undefined4 **)(lVar41 + 0x38);
        puVar56 = *(undefined4 **)(lVar41 + 0x38) + 4;
      }
      else {
        lVar41 = (long)*(int *)(*(long *)(*(long *)(lVar41 + 0x18) + 0x10) + 4) * 0x50 +
                 *(long *)(*(long *)(lVar41 + 0x18) + 0x18);
        uVar1 = *(undefined4 *)(lVar41 + 0x14);
        puVar56 = *(undefined4 **)(lVar41 + 0x28);
      }
      sqlite3VdbeRecordUnpack(uVar50,uVar1,puVar56);
      if (0 < iVar33) {
        lVar41 = *(long *)(lVar46 + 8);
        lVar57 = (long)iVar33 * 0x38 + lVar41;
        do {
          if ((*(byte *)(lVar41 + 8) & 1) != 0) goto LAB_004869d0;
          lVar41 = lVar41 + 0x38;
        } while (lVar57 != lVar41);
      }
      iVar32 = sqlite3VdbeRecordCompareWithSkip
                         (*(undefined4 *)((long)local_180 + (long)iVar30 * 0x38 + 0xc),
                          local_180[(long)iVar30 * 7 + 2],lVar46);
      if (iVar32 != 0) goto LAB_004869d0;
      goto LAB_00486be0;
    case 0x83:
      puVar69 = local_180 + (long)*(int *)(local_188 + 8) * 7;
      lVar46 = *(long *)(*(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8) + 0x30);
      if (*(char *)(lVar46 + 0x58) == '\0') {
        iVar30 = **(int **)(lVar46 + 0x38);
        piVar61 = *(int **)(lVar46 + 0x38) + 4;
      }
      else {
        lVar46 = (long)*(int *)(*(long *)(*(long *)(lVar46 + 0x18) + 0x10) + 4) * 0x50 +
                 *(long *)(*(long *)(lVar46 + 0x18) + 0x18);
        iVar30 = *(int *)(lVar46 + 0x14);
        piVar61 = *(int **)(lVar46 + 0x28);
      }
      if (*(int *)(puVar69 + 4) < iVar30) {
        iVar33 = sqlite3VdbeMemGrow(puVar69,iVar30,0);
        if (iVar33 != 0) goto LAB_004892a2;
        pvVar71 = (void *)puVar69[2];
        uVar55 = *(ushort *)(puVar69 + 1) & 0x3e40 | 0x10;
      }
      else {
        pvVar71 = (void *)puVar69[3];
        uVar55 = 0x10;
        puVar69[2] = pvVar71;
      }
      *(int *)((long)puVar69 + 0xc) = iVar30;
      *(ushort *)(puVar69 + 1) = uVar55;
      memcpy(pvVar71,piVar61,(long)iVar30);
      *(undefined4 *)(*(long *)(param_1[0x10] + (long)*(int *)(local_188 + 0xc) * 8) + 0x20) = 0;
      uVar45 = 0;
      break;
    case 0x84:
      lVar46 = (long)*(int *)(local_188 + 8) * 0x38 + param_1[0xe];
      if ((*(byte *)(lVar46 + 9) & 0x24) == 0) {
        *(undefined2 *)(lVar46 + 8) = 4;
      }
      else {
        lVar46 = out2PrereleaseWithClear(lVar46);
      }
      lVar41 = *(long *)(*(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8) + 0x30);
      getCellInfo();
      uVar31 = *(uint *)(lVar41 + 0x40);
      if (*(uint *)(puVar2 + 0x11) < uVar31) goto LAB_0048707c;
      uVar29 = (int)*(undefined8 *)(*(long *)(lVar41 + 0x88) + 0x58) -
               (int)*(undefined8 *)(lVar41 + 0x38);
      if ((int)uVar29 < 0) {
        uVar29 = 0;
      }
      uVar55 = *(ushort *)(lVar41 + 0x44);
      *(undefined8 *)(lVar46 + 0x10) = *(undefined8 *)(lVar41 + 0x38);
      if ((int)(uint)uVar55 < (int)uVar29) {
        uVar29 = (uint)uVar55;
      }
      if (uVar29 < uVar31) {
        uVar31 = sqlite3VdbeMemFromBtree(lVar41,0);
        uVar74 = (ulong)uVar31;
        if (uVar31 != 0) goto LAB_00486f40;
        if ((*(int *)(local_188 + 0xc) != 0) || ((*(byte *)(lVar46 + 9) & 0x10) == 0))
        goto LAB_00486be0;
      }
      else {
        *(uint *)(lVar46 + 0xc) = uVar31;
        *(undefined2 *)(lVar46 + 8) = 0x1010;
        if (*(int *)(local_188 + 0xc) != 0) goto LAB_0048ad70;
      }
      iVar32 = sqlite3VdbeMemMakeWriteable();
      if (iVar32 == 0) goto LAB_00486be0;
      goto LAB_0048814e;
    case 0x85:
      plVar52 = (long *)((long)*(int *)(local_188 + 8) * 0x38 + param_1[0xe]);
      if ((*(byte *)((long)plVar52 + 9) & 0x24) == 0) {
        *(undefined2 *)(plVar52 + 1) = 4;
      }
      else {
        plVar52 = (long *)out2PrereleaseWithClear();
        uVar74 = uVar74 & 0xffffffff;
      }
      pcVar58 = *(char **)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      if (pcVar58[2] == '\0') {
        if (pcVar58[3] == '\0') {
          plVar62 = *(long **)(pcVar58 + 0x30);
          if (*pcVar58 == '\x02') {
            plVar5 = (long *)*plVar62;
            uVar31 = (**(code **)(*plVar5 + 0x60))(plVar62,local_b8);
            lVar46 = plVar5[2];
            if (lVar46 != 0) {
              uVar45 = *param_1;
              if (param_1[0x16] != 0) {
                sqlite3DbFreeNN(uVar45,param_1[0x16]);
                lVar46 = plVar5[2];
              }
              uVar45 = sqlite3DbStrDup(uVar45,lVar46);
              param_1[0x16] = uVar45;
              sqlite3_free();
              plVar5[2] = 0;
            }
            uVar74 = (ulong)uVar31;
            if (uVar31 != 0) goto LAB_00486f40;
            lVar46 = local_b8._0_8_;
          }
          else {
            if ((char)*plVar62 != '\0') {
              uVar31 = handleMovedCursor();
              uVar74 = (ulong)uVar31;
              if (uVar31 != 0) goto LAB_00486f40;
              if (pcVar58[2] != '\0') {
                *(undefined2 *)(plVar52 + 1) = 1;
                uVar45 = uVar74;
                break;
              }
              plVar62 = *(long **)(pcVar58 + 0x30);
            }
            getCellInfo();
            lVar46 = plVar62[6];
            uVar74 = 0;
          }
        }
        else {
          lVar46 = *(long *)(pcVar58 + 0x50);
        }
        *plVar52 = lVar46;
        uVar45 = uVar74;
      }
      else {
        *(undefined2 *)(plVar52 + 1) = 1;
        uVar45 = uVar74;
      }
      break;
    case 0x86:
      pcVar58 = *(char **)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      pcVar58[2] = '\x01';
      pcVar58[0x20] = '\0';
      pcVar58[0x21] = '\0';
      pcVar58[0x22] = '\0';
      pcVar58[0x23] = '\0';
      if (*pcVar58 == '\0') {
        puVar66 = *(undefined1 **)(pcVar58 + 0x30);
        sqlite3_free();
        *puVar66 = 1;
        *(undefined8 *)(puVar66 + 0x18) = 0;
        uVar45 = uVar74 & 0xffffffff;
      }
      break;
    case 0x88:
      puVar69 = local_180 + (long)*(int *)(local_188 + 8) * 7;
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      uVar55 = *(ushort *)(local_188 + 2);
      if ((uVar55 & 1) != 0) {
        param_1[8] = param_1[8] + 1;
      }
      local_a8._0_8_ = uVar50;
      if ((*(byte *)((long)puVar69 + 9) & 0x40) != 0) {
        iVar30 = sqlite3VdbeMemExpandBlob(puVar69);
        if (iVar30 != 0) goto LAB_0048cc10;
        uVar55 = *(ushort *)(local_188 + 2);
      }
      stack0xffffffffffffff50 = (long)*(int *)((long)puVar69 + 0xc);
      local_b8._0_8_ = puVar69[2];
      stack0xffffffffffffff60 = local_180 + (long)*(int *)(local_188 + 0xc) * 7;
      local_98._0_2_ = (short)*(undefined4 *)(local_188 + 0x10);
      uVar31 = sqlite3BtreeInsert(*(undefined8 *)(lVar46 + 0x30),local_b8,uVar55 & 0x8a);
      *(undefined4 *)(lVar46 + 0x20) = 0;
      goto joined_r0x0048b06c;
    case 0x89:
      puVar69 = local_180 + (long)*(int *)(local_188 + 8) * 7;
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      if ((*(byte *)((long)puVar69 + 9) & 0x40) != 0) {
        iVar30 = sqlite3VdbeMemExpandBlob(puVar69);
        if (iVar30 != 0) goto LAB_004892a2;
      }
      uVar31 = sqlite3VdbeSorterWrite_isra_0(*(undefined8 *)(lVar46 + 0x30),puVar69);
joined_r0x0048b06c:
      uVar74 = (ulong)uVar31;
      goto joined_r0x0048b06c;
    case 0x8a:
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      uVar50 = *(undefined8 *)(lVar46 + 0x30);
      local_a8[2] = 0;
      local_a8._0_2_ = (ushort)*(undefined4 *)(local_188 + 0xc);
      stack0xffffffffffffff50 = (ulong)(local_180 + (long)*(int *)(local_188 + 8) * 7);
      local_b8._0_8_ = *(undefined8 *)(lVar46 + 0x38);
      uVar31 = sqlite3BtreeIndexMoveto(uVar50,local_b8,&local_f8);
      uVar74 = (ulong)uVar31;
      if (uVar31 != 0) goto LAB_00486f40;
      if ((uint)local_f8 == 0) {
        uVar31 = sqlite3BtreeDelete(uVar50,4);
        uVar74 = (ulong)uVar31;
        if (uVar31 != 0) goto LAB_00486f40;
      }
      else if ((*(short *)(local_188 + 2) != 0) && (((uint)puVar2[6] & 0x10000001) != 1)) {
        sqlite3_log(0x30b,"%s at line %d of [%.10s]","index corruption",0x16a76,
                    "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
        uVar74 = 0x30b;
        goto LAB_00486f40;
      }
      *(undefined8 *)(lVar46 + 0x20) = 0;
      goto LAB_0048ad70;
    case 0x8b:
    case 0x8c:
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      if (**(char **)(lVar46 + 0x30) != '\0') {
        uVar31 = handleMovedCursor(lVar46);
        uVar74 = (ulong)uVar31;
        if (uVar31 != 0) goto LAB_00486f40;
      }
      if (*(char *)(lVar46 + 2) != '\0') {
        if ((*(byte *)((long)local_180 + (long)*(int *)(local_188 + 8) * 0x38 + 9) & 0x24) == 0) {
          *(undefined2 *)(local_180 + (long)*(int *)(local_188 + 8) * 7 + 1) = 1;
        }
        else {
          vdbeMemClearExternAndSetNull();
        }
        goto LAB_0048ad70;
      }
      lVar41 = *(long *)(lVar46 + 0x30);
      getCellInfo(lVar41);
      local_e8 = *(byte **)(lVar41 + 0x38);
      uStack_f0 = (undefined8 *)((ulong)uStack_f0 & 0xffffffffffff0000);
      local_d8 = 0;
      uVar31 = (int)*(undefined8 *)(*(long *)(lVar41 + 0x88) + 0x58) - (int)local_e8;
      if ((int)uVar31 < 0) {
        uVar31 = 0;
      }
      if ((int)(uint)*(ushort *)(lVar41 + 0x44) < (int)uVar31) {
        uVar31 = (uint)*(ushort *)(lVar41 + 0x44);
      }
      local_d0 = puVar2;
      if (uVar31 < *(uint *)(lVar41 + 0x40)) {
        uVar31 = sqlite3VdbeMemFromBtree(lVar41,0);
        uVar74 = (ulong)uVar31;
        if (uVar31 != 0) goto LAB_00486f40;
        local_158 = (ushort)uStack_f0 & 0x2400;
      }
      else {
        uStack_f0 = (undefined8 *)CONCAT44(*(uint *)(lVar41 + 0x40),(undefined4)uStack_f0);
        uStack_f0 = (undefined8 *)CONCAT62(uStack_f0._2_6_,0x1010);
        local_158 = 0;
      }
      pbVar77 = local_e8;
      local_100 = (uint)*local_e8;
      if (0x7f < local_100) {
        sqlite3GetVarint32(local_e8,&local_100);
      }
      uVar31 = local_100;
      if (2 < local_100) {
        uVar29 = uStack_f0._4_4_;
        if (local_100 <= uStack_f0._4_4_) {
          pbVar68 = pbVar77 + (local_100 - 1);
          bVar78 = *pbVar68;
          uVar40 = (ulong)bVar78;
          local_fc = (uint)bVar78;
          if (0x7f < local_fc) {
            sqlite3GetVarint32(pbVar68,&local_fc);
            uVar40 = (ulong)local_fc;
          }
          if ((((int)uVar40 - 1U < 9) && ((int)uVar40 != 7)) &&
             ((byte)(&sqlite3SmallTypeSizes)[uVar40] + uVar31 <= uVar29)) {
            sqlite3VdbeSerialGet
                      (pbVar77 + (uVar29 - (byte)(&sqlite3SmallTypeSizes)[uVar40]),uVar40,local_b8);
            uVar50 = local_b8._0_8_;
            if ((local_158 != 0) || (local_d8 != 0)) {
              vdbeMemClear();
            }
            if (*local_188 == 0x8b) {
              lVar41 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 0xc) * 8);
              *(undefined2 *)(lVar41 + 2) = 0x100;
              uVar3 = *(undefined8 *)(local_188 + 0x10);
              *(undefined8 *)(lVar41 + 0x50) = uVar50;
              *(undefined8 *)(lVar41 + 0x18) = uVar3;
              *(long *)(lVar41 + 0x28) = lVar46;
            }
            else {
              puVar69 = (undefined8 *)((long)*(int *)(local_188 + 8) * 0x38 + param_1[0xe]);
              if ((*(byte *)((long)puVar69 + 9) & 0x24) == 0) {
                *(undefined2 *)(puVar69 + 1) = 4;
              }
              else {
                puVar69 = (undefined8 *)out2PrereleaseWithClear();
              }
              *puVar69 = uVar50;
            }
            goto LAB_0048ad70;
          }
        }
      }
      if ((local_158 != 0) || (local_d8 != 0)) {
        vdbeMemClear(&local_f8);
      }
      uVar50 = 0x148ae;
LAB_0048d6bc:
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar50,
                  "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
      uVar74 = 0xb;
      uVar45 = (ulong)(uint)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
      goto LAB_004863d2;
    case 0x8d:
      if (*(char *)(*(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8) + 3) != '\0') {
        uVar31 = sqlite3VdbeFinishMoveto();
        goto joined_r0x0048b06c;
      }
      break;
    case 0x8e:
      plVar52 = (long *)((long)*(int *)(local_188 + 8) * 0x38 + param_1[0xe]);
      if ((*(byte *)((long)plVar52 + 9) & 0x24) == 0) {
        *(undefined2 *)(plVar52 + 1) = 4;
      }
      else {
        plVar52 = (long *)out2PrereleaseWithClear(plVar52);
      }
      iVar30 = *(int *)(puVar2 + 0x1c);
      *(undefined2 *)(plVar52 + 1) = 1;
      if (iVar30 + 1 < *(int *)((long)puVar2 + 0xd4)) {
        uVar74 = 6;
        *(undefined1 *)((long)param_1 + 0xca) = 2;
        goto LAB_00486f40;
      }
      iVar30 = *(int *)(local_188 + 0xc);
      auVar18._12_4_ = 0;
      auVar18._0_12_ = stack0xffffffffffffff4c;
      _local_b8 = auVar18 << 0x20;
      uVar1 = *(undefined4 *)(local_188 + 4);
      lVar46 = (long)iVar30 * 0x20;
      puVar69 = *(undefined8 **)(puVar2[4] + 8 + lVar46);
      *(undefined8 *)(puVar69[1] + 8) = *puVar69;
      uVar31 = btreeDropTable(puVar69,uVar1,local_b8);
      uVar74 = (ulong)uVar31;
      *(undefined2 *)(plVar52 + 1) = 4;
      *plVar52 = (long)(int)local_b8._0_4_;
      if (uVar31 != 0) goto LAB_00486f40;
      uVar45 = uVar74;
      if (local_b8._0_4_ != 0) {
        uVar1 = *(undefined4 *)(local_188 + 4);
        lVar46 = *(long *)(puVar2[4] + 0x18 + lVar46);
        for (puVar69 = *(undefined8 **)(lVar46 + 0x10); puVar69 != (undefined8 *)0x0;
            puVar69 = (undefined8 *)*puVar69) {
          if (local_b8._0_4_ == *(int *)(puVar69[2] + 0x28)) {
            *(undefined4 *)(puVar69[2] + 0x28) = uVar1;
          }
        }
        for (puVar69 = *(undefined8 **)(lVar46 + 0x28); puVar69 != (undefined8 *)0x0;
            puVar69 = (undefined8 *)*puVar69) {
          if (local_b8._0_4_ == *(int *)(puVar69[2] + 0x58)) {
            *(undefined4 *)(puVar69[2] + 0x58) = uVar1;
          }
        }
        local_10e = (char)iVar30 + 1;
      }
      break;
    case 0x8f:
      auVar19._8_8_ = 0;
      auVar19._0_8_ = stack0xffffffffffffff50;
      _local_b8 = auVar19 << 0x40;
      uVar31 = sqlite3BtreeClearTable
                         (*(undefined8 *)((long)*(int *)(local_188 + 8) * 0x20 + puVar2[4] + 8),
                          *(undefined4 *)(local_188 + 4),local_b8);
      uVar74 = (ulong)uVar31;
      iVar30 = *(int *)(local_188 + 0xc);
      if (iVar30 != 0) {
        param_1[8] = param_1[8] + local_b8._0_8_;
        if (0 < iVar30) {
          local_180[(long)iVar30 * 7] = local_180[(long)iVar30 * 7] + local_b8._0_8_;
        }
      }
LAB_00487df5:
      uVar31 = (uint)uVar74;
      goto joined_r0x0048b06c;
    case 0x90:
      pcVar58 = *(char **)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      lVar46 = *(long *)(pcVar58 + 0x30);
      if (*pcVar58 != '\x01') {
        uVar31 = sqlite3BtreeClearTable
                           (*(undefined8 *)(lVar46 + 8),*(undefined4 *)(lVar46 + 0x50),0);
        goto joined_r0x00489c96;
      }
      sqlite3VdbeSorterReset();
      uVar45 = uVar74 & 0xffffffff;
      break;
    case 0x91:
      puVar38 = (ulong *)((long)*(int *)(local_188 + 8) * 0x38 + param_1[0xe]);
      if ((*(byte *)((long)puVar38 + 9) & 0x24) == 0) {
        *(undefined2 *)(puVar38 + 1) = 4;
      }
      else {
        puVar38 = (ulong *)out2PrereleaseWithClear(puVar38);
      }
      auVar17._12_4_ = 0;
      auVar17._0_12_ = stack0xffffffffffffff4c;
      _local_b8 = auVar17 << 0x20;
      uVar1 = *(undefined4 *)(local_188 + 0xc);
      puVar69 = *(undefined8 **)((long)*(int *)(local_188 + 4) * 0x20 + puVar2[4] + 8);
      *(undefined8 *)(puVar69[1] + 8) = *puVar69;
      uVar31 = btreeCreateTable(puVar69,local_b8,uVar1);
      uVar74 = (ulong)uVar31;
      if (uVar31 == 0) {
        *puVar38 = (ulong)(uint)local_b8._0_4_;
        goto LAB_0048ad70;
      }
      goto LAB_00486f40;
    case 0x92:
      *(char *)((long)puVar2 + 0x6cU) = *(char *)((long)puVar2 + 0x6cU) + '\x01';
      uVar31 = sqlite3_exec(puVar2,*(undefined8 *)(local_188 + 0x10),0);
      *(char *)((long)puVar2 + 0x6cU) = *(char *)((long)puVar2 + 0x6cU) + -1;
      uVar74 = (ulong)uVar31;
      goto joined_r0x0048b06c;
    case 0x93:
      iVar30 = *(int *)(local_188 + 4);
      puVar69 = (undefined8 *)((long)iVar30 * 0x20 + puVar2[4]);
      if (*(long *)(local_188 + 0x10) == 0) {
        sqlite3SchemaClear(puVar69[3]);
        *(uint *)((long)puVar2 + 0x2cU) = *(uint *)((long)puVar2 + 0x2cU) & 0xffffffef;
        uVar31 = sqlite3InitOne(puVar2,iVar30,param_1 + 0x16);
        *(uint *)((long)puVar2 + 0x2cU) = *(uint *)((long)puVar2 + 0x2cU) | 1;
        *(byte *)((long)param_1 + 0xce) = *(byte *)((long)param_1 + 0xce) & 0xfc;
        if (uVar31 == 0) goto LAB_0048ad70;
      }
      else {
        local_a8._0_4_ = iVar30;
        auVar16 = _local_a8;
        iStack_9c = auVar14._12_4_;
        local_a8._0_8_ = auVar16._0_8_;
        local_a8._8_4_ = 0;
        stack0xffffffffffffff50 = (ulong)(param_1 + 0x16);
        local_b8._0_8_ = puVar2;
        local_98._0_4_ = *(undefined4 *)(*(long *)(puVar69[1] + 8) + 0x40);
        lVar46 = sqlite3MPrintf(puVar2,"SELECT*FROM\"%w\".%s WHERE %s ORDER BY rowid",*puVar69,
                                "sqlite_master");
        if (lVar46 == 0) {
          sqlite3ResetAllSchemasOfConnection(puVar2);
          goto LAB_0048814e;
        }
        *(undefined1 *)((long)puVar2 + 0xc5) = 1;
        local_a8._4_4_ = 0;
        iStack_9c = 0;
        uVar31 = sqlite3_exec(puVar2,lVar46,sqlite3InitCallback);
        if (uVar31 == 0) {
          uVar31 = local_a8._4_4_;
          if (local_a8._4_4_ == 0) {
            if (iStack_9c != 0) {
              sqlite3DbFreeNN(puVar2,lVar46);
              *(undefined1 *)((long)puVar2 + 0xc5) = 0;
              goto LAB_0048ad70;
            }
            sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x16c3e,
                        "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
            sqlite3DbFreeNN(puVar2,lVar46);
            *(undefined1 *)((long)puVar2 + 0xc5) = 0;
            sqlite3ResetAllSchemasOfConnection(puVar2);
            uVar74 = 0xb;
            goto LAB_00486f40;
          }
          sqlite3DbFreeNN(puVar2,lVar46);
          *(undefined1 *)((long)puVar2 + 0xc5) = 0;
        }
        else {
          sqlite3DbFreeNN(puVar2,lVar46);
          *(undefined1 *)((long)puVar2 + 0xc5) = 0;
        }
      }
      sqlite3ResetAllSchemasOfConnection(puVar2);
      uVar74 = (ulong)uVar31;
      if (uVar31 == 7) goto LAB_0048814e;
      goto LAB_00486f40;
    case 0x94:
      uVar31 = sqlite3AnalysisLoad(puVar2,*(undefined4 *)(local_188 + 4));
      uVar74 = (ulong)uVar31;
joined_r0x0048b06c:
      if (uVar31 == 0) goto LAB_0048ad70;
      goto LAB_00486f40;
    case 0x95:
      lVar46 = sqlite3HashInsert(*(long *)((long)*(int *)(local_188 + 4) * 0x20 + puVar2[4] + 0x18)
                                 + 8,*(undefined8 *)(local_188 + 0x10),0);
      if (lVar46 != 0) {
        if (puVar2[0x5f] == 0) {
          piVar61 = (int *)(lVar46 + 0x2c);
          *piVar61 = *piVar61 + -1;
          if (*piVar61 != 0) goto LAB_0048ad42;
        }
        deleteTable(puVar2,lVar46);
      }
LAB_0048ad42:
      *(uint *)((long)puVar2 + 0x2cU) = *(uint *)((long)puVar2 + 0x2cU) | 1;
      uVar45 = uVar74 & 0xffffffff;
      break;
    case 0x96:
      lVar46 = sqlite3HashInsert(*(long *)((long)*(int *)(local_188 + 4) * 0x20 + puVar2[4] + 0x18)
                                 + 0x20,*(undefined8 *)(local_188 + 0x10),0);
      if (lVar46 != 0) {
        lVar41 = *(long *)(*(long *)(lVar46 + 0x18) + 0x10);
        if (lVar46 == lVar41) {
          *(undefined8 *)(*(long *)(lVar46 + 0x18) + 0x10) = *(undefined8 *)(lVar46 + 0x28);
        }
        else {
          for (; lVar41 != 0; lVar41 = *(long *)(lVar41 + 0x28)) {
            if (lVar46 == *(long *)(lVar41 + 0x28)) {
              *(undefined8 *)(lVar41 + 0x28) = *(undefined8 *)(lVar46 + 0x28);
              break;
            }
          }
        }
        sqlite3FreeIndex();
      }
      *(uint *)((long)puVar2 + 0x2cU) = *(uint *)((long)puVar2 + 0x2cU) | 1;
      uVar45 = uVar74 & 0xffffffff;
      break;
    case 0x97:
      lVar46 = sqlite3HashInsert(*(long *)((long)*(int *)(local_188 + 4) * 0x20 + puVar2[4] + 0x18)
                                 + 0x38,*(undefined8 *)(local_188 + 0x10),0);
      uVar45 = uVar74 & 0xffffffff;
      if (lVar46 != 0) {
        if (*(long *)(lVar46 + 0x28) == *(long *)(lVar46 + 0x30)) {
          lVar41 = findElementWithHash(*(long *)(lVar46 + 0x30) + 8,*(undefined8 *)(lVar46 + 8),0);
          lVar41 = *(long *)(lVar41 + 0x10);
          if ((lVar41 != 0) && (lVar57 = *(long *)(lVar41 + 0x58), lVar57 != 0)) {
            puVar69 = (undefined8 *)(lVar41 + 0x58);
            do {
              if (lVar46 == lVar57) {
                *puVar69 = *(undefined8 *)(lVar46 + 0x40);
                break;
              }
              puVar69 = (undefined8 *)(lVar57 + 0x40);
              lVar57 = *(long *)(lVar57 + 0x40);
            } while (lVar57 != 0);
          }
        }
        if (*(char *)(lVar46 + 0x12) == '\0') {
          sqlite3DeleteTrigger_part_0(puVar2,lVar46);
        }
        *(uint *)((long)puVar2 + 0x2cU) = *(uint *)((long)puVar2 + 0x2cU) | 1;
        uVar45 = uVar74 & 0xffffffff;
      }
      break;
    case 0x98:
      puVar69 = (undefined8 *)((long)*(int *)(local_188 + 8) * 0x38 + param_1[0xe]);
      if ((*(byte *)((long)puVar69 + 9) & 0x24) == 0) {
        *(undefined2 *)(puVar69 + 1) = 4;
      }
      else {
        puVar69 = (undefined8 *)out2PrereleaseWithClear();
        uVar74 = uVar74 & 0xffffffff;
      }
      puVar42 = *(undefined8 **)(local_188 + 0x10);
      *(undefined2 *)(puVar69 + 1) = 8;
      *puVar69 = *puVar42;
      uVar45 = uVar74;
      break;
    case 0x99:
      iVar30 = *(int *)(local_188 + 0xc);
      puVar42 = local_180 + (long)*(int *)(local_188 + 4) * 7;
      puVar69 = *(undefined8 **)((ulong)*(ushort *)(local_188 + 2) * 0x20 + puVar2[4] + 8);
      lVar46 = sqlite3BtreeIntegrityCheck_isra_0
                         (puVar2,*puVar69,puVar69[1],*(long *)(local_188 + 0x10) + 4);
      uVar1 = local_b8._0_4_;
      if ((*(byte *)((long)puVar42 + 9) & 0x24) != 0) {
        vdbeMemClearExternAndSetNull(puVar42,lVar46,local_b8);
        if (uVar1 != 0) {
LAB_0048aa4e:
          if (lVar46 == 0) goto LAB_0048814e;
          local_180[(long)iVar30 * 7] = local_180[(long)iVar30 * 7] - (long)(uVar1 + -1);
          sqlite3VdbeMemSetStr(puVar42,lVar46,0xffffffffffffffff);
        }
        if (((*(byte *)(puVar42 + 1) & 2) != 0) && (*(char *)((long)puVar42 + 10) != cVar25)) {
          sqlite3VdbeMemTranslate();
        }
        goto LAB_00486c30;
      }
      *(undefined2 *)(puVar42 + 1) = 1;
      if (local_b8._0_4_ != 0) goto LAB_0048aa4e;
LAB_00486c30:
      if (*(int *)(puVar2 + 0x32) != 0) {
        uVar45 = (ulong)(uint)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
        if (*(char *)((long)puVar2 + 99) != '\0') goto LAB_004864bc;
        goto LAB_0048f790;
      }
      uVar74 = (ulong)uVar31;
      while (local_170 <= uVar40) {
        if ((code *)puVar2[0x40] == (code *)0x0) {
          local_188 = local_188 + 0x18;
          goto LAB_00486380;
        }
        local_170 = local_170 + *(uint *)(puVar2 + 0x42);
        iVar30 = (*(code *)puVar2[0x40])();
        if (iVar30 != 0) {
          uVar45 = (ulong)(uint)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
          if (*(char *)((long)puVar2 + 99) == '\0') {
            local_170 = 0xffffffffffffffff;
            goto LAB_0048f790;
          }
          local_170 = 0xffffffffffffffff;
          goto LAB_004864bc;
        }
      }
      local_188 = local_188 + 0x18;
      goto LAB_00486380;
    case 0x9a:
      iVar32 = *(int *)(local_188 + 8);
      puVar69 = local_180 + (long)*(int *)(local_188 + 4) * 7;
      if ((*(byte *)(puVar69 + 1) & 0x10) == 0) {
        iVar30 = sqlite3VdbeMemSetRowSet(puVar69);
        if (iVar30 != 0) goto LAB_0048814e;
      }
      sqlite3RowSetInsert(puVar69[2],local_180[(long)iVar32 * 7]);
      uVar45 = uVar74 & 0xffffffff;
      break;
    case 0x9b:
      lVar46 = (long)*(int *)(local_188 + 8) * 0x38 + param_1[0xe];
      if ((*(byte *)(lVar46 + 9) & 0x24) == 0) {
        *(undefined2 *)(lVar46 + 8) = 4;
      }
      else {
        lVar46 = out2PrereleaseWithClear();
      }
      uVar40 = param_1[0x21];
      sqlite3VdbeMemShallowCopy
                (lVar46,(long)(*(int *)(local_188 + 4) +
                              *(int *)(*(long *)(uVar40 + 0x10) +
                                       (long)*(int *)(uVar40 + 0x54) * 0x18 + 4)) * 0x38 +
                        *(long *)(uVar40 + 0x20),0x1000);
      uVar45 = uVar74 & 0xffffffff;
      break;
    case 0x9c:
      if ((*(byte *)((long)puVar2 + 0x32) & 8) == 0) {
        if (*(int *)(local_188 + 4) == 0) {
          param_1[0xb] = param_1[0xb] + (long)*(int *)(local_188 + 8);
        }
        else {
          puVar2[0x5d] = puVar2[0x5d] + (long)*(int *)(local_188 + 8);
        }
      }
      else {
        puVar2[0x5e] = puVar2[0x5e] + (long)*(int *)(local_188 + 8);
      }
      break;
    case 0x9d:
      uVar40 = param_1[0x21];
      if (param_1[0x21] == 0) {
        plVar52 = local_180 + (long)*(int *)(local_188 + 4) * 7;
      }
      else {
        do {
          uVar45 = uVar40;
          uVar40 = *(ulong *)(uVar45 + 8);
        } while (uVar40 != 0);
        plVar52 = (long *)((long)*(int *)(local_188 + 4) * 0x38 + *(long *)(uVar45 + 0x20));
      }
      sqlite3VdbeMemIntegerify_isra_0(plVar52);
      iVar32 = *(int *)(local_188 + 8);
      sqlite3VdbeMemIntegerify_isra_0();
      uVar45 = uVar74 & 0xffffffff;
      if (*plVar52 < (long)local_180[(long)iVar32 * 7]) {
        *plVar52 = local_180[(long)iVar32 * 7];
      }
      break;
    case 0x9e:
      iVar32 = *(int *)(local_188 + 4);
      iVar30 = *(int *)(local_188 + 0xc);
      plVar52 = (long *)((long)*(int *)(local_188 + 8) * 0x38 + param_1[0xe]);
      if ((*(byte *)((long)plVar52 + 9) & 0x24) == 0) {
        *(undefined2 *)(plVar52 + 1) = 4;
      }
      else {
        plVar52 = (long *)out2PrereleaseWithClear();
        uVar74 = uVar74 & 0xffffffff;
      }
      lVar46 = local_180[(long)iVar32 * 7];
      uVar45 = uVar74;
      if (0 < lVar46) {
        lVar41 = local_180[(long)iVar30 * 7];
        if (lVar41 < 0) {
          lVar41 = 0;
        }
        if (!SCARRY8(lVar46,lVar41)) {
          *plVar52 = lVar46 + lVar41;
          break;
        }
      }
      *plVar52 = -1;
      break;
    case 0x9f:
    case 0xa0:
      uVar55 = *(ushort *)(local_188 + 2);
      plVar52 = (long *)sqlite3DbMallocRawNN(puVar2,(ulong)uVar55 * 8 + 0x68);
      uVar45 = ((long)local_188 - (long)local_178 >> 3) * -0x5555555555555555;
      if (plVar52 != (long *)0x0) {
        plVar62 = plVar52 + (ulong)uVar55 + 6;
        plVar52[2] = 0;
        *plVar52 = (long)plVar62;
        bVar78 = (byte)uVar55;
        *(undefined2 *)(plVar62 + 1) = 1;
        plVar62[5] = (long)puVar2;
        *(undefined4 *)(plVar62 + 4) = 0;
        lVar46 = *(long *)(local_188 + 0x10);
        *(int *)(plVar52 + 4) = (int)uVar45;
        plVar52[1] = lVar46;
        puVar69 = (undefined8 *)0x0;
        plVar52[3] = (long)param_1;
        *(undefined1 *)(plVar52 + 5) = 0;
        *(undefined4 *)((long)plVar52 + 0x24) = 0;
        *(byte *)((long)plVar52 + 0x29) = bVar78;
        *(long **)(local_188 + 0x10) = plVar52;
        local_188[0] = 0xa1;
        local_188[1] = 0xf0;
        goto LAB_00487523;
      }
      uVar45 = uVar45 & 0xffffffff;
      goto LAB_0048660c;
    case 0xa1:
      plVar52 = *(long **)(local_188 + 0x10);
      puVar69 = (undefined8 *)plVar52[2];
      bVar78 = *(byte *)((long)plVar52 + 0x29);
LAB_00487523:
      uVar45 = (ulong)bVar78;
      puVar42 = local_180 + (long)*(int *)(local_188 + 0xc) * 7;
      if ((puVar42 != puVar69) && (plVar52[2] = (long)puVar42, bVar78 != 0)) {
        lVar46 = (long)(int)(bVar78 - 1);
        puVar69 = local_180 + ((long)*(int *)(local_188 + 8) + uVar45) * 7 + -7;
        do {
          plVar52[lVar46 + 6] = (long)puVar69;
          lVar46 = lVar46 + -1;
          puVar69 = puVar69 + -7;
        } while ((int)lVar46 != -1);
      }
      iVar30 = *(int *)(local_188 + 4);
      *(int *)((long)puVar42 + 0xc) = *(int *)((long)puVar42 + 0xc) + 1;
      if (iVar30 == 0) {
        (**(code **)(plVar52[1] + 0x18))(plVar52,uVar45,plVar52 + 6);
      }
      else {
        (**(code **)(plVar52[1] + 0x30))(plVar52,uVar45,plVar52 + 6);
      }
      uVar74 = uVar74 & 0xffffffff;
      uVar45 = uVar74;
      if (*(int *)((long)plVar52 + 0x24) != 0) {
        if (0 < *(int *)((long)plVar52 + 0x24)) {
          lVar46 = *plVar52;
          uVar50 = 0;
          if (lVar46 != 0) {
            if (((~*(ushort *)(lVar46 + 8) & 0x202) == 0) && (*(char *)(lVar46 + 10) == '\x01')) {
              uVar50 = *(undefined8 *)(lVar46 + 0x10);
            }
            else if ((*(ushort *)(lVar46 + 8) & 1) == 0) {
              uVar50 = valueToText(lVar46,1);
            }
            else {
              uVar50 = 0;
            }
          }
          sqlite3VdbeError(param_1,&DAT_004b7643,uVar50);
          uVar74 = (ulong)*(uint *)((long)plVar52 + 0x24);
        }
        uVar31 = (uint)uVar74;
        if ((char)plVar52[5] != '\0') {
          if (*(int *)(local_188 + -0x14) != 0) {
            puVar69 = local_180 + (long)*(int *)(local_188 + -0x14) * 7;
            if ((*(byte *)((long)puVar69 + 9) & 0x24) == 0) {
              *puVar69 = 1;
              *(undefined2 *)(puVar69 + 1) = 4;
            }
            else {
              vdbeReleaseAndSetInt64(puVar69,1);
            }
          }
          *(undefined1 *)(plVar52 + 5) = 0;
        }
        lVar46 = *plVar52;
        if (((*(byte *)(lVar46 + 9) & 0x24) != 0) || (*(int *)(lVar46 + 0x20) != 0)) {
          vdbeMemClear();
          lVar46 = *plVar52;
        }
        *(undefined2 *)(lVar46 + 8) = 1;
        *(undefined4 *)((long)plVar52 + 0x24) = 0;
        goto joined_r0x0048b06c;
      }
      break;
    case 0xa2:
    case 0xa3:
      lVar46 = *(long *)(local_188 + 0x10);
      piVar61 = (int *)(local_180 + (long)*(int *)(local_188 + 4) * 7);
      if (*(int *)(local_188 + 0xc) == 0) {
        uVar31 = sqlite3VdbeMemFinalize(piVar61,lVar46);
      }
      else {
        uStack_48 = 0;
        local_78._0_4_ = 0;
        local_78._4_4_ = 0;
        uStack_70 = 0;
        iStack_6c = 0;
        piStack_68 = (int *)0x0;
        uStack_60 = 0;
        uStack_58 = 0;
        uStack_54 = 0;
        local_50 = 0;
        piVar70 = (int *)(local_180 + (long)*(int *)(local_188 + 0xc) * 7);
        if ((*(byte *)((long)piVar70 + 9) & 0x24) == 0) {
          *(undefined2 *)(piVar70 + 2) = 1;
        }
        else {
          vdbeMemClearExternAndSetNull();
        }
        uStack_70 = (undefined4)lVar46;
        iStack_6c = (int)((ulong)lVar46 >> 0x20);
        piStack_68 = piVar61;
        local_78 = piVar70;
        (**(code **)(lVar46 + 0x28))();
        piVar61 = (int *)(local_180 + (long)*(int *)(local_188 + 0xc) * 7);
        uVar31 = uStack_54;
      }
      if (uVar31 != 0) {
        uVar50 = 0;
        if (piVar61 != (int *)0x0) {
          if (((~*(ushort *)(piVar61 + 2) & 0x202) == 0) &&
             (*(char *)((long)piVar61 + 10) == '\x01')) {
            uVar50 = *(undefined8 *)(piVar61 + 4);
          }
          else if ((*(ushort *)(piVar61 + 2) & 1) == 0) {
            uVar50 = valueToText(piVar61,1);
          }
          else {
            uVar50 = 0;
          }
        }
        sqlite3VdbeError(param_1,&DAT_004b7643,uVar50);
        cVar25 = *(char *)((long)puVar2 + 99);
        uVar74 = (ulong)uVar31;
        goto LAB_00486f49;
      }
      uVar55 = *(ushort *)(piVar61 + 2);
      if ((uVar55 & 2) == 0) {
LAB_00487055:
        if ((uVar55 & 0x12) == 0) goto LAB_0048ad70;
      }
      else if (*(char *)((long)piVar61 + 10) != cVar25) {
        sqlite3VdbeMemTranslate(piVar61,cVar25);
        uVar55 = *(ushort *)(piVar61 + 2);
        goto LAB_00487055;
      }
      iVar30 = piVar61[3];
      if ((uVar55 & 0x4000) != 0) {
        iVar30 = iVar30 + *piVar61;
      }
      uVar45 = 0;
      if (*(int *)(*(long *)(piVar61 + 10) + 0x88) < iVar30) goto LAB_0048707c;
      break;
    case 0xa4:
      if (*(int *)(local_188 + 4) == 0) {
        lVar46 = puVar2[1];
        if (lVar46 != 0) {
          bVar78 = local_188[8];
          do {
            *(byte *)(lVar46 + 0xce) = *(byte *)(lVar46 + 0xce) & 0xfc | bVar78 + 1 & 3;
            lVar46 = *(long *)(lVar46 + 0x10);
          } while (lVar46 != 0);
        }
      }
      else {
        *(byte *)((long)param_1 + 0xce) =
             *(byte *)((long)param_1 + 0xce) & 0xfc | local_188[8] + 1 & 3;
      }
      break;
    case 0xa5:
      pbVar77 = (byte *)(*(long *)(*(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8) +
                                  0x30) + 1);
      *pbVar77 = *pbVar77 | 0x40;
      break;
    case 0xa6:
      pbVar77 = (byte *)(*(long *)(*(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8) +
                                  0x30) + 1);
      *pbVar77 = *pbVar77 & 0xbf;
      break;
    case 0xa7:
      if (((char)*(int *)(local_188 + 0xc) != '\0') || ((*(byte *)((long)puVar2 + 0x31) & 4) == 0))
      {
        puVar69 = *(undefined8 **)((long)*(int *)(local_188 + 4) * 0x20 + puVar2[4] + 8);
        if (*(char *)((long)puVar69 + 0x11) != '\0') {
          lVar46 = puVar69[1];
          uVar31 = *(int *)(local_188 + 0xc) + 1;
          iVar30 = *(int *)(local_188 + 8);
          bVar78 = (byte)uVar31;
          *(undefined8 *)(lVar46 + 8) = *puVar69;
          iVar33 = querySharedCacheTableLock(puVar69,iVar30,uVar31 & 0xff);
          if (iVar33 == 0) {
            for (plVar52 = *(long **)(lVar46 + 0x78); plVar52 != (long *)0x0;
                plVar52 = (long *)plVar52[2]) {
              if ((iVar30 == (int)plVar52[1]) && (puVar69 == (undefined8 *)*plVar52))
              goto LAB_0048e018;
            }
            plVar52 = (long *)sqlite3MallocZero();
            if (plVar52 != (long *)0x0) {
              lVar41 = *(long *)(lVar46 + 0x78);
              *(int *)(plVar52 + 1) = iVar30;
              *plVar52 = (long)puVar69;
              plVar52[2] = lVar41;
              *(long **)(lVar46 + 0x78) = plVar52;
LAB_0048e018:
              if (*(byte *)((long)plVar52 + 0xc) < bVar78) {
                *(byte *)((long)plVar52 + 0xc) = bVar78;
              }
              goto LAB_0048ad70;
            }
            uVar74 = 7;
            uVar45 = (ulong)(uint)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
          }
          else {
            sqlite3VdbeError(param_1,"database table is locked: %s",
                             *(undefined8 *)(local_188 + 0x10));
            uVar45 = (ulong)(uint)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
            uVar74 = 0x106;
          }
          goto LAB_004863d2;
        }
        goto LAB_0048ad70;
      }
      break;
    case 0xa8:
      lVar46 = *(long *)(local_188 + 0x10);
      if (0 < *(int *)((long)puVar2 + 0x214)) {
        plVar52 = (long *)puVar2[0x47];
        if (plVar52 == (long *)0x0) {
          if ((lVar46 == 0) || (plVar62 = *(long **)(lVar46 + 0x10), plVar62[2] == 0)) {
LAB_0048ecee:
            uVar45 = (ulong)(uint)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
            if (*(char *)((long)puVar2 + 99) != '\0') goto LAB_004864bc;
            uVar74 = 6;
            goto LAB_0048ed16;
          }
          uVar31 = 6;
          goto LAB_0048be45;
        }
        if (lVar46 != 0) {
          plVar62 = *(long **)(lVar46 + 0x10);
          plVar5 = plVar52 + *(int *)((long)puVar2 + 0x214);
          lVar41 = *plVar62;
          if (*(long *)(lVar41 + 0x70) == 0) goto LAB_0048d455;
          do {
            if (lVar46 == *plVar52) {
              uVar31 = 0;
              uVar45 = 0;
              if (plVar62[2] != 0) goto LAB_0048be45;
              goto switchD_004863a7_caseD_57;
            }
            plVar52 = plVar52 + 1;
          } while (plVar5 != plVar52);
          goto LAB_0048be0f;
        }
        goto LAB_0048ad70;
      }
      if (lVar46 == 0) goto LAB_00487cbc;
      plVar62 = *(long **)(lVar46 + 0x10);
      lVar41 = *plVar62;
      if (*(long *)(lVar41 + 0x70) == 0) {
LAB_0048d455:
        uVar31 = 0;
        if (plVar62[2] != 0) goto LAB_0048be45;
        goto LAB_0048ad70;
      }
LAB_0048be0f:
      iVar30 = growVTrans(puVar2);
      plVar62 = *(long **)(lVar46 + 0x10);
      if (iVar30 == 0) {
        uVar31 = (**(code **)(lVar41 + 0x70))();
        plVar62 = *(long **)(lVar46 + 0x10);
        uVar74 = (ulong)uVar31;
        if (uVar31 != 0) {
          if (plVar62[2] != 0) goto LAB_0048be45;
          goto LAB_00486f40;
        }
        iVar30 = *(int *)((long)puVar2 + 0x214);
        iVar33 = *(int *)(puVar2 + 0x5c) + *(int *)((long)puVar2 + 0x2e4);
        *(int *)((long)puVar2 + 0x214) = iVar30 + 1;
        *(long *)(puVar2[0x47] + (long)iVar30 * 8) = lVar46;
        *(int *)(lVar46 + 0x18) = *(int *)(lVar46 + 0x18) + 1;
        if ((iVar33 == 0) || (pcVar48 = *(code **)(lVar41 + 0xa0), pcVar48 == (code *)0x0)) {
          if (plVar62[2] == 0) goto LAB_0048ad70;
          goto LAB_0048be45;
        }
        *(int *)(lVar46 + 0x20) = iVar33;
        uVar31 = (*pcVar48)(plVar62,iVar33 + -1);
        plVar62 = *(long **)(lVar46 + 0x10);
        uVar74 = (ulong)uVar31;
        if (plVar62[2] != 0) goto LAB_0048be45;
      }
      else {
        if (plVar62[2] == 0) goto LAB_004892a2;
        uVar31 = 7;
LAB_0048be45:
        uVar45 = *param_1;
        if (param_1[0x16] != 0) {
          sqlite3DbFreeNN(uVar45);
        }
        uVar45 = sqlite3DbStrDup(uVar45,plVar62[2]);
        param_1[0x16] = uVar45;
        sqlite3_free();
        plVar62[2] = 0;
        uVar74 = (ulong)uVar31;
      }
LAB_0048942e:
      uVar45 = uVar74;
      if ((int)uVar74 == 0) break;
      goto LAB_00486f40;
    case 0xa9:
      local_88 = 0;
      _local_b8 = (undefined1  [16])0x0;
      _local_a8 = (undefined1  [16])0x0;
      auVar16._8_8_ = 0;
      auVar16._0_8_ = puVar2;
      local_98 = auVar16 << 0x40;
      iVar30 = sqlite3VdbeMemCopy(local_b8,local_180 + (long)*(int *)(local_188 + 8) * 7);
      lVar46 = local_a8._0_8_;
      if ((stack0xffffffffffffff50 & 0xff0202) == 0x10202) {
LAB_0048a616:
        if (lVar46 != 0) {
          lVar46 = sqlite3FindTable(puVar2,lVar46,
                                    *(undefined8 *)
                                     ((long)*(int *)(local_188 + 4) * 0x20 + puVar2[4]));
          uVar50 = **(undefined8 **)(lVar46 + 0x48);
          lVar41 = findElementWithHash(puVar2 + 0x43,uVar50,0);
          if (((*(long **)(lVar41 + 0x10) == (long *)0x0) ||
              (lVar41 = **(long **)(lVar41 + 0x10), *(long *)(lVar41 + 8) == 0)) ||
             (*(long *)(lVar41 + 0x28) == 0)) {
            uVar45 = sqlite3MPrintf(puVar2,"no such module: %s",uVar50);
            param_1[0x16] = uVar45;
            if (((bStack_af & 0x24) != 0) || (local_98._0_4_ != 0)) {
              vdbeMemClear(local_b8);
            }
            uVar74 = 1;
          }
          else {
            uVar31 = vtabCallConstructor(puVar2,lVar46);
            uVar74 = (ulong)uVar31;
            if (uVar31 == 0) {
              puVar38 = *(ulong **)(lVar46 + 0x50);
joined_r0x0048a6aa:
              if (puVar38 != (ulong *)0x0) {
                if (puVar2 != (undefined8 *)*puVar38) goto LAB_0048a6b0;
                iVar30 = growVTrans();
                if (iVar30 != 0) {
                  if (((bStack_af & 0x24) != 0) || (local_98._0_4_ != 0)) {
                    vdbeMemClear(local_b8);
                  }
                  goto LAB_0048cc10;
                }
                puVar38 = *(ulong **)(lVar46 + 0x50);
                while( true ) {
                  if (puVar38 == (ulong *)0x0) {
                    iVar28 = *(int *)((long)puVar2 + 0x214);
                    *(int *)((long)puVar2 + 0x214) = iVar28 + 1;
                    *(undefined8 *)(puVar2[0x47] + (long)iVar28 * 8) = 0;
                    /* WARNING: Does not return */
                    pcVar48 = (code *)invalidInstructionException();
                    (*pcVar48)();
                  }
                  if (puVar2 == (undefined8 *)*puVar38) break;
                  puVar38 = *(ulong **)((long)puVar38 + 0x28);
                }
                iVar32 = *(int *)((long)puVar2 + 0x214);
                *(int *)((long)puVar2 + 0x214) = iVar32 + 1;
                *(ulong **)(puVar2[0x47] + (long)iVar32 * 8) = puVar38;
                *(int *)((long)puVar38 + 0x18U) = *(int *)((long)puVar38 + 0x18U) + 1;
              }
              if (((bStack_af & 0x24) != 0) || (local_98._0_4_ != 0)) {
                vdbeMemClear();
              }
              goto LAB_00486be0;
            }
            if (((bStack_af & 0x24) != 0) || (local_98._0_4_ != 0)) {
              vdbeMemClear(local_b8);
              uVar74 = (ulong)uVar31;
            }
          }
          goto LAB_00486f40;
        }
      }
      else if ((stack0xffffffffffffff50 & 1) == 0) {
        lVar46 = valueToText(local_b8,1);
        goto LAB_0048a616;
      }
      if (((unique0x00023b00 & 0x2400) != 0) || (local_98._0_4_ != 0)) {
        vdbeMemClear();
      }
      if (iVar30 == 0) goto LAB_00486be0;
LAB_0048cc10:
      uVar74 = 7;
      goto LAB_00486f40;
    case 0xaa:
      iVar30 = *(int *)(puVar2 + 0x1c);
      uVar50 = *(undefined8 *)(local_188 + 0x10);
      *(int *)(puVar2 + 0x1c) = iVar30 + 1;
      lVar46 = sqlite3FindTable(puVar2,uVar50,
                                *(undefined8 *)((long)*(int *)(local_188 + 4) * 0x20 + puVar2[4]));
      if ((lVar46 != 0) && (*(char *)(lVar46 + 0x3f) == '\x01')) {
        puVar38 = *(ulong **)(lVar46 + 0x50);
        puVar63 = puVar38;
        if (puVar38 != (ulong *)0x0) {
          do {
            if (0 < *(int *)(puVar63[2] + 8)) {
              *(int *)(puVar2 + 0x1c) = iVar30;
              goto LAB_0048ecee;
            }
            puVar63 = (ulong *)puVar63[5];
          } while (puVar63 != (ulong *)0x0);
          *(undefined8 *)(lVar46 + 0x50) = 0;
          puVar63 = (ulong *)0x0;
          do {
            puVar69 = (undefined8 *)*puVar38;
            puVar6 = (ulong *)puVar38[5];
            if (puVar2 == puVar69) {
              *(ulong **)(lVar46 + 0x50) = puVar38;
              puVar38[5] = 0;
              puVar63 = puVar38;
            }
            else {
              puVar38[5] = puVar69[0x48];
              puVar69[0x48] = puVar38;
            }
            puVar38 = puVar6;
          } while (puVar6 != (ulong *)0x0);
          pcVar48 = *(code **)(*(long *)puVar63[1] + 0x28);
          if (pcVar48 == (code *)0x0) {
            pcVar48 = *(code **)(*(long *)puVar63[1] + 0x20);
          }
          *(int *)(lVar46 + 0x2c) = *(int *)(lVar46 + 0x2c) + 1;
          uVar31 = (*pcVar48)();
          if (uVar31 == 0) {
            puVar63[2] = 0;
            *(undefined8 *)(lVar46 + 0x50) = 0;
            sqlite3VtabUnlock();
          }
          if (puVar2[0x5f] == 0) {
            piVar61 = (int *)(lVar46 + 0x2c);
            *piVar61 = *piVar61 + -1;
            if (*piVar61 == 0) goto LAB_0048e3e5;
          }
          else {
LAB_0048e3e5:
            deleteTable(puVar2,lVar46);
          }
          uVar74 = (ulong)uVar31;
          *(int *)(puVar2 + 0x1c) = *(int *)(puVar2 + 0x1c) + -1;
          goto LAB_00488bc1;
        }
      }
      *(int *)(puVar2 + 0x1c) = iVar30;
      goto LAB_0048ad70;
    case 0xab:
      auVar14._8_8_ = 0;
      auVar14._0_8_ = stack0xffffffffffffff50;
      _local_b8 = auVar14 << 0x40;
      plVar52 = *(long **)(*(long *)(local_188 + 0x10) + 0x10);
      if ((plVar52 == (long *)0x0) || (lVar46 = *plVar52, lVar46 == 0)) {
        uVar74 = 6;
      }
      else {
        uVar31 = (**(code **)(lVar46 + 0x30))(plVar52,local_b8);
        lVar41 = plVar52[2];
        if (lVar41 != 0) {
          uVar45 = *param_1;
          if (param_1[0x16] != 0) {
            sqlite3DbFreeNN(uVar45,param_1[0x16]);
            lVar41 = plVar52[2];
          }
          uVar45 = sqlite3DbStrDup(uVar45,lVar41);
          lVar41 = plVar52[2];
          param_1[0x16] = uVar45;
          sqlite3_free(lVar41);
          plVar52[2] = 0;
        }
        uVar74 = (ulong)uVar31;
        if (uVar31 == 0) {
          uVar1 = *(undefined4 *)(local_188 + 4);
          *(long **)local_b8._0_8_ = plVar52;
          lVar41 = allocateCursor(param_1,uVar1,0);
          if (lVar41 != 0) {
            *(undefined8 *)(lVar41 + 0x30) = local_b8._0_8_;
            *(int *)(plVar52 + 1) = (int)plVar52[1] + 1;
            goto LAB_00486be0;
          }
          (**(code **)(lVar46 + 0x38))();
          goto LAB_0048814e;
        }
      }
      goto LAB_00486f40;
    case 0xac:
      lVar46 = *(long *)(param_1[0x10] + (long)*(int *)(local_188 + 4) * 8);
      piVar61 = (int *)(local_180 + (long)*(int *)(local_188 + 0xc) * 7);
      if (*(char *)(lVar46 + 2) == '\0') {
        plVar52 = (long *)**(long **)(lVar46 + 0x30);
        lVar41 = *plVar52;
        uStack_70 = 0;
        iStack_6c = 0;
        piStack_68 = (int *)0x0;
        uStack_60 = 0;
        uStack_58 = 0;
        uStack_54 = 0;
        local_50 = 0;
        uStack_48 = 0;
        local_78 = piVar61;
        if ((local_188[2] & 1) == 0) {
          *(ushort *)(piVar61 + 2) = *(ushort *)(piVar61 + 2) & 0x3e40 | 1;
        }
        else {
          if ((*(ushort *)(piVar61 + 2) & 0x2400) != 0) {
            vdbeMemClearExternAndSetNull(piVar61);
          }
          *piVar61 = 0;
          *(undefined2 *)(piVar61 + 2) = 0x4001;
        }
        uVar31 = (**(code **)(lVar41 + 0x58))
                           (*(undefined8 *)(lVar46 + 0x30),&local_78,*(undefined4 *)(local_188 + 8))
        ;
        lVar46 = plVar52[2];
        if (lVar46 != 0) {
          uVar45 = *param_1;
          if (param_1[0x16] != 0) {
            sqlite3DbFreeNN(uVar45,param_1[0x16]);
            lVar46 = plVar52[2];
          }
          uVar45 = sqlite3DbStrDup(uVar45,lVar46);
          param_1[0x16] = uVar45;
          sqlite3_free();
          plVar52[2] = 0;
        }
        if (0 < (int)uStack_54) {
          if (((~*(ushort *)(piVar61 + 2) & 0x202) == 0) &&
             (*(char *)((long)piVar61 + 10) == '\x01')) {
            uVar50 = *(undefined8 *)(piVar61 + 4);
          }
          else {
            uVar50 = 0;
            if ((*(ushort *)(piVar61 + 2) & 1) == 0) {
              uVar50 = valueToText(piVar61,1,0);
            }
          }
          sqlite3VdbeError(param_1,&DAT_004b7643,uVar50);
          uVar31 = uStack_54;
        }
        uVar55 = *(ushort *)(piVar61 + 2);
        if ((uVar55 & 2) == 0) {
LAB_00489426:
          uVar74 = (ulong)uVar31;
          if ((uVar55 & 0x12) == 0) goto LAB_0048942e;
        }
        else if (*(char *)((long)piVar61 + 10) != cVar25) {
          sqlite3VdbeMemTranslate();
          uVar55 = *(ushort *)(piVar61 + 2);
          goto LAB_00489426;
        }
        uVar74 = (ulong)uVar31;
        iVar30 = piVar61[3];
        if ((uVar55 & 0x4000) != 0) {
          iVar30 = iVar30 + *piVar61;
        }
        if (iVar30 <= *(int *)(*(long *)(piVar61 + 10) + 0x88)) goto LAB_0048942e;
        goto LAB_0048707c;
      }
      if ((*(byte *)((long)piVar61 + 9) & 0x24) == 0) {
        *(undefined2 *)(piVar61 + 2) = 1;
      }
      else {
        vdbeMemClearExternAndSetNull();
        uVar45 = uVar74 & 0xffffffff;
      }
      break;
    case 0xad:
      uVar45 = puVar2[6];
      puVar69 = local_180 + (long)*(int *)(local_188 + 4) * 7;
      puVar2[6] = uVar45 | 0x4000000;
      plVar52 = *(long **)(*(long *)(local_188 + 0x10) + 0x10);
      if (((*(byte *)(puVar69 + 1) & 2) != 0) && (*(char *)((long)puVar69 + 10) != '\x01')) {
        iVar30 = sqlite3VdbeMemTranslate(puVar69,1);
        if (iVar30 != 0) goto LAB_004892a2;
      }
      uVar31 = (**(code **)(*plVar52 + 0x98))(plVar52,puVar69[2]);
      if ((uVar45 & 0x4000000) == 0) {
        puVar2[6] = puVar2[6] & 0xfffffffffbffffff;
      }
      lVar46 = plVar52[2];
      if (lVar46 != 0) {
        uVar45 = *param_1;
        if (param_1[0x16] != 0) {
          sqlite3DbFreeNN(uVar45,param_1[0x16]);
          lVar46 = plVar52[2];
        }
        uVar45 = sqlite3DbStrDup(uVar45,lVar46);
        param_1[0x16] = uVar45;
        sqlite3_free();
        plVar52[2] = 0;
      }
      uVar74 = (ulong)uVar31;
      *(byte *)((long)param_1 + 0xce) = *(byte *)((long)param_1 + 0xce) & 0xfc;
      if (uVar31 != 0) goto LAB_00486f40;
LAB_0048b3aa:
      uVar45 = 0;
      break;
    case 0xae:
      puVar38 = (ulong *)((long)*(int *)(local_188 + 8) * 0x38 + param_1[0xe]);
      if ((*(byte *)((long)puVar38 + 9) & 0x24) == 0) {
        *(undefined2 *)(puVar38 + 1) = 4;
      }
      else {
        puVar38 = (ulong *)out2PrereleaseWithClear();
        uVar74 = uVar74 & 0xffffffff;
      }
      *puVar38 = (ulong)*(uint *)(*(long *)(*(long *)((long)*(int *)(local_188 + 4) * 0x20 +
                                                      puVar2[4] + 8) + 8) + 0x40);
      uVar45 = uVar74;
      break;
    case 0xaf:
      puVar38 = (ulong *)((long)*(int *)(local_188 + 8) * 0x38 + param_1[0xe]);
      if ((*(byte *)((long)puVar38 + 9) & 0x24) == 0) {
        *(undefined2 *)(puVar38 + 1) = 4;
      }
      else {
        puVar38 = (ulong *)out2PrereleaseWithClear();
        uVar74 = uVar74 & 0xffffffff;
      }
      plVar52 = *(long **)((long)*(int *)(local_188 + 4) * 0x20 + puVar2[4] + 8);
      uVar31 = *(uint *)(local_188 + 0xc);
      plVar62 = (long *)plVar52[1];
      lVar46 = *plVar52;
      if (uVar31 == 0) {
        plVar62[1] = lVar46;
        uVar31 = *(uint *)(*plVar62 + 0xbc);
      }
      else {
        plVar62[1] = lVar46;
        if (uVar31 < *(uint *)(plVar62 + 8)) {
          uVar31 = *(uint *)(plVar62 + 8);
        }
        *(uint *)(*plVar62 + 0xbc) = uVar31;
      }
      *puVar38 = (ulong)uVar31;
      uVar45 = uVar74;
    }
    goto switchD_004863a7_caseD_57;
  }
  local_190 = 0;
  uVar45 = 0;
  local_10e = 0;
  uVar74 = 9;
  iVar32 = 0;
  goto LAB_004863d2;
LAB_0048a6b0:
  puVar38 = (ulong *)puVar38[5];
  goto joined_r0x0048a6aa;
LAB_0048b74c:
  puVar69 = local_180 + (long)iVar30 * 7;
  if (iVar33 < 0x7f) {
    uVar29 = iVar33 + 1;
    uVar45 = (long)(int)uVar29;
  }
  else {
    uVar45 = (ulong)iVar33;
    iVar30 = 1;
    while (uVar45 = uVar45 >> 7, uVar45 != 0) {
      iVar30 = iVar30 + 1;
    }
    uVar31 = iVar33 + iVar30;
    iVar33 = 1;
    uVar45 = (ulong)(long)(int)uVar31 >> 7;
    do {
      iVar33 = iVar33 + 1;
      uVar45 = uVar45 >> 7;
    } while (uVar45 != 0);
    uVar29 = uVar31;
    if (iVar30 < iVar33) {
      uVar29 = uVar31 + 1;
    }
    uVar45 = (long)(int)uVar31;
    if (iVar30 < iVar33) {
      uVar45 = (long)(int)uVar29;
    }
  }
  uVar51 = lVar41 + uVar45;
  if ((long)*(int *)(puVar69 + 4) < (long)(uVar51 + lVar46)) {
    if ((long)*(int *)(puVar2 + 0x11) < (long)(uVar51 + lVar46)) {
LAB_0048707c:
      sqlite3VdbeError(param_1,"string or blob too big");
      uVar74 = 0x12;
      uVar45 = (ulong)(uint)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
      goto LAB_004863d2;
    }
    if ((int)uVar51 <= *(int *)(puVar69 + 4)) goto LAB_0048b7a2;
    iVar32 = sqlite3VdbeMemGrow(puVar69,uVar51 & 0xffffffff,0);
    if (iVar32 != 0) goto LAB_0048814e;
    pbVar77 = (byte *)puVar69[2];
  }
  else {
LAB_0048b7a2:
    pbVar77 = (byte *)puVar69[3];
    puVar69[2] = pbVar77;
  }
  *(int *)((long)puVar69 + 0xc) = (int)uVar51;
  *(undefined2 *)(puVar69 + 1) = 0x10;
  if (lVar46 != 0) {
    *(int *)puVar69 = (int)lVar46;
    *(undefined2 *)(puVar69 + 1) = 0x4010;
  }
  pbVar68 = pbVar77 + uVar45;
  if (uVar29 < 0x80) {
    *pbVar77 = (byte)uVar29;
    lVar46 = 1;
  }
  else if (uVar45 < 0x4000) {
    lVar46 = 2;
    pbVar77[1] = (byte)uVar29 & 0x7f;
    *pbVar77 = (byte)(uVar45 >> 7) | 0x80;
  }
  else {
    iVar32 = putVarint64(pbVar77,uVar45);
    lVar46 = (long)iVar32;
  }
  pbVar77 = pbVar77 + lVar46;
  do {
    uVar31 = *(uint *)((long)pdVar65 + 0x24);
    if (uVar31 < 0x80) {
      *pbVar77 = (byte)uVar31;
      pbVar77 = pbVar77 + 1;
      if (uVar31 - 1 < 7) {
        bVar78 = (&sqlite3SmallTypeSizes)[uVar31];
        dVar82 = *pdVar65;
        pbVar47 = pbVar68 + (bVar78 - 1);
        do {
          *pbVar47 = SUB81(dVar82,0);
          pbVar47 = pbVar47 + -1;
          dVar82 = (double)((ulong)dVar82 >> 8);
        } while (pbVar68 + -1 != pbVar47);
        pbVar68 = pbVar68 + (uint)bVar78;
      }
      else if (0xb < uVar31) goto LAB_0048b84f;
    }
    else {
      if (uVar31 < 0x4000) {
        pbVar77[1] = (byte)uVar31 & 0x7f;
        lVar46 = 2;
        *pbVar77 = (byte)(uVar31 >> 7) | 0x80;
      }
      else {
        iVar32 = putVarint64();
        lVar46 = (long)iVar32;
      }
      pbVar77 = pbVar77 + lVar46;
LAB_0048b84f:
      uVar31 = *(uint *)((long)pdVar65 + 0xc);
      if (uVar31 != 0) {
        memcpy(pbVar68,(void *)pdVar65[2],(ulong)uVar31);
        pbVar68 = pbVar68 + uVar31;
      }
    }
    pdVar65 = pdVar65 + 7;
  } while (pdVar65 <= pdVar64);
  uVar45 = uVar74 & 0xffffffff;
switchD_004863a7_caseD_57:
  uVar74 = uVar45;
  local_188 = local_188 + 0x18;
  goto LAB_00486380;
  while( true ) {
    if ((uVar55 & 0x202) == 2) {
      vdbeMemAddTerminator(local_180);
    }
    iVar30 = iVar30 + 1;
    local_180 = local_180 + 7;
    if (*(int *)(local_188 + 8) <= iVar30) break;
LAB_004891a2:
    uVar55 = *(ushort *)(local_180 + 1);
    if ((uVar55 & 0x1000) != 0) {
      iVar28 = sqlite3VdbeMemMakeWriteable(local_180);
      if (iVar28 != 0) goto LAB_0048814e;
      uVar55 = *(ushort *)(local_180 + 1);
    }
  }
LAB_0048b6a8:
  uVar74 = ((long)local_188 - (long)local_178 >> 3) * -0x5555555555555555;
  uVar45 = uVar74 & 0xffffffff;
  if (*(char *)((long)puVar2 + 99) == '\0') {
    if ((*(byte *)((long)puVar2 + 0x6a) & 4) != 0) {
      (*(code *)puVar2[0x1e])(4,puVar2[0x1f],param_1,0);
    }
    *(int *)((long)param_1 + 0x34) = (int)uVar74 + 1;
    uVar74 = 100;
    goto LAB_00486556;
  }
LAB_0048660c:
  local_190 = uVar40;
  sqlite3OomFault(puVar2,"out of memory");
  sqlite3VdbeError(param_1);
  uVar74 = 7;
  iVar32 = (int)local_190;
LAB_004863d2:
  iVar28 = (int)uVar74;
  uVar40 = local_190;
  if (*(char *)((long)puVar2 + 99) != '\0') goto LAB_004864bc;
  if (param_1[0x16] == 0) goto LAB_0048ecaa;
LAB_004863ea:
  local_190 = uVar40;
  *(int *)(param_1 + 7) = iVar28;
  sqlite3SystemError(puVar2,iVar28);
  sqlite3_log(iVar28,"statement aborts at %d: [%s] %s",uVar45,param_1[0x1f],param_1[0x16]);
  sqlite3VdbeHalt(param_1);
  if (iVar28 != 0xc0a) goto LAB_0048643b;
LAB_0048b42e:
  sqlite3OomFault(puVar2);
  uVar40 = local_190;
joined_r0x00486513:
  if (local_10e != 0) {
    sqlite3ResetOneSchema(puVar2,local_10e - 1);
  }
  uVar74 = 1;
  local_190 = uVar40;
LAB_00486556:
  do {
    if ((uVar40 < local_170) || ((code *)puVar2[0x40] == (code *)0x0)) {
      *(int *)(param_1 + 0x1d) = (int)param_1[0x1d] + iVar32;
      if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
        __stack_chk_fail();
      }
      return uVar74;
    }
    local_170 = local_170 + *(uint *)(puVar2 + 0x42);
    iVar28 = (*(code *)puVar2[0x40])(puVar2[0x41]);
  } while (iVar28 == 0);
  local_170 = 0xffffffffffffffff;
  uVar45 = (ulong)(uint)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
  uVar40 = local_190;
  if (*(char *)((long)puVar2 + 99) == '\0') {
LAB_0048f790:
    uVar74 = 9;
LAB_0048ed16:
    iVar28 = (int)uVar74;
    uVar40 = local_190;
    if (param_1[0x16] != 0) goto LAB_004863ea;
LAB_0048ec74:
    local_190 = uVar40;
    pcVar58 = "no more rows available";
    iVar28 = (int)uVar74;
    if (iVar28 != 0x65) {
      pcVar58 = "abort due to ROLLBACK";
      if (iVar28 != 0x204) {
        pcVar58 = "another row available";
        if (iVar28 != 100) {
LAB_0048ecaa:
          iVar28 = (int)uVar74;
          pcVar58 = "unknown error";
          if ((uint)(uVar74 & 0xff) < 0x1d) {
            pcVar58 = (&aMsg_69)[uVar74 & 0xff];
            if (pcVar58 == (char *)0x0) {
              pcVar58 = "unknown error";
            }
          }
        }
      }
    }
  }
  else {
LAB_004864bc:
    local_190 = uVar40;
    if (param_1[0x16] != 0) {
      *(undefined4 *)(param_1 + 7) = 7;
      sqlite3SystemError(puVar2,7);
      sqlite3_log(7,"statement aborts at %d: [%s] %s",uVar45,param_1[0x1f],param_1[0x16]);
      sqlite3VdbeHalt(param_1);
      uVar40 = local_190;
      goto joined_r0x00486513;
    }
    pcVar58 = "out of memory";
    iVar28 = 7;
  }
LAB_0048b44d:
  sqlite3VdbeError(param_1,&DAT_004b7643,pcVar58);
  *(int *)(param_1 + 7) = iVar28;
  sqlite3SystemError(puVar2,iVar28);
  sqlite3_log(iVar28,"statement aborts at %d: [%s] %s",uVar45,param_1[0x1f],param_1[0x16]);
  sqlite3VdbeHalt(param_1);
LAB_0048643b:
  uVar40 = local_190;
  if (iVar28 == 0xb) {
LAB_00486445:
    uVar40 = local_190;
    if (*(char *)((long)puVar2 + 0x61) == '\0') {
      puVar2[6] = puVar2[6] | 0x200000000;
    }
  }
  goto joined_r0x00486513;
LAB_0048814e:
  uVar45 = (ulong)(uint)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
  goto LAB_0048660c;
  while( true ) {
    lVar46 = lVar46 + 1;
    if (*(int *)(puVar2 + 5) <= (int)lVar46) break;
LAB_0048e4a0:
    uVar31 = sqlite3BtreeTripAllCursors
                       (*(undefined8 *)(lVar46 * 0x20 + puVar2[4] + 8),0x204,~uVar73 & 1);
    uVar74 = (ulong)uVar31;
    if (uVar31 != 0) {
      cVar25 = *(char *)((long)puVar2 + 99);
      goto LAB_00486f49;
    }
  }
  if (0 < *(int *)(puVar2 + 5)) {
LAB_0048c6f5:
    lVar46 = 0;
    goto LAB_0048c70a;
  }
  if ((uVar73 & 1) != 0) goto LAB_0048f707;
  plVar52 = (long *)puVar2[0x5a];
  if (plVar52 == plVar62) {
    lVar46 = plVar62[2];
    puVar2[0x5d] = plVar62[1];
    puVar2[0x5e] = lVar46;
  }
  else {
LAB_0048e0b0:
    do {
      puVar2[0x5a] = plVar52[3];
      sqlite3DbFreeNN(puVar2);
      *(int *)(puVar2 + 0x5c) = *(int *)(puVar2 + 0x5c) + -1;
LAB_0048e0cb:
      plVar52 = (long *)puVar2[0x5a];
    } while (plVar52 != plVar62);
    if (iVar30 == 1) {
      puVar2[0x5a] = plVar62[3];
      sqlite3DbFreeNN(puVar2,plVar62);
      if (bVar80) {
LAB_0048ad70:
        uVar74 = 0;
        local_188 = local_188 + 0x18;
        goto LAB_00486380;
      }
      *(int *)(puVar2 + 0x5c) = *(int *)(puVar2 + 0x5c) + -1;
    }
    else {
LAB_0048e0e2:
      lVar46 = plVar62[2];
      puVar2[0x5d] = plVar62[1];
      puVar2[0x5e] = lVar46;
      if ((bVar80) && (iVar30 != 2)) {
LAB_00486be0:
        uVar74 = 0;
        local_188 = local_188 + 0x18;
        goto LAB_00486380;
      }
    }
  }
  uVar31 = sqlite3VtabSavepoint(puVar2,iVar30,uVar29);
joined_r0x00489c96:
  uVar74 = (ulong)uVar31;
  uVar45 = uVar74;
  if (uVar31 != 0) goto LAB_00486f40;
  goto switchD_004863a7_caseD_57;
LAB_0048c70a:
  do {
    puVar69 = *(undefined8 **)(lVar46 * 0x20 + puVar2[4] + 8);
    if ((puVar69 != (undefined8 *)0x0) && (*(char *)(puVar69 + 2) == '\x02')) {
      uVar31 = sqlite3BtreeSavepoint_part_0_isra_0(*puVar69,puVar69[1],iVar30);
      uVar74 = (ulong)uVar31;
      if (uVar31 != 0) goto LAB_00486f40;
    }
    lVar46 = lVar46 + 1;
  } while ((int)lVar46 < *(int *)(puVar2 + 5));
  uVar31 = 0;
  if (uVar34 != 0) {
LAB_0048f707:
    uVar31 = 0;
LAB_0048f70a:
    for (lVar46 = puVar2[1]; lVar46 != 0; lVar46 = *(long *)(lVar46 + 0x10)) {
      *(byte *)(lVar46 + 0xce) = *(byte *)(lVar46 + 0xce) & 0xfc | 1;
    }
    sqlite3ResetAllSchemasOfConnection(puVar2);
    *(uint *)((long)puVar2 + 0x2cU) = *(uint *)((long)puVar2 + 0x2cU) | 1;
  }
  uVar74 = (ulong)uVar31;
LAB_0048e0a6:
  if ((int)uVar74 == 0) goto LAB_0048e0cb;
LAB_00486f40:
  cVar25 = *(char *)((long)puVar2 + 99);
LAB_00486f49:
  iVar28 = (int)uVar74;
  uVar45 = (ulong)(uint)((int)((long)local_188 - (long)local_178 >> 3) * -0x55555555);
  if (cVar25 != '\0') goto LAB_004864bc;
  if (iVar28 == 0x210a) {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1736c,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    if (param_1[0x16] == 0) {
      pcVar58 = "database disk image is malformed";
      iVar28 = 0xb;
      goto LAB_0048b44d;
    }
    *(undefined4 *)(param_1 + 7) = 0xb;
    sqlite3SystemError(puVar2,0xb);
    sqlite3_log(0xb,"statement aborts at %d: [%s] %s",uVar45,param_1[0x1f],param_1[0x16]);
    sqlite3VdbeHalt(param_1);
    goto LAB_00486445;
  }
  if (param_1[0x16] == 0) {
    if (iVar28 != 0xc0a) goto LAB_0048ec74;
    *(undefined4 *)(param_1 + 7) = 0xc0a;
    sqlite3SystemError(puVar2,0xc0a);
    sqlite3_log(0xc0a,"statement aborts at %d: [%s] %s",uVar45,param_1[0x1f],param_1[0x16]);
    sqlite3VdbeHalt(param_1);
    goto LAB_0048b42e;
  }
  goto LAB_004863ea;
LAB_0048c85b:
  plVar62 = (long *)plVar62[3];
  uVar29 = uVar29 + 1;
  if (plVar62 == (long *)0x0) goto LAB_0048c86c;
  goto LAB_0048c660;
}

