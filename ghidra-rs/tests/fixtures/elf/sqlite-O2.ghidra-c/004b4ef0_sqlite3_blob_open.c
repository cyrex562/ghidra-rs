
undefined8
sqlite3_blob_open(long param_1,undefined8 param_2,undefined8 param_3,char *param_4,
                 undefined8 param_5,int param_6,long *param_7)

{
  short *psVar1;
  int iVar2;
  byte bVar3;
  char cVar4;
  short sVar5;
  undefined4 uVar6;
  undefined4 *puVar7;
  undefined4 *puVar8;
  short *psVar9;
  bool bVar10;
  uint uVar11;
  uint uVar12;
  int iVar13;
  long lVar14;
  long lVar15;
  undefined8 *puVar16;
  long *plVar17;
  undefined8 *puVar18;
  short *psVar19;
  undefined8 uVar20;
  long lVar21;
  int iVar22;
  undefined4 uVar23;
  short *psVar24;
  char *pcVar25;
  char *pcVar26;
  int iVar27;
  undefined2 uVar28;
  long in_FS_OFFSET;
  byte bVar29;
  int local_220;
  long local_1e0;
  long local_1d8;
  long local_1d0;
  undefined8 local_1a4;
  undefined2 local_d0;
  long local_40;
  
  bVar29 = 0;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  *param_7 = 0;
  lVar14 = sqlite3DbMallocZero();
  plVar17 = &local_1d8;
  for (lVar21 = 0x32; lVar21 != 0; lVar21 = lVar21 + -1) {
    *plVar17 = 0;
    plVar17 = plVar17 + (ulong)bVar29 * -2 + 1;
  }
  if (lVar14 != 0) {
    iVar2 = 0;
    uVar11 = (uint)(param_6 != 0);
    local_220 = 0;
    lVar21 = 0;
    do {
      local_1d8 = param_1;
      if (lVar21 != 0) {
        sqlite3DbFreeNN(param_1);
      }
      if (0 < *(int *)(param_1 + 0x28)) {
        lVar15 = *(long *)(param_1 + 0x20);
        lVar21 = (long)*(int *)(param_1 + 0x28) * 0x20 + lVar15;
        do {
          puVar16 = *(undefined8 **)(lVar15 + 8);
          if (puVar16 != (undefined8 *)0x0) {
            *(undefined8 *)(puVar16[1] + 8) = *puVar16;
          }
          lVar15 = lVar15 + 0x20;
        } while (lVar15 != lVar21);
      }
      puVar16 = (undefined8 *)sqlite3LocateTable(&local_1d8,0,param_3,param_2);
      if (puVar16 == (undefined8 *)0x0) {
LAB_004b5555:
        lVar21 = local_1d0;
        if (local_1d0 == 0) {
          lVar15 = *(long *)(lVar14 + 0x18);
          if (lVar15 == 0) {
            bVar10 = true;
            iVar27 = 1;
            sqlite3DbFreeNN(param_1,lVar14);
            goto LAB_004b5669;
          }
        }
        else {
          local_1d0 = 0;
          lVar15 = *(long *)(lVar14 + 0x18);
          if (lVar15 == 0) {
            bVar10 = true;
            sqlite3DbFreeNN(param_1,lVar14);
            iVar27 = 1;
            goto LAB_004b55ce;
          }
        }
        bVar10 = true;
        iVar27 = 1;
        goto LAB_004b5585;
      }
      if (*(char *)((long)puVar16 + 0x3f) == '\x01') {
        sqlite3ErrorMsg(&local_1d8,"cannot open virtual table: %s",param_3);
        goto LAB_004b5555;
      }
      uVar12 = *(uint *)(puVar16 + 6) & 0x80;
      if ((*(uint *)(puVar16 + 6) & 0x80) != 0) {
        sqlite3ErrorMsg(&local_1d8,"cannot open table without rowid: %s",param_3);
        goto LAB_004b5555;
      }
      if (*(char *)((long)puVar16 + 0x3f) == '\x02') {
        sqlite3ErrorMsg(&local_1d8,"cannot open view: %s",param_3);
        goto LAB_004b5555;
      }
      lVar21 = puVar16[0xc];
      puVar18 = *(undefined8 **)(param_1 + 0x20);
      *(undefined8 **)(lVar14 + 0x30) = puVar16;
      if (lVar21 == 0) {
        puVar18 = puVar18 + -0x20000;
      }
      else {
        lVar15 = puVar18[3];
        while (lVar21 != lVar15) {
          lVar15 = puVar18[7];
          puVar18 = puVar18 + 4;
        }
      }
      iVar27 = (int)*(short *)((long)puVar16 + 0x36);
      *(undefined8 *)(lVar14 + 0x28) = *puVar18;
      if (0 < iVar27) {
        plVar17 = (long *)puVar16[1];
        iVar13 = 0;
LAB_004b50a0:
        lVar21 = 0;
        do {
          bVar3 = *(byte *)(*plVar17 + lVar21);
          if (bVar3 == param_4[lVar21]) {
            if (bVar3 == 0) goto LAB_004b50e2;
          }
          else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[(byte)param_4[lVar21]])
          goto LAB_004b5288;
          lVar21 = lVar21 + 1;
        } while( true );
      }
      iVar13 = 0;
LAB_004b50e2:
      if (iVar13 == iVar27) {
LAB_004b5299:
        pcVar26 = "no such column: \"%s\"";
LAB_004b52a3:
        bVar10 = true;
        iVar27 = 1;
        local_1e0 = sqlite3MPrintf(param_1,pcVar26,param_4);
        goto LAB_004b52bc;
      }
      if (param_6 != 0) {
        if ((*(byte *)(param_1 + 0x31) & 0x40) == 0) {
          lVar21 = puVar16[2];
        }
        else {
          lVar21 = puVar16[9];
          pcVar25 = (char *)0x0;
          if (lVar21 != 0) {
            do {
              if (0 < *(int *)(lVar21 + 0x28)) {
                lVar15 = lVar21;
                do {
                  if (*(int *)(lVar15 + 0x40) == iVar13) {
                    pcVar25 = "foreign key";
                  }
                  lVar15 = lVar15 + 0x10;
                } while ((long)*(int *)(lVar21 + 0x28) * 0x10 + lVar21 != lVar15);
              }
              lVar21 = *(long *)(lVar21 + 8);
            } while (lVar21 != 0);
            lVar21 = puVar16[2];
            goto joined_r0x004b5522;
          }
          lVar21 = puVar16[2];
        }
        pcVar25 = (char *)0x0;
        if (lVar21 != 0) {
          do {
            if (*(ushort *)(lVar21 + 0x5e) != 0) {
              psVar1 = *(short **)(lVar21 + 8) + 1;
              psVar9 = psVar1;
              psVar24 = *(short **)(lVar21 + 8);
              while( true ) {
                psVar19 = psVar9;
                if ((*psVar24 == iVar13) || (*psVar24 == -2)) {
                  pcVar25 = "indexed";
                }
                if (psVar19 == psVar1 + (*(ushort *)(lVar21 + 0x5e) - 1)) break;
                psVar9 = psVar19 + 1;
                psVar24 = psVar19;
              }
            }
            lVar21 = *(long *)(lVar21 + 0x28);
joined_r0x004b5522:
          } while (lVar21 != 0);
          if (pcVar25 != (char *)0x0) {
            pcVar26 = "cannot open %s column for writing";
            param_4 = pcVar25;
            goto LAB_004b52a3;
          }
        }
      }
      plVar17 = (long *)sqlite3VdbeCreate(&local_1d8);
      *(long **)(lVar14 + 0x18) = plVar17;
      uVar28 = (undefined2)iVar13;
      if (plVar17 != (long *)0x0) {
        puVar7 = (undefined4 *)puVar16[0xc];
        if (puVar7 == (undefined4 *)0x0) {
          iVar27 = -0x8000;
        }
        else if (puVar7 == *(undefined4 **)(*(long *)(param_1 + 0x20) + 0x18)) {
          uVar12 = 1;
          iVar27 = 0;
        }
        else {
          iVar27 = 0;
          puVar18 = (undefined8 *)(*(long *)(param_1 + 0x20) + 0x38);
          do {
            iVar27 = iVar27 + 1;
            puVar8 = (undefined4 *)*puVar18;
            puVar18 = puVar18 + 4;
          } while (puVar7 != puVar8);
          uVar12 = 1 << ((byte)iVar27 & 0x1f);
        }
        uVar23 = puVar7[1];
        uVar6 = *puVar7;
        iVar13 = (int)plVar17[0x13];
        if (iVar13 < *(int *)((long)plVar17 + 0x9c)) {
          iVar22 = iVar13 + 1;
          *(int *)(plVar17 + 0x13) = iVar22;
          puVar7 = (undefined4 *)(plVar17[0x12] + (long)iVar13 * 0x18);
          puVar7[1] = iVar27;
          puVar7[2] = uVar11;
          puVar7[3] = uVar6;
          *(undefined8 *)(puVar7 + 4) = 0;
          *puVar7 = 2;
        }
        else {
          iVar13 = growOp3(plVar17,2,iVar27,uVar11);
          iVar22 = (int)plVar17[0x13];
        }
        if (*(char *)(*plVar17 + 99) == '\0') {
          lVar21 = plVar17[0x12];
          *(undefined1 *)(lVar21 + 1 + (long)iVar13 * 0x18) = 0xfd;
          *(undefined4 *)(lVar21 + 0x10 + (long)iVar13 * 0x18) = uVar23;
        }
        if (0 < iVar22) {
          *(undefined2 *)(plVar17[0x12] + ((long)iVar22 * 3 + -3) * 8 + 2) = 1;
        }
        lVar21 = sqlite3VdbeAddOpList_constprop_0(plVar17,6,openBlob_15);
        *(uint *)(plVar17 + 0x1a) = *(uint *)(plVar17 + 0x1a) | uVar12;
        if ((iVar27 != 1) &&
           (*(char *)(*(long *)((long)iVar27 * 0x20 + *(long *)(*plVar17 + 0x20) + 8) + 0x11) !=
            '\0')) {
          *(uint *)((long)plVar17 + 0xd4) = *(uint *)((long)plVar17 + 0xd4) | uVar12;
        }
        if (*(char *)(param_1 + 99) == '\0') {
          uVar23 = *(undefined4 *)(puVar16 + 5);
          lVar15 = *plVar17;
          *(uint *)(lVar21 + 0xc) = uVar11;
          *(ulong *)(lVar21 + 4) = CONCAT44(uVar23,iVar27);
          if (*(char *)(lVar15 + 99) != '\0') {
LAB_004b533b:
            if (param_6 != 0) {
              *(undefined1 *)(lVar21 + 0x18) = 0x65;
            }
            *(undefined4 *)(lVar21 + 0x20) = uVar23;
            *(undefined1 *)(lVar21 + 0x19) = 0xfd;
            sVar5 = *(short *)((long)puVar16 + 0x36);
            *(int *)(lVar21 + 0x24) = iVar27;
            *(int *)(lVar21 + 0x50) = (int)sVar5;
            *(int *)(lVar21 + 0x28) = sVar5 + 1;
            local_d0 = 0;
            local_1a4 = 0x100000001;
            sqlite3VdbeMakeReady(plVar17,&local_1d8);
            goto LAB_004b5384;
          }
          vdbeChangeP4Full(plVar17,plVar17[0x12] + 0x30,*puVar16,0);
          if (*(char *)(param_1 + 99) == '\0') {
            uVar23 = *(undefined4 *)(puVar16 + 5);
            goto LAB_004b533b;
          }
          *(long *)(lVar14 + 0x20) = param_1;
          *(undefined2 *)(lVar14 + 8) = uVar28;
          if (local_220 != 0) {
            local_1e0 = 0;
            iVar27 = 0x11;
            bVar10 = true;
            goto LAB_004b52bc;
          }
          if (*(char *)(param_1 + 99) != '\0') {
            local_1e0 = 0;
            bVar10 = false;
            iVar27 = 0;
            goto LAB_004b52bc;
          }
LAB_004b5660:
          *param_7 = lVar14;
          goto LAB_004b5663;
        }
        *(undefined2 *)(lVar14 + 8) = uVar28;
        *(long *)(lVar14 + 0x20) = param_1;
        if (local_220 != 0) {
LAB_004b5262:
          lVar15 = *(long *)(lVar14 + 0x18);
          if (lVar15 != 0) {
            bVar10 = true;
            iVar27 = 0x11;
            lVar21 = 0;
            goto LAB_004b5585;
          }
          bVar10 = true;
          iVar27 = 0x11;
          sqlite3DbFreeNN(param_1,lVar14);
          goto LAB_004b5669;
        }
LAB_004b5800:
        lVar15 = *(long *)(lVar14 + 0x18);
        if (lVar15 != 0) {
          bVar10 = false;
          iVar27 = 0;
          lVar21 = 0;
          goto LAB_004b5585;
        }
        sqlite3DbFreeNN(param_1,lVar14);
        goto LAB_004b5663;
      }
LAB_004b5384:
      cVar4 = *(char *)(param_1 + 99);
      *(undefined2 *)(lVar14 + 8) = uVar28;
      *(long *)(lVar14 + 0x20) = param_1;
      if (cVar4 != '\0') {
        if (local_220 == 0) {
          if (*(char *)(param_1 + 99) != '\0') goto LAB_004b5800;
          goto LAB_004b5660;
        }
        goto LAB_004b5262;
      }
      iVar27 = blobSeekToRow(lVar14,param_5,&local_1e0);
      iVar2 = iVar2 + 1;
      bVar10 = iVar2 != 0x32 && iVar27 == 0x11;
      if (iVar2 == 0x32 || iVar27 != 0x11) goto LAB_004b56d3;
      local_220 = 0x11;
      plVar17 = &local_1d8;
      for (lVar15 = 0x32; lVar21 = local_1e0, lVar15 != 0; lVar15 = lVar15 + -1) {
        *plVar17 = 0;
        plVar17 = plVar17 + (ulong)bVar29 * -2 + 1;
      }
    } while( true );
  }
  if (*(char *)(param_1 + 99) == '\0') {
    local_1e0 = 0;
LAB_004b56f3:
    *param_7 = lVar14;
    bVar10 = false;
    iVar27 = 0;
    lVar21 = local_1e0;
    goto LAB_004b55c5;
  }
LAB_004b5663:
  bVar10 = false;
  iVar27 = 0;
LAB_004b5669:
  sqlite3ErrorWithMsg(param_1,iVar27,0,0);
LAB_004b55f7:
  sqlite3ParserReset(&local_1d8);
  if ((*(char *)(param_1 + 99) != '\0') || (uVar20 = 0, bVar10)) {
    uVar20 = apiHandleError(param_1,iVar27);
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar20;
LAB_004b5288:
  iVar13 = iVar13 + 1;
  plVar17 = plVar17 + 2;
  if (iVar13 == iVar27) goto LAB_004b5299;
  goto LAB_004b50a0;
LAB_004b56d3:
  if (iVar27 == 0) {
    if (*(char *)(param_1 + 99) == '\0') goto LAB_004b56f3;
  }
  else {
    bVar10 = true;
  }
LAB_004b52bc:
  lVar15 = *(long *)(lVar14 + 0x18);
  lVar21 = local_1e0;
  if (lVar15 != 0) {
LAB_004b5585:
    if ((*(int *)(lVar15 + 0x24) == 0x2df20da3) || (*(int *)(lVar15 + 0x24) == 0x319c2973)) {
      sqlite3VdbeReset(lVar15);
    }
    sqlite3VdbeDelete(lVar15);
    local_1e0 = lVar21;
  }
  sqlite3DbFreeNN(param_1,lVar14);
  lVar21 = local_1e0;
LAB_004b55c5:
  if (lVar21 != 0) {
LAB_004b55ce:
    sqlite3ErrorWithMsg(param_1,iVar27,&DAT_004b7643,lVar21);
    sqlite3DbFreeNN(param_1,lVar21);
    goto LAB_004b55f7;
  }
  goto LAB_004b5669;
}

