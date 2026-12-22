
void sqlite3DeleteFrom_constprop_0(long *param_1,long param_2,long param_3)

{
  short *psVar1;
  char cVar2;
  char cVar3;
  short sVar4;
  int iVar5;
  long lVar6;
  code *pcVar7;
  undefined8 *puVar8;
  ushort uVar9;
  ulong uVar10;
  int iVar11;
  int iVar12;
  long *plVar13;
  long lVar14;
  undefined8 *puVar15;
  undefined1 *puVar16;
  long lVar17;
  long lVar18;
  long *plVar19;
  undefined8 uVar20;
  long lVar21;
  long lVar22;
  ulong uVar23;
  long lVar24;
  int iVar25;
  int iVar26;
  undefined2 *puVar27;
  long in_FS_OFFSET;
  bool bVar28;
  long *local_108;
  ulong local_f8;
  int local_f0;
  int local_ec;
  long local_e0;
  void *local_c8;
  uint local_bc;
  int local_90;
  int local_8c;
  undefined1 local_88 [16];
  long *local_78;
  long local_70;
  undefined1 local_68 [16];
  undefined1 local_58 [16];
  undefined8 local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_88 = (undefined1  [16])0x0;
  lVar6 = *param_1;
  local_90 = 0;
  local_8c = 0;
  if (((int)param_1[6] == 0) && (*(char *)(lVar6 + 99) == '\0')) {
    plVar13 = (long *)sqlite3SrcListLookup();
    if (plVar13 == (long *)0x0) {
      lVar14 = local_88._8_8_;
joined_r0x0049efc3:
      local_c8 = (void *)0x0;
      if (lVar14 == 0) goto LAB_0049eb8c;
LAB_0049ef63:
      local_88._8_8_ = 0;
      *(undefined8 *)(lVar14 + 0x150) = local_88._0_8_;
    }
    else {
      lVar14 = sqlite3TriggersExist(param_1,plVar13,0x7f,0,0);
      cVar2 = *(char *)((long)plVar13 + 0x3f);
      if (lVar14 == 0) {
        bVar28 = false;
        if (((*(byte *)(*param_1 + 0x31) & 0x40) != 0) && (cVar2 == '\0')) {
          lVar22 = findElementWithHash(plVar13[0xc] + 0x50,*plVar13,0);
          if (*(long *)(lVar22 + 0x10) != 0) goto LAB_0049ec0e;
          bVar28 = plVar13[9] != 0;
        }
      }
      else {
LAB_0049ec0e:
        bVar28 = true;
      }
      iVar11 = sqlite3ViewGetColumnNames(param_1,plVar13);
      if ((iVar11 != 0) || (iVar11 = sqlite3IsReadOnly(param_1,plVar13,lVar14 != 0), iVar11 != 0)) {
LAB_0049ef50:
        lVar14 = local_88._8_8_;
        goto joined_r0x0049efc3;
      }
      lVar22 = plVar13[0xc];
      puVar15 = *(undefined8 **)(lVar6 + 0x20);
      if (lVar22 == 0) {
        local_e0 = -0x100000;
        puVar15 = puVar15 + -0x20000;
        local_f8 = 0xffff8000;
      }
      else if (lVar22 == puVar15[3]) {
        local_f8 = 0;
        local_e0 = 0;
      }
      else {
        uVar10 = 1;
        puVar8 = puVar15;
        do {
          uVar23 = uVar10;
          puVar15 = puVar8 + 4;
          plVar19 = puVar8 + 7;
          uVar10 = uVar23 + 1;
          puVar8 = puVar15;
        } while (lVar22 != *plVar19);
        local_f8 = uVar23 & 0xffffffff;
        local_e0 = uVar23 << 5;
      }
      iVar11 = sqlite3AuthCheck(param_1,9,*plVar13,0,*puVar15);
      if (iVar11 == 1) goto LAB_0049ef50;
      iVar5 = *(int *)((long)param_1 + 0x34);
      *(int *)((long)param_1 + 0x34) = iVar5 + 1;
      *(int *)(param_2 + 0x48) = iVar5;
      lVar22 = plVar13[2];
      iVar25 = 0;
      iVar12 = 0;
      if (lVar22 != 0) {
        do {
          iVar26 = iVar12;
          lVar22 = *(long *)(lVar22 + 0x28);
          iVar25 = iVar26 + 1;
          iVar12 = iVar25;
        } while (lVar22 != 0);
        *(int *)((long)param_1 + 0x34) = iVar5 + 2 + iVar26;
      }
      if (cVar2 == '\x02') {
        local_88._8_8_ = param_1;
        local_88._0_8_ = param_1[0x2a];
        param_1[0x2a] = *plVar13;
      }
      local_108 = (long *)param_1[2];
      if (local_108 == (long *)0x0) {
        if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
          *(undefined1 *)((long)param_1 + 0x23) = 1;
        }
        local_108 = (long *)sqlite3VdbeCreate(param_1);
        if (local_108 == (long *)0x0) goto LAB_0049ef50;
      }
      if (*(char *)((long)param_1 + 0x1e) == '\0') {
        *(byte *)((long)local_108 + 0xce) = *(byte *)((long)local_108 + 0xce) | 0x10;
      }
      sqlite3BeginWriteOperation(param_1,bVar28,local_f8);
      if (cVar2 == '\x02') {
        sqlite3MaterializeView_constprop_0(param_1,plVar13,param_3,iVar5);
        local_90 = iVar5;
        local_8c = iVar5;
      }
      local_48 = 0;
      local_68 = (undefined1  [16])0x0;
      local_58 = (undefined1  [16])0x0;
      local_78 = param_1;
      local_70 = param_2;
      iVar12 = sqlite3ResolveExprNames(&local_78,param_3);
      if (iVar12 != 0) goto LAB_0049ef50;
      local_ec = 0;
      if (((((*(byte *)(lVar6 + 0x34) & 1) != 0) && (*(char *)((long)param_1 + 0x1e) == '\0')) &&
          (param_1[0x15] == 0)) && (*(char *)((long)param_1 + 0xc5) == '\0')) {
        local_ec = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = local_ec;
        sqlite3VdbeAddOp3(local_108,0x46,0,local_ec,0);
      }
      if ((iVar11 == 0) && (param_3 == 0)) {
        if (bVar28 != false) {
          uVar9 = 0x14;
          goto LAB_0049f09e;
        }
        if (*(char *)((long)plVar13 + 0x3f) == '\x01') {
          uVar9 = (local_58[8] >> 6 & 1 ^ 1) << 3 | 0x14;
          goto LAB_0049f09e;
        }
        if (((int)local_f8 != 1) &&
           (*(char *)(*(long *)(*(long *)(*param_1 + 0x20) + 8 + local_e0) + 0x11) != '\0')) {
          lockTable(param_1,local_f8,(int)plVar13[5],1,*plVar13);
        }
        if ((*(byte *)(plVar13 + 6) & 0x80) == 0) {
          iVar11 = -1;
          if (local_ec != 0) {
            iVar11 = local_ec;
          }
          sqlite3VdbeAddOp4(local_108,0x8f,(int)plVar13[5],local_f8,iVar11,*plVar13,
                            0xffffffffffffffff);
        }
        lVar14 = plVar13[2];
        iVar11 = -1;
        if (local_ec != 0) {
          iVar11 = local_ec;
        }
        if (lVar14 != 0) {
          do {
            sqlite3VdbeAddOp3(local_108,0x8f,*(undefined4 *)(lVar14 + 0x58),local_f8,0);
            if (((*(byte *)(lVar14 + 99) & 3) == 2) && ((*(byte *)(plVar13 + 6) & 0x80) != 0)) {
              puVar16 = &dummy_68;
              if (*(char *)(*local_108 + 99) == '\0') {
                puVar16 = (undefined1 *)(local_108[0x12] + (long)((int)local_108[0x13] + -1) * 0x18)
                ;
              }
              *(int *)(puVar16 + 0xc) = iVar11;
            }
            lVar14 = *(long *)(lVar14 + 0x28);
          } while (lVar14 != 0);
        }
        local_c8 = (void *)0x0;
      }
      else {
        uVar9 = (ushort)(((byte)local_58[8] & 0x40) == 0 && bVar28 == false) << 3 | 0x14;
LAB_0049f09e:
        if ((*(byte *)(plVar13 + 6) & 0x80) == 0) {
          iVar12 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = iVar12;
          sqlite3VdbeAddOp3(local_108,0x49,0,iVar12,0);
          lVar22 = 0;
          local_bc = 0;
          iVar11 = 0;
          local_f0 = 0;
          sVar4 = 1;
        }
        else {
          lVar22 = plVar13[2];
          while( true ) {
            if (lVar22 == 0) {
                    /* WARNING: Does not return */
              pcVar7 = (code *)invalidInstructionException();
              (*pcVar7)();
            }
            if ((*(byte *)(lVar22 + 99) & 3) == 2) break;
            lVar22 = *(long *)(lVar22 + 0x28);
          }
          sVar4 = *(short *)(lVar22 + 0x5e);
          iVar12 = (int)sVar4;
          local_f0 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = (int)param_1[7] + iVar12;
          iVar11 = *(int *)((long)param_1 + 0x34);
          *(int *)((long)param_1 + 0x34) = iVar11 + 1;
          local_bc = (uint)local_108[0x13];
          if ((int)local_bc < *(int *)((long)local_108 + 0x9c)) {
            *(uint *)(local_108 + 0x13) = local_bc + 1;
            lVar17 = (long)(int)local_bc;
            lVar18 = local_108[0x12];
            *(undefined4 *)(lVar18 + 0xc + lVar17 * 0x18) = 0;
            *(undefined8 *)(lVar18 + 0x10 + lVar17 * 0x18) = 0;
            *(undefined4 *)(lVar18 + lVar17 * 0x18) = 0x73;
            *(ulong *)(lVar18 + 4 + lVar17 * 0x18) = CONCAT44(iVar12,iVar11);
          }
          else {
            local_bc = growOp3(local_108,0x73,iVar11,iVar12,0);
          }
          iVar12 = 0;
          sqlite3VdbeSetP4KeyInfo(param_1,lVar22);
        }
        lVar18 = sqlite3WhereBegin(param_1,param_2,param_3,0,0,uVar9,iVar5 + 1);
        if (lVar18 == 0) goto LAB_0049ef50;
        lVar17 = *(long *)(lVar18 + 0x28);
        cVar3 = *(char *)(lVar18 + 0x42);
        if (cVar3 != '\x01') {
          plVar19 = (long *)param_1[0x14];
          if ((long *)param_1[0x14] == (long *)0x0) {
            plVar19 = param_1;
          }
          *(undefined1 *)(plVar19 + 4) = 1;
        }
        if ((*(byte *)(lVar18 + 0x44) & 1) != 0) {
          sqlite3VdbeAddOp3(local_108,0x8d,iVar5,0,0);
        }
        if (local_ec != 0) {
          sqlite3VdbeAddOp3(local_108,0x54,local_ec,1,0);
        }
        if (lVar22 == 0) {
          local_f0 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = local_f0;
          sqlite3VdbeAddOp3(local_108,0x85,iVar5,local_f0,0);
          if (cVar3 != '\0') goto LAB_0049f720;
          sqlite3VdbeAddOp3(local_108,0x9a,iVar12,local_f0,0);
          sqlite3WhereEnd(lVar18);
          if (cVar2 != '\x02') {
            sqlite3OpenTableAndIndices(param_1,plVar13,0x65,8,iVar5,0,&local_90,&local_8c);
          }
          iVar25 = (int)local_108[0x13];
          if (iVar25 < *(int *)((long)local_108 + 0x9c)) {
            local_bc = 0;
            local_c8 = (void *)0x0;
            *(int *)(local_108 + 0x13) = iVar25 + 1;
            lVar21 = (long)iVar25;
            lVar24 = local_108[0x12];
            *(int *)(lVar24 + 4 + lVar21 * 0x18) = iVar12;
            *(undefined4 *)(lVar24 + 8 + lVar21 * 0x18) = 0;
            *(int *)(lVar24 + 0xc + lVar21 * 0x18) = local_f0;
            *(undefined8 *)(lVar24 + 0x10 + lVar21 * 0x18) = 0;
            *(undefined4 *)(lVar24 + lVar21 * 0x18) = 0x2d;
            sVar4 = 1;
          }
          else {
            iVar25 = growOp3(local_108,0x2d,iVar12,0,local_f0);
            sVar4 = 1;
            local_bc = 0;
            local_c8 = (void *)0x0;
          }
LAB_0049f420:
          if (*(char *)((long)plVar13 + 0x3f) == '\x01') goto LAB_0049f431;
LAB_0049f5d2:
          sqlite3GenerateRowDelete
                    (param_1,plVar13,lVar14,local_90,local_8c,local_f0,(int)sVar4,
                     *(char *)((long)param_1 + 0x1e) == '\0',0xb,cVar3,lVar17 >> 0x20);
LAB_0049f4d4:
          if (cVar3 == '\0') {
            if (lVar22 == 0) {
              sqlite3VdbeGoto_isra_0(local_108,iVar25);
            }
            else {
              sqlite3VdbeAddOp3(local_108,5,iVar11,iVar25 + 1,0);
            }
            iVar11 = (int)local_108[0x13] + -1;
            if (-1 < iVar25) {
              iVar11 = iVar25;
            }
            puVar16 = &dummy_68;
            if (*(char *)(*local_108 + 99) == '\0') {
              puVar16 = (undefined1 *)(local_108[0x12] + (long)iVar11 * 0x18);
            }
            *(int *)(puVar16 + 8) = (int)local_108[0x13];
            goto LAB_0049f544;
          }
        }
        else {
          if (0 < sVar4) {
            lVar24 = 0;
            iVar12 = local_f0;
            do {
              iVar26 = iVar12 + 1;
              psVar1 = (short *)(*(long *)(lVar22 + 8) + lVar24);
              lVar24 = lVar24 + 2;
              sqlite3ExprCodeGetColumnOfTable(local_108,plVar13,iVar5,(int)*psVar1,iVar12);
              iVar12 = iVar26;
            } while (local_f0 + sVar4 != iVar26);
          }
          if (cVar3 == '\0') {
            iVar25 = (int)sVar4;
            iVar12 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = iVar12;
            uVar20 = sqlite3IndexAffinityStr(*param_1,lVar22);
            sqlite3VdbeAddOp4(local_108,0x5f,local_f0,iVar25,iVar12,uVar20,iVar25);
            sqlite3VdbeAddOp4Int(local_108,0x88,iVar11,iVar12,local_f0,iVar25);
            sqlite3WhereEnd(lVar18);
            if (cVar2 != '\x02') {
              sqlite3OpenTableAndIndices(param_1,plVar13,0x65,8,iVar5,0,&local_90,&local_8c);
            }
            iVar25 = (int)local_108[0x13];
            if (iVar25 < *(int *)((long)local_108 + 0x9c)) {
              *(int *)(local_108 + 0x13) = iVar25 + 1;
              lVar21 = (long)iVar25;
              lVar24 = local_108[0x12];
              *(int *)(lVar24 + 4 + lVar21 * 0x18) = iVar11;
              *(undefined8 *)(lVar24 + 8 + lVar21 * 0x18) = 0;
              *(undefined8 *)(lVar24 + 0x10 + lVar21 * 0x18) = 0;
              *(undefined4 *)(lVar24 + lVar21 * 0x18) = 0x26;
            }
            else {
              iVar25 = growOp3(local_108,0x26,iVar11,0,0);
            }
            if (*(char *)((long)plVar13 + 0x3f) == '\x01') {
              sqlite3VdbeAddOp3(local_108,0x5c,iVar11,0,iVar12);
            }
            else {
              sqlite3VdbeAddOp3(local_108,0x84,iVar11,iVar12,0);
            }
            local_bc = 0;
            sVar4 = 0;
            local_c8 = (void *)0x0;
            local_f0 = iVar12;
            goto LAB_0049f420;
          }
LAB_0049f720:
          local_c8 = (void *)sqlite3DbMallocRawNN(lVar6,(long)(iVar25 + 2));
          if (local_c8 == (void *)0x0) {
            sqlite3WhereEnd(lVar18);
            goto LAB_0049ef50;
          }
          memset(local_c8,1,(long)(iVar25 + 1));
          *(undefined1 *)((long)local_c8 + (long)iVar25 + 1) = 0;
          if (-1 < (int)lVar17) {
            *(undefined1 *)((long)local_c8 + (long)((int)lVar17 - iVar5)) = 0;
          }
          if (-1 < lVar17) {
            *(undefined1 *)((long)local_c8 + (long)((int)((ulong)lVar17 >> 0x20) - iVar5)) = 0;
          }
          if ((local_bc != 0) && (*(char *)(*local_108 + 99) == '\0')) {
            puVar27 = (undefined2 *)((long)(int)local_bc * 0x18 + local_108[0x12]);
            freeP4(*local_108,(int)*(char *)((long)puVar27 + 1),*(undefined8 *)(puVar27 + 8));
            *puVar27 = 0xb3;
            *(undefined8 *)(puVar27 + 8) = 0;
          }
          local_bc = *(int *)((long)param_1 + 0x44) - 1;
          *(uint *)((long)param_1 + 0x44) = local_bc;
          if (cVar2 != '\x02') {
            if (cVar3 == '\x02') {
              iVar25 = (int)local_108[0x13];
              if (iVar25 < *(int *)((long)local_108 + 0x9c)) {
                *(int *)(local_108 + 0x13) = iVar25 + 1;
                lVar21 = (long)iVar25;
                lVar24 = local_108[0x12];
                *(undefined8 *)(lVar24 + lVar21 * 0x18) = 0x11;
                *(undefined8 *)(lVar24 + 8 + lVar21 * 0x18) = 0;
                *(undefined8 *)(lVar24 + 0x10 + lVar21 * 0x18) = 0;
              }
              else {
                iVar25 = growOp3(local_108,0x11,0,0,0);
              }
              sqlite3OpenTableAndIndices(param_1,plVar13,0x65,8,iVar5,local_c8,&local_90,&local_8c);
              iVar12 = (int)local_108[0x13] + -1;
              if (iVar25 == iVar12) {
                *(int *)(local_108 + 0x13) = iVar25;
              }
              else {
                puVar16 = &dummy_68;
                if (-1 < iVar25) {
                  iVar12 = iVar25;
                }
                if (*(char *)(*local_108 + 99) == '\0') {
                  puVar16 = (undefined1 *)((long)iVar12 * 0x18 + local_108[0x12]);
                }
                *(int *)(puVar16 + 8) = (int)local_108[0x13];
              }
            }
            else {
              sqlite3OpenTableAndIndices(param_1,plVar13,0x65,8,iVar5,local_c8,&local_90,&local_8c);
            }
          }
          iVar25 = 0;
          if (*(char *)((long)plVar13 + 0x3f) != '\x01') {
            if (*(char *)((long)local_c8 + (long)(local_90 - iVar5)) != '\0') {
              sqlite3VdbeAddOp4Int(local_108,0x1e,local_90,local_bc,local_f0,(int)sVar4);
              goto LAB_0049f420;
            }
            goto LAB_0049f5d2;
          }
LAB_0049f431:
          for (plVar19 = (long *)plVar13[10]; (plVar19 != (long *)0x0 && (lVar6 != *plVar19));
              plVar19 = (long *)plVar19[5]) {
          }
          sqlite3VtabMakeWritable(param_1,plVar13);
          plVar13 = (long *)param_1[0x14];
          if ((long *)param_1[0x14] == (long *)0x0) {
            plVar13 = param_1;
          }
          *(undefined1 *)((long)plVar13 + 0x21) = 1;
          if (cVar3 != '\x01') {
            sqlite3VdbeAddOp4(local_108,10,0,1,local_f0,plVar19,0xfffffffffffffff4);
            if (0 < (int)local_108[0x13]) {
              *(undefined2 *)(((long)(int)local_108[0x13] * 3 + -3) * 8 + local_108[0x12] + 2) = 2;
            }
            goto LAB_0049f4d4;
          }
          sqlite3VdbeAddOp3(local_108,0x78,iVar5,0,0);
          if (param_1[0x14] == 0) {
            *(undefined1 *)(param_1 + 4) = 0;
          }
          sqlite3VdbeAddOp4(local_108,10,0,1,local_f0,plVar19,0xfffffffffffffff4);
          if (0 < (int)local_108[0x13]) {
            *(undefined2 *)(((long)(int)local_108[0x13] * 3 + -3) * 8 + local_108[0x12] + 2) = 2;
          }
        }
        lVar14 = local_108[3];
        if (*(int *)(lVar14 + 0x44) + *(int *)(lVar14 + 0x48) < 0) {
          resizeResolveLabel(lVar14,local_108);
        }
        else {
          *(int *)(*(long *)(lVar14 + 0x50) + (long)(int)~local_bc * 4) = (int)local_108[0x13];
        }
        sqlite3WhereEnd(lVar18);
      }
LAB_0049f544:
      if (((*(char *)((long)param_1 + 0x1e) == '\0') && (param_1[0x15] == 0)) &&
         (param_1[0x13] != 0)) {
        autoIncrementEnd(param_1);
      }
      if (local_ec != 0) {
        sqlite3VdbeAddOp3(local_108,0x51,local_ec,1,0);
        lVar14 = *local_108;
        if (((*(ushort *)(local_108 + 0x19) != 0) && (local_108[0x14] != 0)) &&
           (releaseMemArray_part_0(local_108[0x14],(uint)*(ushort *)(local_108 + 0x19) * 2),
           local_108[0x14] != 0)) {
          sqlite3DbFreeNN(lVar14);
        }
        *(undefined2 *)(local_108 + 0x19) = 1;
        lVar22 = sqlite3DbMallocRawNN(lVar14,0x70);
        local_108[0x14] = lVar22;
        if (lVar22 != 0) {
          *(long *)(lVar22 + 0x28) = lVar14;
          *(undefined2 *)(lVar22 + 8) = 1;
          *(undefined4 *)(lVar22 + 0x20) = 0;
          *(long *)(lVar22 + 0x60) = lVar14;
          *(undefined2 *)(lVar22 + 0x40) = 1;
          *(undefined4 *)(lVar22 + 0x58) = 0;
        }
        if (*(char *)(*local_108 + 99) == '\0') {
          sqlite3VdbeMemSetStr(lVar22,"rows deleted",0xffffffffffffffff,1,0);
        }
      }
      lVar14 = local_88._8_8_;
      if (local_88._8_8_ != 0) goto LAB_0049ef63;
    }
    sqlite3SrcListDelete(lVar6,param_2);
    if (param_3 != 0) {
      sqlite3ExprDeleteNN(lVar6,param_3);
    }
    if (local_c8 != (void *)0x0) {
      sqlite3DbFreeNN(lVar6,local_c8);
    }
  }
  else {
LAB_0049eb8c:
    sqlite3SrcListDelete(lVar6,param_2);
    if (param_3 != 0) {
      sqlite3ExprDeleteNN(lVar6,param_3);
    }
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

