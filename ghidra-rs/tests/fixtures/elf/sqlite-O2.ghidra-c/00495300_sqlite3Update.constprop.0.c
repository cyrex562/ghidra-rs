
void sqlite3Update_constprop_0
               (long *param_1,int *param_2,int *param_3,ulong param_4,uint param_5,long param_6)

{
  int *piVar1;
  int *__s;
  size_t __n;
  short sVar2;
  uint uVar3;
  int iVar4;
  long lVar5;
  int *piVar6;
  code *pcVar7;
  byte bVar8;
  byte bVar9;
  ushort uVar10;
  short sVar11;
  int iVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  int iVar16;
  uint uVar17;
  int iVar18;
  uint uVar19;
  long *plVar20;
  long lVar21;
  void *__s_00;
  long lVar22;
  long *plVar23;
  long lVar24;
  long *plVar25;
  undefined2 *puVar26;
  undefined1 *puVar27;
  undefined8 uVar28;
  uint uVar29;
  undefined2 uVar30;
  byte *pbVar31;
  undefined8 extraout_RDX;
  undefined8 extraout_RDX_00;
  long lVar32;
  int iVar33;
  ulong uVar34;
  int iVar35;
  long *in_R11;
  char cVar36;
  char cVar37;
  char cVar38;
  int iVar39;
  int iVar40;
  long in_FS_OFFSET;
  bool bVar41;
  bool bVar42;
  undefined8 uVar43;
  long *local_1b0;
  int local_19c;
  long local_188;
  long *local_178;
  char local_170;
  undefined1 local_150;
  long local_148;
  undefined4 local_138;
  int local_134;
  int local_12c;
  long local_128;
  int local_118;
  uint local_114;
  long local_108;
  int local_f8;
  short local_f4;
  int local_f0;
  int local_ec;
  int local_e0;
  byte local_dc;
  char local_d9;
  int *local_d8;
  int local_cc;
  uint local_c0;
  int local_bc;
  undefined1 local_b8 [16];
  undefined1 local_a8 [16];
  undefined1 local_98 [16];
  undefined8 local_88;
  void *local_80;
  long *local_78;
  int *local_70;
  long local_68;
  undefined1 local_60 [16];
  undefined1 local_50 [16];
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_b8 = (undefined1  [16])0x0;
  lVar5 = *param_1;
  local_bc = 0;
  if (((int)param_1[6] != 0) || (*(char *)(lVar5 + 99) != '\0')) goto LAB_00495370;
  plVar20 = (long *)sqlite3SrcListLookup(param_1);
  if (plVar20 != (long *)0x0) {
    lVar21 = plVar20[0xc];
    if (lVar21 == 0) {
      iVar39 = -0x8000;
    }
    else if (lVar21 == *(long *)(*(long *)(*param_1 + 0x20) + 0x18)) {
      iVar39 = 0;
    }
    else {
      iVar39 = 0;
      plVar23 = (long *)(*(long *)(*param_1 + 0x20) + 0x38);
      do {
        iVar39 = iVar39 + 1;
        lVar32 = *plVar23;
        plVar23 = plVar23 + 4;
      } while (lVar21 != lVar32);
    }
    lVar21 = sqlite3TriggersExist(param_1,plVar20,0x80);
    cVar38 = *(char *)((long)plVar20 + 0x3f);
    local_19c = 0;
    if (1 < *param_2) {
      local_19c = *param_3;
    }
    iVar12 = sqlite3ViewGetColumnNames(param_1,plVar20);
    if ((iVar12 == 0) && (iVar12 = sqlite3IsReadOnly(param_1,plVar20,local_c0), iVar12 == 0)) {
      uVar17 = *(uint *)((long)param_1 + 0x34);
      local_114 = uVar17 + 1;
      *(uint *)((long)param_1 + 0x34) = local_114;
      lVar32 = plVar20[2];
      uVar29 = uVar17;
      if ((*(byte *)(plVar20 + 6) & 0x80) == 0) {
        local_178 = (long *)0x0;
        if (lVar32 != 0) goto LAB_0049552e;
LAB_00496470:
        lVar32 = 2;
        lVar22 = 0;
        local_ec = 0;
      }
      else {
        local_178 = (long *)lVar32;
        if (lVar32 == 0) goto LAB_00496470;
        do {
          if ((*(byte *)((long)local_178 + 99) & 3) == 2) break;
          local_178 = *(long **)((long)local_178 + 0x28);
        } while (local_178 != (long *)0x0);
LAB_0049552e:
        uVar13 = local_114;
        do {
          bVar41 = local_178 == (long *)lVar32;
          lVar32 = *(long *)(lVar32 + 0x28);
          if (bVar41) {
            uVar29 = uVar13;
          }
          uVar13 = uVar13 + 1;
        } while (lVar32 != 0);
        local_ec = (uVar13 - uVar17) + -1;
        *(uint *)((long)param_1 + 0x34) = uVar13;
        lVar22 = (long)local_ec;
        lVar32 = lVar22 + 2;
      }
      if (param_6 != 0) {
        uVar29 = *(uint *)(param_6 + 0x4c);
        local_114 = *(uint *)(param_6 + 0x50);
        *(uint *)((long)param_1 + 0x34) = uVar17;
      }
      param_2[0x12] = uVar29;
      __s_00 = (void *)sqlite3DbMallocRawNN
                                 (lVar5,lVar32 + (long)(local_ec + 1 +
                                                       (int)*(short *)((long)plVar20 + 0x36)) * 4);
      if (__s_00 == (void *)0x0) goto LAB_0049546e;
      __n = lVar22 + 1;
      piVar1 = (int *)((long)__s_00 + (long)*(short *)((long)plVar20 + 0x36) * 4);
      __s = piVar1 + __n;
      memset(__s,1,__n);
      *(undefined1 *)((long)__s + lVar22 + 1) = 0;
      if (0 < *(short *)((long)plVar20 + 0x36)) {
        memset(__s_00,0xff,(ulong)(uint)(int)*(short *)((long)plVar20 + 0x36) * 4);
      }
      local_60 = (undefined1  [16])0x0;
      local_1b0 = (long *)param_1[2];
      local_50._4_12_ = SUB1612((undefined1  [16])0x0,4);
      local_50._0_4_ = 0x200;
      local_78 = param_1;
      local_70 = param_2;
      local_68 = param_6;
      if (local_1b0 != (long *)0x0) {
LAB_004956a5:
        if (*param_3 < 1) {
          local_170 = '\0';
          local_d9 = '\0';
          local_118 = -1;
          local_148 = 0;
        }
        else {
          local_170 = '\0';
          plVar23 = (long *)(param_3 + 2);
          iVar12 = 0;
          local_d9 = '\0';
          local_118 = -1;
          local_148 = 0;
          do {
            pbVar31 = (byte *)plVar23[1];
            if (pbVar31 == (byte *)0x0) {
              cVar37 = '\0';
            }
            else {
              cVar37 = '\0';
              bVar8 = *pbVar31;
              while (bVar8 != 0) {
                pbVar31 = pbVar31 + 1;
                cVar37 = cVar37 + sqlite3UpperToLower[bVar8];
                bVar8 = *pbVar31;
              }
            }
            if ((local_19c == 0) &&
               (iVar35 = sqlite3ResolveExprNames(&local_78,*plVar23), iVar35 != 0))
            goto LAB_00495bc8;
            iVar35 = (int)*(short *)((long)plVar20 + 0x36);
            if (iVar35 < 1) {
LAB_00495b59:
              lVar32 = plVar23[1];
              if ((local_178 != (long *)0x0) || (iVar35 = sqlite3IsRowid(lVar32), iVar35 == 0)) {
                sqlite3ErrorMsg(param_1,"no such column: %s",lVar32);
                *(undefined1 *)((long)param_1 + 0x1d) = 1;
                goto joined_r0x004974aa;
              }
              local_148 = *plVar23;
              local_170 = '\x01';
              iVar16 = -1;
              local_118 = iVar12;
            }
            else {
              plVar25 = (long *)plVar20[1];
              lVar32 = 0;
              do {
                iVar16 = (int)lVar32;
                if (*(char *)((long)plVar25 + 0xb) == cVar37) {
                  in_R11 = (long *)plVar23[1];
                  lVar22 = 0;
                  do {
                    bVar8 = *(byte *)(*plVar25 + lVar22);
                    if (bVar8 == *(byte *)((long)in_R11 + lVar22)) {
                      if (bVar8 == 0) {
                        if (iVar16 == *(short *)((long)plVar20 + 0x34)) {
                          local_148 = *plVar23;
                          local_170 = '\x01';
                          local_118 = iVar12;
                        }
                        else {
                          if ((local_178 != (long *)0x0) &&
                             ((*(ushort *)((long)plVar25 + 0xe) & 1) != 0)) {
                            local_d9 = '\x01';
                            *(int *)((long)__s_00 + lVar32 * 4) = iVar12;
                            goto LAB_0049581b;
                          }
                          if ((*(ushort *)((long)plVar25 + 0xe) & 0x60) != 0) {
                            sqlite3ErrorMsg(param_1,"cannot UPDATE generated column \"%s\"",*plVar25
                                           );
                            goto joined_r0x004974aa;
                          }
                        }
                        *(int *)((long)__s_00 + lVar32 * 4) = iVar12;
                        goto LAB_00495b44;
                      }
                    }
                    else if (sqlite3UpperToLower[bVar8] !=
                             sqlite3UpperToLower[*(byte *)((long)in_R11 + lVar22)]) break;
                    lVar22 = lVar22 + 1;
                  } while( true );
                }
                lVar32 = lVar32 + 1;
                plVar25 = plVar25 + 2;
              } while ((int)lVar32 < iVar35);
              iVar16 = iVar16 + 1;
LAB_00495b44:
              if (iVar35 <= iVar16) goto LAB_00495b59;
LAB_0049581b:
            }
            iVar35 = sqlite3AuthCheck(param_1,0x17,*plVar20);
            if (iVar35 == 1) goto LAB_00495bc8;
            if (iVar35 == 2) {
              *(undefined4 *)((long)__s_00 + (long)iVar16 * 4) = 0xffffffff;
            }
            iVar12 = iVar12 + 1;
            plVar23 = plVar23 + 3;
          } while (iVar12 < *param_3);
        }
        bVar8 = local_d9 + local_170;
        if ((*(byte *)(plVar20 + 6) & 0x60) != 0) {
          sVar11 = *(short *)((long)plVar20 + 0x36);
          do {
            if (sVar11 < 1) break;
            lVar32 = 0;
            bVar41 = false;
            do {
              if ((((*(int *)((long)__s_00 + lVar32 * 4) < 0) &&
                   (lVar22 = lVar32 * 0x10 + plVar20[1], (*(byte *)(lVar22 + 0xe) & 0x60) != 0)) &&
                  (uVar10 = *(ushort *)(lVar22 + 0xc), uVar10 != 0)) &&
                 (((*(char *)((long)plVar20 + 0x3f) == '\0' &&
                   (piVar6 = (int *)plVar20[10], piVar6 != (int *)0x0)) &&
                  ((int)(uint)uVar10 <= *piVar6)))) {
                local_88 = 0;
                local_a8 = ZEXT816(0x40a670) << 0x40;
                local_98 = (undefined1  [16])0x0;
                local_80 = __s_00;
                if (*(long *)(piVar6 + (long)(int)(uVar10 - 1) * 6 + 2) != 0) {
                  walkExpr(local_a8);
                  uVar10 = local_88._4_2_;
                  if (local_170 == '\0') {
                    uVar10 = local_88._4_2_ & 0xfffd;
                  }
                  if (uVar10 != 0) {
                    *(undefined4 *)((long)__s_00 + lVar32 * 4) = 99999;
                    bVar41 = true;
                  }
                }
                sVar11 = *(short *)((long)plVar20 + 0x36);
              }
              lVar32 = lVar32 + 1;
            } while ((int)lVar32 < (int)sVar11);
          } while (bVar41);
        }
        cVar37 = *(char *)((long)plVar20 + 0x3f);
        bVar41 = lVar21 != 0;
        if (cVar37 == '\x01') {
          local_12c = 0;
          local_dc = 0;
          uVar34 = (ulong)bVar41;
          param_2[0x18] = -1;
          param_2[0x19] = -1;
        }
        else {
          param_2[0x18] = 0;
          param_2[0x19] = 0;
          local_dc = *(byte *)(*param_1 + 0x31) >> 6 & cVar37 == '\0';
          if (local_dc == 0) {
            local_12c = 0;
            uVar34 = (ulong)bVar41;
          }
          else {
            lVar32 = plVar20[9];
            if (lVar32 != 0) {
              in_R11 = (long *)0x1;
              uVar34 = 0;
LAB_00496a48:
              if (0 < *(int *)(lVar32 + 0x28)) {
                lVar22 = lVar32;
                do {
                  if ((-1 < *(int *)((long)__s_00 + (long)*(int *)(lVar22 + 0x40) * 4)) ||
                     (((int)*(short *)((long)plVar20 + 0x34) == *(int *)(lVar22 + 0x40) &&
                      (bVar8 != 0)))) {
                    lVar22 = *(long *)(lVar32 + 0x10);
                    if (*plVar20 == 0) {
                      uVar34 = 1;
                      if (lVar22 == 0) {
                        in_R11 = (long *)0x2;
                      }
                    }
                    else {
                      uVar34 = 1;
                      if (lVar22 != 0) {
                        lVar24 = 0;
                        goto LAB_00496ad3;
                      }
                    }
                    break;
                  }
                  lVar22 = lVar22 + 0x10;
                } while (lVar22 != (long)*(int *)(lVar32 + 0x28) * 0x10 + lVar32);
              }
              goto LAB_00496af1;
            }
            uVar34 = 0;
            lVar32 = findElementWithHash(plVar20[0xc] + 0x50,*plVar20,0);
            local_12c = 1;
            lVar32 = *(long *)(lVar32 + 0x10);
            if (lVar32 == 0) {
              local_dc = 0;
              uVar34 = (ulong)bVar41;
              local_12c = 0;
            }
            else {
              do {
                uVar13 = fkParentIsModified(plVar20,lVar32,__s_00,bVar8);
                if ((uVar13 != 0) && (uVar34 = (ulong)uVar13, *(char *)(lVar32 + 0x2e) != '\0')) {
                  local_12c = 2;
                  goto LAB_00495a2f;
                }
                uVar13 = (uint)uVar34;
                lVar32 = *(long *)(lVar32 + 0x18);
joined_r0x00496b20:
              } while (lVar32 != 0);
              bVar42 = uVar13 != 0;
              iVar12 = 0;
              if (bVar42) {
                iVar12 = local_12c;
              }
              local_12c = iVar12;
              if (!bVar42) {
                uVar13 = (uint)bVar41;
              }
              uVar34 = (ulong)uVar13;
              if (!bVar42) {
                local_dc = 0;
              }
            }
          }
        }
LAB_00495a2f:
        if (param_5 == 5) {
          local_bc = 1;
        }
        lVar32 = plVar20[2];
        if (lVar32 != 0) {
          lVar22 = 0;
          do {
            if ((local_178 == (long *)lVar32) || (bVar8 != 0 || local_12c == 2)) {
LAB_00495b14:
              iVar12 = (int)param_1[7] + 1;
              *(uint *)(param_1 + 7) = (uint)*(ushort *)(lVar32 + 0x60) + iVar12;
LAB_00495b24:
              if (iVar12 == 0) goto LAB_00495b2c;
            }
            else {
              if (*(long *)(lVar32 + 0x48) != 0) {
                local_88 = 0;
                local_a8 = ZEXT816(0x40a670) << 0x40;
                local_98 = (undefined1  [16])0x0;
                local_80 = __s_00;
                walkExpr(local_a8);
                uVar10 = local_88._4_2_;
                if (local_170 == '\0') {
                  uVar10 = local_88._4_2_ & 0xfffd;
                }
                if (uVar10 != 0) goto LAB_00495b14;
              }
              if (*(short *)(lVar32 + 0x5e) != 0) {
                lVar24 = 0;
                do {
                  sVar11 = *(short *)(*(long *)(lVar32 + 8) + lVar24 * 2);
                  if (sVar11 < 0) {
                    local_a8 = ZEXT816(0x40a670) << 0x40;
                    local_88 = 0;
                    local_98 = (undefined1  [16])0x0;
                    local_80 = __s_00;
                    if (*(long *)(*(long *)(lVar32 + 0x50) + (long)(int)lVar24 * 0x18 + 8) != 0) {
                      walkExpr(local_a8);
                      uVar10 = local_88._4_2_;
                      if (local_170 == '\0') {
                        uVar10 = local_88._4_2_ & 0xfffd;
                      }
                      uVar13 = (uint)(uVar10 != 0);
                      goto LAB_00495c90;
                    }
                  }
                  else {
                    uVar13 = ~*(uint *)((long)__s_00 + (long)sVar11 * 4) >> 0x1f;
LAB_00495c90:
                    if (uVar13 != 0) {
                      iVar12 = (int)param_1[7] + 1;
                      *(uint *)(param_1 + 7) = (uint)*(ushort *)(lVar32 + 0x60) + iVar12;
                      if ((param_5 == 0xb) && (*(char *)(lVar32 + 0x62) == '\x05')) {
                        local_bc = 1;
                      }
                      goto LAB_00495b24;
                    }
                  }
                  lVar24 = lVar24 + 1;
                } while ((int)lVar24 < (int)(uint)*(ushort *)(lVar32 + 0x5e));
              }
LAB_00495b2c:
              *(undefined1 *)((long)__s + lVar22 + 1) = 0;
              iVar12 = 0;
            }
            lVar32 = *(long *)(lVar32 + 0x28);
            piVar1[lVar22] = iVar12;
            if (lVar32 == 0) goto LAB_00495d3b;
            lVar22 = lVar22 + 1;
          } while( true );
        }
        local_d8 = piVar1;
        goto LAB_00495d54;
      }
      if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
        *(undefined1 *)((long)param_1 + 0x23) = 1;
      }
      local_1b0 = (long *)sqlite3VdbeCreate(param_1);
      if (local_1b0 != (long *)0x0) goto LAB_004956a5;
      goto LAB_00495bc8;
    }
  }
LAB_0049546e:
  if (local_b8._8_8_ != 0) {
    *(undefined8 *)(local_b8._8_8_ + 0x150) = local_b8._0_8_;
    local_b8._8_8_ = 0;
  }
  goto LAB_00495370;
LAB_00496ad3:
  bVar9 = *(byte *)(*plVar20 + lVar24);
  if (bVar9 == *(byte *)(lVar22 + lVar24)) {
    if (bVar9 == 0) goto code_r0x00496ae5;
  }
  else if (sqlite3UpperToLower[bVar9] != sqlite3UpperToLower[*(byte *)(lVar22 + lVar24)]) {
    uVar34 = 1;
    goto LAB_00496af1;
  }
  lVar24 = lVar24 + 1;
  goto LAB_00496ad3;
code_r0x00496ae5:
  uVar34 = 1;
  in_R11 = (long *)0x2;
LAB_00496af1:
  uVar13 = (uint)uVar34;
  lVar32 = *(long *)(lVar32 + 8);
  if (lVar32 == 0) {
    local_12c = (int)in_R11;
    lVar32 = findElementWithHash(plVar20[0xc] + 0x50,*plVar20,0);
    lVar32 = *(long *)(lVar32 + 0x10);
    goto joined_r0x00496b20;
  }
  goto LAB_00496a48;
LAB_00495d3b:
  local_d8 = piVar1 + ((int)lVar22 + 1);
LAB_00495d54:
  iVar12 = (int)param_1[7] + 1;
  *(int *)(param_1 + 7) = iVar12;
  *local_d8 = iVar12;
  if (local_bc != 0) {
    memset(__s,1,__n);
  }
  if (*(char *)((long)param_1 + 0x1e) == '\0') {
    *(byte *)((long)local_1b0 + 0xce) = *(byte *)((long)local_1b0 + 0xce) | 0x10;
  }
  uVar43 = 0x495d96;
  sqlite3BeginWriteOperation(param_1,uVar34,iVar39);
  if (*(char *)((long)plVar20 + 0x3f) == '\x01') {
    if (cVar38 == '\x02') {
      local_b8._8_8_ = param_1;
      local_b8._0_8_ = param_1[0x2a];
      param_1[0x2a] = *plVar20;
      if (local_19c != 0) goto LAB_00496f78;
      bVar42 = true;
      local_f0 = 0;
      local_e0 = 0;
      local_134 = 0;
      iVar39 = 0;
      iVar12 = 0;
LAB_00496ef8:
      sqlite3MaterializeView_constprop_0(param_1,plVar20,param_4,uVar29);
LAB_00496f0c:
      uVar43 = 0x496f1e;
      uVar34 = param_4;
      iVar35 = sqlite3ResolveExprNames(&local_78);
      if (iVar35 == 0) {
        if (*(char *)((long)plVar20 + 0x3f) != '\x01') goto LAB_00496f2c;
        goto LAB_00496f78;
      }
    }
    else {
      if (local_19c == 0) {
        in_R11 = (long *)0x0;
        local_f0 = 0;
        local_e0 = 0;
        local_134 = 0;
        iVar39 = 0;
        iVar12 = 0;
        goto LAB_004973b8;
      }
LAB_00496f78:
      lVar21 = *param_1;
      plVar23 = (long *)param_1[2];
      local_178 = (long *)plVar20[10];
      if (local_178 != (long *)0x0) {
        do {
          if (lVar21 == *local_178) break;
          local_178 = (long *)local_178[5];
        } while (local_178 != (long *)0x0);
      }
      sVar11 = *(short *)((long)plVar20 + 0x36);
      iVar12 = *(int *)((long)param_1 + 0x34);
      iVar39 = (int)plVar23[0x13];
      iVar16 = sVar11 + 2;
      iVar35 = param_2[0x12];
      *(int *)((long)param_1 + 0x34) = iVar12 + 1;
      if (iVar39 < *(int *)((long)plVar23 + 0x9c)) {
        *(int *)(plVar23 + 0x13) = iVar39 + 1;
        lVar22 = (long)iVar39;
        lVar32 = plVar23[0x12];
        *(undefined4 *)(lVar32 + 0xc + lVar22 * 0x18) = 0;
        *(undefined8 *)(lVar32 + 0x10 + lVar22 * 0x18) = 0;
        *(undefined4 *)(lVar32 + lVar22 * 0x18) = 0x73;
        *(ulong *)(lVar32 + 4 + lVar22 * 0x18) = CONCAT44(iVar16,iVar12);
      }
      else {
        uVar34 = 0x73;
        iVar39 = growOp3(plVar23,0x73,iVar12,iVar16,0);
      }
      iVar40 = (int)param_1[7];
      iVar14 = iVar40 + 1;
      iVar33 = iVar16 + iVar40;
      *(int *)(param_1 + 7) = iVar33;
      if (*param_2 < 2) {
        iVar18 = iVar33 + 2;
        *(int *)(param_1 + 7) = iVar18;
        local_188 = sqlite3WhereBegin(param_1,param_2,param_4,0,0,4,0,uVar34);
        if (local_188 == 0) goto LAB_00495bc8;
        if (0 < *(short *)((long)plVar20 + 0x36)) {
          uVar34 = 0;
          do {
            iVar4 = *(int *)((long)__s_00 + uVar34 * 4);
            if (iVar4 < 0) {
              sqlite3VdbeAddOp3(plVar23,0xac,iVar35,uVar34 & 0xffffffff);
              if (0 < (int)plVar23[0x13]) {
                *(undefined2 *)(((long)(int)plVar23[0x13] + -1) * 0x18 + plVar23[0x12] + 2) = 1;
              }
            }
            else if (param_1[2] != 0) {
              sqlite3ExprCode_part_0
                        (param_1,*(undefined8 *)(param_3 + (long)iVar4 * 6 + 2),
                         iVar40 + 3 + (int)uVar34);
            }
            uVar34 = uVar34 + 1;
          } while ((int)uVar34 < (int)*(short *)((long)plVar20 + 0x36));
        }
        if ((*(byte *)(plVar20 + 6) & 0x80) == 0) {
          sqlite3VdbeAddOp3(plVar23,0x85,iVar35,iVar14,0);
          if (local_148 == 0) {
            sqlite3VdbeAddOp3(plVar23,0x85,iVar35,iVar40 + 2,0);
          }
          else if (param_1[2] != 0) {
            sqlite3ExprCode_part_0(param_1);
          }
        }
        else {
          lVar21 = plVar20[2];
          while( true ) {
            if (lVar21 == 0) {
                    /* WARNING: Does not return */
              pcVar7 = (code *)invalidInstructionException();
              (*pcVar7)();
            }
            if ((*(byte *)(lVar21 + 99) & 3) == 2) break;
            lVar21 = *(long *)(lVar21 + 0x28);
          }
          sVar2 = **(short **)(lVar21 + 8);
          sqlite3VdbeAddOp3(plVar23,0xac,iVar35,(int)sVar2,iVar14);
          sqlite3VdbeAddOp3(plVar23,0x4f,iVar40 + 3 + (int)sVar2,iVar40 + 2,0);
        }
        cVar38 = *(char *)(local_188 + 0x42);
        if (cVar38 == '\0') {
          plVar25 = (long *)param_1[0x14];
          if ((long *)param_1[0x14] == (long *)0x0) {
            plVar25 = param_1;
          }
          *(undefined1 *)(plVar25 + 4) = 1;
          sqlite3VdbeAddOp3(plVar23,0x5f,iVar14,iVar16,iVar33 + 1);
          sqlite3VdbeAddOp3(plVar23,0x7d,iVar12,iVar18,0);
          sqlite3VdbeAddOp3(plVar23,0x7e,iVar12,iVar33 + 1,iVar18);
          goto LAB_004974ef;
        }
        if (*(char *)(*plVar23 + 99) == '\0') {
          puVar26 = (undefined2 *)((long)iVar39 * 0x18 + plVar23[0x12]);
          freeP4(*plVar23,(int)*(char *)((long)puVar26 + 1),*(undefined8 *)(puVar26 + 8));
          *(undefined8 *)(puVar26 + 8) = 0;
          *puVar26 = 0xb3;
        }
        sqlite3VdbeAddOp3(plVar23,0x78,iVar35,0,0);
      }
      else {
        if ((*(byte *)(plVar20 + 6) & 0x80) != 0) {
          local_148 = plVar20[2];
          if (local_148 != 0) {
            do {
              if ((*(byte *)(local_148 + 99) & 3) == 2) {
                sVar2 = **(short **)(local_148 + 8);
                iVar39 = *(int *)((long)__s_00 + (long)sVar2 * 4);
                if (iVar39 < 0) {
                  lVar32 = sqlite3PExpr(param_1,0x4b,0,0);
                  if (lVar32 != 0) {
                    *(short *)(lVar32 + 0x30) = sVar2 + 1;
                  }
                }
                else {
                  lVar32 = 0;
                  if (*(long *)(param_3 + (long)iVar39 * 6 + 2) != 0) {
                    lVar32 = exprDup(lVar21,*(long *)(param_3 + (long)iVar39 * 6 + 2),0,0);
                  }
                }
                goto LAB_00497094;
              }
              local_148 = *(long *)(local_148 + 0x28);
            } while (local_148 != 0);
          }
                    /* WARNING: Does not return */
          pcVar7 = (code *)invalidInstructionException();
          (*pcVar7)();
        }
        if (local_148 == 0) {
          lVar32 = sqlite3PExpr(param_1,0x4b,0,0);
        }
        else {
          lVar32 = exprDup(lVar21,local_148,0);
          local_148 = 0;
        }
LAB_00497094:
        lVar32 = sqlite3ExprListAppendNew(*param_1,lVar32);
        if (0 < *(short *)((long)plVar20 + 0x36)) {
          lVar22 = 0;
          do {
            iVar39 = *(int *)((long)__s_00 + lVar22 * 4);
            if (iVar39 < 0) {
              lVar24 = sqlite3PExpr(param_1,0x4b,0);
              if (lVar24 != 0) {
                *(short *)(lVar24 + 0x30) = (short)lVar22 + 1;
              }
              lVar32 = sqlite3ExprListAppend(param_1,lVar32,lVar24);
            }
            else {
              uVar43 = 0;
              if (*(long *)(param_3 + (long)iVar39 * 6 + 2) != 0) {
                uVar43 = exprDup(lVar21,*(long *)(param_3 + (long)iVar39 * 6 + 2),0,0);
              }
              lVar32 = sqlite3ExprListAppend(param_1,lVar32,uVar43);
            }
            lVar22 = lVar22 + 1;
          } while ((int)lVar22 < (int)*(short *)((long)plVar20 + 0x36));
        }
        updateFromSelect_isra_0(param_1,iVar12,local_148,lVar32,param_2);
        if (lVar32 != 0) {
          exprListDeleteNN(lVar21,lVar32);
        }
        local_188 = 0;
LAB_004974ef:
        if (*param_2 == 1) {
          sqlite3WhereEnd(local_188);
        }
        iVar39 = (int)plVar23[0x13];
        if (iVar39 < *(int *)((long)plVar23 + 0x9c)) {
          *(int *)(plVar23 + 0x13) = iVar39 + 1;
          lVar32 = (long)iVar39;
          lVar21 = plVar23[0x12];
          *(int *)(lVar21 + 4 + lVar32 * 0x18) = iVar12;
          *(undefined8 *)(lVar21 + 8 + lVar32 * 0x18) = 0;
          *(undefined8 *)(lVar21 + 0x10 + lVar32 * 0x18) = 0;
          *(undefined4 *)(lVar21 + lVar32 * 0x18) = 0x26;
        }
        else {
          iVar39 = growOp3(plVar23,0x26,iVar12,0,0);
        }
        if (0 < iVar16) {
          iVar35 = 0;
          do {
            iVar40 = iVar35 + 1;
            sqlite3VdbeAddOp3(plVar23,0x5c,iVar12,iVar35,iVar14 + iVar35);
            iVar35 = iVar40;
          } while (iVar40 != sVar11 + 2);
        }
        cVar38 = '\0';
      }
      sqlite3VtabMakeWritable(param_1,plVar20);
      iVar35 = (int)plVar23[0x13];
      if (iVar35 < *(int *)((long)plVar23 + 0x9c)) {
        *(int *)(plVar23 + 0x13) = iVar35 + 1;
        lVar32 = (long)iVar35;
        lVar21 = plVar23[0x12];
        *(int *)(lVar21 + 8 + lVar32 * 0x18) = iVar16;
        *(undefined8 *)(lVar21 + 0x10 + lVar32 * 0x18) = 0;
        *(int *)(lVar21 + 0xc + lVar32 * 0x18) = iVar14;
        *(undefined8 *)(lVar21 + lVar32 * 0x18) = 10;
      }
      else {
        iVar35 = growOp3(plVar23,10,0,iVar16,iVar14);
      }
      sqlite3VdbeChangeP4(plVar23,iVar35,local_178,0xfffffff4);
      uVar30 = (undefined2)param_5;
      if (param_5 == 0xb) {
        uVar30 = 2;
      }
      if (0 < (int)plVar23[0x13]) {
        *(undefined2 *)(((long)(int)plVar23[0x13] + -1) * 0x18 + plVar23[0x12] + 2) = uVar30;
      }
      plVar20 = (long *)param_1[0x14];
      if ((long *)param_1[0x14] == (long *)0x0) {
        plVar20 = param_1;
      }
      *(undefined1 *)((long)plVar20 + 0x21) = 1;
      if (cVar38 == '\0') {
        sqlite3VdbeAddOp3(plVar23,5,iVar12,iVar39 + 1,0);
        if (iVar39 < 0) {
          iVar39 = (int)plVar23[0x13] + -1;
        }
        if (*(char *)(*plVar23 + 99) == '\0') {
          puVar27 = (undefined1 *)((long)iVar39 * 0x18 + plVar23[0x12]);
        }
        else {
          puVar27 = &dummy_68;
        }
        *(int *)(puVar27 + 8) = (int)plVar23[0x13];
        sqlite3VdbeAddOp3(plVar23,0x78,iVar12,0,0);
      }
      else {
        sqlite3WhereEnd(local_188);
      }
    }
LAB_00495bc8:
  }
  else {
    iVar12 = *local_d8;
    iVar39 = (int)param_1[7] + 1;
    local_134 = iVar39;
    if ((local_d9 != '\0' || bVar41) || (local_dc != 0)) {
      local_e0 = (int)param_1[7] + 2;
      iVar35 = iVar39 + *(short *)((long)plVar20 + 0x36);
      if (!(bVar8 != 0 || bVar41)) {
        iVar16 = iVar35;
        if (local_dc == 0) goto LAB_00495e1f;
      }
LAB_00495e15:
      iVar16 = iVar35 + 1;
      local_134 = iVar35 + 1;
    }
    else {
      if ((bVar8 & 1) != 0) {
        local_e0 = 0;
        iVar35 = iVar39;
        goto LAB_00495e15;
      }
      local_e0 = 0;
      iVar16 = iVar39;
    }
LAB_00495e1f:
    local_f0 = iVar16 + 1;
    *(int *)(param_1 + 7) = iVar16 + *(short *)((long)plVar20 + 0x36);
    if (cVar38 == '\x02') {
      local_b8._0_8_ = param_1[0x2a];
      bVar42 = local_19c == 0;
      param_1[0x2a] = *plVar20;
      local_b8._8_8_ = param_1;
      if (bVar42) goto LAB_00496ef8;
LAB_00496f2c:
      local_f8 = 0;
      local_cc = *(int *)((long)param_1 + 0x44);
      uVar13 = local_cc - 1;
      *(uint *)((long)param_1 + 0x44) = uVar13;
      if ((*(byte *)(lVar5 + 0x34) & 1) != 0) {
LAB_0049691d:
        local_f8 = 0;
        if ((param_1[0x15] == 0) && (*(char *)((long)param_1 + 0x1e) == '\0')) {
          if ((*(char *)((long)param_1 + 0xc5) == '\0') && (param_6 == 0)) {
            local_f8 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = local_f8;
            uVar43 = 0x497f69;
            sqlite3VdbeAddOp3(local_1b0,0x46,0,local_f8,0);
          }
          else {
            local_f8 = 0;
          }
        }
      }
      if ((local_19c != 0) || ((*(byte *)(plVar20 + 6) & 0x80) != 0)) goto LAB_00495e7d;
      sqlite3VdbeAddOp3(local_1b0,0x49,0,iVar12,iVar39);
      uVar3 = *(uint *)((long)param_1 + 0x34);
      iVar35 = (int)local_1b0[0x13];
      *(uint *)((long)param_1 + 0x34) = uVar3 + 1;
      if (iVar35 < *(int *)((long)local_1b0 + 0x9c)) {
        *(int *)(local_1b0 + 0x13) = iVar35 + 1;
        lVar22 = (long)iVar35;
        lVar32 = local_1b0[0x12];
        *(uint *)(lVar32 + 4 + lVar22 * 0x18) = uVar3;
        *(undefined4 *)(lVar32 + 8 + lVar22 * 0x18) = 0;
        *(int *)(lVar32 + 0xc + lVar22 * 0x18) = iVar12;
        *(undefined8 *)(lVar32 + 0x10 + lVar22 * 0x18) = 0;
        *(undefined4 *)(lVar32 + lVar22 * 0x18) = 0x73;
      }
      else {
        iVar35 = growOp3(local_1b0,0x73,uVar3,0,iVar12);
      }
      iVar16 = 0;
      iVar14 = 0;
      local_f4 = 0;
      if (param_6 == 0) goto LAB_004966a9;
LAB_004964b4:
      uVar43 = 0x4964ca;
      sqlite3ExprIfFalse(param_1,param_4,uVar13,0x10);
      if ((*(byte *)(plVar20 + 6) & 0x80) != 0) {
        iVar40 = (int)local_f4;
        cVar37 = '\x01';
        cVar36 = '\x01';
        bVar9 = 0;
        local_128 = 0;
        if (iVar40 < 1) {
          bVar9 = 0;
          if (iVar35 != 0) {
            bVar9 = 0;
            uVar43 = 0x49838a;
            sqlite3VdbeChangeToNoop_isra_0(local_1b0,iVar35);
          }
joined_r0x00496576:
          local_138 = 0;
          uVar17 = uVar13;
          cVar37 = cVar36;
joined_r0x00496576:
          if (local_170 == '\0') goto LAB_00495f52;
        }
        else {
LAB_00496503:
          lVar32 = 0;
          do {
            iVar12 = (int)lVar32;
            lVar22 = lVar32 * 2;
            lVar32 = lVar32 + 1;
            uVar43 = 0x496533;
            sqlite3ExprCodeGetColumnOfTable
                      (local_1b0,plVar20,uVar29,
                       (int)*(short *)(*(long *)((long)local_178 + 8) + lVar22),iVar16 + iVar12);
          } while ((int)lVar32 < iVar40);
          if (cVar37 != '\0') {
            if (iVar35 != 0) {
              uVar43 = 0x497e43;
              sqlite3VdbeChangeToNoop_isra_0(local_1b0,iVar35);
            }
            cVar36 = cVar37;
            if (param_6 == 0) {
LAB_0049679d:
              iVar14 = iVar16;
              goto LAB_004967a8;
            }
            goto joined_r0x00496576;
          }
          uVar43 = 0x497e6b;
          uVar28 = sqlite3IndexAffinityStr(lVar5,local_178);
          sqlite3VdbeAddOp4(local_1b0,0x5f,iVar16,iVar40,iVar14,uVar28);
          sqlite3VdbeAddOp4Int(local_1b0,0x88,uVar3,iVar14,iVar16,iVar40);
          if (param_6 != 0) goto LAB_00497ab4;
          sqlite3WhereEnd(local_128);
          if (cVar38 != '\x02') {
            iVar40 = 0;
            goto LAB_00496833;
          }
          in_R11 = (long *)0x0;
          iVar40 = 0;
          bVar42 = true;
LAB_00497b3d:
          uVar17 = *(int *)((long)param_1 + 0x44) - 1;
          *(uint *)((long)param_1 + 0x44) = uVar17;
          cVar37 = (char)in_R11;
          uVar43 = 0x497b7a;
          sqlite3VdbeAddOp3(local_1b0,0x26,uVar3,uVar13,0);
          local_138 = (undefined4)local_1b0[0x13];
          if (cVar37 != '\0') {
            if (cVar38 != '\x02') {
              if (bVar42) {
                iVar12 = (int)local_f4;
                if (0 < iVar12) {
                  iVar35 = 0;
                  do {
                    iVar33 = iVar35 + 1;
                    sqlite3VdbeAddOp3(local_1b0,0x5c,uVar3,iVar35,iVar16 + iVar35);
                    iVar35 = iVar33;
                  } while (iVar33 != iVar12);
                }
                uVar43 = 0x497c48;
                sqlite3VdbeAddOp4Int(local_1b0,0x1e,uVar29,uVar17,iVar16,iVar12);
              }
              else {
                sqlite3VdbeAddOp3(local_1b0,0x85,uVar3,iVar39,0);
                uVar43 = 0x497ddf;
                sqlite3VdbeAddOp3(local_1b0,0x21,uVar29,uVar17,iVar39);
              }
            }
            goto joined_r0x00497d97;
          }
          sqlite3VdbeAddOp3(local_1b0,0x84,uVar3,iVar14,0);
          uVar43 = 0x497e16;
          sqlite3VdbeAddOp4Int(local_1b0,0x1e,uVar29,uVar17,iVar14,0);
          iVar16 = iVar14;
          if (local_170 == '\0') goto LAB_00497d9d;
          cVar37 = '\0';
        }
LAB_0049657c:
        if (param_1[2] != 0) {
          sqlite3ExprCode_part_0(param_1,local_148,local_134);
        }
        goto LAB_00495f37;
      }
      bVar9 = 0;
      cVar37 = '\x01';
      local_128 = 0;
LAB_00497a8d:
      uVar43 = 0x497aa7;
      sqlite3VdbeAddOp3(local_1b0,0x85,uVar29,iVar39,0);
      if (iVar35 != 0) {
        uVar43 = 0x497afb;
        sqlite3VdbeChangeToNoop_isra_0(local_1b0,iVar35);
      }
      if (param_6 != 0) {
LAB_00497ab4:
        iVar40 = 0;
        iVar16 = iVar14;
        cVar36 = cVar37;
        goto joined_r0x00496576;
      }
LAB_00497b03:
      iVar40 = 0;
LAB_004967a8:
      if ((cVar37 != '\x02') && (bVar42)) {
        sqlite3WhereEnd(local_128);
      }
      if (cVar38 == '\x02') {
LAB_004972c0:
        iVar16 = iVar14;
        if (uVar29 != (uint)local_108) {
LAB_004972cd:
          iVar16 = iVar14;
          if (uVar29 != (uint)((ulong)local_108 >> 0x20)) goto LAB_004972df;
        }
LAB_004972fc:
        uVar17 = uVar13;
        if (cVar37 != '\x01') goto LAB_00497306;
      }
      else {
LAB_004967e0:
        uVar15 = (uint)local_108;
        if (-1 < (int)uVar15) {
          *(undefined1 *)((long)__s + (long)(int)(uVar15 - uVar17)) = 0;
        }
        uVar19 = (uint)((ulong)local_108 >> 0x20);
        if (-1 < local_108) {
          *(undefined1 *)((long)__s + (long)(int)(uVar19 - uVar17)) = 0;
        }
        if ((cVar37 != '\x02') || (local_ec <= -((int)~uVar19 >> 0x1f))) goto LAB_00496833;
        iVar12 = sqlite3VdbeAddOp3(local_1b0,0x11,0,0,0);
        sqlite3OpenTableAndIndices(param_1,plVar20,0x65,0,uVar17,__s,0,0);
        if (iVar12 != 0) {
          iVar35 = (int)local_1b0[0x13] + -1;
          if (iVar12 == iVar35) {
            *(int *)(local_1b0 + 0x13) = iVar12;
          }
          else {
            if (-1 < iVar12) {
              iVar35 = iVar12;
            }
            if (*(char *)(*local_1b0 + 99) == '\0') {
              puVar27 = (undefined1 *)((long)iVar35 * 0x18 + local_1b0[0x12]);
            }
            else {
              puVar27 = &dummy_68;
            }
            *(int *)(puVar27 + 8) = (int)local_1b0[0x13];
          }
        }
        iVar16 = iVar14;
        if ((uVar29 != uVar15) && (uVar29 != uVar19)) {
LAB_004972df:
          sqlite3VdbeAddOp4Int(local_1b0,0x1e,uVar29,uVar13,iVar14,iVar40);
          iVar16 = iVar14;
          goto LAB_004972fc;
        }
LAB_00497306:
        uVar17 = *(int *)((long)param_1 + 0x44) - 1;
        *(uint *)((long)param_1 + 0x44) = uVar17;
      }
      iVar12 = iVar39;
      if (local_178 != (long *)0x0) {
        iVar12 = iVar16;
      }
      uVar43 = 0x497337;
      sqlite3VdbeAddOp3(local_1b0,0x32,iVar12,uVar13,0);
      if (local_170 != '\0') {
        local_138 = 0;
        cVar36 = cVar37;
        if (local_19c != 0) goto LAB_00495f15;
        goto LAB_0049657c;
      }
      local_138 = 0;
    }
    else {
      if (local_19c == 0) {
LAB_004973b8:
        bVar42 = true;
        goto LAB_00496f0c;
      }
      local_cc = *(int *)((long)param_1 + 0x44);
      uVar13 = local_cc - 1;
      *(uint *)((long)param_1 + 0x44) = uVar13;
      if ((*(byte *)(lVar5 + 0x34) & 1) != 0) {
        bVar42 = false;
        goto LAB_0049691d;
      }
      local_f8 = 0;
      bVar42 = false;
LAB_00495e7d:
      if (local_178 == (long *)0x0) {
        iVar40 = 0;
        local_f4 = 0;
      }
      else {
        local_f4 = *(short *)((long)local_178 + 0x5e);
        iVar40 = (int)local_f4;
      }
      iVar16 = (int)param_1[7] + 1;
      iVar14 = local_19c + 1 + (int)param_1[7] + iVar40;
      *(int *)(param_1 + 7) = iVar14;
      if (param_6 == 0) {
        iVar33 = local_19c + iVar40;
        if (cVar38 == '\x02') {
          iVar33 = iVar33 + *(short *)((long)plVar20 + 0x36);
        }
        uVar3 = *(uint *)((long)param_1 + 0x34);
        *(uint *)((long)param_1 + 0x34) = uVar3 + 1;
        if (local_178 != (long *)0x0) {
          sqlite3VdbeAddOp3(local_1b0,0x49,0,iVar16,iVar40 + -1 + iVar16);
        }
        iVar35 = (int)local_1b0[0x13];
        if (iVar35 < *(int *)((long)local_1b0 + 0x9c)) {
          *(int *)(local_1b0 + 0x13) = iVar35 + 1;
          lVar22 = (long)iVar35;
          lVar32 = local_1b0[0x12];
          *(undefined4 *)(lVar32 + 0xc + lVar22 * 0x18) = 0;
          *(undefined8 *)(lVar32 + 0x10 + lVar22 * 0x18) = 0;
          *(undefined4 *)(lVar32 + lVar22 * 0x18) = 0x73;
          *(ulong *)(lVar32 + 4 + lVar22 * 0x18) = CONCAT44(iVar33,uVar3);
        }
        else {
          iVar35 = growOp3(local_1b0,0x73,uVar3,iVar33,0);
        }
        if ((local_178 != (long *)0x0) &&
           (lVar32 = sqlite3KeyInfoOfIndex(param_1,local_178), lVar32 != 0)) {
          *(short *)(lVar32 + 8) = (short)iVar33;
          if (*(char *)(*local_1b0 + 99) == '\0') {
            lVar22 = ((long)(int)local_1b0[0x13] + -1) * 0x18 + local_1b0[0x12];
            *(undefined1 *)(lVar22 + 1) = 0xf7;
            *(long *)(lVar22 + 0x10) = lVar32;
          }
          else {
            freeP4(*local_1b0,0xfffffff7);
          }
        }
        if (local_19c == 0) {
LAB_004966a9:
          cVar37 = '\x04';
          if ((bVar8 == 0 && *(char *)((long)param_1 + 0x1e) == '\0') && (lVar21 == 0)) {
            cVar37 = (-(local_12c == 0 && local_bc == 0) & 8U) + 4;
          }
          in_R11 = (long *)(ulong)local_114;
          local_128 = sqlite3WhereBegin(param_1,param_2,param_4,0,0,cVar37,in_R11);
          if (local_128 == 0) goto LAB_00495bc8;
          local_108 = *(long *)(local_128 + 0x28);
          cVar37 = *(char *)(local_128 + 0x42);
          uVar15 = *(uint *)(plVar20 + 6) & 0x80;
          bVar9 = *(byte *)(local_128 + 0x44) & 1;
          if (cVar37 == '\x01') {
            if (uVar15 == 0) goto LAB_00497a8d;
            iVar40 = (int)local_f4;
            if (0 < iVar40) goto LAB_00496503;
            cVar37 = '\x01';
LAB_00496794:
            iVar40 = (int)local_f4;
            if (iVar35 != 0) {
              sqlite3VdbeChangeToNoop_isra_0(local_1b0,iVar35);
            }
            goto LAB_0049679d;
          }
          plVar23 = (long *)param_1[0x14];
          if ((long *)param_1[0x14] == (long *)0x0) {
            plVar23 = param_1;
          }
          *(undefined1 *)(plVar23 + 4) = 1;
          if (cVar37 == '\x02') {
            if ((-1 < local_108) && (uVar19 = (uint)((ulong)local_108 >> 0x20), uVar29 != uVar19)) {
              cVar37 = (*(char *)((long)__s + (long)(int)(uVar19 - uVar17)) == '\0') * '\x02';
              goto LAB_00496771;
            }
            if (uVar15 == 0) goto LAB_00497a8d;
            iVar40 = (int)local_f4;
            if (0 < iVar40) goto LAB_00496503;
            iVar14 = iVar16;
            if (iVar35 != 0) {
              sqlite3VdbeChangeToNoop_isra_0(local_1b0,iVar35);
              if (cVar38 == '\x02') goto LAB_004983a7;
LAB_004982e6:
              cVar37 = '\x02';
              goto LAB_004967e0;
            }
            if (cVar38 != '\x02') goto LAB_004982e6;
LAB_004983a7:
            cVar37 = '\x02';
            if (uVar29 == (uint)local_108) {
              cVar37 = '\x02';
              goto LAB_00497306;
            }
            goto LAB_004972cd;
          }
LAB_00496771:
          if (uVar15 == 0) {
            sqlite3VdbeAddOp3(local_1b0,0x85,uVar29,iVar39,0);
            if (cVar37 != '\0') {
              if (iVar35 != 0) {
                sqlite3VdbeChangeToNoop_isra_0(local_1b0,iVar35);
              }
              goto LAB_00497b03;
            }
            iVar35 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = iVar35;
            *local_d8 = iVar35;
            sqlite3VdbeAddOp3(local_1b0,0x7e,uVar3,iVar12,iVar39);
            uVar43 = sqlite3WhereEnd(local_128);
          }
          else {
            iVar40 = (int)local_f4;
            if (0 < iVar40) goto LAB_00496503;
            if (cVar37 != '\0') goto LAB_00496794;
            uVar43 = sqlite3IndexAffinityStr(lVar5,local_178);
            sqlite3VdbeAddOp4(local_1b0,0x5f,iVar16,iVar40,iVar14,uVar43,iVar40,uVar43);
            sqlite3VdbeAddOp4Int(local_1b0,0x88,uVar3,iVar14,iVar16,iVar40);
            uVar43 = sqlite3WhereEnd(local_128);
          }
          if (cVar38 != '\x02') {
            iVar40 = 0;
            cVar37 = '\0';
            goto LAB_00496833;
          }
          iVar40 = 0;
LAB_00496876:
          bVar42 = local_178 != (long *)0x0;
          in_R11 = (long *)(CONCAT71((int7)((ulong)uVar43 >> 8),local_19c != 0) & 0xffffffff);
          if ((!bVar42) && (local_19c == 0)) {
            sqlite3VdbeAddOp3(local_1b0,0x26,uVar3,uVar13,0);
            uVar17 = *(int *)((long)param_1 + 0x44) - 1;
            *(uint *)((long)param_1 + 0x44) = uVar17;
            local_138 = sqlite3VdbeAddOp3(local_1b0,0x85,uVar3,iVar39,0);
            cVar37 = '\0';
            uVar43 = 0x496905;
            sqlite3VdbeAddOp3(local_1b0,0x21,uVar29,uVar17,iVar39);
            iVar16 = iVar14;
            goto joined_r0x00496576;
          }
          goto LAB_00497b3d;
        }
        updateFromSelect_isra_0(param_1,uVar3,local_178,param_3,param_2,param_4);
        lVar32 = param_1[0x14];
        iVar14 = iVar16;
        if (cVar38 != '\x02') {
          if (lVar32 == 0) {
            *(undefined1 *)(param_1 + 4) = 1;
          }
          else {
            *(undefined1 *)(lVar32 + 0x20) = 1;
          }
          cVar37 = '\0';
          bVar9 = 1;
          local_128 = 0;
LAB_00496833:
          uVar43 = sqlite3OpenTableAndIndices(param_1,plVar20,0x65,0,uVar17,__s,0,0);
          if (cVar37 != '\0') goto LAB_004972c0;
          goto LAB_00496876;
        }
        if (lVar32 == 0) {
          *(undefined1 *)(param_1 + 4) = 1;
        }
        else {
          *(undefined1 *)(lVar32 + 0x20) = 1;
        }
        uVar17 = *(int *)((long)param_1 + 0x44) - 1;
        *(uint *)((long)param_1 + 0x44) = uVar17;
        uVar43 = 0x497d6b;
        sqlite3VdbeAddOp3(local_1b0,0x26,uVar3,uVar13,0);
        local_138 = (undefined4)local_1b0[0x13];
        local_128 = 0;
        bVar9 = 1;
        uVar29 = uVar3;
joined_r0x00497d97:
        iVar16 = iVar14;
        if (local_170 == '\0') {
LAB_00497d9d:
          cVar37 = '\0';
          goto LAB_00495f52;
        }
        cVar36 = '\0';
      }
      else {
        if (local_19c == 0) {
          uVar3 = 0;
          iVar35 = 0;
          goto LAB_004964b4;
        }
        if (param_1[0x14] == 0) {
          *(undefined1 *)(param_1 + 4) = 1;
        }
        else {
          *(undefined1 *)(param_1[0x14] + 0x20) = 1;
        }
        local_138 = 0;
        cVar37 = '\0';
        bVar9 = 1;
        uVar3 = 0;
        local_128 = 0;
        uVar17 = uVar13;
        cVar36 = '\0';
        if (local_170 == '\0') goto LAB_00495f52;
      }
LAB_00495f15:
      sqlite3VdbeAddOp3(local_1b0,0x5c,uVar3,local_118,local_134);
      cVar37 = cVar36;
LAB_00495f37:
      uVar43 = 0x495f52;
      sqlite3VdbeAddOp3(local_1b0,0xf,local_134,0,0);
    }
LAB_00495f52:
    if ((local_d9 != '\0' || bVar41) || (local_dc != 0)) {
      uVar13 = 0;
      if ((local_12c != 0) &&
         (((*(byte *)(*param_1 + 0x31) & 0x40) != 0 && (*(char *)((long)plVar20 + 0x3f) == '\0'))))
      {
        uVar43 = 0x4971d9;
        uVar13 = sqlite3FkOldmask_part_0(param_1,plVar20);
      }
      in_R11 = (long *)(ulong)param_5;
      uVar15 = sqlite3TriggerColmask(param_1,lVar21,param_3,0,3,plVar20,in_R11);
      if (0 < *(short *)((long)plVar20 + 0x36)) {
        uVar34 = 0;
        do {
          in_R11 = (long *)(uVar34 & 0xffffffff);
          sVar11 = (short)uVar34;
          if ((*(byte *)(plVar20 + 6) & 0x20) != 0) {
            sVar11 = sqlite3TableColumnToStorage_part_0(plVar20,uVar34 & 0xffffffff,uVar43);
          }
          if (((uVar15 | uVar13) == 0xffffffff) ||
             (((uVar34 < 0x20 && (((uVar15 | uVar13) & 1 << ((byte)in_R11 & 0x1f)) != 0)) ||
              ((*(byte *)(uVar34 * 0x10 + plVar20[1] + 0xe) & 1) != 0)))) {
            sqlite3ExprCodeGetColumnOfTable
                      (local_1b0,plVar20,uVar29,(ulong)in_R11 & 0xffffffff,sVar11 + local_e0);
            uVar43 = extraout_RDX;
          }
          else {
            sqlite3VdbeAddOp3(local_1b0,0x49,0,sVar11 + local_e0,0);
            uVar43 = extraout_RDX_00;
          }
          uVar34 = uVar34 + 1;
        } while ((int)uVar34 < (int)*(short *)((long)plVar20 + 0x36));
      }
      if ((local_170 == '\0') && (local_178 == (long *)0x0)) {
        sqlite3VdbeAddOp3(local_1b0,0x4e,iVar39,local_134,0);
      }
    }
    uVar13 = sqlite3TriggerColmask(param_1,lVar21,param_3,1,1,plVar20,param_5);
    iVar12 = (int)*(short *)((long)plVar20 + 0x36);
    if (0 < iVar12) {
      uVar34 = 0;
      iVar35 = local_f0;
      do {
        if ((int)*(short *)((long)plVar20 + 0x34) == (uint)uVar34) {
LAB_0049618e:
          sqlite3VdbeAddOp3(local_1b0,0x49,0,iVar35,0);
          iVar12 = (int)*(short *)((long)plVar20 + 0x36);
          iVar35 = iVar35 + 1;
        }
        else {
          uVar10 = *(ushort *)(uVar34 * 0x10 + plVar20[1] + 0xe);
          if ((uVar10 & 0x60) == 0) {
            iVar14 = *(int *)((long)__s_00 + uVar34 * 4);
            iVar33 = iVar35 + 1;
            if (iVar14 < 0) {
              if ((((local_c0 & 1) != 0) && (uVar34 < 0x20)) &&
                 ((uVar13 >> ((uint)uVar34 & 0x1f) & 1) == 0)) goto LAB_0049618e;
              bVar9 = 0;
              sqlite3ExprCodeGetColumnOfTable(local_1b0,plVar20,uVar29,uVar34 & 0xffffffff);
              iVar12 = (int)*(short *)((long)plVar20 + 0x36);
              iVar35 = iVar33;
            }
            else if (local_19c == 0) {
              if (param_1[2] == 0) {
                iVar35 = iVar33;
              }
              else {
                sqlite3ExprCode_part_0(param_1,*(undefined8 *)(param_3 + (long)iVar14 * 6 + 2));
                iVar12 = (int)*(short *)((long)plVar20 + 0x36);
                iVar35 = iVar33;
              }
            }
            else {
              if (cVar38 != '\x02') {
                iVar12 = (int)local_f4;
              }
              sqlite3VdbeAddOp3(local_1b0,0x5c,uVar3,iVar14 + iVar12,iVar35);
              iVar12 = (int)*(short *)((long)plVar20 + 0x36);
              iVar35 = iVar33;
            }
          }
          else {
            iVar35 = iVar35 + (uint)((uVar10 & 0x20) == 0);
          }
        }
        uVar34 = uVar34 + 1;
      } while ((int)uVar34 < iVar12);
    }
    if ((*(byte *)(plVar20 + 6) & 0x60) != 0) {
      sqlite3ComputeGeneratedColumns(param_1,local_f0,plVar20);
    }
    if ((local_c0 & 1) == 0) {
      if (cVar38 != '\x02') goto LAB_00496bed;
    }
    else {
      sqlite3TableAffinity(local_1b0,plVar20,local_f0);
      sqlite3CodeRowTrigger(param_1,lVar21,0x80,param_3,1,plVar20,iVar39,param_5,uVar17);
      if (cVar38 != '\x02') {
        if (local_178 == (long *)0x0) {
          sqlite3VdbeAddOp3(local_1b0,0x21,uVar29,uVar17,iVar39);
        }
        else {
          sqlite3VdbeAddOp4Int(local_1b0,0x1e,uVar29,uVar17,iVar16,iVar40);
        }
        if (0 < *(short *)((long)plVar20 + 0x36)) {
          uVar34 = 0;
          do {
            if ((((*(ushort *)(uVar34 * 0x10 + plVar20[1] + 0xe) & 0x60) == 0) &&
                (*(int *)((long)__s_00 + uVar34 * 4) < 0)) &&
               ((int)*(short *)((long)plVar20 + 0x34) != (int)uVar34)) {
              sqlite3ExprCodeGetColumnOfTable(local_1b0,plVar20,uVar29,uVar34 & 0xffffffff);
            }
            uVar34 = uVar34 + 1;
          } while ((int)uVar34 < (int)*(short *)((long)plVar20 + 0x36));
        }
        if ((*(byte *)(plVar20 + 6) & 0x60) != 0) {
          sqlite3ComputeGeneratedColumns(param_1,local_f0,plVar20);
        }
LAB_00496bed:
        local_150 = (undefined1)param_5;
        sqlite3GenerateConstraintChecks
                  (param_1,plVar20,piVar1,uVar29,local_114,local_134,iVar39,bVar8,local_150,uVar17,
                   &local_bc,__s_00,0);
        if ((local_bc != 0) || (bVar8 != 0)) {
          if (local_178 == (long *)0x0) {
            sqlite3VdbeAddOp3(local_1b0,0x21,uVar29,uVar17,iVar39);
          }
          else {
            sqlite3VdbeAddOp4Int(local_1b0,0x1e,uVar29,uVar17,iVar16,iVar40);
          }
        }
        if (local_12c != 0) {
          sqlite3FkCheck(param_1,plVar20,iVar39,0,__s_00,bVar8);
        }
        sqlite3GenerateRowIndexDelete_isra_0
                  (param_1,plVar20[2],(int)plVar20[6],uVar29,local_114,piVar1,0xffffffffffffffff);
        if (bVar9 != 0) {
          sqlite3VdbeAddOp3(local_1b0,0x8d,uVar29,0,0);
        }
        if ((local_12c == 2) || (bVar8 != 0)) {
          sqlite3VdbeAddOp3(local_1b0,0x80,uVar29,0,0);
        }
        if (local_12c == 0) {
          if (cVar37 == '\x02') {
            uVar43 = 6;
          }
          else {
            uVar43 = 4;
          }
          sqlite3CompleteInsertion(param_1,plVar20,uVar29,local_114,local_134,piVar1,uVar43,0,0);
        }
        else {
          plVar23 = plVar20;
          sqlite3FkCheck(param_1,plVar20,0,local_134,__s_00,bVar8);
          if (cVar37 == '\x02') {
            uVar43 = 6;
          }
          else {
            uVar43 = 4;
            plVar23 = in_R11;
          }
          sqlite3CompleteInsertion
                    (param_1,plVar20,uVar29,local_114,local_134,piVar1,uVar43,0,0,plVar23);
          if ((*(byte *)(*param_1 + 0x31) & 0x40) != 0) {
            lVar32 = findElementWithHash(plVar20[0xc] + 0x50,*plVar20,0);
            for (lVar32 = *(long *)(lVar32 + 0x10); lVar32 != 0; lVar32 = *(long *)(lVar32 + 0x18))
            {
              iVar12 = fkParentIsModified(plVar20,lVar32,__s_00,bVar8);
              if ((iVar12 != 0) &&
                 (lVar22 = fkActionTrigger(param_1,plVar20,lVar32,param_3), lVar22 != 0)) {
                sqlite3CodeRowTriggerDirect(param_1,lVar22,plVar20,iVar39,2,0);
              }
            }
          }
        }
      }
    }
    if (local_f8 != 0) {
      sqlite3VdbeAddOp3(local_1b0,0x54,local_f8,1,0);
    }
    sqlite3CodeRowTrigger(param_1,lVar21,0x80,param_3,2,plVar20,iVar39,param_5,uVar17);
    if (cVar37 != '\x01') {
      lVar21 = local_1b0[3];
      iVar39 = *(int *)(lVar21 + 0x44) + *(int *)(lVar21 + 0x48);
      if (cVar37 == '\x02') {
        if (iVar39 < 0) {
          resizeResolveLabel(lVar21,local_1b0);
        }
        else {
          *(int *)(*(long *)(lVar21 + 0x50) + (long)(int)~uVar17 * 4) = (int)local_1b0[0x13];
        }
        sqlite3WhereEnd(local_128);
      }
      else {
        if (iVar39 < 0) {
          resizeResolveLabel(lVar21,local_1b0);
        }
        else {
          *(int *)(*(long *)(lVar21 + 0x50) + (long)(int)~uVar17 * 4) = (int)local_1b0[0x13];
        }
        sqlite3VdbeAddOp3(local_1b0,5,uVar3,local_138,0);
      }
    }
    lVar21 = local_1b0[3];
    if (*(int *)(lVar21 + 0x44) + *(int *)(lVar21 + 0x48) < 0) {
      resizeResolveLabel(lVar21,local_1b0);
    }
    else {
      *(int *)(*(long *)(lVar21 + 0x50) + (long)-local_cc * 4) = (int)local_1b0[0x13];
    }
    if (((*(char *)((long)param_1 + 0x1e) == '\0') && (param_6 == 0 && param_1[0x15] == 0)) &&
       (param_1[0x13] != 0)) {
      autoIncrementEnd(param_1);
    }
    if (local_f8 == 0) goto LAB_00495bc8;
    sqlite3VdbeAddOp3(local_1b0,0x51,local_f8,1,0);
    lVar21 = *local_1b0;
    if (((*(ushort *)(local_1b0 + 0x19) != 0) && (local_1b0[0x14] != 0)) &&
       (releaseMemArray_part_0(local_1b0[0x14],(uint)*(ushort *)(local_1b0 + 0x19) * 2),
       local_1b0[0x14] != 0)) {
      sqlite3DbFreeNN(lVar21);
    }
    *(undefined2 *)(local_1b0 + 0x19) = 1;
    lVar32 = sqlite3DbMallocRawNN(lVar21,0x70);
    local_1b0[0x14] = lVar32;
    if (lVar32 != 0) {
      *(long *)(lVar32 + 0x28) = lVar21;
      *(undefined2 *)(lVar32 + 8) = 1;
      *(undefined4 *)(lVar32 + 0x20) = 0;
      *(long *)(lVar32 + 0x60) = lVar21;
      *(undefined2 *)(lVar32 + 0x40) = 1;
      *(undefined4 *)(lVar32 + 0x58) = 0;
    }
    if (*(char *)(*local_1b0 + 99) != '\0') goto LAB_00495bc8;
    sqlite3VdbeMemSetStr(lVar32,"rows updated",0xffffffffffffffff,1,0);
  }
joined_r0x004974aa:
  if (local_b8._8_8_ != 0) {
    *(undefined8 *)(local_b8._8_8_ + 0x150) = local_b8._0_8_;
    local_b8._8_8_ = 0;
  }
  sqlite3DbFreeNN(lVar5,__s_00);
LAB_00495370:
  sqlite3SrcListDelete(lVar5,param_2);
  if (param_3 != (int *)0x0) {
    exprListDeleteNN(lVar5,param_3);
  }
  if (param_4 != 0) {
    sqlite3ExprDeleteNN(lVar5,param_4);
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

