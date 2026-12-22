
ulong sqlite3Select(long *param_1,long param_2,byte *param_3)

{
  short *psVar1;
  int *piVar2;
  uint *puVar3;
  byte bVar4;
  ushort uVar5;
  int iVar6;
  int iVar7;
  undefined4 uVar8;
  long *plVar9;
  long *plVar10;
  undefined8 *puVar11;
  code cVar12;
  char cVar13;
  int iVar14;
  uint uVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  int iVar22;
  undefined4 uVar23;
  int iVar24;
  int iVar25;
  int iVar26;
  int iVar27;
  int iVar28;
  ulong uVar29;
  long *plVar30;
  long *plVar31;
  undefined8 uVar32;
  int *piVar33;
  long lVar34;
  int *piVar35;
  long lVar36;
  undefined8 *puVar37;
  uint *puVar38;
  uint *puVar39;
  code *pcVar40;
  long *plVar41;
  undefined8 *puVar42;
  undefined8 uVar43;
  int iVar44;
  char *pcVar45;
  int iVar46;
  undefined4 *puVar47;
  long lVar48;
  long lVar49;
  undefined1 uVar50;
  uint uVar51;
  undefined1 *puVar52;
  int iVar53;
  char *pcVar54;
  long lVar55;
  long lVar56;
  code *pcVar57;
  code *pcVar58;
  code *pcVar59;
  int iVar60;
  long in_FS_OFFSET;
  bool bVar61;
  byte bVar62;
  undefined1 auVar63 [16];
  char local_1f0;
  code *local_1e8;
  uint *local_1d8;
  uint *local_1c8;
  undefined8 *local_1c0;
  long local_1b8;
  uint *local_1b0;
  uint local_1a8;
  int local_198;
  undefined8 local_190;
  int local_188;
  int local_180;
  int local_178;
  long local_168;
  int local_140;
  uint local_13c;
  int local_110;
  byte local_f4;
  char local_f3;
  int local_f0;
  undefined4 local_ec;
  uint *local_e8;
  undefined1 local_e0 [16];
  undefined1 local_d0 [16];
  undefined8 local_c0;
  long *local_b8;
  code *local_b0;
  undefined8 uStack_a8;
  code *local_a0;
  ulong local_98;
  long *local_90;
  undefined8 local_88;
  undefined8 local_80;
  code *pcStack_78;
  int local_70;
  int iStack_6c;
  int iStack_68;
  undefined4 uStack_64;
  undefined8 uStack_60;
  int iStack_58;
  int iStack_54;
  int iStack_50;
  int iStack_4c;
  undefined8 local_48;
  long local_40;
  
  bVar62 = 0;
  plVar31 = (long *)param_1[2];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  plVar9 = (long *)*param_1;
  if (plVar31 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)((long)plVar9 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar31 = (long *)sqlite3VdbeCreate(param_1);
  }
  if ((((param_2 == 0) || (*(char *)((long)plVar9 + 99) != '\0')) || ((int)param_1[6] != 0)) ||
     (iVar14 = sqlite3AuthCheck(param_1,0x15,0,0,0), iVar14 != 0)) {
    uVar29 = 1;
    goto LAB_0046f844;
  }
  if (*param_3 < 7) {
    lVar48 = *(long *)(param_2 + 0x48);
    if (lVar48 != 0) {
      if (*param_1 == 0) {
        plVar30 = (long *)sqlite3Malloc(0x18);
      }
      else {
        plVar30 = (long *)sqlite3DbMallocRawNN(*param_1,0x18);
      }
      if (plVar30 == (long *)0x0) {
        exprListDeleteNN(*param_1,lVar48);
      }
      else {
        *plVar30 = param_1[0x30];
        param_1[0x30] = (long)plVar30;
        plVar30[1] = lVar48;
        plVar30[2] = (long)sqlite3ExprListDelete;
      }
      *(undefined8 *)(param_2 + 0x48) = 0;
    }
    *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) & 0xfffffffe | 0x400000;
  }
  sqlite3SelectPrep(param_1,param_2,0);
  bVar4 = *(byte *)((long)plVar9 + 99);
  uVar15 = (uint)bVar4 + (int)param_1[6];
  uStack_60 = (long **)CONCAT44(uStack_60._4_4_,(uint)uStack_60);
  if ((int)param_1[6] == 0) {
    if (bVar4 != 0) {
      uVar15 = (uint)bVar4;
      uStack_60 = (long **)CONCAT44(uStack_60._4_4_,(uint)uStack_60);
      goto LAB_0046f9e0;
    }
    uVar15 = *(uint *)(param_2 + 4);
    if ((uVar15 & 0x800000) != 0) {
      piVar33 = *(int **)(param_2 + 0x28);
      iVar14 = *piVar33;
      if (1 < iVar14) {
        plVar30 = *(long **)(piVar33 + 10);
        piVar35 = piVar33 + 0x24;
        do {
          if (plVar30 == *(long **)(piVar35 + 2)) {
            lVar48 = *(long *)(piVar33 + 8);
            iVar16 = sqlite3_stricmp(lVar48,*(undefined8 *)piVar35);
            if (iVar16 == 0) {
              if (lVar48 == 0) {
                lVar48 = *plVar30;
              }
              sqlite3ErrorMsg(param_1,"target object/alias may not appear in FROM clause: %s",lVar48
                             );
              uVar15 = (uint)*(byte *)((long)plVar9 + 99) + (int)param_1[6];
              uStack_60 = (long **)CONCAT44(uStack_60._4_4_,(uint)uStack_60);
              goto LAB_0046f9e0;
            }
          }
          piVar35 = piVar35 + 0x1c;
        } while (piVar33 + (ulong)(iVar14 - 2) * 0x1c + 0x40 != piVar35);
      }
      *(uint *)(param_2 + 4) = uVar15 & 0xff7fffff;
    }
    if (*param_3 == 9) {
      sqlite3GenerateColumnNames(param_1,param_2);
    }
    iVar14 = sqlite3WindowRewrite(param_1,param_2);
    if (iVar14 != 0) {
LAB_0046fa92:
      uVar15 = (uint)*(byte *)((long)plVar9 + 99) + (int)param_1[6];
      goto LAB_0046f9e0;
    }
    local_e8 = (uint *)0x0;
    pcVar57 = *(code **)(param_2 + 0x28);
    local_c0 = 0;
    local_e0 = (undefined1  [16])0x0;
    local_d0 = (undefined1  [16])0x0;
    if (*(long *)(param_2 + 0x50) == 0) {
      local_1a8 = *(uint *)(param_2 + 4) & 8;
      local_1c8 = *(uint **)(param_2 + 0x48);
      iVar14 = 0;
      while( true ) {
        if (*(int *)pcVar57 <= iVar14) break;
        lVar48 = *(long *)(pcVar57 + ((long)iVar14 * 0x1c + 0xc) * 4);
        puVar37 = *(undefined8 **)(pcVar57 + ((long)iVar14 * 0x1c + 10) * 4);
        if (((((byte)pcVar57[((long)iVar14 * 0x1c + 0x11) * 4] & 8) != 0) &&
            (iVar16 = sqlite3ExprImpliesNonNullRow
                                (*(undefined8 *)(param_2 + 0x30),
                                 *(undefined4 *)(pcVar57 + ((long)iVar14 * 0x1c + 0x12) * 4)),
            iVar16 != 0)) && ((*(byte *)((long)plVar9 + 0x5d) & 0x20) == 0)) {
          pcVar57[((long)iVar14 * 0x1c + 0x11) * 4] =
               (code)((byte)pcVar57[((long)iVar14 * 0x1c + 0x11) * 4] & 0xd7);
          unsetJoinExpr(*(undefined8 *)(param_2 + 0x30),
                        *(undefined4 *)(pcVar57 + ((long)iVar14 * 0x1c + 0x12) * 4));
        }
        if (lVar48 != 0) {
          if ((int)*(short *)((long)puVar37 + 0x36) != **(int **)(lVar48 + 0x20)) {
            sqlite3ErrorMsg(param_1,"expected %d columns for \'%s\' but got %d",
                            (int)*(short *)((long)puVar37 + 0x36),*puVar37,**(int **)(lVar48 + 0x20)
                           );
            uVar15 = (uint)*(byte *)((long)plVar9 + 99) + (int)param_1[6];
            uStack_60 = (long **)CONCAT44(uStack_60._4_4_,(uint)uStack_60);
            goto LAB_0046f9e0;
          }
          if ((*(uint *)(lVar48 + 4) & 8) != 0) goto LAB_0046fc60;
          if (*(long *)(lVar48 + 0x48) != 0) {
            if ((((*(long *)(param_2 + 0x48) == 0) && (*(int *)pcVar57 < 2)) ||
                ((*(long *)(lVar48 + 0x60) != 0 ||
                 (((*(uint *)(lVar48 + 4) & 0x8000000) != 0 || ((*(byte *)(param_2 + 7) & 8) != 0)))
                 ))) || ((*(byte *)((long)plVar9 + 0x5e) & 4) != 0)) {
              if (((iVar14 == 0) && ((*(byte *)(param_2 + 6) & 4) != 0)) &&
                 ((*(int *)pcVar57 == 1 || (((byte)pcVar57[0xb4] & 10) != 0)))) {
                iVar14 = 1;
                goto LAB_0046fbdb;
              }
            }
            else {
              exprListDeleteNN(plVar9);
              *(undefined8 *)(lVar48 + 0x48) = 0;
            }
          }
          iVar16 = flattenSubquery(param_1,param_2,iVar14);
          if (iVar16 == 0) {
LAB_0046fbb5:
            if (*(byte *)((long)plVar9 + 99) == 0) {
              pcVar57 = *(code **)(param_2 + 0x28);
              iVar14 = iVar14 + 1;
              if (8 < *param_3) {
                local_1c8 = *(uint **)(param_2 + 0x48);
              }
              goto LAB_0046fbdb;
            }
            *(uint *)(param_1 + 6) = (int)param_1[6] + (uint)*(byte *)((long)plVar9 + 99);
          }
          else {
            if ((int)param_1[6] == 0) {
              iVar14 = -1;
              goto LAB_0046fbb5;
            }
            *(uint *)(param_1 + 6) = (int)param_1[6] + (uint)*(byte *)((long)plVar9 + 99);
          }
          uVar29 = 1;
          goto LAB_0046f9e8;
        }
LAB_0046fc60:
        iVar14 = iVar14 + 1;
LAB_0046fbdb:
        if (*(long *)(param_2 + 0x50) != 0) goto LAB_004702f6;
      }
      pcVar45 = *(char **)(param_2 + 0x30);
      plVar30 = param_1;
      uStack_60 = (long **)CONCAT44(uStack_60._4_4_,(uint)uStack_60);
      if (((pcVar45 != (char *)0x0) &&
          (uStack_60 = (long **)CONCAT44(uStack_60._4_4_,(uint)uStack_60), *pcVar45 == ',')) &&
         (uStack_60 = (long **)CONCAT44(uStack_60._4_4_,(uint)uStack_60),
         (*(byte *)((long)plVar9 + 0x5d) & 0x80) == 0)) {
        local_b0 = (code *)(*param_1 + 99);
        local_b8 = param_1;
        while( true ) {
          uStack_a8 = (code *)0x0;
          local_98 = 0;
          local_a0 = (code *)((ulong)local_a0 & 0xffffffff00000000);
          findConstInWhere(&local_b8,pcVar45);
          if ((int)uStack_a8 != 0) {
            local_70 = 0;
            iStack_6c = 0;
            iStack_68 = 0;
            uStack_64 = 0;
            local_80 = propagateConstantExprRewrite;
            pcStack_78 = sqlite3SelectWalkNoop;
            local_88 = param_1;
            uStack_60 = &local_b8;
            if (*(long *)(param_2 + 0x30) != 0) {
              walkExpr(&local_88);
            }
            if (local_98 != 0) {
              sqlite3DbFreeNN(*local_b8);
            }
          }
          plVar30 = plVar9;
          if (uStack_a8._4_4_ == 0) break;
          pcVar45 = *(char **)(param_2 + 0x30);
        }
      }
      pcVar40 = pcVar57 + 8;
      if (0 < *(int *)pcVar57) {
        iVar14 = 0;
        pcVar59 = pcVar40;
        while( true ) {
          if ((*(long *)(pcVar59 + 0x58) == 0) && (*(long *)(pcVar59 + 0x10) != 0)) {
            sqlite3AuthCheck(param_1,0x14,*(long *)(pcVar59 + 0x10),"",*(undefined8 *)(pcVar59 + 8))
            ;
          }
          lVar48 = *(long *)(pcVar59 + 0x28);
          if (lVar48 != 0) break;
LAB_0046fefb:
          iVar14 = iVar14 + 1;
          pcVar59 = pcVar59 + 0x70;
          if (*(int *)pcVar57 <= iVar14) goto LAB_004703f5;
        }
        local_88 = (long *)((ulong)local_88 & 0xffffffff00000000);
        plVar30 = &local_88;
        heightOfSelect(param_2,&local_88);
        *(int *)((long)param_1 + 0x114) = *(int *)((long)param_1 + 0x114) + (int)local_88;
        if (((*(byte *)((long)plVar9 + 0x5d) & 0x10) == 0) &&
           ((-1 < (char)pcVar57[(long)iVar14 * 0x70 + 0x45] ||
            ((*(char *)((long)*(int **)(pcVar59 + 0x68) + 0x12) != '\0' &&
             (**(int **)(pcVar59 + 0x68) < 2)))))) {
          pushDownWhereTerms_isra_0
                    (param_1,lVar48,*(undefined8 *)(param_2 + 0x30),*(int *)(pcVar59 + 0x40),
                     (byte)pcVar59[0x3c] >> 5 & 1);
        }
        lVar34 = param_1[0x2a];
        lVar36 = *(long *)(pcVar59 + 0x10);
        param_1[0x2a] = lVar36;
        if ((iVar14 == 0) && ((*(int *)pcVar57 == 1 || (((byte)pcVar57[0xb4] & 10) != 0)))) {
          if (((char)pcVar57[0x45] < '\0') && (*(char *)(*(long *)(pcVar57 + 0x70) + 0x12) == '\0'))
          goto LAB_0046ffde;
          iVar26 = (int)plVar31[0x13];
          iVar16 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = iVar16;
          *(int *)(pcVar57 + 0x3c) = iVar16;
          sqlite3VdbeAddOp3(plVar31,0xd,iVar16,0);
          *(int *)(pcVar57 + 0x38) = iVar26 + 1;
          local_88 = (long *)CONCAT44(*(int *)(pcVar57 + 0x3c),(int)local_88);
          local_88 = (long *)CONCAT71(local_88._1_7_,0xd);
          local_70 = 0;
          iStack_6c = 0;
          sqlite3VdbeExplain(param_1,1,"CO-ROUTINE %!S",pcVar59);
          local_80 = (code *)0x0;
          pcStack_78 = (code *)((ulong)pcStack_78 & 0xffffffff00000000);
          sqlite3Select(param_1,lVar48,plVar30);
          iVar16 = *(int *)(pcVar57 + 0x3c);
          *(undefined2 *)(*(long *)(pcVar57 + 0x28) + 0x3a) = *(undefined2 *)(lVar48 + 2);
          pcVar57[0x45] = (code)((byte)pcVar57[0x45] | 0x10);
          *(int *)(pcVar57 + 0x40) = local_80._4_4_;
          sqlite3VdbeEndCoroutine(plVar31,iVar16);
          if (iVar26 < 0) {
            iVar26 = (int)plVar31[0x13] + -1;
          }
          puVar52 = &dummy_68;
          if (*(char *)(*plVar31 + 99) == '\0') {
            puVar52 = (undefined1 *)(plVar31[0x12] + (long)iVar26 * 0x18);
          }
          *(int *)(puVar52 + 8) = (int)plVar31[0x13];
          *(undefined1 *)((long)param_1 + 0x1f) = 0;
          *(int *)(param_1 + 5) = 0;
        }
        else {
          if ((char)pcVar57[(long)iVar14 * 0x70 + 0x45] < '\0') {
LAB_0046ffde:
            lVar49 = *(long *)(pcVar59 + 0x68);
            if (0 < *(int *)(lVar49 + 4)) {
              sqlite3VdbeAddOp3(plVar31,0xc,*(undefined4 *)(lVar49 + 8),*(int *)(lVar49 + 4),0);
              if (*(int *)(pcVar59 + 0x40) != *(int *)(lVar49 + 0xc)) {
                sqlite3VdbeAddOp3(plVar31,0x70,*(int *)(pcVar59 + 0x40),*(int *)(lVar49 + 0xc),0);
              }
              *(undefined2 *)(lVar48 + 2) = *(undefined2 *)(lVar49 + 0x10);
              goto LAB_0046feb3;
            }
          }
          lVar49 = *(long *)(pcVar59 + 0x28);
          if (((*(byte *)(lVar49 + 7) & 1) == 0) && (pcVar40 < pcVar59)) {
            pcVar58 = pcVar40;
            do {
              lVar55 = *(long *)(pcVar58 + 0x28);
              if ((((lVar55 != 0) && (((byte)pcVar58[0x3d] & 0x10) == 0)) &&
                  (*(long *)(pcVar58 + 0x10) != 0)) &&
                 (lVar56 = *(long *)(*(long *)(pcVar58 + 0x20) + 0x60),
                 lVar56 == *(long *)(*(long *)(pcVar59 + 0x20) + 0x60))) {
                iVar16 = sqlite3_stricmp(*(long *)(pcVar58 + 0x10),lVar36);
                if (((iVar16 == 0) &&
                    ((lVar56 != 0 || (*(int *)(lVar49 + 0x10) == *(int *)(lVar55 + 0x10))))) &&
                   ((*(byte *)(lVar55 + 7) & 1) == 0)) {
                  if (*(int *)(pcVar58 + 0x30) != 0) {
                    sqlite3VdbeAddOp3(plVar31,0xc,*(int *)(pcVar58 + 0x34),*(int *)(pcVar58 + 0x30),
                                      0);
                  }
                  sqlite3VdbeAddOp3(plVar31,0x70,*(int *)(pcVar59 + 0x40),*(int *)(pcVar58 + 0x40),0
                                   );
                  *(undefined2 *)(lVar48 + 2) = *(undefined2 *)(*(long *)(pcVar58 + 0x28) + 2);
                  goto LAB_0046feb3;
                }
              }
              pcVar58 = pcVar58 + 0x70;
            } while (pcVar58 < pcVar59);
          }
          iVar16 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = iVar16;
          *(int *)(pcVar59 + 0x34) = iVar16;
          iVar26 = (int)plVar31[0x13];
          if (iVar26 < *(int *)((long)plVar31 + 0x9c)) {
            lVar49 = (long)iVar26;
            iVar25 = iVar26 + 1;
            lVar36 = plVar31[0x12];
            *(int *)(plVar31 + 0x13) = iVar25;
            *(int *)(lVar36 + 8 + lVar49 * 0x18) = iVar16;
            *(undefined4 *)(lVar36 + 0xc + lVar49 * 0x18) = 0;
            *(undefined8 *)(lVar36 + 0x10 + lVar49 * 0x18) = 0;
            *(undefined8 *)(lVar36 + lVar49 * 0x18) = 0x46;
          }
          else {
            iVar26 = growOp3(plVar31,0x46,0);
            iVar25 = iVar26 + 1;
          }
          *(int *)(pcVar59 + 0x30) = iVar25;
          if (((byte)pcVar57[(long)iVar14 * 0x70 + 0x45] & 8) == 0) {
            iVar16 = (int)plVar31[0x13];
            if (iVar16 < *(int *)((long)plVar31 + 0x9c)) {
              *(int *)(plVar31 + 0x13) = iVar16 + 1;
              lVar49 = (long)iVar16;
              lVar36 = plVar31[0x12];
              *(undefined8 *)(lVar36 + lVar49 * 0x18) = 0x11;
              *(undefined8 *)(lVar36 + 8 + lVar49 * 0x18) = 0;
              *(undefined8 *)(lVar36 + 0x10 + lVar49 * 0x18) = 0;
            }
            else {
              iVar16 = growOp3(plVar31,0x11,0,0,0);
            }
            local_88 = (long *)CONCAT44(*(int *)(pcVar59 + 0x40),(int)local_88);
            local_88 = (long *)CONCAT71(local_88._1_7_,0xc);
            local_70 = 0;
            iStack_6c = 0;
            sqlite3VdbeExplain(param_1,1,"MATERIALIZE %!S",pcVar59);
            local_80 = (code *)0x0;
            pcStack_78 = (code *)((ulong)pcStack_78 & 0xffffffff00000000);
            sqlite3Select(param_1,lVar48,plVar30);
            *(undefined2 *)(*(long *)(pcVar59 + 0x20) + 0x3a) = *(undefined2 *)(lVar48 + 2);
            iVar25 = (int)plVar31[0x13];
            if (iVar16 != 0) {
              if (iVar16 < 0) {
                iVar16 = iVar25 + -1;
              }
              puVar52 = &dummy_68;
              if (*(char *)(*plVar31 + 99) == '\0') {
                puVar52 = (undefined1 *)((long)iVar16 * 0x18 + plVar31[0x12]);
              }
              *(int *)(puVar52 + 8) = iVar25;
            }
          }
          else {
            local_88 = (long *)CONCAT44(*(int *)(pcVar59 + 0x40),(int)local_88);
            local_88 = (long *)CONCAT71(local_88._1_7_,0xc);
            local_70 = 0;
            iStack_6c = 0;
            sqlite3VdbeExplain(param_1,1,"MATERIALIZE %!S",pcVar59);
            local_80 = (code *)0x0;
            pcStack_78 = (code *)((ulong)pcStack_78 & 0xffffffff00000000);
            sqlite3Select(param_1,lVar48,plVar30);
            *(undefined2 *)(*(long *)(pcVar59 + 0x20) + 0x3a) = *(undefined2 *)(lVar48 + 2);
            iVar25 = (int)plVar31[0x13];
          }
          iVar16 = *(int *)(pcVar59 + 0x34);
          if (iVar25 < *(int *)((long)plVar31 + 0x9c)) {
            *(int *)(plVar31 + 0x13) = iVar25 + 1;
            lVar49 = (long)iVar25;
            lVar36 = plVar31[0x12];
            *(int *)(lVar36 + 4 + lVar49 * 0x18) = iVar16;
            *(undefined8 *)(lVar36 + 8 + lVar49 * 0x18) = 0;
            *(undefined8 *)(lVar36 + 0x10 + lVar49 * 0x18) = 0;
            *(undefined4 *)(lVar36 + lVar49 * 0x18) = 0x42;
          }
          else {
            iVar25 = growOp3(plVar31,0x42,iVar16,0);
          }
          if (iVar26 < 0) {
            iVar26 = (int)plVar31[0x13] + -1;
          }
          puVar52 = &dummy_68;
          if (*(char *)(*plVar31 + 99) == '\0') {
            puVar52 = (undefined1 *)(plVar31[0x12] + (long)iVar26 * 0x18);
          }
          *(int *)(puVar52 + 4) = iVar25;
          *(undefined1 *)((long)param_1 + 0x1f) = 0;
          *(int *)(param_1 + 5) = 0;
          if (((char)pcVar57[(long)iVar14 * 0x70 + 0x45] < '\0') &&
             (((byte)pcVar57[(long)iVar14 * 0x70 + 0x45] & 8) == 0)) {
            lVar36 = *(long *)(pcVar59 + 0x68);
            *(undefined8 *)(lVar36 + 4) = *(undefined8 *)(pcVar59 + 0x30);
            *(int *)(lVar36 + 0xc) = *(int *)(pcVar59 + 0x40);
            *(undefined2 *)(lVar36 + 0x10) = *(undefined2 *)(lVar48 + 2);
          }
        }
LAB_0046feb3:
        if (*(byte *)((long)plVar9 + 99) == 0) {
          local_b8 = (long *)((ulong)local_b8 & 0xffffffff00000000);
          heightOfSelect(param_2,&local_b8);
          *(int *)((long)param_1 + 0x114) = *(int *)((long)param_1 + 0x114) - (int)local_b8;
          param_1[0x2a] = lVar34;
          goto LAB_0046fefb;
        }
        uVar15 = (uint)*(byte *)((long)plVar9 + 99) + (int)param_1[6];
        goto LAB_0046f9e0;
      }
LAB_004703f5:
      plVar10 = *(long **)(param_2 + 0x20);
      local_190 = *(undefined8 *)(param_2 + 0x30);
      local_1d8 = *(uint **)(param_2 + 0x38);
      lVar48 = *(long *)(param_2 + 0x40);
      uVar15 = *(uint *)(param_2 + 4);
      local_f4 = (byte)uVar15 & 1;
      if ((uVar15 & 9) == 1) {
        iVar14 = sqlite3ExprListCompare(local_1c8,plVar10,0xffffffff);
        if ((iVar14 == 0) && (*(long *)(param_2 + 0x70) == 0)) {
          *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) & 0xfffffffe;
          local_1d8 = (uint *)sqlite3ExprListDup(plVar9,plVar10,0);
          *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 8;
          *(uint **)(param_2 + 0x38) = local_1d8;
        }
      }
      iVar14 = -1;
      if (local_1c8 != (uint *)0x0) {
        uVar32 = sqlite3KeyInfoFromExprList(param_1,local_1c8,0,(int)*plVar10);
        iVar14 = *(int *)((long)param_1 + 0x34);
        uVar51 = *local_1c8;
        local_e0._4_4_ = iVar14;
        *(int *)((long)param_1 + 0x34) = iVar14 + 1;
        iVar14 = sqlite3VdbeAddOp4(plVar31,0x73,iVar14,uVar51 + 1 + (int)*plVar10,0,uVar32,
                                   0xfffffffffffffff7);
        plVar30 = plVar10;
      }
      if (*param_3 == 0xc) {
        sqlite3VdbeAddOp3(plVar31,0x73,*(undefined4 *)(param_3 + 4),(int)*plVar10,0);
      }
      iVar16 = *(int *)((long)param_1 + 0x44);
      *(int *)((long)param_1 + 0x44) = iVar16 + -1;
      if ((*(byte *)(param_2 + 5) & 0x40) == 0) {
        *(undefined2 *)(param_2 + 2) = 0x140;
      }
      computeLimitRegisters(param_1,param_2);
      if ((*(int *)(param_2 + 8) == 0) && (-1 < iVar14)) {
        puVar52 = &dummy_68;
        if (*(char *)(*plVar31 + 99) == '\0') {
          puVar52 = (undefined1 *)((long)iVar14 * 0x18 + plVar31[0x12]);
        }
        *puVar52 = 0x75;
        local_d0[0xc] = 1;
      }
      local_1f0 = '\0';
      if ((*(byte *)(param_2 + 4) & 1) != 0) {
        iVar26 = *(int *)((long)param_1 + 0x34);
        uVar32 = *(undefined8 *)(param_2 + 0x20);
        *(int *)((long)param_1 + 0x34) = iVar26 + 1;
        local_f0 = iVar26;
        uVar32 = sqlite3KeyInfoFromExprList(param_1,uVar32,0,0);
        local_ec = sqlite3VdbeAddOp4(plVar31,0x73,iVar26,0,0,uVar32,0xfffffffffffffff7);
        if (0 < (int)plVar31[0x13]) {
          *(undefined2 *)(plVar31[0x12] + ((long)(int)plVar31[0x13] * 3 + -3) * 8 + 2) = 8;
        }
        local_1f0 = '\x03';
      }
      if (local_1a8 != 0) {
        if (local_1d8 != (uint *)0x0) goto LAB_004717ed;
        *(undefined2 *)(param_2 + 2) = 0;
LAB_004718dd:
        bVar61 = false;
LAB_004718e5:
        iVar26 = *(int *)((long)param_1 + 0x44);
        iVar25 = iVar26 + -1;
        *(int *)((long)param_1 + 0x44) = iVar25;
        pcVar40 = (code *)sqlite3DbMallocZero(plVar9,0x40);
        if (pcVar40 != (code *)0x0) {
          if (*param_1 == 0) {
            plVar41 = (long *)sqlite3Malloc(0x18);
          }
          else {
            plVar41 = (long *)sqlite3DbMallocRawNN(*param_1,0x18);
          }
          if (plVar41 == (long *)0x0) {
            agginfoFree(*param_1,pcVar40);
          }
          else {
            *plVar41 = param_1[0x30];
            param_1[0x30] = (long)plVar41;
            plVar41[1] = (long)pcVar40;
            plVar41[2] = (long)agginfoFree;
          }
        }
        if (*(byte *)((long)plVar9 + 99) != 0) {
          uVar15 = (uint)*(byte *)((long)plVar9 + 99) + (int)param_1[6];
          goto LAB_0046f9e0;
        }
        *(undefined4 *)(pcVar40 + 0x3c) = *(undefined4 *)(param_2 + 0x10);
        local_70 = 0;
        iStack_6c = 0;
        iStack_68 = 0;
        uStack_64 = 0;
        uStack_60._0_4_ = 0;
        uStack_60._4_4_ = 0;
        iStack_58 = 0;
        iStack_54 = 0;
        *(int *)(pcVar40 + 0x10) = (int)param_1[7] + 1;
        local_80 = pcVar57;
        pcStack_78 = pcVar40;
        if (local_1d8 == (uint *)0x0) {
          *(long *)(pcVar40 + 0x18) = 0;
          *(undefined4 *)(pcVar40 + 0xc) = 0;
          local_88 = param_1;
          sqlite3ExprAnalyzeAggList(&local_88,plVar10);
          sqlite3ExprAnalyzeAggList(&local_88,local_1c8);
          plVar30 = &local_88;
          if (lVar48 != 0) goto LAB_00471a91;
        }
        else {
          uVar51 = *local_1d8;
          *(uint **)(pcVar40 + 0x18) = local_1d8;
          *(uint *)(pcVar40 + 0xc) = uVar51;
          local_88 = param_1;
          sqlite3ExprAnalyzeAggList(&local_88,plVar10);
          sqlite3ExprAnalyzeAggList(&local_88,local_1c8);
          if (lVar48 != 0) {
            lVar34 = *(long *)(param_2 + 0x40);
            puVar37 = &uStack_a8;
            for (lVar36 = 6; lVar36 != 0; lVar36 = lVar36 + -1) {
              *(undefined4 *)puVar37 = 0;
              puVar37 = (undefined8 *)((long)puVar37 + (ulong)bVar62 * -8 + 4);
            }
            local_b0 = havingToWhereExprCb;
            if (lVar34 != 0) {
              local_b8 = param_1;
              local_90 = (long *)param_2;
              walkExpr(&local_b8);
            }
            local_190 = *(undefined8 *)(param_2 + 0x30);
LAB_00471a91:
            local_a0 = sqlite3WalkerDepthDecrease;
            local_98 = local_98 & 0xffffffff00000000;
            local_b8 = (long *)0x0;
            local_b0 = analyzeAggregate;
            uStack_a8 = sqlite3WalkerDepthIncrease;
            local_90 = &local_88;
            walkExpr(&local_b8,lVar48);
          }
        }
        local_1b8 = 0;
        *(undefined4 *)(pcVar40 + 0x2c) = *(undefined4 *)(pcVar40 + 0x28);
        bVar62 = 0;
        if (*(long *)(param_2 + 0x38) == 0) {
          if (*(long *)(param_2 + 0x40) != 0) {
            local_1b8 = 0;
            goto LAB_00471b0b;
          }
          local_1b8 = 0;
          if (*(int *)(pcVar40 + 0x38) != 1) goto LAB_00471b0b;
          plVar41 = *(long **)(pcVar40 + 0x30);
          lVar34 = *plVar41;
          piVar33 = *(int **)(lVar34 + 0x20);
          if ((((piVar33 != (int *)0x0) && (*piVar33 == 1)) && ((*(byte *)(lVar34 + 7) & 1) == 0))
             && ((*(byte *)((long)plVar9 + 0x5e) & 1) == 0)) {
            lVar36 = 0;
            do {
              bVar4 = *(byte *)(*(long *)(lVar34 + 8) + lVar36);
              if (bVar4 == (&DAT_004b7dbd)[lVar36]) {
                if (bVar4 == 0) {
                  cVar13 = sqlite3ExprCanBeNull(*(undefined8 *)(piVar33 + 2));
                  cVar13 = cVar13 * '\x02';
                  bVar62 = 1;
LAB_00473ee1:
                  local_1b8 = sqlite3ExprListDup(plVar9,piVar33,0);
                  if (local_1b8 != 0) {
                    *(char *)(local_1b8 + 0x18) = cVar13;
                  }
                  goto LAB_00471b0b;
                }
              }
              else if (sqlite3UpperToLower[bVar4] !=
                       sqlite3UpperToLower[(byte)(&DAT_004b7dbd)[lVar36]]) {
                iVar28 = sqlite3StrICmp(*(long *)(lVar34 + 8),&DAT_004b7de4);
                if (iVar28 == 0) {
                  cVar13 = '\x01';
                  bVar62 = 2;
                  goto LAB_00473ee1;
                }
                plVar41 = *(long **)(pcVar40 + 0x30);
                break;
              }
              lVar36 = lVar36 + 1;
            } while( true );
          }
LAB_00471b1f:
          lVar34 = 0;
          while( true ) {
            uStack_60._0_4_ = (uint)uStack_60 | 0x20000;
            lVar36 = plVar41[lVar34 * 4];
            sqlite3ExprAnalyzeAggList(&local_88,*(undefined8 *)(lVar36 + 0x20));
            if ((*(byte *)(lVar36 + 7) & 1) != 0) {
              local_98 = local_98 & 0xffffffff00000000;
              local_a0 = sqlite3WalkerDepthDecrease;
              local_b8 = (long *)0x0;
              local_b0 = analyzeAggregate;
              uStack_a8 = sqlite3WalkerDepthIncrease;
              local_90 = &local_88;
              if (*(long *)(*(long *)(lVar36 + 0x40) + 0x48) != 0) {
                walkExpr();
              }
            }
            iVar28 = *(int *)(pcVar40 + 0x38);
            lVar34 = lVar34 + 1;
            uStack_60._0_4_ = (uint)uStack_60 & 0xfffdffff;
            if (iVar28 <= (int)lVar34) break;
            plVar41 = *(long **)(pcVar40 + 0x30);
          }
          iVar24 = (int)param_1[7];
          *(int *)(pcVar40 + 0x14) = iVar24;
          if (*(char *)((long)plVar9 + 99) != '\0') {
LAB_00472af0:
            iVar14 = (int)param_1[6];
            bVar62 = *(byte *)((long)plVar9 + 99);
            uVar29 = 1;
LAB_00471688:
            *(uint *)(param_1 + 6) = (uint)bVar62 + iVar14;
            if (local_1b8 != 0) {
              exprListDeleteNN(plVar9);
            }
            goto LAB_0046f9e8;
          }
          plVar30 = plVar9;
          if (local_1d8 == (uint *)0x0) goto LAB_0047306d;
          if (((iVar28 != 1) || (*(int *)((long)*(long **)(pcVar40 + 0x30) + 0x14) < 0)) ||
             ((lVar34 = **(long **)(pcVar40 + 0x30), lVar34 == 0 ||
              (((*(byte *)(lVar34 + 5) & 8) != 0 || (*(long *)(lVar34 + 0x20) == 0))))))
          goto LAB_00471d17;
          lVar34 = *(long *)(*(long *)(lVar34 + 0x20) + 8);
          uVar32 = 0;
          if (lVar34 != 0) {
            uVar32 = exprDup(plVar9,lVar34,0,0);
          }
          uVar43 = sqlite3ExprListDup(plVar9,local_1d8,0);
          local_168 = sqlite3ExprListAppend(param_1,uVar43,uVar32);
          uVar5 = -(ushort)(local_168 != 0) & 0x500;
LAB_00471d28:
          iVar28 = *(int *)((long)param_1 + 0x34);
          uVar23 = *(undefined4 *)(pcVar40 + 0x28);
          *(int *)((long)param_1 + 0x34) = iVar28 + 1;
          *(int *)(pcVar40 + 4) = iVar28;
          piVar33 = (int *)sqlite3KeyInfoFromExprList(param_1,local_1d8,0,uVar23);
          uVar29 = 0xfffffffffffffff7;
          uVar23 = sqlite3VdbeAddOp4(plVar31,0x75,*(undefined4 *)(pcVar40 + 4),
                                     *(undefined4 *)(pcVar40 + 0xc),0,piVar33,0xfffffffffffffff7,
                                     pcVar40);
          iVar6 = (int)param_1[7];
          iVar17 = *(int *)((long)param_1 + 0x44);
          iVar28 = iVar6 + 4;
          iVar24 = iVar6 + 5;
          iVar18 = iVar17 + -2;
          iVar22 = iVar6 + 2;
          *(int *)((long)param_1 + 0x44) = iVar18;
          iVar44 = iVar28 + *local_1d8;
          *(uint *)(param_1 + 7) = *local_1d8 + iVar44;
          sqlite3VdbeAddOp3(plVar31,0x46,0,iVar22,0);
          sqlite3VdbeAddOp3(plVar31,0x49,0,iVar24,iVar24 + *local_1d8 + -1);
          sqlite3VdbeAddOp3(plVar31,0xc,iVar28,iVar18,0);
          uVar29 = uVar29 & 0xffffffff00000000;
          auVar63 = sqlite3WhereBegin(param_1,pcVar57,local_190,local_1d8,local_168,
                                      (-(ushort)!bVar61 & 0xfe00) + 0x240 | uVar5);
          lVar34 = auVar63._0_8_;
          if (lVar34 == 0) {
            if (local_168 != 0) {
              exprListDeleteNN(plVar9,local_168,auVar63._8_8_,uVar29);
            }
            goto LAB_00472af0;
          }
          iVar19 = iVar6 + 1;
          iVar6 = iVar6 + 3;
          iVar17 = iVar17 + -1;
          iVar44 = iVar44 + 1;
          cVar13 = *(char *)(lVar34 + 0x43);
          if (*local_1d8 == (int)*(char *)(lVar34 + 0x41)) {
            if (bVar61) {
              if (((*(byte *)((long)plVar9 + 0x5c) & 4) == 0) &&
                 ((*(byte *)(lVar34 + 0x44) & 8) != 0)) {
                iVar53 = 0;
                iVar60 = 0;
                bVar61 = false;
                goto LAB_0047376b;
              }
              uVar8 = (undefined4)plVar31[0x13];
              iVar60 = 0;
              bVar61 = false;
            }
            else {
              uVar8 = (undefined4)plVar31[0x13];
              iVar60 = 0;
            }
          }
          else {
            if (((uVar15 & 1) == 0) || ((*(byte *)(param_2 + 4) & 1) != 0)) {
              pcVar45 = "GROUP BY";
            }
            else {
              pcVar45 = "DISTINCT";
            }
            sqlite3VdbeExplain(param_1,0,"USE TEMP B-TREE FOR %s",pcVar45);
            uVar15 = *local_1d8;
            uVar51 = uVar15;
            if (0 < *(int *)(pcVar40 + 0x28)) {
              lVar36 = *(long *)(pcVar40 + 0x20);
              lVar49 = (long)*(int *)(pcVar40 + 0x28) * 0x20 + lVar36;
              do {
                psVar1 = (short *)(lVar36 + 0x1a);
                lVar36 = lVar36 + 0x20;
                uVar51 = uVar51 + ((int)uVar51 <= (int)*psVar1);
              } while (lVar36 != lVar49);
            }
            iVar60 = sqlite3GetTempRange(param_1,uVar51);
            sqlite3ExprCodeExprList_isra_0();
            uVar29 = (ulong)uVar51;
            if (0 < *(int *)(pcVar40 + 0x28)) {
              lVar36 = 0;
              do {
                puVar37 = (undefined8 *)(lVar36 * 0x20 + *(long *)(pcVar40 + 0x20));
                if ((int)uVar15 <= (int)*(short *)((long)puVar37 + 0x1a)) {
                  iVar53 = iVar60 + uVar15;
                  uVar15 = uVar15 + 1;
                  sqlite3ExprCodeGetColumnOfTable
                            (plVar31,*puVar37,*(undefined4 *)(puVar37 + 2),
                             (int)*(short *)(puVar37 + 3),iVar53);
                }
                lVar36 = lVar36 + 1;
              } while ((int)lVar36 < *(int *)(pcVar40 + 0x28));
            }
            if (*(char *)((long)param_1 + 0x1f) == '\0') {
              iVar53 = (int)param_1[7] + 1;
              *(int *)(param_1 + 7) = iVar53;
            }
            else {
              bVar62 = *(char *)((long)param_1 + 0x1f) - 1;
              *(byte *)((long)param_1 + 0x1f) = bVar62;
              iVar53 = *(int *)((long)param_1 + (ulong)bVar62 * 4 + 200);
            }
            sqlite3VdbeAddOp3(plVar31,0x5f,iVar60,uVar29,iVar53);
            sqlite3VdbeAddOp3(plVar31,0x89,*(undefined4 *)(pcVar40 + 4),iVar53,0);
            if (iVar53 != 0) {
              sqlite3ReleaseTempReg_part_0(param_1,iVar53);
            }
            sqlite3ReleaseTempRange(param_1,iVar60,uVar29 & 0xffffffff);
            sqlite3WhereEnd(lVar34);
            iVar60 = *(int *)((long)param_1 + 0x34);
            *(int *)((long)param_1 + 0x34) = iVar60 + 1;
            *(int *)(pcVar40 + 8) = iVar60;
            if (*(char *)((long)param_1 + 0x1f) == '\0') {
              iVar53 = (int)param_1[7] + 1;
              *(int *)(param_1 + 7) = iVar53;
            }
            else {
              bVar62 = *(char *)((long)param_1 + 0x1f) - 1;
              *(byte *)((long)param_1 + 0x1f) = bVar62;
              iVar53 = *(int *)((long)param_1 + (ulong)bVar62 * 4 + 200);
            }
            sqlite3VdbeAddOp3(plVar31,0x77,iVar60,iVar53,uVar29 & 0xffffffff);
            sqlite3VdbeAddOp3(plVar31,0x24,*(undefined4 *)(pcVar40 + 4),iVar25,0);
            pcVar40[1] = (code)0x1;
            if ((!bVar61) || ((*(byte *)((long)plVar9 + 0x5c) & 4) != 0)) {
              uVar8 = (undefined4)plVar31[0x13];
            }
            else {
LAB_0047376b:
              sqlite3VdbeChangeToNoop_isra_0(plVar31,iVar14);
              uVar8 = (undefined4)plVar31[0x13];
              local_1c8 = (uint *)0x0;
              if (!bVar61) goto LAB_00472706;
            }
            sqlite3VdbeAddOp3(plVar31,0x83,*(undefined4 *)(pcVar40 + 4),iVar53,iVar60);
            bVar61 = true;
          }
LAB_00472706:
          uVar15 = *local_1d8;
          if (0 < (int)uVar15) {
            if (bVar61) {
              iVar20 = 0;
              iVar53 = iVar44;
              while( true ) {
                iVar46 = iVar20 + 1;
                sqlite3VdbeAddOp3(plVar31,0x5c,iVar60,iVar20,iVar53);
                uVar15 = *local_1d8;
                if ((int)uVar15 <= iVar46) break;
                iVar53 = iVar44 + iVar46;
                iVar20 = iVar46;
              }
            }
            else {
              lVar36 = 0;
              iVar60 = iVar44;
              while( true ) {
                *pcVar40 = (code)0x1;
                if (param_1[2] == 0) {
                  uVar15 = *local_1d8;
                  if ((int)lVar36 + 1 < (int)uVar15) goto LAB_004734c8;
                  break;
                }
                sqlite3ExprCode_part_0(param_1,*(undefined8 *)(local_1d8 + lVar36 * 6 + 2),iVar60);
                uVar15 = *local_1d8;
                if ((int)uVar15 <= (int)lVar36 + 1) break;
LAB_004734c8:
                lVar36 = lVar36 + 1;
                iVar60 = iVar44 + (int)lVar36;
              }
            }
          }
          if (piVar33 != (int *)0x0) {
            *piVar33 = *piVar33 + 1;
          }
          sqlite3VdbeAddOp4(plVar31,0x58,iVar24,iVar44,uVar15,piVar33,0xfffffffffffffff7);
          lVar36 = plVar31[0x13];
          iVar60 = (int)lVar36 + 1;
          sqlite3VdbeAddOp3(plVar31,0x10,iVar60,0,iVar60);
          sqlite3VdbeAddOp3(param_1[2],0x4d,iVar44,iVar24,*local_1d8);
          sqlite3VdbeAddOp3(plVar31,0xc,iVar6,iVar17,0);
          sqlite3VdbeAddOp3(plVar31,0x31,iVar22,iVar25,0);
          sqlite3VdbeAddOp3(plVar31,0xc,iVar28,iVar18,0);
          sqlite3VdbeChangeP2(plVar31,(int)lVar36,(int)plVar31[0x13]);
          updateAccumulator(param_1,iVar19,pcVar40,cVar13);
          sqlite3VdbeAddOp3(plVar31,0x46,1,iVar19,0);
          if (bVar61) {
            sqlite3VdbeAddOp3(plVar31,3,*(undefined4 *)(pcVar40 + 4),uVar8,0);
          }
          else {
            sqlite3WhereEnd(lVar34);
            sqlite3VdbeChangeToNoop_isra_0(plVar31,uVar23);
          }
          if (local_168 != 0) {
            exprListDeleteNN(plVar9,local_168);
          }
          sqlite3VdbeAddOp3(plVar31,0xc,iVar6,iVar17,0);
          sqlite3VdbeGoto_isra_0(plVar31,iVar25);
          lVar34 = plVar31[0x13];
          sqlite3VdbeAddOp3(plVar31,0x46,1,iVar22,0);
          sqlite3VdbeAddOp3(plVar31,0x42,iVar6,0,0);
          sqlite3VdbeResolveLabel(plVar31,iVar17);
          lVar36 = plVar31[0x13];
          sqlite3VdbeAddOp3(plVar31,0x31,iVar19,(int)lVar36 + 2,0);
          sqlite3VdbeAddOp3(plVar31,0x42,iVar6,0,0);
          finalizeAggFunctions_isra_0(param_1[2],pcVar40);
          iVar25 = (int)lVar36 + 1;
          sqlite3ExprIfFalse(param_1,lVar48,iVar25,0x10);
          local_e8 = local_1c8;
          local_d0._0_4_ = iVar14;
          local_f3 = local_1f0;
          selectInnerLoop(param_1,param_2,0xffffffff,&local_e8,&local_f4,param_3,iVar25,(int)lVar34)
          ;
          local_1b0 = local_e8;
          local_178 = local_e0._0_4_;
          iVar14 = local_d0._0_4_;
          sqlite3VdbeAddOp3(plVar31,0x42,iVar6,0,0);
          sqlite3VdbeResolveLabel(plVar31,iVar18);
          resetAccumulator(param_1,pcVar40);
          sqlite3VdbeAddOp3(plVar31,0x46,0,iVar19,0);
          sqlite3VdbeAddOp3(plVar31,0x42,iVar28,0,0);
          if (cVar13 != '\0') {
            fixDistinctOpenEph(param_1,cVar13,*(undefined4 *)(*(long *)(pcVar40 + 0x30) + 0x14),
                               *(undefined4 *)(*(long *)(pcVar40 + 0x30) + 0x18));
          }
          goto LAB_00472ab1;
        }
LAB_00471b0b:
        iVar28 = *(int *)(pcVar40 + 0x38);
        if (0 < iVar28) {
          plVar41 = *(long **)(pcVar40 + 0x30);
          goto LAB_00471b1f;
        }
        iVar24 = (int)param_1[7];
        *(int *)(pcVar40 + 0x14) = iVar24;
        if (*(char *)((long)plVar9 + 99) != '\0') goto LAB_00472af0;
        if (local_1d8 != (uint *)0x0) {
LAB_00471d17:
          uVar5 = 0;
          local_168 = 0;
          goto LAB_00471d28;
        }
LAB_0047306d:
        puVar37 = *(undefined8 **)(param_2 + 0x30);
        if ((((puVar37 == (undefined8 *)0x0) && (**(int **)(param_2 + 0x20) == 1)) &&
            (piVar33 = *(int **)(param_2 + 0x28), *piVar33 == 1)) &&
           ((*(long *)(piVar33 + 0xc) == 0 && (iVar28 == 1)))) {
          puVar11 = *(undefined8 **)(piVar33 + 10);
          if (((*(char *)((long)puVar11 + 0x3f) != '\0') ||
              ((pcVar45 = *(char **)(*(int **)(param_2 + 0x20) + 2), *pcVar45 != -0x59 ||
               (pcVar40 != *(code **)(pcVar45 + 0x38))))) ||
             (((*(byte *)(*(long *)(*(long *)(pcVar40 + 0x30) + 8) + 5) & 1) == 0 ||
              ((*(uint *)(pcVar45 + 4) & 0x1000002) != 0)))) {
            lVar34 = 0;
            if (*(int *)(pcVar40 + 0x2c) == 0) goto LAB_00473fbb;
            goto LAB_00473eb1;
          }
          if (puVar11[0xc] == 0) {
            uVar23 = 0xffff8000;
          }
          else {
            uVar23 = sqlite3SchemaToIndex_part_0(*param_1);
          }
          iVar28 = *(int *)((long)param_1 + 0x34);
          *(int *)((long)param_1 + 0x34) = iVar28 + 1;
          uVar8 = *(undefined4 *)(puVar11 + 5);
          plVar30 = (long *)param_1[0x14];
          if ((long *)param_1[0x14] == (long *)0x0) {
            plVar30 = param_1;
          }
          sqlite3CodeVerifySchemaAtToplevel(plVar30,uVar23);
          sqlite3TableLock(param_1,uVar23,*(undefined4 *)(puVar11 + 5),0,*puVar11);
          if ((*(byte *)(puVar11 + 6) & 0x80) == 0) {
            if (((*(byte *)(*(long *)(param_2 + 0x28) + 0x45) & 1) == 0) &&
               (puVar42 = (undefined8 *)puVar11[2], puVar42 != (undefined8 *)0x0)) {
LAB_004731a0:
              do {
                if ((*(byte *)((long)puVar42 + 99) & 4) == 0) {
                  if (((*(short *)((long)puVar42 + 0x5c) < *(short *)((long)puVar11 + 0x3c)) &&
                      (puVar42[9] == 0)) &&
                     ((puVar37 == (undefined8 *)0x0 ||
                      (*(short *)((long)puVar42 + 0x5c) < *(short *)((long)puVar37 + 0x5c))))) {
                    puVar37 = puVar42;
                  }
                }
                puVar42 = (undefined8 *)puVar42[5];
              } while (puVar42 != (undefined8 *)0x0);
              goto LAB_004731c9;
            }
LAB_00473bf0:
            sqlite3VdbeAddOp4Int(plVar31,100,iVar28,uVar8,uVar23,1);
            sqlite3VdbeAddOp3(plVar31,0x60,iVar28,*(undefined4 *)(*(long *)(pcVar40 + 0x30) + 0x10),
                              0);
            sqlite3VdbeAddOp3(plVar31,0x78,iVar28,0,0);
            if (*(char *)((long)param_1 + 0x10b) != '\x02') goto LAB_00473286;
LAB_00473c53:
            pcVar45 = "";
            pcVar54 = "";
          }
          else {
            puVar42 = (undefined8 *)puVar11[2];
            puVar37 = puVar42;
            if (puVar42 == (undefined8 *)0x0) goto LAB_00473bf0;
            do {
              if ((*(byte *)((long)puVar37 + 99) & 3) == 2) break;
              puVar37 = (undefined8 *)puVar37[5];
            } while (puVar37 != (undefined8 *)0x0);
            if ((*(byte *)(*(long *)(param_2 + 0x28) + 0x45) & 1) == 0) goto LAB_004731a0;
LAB_004731c9:
            if (puVar37 == (undefined8 *)0x0) goto LAB_00473bf0;
            uVar8 = *(undefined4 *)(puVar37 + 0xb);
            lVar34 = sqlite3KeyInfoOfIndex(param_1,puVar37);
            sqlite3VdbeAddOp4Int(plVar31,100,iVar28,uVar8,uVar23,1);
            if (lVar34 != 0) {
              sqlite3VdbeChangeP4(plVar31,0xffffffff,lVar34,0xfffffff7);
            }
            sqlite3VdbeAddOp3(plVar31,0x60,iVar28,*(undefined4 *)(*(long *)(pcVar40 + 0x30) + 0x10),
                              0);
            sqlite3VdbeAddOp3(plVar31,0x78,iVar28,0,0);
            if (*(char *)((long)param_1 + 0x10b) != '\x02') goto LAB_00473286;
            if (((*(byte *)(puVar11 + 6) & 0x80) != 0) && ((*(byte *)((long)puVar37 + 99) & 3) == 2)
               ) goto LAB_00473c53;
            pcVar45 = (char *)*puVar37;
            pcVar54 = " USING COVERING INDEX ";
          }
          sqlite3VdbeExplain(param_1,0,"SCAN %s%s%s",*puVar11,pcVar54,pcVar45);
        }
        else {
          if (*(int *)(pcVar40 + 0x2c) == 0) {
            lVar34 = 0;
            uVar15 = 0;
            iVar24 = 0;
            if (iVar28 == 1) {
LAB_00473fbb:
              if (*(int *)((long)*(long **)(pcVar40 + 0x30) + 0x14) < 0) goto LAB_00473eb9;
              iVar24 = 0;
              lVar34 = *(long *)(**(long **)(pcVar40 + 0x30) + 0x20);
              if (lVar34 == 0) {
                uVar15 = 0;
              }
              else {
                uVar15 = 0x500;
              }
            }
          }
          else {
            lVar34 = 0;
LAB_00473eb1:
            while (((int)lVar34 < iVar28 &&
                   ((plVar41 = (long *)(lVar34 * 0x20 + *(long *)(pcVar40 + 0x30)),
                    (*(byte *)(*plVar41 + 7) & 1) != 0 || ((*(byte *)(plVar41[1] + 4) & 0x20) == 0))
                   ))) {
              lVar34 = lVar34 + 1;
            }
            if (iVar28 == (int)lVar34) {
              iVar24 = iVar24 + 1;
              *(int *)(param_1 + 7) = iVar24;
              sqlite3VdbeAddOp3(plVar31,0x46,0,iVar24);
              lVar34 = 0;
              uVar15 = 0;
            }
            else {
LAB_00473eb9:
              lVar34 = 0;
              iVar24 = 0;
              uVar15 = 0;
            }
          }
          resetAccumulator(param_1,pcVar40);
          lVar34 = sqlite3WhereBegin(param_1,pcVar57,local_190,local_1b8,lVar34,bVar62 | uVar15,0,
                                     plVar30);
          if (lVar34 == 0) goto LAB_00472af0;
          cVar13 = *(char *)(lVar34 + 0x43);
          updateAccumulator(param_1,iVar24,pcVar40,cVar13);
          if (cVar13 != '\0') {
            fixDistinctOpenEph(param_1,cVar13,*(undefined4 *)(*(long *)(pcVar40 + 0x30) + 0x14),
                               *(undefined4 *)(*(long *)(pcVar40 + 0x30) + 0x18));
          }
          if (iVar24 != 0) {
            sqlite3VdbeAddOp3(plVar31,0x46,1,iVar24,0);
          }
          if (((bVar62 != 0) && ((*(byte *)(lVar34 + 0x44) & 4) != 0)) &&
             (*(char *)(lVar34 + 0x41) != '\0')) {
            for (lVar36 = (long)(int)(*(byte *)(lVar34 + 0x40) - 1); (int)lVar36 != -1;
                lVar36 = lVar36 + -1) {
              if ((*(byte *)(*(long *)(lVar34 + 0x3a8 + lVar36 * 0x60) + 0x28) & 4) != 0) {
                uVar23 = *(undefined4 *)(lVar34 + 0x368 + (long)(int)lVar36 * 0x60);
                goto LAB_00473e3e;
              }
            }
            uVar23 = *(undefined4 *)(lVar34 + 0x34);
LAB_00473e3e:
            sqlite3VdbeAddOp3(plVar31,0xb,0,uVar23,0);
          }
          sqlite3WhereEnd(lVar34);
          finalizeAggFunctions_isra_0(param_1[2],pcVar40);
        }
LAB_00473286:
        sqlite3ExprIfFalse(param_1,lVar48,iVar25,0x10);
        selectInnerLoop(param_1,param_2,0xffffffff,0,0,param_3,iVar25,iVar25);
        local_178 = 0;
        local_1b0 = (uint *)0x0;
LAB_00472ab1:
        lVar48 = plVar31[3];
        uVar15 = -iVar26;
        lVar34 = local_1b8;
        if (*(int *)(lVar48 + 0x44) + *(int *)(lVar48 + 0x48) < 0) goto LAB_00472acb;
LAB_004715bd:
        local_1b8 = lVar34;
        *(int *)(*(long *)(lVar48 + 0x50) + (long)(int)uVar15 * 4) = (int)plVar31[0x13];
        goto LAB_004715cf;
      }
      if (local_1d8 != (uint *)0x0) {
LAB_004717ed:
        piVar33 = *(int **)(param_2 + 0x20);
        if (0 < *piVar33) {
          piVar2 = piVar33 + (ulong)(*piVar33 - 1) * 6 + 8;
          piVar35 = piVar33 + 2;
          if (((int)piVar2 - (int)(piVar33 + 2) & 8U) != 0) {
            *(undefined2 *)((long)piVar33 + 0x1e) = 0;
            piVar35 = piVar33 + 8;
            if (piVar35 == piVar2) goto LAB_00471855;
          }
          do {
            piVar33 = piVar35 + 0xc;
            *(undefined2 *)((long)piVar35 + 0x16) = 0;
            *(undefined2 *)((long)piVar35 + 0x2e) = 0;
            piVar35 = piVar33;
          } while (piVar33 != piVar2);
        }
LAB_00471855:
        uVar51 = *local_1d8;
        if (0 < (int)uVar51) {
          puVar3 = local_1d8 + (ulong)(uVar51 - 1) * 6 + 8;
          puVar38 = local_1d8 + 2;
          if (((int)puVar3 - (int)(local_1d8 + 2) & 8U) != 0) {
            *(undefined2 *)((long)local_1d8 + 0x1e) = 0;
            puVar38 = local_1d8 + 8;
            if (puVar38 == puVar3) goto LAB_004718b9;
          }
          do {
            plVar30 = (long *)0x0;
            puVar39 = puVar38 + 0xc;
            *(undefined2 *)((long)puVar38 + 0x16) = 0;
            *(undefined2 *)((long)puVar38 + 0x2e) = 0;
            puVar38 = puVar39;
          } while (puVar39 != puVar3);
        }
LAB_004718b9:
        if (0x42 < *(short *)(param_2 + 2)) {
          *(undefined2 *)(param_2 + 2) = 0x42;
        }
        if ((local_1c8 == (uint *)0x0) || (*local_1c8 != uVar51)) goto LAB_004718dd;
        if (0 < (int)uVar51) {
          lVar34 = 0;
          do {
            *(byte *)((long)local_1d8 + lVar34 + 0x18) =
                 *(byte *)((long)local_1c8 + lVar34 + 0x18) & 1;
            lVar34 = lVar34 + 0x18;
          } while (lVar34 != (long)(int)uVar51 * 0x18);
        }
        iVar26 = sqlite3ExprListCompare(local_1d8,local_1c8,0xffffffff);
        bVar61 = iVar26 == 0;
        goto LAB_004718e5;
      }
      uVar5 = *(ushort *)(param_2 + 4);
      lVar48 = *(long *)(param_2 + 0x70);
      if (lVar48 != 0) {
        uVar23 = **(undefined4 **)(*(long *)(*(long *)(param_2 + 0x28) + 0x30) + 0x20);
        local_1e8 = (code *)param_1[2];
        if (local_1e8 == (code *)0x0) {
          if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
            *(undefined1 *)((long)param_1 + 0x23) = 1;
          }
          local_1e8 = (code *)sqlite3VdbeCreate(param_1);
        }
        sqlite3VdbeAddOp3(local_1e8,0x73,*(undefined4 *)(lVar48 + 0x58),uVar23,0);
        sqlite3VdbeAddOp3(local_1e8,0x70,*(int *)(lVar48 + 0x58) + 1,*(int *)(lVar48 + 0x58),0);
        sqlite3VdbeAddOp3(local_1e8,0x70,*(int *)(lVar48 + 0x58) + 2,*(int *)(lVar48 + 0x58),0);
        sqlite3VdbeAddOp3(local_1e8,0x70,*(int *)(lVar48 + 0x58) + 3,*(int *)(lVar48 + 0x58),0);
        if (*(int **)(lVar48 + 0x10) != (int *)0x0) {
          iVar25 = **(int **)(lVar48 + 0x10);
          lVar34 = param_1[7];
          iVar26 = (int)lVar34 + 1;
          *(int *)(lVar48 + 0x6c) = iVar26;
          *(int *)(param_1 + 7) = (int)lVar34 + iVar25;
          sqlite3VdbeAddOp3(local_1e8,0x49,0,iVar26,iVar25 + -1 + iVar26);
        }
        iVar26 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar26;
        *(int *)(lVar48 + 0x80) = iVar26;
        sqlite3VdbeAddOp3(local_1e8,0x46,1,iVar26,0);
        if (*(char *)(lVar48 + 0x24) == '\0') {
          lVar34 = lVar48;
          do {
            if (((*(byte *)(*(long *)(lVar34 + 0x50) + 5) & 0x10) == 0) ||
               (*(char *)(lVar34 + 0x21) == 'Z')) {
              pcVar45 = *(char **)(*(long *)(lVar34 + 0x50) + 0x38);
              if ((pcVar45 == "nth_value") || (pcVar45 == "first_value")) {
                lVar36 = param_1[7];
                *(int *)(lVar34 + 0x68) = (int)lVar36 + 1;
                iVar26 = *(int *)((long)param_1 + 0x34);
                *(int *)((long)param_1 + 0x34) = iVar26 + 1;
                *(int *)(lVar34 + 100) = iVar26;
                *(int *)(param_1 + 7) = (int)lVar36 + 2;
              }
              else {
                if ((pcVar45 != "lead") && (pcVar45 != "lag")) goto LAB_00470748;
                iVar26 = *(int *)((long)param_1 + 0x34);
                *(int *)((long)param_1 + 0x34) = iVar26 + 1;
                *(int *)(lVar34 + 100) = iVar26;
              }
              sqlite3VdbeAddOp3(local_1e8,0x70,iVar26,*(undefined4 *)(lVar48 + 0x58),0);
            }
            else {
              piVar33 = (int *)sqlite3KeyInfoFromExprList
                                         (param_1,*(undefined8 *)(*(long *)(lVar34 + 0x70) + 0x20),0
                                          ,0);
              iVar26 = *(int *)((long)param_1 + 0x34);
              *(int *)((long)param_1 + 0x34) = iVar26 + 1;
              lVar36 = param_1[7];
              *(ulong *)(lVar34 + 100) = CONCAT44((int)lVar36 + 1,iVar26);
              *(int *)(param_1 + 7) = (int)lVar36 + 3;
              if (piVar33 == (int *)0x0) {
                sqlite3VdbeAddOp3(local_1e8,0x73,iVar26,2,0);
                if (*(char *)(*(long *)local_1e8 + 99) == '\0') goto LAB_00470711;
              }
              else {
                if (*(char *)(*(long *)(*(long *)(lVar34 + 0x50) + 0x38) + 1) == 'i') {
                  **(undefined1 **)(piVar33 + 6) = 1;
                  iVar26 = *(int *)(lVar34 + 100);
                }
                sqlite3VdbeAddOp3(local_1e8,0x73,iVar26,2,0);
                if (*(char *)(*(long *)local_1e8 + 99) == '\0') {
LAB_00470711:
                  lVar36 = (long)(int)*(long *)((long)local_1e8 + 0x98) * 3 + -3;
                  lVar49 = *(long *)((long)local_1e8 + 0x90);
                  *(undefined1 *)(lVar49 + 1 + lVar36 * 8) = 0xf7;
                  *(int **)(lVar49 + 0x10 + lVar36 * 8) = piVar33;
                }
                else if ((*(long *)(*(long *)local_1e8 + 0x2f8) == 0) &&
                        (*piVar33 = *piVar33 + -1, *piVar33 == 0)) {
                  sqlite3DbFreeNN(*(undefined8 *)(piVar33 + 4),piVar33);
                }
              }
              sqlite3VdbeAddOp3(local_1e8,0x46,0,*(int *)(lVar34 + 0x68) + 1,0);
            }
LAB_00470748:
            lVar34 = *(long *)(lVar34 + 0x40);
          } while (lVar34 != 0);
        }
        else {
          iVar26 = (int)param_1[7] + 1;
          iVar25 = (int)param_1[7] + 2;
          *(int *)(lVar48 + 0x84) = iVar26;
          *(int *)(param_1 + 7) = iVar25;
          *(int *)(lVar48 + 0x88) = iVar25;
          iVar25 = *(int *)((long)param_1 + 0x34);
          *(int *)((long)param_1 + 0x34) = iVar25 + 1;
          *(int *)(lVar48 + 100) = iVar25;
          sqlite3VdbeAddOp3(local_1e8,0x46,1,iVar26,0);
          sqlite3VdbeAddOp3(local_1e8,0x46,0,*(undefined4 *)(lVar48 + 0x88),0);
          sqlite3VdbeAddOp3(local_1e8,0x70,*(undefined4 *)(lVar48 + 100),
                            *(undefined4 *)(lVar48 + 0x58),0);
        }
      }
      lVar34 = sqlite3WhereBegin(param_1,pcVar57,local_190,local_1c8,*(undefined8 *)(param_2 + 0x20)
                                 ,uVar5 & 0x4000 | ((byte)uVar15 & 0xff01) << 8,
                                 (int)*(short *)(param_2 + 2));
      if (lVar34 == 0) goto LAB_0046fa92;
      if (*(short *)(lVar34 + 0x46) < *(short *)(param_2 + 2)) {
        *(short *)(param_2 + 2) = *(short *)(lVar34 + 0x46);
      }
      if ((uVar15 & 1) != 0) {
        if (*(char *)(lVar34 + 0x43) != '\0') {
          local_1f0 = *(char *)(lVar34 + 0x43);
        }
      }
      if (local_1c8 == (uint *)0x0) {
        uVar51 = 0;
        if (-1 < iVar14) {
LAB_00472563:
          sqlite3VdbeChangeToNoop_isra_0(plVar31,iVar14);
          goto LAB_0047256f;
        }
      }
      else {
        uVar51 = (uint)*(char *)(lVar34 + 0x41);
        if ((*(byte *)(lVar34 + 0x44) & 4) == 0) {
          uVar23 = *(undefined4 *)(lVar34 + 0x30);
        }
        else {
          uVar23 = *(undefined4 *)
                    (lVar34 + 0x368 + (long)(int)(*(byte *)(lVar34 + 0x40) - 1) * 0x60);
        }
        local_d0._8_4_ = uVar23;
        if (*local_1c8 == uVar51) {
          if (-1 < iVar14) goto LAB_00472563;
LAB_0047256f:
          local_1c8 = (uint *)0x0;
        }
      }
      if (lVar48 == 0) {
        local_e8 = local_1c8;
        local_e0._0_4_ = uVar51;
        local_d0._0_4_ = iVar14;
        local_f3 = local_1f0;
        selectInnerLoop(param_1,param_2,0xffffffff,&local_e8,&local_f4,param_3,
                        *(undefined4 *)(lVar34 + 0x30),*(undefined4 *)(lVar34 + 0x34));
        local_1b0 = local_e8;
        local_178 = local_e0._0_4_;
        iVar14 = local_d0._0_4_;
        sqlite3WhereEnd(lVar34);
        local_1b8 = 0;
      }
      else {
        iVar28 = *(int *)((long)param_1 + 0x44);
        iVar26 = iVar28 + -1;
        uVar15 = iVar28 - 3;
        iVar25 = (int)param_1[7] + 1;
        pcVar57 = *(code **)(param_2 + 0x70);
        *(int *)(param_1 + 7) = iVar25;
        piVar33 = *(int **)(pcVar57 + 0x18);
        local_1e8 = (code *)param_1[2];
        *(uint *)((long)param_1 + 0x44) = uVar15;
        local_13c = uVar15;
        if (local_1e8 == (code *)0x0) {
          if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
            *(undefined1 *)((long)param_1 + 0x23) = 1;
          }
          local_1e8 = (code *)sqlite3VdbeCreate(param_1);
          local_13c = *(uint *)((long)param_1 + 0x44);
        }
        uVar23 = *(undefined4 *)(*(long *)(param_2 + 0x28) + 0x48);
        iVar44 = (int)*(short *)(*(long *)(*(long *)(param_2 + 0x28) + 0x28) + 0x36);
        iStack_58 = 0;
        iStack_50 = 0;
        iStack_68 = 0;
        uStack_64 = 0;
        uStack_60._0_4_ = 0;
        iVar17 = local_13c - 1;
        *(int *)((long)param_1 + 0x44) = iVar17;
        local_48 = 0;
        pcStack_78 = local_1e8;
        iVar6 = *(int *)(pcVar57 + 0x58);
        iVar24 = iVar6 + 1;
        iVar22 = iVar6 + 2;
        iVar18 = iVar6 + 3;
        local_80 = pcVar57;
        local_70 = iVar26;
        iStack_6c = iVar25;
        uStack_60._4_4_ = iVar22;
        iStack_54 = iVar6;
        iStack_4c = iVar18;
        if (pcVar57[0x21] == (code)0x56) {
          local_88 = param_1;
          if (pcVar57[0x20] != (code)0x59) {
            iVar26 = windowExprGtZero_isra_0(*param_1,*(undefined8 *)(pcVar57 + 0x28));
            if (iVar26 != 0) {
LAB_00472c4e:
              uStack_64 = 1;
            }
          }
        }
        else if (pcVar57[0x21] == (code)0x5a) {
          local_88 = param_1;
          if (*(int *)(pcVar57 + 0x84) == 0) {
            pcVar40 = pcVar57;
            do {
              pcVar45 = *(char **)(*(long *)(pcVar40 + 0x50) + 0x38);
              if (((pcVar45 == "nth_value" || pcVar45 == "first_value") || pcVar45 == "lead") ||
                 (pcVar45 == "lag")) goto LAB_00470a84;
              pcVar40 = *(code **)(pcVar40 + 0x40);
            } while (pcVar40 != (code *)0x0);
            if (pcVar57[0x22] != (code)0x58) goto LAB_00472c4e;
            if (pcVar57[0x20] != (code)0x59) {
              iVar26 = windowExprGtZero_isra_0(*param_1,*(undefined8 *)(pcVar57 + 0x30));
              if (iVar26 != 0) {
                uStack_64 = 3;
              }
            }
          }
        }
        else {
          uStack_64 = 2;
          local_88 = param_1;
        }
LAB_00470a84:
        iVar26 = (int)param_1[7];
        iVar19 = 0;
        iVar53 = iVar26 + 2 + iVar44;
        *(int *)(param_1 + 7) = iVar53;
        iVar60 = iVar26 + 1;
        if (((char)pcVar57[0x21] + 0xaaU & 0xfd) == 0) {
          iVar19 = iVar26 + 3 + iVar44;
          *(int *)(param_1 + 7) = iVar19;
        }
        iVar20 = 0;
        if (((char)pcVar57[0x22] + 0xaaU & 0xfd) == 0) {
          iVar20 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = iVar20;
        }
        if (pcVar57[0x20] == (code)0x4c) {
          local_198 = 0;
          local_188 = 0;
          local_180 = 0;
          local_140 = 0;
          local_110 = 0;
        }
        else {
          iVar46 = 0;
          if (piVar33 != (int *)0x0) {
            iVar46 = *piVar33;
          }
          local_110 = *(int *)(pcVar57 + 0x78) + iVar60;
          if (*(int **)(pcVar57 + 0x10) != (int *)0x0) {
            local_110 = local_110 + **(int **)(pcVar57 + 0x10);
          }
          local_140 = (int)param_1[7] + 1;
          iVar21 = (int)param_1[7] + iVar46;
          local_180 = iVar21 + 1;
          iVar21 = iVar21 + iVar46;
          local_188 = iVar21 + 1;
          iVar21 = iVar21 + iVar46;
          local_198 = iVar21 + 1;
          *(int *)(param_1 + 7) = iVar46 + iVar21;
        }
        uStack_60._0_4_ = iVar53;
        if (0 < iVar44) {
          iVar46 = 0;
          do {
            iVar21 = iVar46 + 1;
            sqlite3VdbeAddOp3(local_1e8,0x5c,uVar23,iVar46,iVar60 + iVar46);
            iVar46 = iVar21;
          } while (iVar44 != iVar21);
        }
        sqlite3VdbeAddOp3(local_1e8,0x5f,iVar60,iVar44);
        piVar35 = *(int **)(pcVar57 + 0x10);
        if (piVar35 == (int *)0x0) {
          iVar21 = 0;
          iVar46 = 0;
        }
        else {
          iVar7 = *piVar35;
          iVar60 = *(int *)(pcVar57 + 0x78) + iVar60;
          piVar35 = (int *)sqlite3KeyInfoFromExprList(param_1,piVar35,0,0);
          iVar46 = *(int *)(pcVar57 + 0x6c);
          iVar21 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = iVar21;
          iVar27 = *(int *)(local_1e8 + 0x98);
          if (iVar27 < *(int *)(local_1e8 + 0x9c)) {
            *(int *)(local_1e8 + 0x98) = iVar27 + 1;
            puVar47 = (undefined4 *)((long)iVar27 * 0x18 + *(long *)(local_1e8 + 0x90));
            *(undefined8 *)(puVar47 + 4) = 0;
            puVar47[3] = iVar7;
            *puVar47 = 0x58;
            *(ulong *)(puVar47 + 1) = CONCAT44(iVar46,iVar60);
          }
          else {
            iVar27 = growOp3(local_1e8,0x58,iVar60,iVar46,iVar7);
          }
          if (*(char *)(*(long *)local_1e8 + 99) == '\0') {
            lVar48 = ((long)*(int *)(local_1e8 + 0x98) + -1) * 0x18 + *(long *)(local_1e8 + 0x90);
            *(undefined1 *)(lVar48 + 1) = 0xf7;
            *(int **)(lVar48 + 0x10) = piVar35;
          }
          else if (((*(long *)(*(long *)local_1e8 + 0x2f8) == 0) && (piVar35 != (int *)0x0)) &&
                  (*piVar35 = *piVar35 + -1, *piVar35 == 0)) {
            sqlite3DbFreeNN(*(undefined8 *)(piVar35 + 4),piVar35);
          }
          sqlite3VdbeAddOp3(local_1e8,0x10,iVar27 + 2,iVar27 + 4,iVar27 + 2);
          iVar46 = *(int *)(local_1e8 + 0x98);
          if (iVar46 < *(int *)(local_1e8 + 0x9c)) {
            *(int *)(local_1e8 + 0x98) = iVar46 + 1;
            puVar47 = (undefined4 *)((long)iVar46 * 0x18 + *(long *)(local_1e8 + 0x90));
            puVar47[1] = iVar21;
            *(undefined8 *)(puVar47 + 2) = 0;
            *(undefined8 *)(puVar47 + 4) = 0;
            *puVar47 = 0xc;
          }
          else {
            iVar46 = growOp3(local_1e8,0xc,iVar21,0,0);
          }
          sqlite3VdbeAddOp3(local_1e8,0x4e,iVar60,*(int *)(pcVar57 + 0x6c),iVar7 + -1);
        }
        sqlite3VdbeAddOp3(local_1e8,0x7d,iVar24,iVar53,0);
        sqlite3VdbeAddOp3(local_1e8,0x7e,iVar24,iVar26 + 1 + iVar44,iVar53);
        iVar26 = *(int *)(local_1e8 + 0x98);
        iVar44 = *(int *)(pcVar57 + 0x80);
        if (iVar26 < *(int *)(local_1e8 + 0x9c)) {
          *(int *)(local_1e8 + 0x98) = iVar26 + 1;
          lVar36 = (long)iVar26;
          lVar48 = *(long *)(local_1e8 + 0x90);
          *(int *)(lVar48 + 4 + lVar36 * 0x18) = iVar44;
          *(undefined4 *)(lVar48 + 8 + lVar36 * 0x18) = 0;
          *(int *)(lVar48 + 0xc + lVar36 * 0x18) = iVar53;
          *(undefined8 *)(lVar48 + 0x10 + lVar36 * 0x18) = 0;
          *(undefined4 *)(lVar48 + lVar36 * 0x18) = 0x34;
        }
        else {
          iVar26 = growOp3(local_1e8,0x34,iVar44,0,iVar53);
        }
        lVar48 = param_1[2];
        if (lVar48 == 0) {
          if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
            *(undefined1 *)((long)param_1 + 0x23) = 1;
          }
          lVar48 = sqlite3VdbeCreate(param_1);
        }
        iVar44 = 0;
        pcVar40 = pcVar57;
        do {
          lVar36 = *(long *)(pcVar40 + 0x50);
          sqlite3VdbeAddOp3(lVar48,0x49,0,*(int *)(pcVar40 + 0x5c),0);
          iVar60 = 0;
          if (*(int **)(*(long *)(pcVar40 + 0x70) + 0x20) != (int *)0x0) {
            iVar60 = **(int **)(*(long *)(pcVar40 + 0x70) + 0x20);
          }
          if (iVar44 < iVar60) {
            iVar44 = iVar60;
          }
          if (*(int *)(pcVar57 + 0x84) == 0) {
            pcVar45 = *(char **)(lVar36 + 0x38);
            if ((pcVar45 == "nth_value") || (pcVar45 == "first_value")) {
              sqlite3VdbeAddOp3(lVar48,0x46,0,*(int *)(pcVar40 + 0x68),0);
              sqlite3VdbeAddOp3(lVar48,0x46,0);
            }
            if (((*(byte *)(lVar36 + 5) & 0x10) != 0) && (*(int *)(pcVar40 + 100) != 0)) {
              sqlite3VdbeAddOp3(lVar48,0x90,*(int *)(pcVar40 + 100),0,0);
              sqlite3VdbeAddOp3(lVar48,0x46,0);
            }
          }
          pcVar40 = *(code **)(pcVar40 + 0x40);
        } while (pcVar40 != (code *)0x0);
        iStack_68 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar44 + (int)param_1[7];
        if (iVar19 != 0) {
          if (param_1[2] != 0) {
            sqlite3ExprCode_part_0(param_1,*(undefined8 *)(pcVar57 + 0x28));
          }
          windowCheckValue(param_1,iVar19,(pcVar57[0x20] == (code)0x59) * '\x03');
        }
        if (iVar20 != 0) {
          if (param_1[2] != 0) {
            sqlite3ExprCode_part_0(param_1,*(undefined8 *)(pcVar57 + 0x30));
          }
          windowCheckValue(param_1,iVar20,(pcVar57[0x20] == (code)0x59) * '\x03' + '\x01');
        }
        cVar12 = pcVar57[0x21];
        if (((pcVar57[0x20] != (code)0x59) && (pcVar57[0x22] == cVar12)) && (iVar19 != 0)) {
          uVar50 = 0x39;
          if (cVar12 != (code)0x56) {
            uVar50 = 0x37;
          }
          iVar44 = *(int *)(local_1e8 + 0x98);
          if (iVar44 < *(int *)(local_1e8 + 0x9c)) {
            *(int *)(local_1e8 + 0x98) = iVar44 + 1;
            puVar52 = (undefined1 *)((long)iVar44 * 0x18 + *(long *)(local_1e8 + 0x90));
            *puVar52 = uVar50;
            *(undefined2 *)(puVar52 + 2) = 0;
            *(int *)(puVar52 + 4) = iVar19;
            *(undefined4 *)(puVar52 + 8) = 0;
            *(int *)(puVar52 + 0xc) = iVar20;
            *(undefined8 *)(puVar52 + 0x10) = 0;
            puVar52[1] = 0;
          }
          else {
            iVar44 = growOp3(local_1e8,uVar50,iVar19,0,iVar20);
          }
          windowAggFinal_isra_0(param_1,pcVar57,0);
          sqlite3VdbeAddOp3(local_1e8,0x26,iVar6,1,0);
          local_48 = CONCAT44(local_48._4_4_,local_198);
          iStack_58 = local_180;
          iStack_50 = local_188;
          windowReturnOneRow(&local_88);
          sqlite3VdbeAddOp3(local_1e8,0x90,iVar6,0,0);
          sqlite3VdbeAddOp3(local_1e8,0xb,0,iVar17,0);
          if (iVar44 < 0) {
            iVar44 = *(int *)(local_1e8 + 0x98) + -1;
          }
          if (*(char *)(*(long *)local_1e8 + 99) == '\0') {
            puVar52 = (undefined1 *)((long)iVar44 * 0x18 + *(long *)(local_1e8 + 0x90));
          }
          else {
            puVar52 = &dummy_68;
          }
          *(int *)(puVar52 + 8) = *(int *)(local_1e8 + 0x98);
          cVar12 = pcVar57[0x21];
        }
        local_1c0 = &local_88;
        if (cVar12 == (code)0x56) {
          if ((pcVar57[0x20] != (code)0x59) && (iVar20 != 0)) {
            sqlite3VdbeAddOp3(local_1e8,0x6b,iVar19,iVar20,iVar19);
            cVar12 = pcVar57[0x21];
            goto LAB_00470fac;
          }
LAB_004721f6:
          sqlite3VdbeAddOp3(local_1e8,0x26,iVar22,1,0);
        }
        else {
LAB_00470fac:
          if (cVar12 != (code)0x5a) goto LAB_004721f6;
        }
        sqlite3VdbeAddOp3(local_1e8,0x26,iVar6,1,0);
        sqlite3VdbeAddOp3(local_1e8,0x26,iVar18,1,0);
        if ((local_140 != 0) && (piVar33 != (int *)0x0)) {
          sqlite3VdbeAddOp3(local_1e8,0x4e,local_110,local_140,*piVar33 + -1);
          sqlite3VdbeAddOp3(local_1e8,0x4e,local_140,local_180,*piVar33 + -1);
          sqlite3VdbeAddOp3(local_1e8,0x4e,local_140,local_188,*piVar33 + -1);
          sqlite3VdbeAddOp3(local_1e8,0x4e,local_140,local_198,*piVar33 + -1);
        }
        sqlite3VdbeAddOp3(local_1e8,0xb,0,iVar17,0);
        if (iVar26 < 0) {
          iVar26 = *(int *)(local_1e8 + 0x98) + -1;
        }
        puVar52 = &dummy_68;
        if (*(char *)(*(long *)local_1e8 + 99) == '\0') {
          puVar52 = (undefined1 *)(*(long *)(local_1e8 + 0x90) + (long)iVar26 * 0x18);
        }
        *(int *)(puVar52 + 8) = *(int *)(local_1e8 + 0x98);
        if (local_140 != 0) {
          windowIfNewPeer(param_1,piVar33,local_110,local_140,iVar17);
        }
        if (pcVar57[0x21] == (code)0x56) {
          local_48 = CONCAT44(local_48._4_4_,local_198);
          iStack_58 = local_180;
          iStack_50 = local_188;
          windowCodeOp(local_1c0,3,0,0);
          if (pcVar57[0x22] == (code)0x5a) goto LAB_004723f9;
          if (pcVar57[0x20] == (code)0x59) {
            local_140 = *(int *)((long)param_1 + 0x44);
            uVar23 = *(undefined4 *)(local_1e8 + 0x98);
            *(int *)((long)param_1 + 0x44) = local_140 + -1;
            windowCodeRangeTest(local_1c0,0x39,iVar6,iVar20,iVar18);
            windowCodeOp(local_1c0,2,iVar19,0);
            windowCodeOp(local_1c0,1,0,0);
            sqlite3VdbeAddOp3(local_1e8,0xb,0,uVar23,0);
            lVar48 = *(long *)(local_1e8 + 0x18);
LAB_0047384d:
            if (*(int *)(lVar48 + 0x44) + *(int *)(lVar48 + 0x48) < 0) {
              resizeResolveLabel(lVar48,local_1e8);
              lVar48 = *(long *)(local_1e8 + 0x18);
            }
            else {
              *(undefined4 *)(*(long *)(lVar48 + 0x50) + (long)-local_140 * 4) =
                   *(undefined4 *)(local_1e8 + 0x98);
            }
          }
          else {
            windowCodeOp(local_1c0,1,iVar20,0);
            windowCodeOp(local_1c0,2,iVar19,0);
            lVar48 = *(long *)(local_1e8 + 0x18);
          }
        }
        else {
          if (pcVar57[0x22] == (code)0x58) {
            if (pcVar57[0x21] == (code)0x58) {
              cVar12 = pcVar57[0x20];
              local_48 = CONCAT44(local_48._4_4_,local_198);
              iStack_58 = local_180;
              iStack_50 = local_188;
              windowCodeOp(local_1c0,3,iVar20,0);
              if (cVar12 == (code)0x59) {
                windowCodeOp(local_1c0,2,iVar19,0);
                windowCodeOp(local_1c0,1,0,0);
                lVar48 = *(long *)(local_1e8 + 0x18);
                goto LAB_00471192;
              }
            }
            else {
              local_48 = CONCAT44(local_48._4_4_,local_198);
              iStack_58 = local_180;
              iStack_50 = local_188;
              windowCodeOp(local_1c0,3,iVar20,0);
            }
          }
          else {
            local_48 = CONCAT44(local_48._4_4_,local_198);
            iStack_58 = local_180;
            iStack_50 = local_188;
            windowCodeOp(local_1c0,3,0,0);
            if (pcVar57[0x22] == (code)0x5a) {
LAB_004723f9:
              lVar48 = *(long *)(local_1e8 + 0x18);
              goto LAB_00471192;
            }
            if (pcVar57[0x20] == (code)0x59) {
              if (iVar20 != 0) {
                local_140 = *(int *)((long)param_1 + 0x44);
                uVar23 = *(undefined4 *)(local_1e8 + 0x98);
                *(int *)((long)param_1 + 0x44) = local_140 + -1;
                windowCodeRangeTest(local_1c0,0x39,iVar6,iVar20,iVar18);
                windowCodeOp(local_1c0,1,0,0);
                windowCodeOp(local_1c0,2,iVar19,0);
                sqlite3VdbeAddOp3(local_1e8,0xb,0,uVar23,0);
                lVar48 = *(long *)(local_1e8 + 0x18);
                goto LAB_0047384d;
              }
            }
            else if (iVar20 != 0) {
              iVar26 = *(int *)(local_1e8 + 0x98);
              if (iVar26 < *(int *)(local_1e8 + 0x9c)) {
                *(int *)(local_1e8 + 0x98) = iVar26 + 1;
                puVar47 = (undefined4 *)((long)iVar26 * 0x18 + *(long *)(local_1e8 + 0x90));
                *(undefined8 *)(puVar47 + 2) = 0x100000000;
                puVar47[1] = iVar20;
                *(undefined8 *)(puVar47 + 4) = 0;
                *puVar47 = 0x31;
              }
              else {
                iVar26 = growOp3(local_1e8,0x31,iVar20,0,1);
              }
              windowCodeOp(local_1c0,1,0,0);
              windowCodeOp(local_1c0,2,iVar19,0);
              if (iVar26 < 0) {
                iVar26 = *(int *)(local_1e8 + 0x98) + -1;
              }
              if (*(char *)(*(long *)local_1e8 + 99) == '\0') {
                puVar52 = (undefined1 *)((long)iVar26 * 0x18 + *(long *)(local_1e8 + 0x90));
              }
              else {
                puVar52 = &dummy_68;
              }
              *(int *)(puVar52 + 8) = *(int *)(local_1e8 + 0x98);
              goto LAB_004723f9;
            }
          }
          windowCodeOp(local_1c0,1,0,0);
          windowCodeOp(local_1c0,2,iVar19,0);
          lVar48 = *(long *)(local_1e8 + 0x18);
        }
LAB_00471192:
        if (*(int *)(lVar48 + 0x44) + *(int *)(lVar48 + 0x48) < 0) {
          resizeResolveLabel(lVar48,local_1e8);
        }
        else {
          *(undefined4 *)(*(long *)(lVar48 + 0x50) + (long)(int)-local_13c * 4) =
               *(undefined4 *)(local_1e8 + 0x98);
        }
        sqlite3WhereEnd(lVar34);
        local_178 = *(int *)(local_1e8 + 0x98);
        iVar22 = 0;
        iVar26 = local_178;
        if (*(long *)(pcVar57 + 0x10) != 0) {
          if (local_178 < *(int *)(local_1e8 + 0x9c)) {
            *(int *)(local_1e8 + 0x98) = local_178 + 1;
            puVar37 = (undefined8 *)((long)local_178 * 0x18 + *(long *)(local_1e8 + 0x90));
            *(undefined4 *)((long)puVar37 + 0xc) = 0;
            *(int *)(puVar37 + 1) = iVar21;
            puVar37[2] = 0;
            *puVar37 = 0x46;
          }
          else {
            local_178 = growOp3(local_1e8,0x46,0,iVar21,0);
          }
          iVar26 = *(int *)(local_1e8 + 0x98);
          if (iVar46 < 0) {
            iVar46 = iVar26 + -1;
          }
          puVar52 = &dummy_68;
          if (*(char *)(*(long *)local_1e8 + 99) == '\0') {
            puVar52 = (undefined1 *)((long)iVar46 * 0x18 + *(long *)(local_1e8 + 0x90));
          }
          *(int *)(puVar52 + 8) = iVar26;
          iVar22 = local_178;
        }
        local_178 = iVar22;
        uStack_60._0_4_ = 0;
        if (iVar26 < *(int *)(local_1e8 + 0x9c)) {
          *(int *)(local_1e8 + 0x98) = iVar26 + 1;
          lVar34 = (long)iVar26;
          lVar48 = *(long *)(local_1e8 + 0x90);
          *(int *)(lVar48 + 4 + lVar34 * 0x18) = iVar24;
          *(undefined8 *)(lVar48 + 8 + lVar34 * 0x18) = 0;
          *(undefined8 *)(lVar48 + 0x10 + lVar34 * 0x18) = 0;
          *(undefined4 *)(lVar48 + lVar34 * 0x18) = 0x26;
        }
        else {
          iVar26 = growOp3(local_1e8,0x26,iVar24,0,0);
        }
        if (pcVar57[0x22] == (code)0x58) {
          if (pcVar57[0x21] == (code)0x58) {
            cVar12 = pcVar57[0x20];
            local_48 = CONCAT44(local_48._4_4_,local_198);
            iStack_58 = local_180;
            iStack_50 = local_188;
            windowCodeOp(local_1c0,3,iVar20,0);
            if (cVar12 == (code)0x59) {
              windowCodeOp(local_1c0,2,iVar19,0);
            }
          }
          else {
            local_48 = CONCAT44(local_48._4_4_,local_198);
            iStack_58 = local_180;
            iStack_50 = local_188;
            windowCodeOp(local_1c0,3,iVar20,0);
          }
          windowCodeOp(local_1c0,1,0,0);
          iVar24 = *(int *)(local_1e8 + 0x98);
          lVar48 = *(long *)local_1e8;
        }
        else {
          local_48 = CONCAT44(local_48._4_4_,local_198);
          if (pcVar57[0x21] == (code)0x56) {
            iStack_58 = local_180;
            iStack_50 = local_188;
            windowCodeOp(local_1c0,3,0,0);
            uVar23 = *(undefined4 *)(local_1e8 + 0x98);
            if (pcVar57[0x20] == (code)0x59) {
              iVar24 = windowCodeOp(local_1c0,2,iVar19,1);
              local_1a8 = windowCodeOp(local_1c0,1,0,1);
            }
            else if (pcVar57[0x22] == (code)0x5a) {
              local_1a8 = windowCodeOp(local_1c0,1,iVar19,1);
              iVar24 = windowCodeOp(local_1c0,2,0,1);
            }
            else {
              local_1a8 = windowCodeOp(local_1c0,1,iVar20,1);
              iVar24 = windowCodeOp(local_1c0,2,iVar19,1);
            }
            sqlite3VdbeAddOp3(local_1e8,0xb,0,uVar23,0);
            iVar22 = *(int *)(local_1e8 + 0x98);
            if (iVar24 < 0) {
              iVar24 = iVar22 + -1;
            }
            if (*(char *)(*(long *)local_1e8 + 99) == '\0') {
              puVar52 = (undefined1 *)((long)iVar24 * 0x18 + *(long *)(local_1e8 + 0x90));
            }
            else {
              puVar52 = &dummy_68;
            }
            *(int *)(puVar52 + 8) = iVar22;
            iVar17 = windowCodeOp(local_1c0,1,0,1);
            sqlite3VdbeAddOp3(local_1e8,0xb,0,iVar22,0);
            iVar24 = *(int *)(local_1e8 + 0x98);
            if ((int)local_1a8 < 0) {
              local_1a8 = iVar24 + -1;
            }
            lVar48 = *(long *)local_1e8;
            if (*(char *)(lVar48 + 99) == '\0') {
              lVar34 = *(long *)(local_1e8 + 0x90);
              if (iVar17 < 0) {
                iVar17 = iVar24 + -1;
              }
              *(int *)((long)(int)local_1a8 * 0x18 + lVar34 + 8) = iVar24;
              puVar52 = (undefined1 *)((long)iVar17 * 0x18 + lVar34);
            }
            else {
              puVar52 = &dummy_68;
              DAT_004db508 = iVar24;
            }
          }
          else {
            iStack_58 = local_180;
            iStack_50 = local_188;
            windowCodeOp(local_1c0,3,0,0);
            uVar23 = *(undefined4 *)(local_1e8 + 0x98);
            iVar22 = windowCodeOp(local_1c0,1,0,1);
            windowCodeOp(local_1c0,2,iVar19,0);
            sqlite3VdbeAddOp3(local_1e8,0xb,0,uVar23,0);
            iVar24 = *(int *)(local_1e8 + 0x98);
            if (iVar22 < 0) {
              iVar22 = iVar24 + -1;
            }
            lVar48 = *(long *)local_1e8;
            if (*(char *)(lVar48 + 99) == '\0') {
              puVar52 = (undefined1 *)((long)iVar22 * 0x18 + *(long *)(local_1e8 + 0x90));
            }
            else {
              puVar52 = &dummy_68;
            }
          }
          *(int *)(puVar52 + 8) = iVar24;
        }
        iVar22 = iVar24 + -1;
        if (-1 < iVar26) {
          iVar22 = iVar26;
        }
        puVar52 = &dummy_68;
        if (*(char *)(lVar48 + 99) == '\0') {
          puVar52 = (undefined1 *)(*(long *)(local_1e8 + 0x90) + (long)iVar22 * 0x18);
        }
        *(int *)(puVar52 + 8) = iVar24;
        sqlite3VdbeAddOp3(local_1e8,0x90,iVar6,0,0);
        if (*(long *)(pcVar57 + 0x10) != 0) {
          if (*(int *)(pcVar57 + 0x84) != 0) {
            sqlite3VdbeAddOp3(local_1e8,0x46,1,*(int *)(pcVar57 + 0x84),0);
            sqlite3VdbeAddOp3(local_1e8,0x46,0,*(int *)(pcVar57 + 0x88),0);
          }
          if (local_178 < 0) {
            local_178 = *(int *)(local_1e8 + 0x98) + -1;
          }
          puVar52 = &dummy_68;
          if (*(char *)(*(long *)local_1e8 + 99) == '\0') {
            puVar52 = (undefined1 *)((long)local_178 * 0x18 + *(long *)(local_1e8 + 0x90));
          }
          *(int *)(puVar52 + 4) = *(int *)(local_1e8 + 0x98);
          sqlite3VdbeAddOp3(local_1e8,0x42,iVar21,0,0);
        }
        sqlite3VdbeAddOp3(plVar31,0xb,0,uVar15,0);
        lVar48 = plVar31[3];
        if (*(int *)(lVar48 + 0x44) + *(int *)(lVar48 + 0x48) < 0) {
          resizeResolveLabel(lVar48,plVar31);
        }
        else {
          *(int *)(*(long *)(lVar48 + 0x50) + (long)-iVar28 * 4) = (int)plVar31[0x13];
        }
        local_d0._8_4_ = 0;
        local_e8 = local_1c8;
        local_e0._0_4_ = uVar51;
        local_d0._0_4_ = iVar14;
        local_f3 = local_1f0;
        selectInnerLoop(param_1,param_2,0xffffffff,&local_e8,&local_f4,param_3,iVar28 - 2U,uVar15);
        lVar48 = plVar31[3];
        local_1b0 = local_e8;
        local_178 = local_e0._0_4_;
        iVar14 = local_d0._0_4_;
        if (*(int *)(lVar48 + 0x44) + *(int *)(lVar48 + 0x48) < 0) {
          resizeResolveLabel(lVar48,plVar31);
        }
        else {
          *(int *)(*(long *)(lVar48 + 0x50) + (long)(int)~(iVar28 - 2U) * 4) = (int)plVar31[0x13];
        }
        sqlite3VdbeAddOp3(plVar31,0x42,iVar25,0,0);
        lVar48 = plVar31[3];
        uVar15 = ~uVar15;
        local_1b8 = 0;
        lVar34 = 0;
        if (-1 < *(int *)(lVar48 + 0x44) + *(int *)(lVar48 + 0x48)) goto LAB_004715bd;
LAB_00472acb:
        resizeResolveLabel(lVar48,plVar31);
      }
LAB_004715cf:
      if (local_1f0 == '\x03') {
        sqlite3VdbeExplain(param_1,0,"USE TEMP B-TREE FOR %s","DISTINCT");
      }
      if (local_1b0 != (uint *)0x0) {
        pcVar45 = "ORDER BY";
        if (0 < local_178) {
          pcVar45 = "RIGHT PART OF ORDER BY";
        }
        sqlite3VdbeExplain(param_1,0,"USE TEMP B-TREE FOR %s",pcVar45);
        local_e8 = local_1b0;
        local_e0._0_4_ = local_178;
        local_d0._0_4_ = iVar14;
        generateSortTail(param_1,param_2,&local_e8,(int)*plVar10,param_3);
      }
      lVar48 = plVar31[3];
      if (*(int *)(lVar48 + 0x44) + *(int *)(lVar48 + 0x48) < 0) {
        resizeResolveLabel(lVar48,plVar31);
      }
      else {
        *(int *)(*(long *)(lVar48 + 0x50) + (long)-iVar16 * 4) = (int)plVar31[0x13];
      }
      iVar14 = (int)param_1[6];
      bVar62 = *(byte *)((long)plVar9 + 99);
      uVar29 = (ulong)(0 < iVar14);
      goto LAB_00471688;
    }
LAB_004702f6:
    uVar29 = multiSelect(param_1,param_2,param_3);
    if (*(long *)(param_2 + 0x58) != 0) goto LAB_0046f844;
    iVar14 = (int)param_1[0x23];
    iVar16 = 0;
    if (iVar14 != 0) {
      plVar31 = (long *)param_1[2];
      if (iVar14 < 0) {
        iVar14 = (int)plVar31[0x13] + -1;
      }
      puVar52 = &dummy_68;
      if (*(char *)(*plVar31 + 99) == '\0') {
        puVar52 = (undefined1 *)((long)iVar14 * 0x18 + plVar31[0x12]);
      }
      goto LAB_0046fa23;
    }
  }
  else {
LAB_0046f9e0:
    *(uint *)(param_1 + 6) = uVar15;
    uVar29 = 1;
LAB_0046f9e8:
    iVar14 = (int)param_1[0x23];
    iVar16 = 0;
    if (iVar14 != 0) {
      plVar31 = (long *)param_1[2];
      if (iVar14 < 0) {
        iVar14 = (int)plVar31[0x13] + -1;
      }
      puVar52 = &dummy_68;
      if (*(char *)(*plVar31 + 99) == '\0') {
        puVar52 = (undefined1 *)(plVar31[0x12] + (long)iVar14 * 0x18);
      }
LAB_0046fa23:
      iVar16 = *(int *)(puVar52 + 8);
    }
  }
  *(int *)(param_1 + 0x23) = iVar16;
LAB_0046f844:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar29;
}

