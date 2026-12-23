
ulong sqlite3Select(long *param_1,long param_2,byte *param_3)

{
  int iVar1;
  int iVar2;
  char cVar3;
  byte bVar4;
  short sVar5;
  bool bVar6;
  int iVar7;
  int iVar8;
  uint uVar9;
  uint uVar10;
  undefined4 uVar11;
  int iVar12;
  long *plVar13;
  long *plVar14;
  undefined8 uVar15;
  int *piVar16;
  undefined8 *puVar17;
  undefined8 uVar18;
  char *pcVar19;
  uint uVar20;
  undefined1 *puVar21;
  uint *puVar22;
  undefined2 *puVar23;
  byte *pbVar24;
  long lVar25;
  uint *puVar26;
  int *piVar27;
  undefined4 *puVar28;
  short *psVar29;
  undefined1 *puVar30;
  uint uVar31;
  int *piVar32;
  long lVar33;
  ulong uVar34;
  uint *puVar35;
  ulong uVar36;
  long lVar37;
  long lVar38;
  long lVar39;
  int iVar40;
  int iVar41;
  uint uVar42;
  int iVar43;
  long lVar44;
  ulong uVar45;
  char cVar46;
  long local_178;
  undefined4 local_170;
  undefined8 local_150;
  uint local_148;
  uint *local_138;
  undefined8 local_120;
  undefined8 local_118;
  undefined1 *local_110;
  undefined8 local_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  undefined8 uStack_f0;
  long local_e8;
  uint *local_e0;
  undefined8 uStack_d8;
  undefined8 uStack_d0;
  ulong local_c8;
  ulong local_c0;
  undefined8 uStack_b8;
  undefined1 local_a4;
  char local_a3;
  int local_a0;
  undefined4 local_9c;
  long *local_98;
  code *pcStack_90;
  code *local_88;
  code *pcStack_80;
  ulong local_78;
  undefined8 *local_70;
  
  plVar13 = (long *)param_1[2];
  lVar39 = *param_1;
  local_e8 = 0;
  if (plVar13 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(lVar39 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar13 = (long *)sqlite3VdbeCreate(param_1);
  }
  if (((param_2 == 0) || (*(char *)(lVar39 + 99) != '\0')) || ((int)param_1[6] != 0)) {
    return 1;
  }
  lVar25 = *param_1;
  if (((*(code **)(lVar25 + 0x1f0) != (code *)0x0) && (*(char *)(lVar25 + 0xc5) == '\0')) &&
     (*(char *)((long)param_1 + 0x10c) == '\0')) {
    uVar10 = (**(code **)(lVar25 + 0x1f0))(*(undefined8 *)(lVar25 + 0x1f8),0x15,0,0,0,param_1[0x2a])
    ;
    if (uVar10 == 1) {
      uVar11 = 0x17;
      pcVar19 = "not authorized";
LAB_0108cea4:
      sqlite3ErrorMsg(param_1,pcVar19);
      *(undefined4 *)(param_1 + 3) = uVar11;
      return 1;
    }
    if ((uVar10 & 0xfffffffd) != 0) {
      uVar11 = 1;
      pcVar19 = "authorizer malfunction";
      goto LAB_0108cea4;
    }
    if (uVar10 != 0) {
      return 1;
    }
  }
  if (*param_3 < 7) {
    lVar25 = *(long *)(param_2 + 0x48);
    if (lVar25 != 0) {
      if (*param_1 == 0) {
        plVar14 = (long *)sqlite3Malloc(0x18);
      }
      else {
        plVar14 = (long *)sqlite3DbMallocRawNN(*param_1,0x18);
      }
      if (plVar14 == (long *)0x0) {
        exprListDeleteNN(*param_1,lVar25);
      }
      else {
        *plVar14 = param_1[0x30];
        param_1[0x30] = (long)plVar14;
        plVar14[1] = lVar25;
        plVar14[2] = (long)sqlite3ExprListDelete;
      }
      *(undefined8 *)(param_2 + 0x48) = 0;
    }
    *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) & 0xfffffffe | 0x400000;
  }
  sqlite3SelectPrep(param_1,param_2,0);
  if (((int)param_1[6] == 0) && (*(char *)(lVar39 + 99) == '\0')) {
    if ((*(uint *)(param_2 + 4) >> 0x17 & 1) != 0) {
      puVar26 = *(uint **)(param_2 + 0x28);
      if (1 < (int)*puVar26) {
        uVar36 = 1;
        do {
          if (*(long **)(puVar26 + 10) == *(long **)(puVar26 + uVar36 * 0x1c + 10)) {
            lVar25 = *(long *)(puVar26 + 8);
            lVar37 = *(long *)(puVar26 + uVar36 * 0x1c + 8);
            if (lVar25 == 0) {
              if (lVar37 == 0) {
                lVar25 = **(long **)(puVar26 + 10);
LAB_0108cf18:
                sqlite3ErrorMsg(param_1,"target object/alias may not appear in FROM clause: %s",
                                lVar25);
                goto LAB_0108cf5c;
              }
            }
            else if (lVar37 != 0) {
              lVar38 = 0;
              do {
                bVar4 = *(byte *)(lVar25 + lVar38);
                if (bVar4 == *(byte *)(lVar37 + lVar38)) {
                  if (bVar4 == 0) goto LAB_0108cf18;
                }
                else if (sqlite3UpperToLower[bVar4] !=
                         sqlite3UpperToLower[*(byte *)(lVar37 + lVar38)]) break;
                lVar38 = lVar38 + 1;
              } while( true );
            }
          }
          uVar36 = uVar36 + 1;
        } while (uVar36 != *puVar26);
      }
      *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) & 0xff7fffff;
    }
    if (*param_3 == 9) {
      sqlite3GenerateColumnNames(param_1,param_2);
    }
    iVar7 = sqlite3WindowRewrite(param_1,param_2);
    if (iVar7 == 0) {
      piVar32 = *(int **)(param_2 + 0x28);
      uStack_d8 = 0;
      local_e0 = (uint *)0x0;
      local_c8 = 0;
      uStack_d0 = 0;
      uStack_b8 = 0;
      local_c0 = 0;
      if (*(long *)(param_2 + 0x50) == 0) {
        uVar10 = *(uint *)(param_2 + 4) >> 3 & 1;
        puVar26 = *(uint **)(param_2 + 0x48);
        iVar7 = 0;
        do {
          if (*piVar32 <= iVar7) {
            local_e0 = puVar26;
            if (((*(char **)(param_2 + 0x30) != (char *)0x0) && (**(char **)(param_2 + 0x30) == ',')
                ) && (-1 < *(char *)(lVar39 + 0x5d))) {
              propagateConstants(param_1,param_2);
            }
            if (*piVar32 < 1) goto LAB_0108d628;
            lVar37 = 0;
            lVar25 = 0;
            goto LAB_0108d1d8;
          }
          puVar17 = *(undefined8 **)(piVar32 + (long)iVar7 * 0x1c + 10);
          lVar25 = *(long *)(piVar32 + (long)iVar7 * 0x1c + 0xc);
          if ((((*(byte *)(piVar32 + (long)iVar7 * 0x1c + 0x11) >> 3 & 1) != 0) &&
              (iVar8 = sqlite3ExprImpliesNonNullRow
                                 (*(undefined8 *)(param_2 + 0x30),piVar32[(long)iVar7 * 0x1c + 0x12]
                                 ), iVar8 != 0)) && ((*(byte *)(lVar39 + 0x5d) >> 5 & 1) == 0)) {
            iVar8 = piVar32[(long)iVar7 * 0x1c + 0x12];
            *(byte *)(piVar32 + (long)iVar7 * 0x1c + 0x11) =
                 *(byte *)(piVar32 + (long)iVar7 * 0x1c + 0x11) & 0xd7;
            unsetJoinExpr(*(undefined8 *)(param_2 + 0x30),iVar8);
          }
          if (lVar25 != 0) {
            sVar5 = *(short *)((long)puVar17 + 0x36);
            if (**(int **)(lVar25 + 0x20) != (int)sVar5) {
              sqlite3ErrorMsg(param_1,"expected %d columns for \'%s\' but got %d",(long)sVar5,
                              *puVar17);
              goto LAB_0108cf5c;
            }
            if ((*(uint *)(lVar25 + 4) >> 3 & 1) == 0) {
              if (*(long *)(lVar25 + 0x48) != 0) {
                if ((((*(long *)(param_2 + 0x48) == 0) && (*piVar32 < 2)) ||
                    (((*(uint *)(lVar25 + 4) >> 0x1b & 1) != 0 ||
                     ((*(long *)(lVar25 + 0x60) != 0 || ((*(byte *)(param_2 + 7) >> 3 & 1) != 0)))))
                    ) || ((*(byte *)(lVar39 + 0x5e) >> 2 & 1) != 0)) {
                  if (((iVar7 == 0) && ((*(byte *)(param_2 + 6) >> 2 & 1) != 0)) &&
                     ((*piVar32 == 1 || ((*(byte *)(piVar32 + 0x2d) & 10) != 0)))) {
                    iVar7 = 0;
                    goto LAB_0108d03c;
                  }
                }
                else {
                  exprListDeleteNN(lVar39);
                  *(undefined8 *)(lVar25 + 0x48) = 0;
                }
              }
              iVar8 = flattenSubquery(param_1,param_2,iVar7,uVar10);
              if (iVar8 != 0) {
                if ((int)param_1[6] != 0) goto LAB_0108cf5c;
                iVar7 = -1;
              }
              if (*(char *)(lVar39 + 99) != '\0') goto LAB_0108cf5c;
              piVar32 = *(int **)(param_2 + 0x28);
              if (8 < *param_3) {
                puVar26 = *(uint **)(param_2 + 0x48);
              }
            }
          }
LAB_0108d03c:
          iVar7 = iVar7 + 1;
        } while (*(long *)(param_2 + 0x50) == 0);
      }
      uVar36 = multiSelect(param_1,param_2,param_3);
      if (*(long *)(param_2 + 0x58) == 0) {
        sqlite3VdbeExplainPop(param_1);
        return uVar36 & 0xffffffff;
      }
      return uVar36;
    }
  }
  goto LAB_0108cf5c;
LAB_0108d1d8:
  do {
    if ((*(long *)((long)piVar32 + lVar37 + 0x60) == 0) &&
       (lVar38 = *(long *)((long)piVar32 + lVar37 + 0x18), lVar38 != 0)) {
      sqlite3AuthCheck(param_1,0x14,lVar38,"",*(undefined8 *)((long)piVar32 + lVar37 + 0x10));
    }
    lVar38 = *(long *)((long)piVar32 + lVar37 + 0x30);
    if (lVar38 != 0) {
      local_98 = (long *)((ulong)local_98 & 0xffffffff00000000);
      heightOfSelect(param_2,&local_98);
      *(int *)((long)param_1 + 0x114) = *(int *)((long)param_1 + 0x114) + (int)local_98;
      if (((*(byte *)(lVar39 + 0x5d) >> 4 & 1) == 0) &&
         (((*(ushort *)((long)piVar32 + lVar37 + 0x45) >> 7 & 1) == 0 ||
          ((piVar27 = *(int **)((long)piVar32 + lVar37 + 0x70),
           *(char *)((long)piVar27 + 0x12) != '\0' && (*piVar27 < 2)))))) {
        pushDownWhereTerms(param_1,lVar38,*(undefined8 *)(param_2 + 0x30),
                           *(undefined4 *)((long)piVar32 + lVar37 + 0x48),
                           *(byte *)((long)piVar32 + lVar37 + 0x44) >> 5 & 1);
      }
      lVar33 = param_1[0x2a];
      param_1[0x2a] = *(long *)((long)piVar32 + lVar37 + 0x18);
      if (((lVar37 == 0) && ((*piVar32 == 1 || ((*(byte *)(piVar32 + 0x2d) & 10) != 0)))) &&
         (((*(ushort *)((long)piVar32 + 0x45) >> 7 & 1) == 0 ||
          (*(char *)(*(long *)(piVar32 + 0x1c) + 0x12) != '\0')))) {
        iVar8 = (int)plVar13[0x13];
        iVar7 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar7;
        piVar32[0xf] = iVar7;
        sqlite3VdbeAddOp3(plVar13,0xd,iVar7,0,iVar8 + 1);
        piVar32[0xe] = iVar8 + 1;
        local_120 = (long *)CONCAT71(local_120._1_7_,0xd);
        local_108 = 0;
        local_120 = (long *)CONCAT44(piVar32[0xf],(undefined4)local_120);
        local_118 = (int *)0x0;
        local_110 = (undefined1 *)((ulong)local_110 & 0xffffffff00000000);
        sqlite3VdbeExplain(param_1,1,"CO-ROUTINE %!S",piVar32 + 2);
        sqlite3Select(param_1,lVar38,&local_120);
        *(undefined2 *)(*(long *)(piVar32 + 10) + 0x3a) = *(undefined2 *)(lVar38 + 2);
        *(ushort *)((long)piVar32 + 0x45) = *(ushort *)((long)piVar32 + 0x45) | 0x10;
        piVar32[0x10] = local_118._4_4_;
        sqlite3VdbeEndCoroutine(plVar13,piVar32[0xf]);
        puVar21 = &sqlite3VdbeGetOp_dummy;
        if (*(char *)(*plVar13 + 99) == '\0') {
          iVar7 = (int)plVar13[0x13] + -1;
          if (-1 < iVar8) {
            iVar7 = iVar8;
          }
          puVar21 = (undefined1 *)(plVar13[0x12] + (long)iVar7 * 0x18);
        }
        *(int *)(puVar21 + 8) = (int)plVar13[0x13];
        *(undefined1 *)((long)param_1 + 0x1f) = 0;
        *(undefined4 *)(param_1 + 5) = 0;
      }
      else if (((*(ushort *)((long)piVar32 + lVar37 + 0x45) >> 7 & 1) == 0) ||
              (lVar44 = *(long *)((long)piVar32 + lVar37 + 0x70), *(int *)(lVar44 + 4) < 1)) {
        lVar44 = isSelfJoinView(piVar32,(long)piVar32 + lVar37 + 8);
        if (lVar44 == 0) {
          iVar7 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = iVar7;
          *(int *)((long)piVar32 + lVar37 + 0x3c) = iVar7;
          iVar7 = sqlite3VdbeAddOp2(plVar13,0x46,0);
          *(int *)((long)piVar32 + lVar37 + 0x38) = iVar7 + 1;
          iVar8 = 0;
          if ((*(byte *)((long)piVar32 + lVar37 + 0x45) >> 3 & 1) == 0) {
            iVar8 = sqlite3VdbeAddOp0(plVar13,0x11);
          }
          local_120 = (long *)CONCAT71(local_120._1_7_,0xc);
          local_108 = 0;
          local_120 = (long *)CONCAT44(*(undefined4 *)((long)piVar32 + lVar37 + 0x48),
                                       (undefined4)local_120);
          local_118 = (int *)0x0;
          local_110 = (undefined1 *)((ulong)local_110 & 0xffffffff00000000);
          sqlite3VdbeExplain(param_1,1,"MATERIALIZE %!S",(long)piVar32 + lVar37 + 8);
          sqlite3Select(param_1,lVar38,&local_120);
          *(undefined2 *)(*(long *)((long)piVar32 + lVar37 + 0x28) + 0x3a) =
               *(undefined2 *)(lVar38 + 2);
          if (iVar8 != 0) {
            puVar21 = &sqlite3VdbeGetOp_dummy;
            if (*(char *)(*plVar13 + 99) == '\0') {
              iVar40 = (int)plVar13[0x13] + -1;
              if (-1 < iVar8) {
                iVar40 = iVar8;
              }
              puVar21 = (undefined1 *)(plVar13[0x12] + (long)iVar40 * 0x18);
            }
            *(int *)(puVar21 + 8) = (int)plVar13[0x13];
          }
          uVar11 = sqlite3VdbeAddOp1(plVar13,0x42,*(undefined4 *)((long)piVar32 + lVar37 + 0x3c));
          if (iVar7 < 0) {
            iVar7 = (int)plVar13[0x13] + -1;
          }
          puVar21 = &sqlite3VdbeGetOp_dummy;
          if (*(char *)(*plVar13 + 99) == '\0') {
            puVar21 = (undefined1 *)(plVar13[0x12] + (long)iVar7 * 0x18);
          }
          *(undefined4 *)(puVar21 + 4) = uVar11;
          *(undefined1 *)((long)param_1 + 0x1f) = 0;
          *(undefined4 *)(param_1 + 5) = 0;
          if ((*(ushort *)((long)piVar32 + lVar37 + 0x45) & 0x88) == 0x80) {
            lVar44 = *(long *)((long)piVar32 + lVar37 + 0x70);
            *(undefined8 *)(lVar44 + 4) = *(undefined8 *)((long)piVar32 + lVar37 + 0x38);
            *(undefined4 *)(lVar44 + 0xc) = *(undefined4 *)((long)piVar32 + lVar37 + 0x48);
            *(undefined2 *)(lVar44 + 0x10) = *(undefined2 *)(lVar38 + 2);
          }
        }
        else {
          if (*(int *)(lVar44 + 0x30) != 0) {
            sqlite3VdbeAddOp2(plVar13,0xc,*(undefined4 *)(lVar44 + 0x34));
          }
          sqlite3VdbeAddOp2(plVar13,0x70,*(undefined4 *)((long)piVar32 + lVar37 + 0x48),
                            *(undefined4 *)(lVar44 + 0x40));
          *(undefined2 *)(lVar38 + 2) = *(undefined2 *)(*(long *)(lVar44 + 0x28) + 2);
        }
      }
      else {
        sqlite3VdbeAddOp2(plVar13,0xc,*(undefined4 *)(lVar44 + 8));
        if (*(int *)((long)piVar32 + lVar37 + 0x48) != *(int *)(lVar44 + 0xc)) {
          sqlite3VdbeAddOp2(plVar13,0x70);
        }
        *(undefined2 *)(lVar38 + 2) = *(undefined2 *)(lVar44 + 0x10);
      }
      if (*(char *)(lVar39 + 99) != '\0') goto LAB_0108cf5c;
      local_98 = (long *)((ulong)local_98 & 0xffffffff00000000);
      heightOfSelect(param_2,&local_98);
      *(int *)((long)param_1 + 0x114) = *(int *)((long)param_1 + 0x114) - (int)local_98;
      param_1[0x2a] = lVar33;
    }
    lVar25 = lVar25 + 1;
    lVar37 = lVar37 + 0x70;
  } while (lVar25 < *piVar32);
  puVar26 = local_e0;
LAB_0108d628:
  piVar27 = *(int **)(param_2 + 0x20);
  local_150 = *(undefined8 *)(param_2 + 0x30);
  local_138 = *(uint **)(param_2 + 0x38);
  lVar25 = *(long *)(param_2 + 0x40);
  uVar20 = *(uint *)(param_2 + 4) & 1;
  local_a4 = (undefined1)uVar20;
  if ((((*(uint *)(param_2 + 4) & 9) == 1) &&
      (iVar7 = sqlite3ExprListCompare(puVar26,piVar27,0xffffffff), iVar7 == 0)) &&
     (*(long *)(param_2 + 0x70) == 0)) {
    *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) & 0xfffffffe;
    local_138 = (uint *)sqlite3ExprListDup(lVar39,piVar27,0);
    *(uint **)(param_2 + 0x38) = local_138;
    *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 8;
  }
  if (puVar26 == (uint *)0x0) {
    uVar9 = 0xffffffff;
  }
  else {
    uVar15 = sqlite3KeyInfoFromExprList(param_1,puVar26,0,*piVar27);
    iVar7 = *(int *)((long)param_1 + 0x34);
    uStack_d8 = CONCAT44(iVar7,(int)uStack_d8);
    *(int *)((long)param_1 + 0x34) = iVar7 + 1;
    uVar9 = sqlite3VdbeAddOp4(plVar13,0x73,iVar7,*puVar26 + *piVar27 + 1,0,uVar15,0xfffffff7);
  }
  local_c8 = CONCAT44(local_c8._4_4_,uVar9);
  if (*param_3 == 0xc) {
    sqlite3VdbeAddOp2(plVar13,0x73,*(undefined4 *)(param_3 + 4),*piVar27);
  }
  iVar7 = *(int *)((long)param_1 + 0x44) + -1;
  *(int *)((long)param_1 + 0x44) = iVar7;
  if ((*(byte *)(param_2 + 5) >> 6 & 1) == 0) {
    *(undefined2 *)(param_2 + 2) = 0x140;
  }
  computeLimitRegisters(param_1,param_2);
  if ((*(int *)(param_2 + 8) == 0) && (-1 < (int)uVar9)) {
    if (*(char *)(*plVar13 + 99) == '\0') {
      puVar21 = (undefined1 *)(plVar13[0x12] + (ulong)uVar9 * 0x18);
    }
    else {
      puVar21 = &sqlite3VdbeGetOp_dummy;
    }
    *puVar21 = 0x75;
    local_c0 = local_c0 | 0x100000000;
  }
  if ((*(byte *)(param_2 + 4) & 1) == 0) {
    cVar46 = '\0';
  }
  else {
    iVar8 = *(int *)((long)param_1 + 0x34);
    *(int *)((long)param_1 + 0x34) = iVar8 + 1;
    local_a0 = iVar8;
    uVar15 = sqlite3KeyInfoFromExprList(param_1,*(undefined8 *)(param_2 + 0x20),0,0);
    local_9c = sqlite3VdbeAddOp4(plVar13,0x73,iVar8,0,0,uVar15,0xfffffff7);
    if (0 < (int)*(uint *)(plVar13 + 0x13)) {
      *(undefined2 *)(plVar13[0x12] + (ulong)*(uint *)(plVar13 + 0x13) * 0x18 + -0x16) = 8;
    }
    cVar46 = '\x03';
  }
  local_a3 = cVar46;
  if ((uVar10 == 0) && (local_138 == (uint *)0x0)) {
    uVar42 = *(uint *)(param_2 + 4);
    lVar25 = *(long *)(param_2 + 0x70);
    uVar10 = 0;
    if (uVar20 != 0) {
      uVar10 = 0x100;
    }
    if (lVar25 != 0) {
      sqlite3WindowCodeInit(param_1,param_2);
    }
    lVar37 = sqlite3WhereBegin(param_1,piVar32,local_150,puVar26,*(undefined8 *)(param_2 + 0x20),
                               uVar42 & 0x4000 | uVar10,(long)*(short *)(param_2 + 2));
    if (lVar37 == 0) goto LAB_0108cf5c;
    if (*(short *)(lVar37 + 0x46) < *(short *)(param_2 + 2)) {
      *(short *)(param_2 + 2) = *(short *)(lVar37 + 0x46);
    }
    if (uVar20 != 0) {
      cVar3 = *(char *)(lVar37 + 0x43);
      if (cVar3 != '\0') {
        local_a3 = cVar3;
        cVar46 = cVar3;
      }
    }
    if (puVar26 == (uint *)0x0) {
LAB_0108dca4:
      if (-1 < (int)uVar9) {
        sqlite3VdbeChangeToNoop(plVar13,uVar9);
      }
    }
    else {
      uStack_d8 = CONCAT44(uStack_d8._4_4_,(int)*(char *)(lVar37 + 0x41));
      if ((*(byte *)(lVar37 + 0x44) >> 2 & 1) == 0) {
        puVar28 = (undefined4 *)(lVar37 + 0x30);
      }
      else {
        puVar28 = (undefined4 *)(lVar37 + (ulong)*(byte *)(lVar37 + 0x40) * 0x60 + 0x308);
      }
      local_c0 = CONCAT44(local_c0._4_4_,*puVar28);
      if (*puVar26 == (int)*(char *)(lVar37 + 0x41)) {
        local_e0 = (uint *)0x0;
        goto LAB_0108dca4;
      }
    }
    if (lVar25 == 0) {
      selectInnerLoop(param_1,param_2,0xffffffff,&local_e0,&local_a4,param_3,
                      *(undefined4 *)(lVar37 + 0x30),*(undefined4 *)(lVar37 + 0x34));
      sqlite3WhereEnd(lVar37);
    }
    else {
      iVar1 = *(int *)((long)param_1 + 0x44);
      iVar40 = (int)param_1[7] + 1;
      iVar8 = iVar1 + -3;
      *(int *)((long)param_1 + 0x44) = iVar8;
      *(int *)(param_1 + 7) = iVar40;
      sqlite3WindowCodeStep(param_1,param_2,lVar37,iVar40,iVar1 + -1);
      sqlite3VdbeAddOp2(plVar13,0xb,0,iVar8);
      sqlite3VdbeResolveLabel(plVar13,iVar1 + -1);
      local_c0 = local_c0 & 0xffffffff00000000;
      selectInnerLoop(param_1,param_2,0xffffffff,&local_e0,&local_a4,param_3,iVar1 + -2,iVar8);
      sqlite3VdbeResolveLabel(plVar13,iVar1 + -2);
      sqlite3VdbeAddOp1(plVar13,0x42,iVar40);
LAB_0108e830:
      sqlite3VdbeResolveLabel(plVar13,iVar8);
    }
    if (cVar46 == '\x03') {
      sqlite3VdbeExplain(param_1,0,"USE TEMP B-TREE FOR %s","DISTINCT");
    }
    if (local_e0 != (uint *)0x0) {
      pcVar19 = "RIGHT PART OF ORDER BY";
      if ((int)uStack_d8 < 1) {
        pcVar19 = "ORDER BY";
      }
      sqlite3VdbeExplain(param_1,0,"USE TEMP B-TREE FOR %s",pcVar19);
      generateSortTail(param_1,param_2,&local_e0,*piVar27,param_3);
    }
    sqlite3VdbeResolveLabel(plVar13,iVar7);
    uVar36 = (ulong)(0 < (int)param_1[6]);
  }
  else {
    if (local_138 == (uint *)0x0) {
      *(undefined2 *)(param_2 + 2) = 0;
LAB_0108da40:
      bVar6 = true;
    }
    else {
      puVar35 = *(uint **)(param_2 + 0x20);
      uVar10 = *puVar35;
      uVar36 = (ulong)uVar10;
      if (0 < (int)uVar10) {
        puVar22 = puVar35 + 2;
        if (uVar10 == 1) {
          iVar8 = 1;
        }
        else {
          uVar34 = uVar36 & 0x7ffffffe;
          puVar22 = puVar22 + uVar34 * 6;
          iVar8 = uVar10 - (int)uVar34;
          uVar45 = uVar36 & 0x7ffffffe;
          puVar23 = (undefined2 *)((long)puVar35 + 0x36);
          do {
            uVar45 = uVar45 - 2;
            puVar23[-0xc] = 0;
            *puVar23 = 0;
            puVar23 = puVar23 + 0x18;
          } while (uVar45 != 0);
          if (uVar34 == uVar36) goto LAB_0108d960;
        }
        uVar10 = iVar8 + 1;
        puVar23 = (undefined2 *)((long)puVar22 + 0x16);
        do {
          uVar10 = uVar10 - 1;
          *puVar23 = 0;
          puVar23 = puVar23 + 0xc;
        } while (1 < uVar10);
      }
LAB_0108d960:
      puVar35 = local_138 + 2;
      uVar10 = *local_138;
      uVar36 = (ulong)uVar10;
      if (0 < (int)uVar10) {
        if (uVar10 == 1) {
          iVar8 = 1;
        }
        else {
          uVar34 = uVar36 & 0x7ffffffe;
          puVar35 = puVar35 + uVar34 * 6;
          iVar8 = uVar10 - (int)uVar34;
          uVar45 = uVar36 & 0x7ffffffe;
          pbVar24 = (byte *)((long)local_138 + 0x36);
          do {
            uVar45 = uVar45 - 2;
            pbVar24[-0x18] = 0;
            pbVar24[-0x17] = 0;
            pbVar24[0] = 0;
            pbVar24[1] = 0;
            pbVar24 = pbVar24 + 0x30;
          } while (uVar45 != 0);
          if (uVar34 == uVar36) goto LAB_0108d9c8;
        }
        uVar10 = iVar8 + 1;
        pbVar24 = (byte *)((long)puVar35 + 0x16);
        do {
          uVar10 = uVar10 - 1;
          pbVar24[0] = 0;
          pbVar24[1] = 0;
          pbVar24 = pbVar24 + 0x18;
        } while (1 < uVar10);
      }
LAB_0108d9c8:
      if (0x42 < *(short *)(param_2 + 2)) {
        *(undefined2 *)(param_2 + 2) = 0x42;
      }
      if (puVar26 == (uint *)0x0) goto LAB_0108da40;
      uVar10 = *local_138;
      uVar36 = (ulong)uVar10;
      if (uVar10 != *puVar26) goto LAB_0108da40;
      if (0 < (int)uVar10) {
        puVar35 = puVar26;
        puVar22 = local_138;
        do {
          puVar22 = puVar22 + 6;
          puVar35 = puVar35 + 6;
          uVar36 = uVar36 - 1;
          *(byte *)puVar22 = (byte)*puVar35 & 1;
        } while (uVar36 != 0);
      }
      iVar8 = sqlite3ExprListCompare(local_138,puVar26,0xffffffff);
      bVar6 = iVar8 != 0;
    }
    iVar8 = *(int *)((long)param_1 + 0x44) + -1;
    *(int *)((long)param_1 + 0x44) = iVar8;
    puVar21 = (undefined1 *)sqlite3DbMallocZero(lVar39,0x40);
    if (puVar21 != (undefined1 *)0x0) {
      sqlite3ParserAddCleanup(param_1,agginfoFree,puVar21);
    }
    if (*(char *)(lVar39 + 99) == '\0') {
      *(undefined4 *)(puVar21 + 0x3c) = *(undefined4 *)(param_2 + 0x10);
      uStack_100 = 0;
      local_108 = 0;
      uStack_f0 = 0;
      local_f8 = 0;
      *(int *)(puVar21 + 0x10) = (int)param_1[7] + 1;
      uVar10 = 0;
      if (local_138 != (uint *)0x0) {
        uVar10 = *local_138;
      }
      *(uint *)(puVar21 + 0xc) = uVar10;
      *(uint **)(puVar21 + 0x18) = local_138;
      local_120 = param_1;
      local_118 = piVar32;
      local_110 = puVar21;
      sqlite3ExprAnalyzeAggList(&local_120,piVar27);
      sqlite3ExprAnalyzeAggList(&local_120,puVar26);
      if (lVar25 != 0) {
        if (local_138 != (uint *)0x0) {
          local_88 = (code *)0x0;
          pcStack_80 = (code *)0x0;
          pcStack_90 = havingToWhereExprCb;
          local_78 = 0;
          if (*(long *)(param_2 + 0x40) != 0) {
            local_98 = param_1;
            local_70 = (undefined8 *)param_2;
            walkExpr(&local_98);
          }
          local_150 = *(undefined8 *)(param_2 + 0x30);
        }
        local_88 = sqlite3WalkerDepthIncrease;
        pcStack_80 = sqlite3WalkerDepthDecrease;
        local_70 = &local_120;
        local_78 = local_78 & 0xffffffff00000000;
        local_98 = (long *)0x0;
        pcStack_90 = analyzeAggregate;
        walkExpr(&local_98,lVar25);
      }
      *(undefined4 *)(puVar21 + 0x2c) = *(undefined4 *)(puVar21 + 0x28);
      if (((*(long *)(param_2 + 0x38) == 0) && (*(long *)(param_2 + 0x40) == 0)) &&
         (*(int *)(puVar21 + 0x38) == 1)) {
        uVar10 = minMaxQuery(lVar39,**(undefined8 **)(puVar21 + 0x30),&local_e8);
        uVar10 = uVar10 & 0xff;
      }
      else {
        uVar10 = 0;
      }
      uVar36 = (ulong)*(uint *)(puVar21 + 0x38);
      if (0 < (int)*(uint *)(puVar21 + 0x38)) {
        lVar38 = 0;
        lVar37 = 0;
        uVar9 = (uint)local_f8;
        do {
          lVar33 = *(long *)(*(long *)(puVar21 + 0x30) + lVar38);
          local_f8 = CONCAT44(local_f8._4_4_,uVar9) | 0x20000;
          sqlite3ExprAnalyzeAggList(&local_120,*(undefined8 *)(lVar33 + 0x20));
          if ((*(byte *)(lVar33 + 7) & 1) != 0) {
            sqlite3ExprAnalyzeAggregates
                      (&local_120,*(undefined8 *)(*(long *)(lVar33 + 0x40) + 0x48));
          }
          uVar36 = (ulong)*(int *)(puVar21 + 0x38);
          lVar37 = lVar37 + 1;
          lVar38 = lVar38 + 0x20;
          uVar9 = (uint)local_f8 & 0xfffdffff;
          local_f8 = local_f8 & 0xfffffffffffdffff;
        } while (lVar37 < (long)uVar36);
      }
      lVar37 = param_1[7];
      *(int *)(puVar21 + 0x14) = (int)lVar37;
      if (*(char *)(lVar39 + 99) == '\0') {
        iVar40 = (int)uVar36;
        if (local_138 == (uint *)0x0) {
          puVar17 = (undefined8 *)isSimpleCount(param_2,puVar21);
          if (puVar17 == (undefined8 *)0x0) {
            if (*(int *)(puVar21 + 0x2c) == 0) {
              if ((iVar40 != 1) || (*(int *)((long)*(long **)(puVar21 + 0x30) + 0x14) < 0)) {
LAB_0108e73c:
                iVar40 = 0;
                goto LAB_0108e740;
              }
              iVar40 = 0;
              lVar37 = *(long *)(**(long **)(puVar21 + 0x30) + 0x20);
              uVar20 = 0;
              if (lVar37 != 0) {
                uVar20 = 0x500;
              }
            }
            else {
              if (iVar40 < 1) {
                uVar45 = 0;
LAB_0108e714:
                if ((int)uVar45 != iVar40) goto LAB_0108e73c;
              }
              else {
                uVar45 = 0;
                plVar14 = (long *)(*(long *)(puVar21 + 0x30) + 8);
                do {
                  if (((*(byte *)(plVar14[-1] + 7) & 1) == 0) &&
                     ((*(byte *)(*plVar14 + 4) >> 5 & 1) != 0)) goto LAB_0108e714;
                  uVar45 = uVar45 + 1;
                  plVar14 = plVar14 + 4;
                } while ((uVar36 & 0xffffffff) != uVar45);
              }
              iVar40 = (int)lVar37 + 1;
              *(int *)(param_1 + 7) = iVar40;
              sqlite3VdbeAddOp2(plVar13,0x46,0,iVar40);
LAB_0108e740:
              lVar37 = 0;
              uVar20 = 0;
            }
            resetAccumulator(param_1,puVar21);
            lVar37 = sqlite3WhereBegin(param_1,piVar32,local_150,local_e8,lVar37,uVar20 | uVar10,0);
            if (lVar37 == 0) goto LAB_0108cf5c;
            cVar3 = *(char *)(lVar37 + 0x43);
            updateAccumulator(param_1,iVar40,puVar21,cVar3);
            if (cVar3 != '\0') {
              fixDistinctOpenEph(param_1,cVar3,*(undefined4 *)(*(long *)(puVar21 + 0x30) + 0x14),
                                 *(undefined4 *)(*(long *)(puVar21 + 0x30) + 0x18));
            }
            if (iVar40 != 0) {
              sqlite3VdbeAddOp2(plVar13,0x46,1,iVar40);
            }
            if (uVar10 != 0) {
              sqlite3WhereMinMaxOptEarlyOut(plVar13,lVar37);
            }
            sqlite3WhereEnd(lVar37);
            finalizeAggFunctions(param_1,puVar21);
          }
          else {
            if (puVar17[0xc] == 0) {
              iVar40 = -0x8000;
            }
            else {
              iVar40 = -1;
              plVar14 = (long *)(*(long *)(*param_1 + 0x20) + 0x18);
              do {
                lVar37 = *plVar14;
                iVar40 = iVar40 + 1;
                plVar14 = plVar14 + 4;
              } while (lVar37 != puVar17[0xc]);
            }
            iVar1 = *(int *)((long)param_1 + 0x34);
            *(int *)((long)param_1 + 0x34) = iVar1 + 1;
            uVar11 = *(undefined4 *)(puVar17 + 5);
            sqlite3CodeVerifySchema(param_1,iVar40);
            sqlite3TableLock(param_1,iVar40,*(undefined4 *)(puVar17 + 5),0,*puVar17);
            if (*(char *)(puVar17 + 6) < '\0') {
              for (lVar37 = puVar17[2]; (lVar37 != 0 && ((*(ushort *)(lVar37 + 99) & 3) != 2));
                  lVar37 = *(long *)(lVar37 + 0x28)) {
              }
            }
            else {
              lVar37 = 0;
            }
            if ((*(ushort *)(*(long *)(param_2 + 0x28) + 0x45) & 1) == 0) {
              for (lVar38 = puVar17[2]; lVar38 != 0; lVar38 = *(long *)(lVar38 + 0x28)) {
                if ((*(ushort *)(lVar38 + 99) >> 2 & 1) == 0) {
                  if (((*(short *)(lVar38 + 0x5c) < *(short *)((long)puVar17 + 0x3c)) &&
                      (*(long *)(lVar38 + 0x48) == 0)) &&
                     ((lVar37 == 0 || (*(short *)(lVar38 + 0x5c) < *(short *)(lVar37 + 0x5c))))) {
                    lVar37 = lVar38;
                  }
                }
              }
            }
            if (lVar37 == 0) {
              sqlite3VdbeAddOp4Int(plVar13,100,iVar1,uVar11,iVar40,1);
            }
            else {
              uVar11 = *(undefined4 *)(lVar37 + 0x58);
              lVar38 = sqlite3KeyInfoOfIndex(param_1,lVar37);
              sqlite3VdbeAddOp4Int(plVar13,100,iVar1,uVar11,iVar40,1);
              if (lVar38 != 0) {
                sqlite3VdbeChangeP4(plVar13,0xffffffff,lVar38,0xfffffff7);
              }
            }
            sqlite3VdbeAddOp2(plVar13,0x60,iVar1,*(undefined4 *)(*(long *)(puVar21 + 0x30) + 0x10));
            sqlite3VdbeAddOp1(plVar13,0x78,iVar1);
            explainSimpleCount(param_1,puVar17,lVar37);
          }
          local_e0 = (uint *)0x0;
          sqlite3ExprIfFalse(param_1,lVar25,iVar8,0x10);
          selectInnerLoop(param_1,param_2,0xffffffff,0,0,param_3,iVar8,iVar8);
          goto LAB_0108e830;
        }
        if ((((iVar40 == 1) && (-1 < *(int *)((long)*(long **)(puVar21 + 0x30) + 0x14))) &&
            (lVar37 = **(long **)(puVar21 + 0x30), lVar37 != 0)) &&
           (((*(byte *)(lVar37 + 5) >> 3 & 1) == 0 && (*(long *)(lVar37 + 0x20) != 0)))) {
          lVar37 = *(long *)(*(long *)(lVar37 + 0x20) + 8);
          if (lVar37 == 0) {
            uVar15 = 0;
          }
          else {
            uVar15 = exprDup(lVar39,lVar37,0,0);
          }
          uVar18 = sqlite3ExprListDup(lVar39,local_138,0);
          local_178 = sqlite3ExprListAppend(param_1,uVar18,uVar15);
          local_148 = 0;
          if (local_178 != 0) {
            local_148 = 0x500;
          }
        }
        else {
          local_178 = 0;
          local_148 = 0;
        }
        iVar40 = *(int *)((long)param_1 + 0x34);
        *(int *)((long)param_1 + 0x34) = iVar40 + 1;
        *(int *)(puVar21 + 4) = iVar40;
        piVar16 = (int *)sqlite3KeyInfoFromExprList
                                   (param_1,local_138,0,*(undefined4 *)(puVar21 + 0x28));
        uVar11 = sqlite3VdbeAddOp4(plVar13,0x75,*(undefined4 *)(puVar21 + 4),
                                   *(undefined4 *)(puVar21 + 0xc),0,piVar16,0xfffffff7);
        iVar1 = *(int *)((long)param_1 + 0x44);
        iVar2 = (int)param_1[7];
        *(int *)((long)param_1 + 0x44) = iVar1 + -2;
        iVar40 = *local_138 + iVar2 + 4;
        *(uint *)(param_1 + 7) = iVar40 + *local_138;
        sqlite3VdbeAddOp2(plVar13,0x46,0,iVar2 + 2);
        sqlite3VdbeAddOp3(plVar13,0x49,0,iVar2 + 5,*local_138 + iVar2 + 4);
        sqlite3VdbeAddOp2(plVar13,0xc,iVar2 + 4,iVar1 + -2);
        uVar10 = 0x40;
        if (!bVar6) {
          uVar10 = 0x240;
        }
        lVar37 = sqlite3WhereBegin(param_1,piVar32,local_150,local_138,local_178,local_148 | uVar10,
                                   0);
        if (lVar37 == 0) {
          if (local_178 != 0) {
            exprListDeleteNN(lVar39,local_178);
          }
          goto LAB_0108cf5c;
        }
        uVar10 = *local_138;
        cVar3 = *(char *)(lVar37 + 0x43);
        uVar9 = (uint)*(char *)(lVar37 + 0x41);
        if (uVar10 == uVar9) {
          iVar12 = 0;
          iVar41 = 0;
        }
        else {
          pcVar19 = "GROUP BY";
          if ((uVar20 != 0) && (pcVar19 = "DISTINCT", (*(byte *)(param_2 + 4) & 1) != 0)) {
            pcVar19 = "GROUP BY";
          }
          sqlite3VdbeExplain(param_1,0,"USE TEMP B-TREE FOR %s",pcVar19);
          uVar36 = (ulong)*(uint *)(puVar21 + 0x28);
          uVar20 = *local_138;
          uVar42 = uVar20;
          if (0 < (int)*(uint *)(puVar21 + 0x28)) {
            psVar29 = (short *)(*(long *)(puVar21 + 0x20) + 0x1a);
            uVar31 = uVar20;
            do {
              if ((int)uVar31 <= (int)*psVar29) {
                uVar42 = uVar42 + 1;
                uVar31 = uVar31 + 1;
              }
              uVar36 = uVar36 - 1;
              psVar29 = psVar29 + 0x10;
            } while (uVar36 != 0);
          }
          iVar12 = sqlite3GetTempRange(param_1,uVar42);
          sqlite3ExprCodeExprList(param_1,local_138,iVar12,0,0);
          iVar41 = *(int *)(puVar21 + 0x28);
          if (0 < iVar41) {
            lVar33 = 0;
            lVar38 = 0;
            do {
              puVar17 = (undefined8 *)(*(long *)(puVar21 + 0x20) + lVar33);
              if ((int)uVar20 <= (int)*(short *)((long)puVar17 + 0x1a)) {
                sqlite3ExprCodeGetColumnOfTable
                          (plVar13,*puVar17,*(undefined4 *)(puVar17 + 2),
                           (long)*(short *)(puVar17 + 3),uVar20 + iVar12);
                iVar41 = *(int *)(puVar21 + 0x28);
                uVar20 = uVar20 + 1;
              }
              lVar38 = lVar38 + 1;
              lVar33 = lVar33 + 0x20;
            } while (lVar38 < iVar41);
          }
          if (*(char *)((long)param_1 + 0x1f) == '\0') {
            iVar41 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = iVar41;
          }
          else {
            bVar4 = *(char *)((long)param_1 + 0x1f) - 1;
            *(byte *)((long)param_1 + 0x1f) = bVar4;
            iVar41 = *(int *)((long)param_1 + (ulong)bVar4 * 4 + 200);
          }
          sqlite3VdbeAddOp3(plVar13,0x5f,iVar12,uVar42,iVar41);
          sqlite3VdbeAddOp2(plVar13,0x89,*(undefined4 *)(puVar21 + 4),iVar41);
          if (iVar41 != 0) {
            bVar4 = *(byte *)((long)param_1 + 0x1f);
            if (bVar4 < 8) {
              *(byte *)((long)param_1 + 0x1f) = bVar4 + 1;
              *(int *)((long)param_1 + (ulong)bVar4 * 4 + 200) = iVar41;
            }
          }
          if (uVar42 == 1) {
            if (iVar12 != 0) {
              bVar4 = *(byte *)((long)param_1 + 0x1f);
              if (bVar4 < 8) {
                *(byte *)((long)param_1 + 0x1f) = bVar4 + 1;
                *(int *)((long)param_1 + (ulong)bVar4 * 4 + 200) = iVar12;
              }
            }
          }
          else if ((int)param_1[5] < (int)uVar42) {
            *(uint *)(param_1 + 5) = uVar42;
            *(int *)((long)param_1 + 0x2c) = iVar12;
          }
          sqlite3WhereEnd(lVar37);
          iVar41 = *(int *)((long)param_1 + 0x34);
          *(int *)((long)param_1 + 0x34) = iVar41 + 1;
          *(int *)(puVar21 + 8) = iVar41;
          if (*(char *)((long)param_1 + 0x1f) == '\0') {
            iVar12 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = iVar12;
          }
          else {
            bVar4 = *(char *)((long)param_1 + 0x1f) - 1;
            *(byte *)((long)param_1 + 0x1f) = bVar4;
            iVar12 = *(int *)((long)param_1 + (ulong)bVar4 * 4 + 200);
          }
          sqlite3VdbeAddOp3(plVar13,0x77,iVar41,iVar12,uVar42);
          sqlite3VdbeAddOp2(plVar13,0x24,*(undefined4 *)(puVar21 + 4),iVar8);
          puVar21[1] = 1;
        }
        iVar40 = iVar40 + 1;
        if ((bVar6) || ((*(byte *)(lVar39 + 0x5c) >> 2 & 1) != 0)) {
LAB_0108e37c:
          local_170 = (undefined4)plVar13[0x13];
          if (uVar10 != uVar9) {
            sqlite3VdbeAddOp3(plVar13,0x83,*(undefined4 *)(puVar21 + 4),iVar12,iVar41);
          }
        }
        else {
          if ((uVar10 != uVar9) || ((*(byte *)(lVar37 + 0x44) >> 3 & 1) != 0)) {
            local_e0 = (uint *)0x0;
            sqlite3VdbeChangeToNoop(plVar13,local_c8 & 0xffffffff);
            goto LAB_0108e37c;
          }
          local_170 = (undefined4)plVar13[0x13];
        }
        uVar36 = (ulong)*local_138;
        iVar12 = iVar1 + -1;
        if (0 < (int)*local_138) {
          uVar45 = 0;
          lVar38 = 8;
          iVar43 = iVar40;
          do {
            if (uVar10 == uVar9) {
              *puVar21 = 1;
              sqlite3ExprCode(param_1,*(undefined8 *)((long)local_138 + lVar38),iVar43);
            }
            else {
              sqlite3VdbeAddOp3(plVar13,0x5c,iVar41,uVar45 & 0xffffffff,iVar43);
            }
            uVar45 = uVar45 + 1;
            iVar43 = iVar43 + 1;
            lVar38 = lVar38 + 0x18;
            uVar36 = (ulong)(int)*local_138;
          } while ((long)uVar45 < (long)uVar36);
        }
        if (piVar16 != (int *)0x0) {
          *piVar16 = *piVar16 + 1;
        }
        sqlite3VdbeAddOp4(plVar13,0x58,iVar2 + 5,iVar40,uVar36,piVar16,0xfffffff7);
        iVar41 = (int)plVar13[0x13];
        sqlite3VdbeAddOp3(plVar13,0x10,iVar41 + 1,0,iVar41 + 1);
        sqlite3ExprCodeMove(param_1,iVar40,iVar2 + 5,*local_138);
        sqlite3VdbeAddOp2(plVar13,0xc,iVar2 + 3,iVar12);
        sqlite3VdbeAddOp2(plVar13,0x31,iVar2 + 2,iVar8);
        sqlite3VdbeAddOp2(plVar13,0xc,iVar2 + 4,iVar1 + -2);
        if (*(char *)(*plVar13 + 99) == '\0') {
          iVar40 = (int)plVar13[0x13] + -1;
          if (-1 < iVar41) {
            iVar40 = iVar41;
          }
          puVar30 = (undefined1 *)(plVar13[0x12] + (long)iVar40 * 0x18);
        }
        else {
          puVar30 = &sqlite3VdbeGetOp_dummy;
        }
        *(int *)(puVar30 + 8) = (int)plVar13[0x13];
        updateAccumulator(param_1,iVar2 + 1,puVar21,cVar3);
        sqlite3VdbeAddOp2(plVar13,0x46,1,iVar2 + 1);
        if (uVar10 == uVar9) {
          sqlite3WhereEnd(lVar37);
          sqlite3VdbeChangeToNoop(plVar13,uVar11);
        }
        else {
          sqlite3VdbeAddOp2(plVar13,3,*(undefined4 *)(puVar21 + 4),local_170);
        }
        if (local_178 != 0) {
          exprListDeleteNN(lVar39,local_178);
        }
        sqlite3VdbeAddOp2(plVar13,0xc,iVar2 + 3,iVar12);
        sqlite3VdbeGoto(plVar13,iVar8);
        lVar37 = plVar13[0x13];
        sqlite3VdbeAddOp2(plVar13,0x46,1,iVar2 + 2);
        sqlite3VdbeAddOp1(plVar13,0x42,iVar2 + 3);
        sqlite3VdbeResolveLabel(plVar13,iVar12);
        iVar40 = (int)plVar13[0x13];
        sqlite3VdbeAddOp2(plVar13,0x31,iVar2 + 1,iVar40 + 2);
        sqlite3VdbeAddOp1(plVar13,0x42,iVar2 + 3);
        finalizeAggFunctions(param_1,puVar21);
        sqlite3ExprIfFalse(param_1,lVar25,iVar40 + 1,0x10);
        selectInnerLoop(param_1,param_2,0xffffffff,&local_e0,&local_a4,param_3,iVar40 + 1,
                        (int)lVar37);
        sqlite3VdbeAddOp1(plVar13,0x42,iVar2 + 3);
        sqlite3VdbeResolveLabel(plVar13,iVar1 + -2);
        resetAccumulator(param_1,puVar21);
        sqlite3VdbeAddOp2(plVar13,0x46,0,iVar2 + 1);
        sqlite3VdbeAddOp1(plVar13,0x42,iVar2 + 4);
        if (cVar3 != '\0') {
          fixDistinctOpenEph(param_1,cVar3,*(undefined4 *)(*(long *)(puVar21 + 0x30) + 0x14),
                             *(undefined4 *)(*(long *)(puVar21 + 0x30) + 0x18));
        }
        goto LAB_0108e830;
      }
    }
LAB_0108cf5c:
    uVar36 = 1;
  }
  *(uint *)(param_1 + 6) = (int)param_1[6] + (uint)*(byte *)(lVar39 + 99);
  if (local_e8 != 0) {
    exprListDeleteNN(lVar39);
  }
  iVar7 = (int)param_1[0x23];
  uVar11 = 0;
  if (iVar7 != 0) {
    plVar13 = (long *)param_1[2];
    if (iVar7 < 0) {
      iVar7 = (int)plVar13[0x13] + -1;
    }
    if (*(char *)(*plVar13 + 99) == '\0') {
      puVar21 = (undefined1 *)(plVar13[0x12] + (long)iVar7 * 0x18);
    }
    else {
      puVar21 = &sqlite3VdbeGetOp_dummy;
    }
    uVar11 = *(undefined4 *)(puVar21 + 8);
  }
  *(undefined4 *)(param_1 + 0x23) = uVar11;
  return uVar36;
}

