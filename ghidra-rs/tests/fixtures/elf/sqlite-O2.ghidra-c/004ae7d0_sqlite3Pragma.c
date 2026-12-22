
void sqlite3Pragma(long *param_1,undefined8 param_2,long *param_3,undefined8 *param_4,int param_5)

{
  int *piVar1;
  undefined *puVar2;
  byte bVar3;
  char cVar4;
  short sVar5;
  uint uVar6;
  int iVar7;
  int iVar8;
  undefined4 uVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  undefined4 uVar13;
  int iVar14;
  int iVar15;
  byte *pbVar16;
  long lVar17;
  char *pcVar18;
  long *plVar19;
  long lVar20;
  undefined8 uVar21;
  undefined4 *puVar22;
  long lVar23;
  ulong uVar24;
  int *piVar25;
  ulong uVar26;
  long *plVar27;
  long lVar28;
  undefined8 *puVar29;
  size_t sVar30;
  short *psVar31;
  long *plVar32;
  int iVar33;
  uint uVar34;
  char *pcVar35;
  byte *pbVar36;
  char cVar37;
  ushort uVar38;
  byte *pbVar39;
  undefined1 *puVar40;
  int iVar41;
  int *piVar42;
  int iVar43;
  long *plVar44;
  undefined1 uVar45;
  uint uVar46;
  byte *pbVar47;
  undefined8 *puVar48;
  ulong uVar49;
  char *pcVar50;
  char *pcVar51;
  ulong uVar52;
  ushort uVar53;
  int iVar54;
  undefined **ppuVar55;
  undefined8 *puVar56;
  long in_FS_OFFSET;
  bool bVar57;
  undefined8 uVar58;
  long *plVar59;
  char *pcVar60;
  ulong *local_140;
  undefined8 local_130;
  undefined8 *local_120;
  undefined8 *local_100;
  int local_a8;
  int local_a4;
  undefined8 *local_a0;
  long local_98;
  ulong local_90;
  char *local_88 [4];
  long local_68;
  byte *local_60;
  char *local_58;
  undefined8 local_50;
  long local_40;
  
  plVar59 = (long *)*param_1;
  plVar19 = (long *)param_1[2];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (plVar19 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)((long)plVar59 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar19 = (long *)sqlite3VdbeCreate(param_1);
    if (plVar19 == (long *)0x0) goto LAB_004ae9ce;
  }
  *(byte *)((long)plVar19 + 0xce) = *(byte *)((long)plVar19 + 0xce) | 0x20;
  *(undefined4 *)(param_1 + 7) = 2;
  uVar6 = sqlite3TwoPartName(param_1,param_2,param_3,&local_a0);
  uVar24 = (ulong)uVar6;
  if ((uVar6 == 0xffffffff) ||
     (((lVar23 = plVar59[4], uVar6 == 1 && (iVar7 = sqlite3OpenTempDatabase(param_1), iVar7 != 0))
      || (local_a0 == (undefined8 *)0x0)))) goto LAB_004ae9ce;
  plVar44 = plVar59;
  pbVar16 = (byte *)sqlite3DbStrNDup(plVar59,*local_a0,*(undefined4 *)(local_a0 + 1));
  pbVar47 = pbVar16;
  sqlite3Dequote(pbVar16);
  if (pbVar47 == (byte *)0x0) goto LAB_004ae9ce;
  lVar17 = (long)(int)uVar24 * 0x20;
  plVar32 = (long *)(lVar23 + lVar17);
  if (param_5 == 0) {
    pcVar18 = (char *)0x0;
    if (param_4 != (undefined8 *)0x0) {
      pcVar18 = (char *)sqlite3DbStrNDup(plVar44,*param_4,*(undefined4 *)(param_4 + 1));
      sqlite3Dequote(pcVar18);
    }
  }
  else {
    pcVar18 = (char *)sqlite3MPrintf(plVar59,&DAT_004b85e6,param_4);
  }
  lVar23 = 0;
  if ((int)param_3[1] != 0) {
    lVar23 = *plVar32;
  }
  pcVar60 = pcVar18;
  iVar7 = sqlite3AuthCheck(param_1,0x13,pbVar16,pcVar18);
  plVar59 = plVar44;
  if (iVar7 != 0) goto LAB_004ae9aa;
  *(undefined4 *)(plVar44 + 0x51) = 0;
  local_68 = 0;
  local_50 = 0;
  local_60 = pbVar16;
  local_58 = pcVar18;
  uVar6 = sqlite3_file_control(plVar44,lVar23,0xe);
  if (uVar6 == 0) {
    lVar23 = *plVar19;
    if (((*(ushort *)(plVar19 + 0x19) != 0) && (plVar19[0x14] != 0)) &&
       (releaseMemArray_part_0(plVar19[0x14],(uint)*(ushort *)(plVar19 + 0x19) * 2),
       plVar19[0x14] != 0)) {
      sqlite3DbFreeNN(lVar23);
    }
    *(undefined2 *)(plVar19 + 0x19) = 1;
    lVar17 = sqlite3DbMallocRawNN(lVar23,0x70);
    plVar19[0x14] = lVar17;
    if (lVar17 != 0) {
      *(long *)(lVar17 + 0x28) = lVar23;
      *(undefined2 *)(lVar17 + 8) = 1;
      *(undefined4 *)(lVar17 + 0x20) = 0;
      *(long *)(lVar17 + 0x60) = lVar23;
      *(undefined2 *)(lVar17 + 0x40) = 1;
      *(undefined4 *)(lVar17 + 0x58) = 0;
    }
    if (*(char *)(*plVar19 + 99) == '\0') {
      sqlite3VdbeMemSetStr(lVar17,local_68,0xffffffffffffffff,1,0xffffffffffffffff);
    }
    if (local_68 != 0) {
      returnSingleText_part_0(plVar19);
    }
    sqlite3_free(local_68);
    plVar59 = plVar44;
    goto LAB_004ae9aa;
  }
  if (uVar6 != 0xc) {
    if (local_68 != 0) {
      sqlite3ErrorMsg(param_1,&DAT_004b7643);
      sqlite3_free(local_68);
    }
    *(int *)(param_1 + 6) = (int)param_1[6] + 1;
    *(uint *)(param_1 + 3) = uVar6;
    plVar59 = plVar44;
    goto LAB_004ae9aa;
  }
  lVar20 = pragmaLocate(pbVar16);
  plVar59 = plVar44;
  if (lVar20 == 0) goto LAB_004ae9aa;
  bVar3 = *(byte *)(lVar20 + 9);
  if ((bVar3 & 1) != 0) {
    iVar8 = sqlite3ReadSchema(param_1);
    plVar59 = plVar44;
    if (iVar8 != 0) goto LAB_004ae9aa;
    bVar3 = *(byte *)(lVar20 + 9);
  }
  uVar34 = (uint)uVar24;
  uVar49 = 0;
  plVar59 = plVar44;
  if ((bVar3 & 2) == 0) {
    if (((bVar3 & 4) == 0) || (pcVar60 == (char *)0x0)) {
      setPragmaResultColumnNames(plVar19,lVar20);
      plVar59 = plVar44;
      goto LAB_004b0a49;
    }
    pcVar18 = pcVar60;
    switch(*(undefined1 *)(lVar20 + 8)) {
    default:
      goto switchD_004aeaef_caseD_0;
    case 1:
      goto switchD_004aeaef_caseD_1;
    case 2:
      uVar13 = *(undefined4 *)(lVar20 + 0x10);
      uVar6 = 1 << ((byte)uVar24 & 0x1f);
      *(uint *)(plVar19 + 0x1a) = *(uint *)(plVar19 + 0x1a) | uVar6;
      if (uVar34 != 1) goto LAB_004b0952;
      goto LAB_004b0977;
    case 3:
      puVar48 = (undefined8 *)plVar32[1];
      pcVar18 = pcVar60;
      goto LAB_004b081d;
    case 4:
      goto switchD_004aeaef_caseD_4;
    case 6:
      goto switchD_004aeaef_caseD_6;
    case 7:
      goto switchD_004aeaef_caseD_7;
    case 8:
      goto switchD_004aeaef_caseD_8;
    case 9:
      goto switchD_004aeaef_caseD_9;
    case 10:
      goto switchD_004aeaef_caseD_a;
    case 0xc:
      goto switchD_004aeaef_caseD_c;
    case 0xd:
      uVar6 = 1 << ((byte)uVar24 & 0x1f);
      *(uint *)(plVar19 + 0x1a) = *(uint *)(plVar19 + 0x1a) | uVar6;
      if (uVar34 != 1) goto LAB_004b075c;
      goto LAB_004b0785;
    case 0xe:
      goto switchD_004aeaef_caseD_e;
    case 0xf:
      goto switchD_004aeaef_caseD_f;
    case 0x10:
      goto switchD_004aeaef_caseD_10;
    case 0x11:
      goto switchD_004aeaef_caseD_11;
    case 0x12:
      goto switchD_004aeaef_caseD_12;
    case 0x13:
      goto switchD_004aeaef_caseD_13;
    case 0x14:
      goto switchD_004aeaef_caseD_14;
    case 0x15:
      goto switchD_004aeaef_caseD_15;
    case 0x16:
      lVar23 = *param_3;
      bVar3 = *pbVar16;
      *(undefined4 *)(param_1 + 7) = 6;
      cVar4 = sqlite3UpperToLower[bVar3];
      if (lVar23 == 0) {
        uVar24 = 0xffffffff;
      }
      goto LAB_004b0491;
    case 0x17:
      goto switchD_004aeaef_caseD_17;
    case 0x18:
      lVar23 = **(long **)(plVar32[1] + 8);
      goto LAB_004b03f9;
    case 0x1a:
      goto switchD_004aeaef_caseD_1a;
    case 0x1b:
      goto switchD_004aeaef_caseD_1b;
    case 0x1c:
      goto switchD_004aeaef_caseD_1c;
    case 0x1d:
      goto switchD_004aeaef_caseD_1d;
    case 0x1e:
      goto switchD_004aeaef_caseD_1e;
    case 0x1f:
      puVar48 = (undefined8 *)plVar32[1];
      goto LAB_004b0612;
    case 0x20:
      goto switchD_004aeaef_caseD_20;
    case 0x21:
      puVar48 = (undefined8 *)plVar32[1];
      goto LAB_004b068c;
    case 0x22:
      sqlite3_db_release_memory(plVar44);
      sqlite3DbFreeNN(plVar44,pbVar16);
      break;
    case 0x23:
      goto switchD_004aeaef_caseD_23;
    case 0x24:
      goto switchD_004aeaef_caseD_24;
    case 0x25:
      goto switchD_004aeaef_caseD_25;
    case 0x26:
      goto switchD_004aeaef_caseD_26;
    case 0x27:
      goto switchD_004aeaef_caseD_27;
    case 0x28:
      goto switchD_004aeaef_caseD_28;
    case 0x29:
      goto switchD_004aeaef_caseD_29;
    case 0x2a:
      goto switchD_004aeaef_caseD_2a;
    case 0x2b:
      uVar52 = 0xc;
      if (*param_3 != 0) {
        uVar52 = uVar24 & 0xffffffff;
      }
      goto LAB_004b09b9;
    }
    goto LAB_004ae9c0;
  }
LAB_004b0a49:
  uVar34 = (uint)uVar24;
  plVar44 = plVar59;
  pcVar18 = pcVar60;
  switch(*(undefined1 *)(lVar20 + 8)) {
  default:
    if (pcVar60 != (char *)0x0) {
switchD_004aeaef_caseD_0:
      local_90 = local_90 & 0xffffffff00000000;
      sqlite3GetInt32(pcVar60,&local_90);
      if ((int)(uint)local_90 < 1) {
        plVar59[0x4f] = 0;
        plVar59[0x50] = 0;
        *(undefined4 *)(plVar59 + 0x51) = 0;
        *(undefined4 *)((long)plVar59 + 0x2dc) = 0;
      }
      else {
        plVar59[0x4f] = (long)sqliteDefaultBusyCallback;
        plVar59[0x50] = (long)plVar59;
        *(undefined4 *)(plVar59 + 0x51) = 0;
        *(uint *)((long)plVar59 + 0x2dc) = (uint)local_90;
      }
    }
    returnSingleInt(plVar19,(long)*(int *)((long)plVar59 + 0x2dc));
    break;
  case 1:
    if (pcVar60 != (char *)0x0) {
switchD_004aeaef_caseD_1:
      iVar7 = sqlite3DecOrHexToI64(pcVar60,&local_90);
      plVar59 = plVar44;
      if ((iVar7 == 0) && (-1 < (long)local_90)) {
        uVar6 = (uint)local_90 & 0x7fffffff;
        *(uint *)(plVar44 + 0x5b) = (uint)local_90 & 0x7fffffff;
LAB_004affa8:
        plVar59 = plVar44;
        returnSingleInt(plVar19,uVar6);
        sqlite3DbFreeNN(plVar44,pbVar16);
        goto LAB_004ae9c0;
      }
    }
    lVar23 = (long)(int)plVar59[0x5b];
    goto LAB_004aff55;
  case 2:
    uVar13 = *(undefined4 *)(lVar20 + 0x10);
    uVar6 = 1 << ((byte)uVar24 & 0x1f);
    *(uint *)(plVar19 + 0x1a) = *(uint *)(plVar19 + 0x1a) | uVar6;
    if (uVar34 != 1) {
LAB_004b0952:
      if (*(char *)(*(long *)(*(long *)(*plVar19 + 0x20) + 8 + lVar17) + 0x11) != '\0') {
        *(uint *)((long)plVar19 + 0xd4) = *(uint *)((long)plVar19 + 0xd4) | uVar6;
      }
    }
    if (pcVar60 != (char *)0x0) {
LAB_004b0977:
      if ((*(byte *)(lVar20 + 9) & 8) == 0) {
        lVar23 = sqlite3VdbeAddOpList_constprop_0(plVar19,2,&setCookie_39);
        *(undefined4 *)(lVar23 + 0x20) = uVar13;
        *(uint *)(lVar23 + 4) = uVar34;
        *(uint *)(lVar23 + 0x1c) = uVar34;
        local_90 = local_90 & 0xffffffff00000000;
        sqlite3GetInt32(pcVar60,&local_90);
        *(undefined2 *)(lVar23 + 0x1a) = 1;
        *(uint *)(lVar23 + 0x24) = (uint)local_90;
        goto LAB_004af3c0;
      }
    }
    lVar23 = sqlite3VdbeAddOpList_constprop_0(plVar19,3,readCookie_38);
    *(undefined4 *)(lVar23 + 0x24) = uVar13;
    *(uint *)(lVar23 + 4) = uVar34;
    *(uint *)(lVar23 + 0x1c) = uVar34;
    *(byte *)((long)plVar19 + 0xce) = *(byte *)((long)plVar19 + 0xce) & 0xdf;
    break;
  case 3:
    puVar48 = (undefined8 *)plVar32[1];
    if (pcVar60 != (char *)0x0) {
LAB_004b081d:
      iVar7 = sqlite3StrICmp(pcVar18,"none");
      pcVar60 = pcVar18;
      if (iVar7 == 0) {
LAB_004b277f:
        *(undefined1 *)((long)plVar59 + 0x66) = 0;
        sqlite3BtreeSetAutoVacuum_isra_0(*puVar48,puVar48[1],0);
        goto LAB_004af3c0;
      }
      iVar8 = 1;
      iVar7 = sqlite3StrICmp(pcVar18,"full");
      if (iVar7 == 0) {
LAB_004b2af3:
        *(char *)((long)plVar59 + 0x66) = (char)iVar8;
        uVar6 = iVar8 - 1;
        iVar7 = sqlite3BtreeSetAutoVacuum_isra_0(*puVar48,puVar48[1],iVar8);
        if (iVar7 != 0) goto LAB_004af3c0;
      }
      else {
        iVar7 = sqlite3StrICmp(pcVar18,"incremental");
        if (iVar7 == 0) {
          iVar8 = 2;
          goto LAB_004b2af3;
        }
        local_90 = local_90 & 0xffffffff00000000;
        sqlite3GetInt32(pcVar18,&local_90);
        uVar6 = (uint)local_90;
        if (2 < (uint)local_90) goto LAB_004b277f;
        *(char *)((long)plVar59 + 0x66) = (char)local_90;
        iVar7 = sqlite3BtreeSetAutoVacuum_isra_0(*puVar48,puVar48[1],local_90 & 0xffffffff);
        if ((iVar7 != 0) || (uVar6 = uVar6 - 1, 1 < uVar6)) goto LAB_004af3c0;
      }
      lVar23 = plVar19[0x13];
      lVar20 = sqlite3VdbeAddOpList_constprop_0(plVar19,5,setMeta6_42);
      *(uint *)(lVar20 + 0x6c) = uVar6;
      *(uint *)(lVar20 + 4) = uVar34;
      *(uint *)(lVar20 + 0x1c) = uVar34;
      *(uint *)(lVar20 + 100) = uVar34;
      *(int *)(lVar20 + 0x38) = (int)lVar23 + 4;
      uVar6 = 1 << ((byte)uVar34 & 0x1f);
      *(uint *)(plVar19 + 0x1a) = *(uint *)(plVar19 + 0x1a) | uVar6;
      if ((uVar34 != 1) &&
         (*(char *)(*(long *)(*(long *)(*plVar19 + 0x20) + 8 + lVar17) + 0x11) != '\0')) {
        *(uint *)((long)plVar19 + 0xd4) = *(uint *)((long)plVar19 + 0xd4) | uVar6;
      }
      goto LAB_004af3c0;
    }
    lVar23 = puVar48[1];
    *(undefined8 *)(lVar23 + 8) = *puVar48;
    uVar13 = 0;
    if (*(char *)(lVar23 + 0x21) != '\0') {
      if (*(char *)(lVar23 + 0x22) == '\0') {
        uVar13 = 1;
      }
      else {
        uVar13 = 2;
      }
    }
    returnSingleInt(plVar19,uVar13);
    goto LAB_004b0b1c;
  case 4:
    if (pcVar60 != (char *)0x0) {
switchD_004aeaef_caseD_4:
      uVar24 = *(ulong *)(lVar20 + 0x10);
      if (*(char *)((long)plVar59 + 0x61) == '\0') {
        uVar24 = uVar24 & 0xffffffffffffbfff;
      }
      cVar4 = getSafetyLevel(pcVar60,1,0);
      if (cVar4 == '\0') {
        plVar59[6] = ~uVar24 & plVar59[6];
        if (uVar24 == 0x80000) {
          plVar59[0x5e] = 0;
        }
        else if (((uVar24 & 1) != 0) && (iVar7 = sqlite3StrICmp(pcVar60,"reset"), iVar7 == 0)) {
          sqlite3ResetAllSchemasOfConnection(plVar59);
        }
      }
      else {
        plVar59[6] = uVar24 | plVar59[6];
      }
      sqlite3VdbeAddOp0_isra_0(plVar19,0xa4);
      if (*(char *)((long)plVar59 + 0x61) != '\0') {
        setAllPagerFlags_part_0(plVar59);
      }
      goto LAB_004af3c0;
    }
    setPragmaResultColumnNames(plVar19,lVar20);
    returnSingleInt(plVar19,(plVar59[6] & *(ulong *)(lVar20 + 0x10)) != 0);
    goto LAB_004b0b1c;
  case 6:
    if (pcVar60 != (char *)0x0) {
switchD_004aeaef_caseD_6:
      local_90 = local_90 & 0xffffffff00000000;
      sqlite3GetInt32(pcVar60,&local_90);
      *(uint *)(plVar32[3] + 0x74) = (uint)local_90;
      sqlite3BtreeSetCacheSize_isra_0(*(undefined8 *)plVar32[1],((undefined8 *)plVar32[1])[1]);
      goto LAB_004af3c0;
    }
    returnSingleInt(plVar19,(long)*(int *)(plVar32[3] + 0x74));
    goto LAB_004b0b1c;
  case 7:
    if (pcVar60 != (char *)0x0) {
switchD_004aeaef_caseD_7:
      local_90 = CONCAT44(local_90._4_4_,1);
      iVar8 = sqlite3GetInt32(pcVar60,&local_90);
      iVar7 = (uint)local_90;
      if (iVar8 != 0) {
        sqlite3BtreeSetSpillSize_isra_0
                  (*(undefined8 *)plVar32[1],((undefined8 *)plVar32[1])[1],local_90 & 0xffffffff);
      }
      cVar4 = getSafetyLevel(pcVar60,1,iVar7 != 0);
      uVar24 = plVar59[6] & 0xffffffffffffffdf;
      if (cVar4 != '\0') {
        uVar24 = plVar59[6] | 0x20;
      }
      plVar59[6] = uVar24;
      if (*(char *)((long)plVar59 + 0x61) != '\0') {
        setAllPagerFlags_part_0(plVar59);
      }
      goto LAB_004af3c0;
    }
    uVar24 = 0;
    if ((*(byte *)(plVar59 + 6) & 0x20) != 0) {
      iVar7 = sqlite3BtreeSetSpillSize_isra_0
                        (*(undefined8 *)plVar32[1],((undefined8 *)plVar32[1])[1],0);
      goto LAB_004b0d1d;
    }
    goto LAB_004b0bc1;
  case 8:
    if (pcVar60 != (char *)0x0) {
switchD_004aeaef_caseD_8:
      uVar21 = getSafetyLevel(pcVar60,1,0);
      if ((char)uVar21 == '\0') {
        uVar6 = 4;
        pcVar18 = "%_";
      }
      else {
        pcVar18 = "%_";
      }
      plVar59 = plVar44;
      sqlite3CreateFunc(plVar44,"like",2,1,pcVar18,likeFunc,0,0,0,0,0,uVar21);
      sqlite3CreateFunc(plVar44,"like",3,1,pcVar18,likeFunc,0,0,0,0,0);
      lVar23 = sqlite3FindFunction(plVar44,"like",2,1,0);
      *(uint *)(lVar23 + 4) = *(uint *)(lVar23 + 4) | uVar6;
      lVar23 = sqlite3FindFunction(plVar44,"like",3,1,0);
      *(uint *)(lVar23 + 4) = *(uint *)(lVar23 + 4) | uVar6;
      goto LAB_004af3c0;
    }
    goto LAB_004b0b1c;
  case 9:
switchD_004aeaef_caseD_9:
    *(undefined4 *)(param_1 + 7) = 2;
    plVar44 = (long *)plVar59[0x4d];
    if (plVar44 != (long *)0x0) {
      do {
        sqlite3VdbeMultiLoad(plVar19,1,"is",uVar49,*(undefined8 *)plVar44[2]);
        plVar44 = (long *)*plVar44;
        uVar49 = (ulong)((int)uVar49 + 1);
      } while (plVar44 != (long *)0x0);
    }
    break;
  case 10:
switchD_004aeaef_caseD_a:
    *(undefined4 *)(param_1 + 7) = 1;
    ppuVar55 = &sqlite3azCompileOpt;
    do {
      if (*ppuVar55 == (undefined *)0x0) break;
      ppuVar55 = ppuVar55 + 1;
      sqlite3VdbeLoadString(plVar19,1);
      sqlite3VdbeAddOp3(plVar19,0x52,1,1,0);
    } while (ppuVar55 != &PTR_analyzeAggregate_004d8d28);
    *(byte *)((long)plVar19 + 0xce) = *(byte *)((long)plVar19 + 0xce) & 0xdf;
    break;
  case 0xc:
switchD_004aeaef_caseD_c:
    *(undefined4 *)(param_1 + 7) = 3;
    plVar59 = plVar44;
    if (0 < (int)plVar44[5]) {
      uVar24 = 0;
      do {
        puVar48 = (undefined8 *)(uVar24 * 0x20 + plVar44[4]);
        lVar23 = puVar48[1];
        if (lVar23 != 0) {
          uVar21 = 0x4bbb14;
          lVar23 = **(long **)(lVar23 + 8);
          if (*(char *)(lVar23 + 0x13) == '\0') {
            uVar21 = *(undefined8 *)(lVar23 + 0xd0);
          }
          sqlite3VdbeMultiLoad(plVar19,1,&DAT_004b8644,uVar24 & 0xffffffff,*puVar48,uVar21);
        }
        uVar24 = uVar24 + 1;
      } while ((int)uVar24 < (int)plVar44[5]);
    }
    break;
  case 0xd:
    uVar6 = 1 << ((byte)uVar24 & 0x1f);
    *(uint *)(plVar19 + 0x1a) = *(uint *)(plVar19 + 0x1a) | uVar6;
    if (uVar34 != 1) {
LAB_004b075c:
      if (*(char *)(*(long *)(*(long *)(*plVar19 + 0x20) + 8 + lVar17) + 0x11) != '\0') {
        *(uint *)((long)plVar19 + 0xd4) = *(uint *)((long)plVar19 + 0xd4) | uVar6;
      }
    }
    uVar13 = (undefined4)uVar24;
    if (pcVar60 != (char *)0x0) {
LAB_004b0785:
      local_90 = local_90 & 0xffffffff00000000;
      sqlite3GetInt32(pcVar60,&local_90);
      iVar7 = (uint)local_90;
      if ((int)(uint)local_90 < 0) {
        iVar7 = 0x7fffffff;
        if ((uint)local_90 != -0x80000000) {
          iVar7 = -(uint)local_90;
        }
      }
      sqlite3BeginWriteOperation(param_1,0,uVar24 & 0xffffffff);
      sqlite3VdbeAddOp3(plVar19,0x62,uVar24 & 0xffffffff,3,iVar7);
      *(int *)(plVar32[3] + 0x74) = iVar7;
      sqlite3BtreeSetCacheSize_isra_0(*(undefined8 *)plVar32[1],((undefined8 *)plVar32[1])[1],iVar7)
      ;
      goto LAB_004af3c0;
    }
    *(int *)(param_1 + 7) = (int)param_1[7] + 2;
    lVar23 = sqlite3VdbeAddOpList_constprop_0(plVar19,9,getCacheSize_43);
    *(undefined4 *)(lVar23 + 0x94) = 0xfffff830;
    *(undefined4 *)(lVar23 + 4) = uVar13;
    *(undefined4 *)(lVar23 + 0x1c) = uVar13;
    goto LAB_004b0b1c;
  case 0xe:
    if (pcVar60 != (char *)0x0) {
switchD_004aeaef_caseD_e:
      if ((*(byte *)((long)plVar59 + 0x2c) & 0x40) == 0) {
        ppuVar55 = &encnames_40;
        puVar40 = &DAT_004b85e1;
LAB_004af3f7:
        lVar23 = 0;
        do {
          bVar3 = pcVar60[lVar23];
          if (bVar3 == puVar40[lVar23]) {
            if (bVar3 == 0) {
              cVar4 = *(char *)(ppuVar55 + 1);
              if (*(char *)(ppuVar55 + 1) == '\0') {
                cVar4 = '\x02';
              }
              *(char *)(*(long *)(plVar59[4] + 0x18) + 0x71) = cVar4;
              *(char *)(plVar59 + 0xc) = cVar4;
              plVar19 = plVar59;
              lVar23 = sqlite3FindCollSeq_part_0(plVar59,cVar4,"BINARY",0);
              plVar59[2] = lVar23;
              plVar59 = plVar19;
              goto LAB_004af45b;
            }
          }
          else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[(byte)puVar40[lVar23]])
          goto LAB_004b1618;
          lVar23 = lVar23 + 1;
        } while( true );
      }
      goto LAB_004af3c0;
    }
    iVar7 = sqlite3ReadSchema(param_1);
    if (iVar7 == 0) {
      puVar2 = (&encnames_40)[(ulong)*(byte *)(*param_1 + 0x60) * 2];
      goto joined_r0x004b0d3b;
    }
    goto LAB_004b0b1c;
  case 0xf:
switchD_004aeaef_caseD_f:
    iVar7 = (int)param_1[7];
    uVar24 = (ulong)(iVar7 + 6U);
    *(uint *)(param_1 + 7) = iVar7 + 6U;
    plVar44 = *(long **)(*(long *)(plVar59[4] + 0x18 + lVar17) + 0x10);
    if (plVar44 != (undefined8 *)0x0) {
      do {
        if (pcVar60 == (char *)0x0) {
          do {
            puVar48 = (undefined8 *)plVar44[2];
            plVar44 = (long *)*plVar44;
            if (puVar48 == (undefined8 *)0x0) {
              if (plVar44 == (long *)0x0) goto LAB_004ae9aa;
              puVar48 = (undefined8 *)plVar44[2];
              plVar44 = (long *)*plVar44;
              if (puVar48 != (undefined8 *)0x0) goto LAB_004af00f;
            }
            else {
LAB_004af00f:
              if ((*(char *)((long)puVar48 + 0x3f) == '\0') && (puVar48[9] != 0)) goto LAB_004aeddf;
            }
            if (plVar44 == (undefined8 *)0x0) goto LAB_004ae9aa;
          } while( true );
        }
        puVar48 = (undefined8 *)sqlite3LocateTable(param_1,0,pcVar60);
        if (((puVar48 == (undefined8 *)0x0) || (*(char *)((long)puVar48 + 0x3f) != '\0')) ||
           (puVar48[9] == 0)) break;
        plVar44 = (undefined8 *)0x0;
LAB_004aeddf:
        lVar23 = puVar48[0xc];
        puVar56 = (undefined8 *)plVar59[4];
        if (lVar23 == 0) {
          local_130 = puVar56[-0x20000];
          plVar32 = (long *)param_1[0x14];
          if (plVar32 == (long *)0x0) {
            uVar6 = *(uint *)((long)param_1 + 0x74);
            plVar32 = param_1;
          }
          else {
            uVar6 = *(uint *)((long)plVar32 + 0x74);
          }
          local_120 = (undefined8 *)0xffff8000;
          *(uint *)((long)plVar32 + 0x74) = uVar6 | 1;
          local_140 = (ulong *)0xfffffffffff00000;
LAB_004aee83:
          if (*(char *)(*(long *)(*(long *)(*param_1 + 0x20) + 8 + (long)local_140) + 0x11) != '\0')
          {
            lockTable(param_1,local_120,*(undefined4 *)(puVar48 + 5),0,*puVar48);
          }
        }
        else {
          if (lVar23 == puVar56[3]) {
            local_120 = (undefined8 *)0x0;
            local_140 = (ulong *)0x0;
          }
          else {
            uVar49 = 1;
            puVar29 = puVar56;
            do {
              uVar52 = uVar49;
              puVar56 = puVar29 + 4;
              plVar32 = puVar29 + 7;
              uVar49 = uVar52 + 1;
              puVar29 = puVar56;
            } while (lVar23 != *plVar32);
            local_120 = (undefined8 *)(uVar52 & 0xffffffff);
            local_140 = (ulong *)(uVar52 << 5);
          }
          local_130 = *puVar56;
          plVar32 = (long *)param_1[0x14];
          if ((long *)param_1[0x14] == (long *)0x0) {
            plVar32 = param_1;
          }
          uVar6 = 1 << ((byte)local_120 & 0x1f);
          if ((*(uint *)((long)plVar32 + 0x74) & uVar6) == 0) {
            *(uint *)((long)plVar32 + 0x74) = *(uint *)((long)plVar32 + 0x74) | uVar6;
            if ((int)local_120 != 1) goto LAB_004aee83;
            sqlite3OpenTempDatabase();
          }
          else if ((int)local_120 != 1) goto LAB_004aee83;
        }
        iVar8 = (int)*(short *)((long)puVar48 + 0x36) + (int)uVar24;
        if ((int)param_1[7] < iVar8) {
          *(int *)(param_1 + 7) = iVar8;
        }
        iVar8 = 1;
        sqlite3OpenTable(param_1,0,local_120,puVar48,100);
        sqlite3VdbeLoadString(plVar19,iVar7 + 1,*puVar48);
        lVar23 = puVar48[9];
        if (lVar23 != 0) {
          iVar8 = 1;
          do {
            puVar56 = (undefined8 *)
                      sqlite3FindTable(plVar59,*(undefined8 *)(lVar23 + 0x10),local_130);
            if (puVar56 != (undefined8 *)0x0) {
              local_98 = 0;
              if (((int)local_120 != 1) &&
                 (*(char *)(*(long *)(*(long *)(*param_1 + 0x20) + 8 + (long)local_140) + 0x11) !=
                  '\0')) {
                lockTable(param_1,local_120,*(undefined4 *)(puVar56 + 5),0,*puVar56);
              }
              iVar33 = sqlite3FkLocateIndex_constprop_0(param_1,puVar56,lVar23,&local_98,0);
              lVar17 = local_98;
              if (iVar33 != 0) goto LAB_004ae9aa;
              if (local_98 == 0) {
                sqlite3OpenTable(param_1,iVar8,local_120);
              }
              else {
                sqlite3VdbeAddOp3(plVar19,100,iVar8);
                sqlite3VdbeSetP4KeyInfo(param_1,lVar17);
              }
            }
            lVar23 = *(long *)(lVar23 + 8);
            iVar8 = iVar8 + 1;
          } while (lVar23 != 0);
        }
        if (*(int *)((long)param_1 + 0x34) < iVar8) {
          *(int *)((long)param_1 + 0x34) = iVar8;
        }
        iVar8 = (int)plVar19[0x13];
        if (iVar8 < *(int *)((long)plVar19 + 0x9c)) {
          lVar17 = (long)iVar8;
          iVar33 = iVar8 + 1;
          lVar23 = plVar19[0x12];
          *(int *)(plVar19 + 0x13) = iVar33;
          *(undefined8 *)(lVar23 + lVar17 * 0x18) = 0x26;
          *(undefined8 *)(lVar23 + 8 + lVar17 * 0x18) = 0;
          *(undefined8 *)(lVar23 + 0x10 + lVar17 * 0x18) = 0;
        }
        else {
          iVar8 = growOp3(plVar19,0x26,0,0,0);
          iVar33 = iVar8 + 1;
        }
        lVar23 = puVar48[9];
        if (lVar23 != 0) {
          iVar43 = 1;
          do {
            lVar17 = sqlite3FindTable(plVar59,*(undefined8 *)(lVar23 + 0x10),local_130);
            local_98 = 0;
            local_90 = 0;
            if (lVar17 != 0) {
              sqlite3FkLocateIndex_constprop_0(param_1,lVar17,lVar23,&local_98,&local_90);
            }
            uVar49 = local_90;
            lVar20 = local_98;
            iVar41 = *(int *)(lVar23 + 0x28);
            iVar54 = *(int *)((long)param_1 + 0x44);
            iVar10 = iVar54 + -1;
            *(int *)((long)param_1 + 0x44) = iVar10;
            iVar12 = (int)uVar24 + iVar41;
            if ((int)param_1[7] < iVar12) {
              *(int *)(param_1 + 7) = iVar12;
            }
            lVar28 = 0;
            if (0 < iVar41) {
              do {
                if (uVar49 == 0) {
                  uVar13 = *(undefined4 *)(lVar23 + 0x40 + lVar28 * 0x10);
                }
                else {
                  uVar13 = *(undefined4 *)(uVar49 + lVar28 * 4);
                }
                iVar41 = (int)uVar24 + (int)lVar28;
                lVar28 = lVar28 + 1;
                sqlite3ExprCodeGetColumnOfTable(plVar19,puVar48,0,uVar13,iVar41);
                sqlite3VdbeAddOp3(plVar19,0x32,iVar41,iVar10,0);
                iVar41 = *(int *)(lVar23 + 0x28);
              } while ((int)lVar28 < iVar41);
            }
            if (lVar20 == 0) {
              if (lVar17 != 0) {
                sqlite3VdbeAddOp3(plVar19,0x20,iVar43,(int)plVar19[0x13] + 2,uVar24 & 0xffffffff);
                sqlite3VdbeGoto_isra_0(plVar19,iVar10);
              }
            }
            else {
              uVar21 = sqlite3IndexAffinityStr(plVar59);
              sqlite3VdbeAddOp4(plVar19,0x5f,uVar24 & 0xffffffff,*(undefined4 *)(lVar23 + 0x28),
                                iVar7 + 5,uVar21,iVar41);
              sqlite3VdbeAddOp4Int(plVar19,0x1f,iVar43,iVar10,iVar7 + 5,0);
            }
            if ((*(byte *)(puVar48 + 6) & 0x80) == 0) {
              sqlite3VdbeAddOp3(plVar19,0x85,0,iVar7 + 2,0);
            }
            else {
              sqlite3VdbeAddOp3(plVar19,0x49,0,iVar7 + 2,0);
            }
            sqlite3VdbeMultiLoad(plVar19,iVar7 + 3,&DAT_004b8637,*(undefined8 *)(lVar23 + 0x10));
            sqlite3VdbeAddOp3(plVar19,0x52,iVar7 + 1,4,0);
            lVar17 = plVar19[3];
            if (*(int *)(lVar17 + 0x44) + *(int *)(lVar17 + 0x48) < 0) {
              resizeResolveLabel(lVar17,plVar19);
            }
            else {
              *(int *)(*(long *)(lVar17 + 0x50) + (long)-iVar54 * 4) = (int)plVar19[0x13];
            }
            if (uVar49 != 0) {
              sqlite3DbFreeNN(plVar59,uVar49);
            }
            lVar23 = *(long *)(lVar23 + 8);
            iVar43 = iVar43 + 1;
          } while (lVar23 != 0);
        }
        sqlite3VdbeAddOp3(plVar19,5,0,iVar33,0);
        if (iVar8 < 0) {
          iVar8 = (int)plVar19[0x13] + -1;
        }
        puVar40 = &dummy_68;
        if (*(char *)(*plVar19 + 99) == '\0') {
          puVar40 = (undefined1 *)(plVar19[0x12] + (long)iVar8 * 0x18);
        }
        *(int *)(puVar40 + 8) = (int)plVar19[0x13];
        if (plVar44 == (undefined8 *)0x0) break;
      } while( true );
    }
    break;
  case 0x10:
    if (pcVar60 != (char *)0x0) {
switchD_004aeaef_caseD_10:
      lVar23 = sqlite3FindTable(plVar59,pcVar60,lVar23);
      if (((lVar23 != 0) && (*(char *)(lVar23 + 0x3f) == '\0')) &&
         (lVar17 = *(long *)(lVar23 + 0x48), lVar17 != 0)) {
        if (*(long *)(lVar23 + 0x60) == 0) {
          uVar13 = 0xffff8000;
        }
        else {
          uVar13 = sqlite3SchemaToIndex_part_0(plVar59);
        }
        *(undefined4 *)(param_1 + 7) = 8;
        plVar44 = (long *)param_1[0x14];
        if ((long *)param_1[0x14] == (long *)0x0) {
          plVar44 = param_1;
        }
        sqlite3CodeVerifySchemaAtToplevel(plVar44,uVar13);
        uVar6 = 0;
        do {
          if (0 < *(int *)(lVar17 + 0x28)) {
            uVar24 = (ulong)uVar6;
            piVar25 = (int *)(lVar17 + 0x40);
            iVar7 = 0;
            do {
              bVar3 = *(byte *)(lVar17 + 0x2d);
              if (bVar3 == 9) {
                pcVar18 = "SET DEFAULT";
              }
              else if (bVar3 < 10) {
                pcVar18 = "RESTRICT";
                if ((bVar3 != 7) && (pcVar18 = "NO ACTION", bVar3 == 8)) {
                  pcVar18 = "SET NULL";
                }
              }
              else {
                pcVar18 = "NO ACTION";
                if (bVar3 == 10) {
                  pcVar18 = "CASCADE";
                }
              }
              bVar3 = *(byte *)(lVar17 + 0x2e);
              if (bVar3 == 9) {
                pcVar51 = "SET DEFAULT";
              }
              else if (bVar3 < 10) {
                pcVar51 = "RESTRICT";
                if ((bVar3 != 7) && (pcVar51 = "NO ACTION", bVar3 == 8)) {
                  pcVar51 = "SET NULL";
                }
              }
              else {
                pcVar51 = "NO ACTION";
                if (bVar3 == 10) {
                  pcVar51 = "CASCADE";
                }
              }
              iVar8 = iVar7 + 1;
              sqlite3VdbeMultiLoad
                        (plVar19,1,"iissssss",uVar24 & 0xffffffff,iVar7,
                         *(undefined8 *)(lVar17 + 0x10),
                         *(undefined8 *)((long)*piVar25 * 0x10 + *(long *)(lVar23 + 8)),
                         *(undefined8 *)(piVar25 + 2),pcVar51,pcVar18,&DAT_004b8651);
              piVar25 = piVar25 + 4;
              iVar7 = iVar8;
            } while (iVar8 < *(int *)(lVar17 + 0x28));
            uVar6 = (uint)uVar24;
          }
          lVar17 = *(long *)(lVar17 + 8);
          uVar6 = uVar6 + 1;
        } while (lVar17 != 0);
      }
      goto LAB_004af3c0;
    }
    goto LAB_004b0b1c;
  case 0x11:
switchD_004aeaef_caseD_11:
    bVar3 = *(byte *)((long)plVar59 + 0x2c);
    *(undefined4 *)(param_1 + 7) = 6;
    plVar44 = &sqlite3BuiltinFunctions;
    bVar3 = bVar3 >> 5 & 1;
    do {
      for (lVar23 = *plVar44; lVar23 != 0; lVar23 = *(long *)(lVar23 + 0x40)) {
        pragmaFunclistLine(plVar19,lVar23,1,bVar3);
      }
      plVar44 = plVar44 + 1;
    } while (plVar44 != (long *)&sqlite3WhereTrace);
    for (puVar48 = (undefined8 *)plVar59[0x4a]; puVar48 != (undefined8 *)0x0;
        puVar48 = (undefined8 *)*puVar48) {
      pragmaFunclistLine(plVar19,puVar48[2],0,bVar3);
    }
    break;
  case 0x12:
    if (pcVar60 != (char *)0x0) {
switchD_004aeaef_caseD_12:
      iVar7 = sqlite3DecOrHexToI64(pcVar60,&local_90);
      if ((((iVar7 == 0) && (iVar7 = sqlite3_initialize(), iVar7 == 0)) && (0 < (long)local_90)) &&
         ((mem0._16_8_ == 0 || ((long)local_90 < (long)mem0._16_8_)))) {
        sqlite3_hard_heap_limit64();
      }
    }
    iVar7 = sqlite3_initialize();
    if (iVar7 == 0) {
      lVar23 = mem0._16_8_;
    }
    else {
LAB_004b2cc9:
      lVar23 = -1;
    }
    goto LAB_004aff55;
  case 0x13:
    if (pcVar60 == (char *)0x0) {
LAB_004b0b3b:
      iVar7 = 0x7fffffff;
    }
    else {
switchD_004aeaef_caseD_13:
      iVar7 = sqlite3GetInt32(pcVar60,&local_90);
      if (iVar7 == 0) goto LAB_004b0b3b;
      iVar7 = (uint)local_90;
      if ((int)(uint)local_90 < 1) goto LAB_004b0b3b;
    }
    sqlite3BeginWriteOperation(param_1,0,uVar24 & 0xffffffff);
    sqlite3VdbeAddOp3(plVar19,0x46,iVar7,1,0);
    iVar7 = (int)plVar19[0x13];
    if (iVar7 < *(int *)((long)plVar19 + 0x9c)) {
      *(int *)(plVar19 + 0x13) = iVar7 + 1;
      puVar22 = (undefined4 *)((long)iVar7 * 0x18 + plVar19[0x12]);
      puVar22[1] = (int)uVar24;
      *(undefined8 *)(puVar22 + 2) = 0;
      *(undefined8 *)(puVar22 + 4) = 0;
      *puVar22 = 0x3d;
    }
    else {
      iVar7 = growOp3(plVar19,0x3d,uVar24 & 0xffffffff,0,0);
    }
    sqlite3VdbeAddOp3(plVar19,0x52,1,0,0);
    sqlite3VdbeAddOp3(plVar19,0x54,1,0xffffffff,0);
    sqlite3VdbeAddOp3(plVar19,0x31,1,iVar7,0);
    if (iVar7 < 0) {
      iVar7 = (int)plVar19[0x13] + -1;
    }
    puVar40 = &dummy_68;
    if (*(char *)(*plVar19 + 99) == '\0') {
      puVar40 = (undefined1 *)((long)iVar7 * 0x18 + plVar19[0x12]);
    }
    *(int *)(puVar40 + 8) = (int)plVar19[0x13];
    break;
  case 0x14:
    if (pcVar60 != (char *)0x0) {
switchD_004aeaef_caseD_14:
      lVar17 = sqlite3FindIndex(plVar59,pcVar60,lVar23);
      if (lVar17 == 0) {
        lVar23 = sqlite3LocateTable(param_1,2,pcVar60,lVar23);
        if ((lVar23 != 0) && ((*(byte *)(lVar23 + 0x30) & 0x80) != 0)) {
          for (lVar17 = *(long *)(lVar23 + 0x10); lVar17 != 0; lVar17 = *(long *)(lVar17 + 0x28)) {
            if ((*(byte *)(lVar17 + 99) & 3) == 2) goto LAB_004afdf4;
          }
        }
      }
      else {
LAB_004afdf4:
        if (*(long *)(lVar17 + 0x30) == 0) {
          uVar13 = 0xffff8000;
        }
        else {
          uVar13 = sqlite3SchemaToIndex_part_0(plVar59);
        }
        bVar57 = *(long *)(lVar20 + 0x10) != 0;
        lVar23 = *(long *)(lVar17 + 0x18);
        uVar9 = 3;
        if (bVar57) {
          uVar9 = 6;
        }
        uVar53 = *(ushort *)(lVar17 + 0x60);
        if (!bVar57) {
          uVar53 = *(ushort *)(lVar17 + 0x5e);
        }
        *(undefined4 *)(param_1 + 7) = uVar9;
        plVar44 = (long *)param_1[0x14];
        if ((long *)param_1[0x14] == (long *)0x0) {
          plVar44 = param_1;
        }
        sqlite3CodeVerifySchemaAtToplevel(plVar44,uVar13);
        if (uVar53 != 0) {
          uVar24 = 0;
          do {
            uVar21 = 0;
            sVar5 = *(short *)(*(long *)(lVar17 + 8) + uVar24 * 2);
            if (-1 < sVar5) {
              uVar21 = *(undefined8 *)((long)sVar5 * 0x10 + *(long *)(lVar23 + 8));
            }
            sqlite3VdbeMultiLoad(plVar19,1,&DAT_004b8631,uVar24 & 0xffffffff,(int)sVar5,uVar21);
            if (*(long *)(lVar20 + 0x10) != 0) {
              sqlite3VdbeMultiLoad
                        (plVar19,4,&DAT_004b8636,*(undefined1 *)(*(long *)(lVar17 + 0x38) + uVar24),
                         *(undefined8 *)(*(long *)(lVar17 + 0x40) + uVar24 * 8),
                         (int)uVar24 < (int)(uint)*(ushort *)(lVar17 + 0x5e));
            }
            uVar24 = uVar24 + 1;
            sqlite3VdbeAddOp3(plVar19,0x52,1,(int)param_1[7],0);
          } while ((int)uVar24 < (int)(uint)uVar53);
        }
      }
      goto LAB_004af3c0;
    }
    goto LAB_004b0b1c;
  case 0x15:
    if (pcVar60 != (char *)0x0) {
switchD_004aeaef_caseD_15:
      iVar7 = 0;
      lVar23 = sqlite3FindTable(plVar59,pcVar60,lVar23);
      if (lVar23 != 0) {
        if (*(long *)(lVar23 + 0x60) == 0) {
          uVar13 = 0xffff8000;
        }
        else {
          uVar13 = sqlite3SchemaToIndex_part_0(plVar59);
        }
        *(undefined4 *)(param_1 + 7) = 5;
        plVar44 = (long *)param_1[0x14];
        if ((long *)param_1[0x14] == (long *)0x0) {
          plVar44 = param_1;
        }
        sqlite3CodeVerifySchemaAtToplevel(plVar44,uVar13);
        puVar48 = *(undefined8 **)(lVar23 + 0x10);
        if (puVar48 != (undefined8 *)0x0) {
          pcVar18 = "c";
          do {
            local_88[2] = "pk";
            local_88[0] = pcVar18;
            local_88[1] = "u";
            sqlite3VdbeMultiLoad
                      (plVar19,1,"isisi",iVar7,*puVar48,*(char *)((long)puVar48 + 0x62) != '\0',
                       local_88[*(byte *)((long)puVar48 + 99) & 3],puVar48[9] != 0);
            puVar48 = (undefined8 *)puVar48[5];
            iVar7 = iVar7 + 1;
          } while (puVar48 != (undefined8 *)0x0);
        }
      }
      goto LAB_004af3c0;
    }
    goto LAB_004b0b1c;
  case 0x16:
    cVar4 = sqlite3UpperToLower[*pbVar16];
    if (*param_3 == 0) {
      uVar24 = 0xffffffff;
    }
    *(undefined4 *)(param_1 + 7) = 6;
    local_a8 = 100;
    if (pcVar60 == (char *)0x0) {
LAB_004b04c0:
      local_100 = (undefined8 *)0x0;
    }
    else {
LAB_004b0491:
      local_a8 = 100;
      iVar7 = sqlite3GetInt32(pcVar60,&local_a8);
      if (iVar7 != 0) {
        if (local_a8 < 1) {
          local_a8 = 100;
        }
        goto LAB_004b04c0;
      }
      if ((int)uVar24 == -1) {
        uVar21 = 0;
      }
      else {
        uVar21 = *(undefined8 *)((long)(int)uVar24 * 0x20 + plVar59[4]);
      }
      local_100 = (undefined8 *)sqlite3LocateTable(param_1,0,pcVar60,uVar21);
    }
    iVar7 = local_a8;
    sqlite3VdbeAddOp3(plVar19,0x46,local_a8 + -1,1,0);
    if (0 < (int)plVar59[5]) {
      iVar8 = (int)uVar24;
      bVar57 = local_100 == (undefined8 *)0x0;
      lVar23 = 0;
      do {
        if (((int)uVar24 == (int)lVar23) || (iVar8 == -1)) {
          plVar44 = (long *)param_1[0x14];
          if ((long *)param_1[0x14] == (long *)0x0) {
            plVar44 = param_1;
          }
          uVar6 = 1 << ((byte)lVar23 & 0x1f);
          if (((*(uint *)((long)plVar44 + 0x74) & uVar6) == 0) &&
             (*(uint *)((long)plVar44 + 0x74) = *(uint *)((long)plVar44 + 0x74) | uVar6, lVar23 == 1
             )) {
            sqlite3OpenTempDatabase();
          }
          lVar17 = *(long *)(plVar59[4] + 0x18 + lVar23 * 0x20);
          plVar44 = *(long **)(lVar17 + 0x10);
          if (plVar44 != (long *)0x0) {
            iVar43 = 0;
            iVar33 = 0;
            do {
              puVar48 = (undefined8 *)plVar44[2];
              if ((local_100 == puVar48) || (bVar57)) {
                lVar20 = puVar48[2];
                iVar33 = iVar33 + (uint)((*(uint *)(puVar48 + 6) & 0x80) == 0);
                iVar10 = 0;
                if (lVar20 != 0) {
                  do {
                    iVar54 = iVar10;
                    lVar20 = *(long *)(lVar20 + 0x28);
                    iVar10 = iVar54 + 1;
                  } while (lVar20 != 0);
                  iVar33 = iVar33 + 1 + iVar54;
                }
                if (iVar43 < iVar10) {
                  iVar43 = iVar10;
                }
              }
              plVar44 = (long *)*plVar44;
            } while (plVar44 != (long *)0x0);
            if (iVar33 != 0) {
              if (local_100 == (undefined8 *)0x0) {
                piVar25 = (int *)sqlite3DbMallocRawNN(plVar59,(long)(iVar33 + 1) << 2);
                if (piVar25 == (int *)0x0) break;
                uVar49 = 0;
              }
              else {
                piVar25 = (int *)sqlite3DbMallocRawNN(plVar59,(long)(iVar33 + 2) << 2);
                if (piVar25 == (int *)0x0) break;
                piVar25[1] = 0;
                uVar49 = 1;
              }
              for (puVar48 = *(undefined8 **)(lVar17 + 0x10); puVar48 != (undefined8 *)0x0;
                  puVar48 = (undefined8 *)*puVar48) {
                puVar56 = (undefined8 *)puVar48[2];
                if ((local_100 == puVar56) || (bVar57)) {
                  if ((*(byte *)(puVar56 + 6) & 0x80) == 0) {
                    uVar6 = (int)uVar49 + 1;
                    uVar49 = (ulong)uVar6;
                    piVar25[(int)uVar6] = *(int *)(puVar56 + 5);
                  }
                  lVar20 = puVar56[2];
                  if (lVar20 != 0) {
                    iVar33 = (int)uVar49;
                    uVar26 = (ulong)(iVar33 + 1);
                    uVar52 = uVar26;
                    do {
                      uVar49 = uVar52;
                      piVar42 = (int *)(lVar20 + 0x58);
                      lVar20 = *(long *)(lVar20 + 0x28);
                      piVar25[((long)iVar33 - uVar26) + uVar49 + 1] = *piVar42;
                      uVar52 = uVar49 + 1;
                    } while (lVar20 != 0);
                  }
                }
              }
              *piVar25 = (int)uVar49;
              *(undefined1 *)((long)param_1 + 0x1f) = 0;
              *(undefined4 *)(param_1 + 5) = 0;
              iVar33 = iVar43 + 8;
              if (iVar43 + 8 < (int)param_1[7]) {
                iVar33 = (int)param_1[7];
              }
              *(int *)(param_1 + 7) = iVar33;
              sqlite3VdbeAddOp4(plVar19,0x99,2,uVar49,1,piVar25,0xfffffffffffffff1);
              iVar33 = (int)plVar19[0x13];
              if (0 < iVar33) {
                *(ushort *)(plVar19[0x12] + ((long)iVar33 * 3 + -3) * 8 + 2) = (ushort)lVar23 & 0xff
                ;
              }
              if (iVar33 < *(int *)((long)plVar19 + 0x9c)) {
                *(int *)(plVar19 + 0x13) = iVar33 + 1;
                lVar28 = (long)iVar33;
                lVar20 = plVar19[0x12];
                *(undefined8 *)(lVar20 + lVar28 * 0x18) = 0x200000032;
                *(undefined8 *)(lVar20 + 8 + lVar28 * 0x18) = 0;
                *(undefined8 *)(lVar20 + 0x10 + lVar28 * 0x18) = 0;
              }
              else {
                iVar33 = growOp3(plVar19,0x32,2,0,0);
              }
              uVar21 = sqlite3MPrintf(plVar59,"*** in database %s ***\n",
                                      *(undefined8 *)(plVar59[4] + lVar23 * 0x20));
              sqlite3VdbeAddOp4(plVar19,0x74,0,3,0,uVar21,0xfffffffffffffff9);
              sqlite3VdbeAddOp3(plVar19,0x6f,2,3,3);
              integrityCheckResultRow(plVar19);
              if (iVar33 < 0) {
                iVar33 = (int)plVar19[0x13] + -1;
              }
              puVar40 = &dummy_68;
              if (*(char *)(*plVar19 + 99) == '\0') {
                puVar40 = (undefined1 *)(plVar19[0x12] + (long)iVar33 * 0x18);
              }
              plVar44 = *(long **)(lVar17 + 0x10);
              *(int *)(puVar40 + 8) = (int)plVar19[0x13];
              if (plVar44 != (long *)0x0) {
                do {
                  puVar48 = (undefined8 *)plVar44[2];
                  if ((*(char *)((long)puVar48 + 0x3f) == '\0') &&
                     ((local_100 == puVar48 || (bVar57)))) {
                    local_120 = (undefined8 *)0x0;
                    if (((*(byte *)(puVar48 + 6) & 0x80) != 0) &&
                       (local_120 = (undefined8 *)puVar48[2], local_120 != (undefined8 *)0x0)) {
                      do {
                        if ((*(byte *)((long)local_120 + 99) & 3) == 2) break;
                        local_120 = (undefined8 *)local_120[5];
                      } while (local_120 != (undefined8 *)0x0);
                    }
                    sqlite3OpenTableAndIndices(param_1,puVar48,100,0,1,0,&local_a4,&local_98);
                    sqlite3VdbeAddOp3(plVar19,0x46,0,7);
                    lVar17 = puVar48[2];
                    if (lVar17 != 0) {
                      iVar33 = 8;
                      do {
                        sqlite3VdbeAddOp3(plVar19,0x46,0,iVar33);
                        lVar17 = *(long *)(lVar17 + 0x28);
                        iVar33 = iVar33 + 1;
                      } while (lVar17 != 0);
                    }
                    iVar43 = local_a4;
                    sqlite3VdbeAddOp3(plVar19,0x26,local_a4,0);
                    iVar33 = (int)plVar19[0x13];
                    if (iVar33 < *(int *)((long)plVar19 + 0x9c)) {
                      *(int *)(plVar19 + 0x13) = iVar33 + 1;
                      lVar20 = (long)iVar33;
                      lVar17 = plVar19[0x12];
                      *(undefined8 *)(lVar17 + lVar20 * 0x18) = 0x700000054;
                      *(undefined8 *)(lVar17 + 8 + lVar20 * 0x18) = 1;
                      *(undefined8 *)(lVar17 + 0x10 + lVar20 * 0x18) = 0;
                    }
                    else {
                      iVar33 = growOp3(plVar19,0x54,7,1);
                    }
                    if (cVar4 == 'q') {
                      if (0 < *(short *)((long)puVar48 + 0x36)) goto LAB_004b192b;
                      lVar17 = puVar48[4];
                      if ((lVar17 != 0) &&
                         (plVar32 = plVar59, (*(byte *)((long)plVar59 + 0x31) & 2) == 0))
                      goto LAB_004b2429;
                    }
                    else {
                      sqlite3VdbeAddOp3(plVar19,0x5c,iVar43,*(short *)(puVar48 + 7) + -1);
                      if (0 < (int)plVar19[0x13]) {
                        *(undefined2 *)(plVar19[0x12] + ((long)(int)plVar19[0x13] * 3 + -3) * 8 + 2)
                             = 0x80;
                      }
                      if (*(short *)((long)puVar48 + 0x36) < 1) {
                        lVar17 = puVar48[4];
                        if ((lVar17 != 0) &&
                           (plVar32 = plVar59, (*(byte *)((long)plVar59 + 0x31) & 2) == 0)) {
LAB_004b2429:
                          plVar59 = plVar32;
                          piVar25 = (int *)sqlite3ExprListDup(plVar32,lVar17,0);
                          if (*(char *)((long)plVar32 + 99) == '\0') {
                            iVar54 = *piVar25;
                            iVar10 = *(int *)((long)param_1 + 0x44) + -1;
                            iVar41 = *(int *)((long)param_1 + 0x44) + -2;
                            *(int *)((long)param_1 + 0x44) = iVar41;
                            *(int *)(param_1 + 8) = iVar43 + 1;
                            iVar12 = iVar54 + -1;
                            if (0 < iVar12) {
                              piVar42 = piVar25 + (long)iVar12 * 6;
                              do {
                                piVar1 = piVar42 + 2;
                                piVar42 = piVar42 + -6;
                                sqlite3ExprIfFalse(param_1,*(undefined8 *)piVar1,iVar10,0);
                              } while (piVar42 !=
                                       piVar25 + (long)iVar12 * 6 + (ulong)(iVar54 - 2) * -6 + -6);
                            }
                            plVar32 = plVar44;
                            sqlite3ExprIfTrue(param_1,*(undefined8 *)(piVar25 + 2),iVar41,0x10);
                            sqlite3VdbeResolveLabel(plVar19,iVar10);
                            uVar21 = *puVar48;
                            *(undefined4 *)(param_1 + 8) = 0;
                            uVar21 = sqlite3MPrintf(plVar59,"CHECK constraint failed in %s",uVar21);
                            sqlite3VdbeAddOp4(plVar19,0x74,0,3,0,uVar21,0xfffffffffffffff9,plVar32);
                            integrityCheckResultRow(plVar19);
                            sqlite3VdbeResolveLabel(plVar19,iVar41);
                          }
                          else if (piVar25 == (int *)0x0) goto LAB_004b1ca3;
                          exprListDeleteNN(plVar59,piVar25);
                          goto LAB_004b1ca3;
                        }
                      }
                      else {
LAB_004b192b:
                        uVar49 = 0;
                        uVar6 = *(uint *)(puVar48 + 6) & 0x10000;
                        do {
                          if ((int)*(short *)((long)puVar48 + 0x34) != (int)uVar49) {
                            puVar56 = (undefined8 *)(puVar48[1] + uVar49 * 0x10);
                            if ((*(byte *)(puVar56 + 1) & 0xf) == 0) {
                              if (uVar6 != 0) goto LAB_004b196e;
                            }
                            else {
                              uVar34 = 0;
                              if (uVar6 != 0) {
LAB_004b196e:
                                uVar34 = *(int *)((long)param_1 + 0x44) - 1;
                                *(uint *)((long)param_1 + 0x44) = uVar34;
                              }
                              sqlite3ExprCodeGetColumnOfTable
                                        (plVar19,puVar48,iVar43,uVar49 & 0xffffffff);
                              iVar10 = (int)plVar19[0x13];
                              lVar17 = (long)iVar10;
                              pcVar18 = &dummy_68;
                              if (*(char *)(*plVar19 + 99) == '\0') {
                                pcVar18 = (char *)(plVar19[0x12] + (long)(iVar10 + -1) * 0x18);
                              }
                              if ((*pcVar18 == '\\') && (0 < iVar10)) {
                                *(undefined2 *)(plVar19[0x12] + ((long)iVar10 * 3 + -3) * 8 + 2) =
                                     0x80;
                              }
                              iVar54 = iVar10;
                              if ((*(byte *)(puVar56 + 1) & 0xf) != 0) {
                                if (iVar10 < *(int *)((long)plVar19 + 0x9c)) {
                                  *(int *)(plVar19 + 0x13) = iVar10 + 1;
                                  lVar20 = plVar19[0x12];
                                  *(undefined8 *)(lVar20 + lVar17 * 0x18) = 0x300000033;
                                  *(undefined8 *)(lVar20 + 8 + lVar17 * 0x18) = 0;
                                  *(undefined8 *)(lVar20 + 0x10 + lVar17 * 0x18) = 0;
                                }
                                else {
                                  iVar10 = growOp3(plVar19,0x33,3,0,0);
                                }
                                sqlite3MPrintf(plVar59,"NULL value in %s.%s",*puVar48,*puVar56);
                                uVar21 = 0xfffffffffffffff9;
                                sqlite3VdbeAddOp4(plVar19,0x74,0,3,0);
                                if ((uVar6 == 0) || ((*(byte *)(puVar56 + 1) & 0xf0) == 0x10)) {
                                  integrityCheckResultRow(plVar19,uVar21);
                                }
                                else {
                                  sqlite3VdbeGoto_isra_0(plVar19,uVar34);
                                }
                                iVar54 = (int)plVar19[0x13];
                                if (iVar10 < 0) {
                                  iVar10 = iVar54 + -1;
                                }
                                puVar40 = &dummy_68;
                                if (*(char *)(*plVar19 + 99) == '\0') {
                                  puVar40 = (undefined1 *)(plVar19[0x12] + (long)iVar10 * 0x18);
                                }
                                *(int *)(puVar40 + 8) = iVar54;
                              }
                              if (((*(byte *)((long)puVar48 + 0x32) & 1) != 0) &&
                                 ((*(byte *)(puVar56 + 1) & 0xf0) != 0x10)) {
                                lVar17 = (long)(int)((*(byte *)(puVar56 + 1) >> 4) - 1);
                                cVar37 = *(char *)((long)&sqlite3StdTypeMap + lVar17);
                                if (iVar54 < *(int *)((long)plVar19 + 0x9c)) {
                                  *(int *)(plVar19 + 0x13) = iVar54 + 1;
                                  lVar28 = (long)iVar54;
                                  lVar20 = plVar19[0x12];
                                  *(int *)(lVar20 + 0xc + lVar28 * 0x18) = (int)cVar37;
                                  *(undefined8 *)(lVar20 + 0x10 + lVar28 * 0x18) = 0;
                                  *(undefined8 *)(lVar20 + lVar28 * 0x18) = 0x300000015;
                                  *(undefined4 *)(lVar20 + 8 + lVar28 * 0x18) = 0;
                                }
                                else {
                                  iVar54 = growOp3(plVar19,0x15,3,0);
                                  lVar17 = (long)(int)((*(byte *)(puVar56 + 1) >> 4) - 1);
                                }
                                uVar58 = 0x4b1aa2;
                                uVar21 = sqlite3MPrintf(plVar59,"non-%s value in %s.%s",
                                                        (&sqlite3StdType)[lVar17],*puVar48);
                                sqlite3VdbeAddOp4(plVar19,0x74,0,3,0,uVar21,0xfffffffffffffff9);
                                lVar17 = plVar19[3];
                                if (*(int *)(lVar17 + 0x44) + *(int *)(lVar17 + 0x48) < 0) {
                                  resizeResolveLabel(lVar17,plVar19,~uVar34,uVar58);
                                }
                                else {
                                  *(int *)(*(long *)(lVar17 + 0x50) + (long)(int)~uVar34 * 4) =
                                       (int)plVar19[0x13];
                                }
                                integrityCheckResultRow(plVar19);
                                if (iVar54 < 0) {
                                  iVar54 = (int)plVar19[0x13] + -1;
                                }
                                puVar40 = &dummy_68;
                                if (*(char *)(*plVar19 + 99) == '\0') {
                                  puVar40 = (undefined1 *)(plVar19[0x12] + (long)iVar54 * 0x18);
                                }
                                *(int *)(puVar40 + 8) = (int)plVar19[0x13];
                              }
                            }
                          }
                          uVar49 = uVar49 + 1;
                        } while ((int)uVar49 < (int)*(short *)((long)puVar48 + 0x36));
                        lVar17 = puVar48[4];
                        if ((lVar17 != 0) &&
                           (plVar32 = plVar59, (*(byte *)((long)plVar59 + 0x31) & 2) == 0))
                        goto LAB_004b2429;
LAB_004b1ca3:
                        if (cVar4 == 'q') goto LAB_004b1cae;
                      }
                      puVar56 = (undefined8 *)puVar48[2];
                      if (puVar56 != (undefined8 *)0x0) {
                        puVar29 = (undefined8 *)0x0;
                        iVar10 = -1;
                        iVar54 = 0;
                        do {
                          iVar41 = *(int *)((long)param_1 + 0x44) + -1;
                          *(int *)((long)param_1 + 0x44) = iVar41;
                          if (local_120 != puVar56) {
                            iVar10 = sqlite3GenerateIndexKey
                                               (param_1,puVar56,iVar43,0,0,&local_90,puVar29,iVar10)
                            ;
                            sqlite3VdbeAddOp3(plVar19,0x54,iVar54 + 8,1,0);
                            iVar11 = (int)local_98 + iVar54;
                            iVar12 = sqlite3VdbeAddOp4Int(plVar19,0x1f,iVar11,iVar41,iVar10);
                            sqlite3VdbeLoadString(plVar19,3,&DAT_004b86b6);
                            sqlite3VdbeAddOp3(plVar19,0x6f,7,3,3);
                            sqlite3VdbeLoadString(plVar19,4," missing from index ");
                            sqlite3VdbeAddOp3(plVar19,0x6f,4,3,3);
                            uVar13 = sqlite3VdbeLoadString(plVar19,4,*puVar56);
                            sqlite3VdbeAddOp3(plVar19,0x6f,4,3);
                            iVar14 = integrityCheckResultRow(plVar19);
                            iVar41 = (int)plVar19[0x13];
                            if (iVar12 < 0) {
                              iVar12 = iVar41 + -1;
                            }
                            if (*(char *)(*plVar19 + 99) == '\0') {
                              lVar17 = plVar19[0x12];
                              *(int *)(lVar17 + 8 + (long)iVar12 * 0x18) = iVar41;
                              if (*(char *)((long)puVar56 + 0x62) != '\0') goto LAB_004b20fe;
                              if (iVar14 < 0) {
                                iVar14 = iVar41 + -1;
                              }
LAB_004b20c3:
                              puVar40 = (undefined1 *)(lVar17 + (long)iVar14 * 0x18);
                            }
                            else {
                              puVar40 = &dummy_68;
                              DAT_004db508 = iVar41;
                              if (*(char *)((long)puVar56 + 0x62) != '\0') {
LAB_004b20fe:
                                iVar12 = *(int *)((long)param_1 + 0x44);
                                iVar15 = iVar12 + -1;
                                *(int *)((long)param_1 + 0x44) = iVar15;
                                if (*(short *)((long)puVar56 + 0x5e) != 0) {
                                  lVar17 = 0;
                                  do {
                                    sVar5 = *(short *)(puVar56[1] + lVar17 * 2);
                                    if ((sVar5 < 0) ||
                                       ((*(byte *)((long)sVar5 * 0x10 + puVar48[1] + 8) & 0xf) == 0)
                                       ) {
                                      sqlite3VdbeAddOp3(plVar19,0x32,iVar10 + (int)lVar17,iVar15,0);
                                    }
                                    lVar17 = lVar17 + 1;
                                  } while ((int)lVar17 <
                                           (int)(uint)*(ushort *)((long)puVar56 + 0x5e));
                                  iVar41 = (int)plVar19[0x13];
                                }
                                if (iVar41 < *(int *)((long)plVar19 + 0x9c)) {
                                  *(int *)(plVar19 + 0x13) = iVar41 + 1;
                                  lVar20 = (long)iVar41;
                                  lVar17 = plVar19[0x12];
                                  *(int *)(lVar17 + 4 + lVar20 * 0x18) = iVar11;
                                  *(undefined8 *)(lVar17 + 8 + lVar20 * 0x18) = 0;
                                  *(undefined8 *)(lVar17 + 0x10 + lVar20 * 0x18) = 0;
                                  *(undefined4 *)(lVar17 + lVar20 * 0x18) = 5;
                                }
                                else {
                                  iVar41 = growOp3(plVar19,5,iVar11,0,0);
                                }
                                sqlite3VdbeGoto_isra_0(plVar19,iVar15);
                                if (iVar41 < 0) {
                                  iVar41 = (int)plVar19[0x13] + -1;
                                }
                                puVar40 = &dummy_68;
                                if (*(char *)(*plVar19 + 99) == '\0') {
                                  puVar40 = (undefined1 *)(plVar19[0x12] + (long)iVar41 * 0x18);
                                }
                                *(int *)(puVar40 + 8) = (int)plVar19[0x13];
                                sqlite3VdbeAddOp4Int(plVar19,0x28,iVar11,iVar15);
                                sqlite3VdbeLoadString(plVar19,3,"non-unique entry in index ");
                                sqlite3VdbeGoto_isra_0(plVar19,uVar13);
                                lVar17 = plVar19[3];
                                if (*(int *)(lVar17 + 0x44) + *(int *)(lVar17 + 0x48) < 0) {
                                  resizeResolveLabel(lVar17,plVar19);
                                  iVar41 = (int)plVar19[0x13];
                                  cVar37 = *(char *)(*plVar19 + 99);
                                }
                                else {
                                  iVar41 = (int)plVar19[0x13];
                                  *(int *)(*(long *)(lVar17 + 0x50) + (long)-iVar12 * 4) = iVar41;
                                  cVar37 = *(char *)(*plVar19 + 99);
                                }
                                if (iVar14 < 0) {
                                  iVar14 = iVar41 + -1;
                                }
                                puVar40 = &dummy_68;
                                if (cVar37 == '\0') {
                                  lVar17 = plVar19[0x12];
                                  goto LAB_004b20c3;
                                }
                              }
                            }
                            *(int *)(puVar40 + 8) = iVar41;
                            if ((uint)local_90 != 0) {
                              lVar17 = *(long *)(param_1[2] + 0x18);
                              if (*(int *)(lVar17 + 0x44) + *(int *)(lVar17 + 0x48) < 0) {
                                resizeResolveLabel();
                              }
                              else {
                                *(undefined4 *)
                                 (*(long *)(lVar17 + 0x50) + (long)(int)~(uint)local_90 * 4) =
                                     *(undefined4 *)(param_1[2] + 0x98);
                              }
                            }
                            puVar29 = puVar56;
                          }
                          puVar56 = (undefined8 *)puVar56[5];
                          iVar54 = iVar54 + 1;
                        } while (puVar56 != (undefined8 *)0x0);
                      }
                    }
LAB_004b1cae:
                    sqlite3VdbeAddOp3(plVar19,5,iVar43,iVar33,0);
                    iVar43 = iVar33 + -1;
                    if (iVar33 + -1 < 0) {
                      iVar43 = (int)plVar19[0x13] + -1;
                    }
                    puVar40 = &dummy_68;
                    if (*(char *)(*plVar19 + 99) == '\0') {
                      puVar40 = (undefined1 *)(plVar19[0x12] + (long)iVar43 * 0x18);
                    }
                    *(int *)(puVar40 + 8) = (int)plVar19[0x13];
                    if (cVar4 != 'q') {
                      sqlite3VdbeLoadString(plVar19,2,"wrong # of entries in index ");
                      puVar48 = (undefined8 *)puVar48[2];
                      if (puVar48 != (undefined8 *)0x0) {
                        iVar33 = 0;
                        do {
                          if (local_120 != puVar48) {
                            sqlite3VdbeAddOp3(plVar19,0x60,(int)local_98 + iVar33,3,0);
                            iVar43 = (int)plVar19[0x13];
                            if (iVar43 < *(int *)((long)plVar19 + 0x9c)) {
                              lVar20 = (long)iVar43;
                              iVar10 = iVar43 + 1;
                              lVar17 = plVar19[0x12];
                              *(int *)(plVar19 + 0x13) = iVar10;
                              *(int *)(lVar17 + 4 + lVar20 * 0x18) = iVar33 + 8;
                              *(undefined8 *)(lVar17 + 8 + lVar20 * 0x18) = 0x300000000;
                              *(undefined8 *)(lVar17 + 0x10 + lVar20 * 0x18) = 0;
                              *(undefined4 *)(lVar17 + lVar20 * 0x18) = 0x35;
                            }
                            else {
                              iVar43 = growOp3(plVar19,0x35,iVar33 + 8,0,3);
                              iVar10 = (int)plVar19[0x13];
                            }
                            if (0 < iVar10) {
                              *(undefined2 *)(plVar19[0x12] + ((long)iVar10 * 3 + -3) * 8 + 2) =
                                   0x90;
                            }
                            sqlite3VdbeLoadString(plVar19,4,*puVar48);
                            sqlite3VdbeAddOp3(plVar19,0x6f,4,2,3);
                            integrityCheckResultRow(plVar19);
                            if (iVar43 < 0) {
                              iVar43 = (int)plVar19[0x13] + -1;
                            }
                            puVar40 = &dummy_68;
                            if (*(char *)(*plVar19 + 99) == '\0') {
                              puVar40 = (undefined1 *)(plVar19[0x12] + (long)iVar43 * 0x18);
                            }
                            *(int *)(puVar40 + 8) = (int)plVar19[0x13];
                          }
                          puVar48 = (undefined8 *)puVar48[5];
                          iVar33 = iVar33 + 1;
                        } while (puVar48 != (undefined8 *)0x0);
                      }
                    }
                  }
                  plVar44 = (long *)*plVar44;
                } while (plVar44 != (long *)0x0);
              }
            }
          }
        }
        lVar23 = lVar23 + 1;
      } while ((int)lVar23 < (int)plVar59[5]);
    }
    lVar23 = sqlite3VdbeAddOpList_constprop_0(plVar19,7,endCode_41);
    if (lVar23 != 0) {
      *(undefined1 *)(lVar23 + 0x31) = 0xff;
      *(undefined **)(lVar23 + 0x40) = &DAT_004b8708;
      *(int *)(lVar23 + 8) = 1 - iVar7;
      *(undefined1 *)(lVar23 + 0x79) = 0xff;
      *(char **)(lVar23 + 0x88) = "database disk image is malformed";
    }
    puVar40 = &dummy_68;
    if (*(char *)(*plVar19 + 99) == '\0') {
      puVar40 = (undefined1 *)plVar19[0x12];
    }
    *(int *)(puVar40 + 0xc) = (int)plVar19[0x13] + -2;
    break;
  case 0x17:
    if (pcVar60 != (char *)0x0) {
switchD_004aeaef_caseD_17:
      lVar23 = 0;
      pcVar60 = pcVar18;
      sVar30 = strlen(pcVar18);
      ppuVar55 = &azModeName_37;
      uVar49 = (ulong)((uint)sVar30 & 0x3fffffff);
      while (ppuVar55[lVar23] != (undefined *)0x0) {
        iVar7 = sqlite3_strnicmp_part_0(pcVar18,ppuVar55[lVar23],uVar49 & 0xffffffff);
        if (iVar7 == 0) {
          iVar7 = (int)lVar23;
          if ((iVar7 != 2) || ((*(byte *)((long)plVar59 + 0x33) & 0x10) == 0)) goto LAB_004af662;
          break;
        }
        lVar23 = lVar23 + 1;
        if (lVar23 == 6) break;
      }
    }
    iVar7 = -1;
    if ((int)param_3[1] == 0) {
      *(undefined4 *)(param_3 + 1) = 1;
      uVar24 = 0;
    }
LAB_004af662:
    lVar23 = ((long)(int)plVar59[5] + -1) * 0x20;
    iVar8 = (int)plVar59[5] + -1;
    plVar44 = plVar59;
    if (-1 < iVar8) {
      do {
        if ((*(long *)(plVar59[4] + 8 + lVar23) != 0) &&
           (((int)uVar24 == iVar8 || ((int)param_3[1] == 0)))) {
          uVar6 = 1 << ((byte)iVar8 & 0x1f);
          *(uint *)(plVar19 + 0x1a) = *(uint *)(plVar19 + 0x1a) | uVar6;
          if ((iVar8 != 1) &&
             (*(char *)(*(long *)(*(long *)(*plVar19 + 0x20) + 8 + lVar23) + 0x11) != '\0')) {
            *(uint *)((long)plVar19 + 0xd4) = *(uint *)((long)plVar19 + 0xd4) | uVar6;
          }
          sqlite3VdbeAddOp3(plVar19,7,iVar8,1,iVar7);
        }
        iVar8 = iVar8 + -1;
        lVar23 = lVar23 + -0x20;
      } while (iVar8 != -1);
    }
    sqlite3VdbeAddOp3(plVar19,0x52,1,1,0);
    plVar59 = plVar44;
    break;
  case 0x18:
    lVar23 = **(long **)(plVar32[1] + 8);
    local_90 = 0xfffffffffffffffe;
    if (pcVar60 != (char *)0x0) {
LAB_004b03f9:
      local_90 = 0xfffffffffffffffe;
      sqlite3DecOrHexToI64(pcVar60,&local_90);
      uVar24 = local_90;
      if ((long)local_90 < 0) {
        uVar24 = 0xffffffffffffffff;
      }
      *(ulong *)(lVar23 + 200) = uVar24;
      if (*(long *)(lVar23 + 0x120) != 0) {
        *(ulong *)(*(long *)(lVar23 + 0x120) + 0x20) = uVar24;
        returnSingleInt(plVar19,*(undefined8 *)(lVar23 + 200));
        sqlite3DbFreeNN(plVar59,pbVar16);
        goto LAB_004ae9c0;
      }
    }
    returnSingleInt(plVar19,*(undefined8 *)(lVar23 + 200));
    break;
  case 0x1a:
    if (pcVar60 == (char *)0x0) {
      iVar7 = (int)param_3[1];
joined_r0x004b0d98:
      if (iVar7 != 0) {
        lVar23 = **(long **)(plVar32[1] + 8);
        goto LAB_004b0dae;
      }
      cVar4 = *(char *)((long)plVar59 + 0x65);
    }
    else {
switchD_004aeaef_caseD_1a:
      iVar7 = sqlite3StrICmp(pcVar60,"exclusive");
      if (iVar7 == 0) {
        uVar45 = 1;
        iVar7 = (int)param_3[1];
      }
      else {
        iVar8 = sqlite3StrICmp(pcVar60,"normal");
        iVar7 = (int)param_3[1];
        if (iVar8 != 0) goto joined_r0x004b0d98;
        uVar45 = 0;
      }
      if (iVar7 == 0) {
        lVar23 = 0x40;
        iVar7 = 2;
        if (2 < (int)plVar59[5]) {
          do {
            lVar17 = **(long **)(*(long *)(plVar59[4] + 8 + lVar23) + 8);
            if ((*(char *)(lVar17 + 0x10) == '\0') &&
               ((*(long *)(lVar17 + 0x120) == 0 ||
                (*(char *)(*(long *)(lVar17 + 0x120) + 0x3f) != '\x02')))) {
              *(undefined1 *)(lVar17 + 8) = uVar45;
            }
            iVar7 = iVar7 + 1;
            lVar23 = lVar23 + 0x20;
          } while (iVar7 < (int)plVar59[5]);
        }
        *(undefined1 *)((long)plVar59 + 0x65) = uVar45;
      }
      lVar23 = **(long **)(plVar32[1] + 8);
      if ((*(char *)(lVar23 + 0x10) == '\0') &&
         ((*(long *)(lVar23 + 0x120) == 0 || (*(char *)(*(long *)(lVar23 + 0x120) + 0x3f) != '\x02')
          ))) {
        *(undefined1 *)(lVar23 + 8) = uVar45;
      }
LAB_004b0dae:
      cVar4 = *(char *)(lVar23 + 8);
    }
    pcVar18 = "normal";
    if (cVar4 == '\x01') {
      pcVar18 = "exclusive";
    }
    returnSingleText_part_0(plVar19,pcVar18);
    break;
  case 0x1b:
switchD_004aeaef_caseD_1b:
    local_90 = 0;
    plVar44 = (long *)param_1[0x14];
    if ((long *)param_1[0x14] == (long *)0x0) {
      plVar44 = param_1;
    }
    uVar6 = 1 << ((byte)uVar24 & 0x1f);
    if (((*(uint *)((long)plVar44 + 0x74) & uVar6) == 0) &&
       (*(uint *)((long)plVar44 + 0x74) = *(uint *)((long)plVar44 + 0x74) | uVar6, (int)uVar24 == 1)
       ) {
      sqlite3OpenTempDatabase();
    }
    iVar7 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar7;
    if (sqlite3UpperToLower[*pbVar16] == 'p') {
      sqlite3VdbeAddOp3(plVar19,0xae,uVar24 & 0xffffffff,iVar7,0);
    }
    else {
      if (((pcVar60 == (char *)0x0) || (iVar8 = sqlite3DecOrHexToI64(pcVar60,&local_90), iVar8 != 0)
          ) || ((long)local_90 < 0)) {
        local_90 = 0;
      }
      else if (0xfffffffe < (long)local_90) {
        local_90 = 0xfffffffe;
      }
      sqlite3VdbeAddOp3(plVar19,0xaf,uVar24 & 0xffffffff,iVar7,local_90);
    }
    sqlite3VdbeAddOp3(plVar19,0x52,iVar7,1,0);
    break;
  case 0x1c:
    if (pcVar60 != (char *)0x0) {
switchD_004aeaef_caseD_1c:
      sqlite3DecOrHexToI64(pcVar60,&local_90);
      if ((long)local_90 < 0) {
        local_90 = DAT_004d9288;
      }
      if ((int)param_3[1] == 0) {
        plVar44[8] = local_90;
      }
      iVar7 = (int)plVar44[5] + -1;
      plVar59 = plVar44;
      if (-1 < iVar7) {
        lVar17 = ((long)(int)plVar44[5] + -1) * 0x20;
        do {
          plVar32 = *(long **)(plVar44[4] + 8 + lVar17);
          if ((plVar32 != (long *)0x0) && ((iVar7 == (int)uVar24 || ((int)param_3[1] == 0)))) {
            plVar27 = (long *)plVar32[1];
            plVar27[1] = *plVar32;
            *(ulong *)(*plVar27 + 0xa0) = local_90;
            pagerFixMaplimit();
          }
          iVar7 = iVar7 + -1;
          lVar17 = lVar17 + -0x20;
        } while (iVar7 != -1);
      }
    }
    local_140 = &local_90;
    local_90 = 0xffffffffffffffff;
    iVar7 = sqlite3_file_control(plVar59,lVar23,0x12,local_140);
    if (iVar7 == 0) {
      returnSingleInt(plVar19,local_90);
    }
    else if (iVar7 != 0xc) {
      *(int *)(param_1 + 6) = (int)param_1[6] + 1;
      *(int *)(param_1 + 3) = iVar7;
    }
    break;
  case 0x1d:
switchD_004aeaef_caseD_1d:
    *(undefined4 *)(param_1 + 7) = 1;
    for (puVar48 = (undefined8 *)plVar59[0x44]; puVar48 != (undefined8 *)0x0;
        puVar48 = (undefined8 *)*puVar48) {
      sqlite3VdbeMultiLoad(plVar19,1,&DAT_004b7644,*(undefined8 *)(puVar48[2] + 8));
    }
    break;
  case 0x1e:
    uVar6 = 0;
    if (pcVar60 != (char *)0x0) {
switchD_004aeaef_caseD_1e:
      local_90 = local_90 & 0xffffffff00000000;
      sqlite3GetInt32(pcVar60,&local_90);
      if ((local_90 & 2) == 0) goto LAB_004af3c0;
      uVar6 = (uint)local_90;
    }
    iVar7 = *(int *)((long)param_1 + 0x34);
    *(int *)((long)param_1 + 0x34) = iVar7 + 1;
    uVar46 = uVar34;
    plVar44 = plVar59;
    if ((lVar23 != 0) || (uVar46 = (int)plVar59[5] - 1, (int)uVar34 <= (int)uVar46)) {
      uVar24 = (ulong)uVar6;
      do {
        if (uVar34 != 1) {
          plVar32 = (long *)param_1[0x14];
          if ((long *)param_1[0x14] == (long *)0x0) {
            plVar32 = param_1;
          }
          uVar6 = 1 << ((byte)uVar34 & 0x1f);
          if ((*(uint *)((long)plVar32 + 0x74) & uVar6) == 0) {
            *(uint *)((long)plVar32 + 0x74) = *(uint *)((long)plVar32 + 0x74) | uVar6;
          }
          for (puVar48 = *(undefined8 **)(*(long *)(plVar59[4] + 0x18 + lVar17) + 0x10);
              puVar48 != (undefined8 *)0x0; puVar48 = (undefined8 *)*puVar48) {
            puVar56 = (undefined8 *)puVar48[2];
            uVar49 = uVar24;
            if ((*(byte *)((long)puVar56 + 0x31) & 1) != 0) {
              for (lVar23 = puVar56[2]; lVar23 != 0; lVar23 = *(long *)(lVar23 + 0x28)) {
                if (-1 < *(char *)(lVar23 + 99)) goto LAB_004af84a;
              }
              sVar5 = *(short *)((long)puVar56 + 0x3a) + 0x2e;
              if (sVar5 != 0) {
                sqlite3OpenTable(param_1,iVar7,uVar34,puVar56,100);
                sqlite3VdbeAddOp3(plVar19,0x23,iVar7,((uint)uVar24 & 1) + 2 + (int)plVar19[0x13],
                                  (int)sVar5);
              }
LAB_004af84a:
              uVar21 = sqlite3MPrintf(plVar59,"ANALYZE \"%w\".\"%w\"",
                                      *(undefined8 *)(plVar59[4] + lVar17),*puVar56);
              if ((uVar24 & 1) == 0) {
                sqlite3VdbeAddOp4(plVar19,0x92,0,0,0,uVar21,0xfffffffffffffff9);
              }
              else {
                if (*(char *)((long)param_1 + 0x1f) == '\0') {
                  iVar8 = (int)param_1[7] + 1;
                  *(int *)(param_1 + 7) = iVar8;
                }
                else {
                  bVar3 = *(char *)((long)param_1 + 0x1f) - 1;
                  *(byte *)((long)param_1 + 0x1f) = bVar3;
                  iVar8 = *(int *)((long)param_1 + (ulong)bVar3 * 4 + 200);
                }
                sqlite3VdbeAddOp4(plVar19,0x74,0,iVar8,0,uVar21,0xfffffffffffffff9);
                sqlite3VdbeAddOp3(plVar19,0x52,iVar8,1);
              }
            }
            uVar24 = uVar49;
          }
        }
        uVar34 = uVar34 + 1;
        lVar17 = lVar17 + 0x20;
      } while ((int)uVar34 <= (int)uVar46);
    }
    sqlite3VdbeAddOp0_isra_0(plVar19,0xa4);
    plVar59 = plVar44;
    break;
  case 0x1f:
    puVar48 = (undefined8 *)plVar32[1];
    if (pcVar60 != (char *)0x0) {
LAB_004b0612:
      local_90 = local_90 & 0xffffffff00000000;
      sqlite3GetInt32(pcVar60,&local_90);
      uVar21 = puVar48[1];
      uVar58 = *puVar48;
      *(uint *)(plVar59 + 0xe) = (uint)local_90;
      iVar7 = sqlite3BtreeSetPageSize_isra_0(uVar58,uVar21,local_90 & 0xffffffff,0,0);
      if (iVar7 == 7) {
        sqlite3OomFault(plVar59);
      }
      goto LAB_004af3c0;
    }
    if (puVar48 == (undefined8 *)0x0) {
      iVar7 = 0;
    }
    else {
      iVar7 = *(int *)(puVar48[1] + 0x34);
    }
LAB_004b0d1d:
    uVar24 = (ulong)iVar7;
    goto LAB_004b0bc1;
  case 0x20:
switchD_004aeaef_caseD_20:
    ppuVar55 = &aPragmaName;
    do {
      puVar2 = *ppuVar55;
      ppuVar55 = ppuVar55 + 3;
      sqlite3VdbeMultiLoad(plVar19,1,&DAT_004b7644,puVar2);
    } while (ppuVar55 != (undefined **)&DAT_004d8510);
    break;
  case 0x21:
    puVar48 = (undefined8 *)plVar32[1];
    if (pcVar60 == (char *)0x0) {
      if (puVar48 != (undefined8 *)0x0) {
        lVar23 = puVar48[1];
        *(undefined8 *)(lVar23 + 8) = *puVar48;
        goto LAB_004b0727;
      }
    }
    else {
LAB_004b068c:
      iVar8 = sqlite3StrICmp(pcVar60,&DAT_004b85ea);
      if (iVar8 == 0) {
        uVar38 = 2;
        uVar53 = 2;
        if ((int)param_3[1] == 0) goto LAB_004b06b5;
LAB_004b2762:
        if (puVar48 == (undefined8 *)0x0) goto LAB_004b0734;
        lVar23 = puVar48[1];
        *(undefined8 *)(lVar23 + 8) = *puVar48;
      }
      else {
        cVar4 = getSafetyLevel(pcVar60,1,0);
        uVar38 = (ushort)(cVar4 != '\0');
        uVar53 = uVar38;
        if ((int)param_3[1] != 0) goto LAB_004b2762;
LAB_004b06b5:
        uVar38 = uVar53;
        if ((int)plVar59[5] < 1) goto LAB_004b2762;
        lVar23 = plVar59[4];
        lVar17 = (long)(int)plVar59[5] * 0x20 + lVar23;
        do {
          puVar56 = *(undefined8 **)(lVar23 + 8);
          if (puVar56 != (undefined8 *)0x0) {
            lVar20 = puVar56[1];
            *(undefined8 *)(lVar20 + 8) = *puVar56;
            *(ushort *)(lVar20 + 0x28) = *(ushort *)(lVar20 + 0x28) & 0xfff3 | uVar38 * 4;
          }
          lVar23 = lVar23 + 0x20;
        } while (lVar23 != lVar17);
        if (puVar48 == (undefined8 *)0x0) goto LAB_004b0734;
        lVar23 = puVar48[1];
        *(undefined8 *)(lVar23 + 8) = *puVar48;
      }
      *(ushort *)(lVar23 + 0x28) = *(ushort *)(lVar23 + 0x28) & 0xfff3 | uVar38 << 2;
LAB_004b0727:
      iVar7 = (int)(*(ushort *)(lVar23 + 0x28) & 0xc) >> 2;
    }
LAB_004b0734:
    returnSingleInt(plVar19,(long)iVar7);
    break;
  case 0x22:
    sqlite3_db_release_memory(plVar59);
    break;
  case 0x23:
    if (pcVar60 != (char *)0x0) {
switchD_004aeaef_caseD_23:
      iVar7 = sqlite3DecOrHexToI64(pcVar60,&local_90);
      if (iVar7 == 0) {
        sqlite3_soft_heap_limit64(local_90);
      }
    }
    iVar7 = sqlite3_initialize();
    if (iVar7 != 0) goto LAB_004b2cc9;
    lVar23 = mem0._8_8_;
    goto LAB_004aff55;
  case 0x24:
    if (pcVar60 != (char *)0x0) {
switchD_004aeaef_caseD_24:
      if (*(char *)((long)plVar59 + 0x61) == '\0') {
        sqlite3ErrorMsg(param_1,"Safety level may not be changed inside a transaction");
      }
      else if (uVar34 != 1) {
        cVar4 = getSafetyLevel(pcVar60,0,1);
        bVar3 = cVar4 + 1U & 7;
        *(undefined1 *)((long)plVar32 + 0x11) = 1;
        if (bVar3 == 0) {
          bVar3 = 1;
        }
        *(byte *)(plVar32 + 2) = bVar3;
        setAllPagerFlags_part_0(plVar59);
      }
      goto LAB_004af3c0;
    }
    returnSingleInt(plVar19,(long)(int)(*(byte *)(plVar32 + 2) - 1));
    goto LAB_004b0b1c;
  case 0x25:
    if (pcVar60 != (char *)0x0) {
switchD_004aeaef_caseD_25:
      sqlite3CodeVerifyNamedSchema(param_1,lVar23);
      lVar23 = sqlite3LocateTable(param_1,2,pcVar60);
      if (lVar23 != 0) {
        for (lVar17 = *(long *)(lVar23 + 0x10); (lVar17 != 0 && ((*(byte *)(lVar17 + 99) & 3) != 2))
            ; lVar17 = *(long *)(lVar17 + 0x28)) {
        }
        *(undefined4 *)(param_1 + 7) = 7;
        sqlite3ViewGetColumnNames(param_1);
        iVar7 = (int)*(short *)(lVar23 + 0x36);
        if (0 < iVar7) {
          puVar48 = *(undefined8 **)(lVar23 + 8);
          uVar24 = 0;
          iVar8 = 0;
          do {
            uVar53 = *(ushort *)((long)puVar48 + 0xe);
            if ((uVar53 & 0x62) == 0) {
              iVar33 = 0;
LAB_004b029d:
              iVar43 = 0;
              if (((uVar53 & 1) != 0) && (iVar43 = 1, lVar17 != 0)) {
                psVar31 = *(short **)(lVar17 + 8);
                do {
                  if (*psVar31 == iVar8) break;
                  iVar43 = iVar43 + 1;
                  psVar31 = psVar31 + 1;
                } while (iVar7 + 1 != iVar43);
              }
              uVar38 = *(ushort *)((long)puVar48 + 0xc);
              if ((uVar38 == 0) || (*(char *)(lVar23 + 0x3f) != '\0')) {
LAB_004b24c7:
                uVar21 = 0;
              }
              else {
                piVar25 = *(int **)(lVar23 + 0x50);
                uVar21 = 0;
                if (piVar25 != (int *)0x0) {
                  if (((*piVar25 < (int)(uint)uVar38) || (1 < iVar33)) ||
                     (*(long *)(piVar25 + (long)(int)(uVar38 - 1) * 6 + 2) == 0)) goto LAB_004b24c7;
                  uVar21 = *(undefined8 *)(*(long *)(piVar25 + (long)(int)(uVar38 - 1) * 6 + 2) + 8)
                  ;
                }
              }
              bVar3 = *(byte *)(puVar48 + 1);
              if ((uVar53 & 4) == 0) {
                if (bVar3 < 0x10) {
                  pcVar51 = (char *)*puVar48;
                  pcVar18 = "";
                }
                else {
                  pcVar51 = (char *)*puVar48;
                  pcVar18 = (&sqlite3StdType)[(int)((bVar3 >> 4) - 1)];
                }
              }
              else {
                pcVar51 = (char *)*puVar48;
                sVar30 = strlen(pcVar51);
                pcVar18 = pcVar51 + sVar30 + 1;
              }
              pcVar50 = "issisi";
              if (*(long *)(lVar20 + 0x10) != 0) {
                pcVar50 = "issisii";
              }
              sqlite3VdbeMultiLoad
                        (plVar19,1,pcVar50,iVar8 - (int)uVar24,pcVar51,pcVar18,(bVar3 & 0xf) != 0,
                         uVar21,iVar43,iVar33,plVar59,pcVar60,uVar24);
              iVar7 = (int)*(short *)(lVar23 + 0x36);
            }
            else {
              if (*(long *)(lVar20 + 0x10) != 0) {
                iVar33 = 2;
                if ((uVar53 & 0x20) == 0) {
                  iVar33 = (-(uint)((uVar53 & 0x40) == 0) & 0xfffffffe) + 3;
                }
                goto LAB_004b029d;
              }
              uVar24 = (ulong)((int)uVar24 + 1);
            }
            iVar8 = iVar8 + 1;
            puVar48 = puVar48 + 2;
          } while (iVar8 < iVar7);
        }
      }
      goto LAB_004af3c0;
    }
    goto LAB_004b0b1c;
  case 0x26:
switchD_004aeaef_caseD_26:
    *(undefined4 *)(param_1 + 7) = 6;
    sqlite3CodeVerifyNamedSchema(param_1,lVar23);
    plVar59 = plVar44;
    pcVar60 = pcVar18;
    if (0 < (int)plVar44[5]) {
      lVar17 = 0;
      do {
        lVar20 = lVar17 * 0x20;
        puVar48 = (undefined8 *)(plVar44[4] + lVar20);
        if (lVar23 != 0) {
          while (iVar7 = sqlite3_stricmp(lVar23,*puVar48), iVar7 != 0) {
            lVar17 = lVar17 + 1;
            if ((int)plVar44[5] <= (int)lVar17) goto LAB_004ae9aa;
            lVar20 = lVar17 * 0x20;
            puVar48 = (undefined8 *)(plVar44[4] + lVar20);
          }
        }
        lVar28 = puVar48[3];
        iVar7 = *(int *)(lVar28 + 0xc);
        while (plVar32 = *(long **)(lVar28 + 0x10), iVar7 != 0) {
          if (plVar32 == (long *)0x0) goto LAB_004b116c;
          plVar27 = plVar32;
          while (*(short *)(plVar27[2] + 0x36) != 0) {
            plVar27 = (long *)*plVar27;
            if (plVar27 == (long *)0x0) goto LAB_004b1050;
          }
          iVar7 = iVar7 + -1;
          lVar28 = sqlite3MPrintf(plVar44,"SELECT*FROM\"%w\"",*(undefined8 *)plVar27[2]);
          if (lVar28 != 0) {
            sqlite3LockAndPrepare(plVar44,lVar28,0xffffffff,0,0,&local_90,0);
            sqlite3_finalize(local_90);
            sqlite3DbFreeNN(plVar44,lVar28);
          }
          lVar28 = *(long *)(plVar44[4] + 0x18 + lVar20);
        }
        if (plVar32 != (long *)0x0) {
LAB_004b1050:
          puVar48 = (undefined8 *)plVar32[2];
          pcVar51 = (char *)*puVar48;
          if (pcVar18 != (char *)0x0) {
            iVar7 = sqlite3_stricmp(pcVar18,pcVar51);
            while (iVar7 != 0) {
              plVar32 = (long *)*plVar32;
              if (plVar32 == (long *)0x0) goto LAB_004b116c;
              puVar48 = (undefined8 *)plVar32[2];
              pcVar51 = (char *)*puVar48;
              iVar7 = sqlite3_stricmp(pcVar18,pcVar51);
            }
          }
          uVar6 = *(uint *)(puVar48 + 6);
          pcVar50 = "view";
          if (((*(char *)((long)puVar48 + 0x3f) != '\x02') &&
              (pcVar50 = "virtual", *(char *)((long)puVar48 + 0x3f) != '\x01')) &&
             (pcVar50 = "table", (uVar6 & 0x1000) != 0)) {
            pcVar50 = "shadow";
          }
          if ((byte *)pcVar51 != (byte *)0x0) {
            pbVar47 = (byte *)(pcVar51 + 7);
            pcVar35 = "sqlite_";
            pbVar39 = (byte *)pcVar51;
            do {
              if ((*pbVar39 == 0) ||
                 (sqlite3UpperToLower[*pbVar39] != sqlite3UpperToLower[(byte)*pcVar35])) {
                if (sqlite3UpperToLower[*pbVar39] != sqlite3UpperToLower[(byte)*pcVar35])
                goto LAB_004b1130;
                break;
              }
              pbVar39 = pbVar39 + 1;
              pcVar35 = pcVar35 + 1;
            } while (pbVar47 != pbVar39);
            pbVar36 = (byte *)0x4b7147;
            pbVar39 = pbVar47;
            do {
              bVar3 = *pbVar39;
              if (bVar3 == *pbVar36) {
                if (bVar3 == 0) goto code_r0x004b1126;
              }
              else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar36]) {
                pbVar39 = (byte *)0x4b7155;
                goto LAB_004b1217;
              }
              pbVar39 = pbVar39 + 1;
              pbVar36 = pbVar36 + 1;
            } while( true );
          }
          goto LAB_004b1130;
        }
LAB_004b116c:
        lVar17 = lVar17 + 1;
      } while ((int)lVar17 < (int)plVar44[5]);
    }
    break;
  case 0x27:
    if (pcVar60 != (char *)0x0) {
switchD_004aeaef_caseD_27:
      uVar6 = (int)*pcVar60 - 0x30;
      if (2 < (byte)(*pcVar60 - 0x30U)) {
        uVar6 = 1;
        iVar7 = sqlite3StrICmp(pcVar60,"file");
        if (iVar7 != 0) {
          iVar7 = sqlite3StrICmp(pcVar60,"memory");
          uVar6 = (uint)(iVar7 == 0) * 2;
        }
      }
      lVar23 = *param_1;
      if ((*(byte *)(lVar23 + 0x62) != uVar6) &&
         (iVar7 = invalidateTempStorage(param_1), iVar7 == 0)) {
        *(char *)(lVar23 + 0x62) = (char)uVar6;
      }
      goto LAB_004af3c0;
    }
    uVar24 = (ulong)*(byte *)((long)plVar59 + 0x62);
LAB_004b0bc1:
    returnSingleInt(plVar19,uVar24);
    goto LAB_004b0b1c;
  case 0x28:
    puVar2 = sqlite3_temp_directory;
    if (pcVar60 != (char *)0x0) {
switchD_004aeaef_caseD_28:
      if ((*pcVar60 == '\0') ||
         ((iVar7 = (**(code **)(*plVar59 + 0x38))(*plVar59,pcVar60,1,&local_90), iVar7 == 0 &&
          ((uint)local_90 != 0)))) {
        if (*(byte *)((long)plVar59 + 0x62) < 2) {
          invalidateTempStorage(param_1);
        }
        sqlite3_free(sqlite3_temp_directory);
        if (*pcVar60 == '\0') {
          sqlite3_temp_directory = (undefined *)0x0;
        }
        else {
          sqlite3_temp_directory = (undefined *)sqlite3_mprintf(&DAT_004b7643,pcVar60);
        }
      }
      else {
        sqlite3ErrorMsg(param_1,"not a writable directory");
      }
      goto LAB_004af3c0;
    }
joined_r0x004b0d3b:
    if (puVar2 != (undefined *)0x0) {
      returnSingleText_part_0(plVar19);
    }
LAB_004b0b1c:
    sqlite3DbFreeNN(plVar59,pbVar16);
    goto LAB_004ae9ce;
  case 0x29:
    if (pcVar60 != (char *)0x0) {
switchD_004aeaef_caseD_29:
      iVar7 = sqlite3DecOrHexToI64(pcVar60,&local_90);
      plVar59 = plVar44;
      if ((iVar7 == 0) && (-1 < (long)local_90)) {
        uVar6 = 0;
        *(undefined4 *)((long)plVar44 + 0xb4) = 0;
        goto LAB_004affa8;
      }
    }
    lVar23 = (long)*(int *)((long)plVar59 + 0xb4);
    goto LAB_004aff55;
  case 0x2a:
    if (pcVar60 == (char *)0x0) {
      if ((code *)plVar59[0x2c] == sqlite3WalDefaultHook) goto LAB_004b0008;
      lVar23 = 0;
    }
    else {
switchD_004aeaef_caseD_2a:
      local_90 = local_90 & 0xffffffff00000000;
      sqlite3GetInt32(pcVar60,&local_90);
      if ((int)(uint)local_90 < 1) {
        plVar59[0x2c] = 0;
        plVar59[0x2d] = 0;
        lVar23 = 0;
      }
      else {
        plVar59[0x2c] = (long)sqlite3WalDefaultHook;
        plVar59[0x2d] = (long)(int)(uint)local_90;
LAB_004b0008:
        lVar23 = (long)(int)plVar59[0x2d];
      }
    }
LAB_004aff55:
    returnSingleInt(plVar19,lVar23);
    break;
  case 0x2b:
    uVar6 = 0xc;
    if (*param_3 != 0) {
      uVar6 = uVar34;
    }
    uVar52 = (ulong)uVar6;
    if (pcVar60 != (char *)0x0) {
LAB_004b09b9:
      iVar7 = sqlite3StrICmp(pcVar60,"full");
      if (iVar7 == 0) {
        uVar49 = 1;
      }
      else {
        iVar7 = sqlite3StrICmp(pcVar60,"restart");
        if (iVar7 == 0) {
          uVar49 = 2;
        }
        else {
          iVar7 = sqlite3StrICmp(pcVar60,"truncate");
          uVar49 = uVar49 & 0xffffffff;
          if (iVar7 == 0) {
            uVar49 = 3;
          }
        }
      }
    }
    *(undefined4 *)(param_1 + 7) = 3;
    sqlite3VdbeAddOp3(plVar19,6,uVar52 & 0xffffffff,uVar49,1);
    sqlite3VdbeAddOp3(plVar19,0x52,1,3,0);
  }
LAB_004ae9aa:
  sqlite3DbFreeNN(plVar59,pbVar16);
  if (pcVar60 != (char *)0x0) {
LAB_004ae9c0:
    sqlite3DbFreeNN(plVar59,pcVar60);
  }
LAB_004ae9ce:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
code_r0x004b1126:
  pcVar51 = "sqlite_schema";
  goto LAB_004b1130;
LAB_004b1217:
  bVar3 = *pbVar47;
  if (bVar3 == *pbVar39) {
    if (bVar3 == 0) goto code_r0x004b1225;
  }
  else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar39]) goto LAB_004b1130;
  pbVar47 = pbVar47 + 1;
  pbVar39 = pbVar39 + 1;
  goto LAB_004b1217;
code_r0x004b1225:
  pcVar51 = "sqlite_temp_schema";
LAB_004b1130:
  sqlite3VdbeMultiLoad
            (plVar19,1,"sssiii",*(undefined8 *)(plVar44[4] + lVar20),pcVar51,pcVar50,
             (int)*(short *)((long)puVar48 + 0x36),uVar6 >> 7 & 1,uVar6 >> 0x10 & 1);
  plVar32 = (long *)*plVar32;
  if (plVar32 == (long *)0x0) goto LAB_004b116c;
  goto LAB_004b1050;
LAB_004b1618:
  puVar40 = ppuVar55[2];
  ppuVar55 = ppuVar55 + 2;
  if (puVar40 == (undefined1 *)0x0) goto LAB_004af45b;
  goto LAB_004af3f7;
LAB_004af45b:
  if (*ppuVar55 == (undefined *)0x0) {
    sqlite3ErrorMsg(param_1,"unsupported encoding: %s",pcVar60);
  }
LAB_004af3c0:
  sqlite3DbFreeNN(plVar59,pbVar16);
  goto LAB_004ae9c0;
}

