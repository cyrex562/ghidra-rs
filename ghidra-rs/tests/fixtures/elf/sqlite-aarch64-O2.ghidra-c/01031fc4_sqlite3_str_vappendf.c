
/* WARNING: Type propagation algorithm not settling */

void sqlite3_str_vappendf(long *param_1,byte *param_2,long *param_3)

{
  bool bVar1;
  ulong uVar2;
  undefined1 (*pauVar3) [16];
  byte bVar4;
  byte bVar5;
  ushort uVar6;
  undefined1 auVar7 [16];
  undefined1 b [16];
  undefined1 b_00 [16];
  undefined1 b_01 [16];
  undefined1 b_02 [16];
  undefined1 b_03 [16];
  undefined1 b_04 [16];
  undefined1 b_05 [16];
  undefined1 b_06 [16];
  undefined1 b_07 [16];
  undefined1 b_08 [16];
  undefined1 b_09 [16];
  undefined1 b_10 [16];
  undefined1 b_11 [16];
  undefined1 b_12 [16];
  undefined1 b_13 [16];
  undefined1 b_14 [16];
  undefined1 b_15 [16];
  undefined1 b_16 [16];
  undefined1 b_17 [16];
  int iVar8;
  undefined4 uVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  bool bVar13;
  bool bVar14;
  short sVar15;
  undefined1 a [16];
  unkbyte9 Var16;
  undefined1 a_00 [16];
  undefined1 a_01 [16];
  undefined1 a_02 [16];
  undefined1 a_03 [16];
  undefined1 auVar17 [15];
  bool bVar18;
  bool bVar19;
  bool bVar20;
  undefined7 uVar21;
  uint uVar22;
  bool bVar23;
  bool bVar24;
  uint uVar25;
  compiler_rt_comparef_Order cVar26;
  compiler_rt_comparef_Order cVar27;
  i32 iVar28;
  uint uVar29;
  int iVar30;
  ulong *puVar31;
  u8 *puVar32;
  usize uVar33;
  ____u8 puVar34;
  u8 uVar35;
  undefined8 *puVar36;
  long lVar37;
  uint *puVar38;
  f64 *pfVar39;
  long *plVar40;
  int *piVar41;
  undefined8 uVar42;
  long lVar43;
  uint uVar44;
  u8 *puVar45;
  ulong uVar46;
  byte bVar47;
  uint uVar48;
  undefined1 (*pauVar49) [16];
  long lVar50;
  uint uVar51;
  undefined1 *puVar52;
  long lVar53;
  ulong uVar54;
  u8 *puVar55;
  byte *pbVar56;
  usize uVar57;
  ____const_u8 puVar58;
  c_char *s;
  ulong uVar59;
  u8 uVar60;
  ulong uVar61;
  ____u8 puVar62;
  byte *pbVar63;
  f64 fVar64;
  int iVar71;
  undefined1 a_04 [16];
  f128 fVar65;
  f128 a_05;
  undefined1 auVar66 [16];
  undefined1 auVar67 [16];
  int iVar72;
  undefined1 auVar68 [16];
  undefined1 a_06 [16];
  undefined1 a_07 [16];
  undefined1 auVar69 [16];
  undefined1 auVar70 [16];
  undefined1 uVar73;
  undefined1 uVar74;
  undefined1 uVar75;
  undefined1 uVar76;
  undefined1 uVar77;
  undefined1 uVar78;
  undefined1 uVar79;
  undefined1 uVar80;
  undefined1 uVar81;
  undefined1 uVar82;
  undefined1 uVar83;
  undefined1 uVar84;
  undefined1 uVar85;
  undefined1 uVar86;
  undefined1 uVar87;
  undefined1 uVar88;
  int iVar89;
  int iVar90;
  int iVar91;
  int iVar92;
  int iVar93;
  int iVar94;
  int iVar95;
  int iVar96;
  int iVar97;
  int iVar98;
  int iVar99;
  int iVar100;
  int iVar101;
  int iVar102;
  int iVar103;
  int iVar104;
  int iVar105;
  int iVar106;
  int iVar107;
  int iVar108;
  int iVar109;
  f64 fVar110;
  double a_08;
  uint5 uVar111;
  undefined1 auVar112 [16];
  uint5 uVar113;
  undefined1 auVar114 [16];
  ____u8 local_130;
  int *local_120;
  ____u8 local_110;
  undefined1 uStack_108;
  undefined7 uStack_107;
  undefined4 local_f0;
  undefined4 uStack_ec;
  undefined8 uStack_e8;
  byte bStack_d1;
  undefined4 local_d0;
  
  bVar4 = *(byte *)((long)param_1 + 0x1d);
  if ((bVar4 >> 1 & 1) == 0) {
    local_120 = (int *)0x0;
  }
  else {
    uVar29 = *(uint *)(param_3 + 3);
    if (((int)uVar29 < 0) && (*(uint *)(param_3 + 3) = uVar29 + 8, uVar29 < 0xfffffff9)) {
      puVar36 = (undefined8 *)(param_3[1] + (long)(int)uVar29);
    }
    else {
      puVar36 = (undefined8 *)*param_3;
      *param_3 = (long)(puVar36 + 1);
    }
    local_120 = (int *)*puVar36;
  }
  local_110 = (____u8)0x0;
LAB_010320d4:
  if (*param_2 == 0x25) {
    puVar58 = param_2;
  }
  else {
    if (*param_2 == 0) {
switchD_010328b0_default:
      return;
    }
    lVar37 = 0;
    uVar61 = 0;
    do {
      uVar59 = uVar61 + 1;
      lVar37 = lVar37 + 0x100000000;
      lVar50 = uVar61 + 1;
      uVar61 = uVar59;
    } while (param_2[lVar50] != 0x25 && param_2[lVar50] != 0);
    uVar29 = *(uint *)(param_1 + 3);
    uVar44 = uVar29 + (int)uVar59;
    if (uVar44 < *(uint *)(param_1 + 2)) {
      if ((int)uVar59 != 0) {
        *(uint *)(param_1 + 3) = uVar44;
        memcpyFast((____u8)(param_1[1] + (ulong)uVar29),param_2,lVar37 >> 0x20);
      }
    }
    else {
      enlargeAndAppend(param_1,param_2,uVar59 & 0xffffffff);
    }
    puVar58 = param_2 + uVar59;
    local_110 = param_2;
    if (param_2[uVar59] == 0) {
      return;
    }
  }
  pbVar56 = puVar58 + 1;
  bVar47 = *pbVar56;
  if (bVar47 == 0) {
    uVar44 = *(uint *)(param_1 + 3);
    uVar29 = uVar44 + 1;
    if (uVar29 < *(uint *)(param_1 + 2)) {
      *(uint *)(param_1 + 3) = uVar29;
      *(undefined1 *)(param_1[1] + (ulong)uVar44) = 0x25;
      return;
    }
    enlargeAndAppend(param_1,&DAT_01005b6b,1);
    return;
  }
  uVar35 = 0;
  iVar30 = 0;
  bVar23 = false;
  bVar1 = false;
  uVar44 = 0;
  uVar57 = 0;
  uVar29 = 0xffffffff;
  bVar20 = false;
  bVar14 = false;
  do {
    uVar48 = (uint)bVar47;
    iVar71 = 0;
    param_2 = pbVar56;
    bVar24 = true;
    switch(uVar48) {
    case 0x20:
    case 0x2b:
      bVar24 = bVar14;
      uVar44 = uVar48;
      goto switchD_010321e0_caseD_2d;
    case 0x21:
      iVar30 = 1;
      bVar23 = true;
      break;
    default:
      goto switchD_010321e0_caseD_22;
    case 0x23:
      bVar1 = true;
      break;
    case 0x2a:
      if ((bVar4 >> 1 & 1) == 0) {
        uVar48 = *(uint *)(param_3 + 3);
        if (((int)uVar48 < 0) && (*(uint *)(param_3 + 3) = uVar48 + 8, uVar48 < 0xfffffff9)) {
          puVar38 = (uint *)(param_3[1] + (long)(int)uVar48);
        }
        else {
          puVar38 = (uint *)*param_3;
          *param_3 = (long)(puVar38 + 2);
        }
        uVar25 = *puVar38;
      }
      else {
        iVar71 = local_120[1];
        if (iVar71 < *local_120) {
          puVar31 = *(ulong **)(*(long *)(local_120 + 2) + (long)iVar71 * 8);
          local_120[1] = iVar71 + 1;
          uVar6 = (ushort)puVar31[1];
          if ((uVar6 & 0x24) == 0) {
            if ((uVar6 >> 3 & 1) == 0) {
              if (((uVar6 & 0x12) == 0) || (puVar31[2] == 0)) goto LAB_010323cc;
              uVar25 = memIntValue();
            }
            else {
              auVar114._0_8_ = *puVar31;
              auVar114._8_8_ = 0;
              uVar25 = doubleToInt64(auVar114);
            }
          }
          else {
            uVar25 = (uint)*puVar31;
          }
        }
        else {
LAB_010323cc:
          uVar25 = 0;
        }
      }
      uVar48 = (uint)pbVar56[1];
      uVar51 = 0;
      if (uVar25 != 0x80000000) {
        uVar51 = -uVar25;
      }
      if ((int)uVar25 < 0) {
        bVar14 = true;
        uVar25 = uVar51;
      }
      uVar57 = (usize)uVar25;
      bVar24 = bVar14;
      if ((uVar48 == 0x2e) || (uVar48 == 0x6c)) goto switchD_010321e0_caseD_2d;
      iVar71 = 0;
      param_2 = pbVar56 + 1;
      goto switchD_010321e0_caseD_22;
    case 0x2c:
      uVar35 = 0x2c;
      break;
    case 0x2d:
      goto switchD_010321e0_caseD_2d;
    case 0x2e:
      param_2 = pbVar56 + 1;
      uVar48 = (uint)*param_2;
      if (uVar48 == 0x2a) {
        if ((bVar4 >> 1 & 1) == 0) {
          uVar29 = *(uint *)(param_3 + 3);
          if (((int)uVar29 < 0) && (*(uint *)(param_3 + 3) = uVar29 + 8, uVar29 < 0xfffffff9)) {
            puVar38 = (uint *)(param_3[1] + (long)(int)uVar29);
          }
          else {
            puVar38 = (uint *)*param_3;
            *param_3 = (long)(puVar38 + 2);
          }
          uVar25 = *puVar38;
        }
        else {
          iVar71 = local_120[1];
          if (iVar71 < *local_120) {
            puVar31 = *(ulong **)(*(long *)(local_120 + 2) + (long)iVar71 * 8);
            local_120[1] = iVar71 + 1;
            uVar6 = (ushort)puVar31[1];
            if ((uVar6 & 0x24) == 0) {
              if ((uVar6 >> 3 & 1) == 0) {
                if (((uVar6 & 0x12) == 0) || (puVar31[2] == 0)) goto LAB_01032464;
                uVar25 = memIntValue();
              }
              else {
                auVar112._0_8_ = *puVar31;
                auVar112._8_8_ = 0;
                uVar25 = doubleToInt64(auVar112);
              }
            }
            else {
              uVar25 = (uint)*puVar31;
            }
          }
          else {
LAB_01032464:
            uVar25 = 0;
          }
        }
        param_2 = pbVar56 + 2;
        uVar48 = (uint)*param_2;
        uVar29 = 0xffffffff;
        if (uVar25 != 0x80000000) {
          uVar29 = -uVar25;
        }
        if (-1 < (int)uVar25) {
          uVar29 = uVar25;
        }
      }
      else if (uVar48 - 0x30 < 10) {
        uVar29 = 0;
        do {
          iVar71 = uVar48 + uVar29 * 10;
          param_2 = param_2 + 1;
          uVar48 = (uint)*param_2;
          uVar29 = iVar71 - 0x30;
        } while (uVar48 - 0x30 < 10);
        uVar29 = uVar29 & 0x7fffffff;
      }
      else {
        uVar29 = 0;
      }
      if (uVar48 != 0x6c) {
LAB_010324d4:
        iVar71 = 0;
        goto switchD_010321e0_caseD_22;
      }
      pbVar56 = param_2 + -1;
      break;
    case 0x30:
      bVar20 = true;
      break;
    case 0x31:
    case 0x32:
    case 0x33:
    case 0x34:
    case 0x35:
    case 0x36:
    case 0x37:
    case 0x38:
    case 0x39:
      uVar25 = uVar48 - 0x30;
      param_2 = pbVar56 + 1;
      uVar48 = (uint)*param_2;
      if (uVar48 - 0x30 < 10) {
        do {
          pbVar56 = param_2;
          iVar71 = uVar48 + uVar25 * 10;
          param_2 = pbVar56 + 1;
          uVar48 = (uint)*param_2;
          uVar25 = iVar71 - 0x30;
        } while (uVar48 - 0x30 < 10);
      }
      uVar57 = (usize)(uVar25 & 0x7fffffff);
      if ((uVar48 != 0x2e) && (uVar48 != 0x6c)) goto LAB_010324d4;
      break;
    case 0x6c:
      param_2 = pbVar56 + 1;
      uVar48 = (uint)*param_2;
      if (uVar48 == 0x6c) {
        param_2 = pbVar56 + 2;
        uVar48 = (uint)*param_2;
        iVar71 = 2;
      }
      else {
        iVar71 = 1;
      }
      goto switchD_010321e0_caseD_22;
    }
    bVar24 = bVar14;
switchD_010321e0_caseD_2d:
    pbVar56 = pbVar56 + 1;
    bVar47 = *pbVar56;
    bVar14 = bVar24;
    if (bVar47 == 0) {
      return;
    }
  } while( true );
switchD_010321e0_caseD_22:
  bVar13 = false;
  iVar72 = 0;
  bVar18 = false;
  bVar19 = false;
  lVar37 = 0;
  bVar24 = true;
  uVar60 = 0x27;
  puVar52 = fmtinfo;
  switch(uVar48) {
  case 0x25:
    bVar13 = false;
    iVar72 = 0;
    bVar18 = false;
    bVar19 = false;
    bVar24 = true;
    lVar37 = 0x12;
    puVar52 = fmtinfo + 0x6c;
    break;
  default:
    if (uVar48 == 0x53) {
      bVar13 = false;
      iVar72 = 0;
      bVar18 = false;
      bVar19 = false;
      bVar24 = true;
      uVar60 = 0x27;
      lVar37 = 0x15;
      puVar52 = fmtinfo + 0x7e;
    }
    else {
      if (uVar48 != 0x72) {
        return;
      }
      bVar13 = false;
      iVar72 = 0;
      bVar18 = false;
      bVar24 = true;
      uVar60 = 0x27;
      bVar19 = true;
      lVar37 = 0x16;
      puVar52 = fmtinfo + 0x84;
    }
    break;
  case 0x45:
    bVar13 = false;
    iVar72 = 0;
    bVar18 = false;
    bVar19 = false;
    bVar24 = true;
    lVar37 = 0xe;
    puVar52 = fmtinfo + 0x54;
    break;
  case 0x47:
    bVar13 = false;
    bVar18 = false;
    bVar19 = false;
    bVar24 = true;
    iVar72 = 1;
    lVar37 = 0xf;
    puVar52 = fmtinfo + 0x5a;
    break;
  case 0x51:
    iVar72 = 0;
    bVar18 = false;
    bVar19 = false;
    bVar13 = true;
    bVar24 = true;
    lVar37 = 5;
    puVar52 = fmtinfo + 0x1e;
    break;
  case 0x54:
    bVar13 = false;
    iVar72 = 0;
    bVar18 = false;
    bVar19 = false;
    bVar24 = true;
    lVar37 = 0x14;
    puVar52 = fmtinfo + 0x78;
    break;
  case 0x58:
    bVar13 = false;
    iVar72 = 0;
    bVar18 = false;
    bVar19 = false;
    bVar24 = true;
    lVar37 = 0xb;
    puVar52 = fmtinfo + 0x42;
    break;
  case 99:
    bVar13 = false;
    iVar72 = 0;
    bVar18 = false;
    bVar19 = false;
    bVar24 = true;
    lVar37 = 7;
    puVar52 = fmtinfo + 0x2a;
    break;
  case 100:
    break;
  case 0x65:
    bVar13 = false;
    iVar72 = 0;
    bVar18 = false;
    bVar19 = false;
    bVar24 = true;
    lVar37 = 0xd;
    puVar52 = fmtinfo + 0x4e;
    break;
  case 0x66:
    bVar13 = false;
    iVar72 = 0;
    bVar19 = false;
    bVar24 = true;
    bVar18 = true;
    lVar37 = 0xc;
    puVar52 = fmtinfo + 0x48;
    break;
  case 0x67:
    bVar13 = false;
    bVar18 = false;
    bVar19 = false;
    bVar24 = true;
    iVar72 = 1;
    lVar37 = 2;
    puVar52 = fmtinfo + 0xc;
    break;
  case 0x69:
    bVar13 = false;
    iVar72 = 0;
    bVar18 = false;
    bVar19 = false;
    bVar24 = true;
    lVar37 = 0x10;
    puVar52 = fmtinfo + 0x60;
    break;
  case 0x6e:
    bVar13 = false;
    iVar72 = 0;
    bVar18 = false;
    bVar19 = false;
    bVar24 = true;
    lVar37 = 0x11;
    puVar52 = fmtinfo + 0x66;
    break;
  case 0x6f:
    bVar13 = false;
    iVar72 = 0;
    bVar18 = false;
    bVar19 = false;
    bVar24 = true;
    lVar37 = 8;
    puVar52 = fmtinfo + 0x30;
    break;
  case 0x70:
    bVar13 = false;
    iVar72 = 0;
    bVar18 = false;
    bVar19 = false;
    bVar24 = true;
    lVar37 = 0x13;
    puVar52 = fmtinfo + 0x72;
    break;
  case 0x71:
    bVar13 = false;
    iVar72 = 0;
    bVar18 = false;
    bVar19 = false;
    bVar24 = true;
    lVar37 = 4;
    puVar52 = fmtinfo + 0x18;
    break;
  case 0x73:
    bVar13 = false;
    iVar72 = 0;
    bVar18 = false;
    bVar19 = false;
    bVar24 = true;
    lVar37 = 1;
    puVar52 = fmtinfo + 6;
    break;
  case 0x75:
    bVar13 = false;
    iVar72 = 0;
    bVar18 = false;
    bVar19 = false;
    bVar24 = true;
    lVar37 = 9;
    puVar52 = fmtinfo + 0x36;
    break;
  case 0x77:
    bVar13 = false;
    iVar72 = 0;
    bVar18 = false;
    bVar19 = false;
    bVar24 = true;
    uVar60 = 0x22;
    lVar37 = 6;
    puVar52 = fmtinfo + 0x24;
    break;
  case 0x78:
    bVar13 = false;
    iVar72 = 0;
    bVar18 = false;
    bVar19 = false;
    bVar24 = true;
    lVar37 = 10;
    puVar52 = fmtinfo + 0x3c;
    break;
  case 0x7a:
    bVar13 = false;
    bVar24 = false;
    iVar72 = 0;
    bVar18 = false;
    bVar19 = false;
    lVar37 = 3;
    puVar52 = fmtinfo + 0x12;
  }
  uVar48 = (uint)uVar57;
  switch(puVar52[3]) {
  case 0:
  case 0xf:
    uVar35 = 0;
  case 0x10:
switchD_010328b0_caseD_10:
    if ((1L << lVar37 & 0x3e0ffaU) == 0) {
      if ((bVar4 >> 1 & 1) == 0) {
        uVar25 = *(uint *)(param_3 + 3);
        if (iVar71 == 0) {
          if (((int)uVar25 < 0) && (*(uint *)(param_3 + 3) = uVar25 + 8, uVar25 < 0xfffffff9)) {
            piVar41 = (int *)(param_3[1] + (long)(int)uVar25);
          }
          else {
            piVar41 = (int *)*param_3;
            *param_3 = (long)(piVar41 + 2);
          }
          uVar61 = (ulong)*piVar41;
        }
        else if (((int)uVar25 < 0) && (*(uint *)(param_3 + 3) = uVar25 + 8, uVar25 < 0xfffffff9)) {
          uVar61 = *(ulong *)(param_3[1] + (long)(int)uVar25);
        }
        else {
          puVar31 = (ulong *)*param_3;
          *param_3 = (long)(puVar31 + 1);
          uVar61 = *puVar31;
        }
        goto LAB_010332c4;
      }
      iVar30 = local_120[1];
      if (*local_120 <= iVar30) {
        uVar59 = 0;
        goto LAB_010338c4;
      }
      puVar31 = *(ulong **)(*(long *)(local_120 + 2) + (long)iVar30 * 8);
      local_120[1] = iVar30 + 1;
      uVar6 = (ushort)puVar31[1];
      if ((uVar6 & 0x24) == 0) {
        if ((uVar6 >> 3 & 1) != 0) {
          auVar69._0_8_ = *puVar31;
          auVar69._8_8_ = 0;
          uVar61 = doubleToInt64(auVar69);
          goto LAB_010332c4;
        }
        if (((uVar6 & 0x12) != 0) && (puVar31[2] != 0)) {
          uVar61 = memIntValue();
          goto LAB_010332c4;
        }
        uVar59 = 0;
      }
      else {
        uVar61 = *puVar31;
LAB_010332c4:
        uVar25 = 0x2d;
        if (-1 < (long)uVar61) {
          uVar25 = uVar44;
        }
        uVar59 = -uVar61;
        if (-1 < (long)uVar61) {
          uVar59 = uVar61;
        }
        uVar44 = uVar25;
      }
LAB_010338c8:
      bVar1 = bVar1 && uVar59 != 0;
    }
    else {
      if ((bVar4 >> 1 & 1) == 0) {
        uVar44 = *(uint *)(param_3 + 3);
        if (iVar71 == 0) {
          if (((int)uVar44 < 0) && (*(uint *)(param_3 + 3) = uVar44 + 8, uVar44 < 0xfffffff9)) {
            puVar38 = (uint *)(param_3[1] + (long)(int)uVar44);
          }
          else {
            puVar38 = (uint *)*param_3;
            *param_3 = (long)(puVar38 + 2);
          }
          uVar59 = (ulong)*puVar38;
        }
        else if (((int)uVar44 < 0) && (*(uint *)(param_3 + 3) = uVar44 + 8, uVar44 < 0xfffffff9)) {
          uVar59 = *(ulong *)(param_3[1] + (long)(int)uVar44);
        }
        else {
          puVar31 = (ulong *)*param_3;
          *param_3 = (long)(puVar31 + 1);
          uVar59 = *puVar31;
        }
LAB_010338c0:
        uVar44 = 0;
LAB_010338c4:
        goto LAB_010338c8;
      }
      iVar30 = local_120[1];
      if (iVar30 < *local_120) {
        puVar31 = *(ulong **)(*(long *)(local_120 + 2) + (long)iVar30 * 8);
        local_120[1] = iVar30 + 1;
        uVar6 = (ushort)puVar31[1];
        if ((uVar6 & 0x24) == 0) {
          if ((uVar6 >> 3 & 1) == 0) {
            if (((uVar6 & 0x12) == 0) || (puVar31[2] == 0)) goto LAB_010331b0;
            uVar59 = memIntValue();
          }
          else {
            auVar68._0_8_ = *puVar31;
            auVar68._8_8_ = 0;
            uVar59 = doubleToInt64(auVar68);
          }
        }
        else {
          uVar59 = *puVar31;
        }
        goto LAB_010338c0;
      }
LAB_010331b0:
      uVar59 = 0;
      uVar44 = 0;
      bVar1 = false;
    }
    if (bVar20) {
      uVar48 = uVar48 - (uVar44 != 0);
      if ((int)uVar29 <= (int)uVar48) {
        uVar29 = uVar48;
      }
    }
    if ((int)uVar29 < 0x25) {
      local_130 = (____u8)0x0;
      puVar34 = (____u8)&local_d0;
      uVar61 = 0x46;
    }
    else {
      uVar61 = (ulong)(uVar29 + 10);
      if (uVar35 != 0) {
        uVar61 = uVar61 + (ulong)uVar29 / 3;
      }
      puVar34 = (____u8)printfTempBuf(param_1,uVar61);
      local_130 = puVar34;
      if (puVar34 == (____u8)0x0) {
        return;
      }
    }
    iVar30 = (int)uVar61;
    puVar62 = puVar34 + iVar30;
    local_110 = puVar62 + -1;
    if (bVar19) {
      uVar46 = (uVar59 / 10) * -0x3333333333333333 + 0x3333333333333333;
      uVar61 = 0;
      if (0x1999999999999999 < (uVar46 >> 1 | uVar46 << 0x3f) && uVar59 % 10 < 4) {
        uVar61 = uVar59 % 10;
      }
      local_110 = puVar62 + -3;
      *(undefined2 *)local_110 = *(undefined2 *)("thstndrd" + uVar61 * 2);
    }
    uVar25 = (uint)local_110;
    bVar47 = puVar52[4];
    uVar61 = (ulong)(byte)puVar52[1];
    iVar71 = iVar30 + (int)puVar34;
    uVar48 = (uVar29 + uVar25) - iVar71;
    lVar50 = 0;
    do {
      uVar46 = 0;
      if (uVar61 != 0) {
        uVar46 = uVar59 / uVar61;
      }
      bVar23 = uVar61 <= uVar59;
      lVar43 = lVar50 + -1;
      uVar48 = uVar48 - 1;
      local_110[lVar50 + -1] =
           "0123456789ABCDEF0123456789abcdef"[(uVar59 - uVar46 * uVar61) + (ulong)bVar47];
      lVar50 = lVar43;
      uVar59 = uVar46;
    } while (bVar23);
    uVar51 = (~uVar25 + iVar30 + (int)puVar34) - (int)lVar43;
    if ((int)uVar51 < (int)uVar29) {
      local_110 = local_110 + (lVar43 - (ulong)uVar48) + -1;
      fastMemset(local_110,0x30,(ulong)(((uVar29 + uVar25) - iVar71) + (int)lVar43) + 1);
    }
    else {
      local_110 = local_110 + lVar43;
      uVar29 = uVar51;
    }
    if (uVar35 != 0) {
      lVar50 = (long)(int)(uVar29 - 1);
      uVar61 = (lVar50 / 3 + (lVar50 >> 0x3f)) - (lVar50 * 0x55555556 >> 0x3f);
      local_110 = local_110 + -(uVar61 & 0xffffffff);
      if (3 < (int)uVar29) {
        uVar59 = 0;
        iVar30 = (uVar29 - 1) % 3 + 1;
        do {
          lVar50 = (long)(int)uVar59;
          iVar30 = iVar30 + -1;
          local_110[lVar50] = local_110[lVar50 + (int)uVar61];
          if (iVar30 == 0) {
            uVar59 = lVar50 + 1;
            uVar61 = (ulong)((int)uVar61 - 1);
            iVar30 = 3;
            local_110[uVar59] = uVar35;
          }
          uVar59 = (ulong)((int)uVar59 + 1);
        } while (0 < (int)uVar61);
      }
    }
    if (uVar44 != 0) {
      local_110 = local_110 + -1;
      *local_110 = (u8)uVar44;
    }
    bVar1 = (bool)(bVar1 ^ 1);
    if ((1L << lVar37 & 0x77f2ffU) != 0) {
      bVar1 = true;
    }
    if (!bVar1) {
      uVar35 = *(u8 *)((long)&aPrefix + (ulong)(byte)puVar52[5]);
      puVar32 = (u8 *)((long)&aPrefix + (ulong)(byte)puVar52[5] + 1);
      do {
        local_110 = local_110 + -1;
        *local_110 = uVar35;
        uVar35 = *puVar32;
        puVar32 = puVar32 + 1;
      } while (uVar35 != 0);
    }
    uVar61 = (ulong)(uint)(((int)puVar62 + -1) - (int)local_110);
    break;
  case 1:
  case 2:
  case 3:
    if ((bVar4 >> 1 & 1) == 0) {
      uVar25 = *(uint *)((long)param_3 + 0x1c);
      if (((int)uVar25 < 0) &&
         (*(uint *)((long)param_3 + 0x1c) = uVar25 + 0x10, uVar25 < 0xfffffff1)) {
        fVar110 = *(f64 *)(param_3[2] + (long)(int)uVar25);
      }
      else {
        pfVar39 = (f64 *)*param_3;
        *param_3 = (long)(pfVar39 + 1);
        fVar110 = *pfVar39;
      }
LAB_01032f0c:
      a_04 = (undefined1  [16])__extenddftf2(fVar110);
      uVar25 = uVar29;
      if (99999999 < (int)uVar29) {
        uVar25 = 100000000;
      }
      uVar51 = 6;
      if (-1 < (int)uVar29) {
        uVar51 = uVar25;
      }
      if ((double)fVar110 < 0.0) {
        bStack_d1 = a_04[0xf];
        uVar44 = 0x2d;
        auVar17 = a_04._0_15_;
        a_04[0xf] = bStack_d1 ^ 0x80;
        a_04._0_15_ = auVar17;
      }
    }
    else {
      iVar71 = local_120[1];
      if (iVar71 < *local_120) {
        pfVar39 = *(f64 **)(*(long *)(local_120 + 2) + (long)iVar71 * 8);
        local_120[1] = iVar71 + 1;
        uVar6 = *(ushort *)(pfVar39 + 1);
        if ((uVar6 >> 3 & 1) == 0) {
          if ((uVar6 & 0x24) == 0) {
            if ((uVar6 & 0x12) == 0) goto LAB_01033398;
            fVar110 = (f64)memRealValue();
          }
          else {
            fVar110 = (f64)(double)(long)*pfVar39;
          }
        }
        else {
          fVar110 = *pfVar39;
        }
        goto LAB_01032f0c;
      }
LAB_01033398:
      a_04 = ZEXT816(0);
      uVar25 = uVar29;
      if (99999999 < (int)uVar29) {
        uVar25 = 100000000;
      }
      uVar51 = 6;
      if (-1 < (int)uVar29) {
        uVar51 = uVar25;
      }
    }
    iVar71 = 0;
    if (0 < (int)uVar51) {
      iVar71 = iVar72;
    }
    uVar51 = uVar51 - iVar71;
    uVar29 = uVar51 & 0xfff;
    a_08 = *(double *)(arRound + (ulong)(uVar29 % 10) * 8);
    if (9 < uVar29) {
      uVar29 = uVar29 + 10;
      do {
        a_08 = a_08 * 1e-10;
        uVar29 = uVar29 - 10;
      } while (0x13 < uVar29);
    }
    fVar110 = (f64)a_08;
    if (bVar18) {
      fVar110 = __trunctfdf2((f128)a_04);
      sVar15 = (short)((((uint)((ulong)fVar110 >> 0x34) & 0x7ff) - 0x3ff) * 0x5556 >> 0x10);
      fVar65 = __extenddftf2((f64)a_08);
      b[8] = 0x74;
      b._0_8_ = 0xd000000000000000;
      b[9] = 0x26;
      b[10] = 0x1e;
      b[0xb] = 0x5f;
      b[0xc] = 0xe0;
      b[0xd] = 0x59;
      b[0xe] = 0xcb;
      b[0xf] = 0x3f;
      a_05 = __multf3((f128)a_04,(f128)b);
      fVar65 = __addtf3(a_05,fVar65);
      fVar110 = __trunctfdf2(fVar65);
      if (0xe < (int)(uVar51 + (int)(short)(sVar15 - (sVar15 >> 0xf)))) {
        fVar110 = (f64)a_08;
      }
      fVar65 = __extenddftf2(fVar110);
      a_04 = (undefined1  [16])__addtf3((f128)a_04,fVar65);
    }
    uStack_e8 = a_04._8_8_;
    local_f0 = a_04._0_4_;
    uStack_ec = a_04._4_4_;
    fVar64 = __trunctfdf2((f128)a_04);
    if (NAN((double)fVar64)) {
      uVar61 = 3;
      local_110 = &UNK_01004908;
LAB_01033d68:
      local_130 = (____u8)0x0;
    }
    else {
      cVar26 = __getf2((f128)a_04,(f128)ZEXT816(0));
      if (cVar26 < gt) {
        uVar29 = 0;
      }
      else {
        b_00[8] = 0x37;
        b_00._0_8_ = 0xd000000000000000;
        b_00[9] = 0x4c;
        b_00[10] = 0x59;
        b_00[0xb] = 0xd2;
        b_00[0xc] = 0x9a;
        b_00[0xd] = 0x24;
        b_00[0xe] = 0x4b;
        b_00[0xf] = 0x41;
        cVar26 = __getf2((f128)a_04,(f128)b_00);
        if (cVar26 < eq) {
          a_06._9_7_ = 0x3fff0000000000;
          a_06._0_9_ = (unkuint9)0;
          uVar25 = 0;
        }
        else {
          b_01[8] = 0x25;
          b_01._0_8_ = 0xa5d7e6bfcfab0900;
          b_01[9] = 0x76;
          b_01[10] = 0x7d;
          b_01[0xb] = 0x8d;
          b_01[0xc] = 0x71;
          b_01[0xd] = 0x4e;
          b_01[0xe] = 0x97;
          b_01[0xf] = 0x42;
          cVar26 = __getf2((f128)a_04,(f128)b_01);
          if (cVar26 < eq) {
            a_06[8] = 0x37;
            a_06._0_8_ = 0xd000000000000000;
            a_06._9_7_ = 0x414b249ad2594c;
            uVar25 = 100;
          }
          else {
            b_02[8] = 0x59;
            b_02._0_8_ = 0xbf7be432daebe4d4;
            b_02[9] = 7;
            b_02[10] = 0x80;
            b_02[0xb] = 200;
            b_02[0xc] = 0x43;
            b_02[0xd] = 0x7e;
            b_02[0xe] = 0xe3;
            b_02[0xf] = 0x43;
            cVar26 = __getf2((f128)a_04,(f128)b_02);
            if (cVar26 < eq) {
              a_06[8] = 0x25;
              a_06._0_8_ = 0xa5d7e6bfcfab0900;
              a_06._9_7_ = 0x42974e718d7d76;
              uVar25 = 200;
            }
            else {
              b_03[8] = 0x3f;
              b_03._0_8_ = 0xfb9dd6b0baaaa71f;
              b_03[9] = 0x97;
              b_03[10] = 0x91;
              b_03[0xb] = 0x7f;
              b_03[0xc] = 0xec;
              b_03[0xd] = 0xb4;
              b_03[0xe] = 0x2f;
              b_03[0xf] = 0x45;
              cVar26 = __getf2((f128)a_04,(f128)b_03);
              if (cVar26 < eq) {
                a_06[8] = 0x59;
                a_06._0_8_ = 0xbf7be432daebe4d4;
                a_06._9_7_ = 0x43e37e43c88007;
                uVar25 = 300;
              }
              else {
                a_06[8] = 0x3f;
                a_06._0_8_ = 0xfb9dd6b0baaaa71f;
                a_06._9_7_ = 0x452fb4ec7f9197;
                uVar25 = 400;
              }
            }
          }
        }
        uVar22 = uVar25 - 1;
        do {
          uVar29 = uVar22;
          uStack_108 = a_06[8];
          uStack_107 = a_06._9_7_;
          local_110 = a_06._0_8_;
          b_04[0xb] = 0xf2;
          b_04._0_11_ = ZEXT811(0);
          b_04[0xc] = 5;
          b_04[0xd] = 0x2a;
          b_04[0xe] = 0x20;
          b_04[0xf] = 0x40;
          a_06 = (undefined1  [16])__multf3((f128)a_06,(f128)b_04);
          cVar26 = __getf2((f128)a_04,(f128)a_06);
          if (cVar26 < eq) break;
          bVar24 = uVar25 < 0x15f;
          uVar25 = uVar25 + 10;
          uVar22 = uVar29 + 10;
        } while (bVar24);
        do {
          uVar21 = uStack_107;
          Var16 = CONCAT18(uStack_108,local_110);
          a._9_7_ = uStack_107;
          a._0_9_ = Var16;
          uVar29 = uVar29 + 1;
          b_05[0xd] = 0x40;
          b_05._0_13_ = ZEXT813(0);
          b_05[0xe] = 2;
          b_05[0xf] = 0x40;
          auVar112 = (undefined1  [16])__multf3((f128)a,(f128)b_05);
          uStack_108 = auVar112[8];
          uStack_107 = auVar112._9_7_;
          local_110 = auVar112._0_8_;
          cVar26 = __getf2((f128)a_04,(f128)auVar112);
          if (cVar26 < eq) break;
        } while (uVar29 < 0x15f);
        b_06[9] = (char)uVar21;
        b_06._0_9_ = Var16;
        b_06[10] = (char)((uint7)uVar21 >> 8);
        b_06[0xb] = (char)((uint7)uVar21 >> 0x10);
        b_06[0xc] = (char)((uint7)uVar21 >> 0x18);
        b_06[0xd] = (char)((uint7)uVar21 >> 0x20);
        b_06[0xe] = (char)((uint7)uVar21 >> 0x28);
        b_06[0xf] = (char)((uint7)uVar21 >> 0x30);
        auVar112 = (undefined1  [16])__divtf3((f128)a_04,(f128)b_06);
        b_07[8] = 0xc3;
        b_07._0_8_ = 0xa000000000000000;
        uStack_e8 = auVar112._8_8_;
        local_f0 = auVar112._0_4_;
        uStack_ec = auVar112._4_4_;
        b_07[9] = 8;
        b_07[10] = 0x23;
        b_07[0xb] = 0xee;
        b_07[0xc] = 0x98;
        b_07[0xd] = 0x57;
        b_07[0xe] = 0xe4;
        b_07[0xf] = 0x3f;
        cVar26 = __cmptf2((f128)auVar112,(f128)b_07);
        while (cVar26 < eq) {
          a_00._4_4_ = uStack_ec;
          a_00._0_4_ = local_f0;
          a_00._8_8_ = uStack_e8;
          b_08[0xb] = 0x40;
          b_08._0_11_ = ZEXT811(0);
          b_08[0xc] = 0x78;
          b_08[0xd] = 0x7d;
          b_08[0xe] = 0x19;
          b_08[0xf] = 0x40;
          auVar112 = (undefined1  [16])__multf3((f128)a_00,(f128)b_08);
          b_09[8] = 0xc3;
          b_09._0_8_ = 0xa000000000000000;
          uVar29 = uVar29 - 8;
          uStack_e8 = auVar112._8_8_;
          local_f0 = auVar112._0_4_;
          uStack_ec = auVar112._4_4_;
          b_09[9] = 8;
          b_09[10] = 0x23;
          b_09[0xb] = 0xee;
          b_09[0xc] = 0x98;
          b_09[0xd] = 0x57;
          b_09[0xe] = 0xe4;
          b_09[0xf] = 0x3f;
          cVar26 = __cmptf2((f128)auVar112,(f128)b_09);
        }
        a_01._4_4_ = uStack_ec;
        a_01._0_4_ = local_f0;
        a_01._8_8_ = uStack_e8;
        b_10[0xe] = 0xff;
        b_10._0_14_ = ZEXT814(0);
        b_10[0xf] = 0x3f;
        cVar26 = __cmptf2((f128)a_01,(f128)b_10);
        while (cVar26 < eq) {
          a_02._4_4_ = uStack_ec;
          a_02._0_4_ = local_f0;
          a_02._8_8_ = uStack_e8;
          b_11[0xd] = 0x40;
          b_11._0_13_ = ZEXT813(0);
          b_11[0xe] = 2;
          b_11[0xf] = 0x40;
          auVar112 = (undefined1  [16])__multf3((f128)a_02,(f128)b_11);
          uVar29 = uVar29 - 1;
          uStack_e8 = auVar112._8_8_;
          local_f0 = auVar112._0_4_;
          uStack_ec = auVar112._4_4_;
          b_12[0xe] = 0xff;
          b_12._0_14_ = ZEXT814(0);
          b_12[0xf] = 0x3f;
          cVar26 = __cmptf2((f128)auVar112,(f128)b_12);
        }
        if (0x15e < (int)uVar29) {
          local_110 = (____u8)&local_d0;
          local_d0._1_3_ = (undefined3)(local_d0 >> 8);
          local_d0 = CONCAT31(local_d0._1_3_,(u8)uVar44);
          puVar34 = local_110;
          if (uVar44 != 0) {
            puVar34 = (____u8)((long)&local_d0 + 1);
          }
          puVar34[0] = 0x49;
          puVar34[1] = 0x6e;
          puVar34[2] = 0x66;
          puVar34[3] = 0;
          uVar29 = 3;
          if (uVar44 != 0) {
            uVar29 = 4;
          }
          uVar61 = (ulong)uVar29;
          goto LAB_01033d68;
        }
      }
      iVar71 = (int)lVar37;
      if (bVar18) {
LAB_01033e28:
        bVar24 = iVar71 - 0xdU < 2;
        uVar25 = 0;
        if (!bVar24) {
          uVar25 = uVar29;
        }
        bVar13 = bVar23;
      }
      else {
        fVar65 = __extenddftf2(fVar110);
        a_03._4_4_ = uStack_ec;
        a_03._0_4_ = local_f0;
        a_03._8_8_ = uStack_e8;
        auVar112 = (undefined1  [16])__addtf3((f128)a_03,fVar65);
        uStack_e8 = auVar112._8_8_;
        local_f0 = auVar112._0_4_;
        uStack_ec = auVar112._4_4_;
        b_13[0xd] = 0x40;
        b_13._0_13_ = ZEXT813(0);
        b_13[0xe] = 2;
        b_13[0xf] = 0x40;
        cVar26 = __getf2((f128)auVar112,(f128)b_13);
        b_14[8] = 0x99;
        b_14._0_8_ = 0xa000000000000000;
        b_14[9] = 0x99;
        b_14[10] = 0x99;
        b_14[0xb] = 0x99;
        b_14[0xc] = 0x99;
        b_14[0xd] = 0x99;
        b_14[0xe] = 0xfb;
        b_14[0xf] = 0x3f;
        auVar114 = (undefined1  [16])__multf3((f128)auVar112,(f128)b_14);
        b_15[0xd] = 0x40;
        b_15._0_13_ = ZEXT813(0);
        b_15[0xe] = 2;
        b_15[0xf] = 0x40;
        cVar27 = __getf2((f128)auVar112,(f128)b_15);
        if (lt < cVar27) {
          uStack_e8 = auVar114._8_8_;
          local_f0 = auVar114._0_4_;
          uStack_ec = auVar114._4_4_;
        }
        if (lt < cVar26) {
          uVar29 = uVar29 + 1;
        }
        if ((iVar71 != 0xf) && (iVar71 != 2)) goto LAB_01033e28;
        bVar13 = (bool)(bVar1 ^ 1);
        bVar24 = (int)uVar29 < -4 || (int)uVar51 < (int)uVar29;
        uVar25 = 0;
        if ((int)uVar29 >= -4 && (int)uVar51 >= (int)uVar29) {
          uVar25 = uVar29;
        }
        uVar51 = uVar51 - uVar25;
      }
      lVar37 = (long)(int)uVar51 + uVar57 + (ulong)(uVar25 & ((int)uVar25 >> 0x1f ^ 0xffffffffU));
      if (lVar37 < 0x38) {
        local_110 = (____u8)&local_d0;
        local_130 = (____u8)0x0;
      }
      else {
        local_130 = (____u8)printfTempBuf(param_1,lVar37 + 0xf);
        local_110 = local_130;
        if (local_130 == (____u8)0x0) {
          return;
        }
      }
      a_07._4_4_ = uStack_ec;
      a_07._0_4_ = local_f0;
      a_07._8_8_ = uStack_e8;
      puVar34 = local_110;
      if (uVar44 != 0) {
        puVar34 = local_110 + 1;
        *local_110 = (u8)uVar44;
      }
      iVar30 = iVar30 * 10 + 0x10;
      if ((int)uVar25 < 0) {
        uVar25 = uVar25 + 1;
        puVar62 = puVar34 + 1;
        *puVar34 = 0x30;
      }
      else {
        iVar71 = uVar25 + 1;
        do {
          if (iVar30 < 1) {
            uVar35 = 0x30;
          }
          else {
            iVar28 = __fixtfsi((f128)a_07);
            fVar65 = __floatsitf(iVar28);
            fVar65 = __subtf3((f128)a_07,fVar65);
            b_16[0xd] = 0x40;
            b_16._0_13_ = ZEXT813(0);
            b_16[0xe] = 2;
            b_16[0xf] = 0x40;
            a_07 = (undefined1  [16])__multf3(fVar65,(f128)b_16);
            uVar35 = (char)iVar28 + 0x30;
            iVar30 = iVar30 + -1;
          }
          iVar71 = iVar71 + -1;
          puVar62 = puVar34 + 1;
          *puVar34 = uVar35;
          puVar34 = puVar62;
        } while (0 < iVar71);
        uVar25 = 0;
      }
      pbVar56 = puVar62;
      if ((bVar1 || bVar23) || 0 < (int)uVar51) {
        pbVar56 = puVar62 + 1;
        *puVar62 = 0x2e;
      }
      uVar22 = uVar51;
      if ((int)uVar25 < 0) {
        fastMemset(pbVar56,0x30,(ulong)~uVar25 + 1);
        pbVar56 = pbVar56 + (ulong)~uVar25 + 1;
        uVar22 = uVar51 + uVar25;
      }
      if (0 < (int)uVar22) {
        uVar25 = uVar51 + (uVar25 & (int)uVar25 >> 0x1f) + 1;
        pbVar63 = pbVar56;
        do {
          if (iVar30 < 1) {
            bVar47 = 0x30;
          }
          else {
            iVar28 = __fixtfsi((f128)a_07);
            fVar65 = __floatsitf(iVar28);
            fVar65 = __subtf3((f128)a_07,fVar65);
            b_17[0xd] = 0x40;
            b_17._0_13_ = ZEXT813(0);
            b_17[0xe] = 2;
            b_17[0xf] = 0x40;
            a_07 = (undefined1  [16])__multf3(fVar65,(f128)b_17);
            bVar47 = (char)iVar28 + 0x30;
            iVar30 = iVar30 + -1;
          }
          uVar25 = uVar25 - 1;
          pbVar56 = pbVar63 + 1;
          *pbVar63 = bVar47;
          pbVar63 = pbVar56;
        } while (1 < uVar25);
      }
      if ((bVar13) && ((bVar1 || bVar23) || 0 < (int)uVar51)) {
        while( true ) {
          pbVar63 = pbVar56 + -1;
          if (*pbVar63 != 0x30) break;
          *pbVar63 = 0;
          pbVar56 = pbVar63;
        }
        if (*pbVar63 == 0x2e) {
          if (bVar23) {
            *pbVar56 = 0x30;
            pbVar56 = pbVar56 + 1;
          }
          else {
            *pbVar63 = 0;
            pbVar56 = pbVar63;
          }
        }
      }
      if (bVar24) {
        bVar47 = 0x2d;
        if (-1 < (int)uVar29) {
          bVar47 = 0x2b;
        }
        bVar5 = "0123456789ABCDEF0123456789abcdef"[(byte)puVar52[4]];
        uVar25 = -uVar29;
        if (-1 < (int)uVar29) {
          uVar25 = uVar29;
        }
        pbVar56[1] = bVar47;
        *pbVar56 = bVar5;
        if (uVar25 < 100) {
          pbVar63 = pbVar56 + 2;
        }
        else {
          uVar29 = uVar25 / 100;
          uVar25 = uVar25 % 100;
          pbVar63 = pbVar56 + 3;
          pbVar56[2] = (char)uVar29 + 0x30;
        }
        pbVar56 = pbVar63 + 2;
        bVar47 = (byte)((uVar25 & 0xff) / 10);
        *pbVar63 = bVar47 | 0x30;
        pbVar63[1] = (char)uVar25 + bVar47 * -10 | 0x30;
      }
      uVar61 = (long)pbVar56 - (long)local_110;
      *pbVar56 = 0;
      if ((bVar20) && (!bVar14)) {
        uVar25 = (uint)uVar61;
        uVar29 = uVar48 - uVar25;
        if (uVar29 != 0 && (int)uVar25 <= (int)uVar48) {
          if (-1 < (int)uVar25) {
            lVar50 = (long)(int)uVar48;
            lVar43 = (long)(int)uVar29;
            lVar37 = lVar50;
            if (lVar43 <= lVar50) {
              lVar37 = lVar43;
            }
            uVar59 = (lVar50 - lVar37) + 1;
            if (7 < uVar59) {
              lVar37 = lVar50;
              if (lVar43 <= lVar50) {
                lVar37 = lVar43;
              }
              if ((((uint)(lVar50 - lVar37) <= uVar25) && ((ulong)(lVar50 - lVar37) >> 0x20 == 0))
                 && (0x1f < (uVar61 & 0x7fffffff) - lVar50)) {
                if (uVar59 < 0x20) {
                  uVar61 = 0;
                }
                else {
                  uVar61 = uVar59 & 0xffffffffffffffe0;
                  puVar34 = local_110 + lVar50 + -0xf;
                  uVar46 = uVar59 & 0xffffffffffffffe0;
                  uVar54 = (long)pbVar56 - (long)local_110;
                  do {
                    uVar2 = uVar54 & 0xffffffff;
                    uVar46 = uVar46 - 0x20;
                    uVar54 = (ulong)((int)uVar54 - 0x20);
                    auVar112 = *(undefined1 (*) [16])(local_110 + (uVar2 - 0xf));
                    uVar42 = *(undefined8 *)(local_110 + (uVar2 - 0x1f));
                    *(undefined8 *)(puVar34 + -8) = *(undefined8 *)(local_110 + (uVar2 - 0x17));
                    *(undefined8 *)(puVar34 + -0x10) = uVar42;
                    *(long *)(puVar34 + 8) = auVar112._8_8_;
                    *(long *)puVar34 = auVar112._0_8_;
                    puVar34 = puVar34 + -0x20;
                  } while (uVar46 != 0);
                  if (uVar59 == uVar61) goto LAB_0103421c;
                  if ((uVar59 & 0x18) == 0) {
                    lVar50 = lVar50 - uVar61;
                    goto LAB_010341f8;
                  }
                }
                lVar53 = lVar50 - uVar61;
                uVar46 = uVar59 & 0xfffffffffffffff8;
                lVar50 = lVar50 - uVar46;
                uVar51 = (int)pbVar56 - ((int)uVar61 + (int)local_110);
                lVar37 = uVar61 - uVar46;
                puVar34 = local_110 + lVar53 + -7;
                do {
                  uVar61 = (ulong)uVar51;
                  lVar37 = lVar37 + 8;
                  uVar51 = uVar51 - 8;
                  *(undefined8 *)puVar34 = *(undefined8 *)(local_110 + (uVar61 - 7));
                  puVar34 = puVar34 + -8;
                } while (lVar37 != 0);
                if (uVar59 == uVar46) goto LAB_0103421c;
              }
            }
LAB_010341f8:
            do {
              local_110[lVar50] =
                   local_110[(((int)pbVar56 - uVar48) - (int)local_110) + (int)lVar50];
              bVar1 = lVar43 < lVar50;
              lVar50 = lVar50 + -1;
            } while (bVar1);
          }
LAB_0103421c:
          if (uVar48 != uVar25) {
            puVar34 = local_110;
            if (uVar44 != 0) {
              puVar34 = local_110 + 1;
            }
            fastMemset(puVar34,0x30,(ulong)uVar29);
          }
          goto LAB_01034244;
        }
      }
    }
    break;
  case 4:
    if ((bVar4 >> 1 & 1) == 0) {
      lVar37 = param_1[3];
      uVar29 = *(uint *)(param_3 + 3);
      if (((int)uVar29 < 0) && (*(uint *)(param_3 + 3) = uVar29 + 8, uVar29 < 0xfffffff9)) {
        puVar36 = (undefined8 *)(param_3[1] + (long)(int)uVar29);
      }
      else {
        puVar36 = (undefined8 *)*param_3;
        *param_3 = (long)(puVar36 + 1);
      }
      local_130 = (____u8)0x0;
      uVar57 = 0;
      uVar61 = 0;
      *(int *)*puVar36 = (int)lVar37;
    }
    else {
LAB_01032df0:
      local_130 = (____u8)0x0;
      uVar57 = 0;
      uVar61 = 0;
    }
    break;
  case 5:
  case 6:
    if ((bVar4 >> 1 & 1) == 0) {
      uVar44 = *(uint *)(param_3 + 3);
      if (((int)uVar44 < 0) && (*(uint *)(param_3 + 3) = uVar44 + 8, uVar44 < 0xfffffff9)) {
        puVar36 = (undefined8 *)(param_3[1] + (long)(int)uVar44);
      }
      else {
        puVar36 = (undefined8 *)*param_3;
        *param_3 = (long)(puVar36 + 1);
      }
      local_110 = (____u8)*puVar36;
      if (local_110 == (c_char *)0x0) {
        bVar24 = true;
      }
      puVar34 = (____u8)0x100607c;
      if (local_110 != (c_char *)0x0) {
        puVar34 = local_110;
      }
      if (bVar24) {
        local_130 = (____u8)0x0;
        local_110 = puVar34;
        goto LAB_01033204;
      }
      local_130 = local_110;
      if (((((int)param_1[3] != 0) || (*(int *)((long)param_1 + 0x14) == 0)) || (uVar48 != 0)) ||
         (-1 < (int)uVar29)) goto LAB_01033204;
      if (*(char *)((long)param_1 + 0x1c) == '\0') {
        lVar37 = *param_1;
        param_1[1] = (long)local_110;
        if ((lVar37 == 0) || (*(c_char **)(lVar37 + 0x1e8) <= local_110)) {
LAB_01034680:
          uVar29 = (*DAT_01118580)(local_110);
        }
        else if (local_110 < *(c_char **)(lVar37 + 0x1d8)) {
          if (local_110 < *(c_char **)(lVar37 + 0x1e0)) goto LAB_01034680;
          uVar29 = (uint)*(ushort *)(lVar37 + 0x19e);
        }
        else {
          uVar29 = 0x80;
        }
        *(uint *)(param_1 + 2) = uVar29;
        uVar33 = strlen(local_110);
        uVar57 = 0;
        uVar61 = 0;
        *(uint *)(param_1 + 3) = (uint)uVar33 & 0x7fffffff;
        *(byte *)((long)param_1 + 0x1d) = *(byte *)((long)param_1 + 0x1d) | 4;
        goto LAB_01033d68;
      }
    }
    else {
      iVar30 = local_120[1];
      if (iVar30 < *local_120) {
        lVar37 = *(long *)(*(long *)(local_120 + 2) + (long)iVar30 * 8);
        local_120[1] = iVar30 + 1;
        puVar34 = (____u8)0x0;
        if (lVar37 != 0) {
          if ((((*(ushort *)(lVar37 + 8) ^ 0xffff) & 0x202) == 0) &&
             (*(char *)(lVar37 + 10) == '\x01')) {
            puVar34 = *(____u8 *)(lVar37 + 0x10);
          }
          else {
            if ((*(ushort *)(lVar37 + 8) & 1) != 0) goto LAB_010331ec;
            puVar34 = (____u8)valueToText(lVar37,1);
          }
        }
      }
      else {
LAB_010331ec:
        puVar34 = (____u8)0x0;
      }
      local_130 = (____u8)0x0;
      local_110 = (____u8)0x100607c;
      if (puVar34 != (____u8)0x0) {
        local_110 = puVar34;
      }
LAB_01033204:
      if (-1 < (int)uVar29) {
        if (bVar23) {
          puVar34 = local_110;
          if (uVar29 != 0) {
            do {
              if (*puVar34 == 0) break;
              if (*puVar34 < 0xc0) {
                puVar34 = puVar34 + 1;
              }
              else {
                do {
                  puVar34 = puVar34 + 1;
                } while ((char)*puVar34 < -0x40);
              }
              bVar1 = 1 < uVar29;
              uVar29 = uVar29 - 1;
            } while (bVar1);
          }
          uVar61 = (ulong)(uint)((int)puVar34 - (int)local_110);
          bVar23 = true;
          goto LAB_010336dc;
        }
        if (uVar29 == 0) {
          uVar61 = 0;
        }
        else {
          uVar61 = 0;
          do {
            if (local_110[uVar61] == 0) goto LAB_01034248;
            uVar61 = uVar61 + 1;
          } while (uVar29 != uVar61);
          uVar61 = (ulong)uVar29;
        }
        break;
      }
    }
    uVar33 = strlen(local_110);
    uVar61 = (ulong)((uint)uVar33 & 0x7fffffff);
    goto LAB_010336dc;
  case 7:
    local_130 = (____u8)0x0;
    local_110 = (____u8)&local_d0;
    local_d0 = CONCAT31(local_d0._1_3_,0x25);
    uVar61 = 1;
    break;
  case 8:
    if ((bVar4 >> 1 & 1) == 0) {
      uVar44 = *(uint *)(param_3 + 3);
      if (((int)uVar44 < 0) && (*(uint *)(param_3 + 3) = uVar44 + 8, uVar44 < 0xfffffff9)) {
        puVar38 = (uint *)(param_3[1] + (long)(int)uVar44);
      }
      else {
        puVar38 = (uint *)*param_3;
        *param_3 = (long)(puVar38 + 2);
      }
      uVar44 = *puVar38;
      uVar73 = (undefined1)uVar44;
      if (uVar44 < 0x80) {
        local_d0 = CONCAT31(local_d0._1_3_,uVar73);
        goto LAB_010335e0;
      }
      if (uVar44 < 0x800) {
        uVar61 = 2;
        local_d0 = CONCAT22(local_d0._2_2_,CONCAT11(uVar73,(char)(uVar44 >> 6))) & 0xffff3fff |
                   0x80c0;
      }
      else if (uVar44 >> 0x10 == 0) {
        uVar61 = 3;
        uVar44 = CONCAT22(local_d0._2_2_,CONCAT11((char)(uVar44 >> 6),(char)(uVar44 >> 0xc))) &
                 0xffff3fff;
        local_d0._3_1_ = (undefined1)(uVar44 >> 0x18);
        local_d0 = CONCAT13(local_d0._3_1_,CONCAT12(uVar73,(short)uVar44)) & 0xff3fffff | 0x8080e0;
      }
      else {
        auVar70._4_4_ = uVar44;
        auVar70._0_4_ = uVar44;
        auVar70._8_4_ = uVar44;
        auVar70._12_4_ = uVar44;
        auVar7[8] = 0xfa;
        auVar7._0_8_ = 0xfffffff4ffffffee;
        auVar7[9] = 0xff;
        auVar7[10] = 0xff;
        auVar7[0xb] = 0xff;
        auVar7._12_4_ = 0;
        auVar112 = NEON_ushl(auVar70,auVar7,4);
        uVar61 = CONCAT26(auVar112._12_2_,
                          CONCAT24(auVar112._8_2_,CONCAT22(auVar112._4_2_,auVar112._0_2_))) &
                 0x3f003f003f0007;
        local_d0 = CONCAT13((char)(uVar61 >> 0x30),
                            CONCAT12((char)(uVar61 >> 0x20),
                                     CONCAT11((char)(uVar61 >> 0x10),(char)uVar61))) | 0x808080f0;
LAB_01034598:
        uVar61 = 4;
      }
    }
    else {
      iVar30 = local_120[1];
      if (iVar30 < *local_120) {
        lVar37 = *(long *)(*(long *)(local_120 + 2) + (long)iVar30 * 8);
        local_120[1] = iVar30 + 1;
        if (lVar37 != 0) {
          if ((((*(ushort *)(lVar37 + 8) ^ 0xffff) & 0x202) == 0) &&
             (*(char *)(lVar37 + 10) == '\x01')) {
            pbVar56 = *(byte **)(lVar37 + 0x10);
          }
          else {
            if ((*(ushort *)(lVar37 + 8) & 1) != 0) goto LAB_010335dc;
            pbVar56 = (byte *)valueToText(lVar37,1);
          }
          uVar44 = local_d0;
          if (pbVar56 != (byte *)0x0) {
            bVar47 = *pbVar56;
            local_d0 = CONCAT31(local_d0._1_3_,bVar47);
            if ((bVar47 < 0xc0) || (-0x41 < (char)pbVar56[1])) goto LAB_010335e0;
            local_d0._2_2_ = SUB42(uVar44,2);
            local_d0._0_2_ = CONCAT11(pbVar56[1],bVar47);
            if ((char)pbVar56[2] < -0x40) {
              local_d0._3_1_ = SUB41(uVar44,3);
              local_d0._0_3_ = CONCAT12(pbVar56[2],(undefined2)local_d0);
              if ((char)pbVar56[3] < -0x40) {
                local_d0 = CONCAT13(pbVar56[3],(undefined3)local_d0);
                goto LAB_01034598;
              }
              uVar61 = 3;
            }
            else {
              uVar61 = 2;
            }
            goto LAB_010335e4;
          }
        }
      }
LAB_010335dc:
      local_d0 = local_d0 & 0xffffff00;
LAB_010335e0:
      uVar61 = 1;
    }
LAB_010335e4:
    if ((int)uVar29 < 2) {
      local_130 = (____u8)0x0;
      local_110 = (____u8)&local_d0;
      bVar23 = true;
    }
    else {
      uVar48 = uVar48 - uVar29;
      uVar57 = (usize)(uVar48 + 1);
      if ((1 < (int)(uVar48 + 1)) && (!bVar14)) {
        if (((ulong)*(uint *)(param_1 + 3) + (ulong)uVar48 < (ulong)*(uint *)(param_1 + 2)) ||
           (uVar48 = sqlite3StrAccumEnlarge(param_1), 0 < (int)uVar48)) {
          uVar48 = uVar48 + 1;
          do {
            uVar44 = *(uint *)(param_1 + 3);
            uVar48 = uVar48 - 1;
            *(uint *)(param_1 + 3) = uVar44 + 1;
            *(undefined1 *)(param_1[1] + (ulong)uVar44) = 0x20;
          } while (1 < uVar48);
        }
        uVar57 = 0;
      }
      uVar29 = uVar29 + 1;
      do {
        uVar48 = *(uint *)(param_1 + 3);
        uVar44 = uVar48 + (int)uVar61;
        if (uVar44 < *(uint *)(param_1 + 2)) {
          *(uint *)(param_1 + 3) = uVar44;
          memcpyFast((____u8)(param_1[1] + (ulong)uVar48),(____const_u8)&local_d0,uVar61);
        }
        else {
          enlargeAndAppend(param_1,&local_d0,uVar61);
        }
        uVar29 = uVar29 - 1;
      } while (2 < uVar29);
      local_130 = (____u8)0x0;
      local_110 = (____u8)&local_d0;
      bVar23 = true;
    }
    goto LAB_010336dc;
  case 9:
  case 10:
  case 0xe:
    if ((bVar4 >> 1 & 1) == 0) {
      uVar44 = *(uint *)(param_3 + 3);
      if (((int)uVar44 < 0) && (*(uint *)(param_3 + 3) = uVar44 + 8, uVar44 < 0xfffffff9)) {
        puVar36 = (undefined8 *)(param_3[1] + (long)(int)uVar44);
      }
      else {
        puVar36 = (undefined8 *)*param_3;
        *param_3 = (long)(puVar36 + 1);
      }
      puVar32 = (u8 *)*puVar36;
    }
    else {
      iVar30 = local_120[1];
      if (iVar30 < *local_120) {
        lVar37 = *(long *)(*(long *)(local_120 + 2) + (long)iVar30 * 8);
        local_120[1] = iVar30 + 1;
        puVar32 = (u8 *)0x0;
        if (lVar37 != 0) {
          if ((((*(ushort *)(lVar37 + 8) ^ 0xffff) & 0x202) == 0) &&
             (*(char *)(lVar37 + 10) == '\x01')) {
            puVar32 = *(u8 **)(lVar37 + 0x10);
          }
          else {
            if ((*(ushort *)(lVar37 + 8) & 1) != 0) goto LAB_01032f94;
            puVar32 = (u8 *)valueToText(lVar37,1);
          }
        }
      }
      else {
LAB_01032f94:
        puVar32 = (u8 *)0x0;
      }
    }
    puVar45 = (u8 *)0x10049a7;
    if (!bVar13) {
      puVar45 = &DAT_010053ed;
    }
    puVar55 = puVar32;
    if (puVar32 == (u8 *)0x0) {
      puVar55 = puVar45;
    }
    if (uVar29 == 0) {
      uVar44 = 0;
      iVar30 = 0;
    }
    else {
      iVar30 = 0;
      uVar44 = 0;
      do {
        bVar47 = puVar55[(int)uVar44];
        if (bVar47 == 0) break;
        if (bVar47 == uVar60) {
          iVar30 = iVar30 + 1;
        }
        if ((bVar23) && (0xbf < bVar47)) {
          puVar45 = puVar55 + (long)(int)uVar44 + 1;
          uVar44 = uVar44 - 1;
          do {
            uVar35 = *puVar45;
            uVar44 = uVar44 + 1;
            puVar45 = puVar45 + 1;
          } while ((char)uVar35 < -0x40);
        }
        uVar29 = uVar29 - 1;
        uVar44 = uVar44 + 1;
      } while (uVar29 != 0);
    }
    bVar1 = false;
    if (puVar32 != (u8 *)0x0) {
      bVar1 = bVar13;
    }
    if ((int)(uVar44 + iVar30 + 3) < 0x47) {
      local_130 = (____u8)0x0;
      local_110 = (____u8)&local_d0;
      if (bVar1) goto LAB_01033068;
LAB_010330bc:
      uVar61 = 0;
      uVar29 = 0;
      if (0 < (int)uVar44) {
LAB_010330c8:
        uVar59 = (ulong)uVar44;
        do {
          uVar35 = *puVar55;
          iVar30 = (int)uVar61;
          uVar61 = (long)iVar30 + 1;
          local_110[iVar30] = uVar35;
          if (uVar35 == uVar60) {
            local_110[uVar61] = uVar60;
            uVar61 = (ulong)(iVar30 + 2);
          }
          uVar29 = (uint)uVar61;
          uVar59 = uVar59 - 1;
          uVar61 = uVar61 & 0xffffffff;
          puVar55 = puVar55 + 1;
        } while (uVar59 != 0);
      }
    }
    else {
      local_130 = (____u8)printfTempBuf(param_1);
      if (local_130 == (____u8)0x0) {
        return;
      }
      local_110 = local_130;
      if (!bVar1) goto LAB_010330bc;
LAB_01033068:
      uVar61 = 1;
      uVar29 = 1;
      *local_110 = 0x27;
      if (0 < (int)uVar44) goto LAB_010330c8;
    }
    uVar44 = uVar29;
    if (bVar1) {
      uVar44 = uVar29 + 1;
      local_110[(int)uVar29] = 0x27;
    }
    local_110[(int)uVar44] = 0;
    uVar61 = (ulong)uVar44;
LAB_010336dc:
    uVar29 = (uint)uVar57;
    if ((bVar23) && (0 < (int)uVar29)) {
      uVar44 = (uint)uVar61;
      if (0 < (int)uVar44) {
        uVar59 = uVar61;
        if (3 < uVar44) {
          if (uVar44 < 0x20) {
            uVar46 = 0;
          }
          else {
            uVar73 = 0;
            uVar74 = 0;
            uVar75 = 0;
            uVar76 = 0;
            uVar77 = 0;
            uVar78 = 0;
            uVar79 = 0;
            uVar80 = 0;
            uVar81 = 0;
            uVar82 = 0;
            uVar83 = 0;
            uVar84 = 0;
            uVar85 = 0;
            uVar86 = 0;
            uVar87 = 0;
            uVar88 = 0;
            iVar30 = 0;
            iVar71 = 0;
            iVar72 = 0;
            iVar89 = 0;
            iVar90 = 0;
            iVar91 = 0;
            iVar92 = 0;
            iVar93 = 0;
            iVar94 = 0;
            iVar95 = 0;
            iVar96 = 0;
            iVar97 = 0;
            iVar102 = 0;
            iVar103 = 0;
            iVar104 = 0;
            iVar105 = 0;
            uVar46 = uVar61 & 0x7fffffe0;
            iVar98 = 0;
            iVar99 = 0;
            iVar100 = 0;
            iVar101 = 0;
            iVar106 = 0;
            iVar107 = 0;
            iVar108 = 0;
            iVar109 = 0;
            pauVar49 = (undefined1 (*) [16])(local_110 + (uVar61 - 0x10));
            auVar66._8_8_ = 0;
            auVar66._0_8_ = uVar57;
            uVar59 = uVar61 & 0x7fffffe0;
            do {
              pauVar3 = pauVar49 + -1;
              auVar112 = *pauVar49;
              uVar59 = uVar59 - 0x20;
              pauVar49 = pauVar49 + -2;
              auVar112 = NEON_rev64(auVar112,1);
              auVar114 = NEON_rev64(*pauVar3,1);
              auVar112 = NEON_ext(auVar112,auVar112,8,1);
              auVar114 = NEON_ext(auVar114,auVar114,8,1);
              uVar111 = CONCAT14(-(auVar112[5] < -0x40),(uint)(-(auVar112[4] < -0x40) & 1)) &
                        0x1ffffffff;
              uVar113 = CONCAT14(-(auVar114[5] < -0x40),(uint)(-(auVar114[4] < -0x40) & 1)) &
                        0x1ffffffff;
              iVar90 = iVar90 + (uint)(-(auVar112[0xc] < -0x40) & 1);
              iVar91 = iVar91 + (uint)(-(auVar112[0xd] < -0x40) & 1);
              iVar92 = iVar92 + (uint)(-(auVar112[0xe] < -0x40) & 1);
              iVar93 = iVar93 + (uint)(-(auVar112[0xf] < -0x40) & 1);
              iVar8 = CONCAT13(uVar76,CONCAT12(uVar75,CONCAT11(uVar74,uVar73))) +
                      (uint)(-(auVar112[8] < -0x40) & 1);
              uVar73 = (undefined1)iVar8;
              uVar74 = (undefined1)((uint)iVar8 >> 8);
              uVar75 = (undefined1)((uint)iVar8 >> 0x10);
              uVar76 = (undefined1)((uint)iVar8 >> 0x18);
              iVar10 = CONCAT13(uVar80,CONCAT12(uVar79,CONCAT11(uVar78,uVar77))) +
                       (uint)(-(auVar112[9] < -0x40) & 1);
              uVar77 = (undefined1)iVar10;
              uVar78 = (undefined1)((uint)iVar10 >> 8);
              uVar79 = (undefined1)((uint)iVar10 >> 0x10);
              uVar80 = (undefined1)((uint)iVar10 >> 0x18);
              iVar11 = CONCAT13(uVar84,CONCAT12(uVar83,CONCAT11(uVar82,uVar81))) +
                       (uint)(-(auVar112[10] < -0x40) & 1);
              uVar81 = (undefined1)iVar11;
              uVar82 = (undefined1)((uint)iVar11 >> 8);
              uVar83 = (undefined1)((uint)iVar11 >> 0x10);
              uVar84 = (undefined1)((uint)iVar11 >> 0x18);
              iVar12 = CONCAT13(uVar88,CONCAT12(uVar87,CONCAT11(uVar86,uVar85))) +
                       (uint)(-(auVar112[0xb] < -0x40) & 1);
              uVar85 = (undefined1)iVar12;
              uVar86 = (undefined1)((uint)iVar12 >> 8);
              uVar87 = (undefined1)((uint)iVar12 >> 0x10);
              uVar88 = (undefined1)((uint)iVar12 >> 0x18);
              auVar67._0_4_ = auVar66._0_4_ + (uint)(-(auVar112[0] < -0x40) & 1);
              auVar67._4_4_ = auVar66._4_4_ + (uint)(-(auVar112[1] < -0x40) & 1);
              auVar67._8_4_ = auVar66._8_4_ + (uint)(-(auVar112[2] < -0x40) & 1);
              auVar67._12_4_ = auVar66._12_4_ + (uint)(-(auVar112[3] < -0x40) & 1);
              iVar30 = iVar30 + (int)uVar111;
              iVar71 = iVar71 + (uint)(byte)(uVar111 >> 0x20);
              iVar72 = iVar72 + (uint)(-(auVar112[6] < -0x40) & 1);
              iVar89 = iVar89 + (uint)(-(auVar112[7] < -0x40) & 1);
              iVar106 = iVar106 + (uint)(-(auVar114[0xc] < -0x40) & 1);
              iVar107 = iVar107 + (uint)(-(auVar114[0xd] < -0x40) & 1);
              iVar108 = iVar108 + (uint)(-(auVar114[0xe] < -0x40) & 1);
              iVar109 = iVar109 + (uint)(-(auVar114[0xf] < -0x40) & 1);
              iVar94 = iVar94 + (uint)(-(auVar114[0] < -0x40) & 1);
              iVar95 = iVar95 + (uint)(-(auVar114[1] < -0x40) & 1);
              iVar96 = iVar96 + (uint)(-(auVar114[2] < -0x40) & 1);
              iVar97 = iVar97 + (uint)(-(auVar114[3] < -0x40) & 1);
              iVar98 = iVar98 + (uint)(-(auVar114[8] < -0x40) & 1);
              iVar99 = iVar99 + (uint)(-(auVar114[9] < -0x40) & 1);
              iVar100 = iVar100 + (uint)(-(auVar114[10] < -0x40) & 1);
              iVar101 = iVar101 + (uint)(-(auVar114[0xb] < -0x40) & 1);
              iVar102 = iVar102 + (int)uVar113;
              iVar103 = iVar103 + (uint)(byte)(uVar113 >> 0x20);
              iVar104 = iVar104 + (uint)(-(auVar114[6] < -0x40) & 1);
              iVar105 = iVar105 + (uint)(-(auVar114[7] < -0x40) & 1);
              auVar66 = auVar67;
            } while (uVar59 != 0);
            uVar29 = iVar94 + auVar67._0_4_ + iVar98 + iVar8 + iVar102 + iVar30 + iVar106 + iVar90 +
                     iVar95 + auVar67._4_4_ + iVar99 + iVar10 + iVar103 + iVar71 + iVar107 + iVar91
                     + iVar96 + auVar67._8_4_ + iVar100 + iVar11 +
                       iVar104 + iVar72 + iVar108 + iVar92 +
                       iVar97 + auVar67._12_4_ + iVar101 + iVar12 +
                       iVar105 + iVar89 + iVar109 + iVar93;
            uVar57 = (usize)uVar29;
            if (uVar46 == uVar61) break;
            if ((uVar61 & 0x1c) == 0) {
              uVar59 = uVar61 & 0x1f;
              goto LAB_01033878;
            }
          }
          lVar50 = uVar61 - uVar46;
          lVar37 = uVar46 - (uVar61 & 0x7ffffffc);
          iVar30 = 0;
          iVar71 = 0;
          iVar72 = 0;
          do {
            lVar50 = lVar50 + -4;
            uVar9 = *(undefined4 *)(local_110 + lVar50);
            lVar37 = lVar37 + 4;
            uVar42 = NEON_rev64((ulong)CONCAT16((char)((uint)uVar9 >> 0x18),
                                                (uint6)CONCAT14((char)((uint)uVar9 >> 0x10),
                                                                (uint)CONCAT12((char)((uint)uVar9 >>
                                                                                     8),(ushort)(
                                                  byte)uVar9))),2);
            uVar29 = uVar29 + (-((char)uVar42 < -0x40) & 1);
            iVar30 = iVar30 + (uint)(-((char)((ulong)uVar42 >> 0x10) < -0x40) & 1);
            iVar71 = iVar71 + (uint)(-((char)((ulong)uVar42 >> 0x20) < -0x40) & 1);
            iVar72 = iVar72 + (uint)(-((char)((ulong)uVar42 >> 0x30) < -0x40) & 1);
          } while (lVar37 != 0);
          uVar57 = (usize)(uVar29 + iVar30 + iVar71 + iVar72);
          uVar59 = uVar61 & 3;
          if ((uVar61 & 0x7ffffffc) == uVar61) break;
        }
LAB_01033878:
        do {
          uVar29 = (uint)uVar57;
          if ((char)local_110[uVar59 - 1] < -0x40) {
            uVar29 = uVar29 + 1;
          }
          uVar57 = (usize)uVar29;
          bVar1 = 1 < uVar59;
          uVar59 = uVar59 - 1;
        } while (bVar1);
      }
    }
    break;
  case 0xb:
    if ((*(byte *)((long)param_1 + 0x1d) & 1) == 0) {
      return;
    }
    uVar29 = *(uint *)(param_3 + 3);
    if (((int)uVar29 < 0) && (*(uint *)(param_3 + 3) = uVar29 + 8, uVar29 < 0xfffffff9)) {
      puVar36 = (undefined8 *)(param_3[1] + (long)(int)uVar29);
    }
    else {
      puVar36 = (undefined8 *)*param_3;
      *param_3 = (long)(puVar36 + 1);
    }
    puVar36 = (undefined8 *)*puVar36;
    if (puVar36 != (undefined8 *)0x0) {
      iVar30 = *(int *)(puVar36 + 1);
      uVar57 = (usize)iVar30;
      if (iVar30 != 0) {
        uVar44 = *(uint *)(param_1 + 3);
        puVar58 = (____const_u8)*puVar36;
        uVar29 = uVar44 + iVar30;
        if (*(uint *)(param_1 + 2) <= uVar29) goto LAB_01033c30;
        *(uint *)(param_1 + 3) = uVar29;
        memcpyFast((____u8)(param_1[1] + (ulong)uVar44),puVar58,uVar57);
LAB_01033c34:
        uVar57 = 0;
        uVar61 = 0;
        goto LAB_01033d68;
      }
    }
    local_130 = (____u8)0x0;
    uVar57 = 0;
    uVar61 = 0;
    break;
  case 0xc:
    if ((*(byte *)((long)param_1 + 0x1d) & 1) == 0) {
      return;
    }
    uVar29 = *(uint *)(param_3 + 3);
    if (((int)uVar29 < 0) && (*(uint *)(param_3 + 3) = uVar29 + 8, uVar29 < 0xfffffff9)) {
      plVar40 = (long *)(param_3[1] + (long)(int)uVar29);
    }
    else {
      plVar40 = (long *)*param_3;
      *param_3 = (long)(plVar40 + 1);
    }
    lVar37 = *plVar40;
    puVar58 = *(____const_u8 *)(lVar37 + 0x18);
    if ((puVar58 != (c_char *)0x0) && (!bVar23)) {
LAB_01032cfc:
      uVar61 = strlen(puVar58);
      uVar44 = *(uint *)(param_1 + 3);
      uVar29 = ((uint)uVar61 & 0x3fffffff) + uVar44;
      if (uVar29 < *(uint *)(param_1 + 2)) {
        if ((uVar61 & 0x3fffffff) == 0) goto LAB_01033c34;
        lVar37 = param_1[1];
        *(uint *)(param_1 + 3) = uVar29;
LAB_01033bf8:
        memcpyFast((____u8)(lVar37 + (ulong)uVar44),puVar58,uVar61 & 0x3fffffff);
        goto LAB_01033c34;
      }
      enlargeAndAppend(param_1,puVar58);
      uVar57 = 0;
      uVar61 = 0;
      goto LAB_01033d68;
    }
    if (*(long *)(lVar37 + 0x10) == 0) {
      if (puVar58 == (c_char *)0x0) {
        if (*(long *)(lVar37 + 0x28) != 0) {
          sqlite3_str_appendf(param_1,"SUBQUERY %u",*(undefined4 *)(*(long *)(lVar37 + 0x28) + 0x10)
                             );
        }
        goto LAB_01032df0;
      }
      goto LAB_01032cfc;
    }
    s = *(c_char **)(lVar37 + 8);
    if (s != (c_char *)0x0) {
      uVar57 = strlen(s);
      uVar44 = *(uint *)(param_1 + 3);
      uVar29 = ((uint)uVar57 & 0x3fffffff) + uVar44;
      if (uVar29 < *(uint *)(param_1 + 2)) {
        if ((uVar57 & 0x3fffffff) != 0) {
          *(uint *)(param_1 + 3) = uVar29;
          memcpyFast((____u8)(param_1[1] + (ulong)uVar44),s,uVar57 & 0x3fffffff);
        }
      }
      else {
        enlargeAndAppend(param_1,s);
      }
      uVar44 = *(uint *)(param_1 + 3);
      uVar29 = uVar44 + 1;
      if (uVar29 < *(uint *)(param_1 + 2)) {
        *(uint *)(param_1 + 3) = uVar29;
        *(undefined1 *)(param_1[1] + (ulong)uVar44) = 0x2e;
      }
      else {
        enlargeAndAppend(param_1,&DAT_010050e4,1);
      }
    }
    puVar58 = *(____const_u8 *)(lVar37 + 0x10);
    if (puVar58 != (c_char *)0x0) {
      uVar61 = strlen(puVar58);
      uVar44 = *(uint *)(param_1 + 3);
      uVar29 = (uint)uVar61 & 0x3fffffff;
      uVar57 = (usize)uVar29;
      uVar29 = uVar29 + uVar44;
      if (*(uint *)(param_1 + 2) <= uVar29) goto LAB_01033c30;
      if ((uVar61 & 0x3fffffff) == 0) {
        uVar61 = 0;
        goto LAB_01033d68;
      }
      lVar37 = param_1[1];
      *(uint *)(param_1 + 3) = uVar29;
      goto LAB_01033bf8;
    }
    uVar57 = 0;
    if (*(uint *)(param_1 + 2) <= *(uint *)(param_1 + 3)) {
LAB_01033c30:
      enlargeAndAppend(param_1,puVar58,uVar57);
      goto LAB_01033c34;
    }
    local_130 = (____u8)0x0;
LAB_01034244:
    uVar61 = uVar57;
    break;
  case 0xd:
    uVar35 = 0;
    iVar71 = 2;
    goto switchD_010328b0_caseD_10;
  default:
    goto switchD_010328b0_default;
  }
LAB_01034248:
  iVar30 = (int)uVar61;
  uVar29 = (int)uVar57 - iVar30;
  if ((int)uVar29 < 1) {
    uVar44 = *(uint *)(param_1 + 3);
    uVar29 = uVar44 + iVar30;
    if (*(uint *)(param_1 + 2) <= uVar29) {
      enlargeAndAppend(param_1,local_110,uVar61 & 0xffffffff);
      goto joined_r0x01034410;
    }
  }
  else {
    uVar44 = *(uint *)(param_1 + 3);
    if (bVar14) {
      if (uVar44 + iVar30 < *(uint *)(param_1 + 2)) {
        if (iVar30 != 0) {
          *(uint *)(param_1 + 3) = uVar44 + iVar30;
          memcpyFast((____u8)(param_1[1] + (ulong)uVar44),local_110,(long)iVar30);
        }
      }
      else {
        enlargeAndAppend(param_1,local_110,uVar61 & 0xffffffff);
      }
      if (((ulong)*(uint *)(param_1 + 3) + (ulong)uVar29 < (ulong)*(uint *)(param_1 + 2)) ||
         (uVar29 = sqlite3StrAccumEnlarge(param_1,uVar29), 0 < (int)uVar29)) {
        uVar29 = uVar29 + 1;
        do {
          uVar44 = *(uint *)(param_1 + 3);
          uVar29 = uVar29 - 1;
          *(uint *)(param_1 + 3) = uVar44 + 1;
          *(undefined1 *)(param_1[1] + (ulong)uVar44) = 0x20;
        } while (1 < uVar29);
      }
      goto joined_r0x01034410;
    }
    if (((ulong)uVar44 + (ulong)uVar29 < (ulong)*(uint *)(param_1 + 2)) ||
       (uVar29 = sqlite3StrAccumEnlarge(param_1,uVar29), 0 < (int)uVar29)) {
      uVar29 = uVar29 + 1;
      do {
        uVar44 = *(uint *)(param_1 + 3);
        uVar29 = uVar29 - 1;
        *(uint *)(param_1 + 3) = uVar44 + 1;
        *(undefined1 *)(param_1[1] + (ulong)uVar44) = 0x20;
      } while (1 < uVar29);
    }
    uVar44 = *(uint *)(param_1 + 3);
    uVar29 = uVar44 + iVar30;
    if (*(uint *)(param_1 + 2) <= uVar29) {
      enlargeAndAppend(param_1,local_110,uVar61 & 0xffffffff);
      goto joined_r0x01034410;
    }
  }
  if (iVar30 != 0) {
    *(uint *)(param_1 + 3) = uVar29;
    memcpyFast((____u8)(param_1[1] + (ulong)uVar44),local_110,(long)iVar30);
  }
joined_r0x01034410:
  if (local_130 != (____u8)0x0) {
    lVar37 = *param_1;
    if (lVar37 != 0) {
      if (*(long *)(lVar37 + 0x2f8) != 0) {
        measureAllocationSize(lVar37,local_130);
        param_2 = param_2 + 1;
        goto LAB_010320d4;
      }
      if (local_130 < *(____u8 *)(lVar37 + 0x1e8)) {
        if (*(____u8 *)(lVar37 + 0x1d8) <= local_130) {
          uVar42 = *(undefined8 *)(lVar37 + 0x1d0);
          *(____u8 *)(lVar37 + 0x1d0) = local_130;
          param_2 = param_2 + 1;
          *(undefined8 *)local_130 = uVar42;
          goto LAB_010320d4;
        }
        if (*(____u8 *)(lVar37 + 0x1e0) <= local_130) {
          uVar42 = *(undefined8 *)(lVar37 + 0x1c0);
          *(____u8 *)(lVar37 + 0x1c0) = local_130;
          param_2 = param_2 + 1;
          *(undefined8 *)local_130 = uVar42;
          goto LAB_010320d4;
        }
      }
    }
    if (sqlite3Config != 0) {
      iVar30 = (*DAT_01118580)(local_130);
      sqlite3Stat = sqlite3Stat - iVar30;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(local_130);
  }
  param_2 = param_2 + 1;
  goto LAB_010320d4;
}

