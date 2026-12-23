
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_140002f60(longlong *param_1,undefined1 (*param_2) [16],double *param_3)

{
  byte *pbVar1;
  undefined4 uVar2;
  double *pdVar3;
  ulonglong *puVar4;
  undefined4 *puVar5;
  longlong *plVar6;
  sbyte sVar7;
  double dVar8;
  undefined8 uVar9;
  undefined4 uVar10;
  undefined1 auVar11 [16];
  char cVar12;
  int iVar13;
  uint uVar14;
  int iVar15;
  double dVar16;
  byte *pbVar17;
  undefined1 (*pauVar18) [16];
  double dVar19;
  undefined1 *puVar20;
  undefined *puVar21;
  ulonglong uVar22;
  char *pcVar23;
  uint uVar24;
  longlong lVar25;
  undefined8 *puVar26;
  byte bVar27;
  char cVar28;
  uint uVar29;
  undefined8 *puVar30;
  longlong lVar31;
  ulonglong uVar32;
  char cVar33;
  uint uVar34;
  undefined4 uVar35;
  longlong lVar36;
  longlong lVar37;
  ulonglong uVar38;
  char *pcVar39;
  int *piVar40;
  undefined1 (*pauVar41) [16];
  ulonglong uVar42;
  char *pcVar43;
  undefined1 (*pauVar44) [16];
  undefined1 (*pauVar45) [16];
  bool bVar46;
  bool bVar47;
  ushort in_FPUControlWord;
  float10 fVar48;
  float10 fVar49;
  float10 fVar50;
  int iVar51;
  int iVar52;
  int iVar53;
  int iVar54;
  int iVar55;
  undefined1 uVar58;
  undefined1 uVar59;
  undefined1 uVar60;
  undefined1 auVar56 [16];
  undefined1 auVar57 [16];
  undefined1 uVar62;
  undefined1 uVar63;
  undefined1 auVar61 [16];
  undefined1 auVar64 [16];
  undefined4 local_1c8;
  float10 local_174;
  int local_168;
  int local_164;
  int local_160;
  int local_15c;
  int local_158;
  int local_154;
  int local_150;
  int local_14c;
  int local_148;
  int local_144;
  int local_140;
  int local_13c;
  undefined *local_138;
  ushort local_12c;
  ushort local_12a;
  ushort local_128;
  ushort local_126;
  ushort local_124;
  ushort local_122;
  ulonglong local_120;
  ulonglong local_118;
  ushort local_10c;
  ushort local_10a;
  ushort local_108;
  ushort local_106;
  ushort local_104;
  ushort local_102;
  ulonglong local_100;
  ulonglong local_f8;
  undefined8 local_f0;
  undefined8 local_e8;
  uint local_dc;
  double *local_d8;
  undefined1 (*local_d0) [16];
  ulonglong local_c8;
  int *local_c0;
  longlong *local_b8;
  undefined4 local_b0;
  byte local_a9;
  
  auVar11 = _DAT_1400fa0a0;
  local_a9 = *(byte *)((longlong)param_1 + 0x1d);
  if ((*(byte *)((longlong)param_1 + 0x1d) & 2) == 0) {
    local_d8 = param_3;
    local_c0 = (int *)0x0;
  }
  else {
    local_c0 = (int *)*param_3;
    local_d8 = param_3 + 1;
  }
  pauVar44 = (undefined1 (*) [16])0x0;
  local_b8 = param_1;
  piVar40 = local_c0;
LAB_140003020:
  if ((*param_2)[0] == '%') goto LAB_1400030cd;
  if ((*param_2)[0] == '\0') {
    return;
  }
  iVar13 = 0;
  lVar36 = 0;
  pauVar18 = param_2;
  do {
    lVar36 = lVar36 + 0x100000000;
    puVar20 = *pauVar18;
    pauVar18 = (undefined1 (*) [16])(*pauVar18 + 1);
    iVar13 = iVar13 + -1;
    if (puVar20[1] == '%') break;
  } while (puVar20[1] != '\0');
  uVar24 = *(uint *)(param_1 + 3);
  uVar29 = uVar24 - iVar13;
  if (uVar29 < *(uint *)(param_1 + 2)) {
    if (iVar13 != 0) {
      *(uint *)(param_1 + 3) = uVar29;
      FUN_1400d2d90((undefined8 *)((ulonglong)uVar24 + param_1[1]),(undefined8 *)param_2,
                    lVar36 >> 0x20);
      goto LAB_1400030b0;
    }
  }
  else {
    FUN_140005af0(param_1,(undefined8 *)param_2,-iVar13);
LAB_1400030b0:
    param_1 = local_b8;
  }
  piVar40 = local_c0;
  pauVar44 = param_2;
  param_2 = pauVar18;
  if ((*pauVar18)[0] == '\0') {
    return;
  }
LAB_1400030cd:
  bVar27 = (*param_2)[1];
  if (bVar27 == 0) {
    uVar24 = *(uint *)(param_1 + 3);
    uVar29 = uVar24 + 1;
    if (uVar29 < *(uint *)(param_1 + 2)) {
      *(uint *)(param_1 + 3) = uVar29;
      *(undefined1 *)(param_1[1] + (ulonglong)uVar24) = 0x25;
      return;
    }
    FUN_140005af0(param_1,(undefined8 *)&DAT_1400fd167,1);
    return;
  }
  uVar32 = 0xffffffff;
  local_100 = local_100 & 0xffffffff00000000;
  local_120 = local_120 & 0xffffffff00000000;
  local_f8 = local_f8 & 0xffffffff00000000;
  local_118 = local_118 & 0xffffffff00000000;
  local_dc = 0;
  uVar35 = 0;
  uVar42 = 0;
  do {
    pauVar18 = (undefined1 (*) [16])(*param_2 + 1);
    switch((uint)bVar27) {
    case 0x20:
    case 0x2b:
      local_dc = (uint)bVar27;
      break;
    case 0x21:
      local_f8 = CONCAT44(local_f8._4_4_,1);
      break;
    default:
      goto switchD_140003163_caseD_22;
    case 0x23:
      local_118 = CONCAT44(local_118._4_4_,1);
      break;
    case 0x2a:
      if ((local_a9 & 2) == 0) {
        uVar24 = *(uint *)local_d8;
        local_d8 = local_d8 + 1;
      }
      else {
        iVar13 = piVar40[1];
        if (iVar13 < *piVar40) {
          piVar40[1] = iVar13 + 1;
          pdVar3 = *(double **)(*(longlong *)(piVar40 + 2) + (longlong)iVar13 * 8);
          dVar16 = pdVar3[1];
          if (((ulonglong)dVar16 & 0x24) == 0) {
            if (((ulonglong)dVar16 & 8) == 0) {
              if ((((ulonglong)dVar16 & 0x12) != 0) && (pdVar3[2] != 0.0)) {
                lVar36 = FUN_140034180((longlong)pdVar3);
                uVar24 = (uint)lVar36;
                goto LAB_140003319;
              }
              uVar24 = 0;
            }
            else {
              lVar36 = FUN_140034140(*pdVar3);
              uVar24 = (uint)lVar36;
LAB_140003319:
              piVar40 = local_c0;
            }
            param_1 = local_b8;
          }
          else {
            uVar24 = SUB84(*pdVar3,0);
          }
        }
        else {
          uVar24 = 0;
        }
      }
      uVar29 = -uVar24;
      if (SBORROW4(0,uVar24)) {
        uVar29 = 0;
      }
      if ((int)uVar24 < 0) {
        uVar35 = 1;
        uVar24 = uVar29;
      }
      uVar42 = (ulonglong)uVar24;
      cVar12 = (*param_2)[2];
      if ((cVar12 != '.') && (cVar12 != 'l')) {
        uVar38 = (ulonglong)(uint)(int)cVar12;
        pauVar41 = (undefined1 (*) [16])(*param_2 + 2);
        goto LAB_1400033fe;
      }
      break;
    case 0x2c:
      local_100 = CONCAT44(local_100._4_4_,0x2c);
      break;
    case 0x2d:
      uVar35 = 1;
      break;
    case 0x2e:
      cVar12 = (*param_2)[2];
      uVar38 = (ulonglong)(uint)(int)cVar12;
      if ((int)cVar12 == 0x2a) {
        if ((local_a9 & 2) == 0) {
          dVar16 = (double)(ulonglong)*(uint *)local_d8;
          local_d8 = local_d8 + 1;
        }
        else {
          iVar13 = piVar40[1];
          if (iVar13 < *piVar40) {
            piVar40[1] = iVar13 + 1;
            pdVar3 = *(double **)(*(longlong *)(piVar40 + 2) + (longlong)iVar13 * 8);
            dVar16 = pdVar3[1];
            if (((ulonglong)dVar16 & 0x24) == 0) {
              if (((ulonglong)dVar16 & 8) == 0) {
                if ((((ulonglong)dVar16 & 0x12) != 0) && (pdVar3[2] != 0.0)) {
                  dVar16 = (double)FUN_140034180((longlong)pdVar3);
                  goto LAB_14000338b;
                }
                dVar16 = 0.0;
              }
              else {
                dVar16 = (double)FUN_140034140(*pdVar3);
LAB_14000338b:
                piVar40 = local_c0;
              }
              param_1 = local_b8;
            }
            else {
              dVar16 = *pdVar3;
            }
          }
          else {
            dVar16 = 0.0;
          }
        }
        iVar13 = SUB84(dVar16,0);
        uVar24 = -iVar13;
        if (SBORROW4(0,iVar13)) {
          uVar24 = 0xffffffff;
        }
        uVar32 = (ulonglong)uVar24;
        if (-1 < iVar13) {
          uVar32 = (ulonglong)dVar16 & 0xffffffff;
        }
        uVar38 = (ulonglong)(uint)(int)(char)(*param_2)[3];
        pauVar41 = (undefined1 (*) [16])(*param_2 + 3);
      }
      else {
        pauVar41 = (undefined1 (*) [16])(*param_2 + 2);
        uVar32 = 0;
        if ((byte)(cVar12 - 0x30U) < 10) {
          uVar24 = 0;
          do {
            uVar24 = ((int)uVar38 + uVar24 * 10) - 0x30;
            puVar20 = *pauVar41;
            uVar38 = (ulonglong)(uint)(int)(char)puVar20[1];
            pauVar41 = (undefined1 (*) [16])(*pauVar41 + 1);
          } while ((byte)(puVar20[1] - 0x30) < 10);
          uVar32 = (ulonglong)(uVar24 & 0x7fffffff);
        }
      }
      if ((int)uVar38 != 0x6c) goto LAB_1400033fe;
      pauVar18 = (undefined1 (*) [16])(pauVar41[-1] + 0xf);
      break;
    case 0x30:
      local_120 = CONCAT44(local_120._4_4_,1);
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
      uVar24 = (int)(char)bVar27 - 0x30;
      pauVar41 = (undefined1 (*) [16])(*param_2 + 2);
      cVar12 = (*param_2)[2];
      uVar38 = (ulonglong)(uint)(int)cVar12;
      if ((byte)(cVar12 - 0x30U) < 10) {
        do {
          pauVar18 = pauVar41;
          uVar24 = ((int)uVar38 + uVar24 * 10) - 0x30;
          cVar12 = (*pauVar18)[1];
          pauVar41 = (undefined1 (*) [16])(*pauVar18 + 1);
          uVar38 = (ulonglong)(uint)(int)cVar12;
        } while ((byte)(cVar12 - 0x30U) < 10);
      }
      uVar42 = (ulonglong)(uVar24 & 0x7fffffff);
      if ((cVar12 != '.') && (cVar12 != 'l')) {
        cVar28 = '\0';
        goto LAB_140003401;
      }
      break;
    case 0x6c:
      cVar12 = (*param_2)[2];
      if (cVar12 == 'l') {
        cVar12 = (*param_2)[3];
        pauVar41 = (undefined1 (*) [16])(*param_2 + 3);
        cVar28 = '\x02';
      }
      else {
        pauVar41 = (undefined1 (*) [16])(*param_2 + 2);
        cVar28 = '\x01';
      }
      uVar38 = (ulonglong)(uint)(int)cVar12;
      goto LAB_140003401;
    }
    bVar27 = (*pauVar18)[1];
    param_2 = pauVar18;
    if (bVar27 == 0) {
      return;
    }
  } while( true );
switchD_140003163_caseD_22:
  uVar38 = (ulonglong)(uint)(int)(char)bVar27;
  pauVar41 = pauVar18;
LAB_1400033fe:
  cVar28 = '\0';
LAB_140003401:
  uVar24 = (uint)uVar42;
  bVar46 = true;
  iVar13 = (int)uVar38;
  local_b0 = uVar35;
  switch(iVar13) {
  case 0x25:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    local_e8 = 0x12;
    local_c8 = 0;
    bVar27 = 0;
    bVar47 = false;
    local_f0 = 0;
    local_138 = &DAT_1400fd1dc;
    break;
  default:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    if (iVar13 == 0x53) {
      local_e8 = 0x15;
      local_c8 = 0;
      bVar27 = 0;
      bVar47 = false;
      local_f0 = 0;
      local_138 = &DAT_1400fd1ee;
    }
    else {
      if (iVar13 != 0x72) {
        return;
      }
      local_e8 = 0x16;
      bVar46 = true;
      local_c8 = 0;
      bVar27 = 0;
      bVar47 = false;
      local_f0 = CONCAT71((int7)(uVar38 >> 8),1);
      local_138 = &DAT_1400fd1f4;
    }
    break;
  case 0x45:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    local_e8 = 0xe;
    local_c8 = 0;
    bVar27 = 0;
    bVar47 = false;
    local_f0 = 0;
    local_138 = &DAT_1400fd1c4;
    break;
  case 0x47:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    local_e8 = 0xf;
    bVar46 = true;
    local_c8 = 0;
    bVar27 = 1;
    bVar47 = false;
    local_f0 = 0;
    local_138 = &DAT_1400fd1ca;
    break;
  case 0x51:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    local_e8 = 5;
    local_c8 = 1;
    bVar27 = 0;
    bVar46 = true;
    bVar47 = false;
    local_f0 = 0;
    local_138 = &DAT_1400fd18e;
    break;
  case 0x54:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    local_e8 = 0x14;
    local_c8 = 0;
    bVar27 = 0;
    bVar47 = false;
    local_f0 = 0;
    local_138 = &DAT_1400fd1e8;
    break;
  case 0x58:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    local_e8 = 0xb;
    local_c8 = 0;
    bVar27 = 0;
    bVar47 = false;
    local_f0 = 0;
    local_138 = &DAT_1400fd1b2;
    break;
  case 99:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    local_e8 = 7;
    local_c8 = 0;
    bVar27 = 0;
    bVar47 = false;
    local_f0 = 0;
    local_138 = &DAT_1400fd19a;
    break;
  case 100:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    local_c8 = 0;
    bVar27 = 0;
    bVar47 = false;
    local_f0 = 0;
    local_e8 = 0;
    local_138 = &DAT_1400fd170;
    break;
  case 0x65:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    local_e8 = 0xd;
    local_c8 = 0;
    bVar27 = 0;
    bVar47 = false;
    local_f0 = 0;
    local_138 = &DAT_1400fd1be;
    break;
  case 0x66:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    local_e8 = 0xc;
    bVar46 = true;
    local_c8 = 0;
    bVar27 = 0;
    bVar47 = true;
    local_f0 = 0;
    local_138 = &DAT_1400fd1b8;
    break;
  case 0x67:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    local_e8 = 2;
    bVar46 = true;
    local_c8 = 0;
    bVar27 = 1;
    bVar47 = false;
    local_f0 = 0;
    local_138 = &DAT_1400fd17c;
    break;
  case 0x69:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    local_e8 = 0x10;
    local_c8 = 0;
    bVar27 = 0;
    bVar47 = false;
    local_f0 = 0;
    local_138 = &DAT_1400fd1d0;
    break;
  case 0x6e:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    local_e8 = 0x11;
    local_c8 = 0;
    bVar27 = 0;
    bVar47 = false;
    local_f0 = 0;
    local_138 = &DAT_1400fd1d6;
    break;
  case 0x6f:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    local_e8 = 8;
    local_c8 = 0;
    bVar27 = 0;
    bVar47 = false;
    local_f0 = 0;
    local_138 = &DAT_1400fd1a0;
    break;
  case 0x70:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    local_e8 = 0x13;
    local_c8 = 0;
    bVar27 = 0;
    bVar47 = false;
    local_f0 = 0;
    local_138 = &DAT_1400fd1e2;
    break;
  case 0x71:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    local_e8 = 4;
    local_c8 = 0;
    bVar27 = 0;
    bVar47 = false;
    local_f0 = 0;
    local_138 = &DAT_1400fd188;
    break;
  case 0x73:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    local_e8 = 1;
    local_c8 = 0;
    bVar27 = 0;
    bVar47 = false;
    local_f0 = 0;
    local_138 = &DAT_1400fd176;
    break;
  case 0x75:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    local_e8 = 9;
    local_c8 = 0;
    bVar27 = 0;
    bVar47 = false;
    local_f0 = 0;
    local_138 = &DAT_1400fd1a6;
    break;
  case 0x77:
    local_e8 = 6;
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x22);
    local_c8 = 0;
    bVar27 = 0;
    bVar47 = false;
    local_f0 = 0;
    local_138 = &DAT_1400fd194;
    break;
  case 0x78:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    local_e8 = 10;
    local_c8 = 0;
    bVar27 = 0;
    bVar47 = false;
    local_f0 = 0;
    local_138 = &DAT_1400fd1ac;
    break;
  case 0x7a:
    local_d0 = (undefined1 (*) [16])CONCAT71(local_d0._1_7_,0x27);
    local_e8 = 3;
    local_c8 = 0;
    bVar46 = false;
    bVar27 = 0;
    bVar47 = false;
    local_f0 = 0;
    local_138 = &DAT_1400fd182;
  }
  uVar29 = (uint)uVar32;
  cVar12 = (byte)local_f8;
  switch(local_138[3]) {
  case 0:
  case 0xf:
    goto switchD_140003994_caseD_0;
  case 1:
  case 2:
  case 3:
    if ((local_a9 & 2) == 0) {
      dVar16 = *local_d8;
      local_d8 = local_d8 + 1;
LAB_1400039b9:
      fVar48 = (float10)dVar16;
      uVar14 = 100000000;
      if ((int)uVar29 < 100000000) {
        uVar14 = uVar29;
      }
      if ((int)uVar29 < 0) {
        uVar14 = 6;
      }
      if (dVar16 < 0.0) {
        fVar48 = -fVar48;
        local_dc = 0x2d;
      }
    }
    else {
      iVar13 = piVar40[1];
      if (iVar13 < *piVar40) {
        piVar40[1] = iVar13 + 1;
        pdVar3 = *(double **)(*(longlong *)(piVar40 + 2) + (longlong)iVar13 * 8);
        dVar16 = pdVar3[1];
        if (((ulonglong)dVar16 & 8) == 0) {
          if (((ulonglong)dVar16 & 0x24) == 0) {
            if (((ulonglong)dVar16 & 0x12) == 0) goto LAB_14000429c;
            dVar16 = FUN_140033c00((longlong)pdVar3);
            param_1 = local_b8;
            piVar40 = local_c0;
          }
          else {
            dVar16 = (double)(longlong)*pdVar3;
          }
        }
        else {
          dVar16 = *pdVar3;
        }
        goto LAB_1400039b9;
      }
LAB_14000429c:
      uVar14 = 100000000;
      if ((int)uVar29 < 100000000) {
        uVar14 = uVar29;
      }
      if ((int)uVar29 < 0) {
        uVar14 = 6;
      }
      fVar48 = (float10)0;
    }
    cVar12 = (char)local_b0;
    uVar14 = uVar14 - (bVar27 & 0 < (int)uVar14);
    uVar29 = uVar14 & 0xfff;
    dVar16 = *(double *)
              (&DAT_1400fd240 + (ulonglong)(uVar29 + (uVar29 / 5 & 0xfffffffe) * -5 & 0xffff) * 8);
    if (9 < uVar29) {
      uVar29 = uVar29 + 10;
      do {
        dVar16 = dVar16 * 1e-10;
        uVar29 = uVar29 - 10;
      } while (0x13 < uVar29);
    }
    if (bVar47) {
      if ((int)((int)((short)(((ushort)((ulonglong)(double)fVar48 >> 0x34) & 0x7ff) - 0x3ff) / 3) +
               uVar14) < 0xf) {
        dVar16 = (double)(fVar48 * (float10)3e-16 + (float10)dVar16);
      }
      fVar48 = fVar48 + (float10)dVar16;
    }
    if (NAN((double)fVar48)) {
      iVar13 = 3;
      pauVar18 = (undefined1 (*) [16])0x0;
      pauVar44 = (undefined1 (*) [16])&DAT_1400fd290;
      uVar42 = (ulonglong)(uVar24 - 3);
      if (uVar24 - 3 != 0 && 2 < (int)uVar24) goto LAB_140004b19;
    }
    else {
      uVar32 = 0;
      if ((float10)0 < fVar48) {
        uVar29 = 0;
        fVar49 = (float10)1;
        if ((float10)1e+100 <= fVar48) {
          uVar29 = 100;
          fVar49 = (float10)1e+100;
          if (_DAT_1400fa0d0 <= fVar48) {
            uVar29 = 200;
            fVar49 = _DAT_1400fa0d0;
            if (_DAT_1400fa0e0 <= fVar48) {
              uVar29 = 300;
              fVar49 = _DAT_1400fa0e0;
              if (_DAT_1400fa0f0 <= fVar48) {
                uVar29 = 400;
                fVar49 = _DAT_1400fa0f0;
              }
            }
          }
        }
        uVar34 = uVar29 - 1;
        do {
          fVar50 = fVar49;
          uVar32 = (ulonglong)uVar34;
          fVar49 = fVar50 * (float10)1e+10;
          if (fVar48 < fVar49) break;
          uVar34 = uVar34 + 10;
          bVar46 = uVar29 < 0x15f;
          uVar29 = uVar29 + 10;
        } while (bVar46);
        do {
          fVar49 = fVar50;
          uVar29 = (int)uVar32 + 1;
          uVar32 = (ulonglong)uVar29;
          fVar50 = fVar49 * (float10)10.0;
          if (fVar48 < fVar50) break;
        } while (uVar29 < 0x15f);
        for (fVar48 = fVar48 / fVar49; fVar48 < (float10)1e-08; fVar48 = fVar48 * (float10)1e+08) {
          uVar32 = (ulonglong)((int)uVar32 - 8);
        }
        for (; fVar48 < (float10)1; fVar48 = fVar48 * (float10)10.0) {
          uVar32 = (ulonglong)((int)uVar32 - 1);
        }
        if (0x15e < (int)uVar32) {
          cVar12 = (char)local_dc;
          local_1c8 = CONCAT31(local_1c8._1_3_,cVar12);
          *(undefined4 *)((longlong)&local_1c8 + (ulonglong)(cVar12 != '\0')) = 0x666e49;
          iVar13 = (cVar12 != '\0') + 3;
          goto LAB_1400044c4;
        }
      }
      iVar13 = (int)local_e8;
      bVar27 = (byte)local_f8;
      if (bVar47) {
LAB_140004550:
        uVar29 = (uint)uVar32;
        bVar46 = iVar13 - 0xdU < 2;
        if (bVar46) {
          uVar32 = 0;
        }
      }
      else {
        fVar49 = fVar48 + (float10)dVar16;
        fVar48 = fVar49;
        if (fVar49 >= (float10)10.0) {
          fVar48 = fVar49 * (float10)0.1;
        }
        uVar29 = ((int)uVar32 + 1) - (uint)(fVar49 < (float10)10.0);
        uVar32 = (ulonglong)uVar29;
        if ((iVar13 != 0xf) && (iVar13 != 2)) goto LAB_140004550;
        bVar27 = (byte)local_118 ^ 1;
        bVar46 = (int)uVar14 < (int)uVar29 || (int)uVar29 < -4;
        uVar32 = (ulonglong)uVar29;
        if ((int)uVar14 < (int)uVar29 || (int)uVar29 < -4) {
          uVar32 = 0;
        }
        uVar14 = uVar14 - (int)uVar32;
      }
      local_c8 = uVar32;
      uVar38 = 0;
      if (0 < (int)uVar32) {
        uVar38 = uVar32;
      }
      local_100 = (ulonglong)uVar14;
      lVar36 = uVar42 + (longlong)(int)uVar14 + uVar38;
      if (lVar36 < 0x38) {
        local_d0 = (undefined1 (*) [16])0x0;
        pauVar44 = (undefined1 (*) [16])&local_1c8;
      }
      else {
        local_174 = fVar48;
        pauVar44 = (undefined1 (*) [16])FUN_140005750(param_1,lVar36 + 0xf);
        cVar12 = (char)local_b0;
        local_d0 = pauVar44;
        param_1 = local_b8;
        piVar40 = local_c0;
        fVar48 = local_174;
        if (pauVar44 == (undefined1 (*) [16])0x0) {
          return;
        }
      }
      local_f0 = CONCAT71(local_f0._1_7_,bVar27);
      local_e8 = CONCAT71(local_e8._1_7_,bVar46);
      bVar46 = 0 < (int)local_100;
      pauVar45 = pauVar44;
      if ((char)local_dc != '\0') {
        pauVar45 = (undefined1 (*) [16])((longlong)*pauVar44 + 1);
        (*pauVar44)[0] = (char)local_dc;
      }
      bVar27 = (byte)local_f8 * '\n' + 0x10;
      uVar14 = (uint)bVar27;
      iVar13 = (int)local_c8;
      if (iVar13 < 0) {
        (*pauVar45)[0] = 0x30;
        pauVar45 = (undefined1 (*) [16])((longlong)*pauVar45 + 1);
        uVar32 = (ulonglong)(iVar13 + 1);
      }
      else {
        if ((local_c8 & 1) == 0) {
          local_10c = in_FPUControlWord;
          local_12c = in_FPUControlWord | 0xc00;
          local_164 = (int)ROUND(fVar48);
          local_168 = local_164;
          uVar14 = bVar27 - 1;
          fVar49 = (fVar48 - (float10)local_164) * (float10)10.0;
          (*pauVar45)[0] = (char)local_164 + '0';
          pauVar45 = (undefined1 (*) [16])((longlong)*pauVar45 + 1);
          fVar50 = fVar49;
          iVar15 = iVar13 + -1;
        }
        else {
          fVar49 = (float10)0;
          fVar50 = fVar48;
          iVar15 = iVar13;
        }
        fVar48 = fVar49;
        uVar32 = 0;
        if (iVar13 != 0) {
          iVar15 = iVar15 + 2;
          do {
            cVar28 = '0';
            if ((int)uVar14 < 1) {
              cVar33 = '0';
            }
            else {
              local_10a = in_FPUControlWord;
              local_12a = in_FPUControlWord | 0xc00;
              local_15c = (int)ROUND(fVar50);
              local_160 = local_15c;
              uVar14 = uVar14 - 1;
              fVar50 = (fVar50 - (float10)local_15c) * (float10)10.0;
              cVar33 = (char)local_15c + '0';
            }
            (*pauVar45)[0] = cVar33;
            if (0 < (int)uVar14) {
              local_108 = in_FPUControlWord;
              local_128 = in_FPUControlWord | 0xc00;
              local_154 = (int)ROUND(fVar50);
              local_158 = local_154;
              uVar14 = uVar14 - 1;
              fVar50 = (fVar50 - (float10)local_154) * (float10)10.0;
              cVar28 = (char)local_154 + '0';
            }
            *(char *)((longlong)*pauVar45 + 1) = cVar28;
            pauVar45 = (undefined1 (*) [16])((longlong)*pauVar45 + 2);
            iVar15 = iVar15 + -2;
          } while (1 < iVar15);
          uVar32 = 0;
          fVar48 = fVar50;
        }
      }
      bVar27 = (byte)local_118 | (byte)local_f8 | bVar46;
      local_118 = CONCAT44(local_118._4_4_,CONCAT31((int3)(local_118 >> 8),bVar27));
      if (bVar27 != 0) {
        (*pauVar45)[0] = 0x2e;
        pauVar45 = (undefined1 (*) [16])((longlong)*pauVar45 + 1);
      }
      if ((int)(uint)uVar32 < 0) {
        uVar38 = (ulonglong)~(uint)uVar32;
        local_174 = fVar48;
        local_c8 = uVar32;
        FUN_1400d1de0(pauVar45,(uint)CONCAT71((int7)(uVar32 >> 8),0x30),uVar38 + 1);
        cVar12 = (char)local_b0;
        pauVar45 = (undefined1 (*) [16])(*pauVar45 + uVar38 + 1);
        uVar34 = (int)local_100 + (int)local_c8;
        uVar38 = (ulonglong)uVar34;
        uVar32 = local_c8;
        uVar22 = local_c8;
        param_1 = local_b8;
        piVar40 = local_c0;
        fVar48 = local_174;
        if (0 < (int)uVar34) goto LAB_140004780;
      }
      else {
        uVar38 = local_100;
        uVar22 = uVar32;
        if (0 < (int)local_100) {
LAB_140004780:
          iVar13 = (int)uVar38;
          if ((uVar38 & 1) != 0) {
            if ((int)uVar14 < 1) {
              cVar28 = '0';
            }
            else {
              local_106 = in_FPUControlWord;
              local_126 = in_FPUControlWord | 0xc00;
              local_14c = (int)ROUND(fVar48);
              local_150 = local_14c;
              uVar14 = uVar14 - 1;
              fVar48 = (fVar48 - (float10)local_14c) * (float10)10.0;
              cVar28 = (char)local_14c + '0';
            }
            iVar13 = iVar13 + -1;
            (*pauVar45)[0] = cVar28;
            pauVar45 = (undefined1 (*) [16])(*pauVar45 + 1);
          }
          uVar34 = (int)local_100 - 1;
          uVar32 = (ulonglong)uVar34;
          if (((int)(uint)uVar22 >> 0x1f & (uint)uVar22) + uVar34 != 0) {
            iVar13 = iVar13 + 2;
            do {
              cVar28 = '0';
              if ((int)uVar14 < 1) {
                uVar32 = CONCAT71((int7)(uVar32 >> 8),0x30);
              }
              else {
                local_104 = in_FPUControlWord;
                local_124 = in_FPUControlWord | 0xc00;
                local_144 = (int)ROUND(fVar48);
                local_148 = local_144;
                uVar14 = uVar14 - 1;
                fVar48 = (fVar48 - (float10)local_144) * (float10)10.0;
                uVar32 = (ulonglong)CONCAT31((int3)((uint)local_144 >> 8),(char)local_144 + '0');
              }
              (*pauVar45)[0] = (char)uVar32;
              if (0 < (int)uVar14) {
                local_102 = in_FPUControlWord;
                local_122 = in_FPUControlWord | 0xc00;
                local_13c = (int)ROUND(fVar48);
                local_140 = local_13c;
                uVar14 = uVar14 - 1;
                fVar48 = (fVar48 - (float10)local_13c) * (float10)10.0;
                cVar28 = (char)local_13c + '0';
              }
              (*pauVar45)[1] = cVar28;
              pauVar45 = (undefined1 (*) [16])(*pauVar45 + 2);
              iVar13 = iVar13 + -2;
            } while (2 < iVar13);
          }
        }
      }
      cVar28 = (char)local_e8;
      puVar21 = local_138;
      if ((char)local_f0 == '\0') {
joined_r0x000140004989:
        if (cVar28 == '\0') goto LAB_14000498b;
LAB_1400049aa:
        (*pauVar45)[0] = "0123456789ABCDEF0123456789abcdef"[(byte)puVar21[4]];
        uVar14 = -uVar29;
        if ((int)-uVar29 < 0) {
          uVar14 = uVar29;
        }
        (*pauVar45)[1] = (char)((int)uVar29 >> 0x1f) * -2 + '+';
        if (uVar14 < 100) {
          puVar20 = *pauVar45 + 2;
        }
        else {
          (*pauVar45)[2] = (char)(uVar14 / 100) + '0';
          puVar20 = *pauVar45 + 3;
          uVar14 = uVar14 % 100;
        }
        pauVar18 = local_d0;
        cVar28 = (char)local_120;
        uVar29 = (uVar14 * 0xcd & 0xffff) >> 0xb;
        uVar32 = (ulonglong)uVar29 | 0x30;
        *puVar20 = (char)uVar32;
        puVar20[1] = (char)uVar14 + (char)uVar29 * -10 | 0x30;
        pauVar45 = (undefined1 (*) [16])(puVar20 + 2);
      }
      else {
        if ((char)local_118 != '\0') {
          while( true ) {
            puVar21 = local_138;
            pauVar18 = (undefined1 (*) [16])(pauVar45[-1] + 0xf);
            if ((*pauVar18)[0] != '0') break;
            (*pauVar18)[0] = 0;
            pauVar45 = pauVar18;
          }
          if ((*pauVar18)[0] == '.') {
            if ((byte)local_f8 != '\0') {
              (*pauVar45)[0] = 0x30;
              pauVar45 = (undefined1 (*) [16])(*pauVar45 + 1);
              goto joined_r0x000140004989;
            }
            (*pauVar18)[0] = 0;
            pauVar45 = pauVar18;
          }
        }
        if (cVar28 != '\0') goto LAB_1400049aa;
LAB_14000498b:
        pauVar18 = local_d0;
        cVar28 = (char)local_120;
      }
      (*pauVar45)[0] = 0;
      uVar38 = (longlong)pauVar45 - (longlong)pauVar44;
      if (cVar28 != '\0') {
        if (cVar12 == '\0') {
          uVar14 = (uint)uVar38;
          uVar29 = uVar24 - uVar14;
          if (uVar29 != 0 && (int)uVar14 <= (int)uVar24) {
            if (-1 < (int)uVar14) {
              lVar37 = (longlong)(int)uVar24;
              lVar25 = (longlong)(int)uVar29;
              lVar36 = lVar25;
              if (lVar37 < lVar25) {
                lVar36 = lVar37;
              }
              uVar38 = (lVar37 - lVar36) + 1;
              lVar36 = lVar37;
              if (uVar38 < 8) {
LAB_140004a78:
              }
              else {
                lVar31 = lVar25;
                if (lVar37 < lVar25) {
                  lVar31 = lVar37;
                }
                cVar12 = (char)local_b0;
                if ((ulonglong)(lVar37 - lVar31) >> 0x20 == 0 && (uint)(lVar37 - lVar31) <= uVar14)
                {
                  if ((ulonglong)(uVar14 & 0x7fffffff) - lVar37 < 0x20) goto LAB_140004a78;
                  local_f8 = uVar38;
                  if (uVar38 < 0x20) {
                    uVar32 = 0;
                  }
                  else {
                    local_100 = uVar38 & 0xffffffffffffffe0;
                    uVar32 = 0;
                    do {
                      uVar22 = (ulonglong)(uVar14 + (int)uVar32);
                      auVar56 = *(undefined1 (*) [16])((longlong)pauVar44[-2] + uVar22 + 1);
                      *(undefined1 (*) [16])((longlong)pauVar44[-1] + uVar32 + lVar37 + 1) =
                           *(undefined1 (*) [16])((longlong)pauVar44[-1] + uVar22 + 1);
                      *(undefined1 (*) [16])((longlong)pauVar44[-2] + uVar32 + lVar37 + 1) = auVar56
                      ;
                      uVar32 = uVar32 - 0x20;
                    } while (-uVar32 != (uVar38 & 0xffffffffffffffe0));
                    cVar12 = (char)local_b0;
                    pauVar18 = local_d0;
                    piVar40 = local_c0;
                    if (local_f8 == local_100) goto LAB_140004ad6;
                    if ((local_f8 & 0x18) == 0) {
                      lVar36 = lVar37 - local_100;
                      goto LAB_140004aae;
                    }
                    uVar32 = local_100;
                  }
                  uVar38 = local_f8 & 0xfffffffffffffff8;
                  lVar36 = lVar37 - uVar38;
                  local_100 = uVar38;
                  lVar31 = 0;
                  do {
                    *(undefined8 *)((longlong)pauVar44 + lVar31 + (lVar37 - uVar32) + -7) =
                         *(undefined8 *)
                          ((longlong)pauVar44[-1] +
                          (ulonglong)
                          (uint)((((int)pauVar45 - (int)pauVar44) - (int)uVar32) + (int)lVar31) + 9)
                    ;
                    lVar31 = lVar31 + -8;
                  } while (uVar32 - uVar38 != lVar31);
                  cVar12 = (char)local_b0;
                  uVar32 = local_100;
                  pauVar18 = local_d0;
                  piVar40 = local_c0;
                  if (local_f8 == local_100) goto LAB_140004ad6;
                }
                else {
                }
              }
LAB_140004aae:
              do {
                *(undefined1 *)((longlong)*pauVar44 + lVar36) =
                     *(undefined1 *)
                      ((longlong)*pauVar44 +
                      (ulonglong)((((int)pauVar45 - uVar24) - (int)pauVar44) + (int)lVar36));
                bVar46 = lVar25 < lVar36;
                uVar32 = 0;
                lVar36 = lVar36 + -1;
              } while (bVar46);
            }
LAB_140004ad6:
            if (uVar24 != uVar14) {
              FUN_1400d1de0((undefined1 (*) [16])
                            ((longlong)*pauVar44 + (ulonglong)((char)local_dc != '\0')),
                            (uint)CONCAT71((int7)(uVar32 >> 8),0x30),(ulonglong)uVar29);
              cVar12 = (char)local_b0;
              piVar40 = local_c0;
            }
            uVar38 = uVar42;
            param_1 = local_b8;
          }
        }
      }
      iVar13 = (int)uVar38;
      uVar42 = (ulonglong)(uVar24 - iVar13);
      if (uVar24 - iVar13 != 0 && iVar13 <= (int)uVar24) goto LAB_140004b19;
    }
    break;
  case 4:
    if ((local_a9 & 2) == 0) {
      puVar5 = (undefined4 *)*local_d8;
      local_d8 = local_d8 + 1;
      *puVar5 = (int)param_1[3];
    }
    goto LAB_1400054b8;
  case 5:
  case 6:
    if ((local_a9 & 2) == 0) {
      pauVar18 = (undefined1 (*) [16])*local_d8;
      local_d8 = local_d8 + 1;
      bVar47 = pauVar18 == (undefined1 (*) [16])0x0;
      puVar20 = (undefined1 *)CONCAT71((int7)((ulonglong)local_d8 >> 8),bVar47);
      pauVar44 = pauVar18;
      if (bVar47) {
        pauVar44 = (undefined1 (*) [16])&DAT_1400fd294;
      }
      if (bVar46 || bVar47) goto LAB_140004103;
      if (((((int)param_1[3] != 0) || (*(int *)((longlong)param_1 + 0x14) == 0)) || (uVar24 != 0))
         || (-1 < (int)uVar29)) {
        pauVar44 = pauVar18;
        goto LAB_140004105;
      }
      if (*(char *)((longlong)param_1 + 0x1c) == '\0') {
        param_1[1] = (longlong)pauVar18;
        lVar36 = *param_1;
        if ((lVar36 == 0) || (*(undefined1 (**) [16])(lVar36 + 0x1f0) <= pauVar18)) {
LAB_14000562a:
          uVar24 = (*DAT_14011ca60)(pauVar18);
          param_1 = local_b8;
        }
        else {
          uVar24 = 0x80;
          if (pauVar18 < *(undefined1 (**) [16])(lVar36 + 0x1e0)) {
            if (pauVar18 < *(undefined1 (**) [16])(lVar36 + 0x1e8)) goto LAB_14000562a;
            uVar24 = (uint)*(ushort *)(lVar36 + 0x1a6);
          }
        }
        *(uint *)(param_1 + 2) = uVar24;
        uVar24 = FUN_1400d1d60((longlong)pauVar18);
        *(uint *)(local_b8 + 3) = uVar24 & 0x7fffffff;
        *(byte *)((longlong)local_b8 + 0x1d) = *(byte *)((longlong)local_b8 + 0x1d) | 4;
        pauVar44 = pauVar18;
        goto LAB_140005443;
      }
      pauVar44 = pauVar18;
LAB_140004162:
      uVar24 = FUN_1400d1d60((longlong)pauVar44);
      uVar38 = (ulonglong)(uVar24 & 0x7fffffff);
      cVar12 = (char)local_b0;
      param_1 = local_b8;
      piVar40 = local_c0;
      goto LAB_140004e24;
    }
    iVar13 = piVar40[1];
    if (iVar13 < *piVar40) {
      piVar40[1] = iVar13 + 1;
      puVar4 = *(ulonglong **)(*(longlong *)(piVar40 + 2) + (longlong)iVar13 * 8);
      if (puVar4 == (ulonglong *)0x0) goto LAB_1400040f2;
      if (((~(uint)puVar4[1] & 0x202) == 0) && (*(char *)((longlong)puVar4 + 10) == '\x01')) {
        pauVar44 = (undefined1 (*) [16])puVar4[2];
      }
      else {
        if (((uint)puVar4[1] & 1) != 0) goto LAB_1400040f2;
        pauVar44 = (undefined1 (*) [16])FUN_140033110(puVar4,1);
        param_1 = local_b8;
        piVar40 = local_c0;
      }
    }
    else {
LAB_1400040f2:
      pauVar44 = (undefined1 (*) [16])0x0;
    }
    puVar20 = &DAT_1400fd294;
    if (pauVar44 == (undefined1 (*) [16])0x0) {
      pauVar44 = (undefined1 (*) [16])&DAT_1400fd294;
    }
LAB_140004103:
    pauVar18 = (undefined1 (*) [16])0x0;
LAB_140004105:
    cVar12 = (char)local_b0;
    if ((int)uVar29 < 0) {
      goto LAB_140004162;
    }
    if ((byte)local_f8 != '\0') {
      pauVar45 = pauVar44;
      if (uVar29 != 0) {
        do {
          puVar20 = (undefined1 *)0x0;
          if ((*pauVar45)[0] == 0) break;
          if ((byte)(*pauVar45)[0] < 0xc0) {
            pauVar45 = (undefined1 (*) [16])((longlong)*pauVar45 + 1);
          }
          else {
            do {
              puVar30 = (undefined8 *)*pauVar45;
              pauVar45 = (undefined1 (*) [16])((longlong)*pauVar45 + 1);
            } while (*(char *)((longlong)puVar30 + 1) < -0x40);
          }
          uVar29 = (uint)uVar32;
          uVar24 = uVar29 - 1;
          puVar20 = (undefined1 *)(ulonglong)uVar24;
          uVar32 = (ulonglong)uVar24;
        } while (1 < uVar29);
      }
      uVar38 = (ulonglong)(uint)((int)pauVar45 - (int)pauVar44);
      local_f8 = CONCAT44(local_f8._4_4_,(int)CONCAT71((int7)((ulonglong)puVar20 >> 8),1));
      goto LAB_140004e24;
    }
    if (uVar29 == 0) {
      iVar13 = 0;
      if ((int)uVar24 < 1) break;
      goto LAB_140004b19;
    }
    uVar38 = 0;
    do {
      if (*(char *)((longlong)*pauVar44 + uVar38) == '\0') goto LAB_140004f38;
      uVar38 = uVar38 + 1;
    } while (uVar32 != uVar38);
    uVar38 = uVar32;
    goto LAB_140004f38;
  case 7:
    local_1c8 = CONCAT31(local_1c8._1_3_,0x25);
    iVar13 = 1;
LAB_1400044c4:
    cVar12 = (char)local_b0;
    pauVar18 = (undefined1 (*) [16])0x0;
    pauVar44 = (undefined1 (*) [16])&local_1c8;
    uVar42 = (ulonglong)(uVar24 - iVar13);
    if (uVar24 - iVar13 == 0 || (int)uVar24 < iVar13) break;
    goto LAB_140004b19;
  case 8:
    if ((local_a9 & 2) == 0) {
      uVar14 = *(uint *)local_d8;
      pbVar17 = (byte *)(ulonglong)uVar14;
      local_d8 = local_d8 + 1;
      if (uVar14 < 0x80) {
        local_1c8 = CONCAT31(local_1c8._1_3_,(char)uVar14);
        goto LAB_140004d44;
      }
      if (uVar14 < 0x800) {
        pbVar17 = (byte *)((ulonglong)uVar14 & 0xffffffffffffff3f | 0x80);
        local_1c8 = CONCAT22(local_1c8._2_2_,CONCAT11((char)pbVar17,(char)(uVar14 >> 6))) | 0xc0;
        uVar38 = 2;
      }
      else if (uVar14 < 0x10000) {
        uVar34 = CONCAT22(local_1c8._2_2_,CONCAT11((char)(uVar14 >> 6),(char)(uVar14 >> 0xc))) &
                 0xffff3fff;
        pbVar17 = (byte *)((ulonglong)uVar14 & 0xffffffffffffff3f | 0x80);
        local_1c8._3_1_ = (undefined1)(uVar34 >> 0x18);
        local_1c8 = CONCAT13(local_1c8._3_1_,CONCAT12((char)pbVar17,(short)uVar34)) | 0x80e0;
        uVar38 = 3;
      }
      else {
        uVar14 = uVar14 << 0x18 |
                 (uVar14 & 0x3fc0) << 10 | uVar14 >> 0x12 & 0xff | uVar14 >> 4 & 0xff00;
        pbVar17 = (byte *)(ulonglong)uVar14;
        local_1c8 = uVar14 & 0x3f3f3f07 | 0x808080f0;
LAB_140005500:
        uVar38 = 4;
      }
    }
    else {
      iVar13 = piVar40[1];
      pbVar17 = (byte *)(longlong)iVar13;
      if (iVar13 < *piVar40) {
        piVar40[1] = iVar13 + 1;
        puVar4 = *(ulonglong **)(*(longlong *)(piVar40 + 2) + (longlong)pbVar17 * 8);
        if (puVar4 != (ulonglong *)0x0) {
          uVar14 = (uint)puVar4[1];
          pbVar17 = (byte *)(ulonglong)uVar14;
          if (((~uVar14 & 0x202) == 0) && (*(char *)((longlong)puVar4 + 10) == '\x01')) {
            pbVar17 = (byte *)puVar4[2];
          }
          else {
            if ((uVar14 & 1) != 0) goto LAB_140004d40;
            pbVar17 = (byte *)FUN_140033110(puVar4,1);
            param_1 = local_b8;
            piVar40 = local_c0;
          }
          uVar14 = local_1c8;
          if (pbVar17 != (byte *)0x0) {
            bVar27 = *pbVar17;
            local_1c8 = CONCAT31(local_1c8._1_3_,bVar27);
            uVar38 = 1;
            if ((0xbf < bVar27) && ((char)pbVar17[1] < -0x40)) {
              local_1c8._2_2_ = SUB42(uVar14,2);
              local_1c8._1_1_ = pbVar17[1];
              local_1c8._0_1_ = bVar27;
              uVar38 = 2;
              if ((char)pbVar17[2] < -0x40) {
                local_1c8._3_1_ = SUB41(uVar14,3);
                local_1c8._2_1_ = pbVar17[2];
                pbVar1 = pbVar17 + 3;
                pbVar17 = (byte *)0x0;
                uVar38 = 3;
                if ((char)*pbVar1 < -0x40) {
                  local_1c8 = CONCAT13(*pbVar1,(undefined3)local_1c8);
                  goto LAB_140005500;
                }
              }
            }
            goto LAB_140004d49;
          }
        }
      }
LAB_140004d40:
      local_1c8 = local_1c8 & 0xffffff00;
LAB_140004d44:
      uVar38 = 1;
    }
LAB_140004d49:
    cVar12 = (char)local_b0;
    local_f8 = CONCAT44(local_f8._4_4_,(int)CONCAT71((int7)((ulonglong)pbVar17 >> 8),1));
    if ((int)uVar29 < 2) {
      pauVar18 = (undefined1 (*) [16])0x0;
      pauVar44 = (undefined1 (*) [16])&local_1c8;
    }
    else {
      uVar24 = uVar24 - uVar29;
      uVar42 = (ulonglong)(uVar24 + 1);
      if ((1 < (int)(uVar24 + 1)) && (cVar12 == '\0')) {
        if ((ulonglong)uVar24 + (ulonglong)*(uint *)(param_1 + 3) <
            (ulonglong)*(uint *)(param_1 + 2)) {
LAB_140004d98:
          uVar24 = uVar24 + 1;
          do {
            uVar14 = *(uint *)(param_1 + 3);
            *(uint *)(param_1 + 3) = uVar14 + 1;
            *(undefined1 *)(param_1[1] + (ulonglong)uVar14) = 0x20;
            uVar24 = uVar24 - 1;
          } while (1 < uVar24);
        }
        else {
          uVar24 = FUN_140005910(param_1,uVar24);
          param_1 = local_b8;
          if (0 < (int)uVar24) goto LAB_140004d98;
        }
        uVar42 = 0;
      }
      uVar29 = uVar29 + 1;
      do {
        uVar24 = *(uint *)(param_1 + 3);
        uVar14 = uVar24 + (int)uVar38;
        if (uVar14 < *(uint *)(param_1 + 2)) {
          *(uint *)(param_1 + 3) = uVar14;
          FUN_1400d2d90((undefined8 *)((ulonglong)uVar24 + param_1[1]),(undefined8 *)&local_1c8,
                        uVar38);
        }
        else {
          FUN_140005af0(param_1,(undefined8 *)&local_1c8,(int)uVar38);
        }
        uVar29 = uVar29 - 1;
        cVar12 = (char)local_b0;
        param_1 = local_b8;
      } while (2 < uVar29);
      pauVar18 = (undefined1 (*) [16])0x0;
      pauVar44 = (undefined1 (*) [16])&local_1c8;
      piVar40 = local_c0;
    }
    goto LAB_140004e24;
  case 9:
  case 10:
  case 0xe:
    if ((local_a9 & 2) == 0) {
      pcVar23 = (char *)*local_d8;
      local_d8 = local_d8 + 1;
      goto LAB_140003e86;
    }
    iVar13 = piVar40[1];
    if (iVar13 < *piVar40) {
      piVar40[1] = iVar13 + 1;
      puVar4 = *(ulonglong **)(*(longlong *)(piVar40 + 2) + (longlong)iVar13 * 8);
      if (puVar4 == (ulonglong *)0x0) goto LAB_140003e84;
      if (((~(uint)puVar4[1] & 0x202) == 0) && (*(char *)((longlong)puVar4 + 10) == '\x01')) {
        pcVar23 = (char *)puVar4[2];
      }
      else {
        if (((uint)puVar4[1] & 1) != 0) goto LAB_140003e84;
        pcVar23 = (char *)FUN_140033110(puVar4,1);
      }
    }
    else {
LAB_140003e84:
      pcVar23 = (char *)0x0;
    }
LAB_140003e86:
    param_1 = local_b8;
    pcVar43 = "(NULL)";
    if ((char)local_c8 != '\0') {
      pcVar43 = "NULL";
    }
    if (pcVar23 != (char *)0x0) {
      pcVar43 = pcVar23;
    }
    if (uVar29 == 0) {
      uVar24 = 0;
      iVar13 = 0;
    }
    else {
      iVar13 = 0;
      uVar24 = 0;
      do {
        bVar27 = pcVar43[(int)uVar24];
        if (bVar27 == 0) break;
        if ((cVar12 != '\0') && (0xbf < bVar27)) {
          pcVar39 = pcVar43 + (longlong)(int)uVar24 + 1;
          uVar24 = uVar24 - 1;
          do {
            uVar24 = uVar24 + 1;
            cVar28 = *pcVar39;
            pcVar39 = pcVar39 + 1;
          } while (cVar28 < -0x40);
        }
        iVar13 = iVar13 + (uint)(bVar27 == (byte)local_d0);
        uVar24 = uVar24 + 1;
        uVar29 = (int)uVar32 - 1;
        uVar32 = (ulonglong)uVar29;
      } while (uVar29 != 0);
    }
    cVar12 = (char)local_b0;
    uVar29 = uVar24 + iVar13 + 3;
    if ((int)uVar29 < 0x47) {
      pauVar18 = (undefined1 (*) [16])0x0;
      pauVar44 = (undefined1 (*) [16])&local_1c8;
    }
    else {
      pauVar18 = (undefined1 (*) [16])FUN_140005750(local_b8,(ulonglong)uVar29);
      cVar12 = (char)local_b0;
      pauVar44 = pauVar18;
      if (pauVar18 == (undefined1 (*) [16])0x0) {
        return;
      }
    }
    piVar40 = local_c0;
    bVar27 = (byte)local_c8 & pcVar23 != (char *)0x0;
    uVar32 = CONCAT71((int7)(local_c8 >> 8),bVar27);
    bVar46 = bVar27 != 0;
    if (bVar46) {
      (*pauVar44)[0] = 0x27;
    }
    uVar38 = (ulonglong)bVar46;
    uVar29 = (uint)bVar46;
    if ((int)uVar24 < 1) {
LAB_14000405d:
      cVar28 = (char)uVar32;
      uVar38 = (ulonglong)uVar29;
    }
    else if (uVar24 == 1) {
      uVar22 = 0;
LAB_140004037:
      cVar28 = (char)uVar32;
      cVar33 = pcVar43[uVar22];
      *(char *)((longlong)*pauVar44 + (longlong)(int)uVar29) = cVar33;
      uVar38 = (longlong)(int)uVar29 + 1;
      if (cVar33 == (byte)local_d0) {
        uVar29 = uVar29 + 2;
        *(byte *)((longlong)*pauVar44 + uVar38) = (byte)local_d0;
        goto LAB_14000405d;
      }
    }
    else {
      local_c8 = uVar32;
      uVar22 = 0;
      cVar12 = (byte)local_d0;
      do {
        cVar28 = pcVar43[uVar22];
        iVar13 = (int)uVar38;
        *(char *)((longlong)*pauVar44 + (longlong)iVar13) = cVar28;
        uVar32 = (longlong)iVar13 + 1;
        if (cVar28 == cVar12) {
          *(char *)((longlong)*pauVar44 + uVar32) = cVar12;
          uVar32 = (ulonglong)(iVar13 + 2);
        }
        cVar28 = pcVar43[uVar22 + 1];
        iVar13 = (int)uVar32;
        *(char *)((longlong)*pauVar44 + (longlong)iVar13) = cVar28;
        uVar38 = (longlong)iVar13 + 1;
        if (cVar28 == cVar12) {
          *(char *)((longlong)*pauVar44 + uVar38) = cVar12;
          uVar38 = (ulonglong)(iVar13 + 2);
        }
        uVar29 = (uint)uVar38;
        uVar22 = uVar22 + 2;
      } while ((uVar24 & 0x7ffffffe) != uVar22);
      uVar38 = uVar38 & 0xffffffff;
      cVar12 = (char)local_b0;
      cVar28 = (char)local_c8;
      uVar32 = local_c8;
      param_1 = local_b8;
      if ((uVar24 & 1) != 0) goto LAB_140004037;
    }
    if (cVar28 != '\0') {
      iVar13 = (int)uVar38;
      uVar38 = (ulonglong)(iVar13 + 1);
      *(undefined1 *)((longlong)*pauVar44 + (longlong)iVar13) = 0x27;
    }
    *(undefined1 *)((longlong)*pauVar44 + (longlong)(int)uVar38) = 0;
LAB_140004e24:
    uVar24 = (uint)uVar42;
    if ((byte)local_f8 != '\0') {
      if (0 < (int)uVar24) {
        uVar29 = (uint)uVar38;
        if (0 < (int)uVar29) {
          uVar32 = uVar38 & 0xffffffff;
          if (uVar29 < 8) {
            uVar22 = uVar32;
          }
          else {
            uVar22 = (ulonglong)(uVar29 & 7);
            iVar13 = 0;
            iVar15 = 0;
            iVar51 = 0;
            iVar52 = 0;
            iVar53 = 0;
            iVar54 = 0;
            iVar55 = 0;
            lVar36 = 0;
            do {
              uVar35 = *(undefined4 *)((longlong)pauVar44[-1] + lVar36 + uVar32 + 0xc);
              uVar60 = (undefined1)((uint)uVar35 >> 0x18);
              uVar59 = (undefined1)((uint)uVar35 >> 0x10);
              uVar58 = (undefined1)((uint)uVar35 >> 8);
              uVar10 = CONCAT22(CONCAT11(uVar58,uVar58),CONCAT11((char)uVar35,(char)uVar35));
              uVar2 = *(undefined4 *)((longlong)pauVar44[-1] + lVar36 + uVar32 + 8);
              uVar63 = (undefined1)((uint)uVar2 >> 0x18);
              uVar62 = (undefined1)((uint)uVar2 >> 0x10);
              uVar58 = (undefined1)((uint)uVar2 >> 8);
              uVar9 = CONCAT62(CONCAT51(CONCAT41((int)(CONCAT35(CONCAT21(CONCAT11(uVar63,uVar63),
                                                                         uVar62),
                                                                CONCAT14(uVar62,uVar2)) >> 0x20),
                                                 uVar58),uVar58),CONCAT11((char)uVar2,(char)uVar2));
              auVar56._4_4_ =
                   (undefined4)
                   (CONCAT35(CONCAT21(CONCAT11(uVar60,uVar60),uVar59),CONCAT14(uVar59,uVar35)) >>
                   0x20);
              auVar56._0_4_ = uVar10;
              auVar56._8_4_ = uVar10;
              auVar56._12_4_ = 0;
              auVar56 = pshuflw(auVar56,auVar56,0xe7);
              auVar56 = pshufhw(auVar56,auVar56,0xc5);
              auVar64[0] = -(auVar56[0] < -0x40);
              auVar64[1] = -(auVar56[1] < '\0');
              auVar64[2] = -(auVar56[2] < '\0');
              auVar64[3] = -(auVar56[3] < '\0');
              auVar64[4] = -(auVar56[4] < -0x40);
              auVar64[5] = -(auVar56[5] < '\0');
              auVar64[6] = -(auVar56[6] < '\0');
              auVar64[7] = -(auVar56[7] < '\0');
              auVar64[8] = -(auVar56[8] < -0x40);
              auVar64[9] = -(auVar56[9] < '\0');
              auVar64[10] = -(auVar56[10] < '\0');
              auVar64[0xb] = -(auVar56[0xb] < '\0');
              auVar64[0xc] = -(auVar56[0xc] < -0x40);
              auVar64[0xd] = -(auVar56[0xd] < '\0');
              auVar64[0xe] = -(auVar56[0xe] < '\0');
              auVar64[0xf] = -(auVar56[0xf] < '\0');
              auVar64 = auVar64 & auVar11;
              uVar24 = uVar24 + auVar64._0_4_;
              iVar13 = iVar13 + auVar64._4_4_;
              iVar15 = iVar15 + auVar64._8_4_;
              iVar51 = iVar51 + auVar64._12_4_;
              auVar57._8_4_ = (int)uVar9;
              auVar57._0_8_ = uVar9;
              auVar57._12_4_ = 0;
              auVar56 = pshuflw(auVar57,auVar57,0xe7);
              auVar56 = pshufhw(auVar56,auVar56,0xc5);
              auVar61[0] = -(auVar56[0] < -0x40);
              auVar61[1] = -(auVar56[1] < '\0');
              auVar61[2] = -(auVar56[2] < '\0');
              auVar61[3] = -(auVar56[3] < '\0');
              auVar61[4] = -(auVar56[4] < -0x40);
              auVar61[5] = -(auVar56[5] < '\0');
              auVar61[6] = -(auVar56[6] < '\0');
              auVar61[7] = -(auVar56[7] < '\0');
              auVar61[8] = -(auVar56[8] < -0x40);
              auVar61[9] = -(auVar56[9] < '\0');
              auVar61[10] = -(auVar56[10] < '\0');
              auVar61[0xb] = -(auVar56[0xb] < '\0');
              auVar61[0xc] = -(auVar56[0xc] < -0x40);
              auVar61[0xd] = -(auVar56[0xd] < '\0');
              auVar61[0xe] = -(auVar56[0xe] < '\0');
              auVar61[0xf] = -(auVar56[0xf] < '\0');
              auVar61 = auVar61 & auVar11;
              iVar52 = iVar52 + auVar61._0_4_;
              iVar53 = iVar53 + auVar61._4_4_;
              iVar54 = iVar54 + auVar61._8_4_;
              iVar55 = iVar55 + auVar61._12_4_;
              lVar36 = lVar36 + -8;
            } while (-lVar36 != (ulonglong)(uVar29 & 0x7ffffff8));
            uVar24 = iVar55 + iVar51 + iVar53 + iVar13 + iVar54 + iVar15 + iVar52 + uVar24;
            uVar42 = (ulonglong)uVar24;
            cVar12 = (char)local_b0;
            param_1 = local_b8;
            if ((uVar29 & 0x7ffffff8) == uVar29) goto LAB_140004f38;
          }
          uVar22 = uVar22 + 1;
          do {
            uVar24 = (int)uVar42 + (uint)(*(char *)((longlong)pauVar44[-1] + uVar22 + 0xe) < -0x40);
            uVar42 = (ulonglong)uVar24;
            uVar22 = uVar22 - 1;
          } while (1 < uVar22);
        }
      }
    }
LAB_140004f38:
    iVar13 = (int)uVar38;
    uVar42 = (ulonglong)(uVar24 - iVar13);
    if (uVar24 - iVar13 == 0 || (int)uVar24 < iVar13) break;
    goto LAB_140004b19;
  case 0xb:
    if ((*(byte *)((longlong)param_1 + 0x1d) & 1) == 0) {
      return;
    }
    plVar6 = (longlong *)*local_d8;
    local_d8 = local_d8 + 1;
    if (plVar6 != (longlong *)0x0) {
      uVar24 = *(uint *)(plVar6 + 1);
      uVar42 = (ulonglong)(int)uVar24;
      if (uVar42 != 0) {
        puVar30 = (undefined8 *)*plVar6;
        uVar29 = *(uint *)(param_1 + 3);
        uVar14 = uVar29 + uVar24;
        if (*(uint *)(param_1 + 2) <= uVar14) goto LAB_140005437;
        *(uint *)(param_1 + 3) = uVar14;
        puVar26 = (undefined8 *)((ulonglong)uVar29 + param_1[1]);
LAB_140005413:
        FUN_1400d2d90(puVar26,puVar30,uVar42);
        goto LAB_140005443;
      }
    }
LAB_1400054b8:
    pauVar18 = (undefined1 (*) [16])0x0;
    iVar13 = 0;
    break;
  case 0xc:
    if ((*(byte *)((longlong)param_1 + 0x1d) & 1) == 0) {
      return;
    }
    dVar16 = *local_d8;
    local_d8 = local_d8 + 1;
    puVar30 = *(undefined8 **)((longlong)dVar16 + 0x18);
    if ((byte)local_f8 == '\0' && puVar30 != (undefined8 *)0x0) {
LAB_1400041f7:
      uVar14 = FUN_1400d1d60((longlong)puVar30);
      uVar24 = uVar14 & 0x3fffffff;
      uVar29 = *(uint *)(local_b8 + 3);
      uVar34 = uVar29 + uVar24;
      if (uVar34 < *(uint *)(local_b8 + 2)) {
        if ((uVar14 & 0x3fffffff) != 0) goto LAB_140005400;
        goto LAB_140005443;
      }
      param_1 = local_b8;
    }
    else {
      if (*(longlong *)((longlong)dVar16 + 0x10) == 0) {
        if (puVar30 == (undefined8 *)0x0) {
          if (*(longlong *)((longlong)dVar16 + 0x28) != 0) {
            FUN_1400058e0();
            param_1 = local_b8;
            piVar40 = local_c0;
          }
          goto LAB_1400054b8;
        }
        goto LAB_1400041f7;
      }
      puVar30 = *(undefined8 **)((longlong)dVar16 + 8);
      if (puVar30 != (undefined8 *)0x0) {
        uVar29 = FUN_1400d1d60((longlong)puVar30);
        uVar34 = uVar29 & 0x3fffffff;
        uVar24 = *(uint *)(local_b8 + 3);
        uVar14 = uVar24 + uVar34;
        if (uVar14 < *(uint *)(local_b8 + 2)) {
          if (uVar34 != 0) {
            *(uint *)(local_b8 + 3) = uVar14;
            FUN_1400d2d90((undefined8 *)((ulonglong)uVar24 + local_b8[1]),puVar30,
                          (ulonglong)(uVar29 & 0x3fffffff));
          }
        }
        else {
          FUN_140005af0(local_b8,puVar30,uVar34);
        }
        uVar24 = *(uint *)(local_b8 + 3);
        uVar29 = uVar24 + 1;
        if (uVar29 < *(uint *)(local_b8 + 2)) {
          *(uint *)(local_b8 + 3) = uVar29;
          *(undefined1 *)(local_b8[1] + (ulonglong)uVar24) = 0x2e;
        }
        else {
          FUN_140005af0(local_b8,(undefined8 *)&DAT_1400fd2a1,1);
        }
        param_1 = local_b8;
        piVar40 = local_c0;
      }
      puVar30 = *(undefined8 **)((longlong)dVar16 + 0x10);
      if (puVar30 != (undefined8 *)0x0) {
        uVar14 = FUN_1400d1d60((longlong)puVar30);
        uVar24 = uVar14 & 0x3fffffff;
        uVar29 = *(uint *)(local_b8 + 3);
        uVar34 = uVar29 + uVar24;
        param_1 = local_b8;
        if (*(uint *)(local_b8 + 2) <= uVar34) goto LAB_140005437;
        if ((uVar14 & 0x3fffffff) == 0) goto LAB_140005443;
LAB_140005400:
        *(uint *)(local_b8 + 3) = uVar34;
        puVar26 = (undefined8 *)((ulonglong)uVar29 + local_b8[1]);
        uVar42 = (ulonglong)(uVar14 & 0x3fffffff);
        goto LAB_140005413;
      }
      uVar24 = 0;
      if (*(uint *)(param_1 + 3) < *(uint *)(param_1 + 2)) goto LAB_1400054b8;
    }
LAB_140005437:
    FUN_140005af0(param_1,puVar30,uVar24);
LAB_140005443:
    pauVar18 = (undefined1 (*) [16])0x0;
    iVar13 = 0;
    param_1 = local_b8;
    piVar40 = local_c0;
    break;
  case 0xd:
    cVar28 = '\x02';
    goto switchD_140003994_caseD_0;
  case 0x10:
    uVar35 = (int)local_100;
    goto LAB_140003c2d;
  default:
                    /* WARNING: Read-only address (ram,0x0001400fa0a0) is written */
                    /* WARNING: Read-only address (ram,0x0001400fa0d0) is written */
                    /* WARNING: Read-only address (ram,0x0001400fa0e0) is written */
                    /* WARNING: Read-only address (ram,0x0001400fa0f0) is written */
    return;
  }
LAB_140004f44:
  uVar24 = *(uint *)(param_1 + 3);
  uVar29 = uVar24 + iVar13;
  if (uVar29 < *(uint *)(param_1 + 2)) {
joined_r0x000140004f53:
    if (iVar13 == 0) goto LAB_140004f86;
    *(uint *)(param_1 + 3) = uVar29;
    FUN_1400d2d90((undefined8 *)((ulonglong)uVar24 + param_1[1]),(undefined8 *)pauVar44,
                  (longlong)iVar13);
  }
  else {
    FUN_140005af0(param_1,(undefined8 *)pauVar44,iVar13);
  }
  param_1 = local_b8;
  piVar40 = local_c0;
LAB_140004f86:
  if (pauVar18 != (undefined1 (*) [16])0x0) {
    lVar36 = *param_1;
    if (lVar36 != 0) {
      if (*(longlong *)(lVar36 + 0x300) != 0) {
        FUN_14001cf80(lVar36,(ulonglong)pauVar18);
        param_2 = (undefined1 (*) [16])(*pauVar41 + 1);
        param_1 = local_b8;
        piVar40 = local_c0;
        goto LAB_140003020;
      }
      if (pauVar18 < *(undefined1 (**) [16])(lVar36 + 0x1f0)) {
        if (*(undefined1 (**) [16])(lVar36 + 0x1e0) <= pauVar18) {
          *(undefined8 *)*pauVar18 = *(undefined8 *)(lVar36 + 0x1d8);
          *(undefined1 (**) [16])(lVar36 + 0x1d8) = pauVar18;
          param_2 = (undefined1 (*) [16])(*pauVar41 + 1);
          goto LAB_140003020;
        }
        if (*(undefined1 (**) [16])(lVar36 + 0x1e8) <= pauVar18) {
          *(undefined8 *)*pauVar18 = *(undefined8 *)(lVar36 + 0x1c8);
          *(undefined1 (**) [16])(lVar36 + 0x1c8) = pauVar18;
          param_2 = (undefined1 (*) [16])(*pauVar41 + 1);
          goto LAB_140003020;
        }
      }
    }
    if (DAT_14011ca28 != 0) {
      iVar13 = (*DAT_14011ca60)(pauVar18);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar13;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(pauVar18);
    param_1 = local_b8;
    piVar40 = local_c0;
  }
  param_2 = (undefined1 (*) [16])(*pauVar41 + 1);
  goto LAB_140003020;
switchD_140003994_caseD_0:
  uVar35 = 0;
LAB_140003c2d:
  sVar7 = (sbyte)local_e8;
  local_100 = CONCAT44(local_100._4_4_,uVar35);
  if ((0x3e0ffaU >> (int)local_e8 & 1) == 0) {
    if ((local_a9 & 2) == 0) {
      if ((cVar28 == '\0') || (cVar28 != '\x02')) {
        dVar16 = (double)(longlong)*(int *)local_d8;
      }
      else {
        dVar16 = *local_d8;
      }
      local_d8 = local_d8 + 1;
    }
    else {
      iVar13 = piVar40[1];
      if (*piVar40 <= iVar13) {
LAB_14000426a:
        dVar19 = 0.0;
        goto LAB_140005068;
      }
      piVar40[1] = iVar13 + 1;
      pdVar3 = *(double **)(*(longlong *)(piVar40 + 2) + (longlong)iVar13 * 8);
      dVar16 = pdVar3[1];
      if (((ulonglong)dVar16 & 0x24) == 0) {
        if (((ulonglong)dVar16 & 8) == 0) {
          if ((((ulonglong)dVar16 & 0x12) == 0) || (pdVar3[2] == 0.0)) goto LAB_14000426a;
          dVar16 = (double)FUN_140034180((longlong)pdVar3);
        }
        else {
          dVar16 = (double)FUN_140034140(*pdVar3);
        }
        param_1 = local_b8;
      }
      else {
        dVar16 = *pdVar3;
      }
    }
    local_dc = local_dc & 0xff;
    if ((longlong)dVar16 < 0) {
      local_dc = 0x2d;
    }
    dVar19 = (double)-(longlong)dVar16;
    if (-(longlong)dVar16 < 0) {
      dVar19 = dVar16;
    }
LAB_140005068:
    uVar42 = CONCAT71((int7)((ulonglong)pauVar44 >> 8),(char)local_118 != '\0' && dVar19 != 0.0);
  }
  else {
    if ((local_a9 & 2) == 0) {
      if ((cVar28 == '\0') || (cVar28 != '\x02')) {
        dVar19 = (double)(ulonglong)*(uint *)local_d8;
      }
      else {
        dVar19 = *local_d8;
      }
      local_dc = 0;
      local_d8 = local_d8 + 1;
      goto LAB_140005068;
    }
    iVar13 = piVar40[1];
    if (iVar13 < *piVar40) {
      piVar40[1] = iVar13 + 1;
      pdVar3 = *(double **)(*(longlong *)(piVar40 + 2) + (longlong)iVar13 * 8);
      dVar16 = pdVar3[1];
      if (((ulonglong)dVar16 & 0x24) == 0) {
        if (((ulonglong)dVar16 & 8) == 0) {
          if ((((ulonglong)dVar16 & 0x12) == 0) || (pdVar3[2] == 0.0)) goto LAB_1400040bf;
          dVar19 = (double)FUN_140034180((longlong)pdVar3);
        }
        else {
          dVar19 = (double)FUN_140034140(*pdVar3);
        }
        param_1 = local_b8;
      }
      else {
        dVar19 = *pdVar3;
      }
      local_dc = 0;
      goto LAB_140005068;
    }
LAB_1400040bf:
    dVar19 = 0.0;
    local_dc = 0;
    uVar42 = 0;
  }
  if ((char)local_120 != '\0') {
    uVar14 = (uVar24 - 1) + (uint)((char)local_dc == '\0');
    if ((int)uVar14 < (int)uVar29) {
      uVar14 = uVar29;
    }
    uVar32 = (ulonglong)uVar14;
  }
  iVar13 = (int)uVar32;
  local_f8 = 1L << sVar7;
  if (iVar13 < 0x25) {
    uVar38 = 0x46;
    pauVar44 = (undefined1 (*) [16])&local_1c8;
    local_d0 = (undefined1 (*) [16])0x0;
  }
  else {
    uVar38 = (ulonglong)(iVar13 + 10);
    if ((char)local_100 != '\0') {
      uVar38 = uVar38 + uVar32 / 3;
    }
    pauVar44 = (undefined1 (*) [16])FUN_140005750(param_1,uVar38);
    local_d0 = pauVar44;
    if (pauVar44 == (undefined1 (*) [16])0x0) {
      return;
    }
  }
  local_118 = uVar42;
  lVar37 = (longlong)(int)uVar38;
  lVar25 = (longlong)pauVar44[-1] + lVar37 + 0xf;
  lVar36 = lVar25;
  if ((char)local_f0 != '\0') {
    uVar32 = ((ulonglong)dVar19 / 10) * -0x3333333333333333 + 0x3333333333333333;
    uVar42 = (ulonglong)dVar19 % 10;
    if ((uVar32 >> 1 | (ulonglong)((uVar32 & 1) != 0) << 0x3f) < 0x199999999999999a) {
      uVar42 = 0;
    }
    if (3 < (ulonglong)dVar19 % 10) {
      uVar42 = 0;
    }
    *(undefined2 *)((longlong)pauVar44[-1] + lVar37 + 0xd) =
         *(undefined2 *)("thstndrd" + uVar42 * 2);
    lVar36 = (longlong)pauVar44[-1] + lVar37 + 0xd;
  }
  bVar27 = local_138[4];
  dVar16 = (double)(ulonglong)(byte)local_138[1];
  uVar14 = (int)pauVar44 + (int)uVar38;
  uVar29 = iVar13 + (uint)lVar36;
  local_c8 = (ulonglong)uVar29;
  local_120 = (ulonglong)uVar14;
  uVar29 = uVar29 - uVar14;
  lVar37 = 0;
  do {
    dVar8 = dVar19;
    if ((ulonglong)dVar19 >> 0x20 == 0) {
      dVar8 = (double)((ulonglong)dVar19 & 0xffffffff);
    }
    *(char *)(lVar36 + lVar37 + -1) =
         "0123456789ABCDEF0123456789abcdef"
         [(ulonglong)dVar8 % (ulonglong)dVar16 + (ulonglong)bVar27];
    lVar37 = lVar37 + -1;
    uVar29 = uVar29 - 1;
    bVar46 = (ulonglong)dVar16 <= (ulonglong)dVar19;
    dVar19 = (double)((ulonglong)dVar8 / (ulonglong)dVar16);
  } while (bVar46);
  iVar15 = (~(uint)lVar36 + (int)local_120) - (int)lVar37;
  if (iVar15 < iVar13) {
    pauVar44 = (undefined1 (*) [16])(lVar36 + (lVar37 - (ulonglong)uVar29) + -1);
    FUN_1400d1de0(pauVar44,0x30,
                  (ulonglong)(uint)((int)lVar37 + ((int)local_c8 - (int)local_120)) + 1);
    iVar15 = iVar13;
  }
  else {
    pauVar44 = (undefined1 (*) [16])(lVar36 + lVar37);
  }
  param_1 = local_b8;
  piVar40 = local_c0;
  pauVar18 = local_d0;
  cVar12 = (char)local_100;
  if (cVar12 != '\0') {
    uVar42 = (ulonglong)(uint)((int)(iVar15 - 1U) / 3);
    pauVar44 = (undefined1 (*) [16])((longlong)pauVar44 - uVar42);
    if (3 < iVar15) {
      iVar13 = (iVar15 - 1U) % 3 + 1;
      iVar15 = 0;
      do {
        (*pauVar44)[iVar15] = (*pauVar44)[iVar15 + (int)uVar42];
        iVar13 = iVar13 + -1;
        if (iVar13 == 0) {
          (*pauVar44)[(longlong)iVar15 + 1] = cVar12;
          iVar15 = iVar15 + 1;
          uVar42 = (ulonglong)((int)uVar42 - 1);
          iVar13 = 3;
        }
        iVar15 = iVar15 + 1;
      } while (0 < (int)uVar42);
    }
  }
  cVar12 = (char)local_b0;
  if ((char)local_dc != '\0') {
    pauVar44[-1][0xf] = (char)local_dc;
    pauVar44 = (undefined1 (*) [16])(pauVar44[-1] + 0xf);
  }
  if ((char)local_118 == '\x01' && (local_f8 & 0x77f2ff) == 0) {
    cVar28 = (&DAT_1400fd231)[(byte)local_138[5]];
    pcVar23 = &DAT_1400fd232 + (byte)local_138[5];
    do {
      pauVar44[-1][0xf] = cVar28;
      pauVar44 = (undefined1 (*) [16])(pauVar44[-1] + 0xf);
      cVar28 = *pcVar23;
      pcVar23 = pcVar23 + 1;
    } while (cVar28 != '\0');
  }
  iVar13 = (int)lVar25 - (int)pauVar44;
  uVar42 = (ulonglong)(uVar24 - iVar13);
  if (uVar24 - iVar13 == 0 || (int)uVar24 < iVar13) goto LAB_140004f44;
LAB_140004b19:
  uVar24 = *(uint *)(param_1 + 3);
  iVar15 = (int)uVar42;
  if (cVar12 != '\0') {
    if (uVar24 + iVar13 < *(uint *)(param_1 + 2)) {
      if (iVar13 != 0) {
        *(uint *)(param_1 + 3) = uVar24 + iVar13;
        FUN_1400d2d90((undefined8 *)((ulonglong)uVar24 + param_1[1]),(undefined8 *)pauVar44,
                      (longlong)iVar13);
        goto LAB_140004bd0;
      }
    }
    else {
      FUN_140005af0(param_1,(undefined8 *)pauVar44,iVar13);
LAB_140004bd0:
      param_1 = local_b8;
    }
    if ((ulonglong)*(uint *)(param_1 + 2) <= uVar42 + *(uint *)(param_1 + 3)) {
      iVar15 = FUN_140005910(param_1,iVar15);
      param_1 = local_b8;
      piVar40 = local_c0;
      if (iVar15 < 1) goto LAB_140004f86;
    }
    uVar24 = iVar15 + 1;
    do {
      uVar29 = *(uint *)(param_1 + 3);
      *(uint *)(param_1 + 3) = uVar29 + 1;
      *(undefined1 *)(param_1[1] + (ulonglong)uVar29) = 0x20;
      uVar24 = uVar24 - 1;
      piVar40 = local_c0;
    } while (1 < uVar24);
    goto LAB_140004f86;
  }
  if (uVar24 + uVar42 < (ulonglong)*(uint *)(param_1 + 2)) {
LAB_140004b77:
    uVar24 = iVar15 + 1;
    do {
      uVar29 = *(uint *)(param_1 + 3);
      *(uint *)(param_1 + 3) = uVar29 + 1;
      *(undefined1 *)(param_1[1] + (ulonglong)uVar29) = 0x20;
      uVar24 = uVar24 - 1;
    } while (1 < uVar24);
  }
  else {
    iVar15 = FUN_140005910(param_1,iVar15);
    param_1 = local_b8;
    if (0 < iVar15) goto LAB_140004b77;
  }
  uVar24 = *(uint *)(param_1 + 3);
  uVar29 = uVar24 + iVar13;
  piVar40 = local_c0;
  if (*(uint *)(param_1 + 2) <= uVar29) {
    FUN_140005af0(param_1,(undefined8 *)pauVar44,iVar13);
    param_1 = local_b8;
    piVar40 = local_c0;
    goto LAB_140004f86;
  }
  goto joined_r0x000140004f53;
}

