
char FUN_140082ec0(longlong *param_1,char *param_2,undefined8 param_3,longlong *param_4)

{
  ushort uVar1;
  double *pdVar2;
  bool bVar3;
  bool bVar4;
  char cVar5;
  uint uVar6;
  int iVar7;
  undefined7 extraout_var;
  byte *pbVar8;
  undefined1 (*pauVar9) [16];
  undefined8 *puVar10;
  undefined8 uVar11;
  longlong *plVar12;
  longlong *plVar13;
  ulonglong uVar14;
  byte bVar15;
  short sVar16;
  ushort uVar17;
  undefined4 uVar18;
  int iVar19;
  uint uVar20;
  longlong *plVar21;
  longlong lVar22;
  byte *pbVar23;
  longlong *plVar24;
  undefined8 *puVar25;
  undefined4 unaff_EDI;
  int *piVar26;
  uint uVar27;
  char *pcVar28;
  byte *pbVar29;
  char *pcVar30;
  ulonglong uVar31;
  byte *pbVar32;
  longlong lVar33;
  ushort *puVar34;
  longlong lVar35;
  int *piVar36;
  longlong lVar37;
  bool bVar38;
  bool bVar39;
  bool bVar40;
  short sVar41;
  short sVar42;
  short sVar43;
  short sVar44;
  short sVar45;
  short sVar46;
  short sVar47;
  short sVar48;
  short sVar49;
  short sVar50;
  short sVar51;
  short sVar52;
  short sVar53;
  short sVar54;
  short sVar55;
  short sVar56;
  longlong local_168;
  undefined8 local_160;
  undefined1 local_158 [16];
  undefined1 local_148 [16];
  undefined1 local_138 [16];
  undefined8 local_128;
  longlong *local_120;
  int local_10c;
  longlong local_108;
  longlong *local_100;
  longlong *local_f8;
  longlong *local_f0;
  uint local_e4;
  longlong local_e0;
  uint *local_d8;
  int local_d0;
  uint local_cc;
  undefined8 local_c8;
  undefined8 local_c0;
  byte *local_b8;
  undefined8 *local_b0;
  longlong *local_a8;
  byte *local_a0;
  undefined8 *local_98;
  char local_89;
  longlong *local_88;
  char *local_80;
  
  puVar10 = (undefined8 *)param_1[5];
  plVar24 = (longlong *)*puVar10;
  local_a8 = plVar24;
  local_98 = puVar10;
  switch(*param_2) {
  case '\x14':
  case '1':
  case -0x77:
    if ((param_2[5] & 8U) != 0) {
      iVar7 = *(int *)(puVar10 + 4);
      if ((*(uint *)(puVar10 + 5) & 0x2e) == 0) {
        FUN_14007c190(param_1,*(longlong *)(param_2 + 0x20));
      }
      else {
        FUN_1400117e0(plVar24);
        *param_2 = 'x';
      }
      if (iVar7 != *(int *)(puVar10 + 4)) {
        param_2[4] = param_2[4] | 0x20;
        *(byte *)(puVar10 + 5) = *(byte *)(puVar10 + 5) | 0x40;
      }
    }
    break;
  case '-':
  case -0x56:
    for (pcVar28 = *(char **)(param_2 + 0x18); pcVar28 != (char *)0x0;
        pcVar28 = *(char **)(*(longlong *)(pcVar28 + 0x20) + 8)) {
      while( true ) {
        if ((*(uint *)(pcVar28 + 4) & 0x41000) == 0) {
          if ((*pcVar28 == -0x57) || (*pcVar28 == ';')) {
            cVar5 = FUN_140082ec0(param_1,pcVar28,param_3,param_4);
            if ((int)CONCAT71(extraout_var,cVar5) == 2) {
              return '\x02';
            }
            if (*pcVar28 == -0x57) {
              param_2[2] = *param_2;
              *param_2 = -0x52;
              return '\0';
            }
          }
          goto switchD_140082f1d_caseD_30;
        }
        if ((*(uint *)(pcVar28 + 4) & 0x40000) != 0) break;
        pcVar28 = *(char **)(pcVar28 + 0x10);
        if (pcVar28 == (char *)0x0) goto switchD_140082f1d_caseD_30;
      }
    }
  case '0':
  case '4':
  case '5':
  case '6':
  case '7':
  case '8':
  case '9':
switchD_140082f1d_caseD_30:
    if (*(char *)(*plVar24 + 99) != '\0') break;
    pcVar28 = *(char **)(param_2 + 0x10);
    cVar5 = *pcVar28;
    if (cVar5 == -0x51) {
      cVar5 = pcVar28[2];
    }
    if (cVar5 == -0x50) {
LAB_140082f5a:
      iVar7 = **(int **)(pcVar28 + 0x20);
    }
    else {
      iVar7 = 1;
      if (cVar5 == -0x77) {
        pcVar28 = *(char **)(pcVar28 + 0x20);
        goto LAB_140082f5a;
      }
    }
    if (*param_2 == '0') {
      pcVar28 = *(char **)(*(longlong *)(param_2 + 0x20) + 8);
      cVar5 = *pcVar28;
      if (cVar5 == -0x51) {
        cVar5 = pcVar28[2];
      }
      if (cVar5 == -0x50) {
LAB_140082f9a:
        iVar19 = **(int **)(pcVar28 + 0x20);
      }
      else {
        iVar19 = 1;
        if (cVar5 == -0x77) {
          pcVar28 = *(char **)(pcVar28 + 0x20);
          goto LAB_140082f9a;
        }
      }
      if (iVar19 == iVar7) {
        pcVar28 = *(char **)(*(longlong *)(param_2 + 0x20) + 0x28);
        cVar5 = *pcVar28;
        if (cVar5 == -0x51) {
          cVar5 = pcVar28[2];
        }
        if (cVar5 == -0x77) goto LAB_140083123;
        iVar19 = 1;
        if (cVar5 == -0x50) goto LAB_140083127;
      }
    }
    else {
      pcVar28 = *(char **)(param_2 + 0x18);
      cVar5 = *pcVar28;
      if (cVar5 == -0x51) {
        cVar5 = pcVar28[2];
      }
      if (cVar5 != -0x50) {
        iVar19 = 1;
        if (cVar5 != -0x77) goto LAB_14008312d;
LAB_140083123:
        pcVar28 = *(char **)(pcVar28 + 0x20);
      }
LAB_140083127:
      iVar19 = **(int **)(pcVar28 + 0x20);
    }
LAB_14008312d:
    if (iVar7 != iVar19) {
      FUN_1400117e0(plVar24);
    }
    break;
  case '2':
  case '3':
    lVar37 = puVar10[3];
    if (lVar37 != 0) {
      unaff_EDI = *(undefined4 *)(lVar37 + 0x20);
      lVar37 = *(longlong *)(lVar37 + 0x18);
      if (lVar37 != 0) {
        lVar33 = *(longlong *)(lVar37 + 0x18);
        local_88 = (longlong *)CONCAT44(local_88._4_4_,*(undefined4 *)(lVar37 + 0x20));
        if (lVar33 != 0) {
          lVar37 = *(longlong *)(lVar33 + 0x18);
          local_a0 = (byte *)CONCAT44(local_a0._4_4_,*(undefined4 *)(lVar33 + 0x20));
          if (lVar37 != 0) {
            lVar33 = *(longlong *)(lVar37 + 0x18);
            local_b8 = (byte *)CONCAT44(local_b8._4_4_,*(undefined4 *)(lVar37 + 0x20));
            if (lVar33 != 0) {
              lVar37 = *(longlong *)(lVar33 + 0x18);
              local_c0 = (int *)CONCAT44(local_c0._4_4_,*(undefined4 *)(lVar33 + 0x20));
              if (lVar37 != 0) {
                local_80 = (char *)CONCAT44(local_80._4_4_,*(undefined4 *)(lVar37 + 0x20));
                if (*(longlong *)(lVar37 + 0x18) != 0) {
                  local_c8 = (byte *)CONCAT44(local_c8._4_4_,
                                              *(undefined4 *)(*(longlong *)(lVar37 + 0x18) + 0x20));
                }
              }
            }
          }
        }
      }
    }
    uVar18 = *(undefined4 *)(puVar10 + 4);
    if (*(longlong *)(param_2 + 0x10) == 0) {
      pbVar32 = (byte *)0x0;
    }
    else {
      FUN_14007c080((longlong)param_1,*(longlong *)(param_2 + 0x10));
      pbVar32 = *(byte **)(param_2 + 0x10);
    }
    for (pbVar8 = pbVar32; bVar15 = *pbVar8, bVar15 - 0xac < 2; pbVar8 = *(byte **)(pbVar8 + 0x10))
    {
    }
    if (bVar15 == 0xaf) {
      bVar15 = pbVar8[2];
    }
    if ((2 < bVar15 - 0x98) && (bVar15 != 0x74)) {
      if (bVar15 != 0xa6) {
        return '\x01';
      }
      if ((pbVar8[6] & 0x10) != 0) {
        return '\x01';
      }
      if (*(longlong *)(pbVar8 + 0x40) == 0) {
        return '\x01';
      }
      if (((-1 < (longlong)*(short *)(pbVar8 + 0x30)) &&
          (lVar37 = *(longlong *)(*(longlong *)(pbVar8 + 0x40) + 8), lVar37 != 0)) &&
         ((*(byte *)(lVar37 + 8 + (longlong)*(short *)(pbVar8 + 0x30) * 0x18) & 0xf) == 0)) {
        return '\x01';
      }
    }
    if (1 < *(byte *)((longlong)plVar24 + 0x10c)) {
      return '\x01';
    }
    pcVar28 = "false";
    if (*param_2 == '3') {
      pcVar28 = "true";
    }
    *(char **)(param_2 + 8) = pcVar28;
    *(uint *)(param_2 + 4) =
         *(uint *)(param_2 + 4) | (uint)(*param_2 != '3') * 0x10000000 + 0x10000000;
    *param_2 = -0x57;
    *(undefined4 *)(puVar10 + 4) = uVar18;
    lVar37 = puVar10[3];
    if (lVar37 != 0) {
      *(undefined4 *)(lVar37 + 0x20) = unaff_EDI;
      lVar37 = *(longlong *)(lVar37 + 0x18);
      if (lVar37 != 0) {
        *(undefined4 *)(lVar37 + 0x20) = local_88._0_4_;
        lVar37 = *(longlong *)(lVar37 + 0x18);
        if (lVar37 != 0) {
          *(undefined4 *)(lVar37 + 0x20) = local_a0._0_4_;
          lVar37 = *(longlong *)(lVar37 + 0x18);
          if (lVar37 != 0) {
            *(uint *)(lVar37 + 0x20) = (uint)local_b8;
            lVar37 = *(longlong *)(lVar37 + 0x18);
            if (lVar37 != 0) {
              *(uint *)(lVar37 + 0x20) = (uint)local_c0;
              lVar37 = *(longlong *)(lVar37 + 0x18);
              if (lVar37 != 0) {
                *(undefined4 *)(lVar37 + 0x20) = local_80._0_4_;
                if (*(longlong *)(lVar37 + 0x18) != 0) {
                  *(int *)(*(longlong *)(lVar37 + 0x18) + 0x20) = (int)local_c8;
                }
              }
            }
          }
        }
      }
    }
    if (pbVar32 != (byte *)0x0) {
      FUN_14004fd70(*plVar24,(char *)pbVar32);
    }
    param_2[0x10] = '\0';
    param_2[0x11] = '\0';
    param_2[0x12] = '\0';
    param_2[0x13] = '\0';
    param_2[0x14] = '\0';
    param_2[0x15] = '\0';
    param_2[0x16] = '\0';
    param_2[0x17] = '\0';
    return '\x01';
  case ';':
    pbVar32 = *(byte **)(param_2 + 8);
    local_e0 = *plVar24;
    param_2[0x2c] = -1;
    param_2[0x2d] = -1;
    param_2[0x2e] = -1;
    param_2[0x2f] = -1;
    local_a0 = (byte *)0x0;
    goto LAB_1400836bd;
  case 'K':
    lVar37 = puVar10[1];
    *param_2 = -0x5a;
    *(undefined8 *)(param_2 + 0x40) = *(undefined8 *)(lVar37 + 0x28);
    *(undefined4 *)(param_2 + 0x2c) = *(undefined4 *)(lVar37 + 0x4c);
    *(short *)(param_2 + 0x30) = *(short *)(param_2 + 0x30) + -1;
    param_2[1] = 'D';
    break;
  case -0x74:
    lVar37 = *(longlong *)(param_2 + 0x10);
    if ((*(uint *)(puVar10 + 5) & 0x28) != 0) {
      FUN_1400117e0(plVar24);
    }
    pcVar28 = *(char **)(param_2 + 0x18);
    if (*pcVar28 == ';') {
      plVar13 = (longlong *)0x0;
    }
    else {
      plVar13 = *(longlong **)(lVar37 + 8);
      lVar37 = *(longlong *)(pcVar28 + 0x10);
      pcVar28 = *(char **)(pcVar28 + 0x18);
    }
    local_a0 = *(byte **)(lVar37 + 8);
    pbVar32 = *(byte **)(pcVar28 + 8);
    if ((1 < *(byte *)((longlong)plVar24 + 0x10c)) &&
       (plVar12 = (longlong *)plVar24[0x31], plVar12 != (longlong *)0x0)) {
      plVar21 = plVar12;
      do {
        if ((char *)*plVar21 == pcVar28) {
          *plVar21 = (longlong)param_2;
          break;
        }
        plVar21 = (longlong *)plVar21[3];
      } while (plVar21 != (longlong *)0x0);
      do {
        if (*plVar12 == lVar37) {
          *plVar12 = (longlong)(param_2 + 0x40);
          break;
        }
        plVar12 = (longlong *)plVar12[3];
      } while (plVar12 != (longlong *)0x0);
    }
    local_e0 = *plVar24;
    param_2[0x2c] = -1;
    param_2[0x2d] = -1;
    param_2[0x2e] = -1;
    param_2[0x2f] = -1;
    param_4 = plVar13;
    if (plVar13 != (longlong *)0x0) {
      lVar37 = 0;
      if ((*(byte *)(puVar10 + 5) & 6) == 0) {
        iVar7 = *(int *)(local_e0 + 0x28);
        local_88 = plVar13;
        if (0 < (longlong)iVar7) {
          lVar37 = 0;
LAB_1400836e8:
          lVar33 = 0;
          do {
            bVar15 = *(byte *)(*(longlong *)(*(longlong *)(local_e0 + 0x20) + lVar37 * 0x20) +
                              lVar33);
            if (bVar15 == *(byte *)((longlong)plVar13 + lVar33)) {
              if ((ulonglong)bVar15 == 0) {
                lVar33 = *(longlong *)(*(longlong *)(local_e0 + 0x20) + lVar37 * 0x20 + 0x18);
                goto LAB_1400839fe;
              }
            }
            else if ((&DAT_1400fd2b0)[bVar15] !=
                     (&DAT_1400fd2b0)[*(byte *)((longlong)plVar13 + lVar33)]) goto LAB_14008373c;
            lVar33 = lVar33 + 1;
          } while( true );
        }
        lVar33 = 0;
LAB_1400839fe:
        if ((int)lVar37 == iVar7) goto LAB_140083a02;
      }
      else {
        lVar33 = 0;
        local_88 = (longlong *)0x0;
      }
      goto LAB_140083a45;
    }
LAB_1400836bd:
    lVar33 = 0;
    local_88 = (longlong *)0x0;
LAB_140083a45:
    local_d8 = (uint *)(param_2 + 0x2c);
    local_89 = local_a0 == (byte *)0x0;
    local_f8 = (longlong *)(param_2 + 0x40);
    local_100 = plVar24 + 0x15;
    local_c0 = (int *)0x0;
    local_cc = 0xffffffff;
    local_e4 = 0;
    local_c8 = (byte *)((ulonglong)local_c8._4_4_ << 0x20);
    local_80 = param_2;
LAB_140083ad3:
    piVar26 = (int *)puVar10[1];
    plVar24 = local_88;
    pbVar8 = local_a0;
    local_b0 = puVar10;
    if (piVar26 == (int *)0x0) {
      iVar7 = 0;
LAB_140083ece:
      if (iVar7 != 0) goto LAB_140084221;
LAB_140083ede:
      if (plVar24 != (longlong *)0x0) goto LAB_140084221;
      plVar13 = (longlong *)*local_100;
      if (plVar13 != (longlong *)0x0) {
        cVar5 = *(char *)((longlong)local_a8 + 0xc4);
        if (*(char *)((longlong)local_a8 + 0xc5) == '\0') {
          if ((pbVar8 != (byte *)0x0) && (cVar5 != '\x7f')) {
            lVar37 = 0;
            do {
              bVar15 = (&DAT_140104b79)[lVar37];
              param_4 = (longlong *)(ulonglong)pbVar8[lVar37];
              if (bVar15 == pbVar8[lVar37]) {
                if ((ulonglong)bVar15 == 0) goto code_r0x000140083f9a;
              }
              else if ((&DAT_1400fd2b0)[bVar15] != (char)param_4[0x2801fa56]) break;
              lVar37 = lVar37 + 1;
            } while( true );
          }
          if ((pbVar8 != (byte *)0x0) && (cVar5 != '~')) {
            lVar37 = 0;
            do {
              bVar15 = (&DAT_140104b7d)[lVar37];
              if (bVar15 == pbVar8[lVar37]) {
                if ((ulonglong)bVar15 == 0) goto code_r0x000140083fd8;
              }
              else if ((&DAT_1400fd2b0)[bVar15] != (&DAT_1400fd2b0)[pbVar8[lVar37]]) break;
              lVar37 = lVar37 + 1;
            } while( true );
          }
          goto LAB_140083fdc;
        }
        if ((*(byte *)((longlong)local_b0 + 0x29) & 4) == 0) goto LAB_140083fdc;
        if (pbVar8 != (byte *)0x0) {
          lVar37 = 0;
          do {
            bVar15 = pbVar8[lVar37];
            if (bVar15 == *(byte *)(*plVar13 + lVar37)) {
              param_4 = (longlong *)0x0;
              pbVar8 = local_a0;
              if ((ulonglong)bVar15 == 0) break;
            }
            else {
              param_4 = (longlong *)(ulonglong)(byte)(&DAT_1400fd2b0)[bVar15];
              pbVar8 = local_a0;
              if ((&DAT_1400fd2b0)[bVar15] != (&DAT_1400fd2b0)[*(byte *)(*plVar13 + lVar37)])
              goto LAB_140083fdc;
            }
            lVar37 = lVar37 + 1;
            pbVar8 = local_a0;
          } while( true );
        }
        local_cc = (uint)(cVar5 != '\x7f');
        goto LAB_140083fed;
      }
LAB_140083fdc:
      plVar13 = (longlong *)0x0;
      goto joined_r0x000140083ff9;
    }
    local_10c = *piVar26;
    if (0 < local_10c) {
      pbVar29 = (byte *)(piVar26 + 2);
      iVar7 = 0;
      piVar26 = (int *)0x0;
      local_108 = lVar33;
LAB_140083b42:
      plVar13 = *(longlong **)((longlong)pbVar29 + 0x20);
      lVar37 = *(longlong *)((longlong)pbVar29 + 0x28);
      if ((lVar37 == 0) || ((*(byte *)(lVar37 + 5) & 8) == 0)) {
LAB_140083c20:
        piVar36 = piVar26;
        if (plVar24 != (longlong *)0x0) {
          param_4 = plVar13;
          if (plVar13[0xc] != lVar33) goto LAB_140083b30;
        }
        if (pbVar8 != (byte *)0x0) {
          lVar37 = *(longlong *)((longlong)pbVar29 + 0x18);
          lVar35 = lVar37;
          if (lVar37 == 0) {
            lVar35 = *plVar13;
          }
          lVar22 = 0;
          do {
            bVar15 = *(byte *)(lVar35 + lVar22);
            param_4 = (longlong *)(ulonglong)pbVar8[lVar22];
            if (bVar15 == pbVar8[lVar22]) {
              if ((ulonglong)bVar15 == 0) {
                if (((lVar37 == 0) || (*(byte *)((longlong)local_a8 + 0x10c) < 2)) ||
                   (plVar12 = (longlong *)local_a8[0x31], plVar12 == (longlong *)0x0)) break;
                goto LAB_140083cc0;
              }
            }
            else if ((&DAT_1400fd2b0)[bVar15] != (char)param_4[0x2801fa56]) goto LAB_140083b30;
            lVar22 = lVar22 + 1;
          } while( true );
        }
        goto LAB_140083ce0;
      }
      lVar35 = (longlong)**(int **)(lVar37 + 0x20);
      local_b8 = pbVar29;
      if (lVar35 < 1) {
        bVar40 = true;
      }
      else {
        piVar36 = *(int **)(lVar37 + 0x20) + 2;
        bVar40 = false;
        lVar37 = 0;
        local_f0 = plVar13;
        local_d0 = iVar7;
        do {
          uVar11 = FUN_140085cf0((longlong)piVar36,pbVar32,pbVar8,(longlong)local_88);
          if ((int)uVar11 != 0) {
            piVar26 = (int *)(ulonglong)((int)piVar26 + 1);
            *(short *)(local_80 + 0x30) = (short)lVar37;
            local_c8 = (byte *)CONCAT44(local_c8._4_4_,2);
            bVar40 = true;
            local_c0 = (int *)local_b8;
          }
          lVar37 = lVar37 + 1;
          piVar36 = piVar36 + 8;
          pbVar8 = local_a0;
        } while (lVar35 != lVar37);
        bVar40 = !bVar40;
        plVar24 = local_88;
        plVar13 = local_f0;
        lVar33 = local_108;
        iVar7 = local_d0;
      }
      pbVar29 = local_b8;
      param_4 = plVar13;
      piVar36 = piVar26;
      if (!(bool)(bVar40 ^ 1U | pbVar8 == (byte *)0x0)) goto LAB_140083c20;
      goto LAB_140083b30;
    }
    piVar36 = (int *)0x0;
LAB_140083e87:
    iVar7 = (int)piVar36;
    if (local_c0 == (int *)0x0) {
      local_c0 = (int *)0x0;
      goto LAB_140083ece;
    }
    local_cc = local_c0[0x11];
    *local_d8 = local_cc;
    lVar37 = *(longlong *)(local_c0 + 8);
    *local_f8 = lVar37;
    if ((*(byte *)(local_c0 + 0xf) & 8) != 0) {
      local_80[6] = local_80[6] | 0x10;
    }
    lVar33 = *(longlong *)(lVar37 + 0x60);
    if (iVar7 == 0) goto LAB_140083ede;
    goto LAB_140084221;
  case -0x65:
    if ((*(uint *)(puVar10 + 5) & 0x2e) != 0) {
      FUN_1400117e0(plVar24);
      *param_2 = 'x';
    }
    break;
  case -0x55:
    piVar26 = *(int **)(param_2 + 0x20);
    if (piVar26 == (int *)0x0) {
      iVar7 = 0;
    }
    else {
      iVar7 = *piVar26;
    }
    lVar37 = *plVar24;
    local_a0 = (byte *)0x0;
    if ((param_2[7] & 1U) == 0) {
      local_88 = (longlong *)0x0;
    }
    else {
      local_88 = (longlong *)0x0;
      if ((char)(*(longlong **)(param_2 + 0x40))[4] != -0x5b) {
        local_88 = *(longlong **)(param_2 + 0x40);
      }
    }
    bVar15 = *(byte *)(lVar37 + 0x60);
    local_c0 = (int *)(CONCAT44(local_c0._4_4_,*(undefined4 *)(puVar10 + 5)) & 0xffffffff00004001);
    pbVar32 = *(byte **)(param_2 + 8);
    local_80 = param_2;
    if (pbVar32 != (byte *)0x0) {
      uVar6 = FUN_1400d1d60((longlong)pbVar32);
      local_a0 = (byte *)(ulonglong)(uVar6 & 0x3fffffff);
    }
    pauVar9 = FUN_140018730(lVar37,pbVar32,iVar7,(uint)bVar15,'\0');
    pcVar28 = local_80;
    plVar24 = local_a8;
    local_b8 = pbVar32;
    if (pauVar9 == (undefined1 (*) [16])0x0) {
      pauVar9 = FUN_140018730(*local_a8,pbVar32,-2,(uint)bVar15,'\0');
      bVar39 = pauVar9 == (undefined1 (*) [16])0x0;
      bVar40 = !bVar39;
      bVar38 = false;
LAB_140083878:
      local_c8 = (byte *)((longlong)plVar24 + 0x10c);
      if (*(byte *)((longlong)plVar24 + 0x10c) < 2) {
        if (((pauVar9 == (undefined1 (*) [16])0x0) || (local_88 == (longlong *)0x0)) ||
           (*(longlong *)(pauVar9[2] + 8) != 0)) {
          if (!bVar38) {
            if (!bVar40) goto LAB_14008399a;
            if (bVar39) {
LAB_1400839bd:
              local_c8 = (byte *)((longlong)plVar24 + 0x10c);
              bVar40 = true;
              if ((local_80[7] & 1U) != 0) {
                FUN_1400117e0(plVar24);
                *(int *)((longlong)local_98 + 0x24) = *(int *)((longlong)local_98 + 0x24) + 1;
              }
              goto LAB_14008467d;
            }
            bVar38 = false;
            goto LAB_14008463c;
          }
          if ((((*(uint *)(local_98 + 5) & 1) != 0) &&
              ((local_88 != (longlong *)0x0 || ((*(uint *)(*pauVar9 + 4) & 0x10000) == 0)))) &&
             ((local_88 == (longlong *)0x0 || ((*(uint *)(local_98 + 5) & 0x4000) != 0)))) {
            bVar3 = true;
            bVar38 = true;
            bVar4 = true;
            if (!bVar40) goto LAB_14008399c;
            goto LAB_1400839ac;
          }
          FUN_1400117e0(plVar24);
          *(int *)((longlong)local_98 + 0x24) = *(int *)((longlong)local_98 + 0x24) + 1;
        }
        else {
LAB_14008463c:
          local_c8 = (byte *)((longlong)plVar24 + 0x10c);
          FUN_1400117e0(plVar24);
          *(int *)((longlong)local_98 + 0x24) = *(int *)((longlong)local_98 + 0x24) + 1;
          if (bVar38) goto LAB_14008465c;
        }
        bVar40 = true;
      }
      else {
LAB_1400838b9:
        local_c8 = (byte *)((longlong)plVar24 + 0x10c);
        bVar40 = (*(uint *)(local_80 + 4) & 0x1000000) == 0 && !bVar38;
      }
    }
    else {
      lVar37 = *(longlong *)pauVar9[2];
      bVar38 = lVar37 != 0;
      if (((*pauVar9)[5] & 4) != 0) {
        local_80[6] = local_80[6] | 4;
        if (iVar7 == 2) {
          iVar7 = FUN_140085950(*(char **)(piVar26 + 10));
          *(int *)(pcVar28 + 0x2c) = iVar7;
          if (iVar7 < 0) {
            FUN_1400117e0(plVar24);
            *(int *)((longlong)local_98 + 0x24) = *(int *)((longlong)local_98 + 0x24) + 1;
          }
        }
        else {
          uVar18 = 0x7800000;
          if (**(char **)(pauVar9[3] + 8) == 'u') {
            uVar18 = 0x800000;
          }
          *(undefined4 *)(local_80 + 0x2c) = uVar18;
        }
      }
      lVar33 = *plVar24;
      if (((*(code **)(lVar33 + 0x1f8) != (code *)0x0) && (*(char *)(lVar33 + 0xc5) == '\0')) &&
         (*(char *)((longlong)plVar24 + 0x10c) == '\0')) {
        uVar6 = (**(code **)(lVar33 + 0x1f8))
                          (*(undefined8 *)(lVar33 + 0x200),0x1f,0,*(undefined8 *)(pauVar9[3] + 8),0,
                           plVar24[0x2a]);
        if (uVar6 == 1) {
          uVar18 = 0x17;
        }
        else {
          if ((uVar6 & 0xfffffffd) == 0) {
            if (uVar6 != 0) goto LAB_140084ad7;
            goto LAB_140083796;
          }
          uVar18 = 1;
        }
        FUN_1400117e0(plVar24);
        *(undefined4 *)(plVar24 + 3) = uVar18;
        FUN_1400117e0(plVar24);
        *(int *)((longlong)local_98 + 0x24) = *(int *)((longlong)local_98 + 0x24) + 1;
LAB_140084ad7:
        *local_80 = 'x';
        return '\x01';
      }
LAB_140083796:
      uVar6 = *(uint *)(*pauVar9 + 4);
      if ((uVar6 & 0x2800) != 0) {
        local_80[6] = local_80[6] | 8;
      }
      uVar27 = *(uint *)(local_98 + 5);
      if ((uVar6 & 0x800) == 0) {
        if ((uVar27 & 0x2a) != 0) {
          FUN_1400858f0(plVar24,local_98,"non-deterministic functions",(undefined1 *)0x0);
          uVar6 = *(uint *)(*pauVar9 + 4);
        }
      }
      else {
        local_80[2] = (byte)uVar27 & 0x2e;
        if ((uVar27 & 0x40000) != 0) {
          local_80[7] = local_80[7] | 0x40;
        }
      }
      if ((((uVar6 & 0x40000) == 0) || (*(char *)((longlong)plVar24 + 0x1e) != '\0')) ||
         ((*(byte *)(*plVar24 + 0x2c) & 0x20) != 0)) {
        bVar39 = true;
        if (((uVar6 & 0x280000) != 0) && (*(byte *)((longlong)plVar24 + 0x10c) < 2)) {
          FUN_1400786e0(plVar24,(longlong)local_80,(longlong)pauVar9);
        }
        bVar40 = true;
        goto LAB_140083878;
      }
      bVar38 = lVar37 != 0;
      if (1 < *(byte *)((longlong)plVar24 + 0x10c)) {
        pauVar9 = (undefined1 (*) [16])0x0;
        goto LAB_1400838b9;
      }
      bVar39 = true;
      pauVar9 = (undefined1 (*) [16])0x0;
LAB_14008399a:
      bVar38 = false;
      bVar4 = false;
LAB_14008399c:
      bVar3 = bVar4;
      if (*(char *)(*plVar24 + 0xc5) == '\0') goto LAB_14008463c;
LAB_1400839ac:
      local_c8 = (byte *)((longlong)plVar24 + 0x10c);
      if (!bVar39) goto LAB_14008463c;
      if (!bVar3) goto LAB_1400839bd;
LAB_14008465c:
      *(uint *)(local_98 + 5) =
           *(uint *)(local_98 + 5) & -(uint)(local_88 == (longlong *)0x0) - 0x4001;
      bVar40 = false;
    }
LAB_14008467d:
    if ((piVar26 != (int *)0x0) && (iVar7 = *piVar26, 0 < iVar7)) {
      plVar13 = (longlong *)(piVar26 + 2);
      for (; ((*plVar13 == 0 || (uVar6 = FUN_14007c080((longlong)param_1,*plVar13), uVar6 == 0)) &&
             (1 < iVar7)); iVar7 = iVar7 + -1) {
        plVar13 = plVar13 + 4;
      }
    }
    pcVar28 = local_80;
    puVar10 = local_98;
    if (bVar40) {
      return '\x01';
    }
    if (local_88 == (longlong *)0x0) {
      *local_80 = -0x59;
      local_80[2] = '\0';
      if (((local_80[7] & 1U) != 0) && (*(longlong *)(*(longlong *)(local_80 + 0x40) + 0x48) != 0))
      {
        FUN_14007c080((longlong)param_1,*(longlong *)(*(longlong *)(local_80 + 0x40) + 0x48));
      }
      if (local_98 != (undefined8 *)0x0) {
        puVar10 = local_98;
        do {
          local_160 = puVar10[1];
          local_128 = 0;
          local_158 = (undefined1  [16])0x0;
          local_148 = ZEXT816(0x1400862e0) << 0x40;
          local_138._8_8_ = FUN_140086460;
          local_138._0_8_ = FUN_140086370;
          local_120 = &local_168;
          local_168 = *plVar24;
          piVar26 = *(int **)(pcVar28 + 0x20);
          if ((piVar26 != (int *)0x0) && (iVar7 = *piVar26, 0 < iVar7)) {
            plVar13 = (longlong *)(piVar26 + 2);
            for (; ((*plVar13 == 0 ||
                    (uVar6 = FUN_14007c080((longlong)local_148,*plVar13), uVar6 == 0)) &&
                   (1 < iVar7)); iVar7 = iVar7 + -1) {
              plVar13 = plVar13 + 4;
            }
          }
          if (((local_80[7] & 1U) != 0) &&
             (*(longlong *)(*(longlong *)(local_80 + 0x40) + 0x48) != 0)) {
            FUN_14007c080((longlong)local_148,*(longlong *)(*(longlong *)(local_80 + 0x40) + 0x48));
          }
          uVar11 = local_158._8_8_;
          if ((undefined8 *)local_158._8_8_ != (undefined8 *)0x0) {
            lVar37 = *plVar24;
            if (lVar37 == 0) {
LAB_14008484f:
              if (DAT_14011ca28 != 0) {
                iVar7 = (*DAT_14011ca60)(local_158._8_8_);
                DAT_14011e7a0 = DAT_14011e7a0 - iVar7;
                DAT_14011e7e8 = DAT_14011e7e8 + -1;
              }
              (*DAT_14011ca50)(uVar11);
            }
            else if (*(longlong *)(lVar37 + 0x300) == 0) {
              if (*(undefined8 **)(lVar37 + 0x1f0) <= (ulonglong)local_158._8_8_)
              goto LAB_14008484f;
              if ((ulonglong)local_158._8_8_ < *(undefined8 **)(lVar37 + 0x1e0)) {
                if ((ulonglong)local_158._8_8_ < *(undefined8 **)(lVar37 + 0x1e8))
                goto LAB_14008484f;
                *(undefined8 *)local_158._8_8_ = *(undefined8 *)(lVar37 + 0x1c8);
                *(undefined8 *)(lVar37 + 0x1c8) = local_158._8_8_;
              }
              else {
                *(undefined8 *)local_158._8_8_ = *(undefined8 *)(lVar37 + 0x1d8);
                *(undefined8 *)(lVar37 + 0x1d8) = local_158._8_8_;
              }
            }
            else {
              FUN_14001cf80(lVar37,local_158._8_8_);
            }
          }
          if ((local_128._4_2_ == 0) || ((local_128 & 0x100000000) != 0)) {
            if (pauVar9 != (undefined1 (*) [16])0x0) {
              *(uint *)(puVar10 + 5) =
                   *(uint *)(puVar10 + 5) | *(uint *)(*pauVar9 + 4) & 0x8001000 ^ 0x8000010;
            }
            break;
          }
          local_80[2] = local_80[2] + '\x01';
          puVar10 = (undefined8 *)puVar10[3];
          pcVar28 = local_80;
        } while (puVar10 != (undefined8 *)0x0);
      }
    }
    else {
      lVar37 = local_98[6];
      if (*local_c8 < 2) {
        if (lVar37 == 0) {
          plVar13 = (longlong *)0x0;
        }
        else {
          plVar13 = *(longlong **)(lVar37 + 0x78);
        }
        FUN_1400859c0(plVar24,plVar13,local_88,(longlong)pauVar9);
        if (*(char *)(*plVar24 + 99) != '\0') break;
      }
      plVar24 = local_88;
      FUN_14007c460((longlong)param_1,(int *)local_88[2]);
      FUN_14007c460((longlong)param_1,(int *)plVar24[3]);
      lVar33 = plVar24[9];
      if (lVar33 != 0) {
        FUN_14007c080((longlong)param_1,lVar33);
      }
      FUN_14007fbb0(lVar37,(longlong)local_88);
      *(byte *)((longlong)puVar10 + 0x29) = *(byte *)((longlong)puVar10 + 0x29) | 0x80;
    }
    *(uint *)(local_98 + 5) = *(uint *)(local_98 + 5) | (uint)local_c0;
    return '\x01';
  }
  if ((int)plVar24[6] == 0) {
    return (*(char *)(*plVar24 + 99) != '\0') * '\x02';
  }
  return '\x02';
LAB_14008373c:
  lVar37 = lVar37 + 1;
  if (lVar37 == iVar7) goto code_r0x000140083745;
  goto LAB_1400836e8;
code_r0x000140083745:
  lVar33 = 0;
LAB_140083a02:
  lVar37 = 0;
  do {
    bVar15 = (&DAT_1400ff83a)[lVar37];
    param_4 = (longlong *)(ulonglong)*(byte *)((longlong)plVar13 + lVar37);
    if (bVar15 == *(byte *)((longlong)plVar13 + lVar37)) {
      if ((ulonglong)bVar15 == 0) break;
    }
    else if ((&DAT_1400fd2b0)[bVar15] != (char)param_4[0x2801fa56]) goto LAB_140083a45;
    lVar37 = lVar37 + 1;
  } while( true );
  lVar33 = (*(undefined8 **)(local_e0 + 0x20))[3];
  local_88 = (longlong *)**(undefined8 **)(local_e0 + 0x20);
  goto LAB_140083a45;
  while (plVar12 = (longlong *)plVar12[3], plVar12 != (longlong *)0x0) {
LAB_140083cc0:
    if ((longlong *)*plVar12 == local_f8) {
      *plVar12 = 0;
      break;
    }
  }
LAB_140083ce0:
  if (pbVar32 == (byte *)0x0) {
    cVar5 = '\0';
  }
  else {
    bVar15 = *pbVar32;
    cVar5 = '\0';
    if (bVar15 != 0) {
      pbVar23 = pbVar32;
      cVar5 = '\0';
      do {
        pbVar23 = pbVar23 + 1;
        cVar5 = cVar5 + (&DAT_1400fd2b0)[bVar15];
        bVar15 = *pbVar23;
      } while (bVar15 != 0);
    }
  }
  local_b8._0_4_ = (uint)piVar26;
  if (0 < *(short *)((longlong)plVar13 + 0x36)) {
    plVar12 = (longlong *)plVar13[1];
    iVar19 = 0;
LAB_140083d4f:
    plVar24 = local_88;
    pbVar8 = local_a0;
    lVar33 = local_108;
    local_f0 = plVar13;
    local_d0 = iVar7;
    if (*(char *)((longlong)plVar12 + 0xe) == cVar5) {
      lVar37 = 0;
      do {
        bVar15 = *(byte *)(*plVar12 + lVar37);
        if (bVar15 == pbVar32[lVar37]) {
          if ((ulonglong)bVar15 == 0) goto code_r0x000140083d83;
        }
        else if ((&DAT_1400fd2b0)[bVar15] != (&DAT_1400fd2b0)[pbVar32[lVar37]]) break;
        lVar37 = lVar37 + 1;
      } while( true );
    }
    goto LAB_140083d40;
  }
joined_r0x000140083e39:
  bVar40 = (uint)local_b8 == 0;
  param_4 = plVar13;
  local_b8 = (byte *)piVar26;
  if (bVar40) {
    if ((*(uint *)(plVar13 + 6) & 0x200) == 0) {
      local_c0 = (int *)pbVar29;
    }
    local_c8 = (byte *)CONCAT44(local_c8._4_4_,
                                (int)local_c8 + ((*(uint *)(plVar13 + 6) & 0x200) >> 9 ^ 1));
    piVar36 = (int *)0x0;
  }
LAB_140083b30:
  iVar7 = iVar7 + 1;
  pbVar29 = (byte *)((longlong)pbVar29 + 0x70);
  piVar26 = piVar36;
  if (iVar7 == local_10c) goto LAB_140083e87;
  goto LAB_140083b42;
code_r0x000140083d83:
  if ((uint)local_b8 == 1) {
    if ((*(byte *)((longlong)pbVar29 + 0x3c) & 4) != 0) {
LAB_140083d40:
      iVar19 = iVar19 + 1;
      plVar12 = plVar12 + 3;
      if (iVar19 == *(short *)((longlong)plVar13 + 0x36)) goto joined_r0x000140083e39;
      goto LAB_140083d4f;
    }
    plVar21 = *(longlong **)((longlong)pbVar29 + 0x50);
    if ((plVar21 != (longlong *)0x0) && (0 < (longlong)(int)plVar21[1])) {
      lVar37 = 0;
LAB_140083da7:
      lVar35 = 0;
      do {
        bVar15 = *(byte *)(*(longlong *)(*plVar21 + lVar37 * 0x10) + lVar35);
        if (bVar15 == pbVar32[lVar35]) {
          if ((ulonglong)bVar15 == 0) goto LAB_140083d40;
        }
        else if ((&DAT_1400fd2b0)[bVar15] != (&DAT_1400fd2b0)[pbVar32[lVar35]]) goto LAB_140083df0;
        lVar35 = lVar35 + 1;
      } while( true );
    }
  }
LAB_140083df9:
  local_b8._0_4_ = (uint)local_b8 + 1;
  if (iVar19 == *(short *)((longlong)plVar13 + 0x34)) {
    iVar19 = 0xffff;
  }
  *(short *)(local_80 + 0x30) = (short)iVar19;
  local_c0 = (int *)pbVar29;
  piVar36 = (int *)(ulonglong)(uint)local_b8;
  goto joined_r0x000140083e39;
LAB_140083df0:
  lVar37 = lVar37 + 1;
  if (lVar37 == (int)plVar21[1]) goto LAB_140083df9;
  goto LAB_140083da7;
code_r0x000140083f9a:
  local_cc = 1;
  goto LAB_140083fed;
code_r0x00014008404a:
  plVar13 = *(longlong **)(*(longlong *)(local_b0[2] + 0x40) + 0x28);
  *local_d8 = 2;
  local_cc = 2;
  goto LAB_140084063;
code_r0x00014008417e:
  lVar37 = 0;
  do {
    bVar15 = pbVar32[lVar37];
    if (bVar15 == "ROWID"[lVar37]) {
      if ((ulonglong)bVar15 == 0) goto LAB_1400841ea;
    }
    else if ((&DAT_1400fd2b0)[bVar15] != (&DAT_1400fd2b0)[(byte)"ROWID"[lVar37]]) break;
    lVar37 = lVar37 + 1;
  } while( true );
  param_4 = (longlong *)0x0;
  do {
    bVar15 = pbVar32[(longlong)param_4];
    if (bVar15 == *(byte *)((longlong)param_4 + 0x14010891c)) {
      if ((ulonglong)bVar15 == 0) break;
    }
    else if ((&DAT_1400fd2b0)[bVar15] !=
             (&DAT_1400fd2b0)[*(byte *)((longlong)param_4 + 0x14010891c)]) goto LAB_140084203;
    param_4 = (longlong *)((longlong)param_4 + 1);
  } while( true );
LAB_1400841ea:
  uVar20 = -(uint)((*(byte *)((longlong)plVar13 + 0x31) & 2) == 0);
  param_4 = (longlong *)(ulonglong)uVar20;
  uVar6 = uVar6 | uVar20;
LAB_140084203:
  plVar24 = local_88;
  pbVar8 = local_a0;
  goto LAB_140084211;
code_r0x000140084296:
  lVar37 = 0;
  do {
    bVar15 = pbVar32[lVar37];
    if (bVar15 == "ROWID"[lVar37]) {
      if ((ulonglong)bVar15 == 0) goto LAB_1400842f9;
    }
    else if ((&DAT_1400fd2b0)[bVar15] != (&DAT_1400fd2b0)[(byte)"ROWID"[lVar37]]) break;
    lVar37 = lVar37 + 1;
  } while( true );
  lVar37 = 0;
  do {
    bVar15 = pbVar32[lVar37];
    if (bVar15 == (&DAT_14010891c)[lVar37]) {
      if ((ulonglong)bVar15 == 0) break;
    }
    else if ((&DAT_1400fd2b0)[bVar15] != (&DAT_1400fd2b0)[(byte)(&DAT_14010891c)[lVar37]])
    goto LAB_14008431c;
    lVar37 = lVar37 + 1;
  } while( true );
LAB_1400842f9:
  if ((*(byte *)(*(longlong *)(local_c0 + 8) + 0x31) & 2) == 0) {
    local_80[0x30] = -1;
    local_80[0x31] = -1;
    local_80[1] = 'D';
    iVar19 = 1;
    bVar40 = true;
    goto LAB_140084b89;
  }
  goto LAB_14008431c;
joined_r0x000140084484:
  if (plVar24 == (longlong *)0x0) goto LAB_1400852ea;
  if ((char *)*plVar24 == pcVar28) {
    *plVar24 = 0;
    goto LAB_1400852ea;
  }
  plVar24 = (longlong *)plVar24[3];
  goto joined_r0x000140084484;
LAB_1400844d2:
  if (local_a0 == (byte *)0x0) {
    uVar6 = *(uint *)(local_80 + 4);
    if ((uVar6 & 0x40) != 0) {
      if (*(char *)(local_e0 + 0xc5) != '\0') {
LAB_140084a3e:
        FUN_140005f90(0x1c,(undefined1 (*) [16])"double-quoted string literal: \"%w\"",
                      (double)pbVar32,param_4);
        *local_80 = 't';
        local_80[0x40] = '\0';
        local_80[0x41] = '\0';
        local_80[0x42] = '\0';
        local_80[0x43] = '\0';
        local_80[0x44] = '\0';
        local_80[0x45] = '\0';
        local_80[0x46] = '\0';
        local_80[0x47] = '\0';
        return '\x01';
      }
      iVar7 = 0x1e;
      uVar27 = (uint)*(undefined8 *)(local_e0 + 0x30);
      if ((((*(byte *)((longlong)local_98 + 0x2a) & 1) != 0) &&
          (iVar7 = 0x1d, (uVar27 & 0x50000001) == 0x40000001)) || ((uVar27 >> iVar7 & 1) != 0))
      goto LAB_140084a3e;
    }
    local_89 = '\x01';
    plVar24 = local_88;
    if ((uVar6 & 0x4000400) == 0) {
      lVar37 = 0;
      do {
        bVar15 = *(byte *)(*(longlong *)(local_80 + 8) + lVar37);
        if (bVar15 == (&DAT_14010498c)[lVar37]) {
          if ((ulonglong)bVar15 == 0) goto code_r0x000140084c8d;
        }
        else if ((&DAT_1400fd2b0)[bVar15] != (&DAT_1400fd2b0)[(byte)(&DAT_14010498c)[lVar37]]) {
          lVar37 = 0;
          goto LAB_140084cbb;
        }
        lVar37 = lVar37 + 1;
      } while( true );
    }
    local_b0 = (undefined8 *)0x0;
    iVar7 = 0;
LAB_1400845b5:
    iVar19 = iVar7;
    iVar7 = iVar19;
    if (plVar24 != (longlong *)0x0) goto LAB_1400845cb;
    if (local_89 == '\0') goto LAB_140084b59;
LAB_1400845e6:
    FUN_1400117e0(local_a8);
  }
  else {
    local_b0 = (undefined8 *)0x0;
    iVar19 = 0;
    iVar7 = 0;
    if (local_88 != (longlong *)0x0) {
LAB_1400845cb:
      iVar19 = iVar7;
      goto LAB_1400845e6;
    }
LAB_140084b59:
    FUN_1400117e0(local_a8);
  }
  *(undefined1 *)((longlong)plVar21 + 0x1d) = 1;
  *(int *)((longlong)puVar25 + 0x24) = *(int *)((longlong)puVar25 + 0x24) + 1;
LAB_140084b89:
  uVar1 = *(ushort *)(local_80 + 0x30);
  cVar5 = -0x5a;
  local_98 = puVar25;
  if ((-1 < (longlong)(short)uVar1) && (bVar40)) {
    lVar37 = *local_f8;
    if (((*(byte *)(lVar37 + 0x30) & 0x60) == 0) ||
       ((*(byte *)(*(longlong *)(lVar37 + 8) + 0x12 + (longlong)(short)uVar1 * 0x18) & 0x60) == 0))
    {
      uVar17 = 0x3f;
      if (uVar1 < 0x3f) {
        uVar17 = uVar1;
      }
      uVar14 = 1L << ((byte)uVar17 & 0x3f);
    }
    else {
      uVar14 = ~(-1L << ((byte)*(short *)(lVar37 + 0x36) & 0x3f));
      if (0x3f < *(short *)(lVar37 + 0x36)) {
        uVar14 = 0xffffffffffffffff;
      }
    }
    *(ulonglong *)(local_c0 + 0x16) = *(ulonglong *)(local_c0 + 0x16) | uVar14;
  }
  goto LAB_140085278;
code_r0x000140084c8d:
  uVar27 = 0x10000000;
  goto LAB_140084cd4;
LAB_140084cbb:
  bVar15 = *(byte *)(*(longlong *)(local_80 + 8) + lVar37);
  if (bVar15 == "false"[lVar37]) {
    if ((ulonglong)bVar15 == 0) goto code_r0x000140084ccf;
  }
  else if ((&DAT_1400fd2b0)[bVar15] != (&DAT_1400fd2b0)[(byte)"false"[lVar37]]) {
    local_b0 = (undefined8 *)0x0;
    iVar7 = 0;
    goto LAB_1400845b5;
  }
  lVar37 = lVar37 + 1;
  goto LAB_140084cbb;
code_r0x000140084ccf:
  uVar27 = 0x20000000;
LAB_140084cd4:
  *local_80 = -0x57;
  *(uint *)(local_80 + 4) = uVar27 | uVar6;
  return '\x01';
code_r0x000140083fd8:
  local_cc = 0;
LAB_140083fed:
  *local_d8 = local_cc;
joined_r0x000140083ff9:
  if (((pbVar8 != (byte *)0x0) && ((*(uint *)(local_b0 + 5) & 0x200) != 0)) && (local_b0[2] != 0)) {
    lVar37 = 0;
    do {
      bVar15 = "excluded"[lVar37];
      param_4 = (longlong *)(ulonglong)pbVar8[lVar37];
      if (bVar15 == pbVar8[lVar37]) {
        if ((ulonglong)bVar15 == 0) goto code_r0x00014008404a;
      }
      else if ((&DAT_1400fd2b0)[bVar15] != (char)param_4[0x2801fa56]) break;
      lVar37 = lVar37 + 1;
    } while( true );
  }
LAB_140084063:
  if (plVar13 == (longlong *)0x0) {
LAB_14008421e:
    iVar7 = 0;
LAB_140084221:
    pcVar28 = local_80;
    puVar25 = local_98;
    plVar21 = local_a8;
    puVar10 = local_b0;
    plVar13 = local_100;
    bVar40 = local_c0 != (int *)0x0;
    if (((iVar7 == 0) && ((int)local_c8 == 1)) && (local_c0 != (int *)0x0)) {
      uVar6 = *(uint *)(local_b0 + 5);
      local_c8 = (byte *)CONCAT44(local_c8._4_4_,1);
      if ((uVar6 & 0x28) == 0) {
        lVar37 = 0;
        param_4 = (longlong *)&DAT_140108914;
        do {
          bVar15 = pbVar32[lVar37];
          if (bVar15 == (&DAT_140108914)[lVar37]) {
            if ((ulonglong)bVar15 == 0) goto LAB_1400842f9;
          }
          else if ((&DAT_1400fd2b0)[bVar15] != (&DAT_1400fd2b0)[(byte)(&DAT_140108914)[lVar37]])
          goto code_r0x000140084296;
          lVar37 = lVar37 + 1;
        } while( true );
      }
    }
    else {
      if (iVar7 != 0) {
        iVar19 = 1;
        if (iVar7 == 1) goto LAB_140084b89;
        goto LAB_1400845b5;
      }
      uVar6 = *(uint *)(local_b0 + 5);
    }
LAB_14008431c:
    if ((pbVar8 == (byte *)0x0) && ((uVar6 & 0x80) != 0)) {
      piVar26 = (int *)local_b0[2];
      param_4 = (longlong *)(longlong)*piVar26;
      if (0 < (longlong)param_4) {
        plVar24 = (longlong *)0x0;
        do {
          if ((*(byte *)(piVar26 + (longlong)plVar24 * 8 + 7) & 3) == 0) {
            if (*(longlong *)(piVar26 + (longlong)plVar24 * 8 + 4) == 0) {
              if (pbVar32 == (byte *)0x0) {
LAB_1400843c7:
                pcVar30 = *(char **)(piVar26 + (longlong)plVar24 * 8 + 2);
                if ((((uVar6 & 1) == 0) && ((*(uint *)(pcVar30 + 4) & 0x10) != 0)) ||
                   (((short)*(uint *)(pcVar30 + 4) < 0 &&
                    ((local_b0 == local_98 & (byte)(uVar6 >> 0xe) & 1) == 0)))) {
                  FUN_1400117e0(local_a8);
                  return '\x02';
                }
                cVar5 = *pcVar30;
                if (cVar5 == -0x51) {
                  cVar5 = pcVar30[2];
                }
                if (cVar5 == -0x50) {
LAB_140084452:
                  if (**(int **)(pcVar30 + 0x20) != 1) {
                    FUN_1400117e0(local_a8);
                    return '\x02';
                  }
                }
                else if (cVar5 == -0x77) {
                  pcVar30 = *(char **)(pcVar30 + 0x20);
                  goto LAB_140084452;
                }
                FUN_140085e90(local_a8,(longlong)piVar26,(int)plVar24,local_80,local_e4);
                if (*(byte *)((longlong)plVar21 + 0x10c) < 2) goto LAB_1400852ea;
                plVar24 = (longlong *)plVar21[0x31];
                goto joined_r0x000140084484;
              }
            }
            else if (pbVar32 != (byte *)0x0) {
              lVar37 = 0;
              do {
                bVar15 = *(byte *)(*(longlong *)(piVar26 + (longlong)plVar24 * 8 + 4) + lVar37);
                if (bVar15 == pbVar32[lVar37]) {
                  if ((ulonglong)bVar15 == 0) goto LAB_1400843c7;
                }
                else if ((&DAT_1400fd2b0)[bVar15] != (&DAT_1400fd2b0)[pbVar32[lVar37]]) break;
                lVar37 = lVar37 + 1;
              } while( true );
            }
          }
          plVar24 = (longlong *)((longlong)plVar24 + 1);
        } while (plVar24 != param_4);
      }
    }
    puVar10 = (undefined8 *)local_b0[3];
    local_e4 = local_e4 + 1;
    if (puVar10 == (undefined8 *)0x0) goto LAB_1400844d2;
    goto LAB_140083ad3;
  }
  uVar6 = 0;
  if (pbVar32 == (byte *)0x0) {
    param_4 = (longlong *)0x0;
  }
  else {
    bVar15 = *pbVar32;
    param_4 = (longlong *)0x0;
    if (bVar15 != 0) {
      pbVar29 = pbVar32;
      do {
        pbVar29 = pbVar29 + 1;
        param_4 = (longlong *)(ulonglong)(byte)((char)param_4 + (&DAT_1400fd2b0)[bVar15]);
        bVar15 = *pbVar29;
      } while (bVar15 != 0);
    }
  }
  plVar12 = (longlong *)plVar13[1];
  lVar33 = plVar13[0xc];
  uVar27 = (uint)*(short *)((longlong)plVar13 + 0x36);
  if (0 < (int)uVar27) {
    uVar20 = 0;
    plVar24 = plVar12;
    do {
      if (*(char *)((longlong)plVar24 + 0xe) == (char)param_4) {
        lVar37 = 0;
        do {
          bVar15 = *(byte *)(*plVar24 + lVar37);
          if (bVar15 == pbVar32[lVar37]) {
            if ((ulonglong)bVar15 == 0) {
              param_4 = (longlong *)0xffffffff;
              uVar6 = uVar20;
              if (uVar20 == (int)*(short *)((longlong)plVar13 + 0x34)) {
                uVar6 = 0xffffffff;
              }
              plVar24 = local_88;
              pbVar8 = local_a0;
              goto LAB_140084139;
            }
          }
          else if ((&DAT_1400fd2b0)[bVar15] != (&DAT_1400fd2b0)[pbVar32[lVar37]]) break;
          lVar37 = lVar37 + 1;
        } while( true );
      }
      uVar20 = uVar20 + 1;
      plVar24 = plVar24 + 3;
      uVar6 = uVar27;
    } while (uVar20 != uVar27);
LAB_140084142:
    lVar37 = 0;
    do {
      bVar15 = pbVar32[lVar37];
      if (bVar15 == (&DAT_140108914)[lVar37]) {
        if ((ulonglong)bVar15 == 0) goto LAB_1400841ea;
      }
      else if ((&DAT_1400fd2b0)[bVar15] != (&DAT_1400fd2b0)[(byte)(&DAT_140108914)[lVar37]])
      goto code_r0x00014008417e;
      lVar37 = lVar37 + 1;
    } while( true );
  }
LAB_140084139:
  if ((int)uVar27 <= (int)uVar6) goto LAB_140084142;
LAB_140084211:
  if ((int)uVar27 <= (int)uVar6) {
    local_c8 = (byte *)CONCAT44(local_c8._4_4_,(int)local_c8 + 1);
    goto LAB_14008421e;
  }
  sVar16 = (short)uVar6;
  plVar21 = local_a8;
  if (local_cc == 2) {
    if (1 < *(byte *)((longlong)local_a8 + 0x10c)) {
      *(short *)(local_80 + 0x30) = sVar16;
      *(longlong **)(local_80 + 0x40) = plVar13;
      iVar19 = 1;
      cVar5 = -0x5a;
      goto LAB_140085278;
    }
    if ((sVar16 < 0) || ((*(uint *)(plVar13 + 6) & 0x20) == 0)) goto LAB_140085263;
    uVar27 = uVar6 & 0x7fff;
    if (sVar16 == 0) {
      uVar20 = 0;
      goto LAB_140085248;
    }
    if (uVar27 < 4) {
      uVar14 = 0;
      uVar20 = 0;
      goto LAB_14008521d;
    }
    if (uVar27 < 0x10) {
      sVar41 = 0;
      uVar31 = 0;
      goto LAB_140085190;
    }
    uVar14 = (ulonglong)(uVar6 & 0x7ff0);
    sVar41 = 0;
    sVar42 = 0;
    sVar43 = 0;
    sVar44 = 0;
    sVar45 = 0;
    sVar46 = 0;
    sVar47 = 0;
    sVar48 = 0;
    lVar37 = 0;
    sVar49 = 0;
    sVar50 = 0;
    sVar51 = 0;
    sVar52 = 0;
    sVar53 = 0;
    sVar54 = 0;
    sVar55 = 0;
    sVar56 = 0;
    do {
      sVar49 = sVar49 + ((*(ushort *)((longlong)plVar12 + lVar37 + 0x12) ^ 0xffff) >> 5 & 1);
      sVar50 = sVar50 + ((*(ushort *)((longlong)plVar12 + lVar37 + 0x2a) ^ 0xffff) >> 5 & 1);
      sVar51 = sVar51 + ((*(ushort *)((longlong)plVar12 + lVar37 + 0x42) ^ 0xffff) >> 5 & 1);
      sVar52 = sVar52 + ((*(ushort *)((longlong)plVar12 + lVar37 + 0x5a) ^ 0xffff) >> 5 & 1);
      sVar53 = sVar53 + ((*(ushort *)((longlong)plVar12 + lVar37 + 0x72) ^ 0xffff) >> 5 & 1);
      sVar54 = sVar54 + ((*(ushort *)((longlong)plVar12 + lVar37 + 0x8a) ^ 0xffff) >> 5 & 1);
      sVar55 = sVar55 + ((*(ushort *)((longlong)plVar12 + lVar37 + 0xa2) ^ 0xffff) >> 5 & 1);
      sVar56 = sVar56 + ((*(ushort *)((longlong)plVar12 + lVar37 + 0xba) ^ 0xffff) >> 5 & 1);
      sVar41 = sVar41 + ((*(ushort *)((longlong)plVar12 + lVar37 + 0xd2) ^ 0xffff) >> 5 & 1);
      sVar42 = sVar42 + ((*(ushort *)((longlong)plVar12 + lVar37 + 0xea) ^ 0xffff) >> 5 & 1);
      sVar43 = sVar43 + ((*(ushort *)((longlong)plVar12 + lVar37 + 0x102) ^ 0xffff) >> 5 & 1);
      sVar44 = sVar44 + ((*(ushort *)((longlong)plVar12 + lVar37 + 0x11a) ^ 0xffff) >> 5 & 1);
      sVar45 = sVar45 + ((*(ushort *)((longlong)plVar12 + lVar37 + 0x132) ^ 0xffff) >> 5 & 1);
      sVar46 = sVar46 + ((*(ushort *)((longlong)plVar12 + lVar37 + 0x14a) ^ 0xffff) >> 5 & 1);
      sVar47 = sVar47 + ((*(ushort *)((longlong)plVar12 + lVar37 + 0x162) ^ 0xffff) >> 5 & 1);
      sVar48 = sVar48 + ((*(ushort *)((longlong)plVar12 + lVar37 + 0x17a) ^ 0xffff) >> 5 & 1);
      lVar37 = lVar37 + 0x180;
    } while ((ulonglong)(uVar27 * 8 & 0xffffff80) * 3 != lVar37);
    sVar42 = sVar48 + sVar56 + sVar44 + sVar52 + sVar46 + sVar54 + sVar42 + sVar50;
    sVar41 = sVar42 + sVar47 + sVar55 + sVar43 + sVar51 + sVar45 + sVar53 + sVar41 + sVar49;
    uVar20 = CONCAT22(sVar42,sVar41);
    if ((uVar6 & 0x7ff0) != uVar27) {
      uVar31 = uVar14;
      if ((uVar6 & 0xc) != 0) {
LAB_140085190:
        uVar14 = (ulonglong)(uVar6 & 0x7ffc);
        sVar42 = 0;
        sVar43 = 0;
        sVar44 = 0;
        puVar34 = (ushort *)((longlong)plVar12 + uVar31 * 0x18 + 0x5a);
        lVar37 = uVar31 - uVar14;
        do {
          sVar41 = sVar41 + ((puVar34[-0x24] ^ 0xffff) >> 5 & 1);
          sVar42 = sVar42 + ((puVar34[-0x18] ^ 0xffff) >> 5 & 1);
          sVar43 = sVar43 + ((puVar34[-0xc] ^ 0xffff) >> 5 & 1);
          sVar44 = sVar44 + ((*puVar34 ^ 0xffff) >> 5 & 1);
          puVar34 = puVar34 + 0x30;
          lVar37 = lVar37 + 4;
        } while (lVar37 != 0);
        uVar20 = (uint)(ushort)(sVar44 + sVar42 + sVar43 + sVar41);
        if ((uVar6 & 0x7ffc) == uVar27) goto LAB_140085248;
      }
LAB_14008521d:
      lVar37 = uVar27 - uVar14;
      pbVar32 = (byte *)((longlong)plVar12 + uVar14 * 0x18 + 0x12);
      do {
        uVar20 = (uint)(ushort)((short)uVar20 + (ushort)((*pbVar32 & 0x20) == 0));
        pbVar32 = pbVar32 + 0x18;
        lVar37 = lVar37 + -1;
      } while (lVar37 != 0);
    }
LAB_140085248:
    uVar6 = uVar20;
    if ((*(byte *)((longlong)plVar12 + (ulonglong)uVar27 * 0x18 + 0x12) & 0x20) != 0) {
      uVar6 = (uint)(ushort)((sVar16 - (short)uVar6) + (short)plVar13[7]);
    }
LAB_140085263:
    *local_d8 = *(int *)(local_b0[2] + 0x48) + (int)(short)uVar6;
  }
  else {
    *local_f8 = (longlong)plVar13;
    if (*(char *)((longlong)local_a8 + 0xc5) == '\0') {
      *(short *)(local_80 + 0x30) = sVar16;
      if ((int)uVar6 < 0) {
        local_80[1] = 'D';
        iVar19 = 1;
        cVar5 = 'M';
      }
      else {
        iVar19 = 1;
        uVar27 = 0xffffffff;
        if (uVar6 < 0x20) {
          uVar27 = 1 << ((byte)uVar6 & 0x1f);
        }
        if (local_cc == 0) {
          *(uint *)((longlong)local_a8 + 0xbc) = *(uint *)((longlong)local_a8 + 0xbc) | uVar27;
          cVar5 = 'M';
        }
        else {
          *(uint *)(local_a8 + 0x18) = *(uint *)(local_a8 + 0x18) | uVar27;
          cVar5 = 'M';
        }
      }
      goto LAB_140085278;
    }
    if ((sVar16 < 0) || ((*(uint *)(plVar13 + 6) & 0x20) == 0)) goto LAB_140085161;
    uVar27 = uVar6 & 0x7fff;
    lVar37 = plVar13[1];
    if (sVar16 == 0) {
      uVar20 = 0;
      goto LAB_140085141;
    }
    if (uVar27 < 4) {
      uVar14 = 0;
      uVar20 = 0;
      goto LAB_140085117;
    }
    if (uVar27 < 0x10) {
      sVar41 = 0;
      uVar31 = 0;
      goto LAB_140085098;
    }
    uVar14 = (ulonglong)(uVar6 & 0x7ff0);
    sVar41 = 0;
    sVar42 = 0;
    sVar43 = 0;
    sVar44 = 0;
    sVar45 = 0;
    sVar46 = 0;
    sVar47 = 0;
    sVar48 = 0;
    lVar35 = 0;
    sVar49 = 0;
    sVar50 = 0;
    sVar51 = 0;
    sVar52 = 0;
    sVar53 = 0;
    sVar54 = 0;
    sVar55 = 0;
    sVar56 = 0;
    do {
      sVar49 = sVar49 + ((*(ushort *)(lVar37 + 0x12 + lVar35) ^ 0xffff) >> 5 & 1);
      sVar50 = sVar50 + ((*(ushort *)(lVar37 + 0x2a + lVar35) ^ 0xffff) >> 5 & 1);
      sVar51 = sVar51 + ((*(ushort *)(lVar37 + 0x42 + lVar35) ^ 0xffff) >> 5 & 1);
      sVar52 = sVar52 + ((*(ushort *)(lVar37 + 0x5a + lVar35) ^ 0xffff) >> 5 & 1);
      sVar53 = sVar53 + ((*(ushort *)(lVar37 + 0x72 + lVar35) ^ 0xffff) >> 5 & 1);
      sVar54 = sVar54 + ((*(ushort *)(lVar37 + 0x8a + lVar35) ^ 0xffff) >> 5 & 1);
      sVar55 = sVar55 + ((*(ushort *)(lVar37 + 0xa2 + lVar35) ^ 0xffff) >> 5 & 1);
      sVar56 = sVar56 + ((*(ushort *)(lVar37 + 0xba + lVar35) ^ 0xffff) >> 5 & 1);
      sVar41 = sVar41 + ((*(ushort *)(lVar37 + 0xd2 + lVar35) ^ 0xffff) >> 5 & 1);
      sVar42 = sVar42 + ((*(ushort *)(lVar37 + 0xea + lVar35) ^ 0xffff) >> 5 & 1);
      sVar43 = sVar43 + ((*(ushort *)(lVar37 + 0x102 + lVar35) ^ 0xffff) >> 5 & 1);
      sVar44 = sVar44 + ((*(ushort *)(lVar37 + 0x11a + lVar35) ^ 0xffff) >> 5 & 1);
      sVar45 = sVar45 + ((*(ushort *)(lVar37 + 0x132 + lVar35) ^ 0xffff) >> 5 & 1);
      sVar46 = sVar46 + ((*(ushort *)(lVar37 + 0x14a + lVar35) ^ 0xffff) >> 5 & 1);
      sVar47 = sVar47 + ((*(ushort *)(lVar37 + 0x162 + lVar35) ^ 0xffff) >> 5 & 1);
      sVar48 = sVar48 + ((*(ushort *)(lVar37 + 0x17a + lVar35) ^ 0xffff) >> 5 & 1);
      lVar35 = lVar35 + 0x180;
    } while ((ulonglong)(uVar27 * 8 & 0xffffff80) * 3 != lVar35);
    sVar42 = sVar48 + sVar56 + sVar44 + sVar52 + sVar46 + sVar54 + sVar42 + sVar50;
    sVar41 = sVar42 + sVar47 + sVar55 + sVar43 + sVar51 + sVar45 + sVar53 + sVar41 + sVar49;
    uVar20 = CONCAT22(sVar42,sVar41);
    if ((uVar6 & 0x7ff0) != uVar27) {
      uVar31 = uVar14;
      if ((uVar6 & 0xc) != 0) {
LAB_140085098:
        uVar14 = (ulonglong)(uVar6 & 0x7ffc);
        sVar42 = 0;
        sVar43 = 0;
        sVar44 = 0;
        puVar34 = (ushort *)(lVar37 + uVar31 * 0x18 + 0x5a);
        lVar35 = uVar31 - uVar14;
        do {
          sVar41 = sVar41 + ((puVar34[-0x24] ^ 0xffff) >> 5 & 1);
          sVar42 = sVar42 + ((puVar34[-0x18] ^ 0xffff) >> 5 & 1);
          sVar43 = sVar43 + ((puVar34[-0xc] ^ 0xffff) >> 5 & 1);
          sVar44 = sVar44 + ((*puVar34 ^ 0xffff) >> 5 & 1);
          puVar34 = puVar34 + 0x30;
          lVar35 = lVar35 + 4;
        } while (lVar35 != 0);
        uVar20 = (uint)(ushort)(sVar44 + sVar42 + sVar43 + sVar41);
        if ((uVar6 & 0x7ffc) == uVar27) goto LAB_140085141;
      }
LAB_140085117:
      lVar35 = uVar27 - uVar14;
      pbVar32 = (byte *)(lVar37 + uVar14 * 0x18 + 0x12);
      do {
        uVar20 = (uint)(ushort)((short)uVar20 + (ushort)((*pbVar32 & 0x20) == 0));
        pbVar32 = pbVar32 + 0x18;
        lVar35 = lVar35 + -1;
      } while (lVar35 != 0);
    }
LAB_140085141:
    uVar6 = uVar20;
    if ((*(byte *)(lVar37 + 0x12 + (ulonglong)uVar27 * 0x18) & 0x20) != 0) {
      uVar6 = (uint)(ushort)((sVar16 - (short)uVar6) + (short)plVar13[7]);
    }
LAB_140085161:
    *local_d8 = (int)(short)uVar6 +
                *(int *)(local_b0 + 2) + (*(short *)((longlong)plVar13 + 0x36) + 1) * local_cc + 1;
  }
  iVar19 = 1;
  cVar5 = -0x51;
LAB_140085278:
  pcVar28 = local_80;
  puVar10 = local_b0;
  uVar6 = *(uint *)(local_80 + 4);
  if ((uVar6 & 0x804000) == 0) {
    if (*(char **)(local_80 + 0x10) != (char *)0x0) {
      FUN_14004fd70(local_e0,*(char **)(local_80 + 0x10));
    }
    pcVar28[0x10] = '\0';
    pcVar28[0x11] = '\0';
    pcVar28[0x12] = '\0';
    pcVar28[0x13] = '\0';
    pcVar28[0x14] = '\0';
    pcVar28[0x15] = '\0';
    pcVar28[0x16] = '\0';
    pcVar28[0x17] = '\0';
    if (*(char **)(pcVar28 + 0x18) != (char *)0x0) {
      FUN_14004fd70(local_e0,*(char **)(pcVar28 + 0x18));
    }
    pcVar28[0x18] = '\0';
    pcVar28[0x19] = '\0';
    pcVar28[0x1a] = '\0';
    pcVar28[0x1b] = '\0';
    pcVar28[0x1c] = '\0';
    pcVar28[0x1d] = '\0';
    pcVar28[0x1e] = '\0';
    pcVar28[0x1f] = '\0';
    uVar6 = *(uint *)(pcVar28 + 4);
  }
  *pcVar28 = cVar5;
  *(uint *)(pcVar28 + 4) = uVar6 | 0x800000;
  plVar13 = local_100;
  puVar25 = local_98;
  if (iVar19 != 1) {
    return '\x02';
  }
LAB_1400852ea:
  if (((*(longlong *)(*plVar21 + 0x1f8) == 0) ||
      ((cVar5 = *pcVar28, cVar5 != -0x5a && (cVar5 != 'M')))) || (lVar33 == 0)) goto LAB_1400853a9;
  plVar24 = (longlong *)(*(longlong *)(*plVar21 + 0x20) + 0x18);
  iVar7 = -1;
  do {
    iVar7 = iVar7 + 1;
    lVar37 = *plVar24;
    plVar24 = plVar24 + 4;
  } while (lVar37 != lVar33);
  if (cVar5 != 'M') {
    lVar37 = (longlong)*(int *)puVar10[1];
    if (0 < lVar37) {
      plVar13 = (longlong *)((int *)puVar10[1] + 10);
      do {
        if (*local_d8 == *(uint *)((longlong)plVar13 + 0x24)) goto LAB_140085341;
        plVar13 = plVar13 + 0xe;
        lVar37 = lVar37 + -1;
      } while (lVar37 != 0);
    }
    goto LAB_1400853a9;
  }
LAB_140085341:
  pdVar2 = (double *)*plVar13;
  if (pdVar2 == (double *)0x0) goto LAB_1400853a9;
  lVar37 = (longlong)*(short *)(pcVar28 + 0x30);
  if (*(short *)(pcVar28 + 0x30) < 0) {
    lVar37 = (longlong)*(short *)((longlong)pdVar2 + 0x34);
    pcVar30 = "ROWID";
    if (-1 < lVar37) goto LAB_140085364;
  }
  else {
LAB_140085364:
    pcVar30 = *(char **)((longlong)pdVar2[1] + lVar37 * 0x18);
  }
  uVar14 = FUN_1400861f0(plVar21,*pdVar2,(longlong *)pcVar30,iVar7);
  if ((int)uVar14 == 2) {
    *pcVar28 = 'x';
  }
LAB_1400853a9:
  *(int *)(puVar25 + 4) = *(int *)(puVar25 + 4) + 1;
  while (puVar25 != puVar10) {
    puVar25 = (undefined8 *)puVar25[3];
    *(int *)(puVar25 + 4) = *(int *)(puVar25 + 4) + 1;
  }
  return '\x01';
}

