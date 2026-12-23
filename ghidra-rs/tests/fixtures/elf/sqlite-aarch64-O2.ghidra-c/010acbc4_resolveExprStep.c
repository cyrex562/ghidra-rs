
/* WARNING: Removing unreachable block (ram,0x010ad854) */

ulong resolveExprStep(long param_1,char *param_2)

{
  ushort *puVar1;
  ushort *puVar2;
  ushort *puVar3;
  ushort *puVar4;
  ushort *puVar5;
  ushort *puVar6;
  ulong uVar7;
  uint uVar8;
  int iVar9;
  undefined1 uVar10;
  byte bVar11;
  ushort uVar12;
  bool bVar13;
  bool bVar14;
  bool bVar15;
  int iVar16;
  int iVar17;
  uint uVar18;
  int iVar19;
  ulong uVar20;
  usize uVar21;
  uint *puVar22;
  char *pcVar23;
  undefined8 uVar24;
  int iVar25;
  byte *pbVar26;
  byte *pbVar27;
  byte *pbVar28;
  undefined4 uVar29;
  int *piVar30;
  byte *pbVar31;
  byte *pbVar32;
  char cVar33;
  long *plVar34;
  long lVar35;
  byte *pbVar36;
  long *plVar37;
  undefined8 *puVar38;
  char *pcVar39;
  uint uVar40;
  uint uVar41;
  uint *puVar42;
  undefined8 *puVar43;
  long lVar44;
  ushort *puVar45;
  ulong uVar46;
  ushort *puVar47;
  undefined4 unaff_w19;
  int *piVar48;
  undefined8 *puVar49;
  uint *puVar50;
  undefined4 unaff_w21;
  int iVar51;
  long lVar52;
  undefined4 unaff_w23;
  long lVar53;
  undefined4 unaff_w24;
  long lVar54;
  long *plVar55;
  c_char *s;
  undefined8 *puVar56;
  int *piVar57;
  short sVar58;
  short sVar59;
  short sVar60;
  short sVar61;
  short sVar62;
  short sVar64;
  short sVar65;
  undefined8 uVar63;
  short sVar66;
  short sVar67;
  short sVar70;
  uint5 uVar68;
  short sVar71;
  ushort uVar72;
  undefined8 uVar69;
  short sVar73;
  short sVar74;
  short sVar76;
  short sVar77;
  undefined8 uVar75;
  short sVar78;
  long local_138;
  uint local_12c;
  uint *local_128;
  undefined8 *local_108;
  undefined4 local_c8;
  long local_c0;
  undefined8 uStack_b8;
  undefined8 local_b0;
  undefined8 *local_a8;
  undefined8 local_a0;
  code *pcStack_98;
  code *pcStack_90;
  code *local_88;
  undefined8 local_80;
  long *plStack_78;
  
  puVar56 = *(undefined8 **)(param_1 + 0x28);
  plVar55 = (long *)*puVar56;
  switch(*param_2) {
  case '\x14':
  case '1':
  case -0x77:
    if (((byte)param_2[5] >> 3 & 1) != 0) {
      uVar40 = *(uint *)(puVar56 + 5);
      iVar16 = *(int *)(puVar56 + 4);
      if ((uVar40 & 0x2e) == 0) {
        sqlite3WalkSelect(param_1,*(undefined8 *)(param_2 + 0x20));
      }
      else {
        if ((uVar40 >> 5 & 1) == 0) {
          if ((uVar40 >> 2 & 1) == 0) {
            pcVar23 = "partial index WHERE clauses";
            if ((uVar40 & 8) != 0) {
              pcVar23 = "generated columns";
            }
          }
          else {
            pcVar23 = "CHECK constraints";
          }
        }
        else {
          pcVar23 = "index expressions";
        }
        sqlite3ErrorMsg(plVar55,"%s prohibited in %s","subqueries",pcVar23);
        *param_2 = 'x';
      }
      if (iVar16 != *(int *)(puVar56 + 4)) {
        uVar40 = *(uint *)(puVar56 + 5);
        *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x20;
        *(uint *)(puVar56 + 5) = uVar40 | 0x40;
      }
    }
    break;
  case '-':
  case -0x56:
    for (pcVar23 = *(char **)(param_2 + 0x18); pcVar23 != (char *)0x0;
        pcVar23 = *(char **)(pcVar23 + 0x10)) {
      while( true ) {
        if ((*(uint *)(pcVar23 + 4) & 0x41000) == 0) {
          if ((*pcVar23 == -0x57) || (*pcVar23 == ';')) {
            uVar20 = resolveExprStep(param_1,pcVar23);
            if ((int)uVar20 == 2) {
              return uVar20;
            }
            if (*pcVar23 == -0x57) {
              cVar33 = *param_2;
              *param_2 = -0x52;
              param_2[2] = cVar33;
              return 0;
            }
          }
          goto switchD_010acc1c_caseD_30;
        }
        if ((*(uint *)(pcVar23 + 4) >> 0x12 & 1) == 0) break;
        pcVar23 = *(char **)(*(long *)(pcVar23 + 0x20) + 8);
        if (pcVar23 == (char *)0x0) goto switchD_010acc1c_caseD_30;
      }
    }
  case '0':
  case '4':
  case '5':
  case '6':
  case '7':
  case '8':
  case '9':
switchD_010acc1c_caseD_30:
    if (*(char *)(*plVar55 + 99) != '\0') break;
    pcVar23 = *(char **)(param_2 + 0x10);
    cVar33 = *pcVar23;
    if (cVar33 == -0x51) {
      cVar33 = pcVar23[2];
    }
    if (cVar33 == -0x50) {
LAB_010acc54:
      iVar16 = **(int **)(pcVar23 + 0x20);
    }
    else {
      if (cVar33 == -0x77) {
        pcVar23 = *(char **)(pcVar23 + 0x20);
        goto LAB_010acc54;
      }
      iVar16 = 1;
    }
    if (*param_2 == '0') {
      pcVar23 = *(char **)(*(long *)(param_2 + 0x20) + 8);
      cVar33 = *pcVar23;
      if (cVar33 == -0x51) {
        cVar33 = pcVar23[2];
      }
      if (cVar33 == -0x50) {
LAB_010acd80:
        iVar19 = **(int **)(pcVar23 + 0x20);
        if (iVar19 == iVar16) {
LAB_010acf04:
          pcVar23 = *(char **)(*(long *)(param_2 + 0x20) + 0x20);
          cVar33 = *pcVar23;
          if (cVar33 == -0x51) {
            cVar33 = pcVar23[2];
          }
          if (cVar33 == -0x77) goto LAB_010acf30;
          if (cVar33 != -0x50) goto LAB_010acf28;
          goto LAB_010acf34;
        }
      }
      else {
        if (cVar33 == -0x77) {
          pcVar23 = *(char **)(pcVar23 + 0x20);
          goto LAB_010acd80;
        }
        iVar19 = 1;
        if (iVar16 == 1) goto LAB_010acf04;
      }
    }
    else {
      pcVar23 = *(char **)(param_2 + 0x18);
      cVar33 = *pcVar23;
      if (cVar33 == -0x51) {
        cVar33 = pcVar23[2];
      }
      if (cVar33 != -0x50) {
        if (cVar33 != -0x77) {
LAB_010acf28:
          iVar19 = 1;
          goto LAB_010acf3c;
        }
LAB_010acf30:
        pcVar23 = *(char **)(pcVar23 + 0x20);
      }
LAB_010acf34:
      iVar19 = **(int **)(pcVar23 + 0x20);
    }
LAB_010acf3c:
    if (iVar16 != iVar19) {
      sqlite3ErrorMsg(plVar55,"row value misused");
    }
    break;
  case '2':
  case '3':
    lVar53 = puVar56[3];
    pcVar23 = param_2;
    plVar34 = plVar55;
    if (lVar53 != 0) {
      lVar54 = *(long *)(lVar53 + 0x18);
      unaff_w19 = *(undefined4 *)(lVar53 + 0x20);
      if (lVar54 != 0) {
        lVar53 = *(long *)(lVar54 + 0x18);
        unaff_w21 = *(undefined4 *)(lVar54 + 0x20);
        if (lVar53 != 0) {
          lVar54 = *(long *)(lVar53 + 0x18);
          unaff_w24 = *(undefined4 *)(lVar53 + 0x20);
          if (lVar54 != 0) {
            lVar53 = *(long *)(lVar54 + 0x18);
            plVar34 = (long *)(ulong)*(uint *)(lVar54 + 0x20);
            if (lVar53 != 0) {
              lVar54 = *(long *)(lVar53 + 0x18);
              unaff_w23 = *(undefined4 *)(lVar53 + 0x20);
              if (lVar54 != 0) {
                pcVar23 = (char *)(ulong)*(uint *)(lVar54 + 0x20);
                if (*(long *)(lVar54 + 0x18) != 0) {
                  local_c8 = *(undefined4 *)(*(long *)(lVar54 + 0x18) + 0x20);
                }
              }
            }
          }
        }
      }
    }
    uVar29 = *(undefined4 *)(puVar56 + 4);
    pbVar26 = (byte *)0x0;
    if (*(long *)(param_2 + 0x10) != 0) {
      walkExpr(param_1);
      pbVar26 = *(byte **)(param_2 + 0x10);
    }
    pbVar27 = pbVar26;
    while( true ) {
      bVar11 = *pbVar27;
      if (1 < bVar11 - 0xac) break;
      pbVar27 = *(byte **)(pbVar27 + 0x10);
    }
    if (bVar11 == 0xaf) {
      bVar11 = pbVar27[2];
    }
    uVar40 = (uint)bVar11;
    if ((2 < uVar40 - 0x98) && (uVar40 != 0x74)) {
      if (uVar40 != 0xa6) {
        return 1;
      }
      if ((pbVar27[6] >> 4 & 1) != 0) {
        return 1;
      }
      if (*(long *)(pbVar27 + 0x40) == 0) {
        return 1;
      }
      if (((-1 < (long)*(short *)(pbVar27 + 0x30)) &&
          (lVar53 = *(long *)(*(long *)(pbVar27 + 0x40) + 8), lVar53 != 0)) &&
         ((*(byte *)(lVar53 + (long)*(short *)(pbVar27 + 0x30) * 0x10 + 8) & 0xf) == 0)) {
        return 1;
      }
    }
    if (1 < *(byte *)((long)plVar55 + 0x10c)) {
      return 1;
    }
    pcVar39 = "true";
    if (*param_2 != '3') {
      pcVar39 = "false";
    }
    uVar40 = 0x10000000;
    if (*param_2 != '3') {
      uVar40 = 0x20000000;
    }
    *(char **)(param_2 + 8) = pcVar39;
    *param_2 = -0x57;
    *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | uVar40;
    lVar53 = puVar56[3];
    *(undefined4 *)(puVar56 + 4) = uVar29;
    if (lVar53 != 0) {
      lVar54 = *(long *)(lVar53 + 0x18);
      *(undefined4 *)(lVar53 + 0x20) = unaff_w19;
      if (lVar54 != 0) {
        lVar53 = *(long *)(lVar54 + 0x18);
        *(undefined4 *)(lVar54 + 0x20) = unaff_w21;
        if (lVar53 != 0) {
          lVar54 = *(long *)(lVar53 + 0x18);
          *(undefined4 *)(lVar53 + 0x20) = unaff_w24;
          if (lVar54 != 0) {
            lVar53 = *(long *)(lVar54 + 0x18);
            *(int *)(lVar54 + 0x20) = (int)plVar34;
            if (lVar53 != 0) {
              lVar54 = *(long *)(lVar53 + 0x18);
              *(undefined4 *)(lVar53 + 0x20) = unaff_w23;
              if (lVar54 != 0) {
                *(int *)(lVar54 + 0x20) = (int)pcVar23;
                if (*(long *)(lVar54 + 0x18) != 0) {
                  *(undefined4 *)(*(long *)(lVar54 + 0x18) + 0x20) = local_c8;
                }
              }
            }
          }
        }
      }
    }
    if (pbVar26 != (byte *)0x0) {
      sqlite3ExprDeleteNN(*plVar55);
    }
    param_2[0x10] = '\0';
    param_2[0x11] = '\0';
    param_2[0x12] = '\0';
    param_2[0x13] = '\0';
    param_2[0x14] = '\0';
    param_2[0x15] = '\0';
    param_2[0x16] = '\0';
    param_2[0x17] = '\0';
    return 1;
  case ';':
    pbVar27 = (byte *)0x0;
    param_2[0x2c] = -1;
    param_2[0x2d] = -1;
    param_2[0x2e] = -1;
    param_2[0x2f] = -1;
    local_138 = *plVar55;
    pbVar28 = *(byte **)(param_2 + 8);
    lVar53 = 0;
    pbVar26 = (byte *)0x0;
    goto LAB_010ad4f0;
  case 'K':
    lVar53 = puVar56[1];
    param_2[0] = -0x5a;
    param_2[1] = 'D';
    *(undefined8 *)(param_2 + 0x40) = *(undefined8 *)(lVar53 + 0x28);
    *(undefined4 *)(param_2 + 0x2c) = *(undefined4 *)(lVar53 + 0x48);
    *(short *)(param_2 + 0x30) = *(short *)(param_2 + 0x30) + -1;
    break;
  case -0x74:
    uVar40 = *(uint *)(puVar56 + 5);
    lVar53 = *(long *)(param_2 + 0x10);
    if ((uVar40 & 0x28) != 0) {
      if ((uVar40 >> 5 & 1) == 0) {
        if ((uVar40 >> 2 & 1) == 0) {
          pcVar23 = "partial index WHERE clauses";
          if ((uVar40 & 8) != 0) {
            pcVar23 = "generated columns";
          }
        }
        else {
          pcVar23 = "CHECK constraints";
        }
      }
      else {
        pcVar23 = "index expressions";
      }
      sqlite3ErrorMsg(plVar55,"%s prohibited in %s","the \".\" operator",pcVar23);
    }
    pcVar23 = *(char **)(param_2 + 0x18);
    if (*pcVar23 == ';') {
      pbVar26 = (byte *)0x0;
    }
    else {
      pbVar26 = *(byte **)(lVar53 + 8);
      lVar53 = *(long *)(pcVar23 + 0x10);
      pcVar23 = *(char **)(pcVar23 + 0x18);
    }
    pbVar27 = *(byte **)(lVar53 + 8);
    pbVar28 = *(byte **)(pcVar23 + 8);
    if ((1 < *(byte *)((long)plVar55 + 0x10c)) &&
       (plVar34 = (long *)plVar55[0x31], plVar34 != (long *)0x0)) {
      plVar37 = plVar34;
      do {
        if ((char *)*plVar37 == pcVar23) {
          *plVar37 = (long)param_2;
          break;
        }
        plVar37 = (long *)plVar37[3];
      } while (plVar37 != (long *)0x0);
      do {
        if (*plVar34 == lVar53) {
          *plVar34 = (long)(param_2 + 0x40);
          break;
        }
        plVar34 = (long *)plVar34[3];
      } while (plVar34 != (long *)0x0);
    }
    local_138 = *plVar55;
    param_2[0x2c] = -1;
    param_2[0x2d] = -1;
    param_2[0x2e] = -1;
    param_2[0x2f] = -1;
    if (pbVar26 == (byte *)0x0) {
      lVar53 = 0;
    }
    else if ((*(byte *)(puVar56 + 5) & 6) == 0) {
      uVar40 = *(uint *)(local_138 + 0x28);
      if (0 < (int)uVar40) {
        uVar20 = 0;
LAB_010ad230:
        pbVar32 = *(byte **)(*(long *)(local_138 + 0x20) + uVar20 * 0x20);
        pbVar31 = pbVar26;
        do {
          bVar11 = *pbVar32;
          if (bVar11 == *pbVar31) {
            if (bVar11 == 0) {
              lVar53 = *(long *)(*(long *)(local_138 + 0x20) + uVar20 * 0x20 + 0x18);
              goto LAB_010ad4a4;
            }
          }
          else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[*pbVar31]) goto LAB_010ad270;
          pbVar32 = pbVar32 + 1;
          pbVar31 = pbVar31 + 1;
        } while( true );
      }
      uVar20 = 0;
      lVar53 = 0;
LAB_010ad4a4:
      if ((uint)uVar20 == uVar40) goto LAB_010ad4ac;
    }
    else {
      lVar53 = 0;
      pbVar26 = (byte *)0x0;
    }
LAB_010ad4f0:
    local_128 = (uint *)(param_2 + 0x2c);
    bVar13 = pbVar27 == (byte *)0x0;
    piVar48 = (int *)0x0;
    iVar16 = 0;
    iVar19 = 0;
    plVar34 = (long *)(param_2 + 0x40);
    puVar50 = (uint *)(plVar55 + 0x15);
    local_12c = 0xffffffff;
    local_108 = puVar56;
LAB_010ad544:
    piVar30 = (int *)local_108[1];
    if (piVar30 == (int *)0x0) {
      iVar51 = 0;
LAB_010ad8a8:
      if (pbVar26 != (byte *)0x0) goto LAB_010adbf8;
      puVar49 = *(undefined8 **)puVar50;
      if (puVar49 != (undefined8 *)0x0) {
        cVar33 = *(char *)((long)plVar55 + 0xc4);
        if (*(char *)((long)plVar55 + 0xc5) == '\0') {
          if ((pbVar27 != (byte *)0x0) && (cVar33 != '\x7f')) {
            pbVar32 = &DAT_0100112c;
            pbVar31 = pbVar27;
            do {
              bVar11 = *pbVar32;
              if (bVar11 == *pbVar31) {
                if (bVar11 == 0) goto code_r0x010ad96c;
              }
              else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[*pbVar31]) break;
              pbVar32 = pbVar32 + 1;
              pbVar31 = pbVar31 + 1;
            } while( true );
          }
          if ((pbVar27 != (byte *)0x0) && (cVar33 != '~')) {
            pbVar32 = &DAT_010038cb;
            pbVar31 = pbVar27;
            do {
              bVar11 = *pbVar32;
              if (bVar11 == *pbVar31) {
                if (bVar11 == 0) goto code_r0x010ad9bc;
              }
              else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[*pbVar31]) break;
              pbVar32 = pbVar32 + 1;
              pbVar31 = pbVar31 + 1;
            } while( true );
          }
LAB_010ad9c4:
          puVar49 = (undefined8 *)0x0;
          goto joined_r0x010ad9c8;
        }
        if ((*(byte *)((long)local_108 + 0x29) >> 2 & 1) == 0) goto LAB_010ad9c4;
        if (pbVar27 != (byte *)0x0) {
          pbVar31 = (byte *)*puVar49;
          pbVar32 = pbVar27;
          do {
            uVar40 = (uint)*pbVar32;
            if (uVar40 == *pbVar31) {
              if (uVar40 == 0) break;
            }
            else if (sqlite3UpperToLower[uVar40] != sqlite3UpperToLower[(uint)*pbVar31])
            goto LAB_010ad9c4;
            pbVar32 = pbVar32 + 1;
            pbVar31 = pbVar31 + 1;
          } while( true );
        }
        local_12c = (uint)(cVar33 != '\x7f');
        goto LAB_010ad9d8;
      }
      goto joined_r0x010ad9c8;
    }
    iVar9 = *piVar30;
    if (0 < iVar9) {
      iVar25 = 0;
      iVar51 = 0;
      piVar30 = piVar30 + 2;
LAB_010ad5a8:
      puVar49 = *(undefined8 **)(piVar30 + 8);
      lVar54 = *(long *)(piVar30 + 10);
      if ((lVar54 == 0) || ((*(byte *)(lVar54 + 5) >> 3 & 1) == 0)) {
LAB_010ad6ac:
        if ((pbVar26 != (byte *)0x0) && (puVar49[0xc] != lVar53)) goto LAB_010ad598;
        if (pbVar27 != (byte *)0x0) {
          pbVar31 = *(byte **)(piVar30 + 6);
          pbVar32 = pbVar31;
          if (pbVar31 == (byte *)0x0) {
            pbVar32 = (byte *)*puVar49;
          }
          pbVar36 = pbVar27;
          do {
            bVar11 = *pbVar32;
            if (bVar11 == *pbVar36) {
              if (bVar11 == 0) goto code_r0x010ad704;
            }
            else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[*pbVar36])
            goto LAB_010ad598;
            pbVar32 = pbVar32 + 1;
            pbVar36 = pbVar36 + 1;
          } while( true );
        }
        goto joined_r0x010ad75c;
      }
      uVar40 = **(uint **)(lVar54 + 0x20);
      if ((int)uVar40 < 1) {
        bVar15 = true;
      }
      else {
        uVar20 = 0;
        bVar15 = false;
        puVar22 = *(uint **)(lVar54 + 0x20) + 2;
        do {
          iVar17 = sqlite3MatchEName(puVar22,pbVar28,pbVar27);
          if (iVar17 != 0) {
            iVar51 = iVar51 + 1;
            iVar19 = 2;
            bVar15 = true;
            *(short *)(param_2 + 0x30) = (short)uVar20;
            piVar48 = piVar30;
          }
          uVar20 = uVar20 + 1;
          puVar22 = puVar22 + 6;
        } while (uVar40 != uVar20);
        bVar15 = !bVar15;
      }
      if ((pbVar27 != (byte *)0x0) && (bVar15)) goto LAB_010ad6ac;
      goto LAB_010ad598;
    }
    iVar51 = 0;
LAB_010ad85c:
    if (piVar48 != (int *)0x0) {
      lVar53 = *(long *)(piVar48 + 8);
      local_12c = piVar48[0x10];
      *plVar34 = lVar53;
      bVar11 = *(byte *)(piVar48 + 0xf);
      *local_128 = local_12c;
      if ((bVar11 >> 3 & 1) != 0) {
        *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x100000;
      }
      lVar53 = *(long *)(lVar53 + 0x60);
    }
    if (iVar51 == 0) goto LAB_010ad8a8;
    goto LAB_010adbf8;
  case -0x65:
    uVar40 = *(uint *)(puVar56 + 5);
    if ((uVar40 & 0x2e) != 0) {
      if ((uVar40 >> 5 & 1) == 0) {
        if ((uVar40 >> 2 & 1) == 0) {
          pcVar23 = "partial index WHERE clauses";
          if ((uVar40 & 8) != 0) {
            pcVar23 = "generated columns";
          }
        }
        else {
          pcVar23 = "CHECK constraints";
        }
      }
      else {
        pcVar23 = "index expressions";
      }
      sqlite3ErrorMsg(plVar55,"%s prohibited in %s","parameters",pcVar23);
      *param_2 = 'x';
    }
    break;
  case -0x55:
    piVar48 = *(int **)(param_2 + 0x20);
    if (piVar48 == (int *)0x0) {
      iVar16 = 0;
    }
    else {
      iVar16 = *piVar48;
    }
    lVar53 = *plVar55;
    uVar10 = *(undefined1 *)(lVar53 + 0x60);
    if ((param_2[7] & 1U) == 0) {
      lVar54 = 0;
    }
    else {
      lVar54 = 0;
      if (*(char *)(*(long *)(param_2 + 0x40) + 0x20) != -0x5b) {
        lVar54 = *(long *)(param_2 + 0x40);
      }
    }
    s = *(c_char **)(param_2 + 8);
    uVar40 = *(uint *)(puVar56 + 5);
    if (s == (c_char *)0x0) {
      uVar41 = 0;
    }
    else {
      uVar21 = strlen(s);
      uVar41 = (uint)uVar21 & 0x3fffffff;
    }
    lVar53 = sqlite3FindFunction(lVar53,s,iVar16,uVar10,0);
    if (lVar53 == 0) {
      lVar53 = sqlite3FindFunction(*plVar55,s,0xfffffffe,uVar10,0);
      bVar14 = lVar53 == 0;
      bVar13 = false;
      bVar15 = !bVar14;
LAB_010ad3c4:
      if (1 < *(byte *)((long)plVar55 + 0x10c)) goto LAB_010ad3f0;
      if (((lVar53 == 0) || (lVar54 == 0)) || (*(long *)(lVar53 + 0x28) != 0)) {
        if (!bVar13) {
          if (!bVar15) {
            bVar13 = false;
LAB_010ade98:
            if (*(char *)(*plVar55 + 0xc5) != '\0') goto LAB_010adea8;
            pcVar23 = "no such function: %.*s";
            goto LAB_010ae1f8;
          }
          if (!bVar14) {
            bVar13 = false;
            goto LAB_010aded8;
          }
LAB_010adeb0:
          if ((param_2[7] & 1U) != 0) {
            sqlite3ErrorMsg(plVar55,"FILTER may not be used with non-aggregate %.*s()",uVar41,s);
            goto LAB_010ad468;
          }
          goto LAB_010ae238;
        }
        if ((((*(uint *)(puVar56 + 5) & 1) != 0) &&
            ((lVar54 != 0 || ((*(uint *)(lVar53 + 4) >> 0x10 & 1) == 0)))) &&
           ((lVar54 == 0 || ((*(uint *)(puVar56 + 5) >> 0xe & 1) != 0)))) {
          bVar13 = true;
          if (!bVar15) goto LAB_010ade98;
LAB_010adea8:
          if (!bVar14) {
LAB_010aded8:
            pcVar23 = "wrong number of arguments to function %.*s()";
            goto LAB_010ae1f8;
          }
          if (!bVar13) goto LAB_010adeb0;
          goto LAB_010ae218;
        }
        uVar18 = *(uint *)(lVar53 + 4) >> 0x10 & 1;
        if (lVar54 != 0) {
          uVar18 = 1;
        }
        pcVar23 = "window";
        if (uVar18 == 0) {
          pcVar23 = "aggregate";
        }
        sqlite3ErrorMsg(plVar55,"misuse of %s function %.*s()",pcVar23,uVar41,s);
LAB_010ad468:
        bVar13 = true;
        *(int *)((long)puVar56 + 0x24) = *(int *)((long)puVar56 + 0x24) + 1;
      }
      else {
        pcVar23 = "%.*s() may not be used as a window function";
LAB_010ae1f8:
        sqlite3ErrorMsg(plVar55,pcVar23,uVar41,s);
        *(int *)((long)puVar56 + 0x24) = *(int *)((long)puVar56 + 0x24) + 1;
        if (bVar13) {
LAB_010ae218:
          bVar13 = false;
          *(uint *)(puVar56 + 5) = *(uint *)(puVar56 + 5) & (lVar54 == 0 ^ 0xffffbfff);
        }
        else {
LAB_010ae238:
          bVar13 = true;
        }
      }
    }
    else {
      lVar52 = *(long *)(lVar53 + 0x20);
      bVar13 = lVar52 != 0;
      if ((*(byte *)(lVar53 + 5) >> 2 & 1) != 0) {
        *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x40000;
        if (iVar16 == 2) {
          iVar16 = exprProbability(*(undefined8 *)(piVar48 + 8));
          *(int *)(param_2 + 0x2c) = iVar16;
          if (iVar16 < 0) {
            sqlite3ErrorMsg(plVar55,
                            "second argument to likelihood() must be a constant between 0.0 and 1.0"
                           );
            *(int *)((long)puVar56 + 0x24) = *(int *)((long)puVar56 + 0x24) + 1;
          }
        }
        else {
          uVar29 = 0x800000;
          if (**(char **)(lVar53 + 0x38) != 'u') {
            uVar29 = 0x7800000;
          }
          *(undefined4 *)(param_2 + 0x2c) = uVar29;
        }
      }
      lVar35 = *plVar55;
      if (((*(code **)(lVar35 + 0x1f0) != (code *)0x0) && (*(char *)(lVar35 + 0xc5) == '\0')) &&
         (*(char *)((long)plVar55 + 0x10c) == '\0')) {
        uVar18 = (**(code **)(lVar35 + 0x1f0))
                           (*(undefined8 *)(lVar35 + 0x1f8),0x1f,0,*(undefined8 *)(lVar53 + 0x38),0,
                            plVar55[0x2a]);
        if (uVar18 == 1) {
          uVar29 = 0x17;
          pcVar23 = "not authorized";
        }
        else {
          if ((uVar18 & 0xfffffffd) == 0) {
            if (uVar18 != 0) goto LAB_010ae628;
            goto LAB_010ad2c4;
          }
          uVar29 = 1;
          pcVar23 = "authorizer malfunction";
        }
        sqlite3ErrorMsg(plVar55,pcVar23);
        uVar24 = *(undefined8 *)(lVar53 + 0x38);
        *(undefined4 *)(plVar55 + 3) = uVar29;
        sqlite3ErrorMsg(plVar55,"not authorized to use function: %s",uVar24);
        *(int *)((long)puVar56 + 0x24) = *(int *)((long)puVar56 + 0x24) + 1;
LAB_010ae628:
        *param_2 = 'x';
        return 1;
      }
LAB_010ad2c4:
      uVar18 = *(uint *)(lVar53 + 4);
      if ((uVar18 & 0x2800) != 0) {
        *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x80000;
      }
      uVar8 = *(uint *)(puVar56 + 5);
      if ((uVar18 >> 0xb & 1) == 0) {
        if ((uVar8 & 0x2a) != 0) {
          notValidImpl(plVar55,puVar56,"non-deterministic functions",0);
          uVar18 = *(uint *)(lVar53 + 4);
        }
      }
      else {
        param_2[2] = (byte)uVar8 & 0x2e;
        if ((uVar8 >> 0x12 & 1) != 0) {
          *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x40000000;
        }
      }
      if ((((uVar18 >> 0x12 & 1) == 0) || (*(char *)((long)plVar55 + 0x1e) != '\0')) ||
         ((*(byte *)(*plVar55 + 0x2c) >> 5 & 1) != 0)) {
        if (((uVar18 & 0x280000) != 0) && (*(byte *)((long)plVar55 + 0x10c) < 2)) {
          sqlite3ExprFunctionUsable(plVar55,param_2,lVar53);
        }
        bVar14 = true;
        bVar15 = true;
        goto LAB_010ad3c4;
      }
      bVar13 = lVar52 != 0;
      lVar53 = 0;
      if (*(byte *)((long)plVar55 + 0x10c) < 2) {
        bVar13 = false;
        bVar14 = true;
        goto LAB_010ade98;
      }
LAB_010ad3f0:
      bVar13 = (*(uint *)(param_2 + 4) & 0x1000000) == 0 && !bVar13;
    }
    if (piVar48 != (int *)0x0) {
      plVar34 = (long *)(piVar48 + 2);
      iVar16 = *piVar48;
      if (0 < iVar16) {
        for (; ((*plVar34 == 0 || (iVar19 = walkExpr(param_1), iVar19 == 0)) && (1 < iVar16));
            iVar16 = iVar16 + -1) {
          plVar34 = plVar34 + 3;
        }
      }
    }
    if (bVar13) {
      return 1;
    }
    if (lVar54 == 0) {
      *param_2 = -0x59;
      param_2[2] = '\0';
      if (((param_2[7] & 1U) != 0) && (*(long *)(*(long *)(param_2 + 0x40) + 0x48) != 0)) {
        walkExpr(param_1);
      }
      if (puVar56 != (undefined8 *)0x0) {
        puVar49 = puVar56;
        do {
          uStack_b8 = puVar49[1];
          local_80 = 0;
          local_b0 = 0;
          local_a8 = (undefined8 *)0x0;
          local_a0 = 0;
          local_c0 = *plVar55;
          piVar48 = *(int **)(param_2 + 0x20);
          pcStack_98 = exprRefToSrcList;
          pcStack_90 = selectRefEnter;
          local_88 = selectRefLeave;
          plStack_78 = &local_c0;
          if ((piVar48 != (int *)0x0) && (iVar16 = *piVar48, 0 < iVar16)) {
            plVar34 = (long *)(piVar48 + 2);
            for (; ((*plVar34 == 0 || (iVar19 = walkExpr(&local_a0), iVar19 == 0)) && (1 < iVar16));
                iVar16 = iVar16 + -1) {
              plVar34 = plVar34 + 3;
            }
          }
          if (((param_2[7] & 1U) != 0) && (*(long *)(*(long *)(param_2 + 0x40) + 0x48) != 0)) {
            walkExpr(&local_a0);
          }
          puVar38 = local_a8;
          if (local_a8 != (undefined8 *)0x0) {
            lVar54 = *plVar55;
            if (lVar54 == 0) {
LAB_010ae408:
              if (sqlite3Config != 0) {
                iVar16 = (*DAT_01118580)(local_a8);
                sqlite3Stat = sqlite3Stat - iVar16;
                DAT_0111a540 = DAT_0111a540 + -1;
              }
              (*DAT_01118570)(puVar38);
            }
            else if (*(long *)(lVar54 + 0x2f8) == 0) {
              if (*(undefined8 **)(lVar54 + 0x1e8) <= local_a8) goto LAB_010ae408;
              if (local_a8 < *(undefined8 **)(lVar54 + 0x1d8)) {
                if (local_a8 < *(undefined8 **)(lVar54 + 0x1e0)) goto LAB_010ae408;
                uVar24 = *(undefined8 *)(lVar54 + 0x1c0);
                *(undefined8 **)(lVar54 + 0x1c0) = local_a8;
                *local_a8 = uVar24;
              }
              else {
                uVar24 = *(undefined8 *)(lVar54 + 0x1d0);
                *(undefined8 **)(lVar54 + 0x1d0) = local_a8;
                *local_a8 = uVar24;
              }
            }
            else {
              measureAllocationSize(lVar54,local_a8);
            }
          }
          if ((local_80._4_2_ == 0) || ((local_80 & 0x100000000) != 0)) {
            if (lVar53 != 0) {
              *(uint *)(puVar49 + 5) =
                   *(uint *)(lVar53 + 4) & 0x8001000 ^ 0x8000010 | *(uint *)(puVar49 + 5);
            }
            break;
          }
          puVar49 = (undefined8 *)puVar49[3];
          param_2[2] = param_2[2] + '\x01';
        } while (puVar49 != (undefined8 *)0x0);
      }
    }
    else {
      lVar52 = puVar56[6];
      if (*(byte *)((long)plVar55 + 0x10c) < 2) {
        if (lVar52 == 0) {
          uVar24 = 0;
        }
        else {
          uVar24 = *(undefined8 *)(lVar52 + 0x78);
        }
        sqlite3WindowUpdate(plVar55,uVar24,lVar54,lVar53);
        if (*(char *)(*plVar55 + 99) != '\0') break;
      }
      sqlite3WalkExprList(param_1,*(undefined8 *)(lVar54 + 0x10));
      sqlite3WalkExprList(param_1,*(undefined8 *)(lVar54 + 0x18));
      if (*(long *)(lVar54 + 0x48) != 0) {
        walkExpr(param_1);
      }
      sqlite3WindowLink(lVar52,lVar54);
      *(uint *)(puVar56 + 5) = *(uint *)(puVar56 + 5) | 0x8000;
    }
    *(uint *)(puVar56 + 5) = *(uint *)(puVar56 + 5) | uVar40 & 0x4001;
    return 1;
  }
  if ((int)plVar55[6] != 0) {
    return 2;
  }
  uVar40 = 0;
  if (*(char *)(*plVar55 + 99) != '\0') {
    uVar40 = 2;
  }
  return (ulong)uVar40;
LAB_010ad270:
  uVar20 = uVar20 + 1;
  if (uVar20 == uVar40) goto code_r0x010ad27c;
  goto LAB_010ad230;
code_r0x010ad27c:
  lVar53 = 0;
LAB_010ad4ac:
  lVar54 = 0;
  do {
    bVar11 = (&DAT_01002ed9)[lVar54];
    if (bVar11 == pbVar26[lVar54]) {
      if (bVar11 == 0) break;
    }
    else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[pbVar26[lVar54]]) goto LAB_010ad4f0;
    lVar54 = lVar54 + 1;
  } while( true );
  lVar53 = (*(undefined8 **)(local_138 + 0x20))[3];
  pbVar26 = (byte *)**(undefined8 **)(local_138 + 0x20);
  goto LAB_010ad4f0;
code_r0x010ad704:
  if ((pbVar31 != (byte *)0x0) && (1 < *(byte *)((long)plVar55 + 0x10c))) {
    for (puVar38 = (undefined8 *)plVar55[0x31]; puVar38 != (undefined8 *)0x0;
        puVar38 = (undefined8 *)puVar38[3]) {
      if ((long *)*puVar38 == plVar34) {
        *puVar38 = 0;
        break;
      }
    }
  }
joined_r0x010ad75c:
  if ((pbVar28 == (byte *)0x0) || (bVar11 = *pbVar28, bVar11 == 0)) {
    cVar33 = '\0';
  }
  else {
    cVar33 = '\0';
    pbVar32 = pbVar28;
    do {
      pbVar32 = pbVar32 + 1;
      uVar20 = (ulong)bVar11;
      bVar11 = *pbVar32;
      cVar33 = sqlite3UpperToLower[uVar20] + cVar33;
    } while (bVar11 != 0);
  }
  piVar57 = piVar48;
  if (0 < *(short *)((long)puVar49 + 0x36)) {
    puVar38 = (undefined8 *)puVar49[1];
    iVar17 = 0;
LAB_010ad78c:
    if (*(char *)((long)puVar38 + 0xb) == cVar33) {
      pbVar32 = (byte *)*puVar38;
      pbVar31 = pbVar28;
      do {
        bVar11 = *pbVar32;
        if (bVar11 == *pbVar31) {
          if (bVar11 == 0) goto code_r0x010ad7d0;
        }
        else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[*pbVar31]) break;
        pbVar32 = pbVar32 + 1;
        pbVar31 = pbVar31 + 1;
      } while( true );
    }
    goto LAB_010ad77c;
  }
LAB_010ad594:
  piVar48 = piVar57;
  if (iVar51 == 0) {
    piVar48 = piVar30;
    if ((*(uint *)(puVar49 + 6) & 0x200) != 0) {
      piVar48 = piVar57;
    }
    iVar19 = ((*(uint *)(puVar49 + 6) & 0x200) >> 9 ^ 1) + iVar19;
  }
LAB_010ad598:
  iVar25 = iVar25 + 1;
  piVar30 = piVar30 + 0x1c;
  if (iVar25 == iVar9) goto LAB_010ad85c;
  goto LAB_010ad5a8;
code_r0x010ad7d0:
  if (iVar51 == 1) {
    if ((*(byte *)(piVar30 + 0xf) >> 2 & 1) != 0) {
LAB_010ad77c:
      iVar17 = iVar17 + 1;
      puVar38 = puVar38 + 2;
      if (iVar17 == *(short *)((long)puVar49 + 0x36)) goto LAB_010ad594;
      goto LAB_010ad78c;
    }
    plVar37 = *(long **)(piVar30 + 0x14);
    if ((plVar37 != (long *)0x0) && (0 < (int)*(uint *)(plVar37 + 1))) {
      uVar20 = 0;
LAB_010ad7fc:
      pbVar32 = *(byte **)(*plVar37 + uVar20 * 0x10);
      pbVar31 = pbVar28;
      do {
        bVar11 = *pbVar32;
        if (bVar11 == *pbVar31) {
          if (bVar11 == 0) goto LAB_010ad77c;
        }
        else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[*pbVar31]) goto LAB_010ad83c;
        pbVar32 = pbVar32 + 1;
        pbVar31 = pbVar31 + 1;
      } while( true );
    }
  }
LAB_010ad578:
  iVar51 = iVar51 + 1;
  if (iVar17 == *(short *)((long)puVar49 + 0x34)) {
    iVar17 = -1;
  }
  *(short *)(param_2 + 0x30) = (short)iVar17;
  piVar57 = piVar30;
  goto LAB_010ad594;
LAB_010ad83c:
  uVar20 = uVar20 + 1;
  if (uVar20 == *(uint *)(plVar37 + 1)) goto LAB_010ad578;
  goto LAB_010ad7fc;
code_r0x010ad96c:
  local_12c = 1;
  goto LAB_010ad9d8;
code_r0x010ad9bc:
  local_12c = 0;
LAB_010ad9d8:
  *local_128 = local_12c;
joined_r0x010ad9c8:
  if (((pbVar27 != (byte *)0x0) && ((*(uint *)(local_108 + 5) >> 9 & 1) != 0)) &&
     (local_108[2] != 0)) {
    pcVar23 = "excluded";
    pbVar32 = pbVar27;
    do {
      bVar11 = *pcVar23;
      if (bVar11 == *pbVar32) {
        if (bVar11 == 0) goto code_r0x010ada34;
      }
      else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[*pbVar32]) break;
      pcVar23 = pcVar23 + 1;
      pbVar32 = pbVar32 + 1;
    } while( true );
  }
LAB_010ada50:
  if (puVar49 == (undefined8 *)0x0) {
    iVar51 = 0;
  }
  else {
    if ((pbVar28 == (byte *)0x0) || (bVar11 = *pbVar28, bVar11 == 0)) {
      cVar33 = '\0';
    }
    else {
      cVar33 = '\0';
      pbVar32 = pbVar28;
      do {
        pbVar32 = pbVar32 + 1;
        uVar20 = (ulong)bVar11;
        bVar11 = *pbVar32;
        cVar33 = sqlite3UpperToLower[uVar20] + cVar33;
      } while (bVar11 != 0);
    }
    uVar40 = (uint)*(short *)((long)puVar49 + 0x36);
    lVar53 = puVar49[0xc];
    puVar38 = (undefined8 *)puVar49[1];
    if (0 < *(short *)((long)puVar49 + 0x36)) {
      uVar41 = 0;
      puVar43 = puVar38;
      do {
        if (*(char *)((long)puVar43 + 0xb) == cVar33) {
          pbVar32 = (byte *)*puVar43;
          pbVar31 = pbVar28;
          do {
            bVar11 = *pbVar32;
            if (bVar11 == *pbVar31) {
              if (bVar11 == 0) {
                if (uVar41 == (int)*(short *)((long)puVar49 + 0x34)) {
                  uVar41 = 0xffffffff;
                }
                if ((int)uVar41 < (int)uVar40) goto LAB_010adbe8;
                goto LAB_010adb28;
              }
            }
            else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[*pbVar31]) break;
            pbVar32 = pbVar32 + 1;
            pbVar31 = pbVar31 + 1;
          } while( true );
        }
        uVar41 = uVar41 + 1;
        puVar43 = puVar43 + 2;
      } while (uVar41 != uVar40);
      uVar41 = uVar40;
LAB_010adb28:
      pbVar31 = &DAT_010043d2;
      pbVar32 = pbVar28;
      do {
        uVar18 = (uint)*pbVar32;
        if (uVar18 == *pbVar31) {
          if (uVar18 == 0) goto LAB_010adbdc;
        }
        else if (sqlite3UpperToLower[uVar18] != sqlite3UpperToLower[(uint)*pbVar31])
        goto code_r0x010adb64;
        pbVar32 = pbVar32 + 1;
        pbVar31 = pbVar31 + 1;
      } while( true );
    }
    uVar41 = 0;
    if ((int)uVar40 < 1) goto LAB_010adb28;
LAB_010adbe8:
    if ((int)uVar41 < (int)uVar40) {
      uVar12 = (ushort)uVar41;
      if (local_12c == 2) {
        if (1 < *(byte *)((long)plVar55 + 0x10c)) {
          *(ushort *)(param_2 + 0x30) = uVar12;
          iVar51 = 1;
          cVar33 = -0x5a;
          *(undefined8 **)(param_2 + 0x40) = puVar49;
          goto LAB_010aeb4c;
        }
        uVar72 = uVar12;
        if (((uVar41 >> 0xf & 1) != 0) || ((*(uint *)(puVar49 + 6) >> 5 & 1) == 0))
        goto LAB_010aeb34;
        uVar40 = uVar41 & 0x7fff;
        uVar20 = (ulong)uVar40;
        if ((uVar41 & 0xffff) == 0) {
          uVar72 = 0;
          goto LAB_010aeb1c;
        }
        if (uVar40 < 5) {
          lVar54 = 0;
          uVar72 = 0;
          goto LAB_010aeaf8;
        }
        if (uVar40 < 0x11) {
          lVar54 = 0;
          uVar72 = 0;
          goto LAB_010aea94;
        }
        uVar24 = 0;
        uVar63 = 0;
        uVar69 = 0;
        uVar75 = 0;
        puVar45 = (ushort *)((long)puVar38 + 0x8e);
        uVar7 = 0x10;
        if ((uVar41 & 0xf) != 0) {
          uVar7 = uVar20 & 0xf;
        }
        uVar46 = (ulong)(uVar41 & 0x7fff);
        lVar54 = uVar20 - uVar7;
        do {
          uVar46 = uVar46 - 0x10;
          uVar72 = *puVar45;
          puVar2 = puVar45 + 8;
          puVar47 = puVar45 + 0x10;
          puVar3 = puVar45 + 0x18;
          puVar1 = puVar45 + 0x20;
          puVar4 = puVar45 + 0x28;
          puVar5 = puVar45 + 0x30;
          puVar6 = puVar45 + 0x38;
          sVar58 = (ushort)(~(byte)(puVar45[-0x40] >> 5) & 1) + (short)uVar24;
          sVar59 = (ushort)(~((byte)puVar45[-0x38] >> 5) & 1) + (short)((ulong)uVar24 >> 0x10);
          sVar60 = (ushort)(~((byte)puVar45[-0x30] >> 5) & 1) + (short)((ulong)uVar24 >> 0x20);
          sVar61 = (ushort)(~(byte)(puVar45[-0x28] >> 5) & 1) + (short)((ulong)uVar24 >> 0x30);
          uVar24 = CONCAT26(sVar61,CONCAT24(sVar60,CONCAT22(sVar59,sVar58)));
          sVar62 = (ushort)(~(byte)(puVar45[-0x20] >> 5) & 1) + (short)uVar63;
          sVar64 = (ushort)(~((byte)puVar45[-0x18] >> 5) & 1) + (short)((ulong)uVar63 >> 0x10);
          sVar65 = (ushort)(~((byte)puVar45[-0x10] >> 5) & 1) + (short)((ulong)uVar63 >> 0x20);
          sVar66 = (ushort)(~((byte)puVar45[-8] >> 5) & 1) + (short)((ulong)uVar63 >> 0x30);
          uVar63 = CONCAT26(sVar66,CONCAT24(sVar65,CONCAT22(sVar64,sVar62)));
          puVar45 = puVar45 + 0x80;
          sVar67 = (ushort)(~(byte)(uVar72 >> 5) & 1) + (short)uVar69;
          sVar70 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)((ulong)uVar69 >> 0x10);
          sVar71 = (ushort)(~(byte)(*puVar47 >> 5) & 1) + (short)((ulong)uVar69 >> 0x20);
          sVar73 = (ushort)(~(byte)(*puVar3 >> 5) & 1) + (short)((ulong)uVar69 >> 0x30);
          uVar69 = CONCAT26(sVar73,CONCAT24(sVar71,CONCAT22(sVar70,sVar67)));
          sVar74 = (ushort)(~(byte)(*puVar1 >> 5) & 1) + (short)uVar75;
          sVar76 = (ushort)(~(byte)(*puVar4 >> 5) & 1) + (short)((ulong)uVar75 >> 0x10);
          sVar77 = (ushort)(~(byte)(*puVar5 >> 5) & 1) + (short)((ulong)uVar75 >> 0x20);
          sVar78 = (ushort)(~(byte)(*puVar6 >> 5) & 1) + (short)((ulong)uVar75 >> 0x30);
          uVar75 = CONCAT26(sVar78,CONCAT24(sVar77,CONCAT22(sVar76,sVar74)));
        } while (uVar7 != uVar46);
        uVar72 = sVar67 + sVar58 + sVar70 + sVar59 + sVar71 + sVar60 + sVar73 + sVar61 +
                 sVar74 + sVar62 + sVar76 + sVar64 + sVar77 + sVar65 + sVar78 + sVar66;
        if (4 < uVar7) {
LAB_010aea94:
          uVar46 = (ulong)uVar72;
          uVar7 = 4;
          if ((uVar41 & 3) != 0) {
            uVar7 = uVar20 & 3;
          }
          lVar52 = lVar54 * 0x10;
          lVar35 = uVar7 + lVar54;
          lVar54 = uVar20 - uVar7;
          lVar35 = lVar35 - uVar20;
          puVar45 = (ushort *)((long)puVar38 + lVar52 + 0x2e);
          do {
            puVar1 = puVar45 + -0x10;
            puVar47 = puVar45 + -8;
            lVar35 = lVar35 + 4;
            puVar2 = puVar45 + 8;
            uVar72 = *puVar45;
            puVar45 = puVar45 + 0x20;
            uVar68 = CONCAT14(~(byte)(uVar72 >> 5),
                              (uint)(CONCAT12(~(byte)(*puVar47 >> 5),
                                              (ushort)(~(byte)(*puVar1 >> 5) & 1)) & 0x1ffff)) &
                     0x1ffffffff;
            sVar58 = (short)uVar68 + (short)uVar46;
            sVar59 = (short)(uVar68 >> 0x10) + (short)(uVar46 >> 0x10);
            sVar60 = (ushort)(byte)(uVar68 >> 0x20) + (short)(uVar46 >> 0x20);
            sVar61 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)(uVar46 >> 0x30);
            uVar46 = CONCAT26(sVar61,CONCAT24(sVar60,CONCAT22(sVar59,sVar58)));
          } while (lVar35 != 0);
          uVar72 = sVar58 + sVar59 + sVar60 + sVar61;
        }
LAB_010aeaf8:
        lVar52 = uVar20 - lVar54;
        puVar45 = (ushort *)((long)puVar38 + lVar54 * 0x10 + 0xe);
        do {
          lVar52 = lVar52 + -1;
          uVar72 = ((*puVar45 >> 5 ^ 0xffff) & 1) + uVar72;
          puVar45 = puVar45 + 8;
        } while (lVar52 != 0);
LAB_010aeb1c:
        if ((*(ushort *)((long)puVar38 + uVar20 * 0x10 + 0xe) >> 5 & 1) != 0) {
          uVar72 = (uVar12 - uVar72) + *(short *)(puVar49 + 7);
        }
LAB_010aeb34:
        uVar40 = *(int *)(local_108[2] + 0x48) + (int)(short)uVar72;
      }
      else {
        *plVar34 = (long)puVar49;
        if (*(char *)((long)plVar55 + 0xc5) == '\0') {
          *(ushort *)(param_2 + 0x30) = uVar12;
          if ((int)uVar41 < 0) {
            param_2[1] = 'D';
          }
          else {
            uVar40 = 1 << (ulong)(uVar41 & 0x1f);
            if (0x1f < uVar41) {
              uVar40 = 0xffffffff;
            }
            if (local_12c == 0) {
              *(uint *)((long)plVar55 + 0xbc) = *(uint *)((long)plVar55 + 0xbc) | uVar40;
            }
            else {
              *(uint *)(plVar55 + 0x18) = *(uint *)(plVar55 + 0x18) | uVar40;
            }
          }
          iVar51 = 1;
          cVar33 = 'M';
          goto LAB_010aeb4c;
        }
        uVar72 = uVar12;
        if (((uVar41 >> 0xf & 1) != 0) || ((*(uint *)(puVar49 + 6) >> 5 & 1) == 0))
        goto LAB_010ae9a4;
        lVar54 = puVar49[1];
        uVar40 = uVar41 & 0x7fff;
        uVar20 = (ulong)uVar40;
        if ((uVar41 & 0xffff) == 0) {
          uVar72 = 0;
          goto LAB_010ae98c;
        }
        if (uVar40 < 5) {
          lVar52 = 0;
          uVar72 = 0;
          goto LAB_010ae968;
        }
        if (uVar40 < 0x11) {
          lVar52 = 0;
          uVar72 = 0;
          goto LAB_010ae904;
        }
        uVar24 = 0;
        uVar63 = 0;
        uVar69 = 0;
        uVar75 = 0;
        puVar45 = (ushort *)(lVar54 + 0x8e);
        uVar7 = 0x10;
        if ((uVar41 & 0xf) != 0) {
          uVar7 = uVar20 & 0xf;
        }
        uVar46 = (ulong)(uVar41 & 0x7fff);
        lVar52 = uVar20 - uVar7;
        do {
          uVar46 = uVar46 - 0x10;
          uVar72 = *puVar45;
          puVar2 = puVar45 + 8;
          puVar47 = puVar45 + 0x10;
          puVar3 = puVar45 + 0x18;
          puVar1 = puVar45 + 0x20;
          puVar4 = puVar45 + 0x28;
          puVar5 = puVar45 + 0x30;
          puVar6 = puVar45 + 0x38;
          sVar58 = (ushort)(~(byte)(puVar45[-0x40] >> 5) & 1) + (short)uVar24;
          sVar59 = (ushort)(~((byte)puVar45[-0x38] >> 5) & 1) + (short)((ulong)uVar24 >> 0x10);
          sVar60 = (ushort)(~((byte)puVar45[-0x30] >> 5) & 1) + (short)((ulong)uVar24 >> 0x20);
          sVar61 = (ushort)(~(byte)(puVar45[-0x28] >> 5) & 1) + (short)((ulong)uVar24 >> 0x30);
          uVar24 = CONCAT26(sVar61,CONCAT24(sVar60,CONCAT22(sVar59,sVar58)));
          sVar62 = (ushort)(~(byte)(puVar45[-0x20] >> 5) & 1) + (short)uVar63;
          sVar64 = (ushort)(~((byte)puVar45[-0x18] >> 5) & 1) + (short)((ulong)uVar63 >> 0x10);
          sVar65 = (ushort)(~((byte)puVar45[-0x10] >> 5) & 1) + (short)((ulong)uVar63 >> 0x20);
          sVar66 = (ushort)(~((byte)puVar45[-8] >> 5) & 1) + (short)((ulong)uVar63 >> 0x30);
          uVar63 = CONCAT26(sVar66,CONCAT24(sVar65,CONCAT22(sVar64,sVar62)));
          puVar45 = puVar45 + 0x80;
          sVar67 = (ushort)(~(byte)(uVar72 >> 5) & 1) + (short)uVar69;
          sVar70 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)((ulong)uVar69 >> 0x10);
          sVar71 = (ushort)(~(byte)(*puVar47 >> 5) & 1) + (short)((ulong)uVar69 >> 0x20);
          sVar73 = (ushort)(~(byte)(*puVar3 >> 5) & 1) + (short)((ulong)uVar69 >> 0x30);
          uVar69 = CONCAT26(sVar73,CONCAT24(sVar71,CONCAT22(sVar70,sVar67)));
          sVar74 = (ushort)(~(byte)(*puVar1 >> 5) & 1) + (short)uVar75;
          sVar76 = (ushort)(~(byte)(*puVar4 >> 5) & 1) + (short)((ulong)uVar75 >> 0x10);
          sVar77 = (ushort)(~(byte)(*puVar5 >> 5) & 1) + (short)((ulong)uVar75 >> 0x20);
          sVar78 = (ushort)(~(byte)(*puVar6 >> 5) & 1) + (short)((ulong)uVar75 >> 0x30);
          uVar75 = CONCAT26(sVar78,CONCAT24(sVar77,CONCAT22(sVar76,sVar74)));
        } while (uVar7 != uVar46);
        uVar72 = sVar67 + sVar58 + sVar70 + sVar59 + sVar71 + sVar60 + sVar73 + sVar61 +
                 sVar74 + sVar62 + sVar76 + sVar64 + sVar77 + sVar65 + sVar78 + sVar66;
        if (4 < uVar7) {
LAB_010ae904:
          uVar46 = (ulong)uVar72;
          uVar7 = 4;
          if ((uVar41 & 3) != 0) {
            uVar7 = uVar20 & 3;
          }
          lVar35 = lVar52 * 0x10;
          lVar44 = uVar7 + lVar52;
          lVar52 = uVar20 - uVar7;
          lVar44 = lVar44 - uVar20;
          puVar45 = (ushort *)(lVar54 + lVar35 + 0x2e);
          do {
            puVar1 = puVar45 + -0x10;
            puVar47 = puVar45 + -8;
            lVar44 = lVar44 + 4;
            puVar2 = puVar45 + 8;
            uVar72 = *puVar45;
            puVar45 = puVar45 + 0x20;
            uVar68 = CONCAT14(~(byte)(uVar72 >> 5),
                              (uint)(CONCAT12(~(byte)(*puVar47 >> 5),
                                              (ushort)(~(byte)(*puVar1 >> 5) & 1)) & 0x1ffff)) &
                     0x1ffffffff;
            sVar58 = (short)uVar68 + (short)uVar46;
            sVar59 = (short)(uVar68 >> 0x10) + (short)(uVar46 >> 0x10);
            sVar60 = (ushort)(byte)(uVar68 >> 0x20) + (short)(uVar46 >> 0x20);
            sVar61 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)(uVar46 >> 0x30);
            uVar46 = CONCAT26(sVar61,CONCAT24(sVar60,CONCAT22(sVar59,sVar58)));
          } while (lVar44 != 0);
          uVar72 = sVar58 + sVar59 + sVar60 + sVar61;
        }
LAB_010ae968:
        lVar35 = uVar20 - lVar52;
        puVar45 = (ushort *)(lVar54 + lVar52 * 0x10 + 0xe);
        do {
          lVar35 = lVar35 + -1;
          uVar72 = ((*puVar45 >> 5 ^ 0xffff) & 1) + uVar72;
          puVar45 = puVar45 + 8;
        } while (lVar35 != 0);
LAB_010ae98c:
        if ((*(ushort *)(lVar54 + uVar20 * 0x10 + 0xe) >> 5 & 1) != 0) {
          uVar72 = (uVar12 - uVar72) + *(short *)(puVar49 + 7);
        }
LAB_010ae9a4:
        uVar40 = *(int *)(local_108 + 2) +
                 local_12c + local_12c * (int)*(short *)((long)puVar49 + 0x36) + (int)(short)uVar72
                 + 1;
      }
      iVar51 = 1;
      cVar33 = -0x51;
      *local_128 = uVar40;
LAB_010aeb4c:
      uVar40 = *(uint *)(param_2 + 4);
      if ((uVar40 & 0x804000) == 0) {
        if (*(long *)(param_2 + 0x10) != 0) {
          sqlite3ExprDeleteNN(local_138);
        }
        param_2[0x10] = '\0';
        param_2[0x11] = '\0';
        param_2[0x12] = '\0';
        param_2[0x13] = '\0';
        param_2[0x14] = '\0';
        param_2[0x15] = '\0';
        param_2[0x16] = '\0';
        param_2[0x17] = '\0';
        if (*(long *)(param_2 + 0x18) != 0) {
          sqlite3ExprDeleteNN(local_138);
        }
        uVar40 = *(uint *)(param_2 + 4);
        param_2[0x18] = '\0';
        param_2[0x19] = '\0';
        param_2[0x1a] = '\0';
        param_2[0x1b] = '\0';
        param_2[0x1c] = '\0';
        param_2[0x1d] = '\0';
        param_2[0x1e] = '\0';
        param_2[0x1f] = '\0';
      }
      *param_2 = cVar33;
      *(uint *)(param_2 + 4) = uVar40 | 0x800000;
      if (iVar51 != 1) {
        return 2;
      }
LAB_010aebac:
      if ((*(long *)(*plVar55 + 0x1f0) != 0) &&
         (((cVar33 = *param_2, cVar33 == -0x5a || (cVar33 == 'M')) && (lVar53 != 0)))) {
        iVar16 = -1;
        plVar34 = (long *)(*(long *)(*plVar55 + 0x20) + 0x18);
        do {
          lVar54 = *plVar34;
          iVar16 = iVar16 + 1;
          plVar34 = plVar34 + 4;
        } while (lVar54 != lVar53);
        if (cVar33 == 'M') {
LAB_010aebf8:
          puVar49 = *(undefined8 **)puVar50;
          if (puVar49 != (undefined8 *)0x0) {
            lVar53 = (long)*(short *)(param_2 + 0x30);
            if ((*(short *)(param_2 + 0x30) < 0) &&
               (lVar53 = (long)*(short *)((long)puVar49 + 0x34), lVar53 < 0)) {
              pcVar23 = "ROWID";
            }
            else {
              pcVar23 = *(char **)(puVar49[1] + lVar53 * 0x10);
            }
            iVar16 = sqlite3AuthReadCol(plVar55,*puVar49,pcVar23,iVar16);
            if (iVar16 == 2) {
              *param_2 = 'x';
            }
          }
        }
        else {
          uVar40 = *(uint *)local_108[1];
          uVar20 = (ulong)uVar40;
          if (0 < (int)uVar40) {
            puVar50 = (uint *)local_108[1] + 10;
            do {
              if (*local_128 == puVar50[8]) goto LAB_010aebf8;
              uVar20 = uVar20 - 1;
              puVar50 = puVar50 + 0x1c;
            } while (uVar20 != 0);
          }
        }
      }
      *(int *)(puVar56 + 4) = *(int *)(puVar56 + 4) + 1;
      while (puVar56 != local_108) {
        puVar56 = (undefined8 *)puVar56[3];
        *(int *)(puVar56 + 4) = *(int *)(puVar56 + 4) + 1;
      }
      return 1;
    }
    iVar51 = 0;
    iVar19 = iVar19 + 1;
  }
LAB_010adbf8:
  bVar15 = piVar48 != (int *)0x0;
  if (((iVar51 == 0) && (iVar19 == 1)) && (piVar48 != (int *)0x0)) {
    uVar40 = *(uint *)(local_108 + 5);
    if ((uVar40 & 0x28) == 0) {
      pbVar31 = &DAT_010043d2;
      pbVar32 = pbVar28;
      do {
        uVar41 = (uint)*pbVar32;
        if (uVar41 == *pbVar31) {
          if (uVar41 == 0) goto LAB_010adcf0;
        }
        else if (sqlite3UpperToLower[uVar41] != sqlite3UpperToLower[(uint)*pbVar31])
        goto code_r0x010adc60;
        pbVar32 = pbVar32 + 1;
        pbVar31 = pbVar31 + 1;
      } while( true );
    }
LAB_010adcfc:
    iVar19 = 1;
  }
  else {
    if (iVar51 != 0) {
      if (iVar51 == 1) goto LAB_010ae130;
      pcVar23 = "ambiguous column name";
      goto joined_r0x010ae7f4;
    }
    uVar40 = *(uint *)(local_108 + 5);
  }
  if ((pbVar27 == (byte *)0x0) && ((uVar40 >> 7 & 1) != 0)) {
    puVar22 = (uint *)local_108[2];
    if (0 < (int)*puVar22) {
      uVar20 = 0;
      do {
        puVar42 = puVar22 + uVar20 * 6 + 2;
        if ((*(byte *)((long)puVar42 + 0x11) & 3) == 0) {
          pbVar32 = *(byte **)(puVar42 + 2);
          if (pbVar32 == (byte *)0x0) {
            if (pbVar28 == (byte *)0x0) {
LAB_010add8c:
              pcVar23 = *(char **)puVar42;
              if (((uVar40 & 1) == 0) && ((*(uint *)(pcVar23 + 4) >> 4 & 1) != 0)) {
                pcVar23 = "misuse of aliased aggregate %s";
LAB_010adda4:
                sqlite3ErrorMsg(plVar55,pcVar23,pbVar32);
                return 2;
              }
              if (((*(uint *)(pcVar23 + 4) >> 0xf & 1) != 0) &&
                 ((local_108 != puVar56 || ((uVar40 >> 0xe & 1) == 0)))) {
                pcVar23 = "misuse of aliased window function %s";
                goto LAB_010adda4;
              }
              cVar33 = *pcVar23;
              if (cVar33 == -0x51) {
                cVar33 = pcVar23[2];
              }
              if (cVar33 == -0x50) {
LAB_010addf0:
                if (**(int **)(pcVar23 + 0x20) != 1) {
                  sqlite3ErrorMsg(plVar55,"row value misused");
                  return 2;
                }
              }
              else if (cVar33 == -0x77) {
                pcVar23 = *(char **)(pcVar23 + 0x20);
                goto LAB_010addf0;
              }
              resolveAlias(plVar55,puVar22,uVar20,param_2,iVar16);
              if ((*(byte *)((long)plVar55 + 0x10c) < 2) ||
                 (puVar49 = (undefined8 *)plVar55[0x31], puVar49 == (undefined8 *)0x0))
              goto LAB_010aebac;
              goto LAB_010ade24;
            }
          }
          else if (pbVar28 != (byte *)0x0) {
            pbVar36 = pbVar28;
            pbVar31 = pbVar32;
            do {
              bVar11 = *pbVar31;
              if (bVar11 == *pbVar36) {
                if (bVar11 == 0) goto LAB_010add8c;
              }
              else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[*pbVar36]) break;
              pbVar31 = pbVar31 + 1;
              pbVar36 = pbVar36 + 1;
            } while( true );
          }
        }
        uVar20 = uVar20 + 1;
      } while (uVar20 != *puVar22);
    }
  }
  local_108 = (undefined8 *)local_108[3];
  iVar16 = iVar16 + 1;
  if (local_108 == (undefined8 *)0x0) goto LAB_010ade60;
  goto LAB_010ad544;
code_r0x010ada34:
  puVar49 = *(undefined8 **)(*(long *)(local_108[2] + 0x40) + 0x28);
  local_12c = 2;
  *local_128 = 2;
  goto LAB_010ada50;
code_r0x010adb64:
  pcVar23 = "ROWID";
  pbVar32 = pbVar28;
  do {
    uVar18 = (uint)*pbVar32;
    if (uVar18 == (byte)*pcVar23) {
      if (uVar18 == 0) goto LAB_010adbdc;
    }
    else if (sqlite3UpperToLower[uVar18] != sqlite3UpperToLower[(uint)(byte)*pcVar23]) break;
    pbVar32 = pbVar32 + 1;
    pcVar23 = pcVar23 + 1;
  } while( true );
  pbVar31 = &DAT_01004a63;
  pbVar32 = pbVar28;
  do {
    bVar11 = *pbVar32;
    if (bVar11 == *pbVar31) {
      if (bVar11 == 0) break;
    }
    else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[*pbVar31]) goto LAB_010adbe8;
    pbVar32 = pbVar32 + 1;
    pbVar31 = pbVar31 + 1;
  } while( true );
LAB_010adbdc:
  if ((*(byte *)((long)puVar49 + 0x31) & 2) == 0) {
    uVar41 = 0xffffffff;
  }
  goto LAB_010adbe8;
code_r0x010adc60:
  pcVar23 = "ROWID";
  pbVar32 = pbVar28;
  do {
    uVar41 = (uint)*pbVar32;
    if (uVar41 == (byte)*pcVar23) {
      if (uVar41 == 0) goto LAB_010adcf0;
    }
    else if (sqlite3UpperToLower[uVar41] != sqlite3UpperToLower[(uint)(byte)*pcVar23]) break;
    pbVar32 = pbVar32 + 1;
    pcVar23 = pcVar23 + 1;
  } while( true );
  pbVar31 = &DAT_01004a63;
  pbVar32 = pbVar28;
  do {
    uVar41 = (uint)*pbVar32;
    if (uVar41 == *pbVar31) {
      if (uVar41 == 0) break;
    }
    else if (sqlite3UpperToLower[uVar41] != sqlite3UpperToLower[(uint)*pbVar31]) goto LAB_010adcfc;
    pbVar32 = pbVar32 + 1;
    pbVar31 = pbVar31 + 1;
  } while( true );
LAB_010adcf0:
  if ((*(byte *)(*(long *)(piVar48 + 8) + 0x31) >> 1 & 1) == 0) {
    param_2[0x30] = -1;
    param_2[0x31] = -1;
    iVar51 = 1;
    param_2[1] = 'D';
    bVar15 = true;
    goto LAB_010ae130;
  }
  goto LAB_010adcfc;
  while (puVar49 = (undefined8 *)puVar49[3], puVar49 != (undefined8 *)0x0) {
LAB_010ade24:
    if ((char *)*puVar49 == param_2) {
      *puVar49 = 0;
      break;
    }
  }
  goto LAB_010aebac;
LAB_010ade60:
  if (pbVar27 == (byte *)0x0) {
    uVar40 = *(uint *)(param_2 + 4);
    if ((uVar40 >> 6 & 1) != 0) {
      if (*(char *)(local_138 + 0xc5) != '\0') {
LAB_010ae788:
        sqlite3_log(0x1c,"double-quoted string literal: \"%w\"",pbVar28);
        param_2[0x40] = '\0';
        param_2[0x41] = '\0';
        param_2[0x42] = '\0';
        param_2[0x43] = '\0';
        param_2[0x44] = '\0';
        param_2[0x45] = '\0';
        param_2[0x46] = '\0';
        param_2[0x47] = '\0';
        *param_2 = 't';
        return 1;
      }
      if ((*(byte *)((long)puVar56 + 0x2a) & 1) == 0) {
        lVar54 = 0x1e;
      }
      else {
        if ((*(ulong *)(local_138 + 0x30) & 0x50000001) == 0x40000001) goto LAB_010ae788;
        lVar54 = 0x1d;
      }
      if (((uint)*(ulong *)(local_138 + 0x30) >> lVar54 & 1) != 0) goto LAB_010ae788;
    }
    if ((uVar40 & 0x4000400) == 0) {
      pbVar36 = *(byte **)(param_2 + 8);
      pbVar31 = &DAT_010032e0;
      pbVar32 = pbVar36;
      do {
        bVar11 = *pbVar32;
        if (bVar11 == *pbVar31) {
          if (bVar11 == 0) goto code_r0x010ae6f4;
        }
        else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[*pbVar31]) {
          pcVar39 = "false";
          pcVar23 = "no such column";
          goto LAB_010ae730;
        }
        pbVar32 = pbVar32 + 1;
        pbVar31 = pbVar31 + 1;
      } while( true );
    }
    iVar51 = 0;
    local_108 = (undefined8 *)0x0;
    bVar13 = true;
    pcVar23 = "no such column";
joined_r0x010ae7f4:
    if (pbVar26 != (byte *)0x0) goto LAB_010ae0e4;
    if (!bVar13) goto LAB_010ae0f8;
    sqlite3ErrorMsg(plVar55,"%s: %s",pcVar23,pbVar28);
  }
  else {
    iVar51 = 0;
    pcVar23 = "no such column";
    local_108 = (undefined8 *)0x0;
    if (pbVar26 == (byte *)0x0) {
LAB_010ae0f8:
      sqlite3ErrorMsg(plVar55,"%s: %s.%s",pcVar23,pbVar27,pbVar28);
    }
    else {
LAB_010ae0e4:
      sqlite3ErrorMsg(plVar55,"%s: %s.%s.%s",pcVar23);
    }
  }
  iVar16 = *(int *)((long)puVar56 + 0x24);
  *(undefined1 *)((long)plVar55 + 0x1d) = 1;
  *(int *)((long)puVar56 + 0x24) = iVar16 + 1;
LAB_010ae130:
  sVar58 = *(short *)(param_2 + 0x30);
  cVar33 = -0x5a;
  if ((-1 < (long)sVar58) && (bVar15)) {
    lVar54 = *plVar34;
    if (((*(byte *)(lVar54 + 0x30) & 0x60) == 0) ||
       ((*(ushort *)(*(long *)(lVar54 + 8) + (long)sVar58 * 0x10 + 0xe) & 0x60) == 0)) {
      uVar40 = (uint)sVar58;
      if (0x3e < uVar40) {
        uVar40 = 0x3f;
      }
      uVar20 = 1L << ((ulong)uVar40 & 0x3f);
    }
    else {
      uVar20 = 0xffffffffffffffff;
      if (*(short *)(lVar54 + 0x36) < 0x40) {
        uVar20 = ~(-1L << ((long)*(short *)(lVar54 + 0x36) & 0x3fU));
      }
    }
    *(ulong *)(piVar48 + 0x16) = *(ulong *)(piVar48 + 0x16) | uVar20;
  }
  goto LAB_010aeb4c;
code_r0x010ae6f4:
  uVar41 = 0x10000000;
  goto LAB_010ae748;
LAB_010ae730:
  bVar11 = *pbVar36;
  if (bVar11 == *pcVar39) {
    if (bVar11 == 0) goto code_r0x010ae744;
  }
  else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[(byte)*pcVar39]) {
    iVar51 = 0;
    local_108 = (undefined8 *)0x0;
    bVar13 = true;
    goto joined_r0x010ae7f4;
  }
  pbVar36 = pbVar36 + 1;
  pcVar39 = pcVar39 + 1;
  goto LAB_010ae730;
code_r0x010ae744:
  uVar41 = 0x20000000;
LAB_010ae748:
  *param_2 = -0x57;
  *(uint *)(param_2 + 4) = uVar41 | uVar40;
  return 1;
}

