
void sqlite3_str_vappendf(long *param_1,byte *param_2,uint *param_3)

{
  double dVar1;
  bool bVar2;
  bool bVar3;
  double dVar4;
  byte bVar5;
  undefined2 uVar6;
  ushort uVar7;
  int iVar8;
  uint uVar9;
  void *pvVar10;
  size_t sVar11;
  long *plVar12;
  ulong uVar13;
  byte *pbVar14;
  char cVar15;
  int iVar16;
  ulong uVar17;
  ulong uVar18;
  byte bVar19;
  undefined8 *puVar20;
  char *pcVar21;
  double *pdVar22;
  byte *pbVar23;
  uint *puVar24;
  int *piVar25;
  ulong *puVar26;
  int iVar27;
  long lVar28;
  byte *pbVar29;
  byte *pbVar30;
  uint uVar31;
  long lVar32;
  byte *pbVar33;
  bool bVar34;
  char cVar35;
  uint uVar36;
  long lVar37;
  byte *pbVar38;
  int iVar39;
  long in_FS_OFFSET;
  bool bVar40;
  bool bVar41;
  bool bVar42;
  double dVar43;
  double dVar44;
  uint local_100;
  byte *local_e8;
  int *local_e0;
  byte local_d8;
  byte local_a5;
  byte local_88 [69];
  byte local_43 [3];
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_e0 = (int *)0x0;
  local_a5 = *(byte *)((long)param_1 + 0x1d) & 2;
  if ((*(byte *)((long)param_1 + 0x1d) & 2) != 0) {
    uVar36 = *param_3;
    if (uVar36 < 0x30) {
      puVar20 = (undefined8 *)((ulong)uVar36 + *(long *)(param_3 + 4));
      *param_3 = uVar36 + 8;
    }
    else {
      puVar20 = *(undefined8 **)(param_3 + 2);
      *(undefined8 **)(param_3 + 2) = puVar20 + 1;
    }
    local_e0 = (int *)*puVar20;
    local_a5 = 1;
  }
  bVar5 = *param_2;
  if (bVar5 == 0) {
switchD_004269c7_default:
    if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
    return;
  }
  pbVar38 = (byte *)0x0;
LAB_0042688f:
  if (bVar5 != 0x25) goto LAB_00427070;
LAB_00426898:
  bVar5 = param_2[1];
  pbVar29 = param_2;
joined_r0x004268a0:
  iVar8 = (int)(char)bVar5;
  if (iVar8 == 0) {
    sqlite3_str_append(param_1,&DAT_004b7332,1);
    goto switchD_004269c7_default;
  }
  bVar5 = 0;
  bVar34 = false;
  iVar39 = 0;
  bVar40 = false;
  bVar41 = false;
  uVar17 = 0;
  uVar36 = 0xffffffff;
  local_d8 = 0;
  bVar3 = false;
  pbVar29 = pbVar29 + 1;
LAB_004268d0:
  pbVar30 = pbVar29;
  switch(iVar8) {
  case 0x20:
    iVar8 = (int)(char)pbVar29[1];
    local_d8 = 0x20;
    pbVar30 = pbVar29 + 1;
    break;
  case 0x21:
    iVar8 = (int)(char)pbVar29[1];
    iVar39 = 1;
    bVar40 = true;
    pbVar30 = pbVar29 + 1;
    break;
  default:
    goto switchD_004268ea_caseD_22;
  case 0x23:
    iVar8 = (int)(char)pbVar29[1];
    bVar41 = true;
    pbVar30 = pbVar29 + 1;
    break;
  case 0x2a:
    if (local_a5 == 0) {
      uVar31 = *param_3;
      if (uVar31 < 0x30) {
        puVar24 = (uint *)((ulong)uVar31 + *(long *)(param_3 + 4));
        *param_3 = uVar31 + 8;
      }
      else {
        puVar24 = *(uint **)(param_3 + 2);
        *(uint **)(param_3 + 2) = puVar24 + 2;
      }
      uVar31 = *puVar24;
LAB_00426fcc:
      uVar17 = (ulong)uVar31;
      if ((int)uVar31 < 0) {
        if (uVar31 == 0x80000000) {
          bVar3 = true;
          uVar17 = 0;
        }
        else {
          bVar3 = true;
          uVar17 = (ulong)-uVar31;
        }
      }
    }
    else {
      uVar17 = 0;
      iVar8 = local_e0[1];
      if (iVar8 < *local_e0) {
        local_e0[1] = iVar8 + 1;
        uVar31 = sqlite3VdbeIntValue(*(undefined8 *)(*(long *)(local_e0 + 2) + (long)iVar8 * 8));
        goto LAB_00426fcc;
      }
    }
    iVar8 = (int)(char)pbVar29[1];
    pbVar30 = pbVar29 + 1;
    pbVar29 = pbVar30;
    if ((iVar8 == 0x2e) || (iVar8 == 0x6c)) goto LAB_004268d0;
switchD_004268ea_caseD_22:
    cVar15 = '\0';
LAB_00426975:
    iVar16 = (int)uVar17;
    pcVar21 = "d\n\x01\x10";
    iVar27 = 0;
    while (*pcVar21 != iVar8) {
      iVar27 = iVar27 + 1;
      pcVar21 = pcVar21 + 6;
      if (iVar27 == 0x17) goto switchD_004269c7_default;
    }
    lVar28 = (long)iVar27;
    cVar35 = (&DAT_004bf8a3)[lVar28 * 6];
    switch(cVar35) {
    case '\0':
    case '\x0f':
      bVar5 = 0;
    case '\x10':
      if (((&DAT_004bf8a2)[lVar28 * 6] & 1) == 0) {
        if (local_a5 == 0) {
          uVar31 = *param_3;
          if (cVar15 == '\0') {
            if (uVar31 < 0x30) {
              *param_3 = uVar31 + 8;
              puVar24 = (uint *)((ulong)uVar31 + *(long *)(param_3 + 4));
            }
            else {
              puVar24 = *(uint **)(param_3 + 2);
              *(uint **)(param_3 + 2) = puVar24 + 2;
            }
            uVar17 = (ulong)*puVar24;
            local_d8 = 0;
          }
          else {
            if (cVar15 == '\x02') {
LAB_0042764f:
              if (uVar31 < 0x30) {
                *param_3 = uVar31 + 8;
                puVar26 = (ulong *)((ulong)uVar31 + *(long *)(param_3 + 4));
              }
              else {
                puVar26 = *(ulong **)(param_3 + 2);
                *(ulong **)(param_3 + 2) = puVar26 + 1;
              }
            }
            else if (uVar31 < 0x30) {
              *param_3 = uVar31 + 8;
              puVar26 = (ulong *)((ulong)uVar31 + *(long *)(param_3 + 4));
            }
            else {
              puVar26 = *(ulong **)(param_3 + 2);
              *(ulong **)(param_3 + 2) = puVar26 + 1;
            }
            uVar17 = *puVar26;
            local_d8 = 0;
          }
        }
        else {
LAB_004278d2:
          iVar8 = local_e0[1];
          if (*local_e0 <= iVar8) {
            bVar41 = false;
            uVar17 = 0;
            local_d8 = 0;
            goto LAB_00427249;
          }
          local_e0[1] = iVar8 + 1;
          uVar17 = sqlite3VdbeIntValue(*(undefined8 *)(*(long *)(local_e0 + 2) + (long)iVar8 * 8));
          local_d8 = 0;
        }
LAB_0042723f:
        bVar41 = (bool)(bVar41 & uVar17 != 0);
      }
      else if (local_a5 == 0) {
        uVar31 = *param_3;
        if (cVar15 == '\0') {
          if (uVar31 < 0x30) {
            *param_3 = uVar31 + 8;
            piVar25 = (int *)((ulong)uVar31 + *(long *)(param_3 + 4));
          }
          else {
            piVar25 = *(int **)(param_3 + 2);
            *(int **)(param_3 + 2) = piVar25 + 2;
          }
          uVar17 = (ulong)*piVar25;
        }
        else {
          if (cVar15 == '\x02') {
LAB_00427219:
            if (uVar31 < 0x30) goto LAB_0042838a;
            puVar26 = *(ulong **)(param_3 + 2);
            *(ulong **)(param_3 + 2) = puVar26 + 1;
          }
          else if (uVar31 < 0x30) {
LAB_0042838a:
            *param_3 = uVar31 + 8;
            puVar26 = (ulong *)((ulong)uVar31 + *(long *)(param_3 + 4));
          }
          else {
            puVar26 = *(ulong **)(param_3 + 2);
            *(ulong **)(param_3 + 2) = puVar26 + 1;
          }
          uVar17 = *puVar26;
        }
joined_r0x00427239:
        if (-1 < (long)uVar17) goto LAB_0042723f;
        uVar17 = -uVar17;
        local_d8 = 0x2d;
      }
      else {
LAB_004278f2:
        iVar8 = local_e0[1];
        if (iVar8 < *local_e0) {
          local_e0[1] = iVar8 + 1;
          uVar17 = sqlite3VdbeIntValue(*(undefined8 *)(*(long *)(local_e0 + 2) + (long)iVar8 * 8));
          goto joined_r0x00427239;
        }
        bVar41 = false;
        uVar17 = 0;
      }
LAB_00427249:
      uVar31 = iVar16 + -1 + (uint)(local_d8 == 0);
      if ((int)uVar31 <= (int)uVar36) {
        uVar31 = uVar36;
      }
      if (bVar34) {
        uVar36 = uVar31;
      }
      if ((int)uVar36 < 0x25) {
        local_e8 = (byte *)0x0;
        pbVar29 = local_43;
      }
      else {
        lVar37 = (long)(int)uVar36 + 10;
        if (bVar5 != 0) {
          lVar37 = lVar37 + (int)uVar36 / 3;
        }
        local_e8 = (byte *)printfTempBuf(param_1,lVar37);
        if (local_e8 == (byte *)0x0) goto switchD_004269c7_default;
        pbVar29 = local_e8 + (long)(int)lVar37 + -1;
      }
      pbVar38 = pbVar29;
      if (cVar35 == '\x0f') {
        if ((uVar17 % 10 < 4) &&
           (uVar13 = (uVar17 / 10) * -0x3333333333333333 + 0x3333333333333333,
           0x1999999999999999 < (uVar13 >> 1 | (ulong)((uVar13 & 1) != 0) << 0x3f))) {
          uVar6 = *(undefined2 *)((long)&zFake_74 + (long)((int)(uVar17 % 10) * 2 + 1) + 7);
        }
        else {
          uVar6 = 0x6874;
        }
        *(undefined2 *)(pbVar29 + -2) = uVar6;
        pbVar38 = pbVar29 + -2;
      }
      bVar19 = (&DAT_004bf8a4)[lVar28 * 6];
      uVar13 = (ulong)(byte)(&DAT_004bf8a1)[lVar28 * 6];
      do {
        pbVar14 = pbVar38;
        pbVar38 = pbVar14 + -1;
        bVar40 = uVar13 <= uVar17;
        *pbVar38 = "0123456789ABCDEF0123456789abcdef"[uVar17 % uVar13 + (ulong)bVar19];
        uVar17 = uVar17 / uVar13;
      } while (bVar40);
      uVar31 = (int)pbVar29 - (int)pbVar38;
      if ((int)uVar31 < (int)uVar36) {
        uVar17 = (ulong)((uVar36 - 1) - uVar31);
        memset(pbVar38 + ~uVar17,0x30,uVar17 + 1);
        pbVar38 = pbVar14 + (-2 - uVar17);
        uVar31 = uVar36;
      }
      if (bVar5 != 0) {
        iVar39 = uVar31 - 1;
        iVar8 = iVar39 / 3;
        pbVar38 = pbVar38 + -(long)iVar8;
        if (2 < iVar39) {
          iVar27 = 0;
          iVar39 = iVar39 % 3 + 1;
          do {
            pbVar38[iVar27] = pbVar38[iVar27 + iVar8];
            iVar39 = iVar39 + -1;
            if (iVar39 == 0) {
              pbVar38[iVar27 + 1] = 0x2c;
              iVar8 = iVar8 + -1;
              if (iVar8 == 0) break;
              iVar27 = iVar27 + 2;
              pbVar38[iVar27] = pbVar38[iVar8 + iVar27];
              iVar39 = 2;
            }
            iVar27 = iVar27 + 1;
          } while( true );
        }
      }
      if (local_d8 != 0) {
        pbVar38[-1] = local_d8;
        pbVar38 = pbVar38 + -1;
      }
      if (bVar41) {
        bVar5 = (&DAT_004bf8a5)[lVar28 * 6];
        if ((bVar5 != 0) && (bVar19 = *(byte *)((long)&aPrefix + (ulong)bVar5), bVar19 != 0)) {
          pbVar14 = (byte *)((long)&aPrefix + (ulong)bVar5);
          do {
            pbVar14 = pbVar14 + 1;
            pbVar38[-1] = bVar19;
            pbVar38 = pbVar38 + -1;
            bVar19 = *pbVar14;
          } while (bVar19 != 0);
        }
      }
      uVar13 = (long)pbVar29 - (long)pbVar38 & 0xffffffff;
      uVar17 = (ulong)(uint)(iVar16 - (int)((long)pbVar29 - (long)pbVar38));
LAB_004273cc:
      iVar8 = (int)uVar17;
      if (0 < iVar8) goto joined_r0x0042747c;
      goto LAB_00426d60;
    case '\x01':
    case '\x02':
    case '\x03':
      bVar42 = cVar35 == '\x03';
      bVar2 = bVar40;
      if (local_a5 == 0) {
        uVar31 = param_3[1];
        if (uVar31 < 0xb0) {
          pdVar22 = (double *)((ulong)uVar31 + *(long *)(param_3 + 4));
          param_3[1] = uVar31 + 0x10;
        }
        else {
          pdVar22 = *(double **)(param_3 + 2);
          *(double **)(param_3 + 2) = pdVar22 + 1;
        }
        dVar44 = *pdVar22;
LAB_00426a66:
        if ((int)uVar36 < 0) {
          if (0.0 <= dVar44) {
            uVar31 = 6 - bVar42;
            dVar43 = *(double *)(arRound + (long)(int)uVar31 * 8);
          }
          else {
            local_d8 = 0x2d;
            dVar44 = -dVar44;
            uVar31 = 6 - bVar42;
            dVar43 = *(double *)(arRound + (long)(int)uVar31 * 8);
          }
        }
        else {
          uVar31 = 100000000;
          if ((int)uVar36 < 0x5f5e101) {
            uVar31 = uVar36;
          }
          if (dVar44 < 0.0) {
            local_d8 = 0x2d;
            dVar44 = -dVar44;
          }
LAB_00426aa0:
          uVar31 = uVar31 - (uVar36 != 0 && bVar42);
          uVar36 = uVar31 & 0xfff;
          dVar43 = *(double *)(arRound + (long)(int)(uVar36 + ((uVar31 & 0xfff) / 10) * -10) * 8);
          if (9 < uVar36) {
            iVar8 = uVar36 - 10;
            dVar43 = dVar43 * 1e-10;
            if (9 < iVar8) {
              if (((uVar36 - 10) / 10 & 1) != 0) {
                dVar43 = dVar43 * 1e-10;
                iVar8 = uVar36 - 0x14;
                if (iVar8 < 10) goto LAB_00426b30;
              }
              do {
                iVar8 = iVar8 + -0x14;
                dVar43 = dVar43 * 1e-10 * 1e-10;
              } while (9 < iVar8);
            }
          }
        }
LAB_00426b30:
        if (cVar35 != '\x01') {
          if (((~(ulong)dVar44 & 0x7ff0000000000000) == 0) &&
             (((ulong)dVar44 & 0xfffffffffffff) != 0)) {
LAB_004285ca:
            uVar17 = (ulong)(iVar16 - 3U);
            if (0 < (int)(iVar16 - 3U)) {
              local_e8 = (byte *)0x0;
              uVar13 = 3;
              pbVar38 = &DAT_004b71a9;
              goto LAB_00427474;
            }
            sqlite3_str_append(param_1,&DAT_004b71a9,3);
            pbVar38 = &DAT_004b71a9;
            break;
          }
          uVar36 = 0;
          if (dVar44 <= 0.0) goto LAB_00426b6a;
LAB_004282a7:
          uVar36 = 0;
          dVar4 = 1e+100;
          if (1e+100 <= dVar44) {
            do {
              dVar1 = dVar4;
              uVar36 = uVar36 + 100;
              if (dVar44 < dVar1 * 1e+100) goto LAB_004289d6;
              dVar4 = dVar1 * 1e+100;
            } while (uVar36 != 400);
            dVar44 = dVar44 / dVar1;
            if (dVar44 < 1e-08) goto LAB_00428300;
            if (dVar44 < 1.0) goto LAB_00428332;
          }
          else {
            dVar4 = 10000000000.0;
            if (10000000000.0 <= dVar44) {
              do {
                dVar1 = dVar4;
                uVar36 = uVar36 + 10;
LAB_004289d6:
                bVar42 = (int)uVar36 < 0x15f;
              } while ((dVar1 * 10000000000.0 <= dVar44) &&
                      (dVar4 = dVar1 * 10000000000.0, (int)uVar36 < 0x15f));
            }
            else {
              bVar42 = true;
              dVar1 = 1.0;
            }
            if ((dVar1 * 10.0 <= dVar44) && (dVar4 = dVar1 * 10.0, bVar42)) {
              do {
                dVar1 = dVar4;
                uVar36 = uVar36 + 1;
                if (dVar44 < dVar1 * 10.0) break;
                dVar4 = dVar1 * 10.0;
              } while (uVar36 != 0x15f);
            }
            dVar44 = dVar44 / dVar1;
            if (dVar44 < 1e-08) {
LAB_00428300:
              do {
                dVar44 = dVar44 * 100000000.0;
                uVar36 = uVar36 - 8;
              } while (dVar44 < 1e-08);
            }
            for (; dVar44 < 1.0; dVar44 = dVar44 * 10.0) {
LAB_00428332:
              uVar36 = uVar36 - 1;
            }
            if ((int)uVar36 < 0x15f) {
              if (cVar35 == '\x01') goto LAB_00428359;
              goto LAB_00426b6a;
            }
          }
          pbVar38 = local_88;
          pbVar29 = local_43 + (-0x44 - (ulong)(local_d8 == 0));
          local_88[0] = local_d8;
          pbVar29[0] = 0x49;
          pbVar29[1] = 0x6e;
          pbVar29[2] = 0x66;
          pbVar29[3] = 0;
          if (local_d8 == 0) {
            uVar17 = (ulong)(iVar16 - 3U);
            if (0 < (int)(iVar16 - 3U)) {
              local_e8 = (byte *)0x0;
              uVar13 = 3;
              goto LAB_00427474;
            }
            sqlite3_str_append(param_1,pbVar38,3);
          }
          else {
            uVar17 = (ulong)(iVar16 - 4U);
            if (0 < (int)(iVar16 - 4U)) {
              local_e8 = (byte *)0x0;
              uVar13 = 4;
              goto LAB_00427474;
            }
            sqlite3_str_append(param_1,pbVar38,4);
          }
          break;
        }
        if ((int)((int)(((uint)((ulong)dVar44 >> 0x34) & 0x7ff) - 0x3ff) / 3 + uVar31) < 0xf) {
LAB_004286d7:
          dVar43 = dVar44 * 3e-16 + dVar43;
        }
        dVar44 = dVar44 + dVar43;
        if ((~(ulong)dVar44 & 0x7ff0000000000000) == 0) {
          if (((ulong)dVar44 & 0xfffffffffffff) != 0) goto LAB_004285ca;
          uVar36 = 0;
          if (0.0 < dVar44) goto LAB_004282a7;
LAB_00428359:
          uVar9 = 0;
          if (-1 < (int)uVar36) {
            uVar9 = uVar36;
          }
          lVar37 = (long)(int)uVar9;
          local_100 = uVar36;
        }
        else {
          if (0.0 < dVar44) goto LAB_004282a7;
          lVar37 = 0;
          uVar36 = 0;
          cVar35 = '\x01';
          local_100 = 0;
        }
      }
      else {
        iVar8 = local_e0[1];
        if (iVar8 < *local_e0) {
          local_e0[1] = iVar8 + 1;
          pdVar22 = *(double **)(*(long *)(local_e0 + 2) + (long)iVar8 * 8);
          dVar44 = pdVar22[1];
          if (((ulong)dVar44 & 8) == 0) {
            if (((ulong)dVar44 & 0x24) == 0) {
              if (((ulong)dVar44 & 0x12) == 0) goto LAB_00428143;
              dVar44 = (double)memRealValue_isra_0(*(undefined1 *)((long)pdVar22 + 10),
                                                   *(undefined4 *)((long)pdVar22 + 0xc),pdVar22[2]);
            }
            else {
              dVar44 = (double)(long)*pdVar22;
            }
          }
          else {
            dVar44 = *pdVar22;
          }
          goto LAB_00426a66;
        }
LAB_00428143:
        if (-1 < (int)uVar36) {
          dVar44 = 0.0;
          uVar31 = 100000000;
          if ((int)uVar36 < 0x5f5e101) {
            uVar31 = uVar36;
          }
          goto LAB_00426aa0;
        }
        uVar31 = 6 - bVar42;
        dVar43 = *(double *)(arRound + (long)(int)uVar31 * 8);
        if (cVar35 == '\x01') {
          uVar31 = 6;
          dVar44 = 0.0;
          goto LAB_004286d7;
        }
        dVar44 = 0.0;
        uVar36 = 0;
LAB_00426b6a:
        dVar44 = dVar44 + dVar43;
        if (10.0 <= dVar44) {
          dVar44 = dVar44 * 0.1;
          uVar36 = uVar36 + 1;
        }
        if (cVar35 == '\x03') {
          bVar2 = (bool)(bVar41 ^ 1);
          if (((int)uVar36 < -4) || ((int)uVar31 < (int)uVar36)) {
            lVar37 = 0;
            cVar35 = '\x02';
            local_100 = 0;
          }
          else {
            uVar31 = uVar31 - uVar36;
            uVar9 = 0;
            if (-1 < (int)uVar36) {
              uVar9 = uVar36;
            }
            cVar35 = '\x01';
            lVar37 = (long)(int)uVar9;
            local_100 = uVar36;
          }
        }
        else {
          lVar37 = 0;
          cVar35 = '\x02';
          local_100 = 0;
        }
      }
      lVar32 = (long)iVar16;
      local_e8 = (byte *)0x0;
      pbVar38 = local_88;
      if (0x46 < (int)uVar31 + lVar37 + 0xf + lVar32) {
        pbVar38 = (byte *)printfTempBuf(param_1);
        if (pbVar38 == (byte *)0x0) goto switchD_004269c7_default;
        local_e8 = pbVar38;
      }
      iVar8 = (-iVar39 & 10U) + 0x10;
      bVar41 = (bool)(uVar31 != 0 | bVar41 | bVar40);
      pbVar29 = pbVar38;
      if (local_d8 != 0) {
        *pbVar38 = local_d8;
        pbVar29 = pbVar38 + 1;
      }
      if (-1 < (int)local_100) {
        pbVar14 = pbVar29 + (int)(local_100 + 1);
        do {
          pbVar33 = pbVar29 + 1;
          if (iVar8 == 0) {
            *pbVar29 = 0x30;
            iVar8 = 0;
            if (pbVar33 != pbVar14) goto LAB_00428424;
            break;
          }
          iVar8 = iVar8 + -1;
          *pbVar29 = (char)(int)ROUND(dVar44) + 0x30;
          dVar44 = (dVar44 - (double)(int)ROUND(dVar44)) * 10.0;
          pbVar29 = pbVar33;
        } while (pbVar33 != pbVar14);
        goto LAB_004283ff;
      }
      iVar39 = local_100 + 1;
      *pbVar29 = 0x30;
      if (bVar41) {
        pbVar29[1] = 0x2e;
        pbVar14 = pbVar29 + 2;
        if (iVar39 != 0) goto LAB_00426c3e;
        goto LAB_00426c9c;
      }
      pbVar14 = pbVar29 + 1;
      if (iVar39 != 0) {
LAB_00426c3e:
        pvVar10 = memset(pbVar14,0x30,(ulong)(uint)-iVar39);
        uVar31 = iVar39 + uVar31;
        pbVar14 = (byte *)((long)pvVar10 + (ulong)(uint)-iVar39);
        goto LAB_00426c9c;
      }
      goto LAB_00426d2e;
    case '\x04':
      if (local_a5 != 0) goto LAB_0042704a;
      lVar28 = param_1[3];
      uVar36 = *param_3;
      if (uVar36 < 0x30) {
        puVar20 = (undefined8 *)((ulong)uVar36 + *(long *)(param_3 + 4));
        *param_3 = uVar36 + 8;
      }
      else {
        puVar20 = *(undefined8 **)(param_3 + 2);
        *(undefined8 **)(param_3 + 2) = puVar20 + 1;
      }
      *(int *)*puVar20 = (int)lVar28;
      sqlite3_str_append(param_1,pbVar38,0);
      break;
    case '\x05':
    case '\x06':
      if (local_a5 == 0) {
        uVar31 = *param_3;
        if (uVar31 < 0x30) {
          *param_3 = uVar31 + 8;
          pbVar38 = *(byte **)((ulong)uVar31 + *(long *)(param_3 + 4));
        }
        else {
          puVar20 = *(undefined8 **)(param_3 + 2);
          *(undefined8 **)(param_3 + 2) = puVar20 + 1;
          pbVar38 = (byte *)*puVar20;
        }
        if (pbVar38 == (byte *)0x0) goto LAB_00427c9d;
        if (cVar35 != '\x06') {
LAB_00427a41:
          local_e8 = (byte *)0x0;
          goto joined_r0x00427cb0;
        }
        local_e8 = pbVar38;
        if (((((int)param_1[3] != 0) || (*(int *)((long)param_1 + 0x14) == 0)) || (iVar16 != 0)) ||
           (-1 < (int)uVar36)) goto joined_r0x00427cb0;
        if (*(char *)((long)param_1 + 0x1c) == '\0') {
          lVar28 = *param_1;
          param_1[1] = (long)pbVar38;
          if ((lVar28 == 0) || (*(byte **)(lVar28 + 0x1e8) <= pbVar38)) {
LAB_00428aea:
            uVar36 = (*DAT_004d9198)(pbVar38);
          }
          else {
            uVar36 = 0x80;
            if (pbVar38 < *(byte **)(lVar28 + 0x1d8)) {
              if (pbVar38 < *(byte **)(lVar28 + 0x1e0)) goto LAB_00428aea;
              uVar36 = (uint)*(ushort *)(lVar28 + 0x19e);
            }
          }
          *(uint *)(param_1 + 2) = uVar36;
          sVar11 = strlen((char *)pbVar38);
          *(byte *)((long)param_1 + 0x1d) = *(byte *)((long)param_1 + 0x1d) | 4;
          *(uint *)(param_1 + 3) = (uint)sVar11 & 0x7fffffff;
          sqlite3_str_append(param_1,pbVar38,0);
          break;
        }
        iVar16 = 0;
        sVar11 = strlen((char *)pbVar38);
        uVar13 = (ulong)((uint)sVar11 & 0x7fffffff);
LAB_00426ec9:
        uVar17 = (ulong)(uint)(iVar16 - (int)uVar13);
      }
      else {
        iVar8 = local_e0[1];
        if (iVar8 < *local_e0) {
          local_e0[1] = iVar8 + 1;
          lVar28 = *(long *)(*(long *)(local_e0 + 2) + (long)iVar8 * 8);
          if (lVar28 != 0) {
            if (((~*(ushort *)(lVar28 + 8) & 0x202) == 0) && (*(char *)(lVar28 + 10) == '\x01')) {
              local_e8 = (byte *)0x0;
              pbVar38 = *(byte **)(lVar28 + 0x10);
              if (pbVar38 != (byte *)0x0) goto joined_r0x00427cb0;
            }
            else if (((*(ushort *)(lVar28 + 8) & 1) == 0) &&
                    (pbVar38 = (byte *)valueToText(lVar28,1), pbVar38 != (byte *)0x0))
            goto LAB_00427a41;
          }
        }
LAB_00427c9d:
        local_e8 = (byte *)0x0;
        pbVar38 = (byte *)0x4b866d;
joined_r0x00427cb0:
        if ((int)uVar36 < 0) {
          sVar11 = strlen((char *)pbVar38);
          uVar13 = (ulong)((uint)sVar11 & 0x7fffffff);
          goto LAB_004278ba;
        }
        if (bVar40) {
          pbVar29 = pbVar38;
          if (uVar36 == 0) {
            uVar13 = 0;
            if (iVar16 < 1) goto LAB_00426d60;
            goto LAB_004278ca;
          }
          do {
            if (*pbVar29 == 0) {
              pbVar29 = (byte *)((ulong)pbVar29 & 0xffffffff);
              break;
            }
            pbVar14 = pbVar29 + 1;
            if (0xbf < *pbVar29) {
              bVar5 = pbVar29[1];
              while ((bVar5 & 0xc0) == 0x80) {
                pbVar29 = pbVar14 + 1;
                pbVar14 = pbVar14 + 1;
                bVar5 = *pbVar29;
              }
            }
            pbVar29 = pbVar14;
            uVar36 = uVar36 - 1;
          } while (uVar36 != 0);
          uVar36 = (int)pbVar29 - (int)pbVar38;
          uVar13 = (ulong)uVar36;
          if (iVar16 < 1) {
            uVar17 = (ulong)(iVar16 - uVar36);
            goto LAB_004273cc;
          }
          goto LAB_004278c2;
        }
        if (uVar36 != 0) {
          for (uVar13 = 0; pbVar38[uVar13] != 0; uVar13 = uVar13 + 1) {
            if (uVar13 + 1 == (long)(int)uVar36) {
              uVar13 = (ulong)((int)uVar13 + 1);
              break;
            }
          }
          goto LAB_00426ec9;
        }
        uVar13 = 0;
      }
      goto LAB_004273cc;
    case '\a':
      uVar17 = (ulong)(iVar16 - 1U);
      local_88[0] = 0x25;
      if (0 < (int)(iVar16 - 1U)) {
        local_e8 = (byte *)0x0;
        uVar13 = 1;
        pbVar38 = local_88;
        goto LAB_00427474;
      }
      pbVar38 = local_88;
      sqlite3_str_append(param_1,pbVar38,1);
      break;
    case '\b':
      if (local_a5 == 0) {
        uVar31 = *param_3;
        if (uVar31 < 0x30) {
          *param_3 = uVar31 + 8;
          uVar31 = *(uint *)((ulong)uVar31 + *(long *)(param_3 + 4));
        }
        else {
          puVar24 = *(uint **)(param_3 + 2);
          *(uint **)(param_3 + 2) = puVar24 + 2;
          uVar31 = *puVar24;
        }
        if (uVar31 < 0x80) {
          local_88[0] = (byte)uVar31;
          goto LAB_00427bac;
        }
        cVar15 = ((byte)uVar31 & 0x3f) + 0x80;
        bVar5 = (byte)(uVar31 >> 6);
        if (uVar31 < 0x800) {
          local_88[1] = cVar15;
          local_88[0] = bVar5 - 0x40;
          uVar13 = 2;
        }
        else {
          local_88[2] = (bVar5 & 0x3f) + 0x80;
          bVar5 = (byte)(uVar31 >> 0xc);
          if (uVar31 < 0x10000) {
            local_88[1] = local_88[2];
            uVar13 = 3;
            local_88[0] = bVar5 - 0x20;
            local_88[2] = cVar15;
          }
          else {
            local_88[3] = cVar15;
            local_88[0] = ((byte)(uVar31 >> 0x12) & 7) - 0x10;
            local_88[1] = (bVar5 & 0x3f) + 0x80;
LAB_00428698:
            uVar13 = 4;
          }
        }
      }
      else {
        iVar8 = local_e0[1];
        if (iVar8 < *local_e0) {
          local_e0[1] = iVar8 + 1;
          lVar28 = *(long *)(*(long *)(local_e0 + 2) + (long)iVar8 * 8);
          if (lVar28 != 0) {
            if (((~*(ushort *)(lVar28 + 8) & 0x202) == 0) && (*(char *)(lVar28 + 10) == '\x01')) {
              pbVar38 = *(byte **)(lVar28 + 0x10);
            }
            else {
              if ((*(ushort *)(lVar28 + 8) & 1) != 0) goto LAB_00428618;
              pbVar38 = (byte *)valueToText(lVar28,1);
            }
            if (pbVar38 != (byte *)0x0) {
              local_88[0] = *pbVar38;
              if ((~*pbVar38 & 0xc0) == 0) {
                uVar13 = 1;
                do {
                  if ((pbVar38[uVar13] & 0xc0) != 0x80) goto LAB_00427bb9;
                  local_43[uVar13 - 0x45] = pbVar38[uVar13];
                  uVar13 = uVar13 + 1;
                } while (uVar13 != 4);
                goto LAB_00428698;
              }
              goto LAB_00427bac;
            }
          }
        }
LAB_00428618:
        local_88[0] = 0;
LAB_00427bac:
        uVar13 = 1;
      }
LAB_00427bb9:
      pbVar38 = local_88;
      if (1 < (int)uVar36) {
        iVar8 = uVar36 - 1;
        uVar31 = iVar16 - iVar8;
        uVar17 = (ulong)uVar31;
        uVar36 = (uint)uVar13;
        if (((int)uVar31 < 2) || (bVar3)) {
          uVar13 = uVar13 & 0xffffffff;
          bVar40 = 0 < (int)uVar31;
        }
        else {
          uVar9 = *(uint *)(param_1 + 3);
          uVar17 = (ulong)uVar9;
          iVar39 = uVar31 - 1;
          if ((long)((long)iVar39 + uVar17) < (long)(ulong)*(uint *)(param_1 + 2)) {
LAB_004280c8:
            uVar36 = (uint)uVar13;
            *(uint *)(param_1 + 3) = uVar9 + 1;
            *(undefined1 *)(param_1[1] + uVar17) = 0x20;
            while (iVar39 = iVar39 + -1, iVar39 != 0) {
              uVar31 = *(uint *)(param_1 + 3);
              *(uint *)(param_1 + 3) = uVar31 + 1;
              *(undefined1 *)(param_1[1] + (ulong)uVar31) = 0x20;
            }
          }
          else {
            iVar39 = sqlite3StrAccumEnlarge(param_1);
            uVar13 = uVar13 & 0xffffffff;
            if (0 < iVar39) {
              uVar9 = *(uint *)(param_1 + 3);
              uVar17 = (ulong)uVar9;
              goto LAB_004280c8;
            }
          }
          bVar40 = false;
          uVar17 = 0;
          uVar13 = (ulong)uVar36;
        }
        do {
          sqlite3_str_append(param_1,pbVar38,uVar13);
          iVar8 = iVar8 + -1;
        } while (iVar8 != 0);
        local_e8 = (byte *)0x0;
        if (bVar40) goto LAB_00427bd5;
        uVar17 = (ulong)(uint)((int)uVar17 - (int)uVar13);
        goto LAB_004273cc;
      }
      local_e8 = (byte *)0x0;
      if (0 < iVar16) {
LAB_00427bd5:
        iVar8 = (int)uVar13;
        pbVar29 = pbVar38 + (long)iVar8 + -1;
        do {
          bVar5 = *pbVar29;
          pbVar29 = pbVar29 + -1;
          uVar36 = (int)uVar17 + (uint)(((int)(char)bVar5 & 0xc0U) == 0x80);
          uVar17 = (ulong)uVar36;
        } while (pbVar29 != pbVar38 + (((long)iVar8 + -2) - (ulong)(iVar8 - 1)));
        uVar17 = (ulong)(uVar36 - iVar8);
        goto LAB_004273cc;
      }
      goto LAB_00426d60;
    case '\t':
    case '\n':
    case '\x0e':
      if (cVar35 == '\x0e') {
        if (local_a5 == 0) {
          uVar31 = *param_3;
          if (uVar31 < 0x30) {
            plVar12 = (long *)((ulong)uVar31 + *(long *)(param_3 + 4));
            *param_3 = uVar31 + 8;
          }
          else {
            plVar12 = *(long **)(param_3 + 2);
            *(long **)(param_3 + 2) = plVar12 + 1;
          }
          pcVar21 = (char *)*plVar12;
          bVar5 = 0x22;
          if (pcVar21 == (char *)0x0) {
            pcVar21 = "(NULL)";
          }
        }
        else {
          iVar8 = local_e0[1];
          if (iVar8 < *local_e0) {
            local_e0[1] = iVar8 + 1;
            lVar28 = *(long *)(*(long *)(local_e0 + 2) + (long)iVar8 * 8);
            if (lVar28 != 0) {
              uVar7 = *(ushort *)(lVar28 + 8);
              if ((~uVar7 & 0x202) == 0) {
                bVar5 = 0x22;
                goto LAB_00428950;
              }
              bVar5 = 0x22;
              if ((uVar7 & 1) == 0) goto LAB_00428587;
            }
          }
          bVar5 = 0x22;
LAB_00427df0:
          pcVar21 = "(NULL)";
        }
        bVar41 = false;
        if (uVar36 != 0) {
LAB_00427799:
          iVar8 = 0;
          uVar13 = 0;
          do {
            while( true ) {
              uVar31 = (uint)uVar13;
              lVar28 = (long)(int)uVar31;
              bVar19 = pcVar21[lVar28];
              if (bVar19 == 0) goto LAB_004277d5;
              if (bVar19 != bVar5) break;
              iVar8 = iVar8 + 1;
              uVar31 = uVar31 + 1;
              uVar13 = (ulong)uVar31;
              uVar36 = uVar36 - 1;
              if (uVar36 == 0) goto LAB_004277d5;
            }
            if (((bVar40) && ((~bVar19 & 0xc0) == 0)) &&
               (((int)pcVar21[lVar28 + 1] & 0xc0U) == 0x80)) {
              uVar18 = (long)(int)(uVar31 + 1);
              do {
                uVar13 = uVar18;
                uVar18 = uVar13 + 1;
              } while (((int)pcVar21[uVar13 + (lVar28 - (int)(uVar31 + 1)) + 2] & 0xc0U) == 0x80);
            }
            uVar31 = (int)uVar13 + 1;
            uVar13 = (ulong)uVar31;
            uVar36 = uVar36 - 1;
          } while (uVar36 != 0);
LAB_004277d5:
          iVar8 = uVar31 + 3 + iVar8;
          if (iVar8 < 0x47) {
            local_e8 = (byte *)0x0;
            pbVar38 = local_88;
          }
          else {
            pbVar38 = (byte *)printfTempBuf(param_1,(long)iVar8);
            if (pbVar38 == (byte *)0x0) goto switchD_004269c7_default;
            local_e8 = pbVar38;
          }
          if (bVar41) {
            *pbVar38 = bVar5;
            uVar13 = 1;
            if ((int)uVar31 < 1) goto LAB_004288fb;
          }
          else {
            uVar13 = 0;
            if ((int)uVar31 < 1) {
              *pbVar38 = 0;
              if ((iVar16 < 1) || (!bVar40)) {
                uVar13 = 0;
                goto LAB_00426ec9;
              }
              goto LAB_004278ca;
            }
          }
          lVar28 = 0;
          do {
            while( true ) {
              bVar19 = pcVar21[lVar28];
              iVar8 = (int)uVar13;
              uVar13 = (ulong)(iVar8 + 1U);
              pbVar38[iVar8] = bVar19;
              if (bVar19 != bVar5) break;
              lVar28 = lVar28 + 1;
              uVar13 = (ulong)(iVar8 + 2);
              pbVar38[(int)(iVar8 + 1U)] = bVar5;
              if ((int)uVar31 <= (int)lVar28) goto LAB_00427893;
            }
            lVar28 = lVar28 + 1;
          } while ((int)lVar28 < (int)uVar31);
LAB_00427893:
          lVar28 = (long)(int)uVar13;
          pbVar29 = pbVar38 + lVar28;
          if (bVar41) {
            uVar36 = (int)uVar13 + 1;
            uVar13 = (ulong)uVar36;
            lVar37 = (long)(int)uVar36;
            goto LAB_004278a6;
          }
          goto LAB_004278ae;
        }
LAB_00427e03:
        local_88[0] = 0;
        uVar13 = 0;
        pbVar38 = local_88;
        local_e8 = (byte *)0x0;
        if ((iVar16 < 1) || (!bVar40)) goto LAB_00426ec9;
      }
      else {
        if (local_a5 != 0) {
          iVar8 = local_e0[1];
          if (iVar8 < *local_e0) {
            local_e0[1] = iVar8 + 1;
            lVar28 = *(long *)(*(long *)(local_e0 + 2) + (long)iVar8 * 8);
            if (lVar28 != 0) {
              uVar7 = *(ushort *)(lVar28 + 8);
              bVar5 = 0x27;
              if ((~uVar7 & 0x202) == 0) {
LAB_00428950:
                if (*(char *)(lVar28 + 10) == '\x01') {
                  pcVar21 = *(char **)(lVar28 + 0x10);
                  goto LAB_00426a08;
                }
              }
              if ((uVar7 & 1) == 0) {
LAB_00428587:
                pcVar21 = (char *)valueToText(lVar28,1);
                goto LAB_00426a08;
              }
              goto LAB_004285f6;
            }
          }
          bVar5 = 0x27;
LAB_004285f6:
          if (cVar35 != '\n') goto LAB_00427df0;
          if (uVar36 != 0) {
            bVar41 = false;
            pcVar21 = "NULL";
            goto LAB_00427799;
          }
          goto LAB_00427e03;
        }
        uVar31 = *param_3;
        if (uVar31 < 0x30) {
          puVar20 = (undefined8 *)((ulong)uVar31 + *(long *)(param_3 + 4));
          *param_3 = uVar31 + 8;
        }
        else {
          puVar20 = *(undefined8 **)(param_3 + 2);
          *(undefined8 **)(param_3 + 2) = puVar20 + 1;
        }
        pcVar21 = (char *)*puVar20;
        bVar5 = 0x27;
LAB_00426a08:
        if (pcVar21 == (char *)0x0) goto LAB_004285f6;
        if (uVar36 != 0) {
          bVar41 = cVar35 == '\n';
          goto LAB_00427799;
        }
        if (cVar35 != '\n') goto LAB_00427e03;
        local_88[0] = bVar5;
        pbVar38 = local_88;
        local_e8 = (byte *)0x0;
LAB_004288fb:
        lVar37 = 2;
        uVar13 = 2;
        lVar28 = 1;
LAB_004278a6:
        pbVar38[lVar28] = bVar5;
        pbVar29 = pbVar38 + lVar37;
LAB_004278ae:
        *pbVar29 = 0;
LAB_004278ba:
        if (!(bool)(0 < iVar16 & bVar40)) goto LAB_00426ec9;
LAB_004278c2:
        if (0 < (int)uVar13) goto LAB_00427bd5;
      }
LAB_004278ca:
      uVar17 = (ulong)(uint)(iVar16 - (int)uVar13);
      goto LAB_00427474;
    case '\v':
      if ((*(byte *)((long)param_1 + 0x1d) & 1) == 0) goto switchD_004269c7_default;
      uVar36 = *param_3;
      if (uVar36 < 0x30) {
        plVar12 = (long *)((ulong)uVar36 + *(long *)(param_3 + 4));
        *param_3 = uVar36 + 8;
      }
      else {
        plVar12 = *(long **)(param_3 + 2);
        *(long **)(param_3 + 2) = plVar12 + 1;
      }
      puVar20 = (undefined8 *)*plVar12;
      if ((puVar20 == (undefined8 *)0x0) || (*(int *)(puVar20 + 1) == 0)) goto LAB_0042704a;
      sqlite3_str_append(param_1,*puVar20);
      sqlite3_str_append(param_1,pbVar38,0);
      break;
    case '\f':
      if ((*(byte *)((long)param_1 + 0x1d) & 1) == 0) goto switchD_004269c7_default;
      uVar36 = *param_3;
      if (uVar36 < 0x30) {
        *param_3 = uVar36 + 8;
        lVar28 = *(long *)((ulong)uVar36 + *(long *)(param_3 + 4));
        lVar37 = *(long *)(lVar28 + 0x18);
        if (lVar37 != 0) goto LAB_00427149;
LAB_004276aa:
        if (*(long *)(lVar28 + 0x10) == 0) {
          if (*(long *)(lVar28 + 0x28) == 0) goto LAB_0042704a;
          sqlite3_str_appendf(param_1,"SUBQUERY %u",*(undefined4 *)(*(long *)(lVar28 + 0x28) + 0x10)
                             );
          sqlite3_str_append(param_1,pbVar38,0);
          break;
        }
LAB_00427155:
        if (*(long *)(lVar28 + 8) != 0) {
          sqlite3_str_appendall(param_1);
          sqlite3_str_append(param_1,&DAT_004b7fa9,1);
        }
        lVar37 = *(long *)(lVar28 + 0x10);
      }
      else {
        plVar12 = *(long **)(param_3 + 2);
        *(long **)(param_3 + 2) = plVar12 + 1;
        lVar28 = *plVar12;
        lVar37 = *(long *)(lVar28 + 0x18);
        if (lVar37 == 0) goto LAB_004276aa;
LAB_00427149:
        if ((bVar40) && (*(long *)(lVar28 + 0x10) != 0)) goto LAB_00427155;
      }
      sqlite3_str_appendall(param_1,lVar37);
LAB_0042704a:
      sqlite3_str_append(param_1,pbVar38,0);
      break;
    case '\r':
      bVar5 = (&DAT_004bf8a2)[lVar28 * 6] & 1;
      if (((&DAT_004bf8a2)[lVar28 * 6] & 1) == 0) {
        if (local_a5 == 0) {
          uVar31 = *param_3;
          goto LAB_0042764f;
        }
        goto LAB_004278d2;
      }
      bVar5 = 0;
      if (local_a5 == 0) {
        uVar31 = *param_3;
        goto LAB_00427219;
      }
      goto LAB_004278f2;
    default:
      goto switchD_004269c7_default;
    }
    goto LAB_00427057;
  case 0x2b:
    iVar8 = (int)(char)pbVar29[1];
    local_d8 = 0x2b;
    pbVar30 = pbVar29 + 1;
    break;
  case 0x2c:
    iVar8 = (int)(char)pbVar29[1];
    bVar5 = 0x2c;
    pbVar30 = pbVar29 + 1;
    break;
  case 0x2d:
    iVar8 = (int)(char)pbVar29[1];
    bVar3 = true;
    pbVar30 = pbVar29 + 1;
    break;
  case 0x2e:
    iVar8 = (int)(char)pbVar29[1];
    if (iVar8 == 0x2a) {
      if (local_a5 == 0) {
        uVar36 = *param_3;
        if (uVar36 < 0x30) {
          puVar24 = (uint *)((ulong)uVar36 + *(long *)(param_3 + 4));
          *param_3 = uVar36 + 8;
        }
        else {
          puVar24 = *(uint **)(param_3 + 2);
          *(uint **)(param_3 + 2) = puVar24 + 2;
        }
        uVar31 = *puVar24;
LAB_00426f38:
        uVar36 = uVar31;
        if ((int)uVar31 < 0) {
          uVar36 = 0xffffffff;
          if (uVar31 != 0x80000000) {
            uVar36 = -uVar31;
          }
        }
      }
      else {
        uVar36 = 0;
        iVar8 = local_e0[1];
        if (iVar8 < *local_e0) {
          local_e0[1] = iVar8 + 1;
          uVar31 = sqlite3VdbeIntValue(*(undefined8 *)(*(long *)(local_e0 + 2) + (long)iVar8 * 8));
          goto LAB_00426f38;
        }
      }
      iVar8 = (int)(char)pbVar29[2];
      pbVar30 = pbVar29 + 2;
    }
    else {
      uVar31 = iVar8 - 0x30;
      pbVar30 = pbVar29 + 1;
      uVar36 = 0;
      if (uVar31 < 10) {
        do {
          pbVar30 = pbVar30 + 1;
          uVar36 = uVar31 + uVar36 * 10;
          iVar8 = (int)(char)*pbVar30;
          uVar31 = iVar8 - 0x30;
        } while (uVar31 < 10);
        uVar36 = uVar36 & 0x7fffffff;
      }
    }
    if (iVar8 != 0x6c) goto switchD_004268ea_caseD_22;
    iVar8 = (int)(char)*pbVar30;
    break;
  case 0x30:
    iVar8 = (int)(char)pbVar29[1];
    bVar34 = true;
    pbVar30 = pbVar29 + 1;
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
    iVar16 = (int)(char)pbVar29[1];
    uVar17 = (ulong)(iVar8 - 0x30);
    pbVar30 = pbVar29 + 1;
    if (iVar16 - 0x30U < 10) {
      do {
        pbVar29 = pbVar30;
        pbVar30 = pbVar29 + 1;
        uVar31 = iVar16 + -0x30 + (int)uVar17 * 10;
        uVar17 = (ulong)uVar31;
        iVar16 = (int)(char)*pbVar30;
      } while (iVar16 - 0x30U < 10);
      uVar17 = (ulong)(uVar31 & 0x7fffffff);
      iVar8 = iVar16;
    }
    else {
      iVar8 = iVar16;
    }
    if ((iVar8 != 0x2e) && (iVar8 != 0x6c)) {
      cVar15 = '\0';
      goto LAB_00426975;
    }
    iVar8 = (int)(char)pbVar29[1];
    pbVar30 = pbVar29 + 1;
    break;
  case 0x6c:
    iVar8 = (int)(char)pbVar29[1];
    if (iVar8 == 0x6c) {
      iVar8 = (int)(char)pbVar29[2];
      cVar15 = '\x02';
      pbVar30 = pbVar29 + 2;
    }
    else {
      pbVar30 = pbVar29 + 1;
      cVar15 = '\x01';
    }
    goto LAB_00426975;
  }
  pbVar29 = pbVar30;
  if (iVar8 == 0) goto switchD_004268ea_caseD_22;
  goto LAB_004268d0;
  while( true ) {
    pbVar29 = pbVar33 + 2;
    pbVar33[1] = 0x30;
    pbVar33 = pbVar29;
    if (pbVar29 == pbVar14) break;
LAB_00428424:
    *pbVar33 = 0x30;
    if (pbVar14 == pbVar33 + 1) break;
  }
LAB_004283ff:
  if (bVar41) {
    *pbVar14 = 0x2e;
    pbVar14 = pbVar14 + 1;
LAB_00426c9c:
    if (0 < (int)uVar31) {
      pbVar33 = pbVar14 + uVar31;
      pbVar29 = pbVar14;
      while (pbVar23 = pbVar29 + 1, iVar8 != 0) {
        iVar8 = iVar8 + -1;
        *pbVar29 = (char)(int)ROUND(dVar44) + 0x30;
        dVar44 = (dVar44 - (double)(int)ROUND(dVar44)) * 10.0;
        if (pbVar23 == pbVar33) goto LAB_00426d0d;
        pbVar29 = pbVar23;
      }
      *pbVar29 = 0x30;
      for (; (pbVar23 != pbVar33 && (*pbVar23 = 0x30, pbVar33 != pbVar23 + 1));
          pbVar23 = pbVar23 + 2) {
        pbVar23[1] = 0x30;
      }
LAB_00426d0d:
      pbVar14 = pbVar14 + (ulong)(uVar31 - 1) + 1;
    }
    if ((bool)(bVar2 & bVar41)) {
      for (; pbVar14[-1] == 0x30; pbVar14 = pbVar14 + -1) {
        pbVar14[-1] = 0;
      }
      if (pbVar14[-1] == 0x2e) {
        if (bVar40) {
          *pbVar14 = 0x30;
          pbVar14 = pbVar14 + 1;
        }
        else {
          pbVar14[-1] = 0;
          pbVar14 = pbVar14 + -1;
        }
      }
    }
  }
LAB_00426d2e:
  if (cVar35 == '\x02') {
    *pbVar14 = "0123456789ABCDEF0123456789abcdef"[(byte)(&DAT_004bf8a4)[lVar28 * 6]];
    bVar5 = 0x2b;
    if ((int)uVar36 < 0) {
      uVar36 = -uVar36;
      bVar5 = 0x2d;
    }
    pbVar14[1] = bVar5;
    pbVar29 = pbVar14 + 2;
    if (99 < (int)uVar36) {
      pbVar29 = pbVar14 + 3;
      pbVar14[2] = (char)(uVar36 / 100) + 0x30;
      uVar36 = uVar36 % 100;
    }
    pbVar14 = pbVar29 + 2;
    *pbVar29 = (char)(uVar36 / 10) + 0x30;
    pbVar29[1] = (char)uVar36 + (char)(uVar36 / 10) * -10 + 0x30;
  }
  *pbVar14 = 0;
  iVar8 = (int)((long)pbVar14 - (long)pbVar38);
  uVar13 = (long)pbVar14 - (long)pbVar38 & 0xffffffff;
  if ((bool)((bVar3 ^ 1U) & bVar34)) {
    if (iVar8 < iVar16) {
      iVar8 = iVar16 - iVar8;
      while (iVar8 <= iVar16) {
        pbVar38[lVar32] = pbVar38[lVar32 - iVar8];
        lVar32 = lVar32 + -1;
        iVar16 = (int)lVar32;
      }
      memset(pbVar38 + (local_d8 != 0),0x30,(long)iVar8);
      uVar13 = uVar17;
    }
  }
  else {
    uVar17 = (ulong)(uint)(iVar16 - iVar8);
    if (0 < iVar16 - iVar8) {
LAB_00427474:
      iVar8 = (int)uVar17;
joined_r0x0042747c:
      iVar39 = (int)uVar17;
      if (bVar3) {
        sqlite3_str_append(param_1,pbVar38);
        uVar36 = *(uint *)(param_1 + 3);
        uVar13 = (ulong)uVar36;
        if ((long)(ulong)*(uint *)(param_1 + 2) <= (long)((long)iVar8 + uVar13)) {
          iVar39 = sqlite3StrAccumEnlarge(param_1,uVar17);
          if (iVar39 < 1) goto LAB_00426d6b;
          uVar36 = *(uint *)(param_1 + 3);
          uVar13 = (ulong)uVar36;
        }
        *(uint *)(param_1 + 3) = uVar36 + 1;
        *(undefined1 *)(param_1[1] + uVar13) = 0x20;
        while (iVar39 = iVar39 + -1, iVar39 != 0) {
          uVar36 = *(uint *)(param_1 + 3);
          *(uint *)(param_1 + 3) = uVar36 + 1;
          *(undefined1 *)(param_1[1] + (ulong)uVar36) = 0x20;
        }
        goto LAB_00426d6b;
      }
      uVar36 = *(uint *)(param_1 + 3);
      uVar18 = (ulong)uVar36;
      if ((long)(ulong)*(uint *)(param_1 + 2) <= (long)((long)iVar8 + uVar18)) {
        iVar39 = sqlite3StrAccumEnlarge(param_1,uVar17);
        uVar13 = uVar13 & 0xffffffff;
        if (iVar39 < 1) goto LAB_00426d60;
        uVar36 = *(uint *)(param_1 + 3);
        uVar18 = (ulong)uVar36;
      }
      *(uint *)(param_1 + 3) = uVar36 + 1;
      *(undefined1 *)(param_1[1] + uVar18) = 0x20;
      iVar39 = iVar39 + -1;
      if (iVar39 != 0) {
        do {
          uVar36 = *(uint *)(param_1 + 3);
          *(uint *)(param_1 + 3) = uVar36 + 1;
          *(undefined1 *)(param_1[1] + (ulong)uVar36) = 0x20;
          iVar39 = iVar39 + -1;
        } while (iVar39 != 0);
        sqlite3_str_append(param_1,pbVar38,uVar13);
        goto LAB_00426d6b;
      }
    }
  }
LAB_00426d60:
  sqlite3_str_append(param_1,pbVar38,uVar13);
LAB_00426d6b:
  if (local_e8 != (byte *)0x0) {
    param_2 = pbVar30 + 1;
    sqlite3DbFreeNN(*param_1);
    bVar5 = pbVar30[1];
    if (bVar5 != 0) goto LAB_0042688f;
    goto switchD_004269c7_default;
  }
LAB_00427057:
  param_2 = pbVar30 + 1;
  if (pbVar30[1] == 0) goto switchD_004269c7_default;
  if (pbVar30[1] == 0x25) goto LAB_00426898;
LAB_00427070:
  pbVar29 = param_2;
  do {
    pbVar38 = pbVar29;
    pbVar29 = pbVar38 + 1;
    if (pbVar38[1] == 0) break;
  } while (pbVar38[1] != 0x25);
  sqlite3_str_append(param_1,param_2,(int)pbVar29 - (int)param_2);
  if (*pbVar29 == 0) goto switchD_004269c7_default;
  bVar5 = pbVar38[2];
  pbVar38 = param_2;
  goto joined_r0x004268a0;
}

