
/* WARNING: Type propagation algorithm not settling */

ulonglong FUN_14002db10(longlong *param_1,longlong *param_2,uint *param_3,longlong *param_4,
                       char param_5)

{
  char cVar1;
  byte bVar2;
  byte bVar3;
  longlong lVar4;
  longlong lVar5;
  undefined1 *puVar6;
  bool bVar7;
  uint uVar8;
  uint uVar9;
  byte *pbVar10;
  ulonglong uVar11;
  undefined8 uVar12;
  longlong *plVar13;
  ulonglong uVar14;
  int iVar15;
  uint *puVar16;
  uint uVar17;
  ulonglong uVar18;
  undefined8 *puVar19;
  undefined4 *puVar20;
  uint uVar21;
  uint uVar22;
  longlong lVar23;
  longlong *plVar24;
  char *pcVar25;
  longlong *plVar26;
  longlong *plVar27;
  uint uVar28;
  longlong lVar29;
  uint uVar30;
  bool bVar31;
  longlong local_a0;
  longlong *local_98;
  uint local_8c;
  ulonglong local_88;
  longlong local_80;
  uint *local_78;
  uint local_6c;
  uint local_68;
  uint local_64;
  longlong *local_60;
  longlong local_58;
  longlong local_50;
  longlong local_48;
  
  lVar29 = param_1[3];
  uVar8 = *(uint *)(param_1 + 8);
  local_88 = (ulonglong)uVar8;
  uVar21 = *(uint *)(*(longlong *)(lVar29 + 0x50) + 0x24);
  uVar21 = uVar21 >> 0x18 | (uVar21 & 0xff0000) >> 8 | (uVar21 & 0xff00) << 8 | uVar21 << 0x18;
  if (uVar8 <= uVar21) {
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0x117e3)
    ;
    return 0xb;
  }
  if (uVar21 != 0) {
    local_8c = (uint)param_4;
    if (param_5 == '\x02') {
      bVar31 = true;
    }
    else if ((param_5 == '\x01') && (local_8c <= uVar8)) {
      param_4 = (longlong *)0x0;
      uVar12 = FUN_14002d8b0(param_1,local_8c,(char *)&local_58,(uint *)0x0);
      bVar31 = (char)local_58 == '\x02';
      uVar8 = (uint)uVar12;
      if (uVar8 != 0) goto LAB_14002e71a;
    }
    else {
      bVar31 = false;
    }
    lVar23 = *(longlong *)(lVar29 + 0x70);
    lVar4 = *(longlong *)(lVar23 + 0x28);
    if (((*(byte *)(lVar23 + 0x34) & 4) == 0) ||
       (*(uint *)(lVar4 + 0x20) < *(uint *)(lVar23 + 0x30))) {
      if (*(uint *)(lVar4 + 0x30) != 0) {
        return (ulonglong)*(uint *)(lVar4 + 0x30);
      }
      if (*(uint *)(lVar4 + 0xc0) < *(uint *)(lVar4 + 0xb8)) {
        uVar8 = FUN_14002c000(lVar23);
      }
      else {
        uVar8 = FUN_14002c390(lVar23,(ulonglong)*(uint *)(lVar4 + 0xb8),param_3,param_4);
      }
    }
    else {
      if (*(int *)(lVar4 + 0x80) == 0) goto LAB_14002dca8;
      uVar8 = FUN_1400225b0(lVar23);
    }
    if (uVar8 == 0) {
LAB_14002dca8:
      uVar8 = uVar21 - 1;
      *(uint *)(*(longlong *)(lVar29 + 0x50) + 0x24) =
           uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 | uVar8 * 0x1000000;
      lVar23 = 0;
      local_6c = 0;
      local_98 = param_1;
      local_80 = lVar29;
      local_78 = param_3;
      local_60 = param_2;
LAB_14002dced:
      if (lVar23 == 0) {
        lVar29 = *(longlong *)(local_80 + 0x50);
        uVar8 = (uint)*(byte *)(lVar29 + 0x22) << 8 |
                (uint)*(byte *)(lVar29 + 0x21) << 0x10 | (uint)*(byte *)(lVar29 + 0x20) << 0x18;
        pbVar10 = (byte *)(lVar29 + 0x23);
      }
      else {
        pbVar10 = *(byte **)(lVar23 + 0x50);
        uVar8 = (uint)pbVar10[2] << 8 | (uint)pbVar10[1] << 0x10 | (uint)*pbVar10 << 0x18;
        pbVar10 = pbVar10 + 3;
      }
      uVar8 = *pbVar10 | uVar8;
      local_50 = lVar23;
      if (((uint)local_88 < uVar8) || (uVar21 < local_6c)) {
        uVar11 = 0xb;
        FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                      0x1181b);
        lVar29 = local_50;
        goto LAB_14002e6c2;
      }
      plVar27 = (longlong *)0x0;
      uVar11 = FUN_14002f020(param_1,(ulonglong)uVar8,&local_58);
      lVar29 = local_50;
      plVar13 = local_60;
      plVar26 = local_98;
      if ((int)uVar11 != 0) {
        uVar11 = uVar11 & 0xffffffff;
        goto LAB_14002e6c2;
      }
      lVar23 = CONCAT71(local_58._1_7_,(char)local_58);
      puVar20 = *(undefined4 **)(lVar23 + 0x50);
      uVar30 = puVar20[1];
      uVar30 = uVar30 >> 0x18 | (uVar30 & 0xff0000) >> 8 | (uVar30 & 0xff00) << 8 | uVar30 << 0x18;
      local_48 = lVar23;
      if ((!bVar31) && (uVar30 == 0)) {
        lVar29 = *(longlong *)(lVar23 + 0x70);
        lVar4 = *(longlong *)(lVar29 + 0x28);
        if (((*(byte *)(lVar29 + 0x34) & 4) == 0) ||
           (*(uint *)(lVar4 + 0x20) < *(uint *)(lVar29 + 0x30))) {
          uVar11 = (ulonglong)*(uint *)(lVar4 + 0x30);
          if (*(uint *)(lVar4 + 0x30) != 0) goto LAB_14002e66c;
          if (*(uint *)(lVar4 + 0xc0) < *(uint *)(lVar4 + 0xb8)) {
            uVar30 = FUN_14002c000(lVar29);
          }
          else {
            uVar30 = FUN_14002c390(lVar29,(ulonglong)*(uint *)(lVar4 + 0xb8),lVar23,plVar27);
          }
LAB_14002dec7:
          uVar11 = (ulonglong)uVar30;
          if (uVar30 != 0) goto LAB_14002e66c;
          puVar20 = *(undefined4 **)(local_48 + 0x50);
          lVar23 = local_48;
        }
        else if (*(int *)(lVar4 + 0x80) != 0) {
          uVar30 = FUN_1400225b0(lVar29);
          goto LAB_14002dec7;
        }
        *local_78 = uVar8;
        *(undefined4 *)(*(longlong *)(local_80 + 0x50) + 0x20) = *puVar20;
        *plVar13 = lVar23;
        plVar13 = &local_58;
        uVar11 = 0;
        lVar23 = 0;
        lVar29 = local_50;
        goto LAB_14002e309;
      }
      if (uVar30 <= (*(uint *)(param_1 + 7) >> 2) - 2) {
        if (!bVar31) {
LAB_14002de07:
          if (uVar30 == 0) {
            uVar11 = 0;
            goto LAB_14002e313;
          }
          uVar8 = 0;
          if (local_8c != 0) {
            if (param_5 == '\x02') {
              uVar9 = 8;
              uVar11 = 0;
              do {
                uVar17 = *(uint *)((longlong)puVar20 + (ulonglong)uVar9);
                if ((uVar17 >> 0x18 | (uVar17 & 0xff0000) >> 8 | (uVar17 & 0xff00) << 8 |
                    uVar17 << 0x18) <= local_8c) {
                  uVar8 = (uint)uVar11;
                  break;
                }
                uVar11 = uVar11 + 1;
                uVar9 = uVar9 + 4;
              } while (uVar30 != uVar11);
            }
            else if (uVar30 != 1) {
              uVar8 = puVar20[2];
              uVar8 = (uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 |
                      uVar8 << 0x18) - local_8c;
              uVar9 = -uVar8;
              if (SBORROW4(0,uVar8)) {
                uVar9 = 0x7fffffff;
              }
              if (-1 < (int)uVar8) {
                uVar9 = uVar8;
              }
              uVar8 = 0;
              uVar11 = 1;
              uVar17 = 0xc;
              do {
                plVar27 = (longlong *)(ulonglong)uVar9;
                uVar22 = *(uint *)((longlong)puVar20 + (ulonglong)uVar17);
                uVar28 = (uVar22 >> 0x18 | (uVar22 & 0xff0000) >> 8 | (uVar22 & 0xff00) << 8 |
                         uVar22 << 0x18) - local_8c;
                uVar22 = -uVar28;
                if (SBORROW4(0,uVar28)) {
                  uVar22 = 0x7fffffff;
                }
                if (-1 < (int)uVar28) {
                  uVar22 = uVar28;
                }
                if (uVar22 < uVar9) {
                  uVar9 = uVar22;
                  uVar8 = (uint)uVar11;
                }
                uVar11 = uVar11 + 1;
                uVar17 = uVar17 + 4;
              } while (uVar30 != uVar11);
            }
          }
          uVar18 = (ulonglong)(uVar8 * 4 + 8);
          uVar9 = *(uint *)((longlong)puVar20 + uVar18);
          uVar9 = uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18;
          if ((uVar9 <= (uint)local_88) && (1 < uVar9)) {
            param_1 = plVar26;
            if ((uVar9 != local_8c) && ((param_5 != '\x02' || local_8c <= uVar9 && (bVar31)))) {
              uVar11 = 0;
              bVar31 = true;
              goto LAB_14002e313;
            }
            *local_78 = uVar9;
            lVar29 = *(longlong *)(lVar23 + 0x70);
            lVar4 = *(longlong *)(lVar29 + 0x28);
            if (((*(byte *)(lVar29 + 0x34) & 4) == 0) ||
               (*(uint *)(lVar4 + 0x20) < *(uint *)(lVar29 + 0x30))) {
              uVar11 = (ulonglong)*(uint *)(lVar4 + 0x30);
              if (*(uint *)(lVar4 + 0x30) != 0) goto LAB_14002e66c;
              if (*(uint *)(lVar4 + 0xc0) < *(uint *)(lVar4 + 0xb8)) {
                uVar9 = FUN_14002c000(lVar29);
              }
              else {
                uVar9 = FUN_14002c390(lVar29,(ulonglong)*(uint *)(lVar4 + 0xb8),lVar23,plVar27);
              }
LAB_14002e175:
              uVar11 = (ulonglong)uVar9;
              if (uVar9 != 0) goto LAB_14002e66c;
            }
            else if (*(int *)(lVar4 + 0x80) != 0) {
              uVar9 = FUN_1400225b0(lVar29);
              goto LAB_14002e175;
            }
            lVar29 = local_50;
            plVar13 = local_60;
            uVar9 = uVar30 - 1;
            if (uVar8 < uVar9) {
              *(undefined4 *)((longlong)puVar20 + uVar18) =
                   *(undefined4 *)((longlong)puVar20 + (ulonglong)(uVar30 * 4 + 4));
            }
            puVar20[1] = uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 |
                         uVar9 * 0x1000000;
            uVar8 = *local_78;
            uVar18 = (ulonglong)uVar8;
            puVar16 = (uint *)plVar26[0xc];
            plVar27 = (longlong *)0x1;
            if (puVar16 != (uint *)0x0) {
              if (*puVar16 < uVar8) {
LAB_14002e1c6:
                plVar27 = (longlong *)0x0;
              }
              else {
                uVar8 = uVar8 - 1;
                if (uVar8 < *puVar16) {
                  do {
                    uVar30 = puVar16[2];
                    if (uVar30 == 0) {
                      if (*puVar16 < 0xf81) {
                        plVar27 = (longlong *)
                                  (ulonglong)
                                  ((*(byte *)((longlong)puVar16 + (ulonglong)(uVar8 >> 3) + 0x10) >>
                                    (uVar8 & 7) & 1) == 0);
                      }
                      else {
                        uVar11 = (ulonglong)(uVar8 % 0x7c);
                        uVar30 = puVar16[uVar11 + 4];
                        if (uVar30 != 0) {
                          goto LAB_14002e3c7;
                        }
                      }
                      break;
                    }
                    uVar11 = (ulonglong)uVar8;
                    uVar8 = uVar8 % uVar30;
                    puVar16 = *(uint **)(puVar16 + (uVar11 / uVar30) * 2 + 4);
                  } while (puVar16 != (uint *)0x0);
                }
              }
            }
            goto LAB_14002e3e6;
          }
          uVar11 = 0xb;
          FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                        0x1189b);
          lVar29 = local_50;
          lVar23 = local_48;
          goto joined_r0x00014002e65c;
        }
        if ((uVar8 != local_8c) && (!(param_5 == '\x02' && uVar8 < local_8c))) goto LAB_14002de07;
        *local_78 = uVar8;
        *local_60 = lVar23;
        lVar4 = *(longlong *)(lVar23 + 0x70);
        lVar5 = *(longlong *)(lVar4 + 0x28);
        if (((*(byte *)(lVar4 + 0x34) & 4) == 0) ||
           (*(uint *)(lVar5 + 0x20) < *(uint *)(lVar4 + 0x30))) {
          uVar11 = (ulonglong)*(uint *)(lVar5 + 0x30);
          if (*(uint *)(lVar5 + 0x30) != 0) goto LAB_14002e670;
          if (*(uint *)(lVar5 + 0xc0) < *(uint *)(lVar5 + 0xb8)) {
            uVar8 = FUN_14002c000(lVar4);
          }
          else {
            uVar8 = FUN_14002c390(lVar4,(ulonglong)*(uint *)(lVar5 + 0xb8),lVar23,plVar27);
          }
LAB_14002dfb0:
          uVar11 = (ulonglong)uVar8;
          if (uVar8 != 0) goto LAB_14002e670;
        }
        else if (*(int *)(lVar5 + 0x80) != 0) {
          uVar8 = FUN_1400225b0(lVar4);
          goto LAB_14002dfb0;
        }
        if (uVar30 == 0) {
          if (lVar29 == 0) {
            *(undefined4 *)(*(longlong *)(local_80 + 0x50) + 0x20) =
                 **(undefined4 **)(local_48 + 0x50);
            goto LAB_14002e2ff;
          }
          lVar23 = *(longlong *)(lVar29 + 0x70);
          lVar4 = *(longlong *)(lVar23 + 0x28);
          if (((*(byte *)(lVar23 + 0x34) & 4) == 0) ||
             (*(uint *)(lVar4 + 0x20) < *(uint *)(lVar23 + 0x30))) {
            uVar11 = (ulonglong)*(uint *)(lVar4 + 0x30);
            if (*(uint *)(lVar4 + 0x30) != 0) goto LAB_14002e670;
            if (*(uint *)(lVar4 + 0xc0) < *(uint *)(lVar4 + 0xb8)) {
              uVar8 = FUN_14002c000(lVar23);
            }
            else {
              uVar8 = FUN_14002c390(lVar23,(ulonglong)*(uint *)(lVar4 + 0xb8),local_48,plVar27);
            }
LAB_14002e2e3:
            uVar11 = (ulonglong)uVar8;
            if (uVar8 != 0) goto LAB_14002e670;
          }
          else if (*(int *)(lVar4 + 0x80) != 0) {
            uVar8 = FUN_1400225b0(lVar23);
            goto LAB_14002e2e3;
          }
          **(undefined4 **)(lVar29 + 0x50) = **(undefined4 **)(local_48 + 0x50);
        }
        else {
          lVar23 = *(longlong *)(local_48 + 0x50);
          bVar2 = *(byte *)(lVar23 + 10);
          bVar3 = *(byte *)(lVar23 + 0xb);
          uVar8 = (uint)bVar2 << 8 |
                  (uint)*(byte *)(lVar23 + 9) << 0x10 | (uint)*(byte *)(lVar23 + 8) << 0x18 |
                  (uint)bVar3;
          if ((uint)local_88 < uVar8) {
            uVar11 = 0xb;
            FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                          0x1185a);
            goto LAB_14002e670;
          }
          plVar26 = (longlong *)0x0;
          local_68 = (uint)*(byte *)(lVar23 + 8);
          local_64 = (uint)*(byte *)(lVar23 + 9);
          uVar12 = FUN_14002f020(param_1,(ulonglong)uVar8,&local_a0);
          lVar23 = local_a0;
          uVar8 = (uint)uVar12;
          if (uVar8 != 0) {
LAB_14002e731:
            uVar11 = (ulonglong)uVar8;
            goto LAB_14002e670;
          }
          lVar29 = *(longlong *)(local_a0 + 0x70);
          lVar4 = *(longlong *)(lVar29 + 0x28);
          if (((*(byte *)(lVar29 + 0x34) & 4) == 0) ||
             (*(uint *)(lVar4 + 0x20) < *(uint *)(lVar29 + 0x30))) {
            uVar8 = *(uint *)(lVar4 + 0x30);
            if (uVar8 == 0) {
              if (*(uint *)(lVar4 + 0xc0) < *(uint *)(lVar4 + 0xb8)) {
                uVar8 = FUN_14002c000(lVar29);
              }
              else {
                uVar8 = FUN_14002c390(lVar29,(ulonglong)*(uint *)(lVar4 + 0xb8),local_48,plVar26);
              }
              goto LAB_14002e21a;
            }
LAB_14002e660:
            uVar11 = (ulonglong)uVar8;
            FUN_14002da50(lVar23);
            goto LAB_14002e66c;
          }
          if (*(int *)(lVar4 + 0x80) != 0) {
            uVar8 = FUN_1400225b0(lVar29);
LAB_14002e21a:
            if (uVar8 != 0) goto LAB_14002e660;
          }
          **(undefined4 **)(lVar23 + 0x50) = **(undefined4 **)(local_48 + 0x50);
          uVar8 = uVar30 - 1;
          *(uint *)(*(longlong *)(lVar23 + 0x50) + 4) =
               uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 | uVar8 * 0x1000000;
          puVar19 = (undefined8 *)(*(longlong *)(local_48 + 0x50) + 0xc);
          uVar11 = (ulonglong)(uVar30 * 4 - 4);
          FUN_1400d2d90((undefined8 *)(*(longlong *)(lVar23 + 0x50) + 8),puVar19,uVar11);
          FUN_14002da50(lVar23);
          lVar29 = local_50;
          if (local_50 == 0) {
            lVar23 = *(longlong *)(local_80 + 0x50);
            *(char *)(lVar23 + 0x20) = (char)local_68;
            *(char *)(lVar23 + 0x21) = (char)local_64;
            *(byte *)(lVar23 + 0x22) = bVar2;
            *(byte *)(lVar23 + 0x23) = bVar3;
          }
          else {
            uVar8 = FUN_14000bb90(*(longlong *)(local_50 + 0x70),puVar19,uVar11,plVar26);
            if (uVar8 != 0) goto LAB_14002e731;
            puVar6 = *(undefined1 **)(lVar29 + 0x50);
            *puVar6 = (char)local_68;
            puVar6[1] = (char)local_64;
            puVar6[2] = bVar2;
            puVar6[3] = bVar3;
          }
        }
LAB_14002e2ff:
        lVar23 = 0;
        plVar13 = &local_58;
        uVar11 = 0;
        goto LAB_14002e309;
      }
      uVar11 = 0xb;
      FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                    0x11838);
LAB_14002e66c:
      lVar29 = local_50;
      goto LAB_14002e670;
    }
    goto LAB_14002e71a;
  }
  cVar1 = *(char *)((longlong)param_1 + 0x23);
  lVar29 = *(longlong *)(lVar29 + 0x70);
  lVar23 = *(longlong *)(lVar29 + 0x28);
  if (((*(byte *)(lVar29 + 0x34) & 4) == 0) || (*(uint *)(lVar23 + 0x20) < *(uint *)(lVar29 + 0x30))
     ) {
    if (*(uint *)(lVar23 + 0x30) != 0) {
      return (ulonglong)*(uint *)(lVar23 + 0x30);
    }
    if (*(uint *)(lVar23 + 0xc0) < *(uint *)(lVar23 + 0xb8)) {
      uVar21 = FUN_14002c000(lVar29);
    }
    else {
      uVar21 = FUN_14002c390(lVar29,(ulonglong)*(uint *)(lVar23 + 0xb8),param_3,param_4);
    }
LAB_14002e44b:
    if (uVar21 != 0) {
      return (ulonglong)uVar21;
    }
    uVar8 = *(uint *)(param_1 + 8);
  }
  else if (*(int *)(lVar23 + 0x80) != 0) {
    uVar21 = FUN_1400225b0(lVar29);
    goto LAB_14002e44b;
  }
  uVar21 = uVar8 + 1;
  *(uint *)(param_1 + 8) = uVar21;
  uVar30 = DAT_14011ca20 / *(uint *)((longlong)param_1 + 0x34);
  if (uVar8 == uVar30) {
    uVar21 = uVar8 + 2;
    *(uint *)(param_1 + 8) = uVar21;
  }
  plVar26 = (longlong *)(ulonglong)(cVar1 == '\0');
  if (*(char *)((longlong)param_1 + 0x21) != '\0') {
    uVar8 = 0;
    if (1 < uVar21) {
      iVar15 = (uVar21 - 2) - (uVar21 - 2) % (*(uint *)(param_1 + 7) / 5 + 1);
      uVar8 = iVar15 + (uint)(iVar15 + 1U == uVar30) + 2;
    }
    if (uVar8 == uVar21) {
      pcVar25 = (char *)&local_58;
      uVar11 = (ulonglong)uVar21;
      plVar13 = plVar26;
      uVar12 = FUN_14002f020(param_1,uVar11,(undefined8 *)pcVar25);
      uVar8 = (uint)uVar12;
      if (uVar8 != 0) goto LAB_14002e71a;
      uVar21 = FUN_14000bb90(*(longlong *)(CONCAT71(local_58._1_7_,(char)local_58) + 0x70),uVar11,
                             pcVar25,plVar13);
      FUN_14002da50(CONCAT71(local_58._1_7_,(char)local_58));
      if (uVar21 != 0) {
        return (ulonglong)uVar21;
      }
      uVar8 = *(uint *)(param_1 + 8);
      uVar21 = uVar8 + 1;
      *(uint *)(param_1 + 8) = uVar21;
      if (uVar8 == DAT_14011ca20 / *(uint *)((longlong)param_1 + 0x34)) {
        uVar21 = uVar8 + 2;
        *(uint *)(param_1 + 8) = uVar21;
      }
    }
  }
  *(uint *)(*(longlong *)(param_1[3] + 0x50) + 0x1c) =
       uVar21 >> 0x18 | (uVar21 & 0xff0000) >> 8 | (uVar21 & 0xff00) << 8 | uVar21 << 0x18;
  uVar11 = (ulonglong)*(uint *)(param_1 + 8);
  *param_3 = *(uint *)(param_1 + 8);
  plVar13 = param_2;
  uVar12 = FUN_14002f020(param_1,uVar11,param_2);
  uVar8 = (uint)uVar12;
  if (uVar8 == 0) {
    uVar21 = FUN_14000bb90(*(longlong *)(*param_2 + 0x70),uVar11,plVar13,plVar26);
    if (uVar21 == 0) {
      return 0;
    }
    FUN_14002da50(*param_2);
    *param_2 = 0;
    return (ulonglong)uVar21;
  }
LAB_14002e71a:
  return (ulonglong)uVar8;
  while( true ) {
    uVar30 = (int)uVar11 + 1;
    uVar11 = (ulonglong)uVar30;
    if (uVar30 == 0x7c) {
      uVar11 = 0;
    }
    uVar30 = puVar16[uVar11 + 4];
    if (uVar30 == 0) break;
LAB_14002e3c7:
    if (uVar30 == uVar8 + 1) goto LAB_14002e1c6;
  }
LAB_14002e3e6:
  plVar24 = local_60;
  uVar14 = FUN_14002f020(plVar26,uVar18,local_60);
  uVar11 = 0;
  if ((int)uVar14 == 0) {
    uVar8 = FUN_14000bb90(*(longlong *)(*plVar13 + 0x70),uVar18,plVar24,plVar27);
    if (uVar8 == 0) {
      bVar31 = false;
      lVar23 = local_48;
    }
    else {
      FUN_14002da50(*plVar13);
      uVar11 = (ulonglong)uVar8;
      lVar23 = local_48;
LAB_14002e309:
      *plVar13 = 0;
      bVar31 = false;
    }
  }
  else {
    bVar31 = false;
    uVar11 = uVar14 & 0xffffffff;
    lVar23 = local_48;
  }
LAB_14002e313:
  if (lVar29 != 0) {
    puVar19 = *(undefined8 **)(lVar29 + 0x70);
    if ((*(byte *)((longlong)puVar19 + 0x34) & 0x20) == 0) {
      FUN_1400208a0(puVar19);
    }
    else {
      lVar29 = puVar19[5];
      *(int *)(lVar29 + 0x98) = *(int *)(lVar29 + 0x98) + -1;
      puVar19[4] = *(undefined8 *)(lVar29 + 0xa8);
      *(undefined8 **)(lVar29 + 0xa8) = puVar19;
      (**(code **)(**(longlong **)(lVar29 + 0x48) + 0x90))
                (*(longlong **)(lVar29 + 0x48),
                 (ulonglong)(*(int *)(puVar19 + 6) - 1) * *(longlong *)(lVar29 + 0xc0),puVar19[1]);
    }
  }
  local_6c = local_6c + 1;
  bVar7 = !bVar31;
  bVar31 = true;
  if (bVar7) {
    lVar29 = 0;
joined_r0x00014002e65c:
    local_48 = lVar23;
    if (lVar23 != 0) {
LAB_14002e670:
      puVar19 = *(undefined8 **)(local_48 + 0x70);
      if ((*(byte *)((longlong)puVar19 + 0x34) & 0x20) == 0) {
        FUN_1400208a0(puVar19);
      }
      else {
        lVar23 = puVar19[5];
        *(int *)(lVar23 + 0x98) = *(int *)(lVar23 + 0x98) + -1;
        puVar19[4] = *(undefined8 *)(lVar23 + 0xa8);
        *(undefined8 **)(lVar23 + 0xa8) = puVar19;
        (**(code **)(**(longlong **)(lVar23 + 0x48) + 0x90))
                  (*(longlong **)(lVar23 + 0x48),
                   (ulonglong)(*(int *)(puVar19 + 6) - 1) * *(longlong *)(lVar23 + 0xc0),puVar19[1])
        ;
      }
    }
LAB_14002e6c2:
    if (lVar29 == 0) {
      return uVar11;
    }
    puVar19 = *(undefined8 **)(lVar29 + 0x70);
    if ((*(byte *)((longlong)puVar19 + 0x34) & 0x20) == 0) {
      FUN_1400208a0(puVar19);
      return uVar11;
    }
    lVar29 = puVar19[5];
    *(int *)(lVar29 + 0x98) = *(int *)(lVar29 + 0x98) + -1;
    puVar19[4] = *(undefined8 *)(lVar29 + 0xa8);
    *(undefined8 **)(lVar29 + 0xa8) = puVar19;
    (**(code **)(**(longlong **)(lVar29 + 0x48) + 0x90))
              (*(longlong **)(lVar29 + 0x48),
               (ulonglong)(*(int *)(puVar19 + 6) - 1) * *(longlong *)(lVar29 + 0xc0),puVar19[1]);
    return uVar11;
  }
  goto LAB_14002dced;
}

