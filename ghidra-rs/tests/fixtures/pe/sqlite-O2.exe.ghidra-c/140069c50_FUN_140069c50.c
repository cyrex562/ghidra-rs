
/* WARNING: Type propagation algorithm not settling */

void FUN_140069c50(ulonglong *param_1,longlong *param_2,longlong *param_3,undefined8 *param_4,
                  int param_5)

{
  undefined8 *puVar1;
  longlong lVar2;
  undefined8 *puVar3;
  byte bVar4;
  undefined1 uVar5;
  bool bVar6;
  ushort uVar7;
  uint uVar8;
  int iVar9;
  undefined4 uVar10;
  uint uVar11;
  ulonglong uVar12;
  undefined8 uVar13;
  longlong lVar14;
  ulonglong uVar15;
  uint *puVar16;
  undefined **ppuVar17;
  longlong *plVar18;
  byte *pbVar19;
  undefined8 *puVar20;
  uint *puVar21;
  longlong lVar22;
  longlong *plVar23;
  int *piVar24;
  longlong *plVar25;
  byte *pbVar26;
  byte bVar27;
  uint uVar28;
  int iVar29;
  undefined1 *puVar30;
  undefined **ppuVar31;
  int iVar32;
  ulonglong *puVar33;
  code *pcVar34;
  longlong lVar35;
  undefined4 uVar36;
  uint uVar37;
  undefined *puVar38;
  ulonglong uVar39;
  undefined *puVar40;
  char cVar41;
  int iVar42;
  int iVar43;
  longlong *plVar44;
  undefined *puVar45;
  double dVar46;
  char *pcVar47;
  char cVar48;
  int iVar49;
  undefined **ppuVar50;
  uint *puVar51;
  char *pcVar52;
  ulonglong *puVar53;
  short sVar54;
  uint *puVar55;
  int *piVar56;
  longlong lVar57;
  longlong *local_178;
  byte *local_170;
  byte *local_168;
  undefined8 local_160;
  uint local_158;
  int local_154;
  ulonglong local_150;
  undefined8 *local_148;
  undefined8 *local_140;
  undefined8 *local_138;
  ulonglong local_130;
  int local_124;
  uint *local_120;
  ulonglong local_118;
  ulonglong local_110;
  ulonglong local_108;
  byte *local_100;
  int local_f4;
  undefined *local_f0;
  undefined **local_e8;
  longlong *local_e0;
  undefined **local_d8;
  byte *local_d0;
  undefined8 local_c8;
  longlong *local_c0;
  ulonglong *local_b8;
  longlong *local_b0;
  
  plVar44 = (longlong *)*param_1;
  local_c0 = (longlong *)param_1[2];
  local_e0 = param_3;
  local_b8 = param_1;
  if (local_c0 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)((longlong)plVar44 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    local_c0 = FUN_1400119b0((longlong *)param_1);
    if (local_c0 == (longlong *)0x0) {
      return;
    }
  }
  *(byte *)(local_c0 + 0x1a) = *(byte *)(local_c0 + 0x1a) | 0x20;
  *(undefined4 *)(local_b8 + 7) = 2;
  uVar12 = *local_b8;
  if ((int)local_e0[1] == 0) {
    uVar37 = (uint)*(byte *)(uVar12 + 0xc4);
  }
  else {
    if (*(char *)(uVar12 + 0xc5) != '\0') {
      FUN_1400117e0((longlong *)local_b8);
      return;
    }
    uVar12 = FUN_140080e80(uVar12,param_2);
    uVar37 = (uint)uVar12;
    param_2 = local_e0;
    if ((int)uVar37 < 0) {
      FUN_1400117e0((longlong *)local_b8);
      return;
    }
  }
  local_e8 = (undefined **)(ulonglong)uVar37;
  lVar57 = (longlong)local_e8 * 0x20;
  puVar53 = (ulonglong *)(plVar44[4] + lVar57);
  local_d8 = (undefined **)CONCAT44(local_d8._4_4_,uVar37);
  if (uVar37 == 1) {
    uVar13 = FUN_140020ab0((longlong *)local_b8);
    if (param_2 == (longlong *)0x0) {
      return;
    }
    if ((int)uVar13 != 0) {
      return;
    }
  }
  else if (param_2 == (longlong *)0x0) {
    return;
  }
  puVar20 = (undefined8 *)*param_2;
  if (puVar20 == (undefined8 *)0x0) {
    return;
  }
  uVar12 = (ulonglong)*(uint *)(param_2 + 1);
  local_100 = (byte *)FUN_14001cfd0((longlong)plVar44,uVar12 + 1);
  if (local_100 == (byte *)0x0) {
    return;
  }
  local_b0 = plVar44;
  FUN_1400d2d90((undefined8 *)local_100,puVar20,uVar12);
  local_100[uVar12] = 0;
  bVar27 = *local_100;
  if ((char)(&DAT_1400fd560)[bVar27] < '\0') {
    bVar4 = 0x5d;
    if (bVar27 != 0x5b) {
      bVar4 = bVar27;
    }
    iVar42 = 1;
    uVar12 = 0;
    do {
      bVar27 = local_100[iVar42];
      if (local_100[iVar42] == bVar4) {
        if (local_100[(longlong)iVar42 + 1] != bVar4) goto LAB_140069e52;
        iVar42 = iVar42 + 1;
        bVar27 = bVar4;
      }
      local_100[uVar12] = bVar27;
      uVar12 = uVar12 + 1;
      iVar42 = iVar42 + 1;
    } while( true );
  }
LAB_140069e59:
  if (param_5 == 0) {
    if ((param_4 != (undefined8 *)0x0) &&
       (puVar20 = (undefined8 *)*param_4, puVar20 != (undefined8 *)0x0)) {
      uVar12 = (ulonglong)*(uint *)(param_4 + 1);
      local_d0 = (byte *)FUN_14001cfd0((longlong)local_b0,uVar12 + 1);
      if (local_d0 != (byte *)0x0) {
        FUN_1400d2d90((undefined8 *)local_d0,puVar20,uVar12);
        local_d0[uVar12] = 0;
        bVar27 = *local_d0;
        if ((char)(&DAT_1400fd560)[bVar27] < '\0') {
          bVar4 = 0x5d;
          if (bVar27 != 0x5b) {
            bVar4 = bVar27;
          }
          iVar42 = 1;
          uVar12 = 0;
          do {
            bVar27 = local_d0[iVar42];
            if (local_d0[iVar42] == bVar4) {
              if (local_d0[(longlong)iVar42 + 1] != bVar4) goto LAB_14006a23b;
              iVar42 = iVar42 + 1;
              bVar27 = bVar4;
            }
            local_d0[uVar12] = bVar27;
            uVar12 = uVar12 + 1;
            iVar42 = iVar42 + 1;
          } while( true );
        }
        goto LAB_140069ecb;
      }
    }
    local_d0 = (byte *)0x0;
  }
  else {
    local_d0 = (byte *)FUN_140011980();
  }
LAB_140069ecb:
  if ((int)local_e0[1] == 0) {
    puVar40 = (undefined *)0x0;
  }
  else {
    puVar40 = (undefined *)*puVar53;
  }
  uVar12 = *local_b8;
  if (((*(code **)(uVar12 + 0x1f8) != (code *)0x0) && (*(char *)(uVar12 + 0xc5) == '\0')) &&
     (*(char *)((longlong)local_b8 + 0x10c) == '\0')) {
    uVar37 = (**(code **)(uVar12 + 0x1f8))
                       (*(undefined8 *)(uVar12 + 0x200),0x13,local_100,local_d0,puVar40,
                        local_b8[0x2a]);
    puVar33 = local_b8;
    if (uVar37 == 1) {
      uVar10 = 0x17;
    }
    else {
      if ((uVar37 & 0xfffffffd) == 0) {
        if (uVar37 != 0) goto LAB_14006c6c2;
        goto LAB_140069f18;
      }
      uVar10 = 1;
    }
    FUN_1400117e0((longlong *)local_b8);
    *(undefined4 *)(puVar33 + 3) = uVar10;
    goto LAB_14006c6c2;
  }
LAB_140069f18:
  local_178 = (longlong *)0x0;
  local_170 = local_100;
  local_168 = local_d0;
  local_160 = 0;
  *(undefined4 *)(local_b0 + 0x52) = 0;
  uVar13 = FUN_14001b530((longlong)local_b0,(longlong)puVar40,0xe,(uint *)&local_178);
  plVar44 = local_c0;
  iVar42 = (int)uVar13;
  if (iVar42 == 0) {
    FUN_140053ac0(local_c0,1);
    if (*(char *)(*plVar44 + 99) == '\0') {
      FUN_14000d980((longlong *)plVar44[0x14],local_178,-1,'\x01',(undefined *)0xffffffffffffffff);
    }
    FUN_1400bf7c0(plVar44,local_178);
    plVar44 = local_178;
    if (local_178 != (longlong *)0x0) {
      if (DAT_14011ca28 != 0) {
        iVar42 = (*DAT_14011ca60)(local_178);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar42;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(plVar44);
    }
  }
  else {
    if (iVar42 == 0xc) {
      iVar42 = 0;
      iVar9 = 0x42;
      do {
        uVar37 = (uint)(iVar42 + iVar9) >> 1;
        uVar12 = (ulonglong)uVar37;
        lVar14 = uVar12 * 0x18;
        ppuVar50 = &PTR_s_analysis_limit_1401007e0 + uVar12 * 3;
        ppuVar17 = (undefined **)(&PTR_s_analysis_limit_1401007e0)[uVar12 * 3];
        plVar44 = (longlong *)0x0;
LAB_140069fb3:
        puVar20 = (undefined8 *)(ulonglong)local_100[(longlong)plVar44];
        if (local_100[(longlong)plVar44] == *(byte *)((longlong)ppuVar17 + (longlong)plVar44)) {
          if (puVar20 != (undefined8 *)0x0) goto LAB_140069faf;
          bVar27 = (&UNK_1401007e9)[lVar14];
          if ((bVar27 & 1) != 0) {
            uVar8 = FUN_140053c70(local_b8);
            if (uVar8 != 0) break;
          }
          if (((bVar27 & 2) == 0) && (((bVar27 & 4) == 0 || (local_d0 == (byte *)0x0)))) {
            ppuVar17 = ppuVar50;
            FUN_1400bf8d0(local_c0,ppuVar50);
          }
          plVar25 = local_b0;
          puVar33 = local_b8;
          plVar23 = local_c0;
          pbVar26 = local_d0;
          uVar8 = (uint)local_d8;
          switch((&UNK_1401007e8)[lVar14]) {
          case 1:
            if ((local_d0 != (byte *)0x0) &&
               (uVar12 = FUN_14001c740(local_d0,&local_c8),
               -1 < (longlong)local_c8 && (int)uVar12 == 0)) {
              *(uint *)(plVar25 + 0x5c) = (uint)local_c8 & 0x7fffffff;
            }
            uVar12 = (ulonglong)(int)plVar25[0x5c];
            goto LAB_14006c9df;
          case 2:
            uVar10 = *(undefined4 *)(&UNK_1401007f0 + lVar14);
            FUN_140011c70(local_c0,(uint)local_d8);
            pbVar26 = local_d0;
            if (((local_d0 == (byte *)0x0) || (uVar37 == 0xe)) || (uVar37 == 0x17)) {
              pbVar26 = FUN_140011b90((longlong)plVar23,3,0x14010675b);
              *(uint *)(pbVar26 + 4) = uVar8;
              *(uint *)(pbVar26 + 0x1c) = uVar8;
              *(undefined4 *)(pbVar26 + 0x24) = uVar10;
              *(byte *)(plVar23 + 0x1a) = *(byte *)(plVar23 + 0x1a) & 0xdf;
            }
            else {
              pbVar19 = FUN_140011b90((longlong)plVar23,2,0x140106753);
              *(uint *)(pbVar19 + 4) = uVar8;
              *(uint *)(pbVar19 + 0x1c) = uVar8;
              *(undefined4 *)(pbVar19 + 0x20) = uVar10;
              local_c8 = (byte *)((ulonglong)local_c8 & 0xffffffff00000000);
              FUN_14004f7b0(pbVar26,(uint *)&local_c8);
              *(uint *)(pbVar19 + 0x24) = (uint)local_c8;
              pbVar19[0x1a] = 1;
              pbVar19[0x1b] = 0;
            }
            break;
          case 3:
            puVar20 = (undefined8 *)puVar53[1];
            if (local_d0 != (byte *)0x0) {
              uVar37 = FUN_1400bfb00(local_d0);
              *(char *)((longlong)local_b0 + 0x66) = (char)uVar37;
              uVar13 = FUN_140052220(puVar20,uVar37);
              plVar44 = local_c0;
              if (((int)uVar13 == 0) && (uVar37 - 1 < 2)) {
                lVar57 = local_c0[0x13];
                pbVar26 = FUN_140011b90((longlong)local_c0,5,0x1401064c0);
                *(uint *)(pbVar26 + 4) = (uint)local_d8;
                *(uint *)(pbVar26 + 0x1c) = (uint)local_d8;
                *(int *)(pbVar26 + 0x38) = (int)lVar57 + 4;
                *(uint *)(pbVar26 + 100) = (uint)local_d8;
                *(uint *)(pbVar26 + 0x6c) = uVar37 - 1;
                FUN_140011c70(plVar44,(uint)local_d8);
              }
              goto LAB_14006c6cc;
            }
            lVar57 = puVar20[1];
            *(undefined8 *)(lVar57 + 8) = *puVar20;
            if (*(char *)(lVar57 + 0x21) == '\0') goto LAB_14006c6b4;
            pbVar26 = (byte *)(2 - (ulonglong)(*(char *)(lVar57 + 0x22) == '\0'));
            goto LAB_14006c6b6;
          case 4:
            if (local_d0 == (byte *)0x0) {
              FUN_1400bf8d0(local_c0,ppuVar50);
              FUN_1400bf9a0(plVar23,(ulonglong)
                                    ((local_b0[6] & *(ulonglong *)(&UNK_1401007f0 + lVar14)) != 0));
              goto LAB_14006c6cc;
            }
            uVar12 = *(ulonglong *)(&UNK_1401007f0 + lVar14) & 0xffffffffffffbfff;
            if (*(char *)((longlong)local_b0 + 0x61) != '\0') {
              uVar12 = *(ulonglong *)(&UNK_1401007f0 + lVar14);
            }
            bVar6 = FUN_14001c5d0(local_d0,'\0');
            plVar44 = local_c0;
            if (bVar6) {
              plVar25[6] = plVar25[6] | uVar12;
              goto LAB_14006cccb;
            }
            plVar25[6] = plVar25[6] & ~uVar12;
            if (uVar12 == 0x80000) {
              plVar25[0x5f] = 0;
              goto LAB_14006cccb;
            }
            if ((uVar12 & 1) == 0) goto LAB_14006cccb;
            lVar57 = 0;
            goto LAB_14006cca9;
          default:
            if (local_d0 == (byte *)0x0) {
              uVar37 = *(uint *)((longlong)local_b0 + 0x2e4);
            }
            else {
              local_c8 = (byte *)((ulonglong)local_c8._4_4_ << 0x20);
              FUN_14004f7b0(local_d0,(uint *)&local_c8);
              pcVar34 = FUN_140017e90;
              if ((int)(uint)local_c8 < 1) {
                pcVar34 = (code *)0x0;
              }
              plVar44 = (longlong *)0x0;
              if (0 < (int)(uint)local_c8) {
                plVar44 = local_b0;
              }
              uVar37 = 0;
              if (0 < (int)(uint)local_c8) {
                uVar37 = (uint)local_c8;
              }
              local_b0[0x50] = (longlong)pcVar34;
              local_b0[0x51] = (longlong)plVar44;
              *(undefined4 *)(local_b0 + 0x52) = 0;
              *(uint *)((longlong)local_b0 + 0x2e4) = uVar37;
            }
            FUN_1400bf9a0(local_c0,(longlong)(int)uVar37);
            goto LAB_14006c6cc;
          case 6:
            if (local_d0 != (byte *)0x0) {
              local_c8 = (byte *)((ulonglong)local_c8._4_4_ << 0x20);
              FUN_14004f7b0(local_d0,(uint *)&local_c8);
              *(uint *)(puVar53[3] + 0x74) = (uint)local_c8;
              FUN_1400223e0((longlong *)puVar53[1],(uint)local_c8);
              break;
            }
            pbVar26 = (byte *)(longlong)*(int *)(puVar53[3] + 0x74);
            goto LAB_14006c6b6;
          case 7:
            if (local_d0 == (byte *)0x0) {
              if ((*(byte *)(local_b0 + 6) & 0x20) == 0) {
                uVar12 = 0;
              }
              else {
                iVar42 = FUN_140052080((longlong *)puVar53[1],0);
                uVar12 = (ulonglong)iVar42;
              }
              goto LAB_14006c9df;
            }
            local_c8 = (byte *)CONCAT44(local_c8._4_4_,1);
            uVar13 = FUN_14004f7b0(local_d0,(uint *)&local_c8);
            plVar44 = local_b0;
            uVar37 = (uint)local_c8;
            if ((int)uVar13 != 0) {
              FUN_140052080((longlong *)puVar53[1],(uint)local_c8);
            }
            bVar6 = FUN_14001c5d0(pbVar26,uVar37 != 0);
            plVar44[6] = (ulonglong)bVar6 << 5 | plVar44[6] & 0xffffffffffffffdfU;
            FUN_1400bfbf0((longlong)plVar44);
            goto LAB_14006c6cc;
          case 8:
            if (local_d0 != (byte *)0x0) {
              bVar6 = FUN_14001c5d0(local_d0,'\0');
              FUN_1400c0350(local_b0,(uint)bVar6);
            }
            break;
          case 9:
            *(undefined4 *)(local_b8 + 7) = 2;
            plVar44 = (longlong *)local_b0[0x4e];
            if (plVar44 != (longlong *)0x0) {
              uVar12 = 0;
              do {
                FUN_1400c0030(plVar23,1,0x14010657a,uVar12);
                plVar44 = (longlong *)*plVar44;
                uVar12 = (ulonglong)((int)uVar12 + 1);
              } while (plVar44 != (longlong *)0x0);
            }
            goto LAB_14006c6cc;
          case 10:
            *(undefined4 *)(local_b8 + 7) = 1;
            lVar57 = 0;
            do {
              FUN_1400744a0(plVar23,1,
                            *(longlong **)((longlong)&PTR_s_ATOMIC_INTRINSICS_1_140108920 + lVar57))
              ;
              FUN_1400534d0((longlong)plVar23,0x52,1,1);
              lVar57 = lVar57 + 8;
            } while (lVar57 != 0x128);
            *(byte *)(plVar23 + 0x1a) = *(byte *)(plVar23 + 0x1a) & 0xdf;
            break;
          case 0xb:
            if (local_d0 == (byte *)0x0) {
              plVar44 = DAT_14011e950;
              goto LAB_14006c2d2;
            }
            if (*local_d0 != 0) {
              puVar20 = &local_c8;
              plVar44 = (longlong *)0x1;
              iVar42 = (**(code **)(*local_b0 + 0x38))(*local_b0,local_d0);
              if ((iVar42 != 0) || ((uint)local_c8 == 0)) goto LAB_14006c8ba;
            }
            FUN_140002d50((longlong)DAT_14011e950);
            if (*pbVar26 == 0) {
              DAT_14011e950 = (longlong *)0x0;
            }
            else {
              DAT_14011e950 =
                   FUN_140005e30((undefined1 (*) [16])&DAT_1400fd3c2,(double)pbVar26,plVar44,
                                 (longlong)puVar20);
            }
            break;
          case 0xc:
            *(undefined4 *)(local_b8 + 7) = 3;
            iVar42 = (int)local_b0[5];
            if (0 < iVar42) {
              lVar57 = 8;
              uVar12 = 0;
              do {
                if (*(longlong *)(local_b0[4] + lVar57) != 0) {
                  FUN_1400c0030(plVar23,1,0x140106576,uVar12 & 0xffffffff);
                  iVar42 = (int)local_b0[5];
                }
                uVar12 = uVar12 + 1;
                lVar57 = lVar57 + 0x20;
              } while ((longlong)uVar12 < (longlong)iVar42);
            }
            goto LAB_14006c6cc;
          case 0xd:
            FUN_140011c70(local_c0,(uint)local_d8);
            if (local_d0 == (byte *)0x0) {
              *(int *)(local_b8 + 7) = (int)local_b8[7] + 2;
              pbVar26 = FUN_140011b90((longlong)plVar23,9,0x140106490);
              *(uint *)(pbVar26 + 4) = uVar8;
              *(uint *)(pbVar26 + 0x1c) = uVar8;
              pbVar26[0x94] = 0x30;
              pbVar26[0x95] = 0xf8;
              pbVar26[0x96] = 0xff;
              pbVar26[0x97] = 0xff;
            }
            else {
              local_c8 = (byte *)((ulonglong)local_c8 & 0xffffffff00000000);
              FUN_14004f7b0(local_d0,(uint *)&local_c8);
              uVar37 = 0x7fffffff;
              if (!SBORROW4(0,(uint)local_c8)) {
                uVar37 = -(uint)local_c8;
              }
              if (-1 < (int)(uint)local_c8) {
                uVar37 = (uint)local_c8;
              }
              FUN_140080d00((longlong *)local_b8,0,uVar8);
              FUN_140053550((longlong)plVar23,0x62,uVar8,3,uVar37);
              *(uint *)(puVar53[3] + 0x74) = uVar37;
              FUN_1400223e0((longlong *)puVar53[1],uVar37);
            }
            break;
          case 0xe:
            if (local_d0 == (byte *)0x0) {
              uVar37 = FUN_140053c70(local_b8);
              if (uVar37 == 0) {
                plVar44 = (longlong *)
                          (&PTR_DAT_140106670)[(ulonglong)*(byte *)(*local_b8 + 0x60) * 2];
                goto LAB_14006c2d2;
              }
              break;
            }
            if ((*(byte *)((longlong)local_b0 + 0x2c) & 0x40) != 0) goto LAB_14006c6cc;
            lVar57 = 0;
            ppuVar17 = &PTR_DAT_140106670;
            goto LAB_14006b13d;
          case 0xf:
            iVar42 = (int)local_b8[7];
            local_e0 = (longlong *)(ulonglong)(iVar42 + 6U);
            *(uint *)(local_b8 + 7) = iVar42 + 6U;
            puVar20 = *(undefined8 **)(*(longlong *)(local_b0[4] + 0x18 + lVar57) + 0x10);
            local_f0 = puVar40;
            if (puVar20 == (undefined8 *)0x0) break;
            local_f4 = iVar42 + 1;
            local_140 = (undefined8 *)CONCAT44(local_140._4_4_,iVar42 + 5);
            local_148 = (undefined8 *)CONCAT44(local_148._4_4_,iVar42 + 2);
            uVar12 = (ulonglong)(iVar42 + 3);
            plVar44 = local_b0;
            goto LAB_14006a5c5;
          case 0x10:
            if (local_d0 != (byte *)0x0) {
              lVar57 = FUN_14001a970((longlong)local_b0,local_d0,(longlong)puVar40);
              if ((lVar57 != 0) && (*(char *)(lVar57 + 0x3f) == '\0')) {
                lVar14 = *(longlong *)(lVar57 + 0x48);
                if (lVar14 != 0) {
                  if (*(longlong *)(lVar57 + 0x60) == 0) {
                    uVar37 = 0xffff8000;
                  }
                  else {
                    plVar44 = (longlong *)(local_b0[4] + 0x18);
                    uVar37 = 0xffffffff;
                    do {
                      uVar37 = uVar37 + 1;
                      lVar35 = *plVar44;
                      plVar44 = plVar44 + 4;
                    } while (lVar35 != *(longlong *)(lVar57 + 0x60));
                  }
                  *(undefined4 *)(local_b8 + 7) = 8;
                  FUN_14007ec30((longlong *)local_b8,uVar37);
                  uVar37 = 0;
                  do {
                    if (0 < *(int *)(lVar14 + 0x28)) {
                      lVar57 = 0;
                      do {
                        FUN_1400c0030(local_c0,1,0x14010657d,(ulonglong)uVar37);
                        lVar57 = lVar57 + 1;
                      } while (lVar57 < *(int *)(lVar14 + 0x28));
                    }
                    uVar37 = uVar37 + 1;
                    lVar14 = *(longlong *)(lVar14 + 8);
                  } while (lVar14 != 0);
                }
              }
            }
            break;
          case 0x11:
            uVar37 = *(uint *)((longlong)local_b0 + 0x2c) >> 5 & 1;
            *(undefined4 *)(local_b8 + 7) = 6;
            puVar53 = (ulonglong *)0x0;
            do {
              local_b8 = puVar53;
              for (lVar57 = (&DAT_14011e990)[(longlong)puVar53]; plVar44 = local_c0, lVar57 != 0;
                  lVar57 = *(longlong *)(lVar57 + 0x40)) {
                lVar14 = lVar57;
                do {
                  if ((*(longlong *)(lVar14 + 0x18) != 0) &&
                     ((uVar37 != 0 || ((*(uint *)(lVar14 + 4) & 0x40000) == 0)))) {
                    FUN_1400c0030(local_c0,1,0x140106869,*(undefined8 *)(lVar14 + 0x38));
                  }
                  lVar14 = *(longlong *)(lVar14 + 0x10);
                } while (lVar14 != 0);
              }
              puVar53 = (ulonglong *)((longlong)local_b8 + 1);
            } while (puVar53 != (ulonglong *)0x17);
            for (puVar20 = (undefined8 *)local_b0[0x4b]; puVar20 != (undefined8 *)0x0;
                puVar20 = (undefined8 *)*puVar20) {
              FUN_1400c0260(plVar44,puVar20[2],0,uVar37);
            }
            goto LAB_14006c6cc;
          case 0x12:
            if (local_d0 != (byte *)0x0) {
              ppuVar17 = (undefined **)&local_c8;
              uVar12 = FUN_14001c740(local_d0,(ulonglong *)ppuVar17);
              if ((int)uVar12 == 0) {
                uVar13 = FUN_1400020d0(pbVar26,ppuVar17,plVar44,(longlong)puVar20);
                pbVar26 = local_c8;
                if (0 < (longlong)local_c8) {
                  uVar12 = -(ulonglong)((int)uVar13 != 0) | DAT_14011ea60;
                  ppuVar17 = (undefined **)
                             CONCAT71((int7)(uVar12 >> 8),(longlong)uVar12 <= (longlong)local_c8);
                  if (uVar12 == 0 || (longlong)uVar12 > (longlong)local_c8) {
                    FUN_140002b50((longlong)local_c8,ppuVar17,plVar44,(longlong)puVar20);
                  }
                }
              }
            }
            uVar13 = FUN_1400020d0(pbVar26,ppuVar17,plVar44,(longlong)puVar20);
            pbVar26 = (byte *)(-(ulonglong)((int)uVar13 != 0) | DAT_14011ea60);
            goto LAB_14006c6b6;
          case 0x13:
            if (local_d0 == (byte *)0x0) {
LAB_14006b952:
              uVar37 = 0x7fffffff;
            }
            else {
              uVar13 = FUN_14004f7b0(local_d0,(uint *)&local_c8);
              uVar37 = (uint)local_c8;
              if ((int)(uint)local_c8 < 1 || (int)uVar13 == 0) goto LAB_14006b952;
            }
            uVar8 = (uint)local_d8;
            FUN_140080d00((longlong *)local_b8,0,(uint)local_d8);
            plVar44 = local_c0;
            FUN_1400534d0((longlong)local_c0,0x46,uVar37,1);
            iVar9 = FUN_140073be0((longlong)plVar44,0x3d,uVar8);
            FUN_140073be0((longlong)plVar44,0x52,1);
            FUN_1400534d0((longlong)plVar44,0x54,1,0xffffffff);
            FUN_1400534d0((longlong)plVar44,0x31,1,iVar9);
            iVar42 = (int)plVar44[0x13];
            if (*(char *)(*plVar44 + 99) == '\0') {
              iVar49 = iVar42 + -1;
              if (-1 < iVar9) {
                iVar49 = iVar9;
              }
              *(int *)((longlong)iVar49 * 0x18 + plVar44[0x12] + 8) = iVar42;
            }
            else {
              DAT_14011eb70 = iVar42;
            }
            break;
          case 0x14:
            if (local_d0 == (byte *)0x0) break;
            lVar57 = FUN_14004f0d0((longlong)local_b0,local_d0,(longlong)puVar40);
            if (lVar57 != 0) goto LAB_14006a3ed;
            lVar57 = FUN_140011020((longlong *)local_b8,2,local_d0,(longlong)puVar40);
            if (lVar57 == 0) break;
            if ((*(byte *)(lVar57 + 0x30) & 0x80) == 0) break;
            lVar57 = *(longlong *)(lVar57 + 0x10);
            goto joined_r0x00014006c890;
          case 0x15:
            if (local_d0 != (byte *)0x0) {
              lVar57 = FUN_14001a970((longlong)local_b0,local_d0,(longlong)puVar40);
              if (lVar57 != 0) {
                if (*(longlong *)(lVar57 + 0x60) == 0) {
                  uVar37 = 0xffff8000;
                }
                else {
                  plVar44 = (longlong *)(local_b0[4] + 0x18);
                  uVar37 = 0xffffffff;
                  do {
                    uVar37 = uVar37 + 1;
                    lVar14 = *plVar44;
                    plVar44 = plVar44 + 4;
                  } while (lVar14 != *(longlong *)(lVar57 + 0x60));
                }
                *(undefined4 *)(local_b8 + 7) = 5;
                FUN_14007ec30((longlong *)local_b8,uVar37);
                lVar57 = *(longlong *)(lVar57 + 0x10);
                if (lVar57 != 0) {
                  uVar37 = 0;
                  do {
                    FUN_1400c0030(local_c0,1,0x140106570,(ulonglong)uVar37);
                    uVar37 = uVar37 + 1;
                    lVar57 = *(longlong *)(lVar57 + 0x28);
                  } while (lVar57 != 0);
                }
              }
            }
            break;
          case 0x16:
            local_118 = CONCAT71(local_118._1_7_,*local_100);
            local_138 = (undefined8 *)*local_e0;
            puVar20 = (undefined8 *)0x0;
            uVar37 = -(uint)(local_138 == (undefined8 *)0x0) | (uint)local_d8;
            *(undefined4 *)(local_b8 + 7) = 6;
            local_c8 = (byte *)CONCAT44(local_c8._4_4_,100);
            if (local_d0 == (byte *)0x0) {
              uVar8 = 100;
              plVar44 = local_b0;
            }
            else {
              uVar13 = FUN_14004f7b0(local_d0,(uint *)&local_c8);
              plVar44 = local_b0;
              if ((int)uVar13 == 0) {
                if ((int)uVar37 < 0) {
                  lVar57 = 0;
                }
                else {
                  lVar57 = *(longlong *)(local_b0[4] + (ulonglong)uVar37 * 0x20);
                }
                puVar20 = (undefined8 *)FUN_140011020((longlong *)local_b8,0,local_d0,lVar57);
                uVar8 = (uint)local_c8;
              }
              else {
                uVar8 = 100;
                if (0 < (int)(uint)local_c8) {
                  uVar8 = (uint)local_c8;
                }
                local_c8 = (byte *)CONCAT44(local_c8._4_4_,uVar8);
                puVar20 = (undefined8 *)0x0;
              }
            }
            plVar23 = local_c0;
            FUN_1400534d0((longlong)local_c0,0x46,uVar8 - 1,1);
            local_154 = 2 - (uint)(puVar20 == (undefined8 *)0x0);
            if ((int)plVar44[5] < 1) goto LAB_14006e219;
            local_118 = local_118 & 0xffffffffffffffdf;
            local_108 = 0;
            puVar53 = local_b8;
            local_140 = puVar20;
            goto LAB_14006ce0f;
          case 0x17:
            if (local_d0 == (byte *)0x0) goto LAB_14006e5b7;
            uVar37 = FUN_1400d1d60((longlong)local_d0);
            if ((uVar37 & 0x3fffffff) == 0) goto LAB_14006cc41;
            lVar57 = (ulonglong)((uVar37 & 0x3fffffff) - 1) + 1;
            lVar14 = 0;
            goto LAB_14006a535;
          case 0x18:
            lVar57 = **(longlong **)(puVar53[1] + 8);
            local_c8 = (byte *)0xfffffffffffffffe;
            if (local_d0 == (byte *)0x0) {
              pbVar26 = *(byte **)(lVar57 + 200);
            }
            else {
              FUN_14001c740(local_d0,&local_c8);
              pbVar26 = (byte *)0xffffffffffffffff;
              if (-1 < (longlong)local_c8) {
                pbVar26 = local_c8;
              }
              *(byte **)(lVar57 + 200) = pbVar26;
              if (*(longlong *)(lVar57 + 0x120) != 0) {
                *(byte **)(*(longlong *)(lVar57 + 0x120) + 0x20) = pbVar26;
              }
            }
            goto LAB_14006c6b6;
          case 0x1a:
            uVar13 = FUN_1400bfa60((longlong)local_d0);
            iVar42 = (int)uVar13;
            if (((int)local_e0[1] == 0) && (iVar42 == -1)) {
              pcVar52 = (char *)((longlong)local_b0 + 0x65);
            }
            else {
              uVar5 = (undefined1)uVar13;
              if ((int)local_e0[1] == 0) {
                lVar57 = local_b0[5];
                if (2 < (longlong)(int)lVar57) {
                  lVar14 = local_b0[4];
                  lVar35 = 0;
                  do {
                    if (((-1 < iVar42) &&
                        (lVar22 = **(longlong **)(*(longlong *)(lVar14 + 0x48 + lVar35) + 8),
                        *(char *)(lVar22 + 0x10) == '\0')) &&
                       ((*(longlong *)(lVar22 + 0x120) == 0 ||
                        (*(char *)(*(longlong *)(lVar22 + 0x120) + 0x3f) != '\x02')))) {
                      *(undefined1 *)(lVar22 + 8) = uVar5;
                    }
                    lVar35 = lVar35 + 0x20;
                  } while ((longlong)(int)lVar57 * 0x20 + -0x40 != lVar35);
                }
                *(undefined1 *)((longlong)local_b0 + 0x65) = uVar5;
              }
              lVar57 = **(longlong **)(puVar53[1] + 8);
              if (((-1 < iVar42) && (*(char *)(lVar57 + 0x10) == '\0')) &&
                 ((*(longlong *)(lVar57 + 0x120) == 0 ||
                  (*(char *)(*(longlong *)(lVar57 + 0x120) + 0x3f) != '\x02')))) {
                *(undefined1 *)(lVar57 + 8) = uVar5;
              }
              pcVar52 = (char *)(lVar57 + 8);
            }
            pcVar47 = "normal";
            if (*pcVar52 == '\x01') {
              pcVar47 = "exclusive";
            }
            FUN_1400bf7c0(local_c0,(longlong *)pcVar47);
            break;
          case 0x1b:
            local_c8 = (byte *)0x0;
            FUN_14007ec30((longlong *)local_b8,(uint)local_d8);
            plVar44 = local_c0;
            iVar42 = (int)puVar33[7] + 1;
            *(int *)(puVar33 + 7) = iVar42;
            if ((*local_100 & 0xdf) == 0x50) {
              FUN_1400534d0((longlong)local_c0,0xae,uVar8,iVar42);
            }
            else {
              pbVar26 = (byte *)0x0;
              if (local_d0 != (byte *)0x0) {
                uVar12 = FUN_14001c740(local_d0,&local_c8);
                if ((((int)uVar12 == 0) && (-1 < (longlong)local_c8)) &&
                   (pbVar26 = (byte *)0xfffffffe, local_c8 < (byte *)0xfffffffe)) {
                  pbVar26 = local_c8;
                }
              }
              FUN_140053550((longlong)plVar44,0xaf,uVar8,iVar42,(int)pbVar26);
            }
            FUN_1400534d0((longlong)plVar44,0x52,iVar42,1);
            break;
          case 0x1c:
            if (local_d0 != (byte *)0x0) {
              FUN_14001c740(local_d0,&local_c8);
              if ((longlong)local_c8 < 0) {
                local_c8 = DAT_14011cb50;
              }
              pbVar26 = local_c8;
              if ((int)local_e0[1] == 0) {
                plVar25[8] = (longlong)local_c8;
              }
              lVar57 = (longlong)(int)plVar25[5];
              if (0 < lVar57) {
                uVar12 = lVar57 + 1;
                lVar57 = lVar57 * 0x20 + -0x18;
                local_e8 = (undefined **)-(longlong)local_e8;
                do {
                  if ((*(longlong **)(plVar25[4] + lVar57) != (longlong *)0x0) &&
                     (((longlong)local_e8 + uVar12 == 2 || ((int)local_e0[1] == 0)))) {
                    FUN_1400bfd10(*(longlong **)(plVar25[4] + lVar57),(longlong)pbVar26);
                  }
                  uVar12 = uVar12 - 1;
                  lVar57 = lVar57 + -0x20;
                } while (1 < uVar12);
              }
            }
            local_c8 = (byte *)0xffffffffffffffff;
            uVar13 = FUN_14001b530((longlong)plVar25,(longlong)puVar40,0x12,(uint *)&local_c8);
            iVar42 = (int)uVar13;
            if (iVar42 == 0xc) break;
            if (iVar42 != 0) {
              *(int *)(local_b8 + 6) = (int)local_b8[6] + 1;
              *(int *)(local_b8 + 3) = iVar42;
              break;
            }
            pbVar26 = local_c8;
LAB_14006c6b6:
            plVar23 = local_c0;
            goto LAB_14006c6bd;
          case 0x1d:
            *(undefined4 *)(local_b8 + 7) = 1;
            for (puVar20 = (undefined8 *)local_b0[0x45]; puVar20 != (undefined8 *)0x0;
                puVar20 = (undefined8 *)*puVar20) {
              FUN_1400c0030(plVar23,1,0x1401063c7,*(undefined8 *)(puVar20[2] + 8));
            }
            goto LAB_14006c6cc;
          case 0x1e:
            if (local_d0 == (byte *)0x0) {
              uVar37 = 0;
            }
            else {
              local_c8 = (byte *)((ulonglong)local_c8._4_4_ << 0x20);
              FUN_14004f7b0(local_d0,(uint *)&local_c8);
              uVar37 = (uint)local_c8;
              if (((ulonglong)local_c8 & 2) == 0) break;
            }
            iVar42 = *(int *)((longlong)local_b8 + 0x34);
            *(int *)((longlong)local_b8 + 0x34) = iVar42 + 1;
            iVar9 = (uint)local_d8;
            if (puVar40 == (undefined *)0x0) {
              iVar9 = (int)local_b0[5] + -1;
            }
            if ((int)(uint)local_d8 <= iVar9) {
              local_e0 = (longlong *)(ulonglong)((uVar37 & 1) + 2);
              local_d8 = (undefined **)(ulonglong)(iVar9 + 1);
              puVar53 = local_b8;
              ppuVar17 = local_e8;
              plVar44 = local_b0;
              do {
                if (ppuVar17 != (undefined **)0x1) {
                  FUN_14007ec30((longlong *)puVar53,(uint)ppuVar17);
                  plVar23 = *(longlong **)
                             (*(longlong *)(plVar44[4] + 0x18 + (longlong)ppuVar17 * 0x20) + 0x10);
                  puVar53 = local_b8;
                  if (plVar23 != (longlong *)0x0) {
                    local_e8 = ppuVar17;
                    do {
                      puVar20 = (undefined8 *)plVar23[2];
                      if ((*(byte *)((longlong)puVar20 + 0x31) & 1) != 0) {
                        for (lVar57 = puVar20[2]; lVar57 != 0; lVar57 = *(longlong *)(lVar57 + 0x28)
                            ) {
                          if ((*(byte *)(lVar57 + 100) & 0x80) == 0) goto LAB_14006c52a;
                        }
                        sVar54 = *(short *)((longlong)puVar20 + 0x3a) + 0x2e;
                        if (sVar54 != 0) {
                          FUN_1400741f0(puVar53,iVar42,(int)ppuVar17,puVar20,100);
                          iVar9 = (int)local_c0[0x13];
                          lVar57 = (longlong)iVar9;
                          iVar49 = (int)local_e0 + iVar9;
                          if (iVar9 < *(int *)((longlong)local_c0 + 0x9c)) {
                            *(int *)(local_c0 + 0x13) = iVar9 + 1;
                            lVar14 = local_c0[0x12];
                            *(undefined4 *)(lVar14 + lVar57 * 0x18) = 0x23;
                            *(int *)(lVar14 + 4 + lVar57 * 0x18) = iVar42;
                            *(int *)(lVar14 + 8 + lVar57 * 0x18) = iVar49;
                            *(int *)(lVar14 + 0xc + lVar57 * 0x18) = (int)sVar54;
                            *(undefined8 *)(lVar14 + 0x10 + lVar57 * 0x18) = 0;
                          }
                          else {
                            FUN_1400535b0((longlong)local_c0,0x23,iVar42,iVar49,(int)sVar54);
                          }
                        }
LAB_14006c52a:
                        plVar44 = local_b0;
                        plVar18 = (longlong *)FUN_140011980();
                        plVar25 = local_c0;
                        if ((uVar37 & 1) == 0) {
                          FUN_140073cc0(local_c0,0x92,0,0,0,plVar18,0xfffffff9);
                          puVar53 = local_b8;
                        }
                        else {
                          if (*(char *)((longlong)local_b8 + 0x1f) == '\0') {
                            iVar9 = (int)local_b8[7] + 1;
                            *(int *)(local_b8 + 7) = iVar9;
                          }
                          else {
                            bVar27 = *(char *)((longlong)local_b8 + 0x1f) - 1;
                            *(byte *)((longlong)local_b8 + 0x1f) = bVar27;
                            iVar9 = *(int *)((longlong)local_b8 + (ulonglong)bVar27 * 4 + 200);
                          }
                          FUN_140073cc0(local_c0,0x74,0,iVar9,0,plVar18,0xfffffff9);
                          FUN_1400534d0((longlong)plVar25,0x52,iVar9,1);
                          puVar53 = local_b8;
                          ppuVar17 = local_e8;
                        }
                      }
                      plVar23 = (longlong *)*plVar23;
                    } while (plVar23 != (longlong *)0x0);
                  }
                }
                ppuVar17 = (undefined **)((longlong)ppuVar17 + 1);
              } while (ppuVar17 != local_d8);
            }
            FUN_140073c50((longlong)local_c0,0xa4);
            break;
          case 0x1f:
            plVar44 = (longlong *)puVar53[1];
            if (local_d0 != (byte *)0x0) {
              local_c8 = (byte *)((ulonglong)local_c8._4_4_ << 0x20);
              FUN_14004f7b0(local_d0,(uint *)&local_c8);
              *(uint *)(local_b0 + 0xe) = (uint)local_c8;
              uVar13 = FUN_14001b730(plVar44,(uint)local_c8,0,0);
              if ((int)uVar13 == 7) {
                FUN_14000e210((longlong)local_b0);
              }
              goto LAB_14006c6cc;
            }
            if (plVar44 == (longlong *)0x0) {
LAB_14006c6b4:
              pbVar26 = (byte *)0x0;
            }
            else {
              pbVar26 = (byte *)(longlong)*(int *)(plVar44[1] + 0x34);
            }
            goto LAB_14006c6b6;
          case 0x20:
            lVar57 = 0;
            do {
              FUN_1400c0030(local_c0,1,0x1401063c7,
                            *(undefined8 *)((longlong)&PTR_s_analysis_limit_1401007e0 + lVar57));
              lVar57 = lVar57 + 0x18;
            } while (lVar57 != 0x648);
            break;
          case 0x21:
            puVar20 = (undefined8 *)puVar53[1];
            if (local_d0 != (byte *)0x0) {
              lVar57 = 0;
              goto LAB_14006b4ed;
            }
            if (puVar20 != (undefined8 *)0x0) {
              lVar57 = puVar20[1];
              *(undefined8 *)(lVar57 + 8) = *puVar20;
              uVar37 = (uint)*(ushort *)(lVar57 + 0x28);
              goto LAB_14006c6a9;
            }
            pbVar26 = (byte *)0x0;
            goto LAB_14006c6bd;
          case 0x22:
            FUN_140016fb0((longlong)local_b0);
            break;
          case 0x23:
            if (local_d0 != (byte *)0x0) {
              ppuVar17 = (undefined **)&local_c8;
              uVar12 = FUN_14001c740(local_d0,(ulonglong *)ppuVar17);
              if ((int)uVar12 == 0) {
                pbVar26 = local_c8;
                FUN_140002a50((longlong)local_c8,ppuVar17,plVar44,(longlong)puVar20);
              }
            }
            uVar13 = FUN_1400020d0(pbVar26,ppuVar17,plVar44,(longlong)puVar20);
            pbVar26 = (byte *)(-(ulonglong)((int)uVar13 != 0) | DAT_14011ea58);
            goto LAB_14006c6b6;
          case 0x24:
            if (local_d0 == (byte *)0x0) {
              pbVar26 = (byte *)((ulonglong)(byte)puVar53[2] - 1);
              goto LAB_14006c6b6;
            }
            if (*(char *)((longlong)local_b0 + 0x61) == '\0') {
LAB_14006c8ba:
              FUN_1400117e0((longlong *)local_b8);
            }
            else if ((uint)local_d8 != 1) {
              bVar4 = FUN_1400bff00(local_d0,0,1);
              bVar27 = 1;
              if ((~bVar4 & 7) != 0) {
                bVar27 = bVar4 + 1 & 7;
              }
              *(byte *)(puVar53 + 2) = bVar27;
              *(undefined1 *)((longlong)puVar53 + 0x11) = 1;
              FUN_1400bfbf0((longlong)local_b0);
            }
            goto LAB_14006c6cc;
          case 0x25:
            if (local_d0 == (byte *)0x0) break;
            local_e8 = ppuVar50;
            FUN_14008bd60((longlong *)local_b8,(longlong)puVar40);
            ppuVar17 = (undefined **)FUN_140011020((longlong *)puVar33,2,local_d0,(longlong)puVar40)
            ;
            if (ppuVar17 == (undefined **)0x0) break;
            puVar40 = ppuVar17[2];
            goto joined_r0x00014006b769;
          case 0x26:
            *(undefined4 *)(local_b8 + 7) = 6;
            FUN_14008bd60((longlong *)local_b8,(longlong)puVar40);
            if ((int)local_b0[5] < 1) goto LAB_14006c6cc;
            local_b8 = (ulonglong *)0x0;
            goto LAB_14006bb65;
          case 0x27:
            if (local_d0 == (byte *)0x0) {
              uVar12 = (ulonglong)*(byte *)((longlong)local_b0 + 0x62);
              goto LAB_14006c9df;
            }
            FUN_1400bfd90((longlong *)local_b8,local_d0);
            break;
          case 0x28:
            if (local_d0 == (byte *)0x0) {
              plVar44 = DAT_14011e958;
LAB_14006c2d2:
              FUN_1400bf7c0(local_c0,plVar44);
              break;
            }
            if (*local_d0 != 0) {
              puVar20 = &local_c8;
              plVar44 = (longlong *)0x1;
              iVar42 = (**(code **)(*local_b0 + 0x38))(*local_b0,local_d0);
              if ((iVar42 != 0) || ((uint)local_c8 == 0)) goto LAB_14006c8ba;
            }
            if (*(byte *)((longlong)plVar25 + 0x62) < 2) {
              FUN_1400bfea0((longlong *)local_b8);
            }
            FUN_140002d50((longlong)DAT_14011e958);
            if (*pbVar26 == 0) {
              DAT_14011e958 = (longlong *)0x0;
            }
            else {
              DAT_14011e958 =
                   FUN_140005e30((undefined1 (*) [16])&DAT_1400fd3c2,(double)pbVar26,plVar44,
                                 (longlong)puVar20);
            }
            goto LAB_14006c6cc;
          case 0x29:
            if (((local_d0 != (byte *)0x0) &&
                (uVar12 = FUN_14001c740(local_d0,&local_c8), (int)uVar12 == 0)) &&
               (-1 < (longlong)local_c8)) {
              *(undefined4 *)((longlong)plVar25 + 0xb4) = 0;
            }
            uVar12 = (ulonglong)*(int *)((longlong)plVar25 + 0xb4);
LAB_14006c9df:
            FUN_1400bf9a0(local_c0,uVar12);
            goto LAB_14006c6cc;
          case 0x2a:
            if (local_d0 == (byte *)0x0) {
              if ((code *)local_b0[0x2d] != FUN_140018e60) {
                FUN_1400bf9a0(local_c0,0);
                goto LAB_14006c6cc;
              }
LAB_14006c1ad:
              lVar35 = (longlong)(int)local_b0[0x2e];
            }
            else {
              local_c8 = (byte *)((ulonglong)local_c8._4_4_ << 0x20);
              FUN_14004f7b0(local_d0,(uint *)&local_c8);
              lVar14 = (longlong)(int)(uint)local_c8;
              lVar35 = 0;
              pcVar34 = FUN_140018e60;
              lVar57 = lVar14;
              if (lVar14 < 1) {
                pcVar34 = (code *)0x0;
                lVar57 = 0;
              }
              local_b0[0x2d] = (longlong)pcVar34;
              local_b0[0x2e] = lVar57;
              if (0 < lVar14) goto LAB_14006c1ad;
            }
            FUN_1400bf9a0(local_c0,lVar35);
            goto LAB_14006c6cc;
          case 0x2b:
            uVar37 = (uint)local_d8;
            if (*local_e0 == 0) {
              uVar37 = 0xc;
            }
            if (local_d0 != (byte *)0x0) {
              lVar57 = 0;
              goto LAB_14006addb;
            }
            uVar10 = 0;
            goto LAB_14006e29f;
          }
          break;
        }
        if ((uint)*(byte *)(puVar20 + 0x2801fa56) ==
            (uint)(byte)(&DAT_1400fd2b0)[*(byte *)((longlong)ppuVar17 + (longlong)plVar44)])
        goto LAB_140069faf;
        iVar49 = uVar37 + 1;
        if ((int)((uint)*(byte *)(puVar20 + 0x2801fa56) -
                 (uint)(byte)(&DAT_1400fd2b0)[*(byte *)((longlong)ppuVar17 + (longlong)plVar44)]) <
            0) {
          iVar9 = uVar37 - 1;
          iVar49 = iVar42;
        }
        iVar42 = iVar49;
      } while (iVar42 <= iVar9);
      goto LAB_14006c6c2;
    }
    if (local_178 != (longlong *)0x0) {
      FUN_1400117e0((longlong *)local_b8);
      FUN_140002d50((longlong)local_178);
    }
    *(int *)(local_b8 + 6) = (int)local_b8[6] + 1;
    *(int *)(local_b8 + 3) = iVar42;
  }
  goto LAB_14006c6cc;
LAB_140069e52:
  local_100[uVar12 & 0xffffffff] = 0;
  goto LAB_140069e59;
LAB_14006a23b:
  local_d0[uVar12 & 0xffffffff] = 0;
  goto LAB_140069ecb;
LAB_14006addb:
  bVar27 = local_d0[lVar57];
  if (bVar27 == (&DAT_140106767)[lVar57]) {
    if ((ulonglong)bVar27 == 0) goto code_r0x00014006adef;
  }
  else if ((&DAT_1400fd2b0)[bVar27] != (&DAT_1400fd2b0)[(byte)(&DAT_140106767)[lVar57]]) {
    lVar57 = 0;
    goto LAB_14006c607;
  }
  lVar57 = lVar57 + 1;
  goto LAB_14006addb;
code_r0x00014006adef:
  uVar10 = 1;
  goto LAB_14006e29f;
LAB_14006c607:
  bVar27 = local_d0[lVar57];
  if (bVar27 == "restart"[lVar57]) {
    if ((ulonglong)bVar27 == 0) goto code_r0x00014006c61b;
  }
  else if ((&DAT_1400fd2b0)[bVar27] != (&DAT_1400fd2b0)[(byte)"restart"[lVar57]]) {
    lVar57 = 0;
    goto LAB_14006ca30;
  }
  lVar57 = lVar57 + 1;
  goto LAB_14006c607;
code_r0x00014006c61b:
  uVar10 = 2;
  goto LAB_14006e29f;
LAB_14006ca30:
  bVar27 = local_d0[lVar57];
  if (bVar27 == "truncate"[lVar57]) {
    if ((ulonglong)bVar27 == 0) goto code_r0x00014006ca44;
  }
  else if ((&DAT_1400fd2b0)[bVar27] != (&DAT_1400fd2b0)[(byte)"truncate"[lVar57]]) {
    uVar10 = 0;
    goto LAB_14006e29f;
  }
  lVar57 = lVar57 + 1;
  goto LAB_14006ca30;
code_r0x00014006ca44:
  uVar10 = 3;
LAB_14006e29f:
  *(undefined4 *)(local_b8 + 7) = 3;
  FUN_140053550((longlong)local_c0,6,uVar37,uVar10,1);
  FUN_1400534d0((longlong)plVar23,0x52,1,3);
  goto LAB_14006c6c2;
LAB_14006bb65:
  do {
    if (puVar40 == (undefined *)0x0) {
LAB_14006bbb3:
      lVar14 = (longlong)local_b8 * 0x20;
      lVar57 = *(longlong *)(local_b0[4] + 0x18 + lVar14);
      iVar42 = *(int *)(lVar57 + 0xc);
      while (pbVar26 = local_d0, iVar42 != 0) {
        iVar42 = iVar42 + -1;
        plVar44 = (longlong *)(lVar57 + 0x10);
        do {
          plVar44 = (longlong *)*plVar44;
          if (plVar44 == (longlong *)0x0) goto LAB_14006bcfa;
        } while (*(short *)(plVar44[2] + 0x36) != 0);
        plVar44 = (longlong *)FUN_140011980();
        if (plVar44 != (longlong *)0x0) {
          dVar46 = 2.12199579047121e-314;
          plVar25 = (longlong *)0x0;
          plVar23 = plVar44;
          FUN_140013f30(local_b0,plVar44,0xffffffff,0,0,&local_c8,(longlong *)0x0);
          FUN_140009ec0((longlong *)local_c8,plVar23,dVar46,plVar25);
          if (local_b0[0x60] == 0) {
            if (plVar44 < (longlong *)local_b0[0x3e]) {
              if (plVar44 < (longlong *)local_b0[0x3c]) {
                if (plVar44 < (longlong *)local_b0[0x3d]) goto LAB_14006bc93;
                *plVar44 = local_b0[0x39];
                local_b0[0x39] = (longlong)plVar44;
              }
              else {
                *plVar44 = local_b0[0x3b];
                local_b0[0x3b] = (longlong)plVar44;
              }
            }
            else {
LAB_14006bc93:
              if (DAT_14011ca28 != 0) {
                iVar9 = (*DAT_14011ca60)(plVar44);
                DAT_14011e7a0 = DAT_14011e7a0 - iVar9;
                DAT_14011e7e8 = DAT_14011e7e8 + -1;
              }
              (*DAT_14011ca50)(plVar44);
            }
          }
          else {
            FUN_14001cf80((longlong)local_b0,(ulonglong)plVar44);
          }
        }
        lVar57 = *(longlong *)(local_b0[4] + 0x18 + lVar14);
      }
LAB_14006bcfa:
      plVar44 = local_b0;
      for (puVar20 = *(undefined8 **)(lVar57 + 0x10); puVar20 != (undefined8 *)0x0;
          puVar20 = (undefined8 *)*puVar20) {
        if (pbVar26 == (byte *)0x0) {
LAB_14006bde7:
          pbVar19 = *(byte **)puVar20[2];
          if (pbVar19 != (byte *)0x0) {
            bVar27 = *pbVar19;
            cVar41 = '\0';
            if ((ulonglong)bVar27 == 0) {
              pcVar52 = "sqlite_";
            }
            else {
              if ((bVar27 & 0xdf) == 0x53) {
                bVar27 = pbVar19[1];
                if ((ulonglong)bVar27 == 0) {
                  pcVar52 = "qlite_";
                  goto LAB_14006bf62;
                }
                if ((bVar27 & 0xdf) == 0x51) {
                  bVar27 = pbVar19[2];
                  if ((ulonglong)bVar27 == 0) {
                    pcVar52 = "lite_";
                    goto LAB_14006bf62;
                  }
                  if ((bVar27 & 0xdf) == 0x4c) {
                    bVar27 = pbVar19[3];
                    if ((ulonglong)bVar27 == 0) {
                      pcVar52 = "ite_";
                      goto LAB_14006bf62;
                    }
                    if ((bVar27 & 0xdf) == 0x49) {
                      bVar27 = pbVar19[4];
                      if ((ulonglong)bVar27 == 0) {
                        pcVar52 = "te_";
                        goto LAB_14006bf62;
                      }
                      if ((bVar27 & 0xdf) == 0x54) {
                        bVar27 = pbVar19[5];
                        if ((ulonglong)bVar27 == 0) {
                          pcVar52 = "e_";
                          goto LAB_14006bf62;
                        }
                        if ((bVar27 & 0xdf) == 0x45) {
                          uVar12 = (ulonglong)pbVar19[6];
                          pcVar52 = "_";
                          if (uVar12 == 0) goto LAB_14006bf62;
                          if (uVar12 == 0x5f) goto LAB_14006bf74;
                          pcVar47 = &DAT_1400fd2b0 + uVar12;
                          pcVar52 = "_";
                        }
                        else {
                          pcVar47 = &DAT_1400fd2b0 + bVar27;
                          pcVar52 = "e_";
                        }
                      }
                      else {
                        pcVar47 = &DAT_1400fd2b0 + bVar27;
                        pcVar52 = "te_";
                      }
                    }
                    else {
                      pcVar47 = &DAT_1400fd2b0 + bVar27;
                      pcVar52 = "ite_";
                    }
                  }
                  else {
                    pcVar47 = &DAT_1400fd2b0 + bVar27;
                    pcVar52 = "lite_";
                  }
                }
                else {
                  pcVar47 = &DAT_1400fd2b0 + bVar27;
                  pcVar52 = "qlite_";
                }
              }
              else {
                pcVar47 = &DAT_1400fd2b0 + bVar27;
                pcVar52 = "sqlite_";
              }
              cVar41 = *pcVar47;
            }
LAB_14006bf62:
            if (cVar41 == (&DAT_1400fd2b0)[(byte)*pcVar52]) {
LAB_14006bf74:
              lVar57 = 7;
              do {
                bVar27 = pbVar19[lVar57];
                if (bVar27 == "sqlite_master"[lVar57]) {
                  if ((ulonglong)bVar27 == 0) break;
                }
                else if ((&DAT_1400fd2b0)[bVar27] != (&DAT_1400fd2b0)[(byte)"sqlite_master"[lVar57]]
                        ) {
                  lVar57 = 7;
                  goto LAB_14006bfca;
                }
                lVar57 = lVar57 + 1;
              } while( true );
            }
          }
LAB_14006bd11:
          FUN_1400c0030(local_c0,1,0x14010654e,*(undefined8 *)(plVar44[4] + lVar14));
          plVar44 = local_b0;
        }
        else {
          lVar57 = *(longlong *)puVar20[2];
          if (lVar57 != 0) {
            lVar35 = 0;
            do {
              bVar27 = pbVar26[lVar35];
              bVar4 = *(byte *)(lVar57 + lVar35);
              if (bVar27 == bVar4) {
                if ((ulonglong)bVar27 == 0) goto LAB_14006bde7;
              }
              else if ((&DAT_1400fd2b0)[bVar27] != (&DAT_1400fd2b0)[bVar4]) break;
              lVar35 = lVar35 + 1;
            } while( true );
          }
        }
      }
    }
    else {
      lVar57 = *(longlong *)(local_b0[4] + (longlong)local_b8 * 0x20);
      plVar44 = local_b0;
      if (lVar57 != 0) {
        lVar14 = 0;
        do {
          bVar27 = puVar40[lVar14];
          bVar4 = *(byte *)(lVar57 + lVar14);
          if (bVar27 == bVar4) {
            if ((ulonglong)bVar27 == 0) goto LAB_14006bbb3;
          }
          else if ((&DAT_1400fd2b0)[bVar27] != (&DAT_1400fd2b0)[bVar4]) break;
          lVar14 = lVar14 + 1;
        } while( true );
      }
    }
    local_b8 = (ulonglong *)((longlong)local_b8 + 1);
  } while ((longlong)local_b8 < (longlong)(int)plVar44[5]);
  goto LAB_14006c6cc;
LAB_14006bfca:
  bVar27 = pbVar19[lVar57];
  if (bVar27 == "sqlite_temp_master"[lVar57]) {
    if ((ulonglong)bVar27 == 0) goto LAB_14006bd11;
  }
  else if ((&DAT_1400fd2b0)[bVar27] != (&DAT_1400fd2b0)[(byte)"sqlite_temp_master"[lVar57]])
  goto LAB_14006bd11;
  lVar57 = lVar57 + 1;
  goto LAB_14006bfca;
joined_r0x00014006b769:
  if (puVar40 == (undefined *)0x0) goto LAB_14006b780;
  if ((*(uint *)(puVar40 + 100) & 3) == 2) goto LAB_14006b783;
  puVar40 = *(undefined **)(puVar40 + 0x28);
  goto joined_r0x00014006b769;
LAB_14006b780:
  puVar40 = (undefined *)0x0;
LAB_14006b783:
  *(undefined4 *)(local_b8 + 7) = 7;
  FUN_140088650(local_b8,ppuVar17);
  uVar37 = (uint)*(short *)((longlong)ppuVar17 + 0x36);
  if (0 < (int)uVar37) {
    plVar44 = (longlong *)ppuVar17[1];
    iVar42 = 0;
    local_e0 = (longlong *)((ulonglong)local_e0 & 0xffffffff00000000);
    ppuVar50 = local_e8;
    uVar8 = uVar37;
    local_f0 = puVar40;
    local_d8 = ppuVar17;
    do {
      uVar7 = *(ushort *)((longlong)plVar44 + 0x12);
      if ((uVar7 & 0x62) == 0) {
        uVar8 = 0;
LAB_14006b872:
        if ((((uVar7 & 1) != 0) && (puVar40 != (undefined *)0x0)) && (0 < (int)uVar37)) {
          uVar12 = 1;
          do {
            if (iVar42 == *(short *)(*(longlong *)(puVar40 + 8) + -2 + uVar12 * 2)) break;
            uVar12 = uVar12 + 1;
          } while (uVar37 + 1 != uVar12);
        }
        local_b8 = (ulonglong *)CONCAT44(local_b8._4_4_,uVar8);
        pcVar52 = "issisii";
        if (ppuVar50[2] == (undefined *)0x0) {
          pcVar52 = "issisi";
        }
        FUN_14001b410(plVar44,0x1400fd294);
        FUN_1400c0030(local_c0,1,(longlong)pcVar52,(ulonglong)(uint)(iVar42 - (int)local_e0));
        uVar8 = (uint)*(ushort *)((longlong)local_d8 + 0x36);
        ppuVar50 = local_e8;
        puVar40 = local_f0;
      }
      else {
        if (ppuVar50[2] != (undefined *)0x0) {
          if ((uVar7 & 0x20) == 0) {
            uVar8 = (uVar7 & 0x40) >> 5 | 1;
          }
          else {
            uVar8 = 2;
          }
          goto LAB_14006b872;
        }
        local_e0 = (longlong *)CONCAT44(local_e0._4_4_,(int)local_e0 + 1);
      }
      iVar42 = iVar42 + 1;
      plVar44 = plVar44 + 3;
      uVar37 = (uint)(short)uVar8;
    } while (iVar42 < (int)uVar37);
  }
  goto LAB_14006c6c2;
LAB_14006b4ed:
  bVar27 = local_d0[lVar57];
  if (bVar27 == (&DAT_1401064b4)[lVar57]) {
    if ((ulonglong)bVar27 == 0) goto code_r0x00014006b507;
  }
  else if ((&DAT_1400fd2b0)[bVar27] != (&DAT_1400fd2b0)[(byte)(&DAT_1401064b4)[lVar57]]) {
    bVar6 = FUN_14001c5d0(local_d0,'\0');
    uVar7 = (ushort)(byte)(bVar6 << 2);
    goto LAB_14006c676;
  }
  lVar57 = lVar57 + 1;
  goto LAB_14006b4ed;
code_r0x00014006b507:
  uVar7 = 8;
LAB_14006c676:
  if ((int)local_e0[1] == 0) {
    uVar37 = *(uint *)(plVar25 + 5);
    if (0 < (int)uVar37) {
      lVar57 = plVar25[4];
      plVar23 = local_c0;
      if (uVar37 == 1) {
        uVar12 = 0;
      }
      else {
        plVar44 = (longlong *)(lVar57 + 0x28);
        uVar12 = 0;
        do {
          puVar3 = (undefined8 *)plVar44[-4];
          if (puVar3 != (undefined8 *)0x0) {
            lVar14 = puVar3[1];
            *(undefined8 *)(lVar14 + 8) = *puVar3;
            *(ushort *)(lVar14 + 0x28) = (ushort)*(undefined4 *)(lVar14 + 0x28) & 0xfff3 | uVar7;
          }
          puVar3 = (undefined8 *)*plVar44;
          if (puVar3 != (undefined8 *)0x0) {
            lVar14 = puVar3[1];
            *(undefined8 *)(lVar14 + 8) = *puVar3;
            *(ushort *)(lVar14 + 0x28) = (ushort)*(undefined4 *)(lVar14 + 0x28) & 0xfff3 | uVar7;
          }
          uVar12 = uVar12 + 2;
          plVar44 = plVar44 + 8;
        } while ((uVar37 & 0x7ffffffe) != uVar12);
        if ((uVar37 & 1) == 0) goto LAB_14006c684;
      }
      puVar3 = *(undefined8 **)(lVar57 + 8 + uVar12 * 0x20);
      if (puVar3 != (undefined8 *)0x0) {
        lVar57 = puVar3[1];
        *(undefined8 *)(lVar57 + 8) = *puVar3;
        *(ushort *)(lVar57 + 0x28) = uVar7 | (ushort)*(undefined4 *)(lVar57 + 0x28) & 0xfff3;
      }
    }
  }
LAB_14006c684:
  if (puVar20 == (undefined8 *)0x0) {
    pbVar26 = (byte *)0x0;
  }
  else {
    lVar57 = puVar20[1];
    *(undefined8 *)(lVar57 + 8) = *puVar20;
    uVar37 = (uint)uVar7 | *(uint *)(lVar57 + 0x28) & 0xfffffff3;
    *(short *)(lVar57 + 0x28) = (short)uVar37;
LAB_14006c6a9:
    pbVar26 = (byte *)(ulonglong)(uVar37 >> 2 & 3);
  }
LAB_14006c6bd:
  FUN_1400bf9a0(plVar23,(longlong)pbVar26);
  goto LAB_14006c6c2;
  while( true ) {
    cVar41 = (&DAT_1400fd2b0)[pbVar26[lVar14]];
    cVar48 = (&DAT_1400fd2b0)[(byte)"delete"[lVar14]];
    if (cVar41 != cVar48) goto LAB_14006cc38;
    lVar14 = lVar14 + 1;
    if (lVar57 == lVar14) break;
LAB_14006a535:
    if ((ulonglong)pbVar26[lVar14] == 0) {
      cVar48 = (&DAT_1400fd2b0)[(byte)"delete"[lVar14]];
      cVar41 = '\0';
LAB_14006cc38:
      if (cVar41 != cVar48) {
        lVar14 = 0;
        goto LAB_14006cc51;
      }
      break;
    }
  }
LAB_14006cc41:
  uVar10 = 0;
  goto LAB_14006e5ca;
  while( true ) {
    cVar41 = (&DAT_1400fd2b0)[pbVar26[lVar14]];
    cVar48 = (&DAT_1400fd2b0)[(byte)"persist"[lVar14]];
    if (cVar41 != cVar48) goto LAB_14006e3da;
    lVar14 = lVar14 + 1;
    if (lVar57 == lVar14) break;
LAB_14006cc51:
    if ((ulonglong)pbVar26[lVar14] == 0) {
      cVar48 = (&DAT_1400fd2b0)[(byte)"persist"[lVar14]];
      cVar41 = '\0';
LAB_14006e3da:
      uVar10 = 1;
      if (cVar41 == cVar48) goto LAB_14006e5ca;
      lVar14 = 0;
      goto LAB_14006e3fc;
    }
  }
  uVar10 = 1;
  goto LAB_14006e5ca;
  while( true ) {
    cVar41 = (&DAT_1400fd2b0)[local_d0[lVar14]];
    cVar48 = (&DAT_1400fd2b0)[(byte)(&DAT_1400ffbef)[lVar14]];
    if (cVar41 != cVar48) goto LAB_14006e598;
    lVar14 = lVar14 + 1;
    if (lVar57 == lVar14) break;
LAB_14006e3fc:
    if ((ulonglong)local_d0[lVar14] == 0) {
      cVar48 = (&DAT_1400fd2b0)[(byte)(&DAT_1400ffbef)[lVar14]];
      cVar41 = '\0';
LAB_14006e598:
      if (cVar41 != cVar48) {
        lVar14 = 0;
        goto LAB_14006e6a0;
      }
      break;
    }
  }
  uVar10 = 2;
  if ((*(byte *)((longlong)local_b0 + 0x33) & 0x10) == 0) goto LAB_14006e5ca;
LAB_14006e5b7:
  uVar36 = 0xffffffff;
  uVar10 = 0xffffffff;
  if ((int)local_e0[1] != 0) goto LAB_14006e5ca;
  *(undefined4 *)(local_e0 + 1) = 1;
  uVar37 = 0;
  goto LAB_14006e5d7;
  while( true ) {
    cVar41 = (&DAT_1400fd2b0)[local_d0[lVar14]];
    cVar48 = (&DAT_1400fd2b0)[(byte)"truncate"[lVar14]];
    if (cVar41 != cVar48) goto LAB_14006e6df;
    lVar14 = lVar14 + 1;
    uVar10 = 3;
    if (lVar57 == lVar14) break;
LAB_14006e6a0:
    if ((ulonglong)local_d0[lVar14] == 0) {
      cVar48 = (&DAT_1400fd2b0)[(byte)"truncate"[lVar14]];
      cVar41 = '\0';
LAB_14006e6df:
      uVar10 = 3;
      if (cVar41 != cVar48) {
        lVar14 = 0;
        goto LAB_14006e6ff;
      }
      break;
    }
  }
  goto LAB_14006e5ca;
  while( true ) {
    cVar41 = (&DAT_1400fd2b0)[local_d0[lVar14]];
    cVar48 = (&DAT_1400fd2b0)[(byte)"memory"[lVar14]];
    if (cVar41 != cVar48) goto LAB_14006e73e;
    lVar14 = lVar14 + 1;
    uVar10 = 4;
    if (lVar57 == lVar14) break;
LAB_14006e6ff:
    if ((ulonglong)local_d0[lVar14] == 0) {
      cVar48 = (&DAT_1400fd2b0)[(byte)"memory"[lVar14]];
      cVar41 = '\0';
LAB_14006e73e:
      uVar10 = 4;
      if (cVar41 != cVar48) {
        lVar14 = 0;
        goto LAB_14006e75e;
      }
      break;
    }
  }
  goto LAB_14006e5ca;
  while( true ) {
    cVar41 = (&DAT_1400fd2b0)[local_d0[lVar14]];
    cVar48 = (&DAT_1400fd2b0)[(byte)(&DAT_1400ffc03)[lVar14]];
    if (cVar41 != cVar48) goto LAB_14006e7bc;
    lVar14 = lVar14 + 1;
    uVar10 = 5;
    if (lVar57 == lVar14) break;
LAB_14006e75e:
    if ((ulonglong)local_d0[lVar14] == 0) {
      cVar48 = (&DAT_1400fd2b0)[(byte)(&DAT_1400ffc03)[lVar14]];
      cVar41 = '\0';
LAB_14006e7bc:
      uVar10 = 5;
      if (cVar41 != cVar48) goto LAB_14006e5b7;
      break;
    }
  }
LAB_14006e5ca:
  uVar36 = uVar10;
  uVar37 = (uint)local_d8;
LAB_14006e5d7:
  plVar44 = local_c0;
  uVar12 = (ulonglong)(int)local_b0[5];
  if (0 < (longlong)uVar12) {
    lVar57 = uVar12 * 0x20 + -0x18;
    do {
      if ((*(longlong *)(local_b0[4] + lVar57) != 0) &&
         (((ulonglong)uVar37 + 1 == uVar12 || ((int)local_e0[1] == 0)))) {
        iVar42 = (int)uVar12 + -1;
        FUN_140011c70(plVar44,iVar42);
        FUN_140053550((longlong)plVar44,7,iVar42,1,uVar36);
      }
      lVar57 = lVar57 + -0x20;
      bVar6 = 1 < uVar12;
      uVar12 = uVar12 - 1;
    } while (bVar6);
  }
  FUN_1400534d0((longlong)local_c0,0x52,1,1);
  goto LAB_14006c6cc;
LAB_14006ce0f:
  do {
    uVar12 = local_108;
    if (local_138 == (undefined8 *)0x0) {
LAB_14006ce20:
      FUN_14007ec30((longlong *)puVar53,(uint)local_108);
      lVar57 = *(longlong *)(local_b0[4] + 0x18 + uVar12 * 0x20);
      plVar44 = *(longlong **)(lVar57 + 0x10);
      puVar53 = local_b8;
      puVar3 = local_148;
      if (plVar44 != (longlong *)0x0) {
        iVar42 = 0;
        iVar49 = 0;
        iVar9 = iVar42;
        do {
          puVar1 = (undefined8 *)plVar44[2];
          if (puVar20 == (undefined8 *)0x0) {
LAB_14006ce71:
            iVar49 = iVar49 + (uint)((*(byte *)(puVar1 + 6) & 0x80) == 0);
            lVar14 = puVar1[2];
            iVar32 = 0;
            iVar43 = 0;
            if (lVar14 != 0) {
              do {
                iVar32 = iVar43 + 1;
                lVar14 = *(longlong *)(lVar14 + 0x28);
                iVar43 = iVar32;
              } while (lVar14 != 0);
              iVar49 = iVar49 + iVar32;
            }
            bVar6 = iVar42 < iVar32;
            iVar42 = iVar9;
            if (bVar6) {
              iVar42 = iVar32;
              iVar9 = iVar32;
            }
          }
          else if (puVar20 == puVar1) goto LAB_14006ce71;
          plVar44 = (longlong *)*plVar44;
        } while (plVar44 != (longlong *)0x0);
        if (iVar49 != 0) {
          puVar21 = (uint *)FUN_14001cfd0((longlong)local_b0,(longlong)(iVar49 + local_154) << 2);
          if (puVar21 == (uint *)0x0) break;
          if (puVar20 != (undefined8 *)0x0) {
            puVar21[1] = 0;
          }
          uVar8 = (uint)(puVar20 != (undefined8 *)0x0);
          for (puVar3 = *(undefined8 **)(lVar57 + 0x10); puVar3 != (undefined8 *)0x0;
              puVar3 = (undefined8 *)*puVar3) {
            puVar1 = (undefined8 *)puVar3[2];
            if ((puVar20 == (undefined8 *)0x0) || (puVar20 == puVar1)) {
              if ((*(byte *)(puVar1 + 6) & 0x80) == 0) {
                lVar14 = (longlong)(int)uVar8;
                uVar8 = uVar8 + 1;
                puVar21[lVar14 + 1] = *(uint *)(puVar1 + 5);
              }
              lVar14 = puVar1[2];
              if (lVar14 != 0) {
                puVar51 = puVar21 + (longlong)(int)uVar8 + 1;
                do {
                  *puVar51 = *(uint *)(lVar14 + 0x58);
                  lVar14 = *(longlong *)(lVar14 + 0x28);
                  uVar8 = uVar8 + 1;
                  puVar51 = puVar51 + 1;
                } while (lVar14 != 0);
              }
            }
          }
          *puVar21 = uVar8;
          iVar9 = iVar42 + 8;
          if (iVar42 + 8 < (int)local_b8[7]) {
            iVar9 = (int)local_b8[7];
          }
          *(int *)(local_b8 + 7) = iVar9;
          *(undefined1 *)((longlong)local_b8 + 0x1f) = 0;
          *(undefined4 *)(local_b8 + 5) = 0;
          FUN_140073cc0(plVar23,0x99,2,uVar8,1,(longlong *)puVar21,0xfffffff1);
          if (0 < (longlong)(int)plVar23[0x13]) {
            *(ushort *)(plVar23[0x12] + -0x16 + (longlong)(int)plVar23[0x13] * 0x18) =
                 (ushort)(byte)local_108;
          }
          iVar42 = FUN_140073be0((longlong)plVar23,0x32,2);
          plVar44 = (longlong *)FUN_140011980();
          FUN_140073cc0(plVar23,0x74,0,3,0,plVar44,0xfffffff9);
          FUN_140053550((longlong)plVar23,0x6f,2,3,3);
          FUN_1400c0450((longlong)plVar23);
          puVar30 = &DAT_14011eb68;
          if (*(char *)(*plVar23 + 99) == '\0') {
            iVar9 = (int)plVar23[0x13] + -1;
            if (-1 < iVar42) {
              iVar9 = iVar42;
            }
            puVar30 = (undefined1 *)((longlong)iVar9 * 0x18 + plVar23[0x12]);
          }
          *(int *)(puVar30 + 8) = (int)plVar23[0x13];
          puVar1 = *(undefined8 **)(lVar57 + 0x10);
          puVar3 = local_148;
          puVar53 = local_b8;
          while( true ) {
            local_148 = puVar1;
            if (local_148 == (undefined8 *)0x0) break;
            puVar3 = (undefined8 *)local_148[2];
            if ((*(char *)((longlong)puVar3 + 0x3f) == '\0') &&
               (puVar20 == (undefined8 *)0x0 || puVar20 == puVar3)) {
              if ((*(byte *)(puVar3 + 6) & 0x80) != 0) {
                for (local_e8 = (undefined **)puVar3[2]; local_e8 != (undefined **)0x0;
                    local_e8 = (undefined **)local_e8[5]) {
                  if ((*(uint *)((longlong)local_e8 + 100) & 3) == 2) goto LAB_14006d121;
                }
              }
              local_e8 = (undefined **)0x0;
LAB_14006d121:
              FUN_1400b0c70(puVar53,puVar3,100,0,1,(char *)0x0,(int *)&local_120,&local_124);
              FUN_1400534d0((longlong)plVar23,0x46,0,7);
              lVar57 = puVar3[2];
              if (lVar57 != 0) {
                iVar42 = 8;
                do {
                  iVar9 = (int)plVar23[0x13];
                  lVar14 = (longlong)iVar9;
                  if (iVar9 < *(int *)((longlong)plVar23 + 0x9c)) {
                    *(int *)(plVar23 + 0x13) = iVar9 + 1;
                    lVar35 = plVar23[0x12];
                    *(undefined8 *)(lVar35 + lVar14 * 0x18) = 0x46;
                    *(int *)(lVar35 + 8 + lVar14 * 0x18) = iVar42;
                    *(undefined4 *)(lVar35 + 0xc + lVar14 * 0x18) = 0;
                    *(undefined8 *)(lVar35 + 0x10 + lVar14 * 0x18) = 0;
                  }
                  else {
                    FUN_1400535b0((longlong)plVar23,0x46,0,iVar42,0);
                  }
                  lVar57 = *(longlong *)(lVar57 + 0x28);
                  iVar42 = iVar42 + 1;
                } while (lVar57 != 0);
              }
              local_f0 = (undefined *)((ulonglong)local_120 & 0xffffffff);
              FUN_1400534d0((longlong)plVar23,0x26,local_120._0_4_,0);
              uVar10 = FUN_1400534d0((longlong)plVar23,0x54,7,1);
              local_110 = CONCAT44(local_110._4_4_,uVar10);
              if ((char)local_118 != 'Q') {
                FUN_140053550((longlong)plVar23,0x5c,(int)local_f0,*(short *)(puVar3 + 7) + -1,3);
                if (0 < (longlong)(int)plVar23[0x13]) {
                  *(undefined2 *)(plVar23[0x12] + -0x16 + (longlong)(int)plVar23[0x13] * 0x18) =
                       0x80;
                }
              }
              if (0 < *(short *)((longlong)puVar3 + 0x36)) {
                local_e0 = (longlong *)CONCAT44(local_e0._4_4_,*(undefined4 *)(puVar3 + 6));
                lVar14 = 0;
                lVar57 = 0;
                puVar53 = local_b8;
                do {
                  plVar44 = local_c0;
                  if (lVar57 != *(short *)((longlong)puVar3 + 0x34)) {
                    lVar35 = puVar3[1];
                    if ((*(uint *)(lVar35 + 8 + lVar14) & 0xf) != 0 ||
                        ((ulonglong)local_e0 & 0x10000) != 0) {
                      uVar8 = 0;
                      if (((ulonglong)local_e0 & 0x10000) != 0) {
                        uVar8 = *(int *)((longlong)puVar53 + 0x44) - 1;
                        *(uint *)((longlong)puVar53 + 0x44) = uVar8;
                      }
                      FUN_14007ac70(local_c0,(longlong)puVar3,(int)local_f0,(uint)lVar57,3);
                      plVar23 = local_c0;
                      uVar11 = *(uint *)(plVar44 + 0x13);
                      lVar22 = (longlong)(int)uVar11;
                      pcVar52 = &DAT_14011eb68;
                      if (*(char *)(*plVar44 + 99) == '\0') {
                        pcVar52 = (char *)(local_c0[0x12] + lVar22 * 0x18 + -0x18);
                      }
                      if ((*pcVar52 == '\\') && (0 < (int)uVar11)) {
                        *(undefined2 *)(local_c0[0x12] + -0x16 + (ulonglong)uVar11 * 0x18) = 0x80;
                      }
                      if ((*(byte *)(lVar35 + 8 + lVar14) & 0xf) != 0) {
                        if ((int)uVar11 < *(int *)((longlong)local_c0 + 0x9c)) {
                          *(uint *)(local_c0 + 0x13) = uVar11 + 1;
                          lVar2 = local_c0[0x12];
                          *(undefined8 *)(lVar2 + lVar22 * 0x18) = 0x300000033;
                          puVar20 = (undefined8 *)(lVar2 + 8 + lVar22 * 0x18);
                          *puVar20 = 0;
                          puVar20[1] = 0;
                        }
                        else {
                          uVar11 = FUN_1400535b0((longlong)local_c0,0x33,3,0,0);
                        }
                        plVar44 = (longlong *)FUN_140011980();
                        FUN_140073cc0(plVar23,0x74,0,3,0,plVar44,0xfffffff9);
                        plVar44 = local_c0;
                        if ((((ulonglong)local_e0 & 0x10000) == 0) ||
                           ((*(uint *)(lVar35 + 8 + lVar14) & 0xf0) == 0x10)) {
                          FUN_1400c0450((longlong)local_c0);
                        }
                        else {
                          FUN_140074180((longlong)local_c0,uVar8);
                        }
                        iVar42 = (int)plVar44[0x13];
                        puVar30 = &DAT_14011eb68;
                        if (*(char *)(*plVar44 + 99) == '\0') {
                          uVar28 = iVar42 - 1;
                          if (-1 < (int)uVar11) {
                            uVar28 = uVar11;
                          }
                          puVar30 = (undefined1 *)((longlong)(int)uVar28 * 0x18 + local_c0[0x12]);
                        }
                        *(int *)(puVar30 + 8) = iVar42;
                      }
                      plVar44 = local_c0;
                      puVar53 = local_b8;
                      if (((*(byte *)((longlong)puVar3 + 0x32) & 1) != 0) &&
                         (uVar11 = *(uint *)(lVar35 + 8 + lVar14) >> 4 & 0xf, uVar11 != 1)) {
                        iVar42 = FUN_140053550((longlong)local_c0,0x15,3,0,
                                               (int)"NULL value in %s.%s"[(ulonglong)uVar11 + 0x13])
                        ;
                        plVar23 = (longlong *)FUN_140011980();
                        FUN_140073cc0(plVar44,0x74,0,3,0,plVar23,0xfffffff9);
                        FUN_14007a1f0((longlong)plVar44,uVar8);
                        FUN_1400c0450((longlong)plVar44);
                        puVar30 = &DAT_14011eb68;
                        if (*(char *)(*plVar44 + 99) == '\0') {
                          iVar9 = (int)plVar44[0x13] + -1;
                          if (-1 < iVar42) {
                            iVar9 = iVar42;
                          }
                          puVar30 = (undefined1 *)((longlong)iVar9 * 0x18 + local_c0[0x12]);
                        }
                        *(int *)(puVar30 + 8) = (int)plVar44[0x13];
                        puVar53 = local_b8;
                      }
                    }
                  }
                  lVar57 = lVar57 + 1;
                  lVar14 = lVar14 + 0x18;
                } while (lVar57 < *(short *)((longlong)puVar3 + 0x36));
              }
              plVar44 = local_b0;
              plVar23 = local_c0;
              if (((int *)puVar3[4] != (int *)0x0) &&
                 ((*(byte *)((longlong)local_b0 + 0x31) & 2) == 0)) {
                piVar24 = (int *)FUN_14007f0d0((longlong)local_b0,(int *)puVar3[4],0);
                if (*(char *)((longlong)plVar44 + 99) == '\0') {
                  uVar8 = *(int *)((longlong)local_b8 + 0x44) - 1;
                  uVar11 = *(int *)((longlong)local_b8 + 0x44) - 2;
                  *(uint *)((longlong)local_b8 + 0x44) = uVar11;
                  *(int *)(local_b8 + 8) = (int)local_f0 + 1;
                  lVar57 = (longlong)*piVar24;
                  if (1 < lVar57) {
                    uVar12 = lVar57 + 1;
                    piVar56 = piVar24 + lVar57 * 8 + -6;
                    do {
                      FUN_14007a650(local_b8,*(byte **)piVar56,(ulonglong)uVar8,0);
                      uVar12 = uVar12 - 1;
                      piVar56 = piVar56 + -8;
                    } while (2 < uVar12);
                  }
                  puVar53 = local_b8;
                  FUN_140080340(local_b8,*(byte **)(piVar24 + 2),(ulonglong)uVar11,0x10);
                  FUN_14007a1f0((longlong)plVar23,uVar8);
                  plVar44 = local_b0;
                  *(undefined4 *)(puVar53 + 8) = 0;
                  plVar25 = (longlong *)FUN_140011980();
                  FUN_140073cc0(plVar23,0x74,0,3,0,plVar25,0xfffffff9);
                  FUN_1400c0450((longlong)plVar23);
                  FUN_14007a1f0((longlong)plVar23,uVar11);
                }
                else if (piVar24 == (int *)0x0) goto LAB_14006d6e8;
                FUN_140055d40((longlong)plVar44,piVar24);
              }
LAB_14006d6e8:
              if ((char)local_118 == 'Q') {
                iVar42 = (int)local_110;
                FUN_1400534d0((longlong)plVar23,5,(int)local_f0,(int)local_110);
                puVar30 = &DAT_14011eb68;
                if (*(char *)(*plVar23 + 99) == '\0') {
                  if (iVar42 < 1) {
                    iVar42 = (int)plVar23[0x13];
                  }
                  puVar30 = (undefined1 *)(plVar23[0x12] + (longlong)iVar42 * 0x18 + -0x18);
                }
                *(int *)(puVar30 + 8) = (int)plVar23[0x13];
                puVar53 = local_b8;
              }
              else {
                ppuVar17 = (undefined **)puVar3[2];
                if (ppuVar17 != (undefined **)0x0) {
                  ppuVar50 = (undefined **)0x0;
                  local_e0 = (longlong *)CONCAT44(local_e0._4_4_,0xffffffff);
                  iVar42 = 0;
                  ppuVar31 = local_e8;
                  puVar53 = local_b8;
                  do {
                    iVar9 = *(int *)((longlong)puVar53 + 0x44) + -1;
                    *(int *)((longlong)puVar53 + 0x44) = iVar9;
                    if (ppuVar31 != ppuVar17) {
                      iVar49 = FUN_14008b730(puVar53,(longlong)ppuVar17,(int)local_f0,0,0,&local_158
                                             ,(longlong)ppuVar50,(int)local_e0);
                      local_e0 = (longlong *)CONCAT44(local_e0._4_4_,iVar49);
                      iVar49 = (int)plVar23[0x13];
                      lVar57 = (longlong)iVar49;
                      if (iVar49 < *(int *)((longlong)plVar23 + 0x9c)) {
                        *(int *)(plVar23 + 0x13) = iVar49 + 1;
                        lVar14 = plVar23[0x12];
                        *(undefined4 *)(lVar14 + lVar57 * 0x18) = 0x54;
                        *(int *)(lVar14 + 4 + lVar57 * 0x18) = iVar42 + 8;
                        *(undefined8 *)(lVar14 + 8 + lVar57 * 0x18) = 1;
                        *(undefined8 *)(lVar14 + 0x10 + lVar57 * 0x18) = 0;
                      }
                      else {
                        FUN_1400535b0((longlong)plVar23,0x54,iVar42 + 8,1,0);
                      }
                      iVar43 = local_124 + iVar42;
                      uVar7 = *(ushort *)(ppuVar17 + 0xc);
                      iVar49 = (int)plVar23[0x13];
                      local_d8 = (undefined **)CONCAT44(local_d8._4_4_,iVar43);
                      if (iVar49 < *(int *)((longlong)plVar23 + 0x9c)) {
                        lVar14 = (longlong)iVar49;
                        *(int *)(plVar23 + 0x13) = iVar49 + 1;
                        lVar57 = plVar23[0x12];
                        *(undefined4 *)(lVar57 + lVar14 * 0x18) = 0x1f;
                        *(int *)(lVar57 + 4 + lVar14 * 0x18) = iVar43;
                        *(int *)(lVar57 + 8 + lVar14 * 0x18) = iVar9;
                        *(int *)(lVar57 + 0xc + lVar14 * 0x18) = (int)local_e0;
                        *(undefined8 *)(lVar57 + 0x10 + lVar14 * 0x18) = 0;
                      }
                      else {
                        iVar49 = FUN_1400535b0((longlong)plVar23,0x1f,iVar43,iVar9,(int)local_e0);
                      }
                      if (*(char *)(*plVar23 + 99) == '\0') {
                        lVar57 = plVar23[0x12];
                        *(undefined1 *)(lVar57 + 1 + (longlong)iVar49 * 0x18) = 0xfd;
                        *(uint *)(lVar57 + 0x10 + (longlong)iVar49 * 0x18) = (uint)uVar7;
                      }
                      iVar9 = (int)plVar23[0x13];
                      if (iVar9 < *(int *)((longlong)plVar23 + 0x9c)) {
                        *(int *)(plVar23 + 0x13) = iVar9 + 1;
                        lVar57 = plVar23[0x12];
                        puVar20 = (undefined8 *)(lVar57 + (longlong)iVar9 * 0x18);
                        *puVar20 = 0x74;
                        puVar20[1] = 3;
                        *(undefined8 *)(lVar57 + 0x10 + (longlong)iVar9 * 0x18) = 0;
                      }
                      else {
                        iVar9 = FUN_1400535b0((longlong)plVar23,0x74,0,3,0);
                      }
                      if (*(char *)(*plVar23 + 99) == '\0') {
                        if (iVar9 < 0) {
                          iVar9 = (int)plVar23[0x13] + -1;
                        }
                        FUN_1400537b0(plVar23,(longlong)iVar9 * 0x18 + plVar23[0x12],
                                      (longlong *)&DAT_1401065f5,0);
                      }
                      iVar9 = (int)plVar23[0x13];
                      if (iVar9 < *(int *)((longlong)plVar23 + 0x9c)) {
                        *(int *)(plVar23 + 0x13) = iVar9 + 1;
                        lVar57 = plVar23[0x12];
                        puVar20 = (undefined8 *)(lVar57 + (longlong)iVar9 * 0x18);
                        *puVar20 = 0x70000006f;
                        puVar20[1] = 0x300000003;
                        *(undefined8 *)(lVar57 + 0x10 + (longlong)iVar9 * 0x18) = 0;
                      }
                      else {
                        FUN_1400535b0((longlong)plVar23,0x6f,7,3,3);
                      }
                      iVar9 = (int)plVar23[0x13];
                      if (iVar9 < *(int *)((longlong)plVar23 + 0x9c)) {
                        *(int *)(plVar23 + 0x13) = iVar9 + 1;
                        lVar57 = plVar23[0x12];
                        puVar20 = (undefined8 *)(lVar57 + (longlong)iVar9 * 0x18);
                        *puVar20 = 0x74;
                        puVar20[1] = 4;
                        *(undefined8 *)(lVar57 + 0x10 + (longlong)iVar9 * 0x18) = 0;
                      }
                      else {
                        iVar9 = FUN_1400535b0((longlong)plVar23,0x74,0,4,0);
                      }
                      if (*(char *)(*plVar23 + 99) == '\0') {
                        if (iVar9 < 0) {
                          iVar9 = (int)plVar23[0x13] + -1;
                        }
                        FUN_1400537b0(plVar23,(longlong)iVar9 * 0x18 + plVar23[0x12],
                                      (longlong *)" missing from index ",0);
                      }
                      iVar9 = (int)plVar23[0x13];
                      if (iVar9 < *(int *)((longlong)plVar23 + 0x9c)) {
                        *(int *)(plVar23 + 0x13) = iVar9 + 1;
                        lVar57 = plVar23[0x12];
                        puVar20 = (undefined8 *)(lVar57 + (longlong)iVar9 * 0x18);
                        *puVar20 = 0x40000006f;
                        puVar20[1] = 0x300000003;
                        *(undefined8 *)(lVar57 + 0x10 + (longlong)iVar9 * 0x18) = 0;
                      }
                      else {
                        FUN_1400535b0((longlong)plVar23,0x6f,4,3,3);
                      }
                      plVar44 = (longlong *)*ppuVar17;
                      iVar9 = (int)plVar23[0x13];
                      if (iVar9 < *(int *)((longlong)plVar23 + 0x9c)) {
                        *(int *)(plVar23 + 0x13) = iVar9 + 1;
                        lVar57 = plVar23[0x12];
                        puVar20 = (undefined8 *)(lVar57 + (longlong)iVar9 * 0x18);
                        *puVar20 = 0x74;
                        puVar20[1] = 4;
                        *(undefined8 *)(lVar57 + 0x10 + (longlong)iVar9 * 0x18) = 0;
                      }
                      else {
                        iVar9 = FUN_1400535b0((longlong)plVar23,0x74,0,4,0);
                      }
                      if (*(char *)(*plVar23 + 99) == '\0') {
                        iVar43 = iVar9;
                        if (iVar9 < 0) {
                          iVar43 = (int)plVar23[0x13] + -1;
                        }
                        FUN_1400537b0(plVar23,(longlong)iVar43 * 0x18 + plVar23[0x12],plVar44,0);
                      }
                      iVar43 = (int)plVar23[0x13];
                      if (iVar43 < *(int *)((longlong)plVar23 + 0x9c)) {
                        *(int *)(plVar23 + 0x13) = iVar43 + 1;
                        lVar57 = plVar23[0x12];
                        puVar20 = (undefined8 *)(lVar57 + (longlong)iVar43 * 0x18);
                        *puVar20 = 0x40000006f;
                        puVar20[1] = 0x300000003;
                        *(undefined8 *)(lVar57 + 0x10 + (longlong)iVar43 * 0x18) = 0;
                      }
                      else {
                        FUN_1400535b0((longlong)plVar23,0x6f,4,3,3);
                      }
                      iVar43 = FUN_1400c0450((longlong)plVar23);
                      local_130 = CONCAT44(local_130._4_4_,iVar43);
                      iVar43 = (int)plVar23[0x13];
                      puVar30 = &DAT_14011eb68;
                      if (*(char *)(*plVar23 + 99) == '\0') {
                        iVar32 = iVar43 + -1;
                        if (-1 < iVar49) {
                          iVar32 = iVar49;
                        }
                        puVar30 = (undefined1 *)((longlong)iVar32 * 0x18 + plVar23[0x12]);
                      }
                      *(int *)(puVar30 + 8) = iVar43;
                      if (*(char *)((longlong)ppuVar17 + 0x62) != '\0') {
                        local_150 = (ulonglong)*(uint *)((longlong)local_b8 + 0x44);
                        iVar49 = *(uint *)((longlong)local_b8 + 0x44) - 1;
                        *(int *)((longlong)local_b8 + 0x44) = iVar49;
                        if (*(short *)((longlong)ppuVar17 + 0x5e) != 0) {
                          iVar43 = (int)local_e0;
                          uVar12 = 0;
                          local_f4 = iVar9;
                          do {
                            if (((longlong)*(short *)(ppuVar17[1] + uVar12 * 2) < 0) ||
                               ((*(byte *)(puVar3[1] + 8 +
                                          (longlong)*(short *)(ppuVar17[1] + uVar12 * 2) * 0x18) &
                                0xf) == 0)) {
                              iVar9 = (int)plVar23[0x13];
                              lVar57 = (longlong)iVar9;
                              if (iVar9 < *(int *)((longlong)plVar23 + 0x9c)) {
                                *(int *)(plVar23 + 0x13) = iVar9 + 1;
                                lVar14 = plVar23[0x12];
                                *(undefined4 *)(lVar14 + lVar57 * 0x18) = 0x32;
                                *(int *)(lVar14 + 4 + lVar57 * 0x18) = iVar43 + (int)uVar12;
                                *(int *)(lVar14 + 8 + lVar57 * 0x18) = iVar49;
                                *(undefined4 *)(lVar14 + 0xc + lVar57 * 0x18) = 0;
                                *(undefined8 *)(lVar14 + 0x10 + lVar57 * 0x18) = 0;
                              }
                              else {
                                FUN_1400535b0((longlong)plVar23,0x32,iVar43 + (int)uVar12,iVar49,0);
                              }
                            }
                            uVar12 = uVar12 + 1;
                          } while (uVar12 < *(ushort *)((longlong)ppuVar17 + 0x5e));
                          iVar43 = (int)plVar23[0x13];
                          iVar9 = local_f4;
                        }
                        if (iVar43 < *(int *)((longlong)plVar23 + 0x9c)) {
                          *(int *)(plVar23 + 0x13) = iVar43 + 1;
                          lVar57 = plVar23[0x12];
                          lVar14 = (longlong)iVar43;
                          *(undefined4 *)(lVar57 + lVar14 * 0x18) = 5;
                          *(uint *)(lVar57 + 4 + lVar14 * 0x18) = (uint)local_d8;
                          puVar20 = (undefined8 *)(lVar57 + 8 + lVar14 * 0x18);
                          *puVar20 = 0;
                          puVar20[1] = 0;
                        }
                        else {
                          iVar43 = FUN_1400535b0((longlong)plVar23,5,(uint)local_d8,0,0);
                        }
                        iVar32 = (int)plVar23[0x13];
                        lVar57 = (longlong)iVar32;
                        if (iVar32 < *(int *)((longlong)plVar23 + 0x9c)) {
                          *(int *)(plVar23 + 0x13) = iVar32 + 1;
                          lVar14 = plVar23[0x12];
                          *(undefined8 *)(lVar14 + lVar57 * 0x18) = 0xb;
                          *(int *)(lVar14 + 8 + lVar57 * 0x18) = iVar49;
                          *(undefined4 *)(lVar14 + 0xc + lVar57 * 0x18) = 0;
                          *(undefined8 *)(lVar14 + 0x10 + lVar57 * 0x18) = 0;
                        }
                        else {
                          FUN_1400535b0((longlong)plVar23,0xb,0,iVar49,0);
                        }
                        iVar32 = (int)plVar23[0x13];
                        puVar30 = &DAT_14011eb68;
                        if (*(char *)(*plVar23 + 99) == '\0') {
                          iVar29 = iVar32 + -1;
                          if (-1 < iVar43) {
                            iVar29 = iVar43;
                          }
                          puVar30 = (undefined1 *)((longlong)iVar29 * 0x18 + plVar23[0x12]);
                        }
                        *(int *)(puVar30 + 8) = iVar32;
                        uVar7 = *(ushort *)((longlong)ppuVar17 + 0x5e);
                        if (iVar32 < *(int *)((longlong)plVar23 + 0x9c)) {
                          lVar14 = (longlong)iVar32;
                          *(int *)(plVar23 + 0x13) = iVar32 + 1;
                          lVar57 = plVar23[0x12];
                          *(undefined4 *)(lVar57 + lVar14 * 0x18) = 0x28;
                          *(uint *)(lVar57 + 4 + lVar14 * 0x18) = (uint)local_d8;
                          *(int *)(lVar57 + 8 + lVar14 * 0x18) = iVar49;
                          *(int *)(lVar57 + 0xc + lVar14 * 0x18) = (int)local_e0;
                          *(undefined8 *)(lVar57 + 0x10 + lVar14 * 0x18) = 0;
                        }
                        else {
                          iVar32 = FUN_1400535b0((longlong)plVar23,0x28,(uint)local_d8,iVar49,
                                                 (int)local_e0);
                        }
                        uVar12 = local_150;
                        if (*(char *)(*plVar23 + 99) == '\0') {
                          lVar57 = plVar23[0x12];
                          *(undefined1 *)(lVar57 + 1 + (longlong)iVar32 * 0x18) = 0xfd;
                          *(uint *)(lVar57 + 0x10 + (longlong)iVar32 * 0x18) = (uint)uVar7;
                        }
                        iVar49 = (int)plVar23[0x13];
                        if (iVar49 < *(int *)((longlong)plVar23 + 0x9c)) {
                          *(int *)(plVar23 + 0x13) = iVar49 + 1;
                          lVar57 = plVar23[0x12];
                          puVar20 = (undefined8 *)(lVar57 + (longlong)iVar49 * 0x18);
                          *puVar20 = 0x74;
                          puVar20[1] = 3;
                          *(undefined8 *)(lVar57 + 0x10 + (longlong)iVar49 * 0x18) = 0;
                        }
                        else {
                          iVar49 = FUN_1400535b0((longlong)plVar23,0x74,0,3,0);
                        }
                        if (*(char *)(*plVar23 + 99) == '\0') {
                          if (iVar49 < 0) {
                            iVar49 = (int)plVar23[0x13] + -1;
                          }
                          FUN_1400537b0(plVar23,(longlong)iVar49 * 0x18 + plVar23[0x12],
                                        (longlong *)"non-unique entry in index ",0);
                        }
                        iVar49 = (int)plVar23[0x13];
                        lVar57 = (longlong)iVar49;
                        if (iVar49 < *(int *)((longlong)plVar23 + 0x9c)) {
                          *(int *)(plVar23 + 0x13) = iVar49 + 1;
                          lVar14 = plVar23[0x12];
                          *(undefined8 *)(lVar14 + lVar57 * 0x18) = 0xb;
                          *(int *)(lVar14 + 8 + lVar57 * 0x18) = iVar9;
                          *(undefined4 *)(lVar14 + 0xc + lVar57 * 0x18) = 0;
                          *(undefined8 *)(lVar14 + 0x10 + lVar57 * 0x18) = 0;
                        }
                        else {
                          FUN_1400535b0((longlong)plVar23,0xb,0,iVar9,0);
                        }
                        plVar44 = (longlong *)plVar23[3];
                        if (*(int *)((longlong)plVar44 + 0x44) + (int)plVar44[9] < 0) {
                          FUN_14007fcb0(plVar44,(longlong)plVar23,-(int)uVar12);
                          iVar43 = (int)plVar23[0x13];
                        }
                        else {
                          iVar43 = (int)plVar23[0x13];
                          *(int *)(plVar44[10] + (longlong)-(int)uVar12 * 4) = iVar43;
                        }
                      }
                      puVar30 = &DAT_14011eb68;
                      if (*(char *)(*plVar23 + 99) == '\0') {
                        iVar9 = iVar43 + -1;
                        if (-1 < (int)local_130) {
                          iVar9 = (int)local_130;
                        }
                        puVar30 = (undefined1 *)((longlong)iVar9 * 0x18 + plVar23[0x12]);
                      }
                      *(int *)(puVar30 + 8) = iVar43;
                      if (local_158 != 0) {
                        uVar12 = local_b8[2];
                        plVar44 = *(longlong **)(uVar12 + 0x18);
                        if (*(int *)((longlong)plVar44 + 0x44) + (int)plVar44[9] < 0) {
                          FUN_14007fcb0(plVar44,uVar12,~local_158);
                        }
                        else {
                          *(undefined4 *)(plVar44[10] + (longlong)(int)~local_158 * 4) =
                               *(undefined4 *)(uVar12 + 0x98);
                        }
                      }
                      ppuVar50 = ppuVar17;
                      ppuVar31 = local_e8;
                      puVar53 = local_b8;
                    }
                    iVar42 = iVar42 + 1;
                    ppuVar17 = (undefined **)ppuVar17[5];
                  } while (ppuVar17 != (undefined **)0x0);
                }
                iVar42 = (int)local_110;
                FUN_1400534d0((longlong)plVar23,5,(int)local_f0,(int)local_110);
                puVar30 = &DAT_14011eb68;
                if (*(char *)(*plVar23 + 99) == '\0') {
                  if (iVar42 < 1) {
                    iVar42 = (int)plVar23[0x13];
                  }
                  puVar30 = (undefined1 *)(plVar23[0x12] + (longlong)iVar42 * 0x18 + -0x18);
                }
                *(int *)(puVar30 + 8) = (int)plVar23[0x13];
                FUN_1400744a0(plVar23,2,(longlong *)"wrong # of entries in index ");
                ppuVar17 = (undefined **)puVar3[2];
                puVar53 = local_b8;
                if (ppuVar17 != (undefined **)0x0) {
                  iVar9 = 8;
                  ppuVar50 = local_e8;
                  iVar42 = local_124;
                  do {
                    if (ppuVar50 != ppuVar17) {
                      iVar49 = (int)plVar23[0x13];
                      lVar57 = (longlong)iVar49;
                      if (iVar49 < *(int *)((longlong)plVar23 + 0x9c)) {
                        *(int *)(plVar23 + 0x13) = iVar49 + 1;
                        lVar14 = plVar23[0x12];
                        *(undefined4 *)(lVar14 + lVar57 * 0x18) = 0x60;
                        *(int *)(lVar14 + 4 + lVar57 * 0x18) = iVar42;
                        *(undefined8 *)(lVar14 + 8 + lVar57 * 0x18) = 3;
                        *(undefined8 *)(lVar14 + 0x10 + lVar57 * 0x18) = 0;
                      }
                      else {
                        FUN_1400535b0((longlong)plVar23,0x60,iVar42,3,0);
                      }
                      iVar49 = (int)plVar23[0x13];
                      if (iVar49 < *(int *)((longlong)plVar23 + 0x9c)) {
                        lVar14 = (longlong)iVar49;
                        *(int *)(plVar23 + 0x13) = iVar49 + 1;
                        lVar57 = plVar23[0x12];
                        *(undefined4 *)(lVar57 + lVar14 * 0x18) = 0x35;
                        *(int *)(lVar57 + 4 + lVar14 * 0x18) = iVar9;
                        *(undefined8 *)(lVar57 + 8 + lVar14 * 0x18) = 0x300000000;
                        *(undefined8 *)(lVar57 + 0x10 + lVar14 * 0x18) = 0;
                      }
                      else {
                        iVar49 = FUN_1400535b0((longlong)plVar23,0x35,iVar9,0,3);
                      }
                      iVar43 = (int)plVar23[0x13];
                      lVar57 = (longlong)iVar43;
                      if (0 < lVar57) {
                        *(undefined2 *)(plVar23[0x12] + -0x16 + lVar57 * 0x18) = 0x90;
                      }
                      plVar44 = (longlong *)*ppuVar17;
                      if (iVar43 < *(int *)((longlong)plVar23 + 0x9c)) {
                        *(int *)(plVar23 + 0x13) = iVar43 + 1;
                        lVar14 = plVar23[0x12];
                        puVar20 = (undefined8 *)(lVar14 + lVar57 * 0x18);
                        *puVar20 = 0x74;
                        puVar20[1] = 4;
                        *(undefined8 *)(lVar14 + 0x10 + lVar57 * 0x18) = 0;
                      }
                      else {
                        iVar43 = FUN_1400535b0((longlong)plVar23,0x74,0,4,0);
                      }
                      if (*(char *)(*plVar23 + 99) == '\0') {
                        if (iVar43 < 0) {
                          iVar43 = (int)plVar23[0x13] + -1;
                        }
                        FUN_1400537b0(plVar23,(longlong)iVar43 * 0x18 + plVar23[0x12],plVar44,0);
                      }
                      iVar43 = (int)plVar23[0x13];
                      if (iVar43 < *(int *)((longlong)plVar23 + 0x9c)) {
                        *(int *)(plVar23 + 0x13) = iVar43 + 1;
                        lVar57 = plVar23[0x12];
                        puVar20 = (undefined8 *)(lVar57 + (longlong)iVar43 * 0x18);
                        *puVar20 = 0x40000006f;
                        puVar20[1] = 0x300000002;
                        *(undefined8 *)(lVar57 + 0x10 + (longlong)iVar43 * 0x18) = 0;
                      }
                      else {
                        FUN_1400535b0((longlong)plVar23,0x6f,4,2,3);
                      }
                      FUN_1400c0450((longlong)plVar23);
                      puVar30 = &DAT_14011eb68;
                      if (*(char *)(*plVar23 + 99) == '\0') {
                        iVar43 = (int)plVar23[0x13] + -1;
                        if (-1 < iVar49) {
                          iVar43 = iVar49;
                        }
                        puVar30 = (undefined1 *)((longlong)iVar43 * 0x18 + plVar23[0x12]);
                      }
                      *(int *)(puVar30 + 8) = (int)plVar23[0x13];
                      ppuVar50 = local_e8;
                      puVar53 = local_b8;
                    }
                    ppuVar17 = (undefined **)ppuVar17[5];
                    iVar42 = iVar42 + 1;
                    iVar9 = iVar9 + 1;
                  } while (ppuVar17 != (undefined **)0x0);
                }
              }
            }
            puVar1 = (undefined8 *)*local_148;
            puVar20 = local_140;
            puVar3 = local_148;
          }
        }
      }
    }
    else {
      puVar3 = local_148;
      if (local_108 == uVar37) goto LAB_14006ce20;
    }
    local_148 = puVar3;
    local_108 = local_108 + 1;
  } while ((longlong)local_108 < (longlong)(int)local_b0[5]);
LAB_14006e219:
  pbVar26 = FUN_140011b90((longlong)plVar23,7,0x140106650);
  if (pbVar26 != (byte *)0x0) {
    *(uint *)(pbVar26 + 8) = 1 - (uint)local_c8;
    pbVar26[0x31] = 0xff;
    *(undefined **)(pbVar26 + 0x40) = &DAT_14010666c;
    pbVar26[0x79] = 0xff;
    *(char **)(pbVar26 + 0x88) = "database disk image is malformed";
  }
  iVar42 = (int)plVar23[0x13] + -2;
  if (*(char *)(*plVar23 + 99) == '\0') {
    *(int *)(plVar23[0x12] + 0xc) = iVar42;
  }
  else {
    DAT_14011eb74 = iVar42;
  }
  goto LAB_14006c6c2;
joined_r0x00014006c890:
  if (lVar57 != 0) {
    if ((*(uint *)(lVar57 + 100) & 3) != 2) goto code_r0x00014006c8a5;
    plVar25 = local_b0;
LAB_14006a3ed:
    if (*(longlong *)(lVar57 + 0x30) == 0) {
      uVar37 = 0xffff8000;
    }
    else {
      plVar44 = (longlong *)(plVar25[4] + 0x18);
      uVar37 = 0xffffffff;
      do {
        uVar37 = uVar37 + 1;
        lVar35 = *plVar44;
        plVar44 = plVar44 + 4;
      } while (lVar35 != *(longlong *)(lVar57 + 0x30));
    }
    lVar14 = *(longlong *)(&UNK_1401007f0 + lVar14);
    uVar12 = (ulonglong)*(ushort *)(lVar57 + 0x5e + (ulonglong)(lVar14 != 0) * 2);
    *(uint *)(local_b8 + 7) = (uint)(lVar14 != 0) * 3 + 3;
    FUN_14007ec30((longlong *)local_b8,uVar37);
    plVar44 = local_c0;
    if (uVar12 != 0) {
      uVar39 = 0;
      do {
        FUN_1400c0030(plVar44,1,0x140106555,uVar39 & 0xffffffff);
        if (lVar14 != 0) {
          FUN_1400c0030(plVar44,4,0x14010655a,
                        (ulonglong)*(byte *)(*(longlong *)(lVar57 + 0x38) + uVar39));
        }
        FUN_1400534d0((longlong)plVar44,0x52,1,(int)local_b8[7]);
        uVar39 = uVar39 + 1;
      } while (uVar12 != uVar39);
    }
  }
  goto LAB_14006c6c2;
code_r0x00014006c8a5:
  lVar57 = *(longlong *)(lVar57 + 0x28);
  goto joined_r0x00014006c890;
LAB_14006a5c5:
  do {
    if (local_d0 == (byte *)0x0) {
      ppuVar17 = (undefined **)puVar20[2];
      puVar20 = (undefined8 *)*puVar20;
    }
    else {
      ppuVar17 = (undefined **)FUN_140011020((longlong *)local_b8,0,local_d0,(longlong)local_f0);
      puVar20 = (undefined8 *)0x0;
    }
    puVar53 = local_b8;
    if (((ppuVar17 != (undefined **)0x0) && (*(char *)((longlong)ppuVar17 + 0x3f) == '\0')) &&
       (ppuVar17[9] != (undefined *)0x0)) {
      if (ppuVar17[0xc] == (undefined *)0x0) {
        uVar37 = 0xffff8000;
      }
      else {
        puVar33 = (ulonglong *)(plVar44[4] + 0x18);
        uVar37 = 0xffffffff;
        do {
          uVar37 = uVar37 + 1;
          puVar40 = (undefined *)*puVar33;
          puVar33 = puVar33 + 4;
        } while (puVar40 != ppuVar17[0xc]);
      }
      local_f0 = *(undefined **)(plVar44[4] + (longlong)(int)uVar37 * 0x20);
      local_138 = puVar20;
      local_110 = uVar12;
      local_d8 = ppuVar17;
      FUN_14007ec30((longlong *)local_b8,uVar37);
      ppuVar17 = local_d8;
      FUN_140074560((longlong *)puVar53,uVar37,*(int *)(local_d8 + 5),'\0',*local_d8);
      iVar42 = *(short *)((longlong)ppuVar17 + 0x36) + (int)local_e0;
      if ((int)puVar53[7] < iVar42) {
        *(int *)(puVar53 + 7) = iVar42;
      }
      ppuVar50 = ppuVar17;
      FUN_1400741f0(puVar53,0,uVar37,ppuVar17,100);
      plVar23 = local_c0;
      FUN_1400744a0(local_c0,local_f4,(longlong *)*ppuVar17);
      plVar25 = local_b0;
      iVar42 = 1;
      plVar44 = local_c0;
      for (puVar40 = ppuVar17[9]; local_c0 = plVar44, puVar40 != (undefined *)0x0;
          puVar40 = *(undefined **)(puVar40 + 8)) {
        ppuVar17 = (undefined **)
                   FUN_14001a970((longlong)plVar25,*(byte **)(puVar40 + 0x10),(longlong)local_f0);
        puVar53 = local_b8;
        if (ppuVar17 != (undefined **)0x0) {
          local_c8 = (byte *)0x0;
          FUN_140074560((longlong *)local_b8,uVar37,*(int *)(ppuVar17 + 5),'\0',*ppuVar17);
          uVar13 = FUN_1400b4340((longlong *)puVar53,(longlong)ppuVar17,(longlong)puVar40,&local_c8,
                                 (undefined8 *)0x0);
          pbVar26 = local_c8;
          if ((int)uVar13 != 0) goto LAB_14006c6c2;
          if (local_c8 == (byte *)0x0) {
            FUN_1400741f0(puVar53,iVar42,uVar37,ppuVar17,100);
            ppuVar50 = ppuVar17;
          }
          else {
            ppuVar50 = (undefined **)(ulonglong)*(uint *)(local_c8 + 0x58);
            FUN_140053550((longlong)plVar23,100,iVar42,*(uint *)(local_c8 + 0x58),uVar37);
            FUN_140074590(puVar53,(longlong)pbVar26);
          }
        }
        iVar42 = iVar42 + 1;
        plVar44 = local_c0;
      }
      if (*(int *)((longlong)local_b8 + 0x34) < iVar42) {
        *(int *)((longlong)local_b8 + 0x34) = iVar42;
      }
      local_108 = FUN_140073be0((longlong)plVar44,0x26,0);
      puVar40 = local_d8[9];
      if (puVar40 != (undefined *)0x0) {
        uVar12 = 1;
        puVar38 = local_f0;
        uVar39 = local_110;
        plVar23 = local_b0;
        do {
          uVar15 = FUN_14001a970((longlong)plVar23,*(byte **)(puVar40 + 0x10),(longlong)puVar38);
          puVar53 = local_b8;
          local_c8 = (byte *)0x0;
          local_120 = (uint *)0x0;
          puVar45 = puVar38;
          if (uVar15 != 0) {
            ppuVar50 = (undefined **)&local_c8;
            puVar45 = puVar40;
            FUN_1400b4340((longlong *)local_b8,uVar15,(longlong)puVar40,(longlong *)ppuVar50,
                          &local_120);
          }
          puVar21 = local_120;
          local_130 = (ulonglong)*(uint *)((longlong)puVar53 + 0x44);
          iVar42 = *(uint *)((longlong)puVar53 + 0x44) - 1;
          local_e8 = (undefined **)CONCAT44(local_e8._4_4_,iVar42);
          *(int *)((longlong)puVar53 + 0x44) = iVar42;
          iVar42 = *(int *)(puVar40 + 0x28);
          iVar9 = (int)local_e0 + iVar42;
          if ((int)puVar53[7] < iVar9) {
            *(int *)(puVar53 + 7) = iVar9;
          }
          local_150 = uVar15;
          if (0 < iVar42) {
            puVar51 = (uint *)(puVar40 + 0x40);
            lVar57 = 0;
            puVar55 = local_120;
            local_118 = uVar12;
            do {
              plVar44 = local_c0;
              puVar16 = puVar55;
              if (puVar21 == (uint *)0x0) {
                puVar16 = puVar51;
              }
              ppuVar50 = (undefined **)(ulonglong)*puVar16;
              uVar12 = (longlong)local_e0 + lVar57;
              iVar9 = (int)uVar12;
              puVar45 = (undefined *)0x0;
              FUN_14007ac70(local_c0,(longlong)local_d8,0,*puVar16,iVar9);
              iVar42 = (int)plVar44[0x13];
              lVar14 = (longlong)iVar42;
              if (iVar42 < *(int *)((longlong)plVar44 + 0x9c)) {
                *(int *)(plVar44 + 0x13) = iVar42 + 1;
                lVar35 = plVar44[0x12];
                *(undefined4 *)(lVar35 + lVar14 * 0x18) = 0x32;
                *(int *)(lVar35 + 4 + lVar14 * 0x18) = iVar9;
                *(undefined4 *)(lVar35 + 8 + lVar14 * 0x18) = local_e8._0_4_;
                *(undefined4 *)(lVar35 + 0xc + lVar14 * 0x18) = 0;
                *(undefined8 *)(lVar35 + 0x10 + lVar14 * 0x18) = 0;
              }
              else {
                puVar45 = (undefined *)(uVar12 & 0xffffffff);
                ppuVar50 = (undefined **)((ulonglong)local_e8 & 0xffffffff);
                FUN_1400535b0((longlong)plVar44,0x32,iVar9,local_e8._0_4_,0);
              }
              lVar57 = lVar57 + 1;
              iVar42 = *(int *)(puVar40 + 0x28);
              puVar55 = puVar55 + 1;
              puVar51 = puVar51 + 4;
            } while (lVar57 < iVar42);
            uVar12 = local_118;
            uVar39 = local_110;
            plVar23 = local_b0;
            plVar44 = local_c0;
          }
          puVar38 = local_f0;
          iVar9 = (int)uVar12;
          if (local_c8 == (byte *)0x0) {
            iVar42 = (int)local_130;
            if (local_150 != 0) {
              FUN_140053550((longlong)plVar44,0x20,iVar9,(int)plVar44[0x13] + 2,(int)local_e0);
              FUN_140074180((longlong)plVar44,local_e8._0_4_);
            }
          }
          else {
            plVar25 = (longlong *)
                      FUN_1400aaca0((longlong)plVar23,(longlong)local_c8,puVar45,ppuVar50);
            uVar10 = local_140._0_4_;
            FUN_140073cc0(plVar44,0x5f,(int)local_e0,iVar42,local_140._0_4_,plVar25,
                          *(uint *)(puVar40 + 0x28));
            FUN_140011af0(plVar44,0x1f,iVar9,local_e8._0_4_,uVar10,0);
            iVar42 = (int)local_130;
            puVar38 = local_f0;
          }
          uVar5 = 0x49;
          if (-1 < *(char *)(local_d8 + 6)) {
            uVar5 = 0x85;
          }
          FUN_1400534d0((longlong)plVar44,uVar5,0,local_148._0_4_);
          ppuVar50 = *(undefined ***)(puVar40 + 0x10);
          FUN_1400c0030(plVar44,(int)uVar39,0x14010658b,ppuVar50);
          iVar49 = (int)plVar44[0x13];
          lVar57 = (longlong)iVar49;
          if (iVar49 < *(int *)((longlong)plVar44 + 0x9c)) {
            *(int *)(plVar44 + 0x13) = iVar49 + 1;
            lVar14 = plVar44[0x12];
            *(undefined4 *)(lVar14 + lVar57 * 0x18) = 0x52;
            *(int *)(lVar14 + 4 + lVar57 * 0x18) = local_f4;
            *(undefined8 *)(lVar14 + 8 + lVar57 * 0x18) = 4;
            *(undefined8 *)(lVar14 + 0x10 + lVar57 * 0x18) = 0;
          }
          else {
            ppuVar50 = (undefined **)0x4;
            FUN_1400535b0((longlong)plVar44,0x52,local_f4,4,0);
          }
          plVar25 = (longlong *)plVar44[3];
          if (*(int *)((longlong)plVar25 + 0x44) + (int)plVar25[9] < 0) {
            FUN_14007fcb0(plVar25,(longlong)plVar44,-iVar42);
          }
          else {
            *(int *)(plVar25[10] + (longlong)-iVar42 * 4) = (int)plVar44[0x13];
          }
          puVar21 = local_120;
          if (local_120 != (uint *)0x0) {
            if (plVar23[0x60] == 0) {
              if (local_120 < (uint *)plVar23[0x3e]) {
                if (local_120 < (uint *)plVar23[0x3c]) {
                  if (local_120 < (uint *)plVar23[0x3d]) goto LAB_14006ab24;
                  *(longlong *)local_120 = plVar23[0x39];
                  plVar23[0x39] = (longlong)local_120;
                }
                else {
                  *(longlong *)local_120 = plVar23[0x3b];
                  plVar23[0x3b] = (longlong)local_120;
                }
              }
              else {
LAB_14006ab24:
                if (DAT_14011ca28 != 0) {
                  iVar42 = (*DAT_14011ca60)(local_120);
                  DAT_14011e7a0 = DAT_14011e7a0 - iVar42;
                  DAT_14011e7e8 = DAT_14011e7e8 + -1;
                }
                (*DAT_14011ca50)(puVar21);
              }
            }
            else {
              FUN_14001cf80((longlong)plVar23,(ulonglong)local_120);
            }
          }
          uVar12 = (ulonglong)(iVar9 + 1);
          puVar40 = *(undefined **)(puVar40 + 8);
        } while (puVar40 != (undefined *)0x0);
      }
      FUN_1400534d0((longlong)plVar44,5,0,(int)local_108 + 1);
      puVar30 = &DAT_14011eb68;
      if (*(char *)(*plVar44 + 99) == '\0') {
        iVar42 = (int)plVar44[0x13] + -1;
        if (-1 < (int)local_108) {
          iVar42 = (int)local_108;
        }
        puVar30 = (undefined1 *)((longlong)iVar42 * 0x18 + plVar44[0x12]);
      }
      *(int *)(puVar30 + 8) = (int)plVar44[0x13];
      puVar20 = local_138;
      uVar12 = local_110;
      plVar44 = local_b0;
    }
  } while (puVar20 != (undefined8 *)0x0);
  goto LAB_14006c6c2;
LAB_14006b13d:
  bVar27 = local_d0[lVar57];
  if (bVar27 == (&DAT_140106700)[lVar57]) {
    if ((ulonglong)bVar27 == 0) goto LAB_14006e45e;
  }
  else if ((&DAT_1400fd2b0)[bVar27] != (&DAT_1400fd2b0)[(byte)(&DAT_140106700)[lVar57]])
  goto code_r0x00014006b157;
  lVar57 = lVar57 + 1;
  goto LAB_14006b13d;
code_r0x00014006b157:
  lVar57 = 0;
  ppuVar17 = &PTR_DAT_140106680;
  do {
    bVar27 = local_d0[lVar57];
    if (bVar27 == (&DAT_140106705)[lVar57]) {
      if ((ulonglong)bVar27 == 0) goto LAB_14006e45e;
    }
    else if ((&DAT_1400fd2b0)[bVar27] != (&DAT_1400fd2b0)[(byte)(&DAT_140106705)[lVar57]]) break;
    lVar57 = lVar57 + 1;
  } while( true );
  lVar57 = 0;
  ppuVar17 = &PTR_s_UTF_16le_140106690;
  do {
    bVar27 = local_d0[lVar57];
    if (bVar27 == "UTF-16le"[lVar57]) {
      if ((ulonglong)bVar27 == 0) goto LAB_14006e45e;
    }
    else if ((&DAT_1400fd2b0)[bVar27] != (&DAT_1400fd2b0)[(byte)"UTF-16le"[lVar57]]) break;
    lVar57 = lVar57 + 1;
  } while( true );
  lVar57 = 0;
  ppuVar17 = &PTR_s_UTF_16be_1401066a0;
  do {
    bVar27 = local_d0[lVar57];
    if (bVar27 == "UTF-16be"[lVar57]) {
      if ((ulonglong)bVar27 == 0) goto LAB_14006e45e;
    }
    else if ((&DAT_1400fd2b0)[bVar27] != (&DAT_1400fd2b0)[(byte)"UTF-16be"[lVar57]]) break;
    lVar57 = lVar57 + 1;
  } while( true );
  lVar57 = 0;
  ppuVar17 = &PTR_DAT_1401066b0;
  do {
    bVar27 = local_d0[lVar57];
    if (bVar27 == (&DAT_14010671d)[lVar57]) {
      if ((ulonglong)bVar27 == 0) goto LAB_14006e45e;
    }
    else if ((&DAT_1400fd2b0)[bVar27] != (&DAT_1400fd2b0)[(byte)(&DAT_14010671d)[lVar57]]) break;
    lVar57 = lVar57 + 1;
  } while( true );
  lVar57 = 0;
  ppuVar17 = &PTR_DAT_1401066c0;
  do {
    bVar27 = local_d0[lVar57];
    if (bVar27 == (&DAT_140106725)[lVar57]) {
      if ((ulonglong)bVar27 == 0) goto LAB_14006e45e;
    }
    else if ((&DAT_1400fd2b0)[bVar27] != (&DAT_1400fd2b0)[(byte)(&DAT_140106725)[lVar57]]) break;
    lVar57 = lVar57 + 1;
  } while( true );
  lVar57 = 0;
  ppuVar17 = &PTR_DAT_1401066d0;
  do {
    bVar27 = local_d0[lVar57];
    if (bVar27 == (&DAT_14010672d)[lVar57]) {
      if ((ulonglong)bVar27 == 0) goto LAB_14006e45e;
    }
    else if ((&DAT_1400fd2b0)[bVar27] != (&DAT_1400fd2b0)[(byte)(&DAT_14010672d)[lVar57]]) break;
    lVar57 = lVar57 + 1;
  } while( true );
  lVar57 = 0;
  ppuVar17 = &PTR_DAT_1401066e0;
  do {
    bVar27 = local_d0[lVar57];
    if (bVar27 == (&DAT_140106734)[lVar57]) {
      if ((ulonglong)bVar27 == 0) break;
    }
    else if ((&DAT_1400fd2b0)[bVar27] != (&DAT_1400fd2b0)[(byte)(&DAT_140106734)[lVar57]]) {
      FUN_1400117e0((longlong *)local_b8);
      goto LAB_14006c6c2;
    }
    lVar57 = lVar57 + 1;
  } while( true );
LAB_14006e45e:
  bVar27 = 2;
  if ((byte)*(undefined4 *)(ppuVar17 + 1) != 0) {
    bVar27 = (byte)*(undefined4 *)(ppuVar17 + 1);
  }
  *(byte *)(*(longlong *)(local_b0[4] + 0x18) + 0x71) = bVar27;
  FUN_14004dee0((longlong)local_b0,bVar27);
  goto LAB_14006c6cc;
LAB_14006cca9:
  bVar27 = local_d0[lVar57];
  if (bVar27 == "reset"[lVar57]) {
    if ((ulonglong)bVar27 == 0) goto code_r0x00014006ccc3;
  }
  else if ((&DAT_1400fd2b0)[bVar27] != (&DAT_1400fd2b0)[(byte)"reset"[lVar57]]) goto LAB_14006cccb;
  lVar57 = lVar57 + 1;
  goto LAB_14006cca9;
LAB_140069faf:
  plVar44 = (longlong *)((longlong)plVar44 + 1);
  goto LAB_140069fb3;
code_r0x00014006ccc3:
  FUN_14000b960((longlong)plVar25);
LAB_14006cccb:
  FUN_140073c50((longlong)plVar44,0xa4);
  FUN_1400bfbf0((longlong)plVar25);
LAB_14006c6c2:
  if (local_b0 != (longlong *)0x0) {
LAB_14006c6cc:
    plVar44 = local_b0;
    if (local_b0[0x60] != 0) {
      FUN_14001cf80((longlong)local_b0,(ulonglong)local_100);
      goto LAB_14006c780;
    }
    if (local_100 < (byte *)local_b0[0x3e]) {
      if ((byte *)local_b0[0x3c] <= local_100) {
        *(longlong *)local_100 = local_b0[0x3b];
        local_b0[0x3b] = (longlong)local_100;
        goto LAB_14006c780;
      }
      if ((byte *)local_b0[0x3d] <= local_100) {
        *(longlong *)local_100 = local_b0[0x39];
        local_b0[0x39] = (longlong)local_100;
        goto LAB_14006c780;
      }
    }
  }
  pbVar26 = local_100;
  if (DAT_14011ca28 != 0) {
    iVar42 = (*DAT_14011ca60)(local_100);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar42;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pbVar26);
  plVar44 = local_b0;
LAB_14006c780:
  pbVar26 = local_d0;
  if (local_d0 == (byte *)0x0) {
    return;
  }
  if (plVar44 != (longlong *)0x0) {
    if (plVar44[0x60] != 0) {
      FUN_14001cf80((longlong)plVar44,(ulonglong)local_d0);
      return;
    }
    if (local_d0 < (byte *)plVar44[0x3e]) {
      if ((byte *)plVar44[0x3c] <= local_d0) {
        *(longlong *)local_d0 = plVar44[0x3b];
        plVar44[0x3b] = (longlong)local_d0;
        return;
      }
      if ((byte *)plVar44[0x3d] <= local_d0) {
        *(longlong *)local_d0 = plVar44[0x39];
        plVar44[0x39] = (longlong)local_d0;
        return;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar42 = (*DAT_14011ca60)(local_d0);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar42;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pbVar26);
  return;
}

