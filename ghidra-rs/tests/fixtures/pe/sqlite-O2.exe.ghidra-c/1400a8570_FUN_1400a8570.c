
ulonglong FUN_1400a8570(undefined8 *param_1,ushort *param_2,longlong param_3,ushort param_4,
                       ushort param_5,longlong param_6,ulonglong *param_7)

{
  byte bVar1;
  ushort uVar2;
  ulonglong *puVar3;
  bool bVar4;
  char cVar5;
  ushort uVar6;
  uint uVar7;
  longlong *plVar8;
  undefined7 extraout_var;
  longlong *plVar9;
  undefined4 extraout_var_00;
  ulonglong uVar10;
  byte bVar11;
  byte *pbVar12;
  longlong lVar13;
  char *pcVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  short sVar17;
  byte *pbVar18;
  bool bVar19;
  ushort *puVar20;
  ushort *puVar21;
  ulonglong uVar22;
  undefined8 *puVar23;
  byte bVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  bool bVar27;
  code *local_180;
  code *local_178;
  code *local_170;
  undefined8 uStack_168;
  undefined1 local_160;
  undefined2 local_15f;
  uint local_15c;
  undefined4 local_158;
  uint local_154;
  short local_128;
  ulonglong local_110;
  code *local_108;
  longlong local_100;
  ulonglong local_f8;
  byte *local_f0;
  ulonglong local_e8;
  ulonglong local_e0;
  ulonglong local_d8;
  ulonglong local_d0;
  ulonglong local_c8;
  undefined8 *local_c0;
  byte *local_b8;
  ushort *local_b0;
  byte *local_a8;
  undefined8 *local_a0;
  ulonglong local_98;
  uint local_8c;
  uint local_88;
  uint local_84;
  ulonglong local_80;
  ushort *local_78;
  uint local_70;
  uint local_6c;
  ulonglong local_68;
  ulonglong local_60;
  
  uVar16 = (ulonglong)param_5;
  if ((param_5 == 0) || ((*(byte *)(*(longlong *)*param_1 + 0x5c) & 0x40) == 0)) {
    uVar6 = *param_2;
    uVar10 = (ulonglong)uVar6;
    if (uVar6 < 0x40) {
      local_98 = ~(-1L << ((byte)uVar6 & 0x3f));
      pbVar18 = (byte *)(ulonglong)param_4;
      local_70 = (uint)param_4;
      local_8c = 0x183 - ((param_4 & 0x803) == 0);
      if (uVar6 == 0) {
        uVar26 = 0;
LAB_1400a8fa8:
        if (uVar26 != local_98) {
          return CONCAT71((int7)(uVar16 >> 8),0xff);
        }
LAB_1400a8fb7:
        return uVar10 & 0xffffffff;
      }
      puVar20 = param_2 + 4;
      local_108 = (code *)(param_1 + 0xe);
      local_a0 = param_1 + 0x4b;
      uVar22 = (ulonglong)param_5;
      local_e8 = 0;
      local_110 = 0;
      local_e0 = 0;
      uVar26 = 0;
      local_60 = 0;
      local_100 = param_3;
      local_f8 = uVar22;
      local_c0 = param_1;
      local_b0 = param_2;
      local_78 = puVar20;
      local_68 = uVar10;
LAB_1400a8670:
      if (local_e8 != 0) {
        local_110 = local_110 | *(ulonglong *)(local_60 + 8);
      }
      uVar25 = param_6;
      if (local_e8 < uVar22) {
        uVar16 = *(ulonglong *)(local_100 + 0x18);
        local_60 = *(ulonglong *)(uVar16 + local_e8 * 8);
        uVar25 = local_60;
        if (((ulonglong)pbVar18 & 0x800) == 0) goto LAB_1400a869e;
        goto LAB_1400a8f65;
      }
LAB_1400a869e:
      if ((*(byte *)(uVar25 + 0x29) & 4) == 0) {
        if ((char)pbVar18 < '\0') {
          *(undefined2 *)(uVar25 + 0x1e) = 0;
        }
        local_88 = *(uint *)(param_1[1] + 0x4c + (ulonglong)*(byte *)(uVar25 + 0x10) * 0x70);
        local_80 = ~local_110;
        uVar16 = 0;
        local_60 = uVar25;
LAB_1400a870d:
        if ((uVar26 >> (uVar16 & 0x3f) & 1) == 0) {
          pcVar14 = *(char **)(puVar20 + uVar16 * 0x10);
          if (pcVar14 != (char *)0x0) {
            puVar21 = puVar20 + uVar16 * 0x10;
            do {
              if ((*(uint *)(pcVar14 + 4) & 0x41000) == 0) {
                if (*pcVar14 != -0x58) {
                  if (*pcVar14 != -0x5a) break;
                }
                uVar22 = (ulonglong)local_88;
                if (*(uint *)(pcVar14 + 0x2c) == local_88) {
                  local_180 = local_108;
                  local_178 = local_108;
                  local_170 = (code *)0x0;
                  uStack_168 = 0;
                  local_160 = 0;
                  local_15c = local_8c;
                  local_158 = 0;
                  local_154 = local_88;
                  local_15f = 0x101;
                  if (*(short *)(pcVar14 + 0x30) == -2) goto LAB_1400a86f3;
                  local_128 = *(short *)(pcVar14 + 0x30);
                  plVar9 = FUN_1400a44d0(&local_180,uVar22,pbVar18,(ulonglong)puVar20);
                  uVar10 = local_68;
                  if (plVar9 == (longlong *)0x0) goto LAB_1400a86f3;
                  plVar8 = (longlong *)0x0;
                  goto LAB_1400a880f;
                }
                break;
              }
              if ((*(uint *)(pcVar14 + 4) & 0x40000) == 0) {
                pcVar14 = pcVar14 + 0x10;
              }
              else {
                pcVar14 = (char *)(*(longlong *)(pcVar14 + 0x20) + 8);
              }
              pcVar14 = *(char **)pcVar14;
            } while (pcVar14 != (char *)0x0);
          }
        }
        goto LAB_1400a8700;
      }
      uVar16 = uVar26;
      if (*(char *)(uVar25 + 0x1d) != '\0') {
        uVar16 = local_98;
      }
      if (-1 < (char)pbVar18) {
        uVar26 = uVar16;
      }
      goto LAB_1400a8fa8;
    }
  }
  return 0;
LAB_1400a880f:
  do {
    if ((local_80 & plVar9[5]) == 0) {
      if ((plVar9[5] == 0) && (uVar6 = *(ushort *)((longlong)plVar9 + 0x14), (uVar6 & 0x82) != 0))
      goto LAB_1400a8887;
      if (plVar8 == (longlong *)0x0) {
        plVar8 = plVar9;
      }
    }
    plVar9 = FUN_1400a44d0(&local_180,uVar22,pbVar18,(ulonglong)puVar20);
  } while (plVar9 != (longlong *)0x0);
  uVar10 = local_68;
  if (plVar8 != (longlong *)0x0) {
    uVar6 = *(ushort *)((longlong)plVar8 + 0x14);
    if (uVar6 == 1) {
      puVar20 = local_78;
      uVar25 = local_60;
      if ((byte *)(ulonglong)*(ushort *)(local_60 + 0x2c) != (byte *)0x0) {
        pbVar18 = (byte *)0x0;
        do {
          if (plVar8 == *(longlong **)(*(longlong *)(local_60 + 0x38) + (longlong)pbVar18 * 8))
          goto LAB_1400a8884;
          pbVar18 = pbVar18 + 1;
        } while ((byte *)(ulonglong)*(ushort *)(local_60 + 0x2c) != pbVar18);
      }
      goto LAB_1400a8700;
    }
LAB_1400a8884:
    plVar9 = plVar8;
LAB_1400a8887:
    if (((uVar6 & 0x82) == 0) || (*(short *)(pcVar14 + 0x30) < 0)) goto LAB_1400a86e9;
    puVar3 = (ulonglong *)*local_c0;
    plVar8 = FUN_140055ee0(puVar3,*(byte **)puVar21);
    if (plVar8 == (longlong *)0x0) {
      plVar8 = *(longlong **)(*puVar3 + 0x10);
    }
    plVar9 = (longlong *)FUN_140015cd0(puVar3,*plVar9);
    uVar10 = local_68;
    if (plVar9 != (longlong *)0x0) {
      lVar13 = 0;
      do {
        bVar24 = *(byte *)(*plVar8 + lVar13);
        if (bVar24 == *(byte *)(*plVar9 + lVar13)) {
          if ((ulonglong)bVar24 == 0) goto code_r0x0001400a890e;
        }
        else {
          pbVar18 = (byte *)(ulonglong)(byte)(&DAT_1400fd2b0)[bVar24];
          if ((&DAT_1400fd2b0)[bVar24] != (&DAT_1400fd2b0)[*(byte *)(*plVar9 + lVar13)]) break;
        }
        lVar13 = lVar13 + 1;
      } while( true );
    }
  }
LAB_1400a86f3:
  puVar20 = local_78;
  uVar25 = local_60;
LAB_1400a8700:
  uVar16 = uVar16 + 1;
  if (uVar16 == uVar10) goto LAB_1400a8920;
  goto LAB_1400a870d;
code_r0x0001400a890e:
  pbVar18 = (byte *)0x0;
LAB_1400a86e9:
  uVar26 = uVar26 | 1L << ((byte)uVar16 & 0x3f);
  uVar10 = local_68;
  goto LAB_1400a86f3;
LAB_1400a8920:
  uVar7 = *(uint *)(uVar25 + 0x28);
  puVar23 = local_a0;
  if ((uVar7 & 0x1000) != 0) {
LAB_1400a8e6d:
    local_e0 = local_e0 | *(ulonglong *)(local_60 + 8);
    uVar25 = ~local_e0;
    uVar22 = 0;
    uVar16 = local_60;
    puVar20 = local_78;
    do {
      uVar15 = 1L << ((byte)uVar22 & 0x3f);
      if ((uVar26 >> (uVar22 & 0x3f) & 1) == 0) {
        pcVar14 = *(char **)puVar20;
        if (pcVar14 == (char *)0x0) {
          uVar16 = 0;
        }
        else {
          uVar16 = FUN_1400a2d90((undefined4 *)puVar23,pcVar14);
          uVar10 = local_68;
          if (uVar16 == 0) {
            local_15c = CONCAT22(local_15c._2_2_,1);
            local_178 = FUN_14007bef0;
            local_170 = FUN_14007c060;
            local_158 = 0;
            uVar7 = FUN_14007c080((longlong)&local_180,(longlong)pcVar14);
            uVar16 = CONCAT44(extraout_var_00,uVar7);
            uVar10 = local_68;
            if ((short)local_15c == 0) goto LAB_1400a8e93;
            uVar16 = 0;
          }
        }
        if ((uVar16 & uVar25) != 0) {
          uVar15 = 0;
        }
        uVar26 = uVar26 | uVar15;
      }
LAB_1400a8e93:
      uVar22 = uVar22 + 1;
      puVar20 = puVar20 + 0x10;
    } while (uVar10 != uVar22);
    pbVar18 = (byte *)(ulonglong)local_70;
    uVar22 = local_f8;
    param_1 = local_c0;
    puVar20 = local_78;
LAB_1400a8f65:
    if ((local_98 <= uVar26) || (bVar19 = uVar22 <= local_e8, local_e8 = local_e8 + 1, bVar19))
    goto LAB_1400a8fa8;
    goto LAB_1400a8670;
  }
  if ((uVar7 & 0x100) == 0) {
    pbVar18 = *(byte **)(uVar25 + 0x20);
    if (pbVar18 == (byte *)0x0) {
      return 0;
    }
    if ((pbVar18[100] & 4) != 0) {
      return 0;
    }
    local_d0 = (ulonglong)*(ushort *)(pbVar18 + 0x60);
    bVar19 = -1 < (short)uVar7 && pbVar18[0x62] != 0;
    if (local_d0 == 0) {
      local_6c = 0;
LAB_1400a8e5e:
      if ((char)local_6c == '\0' && !bVar19) {
        if (uVar26 != local_98) {
          do {
            if ((longlong)uVar10 < 2) {
              return 0;
            }
            uVar10 = uVar10 - 1;
          } while ((-1L << ((byte)uVar10 & 0x3f) | uVar26) != 0xffffffffffffffff);
          return uVar10;
        }
        goto LAB_1400a8fb7;
      }
      goto LAB_1400a8e6d;
    }
    local_d8 = (ulonglong)*(ushort *)(pbVar18 + 0x5e);
    local_a8 = pbVar18;
  }
  else {
    local_d0 = 1;
    local_d8 = 0;
    bVar19 = true;
    local_a8 = (byte *)0x0;
  }
  local_f0 = (byte *)(1L << ((byte)local_e8 & 0x3f));
  uVar16 = 0;
  local_b8 = (byte *)0x0;
  local_c8 = 0;
  local_6c = 0;
  uVar7 = local_70;
LAB_1400a89ed:
  uVar6 = *(ushort *)(uVar25 + 0x18);
  if ((uVar6 <= uVar16) || (uVar16 < *(ushort *)(uVar25 + 0x2e))) {
LAB_1400a8a08:
    bVar4 = false;
LAB_1400a8a0a:
    bVar24 = 1;
LAB_1400a8a0d:
    if (local_a8 == (byte *)0x0) {
      local_80 = CONCAT44(local_80._4_4_,0xffffffff);
      local_84 = 0;
    }
    else {
      uVar2 = *(ushort *)(*(longlong *)(local_a8 + 8) + uVar16 * 2);
      pbVar18 = (byte *)(ulonglong)uVar2;
      if (uVar2 == *(ushort *)(*(longlong *)(local_a8 + 0x18) + 0x34)) {
        pbVar18 = (byte *)0xffff;
      }
      sVar17 = (short)pbVar18;
      local_80 = CONCAT44(local_80._4_4_,(int)sVar17);
      local_84 = (uint)(*(byte *)(*(longlong *)(local_a8 + 0x38) + uVar16) & 1);
      if (bVar19) {
        if (sVar17 < 0) {
          bVar19 = sVar17 == -2;
        }
        else {
          bVar19 = true;
          if (uVar16 < uVar6) goto LAB_1400a8ae1;
          bVar19 = (*(byte *)(*(longlong *)(*(longlong *)(local_a8 + 0x18) + 8) + 8 +
                             (ulonglong)(uint)(int)sVar17 * 0x18) & 0xf) == 0;
        }
        bVar19 = !bVar19;
      }
      else {
        bVar19 = false;
      }
    }
LAB_1400a8ae1:
    if (!bVar4) {
      uVar22 = 0;
LAB_1400a8af0:
      if (((uVar26 >> (uVar22 & 0x3f) & 1) == 0) &&
         (pbVar12 = *(byte **)(local_78 + uVar22 * 0x10), pbVar12 != (byte *)0x0)) {
        puVar20 = local_78 + uVar22 * 0x10;
        do {
          if ((*(uint *)(pbVar12 + 4) & 0x41000) == 0) {
            if ((uVar7 & 0xc0) == 0) {
              bVar24 = (byte)uVar7 & 0xc0;
            }
            if ((int)local_80 < -1) {
              pbVar18 = *(byte **)(*(longlong *)(local_a8 + 0x50) + 8 + uVar16 * 0x20);
              goto LAB_1400a8bdc;
            }
            if ((((*pbVar12 == 0xa8) || (*pbVar12 == 0xa6)) &&
                (*(uint *)(pbVar12 + 0x2c) == local_88)) &&
               ((int)local_80 == *(short *)(pbVar12 + 0x30))) goto LAB_1400a8c47;
            break;
          }
          if ((*(uint *)(pbVar12 + 4) & 0x40000) == 0) {
            pbVar12 = pbVar12 + 0x10;
          }
          else {
            pbVar12 = (byte *)(*(longlong *)(pbVar12 + 0x20) + 8);
          }
          pbVar12 = *(byte **)pbVar12;
        } while (pbVar12 != (byte *)0x0);
      }
      goto LAB_1400a8af6;
    }
    goto LAB_1400a8e40;
  }
  puVar3 = *(ulonglong **)(*(longlong *)(uVar25 + 0x38) + uVar16 * 8);
  uVar2 = *(ushort *)((longlong)puVar3 + 0x14);
  pbVar18 = (byte *)(ulonglong)uVar2;
  if ((local_8c & uVar2) == 0) {
    if ((uVar2 & 1) == 0) goto LAB_1400a8a08;
    pbVar18 = (byte *)*puVar3;
    uVar22 = uVar16;
    do {
      bVar27 = uVar6 - 1 == uVar22;
      bVar4 = !bVar27;
      if (bVar27) goto LAB_1400a8a0a;
      lVar13 = uVar22 * 8;
      uVar22 = uVar22 + 1;
      bVar24 = 0;
      uVar10 = local_68;
    } while ((byte *)**(ulonglong **)(*(longlong *)(uVar25 + 0x38) + 8 + lVar13) != pbVar18);
    goto LAB_1400a8a0d;
  }
  if ((uVar2 & 0x180) != 0) {
    bVar19 = false;
  }
  goto LAB_1400a8d9c;
  while( true ) {
    if ((*(uint *)(pbVar12 + 4) & 0x40000) == 0) {
      pbVar12 = pbVar12 + 0x10;
    }
    else {
      pbVar12 = (byte *)(*(longlong *)(pbVar12 + 0x20) + 8);
    }
    pbVar12 = *(byte **)pbVar12;
    if (pbVar12 == (byte *)0x0) break;
LAB_1400a8bdc:
    if ((*(uint *)(pbVar12 + 4) & 0x41000) == 0) goto joined_r0x0001400a8bfc;
  }
  pbVar12 = (byte *)0x0;
joined_r0x0001400a8bfc:
  for (; pbVar18 != (byte *)0x0; pbVar18 = *(byte **)(*(longlong *)(pbVar18 + 0x20) + 8)) {
    while( true ) {
      if ((*(uint *)(pbVar18 + 4) & 0x41000) == 0) goto LAB_1400a8c31;
      if ((*(uint *)(pbVar18 + 4) & 0x40000) != 0) break;
      pbVar18 = *(byte **)(pbVar18 + 0x10);
      if (pbVar18 == (byte *)0x0) goto LAB_1400a8c2e;
    }
  }
LAB_1400a8c2e:
  pbVar18 = (byte *)0x0;
LAB_1400a8c31:
  cVar5 = FUN_14007c680((longlong *)0x0,pbVar12,pbVar18,(ulonglong)local_88);
  uVar10 = local_68;
  if ((int)CONCAT71(extraout_var,cVar5) != 0) {
LAB_1400a8af6:
    if (bVar24 == 0) goto LAB_1400a8e40;
    uVar22 = uVar22 + 1;
    bVar24 = 1;
    if (uVar10 <= uVar22) goto LAB_1400a8e40;
    goto LAB_1400a8af0;
  }
LAB_1400a8c47:
  if ((int)local_80 != -1) {
    puVar3 = (ulonglong *)*local_c0;
    plVar9 = FUN_140055ee0(puVar3,*(byte **)puVar20);
    if (plVar9 == (longlong *)0x0) {
      plVar9 = *(longlong **)(*puVar3 + 0x10);
    }
    lVar13 = 0;
    do {
      bVar11 = *(byte *)(*plVar9 + lVar13);
      bVar1 = *(byte *)(*(longlong *)(*(longlong *)(local_a8 + 0x40) + uVar16 * 8) + lVar13);
      uVar10 = local_68;
      uVar7 = local_70;
      if (bVar11 == bVar1) {
        pbVar18 = (byte *)0x0;
        if ((ulonglong)bVar11 == 0) break;
      }
      else {
        pbVar18 = (byte *)0x0;
        if ((&DAT_1400fd2b0)[bVar11] != (&DAT_1400fd2b0)[bVar1]) goto LAB_1400a8af6;
      }
      lVar13 = lVar13 + 1;
    } while( true );
  }
  if ((char)uVar7 < '\0') {
    *(short *)(local_60 + 0x1e) = (short)uVar16 + 1;
  }
  if ((uVar7 & 0x40) == 0) {
    if ((char)local_b8 == '\0') {
      bVar24 = (byte)local_b0[(uVar22 & 0xffffffff) * 0x10 + 0xc];
      bVar11 = bVar24 & 1 ^ (byte)local_84;
      local_c8 = (ulonglong)bVar11;
      local_b8 = (byte *)0x1;
      if (bVar11 != 0) {
        *param_7 = *param_7 | (ulonglong)local_f0;
        pbVar18 = local_f0;
      }
    }
    else {
      bVar24 = (byte)local_b0[(uVar22 & 0xffffffff) * 0x10 + 0xc];
      local_b8 = (byte *)CONCAT71((int7)((ulonglong)pbVar18 >> 8),1);
      pbVar18 = local_b8;
      if (((byte)local_84 ^ (byte)local_c8) != (bVar24 & 1)) goto LAB_1400a8e40;
    }
  }
  else {
    bVar24 = (byte)local_b0[(uVar22 & 0xffffffff) * 0x10 + 0xc];
  }
  if ((bVar24 & 2) != 0) {
    if (uVar16 != *(ushort *)(local_60 + 0x18)) {
LAB_1400a8e40:
      if ((uint)uVar16 < (uint)local_d8) {
        bVar19 = false;
      }
      if (uVar16 == 0) {
        bVar19 = false;
      }
      puVar23 = local_a0;
      goto LAB_1400a8e5e;
    }
    *(byte *)(local_60 + 0x2a) = *(byte *)(local_60 + 0x2a) | 8;
  }
  local_6c = local_6c & 0xff;
  if ((int)local_80 == -1) {
    local_6c = 1;
  }
  uVar26 = uVar26 | 1L << (uVar22 & 0x3f);
  puVar23 = local_a0;
  uVar25 = local_60;
LAB_1400a8d9c:
  uVar16 = uVar16 + 1;
  if (uVar16 == local_d0) goto LAB_1400a8e5e;
  goto LAB_1400a89ed;
}

