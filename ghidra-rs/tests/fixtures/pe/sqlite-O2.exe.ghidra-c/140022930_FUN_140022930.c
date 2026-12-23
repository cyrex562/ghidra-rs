
ulonglong FUN_140022930(longlong param_1,longlong param_2,ulonglong param_3,longlong *param_4)

{
  byte bVar1;
  longlong lVar2;
  bool bVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  undefined4 uVar8;
  undefined4 uVar9;
  longlong lVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  undefined8 uVar15;
  uint *puVar16;
  uint uVar17;
  longlong *plVar18;
  longlong **pplVar19;
  int iVar20;
  int iVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  longlong lVar24;
  longlong *plVar25;
  longlong lVar26;
  uint uVar27;
  longlong lVar28;
  longlong lVar29;
  bool bVar30;
  longlong *local_f8;
  longlong *local_f0;
  longlong local_e8;
  uint local_e0;
  int local_dc;
  longlong local_d8;
  longlong *local_d0;
  ulonglong local_c8;
  ulonglong local_c0;
  uint *local_b8;
  longlong local_b0;
  uint local_a4;
  longlong local_a0;
  uint *local_98;
  longlong local_90;
  ulonglong local_88;
  longlong *local_80;
  undefined8 local_78;
  undefined4 local_70;
  uint local_6c;
  longlong local_68;
  undefined1 local_60;
  undefined1 local_5f;
  undefined1 local_5e;
  undefined1 local_5d;
  undefined1 local_5c;
  undefined1 local_5b;
  undefined1 local_5a;
  undefined1 local_59;
  int local_50;
  uint local_4c;
  longlong *local_48;
  
  local_50 = (int)param_4;
  local_b0 = param_2;
  if (local_50 == 0) {
    iVar11 = 1;
  }
  else {
    iVar11 = 0;
    plVar18 = &local_b0;
    do {
      param_4 = (longlong *)(param_2 + 0x20);
      if (*(uint *)(param_2 + 0x30) <= (uint)param_3) {
        plVar18 = param_4;
      }
      iVar11 = iVar11 + (uint)(*(uint *)(param_2 + 0x30) <= (uint)param_3);
      param_2 = *(longlong *)(param_2 + 0x20);
      *plVar18 = param_2;
    } while (param_2 != 0);
  }
  lVar2 = local_b0;
  *(int *)(param_1 + 0xf8) = *(int *)(param_1 + 0xf8) + iVar11;
  if (*(int *)(local_b0 + 0x30) == 1) {
    uVar17 = *(uint *)(*(longlong *)(local_b0 + 0x28) + 0x88);
    uVar17 = (uVar17 >> 0x18 | (uVar17 & 0xff0000) >> 8 | (uVar17 & 0xff00) << 8 | uVar17 << 0x18) +
             1;
    uVar17 = uVar17 >> 0x18 | (uVar17 & 0xff0000) >> 8 | (uVar17 & 0xff00) << 8 | uVar17 * 0x1000000
    ;
    *(uint *)(*(longlong *)(local_b0 + 8) + 0x18) = uVar17;
    *(uint *)(*(longlong *)(local_b0 + 8) + 0x5c) = uVar17;
    *(undefined4 *)(*(longlong *)(local_b0 + 8) + 0x60) = 0x48572e00;
  }
  local_80 = *(longlong **)(param_1 + 0xc0);
  plVar18 = *(longlong **)(param_1 + 0x120);
  bVar1 = *(byte *)(param_1 + 0xf);
  lVar24 = *(longlong *)plVar18[6];
  plVar25 = (longlong *)0x30;
  local_88 = param_3;
  iVar11 = FUN_1400d1db0((longlong)(plVar18 + 9),lVar24,0x30);
  if (iVar11 == 0) {
    uVar17 = 0;
  }
  else {
    uVar17 = *(int *)(lVar24 + 0x10) + 1;
  }
  local_d8 = param_1;
  local_48 = plVar18;
  if (*(short *)((longlong)plVar18 + 0x3c) == 0) {
    if (*(int *)(lVar24 + 0x60) == 0) {
LAB_140022fb5:
      if (*(char *)((longlong)plVar18 + 0x3f) == '\0') {
        (**(code **)(*(longlong *)plVar18[1] + 0x70))((longlong *)plVar18[1],3,1,5);
      }
      *(undefined2 *)((longlong)plVar18 + 0x3c) = 0xffff;
      uVar12 = 1;
      do {
        plVar25 = (longlong *)0x1;
        param_4 = (longlong *)(ulonglong)uVar12;
        uVar23 = FUN_140024630(plVar18,(undefined4 *)&local_78,1,uVar12);
        uVar12 = uVar12 + 1;
      } while ((int)uVar23 == -1);
      uVar23 = uVar23 & 0xffffffff;
    }
    else {
      FUN_140006080(4,(longlong)&local_78,plVar25,(longlong)param_4);
      if (*(char *)((longlong)plVar18 + 0x3f) != '\0') {
LAB_140022b70:
        FUN_140024520((longlong)plVar18,(uint)local_78);
        if (*(char *)((longlong)plVar18 + 0x3f) == '\0') {
          (**(code **)(*(longlong *)plVar18[1] + 0x70))((longlong *)plVar18[1],4,4,9);
        }
        goto LAB_140022fb5;
      }
      plVar25 = (longlong *)0x4;
      param_4 = (longlong *)0xa;
      uVar12 = (**(code **)(*(longlong *)plVar18[1] + 0x70))((longlong *)plVar18[1],4);
      if (uVar12 == 5) goto LAB_140022fb5;
      uVar23 = (ulonglong)uVar12;
      if (uVar12 == 0) goto LAB_140022b70;
    }
    if ((int)uVar23 != 0) {
      return uVar23;
    }
  }
  plVar18 = local_48;
  iVar11 = (int)local_80;
  uVar23 = (ulonglong)*(uint *)(local_48 + 0xb);
  if (uVar23 == 0) {
    local_78 = 0x18e22d0082067f37;
    local_70 = CONCAT13((char)local_80,
                        CONCAT12((char)((ulonglong)local_80 >> 8),
                                 CONCAT11((char)((ulonglong)local_80 >> 0x10),
                                          (char)((ulonglong)local_80 >> 0x18))));
    uVar12 = *(uint *)(local_48 + 0x11);
    local_6c = uVar12 >> 0x18 | (uVar12 & 0xff0000) >> 8 | (uVar12 & 0xff00) << 8 | uVar12 << 0x18;
    if (uVar12 == 0) {
      FUN_140006080(8,(longlong)(local_48 + 0xd),plVar25,(longlong)param_4);
    }
    local_68 = plVar18[0xd];
    iVar21 = (uint)local_78 + local_78._4_4_ + (uint)local_78 + local_70;
    iVar20 = local_78._4_4_ + (uint)local_78 + local_6c + iVar21;
    iVar14 = iVar21 + (int)local_68 + iVar20;
    iVar21 = (int)((ulonglong)local_68 >> 0x20) + iVar20 + iVar14;
    local_60 = (undefined1)((uint)iVar14 >> 0x18);
    local_5f = (undefined1)((uint)iVar14 >> 0x10);
    local_5e = (undefined1)((uint)iVar14 >> 8);
    local_5d = (undefined1)iVar14;
    local_5c = (undefined1)((uint)iVar21 >> 0x18);
    local_5b = (undefined1)((uint)iVar21 >> 0x10);
    local_5a = (undefined1)((uint)iVar21 >> 8);
    local_59 = (undefined1)iVar21;
    *(int *)(plVar18 + 7) = iVar11;
    *(undefined1 *)((longlong)plVar18 + 0x55) = 0;
    *(int *)(plVar18 + 0xc) = iVar14;
    *(int *)((longlong)plVar18 + 100) = iVar21;
    *(undefined1 *)((longlong)plVar18 + 0x43) = 1;
    uVar12 = (**(code **)(*(longlong *)plVar18[2] + 0x18))((longlong *)plVar18[2],&local_78,0x20,0);
    if ((uVar12 != 0) ||
       (((*(char *)((longlong)plVar18 + 0x44) != '\0' && ((bVar1 >> 2 & 3) != 0)) &&
        (uVar12 = (**(code **)(*(longlong *)plVar18[2] + 0x28))(), uVar12 != 0)))) {
LAB_140022c75:
      return (ulonglong)uVar12;
    }
    iVar11 = (int)local_80;
  }
  local_f0 = (longlong *)plVar18[2];
  local_e8 = 0;
  local_90 = (longlong)(iVar11 + 0x18);
  lVar26 = uVar23 * local_90 + 0x20;
  local_a0 = 0;
  lVar24 = lVar2;
  local_f8 = plVar18;
  local_e0 = (uint)bVar1;
  local_dc = iVar11;
  local_d0 = local_f0;
  local_4c = (uint)bVar1;
  do {
    plVar18 = local_48;
    if (uVar17 == 0) {
LAB_140022ac8:
      if (local_50 == 0) {
        plVar25 = (longlong *)0x0;
      }
      else {
        plVar25 = (longlong *)0x0;
        if (*(longlong *)(lVar24 + 0x20) == 0) {
          plVar25 = (longlong *)(local_88 & 0xffffffff);
        }
      }
LAB_140022ae3:
      pplVar19 = &local_f8;
      lVar29 = lVar24;
      lVar28 = lVar26;
      uVar12 = FUN_1400240d0((longlong *)&local_f8,lVar24,(int)plVar25,lVar26);
      if (uVar12 != 0) goto LAB_140022c75;
      uVar23 = (ulonglong)((int)uVar23 + 1);
      lVar26 = lVar26 + local_90;
      *(byte *)(lVar24 + 0x34) = *(byte *)(lVar24 + 0x34) | 0x40;
      local_a0 = lVar24;
    }
    else {
      if ((local_50 != 0) &&
         (plVar25 = (longlong *)(local_88 & 0xffffffff), *(longlong *)(lVar24 + 0x20) == 0))
      goto LAB_140022ae3;
      local_78 = local_78 & 0xffffffff00000000;
      FUN_140023ee0((longlong)local_48,*(int *)(lVar24 + 0x30),(uint *)&local_78);
      if ((uint)local_78 < uVar17) goto LAB_140022ac8;
      if ((uint)local_78 <= *(int *)((longlong)plVar18 + 0x7c) - 1U) {
        *(uint *)((longlong)plVar18 + 0x7c) = (uint)local_78;
      }
      lVar28 = (ulonglong)((uint)local_78 - 1) * local_90 + 0x38;
      lVar29 = *(longlong *)(lVar24 + 8);
      pplVar19 = (longlong **)plVar18[2];
      plVar25 = local_80;
      uVar12 = (*(code *)(*pplVar19)[3])();
      if (uVar12 != 0) goto LAB_140022c75;
      *(byte *)(lVar24 + 0x34) = *(byte *)(lVar24 + 0x34) & 0xbf;
    }
    lVar24 = *(longlong *)(lVar24 + 0x20);
  } while (lVar24 != 0);
  if (local_50 == 0) {
    uVar23 = 0;
    uVar17 = 0;
  }
  else {
    uVar27 = (uint)uVar23;
    if (*(int *)((longlong)local_48 + 0x7c) != 0) {
      lVar24 = local_48[7];
      uVar15 = FUN_1400020d0(pplVar19,lVar29,plVar25,lVar28);
      if ((int)lVar24 < -0x17 || (int)uVar15 != 0) {
        return 7;
      }
      uVar17 = (int)lVar24 + 0x18;
      uVar23 = (ulonglong)uVar17;
      puVar16 = (uint *)FUN_140002c10(uVar23);
      plVar18 = local_48;
      if (puVar16 == (uint *)0x0) {
        return 7;
      }
      lVar28 = 0x18;
      if (*(int *)((longlong)local_48 + 0x7c) != 1) {
        lVar28 = (*(int *)((longlong)local_48 + 0x7c) - 2) * uVar23 + 0x30;
      }
      local_c0 = uVar23;
      uVar13 = (**(code **)(*(longlong *)local_48[2] + 0x10))((longlong *)local_48[2],puVar16,8);
      plVar25 = local_48;
      uVar23 = (ulonglong)uVar13;
      uVar12 = *puVar16;
      *(uint *)(plVar18 + 0xc) =
           uVar12 >> 0x18 | (uVar12 & 0xff0000) >> 8 | (uVar12 & 0xff00) << 8 | uVar12 << 0x18;
      uVar12 = puVar16[1];
      *(uint *)((longlong)plVar18 + 100) =
           uVar12 >> 0x18 | (uVar12 & 0xff0000) >> 8 | (uVar12 & 0xff00) << 8 | uVar12 << 0x18;
      uVar12 = *(uint *)((longlong)plVar18 + 0x7c);
      *(undefined4 *)((longlong)plVar18 + 0x7c) = 0;
      local_98 = puVar16;
      if ((uVar13 == 0) && (local_a4 = uVar17, uVar12 <= uVar27)) {
        local_b8 = puVar16 + 6;
        while( true ) {
          local_c8 = (ulonglong)(uVar12 + 1);
          lVar28 = (uVar12 - 1) * local_c0 + 0x20;
          lVar24 = lVar28;
          uVar17 = (**(code **)(*(longlong *)plVar25[2] + 0x10))
                             ((longlong *)plVar25[2],puVar16,local_a4);
          if (uVar17 != 0) break;
          uVar17 = *puVar16;
          uVar12 = puVar16[1];
          FUN_140025b20((longlong)plVar25,
                        uVar17 >> 0x18 | (uVar17 & 0xff0000) >> 8 | (uVar17 & 0xff00) << 8 |
                        uVar17 << 0x18,
                        uVar12 >> 0x18 | (uVar12 & 0xff0000) >> 8 | (uVar12 & 0xff00) << 8 |
                        uVar12 << 0x18,local_b8,(uint *)&local_78);
          uVar17 = (**(code **)(*(longlong *)plVar25[2] + 0x18))
                             ((longlong *)plVar25[2],&local_78,0x18);
          uVar23 = (ulonglong)uVar17;
          uVar12 = (uint)local_c8;
          if ((uVar27 < uVar12) || (uVar17 != 0)) goto LAB_14002307f;
        }
        uVar23 = (ulonglong)uVar17;
        lVar28 = lVar24;
      }
LAB_14002307f:
      puVar16 = local_98;
      if (DAT_14011ca28 != 0) {
        iVar11 = (*DAT_14011ca60)(local_98);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar11;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar16);
      if ((int)uVar23 != 0) {
        return uVar23;
      }
    }
    uVar12 = local_4c & 3;
    if (uVar12 == 0) {
      uVar23 = 0;
      uVar17 = 0;
    }
    else {
      if (*(char *)((longlong)local_48 + 0x45) == '\0') {
        uVar17 = 0;
      }
      else {
        if (*(code **)(*(longlong *)local_48[2] + 0x58) == (code *)0x0) {
          uVar23 = 0x1000;
        }
        else {
          uVar17 = (**(code **)(*(longlong *)local_48[2] + 0x58))();
          uVar22 = 0x10000;
          if (uVar17 < 0x10000) {
            uVar22 = (ulonglong)uVar17;
          }
          uVar23 = 0x200;
          if (0x1f < (int)uVar17) {
            uVar23 = uVar22;
          }
        }
        uVar22 = (uVar23 + lVar26) - 1;
        if (uVar22 >> 0x20 == 0) {
          uVar23 = (uVar22 & 0xffffffff) % uVar23;
        }
        else {
          uVar23 = (longlong)uVar22 % (longlong)uVar23;
        }
        lVar24 = uVar22 - uVar23;
        uVar23 = 0;
        uVar17 = 0;
        local_e8 = lVar24;
        local_4c = uVar12;
        if (lVar26 < lVar24) {
          uVar17 = 0;
          lVar29 = lVar26;
          do {
            lVar28 = lVar29;
            uVar12 = FUN_1400240d0((longlong *)&local_f8,local_a0,(int)local_88,lVar29);
            if (uVar12 != 0) goto LAB_140022c75;
            lVar29 = lVar29 + local_90;
            uVar17 = uVar17 + 1;
          } while (lVar29 < lVar24);
        }
        uVar12 = local_4c;
        if (lVar24 != lVar26) goto LAB_1400231a0;
      }
      uVar12 = (**(code **)(*local_d0 + 0x28))(local_d0,uVar12);
      uVar23 = (ulonglong)uVar12;
    }
LAB_1400231a0:
    if (*(char *)((longlong)local_48 + 0x43) == '\0') {
      plVar18 = local_48;
      goto LAB_140022e13;
    }
    lVar24 = local_48[4];
    if (-1 < lVar24) {
      lVar26 = local_90 * (ulonglong)(uVar27 + uVar17) + 0x20;
      if (lVar26 <= lVar24) {
        lVar26 = lVar24;
      }
      if (DAT_14011ea70 != (code *)0x0) {
        (*DAT_14011ea70)();
      }
      plVar18 = local_48;
      iVar11 = (**(code **)(*(longlong *)local_48[2] + 0x30))((longlong *)local_48[2],&local_78);
      if ((iVar11 == 0) && (iVar11 = 0, lVar26 < (longlong)local_78)) {
        iVar11 = (**(code **)(*(longlong *)plVar18[2] + 0x20))((longlong *)plVar18[2],lVar26);
      }
      if (DAT_14011ea78 != (code *)0x0) {
        (*DAT_14011ea78)();
      }
      if (iVar11 != 0) {
        FUN_140005f90(iVar11,(undefined1 (*) [16])"cannot limit WAL size: %s",(double)plVar18[0x10],
                      lVar28);
      }
      *(undefined1 *)((longlong)plVar18 + 0x43) = 0;
      goto LAB_140022e13;
    }
  }
  plVar18 = local_48;
LAB_140022e13:
  uVar12 = *(uint *)(plVar18 + 0xb);
  if ((lVar2 != 0) && ((int)uVar23 == 0)) {
    lVar24 = lVar2;
    do {
      uVar23 = 0;
      if ((*(byte *)(lVar24 + 0x34) & 0x40) != 0) {
        uVar12 = uVar12 + 1;
        uVar23 = FUN_1400242b0((longlong)plVar18,uVar12,*(int *)(lVar24 + 0x30));
        uVar23 = uVar23 & 0xffffffff;
      }
      lVar24 = *(longlong *)(lVar24 + 0x20);
    } while ((lVar24 != 0) && ((int)uVar23 == 0));
  }
  lVar24 = local_a0;
  bVar30 = (int)uVar23 == 0;
  if ((bVar30) && (0 < (int)uVar17)) {
    do {
      uVar12 = uVar12 + 1;
      uVar22 = FUN_1400242b0((longlong)plVar18,uVar12,*(int *)(lVar24 + 0x30));
      uVar23 = uVar22 & 0xffffffff;
      bVar30 = (int)uVar22 == 0;
      if (!bVar30) break;
      bVar3 = 1 < uVar17;
      uVar17 = uVar17 - 1;
    } while (bVar3);
  }
  if (bVar30) {
    *(ushort *)((longlong)plVar18 + 0x56) =
         (ushort)((ulonglong)local_80 >> 0x10) | (ushort)local_80 & 0xff00;
    *(uint *)(plVar18 + 0xb) = uVar12;
    if (local_50 != 0) {
      iVar11 = (int)plVar18[10];
      *(int *)(plVar18 + 10) = iVar11 + 1;
      *(int *)((longlong)plVar18 + 0x5c) = (int)local_88;
      plVar25 = *(longlong **)plVar18[6];
      *(undefined1 *)((longlong)plVar18 + 0x54) = 1;
      *(undefined4 *)(plVar18 + 9) = 0x2de218;
      iVar21 = *(int *)((longlong)plVar18 + 0x4c);
      iVar20 = *(int *)((longlong)plVar18 + 0x54) + iVar21;
      iVar14 = iVar11 + iVar21 + 0x5bc431;
      iVar21 = uVar12 + iVar11 + iVar21 + iVar14 + iVar20 + 0x89a649;
      iVar11 = (int)local_88 + iVar20 + iVar14 + 0x2de218 + iVar21;
      iVar21 = iVar21 + (int)plVar18[0xc] + iVar11;
      iVar11 = iVar11 + *(int *)((longlong)plVar18 + 100) + iVar21;
      iVar21 = iVar21 + (int)plVar18[0xd] + iVar11;
      *(int *)(plVar18 + 0xe) = iVar21;
      *(int *)((longlong)plVar18 + 0x74) = iVar11 + *(int *)((longlong)plVar18 + 0x6c) + iVar21;
      lVar24 = plVar18[9];
      uVar4 = *(undefined4 *)((longlong)plVar18 + 0x4c);
      lVar26 = plVar18[10];
      uVar5 = *(undefined4 *)((longlong)plVar18 + 0x54);
      lVar29 = plVar18[0xb];
      uVar6 = *(undefined4 *)((longlong)plVar18 + 0x5c);
      lVar28 = plVar18[0xc];
      uVar7 = *(undefined4 *)((longlong)plVar18 + 100);
      uVar8 = *(undefined4 *)((longlong)plVar18 + 0x6c);
      lVar10 = plVar18[0xe];
      uVar9 = *(undefined4 *)((longlong)plVar18 + 0x74);
      *(int *)(plVar25 + 10) = (int)plVar18[0xd];
      *(undefined4 *)((longlong)plVar25 + 0x54) = uVar8;
      *(int *)(plVar25 + 0xb) = (int)lVar10;
      *(undefined4 *)((longlong)plVar25 + 0x5c) = uVar9;
      *(int *)(plVar25 + 8) = (int)lVar29;
      *(undefined4 *)((longlong)plVar25 + 0x44) = uVar6;
      *(int *)(plVar25 + 9) = (int)lVar28;
      *(undefined4 *)((longlong)plVar25 + 0x4c) = uVar7;
      *(int *)(plVar25 + 6) = (int)lVar24;
      *(undefined4 *)((longlong)plVar25 + 0x34) = uVar4;
      *(int *)(plVar25 + 7) = (int)lVar26;
      *(undefined4 *)((longlong)plVar25 + 0x3c) = uVar5;
      if (*(char *)((longlong)plVar18 + 0x3f) != '\x02') {
        (**(code **)(*(longlong *)plVar18[1] + 0x78))();
      }
      lVar24 = plVar18[9];
      lVar26 = plVar18[10];
      lVar29 = plVar18[0xb];
      lVar28 = plVar18[0xc];
      lVar10 = plVar18[0xe];
      plVar25[4] = plVar18[0xd];
      plVar25[5] = lVar10;
      plVar25[2] = lVar29;
      plVar25[3] = lVar28;
      *plVar25 = lVar24;
      plVar25[1] = lVar26;
      *(uint *)(plVar18 + 3) = uVar12;
    }
  }
  else if ((int)uVar23 != 0) {
    return uVar23;
  }
  lVar26 = local_d8;
  lVar24 = *(longlong *)(local_d8 + 0x70);
  if ((lVar24 != 0) && (lVar2 != 0)) {
    while( true ) {
      if (lVar24 != 0) {
        FUN_140025c40(lVar24,*(uint *)(lVar2 + 0x30),*(longlong *)(lVar2 + 8));
      }
      lVar2 = *(longlong *)(lVar2 + 0x20);
      if (lVar2 == 0) break;
      lVar24 = *(longlong *)(lVar26 + 0x70);
    }
  }
  return 0;
}

