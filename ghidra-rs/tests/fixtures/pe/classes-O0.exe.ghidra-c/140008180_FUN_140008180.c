
undefined8
FUN_140008180(int param_1,uint param_2,ulonglong param_3,ulonglong *param_4,longlong *param_5)

{
  byte bVar1;
  byte bVar2;
  code *pcVar3;
  char cVar4;
  bool bVar5;
  byte *pbVar6;
  longlong lVar7;
  byte *pbVar8;
  byte *pbVar9;
  byte *pbVar10;
  byte *pbVar11;
  ulonglong *puVar12;
  undefined8 uVar13;
  byte bVar14;
  ushort uVar15;
  ulonglong uVar16;
  byte bVar17;
  byte *pbVar18;
  ulonglong *puVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  byte *pbVar22;
  byte *pbVar23;
  byte *local_98;
  undefined8 local_90;
  ulonglong *local_88;
  byte *local_80;
  ulonglong *local_78;
  byte *local_70;
  ulonglong local_68;
  ulonglong local_60;
  uint local_54;
  byte *local_50;
  ulonglong *local_48;
  
  if ((param_4 == (ulonglong *)0x0 || param_1 != 1) || param_5 == (longlong *)0x0) {
    return 3;
  }
  if (param_2 == 6 && (param_3 & 0xffffffffffffff00) == 0x434c4e47432b2b00) {
    uVar20 = (ulonglong)*(int *)((longlong)param_4 + -0x24);
    uVar21 = param_4[-2];
    FUN_140039190(param_5,0,param_4);
    FUN_140039190(param_5,1,uVar20);
    FUN_1400391d0(param_5,uVar21);
    goto joined_r0x000140008717;
  }
  if ((param_2 & 1) != 0) {
    if ((param_2 & 0xe) != 0) {
      return 3;
    }
LAB_140008267:
    pbVar6 = (byte *)FUN_1400116f0((longlong)param_5);
    if (pbVar6 == (byte *)0x0) {
      return 8;
    }
    local_68 = 0x434c4e47432b2b00;
    local_60 = param_3 & 0xffffffffffffff00;
    lVar7 = FUN_1400391a0(param_5);
    pbVar8 = (byte *)FUN_140011700((longlong)param_5);
    local_70 = pbVar6 + 1;
    if (*pbVar6 == 0xff) {
      local_50 = pbVar8;
    }
    else {
      local_50 = FUN_1400089f0((longlong *)&local_70,*pbVar6,0);
    }
    pbVar9 = local_70 + 1;
    bVar1 = *local_70;
    uVar15 = (ushort)bVar1;
    if (uVar15 == 0xff) {
      pbVar22 = (byte *)0x0;
    }
    else {
      bVar14 = 0;
      uVar21 = 0;
      do {
        bVar17 = *pbVar9;
        pbVar9 = pbVar9 + 1;
        uVar21 = uVar21 | (ulonglong)(bVar17 & 0x7f) << (bVar14 & 0x3f);
        bVar14 = bVar14 + 7;
      } while ((char)bVar17 < '\0');
      pbVar22 = pbVar9 + uVar21;
    }
    pbVar23 = (byte *)(lVar7 + ~(ulonglong)pbVar8);
    pbVar18 = pbVar9 + 1;
    bVar14 = *pbVar9;
    bVar17 = 0;
    local_90 = 0;
    do {
      bVar2 = *pbVar18;
      uVar21 = (ulonglong)(uint)bVar2;
      pbVar18 = pbVar18 + 1;
      local_90 = local_90 | (ulonglong)(bVar2 & 0x7f) << (bVar17 & 0x3f);
      bVar17 = bVar17 + 7;
    } while ((char)bVar2 < '\0');
    local_90 = local_90 & 0xffffffff;
    local_80 = pbVar18 + local_90;
    local_98 = pbVar18;
    local_70 = pbVar18;
    local_54 = param_2;
    local_48 = param_4;
    do {
      pbVar9 = local_98;
      if (local_80 <= local_98) break;
      pbVar10 = FUN_1400089f0((longlong *)&local_98,bVar14,0);
      pbVar11 = FUN_1400089f0((longlong *)&local_98,bVar14,0);
      pbVar8 = FUN_1400089f0((longlong *)&local_98,bVar14,0);
      bVar17 = 0;
      uVar20 = 0;
      pbVar9 = local_98;
      do {
        bVar2 = *pbVar9;
        param_4 = (ulonglong *)(ulonglong)(uint)bVar2;
        uVar21 = (ulonglong)(bVar2 & 0x7f) << (bVar17 & 0x3f);
        pbVar9 = pbVar9 + 1;
        uVar20 = uVar20 | uVar21;
        bVar17 = bVar17 + 7;
      } while ((char)bVar2 < '\0');
      local_98 = pbVar9;
      if ((pbVar10 <= pbVar23) && (pbVar23 < pbVar11 + (longlong)pbVar10)) {
        if (pbVar8 == (byte *)0x0) {
          return 8;
        }
        pbVar8 = pbVar8 + (longlong)local_50;
        if (uVar20 != 0) {
          uVar21 = local_90 + uVar20;
          local_80 = (byte *)(ulonglong)(uVar15 & 0xf);
          pbVar18 = pbVar18 + (uVar21 - 1);
          local_78 = local_48 + 8;
          local_90 = CONCAT44(local_90._4_4_,0x1c1d >> (sbyte)(uVar15 & 0xf)) ^ 1;
          local_50 = pbVar8;
          bVar14 = 0;
          goto LAB_140008460;
        }
        if ((local_54 & 1) != 0) {
          return 8;
        }
        uVar20 = 0;
        goto LAB_1400086d6;
      }
    } while (pbVar10 <= pbVar23);
LAB_14000875e:
    puVar19 = local_48;
    FUN_140007990(local_48);
    if (local_60 == local_68) {
      puVar19 = (ulonglong *)local_48[-7];
      FUN_140005ba0((undefined *)puVar19,pbVar9,uVar21,param_4);
    }
                    /* WARNING: Subroutine does not return */
    FUN_140005b00(puVar19,pbVar9,uVar21,param_4);
  }
  if ((param_2 & 2) == 0) {
    return 3;
  }
  if ((~param_2 & 0xc) != 0) goto LAB_140008267;
  pbVar8 = (byte *)0x0;
  uVar20 = 0;
  goto LAB_1400086e4;
LAB_140008460:
  uVar16 = 0;
  uVar20 = 0;
  pbVar23 = pbVar18;
  do {
    bVar17 = *pbVar23;
    pbVar23 = pbVar23 + 1;
    uVar20 = uVar20 | (ulonglong)(bVar17 & 0x7f) << ((byte)uVar16 & 0x3f);
    uVar16 = uVar16 + 7;
  } while ((char)bVar17 < '\0');
  pbVar9 = (byte *)(-1L << ((byte)uVar16 & 0x3f));
  if (0x3f < uVar16) {
    pbVar9 = (byte *)0x0;
  }
  if (bVar17 < 0x40) {
    pbVar9 = (byte *)0x0;
  }
  uVar20 = uVar20 | (ulonglong)pbVar9;
  if ((longlong)uVar20 < 1) {
    bVar17 = uVar20 == 0 | bVar14;
    if (((local_54 & 8) == 0) && (uVar20 != 0)) {
      lVar7 = FUN_140007900(local_48);
      uVar16 = 0x434c4e47432b2b01;
      if (local_60 != 0x434c4e47432b2b00) {
        if (lVar7 != 0x434c4e47432b2b01) goto LAB_1400086c8;
        puVar19 = (ulonglong *)local_48[-0xb];
        goto LAB_1400086cc;
      }
      puVar19 = local_78;
      if (lVar7 == 0x434c4e47432b2b01) {
        puVar19 = (ulonglong *)local_48[-0xb];
      }
      puVar12 = local_48;
      if (puVar19 == (ulonglong *)0x0) goto LAB_140008798;
      param_4 = (ulonglong *)0x0;
      if (local_48[-10] == 0) goto LAB_140008798;
      bVar5 = FUN_140008b30(uVar20,(longlong)pbVar22,(ulonglong)uVar15,local_48[-10],
                            (longlong)puVar19,local_48,0);
      pbVar8 = local_50;
      bVar17 = bVar14;
      if (bVar5) goto LAB_1400086d0;
    }
  }
  else {
    if (((pbVar22 == (byte *)0x0) || (0xc < (byte)local_80)) || ((local_90 & 1) != 0))
    goto LAB_14000875e;
    local_88 = (ulonglong *)
               (pbVar22 + *(longlong *)(&DAT_140059c00 + (longlong)local_80 * 8) * uVar20);
    uVar16 = (ulonglong)bVar1;
    uVar21 = 0;
    puVar12 = (ulonglong *)FUN_1400089f0((longlong *)&local_88,bVar1,0);
    puVar19 = local_48;
    if (puVar12 == (ulonglong *)0x0) {
      lVar7 = FUN_140007900(local_48);
      if (lVar7 == 0x434c4e47432b2b01) {
        puVar19 = (ulonglong *)puVar19[-0xb];
      }
      else {
LAB_1400086c8:
        puVar19 = local_78;
      }
LAB_1400086cc:
      pbVar8 = local_50;
      goto LAB_1400086d0;
    }
    if (local_60 == 0x434c4e47432b2b00) {
      lVar7 = FUN_140007900(local_48);
      puVar19 = local_48;
      local_88 = local_78;
      if (lVar7 == 0x434c4e47432b2b01) {
        local_88 = (ulonglong *)local_48[-0xb];
      }
      if (local_88 != (ulonglong *)0x0) {
        uVar16 = 0;
        if (local_48[-10] != 0) {
          cVar4 = (**(code **)(*puVar12 + 0x20))(puVar12,local_48[-10],&local_88);
          if (cVar4 != '\0') {
            puVar19 = local_88;
            goto LAB_1400086cc;
          }
          goto LAB_140008563;
        }
      }
      FUN_140007990(local_48);
      FUN_140005ba0((undefined *)puVar19[-7],uVar16,uVar21,param_4);
LAB_140008798:
      FUN_140007990(puVar12);
      FUN_140005ba0((undefined *)puVar12[-7],uVar16,uVar21,param_4);
      pcVar3 = (code *)swi(3);
      uVar13 = (*pcVar3)();
      return uVar13;
    }
LAB_140008563:
    pbVar8 = local_50;
    bVar17 = bVar14;
  }
  uVar16 = 0;
  uVar20 = 0;
  pbVar9 = pbVar23;
  do {
    bVar14 = *pbVar9;
    uVar21 = (ulonglong)bVar14;
    pbVar9 = pbVar9 + 1;
    uVar20 = uVar20 | (ulonglong)(bVar14 & 0x7f) << ((byte)uVar16 & 0x3f);
    uVar16 = uVar16 + 7;
  } while ((char)bVar14 < '\0');
  param_4 = (ulonglong *)(-1L << ((byte)uVar16 & 0x3f));
  if (0x3f < uVar16) {
    param_4 = (ulonglong *)0x0;
  }
  if (bVar14 < 0x40) {
    param_4 = (ulonglong *)0x0;
  }
  if ((uVar20 | (ulonglong)param_4) == 0) goto LAB_140008676;
  pbVar18 = pbVar23 + (uVar20 | (ulonglong)param_4);
  bVar14 = bVar17;
  goto LAB_140008460;
LAB_140008676:
  pbVar18 = (byte *)0x0;
  uVar20 = 0;
  puVar19 = (ulonglong *)0x0;
  if (((byte)((local_54 & 2) >> 1) & bVar17) == 0) {
    return 8;
  }
LAB_1400086d0:
  if ((local_54 & 1) != 0) {
    if (local_60 == local_68) {
      *(int *)((longlong)local_48 + -0x24) = (int)uVar20;
      local_48[-4] = (ulonglong)pbVar18;
      local_48[-3] = (ulonglong)pbVar6;
      local_48[-2] = (ulonglong)pbVar8;
      local_48[-1] = (ulonglong)puVar19;
      return 6;
    }
    return 6;
  }
LAB_1400086d6:
  param_4 = local_48;
LAB_1400086e4:
  FUN_140039190(param_5,0,param_4);
  FUN_140039190(param_5,1,uVar20);
  FUN_1400391d0(param_5,pbVar8);
joined_r0x000140008717:
  if ((longlong)uVar20 < 0) {
    param_4[-2] = 0;
  }
  return 7;
}

