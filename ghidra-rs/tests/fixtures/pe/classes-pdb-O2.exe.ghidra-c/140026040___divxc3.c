
/* WARNING: Type propagation algorithm not settling */

undefined1 __cdecl
__divxc3(compiler_rt_complexAbi_f80_compiler_rt_hardFloatAbi_f80___Abi *param_1,float10 *param_2,
        float10 *param_3,float10 *param_4,float10 *param_5)

{
  longlong lVar1;
  byte bVar2;
  uint uVar3;
  float10 *pfVar4;
  longlong lVar5;
  byte bVar6;
  byte bVar7;
  ushort uVar8;
  int iVar9;
  int iVar10;
  ulonglong uVar11;
  int iVar12;
  ulonglong uVar13;
  uint uVar14;
  float10 fVar15;
  float10 fVar16;
  float10 fVar17;
  float10 fVar18;
  float10 local_438;
  float10 local_420;
  float10 local_414;
  float10 local_408;
  float10 local_3f8;
  float10 local_3e8 [2];
  byte bStack_3bf;
  byte bStack_39f;
  byte bStack_37f;
  byte bStack_35f;
  byte bStack_33f;
  byte bStack_32f;
  byte bStack_31f;
  byte bStack_30f;
  float10 local_308;
  ulonglong local_2f8;
  ushort uStack_2f0;
  ulonglong local_2e8;
  ushort uStack_2e0;
  undefined2 uStack_2de;
  ulonglong local_2d8;
  ushort uStack_2d0;
  ulonglong local_268;
  ushort uStack_260;
  undefined2 uStack_25e;
  ulonglong local_258;
  ushort uStack_250;
  ulonglong local_1e8;
  ushort uStack_1e0;
  undefined2 uStack_1de;
  ulonglong local_168;
  ushort uStack_160;
  undefined2 uStack_15e;
  ulonglong local_e8;
  ushort uStack_e0;
  ulonglong local_d8;
  ushort uStack_d0;
  ulonglong local_c8;
  ushort uStack_c0;
  ulonglong local_b8;
  ushort uStack_b0;
  float10 local_60;
  float10 local_54;
  float10 local_48;
  float10 local_3c;
  
  local_48 = *param_2;
  local_60 = *param_3;
  local_3c = *param_4;
  local_54 = *param_5;
  local_414 = ABS(local_3c);
  local_420 = ABS(local_54);
  local_3f8 = local_414;
  local_3e8[0] = local_420;
  __fmaxx(&local_438,&local_3f8,local_3e8);
  uStack_2f0 = (ushort)((unkuint10)local_438 >> 0x40);
  local_2f8 = SUB108(local_438,0);
  if (uStack_2f0 == 0x7fff) {
    iVar12 = (0x8000000000000000 < local_2f8) + 0x7fffffff;
LAB_14002615b:
    iVar9 = 0;
    if (1 < iVar12 + 0x80000001U) {
LAB_140026185:
      uVar3 = -iVar12;
      local_2e8 = SUB108(local_3c,0);
      uStack_2e0 = (ushort)((unkuint10)local_3c >> 0x40);
      local_2d8 = SUB108(local_414,0);
      uStack_2d0 = (ushort)((unkuint10)local_414 >> 0x40);
      bVar2 = (byte)uVar3;
      if ((NAN(local_3c)) ||
         (!((ulonglong)uStack_2d0 < 0x7fff ||
           (ulonglong)uStack_2d0 - 0x7fff < (ulonglong)(local_2d8 < 0x8000000000000000))))
      goto LAB_140026372;
      uVar14 = uStack_2e0 & 0x7fff;
      bStack_3bf = (byte)((unkuint10)local_3c >> 0x48);
      if ((uStack_2e0 & 0x7fff) == 0) {
        uVar8 = uStack_2e0 << 1 | (ushort)((unkuint10)local_3c >> 0x30) >> 0xf;
        lVar5 = 0x3f;
        if (local_2e8 * 2 != 0) {
          for (; local_2e8 * 2 >> lVar5 == 0; lVar5 = lVar5 + -1) {
          }
        }
        lVar1 = 0x3f;
        if (uVar8 != 0) {
          for (; uVar8 >> lVar1 == 0; lVar1 = lVar1 + -1) {
          }
        }
        uVar14 = (uint)lVar1 ^ 0x3f;
        if (uVar8 == 0) {
          uVar14 = ((uint)lVar5 ^ 0x3f) + 0x40;
        }
        uVar14 = 0x40 - uVar14;
        if (0 < iVar12) goto LAB_1400261e3;
LAB_14002625f:
        if ((int)(0x7ffe - uVar14) < (int)uVar3) {
          fVar15 = (float10)-INFINITY;
          local_3c = (float10)INFINITY;
LAB_14002636e:
          if ((bStack_3bf & 0x80) != 0) {
            local_3c = fVar15;
          }
        }
        else if (uVar14 - iVar12 == 0 || (int)uVar14 < iVar12) {
          uVar13 = (ulonglong)CONCAT22(uStack_2de,uStack_2e0) << (bVar2 & 0x3f) |
                   local_2e8 >> 0x40 - (bVar2 & 0x3f);
          local_2e8 = local_2e8 << (bVar2 & 0x3f);
          if ((uVar3 & 0x40) == 0) {
            uVar11 = local_2e8;
          }
          else {
            uVar11 = 0;
            uVar13 = local_2e8;
          }
          local_3c = (float10)CONCAT28(uStack_2e0 & 0x8000 | (ushort)uVar13,uVar11);
        }
        else if ((int)uVar14 < 1) {
          bVar7 = 1 - (char)uVar14;
          lVar5 = 0;
          if ((bVar7 & 0x40) == 0) {
            lVar5 = local_2e8 << (bVar7 & 0x3f);
          }
          local_3c = (float10)CONCAT28((ushort)(uVar14 - iVar12) | uStack_2e0 & 0x8000,lVar5);
        }
        else {
          local_3c = (float10)CONCAT28(uStack_2e0 + (short)uVar3,local_2e8);
        }
      }
      else {
        if (iVar12 < 1) goto LAB_14002625f;
LAB_1400261e3:
        if ((int)uVar14 <= iVar12) {
          if ((int)uVar3 < (int)(-0x40 - uVar14)) {
            local_3c = (float10)((unkuint10)(uStack_2e0 & 0x8000) << 0x40);
            goto LAB_140026372;
          }
          iVar9 = (iVar12 - uVar14) + 1;
          if (iVar12 < iVar9) {
            iVar9 = iVar12;
          }
          bVar7 = 0;
          for (uVar13 = (ulonglong)CONCAT22(uStack_2de,uStack_2e0) | 0x10000; (uVar13 & 1) == 0;
              uVar13 = uVar13 >> 1 | 0x8000000000000000) {
            bVar7 = bVar7 + 1;
          }
          bVar7 = bVar7 | 0x40;
          lVar5 = 0;
          if (local_2e8 != 0) {
            for (; (local_2e8 >> lVar5 & 1) == 0; lVar5 = lVar5 + 1) {
            }
          }
          if (local_2e8 != 0) {
            bVar7 = (byte)lVar5;
          }
          bVar6 = (char)iVar9 - 1;
          uVar13 = local_2e8 >> (bVar6 & 0x3f) | 0L << 0x40 - (bVar6 & 0x3f);
          if ((bVar6 & 0x40) != 0) {
            uVar13 = 0;
          }
          local_3c = ABS((float10)(unkuint10)
                                  (~(ulonglong)((bVar6 & 0x7f) == bVar7) &
                                  (-(ulonglong)(uVar13 + 1 == 0) << 0x3f | uVar13 + 1 >> 1)));
          fVar15 = -local_3c;
          goto LAB_14002636e;
        }
        local_3c = (float10)CONCAT28(uStack_2e0 - (short)iVar12,local_2e8);
      }
LAB_140026372:
      local_268 = SUB108(local_54,0);
      uStack_260 = (ushort)((unkuint10)local_54 >> 0x40);
      local_258 = SUB108(local_420,0);
      uStack_250 = (ushort)((unkuint10)local_420 >> 0x40);
      if ((NAN(local_54)) ||
         (!((ulonglong)uStack_250 < 0x7fff ||
           (ulonglong)uStack_250 - 0x7fff < (ulonglong)(local_258 < 0x8000000000000000))))
      goto LAB_14002654b;
      uVar14 = uStack_260 & 0x7fff;
      bStack_39f = (byte)((unkuint10)local_54 >> 0x48);
      if ((uStack_260 & 0x7fff) == 0) {
        uVar8 = uStack_260 << 1 | (ushort)((unkuint10)local_54 >> 0x30) >> 0xf;
        lVar5 = 0x3f;
        if (local_268 * 2 != 0) {
          for (; local_268 * 2 >> lVar5 == 0; lVar5 = lVar5 + -1) {
          }
        }
        lVar1 = 0x3f;
        if (uVar8 != 0) {
          for (; uVar8 >> lVar1 == 0; lVar1 = lVar1 + -1) {
          }
        }
        uVar14 = (uint)lVar1 ^ 0x3f;
        if (uVar8 == 0) {
          uVar14 = ((uint)lVar5 ^ 0x3f) + 0x40;
        }
        uVar14 = 0x40 - uVar14;
        if (0 < iVar12) goto LAB_1400263ce;
LAB_14002643d:
        if ((int)(0x7ffe - uVar14) < (int)uVar3) {
          fVar15 = (float10)-INFINITY;
          local_54 = (float10)INFINITY;
LAB_140026547:
          if ((bStack_39f & 0x80) != 0) {
            local_54 = fVar15;
          }
        }
        else if (uVar14 - iVar12 == 0 || (int)uVar14 < iVar12) {
          uVar13 = (ulonglong)CONCAT22(uStack_25e,uStack_260) << (bVar2 & 0x3f) |
                   local_268 >> 0x40 - (bVar2 & 0x3f);
          local_268 = local_268 << (bVar2 & 0x3f);
          if ((uVar3 & 0x40) == 0) {
            uVar11 = local_268;
          }
          else {
            uVar11 = 0;
            uVar13 = local_268;
          }
          local_54 = (float10)CONCAT28(uStack_260 & 0x8000 | (ushort)uVar13,uVar11);
        }
        else if ((int)uVar14 < 1) {
          bVar2 = 1 - (char)uVar14;
          lVar5 = 0;
          if ((bVar2 & 0x40) == 0) {
            lVar5 = local_268 << (bVar2 & 0x3f);
          }
          local_54 = (float10)CONCAT28((ushort)(uVar14 - iVar12) | uStack_260 & 0x8000,lVar5);
        }
        else {
          local_54 = (float10)CONCAT28((short)uVar3 + uStack_260,local_268);
        }
      }
      else {
        if (iVar12 < 1) goto LAB_14002643d;
LAB_1400263ce:
        if ((int)uVar14 <= iVar12) {
          if ((int)uVar3 < (int)(-0x40 - uVar14)) {
            local_54 = (float10)((unkuint10)(uStack_260 & 0x8000) << 0x40);
            goto LAB_14002654b;
          }
          iVar9 = (iVar12 - uVar14) + 1;
          if (iVar12 < iVar9) {
            iVar9 = iVar12;
          }
          bVar2 = 0;
          for (uVar13 = (ulonglong)CONCAT22(uStack_25e,uStack_260) | 0x10000; (uVar13 & 1) == 0;
              uVar13 = uVar13 >> 1 | 0x8000000000000000) {
            bVar2 = bVar2 + 1;
          }
          bVar2 = bVar2 | 0x40;
          lVar5 = 0;
          if (local_268 != 0) {
            for (; (local_268 >> lVar5 & 1) == 0; lVar5 = lVar5 + 1) {
            }
          }
          if (local_268 != 0) {
            bVar2 = (byte)lVar5;
          }
          bVar7 = (char)iVar9 - 1;
          uVar13 = local_268 >> (bVar7 & 0x3f) | 0L << 0x40 - (bVar7 & 0x3f);
          if ((bVar7 & 0x40) != 0) {
            uVar13 = 0;
          }
          local_54 = ABS((float10)(unkuint10)
                                  (~(ulonglong)((bVar7 & 0x7f) == bVar2) &
                                  (-(ulonglong)(uVar13 + 1 == 0) << 0x3f | uVar13 + 1 >> 1)));
          fVar15 = -local_54;
          goto LAB_140026547;
        }
        local_54 = (float10)CONCAT28(uStack_260 - (short)iVar12,local_268);
      }
LAB_14002654b:
      iVar9 = iVar12;
    }
  }
  else {
    if (uStack_2f0 != 0) {
      iVar12 = uStack_2f0 - 0x3fff;
      goto LAB_14002615b;
    }
    if (local_2f8 != 0) {
      uVar13 = local_2f8 >> 0x10;
      lVar5 = 0x3f;
      if (uVar13 != 0) {
        for (; uVar13 >> lVar5 == 0; lVar5 = lVar5 + -1) {
        }
      }
      lVar1 = 0x3f;
      if (local_2f8 << 0x30 != 0) {
        for (; (local_2f8 << 0x30) >> lVar1 == 0; lVar1 = lVar1 + -1) {
        }
      }
      uVar3 = (uint)lVar1 ^ 0x3f | 0x40;
      if (uVar13 != 0) {
        uVar3 = (uint)lVar5 ^ 0x3f;
      }
      iVar12 = -uVar3 + -0x3fee;
      iVar9 = 0;
      if (-uVar3 + 0x7fffc013 < 2) goto LAB_140026550;
      goto LAB_140026185;
    }
    iVar9 = 0;
    iVar12 = -0x80000000;
  }
LAB_140026550:
  fVar17 = local_54 * local_54 + local_3c * local_3c;
  fVar15 = (local_60 * local_54 + local_48 * local_3c) / fVar17;
  local_1e8 = SUB108(fVar15,0);
  uStack_1e0 = (ushort)((unkuint10)fVar15 >> 0x40);
  uVar3 = -iVar9;
  bVar2 = (byte)uVar3;
  if ((NAN(fVar15)) ||
     (!((ulonglong)(uStack_1e0 & 0x7fff) < 0x7fff ||
       (ulonglong)(uStack_1e0 & 0x7fff) - 0x7fff < (ulonglong)(local_1e8 < 0x8000000000000000))))
  goto LAB_14002674e;
  uVar14 = uStack_1e0 & 0x7fff;
  bStack_37f = (byte)((unkuint10)fVar15 >> 0x48);
  if ((uStack_1e0 & 0x7fff) == 0) {
    uVar8 = uStack_1e0 << 1 | (ushort)((unkuint10)fVar15 >> 0x30) >> 0xf;
    lVar5 = 0x3f;
    if (local_1e8 * 2 != 0) {
      for (; local_1e8 * 2 >> lVar5 == 0; lVar5 = lVar5 + -1) {
      }
    }
    lVar1 = 0x3f;
    if (uVar8 != 0) {
      for (; uVar8 >> lVar1 == 0; lVar1 = lVar1 + -1) {
      }
    }
    uVar14 = (uint)lVar1 ^ 0x3f;
    if (uVar8 == 0) {
      uVar14 = ((uint)lVar5 ^ 0x3f) + 0x40;
    }
    uVar14 = 0x40 - uVar14;
    if (0 < iVar9) goto LAB_1400265c9;
LAB_140026639:
    if ((int)(0x7ffe - uVar14) < (int)uVar3) {
      fVar16 = (float10)-INFINITY;
      fVar15 = (float10)INFINITY;
LAB_14002674a:
      if ((bStack_37f & 0x80) != 0) {
        fVar15 = fVar16;
      }
    }
    else if (uVar14 - iVar9 == 0 || (int)uVar14 < iVar9) {
      uVar13 = (ulonglong)CONCAT22(uStack_1de,uStack_1e0) << (bVar2 & 0x3f) |
               local_1e8 >> 0x40 - (bVar2 & 0x3f);
      local_1e8 = local_1e8 << (bVar2 & 0x3f);
      if ((uVar3 & 0x40) == 0) {
        uVar11 = local_1e8;
      }
      else {
        uVar11 = 0;
        uVar13 = local_1e8;
      }
      fVar15 = (float10)CONCAT28(uStack_1e0 & 0x8000 | (ushort)uVar13,uVar11);
    }
    else if ((int)uVar14 < 1) {
      bVar7 = 1 - (char)uVar14;
      lVar5 = 0;
      if ((bVar7 & 0x40) == 0) {
        lVar5 = local_1e8 << (bVar7 & 0x3f);
      }
      fVar15 = (float10)CONCAT28((ushort)(uVar14 - iVar9) | uStack_1e0 & 0x8000,lVar5);
    }
    else {
      fVar15 = (float10)CONCAT28(uStack_1e0 + (short)uVar3,local_1e8);
    }
  }
  else {
    if (iVar9 < 1) goto LAB_140026639;
LAB_1400265c9:
    if ((int)uVar14 <= iVar9) {
      if ((int)uVar3 < (int)(-0x40 - uVar14)) {
        fVar15 = (float10)((unkuint10)(uStack_1e0 & 0x8000) << 0x40);
        goto LAB_14002674e;
      }
      iVar10 = (iVar9 - uVar14) + 1;
      if (iVar9 < iVar10) {
        iVar10 = iVar9;
      }
      bVar7 = 0;
      for (uVar13 = (ulonglong)CONCAT22(uStack_1de,uStack_1e0) | 0x10000; (uVar13 & 1) == 0;
          uVar13 = uVar13 >> 1 | 0x8000000000000000) {
        bVar7 = bVar7 + 1;
      }
      bVar7 = bVar7 | 0x40;
      lVar5 = 0;
      if (local_1e8 != 0) {
        for (; (local_1e8 >> lVar5 & 1) == 0; lVar5 = lVar5 + 1) {
        }
      }
      if (local_1e8 != 0) {
        bVar7 = (byte)lVar5;
      }
      bVar6 = (char)iVar10 - 1;
      uVar13 = local_1e8 >> (bVar6 & 0x3f) | 0L << 0x40 - (bVar6 & 0x3f);
      if ((bVar6 & 0x40) != 0) {
        uVar13 = 0;
      }
      fVar15 = ABS((float10)(unkuint10)
                            (~(ulonglong)((bVar6 & 0x7f) == bVar7) &
                            (-(ulonglong)(uVar13 + 1 == 0) << 0x3f | uVar13 + 1 >> 1)));
      fVar16 = -fVar15;
      goto LAB_14002674a;
    }
    fVar15 = (float10)CONCAT28(uStack_1e0 - (short)iVar9,local_1e8);
  }
LAB_14002674e:
  fVar16 = (local_3c * local_60 - local_48 * local_54) / fVar17;
  local_168 = SUB108(fVar16,0);
  uStack_160 = (ushort)((unkuint10)fVar16 >> 0x40);
  if ((NAN(fVar16)) ||
     (0x7ffe < (ulonglong)(uStack_160 & 0x7fff) &&
      (ulonglong)(local_168 < 0x8000000000000000) <= (ulonglong)(uStack_160 & 0x7fff) - 0x7fff))
  goto joined_r0x000140026d25;
  uVar14 = uStack_160 & 0x7fff;
  bStack_35f = (byte)((unkuint10)fVar16 >> 0x48);
  if ((uStack_160 & 0x7fff) == 0) {
    uVar8 = uStack_160 << 1 | (ushort)((unkuint10)fVar16 >> 0x30) >> 0xf;
    lVar5 = 0x3f;
    if (local_168 * 2 != 0) {
      for (; local_168 * 2 >> lVar5 == 0; lVar5 = lVar5 + -1) {
      }
    }
    lVar1 = 0x3f;
    if (uVar8 != 0) {
      for (; uVar8 >> lVar1 == 0; lVar1 = lVar1 + -1) {
      }
    }
    uVar14 = (uint)lVar1 ^ 0x3f;
    if (uVar8 == 0) {
      uVar14 = ((uint)lVar5 ^ 0x3f) + 0x40;
    }
    uVar14 = 0x40 - uVar14;
    if (0 < iVar9) goto LAB_1400267c0;
LAB_14002683e:
    if ((int)uVar3 <= (int)(0x7ffe - uVar14)) {
      if (uVar14 - iVar9 == 0 || (int)uVar14 < iVar9) {
        uVar13 = (ulonglong)CONCAT22(uStack_15e,uStack_160) << (bVar2 & 0x3f) |
                 local_168 >> 0x40 - (bVar2 & 0x3f);
        local_168 = local_168 << (bVar2 & 0x3f);
        if ((uVar3 & 0x40) == 0) {
          uVar11 = local_168;
        }
        else {
          uVar11 = 0;
          uVar13 = local_168;
        }
        fVar16 = (float10)CONCAT28(uStack_160 & 0x8000 | (ushort)uVar13,uVar11);
        goto joined_r0x000140026d25;
      }
      if ((int)uVar14 < 1) {
        bVar2 = 1 - (char)uVar14;
        lVar5 = 0;
        if ((bVar2 & 0x40) == 0) {
          lVar5 = local_168 << (bVar2 & 0x3f);
        }
        fVar16 = (float10)CONCAT28((ushort)(uVar14 - iVar9) | uStack_160 & 0x8000,lVar5);
        goto joined_r0x000140026d25;
      }
      fVar16 = (float10)CONCAT28((short)uVar3 + uStack_160,local_168);
      goto joined_r0x000140026982;
    }
    fVar16 = (float10)INFINITY;
    if ((bStack_35f & 0x80) != 0) {
      fVar16 = (float10)-INFINITY;
    }
  }
  else {
    if (iVar9 < 1) goto LAB_14002683e;
LAB_1400267c0:
    if (iVar9 < (int)uVar14) {
      fVar16 = (float10)CONCAT28(uStack_160 - (short)iVar9,local_168);
joined_r0x000140026d25:
      if (!NAN(fVar15)) goto LAB_140026d2b;
    }
    else {
      if ((int)uVar3 < (int)(-0x40 - uVar14)) {
        fVar16 = (float10)((unkuint10)(uStack_160 & 0x8000) << 0x40);
      }
      else {
        iVar10 = (iVar9 - uVar14) + 1;
        if (iVar9 < iVar10) {
          iVar10 = iVar9;
        }
        bVar2 = 0;
        for (uVar13 = (ulonglong)CONCAT22(uStack_15e,uStack_160) | 0x10000; (uVar13 & 1) == 0;
            uVar13 = uVar13 >> 1 | 0x8000000000000000) {
          bVar2 = bVar2 + 1;
        }
        bVar2 = bVar2 | 0x40;
        lVar5 = 0;
        if (local_168 != 0) {
          for (; (local_168 >> lVar5 & 1) == 0; lVar5 = lVar5 + 1) {
          }
        }
        if (local_168 != 0) {
          bVar2 = (byte)lVar5;
        }
        bVar7 = (char)iVar10 - 1;
        uVar13 = local_168 >> (bVar7 & 0x3f) | 0L << 0x40 - (bVar7 & 0x3f);
        if ((bVar7 & 0x40) != 0) {
          uVar13 = 0;
        }
        fVar16 = ABS((float10)(unkuint10)
                              (~(ulonglong)((bVar7 & 0x7f) == bVar2) &
                              (-(ulonglong)(uVar13 + 1 == 0) << 0x3f | uVar13 + 1 >> 1)));
        if ((bStack_35f & 0x80) != 0) {
          fVar16 = -fVar16;
        }
      }
joined_r0x000140026982:
      if (!NAN(fVar15)) {
LAB_140026d2b:
        pfVar4 = &local_408;
        goto LAB_140026d39;
      }
    }
    pfVar4 = &local_408;
    if (NAN(fVar16)) {
      fVar18 = (float10)0;
      bStack_32f = (byte)((unkuint10)local_3c >> 0x48);
      if (((fVar17 != fVar18) || (NAN(fVar17) || NAN(fVar18))) || (NAN(local_60) && NAN(local_48)))
      {
        uStack_e0 = (ushort)((unkuint10)local_48 >> 0x40);
        local_e8 = SUB108(local_48,0);
        uStack_e0 = uStack_e0 & 0x7fff;
        uStack_d0 = (ushort)((unkuint10)local_60 >> 0x40);
        local_d8 = SUB108(local_60,0);
        uStack_c0 = (ushort)((unkuint10)local_3c >> 0x40);
        local_c8 = SUB108(local_3c,0);
        uStack_b0 = (ushort)((unkuint10)local_54 >> 0x40);
        local_b8 = SUB108(local_54,0);
        if (((uStack_e0 != 0x7fff || local_e8 != 0x8000000000000000) &&
            (local_d8 != 0x8000000000000000 || (uStack_d0 & 0x7fff) != 0x7fff)) ||
           ((0x7ffe < (ulonglong)(uStack_c0 & 0x7fff) &&
             (ulonglong)(local_c8 < 0x8000000000000000) <= (ulonglong)(uStack_c0 & 0x7fff) - 0x7fff
            || (0x7ffe < (ulonglong)(uStack_b0 & 0x7fff) &&
                (ulonglong)(local_b8 < 0x8000000000000000) <=
                (ulonglong)(uStack_b0 & 0x7fff) - 0x7fff)))) {
          if (0x7ffe < (ulonglong)uStack_e0 &&
              (ulonglong)(local_e8 < 0x8000000000000000) <= (ulonglong)uStack_e0 - 0x7fff ||
              iVar12 != 0x7fffffff) goto LAB_140026cb7;
          if (0x7ffe < (ulonglong)(uStack_d0 & 0x7fff) &&
              (ulonglong)(local_d8 < 0x8000000000000000) <= (ulonglong)(uStack_d0 & 0x7fff) - 0x7fff
             ) goto LAB_140026d39;
          fVar17 = fVar18;
          if (local_c8 == 0x8000000000000000 && (uStack_c0 & 0x7fff) == 0x7fff) {
            fVar17 = (float10)1;
          }
          if ((bStack_32f & 0x80) != 0) {
            fVar17 = -fVar17;
          }
          fVar16 = fVar18;
          if (local_b8 == 0x8000000000000000 && (uStack_b0 & 0x7fff) == 0x7fff) {
            fVar16 = (float10)1;
          }
          bStack_33f = (byte)((unkuint10)local_54 >> 0x48);
          if ((bStack_33f & 0x80) != 0) {
            fVar16 = -fVar16;
          }
          fVar15 = (local_60 * fVar16 + local_48 * fVar17) * fVar18;
          local_60 = local_60 * fVar17 - local_48 * fVar16;
        }
        else {
          fVar17 = fVar18;
          if (uStack_e0 == 0x7fff && local_e8 == 0x8000000000000000) {
            fVar17 = (float10)1;
          }
          bStack_30f = (byte)((unkuint10)local_48 >> 0x48);
          if ((bStack_30f & 0x80) != 0) {
            fVar17 = -fVar17;
          }
          if (local_d8 == 0x8000000000000000 && (uStack_d0 & 0x7fff) == 0x7fff) {
            fVar18 = (float10)1;
          }
          bStack_31f = (byte)((unkuint10)local_60 >> 0x48);
          if ((bStack_31f & 0x80) != 0) {
            fVar18 = -fVar18;
          }
          local_60 = (float10)INFINITY;
          fVar15 = (fVar17 * local_3c - fVar18 * local_54) * local_60;
          fVar18 = fVar18 * local_3c - fVar17 * local_54;
        }
      }
      else {
        fVar18 = (float10)INFINITY;
        if ((bStack_32f & 0x80) != 0) {
          fVar18 = (float10)-INFINITY;
        }
        fVar15 = local_48 * fVar18;
      }
      fVar16 = fVar18 * local_60;
      pfVar4 = &local_308;
      goto LAB_140026d39;
    }
  }
LAB_140026cb7:
  pfVar4 = &local_408;
LAB_140026d39:
  *pfVar4 = fVar16;
  param_1->real = fVar15;
  param_1->imag = fVar16;
  return (char)param_1;
}

