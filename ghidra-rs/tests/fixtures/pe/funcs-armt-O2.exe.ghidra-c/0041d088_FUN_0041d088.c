
void FUN_0041d088(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 uint param_6,uint param_7,uint param_8,uint param_9,uint param_10)

{
  ulonglong uVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  longlong lVar7;
  int iVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  int iVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  uint uVar26;
  uint uVar27;
  uint uVar28;
  uint uVar29;
  uint uVar30;
  uint uVar31;
  uint uVar32;
  uint uVar33;
  uint uVar34;
  int iVar35;
  uint uVar36;
  uint uVar37;
  uint uVar38;
  bool bVar39;
  bool bVar40;
  bool bVar41;
  bool bVar42;
  bool bVar43;
  bool bVar44;
  byte in_Q;
  uint in_cpsr;
  uint local_c8;
  uint local_c4;
  uint local_ac;
  uint local_a0;
  uint local_9c;
  uint local_98;
  uint local_90;
  uint local_8c;
  uint local_88 [4];
  undefined4 local_78;
  undefined4 uStack_74;
  undefined4 local_70;
  undefined4 uStack_6c;
  undefined4 local_68;
  undefined4 uStack_64;
  undefined4 local_60;
  undefined4 uStack_5c;
  uint local_58 [13];
  
  uVar9 = 0x7fff;
  uVar10 = (param_6 & 0x7fffffff) >> 0x10;
  local_58[3] = param_10 & 0xffff;
  local_a0 = param_6 & 0xffff;
  uVar24 = (param_10 ^ param_6) & 0x80000000;
  local_98 = param_5;
  uVar32 = (param_10 & 0x7fffffff) >> 0x10;
  local_9c = 0;
  bVar40 = 0xffff8001 < uVar10 - 0x7fff;
  if (bVar40) {
    uVar9 = uVar32 - 0x7fff;
  }
  if (!bVar40 || uVar9 < 0xffff8002) {
    uVar9 = param_6 & 0x7fffffff;
    if (0x7ffeffff < uVar9 &&
        (uint)(-param_5 < (uint)(-param_4 < (uint)(param_3 == 0))) <= 0x7fff0000 - uVar9) {
      uVar24 = param_6 | 0x8000;
      goto LAB_0041da8e;
    }
    uVar23 = param_10 & 0x7fffffff;
    if (0x7ffeffff < uVar23 &&
        (uint)(-param_9 < (uint)(-param_8 < (uint)(param_7 == 0))) <= 0x7fff0000 - uVar23) {
      uVar24 = param_10 | 0x8000;
      param_5 = param_9;
      param_4 = param_8;
      param_3 = param_7;
      goto LAB_0041da8e;
    }
    if ((uVar9 == 0x7fff0000 && param_4 == 0) && (param_3 == 0 && param_5 == 0)) {
      if ((uVar23 == 0x7fff0000 && param_8 == 0) && (param_7 == 0 && param_9 == 0)) {
LAB_0041d81c:
        uVar24 = 0x7fff8000;
      }
      else {
LAB_0041d960:
        uVar24 = uVar24 | 0x7fff0000;
      }
    }
    else if ((uVar23 != 0x7fff0000 || param_8 != 0) || (param_7 != 0 || param_9 != 0)) {
      if ((param_4 != 0 || uVar9 != 0) || (param_3 != 0 || param_5 != 0)) {
        if ((uVar23 != 0 || param_8 != 0) || (param_7 != 0 || param_9 != 0)) {
          local_9c = 0;
          if (uVar9 < 0x10000) {
            local_58[8] = param_3;
            local_58[6] = 0;
            local_58[7] = 0;
            iVar8 = LZCOUNT(param_5) + 0x20;
            local_58[4] = 0;
            local_58[5] = 0;
            local_58[9] = param_4;
            local_58[10] = param_5;
            iVar13 = LZCOUNT(param_3) + 0x20;
            local_58[0xb] = local_a0;
            if (local_a0 != 0) {
              iVar8 = LZCOUNT(local_a0);
            }
            if (param_4 != 0) {
              iVar13 = LZCOUNT(param_4);
            }
            if (local_a0 == 0 && param_5 == 0) {
              iVar8 = iVar13 + 0x40;
            }
            uVar9 = iVar8 - 0xf;
            uVar26 = uVar9 & 0x1f;
            iVar8 = -(uVar9 >> 3 & 0xc);
            uVar19 = *(uint *)((int)local_88 + iVar8 + 0x58);
            uVar28 = *(uint *)((int)local_88 + iVar8 + 0x50);
            uVar20 = *(uint *)((int)local_88 + iVar8 + 0x54);
            uVar14 = uVar26 ^ 0x1f;
            local_a0 = *(int *)((int)local_88 + iVar8 + 0x5c) << uVar26 | (uVar19 >> 1) >> uVar14;
            param_5 = uVar19 << uVar26 | (uVar20 >> 1) >> uVar14;
            param_4 = uVar20 << uVar26 | (uVar28 >> 1) >> uVar14;
            param_3 = uVar28 << uVar26;
            local_9c = 1 - (uVar9 & 0xff);
          }
          local_ac = param_4;
          local_90 = param_3;
          if (0xffff < uVar23) {
            local_98 = param_5;
            goto LAB_0041d122;
          }
          local_58[0] = param_7;
          local_60 = 0;
          uStack_5c = 0;
          local_68 = 0;
          uStack_64 = 0;
          local_58[1] = param_8;
          local_58[2] = param_9;
          iVar8 = LZCOUNT(param_9) + 0x20;
          iVar13 = LZCOUNT(param_7) + 0x20;
          if (local_58[3] != 0) {
            iVar8 = LZCOUNT(local_58[3]);
          }
          if (param_8 != 0) {
            iVar13 = LZCOUNT(param_8);
          }
          if (local_58[3] == 0 && param_9 == 0) {
            iVar8 = iVar13 + 0x40;
          }
          uVar9 = iVar8 - 0xf;
          uVar19 = uVar9 & 0x1f;
          iVar8 = -(uVar9 >> 3 & 0xc);
          uVar14 = uVar19 ^ 0x1f;
          local_8c = *(uint *)((int)local_88 + iVar8 + 0x30);
          uVar23 = *(uint *)((int)local_88 + iVar8 + 0x34);
          uVar20 = *(uint *)((int)local_88 + iVar8 + 0x38);
          local_9c = local_9c + (uVar9 & 0xff) + -1;
          local_58[3] = (uVar20 >> 1) >> uVar14 | *(int *)((int)local_88 + iVar8 + 0x3c) << uVar19;
          param_9 = uVar20 << uVar19 | (uVar23 >> 1) >> uVar14;
          param_8 = uVar23 << uVar19 | (local_8c >> 1) >> uVar14;
          local_8c = local_8c << uVar19;
          local_98 = param_5;
          goto LAB_0041d124;
        }
        goto LAB_0041d960;
      }
      if ((uVar23 == 0 && param_8 == 0) && (param_7 == 0 && param_9 == 0)) goto LAB_0041d81c;
    }
    param_3 = 0;
    param_4 = 0;
    param_5 = 0;
    goto LAB_0041da8e;
  }
  local_ac = param_4;
  local_90 = param_3;
LAB_0041d122:
  local_8c = param_7;
LAB_0041d124:
  uVar37 = param_8 >> 0x11 | param_9 << 0xf;
  uVar23 = 0xf9de6484 - uVar37;
  local_58[3] = local_58[3] | 0x10000;
  uVar34 = local_58[3] << 0xf | param_9 >> 0x11;
  uVar19 = (0x7504f333 - uVar34) - (uint)(0xf9de6484 < uVar37);
  lVar3 = (ulonglong)uVar34 * (ulonglong)uVar23 + ((ulonglong)uVar37 * (ulonglong)uVar23 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar14 = (uint)((ulonglong)uVar37 * (ulonglong)uVar19 >> 0x20);
  bVar40 = CARRY4((uint)lVar3,(uint)((ulonglong)uVar37 * (ulonglong)uVar19));
  lVar3 = (ulonglong)uVar34 * (ulonglong)uVar19 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar14) || CARRY4(uVar9 + uVar14,(uint)bVar40),
                   uVar9 + uVar14 + (uint)bVar40);
  iVar8 = (int)lVar3;
  uVar9 = -iVar8;
  uVar20 = -(uint)(iVar8 != 0) - (int)((ulonglong)lVar3 >> 0x20);
  lVar3 = (ulonglong)uVar9 * (ulonglong)uVar19;
  uVar14 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar4 = (ulonglong)uVar20 * (ulonglong)uVar23 + ((ulonglong)uVar9 * (ulonglong)uVar23 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar5 = ((ulonglong)uVar20 * (ulonglong)uVar19 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar14) ||
                   CARRY4(uVar9 + uVar14,(uint)CARRY4((uint)lVar3,(uint)lVar4)),
                   (int)((ulonglong)(lVar3 + lVar4) >> 0x20))) * 2;
  uVar23 = (uint)(lVar3 + lVar4) >> 0x1f | (uint)lVar5;
  uVar14 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar19 = (uint)((ulonglong)uVar23 * (ulonglong)uVar34 >> 0x20);
  lVar3 = (ulonglong)uVar14 * (ulonglong)uVar37 + ((ulonglong)uVar23 * (ulonglong)uVar37 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar3 >> 0x20);
  bVar40 = CARRY4((uint)((ulonglong)uVar23 * (ulonglong)uVar34),(uint)lVar3);
  lVar3 = (ulonglong)uVar14 * (ulonglong)uVar34 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar19) || CARRY4(uVar9 + uVar19,(uint)bVar40),
                   uVar9 + uVar19 + bVar40);
  iVar8 = (int)lVar3;
  uVar9 = -iVar8;
  uVar20 = -(uint)(iVar8 != 0) - (int)((ulonglong)lVar3 >> 0x20);
  lVar3 = (ulonglong)uVar23 * (ulonglong)uVar20;
  uVar19 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar4 = (ulonglong)uVar14 * (ulonglong)uVar9 + ((ulonglong)uVar23 * (ulonglong)uVar9 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar5 = ((ulonglong)uVar14 * (ulonglong)uVar20 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar19) ||
                   CARRY4(uVar9 + uVar19,(uint)CARRY4((uint)lVar3,(uint)lVar4)),
                   (int)((ulonglong)(lVar3 + lVar4) >> 0x20))) * 2;
  uVar23 = (uint)(lVar3 + lVar4) >> 0x1f | (uint)lVar5;
  uVar19 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar14 = (uint)((ulonglong)uVar23 * (ulonglong)uVar34 >> 0x20);
  lVar3 = (ulonglong)uVar19 * (ulonglong)uVar37 + ((ulonglong)uVar23 * (ulonglong)uVar37 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar3 >> 0x20);
  bVar40 = CARRY4((uint)((ulonglong)uVar23 * (ulonglong)uVar34),(uint)lVar3);
  lVar3 = (ulonglong)uVar19 * (ulonglong)uVar34 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar14) || CARRY4(uVar9 + uVar14,(uint)bVar40),
                   uVar9 + uVar14 + bVar40);
  iVar8 = (int)lVar3;
  uVar9 = -iVar8;
  uVar20 = -(uint)(iVar8 != 0) - (int)((ulonglong)lVar3 >> 0x20);
  lVar3 = (ulonglong)uVar23 * (ulonglong)uVar20;
  uVar14 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar4 = (ulonglong)uVar19 * (ulonglong)uVar9 + ((ulonglong)uVar23 * (ulonglong)uVar9 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar5 = ((ulonglong)uVar19 * (ulonglong)uVar20 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar14) ||
                   CARRY4(uVar9 + uVar14,(uint)CARRY4((uint)lVar3,(uint)lVar4)),
                   (int)((ulonglong)(lVar3 + lVar4) >> 0x20))) * 2;
  uVar23 = (uint)(lVar3 + lVar4) >> 0x1f | (uint)lVar5;
  uVar14 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar19 = (uint)((ulonglong)uVar23 * (ulonglong)uVar34 >> 0x20);
  lVar3 = (ulonglong)uVar14 * (ulonglong)uVar37 + ((ulonglong)uVar23 * (ulonglong)uVar37 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar3 >> 0x20);
  bVar40 = CARRY4((uint)((ulonglong)uVar23 * (ulonglong)uVar34),(uint)lVar3);
  lVar3 = (ulonglong)uVar14 * (ulonglong)uVar34 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar19) || CARRY4(uVar9 + uVar19,(uint)bVar40),
                   uVar9 + uVar19 + bVar40);
  iVar8 = (int)lVar3;
  uVar9 = -iVar8;
  uVar20 = -(uint)(iVar8 != 0) - (int)((ulonglong)lVar3 >> 0x20);
  lVar3 = (ulonglong)uVar23 * (ulonglong)uVar20;
  uVar19 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar4 = (ulonglong)uVar14 * (ulonglong)uVar9 + ((ulonglong)uVar23 * (ulonglong)uVar9 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar5 = ((ulonglong)uVar14 * (ulonglong)uVar20 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar19) ||
                   CARRY4(uVar9 + uVar19,(uint)CARRY4((uint)lVar3,(uint)lVar4)),
                   (int)((ulonglong)(lVar3 + lVar4) >> 0x20))) * 2;
  uVar23 = (uint)(lVar3 + lVar4) >> 0x1f | (uint)lVar5;
  uVar14 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar19 = (uint)((ulonglong)uVar23 * (ulonglong)uVar34 >> 0x20);
  lVar3 = (ulonglong)uVar14 * (ulonglong)uVar37 + ((ulonglong)uVar23 * (ulonglong)uVar37 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar3 >> 0x20);
  bVar40 = CARRY4((uint)((ulonglong)uVar23 * (ulonglong)uVar34),(uint)lVar3);
  lVar3 = (ulonglong)uVar14 * (ulonglong)uVar34 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar19) || CARRY4(uVar9 + uVar19,(uint)bVar40),
                   uVar9 + uVar19 + bVar40);
  iVar8 = (int)lVar3;
  uVar9 = -iVar8;
  uVar19 = -(uint)(iVar8 != 0) - (int)((ulonglong)lVar3 >> 0x20);
  lVar4 = (ulonglong)uVar14 * (ulonglong)uVar9 + ((ulonglong)uVar23 * (ulonglong)uVar9 >> 0x20);
  uVar20 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar3 = (ulonglong)uVar23 * (ulonglong)uVar19;
  uVar9 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar5 = ((ulonglong)uVar14 * (ulonglong)uVar19 +
          (ulonglong)
          CONCAT14(CARRY4(uVar20,uVar9) ||
                   CARRY4(uVar20 + uVar9,(uint)CARRY4((uint)lVar3,(uint)lVar4)),
                   (int)((ulonglong)(lVar4 + lVar3) >> 0x20))) * 2;
  uVar9 = (uint)(lVar4 + lVar3) >> 0x1f | (uint)lVar5;
  uVar33 = uVar9 - 1;
  uVar16 = (int)((ulonglong)lVar5 >> 0x20) - (uint)(uVar9 == 0);
  uVar1 = (ulonglong)uVar33 * (ulonglong)uVar37;
  uVar14 = (uint)(uVar1 >> 0x20);
  uVar19 = param_8 << 0xf | local_8c >> 0x11;
  uVar9 = (uint)((ulonglong)uVar16 * (ulonglong)uVar19 >> 0x20);
  uVar2 = (ulonglong)uVar33 * (ulonglong)uVar19;
  uVar23 = (uint)(uVar2 >> 0x20);
  lVar4 = (ulonglong)uVar16 * (ulonglong)uVar19 + ((ulonglong)uVar14 << 0x20 | uVar1 & 0xffffffff);
  uVar20 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar21 = local_8c << 0xf;
  uVar9 = (uint)(CARRY4(uVar14,uVar9) ||
                CARRY4(uVar14 + uVar9,
                       (uint)CARRY4((uint)((ulonglong)uVar16 * (ulonglong)uVar19),(uint)uVar1)));
  local_c8 = (uint)((ulonglong)uVar16 * (ulonglong)uVar21);
  lVar5 = (ulonglong)uVar16 * (ulonglong)uVar21 + ((ulonglong)uVar23 << 0x20 | uVar2 & 0xffffffff);
  uVar26 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar3 = (ulonglong)uVar33 * (ulonglong)uVar34;
  uVar19 = (uint)((ulonglong)lVar3 >> 0x20);
  local_c4 = (uint)((ulonglong)uVar16 * (ulonglong)uVar21 >> 0x20);
  bVar40 = CARRY4(uVar23,local_c4) || CARRY4(uVar23 + local_c4,(uint)CARRY4(local_c8,(uint)uVar2));
  uVar23 = (uint)bVar40;
  lVar6 = lVar4 + (ulonglong)CONCAT14(bVar40,uVar26);
  uVar14 = (uint)lVar6;
  bVar41 = CARRY4(uVar20,uVar23) || CARRY4(uVar20 + uVar23,(uint)CARRY4((uint)lVar4,uVar26));
  uVar23 = (uint)((ulonglong)lVar6 >> 0x20);
  lVar4 = (ulonglong)uVar16 * (ulonglong)uVar37 + lVar3;
  uVar20 = (uint)lVar4;
  uVar28 = uVar9 + bVar41;
  uVar29 = uVar23 + uVar20;
  uVar26 = uVar28 + CARRY4(uVar23,uVar20);
  bVar42 = CARRY4((uint)lVar5,(uint)((ulonglong)uVar33 * (ulonglong)uVar21 >> 0x20));
  bVar40 = CARRY4(uVar14,(uint)bVar42);
  iVar13 = uVar14 + bVar42;
  bVar42 = CARRY4(uVar29,(uint)bVar40);
  iVar35 = uVar29 + bVar40;
  uVar14 = (uint)((ulonglong)uVar16 * (ulonglong)uVar37 >> 0x20);
  lVar3 = (ulonglong)uVar16 * (ulonglong)uVar34 +
          (ulonglong)
          CONCAT14(CARRY4(uVar14,uVar19) ||
                   CARRY4(uVar14 + uVar19,
                          (uint)CARRY4((uint)((ulonglong)uVar16 * (ulonglong)uVar37),(uint)lVar3)),
                   (int)((ulonglong)lVar4 >> 0x20));
  uVar29 = (uint)lVar3;
  uVar37 = in_cpsr | (uint)(byte)(bVar42 << 2 | in_Q) << 0x1b;
  bVar39 = (uVar37 >> 0x1d & 1) != 0;
  iVar8 = uVar29 + uVar26 + bVar39;
  uVar14 = -iVar13;
  bVar40 = (uint)-iVar35 < (uint)(iVar13 == 0);
  uVar21 = -(uint)(iVar13 != 0) - iVar35;
  uVar19 = -(uint)!bVar40 - iVar8;
  uVar23 = -(uint)((uint)bVar40 <= (uint)-iVar8) -
           ((int)((ulonglong)lVar3 >> 0x20) +
           (uint)CARRY4(uVar9,(uint)bVar41) + (uint)CARRY4(uVar28,(uint)CARRY4(uVar23,uVar20)) +
           (uint)CARRY4(uVar26,(uint)bVar42) +
           (uint)(CARRY4(uVar29,uVar26) || CARRY4(uVar29 + uVar26,(uint)bVar39)));
  uVar1 = (ulonglong)uVar19 * (ulonglong)uVar33;
  uVar34 = (uint)(uVar1 >> 0x20);
  uVar2 = (ulonglong)uVar23 * (ulonglong)uVar33;
  uVar9 = (uint)(uVar2 >> 0x20);
  lVar3 = (ulonglong)uVar19 * (ulonglong)uVar16 + ((ulonglong)uVar9 << 0x20 | uVar2 & 0xffffffff);
  uVar29 = (uint)lVar3;
  uVar20 = (uint)((ulonglong)uVar19 * (ulonglong)uVar16 >> 0x20);
  lVar6 = (ulonglong)uVar23 * (ulonglong)uVar16 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar20) ||
                   CARRY4(uVar9 + uVar20,
                          (uint)CARRY4((uint)((ulonglong)uVar19 * (ulonglong)uVar16),(uint)uVar2)),
                   (int)((ulonglong)lVar3 >> 0x20));
  uVar26 = (uint)lVar6;
  lVar3 = (ulonglong)uVar21 * (ulonglong)uVar16 + ((ulonglong)uVar34 << 0x20 | uVar1 & 0xffffffff);
  uVar28 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar9 = (uint)((ulonglong)uVar21 * (ulonglong)uVar16 >> 0x20);
  uVar2 = (ulonglong)uVar21 * (ulonglong)uVar33;
  uVar19 = (uint)(uVar2 >> 0x20);
  lVar4 = (ulonglong)uVar14 * (ulonglong)uVar16 + ((ulonglong)uVar19 << 0x20 | uVar2 & 0xffffffff);
  uVar20 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar23 = (uint)((ulonglong)uVar14 * (ulonglong)uVar16 >> 0x20);
  uVar9 = (uint)(CARRY4(uVar34,uVar9) ||
                CARRY4(uVar34 + uVar9,
                       (uint)CARRY4((uint)((ulonglong)uVar21 * (ulonglong)uVar16),(uint)uVar1)));
  bVar40 = CARRY4(uVar23,uVar19) ||
           CARRY4(uVar23 + uVar19,
                  (uint)CARRY4((uint)((ulonglong)uVar14 * (ulonglong)uVar16),(uint)uVar2));
  uVar23 = (uint)bVar40;
  lVar5 = lVar3 + (ulonglong)CONCAT14(bVar40,uVar20);
  uVar19 = (uint)lVar5;
  bVar39 = CARRY4(uVar28,uVar23) || CARRY4(uVar28 + uVar23,(uint)CARRY4((uint)lVar3,uVar20));
  uVar23 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar16 = uVar9 + bVar39;
  uVar28 = uVar23 + uVar29;
  uVar21 = uVar16 + uVar26 + (uint)CARRY4(uVar23,uVar29);
  bVar42 = CARRY4((uint)lVar4,(uint)((ulonglong)uVar14 * (ulonglong)uVar33 >> 0x20));
  bVar40 = CARRY4(uVar19,(uint)bVar42);
  uVar19 = uVar19 + bVar42;
  bVar42 = CARRY4(uVar28,(uint)bVar40);
  uVar28 = uVar28 + bVar40;
  uVar14 = uVar21 + bVar42;
  uVar20 = uVar19 - 2;
  bVar40 = uVar28 < (1 < uVar19);
  uVar22 = uVar28 - (1 >= uVar19);
  uVar27 = uVar14 - (uVar28 == 0 && !bVar40);
  uVar17 = ((int)((ulonglong)lVar6 >> 0x20) +
            (uint)CARRY4(uVar9,(uint)bVar39) + (uint)CARRY4(uVar16,(uint)CARRY4(uVar23,uVar29)) +
            (uint)(CARRY4(uVar16,uVar26) || CARRY4(uVar16 + uVar26,(uint)CARRY4(uVar23,uVar29))) +
           (uint)CARRY4(uVar21,(uint)bVar42)) -
           (uint)(uVar14 == 0 && (uVar28 != 0 || bVar40) <= uVar14);
  uVar33 = local_ac >> 0x1e | local_98 << 2;
  uVar15 = local_ac << 2 | local_90 >> 0x1e;
  uVar14 = (uint)((ulonglong)uVar15 * (ulonglong)uVar17 >> 0x20);
  uVar25 = local_a0 << 2 | local_98 >> 0x1e | 0x40000;
  uVar1 = (ulonglong)uVar22 * (ulonglong)uVar25;
  uVar9 = (uint)(uVar1 >> 0x20);
  lVar4 = (ulonglong)uVar15 * (ulonglong)uVar17 + ((ulonglong)uVar9 << 0x20 | uVar1 & 0xffffffff);
  uVar23 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar9 = (uint)(CARRY4(uVar9,uVar14) ||
                CARRY4(uVar9 + uVar14,
                       (uint)CARRY4((uint)((ulonglong)uVar15 * (ulonglong)uVar17),(uint)uVar1)));
  lVar3 = (ulonglong)uVar27 * (ulonglong)uVar33;
  uVar14 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar28 = (uint)(lVar4 + lVar3);
  bVar39 = CARRY4(uVar23,uVar14) || CARRY4(uVar23 + uVar14,(uint)CARRY4((uint)lVar4,(uint)lVar3));
  uVar16 = (uint)((ulonglong)(lVar4 + lVar3) >> 0x20);
  bVar40 = (uVar37 & 0x20000000) != 0 || bVar39;
  uVar11 = (uint)((ulonglong)uVar25 * (ulonglong)uVar17);
  uVar30 = local_90 << 2;
  uVar19 = uVar9 + uVar11 + (uint)bVar40;
  uVar1 = (ulonglong)uVar22 * (ulonglong)uVar15;
  uVar23 = (uint)(uVar1 >> 0x20);
  uVar26 = (uint)((ulonglong)uVar20 * (ulonglong)uVar33 >> 0x20);
  lVar5 = (ulonglong)uVar20 * (ulonglong)uVar33 + ((ulonglong)uVar23 << 0x20 | uVar1 & 0xffffffff);
  uVar14 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar3 = (ulonglong)uVar27 * (ulonglong)uVar30;
  uVar21 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar23 = (uint)(CARRY4(uVar26,uVar23) ||
                 CARRY4(uVar26 + uVar23,
                        (uint)CARRY4((uint)((ulonglong)uVar20 * (ulonglong)uVar33),(uint)uVar1)));
  bVar42 = CARRY4(uVar14,uVar21) || CARRY4(uVar14 + uVar21,(uint)CARRY4((uint)lVar5,(uint)lVar3));
  uVar26 = (uint)((ulonglong)(lVar5 + lVar3) >> 0x20);
  uVar14 = (uint)CARRY4(uVar23,(uint)bVar42);
  bVar42 = ((uVar37 & 0x20000000) != 0 || bVar39) || bVar42;
  bVar41 = CARRY4(uVar28,uVar23) || CARRY4(uVar28 + uVar23,(uint)bVar42);
  uVar28 = uVar28 + uVar23 + (uint)bVar42;
  bVar42 = CARRY4(uVar16,uVar14) || CARRY4(uVar16 + uVar14,(uint)bVar41);
  uVar16 = uVar16 + uVar14 + (uint)bVar41;
  uVar36 = (uint)((ulonglong)uVar27 * (ulonglong)uVar25 >> 0x20);
  uVar38 = uVar19 + bVar42;
  uVar1 = (ulonglong)uVar33 * (ulonglong)uVar17;
  uVar34 = (uint)(uVar1 >> 0x20);
  lVar6 = (ulonglong)uVar27 * (ulonglong)uVar25 + ((ulonglong)uVar34 << 0x20 | uVar1 & 0xffffffff);
  uVar12 = (uint)((ulonglong)lVar6 >> 0x20);
  lVar4 = lVar6 + CONCAT44(uVar38,uVar16);
  uVar21 = (uint)lVar4;
  uVar29 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar4 = (ulonglong)uVar30 * (ulonglong)uVar17;
  uVar31 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar2 = (ulonglong)uVar22 * (ulonglong)uVar33;
  uVar23 = (uint)(uVar2 >> 0x20);
  lVar7 = (ulonglong)uVar20 * (ulonglong)uVar25 + ((ulonglong)uVar23 << 0x20 | uVar2 & 0xffffffff);
  uVar14 = (uint)((ulonglong)lVar7 >> 0x20);
  uVar33 = (uint)((ulonglong)uVar20 * (ulonglong)uVar25 >> 0x20);
  uVar37 = (uint)((ulonglong)uVar27 * (ulonglong)uVar15 >> 0x20);
  uVar23 = (uint)(CARRY4(uVar23,uVar33) ||
                 CARRY4(uVar23 + uVar33,
                        (uint)CARRY4((uint)uVar2,(uint)((ulonglong)uVar20 * (ulonglong)uVar25))));
  bVar41 = CARRY4(uVar14,uVar31) || CARRY4(uVar14 + uVar31,(uint)CARRY4((uint)lVar4,(uint)lVar7));
  uVar33 = (uint)((ulonglong)(lVar7 + lVar4) >> 0x20);
  uVar14 = uVar23 + bVar41;
  bVar43 = CARRY4(uVar33,uVar37) ||
           CARRY4(uVar33 + uVar37,
                  (uint)CARRY4((uint)((ulonglong)uVar27 * (ulonglong)uVar15),(uint)(lVar7 + lVar4)))
  ;
  lVar4 = (ulonglong)uVar27 * (ulonglong)uVar15 + lVar4 + lVar7;
  uVar18 = (uint)lVar4;
  uVar37 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar33 = uVar14 + bVar43;
  uVar31 = (uint)CARRY4(uVar23,(uint)bVar41) + (uint)CARRY4(uVar14,(uint)bVar43);
  local_98 = uVar28 + uVar37;
  bVar41 = CARRY4(uVar21,uVar33) || CARRY4(uVar21 + uVar33,(uint)CARRY4(uVar28,uVar37));
  uVar21 = uVar21 + uVar33 + CARRY4(uVar28,uVar37);
  uVar28 = uVar31 + uVar29 + (uint)bVar41;
  uVar2 = (ulonglong)uVar22 * (ulonglong)uVar30;
  uVar14 = (uint)(uVar2 >> 0x20);
  uVar23 = (uint)((ulonglong)uVar20 * (ulonglong)uVar15 >> 0x20);
  uVar23 = (uint)(CARRY4(uVar23,uVar14) ||
                 CARRY4(uVar23 + uVar14,
                        (uint)CARRY4((uint)uVar2,(uint)((ulonglong)uVar20 * (ulonglong)uVar15))));
  bVar43 = CARRY4((uint)(lVar5 + lVar3),
                  (uint)((ulonglong)uVar20 * (ulonglong)uVar15 +
                         ((ulonglong)uVar14 << 0x20 | uVar2 & 0xffffffff) >> 0x20));
  uVar20 = uVar23 + uVar26 + (uint)bVar43;
  uVar23 = (uint)(CARRY4(uVar23,uVar26) || CARRY4(uVar23 + uVar26,(uint)bVar43));
  uVar14 = (uint)CARRY4(uVar23,(uint)CARRY4(uVar20,uVar18));
  bVar43 = CARRY4(local_98,uVar23) || CARRY4(local_98 + uVar23,(uint)CARRY4(uVar20,uVar18));
  local_98 = local_98 + uVar23 + CARRY4(uVar20,uVar18);
  bVar44 = CARRY4(uVar21,uVar14) || CARRY4(uVar21 + uVar14,(uint)bVar43);
  uVar21 = uVar21 + uVar14 + bVar43;
  uVar23 = uVar28 + bVar44;
  uVar9 = (uint)CARRY4(uVar9,(uint)bVar39) +
          (int)((ulonglong)uVar25 * (ulonglong)uVar17 >> 0x20) +
          (uint)(CARRY4(uVar9,uVar11) || CARRY4(uVar9 + uVar11,(uint)bVar40)) +
          (uint)CARRY4(uVar19,(uint)bVar42) +
          (uint)(CARRY4(uVar34,uVar36) ||
                CARRY4(uVar34 + uVar36,
                       (uint)CARRY4((uint)((ulonglong)uVar27 * (ulonglong)uVar25),(uint)uVar1))) +
          (uint)(CARRY4(uVar38,uVar12) || CARRY4(uVar38 + uVar12,(uint)CARRY4((uint)lVar6,uVar16)))
          + (uint)(CARRY4(uVar31,uVar29) || CARRY4(uVar31 + uVar29,(uint)bVar41)) +
          (uint)CARRY4(uVar28,(uint)bVar44);
  iVar8 = (uVar10 - uVar32) + local_9c;
  if (uVar9 < 0x20000) {
    uVar1 = (ulonglong)local_98 * (ulonglong)param_8;
    uVar32 = (uint)(uVar1 >> 0x20);
    uVar10 = (uint)((ulonglong)uVar21 * (ulonglong)local_8c >> 0x20);
    lVar3 = (ulonglong)uVar21 * (ulonglong)local_8c +
            ((ulonglong)uVar32 << 0x20 | uVar1 & 0xffffffff);
    uVar20 = (uint)lVar3;
    lVar3 = (ulonglong)local_98 * (ulonglong)param_9 + (ulonglong)uVar21 * (ulonglong)param_8 +
            (ulonglong)uVar23 * (ulonglong)local_8c +
            (ulonglong)
            CONCAT14(CARRY4(uVar10,uVar32) ||
                     CARRY4(uVar10 + uVar32,
                            (uint)CARRY4((uint)((ulonglong)uVar21 * (ulonglong)local_8c),(uint)uVar1
                                        )),(int)((ulonglong)lVar3 >> 0x20));
    uVar10 = (uint)lVar3;
    iVar13 = (int)((ulonglong)local_98 * (ulonglong)local_8c);
    uVar32 = (uint)((ulonglong)local_98 * (ulonglong)local_8c >> 0x20);
    iVar35 = uVar10 + CARRY4(uVar32,uVar20);
    bVar40 = -(uVar32 + uVar20) < (uint)(iVar13 == 0);
    uVar19 = -(uint)(iVar13 != 0) - (uVar32 + uVar20);
    uVar14 = -(uint)!bVar40 - iVar35;
    iVar35 = (local_90 * 0x20000 -
             (param_8 * uVar23 + uVar21 * param_9 + local_8c * uVar9 + local_98 * local_58[3] +
              (int)((ulonglong)lVar3 >> 0x20) + (uint)CARRY4(uVar10,(uint)CARRY4(uVar32,uVar20)))) -
             (uint)((uint)bVar40 <= (uint)-iVar35);
    iVar8 = iVar8 + -1;
    uVar10 = uVar23;
    uVar32 = uVar9;
    local_9c = uVar21;
    if (iVar8 < 0x4000) goto LAB_0041d6ce;
LAB_0041d7e4:
    uVar24 = uVar24 | 0x7fff0000;
  }
  else {
    uVar32 = uVar9 >> 1;
    uVar10 = (uint)((uVar9 & 1) != 0) << 0x1f | uVar23 >> 1;
    local_9c = uVar21 >> 1 | uVar23 * -0x80000000;
    local_98 = (uint)((uVar21 & 1) != 0) << 0x1f | local_98 >> 1;
    uVar1 = (ulonglong)local_98 * (ulonglong)param_8;
    uVar23 = (uint)(uVar1 >> 0x20);
    uVar14 = (uint)((ulonglong)local_9c * (ulonglong)local_8c >> 0x20);
    lVar3 = (ulonglong)local_9c * (ulonglong)local_8c +
            ((ulonglong)uVar23 << 0x20 | uVar1 & 0xffffffff);
    uVar26 = (uint)lVar3;
    lVar3 = (ulonglong)uVar10 * (ulonglong)local_8c + (ulonglong)local_9c * (ulonglong)param_8 +
            (ulonglong)local_98 * (ulonglong)param_9 +
            (ulonglong)
            CONCAT14(CARRY4(uVar23,uVar14) ||
                     CARRY4(uVar23 + uVar14,
                            (uint)CARRY4((uint)((ulonglong)local_9c * (ulonglong)local_8c),
                                         (uint)uVar1)),(int)((ulonglong)lVar3 >> 0x20));
    uVar23 = (uint)lVar3;
    iVar13 = (int)((ulonglong)local_98 * (ulonglong)local_8c);
    uVar20 = (uint)((ulonglong)local_98 * (ulonglong)local_8c >> 0x20);
    iVar35 = uVar23 + CARRY4(uVar26,uVar20);
    bVar40 = -(uVar26 + uVar20) < (uint)(iVar13 == 0);
    uVar19 = -(uint)(iVar13 != 0) - (uVar26 + uVar20);
    uVar14 = -(uint)!bVar40 - iVar35;
    iVar35 = (local_90 * 0x10000 -
             (local_9c * param_9 +
              param_8 * uVar10 + local_98 * local_58[3] + local_8c * (uVar9 >> 1) +
             (int)((ulonglong)lVar3 >> 0x20) + (uint)CARRY4(uVar23,(uint)CARRY4(uVar26,uVar20)))) -
             (uint)((uint)bVar40 <= (uint)-iVar35);
    if (0x3fff < iVar8) goto LAB_0041d7e4;
LAB_0041d6ce:
    uVar9 = -iVar13;
    if (-0x3fff < iVar8) {
      uVar20 = iVar35 << 1 | uVar14 >> 0x1f;
      uVar23 = uVar14 << 1 | uVar19 >> 0x1f;
      uVar14 = uVar19 << 1 | uVar9 >> 0x1f;
      uVar32 = uVar32 & 0xffff | (iVar8 + 0x3fff) * 0x10000;
      bVar40 = CARRY4(local_9c,(uint)(0xfffffffe < local_98));
      param_4 = local_9c + (0xfffffffe < local_98);
      param_3 = local_98 + 1;
      param_5 = uVar10 + bVar40;
      uVar9 = uVar32 + CARRY4(uVar10,(uint)bVar40);
      if (uVar20 <= local_58[3] &&
          (uint)(param_9 < uVar23 ||
                uVar23 - param_9 <
                (uint)(param_8 < uVar14 ||
                      uVar14 - param_8 < (uint)(local_8c <= (uint)(iVar13 * -2)))) <=
          uVar20 - local_58[3]) {
        param_3 = local_98;
        param_4 = local_9c;
        param_5 = uVar10;
        uVar9 = uVar32;
      }
      uVar24 = uVar24 | uVar9;
      goto LAB_0041da8e;
    }
    if (iVar8 + 0x3fff != 0) {
      uVar23 = 2 - iVar8;
      if (0x70 < (uVar23 & 0x7f)) {
        param_3 = 0;
        param_4 = 0;
        param_5 = 0;
        goto LAB_0041da8e;
      }
      local_70 = 0;
      uStack_6c = 0;
      local_78 = 0;
      uStack_74 = 0;
      uVar20 = iVar35 << 1 | uVar14 >> 0x1f;
      bVar40 = CARRY4(local_9c,(uint)(0xfffffffe < local_98));
      uVar14 = uVar14 << 1 | uVar19 >> 0x1f;
      uVar9 = uVar19 << 1 | uVar9 >> 0x1f;
      bVar42 = uVar20 < local_58[3];
      bVar39 = local_58[3] - uVar20 <
               (uint)(uVar14 < param_9 ||
                     param_9 - uVar14 <
                     (uint)(uVar9 < param_8 ||
                           param_8 - uVar9 < (uint)((uint)(iVar13 * -2) <= local_8c)));
      local_88[3] = uVar32 + CARRY4(uVar10,(uint)bVar40);
      if (bVar42 || bVar39) {
        local_88[3] = uVar32;
      }
      local_88[2] = uVar10 + bVar40;
      if (bVar42 || bVar39) {
        local_88[2] = uVar10;
      }
      uVar9 = (uVar23 & 0x7f) >> 5;
      local_88[1] = local_9c + (0xfffffffe < local_98);
      if (bVar42 || bVar39) {
        local_88[1] = local_9c;
      }
      local_88[0] = local_98 + 1;
      if (bVar42 || bVar39) {
        local_88[0] = local_98;
      }
      uVar23 = uVar23 & 0x1f;
      uVar10 = uVar23 ^ 0x1f;
      param_4 = local_88[uVar9 + 1] >> uVar23 | (local_88[uVar9 + 2] << 1) << uVar10;
      param_3 = local_88[uVar9] >> uVar23 | (local_88[uVar9 + 1] << 1) << uVar10;
      param_5 = local_88[uVar9 + 2] >> uVar23 | (local_88[uVar9 + 3] << 1) << uVar10;
      uVar9 = local_88[uVar9 + 3] >> uVar23 & 0xffff;
LAB_0041da88:
      uVar24 = uVar24 | uVar9;
      goto LAB_0041da8e;
    }
    uVar20 = iVar35 << 1 | uVar14 >> 0x1f;
    uVar14 = uVar14 << 1 | uVar19 >> 0x1f;
    uVar23 = uVar19 << 1 | uVar9 >> 0x1f;
    param_3 = local_98 + 1;
    bVar40 = CARRY4(local_9c,(uint)(0xfffffffe < local_98));
    param_4 = local_9c + (0xfffffffe < local_98);
    uVar9 = (uVar32 & 0xffff) + (uint)CARRY4(uVar10,(uint)bVar40);
    param_5 = uVar10 + bVar40;
    if (uVar20 < local_58[3] ||
        local_58[3] - uVar20 <
        (uint)(uVar14 < param_9 ||
              param_9 - uVar14 <
              (uint)(uVar23 < param_8 || param_8 - uVar23 < (uint)((uint)(iVar13 * -2) <= local_8c))
              )) {
      uVar9 = uVar32 & 0xffff;
      param_3 = local_98;
      param_4 = local_9c;
      param_5 = uVar10;
    }
    if (uVar9 < 0x10000) goto LAB_0041da88;
    uVar24 = uVar24 | 0x10000;
  }
  param_3 = 0;
  param_4 = 0;
  param_5 = 0;
LAB_0041da8e:
  *param_1 = param_3;
  param_1[1] = param_4;
  param_1[2] = param_5;
  param_1[3] = uVar24;
  return;
}

