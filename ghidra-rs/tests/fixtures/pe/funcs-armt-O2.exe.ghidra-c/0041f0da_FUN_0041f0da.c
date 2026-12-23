
void FUN_0041f0da(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 undefined4 param_6,uint param_7,uint param_8,uint param_9)

{
  ulonglong uVar1;
  ulonglong uVar2;
  longlong lVar3;
  ushort uVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  uint *puVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  int iVar17;
  uint uVar18;
  bool bVar19;
  uint local_38;
  uint local_34;
  ushort local_30;
  
  iVar17 = 0;
  uVar4 = (ushort)param_9 ^ (ushort)param_5;
  uVar12 = param_5 & 0x7fff;
  local_30 = uVar4 & 0x8000;
  uVar18 = param_9 & 0x7fff;
  uVar5 = uVar12 - 0x7fff & 0xffff;
  bVar19 = 0x8001 < uVar5;
  if (bVar19) {
    uVar5 = uVar18 - 0x7fff & 0xffff;
  }
  if (bVar19 && 0x8001 < uVar5) {
LAB_0041f25c:
    uVar16 = (uint)((ulonglong)param_3 * (ulonglong)param_7);
    uVar5 = (uint)((ulonglong)param_3 * (ulonglong)param_7 >> 0x20);
    uVar1 = (ulonglong)(param_8 | 0x80000000) * (ulonglong)param_3;
    uVar11 = (uint)uVar1;
    uVar2 = (ulonglong)(param_4 | 0x80000000) * (ulonglong)param_7;
    uVar15 = (uint)uVar2;
    uVar7 = uVar5 + uVar11;
    lVar3 = (ulonglong)(param_4 | 0x80000000) * (ulonglong)(param_8 | 0x80000000) + (uVar1 >> 0x20)
            + (uVar2 >> 0x20);
    uVar9 = (uint)lVar3;
    uVar5 = (uint)CARRY4(uVar5,uVar11);
    uVar11 = uVar7 + uVar15;
    iVar17 = uVar18 + uVar12 + iVar17;
    uVar12 = uVar5 + uVar9 + (uint)CARRY4(uVar7,uVar15);
    uVar5 = (int)((ulonglong)lVar3 >> 0x20) +
            (uint)(CARRY4(uVar5,uVar9) || CARRY4(uVar5 + uVar9,(uint)CARRY4(uVar7,uVar15)));
    uVar18 = iVar17 - 0x3fff;
    if ((int)uVar5 < 0) {
      uVar18 = iVar17 - 0x3ffe;
      if ((int)uVar18 < 0x7fff) goto LAB_0041f2dc;
LAB_0041f2bc:
      local_38 = 0;
      local_34 = 0x80000000;
      goto LAB_0041f2c2;
    }
    uVar7 = uVar16 >> 0x1f;
    uVar5 = uVar5 * 2 | uVar12 >> 0x1f;
    uVar12 = uVar12 * 2 | uVar11 >> 0x1f;
    uVar16 = uVar16 << 1;
    uVar11 = uVar11 * 2 | uVar7;
    if (0x7ffe < (int)uVar18) goto LAB_0041f2bc;
LAB_0041f2dc:
    if ((int)uVar18 < 1) {
      uVar7 = -uVar18 + 1;
      if (uVar7 < 0x40) {
        uVar15 = uVar18 - 1 & 0x3f;
        uVar9 = uVar12 >> (0x20 - uVar15 & 0xff) | uVar5 << uVar15;
        uVar10 = uVar15 - 0x20;
        uVar14 = uVar11 << (0x20 - uVar7 & 0xff) | uVar16 >> (uVar7 & 0xff);
        uVar13 = uVar16 >> (0x20 - uVar15 & 0xff) | uVar11 << uVar15;
        if (-1 < (int)uVar10) {
          uVar9 = uVar12 << (uVar10 & 0xff);
          uVar13 = uVar16 << (uVar10 & 0xff);
        }
        iVar17 = uVar16 << uVar15;
        uVar15 = uVar12 << uVar15;
        if (-1 < (int)uVar10) {
          iVar17 = 0;
          uVar15 = 0;
        }
        uVar18 = -uVar18 - 0x1f;
        bVar19 = -1 < (int)uVar18;
        if (bVar19) {
          uVar14 = uVar11 >> (uVar18 & 0xff);
        }
        uVar16 = uVar15 | uVar14 | (uint)(iVar17 != 0 || uVar13 != 0);
        uVar12 = uVar12 >> (uVar7 & 0xff) | uVar5 << (0x20 - uVar7 & 0xff);
        uVar11 = uVar11 >> (uVar7 & 0xff);
        if (bVar19) {
          uVar12 = uVar5 >> (uVar18 & 0xff);
          uVar11 = 0;
        }
        uVar11 = uVar9 | uVar11;
        uVar5 = uVar5 >> (uVar7 & 0xff);
        uVar18 = 0;
        if (bVar19) {
          uVar5 = 0;
        }
        uVar5 = uVar5 | 0x80000000;
        goto LAB_0041f392;
      }
LAB_0041f2ec:
      local_38 = 0;
      local_34 = 0;
    }
    else {
      uVar18 = uVar18 & 0xffff;
LAB_0041f392:
      uVar15 = uVar12 + 1;
      uVar7 = uVar5 + (0xfffffffe < uVar12);
      uVar9 = uVar18 + CARRY4(uVar5,(uint)(0xfffffffe < uVar12));
      if (uVar11 < 0x80000000 || 0x80000000 - uVar11 < (uint)(uVar16 == 0)) {
        uVar15 = uVar12;
        uVar7 = uVar5;
        uVar9 = uVar18;
      }
      uVar5 = uVar15 & 1;
      local_38 = uVar5 + uVar15;
      if (uVar11 != 0x80000000 || uVar16 != 0) {
        local_38 = uVar15;
      }
      uVar12 = uVar9 + CARRY4(uVar7,(uint)CARRY4(uVar5,uVar15));
      uVar5 = uVar7 + CARRY4(uVar5,uVar15);
      if (uVar11 != 0x80000000 || uVar16 != 0) {
        uVar12 = uVar9;
        uVar5 = uVar7;
      }
      local_34 = uVar5 | 0x80000000;
      bVar19 = (uVar12 & 0xffff) == 0;
      if (bVar19) {
        local_34 = uVar5 & 0x7fffffff;
      }
      if (!bVar19) {
        local_30 = local_30 | (ushort)uVar12;
      }
    }
  }
  else {
    if (0x7ffe < uVar12 &&
        (uint)(param_4 < 0x80000000 || 0x80000000 - param_4 < (uint)(param_3 == 0)) <=
        0x7fff - uVar12) {
      puVar8 = &local_38;
      local_38 = param_3;
      local_34 = param_4 | 0x40000000;
      local_30 = (ushort)param_5;
      goto LAB_0041f3f4;
    }
    if (0x7ffe < uVar18 &&
        (uint)(param_8 < 0x80000000 || 0x80000000 - param_8 < (uint)(param_7 == 0)) <=
        0x7fff - uVar18) {
      puVar8 = &local_38;
      local_38 = param_7;
      local_34 = param_8 | 0x40000000;
      local_30 = (ushort)param_9;
      goto LAB_0041f3f4;
    }
    if (param_4 == 0x80000000 && (uVar12 == 0x7fff && param_3 == 0)) {
      if ((param_7 == 0 && uVar18 == 0) && param_8 == 0) {
LAB_0041f1ae:
        puVar8 = (uint *)&DAT_00432990;
        goto LAB_0041f3f4;
      }
    }
    else {
      if (!(param_8 == 0x80000000 && (uVar18 == 0x7fff && param_7 == 0))) {
        bVar19 = (param_3 != 0 || uVar12 != 0) || param_4 != 0;
        uVar5 = 0;
        if (bVar19) {
          uVar5 = param_7 | uVar18;
        }
        if (bVar19 && (uVar5 != 0 || param_8 != 0)) {
          if (uVar12 < 2 && (uint)(0x7fffffff < param_4) <= uVar12 - 1) {
            iVar6 = LZCOUNT(param_3) + 0x20;
            if (param_4 != 0) {
              iVar6 = LZCOUNT(param_4);
            }
            iVar17 = 1 - iVar6;
            param_4 = param_4 << iVar6 | param_3 >> (0x20U - iVar6 & 0xff);
            uVar5 = iVar6 - 0x20;
            if (-1 < (int)uVar5) {
              param_4 = param_3 << (uVar5 & 0xff);
            }
            param_3 = param_3 << iVar6;
            if (-1 < (int)uVar5) {
              param_3 = 0;
            }
          }
          if (uVar18 < 2 && (uint)(0x7fffffff < param_8) <= uVar18 - 1) {
            iVar6 = LZCOUNT(param_7) + 0x20;
            if (param_8 != 0) {
              iVar6 = LZCOUNT(param_8);
            }
            param_8 = param_8 << iVar6 | param_7 >> (0x20U - iVar6 & 0xff);
            uVar5 = iVar6 - 0x20;
            if (-1 < (int)uVar5) {
              param_8 = param_7 << (uVar5 & 0xff);
            }
            param_7 = param_7 << iVar6;
            if (-1 < (int)uVar5) {
              param_7 = 0;
            }
            iVar17 = (iVar17 - iVar6) + 1;
          }
          goto LAB_0041f25c;
        }
        goto LAB_0041f2ec;
      }
      if ((param_3 == 0 && uVar12 == 0) && param_4 == 0) goto LAB_0041f1ae;
    }
    local_34 = 0x80000000;
    local_38 = 0;
LAB_0041f2c2:
    local_30 = uVar4 | 0x7fff;
  }
  puVar8 = &local_38;
LAB_0041f3f4:
  uVar12 = puVar8[1];
  uVar5 = puVar8[2];
  *param_1 = *puVar8;
  param_1[1] = uVar12;
  *(short *)(param_1 + 2) = (short)uVar5;
  return;
}

