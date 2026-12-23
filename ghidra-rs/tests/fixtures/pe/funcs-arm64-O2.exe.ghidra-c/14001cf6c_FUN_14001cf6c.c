
undefined1  [16] FUN_14001cf6c(ulonglong *param_1,ulonglong param_2)

{
  ushort *puVar1;
  bool bVar2;
  undefined1 auVar3 [16];
  float fVar4;
  uint uVar5;
  longlong lVar6;
  ulonglong uVar7;
  uint uVar8;
  ulonglong uVar9;
  uint uVar10;
  ulonglong uVar11;
  longlong lVar12;
  int *piVar13;
  ulonglong *puVar14;
  float2 fVar15;
  undefined2 extraout_h0;
  undefined2 extraout_var;
  undefined4 extraout_var_00;
  undefined8 extraout_var_01;
  
  uVar5 = 1;
  if ((param_2 != 0) &&
     (uVar10 = 1 << (ulonglong)
                    (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar5 = uVar10 & 0x1ffff, (uVar10 & 0x1fff0) != 0)) {
    uVar5 = 0x10;
  }
  uVar10 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar10 = uVar10 + 1;
  }
  uVar5 = (uVar10 + uVar5) - 1 & -uVar5;
  uVar10 = uVar5 >> 2;
  uVar11 = (ulonglong)uVar10 & 0x3fff;
  if (uVar11 - 1 == 0 || (uVar10 & 0x3fff) == 0) {
    fVar15 = FLOAT_UNKNOWN;
    if ((uVar10 & 0x3fff) == 0) goto LAB_14001d034;
    if (uVar11 != 1) {
LAB_14001d03c:
      lVar12 = 0;
      uVar9 = (ulonglong)uVar5 & 0xffff;
      if ((int)uVar9 != 0) {
        piVar13 = (int *)(uVar9 + (longlong)param_1);
        lVar6 = uVar11 - 1;
        do {
          piVar13 = piVar13 + -1;
          lVar12 = lVar12 + LZCOUNT(*piVar13);
          if (*piVar13 != 0) break;
          bVar2 = lVar6 != 0;
          lVar6 = lVar6 + -1;
        } while (bVar2);
      }
      uVar7 = uVar9 * 8 - lVar12;
      uVar11 = 0;
      if (0xc < uVar7) {
        uVar11 = uVar7 - 0xd;
      }
      uVar7 = uVar11 >> 5;
      uVar5 = (uint)uVar11;
      if (uVar7 != 0) {
        lVar12 = uVar7 << 2;
        puVar14 = param_1;
        do {
          if ((int)*puVar14 != 0) {
            uVar10 = 1;
            goto LAB_14001d0b8;
          }
          lVar12 = lVar12 + -4;
          puVar14 = (ulonglong *)((longlong)puVar14 + 4);
        } while (lVar12 != 0);
      }
      uVar10 = (uint)((*(uint *)((longlong)param_1 + uVar7 * 4) &
                      (-1 << (ulonglong)(uVar5 & 0x1f) ^ 0xffffffffU)) != 0);
LAB_14001d0b8:
      if ((int)uVar9 == 0) {
        param_1 = (ulonglong *)0x1;
      }
      puVar1 = (ushort *)((longlong)param_1 + (uVar11 >> 3));
      uVar8 = (uint)(*puVar1 >> (uVar11 & 7));
      if ((uVar5 >> 2 & 1) != 0) {
        uVar8 = (uint)(byte)puVar1[1] <<
                (ulonglong)(0xd - (((int)(uVar5 << 0x1d) >> 0x1d) + 5U & 7) & 0x1f) | uVar8;
      }
      FUN_14001677c((uint)(ushort)(float2)(uVar8 & 0x1fff | uVar10),uVar5);
      auVar3._2_2_ = extraout_var;
      auVar3._0_2_ = extraout_h0;
      auVar3._4_4_ = extraout_var_00;
      auVar3._8_8_ = extraout_var_01;
      return auVar3;
    }
    fVar4 = (float)NEON_ucvtf((int)*param_1);
  }
  else if (uVar11 == 2) {
    fVar4 = (float)*param_1;
  }
  else {
    if (uVar11 == 3) {
      uVar9 = *(ulonglong *)((longlong)param_1 + 4) >> 0x20;
      uVar11 = (ulonglong)(uint)*param_1 | *(ulonglong *)((longlong)param_1 + 4) << 0x20;
    }
    else {
      if (uVar11 != 4) goto LAB_14001d03c;
      uVar11 = *param_1;
      uVar9 = param_1[1];
    }
    fVar4 = (float)FUN_14001cd9c(uVar11,uVar9);
  }
  fVar15 = (float2)fVar4;
LAB_14001d034:
  return ZEXT216((ushort)fVar15);
}

