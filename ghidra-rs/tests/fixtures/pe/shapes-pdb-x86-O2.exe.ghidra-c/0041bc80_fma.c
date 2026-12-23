
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

double __cdecl fma(double param_1,double param_2,double param_3)

{
  undefined1 auVar1 [16];
  uint uVar2;
  byte bVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  int iVar7;
  uint uVar8;
  double dVar9;
  double dVar10;
  double dVar11;
  double dVar12;
  double dVar13;
  undefined1 auVar14 [16];
  undefined1 in_stack_ffffff60 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  int in_stack_ffffff70;
  uint local_88;
  uint uStack_84;
  uint local_80;
  uint uStack_7c;
  uint local_78;
  uint local_70;
  uint local_68;
  uint uStack_34;
  uint uStack_2c;
  uint uStack_24;
  uint uStack_1c;
  
  uStack_1c = (uint)((ulonglong)param_1 >> 0x20);
  if ((0x7fe < (uStack_1c & 0x7ff00000) >> 0x14) ||
     (uStack_24 = (uint)((ulonglong)param_2 >> 0x20), 0x7fefffff < (uStack_24 & 0x7fffffff))) {
LAB_0041bd08:
                    /* WARNING: Read-only address (ram,0x00438410) is written */
                    /* WARNING: Read-only address (ram,0x00438420) is written */
                    /* WARNING: Read-only address (ram,0x00438410) is written */
                    /* WARNING: Read-only address (ram,0x00438420) is written */
    return param_3 + param_1 * param_2;
  }
  uStack_2c = (uint)((ulonglong)param_3 >> 0x20);
  if (0x7fefffff < (uStack_2c & 0x7fffffff)) {
    return param_3;
  }
  if (((param_1 == 0.0) && (!NAN(param_1))) || ((param_2 == 0.0 && (!NAN(param_2)))))
  goto LAB_0041bd08;
  if ((param_3 == 0.0) && (!NAN(param_3))) {
    return param_1 * param_2;
  }
  local_68 = SUB84(param_1,0);
  auVar15._4_12_ = in_stack_ffffff60._4_12_;
  if ((~(uStack_1c >> 0x14) & 0x7ff) == 0) {
LAB_0041bdbd:
    auVar1._12_4_ = 0;
    auVar1._0_12_ = auVar15._4_12_;
    auVar15 = auVar1 << 0x20;
  }
  else {
    uVar5 = uStack_1c >> 0x14 & 0x7ff;
    if (uVar5 == 0) {
      if (((ulonglong)param_1 & 0xfffff00000000) == 0 && local_68 == 0) goto LAB_0041bdbd;
      uVar2 = (uint)((longlong)param_1 << 0xc);
      uVar4 = (uint)((ulonglong)((longlong)param_1 << 0xc) >> 0x20);
      uVar5 = 0x1f;
      if (uVar2 != 0) {
        for (; uVar2 >> uVar5 == 0; uVar5 = uVar5 - 1) {
        }
      }
      uVar2 = 0x1f;
      if (uVar4 != 0) {
        for (; uVar4 >> uVar2 == 0; uVar2 = uVar2 - 1) {
        }
      }
      uVar5 = uVar5 ^ 0x1f | 0x20;
      if (uVar4 != 0) {
        uVar5 = uVar2 ^ 0x1f;
      }
      bVar3 = (byte)uVar5 + 1;
      uVar8 = local_68 << (bVar3 & 0x1f);
      uVar4 = uVar8;
      uVar2 = uStack_1c << (bVar3 & 0x1f) | local_68 >> 0x20 - (bVar3 & 0x1f);
      if ((bVar3 & 0x20) != 0) {
        uVar4 = 0;
        uVar2 = uVar8;
      }
      uVar2 = uVar2 & 0xfffff;
      if (0x32 < (byte)uVar5) {
        uVar2 = 0;
        uVar4 = 0;
      }
      auVar15._0_4_ = -0x3fe - uVar5;
      param_1 = (double)(CONCAT44(uVar2 + (uStack_1c & 0x80000000),uVar4) | 0x3fe0000000000000);
    }
    else {
      param_1 = (double)((ulonglong)param_1 & 0x800fffffffffffff | 0x3fe0000000000000);
      auVar15._0_4_ = uVar5 - 0x3fe;
    }
  }
  local_70 = SUB84(param_2,0);
  if ((~(uStack_24 >> 0x14) & 0x7ff) == 0) {
LAB_0041be6e:
    iVar6 = 0;
  }
  else {
    uVar5 = uStack_24 >> 0x14 & 0x7ff;
    if (uVar5 == 0) {
      if (((ulonglong)param_2 & 0xfffff00000000) == 0 && local_70 == 0) goto LAB_0041be6e;
      uVar2 = (uint)((longlong)param_2 << 0xc);
      uVar4 = (uint)((ulonglong)((longlong)param_2 << 0xc) >> 0x20);
      uVar5 = 0x1f;
      if (uVar2 != 0) {
        for (; uVar2 >> uVar5 == 0; uVar5 = uVar5 - 1) {
        }
      }
      uVar2 = 0x1f;
      if (uVar4 != 0) {
        for (; uVar4 >> uVar2 == 0; uVar2 = uVar2 - 1) {
        }
      }
      uVar5 = uVar5 ^ 0x1f | 0x20;
      if (uVar4 != 0) {
        uVar5 = uVar2 ^ 0x1f;
      }
      bVar3 = (byte)uVar5 + 1;
      uVar8 = local_70 << (bVar3 & 0x1f);
      uVar4 = uVar8;
      uVar2 = uStack_24 << (bVar3 & 0x1f) | local_70 >> 0x20 - (bVar3 & 0x1f);
      if ((bVar3 & 0x20) != 0) {
        uVar4 = 0;
        uVar2 = uVar8;
      }
      uVar2 = uVar2 & 0xfffff;
      if (0x32 < (byte)uVar5) {
        uVar2 = 0;
        uVar4 = 0;
      }
      iVar6 = -0x3fe - uVar5;
      param_2 = (double)(CONCAT44(uVar2 | uStack_24 & 0x80000000,uVar4) | 0x3fe0000000000000);
    }
    else {
      iVar6 = uVar5 - 0x3fe;
      param_2 = (double)((ulonglong)param_2 & 0x800fffffffffffff | 0x3fe0000000000000);
    }
  }
  auVar14._8_8_ = 0;
  auVar14._0_8_ = param_1;
  local_78 = SUB84(param_3,0);
  if ((~(uStack_2c >> 0x14) & 0x7ff) != 0) {
    uVar5 = uStack_2c >> 0x14 & 0x7ff;
    if (uVar5 != 0) {
      iVar7 = uVar5 - 0x3fe;
      param_3 = (double)((ulonglong)param_3 & 0x800fffffffffffff | 0x3fe0000000000000);
      goto LAB_0041bf3f;
    }
    if (((ulonglong)param_3 & 0xfffff00000000) != 0 || local_78 != 0) {
      uVar4 = (uint)((longlong)param_3 << 0xc);
      uVar2 = (uint)((ulonglong)((longlong)param_3 << 0xc) >> 0x20);
      uVar5 = 0x1f;
      if (uVar4 != 0) {
        for (; uVar4 >> uVar5 == 0; uVar5 = uVar5 - 1) {
        }
      }
      uVar4 = 0x1f;
      if (uVar2 != 0) {
        for (; uVar2 >> uVar4 == 0; uVar4 = uVar4 - 1) {
        }
      }
      uVar5 = uVar5 ^ 0x1f | 0x20;
      if (uVar2 != 0) {
        uVar5 = uVar4 ^ 0x1f;
      }
      bVar3 = (byte)uVar5 + 1;
      uVar8 = local_78 << (bVar3 & 0x1f);
      uVar4 = uVar8;
      uVar2 = uStack_2c << (bVar3 & 0x1f) | local_78 >> 0x20 - (bVar3 & 0x1f);
      if ((bVar3 & 0x20) != 0) {
        uVar4 = 0;
        uVar2 = uVar8;
      }
      uVar2 = uVar2 & 0xfffff;
      if (0x32 < (byte)uVar5) {
        uVar2 = 0;
        uVar4 = 0;
      }
      iVar7 = -0x3fe - uVar5;
      param_3 = (double)(CONCAT44(uVar2 | uStack_2c & 0x80000000,uVar4) | 0x3fe0000000000000);
      goto LAB_0041bf3f;
    }
  }
  iVar7 = 0;
LAB_0041bf3f:
  iVar6 = iVar6 + auVar15._0_4_;
  if (iVar6 - iVar7 < 0x6b) {
    ldexp__func_38(param_1,0);
    param_1 = auVar14._0_8_;
    auVar15 = auVar14;
  }
  else {
    param_3 = (double)((ulonglong)param_3 & (ulonglong)DAT_00438410 | (ulonglong)DAT_00438420);
  }
  dVar9 = (param_1 - param_1 * 134217729.0) + param_1 * 134217729.0;
  dVar10 = (param_2 - param_2 * 134217729.0) + param_2 * 134217729.0;
  dVar12 = dVar10 * (param_1 - dVar9) + dVar9 * (param_2 - dVar10);
  dVar11 = dVar9 * dVar10 + dVar12;
  dVar13 = dVar11 + param_3;
  dVar9 = (param_2 - dVar10) * (param_1 - dVar9) + (dVar9 * dVar10 - dVar11) + dVar12;
  if ((dVar13 == 0.0) && (!NAN(dVar13))) {
    auVar16._8_8_ = dVar10;
    auVar16._0_8_ = dVar13;
    ldexp__func_38(dVar13,SUB84(dVar10,0));
    return auVar16._0_8_ + dVar9;
  }
  dVar11 = (dVar11 - (dVar13 - (dVar13 - dVar11))) + (param_3 - (dVar13 - dVar11));
  dVar10 = dVar9 + dVar11;
  dVar9 = (dVar9 - (dVar10 - dVar11)) + (dVar11 - (dVar10 - (dVar10 - dVar11)));
  if (((dVar9 != 0.0) || (NAN(dVar9))) && (local_80 = SUB84(dVar10,0), ((ulonglong)dVar10 & 1) == 0)
     ) {
    uStack_7c = (uint)((ulonglong)dVar10 >> 0x20);
    uStack_34 = (uint)((ulonglong)dVar9 >> 0x20);
    uVar5 = (uStack_34 ^ uStack_7c) >> 0x1e;
    dVar10 = (double)CONCAT44(uStack_7c - ((local_80 | 1) < uVar5),(local_80 | 1) - uVar5);
  }
  uStack_84 = (uint)((ulonglong)dVar13 >> 0x20);
  uStack_84 = uStack_84 & 0x7fffffff;
  local_88 = SUB84(dVar13,0);
  uVar5 = uStack_84 >> 0x14;
  if (uVar5 == 0x7ff) {
    iVar7 = (0x7ff00000 < uStack_84 || 0x7ff00000 - uStack_84 < (uint)(local_88 != 0)) + 0x7fffffff;
  }
  else if (uVar5 == 0) {
    if (local_88 == 0 && ((ulonglong)dVar13 & 0x7fffffff00000000) == 0) {
      iVar7 = -0x80000000;
    }
    else {
      uVar5 = 0x1f;
      if (local_88 != 0) {
        for (; local_88 >> uVar5 == 0; uVar5 = uVar5 - 1) {
        }
      }
      uVar2 = 0x1f;
      if (((ulonglong)dVar13 & 0x7fffffff00000000) != 0) {
        for (; uStack_84 >> uVar2 == 0; uVar2 = uVar2 - 1) {
        }
      }
      uVar5 = uVar5 ^ 0x1f | 0x20;
      if (((ulonglong)dVar13 & 0x7fffffff00000000) != 0) {
        uVar5 = uVar2 ^ 0x1f;
      }
      iVar7 = -0x3f3 - uVar5;
    }
  }
  else {
    iVar7 = uVar5 - 0x3ff;
  }
  if (iVar7 + iVar6 < -0x3fe) {
    add_and_denorm(auVar15._0_8_,auVar15._8_8_,in_stack_ffffff70);
    return dVar13;
  }
  dVar13 = dVar13 + dVar10;
  ldexp__func_38(auVar15._0_8_,auVar15._8_4_);
  return dVar13;
}

