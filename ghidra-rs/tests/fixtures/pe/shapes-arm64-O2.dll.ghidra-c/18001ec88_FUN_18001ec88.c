
undefined1  [16] FUN_18001ec88(ulonglong *param_1,ulonglong param_2)

{
  ushort *puVar1;
  bool bVar2;
  undefined1 auVar3 [16];
  float fVar4;
  uint uVar5;
  ulonglong uVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  ulonglong uVar10;
  longlong lVar11;
  longlong lVar12;
  ulonglong *puVar13;
  float2 fVar14;
  undefined2 extraout_h0;
  undefined2 extraout_var;
  undefined4 extraout_var_00;
  undefined8 extraout_var_01;
  
  uVar5 = 1;
  if ((param_2 != 0) &&
     (uVar9 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar5 = uVar9 & 0x1ffff, (uVar9 & 0x1fff0) != 0)) {
    uVar5 = 0x10;
  }
  uVar9 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar9 = uVar9 + 1;
  }
  uVar5 = (uVar9 + uVar5) - 1 & -uVar5;
  uVar9 = uVar5 >> 2;
  uVar10 = (ulonglong)uVar9 & 0x3fff;
  lVar12 = uVar10 - 1;
  if (lVar12 == 0 || (uVar9 & 0x3fff) == 0) {
    fVar14 = FLOAT_UNKNOWN;
    if ((uVar9 & 0x3fff) == 0) goto LAB_18001ed50;
    if (uVar10 != 1) {
LAB_18001ed58:
      uVar10 = (ulonglong)uVar5 & 0xffff;
      iVar7 = (int)uVar10;
      if (iVar7 == 0) {
        lVar11 = 0;
      }
      else {
        uVar5 = *(int *)((longlong)param_1 + lVar12 * 4) >> 0x1f;
        lVar11 = 0;
        do {
          uVar9 = *(uint *)((longlong)param_1 + lVar12 * 4);
          lVar11 = lVar11 + LZCOUNT(uVar9 ^ uVar5);
          if (uVar9 != uVar5) break;
          bVar2 = lVar12 != 0;
          lVar12 = lVar12 + -1;
        } while (bVar2);
      }
      uVar6 = (uVar10 << 3 | 1) - lVar11;
      uVar10 = 0;
      if (0xd < uVar6) {
        uVar10 = uVar6 - 0xe;
      }
      uVar6 = uVar10 >> 5;
      uVar5 = (uint)uVar10;
      if (uVar6 != 0) {
        lVar12 = uVar6 << 2;
        puVar13 = param_1;
        do {
          if ((int)*puVar13 != 0) {
            uVar9 = 1;
            goto LAB_18001ede8;
          }
          lVar12 = lVar12 + -4;
          puVar13 = (ulonglong *)((longlong)puVar13 + 4);
        } while (lVar12 != 0);
      }
      uVar9 = (uint)((*(uint *)((longlong)param_1 + uVar6 * 4) &
                     (-1 << (ulonglong)(uVar5 & 0x1f) ^ 0xffffffffU)) != 0);
LAB_18001ede8:
      if (iVar7 == 0) {
        param_1 = (ulonglong *)0x1;
      }
      puVar1 = (ushort *)((longlong)param_1 + (uVar10 >> 3));
      uVar8 = (uint)(*puVar1 >> (uVar10 & 7));
      if (2 < (uVar5 & 7)) {
        uVar8 = (uint)(byte)puVar1[1] << (ulonglong)(0xe - (uVar5 + 6 & 7) & 0x1f) | uVar8;
      }
      FUN_180016edc((uint)(ushort)(float2)((int)((uVar8 | uVar9) << 0x12) >> 0x12),uVar5);
      auVar3._2_2_ = extraout_var;
      auVar3._0_2_ = extraout_h0;
      auVar3._4_4_ = extraout_var_00;
      auVar3._8_8_ = extraout_var_01;
      return auVar3;
    }
    fVar4 = (float)(int)*param_1;
  }
  else if (uVar10 == 2) {
    fVar4 = (float)(longlong)*param_1;
  }
  else {
    if (uVar10 == 3) {
      uVar10 = (ulonglong)(uint)*param_1 | *(longlong *)((longlong)param_1 + 4) << 0x20;
      uVar6 = *(longlong *)((longlong)param_1 + 4) >> 0x20;
    }
    else {
      if (uVar10 != 4) goto LAB_18001ed58;
      uVar10 = *param_1;
      uVar6 = param_1[1];
    }
    fVar4 = (float)FUN_18001ea78(uVar10,uVar6);
  }
  fVar14 = (float2)fVar4;
LAB_18001ed50:
  return ZEXT216((ushort)fVar14);
}

