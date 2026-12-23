
undefined1  [16] FUN_14001b1f8(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  uint uVar10;
  
  uVar7 = param_1 & 0x7fffffffffffffff;
  uVar8 = param_2 & 0x7fffffffffffffff;
  if ((uVar7 + 0x8010000000000000 < 0x8010000000000001) ||
     (uVar8 + 0x8010000000000000 < 0x8010000000000001)) {
    if (0x7ff0000000000000 < uVar7) {
      auVar4._8_8_ = 0;
      auVar4._0_8_ = param_1 | 0x8000000000000;
      return auVar4;
    }
    if (0x7ff0000000000000 < uVar8) {
      uVar7 = param_2 | 0x8000000000000;
      goto LAB_14001b3fc;
    }
    if (uVar7 == 0x7ff0000000000000) {
      uVar7 = 0x7ff8000000000000;
      if ((param_2 ^ param_1) != 0x8000000000000000) {
        uVar7 = param_1;
      }
      auVar5._8_8_ = 0;
      auVar5._0_8_ = uVar7;
      return auVar5;
    }
    uVar9 = param_2;
    if (uVar8 == 0x7ff0000000000000) goto LAB_14001b414;
    if (uVar7 == 0) {
      if (uVar8 == 0) {
        uVar7 = param_2 & param_1;
        goto LAB_14001b3fc;
      }
      goto LAB_14001b414;
    }
    uVar9 = param_1;
    if (uVar8 == 0) goto LAB_14001b414;
  }
  uVar9 = param_1;
  uVar6 = param_2;
  if (uVar8 <= uVar7) {
    uVar9 = param_2;
    uVar6 = param_1;
  }
  uVar7 = uVar6 >> 0x34 & 0x7ff;
  uVar10 = (uint)(uVar9 >> 0x34) & 0x7ff;
  uVar8 = uVar6 & 0xfffffffffffff;
  uVar9 = uVar9 & 0xfffffffffffff;
  if ((int)uVar7 == 0) {
    uVar1 = (int)LZCOUNT(uVar8) + 0x75;
    uVar8 = uVar8 << ((ulonglong)uVar1 & 0x3f);
    uVar7 = (ulonglong)(1 - (uVar1 & 0x7f));
    if (uVar10 == 0) goto LAB_14001b2e4;
LAB_14001b258:
    uVar8 = uVar8 << 3;
    uVar10 = (int)uVar7 - uVar10;
    uVar9 = uVar9 << 3 | 0x80000000000000;
    if (uVar10 == 0) goto joined_r0x00014001b33c;
LAB_14001b314:
    if (uVar10 < 0x40) {
      uVar9 = uVar9 >> ((ulonglong)uVar10 & 0x3f) |
              (ulonglong)(uVar9 << ((ulonglong)-uVar10 & 0x3f) != 0);
      goto joined_r0x00014001b33c;
    }
    uVar9 = 1;
    uVar8 = uVar8 | 0x80000000000000;
    if ((longlong)(param_2 ^ param_1) < 0) goto LAB_14001b340;
LAB_14001b27c:
    uVar8 = uVar9 + uVar8;
    if ((uVar8 >> 0x38 & 1) != 0) {
      uVar7 = (ulonglong)((int)uVar7 + 1);
      uVar8 = uVar9 & 1 | uVar8 >> 1;
    }
LAB_14001b368:
    if (0x7fe < (int)uVar7) {
      uVar7 = uVar6 & 0x8000000000000000 | 0x7ff0000000000000;
      goto LAB_14001b3fc;
    }
  }
  else {
    if (uVar10 != 0) goto LAB_14001b258;
LAB_14001b2e4:
    uVar1 = (int)LZCOUNT(uVar9) + 0x75;
    uVar8 = uVar8 << 3;
    uVar10 = (int)uVar7 - (1 - (uVar1 & 0x7f));
    uVar9 = (uVar9 << ((ulonglong)uVar1 & 0x3f)) << 3 | 0x80000000000000;
    if (uVar10 != 0) goto LAB_14001b314;
joined_r0x00014001b33c:
    uVar8 = uVar8 | 0x80000000000000;
    if (-1 < (longlong)(param_2 ^ param_1)) goto LAB_14001b27c;
LAB_14001b340:
    uVar8 = uVar8 - uVar9;
    uVar9 = 0;
    if (uVar8 == 0) {
LAB_14001b414:
      auVar3._8_8_ = 0;
      auVar3._0_8_ = uVar9;
      return auVar3;
    }
    if (uVar8 >> 0x37 != 0) goto LAB_14001b368;
    uVar10 = (int)LZCOUNT(uVar8) - 8;
    uVar8 = uVar8 << ((ulonglong)uVar10 & 0x3f);
    uVar7 = (ulonglong)((int)uVar7 - uVar10);
  }
  if ((int)uVar7 < 1) {
    uVar7 = uVar8 >> ((ulonglong)(4 - (int)uVar7) & 0x3f) | uVar6 & 0x8000000000000000;
  }
  else {
    uVar9 = uVar8 >> 3 & 0xfffffffffffff | uVar7 << 0x34 | uVar6 & 0x8000000000000000;
    if (4 < (uVar8 & 7)) {
      uVar9 = uVar9 + 1;
    }
    uVar7 = uVar9 & 1;
    if ((uVar8 & 7) != 4) {
      uVar7 = 0;
    }
    uVar7 = uVar7 + uVar9;
  }
LAB_14001b3fc:
  auVar2._8_8_ = 0;
  auVar2._0_8_ = uVar7;
  return auVar2;
}

