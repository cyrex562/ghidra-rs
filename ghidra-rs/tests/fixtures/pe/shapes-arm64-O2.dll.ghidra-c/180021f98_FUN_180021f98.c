
undefined1  [16] FUN_180021f98(ulonglong param_1,ulonglong param_2)

{
  ulonglong uVar1;
  uint uVar2;
  undefined1 auVar3 [16];
  bool bVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  uint uVar8;
  ulonglong uVar9;
  
  uVar5 = param_2 & 0x7fffffffffffffff;
  if (uVar5 + 0xc3ff000000000000 < uVar5 + 0xbc01000000000000) {
    uVar6 = param_1 >> 0x3c | param_2 << 4;
    uVar5 = uVar6 + 0x4000000000000000;
    if ((param_1 & 0xfffffffffffffff) == 0x800000000000000) {
      uVar5 = uVar5 + (param_1 >> 0x3c & 1);
    }
    uVar7 = uVar6 + 0x4000000000000001;
    if ((param_1 & 0xfffffffffffffff) < 0x800000000000001) {
      uVar7 = uVar5;
    }
  }
  else if (0x8000ffffffffffff < ~uVar5 ||
           CARRY8(~uVar5 + 0x7fff000000000000,(ulonglong)(param_1 == 0))) {
    if (uVar5 < 0x43ff000000000000) {
      uVar8 = (uint)(ushort)(uVar5 >> 0x30);
      uVar2 = 0x3c01 - uVar8;
      if (uVar2 < 0x71) {
        uVar8 = uVar8 - 1;
        uVar7 = param_2 & 0xffffffffffff | 0x1000000000000;
        uVar6 = param_1 << ((ulonglong)(uVar8 & 0x7f) & 0x3f);
        bVar4 = (uVar8 & 0x40) == 0;
        uVar5 = 0;
        if (bVar4) {
          uVar5 = uVar6;
        }
        if (bVar4) {
          uVar6 = uVar7 << ((ulonglong)(uVar8 & 0x7f) & 0x3f) |
                  (param_1 >> 1) >> ((ulonglong)~uVar8 & 0x3f);
        }
        uVar9 = uVar7 >> ((ulonglong)uVar2 & 0x3f);
        bVar4 = (uVar2 & 0x40) == 0;
        uVar1 = uVar9;
        if (bVar4) {
          uVar1 = (uVar7 << 1) << ((ulonglong)~uVar2 & 0x3f) | param_1 >> ((ulonglong)uVar2 & 0x3f);
        }
        uVar7 = 0;
        if (bVar4) {
          uVar7 = uVar9;
        }
        uVar7 = uVar1 >> 0x3c | uVar7 << 4;
        uVar5 = uVar1 & 0xfffffffffffffff | (ulonglong)(uVar5 != 0 || uVar6 != 0);
        if (uVar5 < 0x800000000000001) {
          if (uVar5 == 0x800000000000000) {
            uVar7 = (uVar1 >> 0x3c & 1) + uVar7;
          }
        }
        else {
          uVar7 = uVar7 + 1;
        }
      }
      else {
        uVar7 = 0;
      }
    }
    else {
      uVar7 = 0x7ff0000000000000;
    }
  }
  else {
    uVar7 = param_1 >> 0x3c | (param_2 & 0x7fffffffffff) << 4 | 0x7ff8000000000000;
  }
  auVar3._8_8_ = 0;
  auVar3._0_8_ = uVar7 | param_2 & 0x8000000000000000;
  return auVar3;
}

