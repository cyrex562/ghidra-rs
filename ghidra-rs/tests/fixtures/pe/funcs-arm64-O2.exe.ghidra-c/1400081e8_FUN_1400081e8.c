
undefined1  [16] FUN_1400081e8(undefined1 param_1 [16],uint param_2)

{
  uint uVar1;
  ulonglong uVar2;
  uint uVar3;
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  int iVar6;
  ulonglong uVar7;
  double dVar8;
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  
  dVar8 = param_1._0_8_;
  if ((NAN(dVar8)) || (0x7fe < ((ulonglong)dVar8 >> 0x34 & 0x7ff))) {
    return param_1;
  }
  uVar7 = (ulonglong)dVar8 >> 0x34 & 0x7ff;
  iVar6 = 0xb - (int)LZCOUNT((longlong)dVar8 << 1);
  if (uVar7 != 0) {
    iVar6 = (int)uVar7;
  }
  if ((int)param_2 < 0) {
    uVar1 = -param_2;
    if (param_2 + iVar6 != 0 && (int)(param_2 + iVar6) < 0 == SCARRY4(param_2,iVar6)) {
      auVar9._8_8_ = 0;
      auVar9._0_8_ = (longlong)dVar8 - ((ulonglong)uVar1 << 0x34);
      return auVar9;
    }
    if ((int)param_2 < -0x34 - iVar6) {
      auVar11._8_8_ = 0;
      auVar11._0_8_ = (ulonglong)dVar8 & 0x8000000000000000;
      return auVar11;
    }
    uVar3 = (1 - param_2) - iVar6;
    if ((int)uVar3 <= (int)uVar1) {
      uVar1 = uVar3;
    }
    uVar7 = ((ulonglong)dVar8 & 0xaaaaaaaaaaaaaaaa) >> 1 |
            ((ulonglong)dVar8 & 0x5555555555555555) << 1;
    uVar7 = (uVar7 & 0xcccccccccccccccc) >> 2 | (uVar7 & 0x3333333333333333) << 2;
    uVar7 = (uVar7 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar7 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar7 = (uVar7 & 0xff00ff00ff00ff00) >> 8 | (uVar7 & 0xff00ff00ff00ff) << 8;
    uVar2 = (uVar7 & 0xffff0000ffff0000) >> 0x10 | (uVar7 & 0xffff0000ffff) << 0x10;
    uVar7 = 0x10000000000000;
    if (iVar6 < 1) {
      uVar7 = 0;
    }
    uVar7 = ((uVar7 | (ulonglong)dVar8 & 0xfffffffffffff) >> ((ulonglong)(uVar1 - 1) & 0x3f)) + 1 >>
            1 & ((ulonglong)
                 (LZCOUNT(uVar2 >> 0x20 | uVar2 << 0x20) == (ulonglong)(uVar1 - 1 & 0x3f)) ^
                0xffffffffffffffff);
  }
  else {
    if ((int)param_2 <= 0x7fe - iVar6) {
      if ((int)(iVar6 + param_2) < 1) {
        uVar7 = (longlong)dVar8 << ((ulonglong)param_2 & 0x3f);
      }
      else {
        if (0 < iVar6) {
          auVar10._8_8_ = 0;
          auVar10._0_8_ = (longlong)dVar8 + ((ulonglong)param_2 << 0x34);
          return auVar10;
        }
        uVar7 = (longlong)dVar8 << ((ulonglong)(1 - iVar6) & 0x3f) & 0xfffffffffffffU |
                (ulonglong)(iVar6 + param_2) << 0x34;
      }
      auVar12._8_8_ = 0;
      auVar12._0_8_ = uVar7 | (ulonglong)dVar8 & 0x8000000000000000;
      return auVar12;
    }
    uVar7 = 0x7ff0000000000000;
  }
  auVar5._8_8_ = 0;
  auVar5._0_8_ = uVar7;
  auVar4._8_8_ = 0x7ff8000000000000;
  auVar4._0_8_ = 0x7ff8000000000000;
  return param_1 ^ (param_1 ^ auVar5) & auVar4;
}

