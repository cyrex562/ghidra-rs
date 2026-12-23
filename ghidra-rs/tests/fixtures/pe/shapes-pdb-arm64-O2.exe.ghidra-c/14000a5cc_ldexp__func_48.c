
undefined1 ldexp__func_48(float10 *param_1,float10 *param_2,int param_3)

{
  int iVar1;
  uint uVar2;
  ushort uVar3;
  int iVar4;
  bool bVar5;
  undefined1 uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ushort uVar9;
  uint uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  undefined8 uVar13;
  
  uVar6 = SUB81(param_1,0);
  uVar7 = *(ulonglong *)param_2;
  uVar10 = (uint)*(undefined8 *)((longlong)param_2 + 8);
  if (((~uVar10 & 0x7fff) == 0 && uVar7 != 0x8000000000000000) ||
     (uVar11 = (ulonglong)(uVar10 & 0x7fff),
     0x7fff < uVar11 || CARRY8(uVar11 - 0x8000,(ulonglong)(0x7fffffffffffffff < uVar7)))) {
    uVar13 = *(undefined8 *)param_2;
    *(undefined8 *)((longlong)param_1 + 8) = *(undefined8 *)((longlong)param_2 + 8);
    *(undefined8 *)param_1 = uVar13;
    return uVar6;
  }
  uVar9 = *(ushort *)((longlong)param_2 + 8);
  uVar12 = (ulonglong)uVar9;
  uVar11 = uVar7 >> 0x3f | (uVar12 & 0x7fff) << 1;
  iVar1 = (int)LZCOUNT(uVar11);
  if (uVar11 == 0) {
    iVar1 = (int)LZCOUNT(uVar7 << 1) + 0x40;
  }
  uVar3 = uVar9 & 0x8000;
  uVar10 = 0x40 - iVar1;
  if ((uVar9 & 0x7fff) != 0) {
    uVar10 = uVar9 & 0x7fff;
  }
  if (param_3 < 0) {
    if (param_3 + uVar10 == 0 || (int)(param_3 + uVar10) < 0 != SCARRY4(param_3,uVar10)) {
      if (param_3 < (int)(-0x40 - uVar10)) {
        *(undefined8 *)param_1 = 0;
        *(ushort *)((longlong)param_1 + 8) = uVar3;
        return uVar6;
      }
      uVar11 = (uVar12 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar12 & 0x5555555555555555 | 0x10000) << 1;
      uVar11 = (uVar11 & 0xcccccccccccccccc) >> 2 | (uVar11 & 0x3333333333333333) << 2;
      uVar11 = (uVar11 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar11 & 0xf0f0f0f0f0f0f0f) << 4;
      uVar12 = (uVar7 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar7 & 0x5555555555555555) << 1;
      uVar12 = (uVar12 & 0xcccccccccccccccc) >> 2 | (uVar12 & 0x3333333333333333) << 2;
      uVar12 = (uVar12 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar12 & 0xf0f0f0f0f0f0f0f) << 4;
      uVar12 = (uVar12 & 0xff00ff00ff00ff00) >> 8 | (uVar12 & 0xff00ff00ff00ff) << 8;
      uVar12 = (uVar12 & 0xffff0000ffff0000) >> 0x10 | (uVar12 & 0xffff0000ffff) << 0x10;
      iVar4 = (1 - param_3) - uVar10;
      iVar1 = -param_3;
      if (iVar4 <= -param_3) {
        iVar1 = iVar4;
      }
      uVar10 = iVar1 + 0x7f;
      uVar2 = (uint)LZCOUNT(uVar12 >> 0x20 | uVar12 << 0x20);
      if (uVar7 == 0) {
        uVar2 = (uint)LZCOUNT(((uVar11 & 0xff00ff00ff00ff) >> 8 |
                              ((uVar11 & 0xff00ff00ff00ff00) >> 8 | (uVar11 & 0xff000000ff) << 8) <<
                              0x10) << 0x20) | 0x40;
      }
      uVar11 = 0;
      if ((uVar10 & 0x40) == 0) {
        uVar11 = uVar7 >> ((ulonglong)uVar10 & 0x3f);
      }
      *(ulonglong *)param_1 =
           (uVar11 + 1 >> 1 | (ulonglong)(0xfffffffffffffffe < uVar11) << 0x3f) &
           ((ulonglong)((uVar10 & 0x7f) == uVar2) ^ 0xffffffffffffffff);
      *(ushort *)((longlong)param_1 + 8) = uVar3;
      return uVar6;
    }
  }
  else {
    if ((int)(0x7ffe - uVar10) < param_3) {
      uVar7 = 0x8000000000000000;
      uVar9 = uVar9 | 0x7fff;
      goto LAB_14000a770;
    }
    if ((int)(uVar10 + param_3) < 1) {
      uVar8 = uVar7 << ((ulonglong)(uint)param_3 & 0x3f);
      bVar5 = (param_3 & 0x40U) == 0;
      uVar11 = uVar8;
      if (bVar5) {
        uVar11 = uVar12 << ((ulonglong)(uint)param_3 & 0x3f) |
                 (uVar7 >> 1) >> ((ulonglong)(uint)~param_3 & 0x3f);
      }
      uVar7 = 0;
      if (bVar5) {
        uVar7 = uVar8;
      }
      uVar9 = (ushort)uVar11 | uVar3;
      goto LAB_14000a770;
    }
    if ((int)uVar10 < 1) {
      uVar9 = (ushort)(uVar10 + param_3) | uVar3;
      uVar11 = uVar7 << ((ulonglong)(1 - uVar10) & 0x3f);
      uVar7 = 0;
      if ((1 - uVar10 & 0x40) == 0) {
        uVar7 = uVar11;
      }
      goto LAB_14000a770;
    }
  }
  uVar9 = uVar9 + (short)param_3;
LAB_14000a770:
  *(ulonglong *)param_1 = uVar7;
  *(ushort *)((longlong)param_1 + 8) = uVar9;
  return uVar6;
}

