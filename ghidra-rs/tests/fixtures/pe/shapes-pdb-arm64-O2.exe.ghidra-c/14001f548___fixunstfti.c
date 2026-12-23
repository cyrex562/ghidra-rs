
ulong128 __fixunstfti(compiler_rt_f128__struct_0_Abi__struct_1 *param_1)

{
  ushort uVar1;
  bool bVar2;
  ulonglong in_x1;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  uint uVar6;
  ulonglong uVar7;
  uint uVar8;
  ulonglong uVar9;
  
  uVar3 = 0;
  if ((longlong)in_x1 < 0) {
    uVar7 = 0;
  }
  else {
    uVar1 = (ushort)(in_x1 >> 0x30);
    uVar8 = uVar1 & 0x7fff;
    uVar7 = 0;
    if (0x3ffe < uVar8) {
      if (uVar8 - 0x407f < 0xffffff80) {
        uVar3 = 0xffffffffffffffff;
        uVar7 = 0xffffffffffffffff;
      }
      else {
        uVar4 = in_x1 & 0xffffffffffff | 0x1000000000000;
        uVar6 = (uint)uVar1;
        if (uVar8 < 0x406f) {
          uVar9 = (ulonglong)(0x6f - uVar6 & 0x7f);
          uVar5 = uVar4 >> (uVar9 & 0x3f);
          uVar3 = uVar5;
          uVar7 = 0;
          if ((0x6f - uVar6 & 0x40) == 0) {
            uVar3 = (uVar4 << 1) << ((ulonglong)(uVar6 - 0x70) & 0x3f) |
                    (ulonglong)param_1 >> (uVar9 & 0x3f);
            uVar7 = uVar5;
          }
        }
        else {
          uVar6 = uVar6 + 0x11;
          uVar5 = (longlong)param_1 << ((ulonglong)(uVar6 & 0x7f) & 0x3f);
          bVar2 = (uVar6 & 0x40) == 0;
          uVar7 = uVar5;
          if (bVar2) {
            uVar7 = uVar4 << ((ulonglong)(uVar6 & 0x7f) & 0x3f) |
                    ((ulonglong)param_1 >> 1) >> ((ulonglong)~uVar6 & 0x3f);
          }
          uVar3 = 0;
          if (bVar2) {
            uVar3 = uVar5;
          }
        }
      }
    }
  }
  return CONCAT88(uVar7,uVar3);
}

