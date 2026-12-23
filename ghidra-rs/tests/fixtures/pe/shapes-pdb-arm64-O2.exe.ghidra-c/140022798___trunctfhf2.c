
float2 __trunctfhf2(compiler_rt_f128__struct_0_Abi__struct_1 *param_1)

{
  ulonglong uVar1;
  uint uVar2;
  bool bVar3;
  ulonglong in_x1;
  ushort uVar4;
  ulonglong uVar5;
  uint uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  
  uVar5 = in_x1 & 0x7fffffffffffffff;
  uVar6 = (uint)(in_x1 >> 0x20);
  if (uVar5 + 0xc00f000000000000 < uVar5 + 0xbff1000000000000) {
    uVar5 = ~(in_x1 & 0x3fffffffff);
    if (0xffffffdfffffffff < uVar5 ||
        CARRY8(uVar5 + 0x2000000000,
               (ulonglong)(param_1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0))) {
      uVar4 = (short)(uVar6 >> 6) + 0x4000;
      if (param_1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 &&
          (in_x1 & 0x3fffffffff) == 0x2000000000) {
        uVar4 = uVar4 + ((ushort)(uVar6 >> 6) & 1);
      }
    }
    else {
      uVar4 = (short)(uVar6 >> 6) + 0x4001;
    }
  }
  else if (0x8000ffffffffffff < ~uVar5 ||
           CARRY8(~uVar5 + 0x7fff000000000000,
                  (ulonglong)(param_1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0))) {
    if (uVar5 < 0x400f000000000000) {
      uVar6 = (uint)(ushort)(uVar5 >> 0x30);
      uVar2 = 0x3ff1 - uVar6;
      if (uVar2 < 0x71) {
        uVar6 = uVar6 + 0xf;
        uVar8 = in_x1 & 0xffffffffffff | 0x1000000000000;
        uVar9 = (longlong)param_1 << ((ulonglong)(uVar6 & 0x7f) & 0x3f);
        bVar3 = (uVar6 & 0x40) == 0;
        uVar5 = 0;
        if (bVar3) {
          uVar5 = uVar9;
        }
        if (bVar3) {
          uVar9 = uVar8 << ((ulonglong)(uVar6 & 0x7f) & 0x3f) |
                  ((ulonglong)param_1 >> 1) >> ((ulonglong)~uVar6 & 0x3f);
        }
        uVar7 = uVar8 >> ((ulonglong)uVar2 & 0x3f);
        bVar3 = (uVar2 & 0x40) == 0;
        uVar1 = uVar7;
        if (bVar3) {
          uVar1 = (uVar8 << 1) << ((ulonglong)~uVar2 & 0x3f) |
                  (ulonglong)param_1 >> ((ulonglong)uVar2 & 0x3f);
        }
        uVar8 = 0;
        if (bVar3) {
          uVar8 = uVar7;
        }
        uVar7 = uVar8 & 0x3fffffffff;
        uVar6 = (uint)(uVar8 >> 0x20);
        uVar4 = (ushort)(uVar6 >> 6);
        if (uVar7 < 0x2000000001 &&
            !CARRY8(uVar7 - 0x2000000001,(ulonglong)(uVar1 != 0 || (uVar5 != 0 || uVar9 != 0)))) {
          if ((uVar1 == 0 && (uVar5 == 0 && uVar9 == 0)) && uVar7 == 0x2000000000) {
            uVar4 = (ushort)(uVar6 >> 6);
            uVar4 = (uVar4 & 1) + uVar4;
          }
        }
        else {
          uVar4 = (short)(uVar6 >> 6) + 1;
        }
      }
      else {
        uVar4 = 0;
      }
    }
    else {
      uVar4 = 0x7c00;
    }
  }
  else {
    uVar4 = (ushort)(uVar6 >> 6) & 0x1ff | 0x7e00;
  }
  return (float2)(uVar4 | (ushort)(in_x1 >> 0x30) & 0x8000);
}

