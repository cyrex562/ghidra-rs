
float __trunctfsf2(compiler_rt_f128__struct_0_Abi__struct_1 *param_1)

{
  ulonglong uVar1;
  bool bVar2;
  ulonglong in_x1;
  uint uVar3;
  ulonglong uVar4;
  uint uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  
  uVar4 = in_x1 & 0x7fffffffffffffff;
  if (uVar4 + 0xc07f000000000000 < uVar4 + 0xbf81000000000000) {
    uVar4 = ~(in_x1 & 0x1ffffff);
    uVar3 = (uint)(in_x1 >> 0x19);
    if (0xfffffffffeffffff < uVar4 ||
        CARRY8(uVar4 + 0x1000000,
               (ulonglong)(param_1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0))) {
      uVar5 = uVar3 + 0x40000000;
      if (param_1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 &&
          (in_x1 & 0x1ffffff) == 0x1000000) {
        uVar5 = uVar3 + 0x40000000 + (uVar3 & 1);
      }
    }
    else {
      uVar5 = uVar3 + 0x40000001;
    }
  }
  else if (0x8000ffffffffffff < ~uVar4 ||
           CARRY8(~uVar4 + 0x7fff000000000000,
                  (ulonglong)(param_1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0))) {
    if (uVar4 < 0x407f000000000000) {
      uVar5 = (uint)(ushort)(uVar4 >> 0x30);
      uVar3 = 0x3f81 - uVar5;
      if (uVar3 < 0x71) {
        uVar5 = uVar5 - 1;
        uVar7 = in_x1 & 0xffffffffffff | 0x1000000000000;
        uVar8 = (longlong)param_1 << ((ulonglong)(uVar5 & 0x7f) & 0x3f);
        bVar2 = (uVar5 & 0x40) == 0;
        uVar4 = 0;
        if (bVar2) {
          uVar4 = uVar8;
        }
        if (bVar2) {
          uVar8 = uVar7 << ((ulonglong)(uVar5 & 0x7f) & 0x3f) |
                  ((ulonglong)param_1 >> 1) >> ((ulonglong)~uVar5 & 0x3f);
        }
        uVar6 = uVar7 >> ((ulonglong)uVar3 & 0x3f);
        bVar2 = (uVar3 & 0x40) == 0;
        uVar1 = uVar6;
        if (bVar2) {
          uVar1 = (uVar7 << 1) << ((ulonglong)~uVar3 & 0x3f) |
                  (ulonglong)param_1 >> ((ulonglong)uVar3 & 0x3f);
        }
        uVar7 = 0;
        if (bVar2) {
          uVar7 = uVar6;
        }
        uVar6 = uVar7 & 0x1ffffff;
        uVar5 = (uint)(uVar7 >> 0x19);
        if (uVar6 < 0x1000001 &&
            !CARRY8(uVar6 - 0x1000001,(ulonglong)(uVar1 != 0 || (uVar4 != 0 || uVar8 != 0)))) {
          if ((uVar1 == 0 && (uVar4 == 0 && uVar8 == 0)) && uVar6 == 0x1000000) {
            uVar5 = (uVar5 & 1) + uVar5;
          }
        }
        else {
          uVar5 = uVar5 + 1;
        }
      }
      else {
        uVar5 = 0;
      }
    }
    else {
      uVar5 = 0x7f800000;
    }
  }
  else {
    uVar5 = (uint)(in_x1 >> 0x19) & 0x3fffff | 0x7fc00000;
  }
  return (float)(uVar5 | (uint)(in_x1 >> 0x20) & 0x80000000);
}

