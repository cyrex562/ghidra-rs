
double __trunctfdf2(compiler_rt_f128__struct_0_Abi__struct_1 *param_1)

{
  ulonglong uVar1;
  uint uVar2;
  bool bVar3;
  ulonglong in_x1;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  uint uVar7;
  ulonglong uVar8;
  
  uVar4 = in_x1 & 0x7fffffffffffffff;
  if (uVar4 + 0xc3ff000000000000 < uVar4 + 0xbc01000000000000) {
    uVar5 = (ulonglong)param_1 >> 0x3c | in_x1 << 4;
    uVar4 = uVar5 + 0x4000000000000000;
    if (((ulonglong)param_1 & 0xfffffffffffffff) == 0x800000000000000) {
      uVar4 = uVar4 + ((ulonglong)param_1 >> 0x3c & 1);
    }
    uVar6 = uVar5 + 0x4000000000000001;
    if (((ulonglong)param_1 & 0xfffffffffffffff) < 0x800000000000001) {
      uVar6 = uVar4;
    }
  }
  else if (0x8000ffffffffffff < ~uVar4 ||
           CARRY8(~uVar4 + 0x7fff000000000000,
                  (ulonglong)(param_1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0))) {
    if (uVar4 < 0x43ff000000000000) {
      uVar7 = (uint)(ushort)(uVar4 >> 0x30);
      uVar2 = 0x3c01 - uVar7;
      if (uVar2 < 0x71) {
        uVar7 = uVar7 - 1;
        uVar6 = in_x1 & 0xffffffffffff | 0x1000000000000;
        uVar5 = (longlong)param_1 << ((ulonglong)(uVar7 & 0x7f) & 0x3f);
        bVar3 = (uVar7 & 0x40) == 0;
        uVar4 = 0;
        if (bVar3) {
          uVar4 = uVar5;
        }
        if (bVar3) {
          uVar5 = uVar6 << ((ulonglong)(uVar7 & 0x7f) & 0x3f) |
                  ((ulonglong)param_1 >> 1) >> ((ulonglong)~uVar7 & 0x3f);
        }
        uVar8 = uVar6 >> ((ulonglong)uVar2 & 0x3f);
        bVar3 = (uVar2 & 0x40) == 0;
        uVar1 = uVar8;
        if (bVar3) {
          uVar1 = (uVar6 << 1) << ((ulonglong)~uVar2 & 0x3f) |
                  (ulonglong)param_1 >> ((ulonglong)uVar2 & 0x3f);
        }
        uVar6 = 0;
        if (bVar3) {
          uVar6 = uVar8;
        }
        uVar6 = uVar1 >> 0x3c | uVar6 << 4;
        uVar4 = uVar1 & 0xfffffffffffffff | (ulonglong)(uVar4 != 0 || uVar5 != 0);
        if (uVar4 < 0x800000000000001) {
          if (uVar4 == 0x800000000000000) {
            uVar6 = (uVar1 >> 0x3c & 1) + uVar6;
          }
        }
        else {
          uVar6 = uVar6 + 1;
        }
      }
      else {
        uVar6 = 0;
      }
    }
    else {
      uVar6 = 0x7ff0000000000000;
    }
  }
  else {
    uVar6 = (ulonglong)param_1 >> 0x3c | (in_x1 & 0x7fffffffffff) << 4 | 0x7ff8000000000000;
  }
  return (double)(uVar6 | in_x1 & 0x8000000000000000);
}

