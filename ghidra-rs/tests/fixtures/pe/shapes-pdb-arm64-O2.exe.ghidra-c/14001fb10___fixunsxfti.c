
ulong128 __fixunsxfti(compiler_rt_f80__struct_2_Abi *param_1)

{
  uint uVar1;
  ulonglong uVar2;
  bool bVar3;
  uint in_w1;
  undefined8 uVar4;
  ulonglong uVar5;
  undefined8 uVar6;
  ulonglong uVar7;
  
  uVar6 = 0;
  if ((in_w1 >> 0xf & 1) != 0) {
    return (ulong128)ZEXT816(0);
  }
  uVar1 = in_w1 & 0x7fff;
  uVar4 = 0;
  if (0x3ffe < uVar1) {
    if (uVar1 < 0x407f) {
      if (uVar1 < 0x403e) {
        uVar5 = 0;
        uVar7 = (ulonglong)param_1 >> ((ulonglong)(0x3e - uVar1 & 0x7f) & 0x3f);
        bVar3 = (0x3e - uVar1 & 0x40) == 0;
      }
      else {
        uVar1 = uVar1 + 0x42;
        uVar7 = (longlong)param_1 << ((ulonglong)(uVar1 & 0x7f) & 0x3f);
        bVar3 = (uVar1 & 0x40) == 0;
        uVar5 = uVar7;
        if (bVar3) {
          uVar5 = ((ulonglong)param_1 >> 1) >> ((ulonglong)~uVar1 & 0x3f);
        }
      }
      uVar2 = 0;
      if (bVar3) {
        uVar2 = uVar7;
      }
      return CONCAT88(uVar5,uVar2);
    }
    uVar6 = 0xffffffffffffffff;
    uVar4 = 0xffffffffffffffff;
  }
  return CONCAT88(uVar4,uVar6);
}

