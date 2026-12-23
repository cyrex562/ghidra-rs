
ulong128 __fixxfti(compiler_rt_f80__struct_2_Abi *param_1)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  bool bVar6;
  uint in_w1;
  ulonglong uVar7;
  
  uVar2 = in_w1 & 0x7fff;
  if (uVar2 < 0x3fff) {
    return (ulong128)ZEXT816(0);
  }
  if (0x407d < uVar2) {
    uVar5 = (longlong)((ulonglong)(uint)(int)(short)in_w1 << 0x20) >> 0x2f;
    return CONCAT88(uVar5 ^ 0x7fffffffffffffff,~uVar5);
  }
  uVar1 = uVar2 + 0x42;
  uVar7 = (longlong)param_1 << ((ulonglong)(uVar1 & 0x7f) & 0x3f);
  uVar5 = 0;
  if ((0x3e - uVar2 & 0x40) == 0) {
    uVar5 = (ulonglong)param_1 >> ((ulonglong)(0x3e - uVar2 & 0x7f) & 0x3f);
  }
  bVar6 = (uVar1 & 0x40) == 0;
  uVar4 = uVar7;
  if (bVar6) {
    uVar4 = ((ulonglong)param_1 >> 1) >> ((ulonglong)~uVar1 & 0x3f);
  }
  uVar3 = 0;
  if (bVar6) {
    uVar3 = uVar7;
  }
  if (0x403d < uVar2) {
    uVar5 = uVar3;
  }
  uVar7 = 0;
  if (0x403d < uVar2) {
    uVar7 = uVar4;
  }
  uVar4 = uVar5;
  if (0x7fffffff < (uint)(int)(short)in_w1) {
    uVar4 = -uVar5;
    uVar7 = -(uVar7 + (uVar5 != 0));
  }
  return CONCAT88(uVar7,uVar4);
}

