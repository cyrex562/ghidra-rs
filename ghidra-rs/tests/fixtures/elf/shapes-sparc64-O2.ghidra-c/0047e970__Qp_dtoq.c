
/* WARNING: Removing unreachable block (ram,0x0047ea54) */
/* WARNING: Removing unreachable block (ram,0x0047e970) */
/* WARNING: Removing unreachable block (ram,0x0047ea38) */

ulonglong * _Qp_dtoq(undefined8 param_1,ulonglong param_2,ulonglong *param_3)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  uVar2 = param_2 & 0x7fffffffffffffff;
  if (uVar2 + 0xfff0000000000000 < 0x7fe0000000000000) {
    uVar3 = (uVar2 >> 4) + 0x3c00000000000000;
    uVar2 = param_2 << 0x3c;
  }
  else if (uVar2 < 0x7ff0000000000000) {
    if (uVar2 == 0) {
      uVar3 = 0;
      uVar2 = 0;
    }
    else {
      uVar3 = uVar2;
      __clzdi2();
      uVar1 = 0;
      __ashlti3(0,uVar2,uVar3 + 0x31 & 0xffffffff);
      uVar3 = 0x3c01 - (uVar3 + 0x75 & 0x7f) << 0x30 | uVar1 ^ 0x1000000000000;
    }
  }
  else {
    uVar3 = uVar2 >> 4 | 0x7fff000000000000;
    uVar2 = param_2 << 0x3c;
  }
  param_3[1] = uVar2;
  *param_3 = uVar3 | param_2 & 0x8000000000000000;
  return param_3;
}

