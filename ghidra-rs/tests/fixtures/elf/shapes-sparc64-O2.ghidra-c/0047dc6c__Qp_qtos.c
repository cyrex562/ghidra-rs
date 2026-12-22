
/* WARNING: Removing unreachable block (ram,0x0047de14) */
/* WARNING: Removing unreachable block (ram,0x0047dc6c) */
/* WARNING: Removing unreachable block (ram,0x0047ddf4) */

ulonglong _Qp_qtos(ulonglong *param_1)

{
  bool bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  
  uVar4 = param_1[1];
  uVar5 = *param_1;
  uVar6 = uVar5 & 0x7fffffffffffffff;
  if (uVar6 + 0xc07f000000000000 < uVar6 + 0xbf81000000000000) {
    uVar6 = uVar6 >> 0x19;
    uVar7 = uVar5 & 0x1ffffff;
    bVar1 = uVar7 < 0x1000001;
    if (uVar7 == 0x1000000) {
      bVar1 = uVar4 == 0;
    }
    if (bVar1) {
      uVar8 = uVar6 + 0x40000000;
      if (uVar4 == 0 && uVar7 == 0x1000000) {
        uVar8 = uVar8 + (uVar6 & 1);
      }
    }
    else {
      uVar8 = uVar6 + 0x40000001;
    }
  }
  else {
    bVar1 = uVar6 < 0x7fff000000000001;
    if (uVar6 == 0x7fff000000000000) {
      bVar1 = uVar4 == 0;
    }
    if (bVar1) {
      if (uVar6 < 0x407f000000000000) {
        uVar7 = 0x3f81 - (uVar6 >> 0x30);
        uVar8 = 0;
        if ((uint)uVar7 < 0x71) {
          uVar8 = uVar5 & 0xffffffffffff | 0x1000000000000;
          uVar2 = uVar8;
          uVar3 = uVar4;
          __ashlti3(uVar8,uVar4,(uVar6 >> 0x30) - 1 & 0x7f);
          __lshrti3(uVar8,uVar4,uVar7 & 0xffffffff);
          uVar6 = uVar8 & 0x1ffffff;
          bVar1 = uVar6 < 0x1000000;
          if (uVar6 == 0x1000000) {
            bVar1 = uVar4 == 0 && (uVar3 == 0 && uVar2 == 0);
          }
          uVar8 = uVar8 >> 0x19;
          if (bVar1) {
            if ((uVar4 == 0 && (uVar3 == 0 && uVar2 == 0)) && uVar6 == 0x1000000) {
              uVar8 = (uVar8 & 1) + uVar8;
            }
          }
          else {
            uVar8 = uVar8 + 1;
          }
        }
      }
      else {
        uVar8 = 0x7f800000;
      }
    }
    else {
      uVar8 = uVar6 >> 0x19 & 0xffffffff003fffff | 0x7fc00000;
    }
  }
  return uVar8 | uVar5 >> 0x20 & 0x80000000;
}

