
/* WARNING: Removing unreachable block (ram,0x0027ab9c) */
/* WARNING: Removing unreachable block (ram,0x0027a9b8) */
/* WARNING: Removing unreachable block (ram,0x0027ab7c) */

ulonglong _Qp_qtod(ulonglong *param_1)

{
  bool bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  
  uVar7 = param_1[1];
  uVar8 = *param_1;
  uVar5 = uVar8 & 0x7fffffffffffffff;
  if (uVar5 + 0xc3ff000000000000 < uVar5 + 0xbc01000000000000) {
    uVar2 = uVar7 >> 0x3c | uVar8 << 4;
    if ((uVar7 & 0xfffffffffffffff) < 0x800000000000001) {
      uVar2 = uVar2 + 0x4000000000000000;
      if ((uVar7 & 0xfffffffffffffff) == 0x800000000000000) {
        uVar2 = uVar2 + (uVar7 >> 0x3c & 1);
      }
    }
    else {
      uVar2 = uVar2 + 0x4000000000000001;
    }
  }
  else {
    bVar1 = uVar5 < 0x7fff000000000001;
    if (uVar5 == 0x7fff000000000000) {
      bVar1 = uVar7 == 0;
    }
    if (bVar1) {
      if (uVar5 < 0x43ff000000000000) {
        uVar4 = 0x3c01 - (uVar5 >> 0x30);
        uVar2 = 0;
        if ((uint)uVar4 < 0x71) {
          uVar6 = uVar8 & 0xffffffffffff | 0x1000000000000;
          uVar2 = uVar6;
          uVar3 = uVar7;
          __ashlti3(uVar6,uVar7,(uVar5 >> 0x30) - 1 & 0x7f);
          __lshrti3(uVar6,uVar7,uVar4 & 0xffffffff);
          uVar5 = uVar7 & 0xfffffffffffffff | (ulonglong)(uVar3 != 0 || uVar2 != 0);
          uVar2 = uVar7 >> 0x3c | uVar6 << 4;
          if (uVar5 < 0x800000000000001) {
            if (uVar5 == 0x800000000000000) {
              uVar2 = (uVar7 >> 0x3c & 1) + uVar2;
            }
          }
          else {
            uVar2 = uVar2 + 1;
          }
        }
      }
      else {
        uVar2 = 0x7ff0000000000000;
      }
    }
    else {
      uVar2 = uVar7 >> 0x3c | (uVar8 & 0x7fffffffffff) << 4 | 0x7ff8000000000000;
    }
  }
  return uVar2 | uVar8 & 0x8000000000000000;
}

