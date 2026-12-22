
/* WARNING: Removing unreachable block (ram,0x0027b51c) */
/* WARNING: Removing unreachable block (ram,0x0027b358) */
/* WARNING: Removing unreachable block (ram,0x0027b4fc) */

ulonglong __trunctfhf2(ulonglong param_1,longlong param_2)

{
  bool bVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong lVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  undefined1 local_res7ef;
  
  *(longlong *)((ulonglong)&local_res7ef | 8) = param_2;
  lVar4 = *(longlong *)((ulonglong)&local_res7ef | 8);
  uVar5 = param_1 & 0x7fffffffffffffff;
  if (uVar5 + 0xc00f000000000000 < uVar5 + 0xbff1000000000000) {
    uVar5 = uVar5 >> 0x26;
    uVar6 = param_1 & 0x3fffffffff;
    bVar1 = uVar6 < 0x2000000001;
    if (uVar6 == 0x2000000000) {
      bVar1 = lVar4 == 0;
    }
    if (bVar1) {
      uVar7 = uVar5 + 0x4000;
      if (lVar4 == 0 && uVar6 == 0x2000000000) {
        uVar7 = uVar7 + (uVar5 & 1);
      }
    }
    else {
      uVar7 = uVar5 + 0x4001;
    }
  }
  else {
    bVar1 = uVar5 < 0x7fff000000000001;
    if (uVar5 == 0x7fff000000000000) {
      bVar1 = lVar4 == 0;
    }
    if (bVar1) {
      if (uVar5 < 0x400f000000000000) {
        uVar6 = 0x3ff1 - (uVar5 >> 0x30);
        uVar7 = 0;
        if ((uint)uVar6 < 0x71) {
          uVar7 = param_1 & 0xffffffffffff | 0x1000000000000;
          uVar2 = uVar7;
          lVar3 = lVar4;
          _local_res7ef = param_1;
          __ashlti3(uVar7,lVar4,(uVar5 >> 0x30) + 0xf & 0x7f);
          __lshrti3(uVar7,lVar4,uVar6 & 0xffffffff);
          uVar5 = uVar7 & 0x3fffffffff;
          bVar1 = uVar5 < 0x2000000000;
          if (uVar5 == 0x2000000000) {
            bVar1 = lVar4 == 0 && (lVar3 == 0 && uVar2 == 0);
          }
          uVar7 = uVar7 >> 0x26;
          if (bVar1) {
            if ((lVar4 == 0 && (lVar3 == 0 && uVar2 == 0)) && uVar5 == 0x2000000000) {
              uVar7 = (uVar7 & 1) + uVar7;
            }
          }
          else {
            uVar7 = uVar7 + 1;
          }
        }
      }
      else {
        uVar7 = 0x7c00;
      }
    }
    else {
      uVar7 = uVar5 >> 0x26 & 0x1ff | 0x7e00;
    }
  }
  return uVar7 | param_1 >> 0x30 & 0x8000;
}

