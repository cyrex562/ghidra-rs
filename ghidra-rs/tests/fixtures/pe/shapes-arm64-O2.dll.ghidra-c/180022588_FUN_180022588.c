
uint FUN_180022588(ulonglong param_1,ulonglong param_2)

{
  ulonglong uVar1;
  bool bVar2;
  uint uVar3;
  ulonglong uVar4;
  uint uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  
  uVar4 = param_2 & 0x7fffffffffffffff;
  uVar5 = (uint)(param_2 >> 0x20);
  if (uVar4 + 0xc00f000000000000 < uVar4 + 0xbff1000000000000) {
    uVar4 = ~(param_2 & 0x3fffffffff);
    if (0xffffffdfffffffff < uVar4 || CARRY8(uVar4 + 0x2000000000,(ulonglong)(param_1 == 0))) {
      uVar3 = (uVar5 >> 6) + 0x4000;
      if (param_1 == 0 && (param_2 & 0x3fffffffff) == 0x2000000000) {
        uVar3 = uVar3 + (uVar5 >> 6 & 1);
      }
    }
    else {
      uVar3 = (uVar5 >> 6) + 0x4001;
    }
  }
  else if (0x8000ffffffffffff < ~uVar4 ||
           CARRY8(~uVar4 + 0x7fff000000000000,(ulonglong)(param_1 == 0))) {
    if (uVar4 < 0x400f000000000000) {
      uVar5 = (uint)(ushort)(uVar4 >> 0x30);
      uVar3 = 0x3ff1 - uVar5;
      if (uVar3 < 0x71) {
        uVar5 = uVar5 + 0xf;
        uVar7 = param_2 & 0xffffffffffff | 0x1000000000000;
        uVar8 = param_1 << ((ulonglong)(uVar5 & 0x7f) & 0x3f);
        bVar2 = (uVar5 & 0x40) == 0;
        uVar4 = 0;
        if (bVar2) {
          uVar4 = uVar8;
        }
        if (bVar2) {
          uVar8 = uVar7 << ((ulonglong)(uVar5 & 0x7f) & 0x3f) |
                  (param_1 >> 1) >> ((ulonglong)~uVar5 & 0x3f);
        }
        uVar6 = uVar7 >> ((ulonglong)uVar3 & 0x3f);
        bVar2 = (uVar3 & 0x40) == 0;
        uVar1 = uVar6;
        if (bVar2) {
          uVar1 = (uVar7 << 1) << ((ulonglong)~uVar3 & 0x3f) | param_1 >> ((ulonglong)uVar3 & 0x3f);
        }
        uVar7 = 0;
        if (bVar2) {
          uVar7 = uVar6;
        }
        uVar6 = uVar7 & 0x3fffffffff;
        uVar5 = (uint)(uVar7 >> 0x20);
        uVar3 = uVar5 >> 6;
        if (uVar6 < 0x2000000001 &&
            !CARRY8(uVar6 - 0x2000000001,(ulonglong)(uVar1 != 0 || (uVar4 != 0 || uVar8 != 0)))) {
          if ((uVar1 == 0 && (uVar4 == 0 && uVar8 == 0)) && uVar6 == 0x2000000000) {
            uVar3 = (uVar5 >> 6 & 1) + (uVar5 >> 6);
          }
        }
        else {
          uVar3 = (uVar5 >> 6) + 1;
        }
      }
      else {
        uVar3 = 0;
      }
    }
    else {
      uVar3 = 0x7c00;
    }
  }
  else {
    uVar3 = uVar5 >> 6 & 0x1ff | 0x7e00;
  }
  return uVar3 | (ushort)(param_2 >> 0x30) & 0x8000;
}

