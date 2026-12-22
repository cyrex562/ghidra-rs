
/* WARNING: Removing unreachable block (ram,0x0047e618) */
/* WARNING: Removing unreachable block (ram,0x0047e7e0) */

ulonglong __truncdfhf2(ulonglong param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  longlong lVar4;
  
  uVar2 = param_1 & 0x7fffffffffffffff;
  if (uVar2 + 0xc0f0000000000000 < uVar2 + 0xbf10000000000000) {
    uVar2 = uVar2 >> 0x2a;
    if ((param_1 & 0x3ffffffffff) < 0x20000000001) {
      uVar3 = uVar2 + 0x4000;
      if ((param_1 & 0x3ffffffffff) == 0x20000000000) {
        uVar3 = uVar3 + (uVar2 & 1);
      }
    }
    else {
      uVar3 = uVar2 + 0x4001;
    }
  }
  else if (uVar2 < 0x7ff0000000000001) {
    if (uVar2 < 0x40f0000000000000) {
      lVar4 = 0x3f1 - (uVar2 >> 0x34);
      uVar3 = 0;
      if ((uint)lVar4 < 0x35) {
        uVar1 = param_1 & 0xfffffffffffff | 0x10000000000000;
        uVar3 = uVar1 >> ((byte)lVar4 & 0x3f);
        uVar2 = uVar3 & 0x3ffffffffff |
                (ulonglong)(uVar1 << ((char)(uVar2 >> 0x34) + 0xfU & 0x3f) != 0);
        uVar3 = uVar3 >> 0x2a;
        if (uVar2 < 0x20000000001) {
          if (uVar2 == 0x20000000000) {
            uVar3 = (uVar3 & 1) + uVar3;
          }
        }
        else {
          uVar3 = uVar3 + 1;
        }
      }
    }
    else {
      uVar3 = 0x7c00;
    }
  }
  else {
    uVar3 = uVar2 >> 0x2a & 0x1ff | 0x7e00;
  }
  return uVar3 | param_1 >> 0x30 & 0x8000;
}

