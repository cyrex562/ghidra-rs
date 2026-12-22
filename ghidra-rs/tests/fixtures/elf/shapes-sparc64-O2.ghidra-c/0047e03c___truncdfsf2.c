
/* WARNING: Removing unreachable block (ram,0x0047e03c) */
/* WARNING: Removing unreachable block (ram,0x0047e1f0) */

ulonglong __truncdfsf2(ulonglong param_1)

{
  ulonglong uVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  longlong lVar5;
  
  uVar3 = param_1 & 0x7fffffffffffffff;
  if (uVar3 + 0xc7f0000000000000 < uVar3 + 0xb810000000000000) {
    uVar3 = uVar3 >> 0x1d;
    uVar2 = (uint)param_1 & 0x1fffffff;
    if (uVar2 < 0x10000001) {
      uVar4 = uVar3 + 0x40000000;
      if (uVar2 == 0x10000000) {
        uVar4 = uVar4 + (uVar3 & 1);
      }
    }
    else {
      uVar4 = uVar3 + 0x40000001;
    }
  }
  else if (uVar3 < 0x7ff0000000000001) {
    if (uVar3 < 0x47f0000000000000) {
      lVar5 = 0x381 - (uVar3 >> 0x34);
      uVar4 = 0;
      if ((uint)lVar5 < 0x35) {
        uVar1 = param_1 & 0xfffffffffffff | 0x10000000000000;
        uVar4 = uVar1 >> ((byte)lVar5 & 0x3f);
        uVar3 = uVar4 & 0x1fffffff | (ulonglong)(uVar1 << ((char)(uVar3 >> 0x34) - 1U & 0x3f) != 0);
        uVar4 = uVar4 >> 0x1d;
        if (uVar3 < 0x10000001) {
          if (uVar3 == 0x10000000) {
            uVar4 = (uVar4 & 1) + uVar4;
          }
        }
        else {
          uVar4 = uVar4 + 1;
        }
      }
    }
    else {
      uVar4 = 0x7f800000;
    }
  }
  else {
    uVar4 = uVar3 >> 0x1d & 0xffffffff003fffff | 0x7fc00000;
  }
  return uVar4 | param_1 >> 0x20 & 0x80000000;
}

