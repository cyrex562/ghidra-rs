
/* WARNING: Removing unreachable block (ram,0x00463a8c) */
/* WARNING: Removing unreachable block (ram,0x00463b44) */

ulonglong FUN_00463a8c(float param_1,ulonglong param_2,longlong param_3)

{
  ulonglong uVar1;
  int iVar2;
  longlong lVar3;
  uint uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
  if ((char)(NAN(param_1) * '\x03') != '\x03') {
    uVar5 = (ulonglong)(uint)param_1;
    param_2 = 0x80000000;
    if ((uint)ABS(param_1) < 0x7f800000) {
      uVar1 = uVar5 * 2 & 0xffffffff;
      uVar6 = uVar1 >> 0x18;
      uVar4 = (uint)param_3;
      if ((int)(uVar1 >> 0x18) == 0) {
        if ((int)(uVar5 * 2) == 0) {
          lVar3 = 0x20;
        }
        else {
          lVar3 = uVar5 << 0x21;
          __clzdi2();
        }
        uVar6 = 8 - lVar3;
      }
      iVar2 = (int)uVar6;
      if (uVar4 < 0x80000000) {
        if ((int)uVar4 <= 0xfe - iVar2) {
          if ((int)(uVar6 + param_3) < 1) {
            return uVar5 << ((byte)param_3 & 0x1f) | uVar5 & 0x80000000;
          }
          if (iVar2 < 1) {
            return uVar5 << (1U - (char)uVar6 & 0x1f) & 0xffffffff007fffff |
                   (uVar6 + param_3) * 0x800000 | uVar5 & 0x80000000;
          }
          return param_3 * 0x800000 + uVar5;
        }
      }
      else {
        if (uVar4 + iVar2 != 0 && -iVar2 <= (int)uVar4) {
          return param_3 * 0x800000 + uVar5;
        }
        if ((int)uVar4 < -0x17 - iVar2) {
          return 0x80000000;
        }
      }
      return (ulonglong)(uint)param_1 & 0x80000000;
    }
  }
  return param_2;
}

