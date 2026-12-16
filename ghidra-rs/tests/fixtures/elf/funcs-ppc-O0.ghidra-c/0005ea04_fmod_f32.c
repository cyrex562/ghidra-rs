
/* WARNING: Removing unreachable block (ram,0x0005eabc) */
/* WARNING: Removing unreachable block (ram,0x0005eae4) */
/* WARNING: Unknown calling convention */

f32 fmod_f32(f32 x,f32 y)

{
  float fVar1;
  float fVar2;
  ulonglong uVar3;
  longlong lVar4;
  uint uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  undefined4 in_f1;
  undefined4 in_f2;
  
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 bits_minus_1@[???]
                       Unresolved local var: u32 uy@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: u32 sx@[???]
                       Unresolved local var: u32 i@[???]
                       Unresolved local var: u32 ux@[???] */
  fVar1 = (float)(double)CONCAT44(y,in_f2);
  fVar2 = (float)(double)CONCAT44(x,in_f1);
  uVar5 = (int)ABS(fVar1) << 1;
  if ((uVar5 != 0) && (!NAN((double)CONCAT44(y,in_f2)) && !NAN((double)CONCAT44(y,in_f2)))) {
    uVar3 = (ulonglong)((uint)fVar2 >> 0x17) & 0xff;
    if (uVar3 != 0xff) {
      if (uVar5 < (uint)((int)ABS(fVar2) << 1)) {
        uVar7 = (ulonglong)((uint)fVar1 >> 0x17) & 0xff;
        if (((uint)fVar2 >> 0x17 & 0xff) == 0) {
          do {
          } while( true );
        }
        uVar6 = ((ulonglong)(uint)fVar2 & 0x7fffff) << 0x20 | (ulonglong)(uint)fVar2 & 0x7fffff |
                0x800000;
        if (((uint)fVar1 >> 0x17 & 0xff) == 0) {
          do {
          } while( true );
        }
        uVar8 = ((ulonglong)(uint)fVar1 & 0x7fffff) << 0x20 | (ulonglong)(uint)fVar1 & 0x7fffff |
                0x800000;
        if ((uint)uVar7 < (uint)uVar3) {
          lVar4 = uVar3 - uVar7;
          do {
            uVar3 = uVar6 - uVar8;
            if ((-1 < (longlong)uVar3) && (uVar6 = uVar3, (uVar3 & 0xffffffff) == 0)) {
              return 9.18355e-41;
            }
            uVar6 = (uVar6 & 0x7fffffff) * 2;
            lVar4 = lVar4 + -1;
          } while (lVar4 != 0);
          uVar8 = uVar6 - uVar8;
        }
        else {
          uVar8 = uVar6 - uVar8;
          uVar7 = uVar3;
        }
        if (((longlong)uVar8 < 0) || (uVar6 = uVar8, (uVar8 & 0xffffffff) != 0)) {
          uVar5 = (uint)uVar6;
          uVar3 = uVar6 & 0xff800000;
          while (uVar3 == 0) {
            uVar8 = (uVar6 & 0x7fffffff) << 1;
            uVar5 = (uint)uVar8;
            uVar7 = uVar7 - 1;
            uVar3 = uVar6 & 0xffc00000;
            uVar6 = uVar8;
          }
          if ((int)uVar7 < 1) {
            uVar5 = uVar5 >> (1U - (int)uVar7 & 0x3f);
          }
          else {
            uVar5 = uVar5 - 0x800000 | (uint)((uVar7 & 0xffffffff) << 0x17);
          }
          return (f32)(uVar5 | (uint)fVar2 & 0x80000000);
        }
      }
      else if ((int)ABS(fVar2) << 1 != uVar5) {
        return (f32)fVar2;
      }
      return 9.18355e-41;
    }
  }
  return (f32)fVar2;
}

