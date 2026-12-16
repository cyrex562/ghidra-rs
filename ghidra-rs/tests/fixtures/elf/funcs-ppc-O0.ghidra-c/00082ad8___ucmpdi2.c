
/* WARNING: Type propagation algorithm not settling */

i32 __ucmpdi2(u64 a,u64 b)

{
  undefined1 uVar1;
  bool bVar2;
  uint in__r3;
  uint in__r4;
  uint in__r5;
  uint in__r6;
  
                    /* Unresolved local var: i32 cmp1@[???] */
  uVar1 = in__r5 < in__r3;
  if (in__r3 == in__r5) {
    uVar1 = in__r6 < in__r4;
  }
  bVar2 = in__r4 < in__r6;
  if (in__r3 != in__r5) {
    bVar2 = in__r3 < in__r5;
  }
  return ((uint)(byte)uVar1 - (uint)bVar2) + 1;
}

