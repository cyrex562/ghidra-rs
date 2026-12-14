
compiler_rt_comparef_Order __cmpdf2(f64 a,f64 b)

{
  bool bVar1;
  compiler_rt_comparef_Order cVar2;
  compiler_rt_comparef_Order *pcVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  
  uVar6 = SUB84(b,0);
  uVar7 = (uint)((ulonglong)b >> 0x20);
  uVar4 = SUB84(a,0);
  uVar5 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: f64 infT@[???]
                       Unresolved local var: u64 infRep@[???]
                       Unresolved local var: i64 aInt@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 bAbs@[???]
                       Unresolved local var: i64 bInt@[???] */
  bVar1 = 0x7ff00000 < (uVar5 & 0x7fffffff);
  if ((uVar5 & 0x7fffffff) == 0x7ff00000) {
    bVar1 = uVar4 != 0;
  }
  pcVar3 = &__anon_973094272;
  if (!bVar1) {
    bVar1 = 0x7ff00000 < (uVar7 & 0x7fffffff);
    if ((uVar7 & 0x7fffffff) == 0x7ff00000) {
      bVar1 = uVar6 != 0;
    }
    if (!bVar1) {
      if ((uVar6 == 0 && uVar4 == 0) &&
          (((ulonglong)b & 0x7fffffff00000000) == 0 && ((ulonglong)a & 0x7fffffff00000000) == 0)) {
        pcVar3 = &__anon_973094274;
      }
      else if ((int)(uVar7 & uVar5) < 0) {
        bVar1 = (int)uVar7 < (int)uVar5;
        if ((uVar5 ^ uVar7) == 0) {
          bVar1 = uVar6 < uVar4;
        }
        if (bVar1) {
          pcVar3 = &__anon_973094276;
        }
        else {
          pcVar3 = &__anon_973094277;
          if (uVar4 == uVar6 && (uVar5 ^ uVar7) == 0) {
            pcVar3 = &__anon_973094274;
          }
        }
      }
      else {
        bVar1 = (int)uVar5 < (int)uVar7;
        if ((uVar5 ^ uVar7) == 0) {
          bVar1 = uVar4 < uVar6;
        }
        if (bVar1) {
          pcVar3 = &__anon_973094276;
        }
        else {
          pcVar3 = &__anon_973094277;
          if (uVar4 == uVar6 && (uVar5 ^ uVar7) == 0) {
            pcVar3 = &__anon_973094274;
          }
        }
      }
    }
  }
  cVar2 = *pcVar3;
  if ((pcVar3[1] & gt) == eq) {
    cVar2 = gt;
  }
  return cVar2;
}

