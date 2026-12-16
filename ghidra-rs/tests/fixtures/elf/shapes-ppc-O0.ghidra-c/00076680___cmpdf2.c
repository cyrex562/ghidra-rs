
/* WARNING: Removing unreachable block (ram,0x000767b8) */
/* WARNING: Removing unreachable block (ram,0x00076800) */
/* WARNING: Removing unreachable block (ram,0x000767c8) */
/* WARNING: Removing unreachable block (ram,0x000767d4) */
/* WARNING: Removing unreachable block (ram,0x00076808) */
/* WARNING: Removing unreachable block (ram,0x00076814) */
/* WARNING: Removing unreachable block (ram,0x000767dc) */
/* WARNING: Removing unreachable block (ram,0x000767e8) */
/* WARNING: Removing unreachable block (ram,0x000767f4) */
/* WARNING: Removing unreachable block (ram,0x000767fc) */
/* WARNING: Removing unreachable block (ram,0x0007684c) */
/* WARNING: Type propagation algorithm not settling */
/* WARNING: Unknown calling convention */

compiler_rt_comparef_Order __cmpdf2(f64 a,f64 b)

{
  longlong lVar1;
  bool bVar2;
  bool bVar3;
  undefined1 uVar4;
  ulonglong uVar5;
  compiler_rt_comparef_Order *pcVar6;
  ulonglong uVar7;
  uint uVar8;
  uint local_18;
  int iStack_14;
  uint local_10;
  int iStack_c;
  
  local_10 = (uint)((ulonglong)a >> 0x20);
  iStack_c = SUB84(a,0);
  uVar5 = (ulonglong)a & 0xffffffff;
                    /* Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: f64 infT@[???]
                       Unresolved local var: u64 infRep@[???]
                       Unresolved local var: i64 aInt@[???]
                       Unresolved local var: i64 bInt@[???] */
  bVar2 = uVar5 != 0;
  if ((local_10 & 0x7fffffff) != 0x7ff00000) {
    bVar2 = 0x7ff00000 < (local_10 & 0x7fffffff);
  }
  pcVar6 = &__anon_939538868;
  if (!bVar2) {
    local_18 = (uint)((ulonglong)b >> 0x20);
    iStack_14 = SUB84(b,0);
    uVar7 = (ulonglong)b & 0xffffffff;
    uVar8 = local_18 & 0x7fffffff;
    bVar2 = true;
    if (uVar8 < 0x7ff00001) {
      bVar2 = false;
      lVar1 = (1 - uVar7) - (ulonglong)(uVar7 == 0);
      if (uVar8 != 0x7ff00000) goto LAB_00076720;
LAB_00076708:
      if ((uVar7 + lVar1 & 0xffffffff) != 0) goto LAB_0007686c;
    }
    else {
      lVar1 = -(ulonglong)(uVar7 == 0) - (uVar7 - 1);
      if (uVar8 == 0x7ff00000) goto LAB_00076708;
LAB_00076720:
      if (bVar2) goto LAB_0007686c;
    }
    if ((iStack_14 != 0 || iStack_c != 0) ||
        (((ulonglong)b & 0x7fffffff00000000) != 0 || ((ulonglong)a & 0x7fffffff00000000) != 0)) {
      uVar4 = uVar5 < uVar7;
      if (local_10 != local_18) {
        uVar4 = (int)local_10 < (int)local_18;
      }
      if ((bool)uVar4) {
        pcVar6 = &__anon_939538872;
        goto LAB_0007687c;
      }
      bVar2 = true;
      if ((int)local_18 < (int)local_10) {
        if (uVar7 >= uVar5) goto LAB_00076840;
LAB_00076850:
        bVar3 = true;
      }
      else {
        bVar2 = false;
        if (uVar7 < uVar5) goto LAB_00076850;
LAB_00076840:
        bVar3 = false;
      }
      if (local_10 != local_18) {
        bVar3 = bVar2;
      }
      if (bVar3) {
        pcVar6 = &__anon_939538873;
        goto LAB_0007687c;
      }
    }
    pcVar6 = &__anon_939538870;
  }
LAB_0007686c:
  if ((pcVar6[1] & 0x1000000) == eq) {
    return gt;
  }
LAB_0007687c:
  return *pcVar6;
}

