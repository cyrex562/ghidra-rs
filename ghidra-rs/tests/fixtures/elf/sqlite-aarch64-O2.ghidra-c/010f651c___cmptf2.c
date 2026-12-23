
/* WARNING: Removing unreachable block (ram,0x010f65c8) */
/* WARNING: Unknown calling convention */

compiler_rt_comparef_Order __cmptf2(f128 a,f128 b)

{
  ulong uVar1;
  compiler_rt_comparef_Order cVar2;
  ulong *puVar3;
  ulong local_30;
  ulong uStack_28;
  ulong local_20;
  ulong uStack_18;
  
  puVar3 = &__anon_1006648897;
  local_20 = SUB168(a,0);
  uStack_18 = SUB168((undefined1  [16])a >> 0x40,0);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: f128 infT@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 aInt@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: i128 bInt@[???] */
  uVar1 = ~(uStack_18 & 0x7fffffffffffffff);
  if (0x8000ffffffffffff < uVar1 || CARRY8(uVar1 + 0x7fff000000000000,(ulong)(local_20 == 0))) {
    local_30 = SUB168(b,0);
    uStack_28 = SUB168((undefined1  [16])b >> 0x40,0);
    uVar1 = ~(uStack_28 & 0x7fffffffffffffff);
    if ((0x8000ffffffffffff < uVar1 || CARRY8(uVar1 + 0x7fff000000000000,(ulong)(local_30 == 0))) &&
       (puVar3 = &__anon_1006648899,
       (local_30 != 0 || local_20 != 0) ||
       ((uStack_28 & 0x7fffffffffffffff) != 0 || (uStack_18 & 0x7fffffffffffffff) != 0))) {
      if ((long)(uStack_28 & uStack_18) < 0) {
        if ((long)(uStack_28 - (uStack_18 + (local_20 > local_30))) < 0 !=
            (SCARRY8(uStack_28,~uStack_18) !=
            SCARRY8(uStack_28 + ~uStack_18,(ulong)(local_20 <= local_30)))) {
          return lt;
        }
      }
      else if ((long)(uStack_18 - (uStack_28 + (local_30 > local_20))) < 0 !=
               (SCARRY8(uStack_18,~uStack_28) !=
               SCARRY8(uStack_18 + ~uStack_28,(ulong)(local_30 <= local_20)))) {
        puVar3 = &__anon_1006648901;
        goto LAB_010f6594;
      }
      puVar3 = &__anon_1006648899;
      if (a != b) {
        puVar3 = &__anon_1006648902;
      }
      cVar2 = (compiler_rt_comparef_Order)*puVar3;
      if ((*puVar3 & 0x100000000) == 0) {
        cVar2 = gt;
      }
      return cVar2;
    }
  }
LAB_010f6594:
  cVar2 = (compiler_rt_comparef_Order)*puVar3;
  if ((*puVar3 & 0x100000000) == 0) {
    cVar2 = gt;
  }
  return cVar2;
}

