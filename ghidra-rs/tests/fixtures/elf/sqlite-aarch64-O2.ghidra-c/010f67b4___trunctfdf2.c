
/* WARNING: Unknown calling convention */

f64 __trunctfdf2(f128 a)

{
  ulong uVar1;
  uint uVar2;
  bool bVar3;
  ulong uVar4;
  ulong uVar5;
  uint uVar6;
  ulong uVar7;
  ulong uVar8;
  ulong local_20;
  ulong uStack_18;
  
  local_20 = SUB168(a,0);
  uStack_18 = SUB168((undefined1  [16])a >> 0x40,0);
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u128 aRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u64 result@[???] */
  uVar5 = uStack_18 & 0x7fffffffffffffff;
  if (uVar5 + 0xc3ff000000000000 < uVar5 + 0xbc01000000000000) {
                    /* Unresolved local var: u128 roundBits@[???] */
    uVar4 = local_20 >> 0x3c | uStack_18 << 4;
    if ((local_20 & 0xfffffffffffffff) < 0x800000000000001) {
      uVar4 = uVar4 + 0x4000000000000000;
      if ((local_20 & 0xfffffffffffffff) == 0x800000000000000) {
        uVar4 = uVar4 + (local_20 >> 0x3c & 1);
      }
      return (f64)(uVar4 | uStack_18 & 0x8000000000000000);
    }
    uVar4 = uVar4 + 0x4000000000000001;
  }
  else {
    if (~uVar5 < 0x8001000000000000 && !CARRY8(~uVar5 + 0x7fff000000000000,(ulong)(local_20 == 0)))
    {
      return (f64)(local_20 >> 0x3c | (uStack_18 & 0x7fffffffffff) << 4 | 0x7ff8000000000000 |
                  uStack_18 & 0x8000000000000000);
    }
    if (0x43feffffffffffff < uVar5) {
      return (f64)(uStack_18 & 0x8000000000000000 | 0x7ff0000000000000);
    }
    uVar6 = (uint)(ushort)(uVar5 >> 0x30);
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u128 significand@[???] */
    uVar2 = 0x3c01 - uVar6;
    if (0x70 < uVar2) {
      return (f64)(uStack_18 & 0x8000000000000000);
    }
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???]
                       Unresolved local var: u128 denormalizedSignificand@[???] */
    uVar6 = uVar6 - 1;
    uVar4 = uStack_18 & 0xffffffffffff | 0x1000000000000;
    uVar8 = local_20 << ((ulong)(uVar6 & 0x7f) & 0x3f);
    bVar3 = (uVar6 & 0x40) == 0;
    uVar5 = 0;
    if (bVar3) {
      uVar5 = uVar8;
    }
    if (bVar3) {
      uVar8 = uVar4 << ((ulong)(uVar6 & 0x7f) & 0x3f) | (local_20 >> 1) >> ((ulong)~uVar6 & 0x3f);
    }
    uVar7 = uVar4 >> ((ulong)uVar2 & 0x3f);
    bVar3 = (uVar2 & 0x40) == 0;
    uVar1 = uVar7;
    if (bVar3) {
      uVar1 = (uVar4 << 1) << ((ulong)~uVar2 & 0x3f) | local_20 >> ((ulong)uVar2 & 0x3f);
    }
    uVar4 = 0;
    if (bVar3) {
      uVar4 = uVar7;
    }
    uVar4 = uVar1 >> 0x3c | uVar4 << 4;
    uVar5 = uVar1 & 0xfffffffffffffff | (ulong)(uVar5 != 0 || uVar8 != 0);
    if (0x800000000000000 < uVar5) {
      return (f64)(uVar4 + 1 | uStack_18 & 0x8000000000000000);
    }
    if (uVar5 == 0x800000000000000) {
      return (f64)((uVar1 >> 0x3c & 1) + uVar4 | uStack_18 & 0x8000000000000000);
    }
  }
  return (f64)(uVar4 | uStack_18 & 0x8000000000000000);
}

