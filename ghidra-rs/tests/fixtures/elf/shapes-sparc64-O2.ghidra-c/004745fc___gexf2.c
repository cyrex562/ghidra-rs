
/* WARNING: Removing unreachable block (ram,0x004745fc) */
/* WARNING: Removing unreachable block (ram,0x004746c0) */
/* WARNING: Removing unreachable block (ram,0x0047463c) */
/* WARNING: Removing unreachable block (ram,0x00474728) */
/* WARNING: Removing unreachable block (ram,0x0047473c) */

undefined8 __gexf2(ulonglong param_1,ushort param_2)

{
  ushort uVar1;
  uint uVar2;
  ulonglong uVar3;
  undefined8 uVar4;
  bool bVar5;
  ulonglong in_stack_000008bf;
  undefined1 uStack00000000000008cb;
  
  if (((param_2 & 0x7fff) != 0x7fff) || (param_1 == 0x8000000000000000)) {
    uVar1 = *(ushort *)((ulonglong)&uStack00000000000008cb | 2);
    if (((uVar1 & 0x7fff) != 0x7fff) || (in_stack_000008bf == 0x8000000000000000)) {
      uVar2 = (uint)(short)param_2;
      if (((param_1 == 0 && (((longlong)(short)uVar1 | (longlong)(int)uVar2) & 0x7fffU) == 0) &&
           in_stack_000008bf == 0) ||
         ((param_1 == in_stack_000008bf && (uVar2 == (int)(short)uVar1)))) {
        return 0;
      }
      if ((uVar2 & 0xffff8000) != ((int)(short)uVar1 & 0xffff8000U)) {
        uVar4 = 1;
        if ((int)uVar2 < (int)(short)uVar1) {
          uVar4 = 0xffffffffffffffff;
        }
        return uVar4;
      }
      uVar3 = (longlong)(int)uVar2 & 0xffff;
      bVar5 = uVar1 <= uVar3;
      if (uVar3 == uVar1) {
        bVar5 = in_stack_000008bf <= param_1;
      }
      uVar4 = 1;
      if (((uVar2 & 0x8000) != 0) != !bVar5) {
        uVar4 = 0xffffffffffffffff;
      }
      return uVar4;
    }
  }
  return 0xffffffffffffffff;
}

