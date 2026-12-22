
/* WARNING: Removing unreachable block (ram,0x002716d4) */
/* WARNING: Removing unreachable block (ram,0x00271754) */

bool __unordxf2(ulonglong param_1,ulonglong param_2)

{
  bool bVar1;
  bool bVar2;
  ushort uVar3;
  ulonglong in_stack_000008bf;
  undefined1 uStack00000000000008cb;
  
  uVar3 = *(ushort *)((ulonglong)&uStack00000000000008cb | 2) & 0x7fff;
  bVar1 = (param_2 & 0x7fff) < 0x8000;
  if ((param_2 & 0x7fff) == 0x7fff) {
    bVar1 = param_1 < 0x8000000000000001;
  }
  bVar2 = uVar3 < 0x8000;
  if (uVar3 == 0x7fff) {
    bVar2 = in_stack_000008bf < 0x8000000000000001;
  }
  return !bVar1 || !bVar2;
}

