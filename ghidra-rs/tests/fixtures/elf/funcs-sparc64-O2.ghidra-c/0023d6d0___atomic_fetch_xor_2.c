
/* WARNING: Removing unreachable block (ram,0x0023d6d0) */
/* WARNING: Removing unreachable block (ram,0x0023d728) */

uint __atomic_fetch_xor_2(ulonglong param_1,longlong param_2)

{
  longlong lVar1;
  uint *puVar2;
  uint uVar3;
  uint uVar4;
  sbyte sVar5;
  bool bVar6;
  
  sVar5 = (sbyte)((param_1 & 3 ^ 2) << 3);
  uVar4 = *(uint *)(param_1 & 0xfffffffffffffffc);
  do {
    lVar1 = segment(0x80);
    puVar2 = (uint *)((longlong)(param_1 & 0xfffffffffffffffc) + lVar1);
    uVar3 = *puVar2;
    if (uVar4 == uVar3) {
      *puVar2 = uVar4 ^ (uint)(param_2 << sVar5);
    }
    bVar6 = uVar3 != uVar4;
    uVar4 = uVar3;
  } while (bVar6);
  return uVar3 >> sVar5 & 0xffff;
}

