
/* WARNING: Removing unreachable block (ram,0x0023d510) */
/* WARNING: Removing unreachable block (ram,0x0023d57c) */

uint __atomic_fetch_nand_2(ulonglong param_1,longlong param_2)

{
  longlong lVar1;
  uint *puVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  sbyte sVar6;
  bool bVar7;
  
  sVar6 = (sbyte)((param_1 & 3 ^ 2) << 3);
  uVar4 = (uint)(0xffffL << sVar6);
  uVar5 = *(uint *)(param_1 & 0xfffffffffffffffc);
  do {
    lVar1 = segment(0x80);
    puVar2 = (uint *)((longlong)(param_1 & 0xfffffffffffffffc) + lVar1);
    uVar3 = *puVar2;
    if (uVar5 == uVar3) {
      *puVar2 = uVar5 & (uVar4 ^ 0xffffffff) | uVar4 & ~(uVar5 & (uint)(param_2 << sVar6));
    }
    bVar7 = uVar3 != uVar5;
    uVar5 = uVar3;
  } while (bVar7);
  return uVar3 >> sVar6 & 0xffff;
}

