
/* WARNING: Removing unreachable block (ram,0x0023d584) */
/* WARNING: Removing unreachable block (ram,0x0023d5ec) */

uint __atomic_fetch_nand_1(ulonglong param_1,longlong param_2)

{
  longlong lVar1;
  uint *puVar2;
  uint uVar3;
  uint uVar4;
  sbyte sVar5;
  uint uVar6;
  bool bVar7;
  
  sVar5 = (sbyte)((~param_1 & 3) << 3);
  uVar4 = (uint)(0xffL << sVar5);
  uVar6 = *(uint *)(param_1 & 0xfffffffffffffffc);
  do {
    lVar1 = segment(0x80);
    puVar2 = (uint *)((longlong)(param_1 & 0xfffffffffffffffc) + lVar1);
    uVar3 = *puVar2;
    if (uVar6 == uVar3) {
      *puVar2 = uVar6 & (uVar4 ^ 0xffffffff) | uVar4 & ~(uVar6 & (uint)(param_2 << sVar5));
    }
    bVar7 = uVar3 != uVar6;
    uVar6 = uVar3;
  } while (bVar7);
  return uVar3 >> sVar5 & 0xff;
}

