
/* WARNING: Removing unreachable block (ram,0x0023cdcc) */
/* WARNING: Removing unreachable block (ram,0x0023ce30) */

uint __atomic_exchange_2(ulonglong param_1,longlong param_2)

{
  longlong lVar1;
  uint *puVar2;
  uint uVar3;
  sbyte sVar4;
  uint uVar5;
  bool bVar6;
  
  sVar4 = (sbyte)((param_1 & 3 ^ 2) << 3);
  uVar5 = *(uint *)(param_1 & 0xfffffffffffffffc);
  do {
    lVar1 = segment(0x80);
    puVar2 = (uint *)((longlong)(param_1 & 0xfffffffffffffffc) + lVar1);
    uVar3 = *puVar2;
    if (uVar5 == uVar3) {
      *puVar2 = uVar5 & ((uint)(0xffffL << sVar4) ^ 0xffffffff) | (uint)(param_2 << sVar4);
    }
    bVar6 = uVar3 != uVar5;
    uVar5 = uVar3;
  } while (bVar6);
  return uVar3 >> sVar4 & 0xffff;
}

