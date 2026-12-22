
/* WARNING: Removing unreachable block (ram,0x0044036c) */
/* WARNING: Removing unreachable block (ram,0x004403a8) */

uint __atomic_fetch_nand_4(uint *param_1,uint param_2)

{
  longlong lVar1;
  uint uVar2;
  uint uVar3;
  bool bVar4;
  
  uVar3 = *param_1;
  do {
    lVar1 = segment(0x80);
    uVar2 = *(uint *)((longlong)param_1 + lVar1);
    if (uVar3 == uVar2) {
      *(uint *)((longlong)param_1 + lVar1) = uVar3 & param_2 ^ 0xffffffff;
    }
    bVar4 = uVar2 != uVar3;
    uVar3 = uVar2;
  } while (bVar4);
  return uVar2;
}

