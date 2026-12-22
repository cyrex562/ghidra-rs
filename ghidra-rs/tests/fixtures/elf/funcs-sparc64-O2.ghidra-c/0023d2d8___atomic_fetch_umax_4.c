
/* WARNING: Removing unreachable block (ram,0x0023d2d8) */
/* WARNING: Removing unreachable block (ram,0x0023d318) */

uint __atomic_fetch_umax_4(uint *param_1,uint param_2)

{
  longlong lVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  bool bVar5;
  
  uVar3 = *param_1;
  do {
    uVar4 = param_2;
    if (param_2 < uVar3) {
      uVar4 = uVar3;
    }
    lVar1 = segment(0x80);
    uVar2 = *(uint *)((longlong)param_1 + lVar1);
    if (uVar3 == uVar2) {
      *(uint *)((longlong)param_1 + lVar1) = uVar4;
    }
    bVar5 = uVar2 != uVar3;
    uVar3 = uVar2;
  } while (bVar5);
  return uVar2;
}

