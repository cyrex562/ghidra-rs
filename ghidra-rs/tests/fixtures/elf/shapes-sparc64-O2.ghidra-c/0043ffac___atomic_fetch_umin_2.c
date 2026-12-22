
/* WARNING: Removing unreachable block (ram,0x0043ffac) */
/* WARNING: Removing unreachable block (ram,0x00440028) */

uint __atomic_fetch_umin_2(ulonglong param_1,ulonglong param_2)

{
  longlong lVar1;
  uint *puVar2;
  uint uVar3;
  uint uVar4;
  ulonglong uVar5;
  sbyte sVar6;
  ulonglong uVar7;
  
  sVar6 = (sbyte)((param_1 & 3 ^ 2) << 3);
  uVar7 = (ulonglong)*(uint *)(param_1 & 0xfffffffffffffffc);
  do {
    uVar5 = param_2;
    if (((uint)(uVar7 >> sVar6) & 0xffff) <= (uint)param_2) {
      uVar5 = uVar7 >> sVar6;
    }
    uVar4 = (uint)uVar7;
    lVar1 = segment(0x80);
    puVar2 = (uint *)((longlong)(param_1 & 0xfffffffffffffffc) + lVar1);
    uVar3 = *puVar2;
    if (uVar7 == uVar3) {
      *puVar2 = uVar4 & ((uint)(0xffffL << sVar6) ^ 0xffffffff) | (uint)((uVar5 & 0xffff) << sVar6);
    }
    uVar7 = (ulonglong)uVar3;
  } while (uVar3 != uVar4);
  return uVar3 >> sVar6 & 0xffff;
}

