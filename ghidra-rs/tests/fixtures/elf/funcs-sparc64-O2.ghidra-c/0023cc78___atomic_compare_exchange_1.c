
/* WARNING: Removing unreachable block (ram,0x0023cc78) */
/* WARNING: Removing unreachable block (ram,0x0023ccfc) */
/* WARNING: Removing unreachable block (ram,0x0023cd14) */

undefined8 __atomic_compare_exchange_1(ulonglong param_1,byte *param_2,longlong param_3)

{
  byte bVar1;
  longlong lVar2;
  uint *puVar3;
  uint uVar4;
  uint uVar5;
  ulonglong uVar6;
  sbyte sVar7;
  bool bVar8;
  
  bVar1 = *param_2;
  sVar7 = (sbyte)((~param_1 & 3) << 3);
  uVar6 = (ulonglong)*(uint *)(param_1 & 0xfffffffffffffffc) & ~(0xffL << sVar7);
  do {
    uVar5 = (uint)uVar6;
    lVar2 = segment(0x80);
    puVar3 = (uint *)((longlong)(param_1 & 0xfffffffffffffffc) + lVar2);
    uVar4 = *puVar3;
    if ((uVar6 | (ulonglong)bVar1 << sVar7 & 0xffffffff) == (ulonglong)uVar4) {
      *puVar3 = uVar5 | (uint)(param_3 << sVar7);
    }
    bVar8 = uVar4 != (uVar5 | (uint)((ulonglong)bVar1 << sVar7));
  } while ((bVar8) &&
          (uVar6 = (ulonglong)uVar4 & (0xffL << sVar7 ^ 0xffffffffffffffffU), uVar5 != (uint)uVar6))
  ;
  if (bVar8) {
    *param_2 = (byte)(uVar4 >> sVar7);
    return 0;
  }
  return 1;
}

