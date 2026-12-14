
i64 __mulodi4(i64 a,i64 b,c_int *overflow)

{
  uint uVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  int local_14;
  int local_c;
  
  uVar10 = (uint)((ulonglong)b >> 0x20);
  uVar9 = (uint)((ulonglong)a >> 0x20);
  lVar2 = (a & 0xffffffffU) * (ulonglong)uVar10;
  uVar7 = (uint)lVar2;
  *overflow = 0;
  lVar3 = (ulonglong)uVar9 * (b & 0xffffffffU);
  uVar8 = (uint)lVar3;
  lVar4 = (a & 0xffffffffU) * (b & 0xffffffffU);
  uVar11 = uVar8 + (int)((ulonglong)lVar4 >> 0x20);
  uVar6 = uVar7 + uVar11;
  if (((a < 0) && (b == -0x8000000000000000)) ||
     (local_c = (int)((ulonglong)lVar2 >> 0x20), local_14 = (int)((ulonglong)lVar3 >> 0x20),
     uVar1 = (uint)((longlong)(int)uVar9 * (longlong)(int)uVar10),
     uVar11 = local_14 + ((int)uVar9 >> 0x1f) * (int)b + (uint)(uVar11 < uVar8),
     iVar5 = local_c + (int)a * ((int)uVar10 >> 0x1f) + (uint)(uVar6 < uVar7),
     uVar7 = uVar11 + iVar5, uVar8 = uVar1 + uVar7,
     uVar8 != (int)uVar6 >> 0x1f ||
     (int)((ulonglong)((longlong)(int)uVar9 * (longlong)(int)uVar10) >> 0x20) +
     ((int)uVar11 >> 0x1f) + (iVar5 >> 0x1f) + (uint)(uVar7 < uVar11) + (uint)(uVar8 < uVar1) !=
     (int)uVar6 >> 0x1f)) {
    *overflow = 1;
  }
  return CONCAT44(uVar6,(int)lVar4);
}

