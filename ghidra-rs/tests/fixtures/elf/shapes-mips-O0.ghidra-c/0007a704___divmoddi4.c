
i64 __divmoddi4(i64 a,i64 b,i64 *rem)

{
  longlong lVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  uint uVar10;
  u64 uVar11;
  
  uVar10 = (uint)((ulonglong)b >> 0x20);
  iVar9 = (int)b;
                    /* Unresolved local var: i64 d@[???] */
  uVar8 = (uint)((ulonglong)a >> 0x20);
  uVar5 = (uint)a;
                    /* Unresolved local var: i64 abs_b@[???]
                       Unresolved local var: i64 abs_a@[???]
                       Unresolved local var: u64 res@[???]
                       Unresolved local var: u64 sign@[???] */
  iVar4 = iVar9;
  if (b < 0) {
    iVar4 = -iVar9;
  }
  uVar6 = uVar5;
  if (a < 0) {
    uVar6 = -uVar5;
  }
  uVar2 = uVar8;
  if (a < 0) {
    uVar2 = -(uVar8 + (uVar5 != 0));
  }
  uVar3 = uVar10;
  if (b < 0) {
    uVar3 = -(uVar10 + (iVar9 != 0));
  }
  uVar11 = __udivmoddi4(CONCAT44(uVar2,uVar6),CONCAT44(uVar3,iVar4),(__u64)0x0);
  uVar2 = (int)(uVar10 ^ uVar8) >> 0x1f;
  uVar7 = (uint)uVar11 ^ uVar2;
  uVar3 = uVar7 - uVar2;
  lVar1 = (ulonglong)uVar3 * (b & 0xffffffffU);
  uVar6 = (uint)lVar1;
  iVar4 = (((uint)(uVar11 >> 0x20) ^ uVar2) - uVar2) - (uint)(uVar7 < uVar2);
  *(uint *)rem = uVar5 - uVar6;
  *(uint *)((int)rem + 4) =
       (uVar8 - ((int)((ulonglong)lVar1 >> 0x20) + uVar3 * uVar10 + iVar4 * iVar9)) -
       (uint)(uVar5 < uVar6);
  return CONCAT44(iVar4,uVar3);
}

