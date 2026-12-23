
i64 __divmoddi4(i64 a,i64 b,i64 *rem)

{
  longlong lVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  u64 uVar10;
  
  uVar8 = (uint)((ulonglong)b >> 0x20);
                    /* Unresolved local var: i64 d@[???] */
  uVar5 = (uint)((ulonglong)a >> 0x20);
  uVar2 = (uint)a;
                    /* Unresolved local var: i64 abs_a@[???]
                       Unresolved local var: i64 abs_b@[???]
                       Unresolved local var: u64 res@[???] */
  uVar9 = (int)uVar5 >> 0x1f;
  uVar3 = (int)uVar8 >> 0x1f;
  uVar7 = (uint)b ^ uVar3;
  uVar10 = __udivmoddi4(CONCAT44((uVar5 ^ uVar9) - (uVar9 + ((uVar2 ^ uVar9) < uVar9)),
                                 (uVar2 ^ uVar9) - uVar9),
                        CONCAT44((uVar8 ^ uVar3) - (uVar3 + (uVar7 < uVar3)),uVar7 - uVar3),
                        (__u64)0x0);
  uVar9 = (int)(uVar8 ^ uVar5) >> 0x1f;
  uVar3 = (uint)uVar10 ^ uVar9;
  iVar4 = uVar3 - uVar9;
  iVar6 = ((uint)(uVar10 >> 0x20) ^ uVar9) - (uVar9 + (uVar3 < uVar9));
  lVar1 = b * CONCAT44(iVar6,iVar4);
  uVar9 = (uint)lVar1;
  *(uint *)rem = uVar2 - uVar9;
  *(uint *)((int)rem + 4) = uVar5 - ((int)((ulonglong)lVar1 >> 0x20) + (uint)(uVar2 < uVar9));
  return CONCAT44(iVar6,iVar4);
}

