
i64 __moddi3(i64 a,i64 b)

{
  uint uVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  uint local_18;
  uint local_14;
  
  iVar7 = (int)((ulonglong)b >> 0x20);
  iVar6 = (int)b;
                    /* Unresolved local var: u64 r@[???]
                       Unresolved local var: i64 abs_a@[???]
                       Unresolved local var: i64 abs_b@[???] */
  iVar4 = (int)((ulonglong)a >> 0x20);
  iVar2 = (int)a;
  iVar3 = iVar2;
  if (a < 0) {
    iVar3 = -iVar2;
  }
  iVar5 = iVar4;
  if (a < 0) {
    iVar5 = -(iVar4 + (uint)(iVar2 != 0));
  }
  iVar2 = iVar6;
  if (b < 0) {
    iVar2 = -iVar6;
  }
  if (b < 0) {
    iVar7 = -(iVar7 + (uint)(iVar6 != 0));
  }
  __udivmoddi4(CONCAT44(iVar5,iVar3),CONCAT44(iVar7,iVar2),(__u64)&local_18);
  uVar1 = iVar4 >> 0x1f;
  return CONCAT44(((local_14 ^ uVar1) - uVar1) - (uint)((local_18 ^ uVar1) < uVar1),
                  (local_18 ^ uVar1) - uVar1);
}

