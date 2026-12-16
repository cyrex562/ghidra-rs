
i32 __mulsi3(i32 a,i32 b)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  i32 iVar5;
  longlong lVar4;
  
  uVar3 = (ulonglong)(uint)b;
                    /* Unresolved local var: u32 ua@[???]
                       Unresolved local var: u32 ub@[DW_OP_reg4(r4)]
                       Unresolved local var: u32 r@[???] */
  uVar2 = (ulonglong)(uint)a;
  lVar4 = 0;
  iVar5 = 0;
  if (a != 0) {
    do {
      uVar1 = uVar2 & 1;
      uVar2 = uVar2 >> 1;
      lVar4 = (-uVar1 & uVar3) + lVar4;
      iVar5 = (i32)lVar4;
      uVar3 = (uVar3 & 0x7fffffff) << 1;
    } while (uVar2 != 0);
  }
  return iVar5;
}

