
/* WARNING: This function may have set the stack pointer */

i32 __absvsi2(i32 a)

{
  undefined1 a_ [16];
  int iVar1;
  undefined4 in_a2;
  undefined4 in_a3;
  undefined4 unaff_s8;
  undefined4 unaff_retaddr;
  undefined8 uStackX_0;
  __u128 puStackX_8;
  i32 iStack_20;
  undefined1 auStack_1c [16];
  undefined4 uVar2;
  undefined4 uVar4;
  undefined8 uVar3;
  
  uVar4 = unaff_retaddr;
  uVar2 = unaff_s8;
  uVar3 = CONCAT44(uVar4,uVar2);
                    /* Unresolved local var: i32 x@[???]
                       Unresolved local var: i32 sign@[???]
                       Unresolved local var: u32 N@[???] */
  iVar1 = (a ^ a >> 0x1f) - (a >> 0x1f);
  if (iVar1 < 0) {
    trap(0);
    a_._12_4_ = unaff_retaddr;
    a_._8_4_ = auStack_1c + 0x14;
    a_._4_4_ = in_a3;
    a_._0_4_ = in_a2;
    udivmod__func_180((u128 *)a,(u128)a_,(u128)CONCAT88(uStackX_0,uVar3),puStackX_8);
    return iStack_20;
  }
  return iVar1;
}

