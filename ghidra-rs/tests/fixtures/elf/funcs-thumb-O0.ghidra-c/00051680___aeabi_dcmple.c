
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

i32 __aeabi_dcmple(void)

{
  uint in_r0;
  uint in_r1;
  uint in_r2;
  uint in_r3;
  uint uVar1;
  int *piVar2;
  uint uVar3;
  
                    /* Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: i64 aInt@[???]
                       Unresolved local var: u64 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: f64 infT@[???]
                       Unresolved local var: u64 infRep@[???]
                       Unresolved local var: i64 bInt@[???] */
  uVar3 = in_r1 & 0x7fffffff;
  piVar2 = (int *)(DAT_00051740 + 0x516a0);
  if ((uVar3 < 0x7ff00000 || 0x7ff00000 - uVar3 < (uint)(in_r0 == 0)) &&
     (uVar1 = in_r3 & 0x7fffffff, uVar1 < 0x7ff00000 || 0x7ff00000 - uVar1 < (uint)(in_r2 == 0))) {
    if ((in_r2 == 0 && in_r0 == 0) && (uVar1 == 0 && uVar3 == 0)) {
      piVar2 = (int *)(DAT_00051744 + 0x516f4);
    }
    else {
      if ((int)(in_r3 & in_r1) < 0) {
        if ((int)(in_r3 - (in_r1 + (in_r2 < in_r0))) < 0 !=
            (SBORROW4(in_r3,in_r1) != SBORROW4(in_r3 - in_r1,(uint)(in_r2 < in_r0)))) {
          piVar2 = (int *)(DAT_0005174c + 0x5170c);
          goto LAB_0005172c;
        }
      }
      else if ((int)(in_r1 - (in_r3 + (in_r0 < in_r2))) < 0 !=
               (SBORROW4(in_r1,in_r3) != SBORROW4(in_r1 - in_r3,(uint)(in_r0 < in_r2)))) {
        piVar2 = (int *)(DAT_00051748 + 0x516e8);
        goto LAB_0005172c;
      }
      piVar2 = (int *)(DAT_00051754 + 0x5172c);
      if (in_r0 == in_r2 && in_r1 == in_r3) {
        piVar2 = (int *)(DAT_00051750 + 0x51724);
      }
    }
  }
LAB_0005172c:
  return piVar2[1] & (uint)(*piVar2 != 1);
}

