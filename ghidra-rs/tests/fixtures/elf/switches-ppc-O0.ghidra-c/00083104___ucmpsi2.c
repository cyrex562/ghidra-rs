
i32 __ucmpsi2(u32 a,u32 b)

{
  undefined4 in_register_00000018;
  ulonglong uVar1;
  undefined4 in_register_00000020;
  bool bVar2;
  
  uVar1 = CONCAT44(in_register_00000018,a);
                    /* Unresolved local var: i32 cmp1@[???] */
  bVar2 = CONCAT44(in_register_00000020,b) < uVar1;
  return ((uint)bVar2 -
         (uint)(uVar1 < CONCAT44(in_register_00000020,b) ||
               uVar1 - CONCAT44(in_register_00000020,b) < (ulonglong)bVar2)) + 1;
}

