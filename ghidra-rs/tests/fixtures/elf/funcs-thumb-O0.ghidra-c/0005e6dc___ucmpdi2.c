
i32 __ucmpdi2(u64 a,u64 b)

{
  uint uVar1;
  uint uVar2;
  
  uVar2 = (uint)(b >> 0x20);
  uVar1 = (uint)(a >> 0x20);
                    /* Unresolved local var: i32 cmp1@[???] */
  return ((uint)(uVar2 <= uVar1 && (uint)((uint)a <= (uint)b) <= uVar2 - uVar1) -
         (uint)(uVar1 <= uVar2 && (uint)((uint)b <= (uint)a) <= uVar1 - uVar2)) + 1;
}

