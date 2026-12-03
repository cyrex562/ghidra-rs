
i32 __parityti2(i128 a)

{
  uint uVar1;
  
                    /* Unresolved local var: u128 x@[???] */
  uVar1 = SUB164((undefined1  [16])a >> 0x40,0) ^
          SUB164((undefined1  [16])a >> 0x60,0) ^ SUB164((undefined1  [16])a >> 0x20,0) ^ (uint)a;
  uVar1 = uVar1 >> 0x10 ^ uVar1;
  uVar1 = uVar1 >> 8 ^ uVar1;
  return 0x6996U >> ((uVar1 ^ uVar1 >> 4) & 0xf) & 1;
}

