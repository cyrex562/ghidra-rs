
i32 __popcountti2(i128 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar3 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar2 = SUB164((undefined1  [16])a >> 0x40,0);
  uVar1 = SUB164((undefined1  [16])a >> 0x20,0);
                    /* Unresolved local var: u128 x@[???] */
  uVar3 = uVar3 - (uVar3 >> 1 & 0x55555555);
  uVar2 = uVar2 - (uVar2 >> 1 & 0x55555555);
  uVar4 = (uVar3 & 0x33333333) + (uVar3 >> 2 & 0x33333333);
  uVar3 = (uVar2 & 0x33333333) + (uVar2 >> 2 & 0x33333333);
  uVar2 = (uint)a - ((uint)a >> 1 & 0x55555555);
  uVar1 = uVar1 - (uVar1 >> 1 & 0x55555555);
  uVar2 = (uVar2 & 0x33333333) + (uVar2 >> 2 & 0x33333333);
  uVar1 = (uVar1 & 0x33333333) + (uVar1 >> 2 & 0x33333333);
  return ((uVar2 + (uVar2 >> 4) & 0xf0f0f0f) * 0x1010101 >> 0x18) +
         ((uVar1 + (uVar1 >> 4) & 0xf0f0f0f) * 0x1010101 >> 0x18) +
         ((uVar3 + (uVar3 >> 4) & 0xf0f0f0f) * 0x1010101 >> 0x18) +
         ((uVar4 + (uVar4 >> 4) & 0xf0f0f0f) * 0x1010101 >> 0x18);
}

